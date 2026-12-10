#!/usr/bin/env python3
"""Offline Secrets & IP Denylist Guard (pure stdlib, zero telemetry, fail-closed)."""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
import pathlib
import re
import stat
import sys
from typing import Callable, Iterable, Sequence

from secrets_ip_guard_egress import (  # noqa: F401  re-exported public surface
    BLOCKED_HOST_SUFFIXES,
    BLOCKED_HOSTNAMES,
    SECRET_QUERY_KEYS,
    DenylistConfigError,
    check_ip_address,
    parse_ip_denylist,
    validate_outbound_url,
)

DEFAULT_MAX_FILE_BYTES = 1024 * 1024
DEFAULT_MAX_FILES = 5000
MIN_DENYLIST_TERM_LEN = 3

ENV_SAMPLE_NAMES = frozenset({
    '.env.example',
    '.env.sample',
    '.env.template',
    '.env.dist',
})
SKIP_DIRS = frozenset({'.git', 'node_modules', '__pycache__', '.venv', 'venv'})

_HOME_PATH_NEEDLE = r'(?:/' + 'Users/' + r'|/' + 'home/' + r'|[A-Za-z]:\\Users\\)[A-Za-z0-9._-]+'

_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ('aws-access-key', re.compile(r'\bAKIA[0-9A-Z]{16}\b')),
    ('github-token', re.compile(r'\b(?:gh[pousr]_[A-Za-z0-9_]{16,}|github_pat_[A-Za-z0-9_]{16,})\b')),
    ('api-secret-key', re.compile(r'\b(?:sk|pk)_(?:live|test)_[A-Za-z0-9]{12,}\b')),
    ('openai-secret-key', re.compile(r'\bsk-[A-Za-z0-9_-]{20,}\b')),
    ('slack-token', re.compile(r'\bxox[baprs]-[A-Za-z0-9-]{10,}\b')),
    ('jwt-token', re.compile(r'\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b')),
    ('private-key-header', re.compile(r'-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----')),
    ('embedded-url-credentials', re.compile(r'\b[a-zA-Z][a-zA-Z0-9+.-]*://[^\s/@:\'"]{2,}:[^\s/@\'"]{3,}@(?!git\.example\.invalid\b)[^\s/\'"]+')),
    ('local-home-path', re.compile(_HOME_PATH_NEEDLE)),
)

_RAW_ECHO_RE = re.compile(
    r'(?:\bAKIA[0-9A-Z]{16}\b|'
    r'\b(?:gh[pousr]_[A-Za-z0-9_]{8,}|github_pat_[A-Za-z0-9_]{8,}|'
    r'(?:sk|pk)_(?:live|test)_[A-Za-z0-9]{8,}|sk-[A-Za-z0-9_-]{12,}|'
    r'xox[baprs]-[A-Za-z0-9-]{8,}|eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,})\b|'
    r'://[^\s/@:\'"]+:[^\s/@\'"]+@)',
)


def redact_secret_values(text: str) -> str:
    """Replace sensitive credential substrings in text with [REDACTED]."""
    cleaned = _RAW_ECHO_RE.sub('[REDACTED]', text)
    return re.sub(r'-----BEGIN [A-Z ]*PRIVATE KEY-----', '-----BEGIN [REDACTED]-----', cleaned)


def parse_content_denylist(raw: str | Iterable[str] | None) -> tuple[str, ...]:
    """Parse custom content denylist terms, failing closed on ambiguous short rules."""
    if raw is None:
        return ()
    if isinstance(raw, str):
        tokens = [part.strip() for part in re.split(r'[\r\n,;]+', raw) if part.strip()]
    else:
        tokens = [str(part).strip() for part in raw if str(part).strip()]
    out: list[str] = []
    for tok in tokens:
        if len(tok) < MIN_DENYLIST_TERM_LEN or '\x00' in tok:
            raise DenylistConfigError(f'Content denylist term rejected fail-closed (min {MIN_DENYLIST_TERM_LEN} clean chars): {tok!r}')
        if tok not in out:
            out.append(tok)
    return tuple(out)


def _is_blocked_env_filename(rel_path: str) -> bool:
    name = pathlib.PurePosixPath(rel_path.replace('\\', '/')).name.lower()
    return name not in ENV_SAMPLE_NAMES and (name == '.env' or name.startswith('.env.'))


def scan_text(rel_path: str, text: str, *, content_denylist: Sequence[str] = ()) -> list[dict[str, object]]:
    """Scan a single text file/blob for secrets, .env leaks, and custom content denylist hits."""
    findings: list[dict[str, object]] = []
    if _is_blocked_env_filename(rel_path):
        findings.append({'path': rel_path, 'line': 1, 'rule': 'tracked-env-file', 'preview': redact_secret_values(rel_path)})
    for line_no, raw_line in enumerate(text.splitlines(), 1):
        for rule_id, pattern in _SECRET_PATTERNS:
            if pattern.search(raw_line):
                findings.append({'path': rel_path, 'line': line_no, 'rule': rule_id, 'preview': redact_secret_values(raw_line.strip()[:140])})
        line_lower = raw_line.lower()
        for term in content_denylist:
            if term.lower() in line_lower:
                findings.append({'path': rel_path, 'line': line_no, 'rule': 'content-denylist', 'preview': f'Matched content denylist rule ({len(term)} chars)'})
    return findings


def scan_blob(rel_path: str, data: bytes, *, content_denylist: Sequence[str] = ()) -> list[str]:
    """Inspect a raw Git blob for secret/content-denylist findings; return sorted unique rule tags."""
    rules = {'secrets:tracked-env-file'} if _is_blocked_env_filename(rel_path) else set()
    if b'\x00' not in data[:8192]:
        text = data.decode('utf-8', errors='replace')
        for item in scan_text(rel_path, text, content_denylist=content_denylist):
            rules.add(f'secrets:{item["rule"]}')
    return sorted(rules)


def scan_directory(
    target_dir: str | os.PathLike[str],
    *,
    content_denylist: str | Iterable[str] | None = None,
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
    max_files: int = DEFAULT_MAX_FILES,
) -> dict[str, object]:
    """Scan a directory tree offline fail-closed (no symlink escapes, flags oversized fail-closed)."""
    terms = parse_content_denylist(content_denylist)
    root = pathlib.Path(target_dir).resolve(strict=True)
    if not root.is_dir():
        raise ValueError(f'Target scan path is not a directory: {target_dir}')
    findings: list[dict[str, object]] = []
    skipped_oversized: list[str] = []
    files_scanned = 0
    for cur_dir, dirnames, filenames in os.walk(root, followlinks=False):
        cur_path = pathlib.Path(cur_dir)
        clean_dirs: list[str] = []
        for dname in sorted(dirnames):
            if dname in SKIP_DIRS:
                continue
            cand = cur_path / dname
            if cand.is_symlink():
                rel = cand.relative_to(root).as_posix()
                findings.append({'path': rel, 'line': 1, 'rule': 'symlink-directory-rejected', 'preview': rel})
                continue
            clean_dirs.append(dname)
        dirnames[:] = clean_dirs
        for fname in sorted(filenames):
            if fname == '.git':
                continue
            fpath = cur_path / fname
            rel = fpath.relative_to(root).as_posix()
            st = fpath.lstat()
            if stat.S_ISLNK(st.st_mode):
                findings.append({'path': rel, 'line': 1, 'rule': 'symlink-file-rejected', 'preview': rel})
                continue
            if not stat.S_ISREG(st.st_mode):
                continue
            files_scanned += 1
            if files_scanned > max_files:
                raise DenylistConfigError(f'Directory file count exceeded max_files={max_files}')
            if st.st_size > max_file_bytes:
                skipped_oversized.append(rel)
                findings.append({'path': rel, 'line': 1, 'rule': 'oversized-file-fail-closed', 'preview': f'{st.st_size} bytes > {max_file_bytes}'})
                continue
            try:
                raw = fpath.read_bytes()
            except OSError as exc:
                findings.append({'path': rel, 'line': 1, 'rule': f'unreadable-file:{type(exc).__name__}', 'preview': rel})
                continue
            if _is_blocked_env_filename(rel):
                findings.append({'path': rel, 'line': 1, 'rule': 'tracked-env-file', 'preview': rel})
                continue
            if b'\x00' in raw[:8192]:
                continue
            findings.extend(scan_text(rel, raw.decode('utf-8', errors='replace'), content_denylist=terms))
    return {'clean': not findings and not skipped_oversized, 'filesScanned': files_scanned, 'skippedOversizedFiles': skipped_oversized, 'findings': findings}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description='Offline Secrets & IP Denylist Guard.')
    parser.add_argument('--dir', help='Directory tree to scan for secrets, .env leaks, and content denylist rules')
    parser.add_argument('--check-url', help='Validate an outbound URL against HTTPS, credential, SSRF, and IP denylist rules')
    parser.add_argument('--resolved-ip', action='append', default=[], help='Pre-resolved IP address(es) for offline hostname SSRF verification (repeatable or comma-separated)')
    parser.add_argument('--allow-http', action='store_true', help='Permit http:// alongside https:// when checking URLs')
    parser.add_argument('--ip-denylist', default=os.environ.get('FONT_WORM_GUARD_IP_DENYLIST', ''), help='Extra comma-separated IP/CIDR/host rules')
    parser.add_argument('--content-denylist', default=os.environ.get('FONT_WORM_GUARD_CONTENT_DENYLIST', ''), help='Extra comma-separated terms (>=3 chars)')
    parser.add_argument('--max-file-bytes', type=int, default=DEFAULT_MAX_FILE_BYTES)
    parser.add_argument('--json', action='store_true', help='Emit structured JSON output (redacted)')
    parser.add_argument('--scorecard-ledger', help='Optional local JSON ledger path to record scan result')
    parser.add_argument('--department', help='Department label recorded in --scorecard-ledger')
    parser.add_argument('--audit-log', help='Optional local append-only SHA-256 JSONL audit trail path')
    parser.add_argument('--actor', default='secrets-ip-guard', help='Actor label recorded in --audit-log')
    args = parser.parse_args(argv)
    if not args.dir and not args.check_url:
        parser.error('Provide at least one of --dir or --check-url')
    if args.max_file_bytes <= 0:
        print('Secrets & IP guard failed: --max-file-bytes must be positive', file=sys.stderr)
        return 2
    try:
        dir_report = scan_directory(args.dir, content_denylist=args.content_denylist, max_file_bytes=args.max_file_bytes) if args.dir else None
        cli_resolved_ips = [ip.strip() for raw in args.resolved_ip for ip in raw.split(',') if ip.strip()]
        cli_resolver = (lambda _host: cli_resolved_ips) if cli_resolved_ips else None
        url_report = validate_outbound_url(args.check_url, allow_http=args.allow_http, extra_denylist=args.ip_denylist, resolver=cli_resolver) if args.check_url else None
    except (OSError, ValueError) as exc:
        print(f'Secrets & IP guard failed ({type(exc).__name__}): {redact_secret_values(str(exc))}', file=sys.stderr)
        return 2
    clean = (dir_report['clean'] if dir_report is not None else True) and (bool(url_report['allowed']) if url_report is not None else True)
    payload: dict[str, object] = {'clean': clean}
    if dir_report is not None:
        payload['directoryScan'] = dir_report
    if url_report is not None:
        payload['urlCheck'] = url_report
    findings_count = (len(dir_report['findings']) if dir_report is not None else 0) + (1 if url_report is not None and not url_report['allowed'] else 0)
    files_scanned = int(dir_report['filesScanned']) if dir_report is not None else 0
    exit_code = 0 if clean else 1
    if not _persist_scan_records(args, clean=clean, files_scanned=files_scanned, findings_count=findings_count, exit_code=exit_code):
        return 2
    _print_report(args, payload, dir_report, url_report, clean=clean, files_scanned=files_scanned)
    return exit_code


def _persist_scan_records(args: argparse.Namespace, *, clean: bool, files_scanned: int, findings_count: int, exit_code: int) -> bool:
    """Write the optional scorecard ledger and audit-log entries; False (after a stderr line) on a write failure."""
    if args.scorecard_ledger is not None:
        try:
            import scorecard_monitor
            dept = args.department or (pathlib.Path(args.dir).resolve().name if args.dir else 'security-guard')
            ev = scorecard_monitor.ScanEvent(department=dept, timestamp_utc=scorecard_monitor.format_utc(scorecard_monitor.utc_now()), commits=0, blobs=files_scanned, findings=findings_count, exit_code=exit_code, repo=str(args.dir or args.check_url))
            scorecard_monitor.record_scan_event(args.scorecard_ledger, ev, strict_permissions=True)
        except (OSError, ValueError) as exc:
            print(f'Secrets & IP guard scorecard persistence failed ({type(exc).__name__}).', file=sys.stderr)
            return False
    if args.audit_log is not None:
        try:
            import audit_trail
            audit_trail.record_audit_event(args.audit_log, action='security.secrets_ip_scan', outcome='ALLOWED' if clean else 'BLOCKED', actor=args.actor, resource=str(args.dir or args.check_url), reason=f'Secrets & IP guard scanned {files_scanned} file(s), {findings_count} finding(s)', details={'filesScanned': files_scanned, 'findings': findings_count, 'clean': clean}, strict_permissions=True)
        except (OSError, ValueError) as exc:
            print(f'Secrets & IP guard audit persistence failed ({type(exc).__name__}).', file=sys.stderr)
            return False
    return True


def _print_report(args: argparse.Namespace, payload: dict[str, object], dir_report, url_report, *, clean: bool, files_scanned: int) -> None:
    if args.json:
        print(json.dumps(payload, indent=2, ensure_ascii=True))
    elif clean:
        print(f'Secrets & IP guard clean ({files_scanned} file(s) scanned, 0 findings).')
    else:
        if dir_report is not None and not dir_report['clean']:
            print(f'Secrets & content denylist scan failed ({len(dir_report["findings"])} finding(s)).', file=sys.stderr)
        if url_report is not None and not url_report['allowed']:
            print(f'Outbound URL/IP denylist check failed: {url_report["reason"]}', file=sys.stderr)


if __name__ == '__main__':
    sys.exit(main())
