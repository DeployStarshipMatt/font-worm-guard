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
BLOCKED_HOSTNAMES = frozenset({
    'localhost',
    'localhost.localdomain',
    'metadata.google.internal',
    'instance-data',
    'ip6-localhost',
    'ip6-loopback',
})
BLOCKED_HOST_SUFFIXES = ('.local', '.internal', '.localhost')
SECRET_QUERY_KEYS = frozenset({
    'token', 'access_token', 'auth', 'authorization',
    'api_key', 'apikey', 'key', 'secret',
    'password', 'passwd', 'pwd', 'signature', 'sig',
})

_SCHEME_RE = re.compile(r'\A([a-zA-Z][a-zA-Z0-9+.-]*)://([^/?#]*)([^#]*)(?:#(.*))?\Z')
_HOST_RE = re.compile(r'\A[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?\Z')
_PORT_RE = re.compile(r'\A[0-9]{1,5}\Z', re.ASCII)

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


class DenylistConfigError(ValueError):
    """Raised fail-closed when IP or content denylist configuration is malformed."""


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


def parse_ip_denylist(raw: str | Iterable[str] | None) -> tuple[list[ipaddress.IPv4Network | ipaddress.IPv6Network], list[str], list[str]]:
    """Parse IP/CIDR/hostname/wildcard-suffix denylist rules fail-closed."""
    nets: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
    exact_hosts: list[str] = []
    wildcard_suffixes: list[str] = []
    if raw is None:
        return nets, exact_hosts, wildcard_suffixes
    if isinstance(raw, str):
        tokens = [part.strip() for part in re.split(r'[\r\n,;]+', raw) if part.strip()]
    else:
        tokens = [str(part).strip() for part in raw if str(part).strip()]
    for tok in tokens:
        lower = tok.lower().rstrip('.')
        if not lower or '\x00' in lower:
            raise DenylistConfigError(f'Empty/invalid IP denylist token: {tok!r}')
        if '/' in lower:
            try:
                nets.append(ipaddress.ip_network(lower, strict=False))
                continue
            except ValueError as exc:
                raise DenylistConfigError(f'Invalid CIDR in IP denylist: {tok!r}') from exc
        if lower.startswith('*.'):
            suffix = lower[1:]
            if len(suffix) < 3 or not _HOST_RE.fullmatch(suffix.lstrip('.')):
                raise DenylistConfigError(f'Invalid wildcard domain in IP denylist: {tok!r}')
            wildcard_suffixes.append(suffix)
            continue
        try:
            addr = ipaddress.ip_address(lower.strip('[]'))
            nets.append(ipaddress.ip_network(addr))
            continue
        except ValueError:
            pass
        if not _HOST_RE.fullmatch(lower):
            raise DenylistConfigError(f'Invalid host/IP rule in denylist: {tok!r}')
        exact_hosts.append(lower)
    return nets, exact_hosts, wildcard_suffixes


def _normalize_ip_variants(addr: ipaddress.IPv4Address | ipaddress.IPv6Address) -> list[ipaddress.IPv4Address | ipaddress.IPv6Address]:
    variants: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = [addr]
    if isinstance(addr, ipaddress.IPv6Address):
        if addr.ipv4_mapped is not None:
            variants.append(addr.ipv4_mapped)
        if addr.sixtofour is not None:
            variants.append(addr.sixtofour)
        if addr.teredo is not None:
            variants.extend(addr.teredo)
    return variants


def check_ip_address(raw_ip: str, *, extra_nets: Sequence[ipaddress.IPv4Network | ipaddress.IPv6Network] = ()) -> tuple[bool, str, str]:
    """Return (allowed, code, reason) for a single IP literal."""
    cleaned = raw_ip.strip().strip('[]')
    if '%' in cleaned:
        cleaned = cleaned.split('%', 1)[0]
    try:
        parsed = ipaddress.ip_address(cleaned)
    except ValueError:
        return False, 'INVALID_IP', f'Unparseable IP literal rejected: {cleaned!r}'
    for addr in _normalize_ip_variants(parsed):
        if addr.is_loopback:
            return False, 'BLOCKED_LOOPBACK_IP', f'Loopback IP blocked: {parsed}'
        if addr.is_private:
            return False, 'BLOCKED_PRIVATE_IP', f'Private/ULA IP blocked: {parsed}'
        if addr.is_link_local:
            return False, 'BLOCKED_LINK_LOCAL_IP', f'Link-local/metadata IP blocked: {parsed}'
        if addr.is_multicast:
            return False, 'BLOCKED_MULTICAST_IP', f'Multicast IP blocked: {parsed}'
        if addr.is_unspecified:
            return False, 'BLOCKED_UNSPECIFIED_IP', f'Unspecified IP blocked: {parsed}'
        if addr.is_reserved:
            return False, 'BLOCKED_RESERVED_IP', f'Reserved IP blocked: {parsed}'
        if isinstance(addr, ipaddress.IPv4Address) and addr in ipaddress.IPv4Network('100.64.0.0/10'):
            return False, 'BLOCKED_CGNAT_IP', f'CGNAT IP blocked: {parsed}'
        for net in extra_nets:
            if addr.version == net.version and addr in net:
                return False, 'DENYLIST_CIDR_MATCH', f'IP {parsed} matched denylist rule {net}'
    return True, 'OK', 'Public routable IP allowed'


def _parse_ipv4_numeric_shorthand(host: str) -> ipaddress.IPv4Address | None:
    """Detect decimal, hex, or octal IPv4 shorthand forms such as 2130706433 or 0x7f.0.0.1."""
    parts = host.split('.')
    if not (1 <= len(parts) <= 4):
        return None
    nums: list[int] = []
    for part in parts:
        if not part:
            return None
        try:
            if part.startswith(('0x', '0X')):
                nums.append(int(part, 16))
            elif len(part) > 1 and part.startswith('0') and all('0' <= c <= '7' for c in part):
                nums.append(int(part, 8))
            elif part.isdigit():
                nums.append(int(part, 10))
            else:
                return None
        except ValueError:
            return None
    if len(nums) == 1 and 0 <= nums[0] <= 0xFFFFFFFF:
        return ipaddress.IPv4Address(nums[0])
    if len(nums) == 4 and all(0 <= n <= 255 for n in nums):
        return ipaddress.IPv4Address(sum(n << (8 * (3 - i)) for i, n in enumerate(nums)))
    return None


_PERCENT_HEX_RE = re.compile(r'%([0-9a-fA-F]{2})')


def _unquote_plus_offline(raw: str) -> str:
    """Percent-decode a query token offline without importing urllib."""
    text = raw.replace('+', ' ')
    out = bytearray()
    pos = 0
    for match in _PERCENT_HEX_RE.finditer(text):
        if match.start() > pos:
            out.extend(text[pos:match.start()].encode('utf-8', errors='replace'))
        out.append(int(match.group(1), 16))
        pos = match.end()
    if pos < len(text):
        out.extend(text[pos:].encode('utf-8', errors='replace'))
    return out.decode('utf-8', errors='replace')


def _normalize_query_key(raw_key: str, *, max_rounds: int = 16) -> str | None:
    """Percent-decode a query key to a fixed point; return None fail-closed if ambiguous."""
    key = raw_key
    for _ in range(max_rounds):
        decoded = _unquote_plus_offline(key)
        if decoded == key:
            return key.strip().lower()
        key = decoded
    if _unquote_plus_offline(key) == key:
        return key.strip().lower()
    return None


def validate_outbound_url(
    raw_url: object,
    *,
    allow_http: bool = False,
    extra_denylist: str | Iterable[str] | None = None,
    resolver: Callable[[str], Sequence[str]] | None = None,
) -> dict[str, object]:
    """Validate an outbound URL against HTTPS, credential, SSRF, IP/CIDR, and DNS-rebinding rules."""
    if not isinstance(raw_url, str) or not raw_url.strip() or any(ord(c) < 32 or ord(c) == 127 for c in raw_url):
        return {'allowed': False, 'code': 'INVALID_URL', 'reason': 'URL must be a clean non-empty string'}
    extra_nets, exact_hosts, wildcard_suffixes = parse_ip_denylist(extra_denylist)
    m = _SCHEME_RE.fullmatch(raw_url.strip())
    if not m:
        return {'allowed': False, 'code': 'INVALID_URL', 'reason': 'Malformed URL structure'}
    scheme, authority, path_and_query, _fragment = m.groups()
    scheme_lower = scheme.lower()
    if scheme_lower not in (('https', 'http') if allow_http else ('https',)):
        return {'allowed': False, 'code': 'DISALLOWED_SCHEME', 'reason': f'Disallowed URL scheme: {scheme_lower}'}
    if not authority:
        return {'allowed': False, 'code': 'MISSING_HOST', 'reason': 'URL host cannot be empty'}
    if '@' in authority:
        return {'allowed': False, 'code': 'EMBEDDED_CREDENTIALS', 'reason': 'URL must not contain embedded userinfo credentials'}
    host_raw, refusal = _split_authority_host(authority)
    if refusal is not None:
        return refusal
    host = host_raw.strip().lower().rstrip('.')
    if not host:
        return {'allowed': False, 'code': 'MISSING_HOST', 'reason': 'URL host cannot be empty'}
    refusal = _check_query_keys(path_and_query) or _check_host_denylist(host, exact_hosts, wildcard_suffixes)
    if refusal is not None:
        return refusal
    try:
        ipaddress.ip_address(host.split('%', 1)[0])
        allowed_ip, code, reason = check_ip_address(host, extra_nets=extra_nets)
        return {'allowed': allowed_ip, 'code': code, 'reason': reason, 'host': host}
    except ValueError:
        pass
    numeric_v4 = _parse_ipv4_numeric_shorthand(host)
    if numeric_v4 is not None:
        allowed_ip, code, reason = check_ip_address(str(numeric_v4), extra_nets=extra_nets)
        return {'allowed': allowed_ip, 'code': code, 'reason': reason, 'host': str(numeric_v4)}
    if not _HOST_RE.fullmatch(host):
        return {'allowed': False, 'code': 'INVALID_HOST', 'reason': f'Invalid hostname syntax: {host!r}'}
    if '.' not in host:
        return {'allowed': False, 'code': 'SINGLE_LABEL_HOST', 'reason': f'Unqualified internal host blocked: {host}'}
    return _check_resolved_host(host, resolver, extra_nets)


def _split_authority_host(authority: str) -> tuple[str, dict[str, object] | None]:
    """(raw host, refusal or None) from a URL authority, validating IPv6 brackets and the port."""
    if authority.startswith('['):
        if ']' not in authority:
            return '', {'allowed': False, 'code': 'INVALID_HOST', 'reason': 'Unclosed IPv6 host bracket'}
        bracket_end = authority.index(']')
        rest = authority[bracket_end + 1:]
        if rest and (not rest.startswith(':') or not _valid_port(rest[1:])):
            return '', {'allowed': False, 'code': 'INVALID_PORT', 'reason': 'Invalid TCP port'}
        return authority[1:bracket_end], None
    if authority.count(':') > 1:
        return '', {'allowed': False, 'code': 'INVALID_HOST', 'reason': 'Bare IPv6 literal must be bracketed'}
    if ':' in authority:
        host_raw, port_raw = authority.split(':', 1)
        if not _valid_port(port_raw):
            return '', {'allowed': False, 'code': 'INVALID_PORT', 'reason': 'Invalid TCP port'}
        return host_raw, None
    return authority, None


def _valid_port(port_raw: str) -> bool:
    return bool(_PORT_RE.fullmatch(port_raw)) and 1 <= int(port_raw) <= 65535


def _check_query_keys(path_and_query: str) -> dict[str, object] | None:
    """Refuse a query string carrying a secret-named or over-encoded parameter key."""
    if '?' not in path_and_query:
        return None
    for pair in path_and_query.split('?', 1)[1].split('&'):
        if not pair:
            continue
        norm_key = _normalize_query_key(pair.split('=', 1)[0])
        if norm_key is None:
            return {'allowed': False, 'code': 'AMBIGUOUS_QUERY_PARAM', 'reason': 'Over-encoded query parameter key rejected fail-closed'}
        if norm_key in SECRET_QUERY_KEYS:
            return {'allowed': False, 'code': 'SECRET_QUERY_PARAM', 'reason': 'Sensitive query parameter rejected'}
    return None


def _check_host_denylist(host: str, exact_hosts: Iterable[str], wildcard_suffixes: Iterable[str]) -> dict[str, object] | None:
    """Refuse built-in internal hostnames and the caller's exact/wildcard host rules."""
    if host in BLOCKED_HOSTNAMES or any(host.endswith(suf) for suf in BLOCKED_HOST_SUFFIXES):
        return {'allowed': False, 'code': 'BLOCKED_INTERNAL_HOST', 'reason': f'Internal hostname blocked: {host}'}
    if host in exact_hosts:
        return {'allowed': False, 'code': 'DENYLIST_HOST_MATCH', 'reason': f'Hostname matched denylist rule: {host}'}
    for suf in wildcard_suffixes:
        if host == suf.lstrip('.') or host.endswith(suf):
            return {'allowed': False, 'code': 'DENYLIST_WILDCARD_MATCH', 'reason': f'Hostname matched denylist suffix *{suf}'}
    return None


def _check_resolved_host(host: str, resolver: Callable[[str], Sequence[str]] | None, extra_nets) -> dict[str, object]:
    """Fail closed without a resolver; otherwise every resolved address must pass the IP checks (anti-rebinding)."""
    if resolver is None:
        return {
            'allowed': False,
            'code': 'DNS_RESOLVER_REQUIRED',
            'reason': f'Offline SSRF guard refuses unverified hostname {host} without a DNS resolver or --resolved-ip',
            'host': host,
        }
    try:
        resolved_ips = list(resolver(host))
    except Exception as exc:
        return {'allowed': False, 'code': 'DNS_RESOLUTION_FAILED', 'reason': f'DNS lookup failed for {host}: {type(exc).__name__}'}
    if not resolved_ips:
        return {'allowed': False, 'code': 'DNS_EMPTY', 'reason': f'DNS returned zero addresses for {host}'}
    for ip_item in resolved_ips:
        allowed_ip, code, reason = check_ip_address(str(ip_item), extra_nets=extra_nets)
        if not allowed_ip:
            return {'allowed': False, 'code': code, 'reason': f'DNS rebinding/denylist check failed for {host}: {reason}', 'host': host}
    return {'allowed': True, 'code': 'OK', 'reason': 'Outbound URL passed SSRF & denylist checks', 'host': host}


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
