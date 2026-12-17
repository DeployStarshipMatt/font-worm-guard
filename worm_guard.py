#!/usr/bin/env python3
"""Static, stdlib-only Git upload guard. Never imports or runs scanned files."""
import argparse
from dataclasses import dataclass
import os
import pathlib
import re
import stat
import struct
import subprocess
import sys

FONT_EXTENSIONS = {'.woff', '.woff2', '.ttf', '.otf', '.eot'}
CONFIG = re.compile(r'(?:tailwind|postcss|vite|next|webpack|babel|eslint).*config\.[cm]?[jt]s$', re.I)
TEXT_EXTENSIONS = {'.js', '.mjs', '.cjs', '.ts', '.tsx', '.jsx', '.py', '.sh', '.ps1', '.json', '.yml', '.yaml'}

DEFAULT_MAX_COMMITS = 5000
DEFAULT_MAX_BLOBS = 50000
DEFAULT_MAX_BLOB_BYTES = 25 * 1024 * 1024
DEFAULT_MAX_TOTAL_BYTES = 256 * 1024 * 1024
DEFAULT_MAX_REF_LINES = 1000


class QuotaExceededError(ValueError):
    """Raised fail-closed when a repository scan exceeds configured resource limits."""


class AccessDeniedError(ValueError):
    """Raised fail-closed when a ref push or hook permission violates access policy."""


def _normalize_ref_prefixes(values, label):
    prefixes = []
    for item in values or ():
        if not isinstance(item, str) or not item.strip() or any(ch.isspace() for ch in item):
            raise ValueError(f'{label} entries must be non-empty ref prefixes without whitespace')
        if not item.startswith('refs/'):
            raise ValueError(f'{label} must start with refs/: {item!r}')
        prefixes.append(item)
    return tuple(prefixes)


_OS_ROOT_SYMLINKS = {pathlib.Path('/var'), pathlib.Path('/tmp'), pathlib.Path('/etc')}
# POSIX mode bits only mean something on POSIX. On Windows os.stat reports 0o777 for any writable
# file or directory (access is governed by ACLs), so a mode-bit check would refuse every path there.
_POSIX_MODE_BITS = os.name == 'posix'

# Windows access is governed by the file's DACL. These well-known principals cover every local or
# signed-in account, so an allow entry that gives any of them write access makes the path world-writable.
_WINDOWS_BROAD_SIDS = frozenset({
    'S-1-1-0',       # Everyone
    'S-1-5-7',       # Anonymous logon
    'S-1-5-11',      # Authenticated Users
    'S-1-5-32-545',  # Users
    'S-1-5-32-546',  # Guests
})
_WINDOWS_WRITE_MASK = (
    0x00000002    # write data / add file
    | 0x00000004  # append data / add subdirectory
    | 0x00000010  # write extended attributes
    | 0x00000040  # delete child
    | 0x00000100  # write attributes
    | 0x00010000  # delete
    | 0x00040000  # change permissions
    | 0x00080000  # take ownership
    | 0x10000000  # generic all
    | 0x40000000  # generic write
)
_WINDOWS_ALLOW_ACE_TYPES = {0, 9}         # access-allowed, access-allowed callback
_WINDOWS_DENY_ACE_TYPES = {1, 10}         # access-denied, access-denied callback
_WINDOWS_OBJECT_ACE_TYPES = {5, 6, 11, 12}  # object ACEs carry optional GUIDs before the SID
_WINDOWS_INHERIT_ONLY = 0x08
_WINDOWS_FULL_CONTROL = 0x001F01FF


def _windows_acl_has_world_write(aces):
    """Return whether a DACL lets a broad principal write to the object itself.

    ``aces`` is a sequence of ``(ace_type, ace_flags, access_mask, sid_string)``. Inherit-only
    entries apply to children, not to the object, and are ignored. Deny entries are ignored, so a
    broad allow entry is refused even if a deny entry would mask it. Object ACEs are not expected on
    files and raise ``ValueError`` so the caller fails closed.
    """
    for ace_type, ace_flags, mask, sid in aces:
        if ace_type in _WINDOWS_OBJECT_ACE_TYPES:
            raise ValueError(f'unsupported object ACE type {ace_type}')
        if ace_type not in _WINDOWS_ALLOW_ACE_TYPES:
            continue
        if ace_flags & _WINDOWS_INHERIT_ONLY:
            continue
        if sid in _WINDOWS_BROAD_SIDS and mask & _WINDOWS_WRITE_MASK:
            return True
    return False


def _windows_acl_aces(path):
    """Read the DACL of ``path`` as ``(ace_type, ace_flags, access_mask, sid_string)`` tuples (Windows only)."""
    if os.name != 'nt':
        raise OSError('Windows ACL inspection is only available on Windows')
    import ctypes
    from ctypes import wintypes

    advapi = ctypes.WinDLL('advapi32', use_last_error=True)
    kernel = ctypes.WinDLL('kernel32', use_last_error=True)
    get_security_info = advapi.GetNamedSecurityInfoW
    get_security_info.argtypes = [
        wintypes.LPCWSTR, ctypes.c_int, wintypes.DWORD,
        ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_void_p),
    ]
    get_security_info.restype = wintypes.DWORD
    get_ace = advapi.GetAce
    get_ace.argtypes = [ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(ctypes.c_void_p)]
    get_ace.restype = wintypes.BOOL
    sid_to_text = advapi.ConvertSidToStringSidW
    sid_to_text.argtypes = [ctypes.c_void_p, ctypes.POINTER(wintypes.LPWSTR)]
    sid_to_text.restype = wintypes.BOOL
    local_free = kernel.LocalFree
    local_free.argtypes = [ctypes.c_void_p]
    local_free.restype = ctypes.c_void_p

    se_file_object, dacl_security_information = 1, 0x00000004
    dacl = ctypes.c_void_p()
    descriptor = ctypes.c_void_p()
    status = get_security_info(str(path), se_file_object, dacl_security_information,
                               None, None, ctypes.byref(dacl), None, ctypes.byref(descriptor))
    if status != 0:
        raise ctypes.WinError(status)
    try:
        if not dacl.value:
            # A NULL DACL grants full control to everyone.
            return [(0, 0, _WINDOWS_FULL_CONTROL, 'S-1-1-0')]
        # ACL header: revision (1), padding (1), size (2), ACE count (2), padding (2).
        ace_count = ctypes.cast(dacl, ctypes.POINTER(ctypes.c_uint16))[2]
        aces = []
        for index in range(ace_count):
            ace = ctypes.c_void_p()
            if not get_ace(dacl, index, ctypes.byref(ace)):
                raise ctypes.WinError(ctypes.get_last_error())
            header = ctypes.cast(ace, ctypes.POINTER(ctypes.c_ubyte))
            ace_type, ace_flags = header[0], header[1]
            mask = ctypes.cast(ctypes.c_void_p(ace.value + 4), ctypes.POINTER(ctypes.c_uint32))[0]
            sid = None
            if ace_type in _WINDOWS_ALLOW_ACE_TYPES or ace_type in _WINDOWS_DENY_ACE_TYPES:
                text = wintypes.LPWSTR()
                if not sid_to_text(ctypes.c_void_p(ace.value + 8), ctypes.byref(text)):
                    raise ctypes.WinError(ctypes.get_last_error())
                try:
                    sid = text.value
                finally:
                    local_free(ctypes.cast(text, ctypes.c_void_p))
            aces.append((ace_type, ace_flags, mask, sid))
        return aces
    finally:
        local_free(descriptor)


def _windows_world_writable(path):
    """Return whether the Windows DACL of ``path`` grants write to a broad principal; raise if unreadable."""
    return _windows_acl_has_world_write(_windows_acl_aces(path))


def verify_safe_permissions(path, label):
    """Reject symlinks (including parent components) or world-writable paths before trusting hook/repo state."""
    p = pathlib.Path(path)
    if p.is_symlink():
        raise AccessDeniedError(f'Refusing symlinked {label}: {p}')
    cur = p.parent
    while cur != cur.parent:
        if cur.is_symlink() and cur not in _OS_ROOT_SYMLINKS:
            raise AccessDeniedError(f'Refusing {label} under symlinked parent directory: {cur}')
        cur = cur.parent
    if not p.exists():
        return
    if not _POSIX_MODE_BITS:
        try:
            world_writable = _windows_world_writable(p)
        except (OSError, ValueError) as exc:
            raise AccessDeniedError(f'Cannot verify permissions for {label}: {p} ({exc})') from exc
        if world_writable:
            raise AccessDeniedError(f'Refusing world-writable {label}: {p} (Windows ACL grants write to a broad group)')
        return
    mode = stat.S_IMODE(p.stat().st_mode)
    if mode & stat.S_IWOTH:
        raise AccessDeniedError(f'Refusing world-writable {label}: {p} (mode {oct(mode)})')


@dataclass(frozen=True)
class AccessPolicy:
    """Offline ref-prefix access control policy enforced before outgoing push scanning."""

    allowed_ref_prefixes: tuple[str, ...] = ()
    denied_ref_prefixes: tuple[str, ...] = ()

    def __post_init__(self):
        object.__setattr__(
            self,
            'allowed_ref_prefixes',
            _normalize_ref_prefixes(self.allowed_ref_prefixes, 'allowed_ref_prefixes'),
        )
        object.__setattr__(
            self,
            'denied_ref_prefixes',
            _normalize_ref_prefixes(self.denied_ref_prefixes, 'denied_ref_prefixes'),
        )

    def authorize_ref(self, ref_name):
        for prefix in self.denied_ref_prefixes:
            if ref_name == prefix or ref_name.startswith(prefix):
                raise AccessDeniedError(f'Target ref denied by access policy: {ref_name}')
        if self.allowed_ref_prefixes:
            if not any(ref_name == prefix or ref_name.startswith(prefix) for prefix in self.allowed_ref_prefixes):
                raise AccessDeniedError(f'Target ref outside allowed access prefixes: {ref_name}')


def _require_positive_int(value, label):
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise ValueError(f'{label} must be a positive integer')
    return value


@dataclass(frozen=True)
class ScanQuota:
    """Resource-abuse limits enforced before reading untrusted Git objects."""

    max_commits: int = DEFAULT_MAX_COMMITS
    max_blobs: int = DEFAULT_MAX_BLOBS
    max_blob_bytes: int = DEFAULT_MAX_BLOB_BYTES
    max_total_bytes: int = DEFAULT_MAX_TOTAL_BYTES
    max_ref_lines: int = DEFAULT_MAX_REF_LINES

    def __post_init__(self):
        _require_positive_int(self.max_commits, 'max_commits')
        _require_positive_int(self.max_blobs, 'max_blobs')
        _require_positive_int(self.max_blob_bytes, 'max_blob_bytes')
        _require_positive_int(self.max_total_bytes, 'max_total_bytes')
        _require_positive_int(self.max_ref_lines, 'max_ref_lines')


def parse_positive_int(raw):
    """Argparse type parser requiring a positive ASCII integer >= 1."""
    if not isinstance(raw, str) or not re.fullmatch(r'[0-9]+', raw, re.ASCII):
        raise argparse.ArgumentTypeError(f'expected positive integer, got {raw!r}')
    value = int(raw)
    if value <= 0:
        raise argparse.ArgumentTypeError(f'expected positive integer >= 1, got {raw!r}')
    return value


def font_error(data, ext):
    """Check container signature, declared size and directory bounds, not font rendering."""
    if ext in {'.woff', '.woff2'}:
        magic, minimum, entry_size = (b'wOFF', 44, 20) if ext == '.woff' else (b'wOF2', 48, 0)
        if len(data) < minimum or data[:4] != magic:
            return 'font extension does not match a binary font container'
        if struct.unpack_from('>I', data, 8)[0] != len(data):
            return 'font declared length differs from file length (possible appended code)'
        count, reserved = struct.unpack_from('>HH', data, 12)
        if not count or reserved or minimum + count * entry_size > len(data):
            return 'invalid font table directory'
    elif ext in {'.ttf', '.otf'}:
        if len(data) < 12 or data[:4] not in {b'\x00\x01\x00\x00', b'OTTO', b'true'}:
            return 'invalid OpenType/TrueType container'
        count = struct.unpack_from('>H', data, 4)[0]
        if not count or 12 + count * 16 > len(data):
            return 'invalid OpenType table directory'
        for index in range(count):
            offset, length = struct.unpack_from('>II', data, 12 + index * 16 + 8)
            if offset + length > len(data):
                return 'OpenType table extends beyond file'
    elif ext == '.eot':
        if len(data) < 82 or data[34:36] != b'LP' or struct.unpack_from('<I', data)[0] != len(data):
            return 'invalid Embedded OpenType container'
    return None

def inspect(path, data, oid='', *, include_secrets=False, content_denylist=()):
    p = pathlib.PurePosixPath(path)
    rules = []
    if re.search(rb"global\s*\[\s*['\"]!['\"]\s*\]\s*=", data):
        rules.append('worm global marker assignment')
    if p.suffix.lower() in FONT_EXTENSIONS:
        error = font_error(data, p.suffix.lower())
        if error: rules.append(error)
    editor = any(part in {'.vscode', '.cursor'} for part in p.parts)
    config = bool(CONFIG.search(p.name))
    launch = editor or config or p.name == 'package.json' or p.suffix.lower() in {'.sh', '.ps1'}
    if editor:
        if re.search(rb'\bfolderOpen\b', data): rules.append('automatic folder-open task requires security review')
        if re.search(rb'"task\.allowAutomaticTasks"\s*:\s*(?:true|"on")', data):
            rules.append('automatic editor tasks enabled')
    if launch and re.search(rb'\b(?:node|require|readFile(?:Sync)?)\b', data) and re.search(rb'\.(?:woff2?|ttf|otf|eot)\b', data, re.I):
        rules.append('executable configuration references a font as code')
    if config:
        if max(map(len, data.splitlines()), default=0) > 1000:
            rules.append('oversized build-config line requires security review')
        if re.search(rb'(?:eval\s*\(|new\s+Function\s*\(|[ \t]{200,}\S)', data):
            rules.append('dynamic execution or concealed append in build config')
    if p.suffix.lower() in TEXT_EXTENSIONS:
        if re.search(rb'[\xf3][\xa0][\x84-\x87][\x80-\xbf](?:[\xf3][\xa0][\x84-\x87][\x80-\xbf]){15}', data):
            rules.append('hidden Unicode payload sequence')
    if include_secrets:
        import secrets_ip_guard
        rules.extend(secrets_ip_guard.scan_blob(path, data, content_denylist=content_denylist))
    return sorted(set(rules))

def git(repo, *args):
    return subprocess.check_output(['git', '-C', str(repo), *args], stderr=subprocess.PIPE)

def commit(repo, ref):
    return git(repo, 'rev-parse', '--verify', '--end-of-options', ref + '^{commit}').decode().strip()

def scan_commits(repo, commits, quota=None, *, include_secrets=False, content_denylist=()):
    limits = quota if quota is not None else ScanQuota()
    unique_commits = set(commits)
    if len(unique_commits) > limits.max_commits:
        raise QuotaExceededError(f'Commit scan quota exceeded ({len(unique_commits)} > {limits.max_commits})')
    blobs = {}
    for sha in unique_commits:
        for row in git(repo, 'ls-tree', '-rz', sha).split(b'\0'):
            if not row: continue
            meta, rawpath = row.split(b'\t', 1)
            mode, kind, oid = meta.decode().split()
            path = rawpath.decode('utf-8', 'replace')
            if kind == 'blob':
                if oid not in blobs and len(blobs) >= limits.max_blobs:
                    raise QuotaExceededError(f'Unique blob quota exceeded (> {limits.max_blobs})')
                blobs.setdefault(oid, set()).add(path)
    proc = subprocess.Popen(['git', '-C', str(repo), 'cat-file', '--batch'], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    findings = []
    total_bytes = 0
    try:
        for oid, paths in blobs.items():
            proc.stdin.write((oid + '\n').encode()); proc.stdin.flush()
            header = proc.stdout.readline().split()
            if len(header) != 3 or header[1] != b'blob': raise ValueError('Cannot read Git blob')
            size = int(header[2])
            if size > limits.max_blob_bytes:
                raise QuotaExceededError(f'Blob size quota exceeded ({size} > {limits.max_blob_bytes})')
            total_bytes += size
            if total_bytes > limits.max_total_bytes:
                raise QuotaExceededError(f'Total scanned bytes quota exceeded ({total_bytes} > {limits.max_total_bytes})')
            data = proc.stdout.read(size)
            if len(data) != size or proc.stdout.read(1) != b'\n': raise ValueError('Truncated Git blob')
            for path in sorted(paths):
                for rule in inspect(path, data, oid, include_secrets=include_secrets, content_denylist=content_denylist): findings.append((path, oid, rule))
    finally:
        for stream in (proc.stdin, proc.stdout):
            if stream and not stream.closed:
                stream.close()
        proc.wait()
    if proc.returncode: raise ValueError('Git object reader failed')
    return findings, len(blobs)

def outgoing(repo, lines, quota=None, access_policy=None):
    limits = quota if quota is not None else ScanQuota()
    policy = access_policy if access_policy is not None else AccessPolicy()
    commits = set()
    ref_count = 0
    for line in lines:
        if not line.strip(): continue
        ref_count += 1
        if ref_count > limits.max_ref_lines:
            raise QuotaExceededError(f'Pre-push ref quota exceeded ({ref_count} > {limits.max_ref_lines})')
        parts = line.split()
        if len(parts) != 4: raise ValueError('Malformed pre-push input')
        local_ref, local, remote_ref, remote = parts
        policy.authorize_ref(local_ref)
        policy.authorize_ref(remote_ref)
        if not re.fullmatch('[0-9a-f]{40}|[0-9a-f]{64}', local) or not re.fullmatch('[0-9a-f]{40}|[0-9a-f]{64}', remote):
            raise ValueError('Invalid object ID in pre-push input')
        if set(local) == {'0'}: continue  # branch deletion uploads no objects
        tip = commit(repo, local); commits.add(tip)
        if len(commits) > limits.max_commits:
            raise QuotaExceededError(f'Commit scan quota exceeded ({len(commits)} > {limits.max_commits})')
        args = ['rev-list', tip]
        if set(remote) != {'0'}:
            try: base = commit(repo, remote)
            except subprocess.CalledProcessError: base = None
            if base: args.append('^' + base)
        for sha in git(repo, *args).decode().splitlines():
            commits.add(sha)
            if len(commits) > limits.max_commits:
                raise QuotaExceededError(f'Commit scan quota exceeded ({len(commits)} > {limits.max_commits})')
    return commits

def _record_scorecard_event(ledger_path, department, repo, commits, blobs, findings, exit_code):
    import scorecard_monitor
    if department is not None:
        dept = department
    else:
        dept = pathlib.Path(repo).resolve().name or 'default'
    event = scorecard_monitor.ScanEvent(
        department=dept,
        timestamp_utc=scorecard_monitor.format_utc(scorecard_monitor.utc_now()),
        commits=commits,
        blobs=blobs,
        findings=findings,
        exit_code=exit_code,
        repo=str(repo),
    )
    scorecard_monitor.record_scan_event(
        ledger_path,
        event,
        strict_permissions=True,
    )


def _record_audit_outcome(
    audit_log_path,
    *,
    actor,
    repo,
    mode,
    commits,
    blobs,
    findings,
    rules,
    exit_code,
    error=None,
):
    import audit_trail
    if error is not None:
        if isinstance(error, AccessDeniedError):
            action, outcome = 'scan.access_denied', 'DENIED'
        elif isinstance(error, QuotaExceededError):
            action, outcome = 'scan.quota_exceeded', 'DENIED'
        else:
            action, outcome = 'scan.error', 'ERROR'
        reason = f'{type(error).__name__}: {audit_trail.redact_sensitive_text(str(error))}'
    elif exit_code == 0:
        action, outcome = 'scan.completed', 'ALLOWED'
        reason = f'Scan clean ({commits} commit(s), {blobs} unique blobs, 0 finding(s))'
    else:
        action, outcome = 'scan.blocked', 'BLOCKED'
        reason = f'Scan blocked ({findings} finding(s) across {commits} commit(s))'
    audit_trail.record_audit_event(
        audit_log_path,
        action=action,
        outcome=outcome,
        actor=actor,
        resource=str(repo),
        reason=reason,
        details={
            'mode': mode,
            'commits': commits,
            'blobs': blobs,
            'findings': findings,
            'exitCode': exit_code,
            'rulesTriggered': sorted(set(rules)),
        },
        strict_permissions=True,
    )


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--repo', default='.')
    parser.add_argument('--pre-push', action='store_true')
    parser.add_argument('--all-refs', action='store_true', help='Scan local and fetched remote branch tips')
    parser.add_argument('--ref', default='HEAD')
    parser.add_argument('--base', help='Also scan all commits since this base')
    parser.add_argument('--max-commits', type=parse_positive_int, default=DEFAULT_MAX_COMMITS)
    parser.add_argument('--max-blobs', type=parse_positive_int, default=DEFAULT_MAX_BLOBS)
    parser.add_argument('--max-blob-bytes', type=parse_positive_int, default=DEFAULT_MAX_BLOB_BYTES)
    parser.add_argument('--max-total-bytes', type=parse_positive_int, default=DEFAULT_MAX_TOTAL_BYTES)
    parser.add_argument('--max-ref-lines', type=parse_positive_int, default=DEFAULT_MAX_REF_LINES)
    parser.add_argument('--allow-ref-prefix', action='append', default=[], help='Permitted ref prefix under refs/ (repeatable)')
    parser.add_argument('--deny-ref-prefix', action='append', default=[], help='Denied ref prefix under refs/ (repeatable)')
    parser.add_argument('--strict-permissions', action='store_true', help='Fail closed if hook/repo paths are world-writable (POSIX other-write bit; on Windows, an ACL entry granting write to Everyone, Anonymous, Authenticated Users, Users or Guests) or if their permissions cannot be read')
    parser.add_argument('--scorecard-ledger', help='Optional local JSON ledger path to record scan outcome metrics (offline, zero-telemetry)')
    parser.add_argument('--department', help='Department or repo label used when recording to --scorecard-ledger')
    parser.add_argument('--audit-log', help='Optional local append-only SHA-256 JSONL audit trail path (or FONT_WORM_GUARD_AUDIT_LOG; offline, zero-telemetry)')
    parser.add_argument('--actor', default='cli', help='Actor label recorded in --audit-log (default: cli)')
    parser.add_argument('--secrets-scan', action='store_true', help='Also scan committed blobs for secrets, .env leaks, and content denylist rules')
    parser.add_argument('--content-denylist', default=os.environ.get('FONT_WORM_GUARD_CONTENT_DENYLIST', ''), help='Comma-separated custom terms flagged when --secrets-scan is enabled')
    args = parser.parse_args(argv)
    if args.all_refs and (args.pre_push or args.base):
        parser.error('--all-refs cannot be combined with --pre-push or --base')
    audit_log_path = args.audit_log if args.audit_log is not None else (os.environ.get('FONT_WORM_GUARD_AUDIT_LOG') or None)
    scan_mode = 'pre-push' if args.pre_push else ('all-refs' if args.all_refs else ('range' if args.base else 'ref'))
    commits_count = 0
    blobs_count = 0
    findings_count = 0
    finding_rules = []
    try:
        access_policy = AccessPolicy(
            allowed_ref_prefixes=tuple(args.allow_ref_prefix),
            denied_ref_prefixes=tuple(args.deny_ref_prefix),
        )
        if args.strict_permissions:
            verify_safe_permissions(args.repo, 'repository directory')
            common_dir = pathlib.Path(git(args.repo, 'rev-parse', '--path-format=absolute', '--git-common-dir').decode().strip())
            verify_safe_permissions(common_dir, 'Git common directory')
            verify_safe_permissions(common_dir / 'font-worm-guard.py', 'scanner copy')
            raw_hooks = subprocess.run(
                ['git', '-C', str(args.repo), 'config', '--get', 'core.hooksPath'],
                text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            )
            if raw_hooks.returncode == 0 and raw_hooks.stdout.strip():
                raw_hp = pathlib.Path(raw_hooks.stdout.strip())
                if not raw_hp.is_absolute():
                    raw_hp = pathlib.Path(args.repo) / raw_hp
                verify_safe_permissions(raw_hp, 'configured core.hooksPath directory')
                verify_safe_permissions(raw_hp / 'pre-push', 'configured pre-push hook')
            hook_dir = pathlib.Path(git(args.repo, 'rev-parse', '--path-format=absolute', '--git-path', 'hooks').decode().strip())
            verify_safe_permissions(hook_dir, 'Git hooks directory')
            verify_safe_permissions(hook_dir / 'pre-push', 'pre-push hook')
        quota = ScanQuota(
            max_commits=args.max_commits,
            max_blobs=args.max_blobs,
            max_blob_bytes=args.max_blob_bytes,
            max_total_bytes=args.max_total_bytes,
            max_ref_lines=args.max_ref_lines,
        )
        if args.pre_push:
            commits = outgoing(args.repo, sys.stdin, quota=quota, access_policy=access_policy)
        elif args.all_refs:
            refs = git(args.repo, 'for-each-ref', '--format=%(refname)', 'refs/heads', 'refs/remotes').decode().splitlines()
            if len(refs) > quota.max_ref_lines:
                raise QuotaExceededError(f'Ref scan quota exceeded ({len(refs)} > {quota.max_ref_lines})')
            commits = set()
            for ref in refs:
                commits.add(commit(args.repo, ref))
                if len(commits) > quota.max_commits:
                    raise QuotaExceededError(f'Commit scan quota exceeded ({len(commits)} > {quota.max_commits})')
            if not commits: raise ValueError('No branch tips to inspect')
        else:
            if (access_policy.allowed_ref_prefixes or access_policy.denied_ref_prefixes) and args.ref.startswith('refs/'):
                access_policy.authorize_ref(args.ref)
            tip = commit(args.repo, args.ref); commits = {tip}
            if args.base:
                base = commit(args.repo, args.base)
                for sha in git(args.repo, 'rev-list', tip, '^' + base).decode().splitlines():
                    commits.add(sha)
                    if len(commits) > quota.max_commits:
                        raise QuotaExceededError(f'Commit scan quota exceeded ({len(commits)} > {quota.max_commits})')
        commits_count = len(commits)
        denylist_terms = ()
        if args.secrets_scan:
            import secrets_ip_guard
            denylist_terms = secrets_ip_guard.parse_content_denylist(args.content_denylist)
        findings, count = scan_commits(
            args.repo, commits, quota=quota,
            include_secrets=args.secrets_scan, content_denylist=denylist_terms,
        )
        blobs_count = count
        findings_count = len(findings)
        finding_rules = [rule for _, _, rule in findings]
        for path, oid, rule in findings:
            print('BLOCK ' + repr(path) + ': ' + rule)
        print(f'Worm guard: {commits_count} commit(s), {blobs_count} unique blobs, {findings_count} finding(s).')
        rc = 1 if findings else 0
    except (OSError, ValueError, ImportError, subprocess.CalledProcessError) as error:
        print('Worm guard could not complete; upload blocked (' + type(error).__name__ + ').', file=sys.stderr)
        if args.scorecard_ledger is not None:
            try:
                _record_scorecard_event(
                    args.scorecard_ledger,
                    args.department,
                    args.repo,
                    commits_count,
                    blobs_count,
                    findings_count,
                    2,
                )
            except (OSError, ValueError, ImportError) as rec_error:
                print(
                    'Worm guard could not record scorecard event (' + type(rec_error).__name__ + ').',
                    file=sys.stderr,
                )
        if audit_log_path is not None:
            try:
                _record_audit_outcome(
                    audit_log_path,
                    actor=args.actor,
                    repo=args.repo,
                    mode=scan_mode,
                    commits=commits_count,
                    blobs=blobs_count,
                    findings=findings_count,
                    rules=finding_rules,
                    exit_code=2,
                    error=error,
                )
            except (OSError, ValueError, ImportError) as aud_error:
                print(
                    'Worm guard could not persist audit trail (' + type(aud_error).__name__ + ').',
                    file=sys.stderr,
                )
        return 2

    if args.scorecard_ledger is not None:
        try:
            _record_scorecard_event(
                args.scorecard_ledger,
                args.department,
                args.repo,
                commits_count,
                blobs_count,
                findings_count,
                rc,
            )
        except (OSError, ValueError, ImportError) as rec_error:
            print('Worm guard could not complete; upload blocked (' + type(rec_error).__name__ + ').', file=sys.stderr)
            if audit_log_path is not None:
                try:
                    _record_audit_outcome(
                        audit_log_path,
                        actor=args.actor,
                        repo=args.repo,
                        mode=scan_mode,
                        commits=commits_count,
                        blobs=blobs_count,
                        findings=findings_count,
                        rules=finding_rules,
                        exit_code=2,
                        error=rec_error,
                    )
                except (OSError, ValueError, ImportError) as aud_error:
                    print(
                        'Worm guard could not persist audit trail (' + type(aud_error).__name__ + ').',
                        file=sys.stderr,
                    )
            return 2
    if audit_log_path is not None:
        try:
            _record_audit_outcome(
                audit_log_path,
                actor=args.actor,
                repo=args.repo,
                mode=scan_mode,
                commits=commits_count,
                blobs=blobs_count,
                findings=findings_count,
                rules=finding_rules,
                exit_code=rc,
            )
        except (OSError, ValueError, ImportError) as aud_error:
            print('Worm guard could not persist audit trail; upload blocked (' + type(aud_error).__name__ + ').', file=sys.stderr)
            return 2
    return rc

if __name__ == '__main__':
    sys.exit(main())
