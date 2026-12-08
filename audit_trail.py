#!/usr/bin/env python3
"""Offline, append-only SHA-256 hash-chained decision and action audit trail (zero telemetry, stdlib-only)."""

from __future__ import annotations

import argparse, contextlib, errno, hashlib, json, math, os, pathlib, re, stat, sys, tempfile
from dataclasses import dataclass
from datetime import datetime, timezone

try:
    import fcntl
except ImportError:  # pragma: no cover - Windows fallback
    fcntl = None  # type: ignore[assignment]

AUDIT_SCHEMA_VERSION = '1.0'
GENESIS_HASH = '0' * 64
DEFAULT_AUDIT_FILENAME = 'font-worm-guard-audit.jsonl'
MAX_EVENT_BYTES, MAX_DETAILS_KEYS, MAX_DETAILS_DEPTH, MAX_DETAILS_LIST_LEN = 64 * 1024, 32, 3, 64
MAX_ACTOR_LEN, MAX_RESOURCE_LEN, MAX_REASON_LEN, MAX_SEQUENCE = 128, 512, 1024, 999_999

VALID_OUTCOMES = frozenset({'ALLOWED', 'BLOCKED', 'DENIED', 'ERROR', 'DECIDED', 'APPROVED', 'REJECTED'})
DECISION_OUTCOMES = frozenset({'DECIDED', 'APPROVED', 'REJECTED'})
FORBIDDEN_JSON_KEYS = frozenset({'__proto__', 'constructor', 'prototype'})
EXPECTED_RECORD_KEYS = frozenset({
    'schemaVersion', 'eventId', 'sequence', 'timestampUtc', 'action', 'outcome',
    'actor', 'resource', 'reason', 'details', 'prevHash', 'entryHash',
})
_OS_ROOT_SYMLINKS = {pathlib.Path('/var'), pathlib.Path('/tmp'), pathlib.Path('/etc')}

UTC_ISO_RE = re.compile(r'\A[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z\Z', re.ASCII)
EVENT_ID_RE = re.compile(r'\Aaud-([0-9]{4})([0-9]{2})([0-9]{2})T([0-9]{2})([0-9]{2})([0-9]{2})Z-([0-9]{6})\Z', re.ASCII)
ACTION_RE = re.compile(r'\A[a-z][a-z0-9._-]{1,63}\Z', re.ASCII)
DECISION_ID_RE = re.compile(r'\A[A-Z][A-Z0-9_-]{1,63}\Z', re.ASCII)
SHA256_RE = re.compile(r'\A[0-9a-f]{64}\Z', re.ASCII)
_SENSITIVE_KEY_RE = re.compile(
    r'(?:token|secret|password|passwd|pwd|api[_-]?key|authorization|auth|cookie|'
    r'credential|private[_-]?key|bearer|session|email|ssn|phone)',
    re.IGNORECASE,
)
_REDACTION_RULES: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r'\b(Bearer|Basic)\s+(?!\[REDACTED)[A-Za-z0-9._~+/=-]{4,}', re.IGNORECASE), r'\1 [REDACTED]'),
    (re.compile(r'\b(?:gh[pousr]_[A-Za-z0-9_]{12,}|github_pat_[A-Za-z0-9_]{16,}|(?:sk|pk)_(?:live|test)_[A-Za-z0-9]{12,}|sk-[A-Za-z0-9_-]{16,}|xox[baprs]-[A-Za-z0-9-]{10,})\b'), '[REDACTED_TOKEN]'),
    (re.compile(r'\bAKIA[0-9A-Z]{16}\b'), '[REDACTED_KEY]'),
    (re.compile(r'\beyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\b'), '[REDACTED_JWT]'),
    (re.compile(r'([a-zA-Z][a-zA-Z0-9+.-]*://)([^/\s:@]+):([^/\s@]+)@'), r'\1[REDACTED]@'),
    (re.compile(r'\b(password|passwd|pwd|secret|token|api[_-]?key|authorization)\s*([:=])\s*(?!Bearer\b|Basic\b|\[REDACTED)([^\s,;\'"}\]]+)', re.IGNORECASE), r'\1\2[REDACTED]'),
    (re.compile(r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b'), '[REDACTED_EMAIL]'),
    (re.compile(r'(?:/(?:Users|home)/|[A-Za-z]:\\Users\\)[^/\s\\\'\";)\]]+'), '<USER_HOME>'),
)


class AuditIntegrityError(ValueError):
    """Raised fail-closed when an immutable audit trail fails schema or hash-chain verification."""

class AuditPermissionError(ValueError):
    """Raised fail-closed when an audit path violates symlink, permission, or containment rules."""

def utc_now() -> datetime:
    return datetime.now(timezone.utc).replace(microsecond=0)

def format_utc(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')

def _parse_positive_int(raw: str) -> int:
    if not isinstance(raw, str) or not re.fullmatch(r'[0-9]+', raw, re.ASCII) or int(raw) <= 0:
        raise argparse.ArgumentTypeError(f'expected positive integer >= 1, got {raw!r}')
    return int(raw)

def parse_utc_timestamp(raw: object, label: str = 'timestampUtc') -> datetime:
    """Parse a strict ASCII RFC3339 UTC timestamp (YYYY-MM-DDTHH:MM:SSZ)."""
    if not isinstance(raw, str) or not UTC_ISO_RE.fullmatch(raw):
        raise ValueError(f'{label} must be a strict UTC timestamp YYYY-MM-DDTHH:MM:SSZ')
    try:
        return datetime.strptime(raw, '%Y-%m-%dT%H:%M:%SZ').replace(tzinfo=timezone.utc)
    except ValueError as exc:
        raise ValueError(f'{label} has invalid calendar/clock component: {raw!r}') from exc

def validate_event_id(raw: object) -> tuple[str, datetime, int]:
    """Validate audit event ID format, real UTC calendar timestamp, and sequence."""
    if not isinstance(raw, str):
        raise ValueError('eventId must be a string')
    match = EVENT_ID_RE.fullmatch(raw)
    if not match:
        raise ValueError(f'Invalid audit eventId: {raw!r}')
    year, month, day, hour, minute, second, seq = (int(part) for part in match.groups())
    if seq <= 0:
        raise ValueError(f'Invalid audit sequence in eventId: {raw!r}')
    try:
        dt = datetime(year, month, day, hour, minute, second, tzinfo=timezone.utc)
    except ValueError as exc:
        raise ValueError(f'Invalid calendar timestamp in eventId: {raw!r}') from exc
    return raw, dt, seq

def _validate_identifier(raw: object, pattern: re.Pattern[str], label: str) -> str:
    if not isinstance(raw, str):
        raise ValueError(f'{label} must be a string')
    cleaned = raw.strip()
    if cleaned != raw or cleaned in FORBIDDEN_JSON_KEYS or not pattern.fullmatch(cleaned):
        raise ValueError(f'Invalid {label}: {raw!r}')
    return cleaned

def validate_action(raw: object) -> str:
    """Validate an ASCII dot/hyphen-separated audit action identifier."""
    return _validate_identifier(raw, ACTION_RE, 'audit action')

def validate_decision_id(raw: object) -> str:
    """Validate an ASCII uppercase decision identifier (e.g. DEC-001 or DR-013)."""
    return _validate_identifier(raw, DECISION_ID_RE, 'decision_id')

def redact_sensitive_text(value: object, *, max_len: int = MAX_REASON_LEN) -> str:
    """Redact credentials, tokens, emails, and user home paths and strip control characters."""
    text = value if isinstance(value, str) else str(value)
    cleaned = ''.join(ch for ch in text.replace('\r', ' ').replace('\n', ' ').replace('\t', ' ') if 32 <= ord(ch) != 127)
    for pattern, replacement in _REDACTION_RULES:
        cleaned = pattern.sub(replacement, cleaned)
    cleaned = cleaned.strip()
    return (cleaned[: max(0, max_len - 3)] + '...') if len(cleaned) > max_len else cleaned

def _reject_unsafe_json_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    obj: dict[str, object] = {}
    for key, val in pairs:
        if key in FORBIDDEN_JSON_KEYS or key in obj:
            raise AuditIntegrityError(f'Forbidden or duplicate JSON key {key!r} rejected fail-closed')
        obj[key] = val
    return obj

def _reject_non_finite_constant(token: str) -> object:
    raise AuditIntegrityError(f'Non-finite JSON constant {token!r} rejected fail-closed')

def _validate_plain_text(value: object, label: str, *, max_len: int, allow_empty: bool = False) -> str:
    if not isinstance(value, str):
        raise ValueError(f'{label} must be a string')
    if '\x00' in value or any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
        raise ValueError(f'{label} must not contain control characters')
    cleaned = value.strip()
    if cleaned in FORBIDDEN_JSON_KEYS or (not allow_empty and not cleaned) or len(cleaned) > max_len:
        raise ValueError(f'{label} must be a clean string within length bounds ({max_len})')
    return cleaned

def _check_details_tree(details: object, *, redact: bool, _depth: int = 0) -> dict[str, object]:
    err_cls = ValueError if redact else AuditIntegrityError
    if details is None and redact:
        return {}
    if not isinstance(details, dict) or _depth > MAX_DETAILS_DEPTH or len(details) > MAX_DETAILS_KEYS:
        raise err_cls('details must be a bounded JSON object')
    out: dict[str, object] = {}
    for key, val in details.items():
        if not isinstance(key, str) or not key.strip() or key.strip() != key or len(key) > 64:
            raise err_cls(f'Invalid details key: {key!r}')
        if key in FORBIDDEN_JSON_KEYS or '\x00' in key or any(ord(c) < 32 or ord(c) == 127 for c in key):
            raise err_cls(f'Unsafe details key rejected: {key!r}')
        out[key] = '[REDACTED]' if (redact and _SENSITIVE_KEY_RE.search(key)) else _check_detail_value(val, redact=redact, _depth=_depth + 1)
    return out if redact else details

def _check_detail_value(val: object, *, redact: bool, _depth: int) -> object:
    err_cls = ValueError if redact else AuditIntegrityError
    if val is None or isinstance(val, (bool, int)):
        return val
    if isinstance(val, float):
        if not math.isfinite(val):
            raise err_cls('details floats must be finite')
        return val
    if isinstance(val, str):
        return redact_sensitive_text(val, max_len=MAX_RESOURCE_LEN) if redact else val
    if isinstance(val, (list, tuple) if redact else list):
        if _depth > MAX_DETAILS_DEPTH or len(val) > MAX_DETAILS_LIST_LEN:
            raise err_cls('details list exceeds nesting depth or length limits')
        items = [_check_detail_value(item, redact=redact, _depth=_depth + 1) for item in val]
        return items if redact else val
    if isinstance(val, dict):
        return _check_details_tree(val, redact=redact, _depth=_depth)
    raise err_cls(f'Unsupported details value type: {type(val).__name__}')

def sanitize_details(details: object) -> dict[str, object]:
    """Validate, bound, and redact a structured audit details dictionary fail-closed."""
    return _check_details_tree(details, redact=True)

def compute_entry_hash(payload_without_hash: dict[str, object]) -> str:
    """Compute canonical SHA-256 hex digest over all immutable audit fields except entryHash."""
    canonical = json.dumps(payload_without_hash, sort_keys=True, separators=(',', ':'), ensure_ascii=True, allow_nan=False).encode('utf-8')
    return hashlib.sha256(canonical).hexdigest()


@dataclass(frozen=True)
class AuditEvent:
    """Immutable, SHA-256 hash-chained decision or action audit record."""

    schema_version: str
    event_id: str
    sequence: int
    timestamp_utc: str
    action: str
    outcome: str
    actor: str
    resource: str
    reason: str
    details: dict[str, object]
    prev_hash: str
    entry_hash: str

    def __post_init__(self) -> None:
        if self.schema_version != AUDIT_SCHEMA_VERSION:
            raise AuditIntegrityError(f'Unsupported audit schemaVersion: {self.schema_version!r}')
        if isinstance(self.sequence, bool) or not isinstance(self.sequence, int) or not (1 <= self.sequence <= MAX_SEQUENCE):
            raise AuditIntegrityError('sequence must be a positive integer within bounds')
        ts_dt = parse_utc_timestamp(self.timestamp_utc, 'timestampUtc')
        _, eid_dt, eid_seq = validate_event_id(self.event_id)
        if eid_dt != ts_dt or eid_seq != self.sequence:
            raise AuditIntegrityError('eventId does not match timestampUtc and sequence')
        validate_action(self.action)
        if not isinstance(self.outcome, str) or self.outcome not in VALID_OUTCOMES:
            raise AuditIntegrityError(f'Invalid audit outcome: {self.outcome!r}')
        _validate_plain_text(self.actor, 'actor', max_len=MAX_ACTOR_LEN)
        _validate_plain_text(self.resource, 'resource', max_len=MAX_RESOURCE_LEN)
        _validate_plain_text(self.reason, 'reason', max_len=MAX_REASON_LEN, allow_empty=True)
        _check_details_tree(self.details, redact=False)
        for digest_label, digest_val in (('prevHash', self.prev_hash), ('entryHash', self.entry_hash)):
            if not isinstance(digest_val, str) or not SHA256_RE.fullmatch(digest_val):
                raise AuditIntegrityError(f'Invalid {digest_label} digest format')
        if self.entry_hash != compute_entry_hash(self.payload_without_hash()):
            raise AuditIntegrityError(f'Hash mismatch for audit event {self.event_id}')

    def payload_without_hash(self) -> dict[str, object]:
        return {
            'schemaVersion': self.schema_version, 'eventId': self.event_id, 'sequence': self.sequence,
            'timestampUtc': self.timestamp_utc, 'action': self.action, 'outcome': self.outcome,
            'actor': self.actor, 'resource': self.resource, 'reason': self.reason,
            'details': self.details, 'prevHash': self.prev_hash,
        }

    def to_dict(self) -> dict[str, object]:
        return {**self.payload_without_hash(), 'entryHash': self.entry_hash}

    @classmethod
    def from_dict(cls, data: object) -> 'AuditEvent':
        if not isinstance(data, dict) or set(data.keys()) != EXPECTED_RECORD_KEYS:
            raise AuditIntegrityError('Audit record must be a JSON object with exact schema keys')
        try:
            return cls(
                data['schemaVersion'], data['eventId'], data['sequence'], data['timestampUtc'],  # type: ignore[arg-type]
                data['action'], data['outcome'], data['actor'], data['resource'], data['reason'],  # type: ignore[arg-type]
                data['details'], data['prevHash'], data['entryHash'],  # type: ignore[arg-type]
            )
        except AuditIntegrityError:
            raise
        except ValueError as exc:
            raise AuditIntegrityError(str(exc)) from exc


def _check_safe_path_permissions(path: pathlib.Path, label: str, *, allow_sticky: bool = False) -> None:
    if path.is_symlink():
        raise AuditPermissionError(f'Refusing symlinked {label}: {path}')
    probe = path if path.is_absolute() else pathlib.Path(os.getcwd()) / path
    cur = probe.parent
    while cur != cur.parent:
        if cur.is_symlink() and cur not in _OS_ROOT_SYMLINKS:
            raise AuditPermissionError(f'Refusing {label} under symlinked parent directory: {cur}')
        cur = cur.parent
    if path.exists() and os.name == 'posix':
        mode = stat.S_IMODE(path.stat().st_mode)
        if (mode & stat.S_IWOTH) and not (allow_sticky and (mode & stat.S_ISVTX)):
            raise AuditPermissionError(f'Refusing world-writable {label}: {path} (mode {oct(mode)})')

def _validate_audit_path(
    log_path: pathlib.Path | str, *, strict_permissions: bool = True,
    allowed_root: pathlib.Path | str | None = None, label: str = 'audit log',
) -> pathlib.Path:
    if not isinstance(strict_permissions, bool):
        raise ValueError('strict_permissions must be a boolean')
    if isinstance(log_path, bool) or not isinstance(log_path, (str, pathlib.Path)):
        raise ValueError(f'{label} path must be a valid path')
    raw = str(log_path)
    if not raw.strip() or '\x00' in raw or any(ord(c) < 32 or ord(c) == 127 for c in raw):
        raise ValueError(f'{label} path must be a clean non-empty path')
    p = pathlib.Path(raw)
    if p.is_symlink():
        raise AuditPermissionError(f'Refusing symlinked {label}: {p}')
    if p.exists() and p.is_dir():
        raise ValueError(f'{label} path is a directory: {p}')
    if strict_permissions:
        _check_safe_path_permissions(p, label)
        if p.parent.exists():
            _check_safe_path_permissions(p.parent, f'{label} directory', allow_sticky=True)
    if allowed_root is not None:
        if isinstance(allowed_root, bool) or not isinstance(allowed_root, (str, pathlib.Path)):
            raise ValueError('allowed_root must be a valid path')
        root_res, target_res = pathlib.Path(allowed_root).resolve(), p.resolve()
        if not target_res.is_relative_to(root_res) or target_res == root_res:
            raise AuditPermissionError(f'Refusing {label} outside allowed root: {p}')
    return p

def default_repo_audit_log(common_dir: pathlib.Path | str, *, strict_permissions: bool = True) -> pathlib.Path:
    """Resolve the default repository-local immutable audit log inside <git-common-dir>."""
    if isinstance(common_dir, bool) or not isinstance(common_dir, (str, pathlib.Path)):
        raise ValueError('common_dir must be a valid path')
    base = pathlib.Path(common_dir)
    return _validate_audit_path(base / DEFAULT_AUDIT_FILENAME, strict_permissions=strict_permissions, allowed_root=base)

def _read_all_fd(fd: int) -> bytes:
    os.lseek(fd, 0, os.SEEK_SET)
    chunks: list[bytes] = []
    while chunk := os.read(fd, 65536):
        chunks.append(chunk)
    return b''.join(chunks)

def _write_all_fd(fd: int, data: bytes) -> None:
    view, written = memoryview(data), 0
    while written < len(data):
        step = os.write(fd, view[written:])
        if step <= 0:
            raise OSError('Short write while persisting audit event')
        written += step

def _verify_stream_bytes(raw_bytes: bytes) -> list[AuditEvent]:
    if not raw_bytes:
        return []
    if not raw_bytes.endswith(b'\n'):
        raise AuditIntegrityError('Audit trail ends with an incomplete or truncated line')
    try:
        text = raw_bytes.decode('utf-8')
    except UnicodeDecodeError as exc:
        raise AuditIntegrityError('Audit trail contains invalid UTF-8 bytes') from exc
    events: list[AuditEvent] = []
    expected_prev = GENESIS_HASH
    for idx, line in enumerate(text.splitlines(), start=1):
        if not line.strip() or len(line.encode('utf-8')) > MAX_EVENT_BYTES:
            raise AuditIntegrityError(f'Audit line {idx} is blank or exceeds maximum record size')
        try:
            parsed = json.loads(line, object_pairs_hook=_reject_unsafe_json_keys, parse_constant=_reject_non_finite_constant)
        except AuditIntegrityError:
            raise
        except (json.JSONDecodeError, ValueError) as exc:
            raise AuditIntegrityError(f'Malformed JSON at audit line {idx}') from exc
        event = AuditEvent.from_dict(parsed)
        if event.sequence != idx:
            raise AuditIntegrityError(f'Audit sequence gap or reorder at line {idx}: expected {idx}, got {event.sequence}')
        if event.prev_hash != expected_prev:
            raise AuditIntegrityError(f'Audit hash chain broken at sequence {idx} ({event.event_id})')
        events.append(event)
        expected_prev = event.entry_hash
    return events

@contextlib.contextmanager
def _locked_audit_fd(path: pathlib.Path, flags: int, *, exclusive: bool, strict_permissions: bool = True):
    open_flags = flags | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_BINARY', 0)
    try:
        fd = os.open(str(path), open_flags, 0o600)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise AuditPermissionError(f'Refusing symlinked audit log: {path}') from exc
        raise
    locked = False
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f'Audit log is not a regular file: {path}')
        if strict_permissions and os.name == 'posix' and (stat.S_IMODE(st.st_mode) & stat.S_IWOTH):
            raise AuditPermissionError(f'Refusing world-writable audit log: {path}')
        if (flags & os.O_CREAT) and st.st_size == 0 and os.name == 'posix':
            os.fchmod(fd, 0o600) if hasattr(os, 'fchmod') else os.chmod(path, 0o600)
        if fcntl is not None:
            fcntl.flock(fd, fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH)
            locked = True
        yield fd
    finally:
        if locked and fcntl is not None:
            fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)


def load_audit_events(
    log_path: pathlib.Path | str, *, strict_permissions: bool = True, allowed_root: pathlib.Path | str | None = None
) -> list[AuditEvent]:
    """Load and cryptographically verify every record in an immutable audit log fail-closed."""
    p = _validate_audit_path(log_path, strict_permissions=strict_permissions, allowed_root=allowed_root)
    if not p.exists():
        raise FileNotFoundError(f'Audit log not found: {p}')
    with _locked_audit_fd(p, os.O_RDONLY, exclusive=False, strict_permissions=strict_permissions) as fd:
        return _verify_stream_bytes(_read_all_fd(fd))

def verify_audit_trail(
    log_path: pathlib.Path | str, *, strict_permissions: bool = True, allowed_root: pathlib.Path | str | None = None,
    expected_head_hash: str | None = None, min_entries: int | None = None,
) -> dict[str, object]:
    """Verify full SHA-256 hash-chain, schema integrity, and optional anti-truncation checkpoints."""
    if expected_head_hash is not None and (not isinstance(expected_head_hash, str) or not SHA256_RE.fullmatch(expected_head_hash)):
        raise ValueError('expected_head_hash must be a 64-character lowercase SHA-256 hex digest')
    if min_entries is not None and (isinstance(min_entries, bool) or not isinstance(min_entries, int) or min_entries < 0):
        raise ValueError('min_entries must be a non-negative integer')
    p = _validate_audit_path(log_path, strict_permissions=strict_permissions, allowed_root=allowed_root)
    events = load_audit_events(p, strict_permissions=strict_permissions, allowed_root=allowed_root)
    head_hash = events[-1].entry_hash if events else GENESIS_HASH
    if min_entries is not None and len(events) < min_entries:
        raise AuditIntegrityError(f'Audit trail entry count {len(events)} is below expected minimum {min_entries}')
    if expected_head_hash is not None and head_hash != expected_head_hash:
        raise AuditIntegrityError(f'Audit trail headHash mismatch: expected {expected_head_hash}, observed {head_hash}')
    return {
        'schemaVersion': AUDIT_SCHEMA_VERSION, 'status': 'VALID', 'logPath': redact_sensitive_text(str(p)),
        'entryCount': len(events), 'firstEventId': events[0].event_id if events else None,
        'lastEventId': events[-1].event_id if events else None, 'headHash': head_hash, 'genesisHash': GENESIS_HASH,
    }

def record_audit_event(
    log_path: pathlib.Path | str, *, action: str, outcome: str, actor: str = 'system', resource: str = '.',
    reason: str = '', details: dict[str, object] | None = None, timestamp_utc: str | None = None,
    strict_permissions: bool = True, allowed_root: pathlib.Path | str | None = None,
) -> AuditEvent:
    """Verify existing chain head and durably append one hash-chained audit event fail-closed."""
    clean_action = validate_action(action)
    if not isinstance(outcome, str) or outcome not in VALID_OUTCOMES:
        raise ValueError(f'Invalid audit outcome: {outcome!r}')
    clean_actor = _validate_plain_text(redact_sensitive_text(_validate_plain_text(actor, 'actor', max_len=MAX_ACTOR_LEN), max_len=MAX_ACTOR_LEN), 'actor', max_len=MAX_ACTOR_LEN)
    clean_resource = _validate_plain_text(redact_sensitive_text(_validate_plain_text(resource, 'resource', max_len=MAX_RESOURCE_LEN), max_len=MAX_RESOURCE_LEN), 'resource', max_len=MAX_RESOURCE_LEN)
    if not isinstance(reason, str):
        raise ValueError('reason must be a string')
    clean_reason, clean_details = redact_sensitive_text(reason, max_len=MAX_REASON_LEN), sanitize_details(details)
    ts_dt = parse_utc_timestamp(timestamp_utc, 'timestamp_utc') if timestamp_utc is not None else utc_now()
    ts_iso, ts_compact = format_utc(ts_dt), ts_dt.strftime('%Y%m%dT%H%M%SZ')
    p = _validate_audit_path(log_path, strict_permissions=strict_permissions, allowed_root=allowed_root)
    p.parent.mkdir(parents=True, exist_ok=True)
    if strict_permissions:
        _check_safe_path_permissions(p.parent, 'audit log directory', allow_sticky=True)
    with _locked_audit_fd(p, os.O_RDWR | os.O_CREAT, exclusive=True, strict_permissions=strict_permissions) as fd:
        existing = _verify_stream_bytes(_read_all_fd(fd))
        next_seq = len(existing) + 1
        if next_seq > MAX_SEQUENCE:
            raise ValueError(f'Audit sequence limit exceeded ({MAX_SEQUENCE})')
        prev_hash = existing[-1].entry_hash if existing else GENESIS_HASH
        payload: dict[str, object] = {
            'schemaVersion': AUDIT_SCHEMA_VERSION, 'eventId': f'aud-{ts_compact}-{next_seq:06d}', 'sequence': next_seq,
            'timestampUtc': ts_iso, 'action': clean_action, 'outcome': outcome, 'actor': clean_actor,
            'resource': clean_resource, 'reason': clean_reason, 'details': clean_details, 'prevHash': prev_hash,
        }
        event = AuditEvent.from_dict({**payload, 'entryHash': compute_entry_hash(payload)})
        encoded = (json.dumps(event.to_dict(), sort_keys=True, separators=(',', ':'), ensure_ascii=True, allow_nan=False) + '\n').encode('utf-8')
        if len(encoded) > MAX_EVENT_BYTES:
            raise ValueError(f'Serialized audit event exceeds limit ({MAX_EVENT_BYTES} bytes)')
        os.lseek(fd, 0, os.SEEK_END)
        _write_all_fd(fd, encoded)
        os.fsync(fd)
        return event

def record_decision(
    log_path: pathlib.Path | str, *, decision_id: str, actor: str, resource: str, rationale: str,
    outcome: str = 'DECIDED', details: dict[str, object] | None = None, timestamp_utc: str | None = None,
    strict_permissions: bool = True, allowed_root: pathlib.Path | str | None = None,
) -> AuditEvent:
    """Durably append an immutable governance or security decision record."""
    clean_id = validate_decision_id(decision_id)
    if not isinstance(outcome, str) or outcome not in DECISION_OUTCOMES:
        raise ValueError(f'Decision outcome must be one of {sorted(DECISION_OUTCOMES)}')
    if not isinstance(rationale, str) or not rationale.strip():
        raise ValueError('rationale must be a non-empty string')
    base = sanitize_details(details)
    if 'decisionId' in base and base['decisionId'] != clean_id:
        raise ValueError('details.decisionId contradicts decision_id')
    return record_audit_event(
        log_path, action='decision.recorded', outcome=outcome, actor=actor, resource=resource, reason=rationale,
        details=sanitize_details({**base, 'decisionId': clean_id}), timestamp_utc=timestamp_utc,
        strict_permissions=strict_permissions, allowed_root=allowed_root,
    )

def export_verified_snapshot(
    log_path: pathlib.Path | str, output_path: pathlib.Path | str,
    *, strict_permissions: bool = True, allowed_root: pathlib.Path | str | None = None,
) -> dict[str, object]:
    """Verify full chain integrity first, then atomically write a 0600 JSON audit snapshot."""
    log_p = _validate_audit_path(log_path, strict_permissions=strict_permissions, allowed_root=allowed_root)
    events = load_audit_events(log_p, strict_permissions=strict_permissions, allowed_root=allowed_root)
    out_p = _validate_audit_path(output_path, strict_permissions=strict_permissions, allowed_root=allowed_root, label='audit snapshot output')
    if out_p.resolve() == log_p.resolve():
        raise ValueError('Refusing to overwrite audit log with export snapshot')
    snapshot: dict[str, object] = {
        'schemaVersion': AUDIT_SCHEMA_VERSION, 'exportedAtUtc': format_utc(utc_now()), 'entryCount': len(events),
        'genesisHash': GENESIS_HASH, 'headHash': events[-1].entry_hash if events else GENESIS_HASH, 'events': [ev.to_dict() for ev in events],
    }
    encoded = (json.dumps(snapshot, indent=2, sort_keys=True, allow_nan=False) + '\n').encode('utf-8')
    out_p.parent.mkdir(parents=True, exist_ok=True)
    if strict_permissions:
        _check_safe_path_permissions(out_p.parent, 'audit snapshot directory', allow_sticky=True)
    fd, tmp_name = tempfile.mkstemp(prefix='.audit-export-', suffix='.tmp', dir=str(out_p.parent))
    tmp_path = pathlib.Path(tmp_name)
    try:
        with os.fdopen(fd, 'wb') as handle:
            handle.write(encoded); handle.flush(); os.fsync(handle.fileno())
        if os.name == 'posix':
            os.chmod(tmp_path, 0o600)
        os.replace(tmp_path, out_p)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise
    return snapshot


def _parse_details_arg(raw: str | None) -> dict[str, object] | None:
    if raw is None:
        return None
    parsed = json.loads(raw, object_pairs_hook=_reject_unsafe_json_keys, parse_constant=_reject_non_finite_constant)
    if not isinstance(parsed, dict):
        raise ValueError('--details-json must decode to a JSON object')
    return parsed

def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='command', required=True)
    for name, help_text in (
        ('verify', 'Verify SHA-256 hash chain and schema integrity fail-closed'),
        ('record', 'Append one hash-chained action audit record'),
        ('record-decision', 'Append one immutable governance/security decision record'),
        ('list', 'Verify chain and display matching audit records'),
        ('export', 'Verify chain integrity and atomically export JSON snapshot'),
    ):
        sp = sub.add_parser(name, help=help_text)
        sp.add_argument('--log', required=True, help='Path to append-only JSONL audit trail file')
        sp.add_argument('--json', action='store_true', dest='emit_json', help='Emit machine-readable JSON')
        sp.add_argument('--strict-permissions', action='store_true', default=True)
        sp.add_argument('--no-strict-permissions', action='store_false', dest='strict_permissions')
        if name == 'verify':
            sp.add_argument('--expect-head-hash'); sp.add_argument('--min-entries', type=_parse_positive_int)
        elif name in ('record', 'record-decision'):
            sp.add_argument('--resource', default='.'); sp.add_argument('--details-json'); sp.add_argument('--now-utc')
            if name == 'record':
                sp.add_argument('--action', required=True); sp.add_argument('--outcome', required=True, choices=sorted(VALID_OUTCOMES))
                sp.add_argument('--actor', default='cli'); sp.add_argument('--reason', default='')
            else:
                sp.add_argument('--decision-id', required=True); sp.add_argument('--actor', required=True)
                sp.add_argument('--rationale', required=True); sp.add_argument('--outcome', default='DECIDED', choices=sorted(DECISION_OUTCOMES))
        elif name == 'list':
            sp.add_argument('--action'); sp.add_argument('--outcome', choices=sorted(VALID_OUTCOMES)); sp.add_argument('--limit', type=_parse_positive_int)
        elif name == 'export':
            sp.add_argument('--output', required=True)
    return parser

def _emit(payload: dict[str, object], text: str, emit_json: bool) -> int:
    print(json.dumps(payload, indent=2, sort_keys=True) if emit_json else text)
    return 0

def _dispatch_command(args: argparse.Namespace) -> int:
    if args.command == 'verify':
        rep = verify_audit_trail(args.log, strict_permissions=args.strict_permissions, expected_head_hash=args.expect_head_hash, min_entries=args.min_entries)
        return _emit(rep, f"Audit trail VALID: entries={rep['entryCount']} head={rep['headHash']}", args.emit_json)
    if args.command == 'record':
        ev = record_audit_event(
            args.log, action=args.action, outcome=args.outcome, actor=args.actor, resource=args.resource,
            reason=args.reason, details=_parse_details_arg(args.details_json), timestamp_utc=args.now_utc, strict_permissions=args.strict_permissions,
        )
        return _emit(ev.to_dict(), f'Recorded {ev.event_id} ({ev.action}={ev.outcome})', args.emit_json)
    if args.command == 'record-decision':
        ev = record_decision(
            args.log, decision_id=args.decision_id, actor=args.actor, resource=args.resource, rationale=args.rationale,
            outcome=args.outcome, details=_parse_details_arg(args.details_json), timestamp_utc=args.now_utc, strict_permissions=args.strict_permissions,
        )
        return _emit(ev.to_dict(), f'Recorded decision {args.decision_id} as {ev.event_id}', args.emit_json)
    if args.command == 'list':
        if args.action:
            validate_action(args.action)
        events = [
            e for e in load_audit_events(args.log, strict_permissions=args.strict_permissions)
            if (not args.action or e.action == args.action) and (not args.outcome or e.outcome == args.outcome)
        ]
        if args.limit is not None:
            events = events[-args.limit:]
        if args.emit_json:
            return _emit({'entryCount': len(events), 'events': [e.to_dict() for e in events]}, '', True)
        for e in events:
            print(f'{e.event_id}  {e.action}  {e.outcome}  actor={e.actor}  {e.reason}')
        return 0
    snap = export_verified_snapshot(args.log, args.output, strict_permissions=args.strict_permissions)
    return _emit(snap, f"Exported verified audit snapshot: entries={snap['entryCount']} head={snap['headHash']}", args.emit_json)

def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    try:
        return _dispatch_command(args)
    except AuditIntegrityError as exc:
        msg = redact_sensitive_text(str(exc))
        if args.command in ('verify', 'list', 'export'):
            if getattr(args, 'emit_json', False):
                print(json.dumps({'schemaVersion': AUDIT_SCHEMA_VERSION, 'status': 'INVALID', 'error': msg}, indent=2, sort_keys=True))
            else:
                print(f'Audit trail integrity violation: {msg}', file=sys.stderr)
            return 1
        print(f'Audit trail refused ({type(exc).__name__}): {msg}', file=sys.stderr)
        return 2
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f'Audit trail failed ({type(exc).__name__}): {redact_sensitive_text(str(exc))}', file=sys.stderr)
        return 2


if __name__ == '__main__':
    sys.exit(main())
