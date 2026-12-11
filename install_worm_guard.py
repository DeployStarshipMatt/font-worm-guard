#!/usr/bin/env python3
"""Install a trusted scanner copy and manage verified pre-push hook backups and recovery."""
import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
import pathlib
import re
import shlex
import shutil
import stat
import subprocess
import sys

import audit_trail
import rbac_policy
import worm_guard

MARK = '# FONT_WORM_GUARD_V1'
POSIX_SHELLS = {'sh', 'dash', 'ash'}
BACKUP_STORE_NAME = 'font-worm-guard-backups'
BACKUP_SCHEMA_VERSION = '1.0'
DEFAULT_MAX_BACKUPS = 10
BACKUP_ARTIFACTS = (
    ('pre-push', 'pre-push.bak'),
    ('pre-push.before-worm-guard', 'pre-push.before-worm-guard.bak'),
    ('font-worm-guard.py', 'font-worm-guard.py.bak'),
)
SNAPSHOT_ID_RE = re.compile(
    r'\Asnap-([0-9]{4})([0-9]{2})([0-9]{2})T([0-9]{2})([0-9]{2})([0-9]{2})Z-([0-9]{4})\Z',
    re.ASCII,
)
SHA256_RE = re.compile(r'\A[0-9a-f]{64}\Z', re.ASCII)
_OS_ROOT_SYMLINKS = {pathlib.Path('/var'), pathlib.Path('/tmp'), pathlib.Path('/etc')}
# POSIX mode bits only mean something on POSIX. On Windows os.stat reports 0o777 for any writable
# file or directory (access is governed by ACLs), so a mode-bit check would refuse every path there.
_POSIX_MODE_BITS = os.name == 'posix'


def legacy_hook_body(previous, backup):
    """Return the shell body that chains to the preserved pre-push hook.

    Hooks without a shebang or with a POSIX sh shebang are inlined, as Git
    would run them with sh. Any other interpreter (bash, python, node, env -S,
    ...) runs the preserved backup file through its own shebang interpreter so
    the hook text is never parsed by sh.
    """
    if not previous.strip():
        return ':'
    first = previous.splitlines()[0]
    line = first[2:].strip() if first.startswith('#!') else ''
    tokens = line.split()
    if not tokens:
        return previous
    interpreter = tokens[0]
    rest = line[len(interpreter):].strip()
    name = pathlib.PurePosixPath(interpreter).name
    if name == 'env' and rest.startswith('-'):
        # env options such as -S parse their own string, so keep it as one argument.
        args = [rest]
    else:
        args = tokens[1:]
        if name == 'env' and args:
            name = pathlib.PurePosixPath(args[0]).name
    if name in POSIX_SHELLS:
        return previous
    command = ' '.join(shlex.quote(part) for part in [interpreter, *args])
    return f'{command} {shlex.quote(backup.as_posix())} "$@"'


def _utc_now():
    return datetime.now(timezone.utc)


def _require_positive_int(value, label):
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise ValueError(f'{label} must be a positive integer')
    return value


def parse_positive_int(raw):
    """Argparse type parser requiring a positive ASCII integer >= 1."""
    if not isinstance(raw, str) or not re.fullmatch(r'[0-9]+', raw, re.ASCII):
        raise argparse.ArgumentTypeError(f'expected positive integer, got {raw!r}')
    value = int(raw)
    if value <= 0:
        raise argparse.ArgumentTypeError(f'expected positive integer >= 1, got {raw!r}')
    return value


def validate_snapshot_id(snapshot_id):
    """Validate snapshot ID format, ASCII digits, and real UTC calendar date."""
    if not isinstance(snapshot_id, str):
        raise ValueError('Snapshot ID must be a string')
    match = SNAPSHOT_ID_RE.fullmatch(snapshot_id)
    if not match:
        raise ValueError(f'Invalid snapshot ID: {snapshot_id!r}')
    year, month, day, hour, minute, second, seq = (int(part) for part in match.groups())
    if seq <= 0:
        raise ValueError(f'Invalid snapshot sequence in ID: {snapshot_id!r}')
    try:
        created = datetime(year, month, day, hour, minute, second, tzinfo=timezone.utc)
    except ValueError as exc:
        raise ValueError(f'Invalid calendar timestamp in snapshot ID: {snapshot_id!r}') from exc
    return snapshot_id, created


def _check_not_world_writable(path, label, allow_leaf_symlink=False):
    if not allow_leaf_symlink and path.is_symlink():
        raise ValueError(f'Refusing symlinked {label}: {path}')
    probe = path if path.is_absolute() else pathlib.Path(os.getcwd()) / path
    cur = probe.parent
    while cur != cur.parent:
        if cur.is_symlink() and cur not in _OS_ROOT_SYMLINKS:
            raise ValueError(f'Refusing {label} under symlinked parent directory: {cur}')
        cur = cur.parent
    if not path.is_symlink() and path.exists() and not _POSIX_MODE_BITS:
        try:
            world_writable = worm_guard._windows_world_writable(path)
        except (OSError, ValueError) as exc:
            raise ValueError(f'Cannot verify permissions for {label}: {path} ({exc})') from exc
        if world_writable:
            raise ValueError(f'Refusing world-writable {label}: {path} (Windows ACL grants write to a broad group)')
    if _POSIX_MODE_BITS and not path.is_symlink() and path.exists():
        mode = stat.S_IMODE(path.stat().st_mode)
        if mode & stat.S_IWOTH:
            raise ValueError(f'Refusing world-writable {label}: {path} (mode {oct(mode)})')


def _resolve_within(root, child, label):
    root_resolved = root.resolve()
    if child.is_symlink():
        raise ValueError(f'Refusing symlinked {label}: {child}')
    _check_not_world_writable(child, label)
    child_resolved = child.resolve()
    if not child_resolved.is_relative_to(root_resolved) or child_resolved == root_resolved:
        raise ValueError(f'Refusing {label} outside backup store: {child}')
    return child_resolved


def _atomic_write_bytes(target, data, mode):
    safe_mode = stat.S_IMODE(mode) & ~stat.S_IWOTH
    pid = os.getpid()
    tmp_path = None
    for attempt in range(100):
        candidate = target.parent / f'.{target.name}.tmp-{pid}-{attempt}'
        try:
            fd = os.open(str(candidate), os.O_WRONLY | os.O_CREAT | os.O_EXCL, safe_mode or 0o600)
        except FileExistsError:
            continue
        tmp_path = candidate
        try:
            with os.fdopen(fd, 'wb') as handle:
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())
            os.chmod(tmp_path, safe_mode)
            os.replace(tmp_path, target)
            return
        except Exception:
            if tmp_path.exists():
                tmp_path.unlink(missing_ok=True)
            raise
    raise ValueError(f'Could not allocate temporary file for {target}')


def _resolve_repo_paths(repo, create_hooks_dir=False):
    raw_repo = pathlib.Path(repo)
    _check_not_world_writable(raw_repo, 'repository directory')
    repo_path = raw_repo.resolve()
    if not repo_path.exists():
        raise ValueError(f'Target repository directory does not exist: {repo_path}')
    if not repo_path.is_dir():
        raise ValueError(f'Target repository path is not a directory: {repo_path}')

    def git(*args):
        return subprocess.check_output(
            ['git', '-C', str(repo_path), *args],
            text=True,
            stderr=subprocess.PIPE,
        ).strip()

    hook = pathlib.Path(git('rev-parse', '--path-format=absolute', '--git-path', 'hooks/pre-push'))
    common = pathlib.Path(git('rev-parse', '--path-format=absolute', '--git-common-dir'))
    raw_hooks = subprocess.run(
        ['git', '-C', str(repo_path), 'config', '--get', 'core.hooksPath'],
        text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    )
    if raw_hooks.returncode == 0 and raw_hooks.stdout.strip():
        raw_hp = pathlib.Path(raw_hooks.stdout.strip())
        if not raw_hp.is_absolute():
            raw_hp = raw_repo / raw_hp
        _check_not_world_writable(raw_hp, 'configured hooks directory')
    _check_not_world_writable(repo_path, 'repository directory')
    _check_not_world_writable(common, 'Git common directory')
    _check_not_world_writable(hook.parent, 'hooks directory')
    if create_hooks_dir:
        hook.parent.mkdir(parents=True, exist_ok=True)
        _check_not_world_writable(hook.parent, 'hooks directory')
    backup = hook.with_name('pre-push.before-worm-guard')
    scanner = common / 'font-worm-guard.py'
    _check_not_world_writable(hook, 'pre-push hook', allow_leaf_symlink=True)
    _check_not_world_writable(backup, 'pre-push backup', allow_leaf_symlink=True)
    _check_not_world_writable(scanner, 'scanner copy', allow_leaf_symlink=True)
    if hook.is_symlink():
        raise ValueError('Refusing to replace a symlinked pre-push hook')
    if hook.is_dir():
        raise ValueError('Refusing to replace a pre-push directory')
    if backup.is_symlink():
        raise ValueError('Refusing to use a symlinked pre-push backup')
    if backup.is_dir():
        raise ValueError('Refusing to use a directory as the pre-push backup')
    if scanner.is_symlink():
        raise ValueError('Refusing to overwrite a symlinked scanner copy')
    if scanner.is_dir():
        raise ValueError('Refusing to overwrite a directory at the scanner copy path')
    return repo_path, common, hook, backup, scanner


def _resolve_backup_store(common, backup_dir=None, create=False):
    if backup_dir is None:
        store = common / BACKUP_STORE_NAME
    else:
        if isinstance(backup_dir, bool) or not isinstance(backup_dir, (str, os.PathLike)):
            raise ValueError('Backup directory must be a valid path')
        raw = os.fspath(backup_dir)
        if not isinstance(raw, str) or not raw.strip():
            raise ValueError('Backup directory must be a non-empty path')
        store = pathlib.Path(raw)
    _check_not_world_writable(store, 'backup directory')
    if store.exists() and not store.is_dir():
        raise ValueError(f'Backup path is not a directory: {store}')
    if create:
        store.mkdir(parents=True, exist_ok=True)
        if os.name == 'posix':
            os.chmod(store, stat.S_IMODE(store.stat().st_mode) & ~stat.S_IWOTH)
        _check_not_world_writable(store, 'backup directory')
    return store


def _snapshot_ids_in_store(store):
    if not store.exists():
        return []
    found = []
    for entry in store.iterdir():
        if SNAPSHOT_ID_RE.fullmatch(entry.name):
            found.append(entry.name)
    return sorted(found)


def _prune_old_backups(store, max_backups, keep_id):
    ids = []
    for sid in _snapshot_ids_in_store(store):
        try:
            validate_snapshot_id(sid)
        except ValueError:
            continue
        ids.append(sid)
    if len(ids) <= max_backups:
        return []
    keep_set = set(ids[-max_backups:])
    keep_set.add(keep_id)
    pruned = []
    for sid in ids:
        if sid in keep_set:
            continue
        candidate = store / sid
        _resolve_within(store, candidate, 'pruned backup snapshot')
        if not candidate.is_dir():
            raise ValueError(f'Refusing to prune non-directory snapshot entry: {candidate}')
        shutil.rmtree(candidate)
        pruned.append(sid)
    return pruned


def _reject_duplicate_json_keys(pairs):
    obj = {}
    for key, val in pairs:
        if key in obj:
            raise ValueError(f'Duplicate JSON key in backup manifest: {key!r}')
        obj[key] = val
    return obj


def verify_backup(repo, snapshot_id=None, backup_dir=None):
    """Verify snapshot manifest schema, containment, permissions, and SHA-256 digests."""
    _, common, _, _, _ = _resolve_repo_paths(repo)
    store = _resolve_backup_store(common, backup_dir=backup_dir, create=False)
    if snapshot_id is None:
        ids = _snapshot_ids_in_store(store)
        if not ids:
            raise ValueError(f'No backups found in {store}')
        snapshot_id = ids[-1]
    sid, snap_dt = validate_snapshot_id(snapshot_id)
    if not store.exists():
        raise ValueError(f'Backup store does not exist: {store}')
    snap_dir = store / sid
    if not snap_dir.exists():
        raise ValueError(f'Backup snapshot does not exist: {sid}')
    _resolve_within(store, snap_dir, 'backup snapshot directory')
    if not snap_dir.is_dir():
        raise ValueError(f'Backup snapshot is not a directory: {sid}')

    manifest_path = snap_dir / 'manifest.json'
    if not manifest_path.exists():
        raise ValueError(f'Backup manifest missing for snapshot: {sid}')
    _resolve_within(snap_dir, manifest_path, 'backup manifest')
    if not manifest_path.is_file():
        raise ValueError(f'Backup manifest is not a regular file: {sid}')
    try:
        manifest = json.loads(
            manifest_path.read_text(encoding='utf-8'),
            object_pairs_hook=_reject_duplicate_json_keys,
        )
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f'Corrupted backup manifest for snapshot {sid}') from exc

    if not isinstance(manifest, dict):
        raise ValueError('Backup manifest must be a JSON object')
    if manifest.get('schemaVersion') != BACKUP_SCHEMA_VERSION:
        raise ValueError(f'Unsupported backup schemaVersion: {manifest.get("schemaVersion")!r}')
    if manifest.get('snapshotId') != sid:
        raise ValueError('Backup manifest snapshotId does not match directory name')
    expected_utc = snap_dt.strftime('%Y-%m-%dT%H:%M:%SZ')
    if manifest.get('createdAtUtc') != expected_utc:
        raise ValueError('Backup manifest createdAtUtc does not match snapshot timestamp')
    reason = manifest.get('reason')
    if not isinstance(reason, str) or not reason.strip():
        raise ValueError('Backup manifest reason must be a non-empty string')

    artifacts = manifest.get('artifacts')
    expected_names = {name for name, _ in BACKUP_ARTIFACTS}
    if not isinstance(artifacts, dict) or set(artifacts.keys()) != expected_names:
        raise ValueError('Backup manifest artifacts map does not match expected artifact keys')

    for name, expected_bak in BACKUP_ARTIFACTS:
        entry = artifacts[name]
        if not isinstance(entry, dict):
            raise ValueError(f'Invalid artifact entry for {name}')
        existed = entry.get('existed')
        if not isinstance(existed, bool):
            raise ValueError(f'Artifact existed flag must be boolean for {name}')
        bak_path = snap_dir / expected_bak
        if existed:
            if entry.get('backupFile') != expected_bak:
                raise ValueError(f'Unexpected backupFile for {name}: {entry.get("backupFile")!r}')
            sha = entry.get('sha256')
            if not isinstance(sha, str) or not SHA256_RE.fullmatch(sha):
                raise ValueError(f'Invalid sha256 digest in manifest for {name}')
            size = entry.get('size')
            if isinstance(size, bool) or not isinstance(size, int) or size < 0:
                raise ValueError(f'Invalid byte size in manifest for {name}')
            mode = entry.get('mode')
            if (
                isinstance(mode, bool)
                or not isinstance(mode, int)
                or mode < 0
                or mode > 0o777
                or (mode & stat.S_IWOTH)
                or not (mode & stat.S_IRUSR)
            ):
                raise ValueError(f'Invalid file mode in manifest for {name}')
            if not bak_path.exists():
                raise ValueError(f'Missing backup artifact file for {name}: {expected_bak}')
            _resolve_within(snap_dir, bak_path, f'backup artifact {expected_bak}')
            if not bak_path.is_file():
                raise ValueError(f'Backup artifact is not a regular file: {expected_bak}')
            raw = bak_path.read_bytes()
            if len(raw) != size:
                raise ValueError(f'Size mismatch for backup artifact {name}')
            if hashlib.sha256(raw).hexdigest() != sha:
                raise ValueError(f'SHA-256 digest mismatch for backup artifact {name}')
        else:
            if entry.get('backupFile') is not None or entry.get('sha256') is not None or entry.get('mode') is not None:
                raise ValueError(f'Absent artifact {name} must not declare file metadata')
            size = entry.get('size')
            if isinstance(size, bool) or size != 0:
                raise ValueError(f'Absent artifact {name} must declare size 0')
            if bak_path.exists() or bak_path.is_symlink():
                raise ValueError(f'Unexpected backup file present for absent artifact {name}')
    return manifest


def _record_installer_audit(common, *, audit_log, action, outcome, actor, repo_path, reason, details=None):
    target = audit_log if audit_log is not None else audit_trail.default_repo_audit_log(common)
    return audit_trail.record_audit_event(
        target,
        action=action,
        outcome=outcome,
        actor=actor,
        resource=str(repo_path),
        reason=reason,
        details=details,
        strict_permissions=True,
    )


def create_backup(repo, backup_dir=None, max_backups=DEFAULT_MAX_BACKUPS, reason='manual', audit_log=None, actor='installer'):
    """Create a SHA-256 verified hook/scanner recovery snapshot, pruning old ones only after verification."""
    _require_positive_int(max_backups, 'max_backups')
    if not isinstance(reason, str) or not reason.strip() or len(reason.strip()) > 64:
        raise ValueError('Backup reason must be a non-empty string (<= 64 chars)')
    clean_reason = reason.strip()
    repo_path, common, hook, backup, scanner = _resolve_repo_paths(repo)
    store = _resolve_backup_store(common, backup_dir=backup_dir, create=True)

    now = _utc_now().replace(microsecond=0)
    stamp = now.strftime('%Y%m%dT%H%M%SZ')
    created_utc = now.strftime('%Y-%m-%dT%H:%M:%SZ')
    snapshot_id = None
    snap_dir = None
    for seq in range(1, 10000):
        candidate_id = f'snap-{stamp}-{seq:04d}'
        candidate_dir = store / candidate_id
        try:
            os.mkdir(candidate_dir, 0o700)
        except FileExistsError:
            continue
        snapshot_id = candidate_id
        snap_dir = candidate_dir
        break
    if snapshot_id is None or snap_dir is None:
        raise ValueError('Snapshot sequence limit exceeded for current second')

    sources = {
        'pre-push': hook,
        'pre-push.before-worm-guard': backup,
        'font-worm-guard.py': scanner,
    }
    artifacts = {}
    try:
        for name, bak_name in BACKUP_ARTIFACTS:
            src = sources[name]
            if src.exists():
                raw = src.read_bytes()
                mode = stat.S_IMODE(src.stat().st_mode) & ~stat.S_IWOTH
                _atomic_write_bytes(snap_dir / bak_name, raw, 0o600)
                artifacts[name] = {
                    'existed': True,
                    'backupFile': bak_name,
                    'sha256': hashlib.sha256(raw).hexdigest(),
                    'size': len(raw),
                    'mode': mode,
                }
            else:
                artifacts[name] = {
                    'existed': False,
                    'backupFile': None,
                    'sha256': None,
                    'size': 0,
                    'mode': None,
                }
        manifest = {
            'schemaVersion': BACKUP_SCHEMA_VERSION,
            'snapshotId': snapshot_id,
            'createdAtUtc': created_utc,
            'reason': clean_reason,
            'repoRoot': str(repo_path),
            'hooksDir': str(hook.parent),
            'commonDir': str(common),
            'artifacts': artifacts,
        }
        payload = (json.dumps(manifest, indent=2, sort_keys=True) + '\n').encode('utf-8')
        _atomic_write_bytes(snap_dir / 'manifest.json', payload, 0o600)
        # Verify complete snapshot integrity before pruning any older snapshots.
        verified = verify_backup(repo_path, snapshot_id=snapshot_id, backup_dir=store)
    except Exception:
        if snap_dir.exists() and not snap_dir.is_symlink() and snap_dir.resolve().is_relative_to(store.resolve()):
            shutil.rmtree(snap_dir, ignore_errors=True)
        raise

    pruned = _prune_old_backups(store, max_backups=max_backups, keep_id=snapshot_id)
    _record_installer_audit(
        common,
        audit_log=audit_log,
        action='backup.create',
        outcome='ALLOWED',
        actor=actor,
        repo_path=repo_path,
        reason=f'Created verified snapshot {snapshot_id} ({clean_reason})',
        details={'snapshotId': snapshot_id, 'reason': clean_reason, 'prunedCount': len(pruned)},
    )
    result = dict(verified)
    result['snapshotPath'] = str(snap_dir)
    result['pruned'] = pruned
    return result


def list_backups(repo, backup_dir=None):
    """List recovery snapshots newest-first along with live integrity status."""
    repo_path, common, _, _, _ = _resolve_repo_paths(repo)
    store = _resolve_backup_store(common, backup_dir=backup_dir, create=False)
    items = []
    for sid in reversed(_snapshot_ids_in_store(store)):
        try:
            manifest = verify_backup(repo_path, snapshot_id=sid, backup_dir=store)
            items.append({
                'snapshotId': sid,
                'createdAtUtc': manifest['createdAtUtc'],
                'reason': manifest['reason'],
                'valid': True,
                'error': None,
            })
        except ValueError as exc:
            items.append({
                'snapshotId': sid,
                'createdAtUtc': None,
                'reason': None,
                'valid': False,
                'error': str(exc),
            })
    return items


def restore_backup(repo, snapshot_id=None, backup_dir=None, audit_log=None, actor='installer'):
    """Verify a recovery snapshot and transactionally restore hook and scanner state."""
    repo_path, common, hook, backup, scanner = _resolve_repo_paths(repo, create_hooks_dir=True)
    store = _resolve_backup_store(common, backup_dir=backup_dir, create=False)
    manifest = verify_backup(repo_path, snapshot_id=snapshot_id, backup_dir=store)
    sid = manifest['snapshotId']
    snap_dir = _resolve_within(store, store / sid, 'backup snapshot directory')
    live_targets = {
        'pre-push': hook,
        'pre-push.before-worm-guard': backup,
        'font-worm-guard.py': scanner,
    }
    planned = []
    for name, bak_name in BACKUP_ARTIFACTS:
        entry = manifest['artifacts'][name]
        target = live_targets[name]
        if entry['existed']:
            raw = (snap_dir / bak_name).read_bytes()
            if hashlib.sha256(raw).hexdigest() != entry['sha256']:
                raise ValueError(f'SHA-256 verification failed during restore for {name}')
            planned.append((name, target, raw, entry['mode'], entry['sha256']))
        else:
            planned.append((name, target, None, None, None))

    targets = [target for _, target, _, _, _ in planned]
    prior_state = _snapshot_files(targets)

    applied = []
    try:
        for name, target, raw, mode, expected_sha in planned:
            applied.append(target)
            if raw is not None:
                _atomic_write_bytes(target, raw, mode)
                restored_sha = hashlib.sha256(target.read_bytes()).hexdigest()
                if restored_sha != expected_sha:
                    raise ValueError(f'Post-restore digest verification failed for {name}')
            elif target.exists():
                target.unlink()
        _record_installer_audit(
            common,
            audit_log=audit_log,
            action='backup.restore',
            outcome='ALLOWED',
            actor=actor,
            repo_path=repo_path,
            reason=f'Restored verified snapshot {sid}',
            details={'snapshotId': sid},
        )
    except Exception:
        _rollback_files(applied, prior_state)
        raise
    return manifest


def _snapshot_files(targets):
    """Capture pre-mutation bytes and permissions so failed mutations can roll back atomically."""
    prior_state = {}
    for target in targets:
        if target.exists():
            prior_state[target] = (True, target.read_bytes(), target.stat().st_mode & 0o777)
        else:
            prior_state[target] = (False, None, None)
    return prior_state


def _rollback_files(targets, prior_state):
    """Restore previously snapshotted files or remove newly created files on failure."""
    for target in reversed(targets):
        existed, old_bytes, old_mode = prior_state[target]
        if existed:
            _atomic_write_bytes(target, old_bytes, old_mode)
        elif target.exists():
            target.unlink()


def install(repo, backup_dir=None, max_backups=DEFAULT_MAX_BACKUPS, audit_log=None, actor='installer'):
    repo_path, common, hook, backup, scanner = _resolve_repo_paths(repo, create_hooks_dir=True)
    previous = hook.read_text(encoding='utf-8') if hook.exists() else ''
    already_installed = MARK in previous
    if already_installed:
        if not backup.exists():
            raise ValueError('Existing installation has no backup')
        previous = backup.read_text(encoding='utf-8')
    else:
        if backup.exists():
            raise ValueError('Backup already exists; inspect it before installing')
    pre_snap = create_backup(
        repo_path,
        backup_dir=backup_dir,
        max_backups=max_backups,
        reason='pre-install',
        audit_log=audit_log,
        actor=actor,
    )
    scanner_bytes = pathlib.Path(__file__).with_name('worm_guard.py').read_bytes()
    python = shlex.quote(pathlib.Path(sys.executable).as_posix())
    guard = shlex.quote(scanner.as_posix())
    text = f'''#!/bin/sh
{MARK}
# Run the reviewed snapshot before any legacy hook or project tooling.
worm_guard_refs=$(cat) || exit 2
printf '%s\\n' "$worm_guard_refs" | {python} {guard} --repo "$(git rev-parse --show-toplevel)" --pre-push
worm_guard_status=$?
if [ "$worm_guard_status" -ne 0 ]; then exit "$worm_guard_status"; fi
worm_guard_previous_hook() {{
{legacy_hook_body(previous, backup)}
}}
printf '%s\\n' "$worm_guard_refs" | worm_guard_previous_hook "$@"
'''
    targets = ([] if already_installed else [backup]) + [scanner, hook]
    prior_state = _snapshot_files(targets)
    applied = []
    try:
        if not already_installed:
            applied.append(backup)
            _atomic_write_bytes(backup, previous.replace('\r\n', '\n').encode('utf-8'), 0o644)
        applied.append(scanner)
        _atomic_write_bytes(scanner, scanner_bytes, 0o644)
        applied.append(hook)
        _atomic_write_bytes(hook, text.replace('\r\n', '\n').encode('utf-8'), 0o755)
        _record_installer_audit(
            common,
            audit_log=audit_log,
            action='hook.install',
            outcome='ALLOWED',
            actor=actor,
            repo_path=repo_path,
            reason='Installed pre-push upload guard',
            details={'alreadyInstalled': already_installed, 'snapshotId': pre_snap['snapshotId']},
        )
    except Exception:
        _rollback_files(applied, prior_state)
        raise
    print('Installed the pre-push upload guard.')
    print('Preserved the previous pre-push hook locally.')
    return hook


INVALID_ACTOR = 'invalid-actor'


def _is_clean_actor_label(value):
    """Return True when ``value`` is a usable audit actor label (non-empty, printable, bounded)."""
    if not isinstance(value, str):
        return False
    cleaned = value.strip()
    if not cleaned or len(cleaned) > audit_trail.MAX_ACTOR_LEN or cleaned in audit_trail.FORBIDDEN_JSON_KEYS:
        return False
    return not any(ord(ch) < 32 or ord(ch) == 127 for ch in value)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('repo', nargs='?', default='.', help='Target Git repository path (default: .)')
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--backup', action='store_true', help='Create a verified recovery snapshot of hook and scanner state')
    mode.add_argument('--list-backups', action='store_true', help='List available recovery snapshots with integrity status')
    mode.add_argument('--verify-backup', action='store_true', help='Verify integrity of the latest (or --snapshot) backup')
    mode.add_argument('--restore', action='store_true', help='Verify and atomically restore the latest (or --snapshot) backup')
    parser.add_argument('--snapshot', help='Snapshot ID for --verify-backup or --restore')
    parser.add_argument('--backup-dir', help='Optional custom directory for recovery snapshots')
    parser.add_argument(
        '--max-backups',
        type=parse_positive_int,
        default=DEFAULT_MAX_BACKUPS,
        help=f'Maximum verified snapshots to retain (default: {DEFAULT_MAX_BACKUPS})',
    )
    parser.add_argument('--audit-log', help='Optional custom append-only JSONL audit trail path (default: <git-common-dir>/font-worm-guard-audit.jsonl)')
    parser.add_argument('--actor', default=None, help='Actor label recorded in the audit trail (default: installer, or the OS account when a role policy is active)')
    parser.add_argument(
        '--role-policy',
        default=None,
        help=f'Optional role policy JSON that limits which OS accounts may run each action (or ${rbac_policy.POLICY_ENV})',
    )
    args = parser.parse_args(argv)
    claimed_actor = args.actor
    args.actor = claimed_actor if claimed_actor is not None else 'installer'
    role_policy = args.role_policy if args.role_policy is not None else (os.environ.get(rbac_policy.POLICY_ENV) or None)
    if args.snapshot is not None and not (args.verify_backup or args.restore):
        parser.error('--snapshot requires --verify-backup or --restore')
    action_name = (
        'backup.create' if args.backup else
        'backup.list' if args.list_backups else
        'backup.verify' if args.verify_backup else
        'backup.restore' if args.restore else
        'hook.install'
    )
    if role_policy is not None:
        # Under a role policy the audit actor is never the caller's claimed label: it is
        # bound to the OS account up front (or a fixed sentinel if that lookup fails), so
        # every DENIED event below records who actually ran the command.
        args.actor = rbac_policy.UNAUTHENTICATED_ACTOR
    try:
        if role_policy is not None:
            os_user = rbac_policy.authenticated_os_user()
            args.actor = os_user
            # Authorize before touching any repository state.
            args.actor, _role = rbac_policy.enforce(role_policy, action_name, claimed_actor=claimed_actor, user=os_user)
        elif claimed_actor is not None and not _is_clean_actor_label(claimed_actor):
            # Keep the DENIED audit event recordable instead of dropping it on a bad label.
            args.actor = INVALID_ACTOR
            raise ValueError('--actor must be a non-empty label without control characters')
        if args.backup:
            result = create_backup(
                args.repo,
                backup_dir=args.backup_dir,
                max_backups=args.max_backups,
                audit_log=args.audit_log,
                actor=args.actor,
            )
            print(f'Created verified backup snapshot: {result["snapshotId"]}')
            return 0
        if args.list_backups:
            entries = list_backups(args.repo, backup_dir=args.backup_dir)
            if not entries:
                print('No recovery snapshots found.')
            else:
                for entry in entries:
                    status = 'OK' if entry['valid'] else f'INVALID ({entry["error"]})'
                    print(f'{entry["snapshotId"]}  {entry["reason"] or "-"}  {status}')
            return 0
        if args.verify_backup:
            manifest = verify_backup(args.repo, snapshot_id=args.snapshot, backup_dir=args.backup_dir)
            repo_path, common, _, _, _ = _resolve_repo_paths(args.repo)
            _record_installer_audit(
                common,
                audit_log=args.audit_log,
                action='backup.verify',
                outcome='ALLOWED',
                actor=args.actor,
                repo_path=repo_path,
                reason=f'Verified backup snapshot {manifest["snapshotId"]}',
                details={'snapshotId': manifest['snapshotId']},
            )
            print(f'Verified backup snapshot: {manifest["snapshotId"]}')
            return 0
        if args.restore:
            manifest = restore_backup(
                args.repo,
                snapshot_id=args.snapshot,
                backup_dir=args.backup_dir,
                audit_log=args.audit_log,
                actor=args.actor,
            )
            print(f'Restored verified backup snapshot: {manifest["snapshotId"]}')
            return 0
        install(
            args.repo,
            backup_dir=args.backup_dir,
            max_backups=args.max_backups,
            audit_log=args.audit_log,
            actor=args.actor,
        )
        return 0
    except ValueError as error:
        redacted = audit_trail.redact_sensitive_text(str(error))
        if args.audit_log is not None and not isinstance(error, (audit_trail.AuditIntegrityError, audit_trail.AuditPermissionError)):
            try:
                audit_trail.record_audit_event(
                    args.audit_log,
                    action=action_name,
                    outcome='DENIED',
                    actor=args.actor,
                    resource=str(args.repo),
                    reason=f'{type(error).__name__}: {redacted}',
                    strict_permissions=True,
                )
            except (OSError, ValueError) as aud_error:
                print(f'Worm guard audit trail failed ({type(aud_error).__name__}).', file=sys.stderr)
        print(f'Worm guard install refused: {redacted}.', file=sys.stderr)
        return 2
    except subprocess.CalledProcessError as error:
        detail = audit_trail.redact_sensitive_text((error.stderr or '').strip())
        suffix = f': {detail}' if detail else ''
        if args.audit_log is not None:
            try:
                audit_trail.record_audit_event(
                    args.audit_log,
                    action=action_name,
                    outcome='ERROR',
                    actor=args.actor,
                    resource=str(args.repo),
                    reason=f'CalledProcessError{suffix}',
                    strict_permissions=True,
                )
            except (OSError, ValueError) as aud_error:
                print(f'Worm guard audit trail failed ({type(aud_error).__name__}).', file=sys.stderr)
        print(f'Worm guard install failed: target is not a valid Git repository{suffix}', file=sys.stderr)
        return 2
    except OSError as error:
        redacted = audit_trail.redact_sensitive_text(str(error))
        if args.audit_log is not None:
            try:
                audit_trail.record_audit_event(
                    args.audit_log,
                    action=action_name,
                    outcome='ERROR',
                    actor=args.actor,
                    resource=str(args.repo),
                    reason=f'{type(error).__name__}: {redacted}',
                    strict_permissions=True,
                )
            except (OSError, ValueError) as aud_error:
                print(f'Worm guard audit trail failed ({type(aud_error).__name__}).', file=sys.stderr)
        print(f'Worm guard install failed ({type(error).__name__}): {redacted}', file=sys.stderr)
        return 2


if __name__ == '__main__':
    sys.exit(main())
