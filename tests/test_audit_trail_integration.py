"""Integration tests verifying worm_guard, install_worm_guard, and scorecard_monitor audit trail wiring."""

from __future__ import annotations

import json
import os
import pathlib
import sys
import tempfile
import unittest
from unittest import mock

_REPO_ROOT = str(pathlib.Path(__file__).resolve().parents[1])
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

import audit_trail
import install_worm_guard as installer
import scorecard_monitor
import worm_guard

try:
    from tests._audit_fixtures import invoke_cli as _invoke
    from tests._git_repo_fixtures import commit_files, init_repo, run_git
except ModuleNotFoundError:  # unittest discover -s tests puts tests/ itself on sys.path
    from _audit_fixtures import invoke_cli as _invoke
    from _git_repo_fixtures import commit_files, init_repo, run_git


def _new_repo(root: pathlib.Path) -> tuple[pathlib.Path, str]:
    """Create ``root/repo`` with one clean commit and return ``(repo, head_sha)``."""
    repo = root / 'repo'
    repo.mkdir()
    init_repo(repo, user_name='Audit Test', user_email='audit-test@example.invalid', initial_branch='main')
    return repo, commit_files(repo, {'README.md': 'clean\n'}, message='init')


def _git_commit(repo: pathlib.Path, name: str, message: str) -> None:
    """Stage an already-written file and commit it."""
    run_git(repo, 'add', name)
    run_git(repo, 'commit', '-q', '-m', message)


def _scan(repo: pathlib.Path, *args: str, stdin_text=None, env_overrides=None):
    """Run the worm_guard CLI against ``repo`` and return ``(rc, stdout, stderr)``."""
    return _invoke(
        worm_guard.main, ['--repo', str(repo), *args], stdin_text=stdin_text, env_overrides=env_overrides,
    )


def _file_state(path: pathlib.Path) -> tuple[bytes, int]:
    """Return a file's bytes and permission bits."""
    return path.read_bytes(), path.stat().st_mode & 0o777


def _audit_failing_on(action: str, exc_type: type[BaseException], message: str, calls: list | None = None):
    """Build a ``record_audit_event`` stand-in that raises on ``action`` and delegates every other call.

    The real recorder is captured now, so call this before patching ``audit_trail.record_audit_event``.
    When ``calls`` is given, every requested action is appended to it.
    """
    real_record = audit_trail.record_audit_event

    def _record(*args, **kwargs):
        if calls is not None:
            calls.append(kwargs.get('action'))
        if kwargs.get('action') == action:
            raise exc_type(message)
        return real_record(*args, **kwargs)

    return _record


class TestProductionCallerAuditIntegration(unittest.TestCase):
    def _scan_each_post_auth_outcome(self, repo: pathlib.Path, sha: str, log_path: pathlib.Path) -> None:
        """Drive worm_guard through ALLOWED x2, access DENIED, quota DENIED, then BLOCKED, in that order."""
        # 1. Clean scan via CLI --audit-log -> exit 0, ALLOWED recorded.
        rc0, _, _ = _scan(repo, '--ref', 'HEAD', '--audit-log', str(log_path), '--actor', 'sec-ci')
        self.assertEqual(rc0, 0)

        # 2. Clean scan via FONT_WORM_GUARD_AUDIT_LOG env var -> exit 0, ALLOWED recorded.
        rc_env, _, _ = _scan(repo, '--ref', 'HEAD', env_overrides={'FONT_WORM_GUARD_AUDIT_LOG': str(log_path)})
        self.assertEqual(rc_env, 0)

        # 3. AccessPolicy denial -> exit 2, DENIED recorded (never ALLOWED pre-auth).
        zero = '0' * 40
        rc_deny, _, _ = _scan(
            repo, '--pre-push', '--deny-ref-prefix', 'refs/heads/prod', '--audit-log', str(log_path),
            stdin_text=f'refs/heads/prod {sha} refs/heads/prod {zero}\n',
        )
        self.assertEqual(rc_deny, 2)

        # 4. ScanQuota exceeded -> exit 2, DENIED recorded.
        (repo / 'extra.txt').write_text('second blob\n', encoding='utf-8')
        _git_commit(repo, 'extra.txt', 'second')
        rc_quota, _, _ = _scan(repo, '--ref', 'HEAD', '--max-blobs', '1', '--audit-log', str(log_path))
        self.assertEqual(rc_quota, 2)

        # 5. Disguised font finding -> exit 1, BLOCKED recorded with rule names only.
        (repo / 'bad.woff2').write_bytes(b'inert fake font payload')
        _git_commit(repo, 'bad.woff2', 'fake font')
        rc_blk, _, _ = _scan(repo, '--ref', 'HEAD', '--audit-log', str(log_path))
        self.assertEqual(rc_blk, 1)

    def test_worm_guard_records_post_auth_outcomes_and_fails_closed_on_audit_failure(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            repo, sha = _new_repo(root)
            log_path = root / 'scan-audit.jsonl'

            self._scan_each_post_auth_outcome(repo, sha, log_path)

            events = audit_trail.load_audit_events(log_path)
            self.assertEqual([(e.action, e.outcome, e.details['exitCode']) for e in events], [
                ('scan.completed', 'ALLOWED', 0),
                ('scan.completed', 'ALLOWED', 0),
                ('scan.access_denied', 'DENIED', 2),
                ('scan.quota_exceeded', 'DENIED', 2),
                ('scan.blocked', 'BLOCKED', 1),
            ])
            self.assertTrue(events[-1].details['rulesTriggered'])

            # 6. Tampered audit log MUST fail closed (exit 2) even when scanning a clean ref!
            log_path.write_bytes(log_path.read_bytes().replace(b'sec-ci', b'forged', 1))
            rc_fail, _, err_fail = _scan(repo, '--ref', sha, '--audit-log', str(log_path))
            self.assertEqual(rc_fail, 2)
            self.assertIn('audit trail', err_fail.lower())

            # 7. Empty --audit-log path fails closed with exit 2 (never silently skipped).
            rc_empty, _, _ = _scan(repo, '--ref', sha, '--audit-log', '')
            self.assertEqual(rc_empty, 2)

    def test_installer_durably_audits_install_backup_verify_restore_and_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            repo, _ = _new_repo(root)
            default_log = repo / '.git' / audit_trail.DEFAULT_AUDIT_FILENAME

            # Install automatically persists durable audit records inside <git-common-dir>.
            installer.install(repo)
            self.assertTrue(default_log.is_file())
            rc_v, _, _ = _invoke(installer.main, [str(repo), '--verify-backup'])
            self.assertEqual(rc_v, 0)
            installer.restore_backup(repo)

            events = audit_trail.load_audit_events(default_log)
            self.assertEqual([(e.action, e.outcome) for e in events], [
                ('backup.create', 'ALLOWED'),
                ('hook.install', 'ALLOWED'),
                ('backup.verify', 'ALLOWED'),
                ('backup.restore', 'ALLOWED'),
            ])
            self.assertEqual(audit_trail.verify_audit_trail(default_log)['entryCount'], 4)

            # Tampering the repo's default audit log blocks subsequent install BEFORE mutating hooks.
            default_log.write_bytes(default_log.read_bytes() + b'{"corrupt":true}\n')
            hook_path = repo / '.git' / 'hooks' / 'pre-push'
            self.assertFalse(hook_path.exists())
            rc_blocked, _, err_blocked = _invoke(installer.main, [str(repo)])
            self.assertEqual(rc_blocked, 2)
            self.assertFalse(hook_path.exists())
            self.assertNotIn('Traceback', err_blocked)

            # Refusal with explicit --audit-log records DENIED and redacts secrets from both audit & stderr.
            custom_log = root / 'installer-audit.jsonl'
            fake_tok = 'ghp_' + '1234567890abcdef'
            rc_refused, _, err_refused = _invoke(installer.main, [
                str(repo), '--verify-backup', '--snapshot', f'bad-token={fake_tok}',
                '--audit-log', str(custom_log), '--actor', 'ops',
            ])
            self.assertEqual(rc_refused, 2)
            self.assertNotIn(fake_tok, err_refused)
            refused_events = audit_trail.load_audit_events(custom_log)
            self.assertEqual(len(refused_events), 1)
            self.assertEqual(refused_events[0].outcome, 'DENIED')
            self.assertNotIn(fake_tok, refused_events[0].reason)

    def _assert_fresh_install_leaves_nothing_behind(self, repo: pathlib.Path, paths, fail_on_hook_install, calls) -> None:
        """Case 1: backup.create succeeds, hook.install audit fails -> zero hook/scanner/backup left behind."""
        hook_path, backup_path, scanner_path = paths
        with mock.patch.object(audit_trail, 'record_audit_event', side_effect=fail_on_hook_install):
            rc_fail, _, err_fail = _invoke(installer.main, [str(repo)])
        self.assertEqual(rc_fail, 2)
        self.assertIn('Simulated read-only audit sink', err_fail)
        self.assertEqual(calls, ['backup.create', 'hook.install'])
        self.assertFalse(hook_path.exists())
        self.assertFalse(backup_path.exists())
        self.assertFalse(scanner_path.exists())

    def _assert_reinstall_preserves_existing_install(self, repo: pathlib.Path, paths, fail_on_hook_install):
        """Case 2: a failed upgrade over an existing install keeps exact bytes and permissions.

        Returns ``(orig_hook, custom_hook, orig_scanner, orig_scanner_mode)`` from the good install.
        """
        hook_path, backup_path, scanner_path = paths
        installer.install(repo)
        orig_hook, orig_hook_mode = _file_state(hook_path)
        orig_backup = backup_path.read_bytes()
        orig_scanner, orig_scanner_mode = _file_state(scanner_path)
        custom_hook = orig_hook + b'# custom-sentinel\n'
        hook_path.write_bytes(custom_hook)
        scanner_path.write_bytes(b'# outdated-scanner\n')
        scanner_path.chmod(0o600)
        # Windows keeps only the read-only flag, so compare against what the OS reports after chmod.
        custom_scanner_mode = scanner_path.stat().st_mode & 0o777
        if os.name == 'posix':
            self.assertEqual(custom_scanner_mode, 0o600)

        with mock.patch.object(audit_trail, 'record_audit_event', side_effect=fail_on_hook_install):
            with self.assertRaises(audit_trail.AuditPermissionError):
                installer.install(repo)

        self.assertEqual(_file_state(hook_path), (custom_hook, orig_hook_mode))
        self.assertEqual(backup_path.read_bytes(), orig_backup)
        self.assertEqual(_file_state(scanner_path), (b'# outdated-scanner\n', custom_scanner_mode))
        return orig_hook, custom_hook, orig_scanner, orig_scanner_mode

    def test_install_and_restore_roll_back_hook_and_scanner_when_audit_append_fails(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo, _ = _new_repo(pathlib.Path(td))
            _, _, hook_path, backup_path, scanner_path = installer._resolve_repo_paths(repo)
            paths = (hook_path, backup_path, scanner_path)

            calls: list = []
            fail_on_hook_install = _audit_failing_on(
                'hook.install', audit_trail.AuditPermissionError, 'Simulated read-only audit sink', calls,
            )
            self._assert_fresh_install_leaves_nothing_behind(repo, paths, fail_on_hook_install, calls)
            orig_hook, custom_hook, orig_scanner, orig_scanner_mode = (
                self._assert_reinstall_preserves_existing_install(repo, paths, fail_on_hook_install)
            )

            # Take a verified snapshot of the good install, then mutate hook & fail restore_backup on audit write.
            hook_path.write_bytes(orig_hook)
            scanner_path.write_bytes(orig_scanner)
            scanner_path.chmod(orig_scanner_mode)
            known_good = installer.create_backup(repo, reason='known-good')
            hook_path.write_bytes(custom_hook)

            fail_on_restore_audit = _audit_failing_on('backup.restore', OSError, 'Simulated disk full on restore audit')
            with mock.patch.object(audit_trail, 'record_audit_event', side_effect=fail_on_restore_audit):
                with self.assertRaises(OSError):
                    installer.restore_backup(repo, snapshot_id=known_good['snapshotId'])
            self.assertEqual(hook_path.read_bytes(), custom_hook)

            installer.restore_backup(repo, snapshot_id=known_good['snapshotId'])
            self.assertEqual(hook_path.read_bytes(), orig_hook)
            self.assertEqual(scanner_path.read_bytes(), orig_scanner)

    def test_scorecard_monitor_links_and_verifies_immutable_audit_trail(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            repo, _ = _new_repo(root)
            ledger = root / 'scorecard.json'
            log_path = root / 'combined-audit.jsonl'

            rc_scan, _, _ = _invoke(worm_guard.main, [
                '--repo', str(repo), '--ref', 'HEAD', '--scorecard-ledger', str(ledger),
                '--department', 'core', '--audit-log', str(log_path),
            ])
            self.assertEqual(rc_scan, 0)

            rc_mon, out_mon, _ = _invoke(scorecard_monitor.main, [
                '--ledger', str(ledger), '--expect-department', 'core',
                '--audit-log', str(log_path), '--json',
            ])
            self.assertEqual(rc_mon, 0)
            payload = json.loads(out_mon)
            self.assertEqual(payload['status'], 'GREEN')
            self.assertEqual(payload['auditTrail']['status'], 'VALID')
            self.assertEqual(payload['auditTrail']['sequence'], 2)

            verified = audit_trail.verify_audit_trail(
                log_path, expected_head_hash=payload['auditTrail']['headHash'], min_entries=2,
            )
            self.assertEqual(verified['status'], 'VALID')

            # Tampering the linked audit trail causes scorecard_monitor to fail closed with exit 2.
            log_path.write_bytes(log_path.read_bytes().replace(b'GREEN', b'FORGED', 1))
            rc_bad, _, err_bad = _invoke(scorecard_monitor.main, [
                '--ledger', str(ledger), '--expect-department', 'core',
                '--audit-log', str(log_path), '--json',
            ])
            self.assertEqual(rc_bad, 2)
            self.assertIn('AuditIntegrityError', err_bad)

            # Empty --audit-log path fails closed with exit 2.
            rc_empty, _, _ = _invoke(scorecard_monitor.main, ['--ledger', str(ledger), '--audit-log', ''])
            self.assertEqual(rc_empty, 2)


if __name__ == '__main__':
    unittest.main()
