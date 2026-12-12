"""Unit and integration tests for the immutable SHA-256 hash-chained decision and action audit trail."""

from __future__ import annotations

import contextlib
import io
import json
import os
import pathlib
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

import audit_trail
import install_worm_guard as installer
import scorecard_monitor
import worm_guard


def _init_repo(repo: pathlib.Path) -> str:
    for cmd in (
        ['init', '-q', '-b', 'main'],
        ['config', 'user.email', 'audit-test@example.invalid'],
        ['config', 'user.name', 'Audit Test'],
        ['config', 'commit.gpgsign', 'false'],
    ):
        subprocess.run(['git', '-c', 'init.templateDir=', '-C', str(repo), *cmd], check=True)
    (repo / 'README.md').write_text('clean\n', encoding='utf-8')
    subprocess.run(['git', '-C', str(repo), 'add', 'README.md'], check=True)
    subprocess.run(['git', '-C', str(repo), 'commit', '-q', '-m', 'init'], check=True)
    return subprocess.check_output(['git', '-C', str(repo), 'rev-parse', 'HEAD'], text=True).strip()


def _invoke(fn, argv, *, stdin_text=None, env_overrides=None):
    out, err, saved_stdin = io.StringIO(), io.StringIO(), sys.stdin
    try:
        if stdin_text is not None:
            sys.stdin = io.StringIO(stdin_text)
        ctx = mock.patch.dict(os.environ, env_overrides, clear=False) if env_overrides else contextlib.nullcontext()
        with ctx, contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = fn(argv)
    except SystemExit as exc:
        rc = int(exc.code) if isinstance(exc.code, int) else 2
    finally:
        sys.stdin = saved_stdin
    return rc, out.getvalue(), err.getvalue()


def _new_repo(root: pathlib.Path) -> tuple[pathlib.Path, str]:
    """Create ``root/repo`` with one clean commit and return ``(repo, head_sha)``."""
    repo = root / 'repo'
    repo.mkdir()
    return repo, _init_repo(repo)


def _git_commit(repo: pathlib.Path, name: str, message: str) -> None:
    """Stage an already-written file and commit it."""
    subprocess.run(['git', '-C', str(repo), 'add', name], check=True)
    subprocess.run(['git', '-C', str(repo), 'commit', '-q', '-m', message], check=True)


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


class TestAuditValidationAndRedaction(unittest.TestCase):
    def test_event_id_timestamp_action_and_decision_id_validation(self) -> None:
        eid, dt, seq = audit_trail.validate_event_id('aud-20261208T123456Z-000001')
        self.assertEqual(eid, 'aud-20261208T123456Z-000001')
        self.assertEqual(audit_trail.format_utc(dt), '2026-12-08T12:34:56Z')
        self.assertEqual(seq, 1)
        self.assertEqual(audit_trail.validate_action('scan.completed'), 'scan.completed')
        self.assertEqual(audit_trail.validate_decision_id('DR-013'), 'DR-013')

        for bad_eid in (
            None, 123, True, '', 'aud-20261208T123456Z-000000', 'aud-00000101T000000Z-000001',
            'aud-20260230T120000Z-000001', 'aud-20261301T000000Z-000001', '../aud-20261208T123456Z-000001',
            'aud-\u0662\u0660\u0662\u06661208T123456Z-000001', ' aud-20261208T123456Z-000001',
        ):
            with self.subTest(bad_eid=bad_eid), self.assertRaises(ValueError):
                audit_trail.validate_event_id(bad_eid)

        for bad_ts in (
            None, 123, '2026-12-08 12:00:00', '0000-01-01T00:00:00Z',
            '2026-02-30T10:00:00Z', '\u0662\u0660\u0662\u0666-12-08T10:00:00Z',
        ):
            with self.subTest(bad_ts=bad_ts), self.assertRaises(ValueError):
                audit_trail.parse_utc_timestamp(bad_ts)

        for bad_act in (None, 123, '', 'Scan.Upper', ' scan.ok', 'scan\n', '__proto__', 'constructor', 'prototype'):
            with self.subTest(bad_act=bad_act), self.assertRaises(ValueError):
                audit_trail.validate_action(bad_act)

        for bad_dec in (None, 42, '', 'dr-001', '../DEC-1', 'DEC 1', '__proto__', 'DEC-1\n'):
            with self.subTest(bad_dec=bad_dec), self.assertRaises(ValueError):
                audit_trail.validate_decision_id(bad_dec)

    def test_sensitive_text_and_details_redaction_and_bounds(self) -> None:
        fake_jwt = 'eyJ' + 'hbGciOiJIUzI1NiJ9.' + 'eyJzdWIiOiIxIn0.' + 'sig1234'
        fake_gh = 'ghp_' + 'abcdefghijkl123456'
        fake_sk = 'sk_' + 'live_' + '1234567890abcdef'
        fake_aws = 'AKIA' + '1234567890ABCDEF'
        fake_home = '/' + 'Users/' + 'alice'
        raw = (
            f'Auth failed: Authorization: Bearer {fake_jwt} '
            f'{fake_gh} {fake_sk} {fake_aws} '
            f'https://alice:hunter2@git.example.invalid/r token=mysecret99 '
            f'alice@example.invalid {fake_home}/private\nline2\x00'
        )
        redacted = audit_trail.redact_sensitive_text(raw)
        for leak in (
            'eyJ' + 'hbGci', fake_gh[:16], fake_sk[:14], fake_aws,
            'hunter2', 'mysecret99', 'alice@example.invalid', fake_home, '\n', '\x00',
        ):
            self.assertNotIn(leak, redacted)
        self.assertIn('[REDACTED]', redacted)
        self.assertIn('[REDACTED_TOKEN]', redacted)
        self.assertIn('[REDACTED_KEY]', redacted)
        self.assertIn('[REDACTED_EMAIL]', redacted)
        self.assertIn('<USER_HOME>', redacted)

        sanitized = audit_trail.sanitize_details({
            'api_key': 'sk-' + '1234567890abcdef1234',
            'password': 'secret',
            'userEmail': 'bob@example.invalid',
            'commits': 3,
            'notes': ['ok', 'token=abc123'],
        })
        self.assertEqual(sanitized['api_key'], '[REDACTED]')
        self.assertEqual(sanitized['password'], '[REDACTED]')
        self.assertEqual(sanitized['userEmail'], '[REDACTED]')
        self.assertEqual(sanitized['commits'], 3)
        self.assertEqual(sanitized['notes'], ['ok', 'token=[REDACTED]'])

        for bad_details in (
            ['not-a-dict'],
            {'__proto__': 1},
            {'constructor': 'x'},
            {'prototype': 'y'},
            {'bad\nkey': 1},
            {'bad_float': float('nan')},
            {'inf_float': float('inf')},
            {'nested': {'a': {'b': {'c': {'d': 1}}}}},
            {f'k{i}': i for i in range(33)},
            {'obj': object()},
        ):
            with self.subTest(bad_details=bad_details), self.assertRaises(ValueError):
                audit_trail.sanitize_details(bad_details)


class TestImmutableChainAndTamperDetection(unittest.TestCase):
    def test_append_only_hash_chain_same_second_ordering_and_checkpoints(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            log_path = pathlib.Path(td) / 'audit.jsonl'
            ts = '2026-12-08T12:00:00Z'
            e1 = audit_trail.record_audit_event(
                log_path, action='scan.completed', outcome='ALLOWED', actor='ci', resource='repo-a',
                reason='clean', details={'commits': 1}, timestamp_utc=ts,
            )
            e2 = audit_trail.record_audit_event(
                log_path, action='scan.blocked', outcome='BLOCKED', actor='ci', resource='repo-a',
                reason='finding', details={'commits': 2}, timestamp_utc=ts,
            )
            e3 = audit_trail.record_decision(
                log_path, decision_id='DR-013', actor='security-owner', resource='repo-a',
                rationale='Adopt immutable hash-chained audit trail', outcome='APPROVED',
                details={'scope': 'all-clones'}, timestamp_utc=ts,
            )

            self.assertEqual((e1.sequence, e2.sequence, e3.sequence), (1, 2, 3))
            self.assertEqual(e1.event_id, 'aud-20261208T120000Z-000001')
            self.assertEqual(e2.event_id, 'aud-20261208T120000Z-000002')
            self.assertEqual(e3.event_id, 'aud-20261208T120000Z-000003')
            self.assertEqual(e1.prev_hash, audit_trail.GENESIS_HASH)
            self.assertEqual(e2.prev_hash, e1.entry_hash)
            self.assertEqual(e3.prev_hash, e2.entry_hash)
            self.assertEqual(e3.details['decisionId'], 'DR-013')
            if os.name == 'posix':
                self.assertEqual(stat.S_IMODE(log_path.stat().st_mode), 0o600)

            rep = audit_trail.verify_audit_trail(log_path, expected_head_hash=e3.entry_hash, min_entries=3)
            self.assertEqual(rep['status'], 'VALID')
            self.assertEqual(rep['entryCount'], 3)
            self.assertEqual(rep['headHash'], e3.entry_hash)

            # Anti-truncation checkpoints reject mismatch or rollback/truncation.
            with self.assertRaises(audit_trail.AuditIntegrityError):
                audit_trail.verify_audit_trail(log_path, min_entries=4)
            with self.assertRaises(audit_trail.AuditIntegrityError):
                audit_trail.verify_audit_trail(log_path, expected_head_hash=e2.entry_hash)
            with self.assertRaises(ValueError):
                audit_trail.verify_audit_trail(log_path, min_entries=True)  # type: ignore[arg-type]
            with self.assertRaises(ValueError):
                audit_trail.verify_audit_trail(log_path, expected_head_hash='not-sha256')
            with self.assertRaises(ValueError):
                audit_trail.record_decision(
                    log_path, decision_id='DR-014', actor='owner', resource='repo-a',
                    rationale='mismatch', details={'decisionId': 'DR-999'},
                )

    def test_tamper_attacks_fail_closed_on_verify_export_and_subsequent_append(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            log_path = root / 'audit.jsonl'
            for idx in range(3):
                audit_trail.record_audit_event(
                    log_path, action='scan.completed', outcome='ALLOWED', actor='ci',
                    resource=f'repo-{idx}', reason=f'run-{idx}', timestamp_utc='2026-12-08T12:00:00Z',
                )
            good_bytes = log_path.read_bytes()
            good_lines = good_bytes.decode('utf-8').splitlines()

            rec0 = json.loads(good_lines[0])
            extra_rec = dict(rec0)
            extra_rec['extraField'] = 'forged'
            dup_line = good_lines[0].replace('"actor":"ci"', '"actor":"ci","actor":"evil"', 1)
            proto_line = good_lines[0].replace('"details":{}', '"details":{"__proto__":1}', 1)
            nan_line = good_lines[0].replace('"details":{}', '"details":{"x":NaN}', 1)

            tamper_cases = {
                'single-byte-edit': good_bytes.replace(b'run-1', b'run-X', 1),
                'middle-line-deleted': ('\n'.join([good_lines[0], good_lines[2]]) + '\n').encode('utf-8'),
                'lines-reordered': ('\n'.join([good_lines[1], good_lines[0], good_lines[2]]) + '\n').encode('utf-8'),
                'extra-key': (json.dumps(extra_rec) + '\n').encode('utf-8'),
                'duplicate-key': (dup_line + '\n').encode('utf-8'),
                'prototype-key': (proto_line + '\n').encode('utf-8'),
                'nan-constant': (nan_line + '\n').encode('utf-8'),
                'truncated-tail': good_bytes[:-1],
                'blank-line': good_bytes + b'\n',
                'invalid-utf8': good_bytes + b'\xff\xfe\n',
            }
            for label, payload in tamper_cases.items():
                with self.subTest(tamper=label):
                    log_path.write_bytes(payload)
                    with self.assertRaises(audit_trail.AuditIntegrityError):
                        audit_trail.verify_audit_trail(log_path)
                    # Refuses to append onto a tampered chain and leaves file untouched.
                    with self.assertRaises(audit_trail.AuditIntegrityError):
                        audit_trail.record_audit_event(log_path, action='scan.completed', outcome='ALLOWED')
                    self.assertEqual(log_path.read_bytes(), payload)
                    # Export refuses before writing output file.
                    export_out = root / f'export-{label}.json'
                    with self.assertRaises(audit_trail.AuditIntegrityError):
                        audit_trail.export_verified_snapshot(log_path, export_out)
                    self.assertFalse(export_out.exists())

    def test_permissions_symlinks_containment_and_export_self_overwrite_refused(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            safe_dir = root / 'safe'
            safe_dir.mkdir()
            log_path = safe_dir / 'audit.jsonl'
            audit_trail.record_audit_event(log_path, action='scan.completed', outcome='ALLOWED')

            for bad_path in (safe_dir, '', '   ', 'bad\x00path', True, 123):
                with self.subTest(bad_path=bad_path), self.assertRaises(ValueError):
                    audit_trail.record_audit_event(bad_path, action='scan.completed', outcome='ALLOWED')  # type: ignore[arg-type]

            with self.assertRaises(audit_trail.AuditPermissionError):
                audit_trail.record_audit_event(root / 'escape.jsonl', action='scan.completed', outcome='ALLOWED', allowed_root=safe_dir)
            with self.assertRaisesRegex(ValueError, 'Refusing to overwrite audit log'):
                audit_trail.export_verified_snapshot(log_path, log_path)

            if os.name == 'posix':
                # Symlinked leaf file refused.
                link_file = root / 'link.jsonl'
                link_file.symlink_to(log_path)
                with self.assertRaises(audit_trail.AuditPermissionError):
                    audit_trail.verify_audit_trail(link_file)
                with self.assertRaises(audit_trail.AuditPermissionError):
                    audit_trail.record_audit_event(link_file, action='scan.completed', outcome='ALLOWED')

                # Symlinked parent directory refused.
                link_dir = root / 'link-dir'
                link_dir.symlink_to(safe_dir, target_is_directory=True)
                with self.assertRaises(audit_trail.AuditPermissionError):
                    audit_trail.verify_audit_trail(link_dir / 'audit.jsonl')

                # World-writable audit file refused.
                log_path.chmod(0o666)
                try:
                    with self.assertRaises(audit_trail.AuditPermissionError):
                        audit_trail.verify_audit_trail(log_path)
                    with self.assertRaises(audit_trail.AuditPermissionError):
                        audit_trail.record_audit_event(log_path, action='scan.completed', outcome='ALLOWED')
                finally:
                    log_path.chmod(0o600)

                # World-writable parent directory refused.
                old_mode = stat.S_IMODE(safe_dir.stat().st_mode)
                safe_dir.chmod(0o777)
                try:
                    with self.assertRaises(audit_trail.AuditPermissionError):
                        audit_trail.verify_audit_trail(log_path)
                    with self.assertRaises(audit_trail.AuditPermissionError):
                        audit_trail.record_audit_event(log_path, action='scan.completed', outcome='ALLOWED')
                finally:
                    safe_dir.chmod(old_mode)

    def test_verified_export_and_cli_subcommands_round_trip(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            log_path = root / 'cli-audit.jsonl'
            export_path = root / 'snapshot.json'

            rc1, out1, _ = _invoke(audit_trail.main, [
                'record', '--log', str(log_path), '--action', 'scan.completed', '--outcome', 'ALLOWED',
                '--actor', 'ci', '--resource', 'repo-1', '--reason', 'clean', '--details-json', '{"commits":2}',
                '--now-utc', '2026-12-08T12:00:00Z', '--json',
            ])
            self.assertEqual(rc1, 0)
            ev1 = json.loads(out1)

            rc2, out2, _ = _invoke(audit_trail.main, [
                'record-decision', '--log', str(log_path), '--decision-id', 'DEC-001', '--actor', 'owner',
                '--resource', 'repo-1', '--rationale', 'Require audit trail verification', '--outcome', 'APPROVED',
                '--now-utc', '2026-12-08T12:00:00Z', '--json',
            ])
            self.assertEqual(rc2, 0)
            ev2 = json.loads(out2)
            self.assertEqual(ev2['prevHash'], ev1['entryHash'])

            rc_v, out_v, _ = _invoke(audit_trail.main, [
                'verify', '--log', str(log_path), '--expect-head-hash', ev2['entryHash'], '--min-entries', '2', '--json',
            ])
            self.assertEqual(rc_v, 0)
            self.assertEqual(json.loads(out_v)['status'], 'VALID')

            rc_l, out_l, _ = _invoke(audit_trail.main, [
                'list', '--log', str(log_path), '--action', 'decision.recorded', '--outcome', 'APPROVED', '--limit', '1', '--json',
            ])
            self.assertEqual(rc_l, 0)
            listed = json.loads(out_l)
            self.assertEqual(listed['entryCount'], 1)
            self.assertEqual(listed['events'][0]['details']['decisionId'], 'DEC-001')

            rc_e, out_e, _ = _invoke(audit_trail.main, ['export', '--log', str(log_path), '--output', str(export_path), '--json'])
            self.assertEqual(rc_e, 0)
            self.assertTrue(export_path.is_file())
            self.assertEqual(json.loads(out_e)['headHash'], ev2['entryHash'])

            # Invalid details-json fails closed with exit 2.
            rc_bad_json, _, _ = _invoke(audit_trail.main, [
                'record', '--log', str(log_path), '--action', 'scan.completed', '--outcome', 'ALLOWED',
                '--details-json', '{"a":1,"a":2}',
            ])
            self.assertEqual(rc_bad_json, 2)

            # Tampered log causes verify -> exit 1 and record -> exit 2.
            log_path.write_bytes(log_path.read_bytes().replace(b'clean', b'dirty', 1))
            rc_tv, out_tv, _ = _invoke(audit_trail.main, ['verify', '--log', str(log_path), '--json'])
            self.assertEqual(rc_tv, 1)
            self.assertEqual(json.loads(out_tv)['status'], 'INVALID')
            rc_tr, _, _ = _invoke(audit_trail.main, [
                'record', '--log', str(log_path), '--action', 'scan.completed', '--outcome', 'ALLOWED',
            ])
            self.assertEqual(rc_tr, 2)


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
