"""Unit tests for the immutable SHA-256 hash-chained decision and action audit trail."""

from __future__ import annotations

import json
import os
import pathlib
import stat
import sys
import tempfile
import unittest

_REPO_ROOT = str(pathlib.Path(__file__).resolve().parents[1])
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

import audit_trail

try:
    from tests._audit_fixtures import invoke_cli as _invoke
except ModuleNotFoundError:  # unittest discover -s tests puts tests/ itself on sys.path
    from _audit_fixtures import invoke_cli as _invoke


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


if __name__ == '__main__':
    unittest.main()
