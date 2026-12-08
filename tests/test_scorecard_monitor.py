"""Unit and integration tests for offline department scorecards and silence alerts."""

from __future__ import annotations

import contextlib
import io
import json
import os
import pathlib
import stat
import subprocess
import tempfile
import unittest

import scorecard_monitor
import worm_guard

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]


def _init_committed_repo(repo: pathlib.Path) -> None:
    subprocess.run(['git', '-C', str(repo), 'init', '-q', '-b', 'main'], check=True)
    subprocess.run(['git', '-C', str(repo), 'config', 'user.email', 'ci@example.invalid'], check=True)
    subprocess.run(['git', '-C', str(repo), 'config', 'user.name', 'CI'], check=True)
    (repo / 'README.md').write_text('ok\n', encoding='utf-8')
    subprocess.run(['git', '-C', str(repo), 'add', 'README.md'], check=True)
    subprocess.run(['git', '-C', str(repo), 'commit', '-q', '-m', 'init'], check=True)


class TestScorecardValidationAndAlerts(unittest.TestCase):
    def test_scan_event_and_thresholds_reject_invalid_inputs_fail_closed(self) -> None:
        with self.assertRaises(ValueError):
            scorecard_monitor.ScanEvent('', '2026-12-08T10:00:00Z', 1, 1, 0, 0)
        with self.assertRaises(ValueError):
            scorecard_monitor.ScanEvent('core', '2026-12-08 10:00:00', 1, 1, 0, 0)
        with self.assertRaises(ValueError):
            scorecard_monitor.ScanEvent('core', '2026-12-08T10:00:00Z', True, 1, 0, 0)  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            scorecard_monitor.ScanEvent('core', '2026-12-08T10:00:00Z', 1, -1, 0, 0)
        with self.assertRaises(ValueError):
            scorecard_monitor.ScanEvent('core', '2026-12-08T10:00:00Z', 1, 1, 0, 9)
        for bad_exit in (0.0, 1.0, 2.0, True, False, '0', None, {}):
            with self.subTest(bad_exit=bad_exit):
                with self.assertRaises(ValueError):
                    scorecard_monitor.ScanEvent('core', '2026-12-08T10:00:00Z', 1, 1, 0, bad_exit)  # type: ignore[arg-type]
        for bad_repo in ({'nested': 1}, ['repo'], 123, 1.5, True, None, '', '   ', 'a\x00b', 'repo\n'):
            with self.subTest(bad_repo=bad_repo):
                with self.assertRaises(ValueError):
                    scorecard_monitor.ScanEvent('core', '2026-12-08T10:00:00Z', 1, 1, 0, 0, repo=bad_repo)  # type: ignore[arg-type]
        for bad_ts in ('0000-01-01T00:00:00Z', '2026-02-30T10:00:00Z', '٢٠٢٦-12-08T10:00:00Z'):
            with self.subTest(bad_ts=bad_ts):
                with self.assertRaises(ValueError):
                    scorecard_monitor.ScanEvent('core', bad_ts, 1, 1, 0, 0)
        for bad_dept in ('__proto__', 'constructor', 'prototype', 'core\n', 'core\x00'):
            with self.subTest(bad_dept=bad_dept):
                with self.assertRaises(ValueError):
                    scorecard_monitor.ScanEvent(bad_dept, '2026-12-08T10:00:00Z', 1, 1, 0, 0)
        for bad_int in ('١٢', ' 5 ', '1.0', '-1', '0'):
            with self.subTest(bad_int=bad_int):
                with self.assertRaises(Exception):
                    worm_guard.parse_positive_int(bad_int)

        with self.assertRaises(ValueError):
            scorecard_monitor.build_department_scorecard([], max_silence_seconds=0)
        with self.assertRaises(ValueError):
            scorecard_monitor.build_department_scorecard([], max_consecutive_failures=True)  # type: ignore[arg-type]

    def test_from_dict_rejects_float_exit_code_non_string_repo_and_status_mismatch(self) -> None:
        base = {
            'department': 'core',
            'timestampUtc': '2026-12-08T10:00:00Z',
            'commits': 1,
            'blobs': 2,
            'findings': 0,
            'exitCode': 0,
        }
        # Omitted repo defaults to '.'.
        ev_default = scorecard_monitor.ScanEvent.from_dict(base)
        self.assertEqual(ev_default.repo, '.')

        for bad_exit in (0.0, 1.0, 2.0, True, False, '0', None):
            with self.subTest(bad_exit=bad_exit):
                with self.assertRaises(ValueError):
                    scorecard_monitor.ScanEvent.from_dict({**base, 'exitCode': bad_exit})

        for bad_repo in ({'path': '.'}, ['.'], 42, True, None, '', '   ', 'x\x00y'):
            with self.subTest(bad_repo=bad_repo):
                with self.assertRaises(ValueError):
                    scorecard_monitor.ScanEvent.from_dict({**base, 'repo': bad_repo})

        with self.assertRaisesRegex(ValueError, 'contradicts exitCode'):
            scorecard_monitor.ScanEvent.from_dict({**base, 'exitCode': 2, 'status': 'PASS'})

    def test_same_second_timestamps_preserve_append_order(self) -> None:
        now = scorecard_monitor.parse_utc_timestamp('2026-12-08T12:00:00Z')
        err_then_ok = [
            scorecard_monitor.ScanEvent('core', '2026-12-08T11:59:00Z', 0, 0, 0, 2),
            scorecard_monitor.ScanEvent('core', '2026-12-08T11:59:00Z', 1, 2, 0, 0),
        ]
        rep_ok = scorecard_monitor.build_department_scorecard(err_then_ok, now_utc=now)
        self.assertEqual(rep_ok['status'], 'GREEN')
        self.assertEqual(rep_ok['departments'][0]['errorCount'], 1)  # type: ignore[index]
        self.assertEqual(rep_ok['departments'][0]['consecutiveFailures'], 0)  # type: ignore[index]

        ok_then_err = list(reversed(err_then_ok))
        rep_err = scorecard_monitor.build_department_scorecard(ok_then_err, now_utc=now)
        self.assertEqual(rep_err['status'], 'CRITICAL')
        self.assertEqual(rep_err['alerts'][0]['code'], 'SCANNER_ERROR')  # type: ignore[index]

    def test_scorecard_detects_missing_stale_error_consecutive_and_recovery(self) -> None:
        now = scorecard_monitor.parse_utc_timestamp('2026-12-08T12:00:00Z')
        events = [
            scorecard_monitor.ScanEvent('web', '2026-12-08T11:30:00Z', 2, 5, 0, 0),
            scorecard_monitor.ScanEvent('mobile', '2026-12-08T08:00:00Z', 1, 3, 1, 1),
            scorecard_monitor.ScanEvent('mobile', '2026-12-08T09:00:00Z', 1, 3, 2, 1),
            scorecard_monitor.ScanEvent('infra', '2026-12-07T01:00:00Z', 1, 2, 0, 0),
        ]
        report = scorecard_monitor.build_department_scorecard(
            events,
            expected_departments=('web', 'mobile', 'infra', 'payments'),
            max_silence_seconds=3600,
            max_consecutive_failures=2,
            now_utc=now,
        )
        self.assertEqual(report['status'], 'SILENT')
        self.assertEqual(report['departmentCount'], 4)
        codes = {(a['department'], a['code']) for a in report['alerts']}  # type: ignore[index]
        self.assertIn(('payments', 'SILENCE_MISSING'), codes)
        self.assertIn(('infra', 'SILENCE_STALE'), codes)
        self.assertIn(('mobile', 'CONSECUTIVE_FAILURES'), codes)
        self.assertNotIn(('web', 'SILENCE_STALE'), codes)

        by_dep = {d['department']: d for d in report['departments']}  # type: ignore[index]
        self.assertEqual(by_dep['web']['status'], 'GREEN')
        self.assertEqual(by_dep['web']['passRatePct'], 100.0)
        self.assertEqual(by_dep['mobile']['consecutiveFailures'], 2)

        # Fresh passing scans recover mobile, infra, and payments to GREEN.
        recovered = scorecard_monitor.build_department_scorecard(
            [
                *events,
                scorecard_monitor.ScanEvent('mobile', '2026-12-08T11:55:00Z', 1, 3, 0, 0),
                scorecard_monitor.ScanEvent('infra', '2026-12-08T11:56:00Z', 1, 2, 0, 0),
                scorecard_monitor.ScanEvent('payments', '2026-12-08T11:57:00Z', 1, 2, 0, 0),
            ],
            expected_departments=('web', 'mobile', 'infra', 'payments'),
            max_silence_seconds=3600,
            max_consecutive_failures=2,
            now_utc=now,
        )
        self.assertEqual(recovered['status'], 'GREEN')
        self.assertEqual(recovered['alertCount'], 0)


class TestScorecardPersistenceAndCliIntegration(unittest.TestCase):
    def test_duplicate_keys_symlink_and_directory_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            dup = root / 'dup.json'
            dup.write_text('{"schemaVersion":"1.0","events":[],"events":[]}', encoding='utf-8')
            with self.assertRaisesRegex(ValueError, 'Duplicate JSON key'):
                scorecard_monitor.load_scorecard_ledger(dup)

            # Corrupt existing ledger must fail closed without being overwritten or pruned.
            with self.assertRaisesRegex(ValueError, 'Duplicate JSON key'):
                scorecard_monitor.record_scan_event(
                    dup,
                    scorecard_monitor.ScanEvent('core', '2026-12-08T10:00:00Z', 1, 1, 0, 0),
                )
            self.assertEqual(dup.read_text(encoding='utf-8'), '{"schemaVersion":"1.0","events":[],"events":[]}')

            proto = root / 'proto.json'
            proto.write_text('{"schemaVersion":"1.0","__proto__":{},"events":[]}', encoding='utf-8')
            with self.assertRaisesRegex(ValueError, 'Forbidden JSON key'):
                scorecard_monitor.load_scorecard_ledger(proto)

            bad_json_cases = {
                'float-exit.json': '{"schemaVersion":"1.0","events":[{"department":"core","timestampUtc":"2026-12-08T10:00:00Z","commits":1,"blobs":1,"findings":0,"exitCode":0.0}]}',
                'obj-repo.json': '{"schemaVersion":"1.0","events":[{"department":"core","timestampUtc":"2026-12-08T10:00:00Z","commits":1,"blobs":1,"findings":0,"exitCode":0,"repo":{"bad":1}}]}',
                'null-repo.json': '{"schemaVersion":"1.0","events":[{"department":"core","timestampUtc":"2026-12-08T10:00:00Z","commits":1,"blobs":1,"findings":0,"exitCode":0,"repo":null}]}',
                'bad-updated.json': '{"schemaVersion":"1.0","updatedAtUtc":"0000-01-01T00:00:00Z","events":[]}',
            }
            for fname, body in bad_json_cases.items():
                p = root / fname
                p.write_text(body, encoding='utf-8')
                with self.subTest(case=fname):
                    with self.assertRaises(ValueError):
                        scorecard_monitor.load_scorecard_ledger(p)

            dir_ledger = root / 'dir.json'
            dir_ledger.mkdir()
            with self.assertRaisesRegex(ValueError, 'directory'):
                scorecard_monitor.load_scorecard_ledger(dir_ledger)

            if os.name != 'nt':
                target = root / 'real.json'
                target.write_text('{}', encoding='utf-8')
                link = root / 'link.json'
                link.symlink_to(target)
                with self.assertRaises(worm_guard.AccessDeniedError):
                    scorecard_monitor.load_scorecard_ledger(link)

                ww_ledger = root / 'world-writable.json'
                ww_ledger.write_text('{"schemaVersion":"1.0","events":[]}', encoding='utf-8')
                ww_ledger.chmod(0o666)
                try:
                    with self.assertRaises(worm_guard.AccessDeniedError):
                        scorecard_monitor.load_scorecard_ledger(ww_ledger)
                finally:
                    ww_ledger.chmod(0o600)

            with contextlib.redirect_stderr(io.StringIO()):
                rc_missing = scorecard_monitor.main(['--ledger', str(root / 'missing.json')])
            self.assertEqual(rc_missing, 2)

            valid_empty = root / 'empty.json'
            valid_empty.write_text('{"schemaVersion":"1.0","events":[]}', encoding='utf-8')
            with contextlib.redirect_stderr(io.StringIO()):
                rc_empty_now = scorecard_monitor.main(['--ledger', str(valid_empty), '--now-utc', ''])
            self.assertEqual(rc_empty_now, 2)

    def test_worm_guard_records_scorecard_ledger_and_cli_evaluates_exit_codes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            repo = root / 'repo'
            repo.mkdir()
            _init_committed_repo(repo)
            ledger = root / 'ledger.json'

            with contextlib.redirect_stdout(io.StringIO()):
                rc_scan = worm_guard.main([
                    '--repo', str(repo),
                    '--ref', 'HEAD',
                    '--scorecard-ledger', str(ledger),
                    '--department', 'payments',
                ])
            self.assertEqual(rc_scan, 0)
            self.assertTrue(ledger.is_file())

            out_ok = io.StringIO()
            with contextlib.redirect_stdout(out_ok):
                rc_mon = scorecard_monitor.main([
                    '--ledger', str(ledger),
                    '--expect-department', 'payments',
                    '--json',
                ])
            self.assertEqual(rc_mon, 0)
            rep_ok = json.loads(out_ok.getvalue())
            self.assertEqual(rep_ok['status'], 'GREEN')
            self.assertEqual(rep_ok['departmentCount'], 1)
            self.assertEqual(rep_ok['departments'][0]['totalScans'], 1)

            # Missing expected department triggers SILENCE_MISSING exit code 1.
            out_alert = io.StringIO()
            with contextlib.redirect_stdout(out_alert):
                rc_alert = scorecard_monitor.main([
                    '--ledger', str(ledger),
                    '--expect-department', 'payments',
                    '--expect-department', 'security',
                    '--json',
                ])
            self.assertEqual(rc_alert, 1)
            rep_alert = json.loads(out_alert.getvalue())
            self.assertEqual(rep_alert['status'], 'SILENT')
            self.assertEqual(rep_alert['alerts'][0]['code'], 'SILENCE_MISSING')

    def test_worm_guard_records_exit_code_2_failures_and_triggers_scanner_error_alert(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            repo = root / 'repo'
            repo.mkdir()
            _init_committed_repo(repo)
            ledger = root / 'error-ledger.json'

            # 1. Missing ref triggers exitCode=2 and records an ERROR event.
            err1 = io.StringIO()
            with contextlib.redirect_stderr(err1):
                rc_missing_ref = worm_guard.main([
                    '--repo', str(repo),
                    '--ref', 'refs/heads/does-not-exist',
                    '--scorecard-ledger', str(ledger),
                    '--department', 'platform',
                ])
            self.assertEqual(rc_missing_ref, 2)
            self.assertIn('CalledProcessError', err1.getvalue())
            self.assertTrue(ledger.is_file())
            if os.name != 'nt':
                self.assertEqual(stat.S_IMODE(ledger.stat().st_mode), 0o600)

            # 2. Quota failure also records an exitCode=2 ERROR event.
            err2 = io.StringIO()
            with contextlib.redirect_stderr(err2):
                rc_quota = worm_guard.main([
                    '--repo', str(repo),
                    '--ref', 'HEAD',
                    '--max-blob-bytes', '1',
                    '--scorecard-ledger', str(ledger),
                    '--department', 'platform',
                ])
            self.assertEqual(rc_quota, 2)
            self.assertIn('QuotaExceededError', err2.getvalue())

            # 3. Ref access-policy denial also records an exitCode=2 ERROR event.
            err3 = io.StringIO()
            with contextlib.redirect_stderr(err3):
                rc_denied = worm_guard.main([
                    '--repo', str(repo),
                    '--ref', 'refs/heads/main',
                    '--deny-ref-prefix', 'refs/heads/',
                    '--scorecard-ledger', str(ledger),
                    '--department', 'platform',
                ])
            self.assertEqual(rc_denied, 2)
            self.assertIn('AccessDeniedError', err3.getvalue())

            events = scorecard_monitor.load_scorecard_ledger(ledger)
            self.assertEqual(len(events), 3)
            self.assertTrue(all(ev.exit_code == 2 and ev.status == 'ERROR' for ev in events))
            self.assertEqual(events[1].commits, 1)

            # Scorecard monitor derives errorCount=3 and emits CRITICAL SCANNER_ERROR + CONSECUTIVE_FAILURES.
            mon_out = io.StringIO()
            with contextlib.redirect_stdout(mon_out):
                rc_mon = scorecard_monitor.main([
                    '--ledger', str(ledger),
                    '--expect-department', 'platform',
                    '--json',
                ])
            self.assertEqual(rc_mon, 1)
            report = json.loads(mon_out.getvalue())
            self.assertEqual(report['status'], 'CRITICAL')
            dep = report['departments'][0]
            self.assertEqual(dep['errorCount'], 3)
            self.assertEqual(dep['consecutiveFailures'], 3)
            alert_codes = {a['code'] for a in report['alerts']}
            self.assertIn('SCANNER_ERROR', alert_codes)
            self.assertIn('CONSECUTIVE_FAILURES', alert_codes)

            # Clean scan recovers status to GREEN while retaining historical errorCount.
            with contextlib.redirect_stdout(io.StringIO()):
                rc_ok = worm_guard.main([
                    '--repo', str(repo),
                    '--ref', 'HEAD',
                    '--scorecard-ledger', str(ledger),
                    '--department', 'platform',
                ])
            self.assertEqual(rc_ok, 0)
            mon_rec = io.StringIO()
            with contextlib.redirect_stdout(mon_rec):
                rc_rec = scorecard_monitor.main([
                    '--ledger', str(ledger),
                    '--expect-department', 'platform',
                    '--json',
                ])
            self.assertEqual(rc_rec, 0)
            rec_report = json.loads(mon_rec.getvalue())
            self.assertEqual(rec_report['status'], 'GREEN')
            self.assertEqual(rec_report['departments'][0]['errorCount'], 3)
            self.assertEqual(rec_report['departments'][0]['consecutiveFailures'], 0)

            # Invalid ledger / empty department fails closed cleanly (exit 2, no traceback) on both scan-fail and scan-pass paths.
            bad_err_fail = io.StringIO()
            with contextlib.redirect_stderr(bad_err_fail):
                rc_double_fail = worm_guard.main([
                    '--repo', str(repo),
                    '--ref', 'refs/heads/missing',
                    '--scorecard-ledger', str(ledger),
                    '--department', '',
                ])
            self.assertEqual(rc_double_fail, 2)
            self.assertIn('could not record scorecard event', bad_err_fail.getvalue())

            bad_err_pass = io.StringIO()
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(bad_err_pass):
                rc_pass_bad_ledger = worm_guard.main([
                    '--repo', str(repo),
                    '--ref', 'HEAD',
                    '--scorecard-ledger', '',
                ])
            self.assertEqual(rc_pass_bad_ledger, 2)
            self.assertIn('ValueError', bad_err_pass.getvalue())

    def test_monitoring_doc_describes_schema_and_permission_validation_accurately(self) -> None:
        text = (REPO_ROOT / 'docs' / 'MONITORING.md').read_text(encoding='utf-8')
        self.assertNotIn('tamper-validated', text.lower())
        self.assertIn('schema- and permission-validated', text)
        self.assertIn('no cryptographic tamper-evidence', text)


if __name__ == '__main__':
    unittest.main()
