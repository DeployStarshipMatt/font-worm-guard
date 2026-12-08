"""Unit and integration tests for offline department scorecards and silence alerts."""

from __future__ import annotations

import contextlib
import io
import json
import os
import pathlib
import subprocess
import tempfile
import unittest

import scorecard_monitor
import worm_guard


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

        with self.assertRaises(ValueError):
            scorecard_monitor.build_department_scorecard([], max_silence_seconds=0)
        with self.assertRaises(ValueError):
            scorecard_monitor.build_department_scorecard([], max_consecutive_failures=True)  # type: ignore[arg-type]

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

            with contextlib.redirect_stderr(io.StringIO()):
                rc_missing = scorecard_monitor.main(['--ledger', str(root / 'missing.json')])
            self.assertEqual(rc_missing, 2)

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


if __name__ == '__main__':
    unittest.main()
