"""Input validation and silence/error alert rules for offline department scorecards."""

from __future__ import annotations

import unittest

import scorecard_monitor
import worm_guard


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


if __name__ == '__main__':
    unittest.main()
