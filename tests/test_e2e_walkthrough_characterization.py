"""End-to-end walkthrough, negative-path, and boundary characterization tests."""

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

import install_worm_guard
import scorecard_monitor
import walkthrough_e2e
import worm_guard

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]


def _run_cli(argv: list[str]) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    try:
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = walkthrough_e2e.main(argv)
    except SystemExit as exc:
        rc = int(exc.code) if isinstance(exc.code, int) else 2
    return rc, out.getvalue(), err.getvalue()


class TestEndToEndWalkthrough(unittest.TestCase):
    def test_full_walkthrough_cli_round_trip_and_verify_report(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            report_path = root / 'reports' / 'walkthrough.json'

            rc_list, out_list, _ = _run_cli(['--list-scenarios', '--json'])
            self.assertEqual(rc_list, 0)
            listed = json.loads(out_list)['scenarios']
            self.assertEqual(len(listed), len(walkthrough_e2e.WALKTHROUGH_SCENARIOS))

            rc, out, err = _run_cli([
                '--output', str(report_path),
                '--now-utc', '2026-12-08T19:00:00Z',
                '--json',
            ])
            self.assertEqual(rc, 0, err)
            self.assertTrue(report_path.is_file())
            if os.name != 'nt':
                self.assertEqual(stat.S_IMODE(report_path.stat().st_mode), 0o600)

            payload = json.loads(out)
            self.assertEqual(payload['schemaVersion'], '1.0')
            self.assertEqual(payload['executedAtUtc'], '2026-12-08T19:00:00Z')
            self.assertEqual(payload['mode'], 'execute')
            self.assertEqual(payload['status'], 'PASS')
            self.assertEqual(payload['plannedCount'], len(walkthrough_e2e.WALKTHROUGH_SCENARIOS))
            self.assertEqual(payload['executedCount'], payload['plannedCount'])
            self.assertEqual(payload['passedCount'], payload['plannedCount'])
            self.assertEqual(payload['failedCount'], 0)
            self.assertEqual(payload['skippedCount'], 0)

            rc_verify, out_verify, err_verify = _run_cli(['--verify-report', str(report_path), '--json'])
            self.assertEqual(rc_verify, 0, err_verify)
            self.assertEqual(json.loads(out_verify), payload)

    def test_scenario_subset_deduplicates_and_runs_selected_only(self) -> None:
        rc, out, err = _run_cli([
            '--scenario', 'clean-scan',
            '--scenario', 'clean-scan',
            '--scenario', 'rule-matrix-characterization',
            '--json',
        ])
        self.assertEqual(rc, 0, err)
        payload = json.loads(out)
        self.assertEqual(payload['plannedCount'], 2)
        self.assertEqual(payload['passedCount'], 2)
        self.assertEqual([s['id'] for s in payload['scenarios']], ['clean-scan', 'rule-matrix-characterization'])

    def test_dry_run_mode_is_non_side_effecting(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            report_path = root / 'uncreated-dir' / 'dry-run-report.json'
            rc, out, err = _run_cli([
                '--dry-run',
                '--output', str(report_path),
                '--now-utc', '2026-12-08T19:05:00Z',
                '--json',
            ])
            self.assertEqual(rc, 0, err)
            self.assertFalse(report_path.exists())
            self.assertFalse(report_path.parent.exists())
            payload = json.loads(out)
            self.assertEqual(payload['mode'], 'dry-run')
            self.assertEqual(payload['status'], 'DRY_RUN')
            self.assertEqual(payload['executedCount'], 0)
            self.assertEqual(payload['passedCount'], 0)
            self.assertEqual(payload['failedCount'], 0)
            self.assertEqual(payload['skippedCount'], payload['plannedCount'])
            self.assertTrue(all(s['status'] == 'PLANNED' for s in payload['scenarios']))

            # Dry-run still fails closed if --output is a directory.
            dir_target = root / 'existing-dir'
            dir_target.mkdir()
            rc_dir, _, _ = _run_cli(['--dry-run', '--output', str(dir_target)])
            self.assertEqual(rc_dir, 2)

    def test_end_to_end_push_hook_restore_and_scorecard_lifecycle(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            repo = root / 'work'
            bare = root / 'remote.git'
            repo.mkdir()
            subprocess.run(['git', '-c', 'init.templateDir=', 'init', '--bare', '-q', str(bare)], check=True)
            subprocess.run(['git', '-c', 'init.templateDir=', '-C', str(repo), 'init', '-q', '-b', 'main'], check=True)
            subprocess.run(['git', '-C', str(repo), 'config', 'user.name', 'E2E User'], check=True)
            subprocess.run(['git', '-C', str(repo), 'config', 'user.email', 'e2e@example.invalid'], check=True)
            subprocess.run(['git', '-C', str(repo), 'config', 'commit.gpgsign', 'false'], check=True)
            subprocess.run(['git', '-C', str(repo), 'remote', 'add', 'origin', str(bare)], check=True)

            (repo / 'README.md').write_text('clean\n', encoding='utf-8')
            (repo / 'font.woff2').write_bytes(walkthrough_e2e.build_valid_woff2())
            subprocess.run(['git', '-C', str(repo), 'add', '.'], check=True)
            subprocess.run(['git', '-C', str(repo), 'commit', '-qm', 'clean commit'], check=True)

            hooks_dir = repo / '.git' / 'hooks'
            hooks_dir.mkdir(parents=True, exist_ok=True)
            legacy_hook = '#!/bin/sh\necho chained > legacy-marker.txt\n'
            hook_file = hooks_dir / 'pre-push'
            hook_file.write_text(legacy_hook, encoding='utf-8', newline='\n')
            hook_file.chmod(0o755)

            with contextlib.redirect_stdout(io.StringIO()):
                install_worm_guard.install(repo)
            snapshots = install_worm_guard.list_backups(repo)
            self.assertEqual(len(snapshots), 1)
            self.assertTrue(snapshots[0]['valid'])

            clean_push = subprocess.run(['git', '-C', str(repo), 'push', 'origin', 'HEAD:refs/heads/clean'], capture_output=True)
            self.assertEqual(clean_push.returncode, 0, clean_push.stderr.decode(errors='replace'))
            self.assertEqual((repo / 'legacy-marker.txt').read_text(encoding='utf-8').strip(), 'chained')

            (repo / 'bad.woff2').write_bytes(b'disguised payload')
            subprocess.run(['git', '-C', str(repo), 'add', 'bad.woff2'], check=True)
            subprocess.run(['git', '-C', str(repo), 'commit', '-qm', 'bad commit'], check=True)
            bad_push = subprocess.run(['git', '-C', str(repo), 'push', 'origin', 'HEAD:refs/heads/blocked'], capture_output=True)
            self.assertNotEqual(bad_push.returncode, 0)
            remote_refs = subprocess.check_output(['git', '--git-dir', str(bare), 'for-each-ref', '--format=%(refname)'])
            self.assertNotIn(b'blocked', remote_refs)

            ledger = root / 'ledger.json'
            with contextlib.redirect_stdout(io.StringIO()):
                rc_blocked = worm_guard.main(['--repo', str(repo), '--ref', 'HEAD', '--scorecard-ledger', str(ledger), '--department', 'web'])
            self.assertEqual(rc_blocked, 1)
            events = scorecard_monitor.load_scorecard_ledger(ledger)
            self.assertEqual(len(events), 1)
            self.assertEqual(events[0].status, 'BLOCKED')

            install_worm_guard.restore_backup(repo, snapshot_id=snapshots[0]['snapshotId'])
            self.assertEqual(hook_file.read_text(encoding='utf-8'), legacy_hook)


class TestWalkthroughBoundsPartialFailureAndNegativePaths(unittest.TestCase):
    def test_configured_bounds_and_caps_fail_closed(self) -> None:
        # Invalid config types and calendar/ASCII date edge cases
        invalid_configs = (
            {'dry_run': 'yes'},
            {'fail_fast': 1},
            {'strict_permissions': 'true'},
            {'max_scenarios': True},
            {'max_scenarios': 0},
            {'max_scenarios': walkthrough_e2e.MAX_SCENARIOS_CAP + 1},
            {'max_report_bytes': False},
            {'max_report_bytes': 100},
            {'max_report_bytes': walkthrough_e2e.MAX_REPORT_BYTES_CAP + 1},
            {'now_utc': '0000-01-01T00:00:00Z'},
            {'now_utc': '2026-02-30T10:00:00Z'},
            {'now_utc': '٢٠٢٦-12-08T10:00:00Z'},
        )
        for kwargs in invalid_configs:
            with self.subTest(kwargs=kwargs):
                with self.assertRaises(ValueError):
                    walkthrough_e2e.WalkthroughConfig(**kwargs)  # type: ignore[arg-type]

        # CLI --max-scenarios cap fails closed with exit 2
        rc_cap, _, err_cap = _run_cli(['--max-scenarios', '2'])
        self.assertEqual(rc_cap, 2)
        self.assertIn('QuotaExceededError', err_cap)

        # CLI --max-report-bytes cap fails closed without clobbering existing file
        with tempfile.TemporaryDirectory() as td:
            target = pathlib.Path(td) / 'existing.json'
            target.write_text('sentinel\n', encoding='utf-8')
            rc_size, _, err_size = _run_cli([
                '--scenario', 'clean-scan',
                '--max-report-bytes', '256',
                '--output', str(target),
            ])
            self.assertEqual(rc_size, 2)
            self.assertIn('QuotaExceededError', err_size)
            self.assertEqual(target.read_text(encoding='utf-8'), 'sentinel\n')

    def test_partial_failure_isolation_and_fail_fast(self) -> None:
        leaked_dirs: list[pathlib.Path] = []

        def ok_one(_root: pathlib.Path) -> tuple[int, str]:
            return 2, 'ok one'

        def boom(root: pathlib.Path) -> tuple[int, str]:
            leaked_dirs.append(root)
            (root / 'temp.txt').write_text('scratch', encoding='utf-8')
            raise RuntimeError('simulated scenario failure')

        def ok_two(_root: pathlib.Path) -> tuple[int, str]:
            return 3, 'ok two'

        registry = (
            walkthrough_e2e.WalkthroughScenario('step-one', 'Step One', ok_one),
            walkthrough_e2e.WalkthroughScenario('step-two', 'Step Two', boom),
            walkthrough_e2e.WalkthroughScenario('step-three', 'Step Three', ok_two),
        )

        # Partial failure recovery: fail_fast=False isolates failure and runs step-three
        rep_continue = walkthrough_e2e.run_walkthrough(walkthrough_e2e.WalkthroughConfig(fail_fast=False), registry=registry)
        self.assertEqual(rep_continue['status'], 'FAIL')
        self.assertEqual(rep_continue['executedCount'], 3)
        self.assertEqual(rep_continue['passedCount'], 2)
        self.assertEqual(rep_continue['failedCount'], 1)
        self.assertEqual(rep_continue['skippedCount'], 0)
        self.assertEqual([s['status'] for s in rep_continue['scenarios']], ['PASS', 'FAIL', 'PASS'])  # type: ignore[index]
        self.assertTrue(leaked_dirs and not leaked_dirs[-1].exists())

        # fail_fast=True stops after step-two and marks step-three SKIPPED
        rep_fast = walkthrough_e2e.run_walkthrough(walkthrough_e2e.WalkthroughConfig(fail_fast=True), registry=registry)
        self.assertEqual(rep_fast['status'], 'FAIL')
        self.assertEqual(rep_fast['executedCount'], 2)
        self.assertEqual(rep_fast['passedCount'], 1)
        self.assertEqual(rep_fast['failedCount'], 1)
        self.assertEqual(rep_fast['skippedCount'], 1)
        self.assertEqual([s['status'] for s in rep_fast['scenarios']], ['PASS', 'FAIL', 'SKIPPED'])  # type: ignore[index]

        # Verifying a valid FAIL report returns exit 1 (not 0 and not 2)
        with tempfile.TemporaryDirectory() as td:
            fail_path = pathlib.Path(td) / 'fail-report.json'
            walkthrough_e2e.write_walkthrough_report(fail_path, rep_fast)
            rc_ver, _, _ = _run_cli(['--verify-report', str(fail_path)])
            self.assertEqual(rc_ver, 1)

    def test_negative_ids_containment_malformed_json_and_permission_denials(self) -> None:
        for bad_id in ('', ' clean-scan', 'CLEAN', '../escape', 'a/b', '__proto__', 'constructor', 'prototype', 123):
            with self.subTest(bad_id=bad_id):
                with self.assertRaises(ValueError):
                    walkthrough_e2e.validate_scenario_id(bad_id)

        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            for bad_rel in ('../outside.txt', '/etc/passwd', '.', 'a\x00b', ''):
                with self.subTest(bad_rel=bad_rel):
                    with self.assertRaises(ValueError):
                        walkthrough_e2e._resolve_within(root, bad_rel)

            # Malformed, duplicate-key, prototype-key, and contradictory report payloads fail closed (exit 2)
            bad_reports = {
                'syntax.json': '{broken json',
                'list.json': '[]',
                'dup.json': '{"schemaVersion":"1.0","schemaVersion":"1.0"}',
                'proto.json': '{"schemaVersion":"1.0","__proto__":{},"executedAtUtc":"2026-12-08T10:00:00Z"}',
                'bad-date.json': json.dumps({
                    'schemaVersion': '1.0', 'executedAtUtc': '0000-01-01T00:00:00Z', 'mode': 'execute',
                    'status': 'PASS', 'plannedCount': 0, 'executedCount': 0, 'passedCount': 0, 'failedCount': 0,
                    'skippedCount': 0, 'scenarios': [],
                }),
                'forged-pass.json': json.dumps({
                    'schemaVersion': '1.0', 'executedAtUtc': '2026-12-08T10:00:00Z', 'mode': 'execute',
                    'status': 'PASS', 'plannedCount': 1, 'executedCount': 1, 'passedCount': 0, 'failedCount': 1,
                    'skippedCount': 0, 'scenarios': [
                        {'id': 'clean-scan', 'title': 'x', 'status': 'FAIL', 'assertionsPassed': 0, 'detail': 'fail'},
                    ],
                }),
                'tally-mismatch.json': json.dumps({
                    'schemaVersion': '1.0', 'executedAtUtc': '2026-12-08T10:00:00Z', 'mode': 'execute',
                    'status': 'PASS', 'plannedCount': 1, 'executedCount': 1, 'passedCount': 1, 'failedCount': 0,
                    'skippedCount': 0, 'scenarios': [
                        {'id': 'clean-scan', 'title': 'x', 'status': 'FAIL', 'assertionsPassed': 0, 'detail': 'tampered'},
                    ],
                }),
            }
            for name, content in bad_reports.items():
                p = root / name
                p.write_text(content, encoding='utf-8')
                with self.subTest(report=name):
                    rc, _, _ = _run_cli(['--verify-report', str(p)])
                    self.assertEqual(rc, 2)

            # Missing report and conflicting flags exit 2
            rc_miss, _, _ = _run_cli(['--verify-report', str(root / 'missing.json')])
            self.assertEqual(rc_miss, 2)
            rc_conflict, _, _ = _run_cli(['--verify-report', str(root / 'syntax.json'), '--dry-run'])
            self.assertEqual(rc_conflict, 2)
            rc_unknown, _, _ = _run_cli(['--scenario', 'does-not-exist'])
            self.assertEqual(rc_unknown, 2)

            if os.name != 'nt':
                real_file = root / 'real.json'
                real_file.write_text('{}', encoding='utf-8')
                symlink_path = root / 'link.json'
                symlink_path.symlink_to(real_file)
                with self.assertRaises(worm_guard.AccessDeniedError):
                    walkthrough_e2e.load_walkthrough_report(symlink_path)
                rc_sym, _, _ = _run_cli(['--dry-run', '--output', str(symlink_path)])
                self.assertEqual(rc_sym, 2)

                world_dir = root / 'world-writable'
                world_dir.mkdir()
                world_dir.chmod(0o777)
                try:
                    rc_ww, _, _ = _run_cli(['--scenario', 'clean-scan', '--output', str(world_dir / 'rep.json')])
                    self.assertEqual(rc_ww, 2)
                finally:
                    world_dir.chmod(0o700)


class TestRuleAndCliCharacterization(unittest.TestCase):
    def test_detection_rule_boundaries_and_false_positive_controls(self) -> None:
        # Exact threshold characterization for build config length, concealed whitespace, and Unicode runs
        self.assertEqual(worm_guard.inspect('vite.config.ts', b'a' * 1000), [])
        self.assertIn('oversized build-config line requires security review', worm_guard.inspect('vite.config.ts', b'a' * 1001))

        self.assertEqual(worm_guard.inspect('webpack.config.js', b'x' + b' ' * 199 + b'y'), [])
        self.assertIn('dynamic execution or concealed append in build config', worm_guard.inspect('webpack.config.js', b'x' + b' ' * 200 + b'y'))

        vs = chr(0xE0100).encode('utf-8')
        self.assertEqual(worm_guard.inspect('index.ts', vs * 15), [])
        self.assertIn('hidden Unicode payload sequence', worm_guard.inspect('index.ts', vs * 16))

        # Non-launch documentation mentioning node + woff2 must not trigger font-as-code
        self.assertEqual(worm_guard.inspect('docs/notes.md', b'node loads example.woff2 in docs'), [])
        # Launch script mentioning node + woff2 MUST trigger font-as-code
        self.assertIn('executable configuration references a font as code', worm_guard.inspect('scripts/run.sh', b'node example.woff2'))

        # Valid container fixtures across WOFF, WOFF2, TTF, and EOT stay clean
        self.assertEqual(worm_guard.inspect('f.woff', walkthrough_e2e.build_valid_woff()), [])
        self.assertEqual(worm_guard.inspect('f.woff2', walkthrough_e2e.build_valid_woff2()), [])
        self.assertEqual(worm_guard.inspect('f.ttf', walkthrough_e2e.build_valid_ttf()), [])
        self.assertEqual(worm_guard.inspect('f.eot', walkthrough_e2e.build_valid_eot()), [])


if __name__ == '__main__':
    unittest.main()
