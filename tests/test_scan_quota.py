import argparse
import io
import pathlib
import tempfile
import unittest
from unittest import mock

import worm_guard as guard
try:
    from tests._git_repo_fixtures import commit_files, init_repo, run_git
except ModuleNotFoundError:  # unittest discover -s tests puts tests/ itself on sys.path
    from _git_repo_fixtures import commit_files, init_repo, run_git


ZERO_OID = '0' * 40


def _init_repo(root):
    init_repo(root, user_name='Test User', user_email='test@example.invalid', initial_branch='main')


def _commit_files(repo, files, message='commit'):
    return commit_files(repo, files, message)


def _run_main(argv, stdin_text=None):
    """Run the scanner CLI in-process and return (exit code, captured stderr)."""
    stderr = io.StringIO()
    with mock.patch('sys.stderr', stderr), mock.patch('sys.stdout', io.StringIO()):
        if stdin_text is None:
            rc = guard.main(argv)
        else:
            with mock.patch('sys.stdin', io.StringIO(stdin_text)):
                rc = guard.main(argv)
    return rc, stderr.getvalue()


class ScanQuotaTests(unittest.TestCase):
    def test_scan_quota_validates_positive_integers(self):
        defaults = guard.ScanQuota()
        self.assertGreater(defaults.max_commits, 0)
        self.assertGreater(defaults.max_blob_bytes, 0)
        for field in ('max_commits', 'max_blobs', 'max_blob_bytes', 'max_total_bytes', 'max_ref_lines'):
            for bad in (0, -5, True):
                with self.subTest(field=field, bad=bad):
                    with self.assertRaises(ValueError):
                        guard.ScanQuota(**{field: bad})
        self.assertEqual(guard.parse_positive_int('12'), 12)
        with self.assertRaises(argparse.ArgumentTypeError):
            guard.parse_positive_int('0')
        with self.assertRaises(argparse.ArgumentTypeError):
            guard.parse_positive_int('abc')

    def test_outgoing_enforces_ref_and_commit_quotas(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = pathlib.Path(tmp)
            _init_repo(repo)
            c1 = _commit_files(repo, {'a.txt': 'one'}, 'c1')
            c2 = _commit_files(repo, {'b.txt': 'two'}, 'c2')
            zero = ZERO_OID
            too_many_refs = [f'refs/heads/b1 {c1} refs/heads/b1 {zero}', f'refs/heads/b2 {c2} refs/heads/b2 {zero}']
            with self.assertRaises(guard.QuotaExceededError):
                guard.outgoing(repo, too_many_refs, quota=guard.ScanQuota(max_ref_lines=1))
            with self.assertRaises(guard.QuotaExceededError):
                guard.outgoing(repo, [f'refs/heads/main {c2} refs/heads/main {zero}'], quota=guard.ScanQuota(max_commits=1))
            kept = guard.outgoing(repo, ['\n', f'refs/heads/main {c2} refs/heads/main {c1}'], quota=guard.ScanQuota(max_ref_lines=1, max_commits=1))
            self.assertEqual(kept, {c2})

    def test_scan_commits_blocks_oversized_blobs_and_counts_fail_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = pathlib.Path(tmp)
            _init_repo(repo)
            c1 = _commit_files(repo, {'small.txt': 'ok', 'large.bin': b'A' * 64}, 'blobs')
            c2 = _commit_files(repo, {'third.txt': b'B' * 40}, 'more')

            with self.assertRaises(guard.QuotaExceededError):
                guard.scan_commits(repo, {c1, c2}, quota=guard.ScanQuota(max_commits=1))
            with self.assertRaises(guard.QuotaExceededError):
                guard.scan_commits(repo, {c1}, quota=guard.ScanQuota(max_blobs=1))
            with self.assertRaises(guard.QuotaExceededError):
                guard.scan_commits(repo, {c1}, quota=guard.ScanQuota(max_blob_bytes=32))
            with self.assertRaises(guard.QuotaExceededError):
                guard.scan_commits(repo, {c1, c2}, quota=guard.ScanQuota(max_blob_bytes=100, max_total_bytes=80))

            findings, count = guard.scan_commits(
                repo,
                {c2},
                quota=guard.ScanQuota(max_commits=1, max_blobs=3, max_blob_bytes=64, max_total_bytes=200),
            )
            self.assertEqual(findings, [])
            self.assertEqual(count, 3)

    def test_cli_flags_enforce_quotas_and_reject_invalid_values(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = pathlib.Path(tmp)
            _init_repo(repo)
            _commit_files(repo, {'file1.txt': 'hello', 'file2.txt': 'world!' * 20}, 'c1')

            rc_ok = guard.main(['--repo', str(repo), '--ref', 'HEAD', '--max-blobs', '2', '--max-blob-bytes', '256', '--max-total-bytes', '512'])
            self.assertEqual(rc_ok, 0)

            stderr = io.StringIO()
            with mock.patch('sys.stderr', stderr):
                rc_blob = guard.main(['--repo', str(repo), '--ref', 'HEAD', '--max-blob-bytes', '20'])
            self.assertEqual(rc_blob, 2)
            self.assertIn('QuotaExceededError', stderr.getvalue())

            with self.assertRaises(SystemExit) as ctx:
                with mock.patch('sys.stderr', io.StringIO()):
                    guard.main(['--repo', str(repo), '--max-commits', '0'])
            self.assertEqual(ctx.exception.code, 2)


class ScanQuotaCliModeTests(unittest.TestCase):
    """Quota flags must fail closed (exit 2) in every CLI scan mode, not only --ref."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.repo = pathlib.Path(self.tmp.name)
        _init_repo(self.repo)
        self.c1 = _commit_files(self.repo, {'one.txt': 'one'}, 'c1')
        self.c2 = _commit_files(self.repo, {'two.txt': 'two'}, 'c2')
        self.c3 = _commit_files(self.repo, {'three.txt': 'three'}, 'c3')

    def tearDown(self):
        self.tmp.cleanup()

    def test_all_refs_mode_enforces_ref_quota(self):
        run_git(self.repo, 'branch', 'side', self.c2)
        base = ['--repo', str(self.repo), '--all-refs']

        rc, err = _run_main([*base, '--max-ref-lines', '1'])
        self.assertEqual(rc, 2)
        self.assertIn('QuotaExceededError', err)

        rc, err = _run_main([*base, '--max-ref-lines', '2'])
        self.assertEqual(rc, 0, err)

    def test_range_mode_enforces_commit_quota(self):
        base = ['--repo', str(self.repo), '--ref', self.c3, '--base', self.c1]

        rc, err = _run_main([*base, '--max-commits', '1'])
        self.assertEqual(rc, 2)
        self.assertIn('QuotaExceededError', err)

        rc, err = _run_main([*base, '--max-commits', '2'])
        self.assertEqual(rc, 0, err)

    def test_pre_push_mode_enforces_ref_and_commit_quotas(self):
        argv = ['--repo', str(self.repo), '--pre-push']
        two_refs = (
            f'refs/heads/main {self.c3} refs/heads/main {self.c2}\n'
            f'refs/heads/side {self.c2} refs/heads/side {self.c1}\n'
        )
        rc, err = _run_main([*argv, '--max-ref-lines', '1'], stdin_text=two_refs)
        self.assertEqual(rc, 2)
        self.assertIn('QuotaExceededError', err)

        new_branch = f'refs/heads/main {self.c3} refs/heads/main {ZERO_OID}\n'
        rc, err = _run_main([*argv, '--max-commits', '2'], stdin_text=new_branch)
        self.assertEqual(rc, 2)
        self.assertIn('QuotaExceededError', err)

        rc, err = _run_main([*argv, '--max-ref-lines', '2', '--max-commits', '2'], stdin_text=two_refs)
        self.assertEqual(rc, 0, err)

    def test_pre_push_quota_breach_is_audited_as_denied(self):
        audit_log = pathlib.Path(self.tmp.name) / 'audit.jsonl'
        new_branch = f'refs/heads/main {self.c3} refs/heads/main {ZERO_OID}\n'
        rc, _ = _run_main(
            ['--repo', str(self.repo), '--pre-push', '--max-commits', '1', '--audit-log', str(audit_log)],
            stdin_text=new_branch,
        )
        self.assertEqual(rc, 2)
        records = [line for line in audit_log.read_text(encoding='utf-8').splitlines() if line.strip()]
        self.assertEqual(len(records), 1)
        self.assertIn('"scan.quota_exceeded"', records[0])
        self.assertIn('"DENIED"', records[0])

    def test_all_refs_cannot_be_combined_with_pre_push_or_base(self):
        for extra in (['--pre-push'], ['--base', self.c1]):
            with self.subTest(extra=extra):
                with self.assertRaises(SystemExit) as ctx:
                    _run_main(['--repo', str(self.repo), '--all-refs', *extra])
                self.assertEqual(ctx.exception.code, 2)


if __name__ == '__main__':
    unittest.main()
