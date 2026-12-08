import argparse
import io
import os
import pathlib
import subprocess
import tempfile
import unittest
from unittest import mock

import worm_guard as guard


def _git(repo, *args, check=True, stdin=None):
    return subprocess.run(
        ['git', '-C', str(repo), *args],
        input=stdin,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=check,
    )


def _init_repo(root):
    _git(root, 'init', '-b', 'main')
    _git(root, 'config', 'user.name', 'Test User')
    _git(root, 'config', 'user.email', 'test@example.invalid')


def _commit_files(repo, files, message='commit'):
    for rel, content in files.items():
        target = repo / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(content, bytes):
            target.write_bytes(content)
        else:
            target.write_text(content, encoding='utf-8')
    _git(repo, 'add', '-A')
    _git(repo, 'commit', '-m', message)
    return _git(repo, 'rev-parse', 'HEAD').stdout.strip()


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
            zero = '0' * 40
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


if __name__ == '__main__':
    unittest.main()
