import io
import os
import pathlib
import stat
import subprocess
import tempfile
import unittest
from unittest import mock

import install_worm_guard as installer
import worm_guard as guard


def _git(repo, *args):
    return subprocess.run(
        ['git', '-C', str(repo), *args],
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=True,
    )


def _init_repo(root):
    _git(root, 'init', '-b', 'main')
    _git(root, 'config', 'user.name', 'Test User')
    _git(root, 'config', 'user.email', 'test@example.invalid')


def _commit_file(repo, name='a.txt', content='ok'):
    target = repo / name
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, encoding='utf-8')
    _git(repo, 'add', '-A')
    _git(repo, 'commit', '-m', f'add {name}')
    return _git(repo, 'rev-parse', 'HEAD').stdout.strip()


class AccessControlTests(unittest.TestCase):
    def test_access_policy_validates_prefixes_and_authorizes_refs(self):
        with self.assertRaises(ValueError):
            guard.AccessPolicy(allowed_ref_prefixes=('main',))
        with self.assertRaises(ValueError):
            guard.AccessPolicy(denied_ref_prefixes=('refs/heads/bad branch',))

        policy = guard.AccessPolicy(
            allowed_ref_prefixes=('refs/heads/feat/', 'refs/heads/main'),
            denied_ref_prefixes=('refs/heads/release/', 'refs/heads/feat/locked'),
        )
        policy.authorize_ref('refs/heads/main')
        policy.authorize_ref('refs/heads/feat/ok')
        with self.assertRaises(guard.AccessDeniedError):
            policy.authorize_ref('refs/heads/release/v1')
        with self.assertRaises(guard.AccessDeniedError):
            policy.authorize_ref('refs/heads/feat/locked/sub')
        with self.assertRaises(guard.AccessDeniedError):
            policy.authorize_ref('refs/tags/v1.0.0')

    def test_pre_push_cli_enforces_ref_access_policy(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = pathlib.Path(tmp)
            _init_repo(repo)
            sha = _commit_file(repo)
            zero = '0' * 40

            allowed_in = io.StringIO(f'refs/heads/main {sha} refs/heads/main {zero}\n')
            with mock.patch('sys.stdin', allowed_in):
                rc_ok = guard.main(['--repo', str(repo), '--pre-push', '--allow-ref-prefix', 'refs/heads/main'])
            self.assertEqual(rc_ok, 0)

            denied_in = io.StringIO(f'refs/heads/release/prod {sha} refs/heads/release/prod {zero}\n')
            stderr = io.StringIO()
            with mock.patch('sys.stdin', denied_in), mock.patch('sys.stderr', stderr):
                rc_denied = guard.main([
                    '--repo', str(repo),
                    '--pre-push',
                    '--deny-ref-prefix', 'refs/heads/release/',
                ])
            self.assertEqual(rc_denied, 2)
            self.assertIn('AccessDeniedError', stderr.getvalue())

    def test_installer_and_strict_permissions_refuse_world_writable_paths(self):
        if os.name != 'posix':
            return
        with tempfile.TemporaryDirectory() as tmp:
            repo = pathlib.Path(tmp)
            _init_repo(repo)
            _commit_file(repo)
            hook = installer.install(repo)
            scanner = repo / '.git' / 'font-worm-guard.py'
            self.assertEqual(stat.S_IMODE(hook.stat().st_mode) & stat.S_IWOTH, 0)
            self.assertEqual(stat.S_IMODE(scanner.stat().st_mode) & stat.S_IWOTH, 0)

            rc_strict_ok = guard.main(['--repo', str(repo), '--ref', 'HEAD', '--strict-permissions'])
            self.assertEqual(rc_strict_ok, 0)

            if os.name != 'posix':
                return  # mode bits are not a permission signal on Windows; see test_world_writable_check_is_posix_only
            hooks_dir = hook.parent
            old_mode = stat.S_IMODE(hooks_dir.stat().st_mode)
            try:
                hooks_dir.chmod(0o777)
                with self.assertRaises(ValueError):
                    installer.install(repo)
                stderr = io.StringIO()
                with mock.patch('sys.stderr', stderr):
                    rc_strict_bad = guard.main(['--repo', str(repo), '--ref', 'HEAD', '--strict-permissions'])
                self.assertEqual(rc_strict_bad, 2)
                self.assertIn('AccessDeniedError', stderr.getvalue())
            finally:
                hooks_dir.chmod(old_mode)


    def test_world_writable_check_is_posix_only(self):
        """Windows reports 0o777 for every writable path; the mode check must not refuse it there."""
        with tempfile.TemporaryDirectory() as td:
            target = pathlib.Path(td) / 'repo'
            target.mkdir()
            target.chmod(0o777)
            try:
                with mock.patch.object(guard, '_POSIX_MODE_BITS', True), mock.patch.object(installer, '_POSIX_MODE_BITS', True):
                    with self.assertRaises(guard.AccessDeniedError):
                        guard.verify_safe_permissions(target, 'repository directory')
                    with self.assertRaises(ValueError):
                        installer._check_not_world_writable(target, 'repository directory')
                with mock.patch.object(guard, '_POSIX_MODE_BITS', False), mock.patch.object(installer, '_POSIX_MODE_BITS', False):
                    guard.verify_safe_permissions(target, 'repository directory')
                    installer._check_not_world_writable(target, 'repository directory')
            finally:
                target.chmod(0o700)
        self.assertEqual(guard._POSIX_MODE_BITS, os.name == 'posix')
        self.assertEqual(installer._POSIX_MODE_BITS, os.name == 'posix')

    def test_refuses_hooks_under_symlinked_parent_directory(self):
        if os.name != 'posix':
            return
        with tempfile.TemporaryDirectory() as tmp:
            base = pathlib.Path(tmp)
            repo = base / 'repo'
            repo.mkdir()
            _init_repo(repo)
            _commit_file(repo)

            real_parent = base / 'real-hooks-parent'
            (real_parent / 'hooks').mkdir(parents=True)
            linked_parent = base / 'linked-hooks-parent'
            try:
                linked_parent.symlink_to(real_parent, target_is_directory=True)
            except OSError:
                self.skipTest('symlinks not supported in environment')

            redirected_hooks = linked_parent / 'hooks'
            _git(repo, 'config', 'core.hooksPath', str(redirected_hooks))

            with self.assertRaises(ValueError):
                installer.install(repo)

            stderr = io.StringIO()
            with mock.patch('sys.stderr', stderr):
                rc = guard.main(['--repo', str(repo), '--ref', 'HEAD', '--strict-permissions'])
            self.assertEqual(rc, 2)
            self.assertIn('AccessDeniedError', stderr.getvalue())

if __name__ == '__main__':
    unittest.main()
