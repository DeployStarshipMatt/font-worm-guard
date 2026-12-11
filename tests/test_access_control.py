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


def _make_world_writable(path):
    if os.name == 'nt':
        subprocess.run(['icacls', str(path), '/grant', '*S-1-1-0:(OI)(CI)(M)'], check=True, capture_output=True)
    else:
        path.chmod(0o777)


def _undo_world_writable(path, old_mode):
    if os.name == 'nt':
        subprocess.run(['icacls', str(path), '/remove:g', '*S-1-1-0'], check=True, capture_output=True)
    else:
        path.chmod(old_mode)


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
        with tempfile.TemporaryDirectory() as tmp:
            repo = pathlib.Path(tmp)
            _init_repo(repo)
            _commit_file(repo)
            hook = installer.install(repo)
            scanner = repo / '.git' / 'font-worm-guard.py'
            if os.name == 'posix':  # Windows reports 0o666 for every writable file; the ACL is checked below
                self.assertEqual(stat.S_IMODE(hook.stat().st_mode) & stat.S_IWOTH, 0)
                self.assertEqual(stat.S_IMODE(scanner.stat().st_mode) & stat.S_IWOTH, 0)

            rc_strict_ok = guard.main(['--repo', str(repo), '--ref', 'HEAD', '--strict-permissions'])
            self.assertEqual(rc_strict_ok, 0)

            hooks_dir = hook.parent
            old_mode = stat.S_IMODE(hooks_dir.stat().st_mode)
            try:
                _make_world_writable(hooks_dir)
                with self.assertRaises(ValueError):
                    installer.install(repo)
                stderr = io.StringIO()
                with mock.patch('sys.stderr', stderr):
                    rc_strict_bad = guard.main(['--repo', str(repo), '--ref', 'HEAD', '--strict-permissions'])
                self.assertEqual(rc_strict_bad, 2)
                self.assertIn('AccessDeniedError', stderr.getvalue())
            finally:
                _undo_world_writable(hooks_dir, old_mode)

    def test_windows_acl_classifier_detects_broad_write_grants(self):
        allow, deny, inherit_only = 0, 1, 0x08
        write_data, read_only, generic_write = 0x00000002, 0x001200A9, 0x40000000
        for sid in ('S-1-1-0', 'S-1-5-7', 'S-1-5-11', 'S-1-5-32-545', 'S-1-5-32-546'):
            with self.subTest(sid=sid):
                self.assertTrue(guard._windows_acl_has_world_write([(allow, 0, write_data, sid)]))
                self.assertTrue(guard._windows_acl_has_world_write([(allow, 0, generic_write, sid)]))
                self.assertFalse(guard._windows_acl_has_world_write([(allow, 0, read_only, sid)]))
                self.assertFalse(guard._windows_acl_has_world_write([(allow, inherit_only, write_data, sid)]))
                self.assertFalse(guard._windows_acl_has_world_write([(deny, 0, write_data, sid)]))
        owner_only = [(allow, 0, 0x001F01FF, 'S-1-5-18'), (allow, 0, 0x001F01FF, 'S-1-5-32-544'),
                      (allow, 0, 0x001F01FF, 'S-1-5-21-1-2-3-1000')]
        self.assertFalse(guard._windows_acl_has_world_write(owner_only))
        self.assertTrue(guard._windows_acl_has_world_write(owner_only + [(allow, 0x10, 0x001301BF, 'S-1-5-11')]))
        with self.assertRaises(ValueError):
            guard._windows_acl_has_world_write([(5, 0, write_data, None)])

    def test_windows_branch_refuses_broad_write_acl_and_accepts_owner_only_acl(self):
        everyone_write = [(0, 0, 0x001F01FF, 'S-1-5-18'), (0, 0, 0x00000002, 'S-1-1-0')]
        owner_only = [(0, 0, 0x001F01FF, 'S-1-5-18'), (0, 0, 0x001F01FF, 'S-1-5-21-1-2-3-1000')]
        with tempfile.TemporaryDirectory() as td:
            target = pathlib.Path(td)
            with mock.patch.object(guard, '_POSIX_MODE_BITS', False), mock.patch.object(installer, '_POSIX_MODE_BITS', False):
                with mock.patch.object(guard, '_windows_acl_aces', return_value=everyone_write):
                    with self.assertRaisesRegex(guard.AccessDeniedError, 'Windows ACL'):
                        guard.verify_safe_permissions(target, 'repository directory')
                    with self.assertRaisesRegex(ValueError, 'Windows ACL'):
                        installer._check_not_world_writable(target, 'repository directory')
                with mock.patch.object(guard, '_windows_acl_aces', return_value=owner_only):
                    guard.verify_safe_permissions(target, 'repository directory')
                    installer._check_not_world_writable(target, 'repository directory')

    def test_windows_permission_checks_fail_closed_when_acl_unreadable(self):
        with tempfile.TemporaryDirectory() as td:
            target = pathlib.Path(td)
            for error in (OSError('access denied'), ValueError('unsupported object ACE type 5')):
                with self.subTest(error=error), mock.patch.object(guard, '_POSIX_MODE_BITS', False), \
                        mock.patch.object(installer, '_POSIX_MODE_BITS', False), \
                        mock.patch.object(guard, '_windows_acl_aces', side_effect=error):
                    with self.assertRaisesRegex(guard.AccessDeniedError, 'Cannot verify permissions'):
                        guard.verify_safe_permissions(target, 'repository directory')
                    with self.assertRaisesRegex(ValueError, 'Cannot verify permissions'):
                        installer._check_not_world_writable(target, 'repository directory')

    def test_mode_bits_are_used_only_on_posix(self):
        self.assertEqual(guard._POSIX_MODE_BITS, os.name == 'posix')
        self.assertEqual(installer._POSIX_MODE_BITS, os.name == 'posix')
        if os.name != 'nt':
            with self.assertRaises(OSError):
                guard._windows_acl_aces(pathlib.Path('.'))

    @unittest.skipUnless(os.name == 'nt', 'reads a real Windows ACL')
    def test_windows_real_acl_owner_only_accepted_and_everyone_write_refused(self):
        with tempfile.TemporaryDirectory() as td:
            target = pathlib.Path(td) / 'repo'
            target.mkdir()
            guard.verify_safe_permissions(target, 'repository directory')
            installer._check_not_world_writable(target, 'repository directory')
            subprocess.run(['icacls', str(target), '/grant', '*S-1-5-11:(OI)(CI)(IO)(M)'], check=True, capture_output=True)
            guard.verify_safe_permissions(target, 'repository directory')
            subprocess.run(['icacls', str(target), '/grant', '*S-1-1-0:(W)'], check=True, capture_output=True)
            with self.assertRaisesRegex(guard.AccessDeniedError, 'Windows ACL'):
                guard.verify_safe_permissions(target, 'repository directory')
            with self.assertRaisesRegex(ValueError, 'Windows ACL'):
                installer._check_not_world_writable(target, 'repository directory')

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
