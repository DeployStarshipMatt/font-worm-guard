"""Tests for the optional offline installer role policy (authentication and role-based authorization)."""

import contextlib
import io
import json
import os
import pathlib
import stat
import tempfile
import unittest
from unittest import mock

import audit_trail
import install_worm_guard as installer
import rbac_policy
import worm_guard

try:
    from tests._backup_fixtures import _init_repo
except ImportError:  # running this file directly from tests/
    from _backup_fixtures import _init_repo


def _write_policy(directory, members, *, mode=0o600, raw=None):
    path = pathlib.Path(directory) / 'roles.json'
    text = raw if raw is not None else json.dumps({'version': 1, 'members': members})
    path.write_text(text, encoding='utf-8')
    os.chmod(path, mode)
    return path


class RoleMatrixTests(unittest.TestCase):
    def test_roles_are_strictly_nested(self):
        viewer = rbac_policy.ROLE_ACTIONS['viewer']
        operator = rbac_policy.ROLE_ACTIONS['operator']
        admin = rbac_policy.ROLE_ACTIONS['admin']
        self.assertEqual(viewer, {'backup.list', 'backup.verify'})
        self.assertTrue(viewer < operator < admin)
        self.assertNotIn('backup.restore', operator)
        self.assertIn('backup.restore', admin)

    def test_authorize_action_allows_and_denies_by_role(self):
        members = {'alice': 'admin', 'bob': 'viewer', 'carol': 'operator'}
        self.assertEqual(rbac_policy.authorize_action(members, 'alice', 'backup.restore'), 'admin')
        self.assertEqual(rbac_policy.authorize_action(members, 'carol', 'hook.install'), 'operator')
        self.assertEqual(rbac_policy.authorize_action(members, 'bob', 'backup.verify'), 'viewer')
        for user, action in (('bob', 'hook.install'), ('bob', 'backup.restore'), ('carol', 'backup.restore'), ('mallory', 'backup.list')):
            with self.subTest(user=user, action=action), self.assertRaises(worm_guard.AccessDeniedError):
                rbac_policy.authorize_action(members, user, action)
        with self.assertRaises(rbac_policy.RolePolicyError):
            rbac_policy.authorize_action(members, 'alice', 'repo.delete')
        with self.assertRaises(worm_guard.AccessDeniedError):
            rbac_policy.authorize_action(members, None, 'backup.list')

    def test_authorize_action_rejects_malformed_inputs_as_policy_errors(self):
        # Malformed members, roles, or actions are configuration errors, never raw KeyError/TypeError.
        for members in (None, [], 'alice=admin', [('alice', 'admin')]):
            with self.subTest(members=members), self.assertRaises(rbac_policy.RolePolicyError):
                rbac_policy.authorize_action(members, 'alice', 'backup.list')
        for role in ('root', None, ['admin'], 1, {'admin': True}):
            with self.subTest(role=role), self.assertRaises(rbac_policy.RolePolicyError):
                rbac_policy.authorize_action({'alice': role}, 'alice', 'backup.list')
        for action in (None, ['backup.list'], 7):
            with self.subTest(action=action), self.assertRaises(rbac_policy.RolePolicyError):
                rbac_policy.authorize_action({'alice': 'admin'}, 'alice', action)


class PolicyParsingTests(unittest.TestCase):
    def test_rejects_malformed_policies(self):
        bad = (
            [],
            {'version': 1},
            {'version': True, 'members': {}},
            {'version': '1', 'members': {}},
            {'version': 2, 'members': {}},
            {'version': 1, 'members': []},
            {'version': 1, 'members': {}, 'extra': 1},
            {'version': 1, 'members': {'alice': 'root'}},
            {'version': 1, 'members': {'alice': ['admin']}},
            {'version': 1, 'members': {'': 'admin'}},
            {'version': 1, 'members': {'bad name': 'admin'}},
            {'version': 1, 'members': {'../x': 'admin'}},
            {'version': 1, 'members': {'аlice': 'admin'}},
            {'version': 1, 'members': {'a' * 65: 'admin'}},
        )
        for data in bad:
            with self.subTest(data=data), self.assertRaises(rbac_policy.RolePolicyError):
                rbac_policy.parse_role_policy(data)

    def test_empty_members_denies_everyone(self):
        members = rbac_policy.parse_role_policy({'version': 1, 'members': {}})
        with self.assertRaises(worm_guard.AccessDeniedError):
            rbac_policy.authorize_action(members, 'alice', 'backup.list')

    def test_load_rejects_duplicate_keys_bad_encoding_and_oversize(self):
        with tempfile.TemporaryDirectory() as tmp:
            dup = _write_policy(tmp, None, raw='{"version": 1, "members": {"alice": "viewer", "alice": "admin"}}')
            with self.assertRaisesRegex(rbac_policy.RolePolicyError, 'duplicate'):
                rbac_policy.load_role_policy(dup)
            dup.write_bytes(b'\xff\xfe{}')
            with self.assertRaisesRegex(rbac_policy.RolePolicyError, 'UTF-8'):
                rbac_policy.load_role_policy(dup)
            dup.write_text('{not json', encoding='utf-8')
            with self.assertRaisesRegex(rbac_policy.RolePolicyError, 'valid JSON'):
                rbac_policy.load_role_policy(dup)
            dup.write_text(' ' * (rbac_policy.MAX_POLICY_BYTES + 1), encoding='utf-8')
            with self.assertRaisesRegex(rbac_policy.RolePolicyError, 'exceeds'):
                rbac_policy.load_role_policy(dup)

    def test_load_rejects_missing_empty_and_non_regular_paths(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaisesRegex(rbac_policy.RolePolicyError, 'not found'):
                rbac_policy.load_role_policy(pathlib.Path(tmp) / 'absent.json')
            for value in ('', '   ', None, 7):
                with self.subTest(value=value), self.assertRaises(rbac_policy.RolePolicyError):
                    rbac_policy.load_role_policy(value)
            with self.assertRaisesRegex(rbac_policy.RolePolicyError, 'regular file'):
                rbac_policy.load_role_policy(tmp)
            for value in ('roles\x00.json', pathlib.PurePosixPath('a\x00b')):
                with self.subTest(value=value), self.assertRaisesRegex(rbac_policy.RolePolicyError, 'NUL'):
                    rbac_policy.load_role_policy(value)

    @unittest.skipIf(os.name == 'nt', 'POSIX permission bits')
    def test_load_rejects_writable_by_others_and_symlinks(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = _write_policy(tmp, {'alice': 'admin'}, mode=0o602)
            with self.assertRaisesRegex(worm_guard.AccessDeniedError, 'world-writable'):
                rbac_policy.load_role_policy(path)
            os.chmod(path, 0o620)
            with self.assertRaisesRegex(worm_guard.AccessDeniedError, 'group-writable'):
                rbac_policy.load_role_policy(path)
            os.chmod(path, 0o644)
            self.assertEqual(rbac_policy.load_role_policy(path), {'alice': 'admin'})
            link = pathlib.Path(tmp) / 'link.json'
            link.symlink_to(path)
            with self.assertRaisesRegex(worm_guard.AccessDeniedError, 'symlinked'):
                rbac_policy.load_role_policy(link)


class AuthenticationTests(unittest.TestCase):
    @unittest.skipIf(os.name == 'nt', 'POSIX account lookup')
    def test_os_user_ignores_spoofed_environment(self):
        import pwd

        expected = pwd.getpwuid(os.geteuid()).pw_name
        with mock.patch.dict(os.environ, {'USER': 'spoofed-admin', 'LOGNAME': 'spoofed-admin', 'USERNAME': 'spoofed-admin'}):
            self.assertEqual(rbac_policy.authenticated_os_user(), expected)

    def test_os_user_lookup_failure_fails_closed(self):
        target = 'os.getlogin' if os.name == 'nt' else 'pwd.getpwuid'
        with mock.patch(target, side_effect=KeyError('no account')):
            with self.assertRaises(worm_guard.AccessDeniedError):
                rbac_policy.authenticated_os_user()

    def test_enforce_refuses_borrowed_actor_label(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = _write_policy(tmp, {'alice': 'admin', 'bob': 'viewer'})
            with mock.patch.object(rbac_policy, 'authenticated_os_user', return_value='bob'):
                with self.assertRaisesRegex(worm_guard.AccessDeniedError, 'does not match'):
                    rbac_policy.enforce(path, 'backup.list', claimed_actor='alice')
                self.assertEqual(rbac_policy.enforce(path, 'backup.list', claimed_actor='bob'), ('bob', 'viewer'))
                self.assertEqual(rbac_policy.enforce(path, 'backup.verify'), ('bob', 'viewer'))
                with self.assertRaises(worm_guard.AccessDeniedError):
                    rbac_policy.enforce(path, 'backup.restore')


class RoleCheckCliTests(unittest.TestCase):
    def _run(self, argv, env=None):
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.dict(os.environ, env or {}, clear=False), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = rbac_policy.main(argv)
        return rc, out.getvalue(), err.getvalue()

    def test_roles_and_check_exit_codes(self):
        rc, out, _ = self._run(['roles'])
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(out)['admin'], sorted(rbac_policy.ROLE_ACTIONS['admin']))
        with tempfile.TemporaryDirectory() as tmp:
            path = _write_policy(tmp, {'alice': 'admin', 'bob': 'viewer'})
            rc, out, _ = self._run(['check', '--policy', str(path), '--action', 'backup.restore', '--user', 'alice'])
            self.assertEqual((rc, json.loads(out)['decision']), (0, 'ALLOWED'))
            rc, out, _ = self._run(['check', '--action', 'backup.restore', '--user', 'bob'], env={rbac_policy.POLICY_ENV: str(path)})
            self.assertEqual((rc, json.loads(out)['decision']), (1, 'DENIED'))
            rc, _, err = self._run(['check', '--policy', str(pathlib.Path(tmp) / 'none.json'), '--action', 'backup.list'])
            self.assertEqual(rc, 2)
            self.assertIn('not found', err)
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop(rbac_policy.POLICY_ENV, None)
            rc, _, err = self._run(['check', '--action', 'backup.list'])
        self.assertEqual(rc, 2)
        self.assertIn(rbac_policy.POLICY_ENV, err)

    def _assert_refused(self, result, needle):
        rc, out, err = result
        self.assertEqual(rc, 2, (out, err))
        self.assertEqual(out, '', 'load/lookup errors must not print a DENIED decision')
        self.assertIn('Role check refused', err)
        self.assertIn(needle, err)

    @unittest.skipIf(os.name == 'nt', 'POSIX permission bits and symlinks')
    def test_check_unsafe_policy_files_exit_2_not_denied(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = _write_policy(tmp, {'alice': 'admin'})
            link = pathlib.Path(tmp) / 'link.json'
            link.symlink_to(path)
            self._assert_refused(self._run(['check', '--policy', str(link), '--action', 'backup.list', '--user', 'alice']), 'symlinked')
            for mode, needle in ((0o620, 'group-writable'), (0o602, 'world-writable')):
                os.chmod(path, mode)
                with self.subTest(mode=oct(mode)):
                    self._assert_refused(self._run(['check', '--policy', str(path), '--action', 'backup.list', '--user', 'alice']), needle)

    def test_check_os_account_lookup_failure_exits_2(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = _write_policy(tmp, {'alice': 'admin'})
            target = 'os.getlogin' if os.name == 'nt' else 'pwd.getpwuid'
            with mock.patch(target, side_effect=KeyError('no account')):
                self._assert_refused(self._run(['check', '--policy', str(path), '--action', 'backup.list']), 'operating system account')

    def test_check_explicit_empty_or_nul_policy_never_falls_back_to_environment(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = _write_policy(tmp, {'alice': 'admin'})
            env = {rbac_policy.POLICY_ENV: str(path)}
            self._assert_refused(self._run(['check', '--policy', '', '--action', 'backup.list', '--user', 'alice'], env=env), 'non-empty')
            self._assert_refused(self._run(['check', '--policy', '   ', '--action', 'backup.list', '--user', 'alice'], env=env), 'non-empty')
            self._assert_refused(self._run(['check', '--policy', 'roles\x00.json', '--action', 'backup.list', '--user', 'alice'], env=env), 'NUL')

    def test_check_unknown_account_is_a_denial_not_an_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = _write_policy(tmp, {'alice': 'admin'})
            rc, out, err = self._run(['check', '--policy', str(path), '--action', 'backup.list', '--user', 'mallory'])
            self.assertEqual((rc, err), (1, ''))
            self.assertEqual(json.loads(out)['decision'], 'DENIED')

    def test_check_malformed_in_memory_policy_exits_2(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = _write_policy(tmp, {'alice': 'admin'})
            with mock.patch.object(rbac_policy, 'load_role_policy', return_value={'alice': 'root'}):
                self._assert_refused(self._run(['check', '--policy', str(path), '--action', 'backup.list', '--user', 'alice']), 'invalid role')


class InstallerRolePolicyTests(unittest.TestCase):
    def _main(self, argv, user):
        err = io.StringIO()
        with mock.patch.object(rbac_policy, 'authenticated_os_user', return_value=user), contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err):
            rc = installer.main(argv)
        return rc, err.getvalue()

    def test_installer_enforces_roles_before_changing_state(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            repo = root / 'repo'
            repo.mkdir()
            _init_repo(repo)
            policy = _write_policy(root, {'alice': 'admin', 'bob': 'viewer'})
            audit_log = root / 'audit.jsonl'
            hook = repo / '.git' / 'hooks' / 'pre-push'

            rc, err = self._main([str(repo), '--role-policy', str(policy), '--audit-log', str(audit_log)], 'bob')
            self.assertEqual(rc, 2)
            self.assertIn('does not permit hook.install', err)
            self.assertFalse(hook.exists(), 'denied install must not write the hook')

            rc, _ = self._main([str(repo), '--role-policy', str(policy), '--audit-log', str(audit_log)], 'alice')
            self.assertEqual(rc, 0)
            self.assertTrue(hook.exists())

            rc, _ = self._main([str(repo), '--verify-backup', '--role-policy', str(policy), '--audit-log', str(audit_log)], 'bob')
            self.assertEqual(rc, 0)
            rc, err = self._main([str(repo), '--restore', '--role-policy', str(policy), '--audit-log', str(audit_log)], 'bob')
            self.assertEqual(rc, 2)
            self.assertIn('does not permit backup.restore', err)
            rc, err = self._main([str(repo), '--restore', '--actor', 'alice', '--role-policy', str(policy), '--audit-log', str(audit_log)], 'bob')
            self.assertEqual(rc, 2)
            self.assertIn('does not match', err)

            self.assertEqual(audit_trail.verify_audit_trail(audit_log)['status'], 'VALID')
            events = [json.loads(line) for line in audit_log.read_text(encoding='utf-8').splitlines() if line.strip()]
            denied = [e for e in events if e.get('outcome') == 'DENIED']
            self.assertEqual(len(denied), 3)
            self.assertTrue(all('AccessDeniedError' in e.get('reason', '') for e in denied))
            allowed_actors = {e.get('actor') for e in events if e.get('outcome') == 'ALLOWED'}
            self.assertEqual(allowed_actors, {'alice', 'bob'})

    def _denied_actors(self, audit_log):
        self.assertEqual(audit_trail.verify_audit_trail(audit_log)['status'], 'VALID')
        events = [json.loads(line) for line in audit_log.read_text(encoding='utf-8').splitlines() if line.strip()]
        return [e.get('actor') for e in events if e.get('outcome') == 'DENIED']

    def test_denied_audit_actor_is_the_os_account_never_the_claimed_label(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            repo = root / 'repo'
            repo.mkdir()
            _init_repo(repo)
            policy = _write_policy(root, {'alice': 'admin', 'bob': 'viewer'})
            audit_log = root / 'audit.jsonl'
            base = [str(repo), '--restore', '--role-policy', str(policy), '--audit-log', str(audit_log)]
            for extra in ([], ['--actor', 'alice'], ['--actor', ''], ['--actor', '   '], ['--actor', 'al\nice']):
                with self.subTest(extra=extra):
                    before = len(self._denied_actors(audit_log)) if audit_log.exists() else 0
                    rc, _ = self._main(base + extra, 'bob')
                    self.assertEqual(rc, 2)
                    actors = self._denied_actors(audit_log)
                    self.assertEqual(len(actors), before + 1, 'every denial must be audited')
                    self.assertEqual(actors[-1], 'bob')
            self.assertNotIn('alice', self._denied_actors(audit_log))
            self.assertNotIn('installer', self._denied_actors(audit_log))

    def test_denied_audit_actor_is_sentinel_when_os_account_is_unknown(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            repo = root / 'repo'
            repo.mkdir()
            _init_repo(repo)
            policy = _write_policy(root, {'alice': 'admin'})
            audit_log = root / 'audit.jsonl'
            err = io.StringIO()
            failure = worm_guard.AccessDeniedError('Cannot determine the operating system account for role authorization')
            with mock.patch.object(rbac_policy, 'authenticated_os_user', side_effect=failure), \
                    contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err):
                rc = installer.main([str(repo), '--restore', '--actor', 'alice', '--role-policy', str(policy), '--audit-log', str(audit_log)])
            self.assertEqual(rc, 2)
            self.assertIn('operating system account', err.getvalue())
            self.assertEqual(self._denied_actors(audit_log), [rbac_policy.UNAUTHENTICATED_ACTOR])

    def test_denied_audit_actor_is_os_account_when_policy_itself_is_unusable(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            repo = root / 'repo'
            repo.mkdir()
            _init_repo(repo)
            audit_log = root / 'audit.jsonl'
            rc, _ = self._main([str(repo), '--actor', 'alice', '--role-policy', str(root / 'missing.json'), '--audit-log', str(audit_log)], 'bob')
            self.assertEqual(rc, 2)
            self.assertEqual(self._denied_actors(audit_log), ['bob'])

    def test_unusable_actor_label_without_policy_is_refused_and_audited(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            repo = root / 'repo'
            repo.mkdir()
            _init_repo(repo)
            audit_log = root / 'audit.jsonl'
            with mock.patch.dict(os.environ, {}, clear=False):
                os.environ.pop(rbac_policy.POLICY_ENV, None)
                for label in ('', '   ', 'a\x00b', 'x' * (audit_trail.MAX_ACTOR_LEN + 1), '__proto__'):
                    with self.subTest(label=label):
                        err = io.StringIO()
                        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err):
                            rc = installer.main([str(repo), '--actor', label, '--audit-log', str(audit_log)])
                        self.assertEqual(rc, 2)
                        self.assertIn('--actor must be', err.getvalue())
                        self.assertNotIn('audit trail failed', err.getvalue())
            self.assertFalse((repo / '.git' / 'hooks' / 'pre-push').exists())
            self.assertEqual(self._denied_actors(audit_log), [installer.INVALID_ACTOR] * 5)

    def test_installer_reads_policy_from_environment_and_fails_closed_on_bad_policy(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            repo = root / 'repo'
            repo.mkdir()
            _init_repo(repo)
            policy = _write_policy(root, {'bob': 'viewer'})
            with mock.patch.dict(os.environ, {rbac_policy.POLICY_ENV: str(policy)}):
                rc, err = self._main([str(repo)], 'bob')
            self.assertEqual(rc, 2)
            self.assertIn('does not permit hook.install', err)
            rc, err = self._main([str(repo), '--role-policy', ''], 'bob')
            self.assertEqual(rc, 2)
            self.assertIn('non-empty', err)
            self.assertFalse((repo / '.git' / 'hooks' / 'pre-push').exists())

    def test_installer_without_policy_keeps_default_behaviour(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = pathlib.Path(tmp) / 'repo'
            repo.mkdir()
            _init_repo(repo)
            with mock.patch.dict(os.environ, {}, clear=False):
                os.environ.pop(rbac_policy.POLICY_ENV, None)
                with mock.patch.object(rbac_policy, 'authenticated_os_user', side_effect=AssertionError('must not authenticate')), \
                        contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                    rc = installer.main([str(repo)])
            self.assertEqual(rc, 0)
            self.assertTrue((repo / '.git' / 'hooks' / 'pre-push').exists())

if __name__ == '__main__':
    unittest.main()
