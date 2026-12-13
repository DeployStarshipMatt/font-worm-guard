"""Integration and refusal tests for the pre-push hook installer."""

from __future__ import annotations

import contextlib
import io
import pathlib
import subprocess
import sys
import unittest
from unittest import mock

SECURITY = pathlib.Path(__file__).resolve().parents[1]
if str(SECURITY) not in sys.path:
    sys.path.insert(0, str(SECURITY))

import install_worm_guard as installer

try:
    from tests._git_repo_fixtures import TempGitRepoTestCase
except ModuleNotFoundError:
    from _git_repo_fixtures import TempGitRepoTestCase


class InstallerIntegration(TempGitRepoTestCase):
    def install_legacy_and_add_remote(self, text):
        hook = self.repo / '.git/hooks/pre-push'
        hook.parent.mkdir(exist_ok=True)
        hook.write_text(text, encoding='utf-8', newline='\n')
        hook.chmod(0o755)
        installer.install(self.repo)
        first = hook.read_bytes()
        installer.install(self.repo)
        self.assertEqual(first, hook.read_bytes())
        bare = self.root / 'remote.git'
        subprocess.run(['git', '-c', 'init.templateDir=', 'init', '--bare', '-q', str(bare)], check=True)
        self.run_git('remote', 'add', 'origin', str(bare))
        return hook, bare

    def run_installer(self, *args):
        return subprocess.run(
            [sys.executable, str(SECURITY / 'install_worm_guard.py'), *args],
            capture_output=True,
            text=True,
        )

    def assert_installer_refused(self, target, expected_msg, *, case_insensitive=False):
        res = self.run_installer(str(target))
        self.assertEqual(res.returncode, 2)
        haystack = res.stderr.lower() if case_insensitive else res.stderr
        self.assertIn(expected_msg, haystack)
        self.assertNotIn('Traceback', res.stderr)

    def test_install_and_real_push(self):
        _, bare = self.install_legacy_and_add_remote('#!/bin/sh\ncat > legacy-stdin.txt\n')
        self.run_git('push', 'origin', 'HEAD:refs/heads/clean')
        self.assertIn(self.initial, (self.repo / 'legacy-stdin.txt').read_text())
        self.write('fake.woff2', b'inert fake font')
        self.commit()
        result = self.run_git('push', 'origin', 'HEAD:refs/heads/blocked', check=False)
        self.assertNotEqual(result.returncode, 0)
        refs = subprocess.check_output(['git', '--git-dir', str(bare), 'for-each-ref', '--format=%(refname)'])
        self.assertNotIn(b'blocked', refs)

    def test_non_sh_legacy_hook_runs_with_its_own_interpreter(self):
        # Python syntax is not valid sh, so inlining it into the wrapper would break the push.
        python = pathlib.Path(sys.executable).as_posix()
        hook, _ = self.install_legacy_and_add_remote(
            f'#!{python}\nimport sys\n'
            'open("legacy-stdin.txt","w").write(sys.stdin.read())\n'
            'open("legacy-args.txt","w").write(" ".join(sys.argv[1:]))\n')
        self.assertNotIn('import sys', hook.read_text(encoding='utf-8'))
        self.run_git('push', 'origin', 'HEAD:refs/heads/clean')
        self.assertIn(self.initial, (self.repo / 'legacy-stdin.txt').read_text())
        self.assertTrue((self.repo / 'legacy-args.txt').read_text().startswith('origin '))
        self.write('fake.woff2', b'inert fake font')
        self.commit()
        (self.repo / 'legacy-stdin.txt').unlink()
        result = self.run_git('push', 'origin', 'HEAD:refs/heads/blocked', check=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse((self.repo / 'legacy-stdin.txt').exists())

    def test_non_sh_legacy_hook_failure_blocks_push(self):
        python = pathlib.Path(sys.executable).as_posix()
        _, bare = self.install_legacy_and_add_remote(f'#!{python}\nimport sys\nsys.exit(7)\n')
        result = self.run_git('push', 'origin', 'HEAD:refs/heads/clean', check=False)
        self.assertNotEqual(result.returncode, 0)
        refs = subprocess.check_output(['git', '--git-dir', str(bare), 'for-each-ref', '--format=%(refname)'])
        self.assertNotIn(b'clean', refs)

    def test_legacy_hook_body_inlines_only_posix_sh(self):
        backup = pathlib.PurePosixPath('/repo/.git/hooks/pre-push.before-worm-guard')
        body = installer.legacy_hook_body
        self.assertEqual(body('', backup), ':')
        self.assertEqual(body('  \n', backup), ':')
        for text in ('cat >/dev/null\n', '#!/bin/sh\nexit 0\n', '#!/usr/bin/env sh\nexit 0\n',
                     '#!/bin/dash -e\nexit 0\n', '#!\nexit 0\n'):
            self.assertEqual(body(text, backup), text)
        quoted = '/repo/.git/hooks/pre-push.before-worm-guard "$@"'
        for raw, expected in (
            ('#!/bin/bash\n[[ 1 ]]\n', '/bin/bash ' + quoted),
            ('#!/usr/bin/env bash\r\n[[ 1 ]]\r\n', '/usr/bin/env bash ' + quoted),
            ('#!/usr/bin/env -S node --no-warnings\n', "/usr/bin/env '-S node --no-warnings' " + quoted),
            # Trailing whitespace must not leak into the interpreter arguments.
            ('#!/usr/bin/env bash   \n', '/usr/bin/env bash ' + quoted),
            ('#!/bin/bash -e   \n', '/bin/bash -e ' + quoted),
            ('#!/usr/bin/env -S node --no-warnings  \n', "/usr/bin/env '-S node --no-warnings' " + quoted),
            ('#!/usr/bin/env sh   \nexit 0\n', '#!/usr/bin/env sh   \nexit 0\n'),
            # Ordinary interpreter flags are passed as separate arguments.
            ('#!/bin/bash -e -u\n', '/bin/bash -e -u ' + quoted),
            ('#! /usr/bin/env bash -e\n', '/usr/bin/env bash -e ' + quoted),
        ):
            self.assertEqual(body(raw, backup), expected)

    def test_multi_flag_legacy_hook_with_trailing_space_runs(self):
        # Separate flags plus trailing spaces must reach the interpreter as clean arguments.
        python = pathlib.Path(sys.executable).as_posix()
        self.install_legacy_and_add_remote(
            f'#!{python} -B -u   \nimport sys\n'
            'open("legacy-stdin.txt","w").write(sys.stdin.read())\n'
            'open("legacy-args.txt","w").write(sys.argv[1])\n')
        self.run_git('push', 'origin', 'HEAD:refs/heads/clean')
        self.assertIn(self.initial, (self.repo / 'legacy-stdin.txt').read_text())
        self.assertEqual((self.repo / 'legacy-args.txt').read_text(), 'origin')

    def test_installer_cli_refusals_exit_2_without_traceback(self):
        # 1. Nonexistent target directory
        self.assert_installer_refused(self.root / 'does-not-exist', 'refused', case_insensitive=True)

        # 2. Existing regular file instead of directory
        plain_file = self.root / 'not-a-dir.txt'
        plain_file.write_text('x', encoding='utf-8')
        self.assert_installer_refused(plain_file, 'not a directory')

        # 3. Non-git directory
        non_git = self.root / 'plain-dir'
        non_git.mkdir()
        self.assert_installer_refused(non_git, 'not a valid Git repository')

        # 4. Pre-existing hook path is a directory
        hooks_dir = self.repo / '.git/hooks'
        hooks_dir.mkdir(exist_ok=True)
        hook_path = hooks_dir / 'pre-push'
        hook_path.mkdir()
        self.assert_installer_refused(self.repo, 'Refusing to replace a pre-push directory')
        hook_path.rmdir()

        # 5. Pre-existing backup without guard marker
        backup = hooks_dir / 'pre-push.before-worm-guard'
        backup.write_text('#!/bin/sh\necho prior\n', encoding='utf-8')
        self.assert_installer_refused(self.repo, 'Backup already exists')
        backup.unlink()

        # 6. Existing marked hook with missing backup
        self.assertEqual(self.run_installer(str(self.repo)).returncode, 0)
        backup.unlink()
        self.assert_installer_refused(self.repo, 'Existing installation has no backup')

    def test_installer_symlink_refusals_exit_2(self):
        cases = [
            ('pre-push', 'Refusing to replace a symlinked pre-push hook'),
            ('pre-push.before-worm-guard', 'Refusing to use a symlinked pre-push backup'),
            ('font-worm-guard.py', 'Refusing to overwrite a symlinked scanner copy'),
        ]
        for target_name, expected_msg in cases:
            with self.subTest(target=target_name):
                def fake_is_symlink(path_obj, name=target_name):
                    return path_obj.name == name

                with mock.patch.object(pathlib.Path, 'is_symlink', autospec=True, side_effect=fake_is_symlink):
                    with self.assertRaisesRegex(ValueError, expected_msg):
                        installer.install(self.repo)
                    err = io.StringIO()
                    with contextlib.redirect_stderr(err):
                        code = installer.main([str(self.repo)])
                    self.assertEqual(code, 2)
                    self.assertIn(expected_msg, err.getvalue())
                    self.assertNotIn('Traceback', err.getvalue())


if __name__ == '__main__':
    unittest.main()
