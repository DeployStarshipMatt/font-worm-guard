import pathlib
import struct
import subprocess
import sys
import tempfile
import unittest

SECURITY = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SECURITY))
import worm_guard as guard
import install_worm_guard as installer

def woff2():
    # Inert minimal header for container tests, not an executable payload.
    data = bytearray(50)
    data[:4] = b'wOF2'
    struct.pack_into('>I', data, 8, len(data))
    struct.pack_into('>H', data, 12, 1)
    return bytes(data)

class Rules(unittest.TestCase):
    def test_fake_font(self):
        self.assertTrue(guard.inspect('public/fonts/example.woff2', b'not a font'))

    def test_uppercase_font(self):
        self.assertTrue(guard.inspect('assets/EXAMPLE.WOFF2', b'not a font'))

    def test_valid_container(self):
        self.assertEqual(guard.inspect('a.woff2', woff2()), [])

    def test_appended_code(self):
        self.assertTrue(guard.inspect('a.woff2', woff2() + b'inert append'))

    def test_invalid_ttf(self):
        self.assertTrue(guard.inspect('a.ttf', b'\0\1\0\0'))

    def test_generation_independent_global(self):
        data = b'global' + b"['!']='future-generation'"
        self.assertTrue(guard.inspect('a.js', data))

    def test_auto_task(self):
        self.assertTrue(guard.inspect('.vscode/tasks.json', b'{"runOn":"folderOpen"}'))

    def test_settings_enable(self):
        self.assertTrue(guard.inspect('.vscode/settings.json', b'{"task.allowAutomaticTasks":true}'))
        self.assertEqual(guard.inspect('.vscode/settings.json', b'{"task.allowAutomaticTasks":"off"}'), [])

    def test_multiline_font_execution(self):
        data = b'{"scripts":{"preinstall":"node ' + b'public/example.woff2"}}'
        self.assertTrue(guard.inspect('package.json', data))
        self.assertTrue(guard.inspect('.vscode/tasks.json', b'{"command":"node",\n"args":["a.woff2"]}'))

    def test_obfuscated_config(self):
        self.assertTrue(guard.inspect('tailwind.config.js', b'x' * 1001))
        self.assertTrue(guard.inspect('postcss.config.cjs', b'module.exports = {};'+ b' ' * 201 + b'payload'))
        self.assertTrue(guard.inspect('vite.config.ts', b'eval' + b'("inert")'))

    def test_invisible_unicode(self):
        self.assertTrue(guard.inspect('a.js', chr(0xE0100).encode() * 16))

    def test_ordinary_config(self):
        self.assertEqual(guard.inspect('tailwind.config.js', b'module.exports = {content: ["src/**/*.js"]};'), [])

class GitIntegration(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = pathlib.Path(self.tmp.name)
        self.repo = self.root / 'repo'
        self.repo.mkdir()
        self.run_git('init', '-q')
        self.run_git('config', 'user.name', 'Guard Test')
        self.run_git('config', 'user.email', 'guard@example.invalid')
        self.run_git('config', 'commit.gpgsign', 'false')
        self.write('readme.txt', b'clean')
        self.initial = self.commit()

    def tearDown(self):
        self.tmp.cleanup()

    def run_git(self, *args, check=True):
        result = subprocess.run(['git','-c','init.templateDir=','-C',str(self.repo),*args], capture_output=True)
        if check and result.returncode:
            self.fail(result.stderr.decode(errors='replace'))
        return result

    def write(self, path, data):
        target = self.repo/path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)

    def commit(self):
        self.run_git('add','.')
        self.run_git('commit','-qm','fixture')
        return self.run_git('rev-parse','HEAD').stdout.decode().strip()

    def scan(self, *args, stdin=None):
        return subprocess.run([sys.executable,str(SECURITY/'worm_guard.py'),'--repo',str(self.repo),*args],input=stdin,capture_output=True)

    def test_clean_snapshot(self):
        self.assertEqual(self.scan().returncode, 0)

    def test_committed_bytes_not_worktree(self):
        self.write('a.woff2', b'inert fake font'); self.commit()
        self.write('a.woff2', woff2())
        self.assertEqual(self.scan().returncode, 1)

    def test_added_then_removed_is_blocked(self):
        self.write('a.woff2', b'inert fake font'); self.commit()
        self.run_git('rm','a.woff2'); tip=self.commit()
        self.assertEqual(self.scan().returncode, 0)
        data=f'refs/heads/test {tip} refs/heads/test {self.initial}\n'.encode()
        self.assertEqual(self.scan('--pre-push',stdin=data).returncode, 1)

    def test_delete_only(self):
        data=f'(delete) {"0"*40} refs/heads/test {self.initial}\n'.encode()
        self.assertEqual(self.scan('--pre-push',stdin=data).returncode, 0)

    def test_other_remote_cannot_hide_intermediate_payload(self):
        self.write('a.woff2', b'inert fake font'); bad=self.commit()
        self.run_git('update-ref','refs/remotes/unrelated/main',bad)
        self.run_git('rm','a.woff2'); tip=self.commit()
        data=f'refs/heads/test {tip} refs/heads/test {"0"*40}\n'.encode()
        self.assertEqual(self.scan('--pre-push',stdin=data).returncode, 1)

    def test_all_refs_finds_unchecked_branch(self):
        self.write('a.woff2', b'inert fake font'); bad=self.commit()
        self.run_git('update-ref','refs/remotes/origin/proposed',bad)
        self.run_git('rm','a.woff2'); self.commit()
        self.assertEqual(self.scan().returncode,0)
        self.assertEqual(self.scan('--all-refs').returncode,1)

    def test_malformed_fails_closed(self):
        self.assertEqual(self.scan('--pre-push',stdin=b'bad input').returncode, 2)
        self.assertEqual(self.scan('--ref','missing-ref').returncode, 2)

    def test_new_branch_unknown_remote_and_multiple_refs(self):
        self.write('a.woff2', b'inert fake font'); tip=self.commit()
        for remote in ['0'*40,'f'*40]:
            data=f'refs/heads/clean {self.initial} refs/heads/clean {"0"*40}\nrefs/heads/test {tip} refs/heads/test {remote}\n'.encode()
            self.assertEqual(self.scan('--pre-push',stdin=data).returncode, 1)

    def test_install_and_real_push(self):
        _, bare = self.install_legacy_and_add_remote('#!/bin/sh\ncat > legacy-stdin.txt\n')
        self.run_git('push','origin','HEAD:refs/heads/clean')
        self.assertIn(self.initial,(self.repo/'legacy-stdin.txt').read_text())
        self.write('fake.woff2',b'inert fake font'); self.commit()
        result=self.run_git('push','origin','HEAD:refs/heads/blocked',check=False)
        self.assertNotEqual(result.returncode,0)
        refs=subprocess.check_output(['git','--git-dir',str(bare),'for-each-ref','--format=%(refname)'])
        self.assertNotIn(b'blocked',refs)

    def install_legacy_and_add_remote(self, text):
        hook=self.repo/'.git/hooks/pre-push'
        hook.parent.mkdir(exist_ok=True)
        hook.write_text(text,encoding='utf-8',newline='\n')
        hook.chmod(0o755)
        installer.install(self.repo)
        first=hook.read_bytes(); installer.install(self.repo)
        self.assertEqual(first,hook.read_bytes())
        bare=self.root/'remote.git'
        subprocess.run(['git','-c','init.templateDir=','init','--bare','-q',str(bare)],check=True)
        self.run_git('remote','add','origin',str(bare))
        return hook, bare

    def test_non_sh_legacy_hook_runs_with_its_own_interpreter(self):
        # Python syntax is not valid sh, so inlining it into the wrapper would break the push.
        python=pathlib.Path(sys.executable).as_posix()
        hook,_=self.install_legacy_and_add_remote(
            f'#!{python}\nimport sys\n'
            'open("legacy-stdin.txt","w").write(sys.stdin.read())\n'
            'open("legacy-args.txt","w").write(" ".join(sys.argv[1:]))\n')
        self.assertNotIn('import sys',hook.read_text(encoding='utf-8'))
        self.run_git('push','origin','HEAD:refs/heads/clean')
        self.assertIn(self.initial,(self.repo/'legacy-stdin.txt').read_text())
        self.assertTrue((self.repo/'legacy-args.txt').read_text().startswith('origin '))
        self.write('fake.woff2',b'inert fake font'); self.commit()
        (self.repo/'legacy-stdin.txt').unlink()
        result=self.run_git('push','origin','HEAD:refs/heads/blocked',check=False)
        self.assertNotEqual(result.returncode,0)
        self.assertFalse((self.repo/'legacy-stdin.txt').exists())

    def test_non_sh_legacy_hook_failure_blocks_push(self):
        python=pathlib.Path(sys.executable).as_posix()
        _,bare=self.install_legacy_and_add_remote(f'#!{python}\nimport sys\nsys.exit(7)\n')
        result=self.run_git('push','origin','HEAD:refs/heads/clean',check=False)
        self.assertNotEqual(result.returncode,0)
        refs=subprocess.check_output(['git','--git-dir',str(bare),'for-each-ref','--format=%(refname)'])
        self.assertNotIn(b'clean',refs)

    def test_legacy_hook_body_inlines_only_posix_sh(self):
        backup=pathlib.PurePosixPath('/repo/.git/hooks/pre-push.before-worm-guard')
        body=installer.legacy_hook_body
        self.assertEqual(body('',backup),':')
        self.assertEqual(body('  \n',backup),':')
        for text in ('cat >/dev/null\n','#!/bin/sh\nexit 0\n','#!/usr/bin/env sh\nexit 0\n',
                     '#!/bin/dash -e\nexit 0\n','#!\nexit 0\n'):
            self.assertEqual(body(text,backup),text)
        quoted="/repo/.git/hooks/pre-push.before-worm-guard \"$@\""
        for raw, expected in (
            ('#!/bin/bash\n[[ 1 ]]\n', '/bin/bash '+quoted),
            ('#!/usr/bin/env bash\r\n[[ 1 ]]\r\n', '/usr/bin/env bash '+quoted),
            ('#!/usr/bin/env -S node --no-warnings\n', "/usr/bin/env '-S node --no-warnings' "+quoted),
            # Trailing whitespace must not leak into the interpreter arguments.
            ('#!/usr/bin/env bash   \n', '/usr/bin/env bash '+quoted),
            ('#!/bin/bash -e   \n', '/bin/bash -e '+quoted),
            ('#!/usr/bin/env -S node --no-warnings  \n', "/usr/bin/env '-S node --no-warnings' "+quoted),
            ('#!/usr/bin/env sh   \nexit 0\n', '#!/usr/bin/env sh   \nexit 0\n'),
            # Ordinary interpreter flags are passed as separate arguments.
            ('#!/bin/bash -e -u\n', '/bin/bash -e -u '+quoted),
            ('#! /usr/bin/env bash -e\n', '/usr/bin/env bash -e '+quoted),
        ):
            self.assertEqual(body(raw, backup), expected)

    def test_multi_flag_legacy_hook_with_trailing_space_runs(self):
        # Separate flags plus trailing spaces must reach the interpreter as clean arguments.
        python=pathlib.Path(sys.executable).as_posix()
        self.install_legacy_and_add_remote(
            f'#!{python} -B -u   \nimport sys\n'
            'open("legacy-stdin.txt","w").write(sys.stdin.read())\n'
            'open("legacy-args.txt","w").write(sys.argv[1])\n')
        self.run_git('push','origin','HEAD:refs/heads/clean')
        self.assertIn(self.initial,(self.repo/'legacy-stdin.txt').read_text())
        self.assertEqual((self.repo/'legacy-args.txt').read_text(),'origin')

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
        import contextlib
        import io
        from unittest import mock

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

    def test_pyproject_metadata_and_console_entrypoints(self):
        import importlib
        import tomllib

        repo_root = pathlib.Path(__file__).resolve().parent.parent
        pyproject_path = repo_root / 'pyproject.toml'
        self.assertTrue(pyproject_path.is_file(), 'pyproject.toml must exist at repository root')

        data = tomllib.loads(pyproject_path.read_text(encoding='utf-8'))
        project = data['project']
        self.assertEqual(project['name'], 'font-worm-guard')
        self.assertEqual(project['dependencies'], [])
        self.assertEqual(project['requires-python'], '>=3.11')
        self.assertEqual(project['license'], {'file': 'LICENSE'})
        self.assertTrue((repo_root / 'LICENSE').is_file())

        py_modules = data['tool']['setuptools']['py-modules']
        self.assertEqual(sorted(py_modules), ['install_worm_guard', 'worm_guard'])

        scripts = project['scripts']
        self.assertEqual(scripts, {'font-worm-guard': 'worm_guard:main', 'install-worm-guard': 'install_worm_guard:main'})
        for target in scripts.values():
            mod_name, func_name = target.split(':', 1)
            module = importlib.import_module(mod_name)
            self.assertTrue(callable(getattr(module, func_name, None)))

class WorkflowParity(unittest.TestCase):
    """Keep the push/PR 3-OS matrix and the manual security CI in lockstep."""

    ROOT = pathlib.Path(__file__).resolve().parents[1]
    VERIFY_COMMANDS = (
        'python -B -c "import pathlib, py_compile; [py_compile.compile(str(p), doraise=True) for p in sorted(pathlib.Path(\'.\').rglob(\'*.py\'))]"',
        'python -B validate_contracts.py --self-test',
        'python -B -m unittest discover -s tests -v',
        'python -B worm_guard.py --repo . --ref HEAD',
        'python -B -c "import pathlib, subprocess, sys, tempfile; td = tempfile.TemporaryDirectory(prefix=\'fwg-ci-\'); p = pathlib.Path(td.name) / \'ledger.json\'; rc = subprocess.call([sys.executable, \'-B\', \'worm_guard.py\', \'--repo\', \'.\', \'--ref\', \'HEAD\', \'--scorecard-ledger\', str(p), \'--department\', \'ci\']); rc = rc if rc else subprocess.call([sys.executable, \'-B\', \'scorecard_monitor.py\', \'--ledger\', str(p), \'--expect-department\', \'ci\', \'--max-consecutive-failures\', \'1\']); td.cleanup(); sys.exit(rc)"',
    )

    def read_workflow(self, name):
        return (self.ROOT / '.github' / 'workflows' / name).read_text(encoding='utf-8')

    def checkout_refs(self, text):
        return sorted({line.split('uses:', 1)[1].split('#', 1)[0].strip()
                       for line in text.splitlines() if 'uses: actions/checkout@' in line})

    def test_matrix_covers_three_oses_without_fail_fast(self):
        text = self.read_workflow('tests.yml')
        self.assertIn('os: [ubuntu-latest, windows-latest, macos-latest]', text)
        self.assertIn('fail-fast: false', text)
        self.assertIn('cancel-in-progress: true', text)
        self.assertIn('permissions:\n  contents: read', text)

    def test_matrix_and_manual_ci_run_identical_verify_commands(self):
        tests_yml = self.read_workflow('tests.yml')
        ci_yml = self.read_workflow('ci.yml')
        for command in self.VERIFY_COMMANDS:
            self.assertIn('run: ' + command, tests_yml, command)
            self.assertIn('run: ' + command, ci_yml, command)
        self.assertIn('gitleaks/gitleaks-action@', ci_yml)
        self.assertNotIn('gitleaks', tests_yml)
        self.assertIn('workflow_dispatch:', ci_yml)

    def test_checkout_pinned_to_same_full_sha_without_credentials(self):
        refs = set()
        for name in ('tests.yml', 'ci.yml'):
            text = self.read_workflow(name)
            found = self.checkout_refs(text)
            self.assertEqual(len(found), 1, name)
            sha = found[0].split('@', 1)[1]
            self.assertRegex(sha, r'^[0-9a-f]{40}$', name)
            self.assertIn('persist-credentials: false', text)
            self.assertIn('fetch-depth: 0', text)
            refs.update(found)
        tb = (self.ROOT / 'examples' / 'trusted-base-scan.yml').read_text(encoding='utf-8')
        tb_checkout = self.checkout_refs(tb)
        self.assertEqual(len(tb_checkout), 1)
        self.assertRegex(tb_checkout[0].split('@', 1)[1], r'^[0-9a-f]{40}$')
        self.assertNotIn('actions/checkout@v', tb)
        self.assertNotIn('actions/setup-python@v', tb)
        refs.update(tb_checkout)
        self.assertEqual(len(refs), 1, refs)

    def test_both_workflows_include_guarded_failure_alert_hook(self):
        for name in ('tests.yml', 'ci.yml'):
            text = self.read_workflow(name)
            self.assertIn('Notify on failure', text, name)
            self.assertIn('CI_ALERT_WEBHOOK_URL', text, name)

    def test_standalone_worm_guard_secrets_scan_fails_closed_exit_2(self):
        import shutil
        with tempfile.TemporaryDirectory() as tmp:
            standalone = pathlib.Path(tmp) / 'worm_guard.py'
            shutil.copy2(self.ROOT / 'worm_guard.py', standalone)
            proc = subprocess.run(
                [sys.executable, '-B', str(standalone), '--repo', str(self.ROOT), '--ref', 'HEAD', '--secrets-scan'],
                capture_output=True, text=True, cwd=tmp,
            )
            self.assertEqual(proc.returncode, 2, proc.stderr)
            self.assertIn('ModuleNotFoundError', proc.stderr)

if __name__ == '__main__': unittest.main()
