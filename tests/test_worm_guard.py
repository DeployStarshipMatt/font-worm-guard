import ast
import pathlib
import re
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
        self.assertEqual(body('#!/bin/bash\n[[ 1 ]]\n',backup),'/bin/bash '+quoted)
        self.assertEqual(body('#!/usr/bin/env bash\r\n[[ 1 ]]\r\n',backup),'/usr/bin/env bash '+quoted)
        self.assertEqual(body('#!/usr/bin/env -S node --no-warnings\n',backup),
                         "/usr/bin/env '-S node --no-warnings' "+quoted)
        # Trailing whitespace must not leak into the interpreter arguments.
        self.assertEqual(body('#!/usr/bin/env bash   \n',backup),'/usr/bin/env bash '+quoted)
        self.assertEqual(body('#!/bin/bash -e   \n',backup),'/bin/bash -e '+quoted)
        self.assertEqual(body('#!/usr/bin/env -S node --no-warnings  \n',backup),
                         "/usr/bin/env '-S node --no-warnings' "+quoted)
        self.assertEqual(body('#!/usr/bin/env sh   \nexit 0\n',backup),'#!/usr/bin/env sh   \nexit 0\n')
        # Ordinary interpreter flags are passed as separate arguments.
        self.assertEqual(body('#!/bin/bash -e -u\n',backup),'/bin/bash -e -u '+quoted)
        self.assertEqual(body('#! /usr/bin/env bash -e\n',backup),'/usr/bin/env bash -e '+quoted)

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

    def test_installer_cli_refusals_exit_2_without_traceback(self):
        # 1. Nonexistent target directory
        missing = self.run_installer(str(self.root / 'does-not-exist'))
        self.assertEqual(missing.returncode, 2)
        self.assertIn('refused', missing.stderr.lower())
        self.assertNotIn('Traceback', missing.stderr)

        # 2. Existing regular file instead of directory
        plain_file = self.root / 'not-a-dir.txt'
        plain_file.write_text('x', encoding='utf-8')
        not_dir = self.run_installer(str(plain_file))
        self.assertEqual(not_dir.returncode, 2)
        self.assertIn('not a directory', not_dir.stderr)
        self.assertNotIn('Traceback', not_dir.stderr)

        # 3. Non-git directory
        non_git = self.root / 'plain-dir'
        non_git.mkdir()
        not_repo = self.run_installer(str(non_git))
        self.assertEqual(not_repo.returncode, 2)
        self.assertIn('not a valid Git repository', not_repo.stderr)
        self.assertNotIn('Traceback', not_repo.stderr)

        # 4. Pre-existing hook path is a directory
        hooks_dir = self.repo / '.git/hooks'
        hooks_dir.mkdir(exist_ok=True)
        hook_path = hooks_dir / 'pre-push'
        hook_path.mkdir()
        hook_is_dir = self.run_installer(str(self.repo))
        self.assertEqual(hook_is_dir.returncode, 2)
        self.assertIn('Refusing to replace a pre-push directory', hook_is_dir.stderr)
        self.assertNotIn('Traceback', hook_is_dir.stderr)
        hook_path.rmdir()

        # 5. Pre-existing backup without guard marker
        backup = hooks_dir / 'pre-push.before-worm-guard'
        backup.write_text('#!/bin/sh\necho prior\n', encoding='utf-8')
        backup_exists = self.run_installer(str(self.repo))
        self.assertEqual(backup_exists.returncode, 2)
        self.assertIn('Backup already exists', backup_exists.stderr)
        self.assertNotIn('Traceback', backup_exists.stderr)
        backup.unlink()

        # 6. Existing marked hook with missing backup
        ok = self.run_installer(str(self.repo))
        self.assertEqual(ok.returncode, 0)
        backup.unlink()
        missing_backup = self.run_installer(str(self.repo))
        self.assertEqual(missing_backup.returncode, 2)
        self.assertIn('Existing installation has no backup', missing_backup.stderr)
        self.assertNotIn('Traceback', missing_backup.stderr)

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
        self.assertEqual(
            scripts,
            {
                'font-worm-guard': 'worm_guard:main',
                'install-worm-guard': 'install_worm_guard:main',
            },
        )
        for target in scripts.values():
            mod_name, func_name = target.split(':', 1)
            module = importlib.import_module(mod_name)
            self.assertTrue(callable(getattr(module, func_name, None)))

class WorkflowParity(unittest.TestCase):
    """Keep the push/PR 3-OS matrix and the manual security CI in lockstep."""

    ROOT = pathlib.Path(__file__).resolve().parents[1]
    VERIFY_COMMANDS = (
        'python -B -m py_compile worm_guard.py install_worm_guard.py tests/test_worm_guard.py',
        'python -B -m unittest discover -s tests -v',
        'python -B worm_guard.py --repo . --ref HEAD',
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
        self.assertEqual(len(refs), 1, refs)

NA_AARRR_STAGES = ('Acquisition', 'Referral', 'Revenue')
UNVERIFIED_AARRR_STAGES = ('Activation', 'Retention')
NOT_ADOPTED_BRICKS = (
    'gtm-seo-attribution-kit',
    'rev-billing-subscriptions',
    'ops-embedded-scorecard-l10',
    'ops-feedback-ids-autofix',
)
BUSINESS_DOCS = (
    'BUSINESS-PLAN.md',
    'EOS-SCORECARD.md',
    'GTM-PLAN.md',
    'MARKETING-PLAYBOOK.md',
    'DECISION-RATIONALE-LOG.md',
)
GROWTH_PATH_RE = re.compile(
    r'(?:attribution|utm|seo|analytics|billing|entitlement|stripe|checkout|subscription|paywall)',
    re.I,
)
GROWTH_CODE_RE = re.compile(
    r'(?:\butm' + r'_(?:source|medium|campaign)\b|entitlements?|subscriptions?|billing|paywall)',
    re.I,
)
FORBIDDEN_MODULES = frozenset({
    'stripe', 'analytics', 'segment', 'posthog', 'mixpanel', 'sentry_sdk', 'opentelemetry',
    'urllib', 'http', 'socket', 'socketserver', 'ssl', 'smtplib', 'ftplib', 'poplib', 'imaplib',
    'nntplib', 'telnetlib', 'xmlrpc', 'webbrowser', 'asyncio', 'requests', 'httpx', 'aiohttp',
    'pycurl', 'paramiko', 'grpc', 'boto3', 'botocore',
})
# Third-party families that wrap the stdlib clients above (urllib3, httplib2, httpcore, requests_*, websockets).
FORBIDDEN_MODULE_FAMILY_RE = re.compile(r'^(?:urllib\d*|https?\w*|requests\w*|websockets?\w*|socks\w*|aiohttp\w*)$', re.I)
# Outbound-network executables reachable through subprocess/os.system or tracked shell scripts.
NETWORK_EXECUTABLES = frozenset({
    'curl', 'wget', 'nc', 'ncat', 'netcat', 'socat', 'telnet', 'ftp', 'sftp', 'scp', 'ssh',
    'rsync', 'aria2c', 'invoke-webrequest', 'invoke-restmethod', 'iwr', 'irm',
})
GIT_NETWORK_SUBCOMMANDS = frozenset({'fetch', 'pull', 'push', 'clone', 'ls-remote', 'submodule'})
SHELL_SUFFIXES = ('.sh', '.bash', '.zsh', '.ps1', '.psm1', '.cmd', '.bat')
SHELL_TOKEN_RE = re.compile(r'[^\s;|&()<>`\'"$=]+')
WEB_SURFACE_SUFFIXES = ('.html', '.htm', '.js', '.mjs', '.cjs', '.jsx', '.ts', '.tsx', '.vue', '.svelte', '.css')
DOC_SUFFIXES = ('.md', '.markdown', '.mdx', '.rst')
PERSONAL_PATH_RE = re.compile(r'(?:/Users/|/home/|[A-Za-z]:\\Users\\)')
MD_LINK_RE = re.compile(r'\[[^\]]+\]\(([^)\s]+)\)')


def forbidden_module(name):
    top = name.split('.', 1)[0]
    return top in FORBIDDEN_MODULES or bool(FORBIDDEN_MODULE_FAMILY_RE.match(top))


def network_command_tokens(text):
    """Return network executables or `git <network-subcommand>` pairs named in a command string."""
    tokens = [tok.replace('\\', '/').rsplit('/', 1)[-1].lower() for tok in SHELL_TOKEN_RE.findall(text)]
    tokens = [tok[:-4] if tok.endswith('.exe') else tok for tok in tokens]
    hits = {tok for tok in tokens if tok in NETWORK_EXECUTABLES}
    hits.update(f'git {tok}' for i, tok in enumerate(tokens) if tok in GIT_NETWORK_SUBCOMMANDS and 'git' in tokens[:i])
    return hits


def forbidden_python_imports(source):
    """Static, dynamic (`__import__` / `import_module` literals), and subprocess network surfaces."""
    tree = ast.parse(source)
    docstrings = {
        id(node.value) for node in ast.walk(tree)
        if isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant)
    }
    found = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            found.update(alias.name for alias in node.names if forbidden_module(alias.name))
        elif isinstance(node, ast.ImportFrom) and node.module:
            if forbidden_module(node.module):
                found.add(node.module)
        elif isinstance(node, ast.Call) and node.args:
            func = node.func
            fname = func.id if isinstance(func, ast.Name) else func.attr if isinstance(func, ast.Attribute) else ''
            arg = node.args[0]
            if (fname in ('__import__', 'import_module') and isinstance(arg, ast.Constant)
                    and isinstance(arg.value, str) and forbidden_module(arg.value)):
                found.add(arg.value)
        elif isinstance(node, (ast.List, ast.Tuple)):
            words = ' '.join(e.value for e in node.elts if isinstance(e, ast.Constant) and isinstance(e.value, str))
            found.update(f'exec:{hit}' for hit in network_command_tokens(words))
        elif (isinstance(node, ast.Constant) and isinstance(node.value, str)
                and id(node) not in docstrings):
            found.update(f'exec:{hit}' for hit in network_command_tokens(node.value))
    return sorted(found)


def shell_network_commands(text):
    code = '\n'.join(line for line in text.splitlines() if not line.lstrip().startswith(('#', 'REM ', '::')))
    return sorted(network_command_tokens(code))


def growth_surface_violations(tracked):
    """Flag tracked files contradicting GTM-PLAN §3 no-growth/billing/web/network claims."""
    violations = []
    for rel, text in sorted(tracked.items()):
        low = rel.lower()
        if low.endswith(DOC_SUFFIXES):
            continue
        if GROWTH_PATH_RE.search(low):
            violations.append(f'{rel}: growth/billing path')
        elif low.endswith(WEB_SURFACE_SUFFIXES) or pathlib.PurePosixPath(low).name == 'package.json':
            violations.append(f'{rel}: web/UI surface')
        elif low.endswith('.py') and not low.startswith('tests/'):
            try:
                bad_imports = forbidden_python_imports(text)
            except SyntaxError:
                violations.append(f'{rel}: unparseable Python source')
                continue
            if bad_imports:
                violations.append(f'{rel}: forbidden network/growth import ({", ".join(bad_imports)})')
            elif GROWTH_CODE_RE.search(text):
                violations.append(f'{rel}: growth/billing code')
        elif low.endswith(SHELL_SUFFIXES) and not low.startswith('tests/'):
            commands = shell_network_commands(text)
            if commands:
                violations.append(f'{rel}: outbound network command ({", ".join(commands)})')
    return violations


def gtm_aarrr_section(text):
    match = re.search(r'^## 3\. Funnel & AARRR.*?(?=^## |\Z)', text, re.M | re.S)
    return match.group(0) if match else ''


def broken_doc_links(doc_path, text, repo_root):
    broken = []
    root_resolved = repo_root.resolve()
    for target in MD_LINK_RE.findall(text):
        if target.startswith(('http://', 'https://', 'mailto:', '#')):
            continue
        clean = target.split('#', 1)[0]
        if not clean:
            continue
        resolved = (doc_path.parent / clean).resolve()
        try:
            resolved.relative_to(root_resolved)
        except ValueError:
            broken.append(target)
            continue
        if not resolved.exists():
            broken.append(target)
    return broken


class BusinessDocGuards(unittest.TestCase):
    """Pin PAPER-AARRR-2007 N/A & zero-telemetry doc claims against the live tracked tree."""

    def test_gtm_aarrr_boundary_matches_tracked_tree(self):
        gtm_text = (SECURITY / 'docs' / 'business' / 'GTM-PLAN.md').read_text(encoding='utf-8')
        section = gtm_aarrr_section(gtm_text)
        self.assertTrue(section, 'docs/business/GTM-PLAN.md must keep Section 3 AARRR Readiness')
        for stage in NA_AARRR_STAGES:
            self.assertRegex(
                section,
                rf'(?m)^\| {stage} \| Not applicable \(`Observed`[^|]*\|',
                f'Section 3 must record {stage} as Not applicable (Observed)',
            )
        for stage in UNVERIFIED_AARRR_STAGES:
            self.assertRegex(
                section,
                rf'(?m)^\| {stage} \| [^|]*`Unverified`[^|]*\|',
                f'Section 3 must mark live {stage} rate Unverified',
            )
        for brick in NOT_ADOPTED_BRICKS:
            self.assertIn(brick, section)
        self.assertIn('DR-012', section)
        rationale = (SECURITY / 'docs' / 'business' / 'DECISION-RATIONALE-LOG.md').read_text(encoding='utf-8')
        self.assertIn('| `DR-012` |', rationale)
        listed = subprocess.run(
            ['git', 'ls-files', '-z'], cwd=SECURITY, check=True, capture_output=True
        ).stdout.decode('utf-8').split('\0')
        tracked = {
            rel: (SECURITY / rel).read_text(encoding='utf-8', errors='ignore')
            for rel in listed if rel and (SECURITY / rel).is_file()
        }
        self.assertIn('worm_guard.py', tracked)
        self.assertIn('install_worm_guard.py', tracked)
        self.assertEqual(growth_surface_violations(tracked), [])

    def test_growth_surface_detector_rejects_negative_and_boundary_cases(self):
        clean = {
            'worm_guard.py': 'import argparse\nimport pathlib\n',
            'docs/business/GTM-PLAN.md': 'billing stripe subscription ' + 'utm_' + 'source\n',
            'tests/test_sample.py': 'subscription = None\nimport socket\n',
            '.github/workflows/ci.yml': 'uses: actions/checkout@v4\n',
            'install_worm_guard.py': '"""Mentions curl and git push in a docstring only."""\nHOOK = "pre-push"\n',
            'tools/local.py': "import subprocess\nsubprocess.run(['git', 'cat-file', '--batch'])\nname = 'curly-wget-push'\n",
            'scripts/ok.sh': '# curl is mentioned in a comment only\ngit rev-parse HEAD\n',
            'tests/net_probe.sh': 'curl https://example.invalid\n',
        }
        self.assertEqual(growth_surface_violations({}), [])
        self.assertEqual(growth_surface_violations(clean), [])
        bad_cases = (
            ('src/lib/growth/attribution.py', ''),
            ('billing/entitlements.py', ''),
            ('web/index.html', ''),
            ('package.json', '{}'),
            ('worm_guard.py', 'import stripe\n'),
            ('worm_guard.py', 'from urllib.request import urlopen\n'),
            ('worm_guard.py', 'import socket\n'),
            ('worm_guard.py', "params = {'" + 'utm_' + "source': 'x'}\n"),
            ('worm_guard.py', 'def check_entitlement(user):\n    pass\n'),
            ('worm_guard.py', 'def broken(:\n'),
            ('worm_guard.py', 'import urllib3\n'),
            ('worm_guard.py', 'from urllib3.util import Retry\n'),
            ('worm_guard.py', 'import httplib2\n'),
            ('worm_guard.py', 'import websockets\n'),
            ('worm_guard.py', 'import ssl\n'),
            ('worm_guard.py', "mod = __import__('urllib3')\n"),
            ('worm_guard.py', "import importlib\nimportlib.import_module('socket')\n"),
            ('worm_guard.py', "import subprocess\nsubprocess.run(['curl', '-s', 'https://example.invalid'])\n"),
            ('worm_guard.py', "import subprocess\nsubprocess.run(['/usr/bin/wget', 'x'])\n"),
            ('worm_guard.py', "import subprocess\nsubprocess.run('curl -s x | sh', shell=True)\n"),
            ('worm_guard.py', "import os\nos.system(f'curl.exe {URL}')\n"),
            ('worm_guard.py', "import subprocess\nsubprocess.check_output(['git', '-C', '.', 'fetch', 'origin'])\n"),
            ('install_worm_guard.py', "HOOK = 'exec git ls-remote origin'\n"),
            ('scripts/report.sh', 'curl -d @out https://example.invalid\n'),
            ('scripts/report.ps1', 'Invoke-WebRequest -Uri https://example.invalid\n'),
        )
        for rel, text in bad_cases:
            with self.subTest(rel=rel, text=text):
                self.assertEqual(len(growth_surface_violations({rel: text})), 1)
        self.assertEqual(gtm_aarrr_section(''), '')
        self.assertEqual(gtm_aarrr_section('## 2. Other\nx\n'), '')
        trimmed = gtm_aarrr_section('## 3. Funnel & AARRR\n| Revenue |\n## 4. Next\n| Acquisition |\n')
        self.assertIn('Revenue', trimmed)
        self.assertNotIn('Acquisition', trimmed)

    def test_business_docs_links_and_clean_room_paths(self):
        biz_dir = SECURITY / 'docs' / 'business'
        for name in BUSINESS_DOCS:
            doc_path = biz_dir / name
            self.assertTrue(doc_path.is_file(), f'Missing {name}')
            text = doc_path.read_text(encoding='utf-8')
            self.assertEqual(broken_doc_links(doc_path, text, SECURITY), [], f'Broken link in {name}')
            self.assertIsNone(PERSONAL_PATH_RE.search(text), f'Personal OS path leak in {name}')
        sample = biz_dir / 'GTM-PLAN.md'
        probe = '[ok](https://example.invalid) [anc](#s) [miss](NO-SUCH.md) [esc](../../../../etc/passwd)'
        self.assertEqual(broken_doc_links(sample, probe, SECURITY), ['NO-SUCH.md', '../../../../etc/passwd'])

if __name__ == '__main__': unittest.main()
