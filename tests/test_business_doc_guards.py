"""Business-doc guards: pin the GTM AARRR N/A boundary, zero-telemetry growth surface and doc links
against the live tracked tree. Split out of test_worm_guard.py, which covers the push guard itself."""
import ast
import pathlib
import re
import subprocess
import unittest

SECURITY = pathlib.Path(__file__).resolve().parents[1]

NA_AARRR_STAGES = ('Acquisition', 'Referral', 'Revenue')
UNVERIFIED_AARRR_STAGES = ('Activation', 'Retention')
NOT_ADOPTED_BRICKS = ('gtm-seo-attribution-kit', 'rev-billing-subscriptions', 'ops-embedded-scorecard-l10', 'ops-feedback-ids-autofix')
BUSINESS_DOCS = ('BUSINESS-PLAN.md', 'EOS-SCORECARD.md', 'GTM-PLAN.md', 'MARKETING-PLAYBOOK.md', 'DECISION-RATIONALE-LOG.md')
GROWTH_PATH_RE = re.compile(r'(?:attribution|utm|seo|analytics|billing|entitlement|stripe|checkout|subscription|paywall)', re.I)
GROWTH_CODE_RE = re.compile(r'(?:\butm' + r'_(?:source|medium|campaign)\b|entitlements?|subscriptions?|billing|paywall)', re.I)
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
