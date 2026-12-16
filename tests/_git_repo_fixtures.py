"""Shared throwaway Git repository helpers for scanner, quota, and installer tests.

Every fixture repository in the suite is created through the functions below so
that all tests invoke Git the same way: the user's init templates are ignored,
commit signing is disabled, and file contents are written as raw bytes (no
platform newline translation).
"""

from __future__ import annotations

import pathlib
import subprocess
import tempfile
import unittest


def run_git(repo, *args, check=True):
    """Run ``git -C repo`` with init templates disabled and return the completed process.

    Output is captured as bytes. With ``check=True`` a non-zero exit raises
    ``subprocess.CalledProcessError``.
    """
    return subprocess.run(
        ['git', '-c', 'init.templateDir=', '-C', str(repo), *args],
        capture_output=True,
        check=check,
    )


def init_repo(repo, *, user_name='Guard Test', user_email='guard@example.invalid', initial_branch=None):
    """Initialise an empty fixture repository with a local identity and signing disabled."""
    init_args = ['init', '-q']
    if initial_branch is not None:
        init_args += ['-b', initial_branch]
    run_git(repo, *init_args)
    run_git(repo, 'config', 'user.name', user_name)
    run_git(repo, 'config', 'user.email', user_email)
    run_git(repo, 'config', 'commit.gpgsign', 'false')


def commit_files(repo, files, message='fixture'):
    """Write ``files`` (relative path -> str or bytes), commit them all, and return the new HEAD SHA."""
    root = pathlib.Path(repo)
    for rel, content in files.items():
        data = content.encode('utf-8') if isinstance(content, str) else content
        target = root / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
    run_git(root, 'add', '-A')
    run_git(root, 'commit', '-qm', message)
    return run_git(root, 'rev-parse', 'HEAD').stdout.decode().strip()


class TempGitRepoTestCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = pathlib.Path(self.tmp.name)
        self.repo = self.root / 'repo'
        self.repo.mkdir()
        init_repo(self.repo)
        self.write('readme.txt', b'clean')
        self.initial = self.commit()

    def tearDown(self):
        self.tmp.cleanup()

    def run_git(self, *args, check=True):
        result = run_git(self.repo, *args, check=False)
        if check and result.returncode:
            self.fail(result.stderr.decode(errors='replace'))
        return result

    def write(self, path, data):
        target = self.repo / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)

    def commit(self):
        self.run_git('add', '.')
        self.run_git('commit', '-qm', 'fixture')
        return self.run_git('rev-parse', 'HEAD').stdout.decode().strip()
