"""Shared temporary Git repository base class for scanner and installer tests."""

from __future__ import annotations

import pathlib
import subprocess
import tempfile
import unittest


class TempGitRepoTestCase(unittest.TestCase):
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
        result = subprocess.run(['git', '-c', 'init.templateDir=', '-C', str(self.repo), *args], capture_output=True)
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
