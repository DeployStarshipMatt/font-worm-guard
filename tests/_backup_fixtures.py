"""Throwaway git repositories for the hook backup and recovery tests."""

import subprocess


def _git(repo, *args):
    return subprocess.run(
        ['git', '-c', 'init.templateDir=', '-C', str(repo), *args],
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=True,
    )


def _init_repo(root):
    _git(root, 'init', '-b', 'main')
    _git(root, 'config', 'user.name', 'Backup Test')
    _git(root, 'config', 'user.email', 'backup-test@example.invalid')
    _git(root, 'config', 'commit.gpgsign', 'false')
    target = root / 'readme.txt'
    target.write_text('clean\n', encoding='utf-8')
    _git(root, 'add', 'readme.txt')
    _git(root, 'commit', '-m', 'init')
