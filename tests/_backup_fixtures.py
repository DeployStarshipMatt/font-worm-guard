"""Throwaway git repositories for the hook backup and recovery tests.

Built on the shared helpers in ``_git_repo_fixtures`` so backup, RBAC, and
scanner tests all create fixture repositories the same way.
"""

try:
    from tests._git_repo_fixtures import commit_files, init_repo
except ModuleNotFoundError:  # unittest discover -s tests puts tests/ itself on sys.path
    from _git_repo_fixtures import commit_files, init_repo


def _init_repo(root):
    """Create a ``main``-branch repository at ``root`` with one clean committed file."""
    init_repo(
        root,
        user_name='Backup Test',
        user_email='backup-test@example.invalid',
        initial_branch='main',
    )
    commit_files(root, {'readme.txt': 'clean\n'}, message='init')
