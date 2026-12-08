#!/usr/bin/env python3
"""Install a trusted scanner copy before the existing pre-push hook."""
import argparse
import pathlib
import shlex
import shutil
import stat
import subprocess
import sys

MARK = '# FONT_WORM_GUARD_V1'
POSIX_SHELLS = {'sh', 'dash', 'ash'}

def legacy_hook_body(previous, backup):
    """Return the shell body that chains to the preserved pre-push hook.

    Hooks without a shebang or with a POSIX sh shebang are inlined, as Git
    would run them with sh. Any other interpreter (bash, python, node, env -S,
    ...) runs the preserved backup file through its own shebang interpreter so
    the hook text is never parsed by sh.
    """
    if not previous.strip():
        return ':'
    first = previous.splitlines()[0]
    line = first[2:].strip() if first.startswith('#!') else ''
    tokens = line.split()
    if not tokens:
        return previous
    interpreter = tokens[0]
    rest = line[len(interpreter):].strip()
    name = pathlib.PurePosixPath(interpreter).name
    if name == 'env' and rest.startswith('-'):
        # env options such as -S parse their own string, so keep it as one argument.
        args = [rest]
    else:
        args = tokens[1:]
        if name == 'env' and args:
            name = pathlib.PurePosixPath(args[0]).name
    if name in POSIX_SHELLS:
        return previous
    command = ' '.join(shlex.quote(part) for part in [interpreter, *args])
    return f'{command} {shlex.quote(backup.as_posix())} "$@"'

_OS_ROOT_SYMLINKS = {pathlib.Path('/var'), pathlib.Path('/tmp'), pathlib.Path('/etc')}


def _check_not_world_writable(path, label, allow_leaf_symlink=False):
    if not allow_leaf_symlink and path.is_symlink():
        raise ValueError(f'Refusing symlinked {label}: {path}')
    cur = path.parent
    while cur != cur.parent:
        if cur.is_symlink() and cur not in _OS_ROOT_SYMLINKS:
            raise ValueError(f'Refusing {label} under symlinked parent directory: {cur}')
        cur = cur.parent
    if not path.is_symlink() and path.exists():
        mode = stat.S_IMODE(path.stat().st_mode)
        if mode & stat.S_IWOTH:
            raise ValueError(f'Refusing world-writable {label}: {path} (mode {oct(mode)})')


def install(repo):
    raw_repo = pathlib.Path(repo)
    _check_not_world_writable(raw_repo, 'repository directory')
    repo = raw_repo.resolve()
    if not repo.exists():
        raise ValueError(f'Target repository directory does not exist: {repo}')
    if not repo.is_dir():
        raise ValueError(f'Target repository path is not a directory: {repo}')
    def git(*args):
        return subprocess.check_output(
            ['git', '-C', str(repo), *args],
            text=True,
            stderr=subprocess.PIPE,
        ).strip()
    hook = pathlib.Path(git('rev-parse', '--path-format=absolute', '--git-path', 'hooks/pre-push'))
    common = pathlib.Path(git('rev-parse', '--path-format=absolute', '--git-common-dir'))
    hook.parent.mkdir(parents=True, exist_ok=True)
    backup = hook.with_name('pre-push.before-worm-guard')
    scanner = common / 'font-worm-guard.py'
    raw_hooks = subprocess.run(
        ['git', '-C', str(repo), 'config', '--get', 'core.hooksPath'],
        text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    )
    if raw_hooks.returncode == 0 and raw_hooks.stdout.strip():
        raw_hp = pathlib.Path(raw_hooks.stdout.strip())
        if not raw_hp.is_absolute():
            raw_hp = raw_repo / raw_hp
        _check_not_world_writable(raw_hp, 'configured hooks directory')
    _check_not_world_writable(repo, 'repository directory')
    _check_not_world_writable(hook.parent, 'hooks directory')
    _check_not_world_writable(hook, 'pre-push hook', allow_leaf_symlink=True)
    _check_not_world_writable(backup, 'pre-push backup', allow_leaf_symlink=True)
    _check_not_world_writable(scanner, 'scanner copy', allow_leaf_symlink=True)
    if hook.is_symlink():
        raise ValueError('Refusing to replace a symlinked pre-push hook')
    if hook.is_dir():
        raise ValueError('Refusing to replace a pre-push directory')
    if backup.is_symlink():
        raise ValueError('Refusing to use a symlinked pre-push backup')
    if backup.is_dir():
        raise ValueError('Refusing to use a directory as the pre-push backup')
    if scanner.is_symlink():
        raise ValueError('Refusing to overwrite a symlinked scanner copy')
    if scanner.is_dir():
        raise ValueError('Refusing to overwrite a directory at the scanner copy path')
    previous = hook.read_text(encoding='utf-8') if hook.exists() else ''
    if MARK in previous:
        if not backup.exists(): raise ValueError('Existing installation has no backup')
        previous = backup.read_text(encoding='utf-8')
    else:
        if backup.exists(): raise ValueError('Backup already exists; inspect it before installing')
        backup.write_text(previous, encoding='utf-8', newline='\n')
    shutil.copyfile(pathlib.Path(__file__).with_name('worm_guard.py'), scanner)
    scanner.chmod(0o644)
    python = shlex.quote(pathlib.Path(sys.executable).as_posix())
    guard = shlex.quote(scanner.as_posix())
    text = f'''#!/bin/sh
{MARK}
# Run the reviewed snapshot before any legacy hook or project tooling.
worm_guard_refs=$(cat) || exit 2
printf '%s\\n' "$worm_guard_refs" | {python} {guard} --repo "$(git rev-parse --show-toplevel)" --pre-push
worm_guard_status=$?
if [ "$worm_guard_status" -ne 0 ]; then exit "$worm_guard_status"; fi
worm_guard_previous_hook() {{
{legacy_hook_body(previous, backup)}
}}
printf '%s\\n' "$worm_guard_refs" | worm_guard_previous_hook "$@"
'''
    hook.write_text(text, encoding='utf-8', newline='\n')
    hook.chmod(0o755)
    print('Installed the pre-push upload guard.')
    print('Preserved the previous pre-push hook locally.')
    return hook

def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('repo', nargs='?', default='.', help='Target Git repository path (default: .)')
    args = parser.parse_args(argv)
    try:
        install(args.repo)
        return 0
    except ValueError as error:
        print(f'Worm guard install refused: {error}.', file=sys.stderr)
        return 2
    except subprocess.CalledProcessError as error:
        detail = (error.stderr or '').strip()
        suffix = f': {detail}' if detail else ''
        print(f'Worm guard install failed: target is not a valid Git repository{suffix}', file=sys.stderr)
        return 2
    except OSError as error:
        print(f'Worm guard install failed ({type(error).__name__}): {error}', file=sys.stderr)
        return 2

if __name__ == '__main__':
    sys.exit(main())
