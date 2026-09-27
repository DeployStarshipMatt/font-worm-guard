#!/usr/bin/env python3
"""Install a trusted scanner copy before the existing pre-push hook."""
import pathlib
import shlex
import shutil
import subprocess
import sys

MARK = '# FONT_WORM_GUARD_V1'

def install(repo):
    repo = pathlib.Path(repo).resolve()
    def git(*args):
        return subprocess.check_output(['git', '-C', str(repo), *args], text=True).strip()
    hook = pathlib.Path(git('rev-parse', '--path-format=absolute', '--git-path', 'hooks/pre-push'))
    common = pathlib.Path(git('rev-parse', '--path-format=absolute', '--git-common-dir'))
    hook.parent.mkdir(parents=True, exist_ok=True)
    if hook.is_symlink(): raise ValueError('Refusing to replace a symlinked pre-push hook')
    previous = hook.read_text(encoding='utf-8') if hook.exists() else ''
    backup = hook.with_name('pre-push.before-worm-guard')
    if MARK in previous:
        if not backup.exists(): raise ValueError('Existing installation has no backup')
        previous = backup.read_text(encoding='utf-8')
    else:
        if backup.exists(): raise ValueError('Backup already exists; inspect it before installing')
        backup.write_text(previous, encoding='utf-8', newline='\n')
    scanner = common / 'font-worm-guard.py'
    shutil.copyfile(pathlib.Path(__file__).with_name('worm_guard.py'), scanner)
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
{previous if previous.strip() else ':'}
}}
printf '%s\\n' "$worm_guard_refs" | worm_guard_previous_hook "$@"
'''
    hook.write_text(text, encoding='utf-8', newline='\n')
    hook.chmod(hook.stat().st_mode | 0o111)
    print('Installed the pre-push upload guard.')
    print('Preserved the previous pre-push hook locally.')
    return hook

if __name__ == '__main__':
    install(sys.argv[1] if len(sys.argv) > 1 else '.')
