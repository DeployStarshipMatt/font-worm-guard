#!/usr/bin/env python3
"""Static, stdlib-only Git upload guard. Never imports or runs scanned files."""
import argparse
import pathlib
import re
import struct
import subprocess
import sys

FONT_EXTENSIONS = {'.woff', '.woff2', '.ttf', '.otf', '.eot'}
CONFIG = re.compile(r'(?:tailwind|postcss|vite|next|webpack|babel|eslint).*config\.[cm]?[jt]s$', re.I)
TEXT_EXTENSIONS = {'.js', '.mjs', '.cjs', '.ts', '.tsx', '.jsx', '.py', '.sh', '.ps1', '.json', '.yml', '.yaml'}

def font_error(data, ext):
    """Check container signature, declared size and directory bounds, not font rendering."""
    if ext in {'.woff', '.woff2'}:
        magic, minimum, entry_size = (b'wOFF', 44, 20) if ext == '.woff' else (b'wOF2', 48, 0)
        if len(data) < minimum or data[:4] != magic:
            return 'font extension does not match a binary font container'
        if struct.unpack_from('>I', data, 8)[0] != len(data):
            return 'font declared length differs from file length (possible appended code)'
        count, reserved = struct.unpack_from('>HH', data, 12)
        if not count or reserved or minimum + count * entry_size > len(data):
            return 'invalid font table directory'
    elif ext in {'.ttf', '.otf'}:
        if len(data) < 12 or data[:4] not in {b'\x00\x01\x00\x00', b'OTTO', b'true'}:
            return 'invalid OpenType/TrueType container'
        count = struct.unpack_from('>H', data, 4)[0]
        if not count or 12 + count * 16 > len(data):
            return 'invalid OpenType table directory'
        for index in range(count):
            offset, length = struct.unpack_from('>II', data, 12 + index * 16 + 8)
            if offset + length > len(data):
                return 'OpenType table extends beyond file'
    elif ext == '.eot':
        if len(data) < 82 or data[34:36] != b'LP' or struct.unpack_from('<I', data)[0] != len(data):
            return 'invalid Embedded OpenType container'
    return None

def inspect(path, data, oid=''):
    p = pathlib.PurePosixPath(path)
    rules = []
    if re.search(rb"global\s*\[\s*['\"]!['\"]\s*\]\s*=", data):
        rules.append('worm global marker assignment')
    if p.suffix.lower() in FONT_EXTENSIONS:
        error = font_error(data, p.suffix.lower())
        if error: rules.append(error)
    editor = any(part in {'.vscode', '.cursor'} for part in p.parts)
    config = bool(CONFIG.search(p.name))
    launch = editor or config or p.name == 'package.json' or p.suffix.lower() in {'.sh', '.ps1'}
    if editor:
        if re.search(rb'\bfolderOpen\b', data): rules.append('automatic folder-open task requires security review')
        if re.search(rb'"task\.allowAutomaticTasks"\s*:\s*(?:true|"on")', data):
            rules.append('automatic editor tasks enabled')
    if launch and re.search(rb'\b(?:node|require|readFile(?:Sync)?)\b', data) and re.search(rb'\.(?:woff2?|ttf|otf|eot)\b', data, re.I):
        rules.append('executable configuration references a font as code')
    if config:
        if max(map(len, data.splitlines()), default=0) > 1000:
            rules.append('oversized build-config line requires security review')
        if re.search(rb'(?:eval\s*\(|new\s+Function\s*\(|[ \t]{200,}\S)', data):
            rules.append('dynamic execution or concealed append in build config')
    if p.suffix.lower() in TEXT_EXTENSIONS:
        if re.search(rb'[\xf3][\xa0][\x84-\x87][\x80-\xbf](?:[\xf3][\xa0][\x84-\x87][\x80-\xbf]){15}', data):
            rules.append('hidden Unicode payload sequence')
    return sorted(set(rules))

def git(repo, *args):
    return subprocess.check_output(['git', '-C', str(repo), *args], stderr=subprocess.PIPE)

def commit(repo, ref):
    return git(repo, 'rev-parse', '--verify', '--end-of-options', ref + '^{commit}').decode().strip()

def scan_commits(repo, commits):
    blobs = {}
    for sha in set(commits):
        for row in git(repo, 'ls-tree', '-rz', sha).split(b'\0'):
            if not row: continue
            meta, rawpath = row.split(b'\t', 1)
            mode, kind, oid = meta.decode().split()
            path = rawpath.decode('utf-8', 'replace')
            if kind == 'blob': blobs.setdefault(oid, set()).add(path)
    proc = subprocess.Popen(['git', '-C', str(repo), 'cat-file', '--batch'], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    findings = []
    try:
        for oid, paths in blobs.items():
            proc.stdin.write((oid + '\n').encode()); proc.stdin.flush()
            header = proc.stdout.readline().split()
            if len(header) != 3 or header[1] != b'blob': raise ValueError('Cannot read Git blob')
            size = int(header[2]); data = proc.stdout.read(size)
            if len(data) != size or proc.stdout.read(1) != b'\n': raise ValueError('Truncated Git blob')
            for path in sorted(paths):
                for rule in inspect(path, data, oid): findings.append((path, oid, rule))
    finally:
        proc.stdin.close(); proc.stdout.close(); proc.wait()
    if proc.returncode: raise ValueError('Git object reader failed')
    return findings, len(blobs)

def outgoing(repo, lines):
    commits = set()
    for line in lines:
        if not line.strip(): continue
        parts = line.split()
        if len(parts) != 4: raise ValueError('Malformed pre-push input')
        _, local, _, remote = parts
        if not re.fullmatch('[0-9a-f]{40}|[0-9a-f]{64}', local) or not re.fullmatch('[0-9a-f]{40}|[0-9a-f]{64}', remote):
            raise ValueError('Invalid object ID in pre-push input')
        if set(local) == {'0'}: continue  # branch deletion uploads no objects
        tip = commit(repo, local); commits.add(tip)
        args = ['rev-list', tip]
        if set(remote) != {'0'}:
            try: base = commit(repo, remote)
            except subprocess.CalledProcessError: base = None
            if base: args.append('^' + base)
        commits.update(git(repo, *args).decode().splitlines())
    return commits

def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--repo', default='.')
    parser.add_argument('--pre-push', action='store_true')
    parser.add_argument('--all-refs', action='store_true', help='Scan local and fetched remote branch tips')
    parser.add_argument('--ref', default='HEAD')
    parser.add_argument('--base', help='Also scan all commits since this base')
    args = parser.parse_args(argv)
    if args.all_refs and (args.pre_push or args.base):
        parser.error('--all-refs cannot be combined with --pre-push or --base')
    try:
        if args.pre_push: commits = outgoing(args.repo, sys.stdin)
        elif args.all_refs:
            refs = git(args.repo, 'for-each-ref', '--format=%(refname)', 'refs/heads', 'refs/remotes').decode().splitlines()
            commits = {commit(args.repo, ref) for ref in refs}
            if not commits: raise ValueError('No branch tips to inspect')
        else:
            tip = commit(args.repo, args.ref); commits = {tip}
            if args.base:
                base = commit(args.repo, args.base)
                commits.update(git(args.repo, 'rev-list', tip, '^' + base).decode().splitlines())
        findings, count = scan_commits(args.repo, commits)
        for path, oid, rule in findings:
            print('BLOCK ' + repr(path) + ': ' + rule)
        print(f'Worm guard: {len(commits)} commit(s), {count} unique blobs, {len(findings)} finding(s).')
        return 1 if findings else 0
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        print('Worm guard could not complete; upload blocked (' + type(error).__name__ + ').', file=sys.stderr)
        return 2

if __name__ == '__main__':
    sys.exit(main())
