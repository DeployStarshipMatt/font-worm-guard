#!/usr/bin/env python3
"""Optional offline role-based authorization for installer maintenance actions.

A role policy is a small local JSON file that maps operating-system account
names to one of three roles:

- ``viewer``   may list and verify recovery snapshots.
- ``operator`` may also create snapshots and install the pre-push hook.
- ``admin``    may also restore (roll back) a snapshot.

Identity comes from the operating system account running the process, not from
environment variables or the free-form ``--actor`` audit label, so a caller
cannot claim another member's role by passing a different name. The policy
file itself must be a regular, non-symlinked file that is neither group- nor
world-writable. Anything unexpected fails closed.

This is a guardrail for shared machines where the policy file is owned by a
different account. It is not a sandbox: any account that can edit the policy
file can grant itself any role.
"""
import argparse
import json
import os
import pathlib
import re
import stat
import sys

from worm_guard import AccessDeniedError, verify_safe_permissions

POLICY_ENV = 'FONT_WORM_GUARD_ROLE_POLICY'
# Audit actor recorded when the operating system account cannot be determined.
UNAUTHENTICATED_ACTOR = 'unauthenticated'
POLICY_SCHEMA_VERSION = 1
MAX_POLICY_BYTES = 64 * 1024

_VIEWER_ACTIONS = frozenset({'backup.list', 'backup.verify'})
_OPERATOR_ACTIONS = _VIEWER_ACTIONS | frozenset({'backup.create', 'hook.install'})
_ADMIN_ACTIONS = _OPERATOR_ACTIONS | frozenset({'backup.restore'})

ROLE_ACTIONS = {
    'viewer': _VIEWER_ACTIONS,
    'operator': _OPERATOR_ACTIONS,
    'admin': _ADMIN_ACTIONS,
}
KNOWN_ACTIONS = _ADMIN_ACTIONS

_MEMBER_NAME_RE = re.compile(r'\A[A-Za-z0-9_][A-Za-z0-9._-]{0,63}\Z', re.ASCII)
_ALLOWED_TOP_LEVEL_KEYS = frozenset({'version', 'members'})


class RolePolicyError(ValueError):
    """Raised fail-closed when a role policy file is missing, unsafe, or malformed."""


def _reject_duplicate_keys(pairs):
    seen = {}
    for key, value in pairs:
        if key in seen:
            raise RolePolicyError(f'duplicate key in role policy: {key!r}')
        seen[key] = value
    return seen


def parse_role_policy(data):
    """Validate a decoded policy object and return a ``{member: role}`` dict."""
    if not isinstance(data, dict):
        raise RolePolicyError('role policy must be a JSON object')
    unknown = sorted(set(data) - _ALLOWED_TOP_LEVEL_KEYS)
    if unknown:
        raise RolePolicyError(f'unknown role policy keys: {unknown}')
    version = data.get('version')
    if type(version) is not int or version != POLICY_SCHEMA_VERSION:
        raise RolePolicyError(f'role policy version must be the integer {POLICY_SCHEMA_VERSION}')
    members = data.get('members')
    if not isinstance(members, dict):
        raise RolePolicyError('role policy "members" must be a JSON object')
    parsed = {}
    for name, role in members.items():
        if not isinstance(name, str) or not _MEMBER_NAME_RE.match(name):
            raise RolePolicyError(f'invalid member name in role policy: {name!r}')
        if not isinstance(role, str) or role not in ROLE_ACTIONS:
            raise RolePolicyError(f'invalid role for member {name!r}: {role!r} (expected one of {sorted(ROLE_ACTIONS)})')
        parsed[name] = role
    return parsed


def _check_policy_file(path):
    # Reject symlinks (leaf or parent) and world-writable files first.
    verify_safe_permissions(path, 'role policy')
    try:
        st = path.lstat()
    except FileNotFoundError:
        raise RolePolicyError(f'role policy file not found: {path}') from None
    if not stat.S_ISREG(st.st_mode):
        raise RolePolicyError(f'role policy must be a regular file: {path}')
    if os.name != 'nt' and stat.S_IMODE(st.st_mode) & stat.S_IWGRP:
        raise AccessDeniedError(f'Refusing group-writable role policy: {path} (mode {oct(stat.S_IMODE(st.st_mode))})')
    if st.st_size > MAX_POLICY_BYTES:
        raise RolePolicyError(f'role policy exceeds {MAX_POLICY_BYTES} bytes: {path}')


def load_role_policy(path):
    """Read and validate a role policy file; return a ``{member: role}`` dict."""
    if not isinstance(path, (str, os.PathLike)):
        raise RolePolicyError('role policy path must be a non-empty path')
    text_path = os.fspath(path)
    if not isinstance(text_path, str) or not text_path.strip():
        raise RolePolicyError('role policy path must be a non-empty path')
    if '\x00' in text_path:
        raise RolePolicyError('role policy path must not contain NUL bytes')
    policy_path = pathlib.Path(text_path)
    _check_policy_file(policy_path)
    raw = policy_path.read_bytes()
    if len(raw) > MAX_POLICY_BYTES:
        raise RolePolicyError(f'role policy exceeds {MAX_POLICY_BYTES} bytes: {policy_path}')
    try:
        text = raw.decode('utf-8')
        data = json.loads(text, object_pairs_hook=_reject_duplicate_keys)
    except UnicodeDecodeError:
        raise RolePolicyError('role policy must be UTF-8 encoded JSON') from None
    except json.JSONDecodeError as error:
        raise RolePolicyError(f'role policy is not valid JSON (line {error.lineno})') from None
    return parse_role_policy(data)


def authenticated_os_user():
    """Return the account name of the effective OS user, ignoring spoofable environment variables."""
    try:
        if os.name == 'nt':
            name = os.getlogin()
        else:
            import pwd

            name = pwd.getpwuid(os.geteuid()).pw_name
    except (KeyError, OSError):
        raise AccessDeniedError('Cannot determine the operating system account for role authorization') from None
    if not isinstance(name, str) or not _MEMBER_NAME_RE.match(name):
        raise AccessDeniedError('Operating system account name is not a valid role policy member name')
    return name


def authorize_action(members, user, action):
    """Return the member's role if it permits ``action``; otherwise raise ``AccessDeniedError``.

    A malformed ``members`` mapping, role, or action raises ``RolePolicyError``
    (a configuration error), never a raw ``KeyError``/``TypeError``.
    """
    if not isinstance(action, str) or action not in KNOWN_ACTIONS:
        raise RolePolicyError(f'unknown action: {action!r}')
    if not isinstance(members, dict):
        raise RolePolicyError('role policy members must be a mapping of account name to role')
    if not isinstance(user, str) or user not in members:
        raise AccessDeniedError(f'Account {user!r} has no role in the role policy')
    role = members[user]
    if not isinstance(role, str) or role not in ROLE_ACTIONS:
        raise RolePolicyError(f'invalid role for member {user!r}: {role!r} (expected one of {sorted(ROLE_ACTIONS)})')
    if action not in ROLE_ACTIONS[role]:
        raise AccessDeniedError(f'Role {role!r} of account {user!r} does not permit {action}')
    return role


def enforce(policy_path, action, claimed_actor=None, user=None):
    """Load the policy, authenticate the OS account, and authorize ``action``.

    Returns ``(user, role)``. ``user`` may be passed when the caller already
    resolved the OS account with :func:`authenticated_os_user`. A
    ``claimed_actor`` that differs from the OS account is refused so the audit
    trail cannot record a borrowed identity.
    """
    members = load_role_policy(policy_path)
    if user is None:
        user = authenticated_os_user()
    if claimed_actor is not None and claimed_actor != user:
        raise AccessDeniedError(f'--actor {claimed_actor!r} does not match the authenticated account {user!r}')
    role = authorize_action(members, user, action)
    return user, role


def _cmd_roles(_args):
    print(json.dumps({role: sorted(actions) for role, actions in ROLE_ACTIONS.items()}, indent=2, sort_keys=True))
    return 0


def _refuse_check(error):
    print(f'Role check refused ({type(error).__name__}): {error}', file=sys.stderr)
    return 2


def _cmd_check(args):
    # An explicit --policy (even an empty one) is never replaced by the environment.
    policy_path = args.policy if args.policy is not None else (os.environ.get(POLICY_ENV) or None)
    if policy_path is None:
        print('Role check refused: pass --policy or set ' + POLICY_ENV + '.', file=sys.stderr)
        return 2
    # Exit 2: the policy or the account could not be trusted (load or lookup error).
    try:
        members = load_role_policy(policy_path)
        user = args.user if args.user is not None else authenticated_os_user()
    except (ValueError, OSError) as error:
        return _refuse_check(error)
    # Exit 1: a trusted policy denies this account the action.
    try:
        role = authorize_action(members, user, args.action)
    except RolePolicyError as error:
        return _refuse_check(error)
    except AccessDeniedError as error:
        print(json.dumps({'action': args.action, 'decision': 'DENIED', 'reason': str(error)}, sort_keys=True))
        return 1
    print(json.dumps({'action': args.action, 'decision': 'ALLOWED', 'role': role, 'user': user}, sort_keys=True))
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description='Inspect and check the optional installer role policy.')
    sub = parser.add_subparsers(dest='command', required=True)
    sub.add_parser('roles', help='Print the actions each role permits')
    check = sub.add_parser('check', help='Check whether an account may perform an action (exit 0 allowed, 1 denied, 2 error)')
    check.add_argument('--policy', help=f'Role policy JSON path (default: ${POLICY_ENV})')
    check.add_argument('--action', required=True, choices=sorted(KNOWN_ACTIONS))
    check.add_argument('--user', help='Account to check (default: the current OS account)')
    args = parser.parse_args(argv)
    if args.command == 'roles':
        return _cmd_roles(args)
    return _cmd_check(args)


if __name__ == '__main__':
    sys.exit(main())
