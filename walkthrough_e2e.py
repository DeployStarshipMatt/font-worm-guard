#!/usr/bin/env python3
"""Offline end-to-end walkthrough and characterization harness (zero telemetry, stdlib-only)."""

from __future__ import annotations

import argparse
import contextlib
from dataclasses import dataclass
import io
import json
import os
import pathlib
import re
import struct
import subprocess
import sys
import tempfile
from typing import Callable

import install_worm_guard
import scorecard_monitor
import validate_contracts
import worm_guard

WALKTHROUGH_SCHEMA_VERSION = '1.0'
DEFAULT_MAX_SCENARIOS = 32
MAX_SCENARIOS_CAP = 100
DEFAULT_MAX_REPORT_BYTES = 2 * 1024 * 1024
MAX_REPORT_BYTES_CAP = 16 * 1024 * 1024

SCENARIO_ID_RE = re.compile(r'\A[a-z0-9][a-z0-9-]{0,63}\Z', re.ASCII)
FORBIDDEN_KEYS = frozenset({'__proto__', 'constructor', 'prototype'})


def _require_bool(value: object, label: str) -> bool:
    if not isinstance(value, bool):
        raise ValueError(f'{label} must be a boolean')
    return value

def _require_bounded_int(value: object, label: str, *, minimum: int = 1, maximum: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum or value > maximum:
        raise ValueError(f'{label} must be an integer between {minimum} and {maximum}')
    return value

def _require_non_negative_int(value: object, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError(f'{label} must be a non-negative integer')
    return value

def validate_scenario_id(raw: object) -> str:
    """Validate an ASCII kebab-case scenario identifier fail-closed."""
    if not isinstance(raw, str):
        raise ValueError('scenario id must be a string')
    cleaned = raw.strip()
    if cleaned != raw or cleaned in FORBIDDEN_KEYS or not SCENARIO_ID_RE.fullmatch(cleaned):
        raise ValueError(f'Invalid scenario id: {raw!r}')
    return cleaned


def _reject_unsafe_json_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    obj: dict[str, object] = {}
    for key, val in pairs:
        if key in FORBIDDEN_KEYS:
            raise ValueError(f'Forbidden JSON key {key!r} rejected fail-closed')
        if key in obj:
            raise ValueError(f'Duplicate JSON key {key!r} rejected fail-closed')
        obj[key] = val
    return obj

def _resolve_within(root: pathlib.Path, rel_path: str, label: str = 'fixture path') -> pathlib.Path:
    if not isinstance(rel_path, str) or not rel_path or '\x00' in rel_path:
        raise ValueError(f'Invalid {label}: {rel_path!r}')
    root_resolved = root.resolve()
    candidate = (root_resolved / rel_path).resolve()
    if not candidate.is_relative_to(root_resolved) or candidate == root_resolved:
        raise ValueError(f'Path escapes sandbox root ({label}): {rel_path!r}')
    return candidate

def _validate_report_path(path: pathlib.Path | str, *, strict_permissions: bool = True) -> pathlib.Path:
    if not isinstance(path, (str, pathlib.Path)) or not str(path).strip() or '\x00' in str(path):
        raise ValueError('Report path must be a non-empty valid path')
    p = pathlib.Path(path)
    if p.is_symlink():
        raise worm_guard.AccessDeniedError(f'Refusing symlinked walkthrough report path: {p}')
    if p.exists() and p.is_dir():
        raise ValueError(f'Walkthrough report path is a directory: {p}')
    if strict_permissions:
        worm_guard.verify_safe_permissions(p, 'walkthrough report')
    return p


def build_valid_woff2() -> bytes:
    """Build a minimal inert valid WOFF2 binary header fixture."""
    data = bytearray(50); data[:4] = b'wOF2'
    struct.pack_into('>I', data, 8, len(data)); struct.pack_into('>H', data, 12, 1)
    return bytes(data)

def build_valid_woff() -> bytes:
    """Build a minimal inert valid WOFF binary header fixture."""
    data = bytearray(64); data[:4] = b'wOFF'
    struct.pack_into('>I', data, 8, len(data)); struct.pack_into('>H', data, 12, 1)
    return bytes(data)

def build_valid_ttf() -> bytes:
    """Build a minimal inert valid TrueType container header fixture."""
    data = bytearray(32); data[:4] = b'\x00\x01\x00\x00'
    struct.pack_into('>H', data, 4, 1); struct.pack_into('>II', data, 20, 28, 4)
    return bytes(data)

def build_valid_eot() -> bytes:
    """Build a minimal inert valid Embedded OpenType container fixture."""
    data = bytearray(82); struct.pack_into('<I', data, 0, len(data)); data[34:36] = b'LP'
    return bytes(data)


class _SandboxRepo:
    """Isolated disposable local Git repository for offline walkthrough scenarios."""

    def __init__(self, root: pathlib.Path) -> None:
        self.repo = root / 'repo'
        self.repo.mkdir(parents=True, exist_ok=True)
        self.git('init', '-q', '-b', 'main')
        self.git('config', 'user.name', 'Walkthrough Harness')
        self.git('config', 'user.email', 'walkthrough@example.invalid')
        self.git('config', 'commit.gpgsign', 'false')

    def git(self, *args: str) -> bytes:
        res = subprocess.run(
            ['git', '-c', 'init.templateDir=', '-C', str(self.repo), *args],
            capture_output=True,
            check=True,
        )
        return res.stdout

    def write(self, rel_path: str, data: bytes) -> pathlib.Path:
        target = _resolve_within(self.repo, rel_path, 'sandbox file')
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
        return target

    def commit(self, message: str = 'fixture') -> str:
        self.git('add', '-A')
        self.git('commit', '-qm', message)
        return self.git('rev-parse', 'HEAD').decode('utf-8').strip()


def _invoke_cli(
    entrypoint: Callable[[list[str]], int],
    argv: list[str],
    *,
    stdin_text: str | None = None,
) -> tuple[int, str, str]:
    out, err, saved_stdin = io.StringIO(), io.StringIO(), sys.stdin
    try:
        if stdin_text is not None:
            sys.stdin = io.StringIO(stdin_text)
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = entrypoint(argv)
    except SystemExit as exc:
        rc = int(exc.code) if isinstance(exc.code, int) else 2
    finally:
        sys.stdin = saved_stdin
    return rc, out.getvalue(), err.getvalue()


def _assert(condition: bool, message: str) -> None:
    if not condition:
        raise AssertionError(message)


def _scenario_clean_scan(sandbox_root: pathlib.Path) -> tuple[int, str]:
    sb = _SandboxRepo(sandbox_root)
    sb.write('README.md', b'clean fixture\n'); sb.write('public/fonts/ok.woff2', build_valid_woff2()); sb.commit('clean initial')
    ledger = sandbox_root / 'scorecard.json'
    rc, out, _ = _invoke_cli(worm_guard.main, ['--repo', str(sb.repo), '--ref', 'HEAD', '--scorecard-ledger', str(ledger), '--department', 'core'])
    _assert(rc == 0 and '0 finding(s)' in out and ledger.is_file(), f'Clean scan failed (rc={rc})')
    mon_rc, mon_out, _ = _invoke_cli(scorecard_monitor.main, ['--ledger', str(ledger), '--expect-department', 'core', '--json'])
    _assert(mon_rc == 0 and json.loads(mon_out).get('status') == 'GREEN', f'Expected GREEN scorecard (rc={mon_rc})')
    return 5, 'Clean HEAD scan exited 0 and recorded GREEN department scorecard.'

def _scenario_disguised_font_block(sandbox_root: pathlib.Path) -> tuple[int, str]:
    sb = _SandboxRepo(sandbox_root)
    sb.write('assets/bad.woff2', b'inert fake font bytes'); sb.commit('commit disguised font')
    sb.write('assets/bad.woff2', build_valid_woff2())
    rc, out, _ = _invoke_cli(worm_guard.main, ['--repo', str(sb.repo), '--ref', 'HEAD'])
    _assert(rc == 1 and 'BLOCK' in out and 'assets/bad.woff2' in out, f'Expected exit 1 BLOCK, got {rc}')
    return 2, 'Committed disguised font blocked (exit 1) despite clean working tree overwrite.'

def _scenario_history_range_block(sandbox_root: pathlib.Path) -> tuple[int, str]:
    sb = _SandboxRepo(sandbox_root)
    sb.write('README.md', b'base\n'); base_sha = sb.commit('base')
    sb.write('assets/transient.woff2', b'not a real font'); sb.commit('add suspicious file')
    sb.git('rm', 'assets/transient.woff2'); tip_sha = sb.commit('remove suspicious file')
    head_rc, _, _ = _invoke_cli(worm_guard.main, ['--repo', str(sb.repo), '--ref', 'HEAD'])
    range_rc, range_out, _ = _invoke_cli(worm_guard.main, ['--repo', str(sb.repo), '--ref', tip_sha, '--base', base_sha])
    pp_rc, _, _ = _invoke_cli(worm_guard.main, ['--repo', str(sb.repo), '--pre-push'], stdin_text=f'refs/heads/main {tip_sha} refs/heads/main {base_sha}\n')
    _assert(head_rc == 0 and range_rc == 1 and 'assets/transient.woff2' in range_out and pp_rc == 1, 'History block failed')
    return 4, 'Added-then-removed payload stays blocked in --base and --pre-push scans.'


def _scenario_rule_matrix_characterization(_sandbox_root: pathlib.Path) -> tuple[int, str]:
    positive_cases = (
        ('a.woff2', build_valid_woff2() + b'x'),
        ('a.woff', b'not woff'),
        ('a.ttf', b'\x00\x01\x00\x00'),
        ('a.eot', b'bad eot'),
        ('src/app.js', b'global' + b"['!']='marker'"),
        ('.vscode/tasks.json', b'{"runOn":"folderOpen"}'),
        ('.cursor/settings.json', b'{"task.allowAutomaticTasks":"on"}'),
        ('package.json', b'{"scripts":{"build":"node a.woff2"}}'),
        ('tailwind.config.js', b'x' * 1001),
        ('postcss.config.cjs', b'a' + b' ' * 200 + b'b'),
        ('a.ts', chr(0xE0100).encode('utf-8') * 16),
    )
    clean_cases = (
        ('a.woff2', build_valid_woff2()),
        ('a.woff', build_valid_woff()),
        ('a.ttf', build_valid_ttf()),
        ('a.eot', build_valid_eot()),
        ('.vscode/settings.json', b'{"task.allowAutomaticTasks":"off"}'),
        ('tailwind.config.js', b'x' * 1000),
        ('postcss.config.cjs', b'a' + b' ' * 199 + b'b'),
        ('a.ts', chr(0xE0100).encode('utf-8') * 15),
    )
    for rel, payload in positive_cases:
        _assert(bool(worm_guard.inspect(rel, payload)), f'Expected finding for {rel}')
    for rel, payload in clean_cases:
        _assert(worm_guard.inspect(rel, payload) == [], f'Expected clean control for {rel}')
    return len(positive_cases) + len(clean_cases), 'All 6 detection rule families and boundary controls characterized cleanly.'


def _scenario_quota_and_access_denial(sandbox_root: pathlib.Path) -> tuple[int, str]:
    sb = _SandboxRepo(sandbox_root)
    sb.write('a.txt', b'1234567890')
    sb.write('b.txt', b'abcdefghij')
    tip = sb.commit('two blobs')

    blob_rc, _, blob_err = _invoke_cli(worm_guard.main, ['--repo', str(sb.repo), '--ref', 'HEAD', '--max-blobs', '1'])
    size_rc, _, size_err = _invoke_cli(worm_guard.main, ['--repo', str(sb.repo), '--ref', 'HEAD', '--max-blob-bytes', '4'])
    stdin_line = f'refs/heads/prod {tip} refs/heads/prod {"0" * 40}\n'
    deny_rc, _, deny_err = _invoke_cli(
        worm_guard.main, ['--repo', str(sb.repo), '--pre-push', '--deny-ref-prefix', 'refs/heads/prod'], stdin_text=stdin_line
    )
    allow_rc, _, allow_err = _invoke_cli(
        worm_guard.main, ['--repo', str(sb.repo), '--pre-push', '--allow-ref-prefix', 'refs/heads/feature/'], stdin_text=stdin_line
    )
    _assert(blob_rc == 2 and 'QuotaExceededError' in blob_err, 'max-blobs quota must fail closed')
    _assert(size_rc == 2 and 'QuotaExceededError' in size_err, 'max-blob-bytes quota must fail closed')
    _assert(deny_rc == 2 and 'AccessDeniedError' in deny_err, 'denied ref prefix must fail closed')
    _assert(allow_rc == 2 and 'AccessDeniedError' in allow_err, 'outside allow prefix must fail closed')
    return 4, 'ScanQuota and AccessPolicy enforced fail-closed exit 2 on abuse and policy denial.'


def _scenario_hook_install_backup_restore(sandbox_root: pathlib.Path) -> tuple[int, str]:
    sb = _SandboxRepo(sandbox_root)
    sb.write('README.md', b'hook lifecycle\n')
    sb.commit('init')
    hooks_dir = sb.repo / '.git' / 'hooks'
    hooks_dir.mkdir(parents=True, exist_ok=True)
    hook_path = hooks_dir / 'pre-push'
    original_hook = '#!/bin/sh\necho legacy-hook\n'
    hook_path.write_text(original_hook, encoding='utf-8', newline='\n')
    hook_path.chmod(0o755)

    rc1, _, _ = _invoke_cli(install_worm_guard.main, [str(sb.repo)])
    installed_bytes = hook_path.read_bytes()
    rc2, _, _ = _invoke_cli(install_worm_guard.main, [str(sb.repo)])
    backups = install_worm_guard.list_backups(sb.repo)
    _assert(rc1 == 0 and rc2 == 0 and hook_path.read_bytes() == installed_bytes, 'Idempotent install failed')
    _assert(len(backups) >= 2 and all(b['valid'] for b in backups), 'Snapshots must verify cleanly')

    rc_restore, _, _ = _invoke_cli(install_worm_guard.main, [str(sb.repo), '--restore', '--snapshot', backups[-1]['snapshotId']])
    _assert(rc_restore == 0 and hook_path.read_text(encoding='utf-8') == original_hook, 'Atomic restore failed')
    return 6, 'Hook install, idempotent reinstall, SHA-256 backup verification, and atomic restore verified.'


def _scenario_scorecard_silence_and_recovery(sandbox_root: pathlib.Path) -> tuple[int, str]:
    ledger = sandbox_root / 'dept-ledger.json'
    scorecard_monitor.record_scan_event(ledger, scorecard_monitor.ScanEvent('infra', '2026-12-07T00:00:00Z', 1, 2, 0, 0))
    base_args = [
        '--ledger', str(ledger), '--expect-department', 'infra', '--expect-department', 'payments',
        '--max-silence-seconds', '3600', '--now-utc', '2026-12-08T12:00:00Z', '--json',
    ]
    rc_alert, out_alert, _ = _invoke_cli(scorecard_monitor.main, base_args)
    codes = {a['code'] for a in json.loads(out_alert)['alerts']}
    _assert(rc_alert == 1 and {'SILENCE_STALE', 'SILENCE_MISSING'} <= codes, 'Expected silence alerts')

    scorecard_monitor.record_scan_event(ledger, scorecard_monitor.ScanEvent('infra', '2026-12-08T11:50:00Z', 1, 2, 0, 0))
    scorecard_monitor.record_scan_event(ledger, scorecard_monitor.ScanEvent('payments', '2026-12-08T11:55:00Z', 1, 2, 0, 0))
    rc_ok, out_ok, _ = _invoke_cli(scorecard_monitor.main, base_args)
    _assert(rc_ok == 0 and json.loads(out_ok)['status'] == 'GREEN', 'Expected GREEN recovery')

    corrupt = sandbox_root / 'corrupt-ledger.json'
    corrupt.write_text('{"schemaVersion":"1.0","events":[],"events":[]}', encoding='utf-8')
    rc_bad, _, _ = _invoke_cli(scorecard_monitor.main, ['--ledger', str(corrupt)])
    _assert(rc_bad == 2, f'Expected duplicate-key ledger exit 2, got {rc_bad}')
    return 4, 'Scorecard silence alerts, GREEN recovery, and corrupt ledger fail-closed exit 2 verified.'


def _scenario_malformed_input_fail_closed(sandbox_root: pathlib.Path) -> tuple[int, str]:
    sb = _SandboxRepo(sandbox_root)
    sb.write('README.md', b'clean\n')
    sb.commit('init')
    cases = (
        (['--repo', str(sb.repo), '--pre-push'], 'not-four-fields\n'),
        (['--repo', str(sb.repo), '--pre-push'], 'refs/heads/main zzzz refs/heads/main 0000\n'),
        (['--repo', str(sb.repo), '--ref', 'refs/heads/does-not-exist'], None),
        (['--repo', str(sb.repo), '--all-refs', '--base', 'HEAD'], None),
    )
    for argv, stdin_text in cases:
        rc, _, _ = _invoke_cli(worm_guard.main, argv, stdin_text=stdin_text)
        _assert(rc == 2, f'Expected exit 2 for {argv}, got {rc}')
    return len(cases), 'Malformed stdin, invalid OIDs, missing refs, and conflicting flags all exited 2.'


@dataclass(frozen=True)
class WalkthroughScenario:
    """Declarative end-to-end walkthrough scenario definition."""

    scenario_id: str
    title: str
    runner: Callable[[pathlib.Path], tuple[int, str]]


WALKTHROUGH_SCENARIOS: tuple[WalkthroughScenario, ...] = (
    WalkthroughScenario('clean-scan', 'Clean Repository Scan & Scorecard Recording', _scenario_clean_scan),
    WalkthroughScenario('disguised-font-block', 'Disguised Font Committed-Bytes Enforcement', _scenario_disguised_font_block),
    WalkthroughScenario('history-range-block', 'Added-Then-Removed History Range Detection', _scenario_history_range_block),
    WalkthroughScenario('rule-matrix-characterization', 'Six Rule Families & Boundary Characterization', _scenario_rule_matrix_characterization),
    WalkthroughScenario('quota-and-access-denial', 'ScanQuota Abuse & AccessPolicy Ref Denial', _scenario_quota_and_access_denial),
    WalkthroughScenario('hook-install-backup-restore', 'Hook Install, Verified Backup & Atomic Restore', _scenario_hook_install_backup_restore),
    WalkthroughScenario('scorecard-silence-and-recovery', 'Department Silence Alerts & Recovery', _scenario_scorecard_silence_and_recovery),
    WalkthroughScenario('malformed-input-fail-closed', 'Malformed Input & Flag Fail-Closed Exit 2', _scenario_malformed_input_fail_closed),
)

SCENARIO_INDEX: dict[str, WalkthroughScenario] = {s.scenario_id: s for s in WALKTHROUGH_SCENARIOS}


@dataclass(frozen=True)
class WalkthroughConfig:
    """Validated bounds and execution switches for the offline walkthrough harness."""

    scenarios: tuple[str, ...] = ()
    dry_run: bool = False
    fail_fast: bool = False
    max_scenarios: int = DEFAULT_MAX_SCENARIOS
    max_report_bytes: int = DEFAULT_MAX_REPORT_BYTES
    strict_permissions: bool = True
    now_utc: str | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, 'scenarios', tuple(validate_scenario_id(i) for i in (self.scenarios or ())))
        _require_bool(self.dry_run, 'dry_run')
        _require_bool(self.fail_fast, 'fail_fast')
        _require_bounded_int(self.max_scenarios, 'max_scenarios', minimum=1, maximum=MAX_SCENARIOS_CAP)
        _require_bounded_int(self.max_report_bytes, 'max_report_bytes', minimum=256, maximum=MAX_REPORT_BYTES_CAP)
        _require_bool(self.strict_permissions, 'strict_permissions')
        if self.now_utc is not None:
            scorecard_monitor.parse_utc_timestamp(self.now_utc, 'now_utc')


def resolve_scenarios(
    requested: tuple[str, ...] | list[str] = (),
    *,
    registry: tuple[WalkthroughScenario, ...] = WALKTHROUGH_SCENARIOS,
    max_scenarios: int = DEFAULT_MAX_SCENARIOS,
) -> list[WalkthroughScenario]:
    """Resolve and bound requested walkthrough scenarios fail-closed."""
    _require_bounded_int(max_scenarios, 'max_scenarios', minimum=1, maximum=MAX_SCENARIOS_CAP)
    by_id = {s.scenario_id: s for s in registry}
    if not requested:
        selected = list(registry)
    else:
        selected, seen = [], set()
        for raw in requested:
            sid = validate_scenario_id(raw)
            if sid not in by_id:
                raise ValueError(f'Unknown walkthrough scenario: {sid!r}')
            if sid not in seen:
                seen.add(sid)
                selected.append(by_id[sid])
    if len(selected) > max_scenarios:
        raise worm_guard.QuotaExceededError(
            f'Requested walkthrough scenario count ({len(selected)}) exceeds max_scenarios ({max_scenarios})'
        )
    return selected


def _execute_single_scenario(sc: WalkthroughScenario) -> dict[str, object]:
    with tempfile.TemporaryDirectory(prefix='fwg-walkthrough-') as tmp_dir:
        try:
            assertions, detail = sc.runner(pathlib.Path(tmp_dir))
            return {'id': sc.scenario_id, 'title': sc.title, 'status': 'PASS', 'assertionsPassed': assertions, 'detail': detail}
        except Exception as exc:  # noqa: BLE001 - isolate partial failures per scenario
            return {'id': sc.scenario_id, 'title': sc.title, 'status': 'FAIL', 'assertionsPassed': 0, 'detail': f'{type(exc).__name__}: {exc}'}


def run_walkthrough(
    config: WalkthroughConfig | None = None,
    *,
    registry: tuple[WalkthroughScenario, ...] = WALKTHROUGH_SCENARIOS,
) -> dict[str, object]:
    """Run offline walkthrough scenarios in isolated temp sandboxes (or dry-run plan only)."""
    cfg = config if config is not None else WalkthroughConfig()
    eval_ts = cfg.now_utc if cfg.now_utc is not None else scorecard_monitor.format_utc(scorecard_monitor.utc_now())
    selected = resolve_scenarios(cfg.scenarios, registry=registry, max_scenarios=cfg.max_scenarios)

    if cfg.dry_run:
        return {
            'schemaVersion': WALKTHROUGH_SCHEMA_VERSION, 'executedAtUtc': eval_ts,
            'mode': 'dry-run', 'status': 'DRY_RUN',
            'plannedCount': len(selected), 'executedCount': 0, 'passedCount': 0, 'failedCount': 0, 'skippedCount': len(selected),
            'scenarios': [
                {'id': sc.scenario_id, 'title': sc.title, 'status': 'PLANNED', 'assertionsPassed': 0,
                 'detail': 'Dry-run only; no temporary repository or filesystem mutation executed.'}
                for sc in selected
            ],
        }

    results: list[dict[str, object]] = []
    passed = failed = skipped = 0
    halted = False
    for sc in selected:
        if halted:
            skipped += 1
            results.append({'id': sc.scenario_id, 'title': sc.title, 'status': 'SKIPPED',
                            'assertionsPassed': 0, 'detail': 'Skipped after earlier scenario failure (--fail-fast).'})
            continue
        item = _execute_single_scenario(sc)
        results.append(item)
        if item['status'] == 'PASS':
            passed += 1
        else:
            failed += 1
            halted = cfg.fail_fast

    return {
        'schemaVersion': WALKTHROUGH_SCHEMA_VERSION, 'executedAtUtc': eval_ts,
        'mode': 'execute', 'status': 'PASS' if failed == 0 else 'FAIL',
        'plannedCount': len(selected), 'executedCount': passed + failed,
        'passedCount': passed, 'failedCount': failed, 'skippedCount': skipped,
        'scenarios': results,
    }


def validate_walkthrough_report(payload: object) -> dict[str, object]:
    """Validate structure and accounting invariants of a walkthrough JSON report."""
    if not isinstance(payload, dict):
        raise ValueError('Walkthrough report root must be a JSON object')
    if payload.get('schemaVersion') != WALKTHROUGH_SCHEMA_VERSION:
        raise ValueError(f'Unsupported walkthrough schemaVersion: {payload.get("schemaVersion")!r}')
    scorecard_monitor.parse_utc_timestamp(payload.get('executedAtUtc'), 'executedAtUtc')  # type: ignore[arg-type]
    mode, status = payload.get('mode'), payload.get('status')
    if mode not in ('execute', 'dry-run') or status not in ('PASS', 'FAIL', 'DRY_RUN'):
        raise ValueError(f'Invalid walkthrough mode/status: {mode!r}/{status!r}')

    planned = _require_non_negative_int(payload.get('plannedCount'), 'plannedCount')
    executed = _require_non_negative_int(payload.get('executedCount'), 'executedCount')
    passed = _require_non_negative_int(payload.get('passedCount'), 'passedCount')
    failed = _require_non_negative_int(payload.get('failedCount'), 'failedCount')
    skipped = _require_non_negative_int(payload.get('skippedCount'), 'skippedCount')
    if executed != passed + failed or executed + skipped != planned:
        raise ValueError('Walkthrough report counts are inconsistent')
    if mode == 'dry-run' and (status != 'DRY_RUN' or executed != 0):
        raise ValueError('Dry-run report requires status DRY_RUN and executedCount 0')
    if mode == 'execute' and status != ('PASS' if failed == 0 else 'FAIL'):
        raise ValueError('Execute report status contradicts failedCount')

    raw_scenarios = payload.get('scenarios')
    if not isinstance(raw_scenarios, list) or len(raw_scenarios) != planned:
        raise ValueError('Walkthrough report scenarios list length must match plannedCount')
    actual = {'PASS': 0, 'FAIL': 0, 'SKIPPED': 0, 'PLANNED': 0}
    for entry in raw_scenarios:
        if not isinstance(entry, dict):
            raise ValueError('Scenario entry must be a JSON object')
        validate_scenario_id(entry.get('id'))
        sc_status = entry.get('status')
        if sc_status not in actual:
            raise ValueError(f'Invalid scenario status: {sc_status!r}')
        actual[sc_status] += 1
        _require_non_negative_int(entry.get('assertionsPassed'), 'assertionsPassed')
        if not isinstance(entry.get('title'), str) or not isinstance(entry.get('detail'), str):
            raise ValueError('Scenario title and detail must be strings')
    if actual['PASS'] != passed or actual['FAIL'] != failed or (actual['SKIPPED'] + actual['PLANNED']) != skipped:
        raise ValueError('Scenario status tallies do not match summary counts')
    if mode == 'dry-run' and actual['PLANNED'] != planned:
        raise ValueError('Dry-run report scenarios must all have status PLANNED')
    validate_contracts.validate_contract('walkthrough_receipt.v1', payload)
    return payload


def load_walkthrough_report(report_path: pathlib.Path | str, *, strict_permissions: bool = True) -> dict[str, object]:
    """Load and strictly validate a saved walkthrough JSON report fail-closed."""
    p = _validate_report_path(report_path, strict_permissions=strict_permissions)
    if not p.exists():
        raise FileNotFoundError(f'Walkthrough report not found: {p}')
    parsed = json.loads(p.read_text(encoding='utf-8'), object_pairs_hook=_reject_unsafe_json_keys)
    return validate_walkthrough_report(parsed)


def write_walkthrough_report(
    report_path: pathlib.Path | str,
    report: dict[str, object],
    *,
    max_report_bytes: int = DEFAULT_MAX_REPORT_BYTES,
    strict_permissions: bool = True,
) -> pathlib.Path:
    """Atomically write a validated walkthrough report with size and permission checks."""
    _require_bounded_int(max_report_bytes, 'max_report_bytes', minimum=256, maximum=MAX_REPORT_BYTES_CAP)
    validate_walkthrough_report(report)
    p = _validate_report_path(report_path, strict_permissions=strict_permissions)
    encoded = (json.dumps(report, indent=2) + '\n').encode('utf-8')
    if len(encoded) > max_report_bytes:
        raise worm_guard.QuotaExceededError(
            f'Walkthrough report size ({len(encoded)} bytes) exceeds max_report_bytes ({max_report_bytes})'
        )
    p.parent.mkdir(parents=True, exist_ok=True)
    if strict_permissions:
        worm_guard.verify_safe_permissions(p.parent, 'walkthrough report directory')
    fd, tmp_name = tempfile.mkstemp(prefix='.walkthrough-', suffix='.tmp', dir=str(p.parent))
    tmp_path = pathlib.Path(tmp_name)
    try:
        with os.fdopen(fd, 'wb') as handle:
            handle.write(encoded)
        os.chmod(tmp_path, 0o600)
        os.replace(tmp_path, p)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise
    return p


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--scenario', action='append', default=[], help='Specific scenario ID to run (repeatable)')
    p.add_argument('--list-scenarios', action='store_true', help='List available walkthrough scenarios and exit 0')
    p.add_argument('--dry-run', action='store_true', help='Validate plan and permissions without side effects')
    p.add_argument('--fail-fast', action='store_true', help='Stop after the first failing scenario')
    p.add_argument('--max-scenarios', type=worm_guard.parse_positive_int, default=DEFAULT_MAX_SCENARIOS)
    p.add_argument('--max-report-bytes', type=worm_guard.parse_positive_int, default=DEFAULT_MAX_REPORT_BYTES)
    p.add_argument('--now-utc', help='Deterministic UTC timestamp YYYY-MM-DDTHH:MM:SSZ')
    p.add_argument('--output', help='Optional local JSON file path to atomically write walkthrough report')
    p.add_argument('--verify-report', help='Validate an existing walkthrough JSON report fail-closed and exit')
    p.add_argument('--json', action='store_true', dest='emit_json', help='Emit machine-readable JSON output')
    p.add_argument('--strict-permissions', action='store_true', default=True)
    p.add_argument('--no-strict-permissions', action='store_false', dest='strict_permissions')
    return p

def _emit_report(report: dict[str, object], *, emit_json: bool) -> None:
    if emit_json:
        print(json.dumps(report, indent=2))
        return
    print(f"Walkthrough status={report['status']} executed={report['executedCount']}/{report['plannedCount']} passed={report['passedCount']} failed={report['failedCount']} skipped={report['skippedCount']}")
    for item in report['scenarios']:  # type: ignore[attr-defined]
        print(f"  [{item['status']}] {item['id']}: {item['detail']}")

def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    if args.verify_report and (args.dry_run or args.output or args.scenario or args.list_scenarios):
        parser.error('--verify-report cannot be combined with execution or listing flags')
    try:
        if args.list_scenarios:
            listing = [{'id': s.scenario_id, 'title': s.title} for s in WALKTHROUGH_SCENARIOS]
            print(json.dumps({'scenarios': listing}, indent=2) if args.emit_json else '\n'.join(f"{x['id']}  {x['title']}" for x in listing))
            return 0
        if args.verify_report:
            verified = load_walkthrough_report(args.verify_report, strict_permissions=args.strict_permissions)
            _emit_report(verified, emit_json=args.emit_json)
            return 0 if verified['status'] in ('PASS', 'DRY_RUN') else 1
        cfg = WalkthroughConfig(
            scenarios=tuple(args.scenario), dry_run=bool(args.dry_run), fail_fast=bool(args.fail_fast),
            max_scenarios=args.max_scenarios, max_report_bytes=args.max_report_bytes,
            strict_permissions=bool(args.strict_permissions), now_utc=args.now_utc,
        )
        if args.output:
            _validate_report_path(args.output, strict_permissions=cfg.strict_permissions)
        report = run_walkthrough(cfg)
        if args.output and not cfg.dry_run:
            write_walkthrough_report(args.output, report, max_report_bytes=cfg.max_report_bytes, strict_permissions=cfg.strict_permissions)
    except (OSError, ValueError, json.JSONDecodeError, subprocess.CalledProcessError) as exc:
        print(f'Walkthrough harness failed ({type(exc).__name__}): {exc}', file=sys.stderr)
        return 2
    _emit_report(report, emit_json=args.emit_json)
    return 0 if report['failedCount'] == 0 else 1


if __name__ == '__main__':
    sys.exit(main())
