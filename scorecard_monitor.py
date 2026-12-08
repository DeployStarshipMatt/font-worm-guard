#!/usr/bin/env python3
"""Offline department scan scorecards and silence alert monitor (zero telemetry, stdlib-only)."""

from __future__ import annotations

import argparse
from dataclasses import dataclass
from datetime import datetime, timezone
import json
import os
import pathlib
import re
import sys
import tempfile

import audit_trail
import validate_contracts
from worm_guard import AccessDeniedError, parse_positive_int, verify_safe_permissions

LEDGER_SCHEMA_VERSION = '1.0'
DEFAULT_MAX_SILENCE_SECONDS = 86400
DEFAULT_MAX_CONSECUTIVE_FAILURES = 2
DEFAULT_MAX_EVENTS = 5000
UTC_ISO_RE = re.compile(r'\A[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z\Z', re.ASCII)
FORBIDDEN_JSON_KEYS = frozenset({'__proto__', 'constructor', 'prototype'})


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def format_utc(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')


def parse_utc_timestamp(raw: str, label: str = 'timestampUtc') -> datetime:
    """Parse strict RFC3339 UTC timestamp (YYYY-MM-DDTHH:MM:SSZ)."""
    if not isinstance(raw, str) or not UTC_ISO_RE.fullmatch(raw):
        raise ValueError(f'{label} must be a strict UTC timestamp YYYY-MM-DDTHH:MM:SSZ')
    try:
        return datetime.strptime(raw, '%Y-%m-%dT%H:%M:%SZ').replace(tzinfo=timezone.utc)
    except ValueError as exc:
        raise ValueError(f'{label} has invalid calendar/clock component: {raw!r}') from exc


def _require_non_negative_int(value: object, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError(f'{label} must be a non-negative integer')
    return value


def _require_department(value: object, label: str = 'department') -> str:
    if not isinstance(value, str):
        raise ValueError(f'{label} must be a string')
    if '\x00' in value or any(ord(ch) < 32 for ch in value):
        raise ValueError(f'{label} must be a clean non-empty string (<=128 chars)')
    cleaned = value.strip()
    if not cleaned or len(cleaned) > 128 or cleaned in FORBIDDEN_JSON_KEYS:
        raise ValueError(f'{label} must be a clean non-empty string (<=128 chars)')
    return cleaned


def _require_repo(value: object, label: str = 'repo') -> str:
    if not isinstance(value, str):
        raise ValueError(f'{label} must be a string')
    if not value.strip() or len(value) > 4096 or '\x00' in value or any(ord(ch) < 32 for ch in value):
        raise ValueError(f'{label} must be a clean non-empty string')
    return value


def _reject_unsafe_json_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    obj: dict[str, object] = {}
    for key, val in pairs:
        if key in FORBIDDEN_JSON_KEYS:
            raise ValueError(f'Forbidden JSON key {key!r} rejected fail-closed')
        if key in obj:
            raise ValueError(f'Duplicate JSON key {key!r} rejected fail-closed')
        obj[key] = val
    return obj


def _load_json_strict(path: pathlib.Path) -> dict[str, object]:
    raw = path.read_text(encoding='utf-8')
    parsed = json.loads(raw, object_pairs_hook=_reject_unsafe_json_keys)
    if not isinstance(parsed, dict):
        raise ValueError(f'Scorecard ledger root in {path} must be a JSON object')
    return parsed


@dataclass(frozen=True)
class ScanEvent:
    """Immutable record of one completed offline font-worm-guard scan."""

    department: str
    timestamp_utc: str
    commits: int
    blobs: int
    findings: int
    exit_code: int
    repo: str = '.'

    def __post_init__(self) -> None:
        object.__setattr__(self, 'department', _require_department(self.department))
        parse_utc_timestamp(self.timestamp_utc, 'timestamp_utc')
        object.__setattr__(self, 'commits', _require_non_negative_int(self.commits, 'commits'))
        object.__setattr__(self, 'blobs', _require_non_negative_int(self.blobs, 'blobs'))
        object.__setattr__(self, 'findings', _require_non_negative_int(self.findings, 'findings'))
        if isinstance(self.exit_code, bool) or not isinstance(self.exit_code, int) or self.exit_code not in (0, 1, 2):
            raise ValueError('exit_code must be an integer 0, 1, or 2')
        object.__setattr__(self, 'repo', _require_repo(self.repo))

    @property
    def status(self) -> str:
        return {0: 'PASS', 1: 'BLOCKED', 2: 'ERROR'}[self.exit_code]

    def to_dict(self) -> dict[str, object]:
        return {
            'department': self.department,
            'timestampUtc': self.timestamp_utc,
            'repo': self.repo,
            'commits': self.commits,
            'blobs': self.blobs,
            'findings': self.findings,
            'exitCode': self.exit_code,
            'status': self.status,
        }

    @classmethod
    def from_dict(cls, data: object) -> 'ScanEvent':
        if not isinstance(data, dict):
            raise ValueError('Scan event entry must be a JSON object')
        repo_val = data['repo'] if 'repo' in data else '.'
        event = cls(
            department=data.get('department'),  # type: ignore[arg-type]
            timestamp_utc=data.get('timestampUtc'),  # type: ignore[arg-type]
            commits=data.get('commits'),  # type: ignore[arg-type]
            blobs=data.get('blobs'),  # type: ignore[arg-type]
            findings=data.get('findings'),  # type: ignore[arg-type]
            exit_code=data.get('exitCode'),  # type: ignore[arg-type]
            repo=repo_val,  # type: ignore[arg-type]
        )
        if 'status' in data and data['status'] != event.status:
            raise ValueError(f'Scan event status {data["status"]!r} contradicts exitCode {event.exit_code}')
        return event


def _validate_ledger_path(ledger_path: pathlib.Path | str, *, strict_permissions: bool = True) -> pathlib.Path:
    if not isinstance(strict_permissions, bool):
        raise ValueError('strict_permissions must be a boolean')
    if not isinstance(ledger_path, (str, pathlib.Path)) or not str(ledger_path).strip() or '\x00' in str(ledger_path):
        raise ValueError('Scorecard ledger path must be a non-empty valid path')
    p = pathlib.Path(ledger_path)
    if p.is_symlink():
        raise AccessDeniedError(f'Refusing symlinked scorecard ledger: {p}')
    if p.exists() and p.is_dir():
        raise ValueError(f'Scorecard ledger path is a directory: {p}')
    if strict_permissions:
        verify_safe_permissions(p, 'scorecard ledger')
    return p


def load_scorecard_ledger(
    ledger_path: pathlib.Path | str,
    *,
    strict_permissions: bool = True,
) -> list[ScanEvent]:
    """Load and validate scan events from `ledger_path` fail-closed."""
    p = _validate_ledger_path(ledger_path, strict_permissions=strict_permissions)
    if not p.exists():
        raise FileNotFoundError(f'Scorecard ledger not found: {p}')
    payload = _load_json_strict(p)
    if payload.get('schemaVersion') != LEDGER_SCHEMA_VERSION:
        raise ValueError(f'Unsupported scorecard schemaVersion: {payload.get("schemaVersion")!r}')
    if 'updatedAtUtc' in payload:
        parse_utc_timestamp(payload['updatedAtUtc'], 'updatedAtUtc')  # type: ignore[arg-type]
    raw_events = payload.get('events')
    if not isinstance(raw_events, list):
        raise ValueError('Scorecard ledger "events" must be a JSON list')
    return [ScanEvent.from_dict(item) for item in raw_events]


def record_scan_event(
    ledger_path: pathlib.Path | str,
    event: ScanEvent,
    *,
    max_events: int = DEFAULT_MAX_EVENTS,
    strict_permissions: bool = True,
) -> pathlib.Path:
    """Atomically append a validated `ScanEvent` to `ledger_path` with bounded retention."""
    if not isinstance(event, ScanEvent):
        raise ValueError('event must be a ScanEvent instance')
    if isinstance(max_events, bool) or not isinstance(max_events, int) or max_events <= 0:
        raise ValueError('max_events must be a positive integer')
    p = _validate_ledger_path(ledger_path, strict_permissions=strict_permissions)
    p.parent.mkdir(parents=True, exist_ok=True)
    if strict_permissions:
        verify_safe_permissions(p.parent, 'scorecard ledger directory')

    events: list[ScanEvent] = []
    if p.exists():
        events = load_scorecard_ledger(p, strict_permissions=strict_permissions)
    validate_contracts.validate_contract('scorecard_event.v1', event.to_dict())
    events.append(event)
    if len(events) > max_events:
        events = events[-max_events:]

    body = json.dumps(
        {
            'schemaVersion': LEDGER_SCHEMA_VERSION,
            'updatedAtUtc': format_utc(utc_now()),
            'events': [ev.to_dict() for ev in events],
        },
        indent=2,
    ) + '\n'

    fd, tmp_name = tempfile.mkstemp(prefix='.scorecard-', suffix='.tmp', dir=str(p.parent))
    tmp_path = pathlib.Path(tmp_name)
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as handle:
            handle.write(body)
        os.chmod(tmp_path, 0o600)
        os.replace(tmp_path, p)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise
    return p


def build_department_scorecard(
    events: list[ScanEvent],
    *,
    expected_departments: tuple[str, ...] | list[str] = (),
    max_silence_seconds: int = DEFAULT_MAX_SILENCE_SECONDS,
    max_consecutive_failures: int = DEFAULT_MAX_CONSECUTIVE_FAILURES,
    now_utc: datetime | None = None,
) -> dict[str, object]:
    """Compute per-department scan health scorecards and silence/error alerts."""
    if isinstance(max_silence_seconds, bool) or not isinstance(max_silence_seconds, int) or max_silence_seconds <= 0:
        raise ValueError('max_silence_seconds must be a positive integer')
    if (
        isinstance(max_consecutive_failures, bool)
        or not isinstance(max_consecutive_failures, int)
        or max_consecutive_failures <= 0
    ):
        raise ValueError('max_consecutive_failures must be a positive integer')

    if now_utc is not None and not isinstance(now_utc, datetime):
        raise ValueError('now_utc must be a datetime instance')
    eval_now = now_utc.astimezone(timezone.utc) if now_utc is not None else utc_now()
    expected = [_require_department(dep, 'expected_departments') for dep in expected_departments]

    grouped: dict[str, list[tuple[datetime, ScanEvent]]] = {}
    for ev in events:
        if not isinstance(ev, ScanEvent):
            raise ValueError('events entries must be ScanEvent instances')
        dt = parse_utc_timestamp(ev.timestamp_utc)
        grouped.setdefault(ev.department, []).append((dt, ev))

    all_deps = sorted(set(grouped.keys()) | set(expected))
    departments_out: list[dict[str, object]] = []
    alerts_out: list[dict[str, object]] = []

    for dep in all_deps:
        entries = sorted(grouped.get(dep, []), key=lambda item: item[0])
        if not entries:
            alert = {
                'department': dep,
                'code': 'SILENCE_MISSING',
                'severity': 'CRITICAL',
                'message': f'Expected department {dep!r} has recorded 0 scans.',
            }
            alerts_out.append(alert)
            departments_out.append({
                'department': dep,
                'totalScans': 0,
                'passCount': 0,
                'blockedCount': 0,
                'errorCount': 0,
                'passRatePct': 0.0,
                'consecutiveFailures': 0,
                'lastScanUtc': None,
                'silenceAgeSeconds': None,
                'status': 'SILENT',
                'alerts': [alert],
            })
            continue

        total = len(entries)
        pass_cnt = sum(1 for _, ev in entries if ev.exit_code == 0)
        blocked_cnt = sum(1 for _, ev in entries if ev.exit_code == 1)
        error_cnt = sum(1 for _, ev in entries if ev.exit_code == 2)
        pass_rate = round((pass_cnt / total) * 100.0, 2)

        consec = 0
        for _, ev in reversed(entries):
            if ev.exit_code == 0:
                break
            consec += 1

        last_dt, last_ev = entries[-1]
        silence_age = max(0, int((eval_now - last_dt).total_seconds()))
        dep_alerts: list[dict[str, object]] = []

        if silence_age > max_silence_seconds:
            dep_alerts.append({
                'department': dep,
                'code': 'SILENCE_STALE',
                'severity': 'CRITICAL',
                'message': f'Department {dep!r} silent for {silence_age}s (limit {max_silence_seconds}s).',
            })
        if last_ev.exit_code == 2:
            dep_alerts.append({
                'department': dep,
                'code': 'SCANNER_ERROR',
                'severity': 'CRITICAL',
                'message': f'Latest scan for {dep!r} exited fail-closed (exitCode=2).',
            })
        if consec >= max_consecutive_failures:
            dep_alerts.append({
                'department': dep,
                'code': 'CONSECUTIVE_FAILURES',
                'severity': 'HIGH',
                'message': f'Department {dep!r} has {consec} consecutive non-zero scans.',
            })

        if any(a['code'].startswith('SILENCE_') for a in dep_alerts):
            dep_status = 'SILENT'
        elif any(a['severity'] == 'CRITICAL' for a in dep_alerts):
            dep_status = 'CRITICAL'
        elif dep_alerts:
            dep_status = 'WARN'
        else:
            dep_status = 'GREEN'

        alerts_out.extend(dep_alerts)
        departments_out.append({
            'department': dep,
            'totalScans': total,
            'passCount': pass_cnt,
            'blockedCount': blocked_cnt,
            'errorCount': error_cnt,
            'passRatePct': pass_rate,
            'consecutiveFailures': consec,
            'lastScanUtc': format_utc(last_dt),
            'silenceAgeSeconds': silence_age,
            'status': dep_status,
            'alerts': dep_alerts,
        })

    if any(d['status'] == 'CRITICAL' for d in departments_out):
        overall = 'CRITICAL'
    elif any(d['status'] == 'SILENT' for d in departments_out):
        overall = 'SILENT'
    elif alerts_out:
        overall = 'WARN'
    else:
        overall = 'GREEN'

    return {
        'schemaVersion': LEDGER_SCHEMA_VERSION,
        'evaluatedAtUtc': format_utc(eval_now),
        'maxSilenceSeconds': max_silence_seconds,
        'maxConsecutiveFailures': max_consecutive_failures,
        'departmentCount': len(departments_out),
        'alertCount': len(alerts_out),
        'status': overall,
        'departments': departments_out,
        'alerts': alerts_out,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--ledger', required=True, help='Path to department scan scorecard ledger JSON')
    parser.add_argument('--expect-department', action='append', default=[], help='Department required to report (repeatable)')
    parser.add_argument('--max-silence-seconds', type=parse_positive_int, default=DEFAULT_MAX_SILENCE_SECONDS)
    parser.add_argument('--max-consecutive-failures', type=parse_positive_int, default=DEFAULT_MAX_CONSECUTIVE_FAILURES)
    parser.add_argument('--now-utc', help='Deterministic evaluation UTC timestamp YYYY-MM-DDTHH:MM:SSZ')
    parser.add_argument('--json', action='store_true', dest='emit_json', help='Emit machine-readable JSON scorecard')
    parser.add_argument('--audit-log', help='Optional append-only SHA-256 JSONL audit trail path to link and record evaluations')
    parser.add_argument('--actor', default='scorecard-monitor', help='Actor label recorded in --audit-log (default: scorecard-monitor)')
    parser.add_argument('--strict-permissions', action='store_true', default=True, help='Refuse symlinks and world-writable paths')
    parser.add_argument('--no-strict-permissions', action='store_false', dest='strict_permissions')
    args = parser.parse_args(argv)

    try:
        now_dt = parse_utc_timestamp(args.now_utc, '--now-utc') if args.now_utc is not None else None
        events = load_scorecard_ledger(args.ledger, strict_permissions=args.strict_permissions)
        report = build_department_scorecard(
            events,
            expected_departments=args.expect_department,
            max_silence_seconds=args.max_silence_seconds,
            max_consecutive_failures=args.max_consecutive_failures,
            now_utc=now_dt,
        )
        if args.audit_log is not None:
            alert_codes = sorted({str(a['code']) for a in report['alerts']})  # type: ignore[index]
            audit_ev = audit_trail.record_audit_event(
                args.audit_log,
                action='scorecard.evaluated',
                outcome='ALLOWED' if report['alertCount'] == 0 else 'BLOCKED',
                actor=args.actor,
                resource=str(args.ledger),
                reason=(
                    f"Scorecard status={report['status']} departments={report['departmentCount']} "
                    f"alerts={report['alertCount']}"
                ),
                details={
                    'status': report['status'],
                    'departmentCount': report['departmentCount'],
                    'alertCount': report['alertCount'],
                    'alertCodes': alert_codes,
                },
                timestamp_utc=args.now_utc,
                strict_permissions=args.strict_permissions,
            )
            report['auditTrail'] = {
                'status': 'VALID',
                'eventId': audit_ev.event_id,
                'sequence': audit_ev.sequence,
                'headHash': audit_ev.entry_hash,
            }
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(
            f'Scorecard monitor failed ({type(exc).__name__}): {audit_trail.redact_sensitive_text(str(exc))}',
            file=sys.stderr,
        )
        return 2

    if args.emit_json:
        print(json.dumps(report, indent=2))
    else:
        print(
            f"Scorecard status={report['status']} departments={report['departmentCount']} "
            f"alerts={report['alertCount']}"
        )
        for alert in report['alerts']:  # type: ignore[attr-defined]
            print(f"  [{alert['severity']}] {alert['code']}: {alert['message']}")
    return 0 if report['alertCount'] == 0 else 1


if __name__ == '__main__':
    sys.exit(main())
