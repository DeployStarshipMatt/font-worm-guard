#!/usr/bin/env python3
"""Fail-closed stdlib-only machine-validated data contracts for font-worm-guard.

Validates JSON payloads for audit trail entries, hook backup manifests,
department scorecard events, and offline walkthrough receipts without external
dependencies.
"""

from __future__ import annotations

import argparse
from datetime import datetime
import json
import math
from pathlib import Path
import re
import sys
from typing import Any

HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
MAX_SAFE_INT = 2**53 - 1


class ContractValidationError(ValueError):
    """Raised when a payload fails strict JSON or contract schema validation."""


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise ContractValidationError(f"Duplicate JSON key rejected: {key!r}")
        out[key] = value
    return out


def _reject_non_finite(token: str) -> Any:
    raise ContractValidationError(f"Non-finite JSON constant rejected: {token}")


def strict_loads(raw: str | bytes) -> Any:
    """Parse JSON strictly: reject invalid UTF-8, duplicate keys, and NaN/Infinity."""
    if isinstance(raw, bytes):
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ContractValidationError(f"Invalid UTF-8 payload: {exc}") from exc
    elif isinstance(raw, str):
        text = raw
    else:
        raise ContractValidationError("JSON input must be str or bytes")
    if not text.strip():
        raise ContractValidationError("Empty JSON payload")
    try:
        return json.loads(
            text,
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_non_finite,
        )
    except ContractValidationError:
        raise
    except json.JSONDecodeError as exc:
        raise ContractValidationError(f"Malformed JSON: {exc}") from exc


def _require_dict(payload: Any, label: str) -> dict[str, Any]:
    if not isinstance(payload, dict):
        raise ContractValidationError(f"{label} must be a JSON object")
    return payload


def _check_keys(obj: dict[str, Any], required: set[str], optional: set[str], label: str) -> None:
    keys = set(obj.keys())
    missing = sorted(required - keys)
    if missing:
        raise ContractValidationError(f"{label} missing required key(s): {missing}")
    extra = sorted(keys - (required | optional))
    if extra:
        raise ContractValidationError(f"{label} contains forbidden extra key(s): {extra}")


def _require_non_empty_str(val: Any, field: str, max_len: int = 512) -> str:
    if not isinstance(val, str) or not val.strip():
        raise ContractValidationError(f"{field} must be a non-empty string")
    if len(val) > max_len:
        raise ContractValidationError(f"{field} exceeds max length {max_len}")
    return val


def _require_strict_int(val: Any, field: str, min_val: int = 0, max_val: int = MAX_SAFE_INT) -> int:
    if isinstance(val, bool) or not isinstance(val, int):
        raise ContractValidationError(f"{field} must be a strict integer (bool rejected)")
    if val < min_val or val > max_val:
        raise ContractValidationError(f"{field} out of bounds [{min_val}, {max_val}]: {val}")
    return val


def _require_iso_utc(val: Any, field: str) -> str:
    text = _require_non_empty_str(val, field, max_len=64)
    normalized = text[:-1] + "+00:00" if text.endswith("Z") else text
    try:
        dt = datetime.fromisoformat(normalized)
    except ValueError as exc:
        raise ContractValidationError(f"{field} is not valid ISO-8601 timestamp: {text!r}") from exc
    if dt.tzinfo is None:
        raise ContractValidationError(f"{field} must include UTC/timezone offset: {text!r}")
    return text


def _require_safe_relpath(val: Any, field: str) -> str:
    text = _require_non_empty_str(val, field, max_len=512)
    if text.startswith("/") or text.startswith("\\") or ".." in Path(text).parts:
        raise ContractValidationError(f"{field} rejects absolute or traversal path: {text!r}")
    return text


def validate_audit_entry(payload: Any) -> dict[str, Any]:
    obj = _require_dict(payload, "audit_entry.v1")
    _check_keys(
        obj,
        required={"schemaVersion", "seq", "timestampUtc", "actor", "action", "decision", "prevHash", "entryHash"},
        optional={"target", "detail"},
        label="audit_entry.v1",
    )
    if obj["schemaVersion"] != "1.0":
        raise ContractValidationError("audit_entry.v1 schemaVersion must be '1.0'")
    _require_strict_int(obj["seq"], "seq", min_val=1)
    _require_iso_utc(obj["timestampUtc"], "timestampUtc")
    _require_non_empty_str(obj["actor"], "actor", max_len=128)
    _require_non_empty_str(obj["action"], "action", max_len=128)
    decision = _require_non_empty_str(obj["decision"], "decision", max_len=32)
    if decision not in {"allow", "block", "error", "pass", "fail"}:
        raise ContractValidationError(f"Unsupported audit decision: {decision!r}")
    prev_hash = _require_non_empty_str(obj["prevHash"], "prevHash", max_len=64)
    if prev_hash != "GENESIS" and not HEX64_RE.match(prev_hash):
        raise ContractValidationError("prevHash must be 'GENESIS' or 64-char lowercase hex SHA-256")
    entry_hash = _require_non_empty_str(obj["entryHash"], "entryHash", max_len=64)
    if not HEX64_RE.match(entry_hash):
        raise ContractValidationError("entryHash must be 64-char lowercase hex SHA-256")
    if "target" in obj:
        _require_non_empty_str(obj["target"], "target", max_len=256)
    if "detail" in obj:
        _require_non_empty_str(obj["detail"], "detail", max_len=1024)
    return obj


def validate_backup_manifest(payload: Any) -> dict[str, Any]:
    obj = _require_dict(payload, "backup_manifest.v1")
    _check_keys(
        obj,
        required={"schemaVersion", "backupId", "createdAtUtc", "files"},
        optional={"label"},
        label="backup_manifest.v1",
    )
    if obj["schemaVersion"] != "1.0":
        raise ContractValidationError("backup_manifest.v1 schemaVersion must be '1.0'")
    _require_non_empty_str(obj["backupId"], "backupId", max_len=128)
    _require_iso_utc(obj["createdAtUtc"], "createdAtUtc")
    files = obj["files"]
    if not isinstance(files, list) or len(files) == 0:
        raise ContractValidationError("backup_manifest.v1 files must be a non-empty list")
    for idx, entry in enumerate(files):
        item = _require_dict(entry, f"files[{idx}]")
        _check_keys(item, required={"path", "sha256", "sizeBytes"}, optional=set(), label=f"files[{idx}]")
        _require_safe_relpath(item["path"], f"files[{idx}].path")
        digest = _require_non_empty_str(item["sha256"], f"files[{idx}].sha256", max_len=64)
        if not HEX64_RE.match(digest):
            raise ContractValidationError(f"files[{idx}].sha256 must be 64-char lowercase hex")
        _require_strict_int(item["sizeBytes"], f"files[{idx}].sizeBytes", min_val=0)
    if "label" in obj:
        _require_non_empty_str(obj["label"], "label", max_len=128)
    return obj


def validate_scorecard_event(payload: Any) -> dict[str, Any]:
    obj = _require_dict(payload, "scorecard_event.v1")
    _check_keys(
        obj,
        required={"schemaVersion", "department", "timestampUtc", "status", "exitCode", "durationMs"},
        optional={"findingsCount", "detail"},
        label="scorecard_event.v1",
    )
    if obj["schemaVersion"] != "1.0":
        raise ContractValidationError("scorecard_event.v1 schemaVersion must be '1.0'")
    _require_non_empty_str(obj["department"], "department", max_len=128)
    _require_iso_utc(obj["timestampUtc"], "timestampUtc")
    status = _require_non_empty_str(obj["status"], "status", max_len=16)
    if status not in {"pass", "warn", "fail", "error"}:
        raise ContractValidationError(f"Unsupported scorecard status: {status!r}")
    _require_strict_int(obj["exitCode"], "exitCode", min_val=0, max_val=255)
    dur = obj["durationMs"]
    if isinstance(dur, bool) or not isinstance(dur, (int, float)) or not math.isfinite(dur) or dur < 0 or dur > MAX_SAFE_INT:
        raise ContractValidationError("durationMs must be a non-negative finite number")
    if "findingsCount" in obj:
        _require_strict_int(obj["findingsCount"], "findingsCount", min_val=0)
    if "detail" in obj:
        _require_non_empty_str(obj["detail"], "detail", max_len=1024)
    return obj


def validate_walkthrough_receipt(payload: Any) -> dict[str, Any]:
    obj = _require_dict(payload, "walkthrough_receipt.v1")
    _check_keys(
        obj,
        required={"schemaVersion", "walkthroughId", "executedAtUtc", "verdict", "passedCount", "failedCount", "scenarios"},
        optional={"notes"},
        label="walkthrough_receipt.v1",
    )
    if obj["schemaVersion"] != "1.0":
        raise ContractValidationError("walkthrough_receipt.v1 schemaVersion must be '1.0'")
    _require_non_empty_str(obj["walkthroughId"], "walkthroughId", max_len=128)
    _require_iso_utc(obj["executedAtUtc"], "executedAtUtc")
    verdict = _require_non_empty_str(obj["verdict"], "verdict", max_len=16)
    if verdict not in {"PASS", "FAIL"}:
        raise ContractValidationError(f"verdict must be 'PASS' or 'FAIL': {verdict!r}")
    passed = _require_strict_int(obj["passedCount"], "passedCount", min_val=0)
    failed = _require_strict_int(obj["failedCount"], "failedCount", min_val=0)
    scenarios = obj["scenarios"]
    if not isinstance(scenarios, list) or len(scenarios) == 0:
        raise ContractValidationError("scenarios must be a non-empty list")
    if passed + failed != len(scenarios):
        raise ContractValidationError("passedCount + failedCount must equal len(scenarios)")
    if verdict == "PASS" and failed > 0:
        raise ContractValidationError("verdict 'PASS' contradicts failedCount > 0")
    for idx, sc in enumerate(scenarios):
        item = _require_dict(sc, f"scenarios[{idx}]")
        _check_keys(item, required={"id", "status"}, optional={"detail"}, label=f"scenarios[{idx}]")
        _require_non_empty_str(item["id"], f"scenarios[{idx}].id", max_len=64)
        st = _require_non_empty_str(item["status"], f"scenarios[{idx}].status", max_len=16)
        if st not in {"Pass", "Fail"}:
            raise ContractValidationError(f"scenarios[{idx}].status must be 'Pass' or 'Fail'")
    return obj


CONTRACTS = {
    "audit_entry.v1": validate_audit_entry,
    "backup_manifest.v1": validate_backup_manifest,
    "scorecard_event.v1": validate_scorecard_event,
    "walkthrough_receipt.v1": validate_walkthrough_receipt,
}


def validate_contract(contract_name: str, payload: Any) -> dict[str, Any]:
    validator = CONTRACTS.get(contract_name)
    if validator is None:
        raise ContractValidationError(f"Unknown contract: {contract_name!r}")
    return validator(payload)


def run_self_test() -> dict[str, Any]:
    sample_hex = "a" * 64
    samples = {
        "audit_entry.v1": {
            "schemaVersion": "1.0",
            "seq": 1,
            "timestampUtc": "2026-12-08T19:00:00Z",
            "actor": "worm-guard-cli",
            "action": "scan",
            "decision": "allow",
            "prevHash": "GENESIS",
            "entryHash": sample_hex,
        },
        "backup_manifest.v1": {
            "schemaVersion": "1.0",
            "backupId": "backup-20261208",
            "createdAtUtc": "2026-12-08T19:00:00Z",
            "files": [{"path": "hooks/pre-push", "sha256": sample_hex, "sizeBytes": 128}],
        },
        "scorecard_event.v1": {
            "schemaVersion": "1.0",
            "department": "security",
            "timestampUtc": "2026-12-08T19:00:00Z",
            "status": "pass",
            "exitCode": 0,
            "durationMs": 42,
        },
        "walkthrough_receipt.v1": {
            "schemaVersion": "1.0",
            "walkthroughId": "WT-001",
            "executedAtUtc": "2026-12-08T19:00:00Z",
            "verdict": "PASS",
            "passedCount": 1,
            "failedCount": 0,
            "scenarios": [{"id": "WT-01", "status": "Pass"}],
        },
    }
    for name, sample in samples.items():
        validate_contract(name, sample)
    return {"ok": True, "validatedContracts": sorted(samples.keys())}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Validate font-worm-guard JSON data contracts fail-closed.")
    parser.add_argument("--self-test", action="store_true", help="Validate built-in contract fixtures.")
    parser.add_argument("--contract", choices=sorted(CONTRACTS.keys()), help="Contract schema identifier.")
    parser.add_argument("--file", type=Path, help="Path to JSON file to validate.")
    args = parser.parse_args(argv)

    if args.self_test:
        result = run_self_test()
        print(json.dumps(result))
        return 0

    if not args.contract or not args.file:
        print("Error: specify --self-test or both --contract and --file.", file=sys.stderr)
        return 2

    if not args.file.is_file():
        print(f"Error: file not found: {args.file}", file=sys.stderr)
        return 2

    try:
        payload = strict_loads(args.file.read_bytes())
        validate_contract(args.contract, payload)
    except ContractValidationError as exc:
        print(json.dumps({"ok": False, "contract": args.contract, "error": str(exc)}))
        return 1

    print(json.dumps({"ok": True, "contract": args.contract, "file": str(args.file)}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
