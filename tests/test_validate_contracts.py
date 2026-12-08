"""Unit and CLI tests for validate_contracts.py (stdlib unittest only)."""

from __future__ import annotations

import contextlib
import io
import json
import subprocess
import tempfile
import unittest
from pathlib import Path

import validate_contracts as vc

HEX64 = "0123456789abcdef" * 4


class StrictLoadsTests(unittest.TestCase):
    def test_rejects_duplicate_keys_non_finite_and_invalid_utf8(self):
        with self.assertRaisesRegex(vc.ContractValidationError, "Duplicate JSON key"):
            vc.strict_loads('{"a": 1, "a": 2}')
        with self.assertRaisesRegex(vc.ContractValidationError, "Non-finite"):
            vc.strict_loads('{"x": NaN}')
        with self.assertRaisesRegex(vc.ContractValidationError, "Non-finite"):
            vc.strict_loads('{"x": Infinity}')
        with self.assertRaisesRegex(vc.ContractValidationError, "Invalid UTF-8"):
            vc.strict_loads(b"\xff\xfe")
        with self.assertRaisesRegex(vc.ContractValidationError, "Empty JSON"):
            vc.strict_loads("   ")


class ContractSchemaTests(unittest.TestCase):
    def test_self_test_passes_all_four_contracts(self):
        res = vc.run_self_test()
        self.assertTrue(res["ok"])
        self.assertEqual(
            res["validatedContracts"],
            ["audit_entry.v1", "backup_manifest.v1", "scorecard_event.v1", "walkthrough_receipt.v1"],
        )

    def test_audit_entry_rejects_bool_seq_bad_hash_and_extra_keys(self):
        base = {
            "schemaVersion": "1.0",
            "seq": 1,
            "timestampUtc": "2026-12-08T19:00:00Z",
            "actor": "cli",
            "action": "scan",
            "decision": "block",
            "prevHash": "GENESIS",
            "entryHash": HEX64,
        }
        self.assertEqual(vc.validate_contract("audit_entry.v1", base)["seq"], 1)

        with self.assertRaisesRegex(vc.ContractValidationError, "strict integer"):
            vc.validate_contract("audit_entry.v1", {**base, "seq": True})
        with self.assertRaisesRegex(vc.ContractValidationError, "entryHash"):
            vc.validate_contract("audit_entry.v1", {**base, "entryHash": "not-hex"})
        with self.assertRaisesRegex(vc.ContractValidationError, "forbidden extra key"):
            vc.validate_contract("audit_entry.v1", {**base, "unexpected": 1})
        with self.assertRaisesRegex(vc.ContractValidationError, "timezone"):
            vc.validate_contract("audit_entry.v1", {**base, "timestampUtc": "2026-12-08T19:00:00"})

    def test_backup_manifest_rejects_path_traversal_and_empty_files(self):
        valid = {
            "schemaVersion": "1.0",
            "backupId": "bk-1",
            "createdAtUtc": "2026-12-08T19:00:00Z",
            "files": [{"path": "hooks/pre-push", "sha256": HEX64, "sizeBytes": 64}],
        }
        self.assertEqual(vc.validate_contract("backup_manifest.v1", valid)["backupId"], "bk-1")

        with self.assertRaisesRegex(vc.ContractValidationError, "traversal"):
            vc.validate_contract(
                "backup_manifest.v1",
                {**valid, "files": [{"path": "../etc/passwd", "sha256": HEX64, "sizeBytes": 10}]},
            )
        with self.assertRaisesRegex(vc.ContractValidationError, "non-empty list"):
            vc.validate_contract("backup_manifest.v1", {**valid, "files": []})

    def test_scorecard_event_rejects_bool_exit_code_and_negative_duration(self):
        valid = {
            "schemaVersion": "1.0",
            "department": "security",
            "timestampUtc": "2026-12-08T19:00:00Z",
            "status": "pass",
            "exitCode": 0,
            "durationMs": 12.5,
        }
        self.assertEqual(vc.validate_contract("scorecard_event.v1", valid)["exitCode"], 0)
        with self.assertRaisesRegex(vc.ContractValidationError, "strict integer"):
            vc.validate_contract("scorecard_event.v1", {**valid, "exitCode": False})
        with self.assertRaisesRegex(vc.ContractValidationError, "finite"):
            vc.validate_contract("scorecard_event.v1", {**valid, "durationMs": -1})

    def test_walkthrough_receipt_enforces_count_and_verdict_invariants(self):
        valid = {
            "schemaVersion": "1.0",
            "walkthroughId": "WT-1",
            "executedAtUtc": "2026-12-08T19:00:00Z",
            "verdict": "PASS",
            "passedCount": 1,
            "failedCount": 0,
            "scenarios": [{"id": "WT-01", "status": "Pass"}],
        }
        self.assertEqual(vc.validate_contract("walkthrough_receipt.v1", valid)["verdict"], "PASS")
        with self.assertRaisesRegex(vc.ContractValidationError, "contradicts"):
            vc.validate_contract(
                "walkthrough_receipt.v1",
                {
                    **valid,
                    "passedCount": 0,
                    "failedCount": 1,
                    "scenarios": [{"id": "WT-01", "status": "Fail"}],
                },
            )
        with self.assertRaisesRegex(vc.ContractValidationError, "must equal"):
            vc.validate_contract("walkthrough_receipt.v1", {**valid, "passedCount": 2})


class CliTests(unittest.TestCase):
    def test_cli_self_test_and_file_validation_exit_codes(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = vc.main(["--self-test"])
        self.assertEqual(rc, 0)
        self.assertTrue(json.loads(out.getvalue())["ok"])

        with tempfile.TemporaryDirectory() as tmp:
            good_path = Path(tmp) / "good.json"
            good_path.write_text(
                json.dumps(
                    {
                        "schemaVersion": "1.0",
                        "department": "ops",
                        "timestampUtc": "2026-12-08T19:00:00Z",
                        "status": "pass",
                        "exitCode": 0,
                        "durationMs": 5,
                    }
                ),
                encoding="utf-8",
            )
            bad_path = Path(tmp) / "bad.json"
            bad_path.write_text('{"schemaVersion": "1.0", "extra": true}', encoding="utf-8")

            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                self.assertEqual(vc.main(["--contract", "scorecard_event.v1", "--file", str(good_path)]), 0)
            self.assertTrue(json.loads(buf.getvalue())["ok"])

            buf2 = io.StringIO()
            with contextlib.redirect_stdout(buf2):
                self.assertEqual(vc.main(["--contract", "scorecard_event.v1", "--file", str(bad_path)]), 1)
            self.assertFalse(json.loads(buf2.getvalue())["ok"])

            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                self.assertEqual(
                    vc.main(["--contract", "scorecard_event.v1", "--file", str(Path(tmp) / "missing.json")]),
                    2,
                )




class HardeningAndLiveSchemaTests(unittest.TestCase):
    def test_rejects_backslash_drive_nul_proto_and_symlink_file(self):
        valid_manifest = {
            "schemaVersion": "1.0",
            "backupId": "bk-2",
            "createdAtUtc": "2026-12-08T19:00:00Z",
            "files": [{"path": "hooks/pre-push", "sha256": HEX64, "sizeBytes": 10}],
        }
        for bad_path in (r"hooks\..\..\etc\passwd", "C:/Windows/System32", "hooks/pre\x00push"):
            with self.assertRaises(vc.ContractValidationError, msg=bad_path):
                vc.validate_contract(
                    "backup_manifest.v1",
                    {**valid_manifest, "files": [{"path": bad_path, "sha256": HEX64, "sizeBytes": 10}]},
                )
        with self.assertRaisesRegex(vc.ContractValidationError, "Forbidden JSON key"):
            vc.strict_loads('{"__proto__": {"admin": true}}')
        with self.assertRaisesRegex(vc.ContractValidationError, "Forbidden JSON key"):
            vc.validate_contract("scorecard_event.v1", {"__proto__": {}, "schemaVersion": "1.0"})

        with tempfile.TemporaryDirectory() as tmp:
            real = Path(tmp) / "real.json"
            real.write_text(
                json.dumps({
                    "schemaVersion": "1.0", "department": "ops", "timestampUtc": "2026-12-08T19:00:00Z",
                    "status": "pass", "exitCode": 0, "durationMs": 1,
                }),
                encoding="utf-8",
            )
            link = Path(tmp) / "link.json"
            link.symlink_to(real)
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                rc = vc.main(["--contract", "scorecard_event.v1", "--file", str(link)])
            self.assertEqual(rc, 2)
            self.assertIn("symlink", err.getvalue().lower())

    def test_walkthrough_receipt_rejects_forged_pass_and_bad_fail_and_validates_optional_fields(self):
        with self.assertRaisesRegex(vc.ContractValidationError, "contradicts"):
            vc.validate_contract("walkthrough_receipt.v1", {
                "schemaVersion": "1.0",
                "walkthroughId": "WT-FORGED",
                "executedAtUtc": "2026-12-08T19:00:00Z",
                "verdict": "PASS",
                "passedCount": 1,
                "failedCount": 0,
                "scenarios": [{"id": "WT-01", "status": "Fail"}],
            })
        with self.assertRaisesRegex(vc.ContractValidationError, "failedCount == 0"):
            vc.validate_contract("walkthrough_receipt.v1", {
                "schemaVersion": "1.0",
                "walkthroughId": "WT-BADFAIL",
                "executedAtUtc": "2026-12-08T19:00:00Z",
                "verdict": "FAIL",
                "passedCount": 1,
                "failedCount": 0,
                "scenarios": [{"id": "WT-01", "status": "Pass"}],
            })
        with self.assertRaises(vc.ContractValidationError):
            vc.validate_contract("walkthrough_receipt.v1", {
                "schemaVersion": "1.0",
                "walkthroughId": "WT-BADNOTE",
                "executedAtUtc": "2026-12-08T19:00:00Z",
                "verdict": "PASS",
                "passedCount": 1,
                "failedCount": 0,
                "notes": 12345,
                "scenarios": [{"id": "WT-01", "status": "Pass"}],
            })
        with self.assertRaises(vc.ContractValidationError):
            vc.validate_contract("walkthrough_receipt.v1", {
                "schemaVersion": "1.0",
                "walkthroughId": "WT-BADDETAIL",
                "executedAtUtc": "2026-12-08T19:00:00Z",
                "verdict": "PASS",
                "passedCount": 1,
                "failedCount": 0,
                "scenarios": [{"id": "WT-01", "status": "Pass", "detail": ""}],
            })

    def test_live_emitted_dicts_from_all_four_modules_validate_cleanly(self):
        import audit_trail
        import install_worm_guard
        import scorecard_monitor
        import walkthrough_e2e

        ev = scorecard_monitor.ScanEvent("ci", "2026-12-08T19:00:00Z", 1, 2, 0, 0, ".").to_dict()
        self.assertEqual(vc.validate_contract("scorecard_event.v1", ev)["status"], "PASS")

        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "audit.jsonl"
            audit_trail.record_audit_event(log, action="scan", outcome="ALLOWED", actor="ci", resource=".", reason="ok")
            rec = vc.strict_loads(log.read_text(encoding="utf-8").strip())
            self.assertEqual(vc.validate_contract("audit_entry.v1", rec)["outcome"], "ALLOWED")

        dry = walkthrough_e2e.run_walkthrough(walkthrough_e2e.WalkthroughConfig(dry_run=True))
        self.assertEqual(vc.validate_contract("walkthrough_receipt.v1", dry)["status"], "DRY_RUN")
        live_wt = walkthrough_e2e.run_walkthrough(walkthrough_e2e.WalkthroughConfig(scenarios=("clean-scan",)))
        self.assertEqual(vc.validate_contract("walkthrough_receipt.v1", live_wt)["status"], "PASS")

        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            repo.mkdir()
            subprocess.run(["git", "init", "-q", str(repo)], check=True)
            manifest = install_worm_guard.create_backup(repo, reason="contract-test")
            self.assertEqual(vc.validate_contract("backup_manifest.v1", manifest)["schemaVersion"], "1.0")


if __name__ == "__main__":
    unittest.main()
