# Font Worm Guard — EOS Weekly Scorecard & KPI Formulas

> **Verification Status (last code/test/CI commit `e9649cb5`, superseding `bed4b0ef` · re-verified `2026-12-08`):** Every local engineering KPI below is **`Observed`** from deterministic commands run across all `16` tracked Python modules (`6932` lines total), `pyproject.toml`, `AGENTS.md`, `CLAUDE.md`, `.github/workflows/tests.yml`, `.github/workflows/ci.yml`, and `examples/trusted-base-scan.yml`. Because `font-worm-guard` collects **zero** runtime telemetry (`docs/MONITORING.md` Section 1) and no hosted CI run receipt is stored locally, every hosted-CI, host-repo installation, and issue-backlog KPI is explicitly marked **`Unverified`** until an owner-run check or hosted run populates it. Companion documents: [BUSINESS-PLAN.md](BUSINESS-PLAN.md), [GTM-PLAN.md](GTM-PLAN.md), [MARKETING-PLAYBOOK.md](MARKETING-PLAYBOOK.md), and [DECISION-RATIONALE-LOG.md](DECISION-RATIONALE-LOG.md).

## 1. Weekly EOS Scorecard Metrics

| Metric | Owner | Weekly Target | Deterministic Formula / Measurement Method | Current Baseline (`2026-12-08`) | Evidence Status |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Bytecode Compile & Contract Cleanliness** | Portfolio Owner | `100%` (exit `0`) | Full-repo `py_compile` across all `16` tracked `.py` files plus `python3 -B validate_contracts.py --self-test` both exit `0` | Exit `0` across all `16` tracked Python modules (`6932` lines) and `4/4` data contracts (`audit_entry.v1`, `backup_manifest.v1`, `scorecard_event.v1`, `walkthrough_receipt.v1`) | `Observed` |
| **Unittest Suite Pass Rate** | Portfolio Owner | `100%` (`0` fail, `0` skip) | `python3 -B -m unittest discover -s tests -v` exits `0`; `passed / total` across all `9` test modules (`test_worm_guard`, `test_validate_contracts`, `test_scorecard_monitor`, `test_audit_trail`, `test_secrets_ip_guard`, `test_access_control`, `test_scan_quota`, `test_hook_backup_recovery`, `test_e2e_walkthrough_characterization`) | `93/93` passing (`0` fail, `0` skip) locally at `e9649cb5` | `Observed` |
| **Self-Scan & Scorecard SLI Gate (`HEAD` & History)** | Portfolio Owner | `0` findings & `GREEN` SLI (exit `0`) | `python3 -B worm_guard.py --repo . --ref HEAD`, `--ref HEAD --base 1ee89c7`, and `scorecard_monitor.py --expect-department ci --max-consecutive-failures 1` all exit `0` | `0 finding(s)` on `HEAD` (`36` unique blobs) and history range (`130` unique blobs across `38` commits); `scorecard_monitor.py` status `GREEN` (`alerts=0`) | `Observed` |
| **External Dependency Count** | Portfolio Owner | `0` runtime packages | `grep -n '^dependencies' pyproject.toml` equals `dependencies = []` and runtime modules import Python 3.11+ stdlib only (`ADR-001` Decision 1) | `0` runtime dependencies (`dependencies = []`); `setuptools>=68` is PEP 621 build-time only | `Observed` |
| **Fail-Closed Exit Behavior** | Portfolio Owner | `100%` exit-contract conformance | `worm_guard.py` `main()` exits `0` (clean), `1` (findings), `2` (incomplete scan, bad args, missing optional module on standalone `--secrets-scan`, malformed `--pre-push`, or unreadable Git ref); `install_worm_guard.py` exits `0` or `2`; `validate_contracts.py` rejects symlinks/traversal/forbidden keys fail-closed | `100%` passing across `GitIntegration`, `WorkflowParity`, and `HardeningAndLiveSchemaTests` (`ADR-001` Decision 2) | `Observed` |
| **CI Workflow Parity & Pinned Actions** | Portfolio Owner | `5/5` parity checks pass | `WorkflowParity` tests verify 3-OS `tests.yml` matrix (`fail-fast: false`), identical compile/contract/unittest/self-scan/scorecard commands in `tests.yml` and `ci.yml`, guarded failure alert hook in both workflows, and 40-char pinned SHAs across `tests.yml`, `ci.yml`, and `examples/trusted-base-scan.yml` | `5/5` `WorkflowParity` tests passing | `Observed` |
| **Agent Rules Parity (`AGENTS.md` == `CLAUDE.md`)** | Portfolio Owner | `0` byte diff, `<= 120` lines | `cmp -s AGENTS.md CLAUDE.md` exits `0` and `wc -l AGENTS.md` `<= 120` | Byte-identical, `27` lines | `Observed` |
| **Hosted 3-OS Matrix & Manual `gitleaks` Pass Rate** | Portfolio Owner | `100%` green on pushed `main` | Latest pushed `main` SHA shows green `.github/workflows/tests.yml` (Ubuntu/Windows/macOS) and manual `.github/workflows/ci.yml` (with `gitleaks/gitleaks-action@v2`) | No hosted workflow run receipt recorded locally for `e9649cb5` | `Unverified` |
| **Hook Coverage Across Host Repos** | Portfolio Owner | `100%` of owner-reviewed clones (once baseline exists) | `guarded / total` owner clones where `git -C "$r" rev-parse --path-format=absolute --git-path hooks/pre-push` contains `# FONT_WORM_GUARD_V1` (`install_worm_guard.py` installs local `pre-push` hooks only; server-side `pre-receive` is out of scope per `README.md`) | No owner-run local marker inventory recorded yet (see `GTM-PLAN.md` Section 4 gate 2) | `Unverified` |
| **Trusted-Base PR CI Adoption** | Portfolio Owner | Owner-defined repo rollout list | `adopted / target` owner repositories running `examples/trusted-base-scan.yml` from their default branch with required merge status check enabled (`docs/rollout.md` step 7) | No downstream repository inventory recorded yet | `Unverified` |
| **False-Positive & Rule-Triage Backlog** | Portfolio Owner | `0` unreviewed inert reports `> 7` days | Count of open false-positive / rule-bug issues filed with inert reproductions per `SECURITY.md` | Hosted issue tracker not reviewed; zero runtime telemetry by design | `Unverified` |

## 2. Code-First Discrepancies Reconciled

This scorecard revision resolves both code-first mismatches documented in [DECISION-RATIONALE-LOG.md](DECISION-RATIONALE-LOG.md) ("Grounding & Verification Notes"):

1. **Fail-Closed Exit Behavior (`worm_guard.py` & `install_worm_guard.py`):** Replaced the earlier claim that unreadable refs return exit `1` with the verified 3-state contract: `worm_guard.py` returns `0` (no matching findings), `1` (findings need manual review), and `2` (incomplete scan, bad arguments, missing optional module on standalone `--secrets-scan`, malformed `--pre-push` input, or unreadable Git data); `install_worm_guard.py` returns `0` on install success and `2` on every refusal or Git/OS failure (`ADR-001` Decision 2).
2. **Hook Coverage Across Host Repos (`install_worm_guard.py` & `README.md`):** Removed the inaccurate "Pre-receive / pre-push guard" wording. `install_worm_guard.py` installs only a client-side `pre-push` hook marked `# FONT_WORM_GUARD_V1`; server-side `pre-receive` enforcement is explicitly out of scope in `README.md`, and live coverage stays `Unverified` until an owner-run local inventory is logged.

## 3. Governance Cadence & Red / Yellow / Green Thresholds

- **Review Cadence (`Inferred`):** Reviewed weekly by the Portfolio Owner during the weekly operational review alongside [BUSINESS-PLAN.md](BUSINESS-PLAN.md) and [GTM-PLAN.md](GTM-PLAN.md).
- **Red (Block Release / Trigger Rollback):** Any failure in full `py_compile`, `validate_contracts.py --self-test`, `unittest`, self-scan, scorecard SLI gate, `WorkflowParity`, `AGENTS.md == CLAUDE.md` parity, a non-empty `dependencies` list in `pyproject.toml`, or any regression in exit-`2` fail-closed handling. Response: halt release and follow `docs/ROLLBACK.md` if a bad commit landed on `main`.
- **Yellow (Action Required):** Any `Unverified` operational gate that remains open across consecutive weekly reviews (missing hosted CI receipt, missing owner host-repo `# FONT_WORM_GUARD_V1` inventory, or unreviewed false-positive issue).
- **Green (Healthy):** All local deterministic gates green (`93/93` tests, `4/4` data contracts, `0` findings, `GREEN` scorecard SLI, `0` runtime dependencies), hosted 3-OS and manual `gitleaks` checks pinned to pushed `HEAD`, and owner-run hook inventory updated without adding runtime telemetry.

## 4. Weekly Re-Verification Commands (`Observed` Local Audit)

Run from a clean checkout of `font-worm-guard` during each weekly operational review:

```sh
python3 -B -c "import pathlib, py_compile; [py_compile.compile(str(p), doraise=True) for p in sorted(pathlib.Path('.').rglob('*.py'))]"
python3 -B validate_contracts.py --self-test
python3 -B -m unittest discover -s tests -v
python3 -B worm_guard.py --repo . --ref HEAD
python3 -B worm_guard.py --repo . --ref HEAD --base 1ee89c7
cmp -s AGENTS.md CLAUDE.md && wc -l AGENTS.md
grep -n '^dependencies' pyproject.toml
```
