# Font Worm Guard — EOS Weekly Scorecard & KPI Formulas

> **Verification Status (last code/test commit `5f36a9b` · last CI workflow commit `HEAD (superseding bed4b0ef)` · runtime modules unchanged since `1cb5d96` · re-verified `2026-12-08`):** Every local engineering KPI below is **`Observed`** from deterministic commands run in this repository (`worm_guard.py`, `install_worm_guard.py`, `tests/test_worm_guard.py`, `pyproject.toml`, `AGENTS.md`, `CLAUDE.md`, `.github/workflows/tests.yml`, `.github/workflows/ci.yml`). Because `font-worm-guard` collects **zero** runtime telemetry (`docs/MONITORING.md` Section 1) and no hosted CI run receipt is stored locally, every hosted-CI, host-repo installation, and issue-backlog KPI is explicitly marked **`Unverified`** until an owner-run check or hosted run populates it. Companion documents: [BUSINESS-PLAN.md](BUSINESS-PLAN.md), [GTM-PLAN.md](GTM-PLAN.md), [MARKETING-PLAYBOOK.md](MARKETING-PLAYBOOK.md), and [DECISION-RATIONALE-LOG.md](DECISION-RATIONALE-LOG.md).

## 1. Weekly EOS Scorecard Metrics

| Metric | Owner | Weekly Target | Deterministic Formula / Measurement Method | Current Baseline (`2026-12-08`) | Evidence Status |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Bytecode Compile Cleanliness** | Portfolio Owner | `100%` (exit `0`) | `python3 -B -c "import pathlib, py_compile; [py_compile.compile(str(p), doraise=True) for p in sorted(pathlib.Path('.').rglob('*.py'))]"
python3 -B validate_contracts.py --self-test` exits `0` | Exit `0` across all `3` Python modules (`900` lines total) | `Observed` |
| **Unittest Suite Pass Rate** | Portfolio Owner | `100%` (`0` fail, `0` skip) | `python3 -B -m unittest discover -s tests -v` exits `0`; `passed / total` across `Rules`, `GitIntegration`, `WorkflowParity`, `BusinessDocGuards` | `93/93` passing (`12` `Rules`, `16` `GitIntegration`, `3` `WorkflowParity`, `3` `BusinessDocGuards`), ~`7.6s` locally at `HEAD (superseding bed4b0ef)` | `Observed` |
| **Self-Scan Clean Rate (`HEAD` & History)** | Portfolio Owner | `0` findings (exit `0`) | `python3 -B worm_guard.py --repo . --ref HEAD` and `--ref HEAD --base 1ee89c7` both exit `0` with `0 finding(s)` | `0 finding(s)`, exit `0` (`HEAD`: `23` unique blobs; range from `1ee89c7`: `66` unique blobs across `21` commits at `HEAD (superseding bed4b0ef)`) | `Observed` |
| **External Dependency Count** | Portfolio Owner | `0` runtime packages | `grep -n '^dependencies' pyproject.toml` equals `dependencies = []` and `worm_guard.py` / `install_worm_guard.py` import Python 3.11+ stdlib only (`ADR-001` Decision 1) | `0` runtime dependencies (`dependencies = []`); `setuptools>=68` is PEP 621 build-time only | `Observed` |
| **Fail-Closed Exit Behavior** | Portfolio Owner | `100%` exit-contract conformance | `worm_guard.py` `main()` exits `0` (no findings), `1` (findings need review), `2` (incomplete scan, bad args, malformed `--pre-push` input, or unreadable Git ref); `install_worm_guard.py` `main()` exits `0` (installed) or `2` (refusal/error without traceback). Verified by `test_malformed_fails_closed`, `test_installer_cli_refusals_exit_2_without_traceback`, and `test_installer_symlink_refusals_exit_2` | `100%` passing in `GitIntegration` tests (`ADR-001` Decision 2) | `Observed` |
| **CI Workflow Parity & Pinned Checkout** | Portfolio Owner | `5/5` parity checks pass | `WorkflowParity` tests verify 3-OS `tests.yml` matrix (`fail-fast: false`), identical compile/test/self-scan commands in `tests.yml` and manual `ci.yml`, pinned 40-char `actions/checkout` SHA, `fetch-depth: 0`, and `persist-credentials: false` | `3/3` `WorkflowParity` tests passing | `Observed` |
| **Agent Rules Parity (`AGENTS.md` == `CLAUDE.md`)** | Portfolio Owner | `0` byte diff, `<= 120` lines | `cmp -s AGENTS.md CLAUDE.md` exits `0` and `wc -l AGENTS.md` `<= 120` | Byte-identical, `27` lines | `Observed` |
| **Hosted 3-OS Matrix & Manual `gitleaks` Pass Rate** | Portfolio Owner | `100%` green on pushed `main` | Latest pushed `main` SHA shows green `.github/workflows/tests.yml` (Ubuntu/Windows/macOS) and manual `.github/workflows/ci.yml` (with `gitleaks/gitleaks-action@v2`) | No hosted workflow run receipt recorded locally for `HEAD (superseding bed4b0ef)` | `Unverified` |
| **Hook Coverage Across Host Repos** | Portfolio Owner | `100%` of owner-reviewed clones (once baseline exists) | `guarded / total` owner clones where `git -C "$r" rev-parse --path-format=absolute --git-path hooks/pre-push` contains `# FONT_WORM_GUARD_V1` (`install_worm_guard.py` installs local `pre-push` hooks only; server-side `pre-receive` is out of scope per `README.md`) | No owner-run local marker inventory recorded yet (see `GTM-PLAN.md` Section 4 gate 2) | `Unverified` |
| **Trusted-Base PR CI Adoption** | Portfolio Owner | Owner-defined repo rollout list | `adopted / target` owner repositories running `examples/trusted-base-scan.yml` from their default branch with required merge status check enabled (`docs/rollout.md` step 7) | No downstream repository inventory recorded yet | `Unverified` |
| **False-Positive & Rule-Triage Backlog** | Portfolio Owner | `0` unreviewed inert reports `> 7` days | Count of open false-positive / rule-bug issues filed with inert reproductions per `SECURITY.md` | Hosted issue tracker not reviewed; zero runtime telemetry by design | `Unverified` |

## 2. Code-First Discrepancies Reconciled

This scorecard revision resolves both code-first mismatches documented in [DECISION-RATIONALE-LOG.md](DECISION-RATIONALE-LOG.md) ("Grounding & Verification Notes"):

1. **Fail-Closed Exit Behavior (`worm_guard.py` & `install_worm_guard.py`):** Replaced the earlier claim that unreadable refs return exit `1` with the verified 3-state contract: `worm_guard.py` returns `0` (no matching findings), `1` (findings need manual review), and `2` (incomplete scan, bad arguments, malformed `--pre-push` input, or unreadable Git data); `install_worm_guard.py` returns `0` on install success and `2` on every refusal or Git/OS failure (`ADR-001` Decision 2).
2. **Hook Coverage Across Host Repos (`install_worm_guard.py` & `README.md`):** Removed the inaccurate "Pre-receive / pre-push guard" wording. `install_worm_guard.py` installs only a client-side `pre-push` hook marked `# FONT_WORM_GUARD_V1`; server-side `pre-receive` enforcement is explicitly out of scope in `README.md`, and live coverage stays `Unverified` until an owner-run local inventory is logged.

## 3. Governance Cadence & Red / Yellow / Green Thresholds

- **Review Cadence (`Inferred`):** Reviewed weekly by the Portfolio Owner during the weekly operational review alongside [BUSINESS-PLAN.md](BUSINESS-PLAN.md) and [GTM-PLAN.md](GTM-PLAN.md).
- **Red (Block Release / Trigger Rollback):** Any failure in `py_compile`, `unittest`, self-scan, `WorkflowParity`, `AGENTS.md == CLAUDE.md` parity, a non-empty `dependencies` list in `pyproject.toml`, or any regression in exit-`2` fail-closed handling. Response: halt release and follow `docs/ROLLBACK.md` if a bad commit landed on `main`.
- **Yellow (Action Required):** Any `Unverified` operational gate that remains open across consecutive weekly reviews (missing hosted CI receipt, missing owner host-repo `# FONT_WORM_GUARD_V1` inventory, or unreviewed false-positive issue).
- **Green (Healthy):** All local deterministic gates green (`93/93` tests, `0` findings, `0` runtime dependencies), hosted 3-OS and manual `gitleaks` checks pinned to pushed `HEAD`, and owner-run hook inventory updated without adding runtime telemetry.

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
