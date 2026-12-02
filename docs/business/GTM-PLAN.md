# Font Worm Guard — Go-To-Market & Distribution Plan

> **Truth Status (`INV-04` · last code/test commit `5f36a9b` · runtime modules unchanged since `1cb5d96` · re-verified `2026-12-02`):** Every module, flag, exit code, and verification gate below is **`Observed`** directly in this repository (`README.md`, `worm_guard.py`, `install_worm_guard.py`, `tests/test_worm_guard.py`, `pyproject.toml`, `.github/workflows/tests.yml`, `.github/workflows/ci.yml`, `examples/trusted-base-scan.yml`, `docs/`). Every commit after `5f36a9b` changes only `docs/**/*.md`, so code-level and test-level facts hold at `HEAD`. Section 5 lists the command that re-proves each `Observed` runtime claim. The tool emits **zero** runtime telemetry by design (`docs/MONITORING.md` Section 1), so every adoption, install, download, and conversion figure is **`Unverified`** and must stay that way until an opt-in, privacy-preserving source exists. Local `main` has not been pushed (`git rev-list --count origin/main..main` returned `19` at `5f36a9b`), so the hosted repository state and hosted CI runs are also **`Unverified`**.

## 1. Target Users & Positioning (ICP)

- **Primary persona (`Observed` use case in `README.md` opening paragraph and `SECURITY.md`):** Developers and maintainers who need to check a Git repository before pushing it or before reviewing an unfamiliar one. The threat is JavaScript disguised as font files or hidden in editor/build execution paths. They want to inspect committed history without opening the project in an editor that runs tasks automatically, without installing its dependencies, and without running its scripts.
- **Secondary persona (`Inferred` from `docs/rollout.md` steps 2–8):** A security owner rolling out guard coverage across several website or service repositories. That person needs an inventory, branch-tip and range scans, hook installation in reviewed clones, and CI checks that run from a trusted base.
- **Core value proposition (`Observed`):**
  - **Zero execution, zero dependencies:** `worm_guard.py` reads Git objects as bytes through `git` plumbing (`ls-tree`, `cat-file --batch`, `rev-list`, `rev-parse`, `for-each-ref`) and the Python 3.11+ standard library. It never imports or runs scanned files (module docstring, `ADR-001` Decision 1). It imports no network module. `pyproject.toml` declares `requires-python = ">=3.11"` and `dependencies = []`.
  - **Byte-level rules (`FEAT-RULES-01`):** `font_error()` checks `.woff`/`.woff2`/`.ttf`/`.otf`/`.eot` container signatures, declared length, and table-directory bounds; it does not render fonts. `inspect()` flags editor `folderOpen` tasks, `task.allowAutomaticTasks`, configuration that loads a font as code, oversized, whitespace-concealed, or `eval`/`new Function` build-config lines, the worm global-marker assignment, and long invisible-Unicode sequences.
  - **History-aware scanning (`FEAT-SCAN-01`):** `--ref`, `--all-refs`, `--base`, and `--pre-push` cover branch tips, fetched remote tips, and every intermediate commit in a range. A payload that was added and later removed inside a scanned range is still reported (`test_added_then_removed_is_blocked`).
  - **Reversible push blocking (`FEAT-HOOK-01`):** `install_worm_guard.py` copies the reviewed scanner to `font-worm-guard.py` in the target's Git common directory. It then writes a `pre-push` wrapper at the path Git reports for `hooks/pre-push` (`git rev-parse --git-path`). It preserves the existing hook as `pre-push.before-worm-guard` and runs it only after the guard passes. It refuses symlinked or directory hooks, backups, and scanner copies, and it refuses an existing backup unless the hook already carries the `# FONT_WORM_GUARD_V1` marker. Every refusal exits `2` with a diagnostic.
  - **Honest exit contract:** `main()` returns `0` = no matching findings in the inspected scope, `1` = findings need review, `2` = incomplete scan, bad arguments, or unreadable Git data (fail-closed). `README.md` says plainly that a `0` is not proof the repository is free of malware.
- **Packaging & economics anchor (`Observed`):** MIT license (`LICENSE`). `pyproject.toml` defines version `0.1.0` with console scripts `font-worm-guard` and `install-worm-guard`. `docs/business/BUSINESS-PLAN.md` Section 2 records a `$0` runtime dependency cost. The repository has no billing, licensing-key, entitlement, or hosted-service code (`Observed` absence). Publication to a package index is **`Unverified`**: no publish workflow exists in `.github/workflows/`.

### What we do not claim (positioning guardrails, `Observed` in `README.md` / `SECURITY.md`)

The tool is not antivirus, a font sanitizer, dependency analysis, or attacker attribution. It does not inspect installed packages, untracked working files, LFS object contents, or submodule contents. Local hooks can be bypassed. GitHub Actions run after upload, so a required check gates merging, not the initial push. Every GTM message must keep these limits.

## 2. Distribution Channels & Adoption Loops

| Channel | Verified Repo Asset | Weekly Owner Metric | Current Telemetry / Verification Status |
| :--- | :--- | :--- | :--- |
| Source clone / download from Git host | `README.md` quick start, `LICENSE`, `SECURITY.md` | Clean self-scan `python -B worm_guard.py --repo . --ref HEAD` exit `0` on `main` | `Observed` locally: exit `0`, `0 finding(s)` at `5f36a9b`; repository visibility, clones, stars, and traffic `Unverified` (not inspected; no telemetry) |
| Local pre-push hook in reviewed clones | `install_worm_guard.py`, `docs/rollout.md` step 6, `docs/ROLLBACK.md` Section 2 | Installer and real-push rejection tests pass (`GitIntegration` in `tests/test_worm_guard.py`) | `Observed`: `Ran 34 tests ... OK` at `5f36a9b` (`python3 -B -m unittest discover -s tests -v`); installed-hook count across host repos `Unverified` |
| Trusted-base CI template for PRs | `examples/trusted-base-scan.yml`, `README.md` "CI and enforcement boundaries" | Template reviewed and present on the default branch before PRs depend on it | Template `Observed`; downstream adoption `Unverified` |
| Python package console scripts | `pyproject.toml` (`font-worm-guard`, `install-worm-guard`, `0.1.0`) | Entry-point metadata test passes (`test_pyproject_metadata_and_console_entrypoints`) | Metadata `Observed`; package-index publication and downloads `Unverified` (no publish workflow) |
| Portfolio-internal reuse (archetype `internal`) | `docs/business/BUSINESS-PLAN.md`, `docs/business/EOS-SCORECARD.md` | EOS scorecard rows (test pass rate `100%`, external dependencies `0`) | Scorecard formulas `Observed`; "Hook Coverage Across Host Repos" value `Unverified` (no inventory source) |

## 3. Funnel & AARRR Readiness (`PAPER-AARRR-2007`, `INV-04`)

The AARRR funnel model (Acquisition, Activation, Retention, Referral, Revenue) assumes observable user traffic, telemetry, or monetization. `font-worm-guard` is an internal, offline, zero-dependency MIT `$0` CLI and Git `pre-push` hook that emits zero runtime telemetry by design (`docs/MONITORING.md` Section 1, `ADR-001` Decision 1). Every stage below is anchored strictly in tracked repository artifacts instead of invented funnel numbers, and `tests/test_worm_guard.py::BusinessDocGuards.test_gtm_aarrr_boundary_matches_tracked_tree` fails automatically if attribution, billing, web/UI, or outbound network/telemetry code enters the tracked tree while these boundaries stand. The network guard is static (`Observed` scope): non-test Python is rejected for stdlib or third-party network/telemetry imports (including wrapper families such as `urllib3`, `httplib2`, `websockets`), literal `__import__`/`importlib.import_module` of those modules, and command literals naming outbound-network executables (`curl`, `wget`, `nc`, `ssh`, `scp`, `rsync`, `Invoke-WebRequest`, ...) or `git` network subcommands (`fetch`, `pull`, `push`, `clone`, `ls-remote`, `submodule`); non-test `.sh`/`.ps1`/`.cmd` scripts are rejected for the same commands. Runtime-computed module names or command strings are outside what a static scan can prove and remain `Unverified`; review is the control there (`ADR-001` Decision 1).

| Stage | Readiness Status | Tracked-Tree & Code Evidence | What Would Make It Measurable |
| :--- | :--- | :--- | :--- |
| Acquisition | Not applicable (`Observed` no web/UTM surface) / traffic `Unverified` | Discovery depends on `README.md` and links to `docs/rollout.md`, `SECURITY.md`, and `examples/trusted-base-scan.yml`. No landing site, web UI, SEO metadata, or `attribution`/`utm`/`seo`/`analytics` files exist in `git ls-files`. | Owner approves a public site or package launch with explicit opt-in attribution; until then Git-host traffic may only be logged manually as `Tier 2` (Section 4, gate 3). |
| Activation | Local CLI flow `Observed` / live rate `Unverified` | A user activates locally by running `python worm_guard.py --repo <path> --ref HEAD` (or `--all-refs`) for a definite `0`/`1`/`2` exit (`WF-01`), or installing the pre-push guard via `install_worm_guard.py` and observing a synthetic push rejection (`WF-02`, `docs/rollout.md` step 6). No user account or onboarding telemetry exists. | Owner runs the local `# FONT_WORM_GUARD_V1` marker inventory across owned clones (Section 4, gate 2) and records guarded/total counts in [EOS-SCORECARD.md](EOS-SCORECARD.md). |
| Retention | Offline regression gates `Observed` / live use `Unverified` | Sustained use depends on manageable false positives and reversible legacy-hook compatibility (`Inferred`), guarded offline by `Rules`, `GitIntegration`, `WorkflowParity`, and `BusinessDocGuards` plus the 3-OS `tests.yml` matrix (`WF-03`). Active installs are uncounted because the tool emits zero telemetry (`docs/MONITORING.md` Section 1, `DR-007`). | Periodic owner-run local hook inventory snapshots (Section 4, gate 2) and manual review of filed false-positive issues (`SECURITY.md`). |
| Referral | Not applicable (`Observed` zero-telemetry internal tool) / organic `Unverified` | No referral, invite, or tracking code exists; adding any would break the zero-telemetry promise (`DR-007`). Word of mouth through security write-ups is the only plausible loop (`Inferred`). | Manual `Tier 2` logging of public repository references only if the owner makes the repository public (Section 4, gate 3). |
| Revenue | Not applicable (`Observed` `$0` MIT internal control) | MIT license (`LICENSE`), `dependencies = []`, and `$0` runtime dependency cost ([BUSINESS-PLAN.md](BUSINESS-PLAN.md) Section 2). No `billing`, `entitlement`, `stripe`, `checkout`, `subscription`, or `paywall` paths or imports exist in `git ls-files`. Value is avoided supply-chain compromise (`Inferred`). | Owner records a commercial revenue model in [DECISION-RATIONALE-LOG.md](DECISION-RATIONALE-LOG.md) and approves a superseding ADR before any billing code lands (`DR-010`, `DR-012`). |

### Brick-Fit & Sensor Accounting (`PAPER-AARRR-2007`, `Observed` `2026-12-02`)

- **`gtm-growth-plan` (Adopted, `Observed`):** Enabled in the Builder workspace and backed by substantive [GTM-PLAN.md](GTM-PLAN.md), [MARKETING-PLAYBOOK.md](MARKETING-PLAYBOOK.md), and [DECISION-RATIONALE-LOG.md](DECISION-RATIONALE-LOG.md).
- **`gtm-seo-attribution-kit` & `rev-billing-subscriptions` (Not Adopted — `not-applicable`, `Observed`):** Both bricks require a web UI or HTTP/API/billing surface; `font-worm-guard` has neither. Stamping them would introduce unreachable dead code and contradict `ADR-001` Decision 1 and `$0` zero-telemetry bounds ([DECISION-RATIONALE-LOG.md](DECISION-RATIONALE-LOG.md) `DR-012`).
- **`ops-embedded-scorecard-l10` & `ops-feedback-ids-autofix` (Not Adopted — `not-applicable`, `Observed`):** There is no live URL, hosted service, or user-feedback ingestion loop to snapshot or triage; operational loops remain deterministic offline audits ([EOS-SCORECARD.md](EOS-SCORECARD.md) Section 4) and the optional SHA-only CI failure alert (`docs/MONITORING.md` Section 3).
- **Builder D9 Sensor Limit (`Observed`, `INV-04`):** Builder's `logistics-audit` / `research-distill` scores `D9` at `55%` (`35` GTM/Marketing + `20` Decision Rationale; `0` Attribution/Billing; `0` EmbeddedOps/LivePerf) and reports `PAPER-AARRR-2007` as `GAP` (`< 70%`) because the D9 scorer does not credit `not-applicable` bricks for offline zero-telemetry CLIs. That limitation belongs to the Builder sensor; this repository rejects hollow dead-code bricks (`DR-012`).

## 4. Next-Proof Gates (`Unverified` → `Observed`)

1. **Hosted state:** After owner release approval, push the reviewed `main` and record one green `tests.yml` run (3 OSes) plus one manual `ci.yml` run (with `gitleaks`). The CI receipt should pin the pushed SHA.
2. **Repository-owned hook inventory:** Count host repositories whose effective `pre-push` hook carries the installer marker `# FONT_WORM_GUARD_V1` (`MARK` in `install_worm_guard.py`). Run this locally, owner-only, with no telemetry; it respects `core.hooksPath` because it asks Git for the hook path:

   ```sh
   for r in <REPO_PATH> <REPO_PATH>; do
     h=$(git -C "$r" rev-parse --path-format=absolute --git-path hooks/pre-push)
     if grep -qF '# FONT_WORM_GUARD_V1' "$h" 2>/dev/null; then echo "guarded $r"; else echo "unguarded $r"; fi
   done
   ```

   Record the guarded/total count in `docs/business/EOS-SCORECARD.md`. Until that exists, the "Hook Coverage" row stays `Unverified`.
3. **Opt-in public signals only:** If the repository is public, Git-host stars, issues, and traffic counts may be recorded by hand as `Tier 2` signals. They must never be promoted over `Tier 1` code facts.
4. **Package publication (conditional):** Publish `0.1.0` to a package index only after the owner approves it and a dedicated packet adds a reviewed release workflow. Until then, source clone stays the canonical install path.

## 5. Re-Verification Recipe (`Observed` claims)

Run from a clean checkout of this repository. The expected results were observed at `5f36a9b` on `2026-12-02`; a mismatch means this plan needs an update.

| Claim | Command | Expected Result |
| :--- | :--- | :--- |
| Suite green | `python3 -B -m unittest discover -s tests -v` | `Ran 34 tests`, `OK`, exit `0` |
| Self-scan clean | `python3 -B worm_guard.py --repo . --ref HEAD` | `0 finding(s)`, exit `0` |
| Range scan clean | `python3 -B worm_guard.py --repo . --ref HEAD --base 1ee89c7` | `0 finding(s)`, exit `0` |
| Code & tests unchanged since last code commit | `git diff --stat 5f36a9b HEAD -- . ':(exclude)*.md'` | empty output |
| Runtime modules unchanged since `1cb5d96` | `git diff --stat 1cb5d96 HEAD -- worm_guard.py install_worm_guard.py` | empty output |
| Hosted state still `Unverified` | `git rev-list --count origin/main..main` | any value above `0` keeps hosted CI `Unverified` |
| No runtime dependencies | `grep -n '^dependencies' pyproject.toml` | `dependencies = []` |
