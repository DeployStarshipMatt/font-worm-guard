# Font Worm Guard — Go-To-Market & Distribution Plan

> **Truth Status (`INV-04` · recorded at code commit `ed86063` · `2026-12-01`):** Every module, flag, exit code, and verification gate below is **`Observed`** directly in this repository (`README.md`, `worm_guard.py`, `install_worm_guard.py`, `tests/test_worm_guard.py`, `pyproject.toml`, `.github/workflows/tests.yml`, `.github/workflows/ci.yml`, `examples/trusted-base-scan.yml`, `docs/`). The tool emits **zero** runtime telemetry by design (`docs/MONITORING.md` Section 1), so every adoption, install, download, and conversion figure is **`Unverified`** and must stay that way until an opt-in, privacy-preserving source exists. Local `main` was 13 commits ahead of `origin/main` when this plan was written, so the hosted repository state and hosted CI runs are also **`Unverified`**.

## 1. Target Users & Positioning (ICP)

- **Primary persona (`Observed` from `README.md` and `docs/rollout.md`):** Developers and maintainers who need to check a Git repository before pushing it or before reviewing an unfamiliar one. The threat is JavaScript disguised as font files or hidden in editor/build execution paths. They want to inspect committed history without opening the project in an editor that runs tasks automatically, without installing its dependencies, and without running its scripts.
- **Secondary persona (`Inferred` from `docs/rollout.md` steps 2–8):** A security owner rolling out guard coverage across several website or service repositories. That person needs an inventory, branch-tip and range scans, hook installation in reviewed clones, and CI checks that run from a trusted base.
- **Core value proposition (`Observed`):**
  - **Zero execution, zero dependencies:** `worm_guard.py` reads Git objects as bytes through `git` plumbing and the Python 3.11+ standard library. It never imports or runs scanned files (module docstring, `ADR-001` Decision 1). `pyproject.toml` declares `dependencies = []`.
  - **Byte-level rules (`FEAT-RULES-01`):** `font_error()` checks `.woff`/`.woff2`/`.ttf`/`.otf`/`.eot` container signatures, declared length, and table-directory bounds; it does not render fonts. `inspect()` flags editor `folderOpen` tasks, `task.allowAutomaticTasks`, configuration that loads a font as code, oversized or `eval`/`new Function` build-config lines, the worm global-marker assignment, and long invisible-Unicode sequences.
  - **History-aware scanning (`FEAT-SCAN-01`):** `--ref`, `--all-refs`, `--base`, and `--pre-push` cover branch tips, fetched remote tips, and every intermediate commit in a range. A payload that was added and later removed is still reported.
  - **Reversible push blocking (`FEAT-HOOK-01`):** `install_worm_guard.py` installs a `pre-push` wrapper in the Git common directory. It preserves the existing hook as `pre-push.before-worm-guard`, refuses symlinked or directory hooks, backups, and scanner copies, and exits `2` with a diagnostic when it refuses.
  - **Honest exit contract:** `0` = no matching findings in the inspected scope, `1` = findings need review, `2` = incomplete scan or bad input (fail-closed). `README.md` says plainly that a `0` is not proof the repository is free of malware.
- **Packaging & economics anchor (`Observed`):** MIT license (`LICENSE`). `pyproject.toml` defines version `0.1.0` with console scripts `font-worm-guard` and `install-worm-guard`. Running it costs `$0` (`docs/business/BUSINESS-PLAN.md` Section 2). The repository has no billing, licensing-key, entitlement, or hosted-service code (`Observed` absence). Publication to a package index is **`Unverified`**: no publish workflow exists in `.github/workflows/`.

### What we do not claim (positioning guardrails, `Observed` in `README.md` / `SECURITY.md`)

The tool is not antivirus, a font sanitizer, dependency analysis, or attacker attribution. It does not inspect installed packages, untracked working files, LFS object contents, or submodule contents. Local hooks can be bypassed. GitHub Actions run after upload, so a required check gates merging, not the initial push. Every GTM message must keep these limits.

## 2. Distribution Channels & Adoption Loops

| Channel | Verified Repo Asset | Weekly Owner Metric | Current Telemetry / Verification Status |
| :--- | :--- | :--- | :--- |
| Source clone / download from Git host | `README.md` quick start, `LICENSE`, `SECURITY.md` | Clean self-scan `python -B worm_guard.py --repo . --ref HEAD` exit `0` on `main` | `Observed` locally; repository visibility, clones, stars, and traffic `Unverified` (not inspected; no telemetry) |
| Local pre-push hook in reviewed clones | `install_worm_guard.py`, `docs/rollout.md` step 6, `docs/ROLLBACK.md` | Installer and real-push rejection tests pass (`GitIntegration` in `tests/test_worm_guard.py`) | `Observed`: `31/31` tests OK at `ed86063` (`python3 -m unittest discover -s tests`); installed-hook count across host repos `Unverified` |
| Trusted-base CI template for PRs | `examples/trusted-base-scan.yml`, `README.md` "CI and enforcement boundaries" | Template reviewed and present on the default branch before PRs depend on it | Template `Observed`; downstream adoption `Unverified` |
| Python package console scripts | `pyproject.toml` (`font-worm-guard`, `install-worm-guard`, `0.1.0`) | Entry-point metadata tests pass | Metadata `Observed`; package-index publication and downloads `Unverified` (no publish workflow) |
| Portfolio-internal reuse (archetype `internal`) | `docs/business/BUSINESS-PLAN.md`, `docs/business/EOS-SCORECARD.md` | EOS scorecard rows (test pass rate `100%`, external dependencies `0`) | Scorecard formulas `Observed`; "Hook Coverage Across Host Repos" value `Unverified` (no inventory source) |

## 3. Funnel & AARRR Accounting (`INV-04`)

- **Acquisition (`Observed` assets / `Unverified` traffic):** Discovery depends on the repository `README.md` and its links to `docs/rollout.md`, `SECURITY.md`, and `examples/trusted-base-scan.yml`. The repository has no landing site, SEO metadata, or UTM attribution code (`Observed` absence). `gtm-seo-attribution-kit` does not apply because there is no web UI.
- **Activation (`Observed` flow / `Unverified` rate):** A user is activated after they run `python worm_guard.py --repo <path> --ref HEAD` (or `--all-refs`) from a reviewed tool directory and get a definite `0`/`1`/`2` exit (`WF-01`). Deeper activation means running `python install_worm_guard.py <path>` and watching a test push with an inert fixture get rejected (`WF-02`, `docs/rollout.md` step 6).
- **Retention (`Observed` offline gates / `Unverified` live use):** Users keep the tool if false positives stay manageable and the hook remains reversible and compatible with legacy hooks. Offline guards are the `Rules`, `GitIntegration`, and `WorkflowParity` test classes and the 3-OS `tests.yml` matrix (`WF-03`). Users with the hook still installed cannot be counted, because the tool sends nothing home (deliberate, `docs/MONITORING.md`).
- **Referral (`Unverified`):** No referral mechanism exists, and adding one would break the zero-telemetry promise. Word of mouth through security write-ups is the only plausible loop (`Inferred`).
- **Revenue (`Observed` `$0`):** No revenue code. The value is risk avoided: a compromised payload should not be pushed or merged across the owner's repositories (`docs/business/BUSINESS-PLAN.md`).

## 4. Next-Proof Gates (`Unverified` → `Observed`)

1. **Hosted state:** After owner release approval, push the reviewed `main` and record one green `tests.yml` run (3 OSes) plus one manual `ci.yml` run (with `gitleaks`). The CI receipt should pin the pushed SHA.
2. **Repository-owned hook inventory:** Count host repositories with the hook installed, using a local, owner-run check such as `.git/hooks/pre-push` containing the guard wrapper. Record the result in `docs/business/EOS-SCORECARD.md` with no telemetry. Until that exists, the "Hook Coverage" row stays `Unverified`.
3. **Opt-in public signals only:** If the repository is public, Git-host stars, issues, and traffic counts may be recorded by hand as `Tier 2` signals. They must never be promoted over `Tier 1` code facts.
4. **Package publication (conditional):** Publish `0.1.0` to a package index only after the owner approves it and a dedicated packet adds a reviewed release workflow. Until then, source clone stays the canonical install path.
