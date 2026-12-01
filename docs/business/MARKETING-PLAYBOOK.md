# Font Worm Guard — Marketing & Messaging Playbook

> **Truth Status (`INV-04` · recorded at code commit `ed86063` · `2026-12-01`):** Messaging pillars below quote or paraphrase behavior **`Observed`** in `README.md`, `SECURITY.md`, `worm_guard.py`, `install_worm_guard.py`, and `tests/test_worm_guard.py`. No campaign, audience, or engagement data exists: the tool collects no telemetry, and there is no analytics code. Every reach or conversion number is **`Unverified`**. Positioning and channels are in [GTM-PLAN.md](GTM-PLAN.md). The reason behind each system is in [DECISION-RATIONALE-LOG.md](DECISION-RATIONALE-LOG.md).

## 1. One-Line Positioning

> A dependency-free static check that reads committed Git objects as bytes to find JavaScript disguised as font files and suspicious editor/build execution paths. It can block matching pushes with a reversible pre-push hook. (`Observed`: `README.md` opening paragraph, `pyproject.toml` description.)

## 2. Messaging Pillars (each bound to code proof)

| Pillar | Claim We May Make | Tier 1 Proof | Claim We Must NOT Make |
| :--- | :--- | :--- | :--- |
| Zero execution | Inspects Git objects as bytes; never runs project scripts, installs packages, loads fonts, or contacts the network | `worm_guard.py` docstring + `git()` plumbing; `ADR-001` Decision 1 | "Sandboxed" or "safe to open the project afterwards" |
| Zero dependencies | Python 3.11+ standard library and `git` only | `pyproject.toml` `dependencies = []`; `EOS-SCORECARD.md` row "External Dependency Count = 0" | "Works without Git" or "works on Python < 3.11" |
| History-aware | Catches payloads added and removed inside a pushed range, not just at the tip | `--base` / `--pre-push` range logic in `worm_guard.py`; intermediate-commit tests in `GitIntegration` | "Scans every historical commit" (`--all-refs` scans branch tips only, per `README.md`) |
| Reversible hook | Preserves and chains the existing pre-push hook; refuses symlinks and pre-existing backups; documented rollback | `install_worm_guard.py` `install()`; `docs/ROLLBACK.md` | "Blocks every upload" (local hooks are bypassable; server-side pre-receive is out of scope) |
| Honest results | Exit `0`/`1`/`2`, with `2` failing closed; a pass is not proof of safety | `main()` return codes; `README.md` exit-code section; `SECURITY.md` | "Malware-free certified", "antivirus", or "attribution" |
| Privacy | No telemetry or cloud uploads; output shows rule names and relative paths, never file contents | `README.md` "Privacy and license"; `docs/MONITORING.md` Section 1 | "Anonymous usage stats", or any metric that implies tracking |

## 3. Audience Messages

- **Individual developer (`Observed` flow):** "Before you push or review an unfamiliar repo, run one command from a separate, trusted tool directory. Exit `1` means review the finding, not delete it." Point to `README.md` Quick start.
- **Repository maintainer (`Observed` flow):** "Install the pre-push guard in reviewed clones. It keeps your existing hook and runs it after the guard passes. Rollback means restoring one file." Point to `docs/rollout.md` step 6 and `docs/ROLLBACK.md`.
- **Security / platform owner (`Inferred` need):** "Add the trusted-base workflow so the scanner comes from the protected base branch while proposed files stay inert. Require the check through branch rules." Point to `examples/trusted-base-scan.yml` and say clearly that required checks gate merging, not upload.

## 4. Content Assets (existing vs. gaps)

- **Existing (`Observed`):** `README.md`, `docs/rollout.md` (8-step safe rollout), `docs/ROLLBACK.md`, `SECURITY.md` (responsible reporting and attribution cautions), `examples/trusted-base-scan.yml`, `docs/adrs/ADR-001-architecture-boundaries.md`.
- **Gaps (`Observed` absence; create only via scoped packets):** a short "what each rule catches" explainer built from the `inspect()` rule strings; a false-positive triage guide (the README says legitimate automation can be flagged); a `CHANGELOG` for `0.1.0` and later versions.

## 5. Content Rules (non-negotiable)

1. **Synthetic only:** Use only the inert byte fixtures from `tests/test_worm_guard.py`. Never publish payload samples, private incident signatures, project allowlists, customer details, or claims about third parties (`README.md` "What it detects").
2. **No attribution:** Do not name or imply attackers. Commit authors, domains, and accounts are leads, not identities (`SECURITY.md`).
3. **Keep the boundary sentence:** Any material that mentions CI must say that GitHub Actions run after upload and that a CI workflow alone does not block every upload (`README.md`).
4. **No invented metrics:** No install counts, "trusted by" logos, or detection-rate percentages unless a recorded `Tier 2` signal backs them, labeled `Unverified` until reconciled.

## 6. Weekly Marketing Cadence & Metrics

| Metric | Source | Status |
| :--- | :--- | :--- |
| Test suite green on `main` | `python3 -m unittest discover -s tests -v` | `Observed` `31/31` OK at `ed86063` |
| Self-scan clean on `main` | `python -B worm_guard.py --repo . --ref HEAD` exit `0` | Gate defined in `tests.yml` / `ci.yml`; hosted run `Unverified` |
| Public repo interest (stars, issues, traffic) | Git-host UI, recorded by hand as `Tier 2` | `Unverified`, not collected |
| Hook installs across owner repos | Owner-run local inventory (see `GTM-PLAN.md` gate 2) | `Unverified`, no inventory yet |
| False-positive reports | Issues filed with inert reproductions (`SECURITY.md`) | `Unverified`, no issue data reviewed |
