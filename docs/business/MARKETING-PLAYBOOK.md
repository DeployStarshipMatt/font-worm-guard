# Font Worm Guard — Marketing & Messaging Playbook

> **Truth Status (`INV-04` · last code/test commit `5f36a9b` · runtime modules unchanged since `1cb5d96` · re-verified `2026-12-02`):** Messaging pillars below quote or paraphrase behavior **`Observed`** in `README.md`, `SECURITY.md`, `worm_guard.py`, `install_worm_guard.py`, and `tests/test_worm_guard.py`. No campaign, audience, or engagement data exists: the tool collects no telemetry, and there is no analytics code. Every reach or conversion number is **`Unverified`**. Audience needs marked `Inferred` are reasoned from the docs, not measured. Positioning, channels, and the re-verification commands are in [GTM-PLAN.md](GTM-PLAN.md). The reason behind each system is in [DECISION-RATIONALE-LOG.md](DECISION-RATIONALE-LOG.md).

## 1. One-Line Positioning

> A dependency-free static check that reads committed Git objects as bytes to find JavaScript disguised as font files and suspicious editor/build execution paths. It can block matching pushes with a reversible pre-push hook. (`Observed`: `README.md` opening paragraph and "Block matching local pushes", `pyproject.toml` description.)

## 2. Messaging Pillars (each bound to code proof)

| Pillar | Claim We May Make | Tier 1 Proof | Claim We Must NOT Make |
| :--- | :--- | :--- | :--- |
| Zero execution | Inspects Git objects as bytes; never runs project scripts, installs packages, loads fonts, or sends findings to any service | `worm_guard.py` docstring, `git()` plumbing, and imports (no network module); `ADR-001` Decision 1; `README.md` opening paragraph | "Sandboxed" or "safe to open the project afterwards" |
| Zero dependencies | Python 3.11+ standard library and `git` only | `pyproject.toml` `requires-python = ">=3.11"` and `dependencies = []`; `EOS-SCORECARD.md` row "External Dependency Count = 0" | "Works without Git" or "works on Python < 3.11" |
| History-aware | Catches payloads added and removed inside a scanned range, not just at the tip | `--base` / `--pre-push` range logic (`outgoing()`, `main()`) in `worm_guard.py`; `test_added_then_removed_is_blocked` and `test_other_remote_cannot_hide_intermediate_payload` in `GitIntegration` | "Scans every historical commit" (`--all-refs` scans branch tips only, per `README.md`) |
| Reversible hook | Preserves and chains the existing pre-push hook; refuses symlinked or directory hooks, backups, and scanner copies; documented rollback | `install_worm_guard.py` `install()`; `docs/ROLLBACK.md` Section 2 | "Blocks every upload" (local hooks are bypassable; server-side pre-receive is out of scope) |
| Honest results | Exit `0`/`1`/`2`, with `2` failing closed; a pass is not proof of safety | `main()` return codes; `README.md` exit-code paragraph; `SECURITY.md` first paragraph | "Malware-free certified", "antivirus", or "attribution" |
| Privacy | No telemetry or cloud uploads; output shows rule descriptions and repository-relative paths, never file contents | `README.md` "Privacy and license"; `docs/MONITORING.md` Section 1; `main()` prints `BLOCK <path>: <rule>` lines and a count line, and on failure only the exception type name | "Anonymous usage stats", or any metric that implies tracking |

## 3. Audience Messages

- **Individual developer (`Observed` flow):** "Before you push or review an unfamiliar repo, run one command from a separate, trusted tool directory. Exit `1` means review the finding, not delete it." Point to `README.md` "Quick start" and "What it detects".
- **Repository maintainer (`Observed` flow):** "Install the pre-push guard in reviewed clones. It keeps your existing hook and runs it after the guard passes. Rollback restores the preserved hook (or removes the wrapper if there was none) and deletes the scanner copy." Point to `docs/rollout.md` step 6 and `docs/ROLLBACK.md` Section 2.
- **Security / platform owner (`Inferred` need):** "Add the trusted-base workflow so the scanner comes from the protected base branch while proposed files stay inert. Require the check through branch rules." Point to `examples/trusted-base-scan.yml` and say clearly that required checks gate merging, not upload.

## 4. Content Assets (existing vs. gaps)

- **Existing (`Observed`):** `README.md`, `docs/rollout.md` (8-step safe rollout), `docs/ROLLBACK.md`, `SECURITY.md` (responsible reporting and attribution cautions), `examples/trusted-base-scan.yml`, `docs/adrs/ADR-001-architecture-boundaries.md`.
- **Gaps (`Observed` absence; create only via scoped packets):** a rule-by-rule explainer that maps each `inspect()` / `font_error()` rule string to an inert example (the `README.md` "What it detects" list is a summary only); a false-positive triage guide (the README says legitimate automation can be flagged); a `CHANGELOG` for `0.1.0` and later versions.

## 5. Content Rules (non-negotiable)

1. **Synthetic only:** Use only the inert byte fixtures from `tests/test_worm_guard.py`. Never publish payload samples, private incident signatures, project allowlists, customer details, or claims about third parties (`README.md` "What it detects").
2. **No attribution:** Do not name or imply attackers. Commit authors, domains, and accounts are leads, not identities (`SECURITY.md` last paragraph).
3. **Keep the boundary sentence:** Any material that mentions CI must say that GitHub Actions run after upload and that a CI workflow alone does not block every upload (`README.md` "CI and enforcement boundaries").
4. **No invented metrics:** No install counts, "trusted by" logos, or detection-rate percentages unless a recorded `Tier 2` signal backs them, labeled `Unverified` until reconciled.

## 6. Weekly Marketing Cadence & Metrics

| Metric | Source | Status |
| :--- | :--- | :--- |
| Test suite green on `main` | `python3 -B -m unittest discover -s tests -v` | `Observed` `Ran 34 tests ... OK` at `5f36a9b` (runtime code unchanged since `1cb5d96`); hosted run `Unverified` |
| Self-scan clean on `main` | `python3 -B worm_guard.py --repo . --ref HEAD` | `Observed` locally: exit `0`, `0 finding(s)` at `5f36a9b`; same gate runs in `tests.yml` / `ci.yml`, hosted run `Unverified` |
| Public repo interest (stars, issues, traffic) | Git-host UI, recorded by hand as `Tier 2` | `Unverified`, not collected |
| Hook installs across owner repos | Owner-run local marker inventory (`GTM-PLAN.md` Section 4, gate 2) | `Unverified`, no inventory yet |
| False-positive reports | Issues filed with inert reproductions (`SECURITY.md`) | `Unverified`, no issue data reviewed |
