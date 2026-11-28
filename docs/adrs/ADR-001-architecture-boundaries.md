# ADR-001: Static Git-Object Scanning & Zero-Execution Boundaries

- **Status:** Accepted
- **Date:** 2026-11-28
- **Owners:** Engineering Team

## Context

`font-worm-guard` inspects untrusted Git repositories and outgoing pushes for JavaScript disguised as font files and suspicious editor/build execution paths. Executing target code, installing dependencies, or emitting external telemetry during inspection would violate the tool's core threat model.

## Decision

1. **Zero-Execution Static Boundary:** `worm_guard.py` reads committed Git objects purely as bytes via `git` plumbing and Python 3.11+ stdlib. It never evaluates target code, loads native font libraries, or initiates network calls.
2. **Fail-Closed Exit Semantics:** Exit code `0` means no matching findings in scope; `1` means findings require manual review; `2` means incomplete scan, malformed input, or Git error. Unknown or malformed inputs never default to pass.
3. **Reversible Hook Installation:** `install_worm_guard.py` installs into the target repository's Git common directory while preserving prior `pre-push` hooks (`pre-push.before-worm-guard`) as documented in `docs/ROLLBACK.md`.
4. **Inert Synthetic Testing:** All tests in `tests/test_worm_guard.py` use synthetic byte fixtures and ephemeral local Git repositories.

## Consequences

- Every detection rule or hook change requires deterministic unit and Git integration tests in `tests/test_worm_guard.py`.
- Any expansion beyond stdlib-only static byte inspection requires a superseding ADR.
