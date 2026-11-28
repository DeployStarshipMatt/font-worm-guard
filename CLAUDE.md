# Repository Engineering & AI Agent Rules

> Keep this file concise (under 120 lines) and byte-identical to `CLAUDE.md`.

## 1. Verified Commands

```bash
python -B -m py_compile worm_guard.py install_worm_guard.py tests/test_worm_guard.py
python -B -m unittest discover -s tests -v
python -B worm_guard.py --repo . --ref HEAD
```

## 2. Architecture & Security Boundaries

- **Zero External Dependencies:** `worm_guard.py` and `install_worm_guard.py` use only the Python 3.11+ standard library and `git` subprocess calls. Never add third-party runtime packages.
- **Static Git-Object Inspection Only:** Always inspect committed Git objects as raw bytes (`git cat-file`, `git rev-list`). Never execute target repository scripts, install target packages, load fonts into native parsers, or make outbound network requests.
- **Fail-Closed Validation:** Unreadable Git objects, malformed arguments, unsupported tag targets, or incomplete scans must exit with code `2` (never silently pass with code `0`).
- **Hook Preservation:** `install_worm_guard.py` must preserve any existing `pre-push` hook and chain to it only after the guard succeeds.
- **Privacy & Synthetic Fixtures:** Keep all test fixtures strictly inert and synthetic; never commit live payloads, private repository names, or incident evidence.

## 3. Code & PR Discipline

1. Keep PRs small and single-purpose with unit/integration regression tests in `tests/test_worm_guard.py`.
2. Never hardcode credentials, tokens, or telemetry endpoints.
3. Verify `AGENTS.md` and `CLAUDE.md` stay byte-identical on every edit.
4. Record architectural boundary decisions under `docs/adrs/`.
5. Update `docs/ROLLBACK.md` whenever changing hook installation paths or release procedures.
