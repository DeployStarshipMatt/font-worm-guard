# Runtime Monitoring & Verification Contract

## 1. Zero-Telemetry Runtime Policy

- `font-worm-guard` is an offline, local CLI and Git hook tool. It intentionally emits **zero** runtime telemetry, analytics, or outbound network requests.
- Keep local scan logs private because repository-relative file paths can still reveal sensitive internal project structure.

## 2. Scanner Health & Exit-Code Signals

- Exit `0`: Scan completed with zero matching findings in the inspected Git scope.
- Exit `1`: Findings detected; manual security review required before pushing or merging.
- Exit `2`: Incomplete scan, invalid arguments, or unreadable Git data (fail-closed operational signal).

## 3. CI Alert Routing

- Manual `workflow_dispatch` verification runs in `.github/workflows/ci.yml` execute syntax checks, the full unittest suite, and secret scanning.
- When `CI_ALERT_WEBHOOK_URL` is configured as a repository secret, CI failures post a minimal commit-SHA alert (never file contents or scan logs) to the operations channel.

## 4. Offline Department Scorecards & Silence Alerts (`scorecard_monitor.py`)

- Pass `--scorecard-ledger <path>` (and optional `--department <name>`) to `worm_guard.py` to record local pass (`0`), block (`1`), and fail-closed scanner error (`2`) outcomes in a schema- and permission-validated `0600` JSON ledger without network telemetry (written atomically; rejects duplicate/prototype JSON keys, symlinks, and world-writable paths, with no cryptographic tamper-evidence).
- Run `python3 scorecard_monitor.py --ledger <path> --expect-department <name> --max-silence-seconds 86400 --json` to evaluate department health (`0` = `GREEN`, `1` = silence, consecutive failure, or scanner error alert active, `2` = corrupt/missing/unsafe ledger).

## 5. Offline End-to-End Walkthrough & Characterization Harness (`walkthrough_e2e.py`)

- Run `python3 walkthrough_e2e.py --dry-run` to validate scenario bounds and output path permissions without filesystem mutations, or `python3 walkthrough_e2e.py --output <path> --json` to run all isolated local Git scenarios and write a `0600` JSON report (`0` = `PASS`/`DRY_RUN`, `1` = scenario `FAIL`, `2` = invalid arguments, bound violation, or corrupt/unsafe report).
- Verify saved reports fail-closed with `python3 walkthrough_e2e.py --verify-report <path>`.
