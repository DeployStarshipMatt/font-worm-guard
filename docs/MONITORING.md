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
