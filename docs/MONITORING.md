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
- Run `python3 scorecard_monitor.py --ledger <path> --expect-department <name> --max-silence-seconds 86400 --json` to evaluate department health (`0` = `GREEN`, `1` = silence, consecutive failure, or scanner error alert active, `2` = corrupt/missing/unsafe ledger). Pass `--audit-log <path>` to append each evaluation to the immutable audit trail and include a verified `auditTrail` head-hash link in the JSON scorecard.

## 5. Offline End-to-End Walkthrough & Characterization Harness (`walkthrough_e2e.py`)

- Run `python3 walkthrough_e2e.py --dry-run` to validate scenario bounds and output path permissions without filesystem mutations, or `python3 walkthrough_e2e.py --output <path> --json` to run all isolated local Git scenarios and write a `0600` JSON report (`0` = `PASS`/`DRY_RUN`, `1` = scenario `FAIL`, `2` = invalid arguments, bound violation, or corrupt/unsafe report).
- Verify saved reports fail-closed with `python3 walkthrough_e2e.py --verify-report <path>`.

## 6. Immutable Decision & Action Audit Trail (`audit_trail.py`)

- `audit_trail.py` maintains an offline, zero-telemetry, append-only `0600` JSON Lines (`.jsonl`) audit log where each record carries a monotonic sequence, strict UTC timestamp, redacted actor/resource/reason/details payload, `prevHash`, and canonical SHA-256 `entryHash` chained back to the genesis hash (`0` x 64).
- **Production Wiring & Fail-Closed Semantics:**
  - `worm_guard.py` accepts `--audit-log <path>` (or `FONT_WORM_GUARD_AUDIT_LOG`) and optional `--actor <label>`, emitting post-execution outcomes (`scan.completed`=`ALLOWED`, `scan.blocked`=`BLOCKED`, `scan.access_denied`/`scan.quota_exceeded`=`DENIED`, `scan.error`=`ERROR`) and failing closed with exit `2` if audit persistence or existing chain verification fails.
  - `install_worm_guard.py` automatically appends tamper-evident records for every `install`, `--backup`, `--verify-backup`, and `--restore` action to `<git-common-dir>/font-worm-guard-audit.jsonl` (or custom `--audit-log <path>`), failing closed before mutating hooks if the chain is tampered or permissions are unsafe.
  - `scorecard_monitor.py` accepts `--audit-log <path>` to record `scorecard.evaluated` outcomes and embed the verified `auditTrail` chain head into scorecard JSON output.
- **CLI Verification & Decision Logging:**
  - `python3 audit_trail.py verify --log <path> [--expect-head-hash <sha256>] [--min-entries <N>] --json` exits `0` (`VALID`), `1` (`INVALID` / tamper, sequence gap, duplicate or prototype JSON key, truncation, or checkpoint mismatch), or `2` (missing file, symlink/world-writable refusal, or invalid arguments).
  - `python3 audit_trail.py record-decision --log <path> --decision-id <ID> --actor <actor> --rationale <text> [--outcome DECIDED|APPROVED|REJECTED]` appends an immutable governance decision; `list` and `export --output <path>` verify full chain integrity before outputting or writing a `0600` JSON snapshot.

## 7. Offline Secrets & IP Denylist Guard (`secrets_ip_guard.py` & `worm_guard.py --secrets-scan`)

- Run `python3 -B secrets_ip_guard.py --dir <path> [--check-url <url>] [--ip-denylist <rules>] [--content-denylist <terms>] [--scorecard-ledger <path> --department <name>] [--audit-log <path>] [--json]` or `python3 -B worm_guard.py --repo <path> --ref HEAD --secrets-scan`.
- Output & exit codes (`Observed`):
  - Exit `0`: Clean (`Secrets & IP guard clean (<n> file(s) scanned, 0 findings).` or JSON `{ "clean": true, ... }`).
  - Exit `1`: Secrets, tracked `.env`, symlink, oversized fail-closed file, content-denylist hit, or blocked URL/IP found (`Secrets & content denylist scan failed (<n> finding(s)).` / `Outbound URL/IP denylist check failed: <reason>`); matched secret values are redacted as `[REDACTED]`.
  - Exit `2`: Malformed CLI flags, `< 3`-char content denylist rules, invalid IP/CIDR rules (`DenylistConfigError`), or audit/scorecard persistence failure (`Secrets & IP guard failed (<Exc>): ...`).

## 8. Optional Installer Role Policy (`rbac_policy.py` & `install_worm_guard.py --role-policy`)

- Run `python3 -B rbac_policy.py roles` to print the role-to-action matrix, or `python3 -B rbac_policy.py check --policy <path> --action <action> [--user <account>]` to check one decision (`--policy` defaults to `FONT_WORM_GUARD_ROLE_POLICY`).
- Actions: `backup.list`, `backup.verify` (`viewer`); plus `backup.create`, `hook.install` (`operator`); plus `backup.restore` (`admin`).
- Output & exit codes (`Observed` in `tests/test_rbac_policy.py`):
  - `check` exit `0`: JSON `{"decision": "ALLOWED", "role": ..., "user": ...}` on stdout; exit `1`: JSON `{"decision": "DENIED", "reason": ...}` on stdout, only when a trusted policy gives the account no role or a role that does not permit the action; exit `2`: `Role check refused (<Exc>): ...` on stderr (nothing on stdout) for a missing, symlinked, group/world-writable, oversized, non-UTF-8, duplicate-key, or schema-invalid policy, an empty or NUL-containing `--policy`, a failed OS-account lookup, or no policy path given. An explicit `--policy ''` is refused and never falls back to `FONT_WORM_GUARD_ROLE_POLICY`.
  - `install_worm_guard.py --role-policy <path>` authorizes the effective OS account before any repository change, refuses an `--actor` naming a different account, and exits `2` (`Worm guard install refused: ...`) on any denial. The audit actor is always the OS account (or `unauthenticated` if the account cannot be read), never the `--actor` label, so an omitted, borrowed, or empty `--actor` still records who ran the command. With `--audit-log`, every denial is appended as a `DENIED` event.
  - Without a role policy, an empty, whitespace-only, control-character, or over-long `--actor` exits `2` (`--actor must be ...`) and, with `--audit-log`, is recorded as a `DENIED` event with actor `invalid-actor`.
