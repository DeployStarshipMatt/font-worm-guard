# Font Worm Guard

A small, dependency-free static check for JavaScript disguised as font files
and suspicious editor/build execution paths. Use it before pushing code or
reviewing an unfamiliar repository. Requires Python 3.11+ and Git.

The scanner reads Git objects as bytes. It does **not** run project scripts,
install packages, load fonts, contact suspected attacker infrastructure, or
send findings to any service. The published examples and tests are synthetic.

## Quick start

Download or clone this trusted tool into its own directory, review it, then
run it against the repository you want to inspect:

```sh
python worm_guard.py --repo /path/to/project --ref HEAD
python worm_guard.py --repo /path/to/project --all-refs
python worm_guard.py --repo /path/to/project --ref proposed-branch --base main
```

`--all-refs` checks local and fetched remote branch tips. Fetch the relevant
remote first if you need its latest state. It does not scan every historical
commit. `--base` also checks intermediate commits in the proposed range, so a
payload added and removed before the final commit is still reported.

Exit codes: **0** = no matching findings in the inspected scope; **1** = findings
need review; **2** = scan incomplete, bad arguments, or unreadable Git data.
No matching findings is not proof that the repository is free of malware.

## Block matching local pushes

From this trusted tool directory:

```sh
python install_worm_guard.py /path/to/project
```

The installer saves a scanner copy in the target repository's Git common
directory and installs a pre-push wrapper. It preserves the existing hook and
runs it only after the guard passes. A legacy hook with no shebang or a POSIX
`sh` shebang is inlined into the wrapper; any other interpreter (for example
`bash`, `python`, or `/usr/bin/env node`) runs the preserved
`pre-push.before-worm-guard` file through that interpreter with the original
arguments and stdin. Worktrees share that scanner copy. The
installation records your current Python interpreter, so reinstall if you move
or remove it. Git for Windows supplies the shell needed by the hook.

The hook checks the committed objects being uploaded, not unstaged files. It
checks each pushed tip and outgoing intermediate commits. New branches or
unknown remote history trigger a full reachable-history check; large repositories
may take longer, and old suspicious files can block a new branch even when
removed from its tip. Deletions upload no content. Tags must resolve to commits;
unsupported tag targets fail closed.

Review the target's existing `core.hooksPath` before installation: a custom hooks
directory may be shared with other repositories. Reinstall from a reviewed tool
version to update the scanner. Each install also creates a SHA-256 verified
recovery snapshot in `<git-common-dir>/font-worm-guard-backups/` (manageable via
`--backup`, `--list-backups`, `--verify-backup`, and `--restore`, or a custom
`--backup-dir`). To uninstall or recover, run `python install_worm_guard.py
/path/to/project --restore --snapshot <id>` (see [rollback runbook](docs/ROLLBACK.md))
or manually restore `pre-push.before-worm-guard` to `pre-push` in the effective
hooks directory; do not overwrite later hook edits. Hook installs, backups,
verifications, and restores also append SHA-256 hash-chained records to
`<git-common-dir>/font-worm-guard-audit.jsonl` (or a custom `--audit-log`),
preserved across rollbacks and verifiable with `python audit_trail.py verify`.

## What it detects

- Font extensions containing non-font bytes, invalid container headers, or
  inconsistent declared file lengths.
- Font files referenced by Node or file-loading APIs in launch configuration.
- Editor folder-open tasks and automatic-task enablement.
- Oversized, whitespace-concealed, or dynamically evaluated build configuration.
- A generic suspicious global-assignment pattern and long invisible Unicode
  sequences in source files.

The tool uses conservative heuristics. Legitimate automation and configurations
can be flagged. Review the finding and prefer explicit/manual execution where
appropriate; do not automatically remove code or blanket-ignore the warning.
No project-specific allowlist, private incident signatures, payload samples,
customer details, or third-party allegations are included.

## Tests and offline walkthrough

```sh
python -m unittest discover -s tests -v
python walkthrough_e2e.py --dry-run
python walkthrough_e2e.py --json
python audit_trail.py verify --log /path/to/font-worm-guard-audit.jsonl --json
```

Tests use inert byte fixtures and temporary local Git repositories. They verify
that an actual push is rejected before a remote branch is created, that
intermediate payloads cannot be hidden by a clean tip or unrelated remote, and
that existing hook input is preserved. `walkthrough_e2e.py` also runs a
self-contained offline walkthrough across all six rule families, quota and
ref-access denials, hook backup/restore, and scorecard recovery (with `--dry-run`,
`--output <path>`, and `--verify-report <path>`). `audit_trail.py` provides an
offline, append-only SHA-256 hash-chained decision and action audit trail
(`verify`, `record`, `record-decision`, `list`, `export`) integrated with
`worm_guard.py --audit-log`, `install_worm_guard.py`, and
`scorecard_monitor.py --audit-log` (see [monitoring contract](docs/MONITORING.md)).
They do not run malware.

- An offline, stdlib-only Secrets & IP Denylist Guard (`secrets_ip_guard.py`, plus `worm_guard.py --secrets-scan` / `--content-denylist`) for scanning directories or committed Git blobs against high-confidence secrets, private key headers, tracked `.env` files (while permitting `.env.example`/`.env.sample`/`.env.template`), external symlinks, oversized fail-closed files, custom terms (`FONT_WORM_GUARD_CONTENT_DENYLIST`), and SSRF/IP/CIDR/hostname/numeric-shorthand denylists (`--check-url`, `FONT_WORM_GUARD_IP_DENYLIST`, optional `--audit-log` and `--scorecard-ledger` integration; see [monitoring contract](docs/MONITORING.md)).

## Limit who may install or restore (optional)

On a shared machine you can restrict installer actions by operating-system
account with a small role policy file. Keep it owned by a different account and
not group- or world-writable:

```json
{"version": 1, "members": {"alice": "admin", "build-bot": "operator", "bob": "viewer"}}
```

```sh
python install_worm_guard.py /path/to/project --restore --role-policy /path/to/roles.json
python rbac_policy.py roles
python rbac_policy.py check --policy /path/to/roles.json --action backup.restore
```

`viewer` may list and verify snapshots; `operator` may also back up and install;
`admin` may also restore. `FONT_WORM_GUARD_ROLE_POLICY` sets the policy path when
`--role-policy` is omitted. The account is read from the operating system (not
from `USER`/`LOGNAME`), the audit trail records that account (or
`unauthenticated` if it cannot be read) even for refused commands, and an
`--actor` that names someone else is refused. Unknown accounts, malformed or
unsafe policy files, and unlisted actions exit `2` before any repository state
changes. `rbac_policy.py check` exits `1` with a `DENIED` decision only when a
valid policy refuses the account; an unsafe policy or failed account lookup
exits `2`. Without
a policy, behaviour is unchanged. This is a guardrail against mistakes by other
accounts, not a sandbox: whoever can edit the policy file can grant any role.

## CI and enforcement boundaries

See [the trusted-base workflow example](examples/trusted-base-scan.yml) and
[rollout guidance](docs/rollout.md). Keep the scanner outside untrusted checkout
execution. Require its status check and reviewed changes through the hosting
provider's branch rules where available.

Local hooks are bypassable and only protect clones where they are installed.
GitHub Actions run **after** a branch is uploaded; required checks gate merging,
not initial upload. Universal upload rejection requires a supported server-side
pre-receive facility. Do not claim a CI workflow alone blocks every upload.

This is not antivirus, a font sanitizer, full dependency analysis, a workstation
investigation, or attacker attribution. It does not inspect installed packages,
untracked/ignored working files, running processes, deployed servers, LFS object
contents, or submodule contents. See [security notes](SECURITY.md).

## Privacy and license

No telemetry or cloud uploads. Output contains repository-relative finding paths
and rule descriptions, not file contents or commit fingerprints. Keep your own
scan logs private: even filenames can reveal internal information. Git hosting
still displays the repository owner and ordinary hosting metadata.

Released under the [MIT License](LICENSE).
