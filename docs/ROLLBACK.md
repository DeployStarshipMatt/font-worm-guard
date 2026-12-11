# Rollback, Automated Backups & Hook Recovery Runbook

## 1. Repository Release Rollback

1. Identify the last known-good commit SHA or release tag on `main`.
2. Revert cleanly without rewriting published history:

```bash
git revert <bad_sha> --no-edit
```

3. Re-run the full verification suite:

```bash
python -B -m py_compile worm_guard.py install_worm_guard.py tests/test_worm_guard.py
python -B -m unittest discover -s tests -v
```

## 2. Automated Hook Backups & Disaster Recovery

Every run of `install_worm_guard.py` automatically captures a SHA-256 verified recovery snapshot inside `<git-common-dir>/font-worm-guard-backups/` (or a custom `--backup-dir`) before modifying the target repository's hooks or scanner copy. Older snapshots are pruned only after a newly created snapshot passes full manifest and digest verification.

```bash
# Capture an on-demand verified snapshot (retaining up to 10 snapshots by default)
python install_worm_guard.py /path/to/target --backup --max-backups 10

# List snapshots newest-first with live integrity status
python install_worm_guard.py /path/to/target --list-backups

# Verify the latest snapshot (or a specific --snapshot ID) fail-closed
python install_worm_guard.py /path/to/target --verify-backup
python install_worm_guard.py /path/to/target --verify-backup --snapshot <snapshot_id>

# Verify and atomically restore hook and scanner state (fails closed without modifying live files if tampered)
python install_worm_guard.py /path/to/target --restore
python install_worm_guard.py /path/to/target --restore --snapshot <snapshot_id>
```

Restoring a `pre-install` snapshot captured before initial installation returns `pre-push` to its exact original contents and permissions (or removes `pre-push` if none existed), and removes `pre-push.before-worm-guard` and `<git-common-dir>/font-worm-guard.py`.

Every `install`, `--backup`, `--verify-backup`, and `--restore` operation also appends a SHA-256 hash-chained audit record to `<git-common-dir>/font-worm-guard-audit.jsonl` (or a custom `--audit-log <path>`). This append-only trail is preserved across rollbacks and verified fail-closed before every append:

```bash
# Verify full hash-chain integrity of the repository audit trail
python audit_trail.py verify --log /path/to/target/.git/font-worm-guard-audit.jsonl --json
```

When a role policy is active (`--role-policy <path>` or `FONT_WORM_GUARD_ROLE_POLICY`), `--restore` requires the `admin` role, `--backup` and install require `operator` or `admin`, and `--list-backups` / `--verify-backup` require any role. Check an account before an incident with `python rbac_policy.py check --policy <path> --action backup.restore`. If the policy itself is lost or broken, every installer action fails closed; restore the policy file (or omit `--role-policy` and unset the variable as the account that owns it) before rolling back.

## 3. Manual Target Repository Pre-Push Hook Rollback / Uninstall

If an installed pre-push guard needs to be reverted manually in a target repository:

1. Locate the effective hooks directory (`git rev-parse --git-path hooks` or the configured `core.hooksPath`).
2. Review any edits made after installation before restoring.
3. Restore `pre-push.before-worm-guard` over `pre-push` (or remove `pre-push` if no prior hook existed), and remove the copied `font-worm-guard.py` inside the Git common directory (`git rev-parse --git-common-dir`).
4. To upgrade to a known-good scanner version, re-run `python install_worm_guard.py /path/to/target` from the verified checkout.

## 4. Post-Rollback Verification

1. Run `python -B worm_guard.py --repo . --ref HEAD --secrets-scan` and `python -B secrets_ip_guard.py --dir .` and confirm both exit `0`.
2. Confirm `python -B -m unittest discover -s tests -v` passes the full unit test suite with zero failures.
