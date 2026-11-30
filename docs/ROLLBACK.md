# Rollback & Hook Uninstall Runbook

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

## 2. Target Repository Pre-Push Hook Rollback / Uninstall

If an installed pre-push guard needs to be reverted in a target repository:

1. Locate the effective hooks directory (`git rev-parse --git-path hooks` or the configured `core.hooksPath`).
2. Review any edits made after installation before restoring.
3. Restore `pre-push.before-worm-guard` over `pre-push` (or remove `pre-push` if no prior hook existed), and remove the copied `font-worm-guard.py` inside the Git common directory (`git rev-parse --git-common-dir`).
4. To upgrade to a known-good scanner version, re-run `python install_worm_guard.py /path/to/target` from the verified checkout.

## 3. Post-Rollback Verification

1. Run `python -B worm_guard.py --repo . --ref HEAD` and confirm exit code `0`.
2. Confirm `python -B -m unittest discover -s tests -v` passes the full unit test suite with zero failures.
