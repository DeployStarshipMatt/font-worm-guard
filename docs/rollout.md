# Safe rollout

1. Review this tool from a trusted source. In the tool directory, separately
   from suspect application repositories, run the verified checks (Python 3.11+
   standard library and `git` only; see `AGENTS.md`):

   ```sh
   python -B -m py_compile worm_guard.py install_worm_guard.py tests/test_worm_guard.py
   python -B -m unittest discover -s tests -v
   python -B worm_guard.py --repo . --ref HEAD
   ```
2. Inventory the source repositories for each website, including shared
   frontend/backend code and deployment/build configuration. A browser-only
   check cannot detect a build-time payload.
3. Read repository instructions and preserve existing changes. Fetch only the
   intended remotes; inspect Git objects without checking out suspect branches.
4. Scan current and fetched branch tips (`--all-refs`), then proposed history
   ranges (`--ref <proposed> --base <base>`). Exit `0` means no matching
   findings in the inspected scope, `1` means findings need review, and `2`
   means the scan was incomplete and must be treated as a failure. Keep
   detailed evidence private and report finding categories without naming people.
5. Review findings. Preserve suspicious samples without executing them. Do not
   silently add exceptions or label an account owner as the attacker.
6. Install the hook in reviewed clones with
   `python install_worm_guard.py /path/to/project`. The installer copies the
   scanner to `font-worm-guard.py` in the target's Git common directory, backs
   up any existing hook to `pre-push.before-worm-guard`, and chains to it only
   after the guard passes. It refuses symlinked hooks and pre-existing backups.
   Review `core.hooksPath` first. Verify the hook with an inert fixture against
   a temporary local remote, never a production branch. Run hooks/tests only
   from the reviewed tool directory. To uninstall or roll back, follow
   `docs/ROLLBACK.md`.
7. Add trusted CI inspection and required merge rules where supported. Ensure
   deploy jobs consume approved branches. Do not automatically expand workflow
   permissions, change repository visibility, or disable protections. This
   repository's own checks run in `.github/workflows/tests.yml` (push/PR, three
   OSes, `fail-fast: false`; compile, tests, self-scan) and the manual
   `.github/workflows/ci.yml` (the same three steps plus secret scan and optional
   failure alert; see `docs/MONITORING.md`). Both pin the same checkout SHA, and
   `tests/test_worm_guard.py` (`WorkflowParity`) fails if they drift apart.
8. Record scope: commit snapshots inspected, unreadable/skipped content, findings,
   test results, local installations, and whether server-side rules are active.
   Keep identifiers in private evidence, not a public report.

Use the workflow example only after reviewing it. Its scanner is read from the
trusted base branch, while proposed files remain inert Git objects. The workflow
must exist on the default/base branch before it can protect future PRs. Review
workflow and scanner updates carefully; protect these files with required owner
review. CI bootstrap and branch-rule configuration are separate steps.
