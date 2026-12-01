# Font Worm Guard - Incident & Rollback Runbook

## 1. Triage & Containment
1. Confirm the active branch, recent commit history (`git log --oneline -n 10`), and failure symptom.
2. Halt further releases until the failing gate or runtime regression is isolated.

## 2. Clean Git Rollback Procedure
1. Revert the offending commit cleanly without rewriting history:
   ```bash
   git revert <bad_sha> --no-edit
   ```
2. Re-run local build/verification checks and confirm exit status `0` before re-deploying or publishing.
