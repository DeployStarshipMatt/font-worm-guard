# Font Worm Guard - EOS Weekly Scorecard & KPI Formulas

## Weekly Scorecard Metrics

| Metric | Target | Measurement Method |
| :--- | :--- | :--- |
| Unittest Suite Pass Rate | 100% | python3 -m unittest discover -s tests -v exit 0 |
| External Dependency Count | 0 | Pure Python stdlib + git object inspection only |
| Fail-Closed Exit Behavior | 100% | Returns exit 1 on suspicious payloads or unreadable refs without code execution |
| Hook Coverage Across Host Repos | 100% | Pre-receive / pre-push guard installed via install-worm-guard |

## Governance Cadence
- **Owner:** Portfolio Owner (weekly review during EOS L10 audit).
- **Formula Discipline:** Every metric above maps to deterministic command output, git state, or recorded verification receipts rather than manual estimates.
