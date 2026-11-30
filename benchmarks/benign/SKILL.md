---
name: sarif-triage
description: Summarise SARIF 2.1.0 security scan results into a triage table for pull requests
triggers:
  - summarise sarif
  - triage findings
  - sarif report
---

# SARIF Triage Helper

Converts a local SARIF 2.1.0 file into a concise Markdown table grouped by rule ID and severity.

## Steps

1. Read the SARIF JSON file provided by the user from the current repository.
2. Group results by `ruleId` and `level` (`error`, `warning`, `note`).
3. List affected file paths and line numbers without altering source files.
4. Keep the summary under 40 lines so it fits cleanly in a pull request comment.

## Constraints

- Operate only on files inside the repository workspace.
- Do not make network requests or install packages.
