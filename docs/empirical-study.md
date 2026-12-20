# Empirical Study 1: Public AI Agent Configuration Corpus Scanner

> **Published baseline (December 2026, n = 176 public repos):** Read the full anonymized multi-surface findings in [docs/empirical-study-2026-12.md](empirical-study-2026-12.md) ([raw anonymized JSON](empirical-study-2026-12.json)).

`scripts/corpus_study.py` is a zero-dependency Python 3.12 harness for measuring the real-world security hygiene of AI agent instruction files and MCP configurations across public repositories.

## What Study 1 Measures

The scanner targets the eight primary agent configuration surfaces recognized by `agentlint`:

| Surface | Description |
|---|---|
| `SKILL.md` | Agent skill definitions with YAML frontmatter |
| `AGENTS.md` | Repository-level agent memory / instructions |
| `.cursor/rules/*.mdc` | Scoped Cursor rule files |
| `.cursorrules` | Legacy Cursor root rule file |
| `.claude/settings.json` | Claude Code permissions and shell hooks |
| `.github/copilot-instructions.md` | GitHub Copilot repository instructions |
| `claude_desktop_config.json` | Claude Desktop MCP server definitions |
| `mcp.json` | Generic MCP server configuration files |

Rather than cloning full repositories, GitHub modes fetch **only the matched agent configuration files** (capped at 1 MiB each) through the GitHub API into an isolated temporary directory, scan them with `agentlint check --format json`, and discard the temporary directory immediately afterward.

## Prerequisites

1. Build or install `agentlint`:
   ```bash
   cargo build --release -p agentlint-cli
   ```
2. For `--github-search` or `--repo-list` mode, ensure the GitHub CLI (`gh`) is authenticated (`gh auth status`).
3. Python 3.12+ (uses the Python standard library only; no `pip install` required).

## Running Study 1

### 1. Live Discovery Across 100–200 Public Repositories

```bash
python3 scripts/corpus_study.py \
  --github-search \
  --limit 200 \
  --delay 2.5 \
  --agentlint-bin ./target/release/agentlint \
  --out-md study1-report.md \
  --out-json study1-metrics.json
```

The script paces GitHub Code Search calls (`--delay`, default `2.5` s) and backs off automatically on HTTP 403/429 secondary rate limits. Expect a 200-repo run to take roughly 3–6 minutes depending on how many target files each repository contains.

### 2. Reproducible Scan Over a Pinned Repository List

To reproduce a study against a fixed snapshot of repositories, create a newline-delimited `owner/repo` file (`#` comments are ignored):

```bash
python3 scripts/corpus_study.py \
  --repo-list repos.txt \
  --limit 200 \
  --agentlint-bin ./target/release/agentlint \
  --out-md study1-report.md \
  --out-json study1-metrics.json
```

### 3. Offline / Local Directory Scan

To evaluate an internal or locally mirrored corpus (one repository per immediate subdirectory):

```bash
python3 scripts/corpus_study.py \
  --local-dir ./corpus-repos \
  --agentlint-bin ./target/release/agentlint \
  --out-md local-report.md \
  --out-json local-metrics.json
```

Pass `--no-ignore` to disable inline `agentlint-ignore` suppressions during audits, or `--severity warn` to exclude `info`-level hygiene checks such as `AGT080`.

## Interpreting the Outputs

- **`--out-md`** generates a publication-ready Markdown report containing:
  1. **Executive Summary** — repository count, file count, overall finding prevalence, Critical/Error prevalence, and autofixable share.
  2. **Dataset Breakdown by File Surface** — file distribution and per-surface finding rate.
  3. **Finding Prevalence & Severity Distribution** — counts and affected-repository percentages across `CRITICAL`, `ERROR`, `WARN`, and `INFO`.
  4. **Top Triggered Rules** — ranked table by finding count and repository prevalence with rule category and autofixability.
  5. **Autofixable Share** — proportion of findings remediable automatically via `agentlint fix`.
  6. **Methodology & Limitations** — explicit caveats for responsible interpretation.
- **`--out-json`** writes the corresponding machine-readable metrics (`schema_version: "1.0"`) suitable for plotting or longitudinal tracking.

## Responsible Research & Anonymization Safeguards

`scripts/corpus_study.py` anonymizes all outputs by default:

- Repositories are mapped deterministically to neutral identifiers (`repo-001`..`repo-N`).
- Raw repository slugs, usernames, nested directory names, matched code snippets, URLs, and potential credential values are **never** written to `--out-md` or `--out-json`.
- **Distinguish pattern incidence from confirmed exploitation:** Static rules intentionally flag patterns like credential path mentions (`AGT042`) or unpinned `npx` packages (`AGT060`). In public repositories, a meaningful share of matches may stem from security test fixtures, red-team demos, or defensive instructions (e.g., instructing an agent *never* to read a private key). Always sample and manually triage findings before claiming confirmed vulnerabilities, and follow coordinated disclosure if you uncover a live malicious skill or supply-chain compromise.
