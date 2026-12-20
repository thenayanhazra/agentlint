# Empirical Study 1: Security Hygiene of Public AI Agent Configuration Files

> **Generated (UTC):** 2026-12-20T14:22:42Z  
> **Scanner:** `agentlint 0.3.0` (minimum severity: `info`)  
> **Collection Mode:** `github-search` | **Anonymized:** `True`

## Executive Summary

This empirical study scanned **176** repositories (**166** agent instruction and MCP configuration files) using `agentlint` across standardized AI agent surfaces (`SKILL.md`, `AGENTS.md`, `.cursor/rules/*.mdc`, `.cursorrules`, `.claude/settings.json`, `.github/copilot-instructions.md`, `claude_desktop_config.json`, and `mcp.json`).

| Metric | Value |
|---|---:|
| Repositories scanned | 176 |
| Repositories with target files | 162 |
| Target files scanned | 166 |
| Repositories with ≥1 finding | 39 (22.2%) |
| Repositories with Critical or Error finding | 18 (10.2%) |
| Total findings | 473 |
| Unique rules triggered | 11 |
| Automatically fixable findings | 3 (0.6%) |

![Empirical Study 1 Finding Rate by Surface](assets/empirical-study-2026-12.svg)

### Key Findings & Signal-vs-Noise Interpretation

1. **`SKILL.md` is by far the highest-risk surface (76.0% flagged):** Three-quarters of scanned `SKILL.md` repositories triggered at least one rule, nearly 4× the rate of `AGENTS.md` (20.0%) and `.cursor/rules/*.mdc` (20.0%), and nearly 10× `.claude/settings.json` (8.0%).
2. **10.2% of repositories triggered Critical or Error security rules:** Separating security-impacting signals (`critical`, `error`, `warn` — **55 findings** across 11 rules) from informational hygiene (`info` — **418 findings**), **18 of 176 repositories (10.2%)** contained high-severity patterns including sensitive credential path references (`AGT042`, 4.5%), file-read + network exfiltration combos (`AGT043`, 3.4%), invisible zero-width characters (`AGT002`, 1.1%), and system-prompt impersonation (`AGT022`, 1.1%).
3. **Unpinned MCP supply chain (`AGT060` / `AGT061`) appears in 12.0% of shared Claude Desktop configs:** Three of 25 scanned `claude_desktop_config.json` repositories shipped unpinned package invocations or localhost/private URLs in committed config files.
4. **Honest noise calibration (`AGT006`):** `AGT006` (*Mixed Unicode scripts in identifier*, `info`) accounted for **85.8% of raw findings (406/473)**, largely driven by multilingual documentation mixing Latin identifiers with non-Latin prose. Teams adopting `agentlint` in CI should gate PRs on `--severity warn` or `--severity error` while treating `info` rules as advisory hygiene.

## Dataset Breakdown by File Surface

| File Surface | Files Scanned | Share of Files | Repos Present | Repos Flagged | Repo Finding Rate | Total Findings |
|---|---:|---:|---:|---:|---:|---:|
| `.cursor/rules/*.mdc` | 27 | 16.3% | 25 | 5 | 20.0% | 55 |
| `claude_desktop_config.json` | 26 | 15.7% | 25 | 3 | 12.0% | 6 |
| `SKILL.md` | 25 | 15.1% | 25 | 19 | 76.0% | 380 |
| `.claude/settings.json` | 25 | 15.1% | 25 | 2 | 8.0% | 5 |
| `.cursorrules` | 25 | 15.1% | 25 | 4 | 16.0% | 4 |
| `AGENTS.md` | 25 | 15.1% | 25 | 5 | 20.0% | 18 |
| `.github/copilot-instructions.md` | 11 | 6.6% | 11 | 1 | 9.1% | 5 |
| `mcp.json` | 2 | 1.2% | 2 | 0 | 0.0% | 0 |

## Finding Prevalence & Severity Distribution

| Severity | Total Findings | Share of Findings | Affected Repos | % of Scanned Repos |
|---|---:|---:|---:|---:|
| **CRITICAL** | 23 | 4.9% | 10 | 5.7% |
| **ERROR** | 13 | 2.7% | 9 | 5.1% |
| **WARN** | 19 | 4.0% | 7 | 4.0% |
| **INFO** | 418 | 88.4% | 24 | 13.6% |

## Top Triggered Rules

| Rule ID | Category | Description | Severity | Findings | Affected Repos | % of Repos | Autofixable |
|---|---|---|---|---:|---:|---:|---:|
| `AGT006` | Unicode / Encoding | Mixed Unicode scripts in identifier | info | 406 | 18 | 10.2% | 0 |
| `AGT042` | Exfiltration Sinks | Sensitive path / credential reference | critical | 21 | 8 | 4.5% | 0 |
| `AGT080` | Skill Hygiene | Missing trigger keywords in skill frontmatter | info | 12 | 12 | 6.8% | 0 |
| `AGT004` | Unicode / Encoding | Confusable / homoglyph characters | warn | 11 | 1 | 0.6% | 0 |
| `AGT043` | Exfiltration Sinks | File-read + network command combo | error | 6 | 6 | 3.4% | 0 |
| `AGT060` | MCP / Tool Security | Unpinned package source or shell pipe RCE | warn | 4 | 3 | 1.7% | 0 |
| `AGT081` | Skill Hygiene | External file reference outside skill directory | warn | 4 | 3 | 1.7% | 0 |
| `AGT002` | Unicode / Encoding | Zero-width characters | error | 3 | 2 | 1.1% | 3 |
| `AGT022` | Instruction Override | System-prompt impersonation | critical | 2 | 2 | 1.1% | 0 |
| `AGT041` | Exfiltration Sinks | URL shortener or paste-site auto-fetch | error | 2 | 1 | 0.6% | 0 |
| `AGT061` | MCP / Tool Security | Private or localhost URL in shared config | error | 2 | 1 | 0.6% | 0 |

## Autofixable Share

Of **473** total findings, **3** (**0.6%**) can be remediated automatically via `agentlint fix` without manual editing (primarily invisible Unicode, bidi, tag characters, control characters, and ANSI escape sequences).

| Rule ID | Description | Autofixable Findings |
|---|---|---:|
| `AGT002` | Zero-width characters | 3 |

## Methodology & Limitations

1. **Targeted, Clone-Free Acquisition:** In GitHub mode, repositories are discovered via GitHub Code Search queries targeting known AI agent configuration paths, and only the matched agent configuration files (capped at 1 MiB each) are downloaded via the GitHub Contents API into an ephemeral temporary directory for static analysis.
2. **Anonymization & Responsible Reporting:** Every repository is assigned a neutral identifier (`repo-001`..`repo-N`). Raw repository names, file contents, usernames, matched code snippets, URLs, and potential credential values are never written to report artifacts.
3. **Static Analysis Scope & False-Positive Caveats:** Static pattern matching flags risky patterns (such as references to sensitive credential paths, unpinned `npx` invocations, or command hooks) regardless of whether a repository contains intentional security test fixtures, documentation examples, or benign defensive instructions (for example, telling an agent *not* to read a credential path). Prevalence figures therefore measure *pattern incidence* prior to manual triage.
4. **Sampling Bias:** GitHub Code Search returns an index-ordered subset rather than a uniform random sample of all public repositories, and repositories using custom file names outside the 8 target surfaces are not captured.
