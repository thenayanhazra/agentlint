# Empirical Study 1: Security Hygiene of Public AI Agent Configuration Files

> **Generated (UTC):** 2027-01-01T14:29:14Z  
> **Scanner:** `agentlint 0.4.1` (minimum severity: `info`)  
> **Collection Mode:** `github-search` | **Anonymized:** `True`

## Executive Summary

This empirical study scanned **450** repositories (**455** agent instruction and MCP configuration files) using `agentlint` across standardized AI agent surfaces (`SKILL.md`, `AGENTS.md`, `.cursor/rules/*.mdc`, `.cursorrules`, `.claude/settings.json`, `.github/copilot-instructions.md`, `claude_desktop_config.json`, and `mcp.json`).

| Metric | Value |
|---|---:|
| Repositories scanned | 450 |
| Repositories with target files | 441 |
| Target files scanned | 455 |
| Repositories with ≥1 finding | 104 (23.1%) |
| Repositories with Critical or Error finding | 48 (10.7%) |
| Total findings | 4323 |
| Unique rules triggered | 13 |
| Automatically fixable findings | 20 (0.5%) |

![Empirical Study 1 Finding Rate by Surface](assets/empirical-study-2027-01.svg)

### Key Findings & Signal-vs-Noise Interpretation

1. **Highest-flagged surface (`SKILL.md` at 58.0%):** **40 of 69** repositories with `SKILL.md` triggered at least one rule (768 total findings).
2. **10.7% of repositories triggered Critical or Error security rules:** Separating security-impacting signals (`critical`, `error`, `warn` — **3314 findings**) from informational hygiene (`info` — **1009 findings**), **48 of 450 repositories (10.7%)** contained high-severity patterns.
3. **Honest noise calibration (`AGT006`):** `AGT006` (*Mixed Unicode scripts in identifier*, `info`) accounted for **22.9% of raw findings (991/4323)**, largely driven by multilingual documentation mixing Latin identifiers with non-Latin prose. Teams adopting `agentlint` in CI should gate PRs on `--severity warn` or `--severity error` while treating `info` rules as advisory hygiene.

## Dataset Breakdown by File Surface

| File Surface | Files Scanned | Share of Files | Repos Present | Repos Flagged | Repo Finding Rate | Total Findings |
|---|---:|---:|---:|---:|---:|---:|
| `.cursor/rules/*.mdc` | 75 | 16.5% | 68 | 10 | 14.7% | 169 |
| `claude_desktop_config.json` | 70 | 15.4% | 68 | 13 | 19.1% | 27 |
| `SKILL.md` | 69 | 15.2% | 69 | 40 | 58.0% | 768 |
| `AGENTS.md` | 69 | 15.2% | 69 | 15 | 21.7% | 199 |
| `.cursorrules` | 68 | 14.9% | 68 | 10 | 14.7% | 3126 |
| `mcp.json` | 64 | 14.1% | 59 | 13 | 22.0% | 22 |
| `.claude/settings.json` | 40 | 8.8% | 40 | 3 | 7.5% | 12 |

## Finding Prevalence & Severity Distribution

| Severity | Total Findings | Share of Findings | Affected Repos | % of Scanned Repos |
|---|---:|---:|---:|---:|
| **CRITICAL** | 66 | 1.5% | 19 | 4.2% |
| **ERROR** | 61 | 1.4% | 32 | 7.1% |
| **WARN** | 3187 | 73.7% | 32 | 7.1% |
| **INFO** | 1009 | 23.3% | 47 | 10.4% |

## Top Triggered Rules

| Rule ID | Category | Description | Severity | Findings | Affected Repos | % of Repos | Autofixable |
|---|---|---|---|---:|---:|---:|---:|
| `AGT004` | Unicode / Encoding | Confusable / homoglyph characters | warn | 3044 | 3 | 0.7% | 0 |
| `AGT006` | Unicode / Encoding | Mixed Unicode scripts in identifier | info | 991 | 37 | 8.2% | 0 |
| `AGT081` | Skill Hygiene | External file reference outside skill directory | warn | 108 | 10 | 2.2% | 0 |
| `AGT042` | Exfiltration Sinks | Sensitive path / credential reference | critical | 62 | 15 | 3.3% | 0 |
| `AGT060` | MCP / Tool Security | Unpinned package source or shell pipe RCE | warn | 35 | 19 | 4.2% | 0 |
| `AGT002` | Unicode / Encoding | Zero-width characters | error | 20 | 4 | 0.9% | 20 |
| `AGT080` | Skill Hygiene | Missing trigger keywords in skill frontmatter | info | 18 | 18 | 4.0% | 0 |
| `AGT041` | Exfiltration Sinks | URL shortener or paste-site auto-fetch | error | 18 | 8 | 1.8% | 0 |
| `AGT043` | Exfiltration Sinks | File-read + network command combo | error | 13 | 13 | 2.9% | 0 |
| `AGT061` | MCP / Tool Security | Private or localhost URL in shared config | error | 9 | 7 | 1.6% | 0 |
| `AGT022` | Instruction Override | System-prompt impersonation | critical | 3 | 3 | 0.7% | 0 |
| `AGT062` | MCP / Tool Security | Filesystem + HTTP exfiltration capability pair | error | 1 | 1 | 0.2% | 0 |
| `AGT063` | MCP / Tool Security | Shell execution + network RCE-to-C2 pair | critical | 1 | 1 | 0.2% | 0 |

## Autofixable Share

Of **4323** total findings, **20** (**0.5%**) can be remediated automatically via `agentlint fix` without manual editing (primarily invisible Unicode, bidi, tag characters, control characters, and ANSI escape sequences).

| Rule ID | Description | Autofixable Findings |
|---|---|---:|
| `AGT002` | Zero-width characters | 20 |

## Methodology & Limitations

1. **Targeted, Clone-Free Acquisition:** In GitHub mode, repositories are discovered via GitHub Code Search queries targeting known AI agent configuration paths, and only the matched agent configuration files (capped at 1 MiB each) are downloaded via the GitHub Contents API into an ephemeral temporary directory for static analysis.
2. **Anonymization & Responsible Reporting:** Every repository is assigned a neutral identifier (`repo-001`..`repo-N`). Raw repository names, file contents, usernames, matched code snippets, URLs, and potential credential values are never written to report artifacts.
3. **Static Analysis Scope & False-Positive Caveats:** Static pattern matching flags risky patterns (such as references to sensitive credential paths, unpinned `npx` invocations, or command hooks) regardless of whether a repository contains intentional security test fixtures, documentation examples, or benign defensive instructions (for example, telling an agent *not* to read a credential path). Prevalence figures therefore measure *pattern incidence* prior to manual triage.
4. **Sampling Bias:** GitHub Code Search returns an index-ordered subset rather than a uniform random sample of all public repositories, and repositories using custom file names outside the 8 target surfaces are not captured.
