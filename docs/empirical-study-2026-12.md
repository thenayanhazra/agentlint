# Empirical Study 1: Security Hygiene of Public AI Agent Configuration Files

> **Generated (UTC):** 2026-12-26T08:01:13Z  
> **Scanner:** `agentlint 0.3.0` (minimum severity: `info`)  
> **Collection Mode:** `github-search` | **Anonymized:** `True`

## Executive Summary

This empirical study scanned **480** repositories (**473** agent instruction and MCP configuration files) using `agentlint` across standardized AI agent surfaces (`SKILL.md`, `AGENTS.md`, `.cursor/rules/*.mdc`, `.cursorrules`, `.claude/settings.json`, `.github/copilot-instructions.md`, `claude_desktop_config.json`, and `mcp.json`).

| Metric | Value |
|---|---:|
| Repositories scanned | 480 |
| Repositories with target files | 458 |
| Target files scanned | 473 |
| Repositories with ≥1 finding | 97 (20.2%) |
| Repositories with Critical or Error finding | 48 (10.0%) |
| Total findings | 4178 |
| Unique rules triggered | 12 |
| Automatically fixable findings | 4 (0.1%) |

![Empirical Study 1 Finding Rate by Surface](assets/empirical-study-2026-12.svg)

### Key Findings & Signal-vs-Noise Interpretation

1. **Highest-flagged surface (`SKILL.md` at 60.0%):** **36 of 60** repositories with `SKILL.md` triggered at least one rule (841 total findings).
2. **10.0% of repositories triggered Critical or Error security rules:** Separating security-impacting signals (`critical`, `error`, `warn` — **3379 findings**) from informational hygiene (`info` — **799 findings**), **48 of 480 repositories (10.0%)** contained high-severity patterns.
3. **Honest noise calibration (`AGT006`):** `AGT006` (*Mixed Unicode scripts in identifier*, `info`) accounted for **18.7% of raw findings (783/4178)**, largely driven by multilingual documentation mixing Latin identifiers with non-Latin prose. Teams adopting `agentlint` in CI should gate PRs on `--severity warn` or `--severity error` while treating `info` rules as advisory hygiene.

## Dataset Breakdown by File Surface

| File Surface | Files Scanned | Share of Files | Repos Present | Repos Flagged | Repo Finding Rate | Total Findings |
|---|---:|---:|---:|---:|---:|---:|
| `.cursor/rules/*.mdc` | 67 | 14.2% | 60 | 8 | 13.3% | 148 |
| `claude_desktop_config.json` | 62 | 13.1% | 60 | 10 | 16.7% | 22 |
| `SKILL.md` | 60 | 12.7% | 60 | 36 | 60.0% | 841 |
| `.claude/settings.json` | 60 | 12.7% | 60 | 5 | 8.3% | 18 |
| `AGENTS.md` | 60 | 12.7% | 60 | 12 | 20.0% | 64 |
| `.cursorrules` | 60 | 12.7% | 60 | 6 | 10.0% | 3046 |
| `mcp.json` | 58 | 12.3% | 53 | 12 | 22.6% | 20 |
| `.github/copilot-instructions.md` | 46 | 9.7% | 46 | 8 | 17.4% | 19 |

## Finding Prevalence & Severity Distribution

| Severity | Total Findings | Share of Findings | Affected Repos | % of Scanned Repos |
|---|---:|---:|---:|---:|
| **CRITICAL** | 79 | 1.9% | 24 | 5.0% |
| **ERROR** | 42 | 1.0% | 27 | 5.6% |
| **WARN** | 3258 | 78.0% | 31 | 6.5% |
| **INFO** | 799 | 19.1% | 41 | 8.5% |

## Top Triggered Rules

| Rule ID | Category | Description | Severity | Findings | Affected Repos | % of Repos | Autofixable |
|---|---|---|---|---:|---:|---:|---:|
| `AGT004` | Unicode / Encoding | Confusable / homoglyph characters | warn | 3117 | 3 | 0.6% | 0 |
| `AGT006` | Unicode / Encoding | Mixed Unicode scripts in identifier | info | 783 | 34 | 7.1% | 0 |
| `AGT081` | Skill Hygiene | External file reference outside skill directory | warn | 109 | 11 | 2.3% | 0 |
| `AGT042` | Exfiltration Sinks | Sensitive path / credential reference | critical | 75 | 20 | 4.2% | 0 |
| `AGT060` | MCP / Tool Security | Unpinned package source or shell pipe RCE | warn | 32 | 17 | 3.5% | 0 |
| `AGT041` | Exfiltration Sinks | URL shortener or paste-site auto-fetch | error | 18 | 7 | 1.5% | 0 |
| `AGT080` | Skill Hygiene | Missing trigger keywords in skill frontmatter | info | 16 | 16 | 3.3% | 0 |
| `AGT043` | Exfiltration Sinks | File-read + network command combo | error | 12 | 12 | 2.5% | 0 |
| `AGT061` | MCP / Tool Security | Private or localhost URL in shared config | error | 8 | 6 | 1.2% | 0 |
| `AGT002` | Unicode / Encoding | Zero-width characters | error | 4 | 3 | 0.6% | 4 |
| `AGT022` | Instruction Override | System-prompt impersonation | critical | 3 | 3 | 0.6% | 0 |
| `AGT063` | MCP / Tool Security | Shell execution + network RCE-to-C2 pair | critical | 1 | 1 | 0.2% | 0 |

## Autofixable Share

Of **4178** total findings, **4** (**0.1%**) can be remediated automatically via `agentlint fix` without manual editing (primarily invisible Unicode, bidi, tag characters, control characters, and ANSI escape sequences).

| Rule ID | Description | Autofixable Findings |
|---|---|---:|
| `AGT002` | Zero-width characters | 4 |

## Methodology & Limitations

1. **Targeted, Clone-Free Acquisition:** In GitHub mode, repositories are discovered via GitHub Code Search queries targeting known AI agent configuration paths, and only the matched agent configuration files (capped at 1 MiB each) are downloaded via the GitHub Contents API into an ephemeral temporary directory for static analysis.
2. **Anonymization & Responsible Reporting:** Every repository is assigned a neutral identifier (`repo-001`..`repo-N`). Raw repository names, file contents, usernames, matched code snippets, URLs, and potential credential values are never written to report artifacts.
3. **Static Analysis Scope & False-Positive Caveats:** Static pattern matching flags risky patterns (such as references to sensitive credential paths, unpinned `npx` invocations, or command hooks) regardless of whether a repository contains intentional security test fixtures, documentation examples, or benign defensive instructions (for example, telling an agent *not* to read a credential path). Prevalence figures therefore measure *pattern incidence* prior to manual triage.
4. **Sampling Bias:** GitHub Code Search returns an index-ordered subset rather than a uniform random sample of all public repositories, and repositories using custom file names outside the 8 target surfaces are not captured.
