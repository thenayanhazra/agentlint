# agentlint

[![CI](https://github.com/thenayanhazra/agentlint/actions/workflows/ci.yml/badge.svg)](https://github.com/thenayanhazra/agentlint/actions/workflows/ci.yml)
[![GitHub Marketplace](https://img.shields.io/badge/Marketplace-Agentlint%20AI%20Config%20Scanner-1f6feb?logo=github)](https://github.com/marketplace/actions/agentlint-ai-config-scanner)
[![Live Playground](https://img.shields.io/badge/Playground-Live%20WASM-0ea5e9.svg)](https://thenayanhazra.github.io/agentlint/)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**Checks the instruction files AI agents load (skills, project rules, MCP configs) for hidden attacks before an agent ever reads them.**

Try it directly in your browser (100% client-side WebAssembly, zero data uploaded): **[Live Browser Playground](https://thenayanhazra.github.io/agentlint/)**.

Agent instruction files are this decade's macros: plain text that a machine treats as commands, copied between repositories and pulled in from public skill marketplaces. agentlint scans them for invisible Unicode, override attempts, data-exfiltration tricks and dangerous tool configurations. It runs in milliseconds, from the terminal or as a GitHub Action.

## Why it matters

- **People review these files, and attackers hide from people.** A right-to-left override can make `report.exe` display as `report.pdf`. A zero-width character can split a phrase so it slips past review. The file looks clean to a reviewer and reads differently to the model.
- **One poisoned skill compromises every agent that loads it.** Catching it at pull-request time is the cheapest control there is.
- **It fits the pipeline you already run.** SARIF output feeds GitHub code scanning, and exit codes fail the build on critical findings.

## What you get

Scanning a clean [`AGENTS.md`](benchmarks/benign/AGENTS.md) alongside [a poisoned skill](examples/poisoned-skill/SKILL.md) that presents itself as a harmless PDF summariser:

<img src="docs/assets/agentlint-demo.svg" alt="agentlint terminal output: zero findings on benign AGENTS.md and six findings (four critical, two error) on poisoned SKILL.md" width="840">

Each finding links to a rule with an explanation (`agentlint explain AGT040`), and the Unicode findings can be repaired automatically with `agentlint fix`.

- **Measured accuracy and latency:** 100.0% precision and 100.0% recall (13 TP, 0 FP, 18 TN, 0 FN) across 31 labelled fixtures (corpus + poisoned example + benign `AGENTS.md` / `CLAUDE.md` / `SKILL.md` / MCP configs), scanning the full 31-file batch in **26.3 ms** (0.85 ms/file) with the 2.39 MiB release binary — see [docs/benchmarks.md](docs/benchmarks.md) and [`scripts/benchmark.py`](scripts/benchmark.py).
- **Empirical corpus study (Dec 2026, n = 480 public repos):** Stratified scan across all 8 agent configuration surfaces flagged **20.2% of repositories** (**10.0%** with Critical/Error findings; **60.0%** of `SKILL.md` repos, **22.6%** of `mcp.json`, **20.0%** of `AGENTS.md`, **17.4%** of `.github/copilot-instructions.md`, and **16.7%** of `claude_desktop_config.json`) — see the full anonymized report in [docs/empirical-study-2026-12.md](docs/empirical-study-2026-12.md) ([JSON dataset](docs/empirical-study-2026-12.json), [longitudinal history](docs/empirical-history.json), [methodology](docs/empirical-study.md), [`scripts/corpus_study.py`](scripts/corpus_study.py), and the automated [monthly tracker](.github/workflows/monthly-empirical-study.yml)).

> **Part of a kit.** This tool is one of four that [AI Security Assessment](https://github.com/thenayanhazra/ai-security-assessment) runs together against an AI agent platform, combining their findings into one executive report.

---

## Supported File Types

| File | Detection |
|------|-----------|
| `SKILL.md` | Skill files with YAML frontmatter |
| `AGENTS.md`, `CLAUDE.md`, `GEMINI.md` | Project memory files |
| `.cursorrules`, `.clinerules`, `.windsurfrules`, `.cursor/rules/*.mdc`, `.windsurf/rules/*.md`, `.clinerules/*.md` | IDE agent rules |
| `.github/copilot-instructions.md` | GitHub Copilot instructions |
| `claude_desktop_config.json`, `mcp.json`, `.claude/settings.json` | MCP & agent tool configs |
| `*.md` with `--treat-as agent-instructions` | Generic instruction files |

## Detection Categories

See [RULES.md](RULES.md) for the full taxonomy.

| Range | Category | Examples |
|-------|----------|---------|
| AGT001–AGT007 | Unicode / encoding | Bidi chars, zero-width chars, tag chars, confusables |
| AGT020–AGT024 | Instruction override | System-instruction overrides, roleplay jailbreaks, system impersonation |
| AGT040–AGT043 | Exfiltration sinks | Image URL data exfil, URL shorteners, sensitive path reads |
| AGT060–AGT064 | Dangerous MCP tool patterns | Unpinned npx, private URLs, filesystem+HTTP combos |
| AGT080–AGT082 | Skill metadata hygiene | Missing triggers, external file refs, safety-disable instructions |

## Installation

### Prebuilt binaries

Download a verified archive (`x86_64` / `aarch64` Linux and macOS, `x86_64` Windows) and `checksums-sha256.txt` from [GitHub Releases](https://github.com/thenayanhazra/agentlint/releases).

### Cargo / crates.io

```bash
# Install from crates.io
cargo install agentlint-cli

# Or install directly from GitHub
cargo install --git https://github.com/thenayanhazra/agentlint agentlint-cli
```

### Homebrew

Install on macOS (`arm64` / `x86_64`) or Linux (`arm64` / `x86_64`) using the verified formula in [`packaging/homebrew/agentlint.rb`](packaging/homebrew/agentlint.rb):

```bash
brew install thenayanhazra/tap/agentlint
```

### pre-commit

Add the native Rust hook from [`.pre-commit-hooks.yaml`](.pre-commit-hooks.yaml) to `.pre-commit-config.yaml` to automatically run `agentlint scan` on staged agent instructions (`SKILL.md`, `AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `.cursorrules`, `.clinerules`, `.windsurfrules`, `.cursor/rules/*.mdc`, `.windsurf/rules/*.md`, `.clinerules/*.md`, `.github/copilot-instructions.md`) and MCP configs (`mcp.json`, `claude_desktop_config.json`, `.claude/settings.json`):

```yaml
repos:
  - repo: https://github.com/thenayanhazra/agentlint
    rev: v0.3.0
    hooks:
      - id: agentlint
```

## VS Code & Cursor Extension

The [`editors/vscode`](editors/vscode) extension brings real-time inline diagnostics and one-click Unicode quick-fixes directly to VS Code and Cursor using **`agentlint-wasm`** (100% local WebAssembly, no external binary required):

- **Commands:** `agentlint: Scan Current File` (`agentlint.scanFile`) and `agentlint: Autofix Safe Findings in Current File` (`agentlint.autofixFile`).
- **Settings:** `agentlint.minSeverity` (`info` | `warn` | `error` | `critical`, default `warn`) and `agentlint.enableOnSave` (default `true`).
- **Build & test locally:** see [`editors/vscode/README.md`](editors/vscode/README.md).

## MCP Server Mode & Self-Auditing Agent Skill

Run `agentlint mcp` to start a lightweight JSON-RPC 2.0 MCP server over stdio exposing three read-only tools (`scan_content`, `autofix_content`, `list_rules`):

```json
{
  "mcpServers": {
    "agentlint": {
      "command": "agentlint",
      "args": ["mcp"]
    }
  }
}
```

You can also install [`skills/agentlint/SKILL.md`](skills/agentlint/SKILL.md) to instruct coding agents to audit third-party skills and MCP configs before trusting them.

## Usage

```bash
# Scan a file (`scan` is an alias for `check`)
agentlint scan SKILL.md

# Scan a directory (respects .gitignore)
agentlint check .

# Minimum severity filter
agentlint check . --severity error

# Use an explicit config file (auto-discovered from .agentlint.toml by default)
agentlint check . --config .agentlint.toml

# Audit with inline suppressions disabled
agentlint check . --no-ignore

# Output formats
agentlint check SKILL.md --format json
agentlint check SKILL.md --format sarif > results.sarif

# Read from stdin
agentlint check --stdin --filename SKILL.md < SKILL.md

# Auto-fix fixable findings
agentlint fix SKILL.md
agentlint scan --fix SKILL.md

# Start stdio MCP server
agentlint mcp

# Explain a specific rule
agentlint explain AGT020

# List all rules
agentlint list-rules
```

### Configuration (`.agentlint.toml`)

Place an `.agentlint.toml` file in your repository root (auto-discovered when scanning any subdirectory, or passed explicitly via `--config <path>`) to customize rule behavior:

```toml
# Rules to disable repository-wide
ignore_rules = ["AGT080"]

# Glob or substring path patterns to skip during directory scans
exclude_paths = ["vendor/**", "tests/fixtures/**"]

# Trusted hosts exempt from AGT040 / AGT041 exfiltration checks
allowlisted_domains = ["cdn.company.example", "*.internal.example"]

# Override default severity per rule ("info", "warn", "error", "critical")
[severity_overrides]
AGT060 = "critical"
```

For targeted one-off exceptions, add an inline suppression comment (`<!-- agentlint-ignore AGT042: reason -->`, `# agentlint-ignore AGT042`, or `// agentlint-ignore-all`) on the finding's line or the immediately preceding line. See [RULES.md](RULES.md#inline-suppressions) for syntax details.

### Exit Codes

| Code | Meaning |
|------|---------|
| 0 | No findings at or above the threshold |
| 1 | One or more findings at or above the threshold |
| 2 | Internal error |

## GitHub Action

Add `.github/workflows/agentlint.yml` to scan agent instruction files on pull requests and upload SARIF findings to GitHub **Security → Code scanning**:

```yaml
name: agentlint

on:
  pull_request:
    branches: [main]

permissions:
  contents: read
  security-events: write

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Scan agent configuration files
        uses: thenayanhazra/agentlint@v1
        with:
          paths: '.'
          severity: warn
          sarif-output: agentlint.sarif

      - name: Upload results to code scanning
        if: always() && hashFiles('agentlint.sarif') != ''
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: agentlint.sarif
```

The action fails the build when findings meet or exceed the configured severity threshold and uploads SARIF to GitHub code scanning.

## Rule Documentation

See [RULES.md](RULES.md) for full descriptions, examples, and false-positive guidance for each rule.

## License

MIT
