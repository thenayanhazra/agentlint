# Changelog

All notable changes to `agentlint` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.4.1] - 2026-12-29

### Added
- Auto-discovery support for Windsurf (`.windsurfrules`, `.windsurf/rules/*.md`), Cline (`.clinerules`, `.clinerules/*.md`), and `GEMINI.md` across core, CLI, GitHub Action, WASM, VS Code extension, and `pre-commit` hook (#23).
- `agentlint scan --fix` / `agentlint check --fix` in-place atomic autofix mode plus exhaustive regression tests for all 9 `AGT001` bidi control codepoints (#24).
- Automated pre-built VS Code / Cursor `.vsix` extension packaging (`agentlint-vscode-<tag>.vsix`) attached to GitHub Releases.
- Live GitHub Actions Marketplace badge in `README.md`.

### Fixed
- Removed unused `saphyr` and `walkdir` dependencies from `agentlint-core/Cargo.toml`, eliminating Cargo manifest warnings.

## [0.4.0] - 2026-12-27

### Added
- **VS Code & Cursor extension** (`editors/vscode/`) powered by `agentlint-wasm` (`wasm-bindgen --target nodejs`) with live `DiagnosticCollection` squiggles and `CodeActionProvider` autofixes.
- **Stdio MCP Server mode (`agentlint mcp`)** exposing read-only `scan_content`, `autofix_content`, and `list_rules` JSON-RPC 2.0 tools, plus a self-auditing agent skill (`skills/agentlint/SKILL.md`).
- **Native `pre-commit` hook** (`.pre-commit-hooks.yaml`) and `agentlint scan` CLI alias.
- **Scaled Empirical Study 1 (`n = 480` public repositories)** with longitudinal history (`docs/empirical-history.json`) and scheduled monthly GitHub Action (`.github/workflows/monthly-empirical-study.yml`).

### Fixed
- Renamed GitHub Action Marketplace `name` in `action.yml` to `Agentlint AI Config Scanner` (eliminating collision with the existing `agentlint` GitHub user/Marketplace listing) and kept `description` within the 125-character Marketplace limit.

## [0.3.0] - 2026-12-18

### Added
- Inline suppressions (`agentlint-ignore <RULE_ID>`, `agentlint-ignore-all`, and `--no-ignore` CLI flag) across HTML, `#`, and `//` comments on the same or preceding line.
- Repository configuration via `.agentlint.toml` (auto-discovered or passed via `--config`) supporting `ignore_rules`, `severity_overrides`, `exclude_paths`, and `allowlisted_domains`.
- Support for emerging AI agent configuration surfaces: `.claude/settings.json` / `.claude/settings.local.json`, `.cursor/rules/*.mdc`, `.windsurfrules`, and `.github/copilot-instructions.md`.
- Pure-Rust Cyrillic, Greek, and fullwidth mixed-script homoglyph/confusable detection in `AGT004`.

### Fixed
- Configured bot git identity in `release.yml` so floating `v1` annotated tag updates succeed automatically on GitHub Actions runners.

## [0.2.0] - 2026-12-17

### Added
- Prebuilt binary download with SHA-256 checksum verification (`checksums-sha256.txt`) and `findings-count` / `files-scanned` outputs in `action.yml`, supporting Linux (`x86_64`, `aarch64`), macOS (`x86_64`, `aarch64`), and Windows (`x86_64`).
- GitHub Actions Marketplace branding (`icon: shield`, `color: blue`) in `action.yml`.
- Native Linux ARM64 (`aarch64-unknown-linux-gnu` on `ubuntu-24.04-arm`) release target in `.github/workflows/release.yml`, included in `checksums-sha256.txt`.
- Opt-in `publish-crates` job in `.github/workflows/release.yml` (`vars.ENABLE_CRATES_PUBLISH == 'true'`) to publish `agentlint-core` and `agentlint-cli` to crates.io.
- `.pre-commit-hooks.yaml` for running `agentlint check` as a pre-commit hook on agent instruction and MCP configuration files.
- Homebrew formula template at `packaging/homebrew/agentlint.rb` and installation documentation for pre-commit, Homebrew, and crates.io in `README.md`.
- Reproducible benchmark suite (`scripts/benchmark.py`), measured accuracy/latency report (`docs/benchmarks.md`), and terminal demo SVG.

### Changed
- Upgraded `tree-sitter` to `0.27`, `tree-sitter-md` to `0.5`, `saphyr` to `0.4.1`, `toml` to `1.2`, and `walkdir` to `3`.
- Hardened CI and release workflows with full SHA-pinned GitHub Actions, explicit `permissions:`, and grouped Dependabot updates.

### Fixed
- UTF-8 char-boundary panic handling when slicing multi-byte content during file type detection and rule evaluation.
- `AGT060` severity filter handling so unpinned MCP package findings honor configured severity thresholds.
- Zero-width Unicode character stripping prior to downstream pattern matching so split injection phrases are reliably detected.
- SARIF output generation and `agentlint fix` autofix behavior.

## [0.1.0] - 2026-11-30

### Added
- Initial public release of `agentlint` (`agentlint-core`, `agentlint-cli`, `agentlint-action`).
- Static analysis rules across Unicode/encoding (`AGT001`–`AGT007`), instruction override (`AGT020`–`AGT024`), exfiltration sinks (`AGT040`–`AGT043`), dangerous MCP tool patterns (`AGT060`–`AGT064`), and skill metadata hygiene (`AGT080`–`AGT082`).
- Support for `SKILL.md`, `AGENTS.md`, `CLAUDE.md`, `.cursorrules`, `.clinerules`, `.windsurfrules`, `.github/copilot-instructions.md`, and MCP JSON configs (`claude_desktop_config.json`).
- Human, JSON, and SARIF 2.1.0 output formats, `agentlint fix` auto-remediation for Unicode findings, `agentlint explain`, `agentlint list-rules`, and composite GitHub Action.
