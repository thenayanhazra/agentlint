# agentlint for VS Code & Cursor

Real-time static security diagnostics and one-click Unicode autofixes for AI agent instruction files (`SKILL.md`, `AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `.cursorrules`, `.clinerules`, `.windsurfrules`, `.cursor/rules/*.mdc`, `.windsurf/rules/*.md`, `.clinerules/*.md`, `.github/copilot-instructions.md`) and MCP configurations (`mcp.json`, `claude_desktop_config.json`, `.claude/settings.json`).

Powered locally by **`agentlint-wasm`** (WebAssembly) — zero external binaries required, zero data leaves your editor.

## Features

- **Inline Diagnostics:** Highlights prompt injection patterns, hidden Unicode (bidi overrides, zero-width characters, tag blocks, homoglyphs), exfiltration sinks, and unsafe MCP tool configurations as you open and save files.
- **Quick Fixes (`CodeActionProvider`):** One-click removal of autofixable hidden/control characters and ANSI escape sequences.
- **Commands:**
  - `agentlint: Scan Current File` (`agentlint.scanFile`)
  - `agentlint: Autofix Safe Findings in Current File` (`agentlint.autofixFile`)

## Settings

| Setting | Type | Default | Description |
|---|---|---|---|
| `agentlint.minSeverity` | `"info" \| "warn" \| "error" \| "critical"` | `"warn"` | Minimum severity reported in the Problems panel. |
| `agentlint.enableOnSave` | `boolean` | `true` | Automatically scan supported agent files on open and save. |

## Building & Testing Locally

Prerequisites: Rust (`wasm32-unknown-unknown` target), `wasm-bindgen-cli` matching `Cargo.lock`, and Node.js 22+.

```bash
cd editors/vscode
npm install
npm run build:wasm
npm run compile
npm test
```

## License

MIT
