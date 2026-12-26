"""Validation tests for .pre-commit-hooks.yaml."""

from __future__ import annotations

import re
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
HOOKS_PATH = REPO_ROOT / ".pre-commit-hooks.yaml"


def _parse_hook_entries(text: str) -> list[dict[str, str]]:
    """Parse simple pre-commit hook YAML sequence without external dependencies.

    If PyYAML is installed, cross-check with yaml.safe_load as well.
    """
    entries: list[dict[str, str]] = []
    current: dict[str, str] | None = None
    for lineno, raw_line in enumerate(text.splitlines(), start=1):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if raw_line.startswith("- "):
            if current is not None:
                entries.append(current)
            current = {}
            rest = raw_line[2:].strip()
            if ":" not in rest:
                raise ValueError(f"Line {lineno}: expected key: value after '-'")
            key, val = rest.split(":", 1)
            current[key.strip()] = val.strip()
        elif raw_line.startswith("  ") and current is not None:
            if ":" not in stripped:
                raise ValueError(f"Line {lineno}: expected key: value")
            key, val = stripped.split(":", 1)
            current[key.strip()] = val.strip()
        else:
            raise ValueError(f"Line {lineno}: unexpected YAML structure: {raw_line!r}")

    if current is not None:
        entries.append(current)

    try:
        import yaml  # type: ignore[import-not-found]
    except ImportError:
        yaml = None

    if yaml is not None:
        parsed = yaml.safe_load(text)
        if not isinstance(parsed, list) or len(parsed) != len(entries):
            raise ValueError("PyYAML parsed structure does not match expected hook list")

    return entries


class PreCommitHooksTest(unittest.TestCase):
    def test_pre_commit_hooks_yaml_has_required_keys_and_valid_regex(self) -> None:
        self.assertTrue(HOOKS_PATH.is_file(), ".pre-commit-hooks.yaml must exist at repo root")
        text = HOOKS_PATH.read_text(encoding="utf-8")
        entries = _parse_hook_entries(text)
        self.assertGreaterEqual(len(entries), 1, "Expected at least one pre-commit hook")

        hook = next((h for h in entries if h.get("id") == "agentlint"), None)
        self.assertIsNotNone(hook, "Expected a hook with id: agentlint")
        assert hook is not None

        for required_key in ("id", "name", "description", "entry", "language", "files"):
            self.assertIn(required_key, hook, f"Missing required pre-commit key: {required_key}")
            self.assertTrue(hook[required_key], f"Empty value for key: {required_key}")

        self.assertEqual(hook["language"], "rust")
        self.assertEqual(hook["entry"], "agentlint scan")

        pattern = re.compile(hook["files"])

        should_match = [
            "SKILL.md",
            "skills/agentlint/SKILL.md",
            "AGENTS.md",
            "CLAUDE.md",
            "GEMINI.md",
            ".cursorrules",
            ".clinerules",
            ".windsurfrules",
            ".cursor/rules/security.mdc",
            "packages/app/.cursor/rules/nested/rust.mdc",
            ".windsurf/rules/security.md",
            "packages/app/.windsurf/rules/nested/rust.md",
            ".clinerules/security.md",
            "packages/app/.clinerules/nested/rust.md",
            ".github/copilot-instructions.md",
            "mcp.json",
            "config/mcp.json",
            "claude_desktop_config.json",
            ".claude/settings.json",
            ".claude/settings.local.json",
        ]
        for path in should_match:
            with self.subTest(match_path=path):
                self.assertIsNotNone(
                    pattern.search(path),
                    f"files regex did not match expected agent config path: {path}",
                )

        should_not_match = [
            "README.md",
            "src/main.rs",
            "package.json",
            "config/settings.json",
            "docs/notes.mdc",
            ".windsurf/other.md",
            "docs/clinerules.md",
        ]
        for path in should_not_match:
            with self.subTest(skip_path=path):
                self.assertIsNone(
                    pattern.search(path),
                    f"files regex unexpectedly matched non-agent file: {path}",
                )


if __name__ == "__main__":
    unittest.main()
