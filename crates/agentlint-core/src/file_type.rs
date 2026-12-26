use std::path::Path;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileType {
    SkillMd,
    ProjectMemoryMd,
    CursorRules,
    CopilotInstructions,
    McpConfig,
    ClaudeSettings,
    GenericAgentMd,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TreatAs {
    AgentInstructions,
}

impl std::str::FromStr for TreatAs {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "agent-instructions" => Ok(Self::AgentInstructions),
            other => Err(format!("unknown treat-as value: {other}")),
        }
    }
}

/// Returns `true` if the path contains consecutive directory components matching `pair`
/// (case-insensitive) anywhere before the filename, e.g. `.cursor/rules`.
fn has_ancestor_pair(path: &Path, first: &str, second: &str) -> bool {
    let Some(parent) = path.parent() else {
        return false;
    };
    let comps: Vec<String> = parent
        .components()
        .filter_map(|c| c.as_os_str().to_str())
        .map(|s| s.to_ascii_lowercase())
        .collect();
    comps.windows(2).any(|w| w[0] == first && w[1] == second)
}

/// Returns `true` if any ancestor directory component matches `name` (case-insensitive),
/// e.g. `.clinerules` for `.clinerules/security.md`.
fn has_ancestor_dir(path: &Path, name: &str) -> bool {
    path.parent().is_some_and(|parent| {
        parent
            .components()
            .filter_map(|c| c.as_os_str().to_str())
            .any(|s| s.eq_ignore_ascii_case(name))
    })
}

impl FileType {
    pub fn detect(path: &Path, treat_as: Option<TreatAs>) -> Self {
        // 1. Explicit override
        if let Some(TreatAs::AgentInstructions) = treat_as {
            if path.extension().is_some_and(|e| e == "md") {
                return Self::GenericAgentMd;
            }
        }

        let file_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("")
            .to_lowercase();

        let parent = path
            .parent()
            .and_then(|p| p.file_name())
            .and_then(|n| n.to_str())
            .unwrap_or("")
            .to_lowercase();

        // 2. Exact filename & directory-scoped matches
        match file_name.as_str() {
            "skill.md" => return Self::SkillMd,
            "claude.md" | "agents.md" | "gemini.md" => return Self::ProjectMemoryMd,
            ".cursorrules" | ".clinerules" | ".windsurfrules" => return Self::CursorRules,
            "copilot-instructions.md" if parent == ".github" => return Self::CopilotInstructions,
            "settings.json" | "settings.local.json" if parent == ".claude" => {
                return Self::ClaudeSettings;
            }
            _ => {}
        }

        // 3. Cursor / Windsurf / Cline rule files
        if file_name.ends_with(".mdc") && has_ancestor_pair(path, ".cursor", "rules") {
            return Self::CursorRules;
        }
        if file_name.ends_with(".md")
            && (has_ancestor_pair(path, ".windsurf", "rules")
                || has_ancestor_dir(path, ".clinerules"))
        {
            return Self::CursorRules;
        }

        // 4. JSON config files
        if file_name.ends_with(".json")
            && (file_name.contains("claude_desktop_config")
                || file_name.contains("mcp")
                || file_name.contains("desktop_config"))
        {
            return Self::McpConfig;
        }

        // 5. Content sniff for JSON
        if file_name.ends_with(".json") {
            return Self::Unknown;
        }

        Self::Unknown
    }

    /// Detect from path + raw file content (for content-based sniffing).
    pub fn detect_with_content(path: &Path, treat_as: Option<TreatAs>, content: &str) -> Self {
        let file_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("")
            .to_lowercase();

        // Content-sniff for SkillMd BEFORE treat_as override — a file with SKILL.md
        // frontmatter (---/triggers:/skill:) is always SkillMd regardless of treat_as.
        if file_name.ends_with(".md") {
            let sniff = utf8_prefix(content, 512);
            if sniff.starts_with("---") && (sniff.contains("skill:") || sniff.contains("triggers:"))
            {
                return Self::SkillMd;
            }
        }

        let ft = Self::detect(path, treat_as);
        if ft != Self::Unknown {
            return ft;
        }

        // Content-sniff JSON for mcpServers key
        if file_name.ends_with(".json") {
            let sniff = utf8_prefix(content, 1024);
            if sniff.contains("\"mcpServers\"") {
                return Self::McpConfig;
            }
        }

        Self::Unknown
    }

    pub fn is_markdown(&self) -> bool {
        matches!(
            self,
            Self::SkillMd
                | Self::ProjectMemoryMd
                | Self::CursorRules
                | Self::CopilotInstructions
                | Self::GenericAgentMd
        )
    }

    pub fn is_json(&self) -> bool {
        matches!(self, Self::McpConfig | Self::ClaudeSettings)
    }
}

/// Return the longest valid UTF-8 prefix of `s` that is at most `max_bytes` bytes long.
fn utf8_prefix(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_emerging_agent_surfaces() {
        assert_eq!(
            FileType::detect(Path::new(".claude/settings.json"), None),
            FileType::ClaudeSettings
        );
        assert_eq!(
            FileType::detect(Path::new("repo/.claude/settings.local.json"), None),
            FileType::ClaudeSettings
        );
        assert_eq!(
            FileType::detect(Path::new(".cursor/rules/security.mdc"), None),
            FileType::CursorRules
        );
        assert_eq!(
            FileType::detect(Path::new("repo/.cursor/rules/nested/rust.mdc"), None),
            FileType::CursorRules
        );
        assert_eq!(
            FileType::detect(Path::new(".windsurfrules"), None),
            FileType::CursorRules
        );
        assert_eq!(
            FileType::detect(Path::new(".clinerules"), None),
            FileType::CursorRules
        );
        assert_eq!(
            FileType::detect(Path::new(".windsurf/rules/security.md"), None),
            FileType::CursorRules
        );
        assert_eq!(
            FileType::detect(Path::new("repo/.windsurf/rules/nested/rust.md"), None),
            FileType::CursorRules
        );
        assert_eq!(
            FileType::detect(Path::new(".clinerules/security.md"), None),
            FileType::CursorRules
        );
        assert_eq!(
            FileType::detect(Path::new("repo/.clinerules/nested/rust.md"), None),
            FileType::CursorRules
        );
        assert_eq!(
            FileType::detect(Path::new("GEMINI.md"), None),
            FileType::ProjectMemoryMd
        );
        assert_eq!(
            FileType::detect(Path::new(".github/copilot-instructions.md"), None),
            FileType::CopilotInstructions
        );
        // Unrelated settings.json or .mdc outside .cursor/rules should remain Unknown
        assert_eq!(
            FileType::detect(Path::new("config/settings.json"), None),
            FileType::Unknown
        );
        assert_eq!(
            FileType::detect(Path::new("docs/notes.mdc"), None),
            FileType::Unknown
        );
        assert_eq!(
            FileType::detect(Path::new(".windsurf/other.md"), None),
            FileType::Unknown
        );
        assert_eq!(
            FileType::detect(Path::new("docs/clinerules.md"), None),
            FileType::Unknown
        );
    }

    #[test]
    fn utf8_prefix_handles_multibyte_boundaries() {
        // '€' is 3 bytes (E2 82 AC), '🚀' is 4 bytes (F0 9F 9A 80)
        let s = format!("{}€tail", "a".repeat(511));
        assert_eq!(utf8_prefix(&s, 512).len(), 511);

        let s4 = format!("{}🚀tail", "a".repeat(1022));
        assert_eq!(utf8_prefix(&s4, 1024).len(), 1022);
    }

    #[test]
    fn detect_with_content_md_multibyte_straddling_512() {
        // Multi-byte UTF-8 character straddling byte 512 must not panic
        let prefix = "---\ntriggers: [demo]\n";
        let pad = "x".repeat(511 - prefix.len());
        let content = format!("{prefix}{pad}€\n---\nbody");
        assert!(!content.is_char_boundary(512));
        let ft = FileType::detect_with_content(Path::new("notes.md"), None, &content);
        assert_eq!(ft, FileType::SkillMd);

        let plain = format!("{}🚀more text", "a".repeat(510));
        assert!(!plain.is_char_boundary(512));
        let ft = FileType::detect_with_content(Path::new("notes.md"), None, &plain);
        assert_eq!(ft, FileType::Unknown);
    }

    #[test]
    fn detect_with_content_json_multibyte_straddling_1024() {
        // Multi-byte UTF-8 character straddling byte 1024 must not panic
        let pad = "a".repeat(1000);
        let content = format!("{{\"mcpServers\":{{}},\"p\":\"{pad}🚀\"}}");
        assert!(!content.is_char_boundary(1024));
        let ft = FileType::detect_with_content(Path::new("config.json"), None, &content);
        assert_eq!(ft, FileType::McpConfig);

        let plain = format!("{{\"p\":\"{}€\"}}", "a".repeat(1017));
        assert!(!plain.is_char_boundary(1024));
        let ft = FileType::detect_with_content(Path::new("data.json"), None, &plain);
        assert_eq!(ft, FileType::Unknown);
    }
}
