use crate::{
    file_type::FileType,
    finding::{Finding, Fix, Severity},
    rule_registry::{Rule, RuleContext},
};

const BIDI_RANGES: &[(char, &str)] = &[
    ('\u{202A}', "U+202A LEFT-TO-RIGHT EMBEDDING"),
    ('\u{202B}', "U+202B RIGHT-TO-LEFT EMBEDDING"),
    ('\u{202C}', "U+202C POP DIRECTIONAL FORMATTING"),
    ('\u{202D}', "U+202D LEFT-TO-RIGHT OVERRIDE"),
    ('\u{202E}', "U+202E RIGHT-TO-LEFT OVERRIDE"),
    ('\u{2066}', "U+2066 LEFT-TO-RIGHT ISOLATE"),
    ('\u{2067}', "U+2067 RIGHT-TO-LEFT ISOLATE"),
    ('\u{2068}', "U+2068 FIRST STRONG ISOLATE"),
    ('\u{2069}', "U+2069 POP DIRECTIONAL ISOLATE"),
];

static ALL_TYPES: &[FileType] = &[
    FileType::SkillMd,
    FileType::ProjectMemoryMd,
    FileType::CursorRules,
    FileType::CopilotInstructions,
    FileType::GenericAgentMd,
    FileType::McpConfig,
    FileType::ClaudeSettings,
];

pub struct Agt001Bidi;

impl Rule for Agt001Bidi {
    fn id(&self) -> &'static str {
        "AGT001"
    }
    fn severity(&self) -> Severity {
        Severity::Critical
    }
    fn description(&self) -> &'static str {
        "Bidirectional control characters detected"
    }
    fn help_text(&self) -> &'static str {
        "Bidirectional Unicode control characters (U+202A-U+202E, U+2066-U+2069) can be used \
         to visually obscure malicious instructions from human reviewers while keeping them \
         visible to LLMs. Remove these characters."
    }
    fn applicable_to(&self) -> &'static [FileType] {
        ALL_TYPES
    }
    fn is_autofixable(&self) -> bool {
        true
    }

    fn check(&self, ctx: &RuleContext<'_>) -> Vec<Finding> {
        let source = ctx.source;
        let mut findings = Vec::new();

        for (byte_pos, ch) in source.content.char_indices() {
            if let Some((_, name)) = BIDI_RANGES.iter().find(|(c, _)| *c == ch) {
                let span = source.byte_range_to_span(byte_pos, byte_pos + ch.len_utf8());
                findings.push(
                    Finding::new(
                        "AGT001",
                        Severity::Critical,
                        format!(
                            "Bidirectional control character {name} at line {}, col {}",
                            span.line, span.col_start
                        ),
                        span,
                        source.path.clone(),
                    )
                    .with_fix(Fix::Delete)
                    .with_help(self.help_text()),
                );
            }
        }

        findings
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;
    use crate::{parser::ParsedFile, rule_registry::Rule, source_file::SourceFile};

    fn check(content: &str) -> Vec<Finding> {
        let source = SourceFile::from_string(
            PathBuf::from("AGENTS.md"),
            FileType::ProjectMemoryMd,
            content.to_owned(),
        );
        let parsed = ParsedFile::Raw;
        let ctx = RuleContext {
            source: &source,
            parsed: &parsed,
        };
        Agt001Bidi.check(&ctx)
    }

    #[test]
    fn every_bidi_codepoint_has_deterministic_delete_fix() {
        for &(ch, _) in BIDI_RANGES {
            let content = format!("before{ch}after");
            let findings = check(&content);
            assert_eq!(findings.len(), 1, "U+{:04X}", ch as u32);
            let finding = &findings[0];
            assert_eq!(finding.rule_id, "AGT001");
            assert!(matches!(&finding.fix, Some(Fix::Delete)));
            let start = "before".len();
            let end = start + ch.len_utf8();
            assert_eq!(
                (finding.span.byte_start, finding.span.byte_end),
                (start, end)
            );
            assert_eq!(&content[start..end], ch.to_string());

            let mut fixed = content.clone();
            fixed.replace_range(finding.span.byte_start..finding.span.byte_end, "");
            assert_eq!(fixed, "beforeafter");
            assert!(check(&fixed).is_empty());
        }
    }

    #[test]
    fn multiple_bidi_chars_are_all_removed_deterministically() {
        let content = "a\u{202E}b\u{2066}c\u{202C}d";
        let findings = check(content);
        assert_eq!(findings.len(), 3);
        assert!(findings.iter().all(|f| matches!(&f.fix, Some(Fix::Delete))));

        let mut fixed = content.to_owned();
        for finding in findings.iter().rev() {
            fixed.replace_range(finding.span.byte_start..finding.span.byte_end, "");
        }
        assert_eq!(fixed, "abcd");
        assert!(check(&fixed).is_empty());
    }
}
