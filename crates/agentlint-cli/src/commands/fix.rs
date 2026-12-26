use std::path::PathBuf;

use agentlint_core::{
    engine::{scan_file, ScanOptions},
    file_type::{FileType, TreatAs},
    finding::{Fix, Severity},
    rule_registry::RuleRegistry,
    source_file::SourceFile,
};

pub fn run(paths: Vec<PathBuf>, treat_as: Option<TreatAs>) -> anyhow::Result<()> {
    let registry = RuleRegistry::all();
    let opts = ScanOptions {
        min_severity: Severity::Info,
        ..Default::default()
    };

    for path in &paths {
        if !path.is_file() {
            eprintln!("Skipping non-file: {}", path.display());
            continue;
        }
        let source = match SourceFile::read(path, treat_as) {
            Ok(s) if s.file_type != FileType::Unknown => s,
            Ok(_) => {
                eprintln!("Skipping unknown file type: {}", path.display());
                continue;
            }
            Err(e) => {
                eprintln!("Error reading {}: {e}", path.display());
                continue;
            }
        };

        let findings = scan_file(&source, &registry, &opts);
        let (content, applied) = apply_autofixes(&source.content, &findings);
        if applied == 0 {
            println!("{}: no autofixable findings", path.display());
            continue;
        }

        // Atomic write
        write_atomic(path, &content)?;

        println!("{}: fixed {} finding(s)", path.display(), applied);
    }

    Ok(())
}

/// Atomically replace `path` with `content` via a sibling temporary file.
pub(crate) fn write_atomic(path: &std::path::Path, content: &str) -> anyhow::Result<()> {
    let tmp = path.with_extension("agentlint_tmp");
    std::fs::write(&tmp, content)?;
    std::fs::rename(&tmp, path)?;
    Ok(())
}

/// Apply safe non-overlapping autofix patches in reverse byte order and return
/// `(fixed_content, fixes_applied)`.
pub(crate) fn apply_autofixes(
    content: &str,
    findings: &[agentlint_core::finding::Finding],
) -> (String, usize) {
    let patches: Vec<(usize, usize, Option<String>)> = findings
        .iter()
        .filter_map(|f| match &f.fix {
            Some(Fix::Delete) => Some((f.span.byte_start, f.span.byte_end, None)),
            Some(Fix::Replace { replacement }) => Some((
                f.span.byte_start,
                f.span.byte_end,
                Some(replacement.clone()),
            )),
            None => None,
        })
        .collect();

    let valid_patches = select_non_overlapping_patches(patches);
    let mut fixed = content.to_owned();
    let mut applied = 0usize;

    for (start, end, replacement) in &valid_patches {
        if *start <= *end
            && *end <= fixed.len()
            && fixed.is_char_boundary(*start)
            && fixed.is_char_boundary(*end)
        {
            fixed.replace_range(*start..*end, replacement.as_deref().unwrap_or(""));
            applied += 1;
        }
    }

    (fixed, applied)
}

/// Sort patches in reverse byte order (breaking ties on `byte_start` by preferring
/// the larger `byte_end` span so e.g. AGT007 full ANSI escape sequences win over
/// AGT005 single-byte `\x1b` control characters) and filter out overlapping spans.
fn select_non_overlapping_patches(
    mut patches: Vec<(usize, usize, Option<String>)>,
) -> Vec<(usize, usize, Option<String>)> {
    patches.sort_by_key(|b| std::cmp::Reverse((b.0, b.1)));

    let mut last_start = usize::MAX;
    let mut valid_patches = Vec::new();
    for patch in patches {
        if patch.1 <= last_start {
            last_start = patch.0;
            valid_patches.push(patch);
        }
    }
    valid_patches
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ansi_escape_span_wins_over_single_byte_esc_control_char() {
        let input = "hello \x1b[31mworld\x1b[0m!";
        // Simulate AGT005 (1-byte \x1b) and AGT007 (full ANSI sequence) at the same byte_start
        let patches = vec![
            (6, 7, None),   // AGT005 on first \x1b
            (6, 11, None),  // AGT007 on \x1b[31m
            (16, 17, None), // AGT005 on second \x1b
            (16, 20, None), // AGT007 on \x1b[0m
        ];

        let selected = select_non_overlapping_patches(patches);
        assert_eq!(selected.len(), 2);
        assert_eq!((selected[0].0, selected[0].1), (16, 20));
        assert_eq!((selected[1].0, selected[1].1), (6, 11));

        let mut output = input.to_string();
        for (start, end, replacement) in &selected {
            output.replace_range(start..end, replacement.as_deref().unwrap_or(""));
        }
        assert_eq!(output, "hello world!");
    }
}
