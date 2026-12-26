/// GitHub Actions wrapper for agentlint.
/// Reads inputs from environment variables set by GitHub Actions and writes
/// outputs to `$GITHUB_OUTPUT`.
use std::env;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::Path;

use agentlint_core::{
    config::Config,
    engine::{scan_file, ScanOptions},
    file_type::FileType,
    finding::Severity,
    rule_registry::RuleRegistry,
    source_file::SourceFile,
};

const ALLOWED_HIDDEN_DIRS: &[&str] = &[".claude", ".clinerules", ".cursor", ".github", ".windsurf"];
const SKIPPED_DIRS: &[&str] = &[".git", "node_modules"];

fn main() {
    let paths_input = env::var("INPUT_PATHS").unwrap_or_else(|_| ".".to_string());
    let severity_input = env::var("INPUT_SEVERITY").unwrap_or_else(|_| "warn".to_string());
    let sarif_output =
        env::var("INPUT_SARIF-OUTPUT").unwrap_or_else(|_| "results.sarif".to_string());

    let min_severity: Severity = severity_input.parse().unwrap_or(Severity::Warn);
    let config = Config::discover(Path::new("."))
        .ok()
        .flatten()
        .map(|(_, c)| c)
        .unwrap_or_default();

    let registry = RuleRegistry::all();
    let opts = ScanOptions {
        min_severity,
        config,
        ..Default::default()
    };
    let mut all_findings = Vec::new();
    let mut files_scanned = 0usize;

    let walker = ignore::WalkBuilder::new(".")
        .hidden(false)
        .git_ignore(true)
        .filter_entry(|entry| {
            if entry.depth() == 0 {
                return true;
            }
            if entry.file_type().is_some_and(|ft| ft.is_dir()) {
                let name = entry.file_name().to_str().unwrap_or("");
                if SKIPPED_DIRS.contains(&name) {
                    return false;
                }
                if name.starts_with('.') && !ALLOWED_HIDDEN_DIRS.contains(&name) {
                    return false;
                }
            }
            true
        })
        .build();

    for entry in walker.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }

        if opts.config.is_path_excluded(path) {
            continue;
        }

        // Check if path matches any of the input patterns
        let path_str = path.to_string_lossy();
        let in_scope = paths_input
            .split_whitespace()
            .any(|p| p == "." || path_str.starts_with(p) || path_str == p);
        if !in_scope {
            continue;
        }

        let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");
        let file_name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        let maybe = matches!(ext, "md" | "mdc" | "json")
            || matches!(file_name, ".cursorrules" | ".clinerules" | ".windsurfrules");
        if !maybe {
            continue;
        }

        match SourceFile::read(path, None) {
            Ok(source) if source.file_type != FileType::Unknown => {
                let findings = scan_file(&source, &registry, &opts);
                for f in &findings {
                    // Emit GitHub Actions annotations
                    let level = match f.severity {
                        Severity::Critical | Severity::Error => "error",
                        Severity::Warn => "warning",
                        Severity::Info => "notice",
                    };
                    println!(
                        "::{level} file={},line={},col={}::[{}] {}",
                        f.source_file.display(),
                        f.span.line.max(1),
                        f.span.col_start.max(1),
                        f.rule_id,
                        f.message
                    );
                }
                all_findings.extend(findings);
                files_scanned += 1;
            }
            _ => {}
        }
    }

    // Write SARIF
    let sarif_result = build_sarif_result(files_scanned, &all_findings, &registry);
    let sarif_json = serde_json::to_string_pretty(&sarif_result).unwrap_or_default();
    if let Err(e) = std::fs::write(&sarif_output, &sarif_json) {
        eprintln!("Warning: could not write SARIF to {sarif_output}: {e}");
    }

    // Write GitHub Actions outputs to $GITHUB_OUTPUT
    if let Ok(output_path) = env::var("GITHUB_OUTPUT") {
        if let Err(e) =
            write_github_outputs(Path::new(&output_path), all_findings.len(), files_scanned)
        {
            eprintln!("Warning: could not write GITHUB_OUTPUT to {output_path}: {e}");
        }
    }

    let exit_code = if all_findings.is_empty() { 0 } else { 1 };
    std::process::exit(exit_code);
}

fn write_github_outputs(
    output_path: &Path,
    findings_count: usize,
    files_scanned: usize,
) -> std::io::Result<()> {
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(output_path)?;
    writeln!(file, "findings-count={findings_count}")?;
    writeln!(file, "files-scanned={files_scanned}")?;
    Ok(())
}

fn severity_to_sarif_level(s: Severity) -> &'static str {
    match s {
        Severity::Critical | Severity::Error => "error",
        Severity::Warn => "warning",
        Severity::Info => "note",
    }
}

fn build_sarif_result(
    files_scanned: usize,
    findings: &[agentlint_core::finding::Finding],
    registry: &RuleRegistry,
) -> serde_json::Value {
    use serde_json::json;

    let rules: Vec<serde_json::Value> = registry
        .rules
        .iter()
        .map(|r| {
            json!({
                "id": r.id(),
                "name": r.id(),
                "shortDescription": { "text": r.description() },
                "fullDescription": { "text": r.help_text() },
                "defaultConfiguration": {
                    "level": severity_to_sarif_level(r.severity())
                }
            })
        })
        .collect();

    let results: Vec<serde_json::Value> = findings
        .iter()
        .map(|f| {
            let uri = f.source_file.to_string_lossy().replace('\\', "/");
            let start_line = f.span.line.max(1);
            let start_col = f.span.col_start.max(1);
            let end_col = f.span.col_end.max(start_col);
            json!({
                "ruleId": f.rule_id,
                "level": severity_to_sarif_level(f.severity),
                "message": { "text": f.message },
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": {
                            "uri": uri,
                            "uriBaseId": "%SRCROOT%"
                        },
                        "region": {
                            "startLine": start_line,
                            "startColumn": start_col,
                            "endColumn": end_col
                        }
                    }
                }]
            })
        })
        .collect();

    json!({
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "agentlint",
                    "version": env!("CARGO_PKG_VERSION"),
                    "informationUri": "https://github.com/thenayanhazra/agentlint",
                    "rules": rules
                }
            },
            "results": results,
            "properties": {
                "filesScanned": files_scanned
            }
        }]
    })
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use agentlint_core::finding::{Finding, Span};

    use super::*;

    #[test]
    fn sarif_populates_driver_rules_and_normalizes_locations() {
        let registry = RuleRegistry::all();
        let finding = Finding::new(
            "AGT020",
            Severity::Critical,
            "test",
            Span {
                byte_start: 0,
                byte_end: 0,
                line: 0,
                col_start: 0,
                col_end: 0,
            },
            PathBuf::from(r"skills\demo\SKILL.md"),
        );

        let sarif = build_sarif_result(1, &[finding], &registry);
        let rules = sarif["runs"][0]["tool"]["driver"]["rules"]
            .as_array()
            .expect("driver.rules must be an array");
        assert!(!rules.is_empty());
        assert_eq!(rules.len(), registry.rules.len());

        let loc = &sarif["runs"][0]["results"][0]["locations"][0]["physicalLocation"];
        assert_eq!(loc["artifactLocation"]["uri"], "skills/demo/SKILL.md");
        assert_eq!(loc["region"]["startLine"], 1);
        assert_eq!(loc["region"]["startColumn"], 1);
    }

    #[test]
    fn write_github_outputs_appends_expected_keys() {
        let tmp = std::env::temp_dir().join(format!(
            "agentlint_action_output_test_{}.txt",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&tmp);

        write_github_outputs(&tmp, 3, 7).expect("write_github_outputs failed");
        let content = std::fs::read_to_string(&tmp).expect("read output file failed");
        let _ = std::fs::remove_file(&tmp);

        assert!(content.contains("findings-count=3\n"));
        assert!(content.contains("files-scanned=7\n"));
    }
}
