use serde_json::json;

use agentlint_core::finding::{Finding, Severity};

use super::ScanResult;

pub fn print(result: &ScanResult) {
    let sarif = build(result);
    match serde_json::to_string_pretty(&sarif) {
        Ok(s) => println!("{s}"),
        Err(e) => eprintln!("SARIF serialization error: {e}"),
    }
}

pub fn build(result: &ScanResult) -> serde_json::Value {
    let rules: Vec<serde_json::Value> = all_rule_descriptors();

    let results: Vec<serde_json::Value> = result
        .findings
        .iter()
        .map(finding_to_sarif_result)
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
            "results": results
        }]
    })
}

fn severity_to_sarif_level(s: Severity) -> &'static str {
    match s {
        Severity::Critical | Severity::Error => "error",
        Severity::Warn => "warning",
        Severity::Info => "note",
    }
}

fn finding_to_sarif_result(f: &Finding) -> serde_json::Value {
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
}

fn all_rule_descriptors() -> Vec<serde_json::Value> {
    use agentlint_core::rule_registry::RuleRegistry;
    let registry = RuleRegistry::all();
    registry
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
        .collect()
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use agentlint_core::finding::Span;

    use super::*;

    #[test]
    fn sarif_normalizes_windows_uri_and_clamps_line_and_column() {
        let finding = Finding::new(
            "AGT060",
            Severity::Critical,
            "test finding",
            Span {
                byte_start: 0,
                byte_end: 0,
                line: 0,
                col_start: 0,
                col_end: 0,
            },
            PathBuf::from(r"dir\sub\claude_desktop_config.json"),
        );
        let sarif = build(&ScanResult::new(1, vec![finding]));
        let loc = &sarif["runs"][0]["results"][0]["locations"][0]["physicalLocation"];
        assert_eq!(
            loc["artifactLocation"]["uri"],
            "dir/sub/claude_desktop_config.json"
        );
        assert_eq!(loc["region"]["startLine"], 1);
        assert_eq!(loc["region"]["startColumn"], 1);
        assert_eq!(loc["region"]["endColumn"], 1);
    }
}
