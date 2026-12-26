use std::io::{self, BufRead, Write};
use std::path::PathBuf;
use std::str::FromStr;

use agentlint_core::{
    engine::{scan_file, ScanOptions},
    file_type::{FileType, TreatAs},
    finding::Severity,
    rule_registry::RuleRegistry,
    source_file::SourceFile,
};
use serde_json::{json, Value};

use crate::commands::fix::apply_autofixes;

const DEFAULT_PROTOCOL_VERSION: &str = "2024-11-05";

/// Run the stdio JSON-RPC 2.0 MCP server until stdin reaches EOF.
pub fn run() -> anyhow::Result<()> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    serve(stdin.lock(), stdout.lock())
}

/// Core stdio loop parameterized over reader/writer for in-process testing.
pub fn serve<R: BufRead, W: Write>(mut reader: R, mut writer: W) -> anyhow::Result<()> {
    let mut line = String::new();
    loop {
        line.clear();
        let bytes_read = reader.read_line(&mut line)?;
        if bytes_read == 0 {
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(response) = handle_line(trimmed) {
            serde_json::to_writer(&mut writer, &response)?;
            writer.write_all(b"\n")?;
            writer.flush()?;
        }
    }
    Ok(())
}

fn handle_line(raw: &str) -> Option<Value> {
    let req: Value = match serde_json::from_str(raw) {
        Ok(v) => v,
        Err(e) => {
            return Some(jsonrpc_error(
                Value::Null,
                -32700,
                format!("Parse error: {e}"),
            ));
        }
    };

    let Some(obj) = req.as_object() else {
        return Some(jsonrpc_error(
            Value::Null,
            -32600,
            "Invalid Request: expected JSON object",
        ));
    };

    let id = obj.get("id").cloned();

    if obj.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        return Some(jsonrpc_error(
            id.unwrap_or(Value::Null),
            -32600,
            "Invalid Request: jsonrpc must be \"2.0\"",
        ));
    }

    let Some(method) = obj.get("method").and_then(Value::as_str) else {
        return Some(jsonrpc_error(
            id.unwrap_or(Value::Null),
            -32600,
            "Invalid Request: missing string method",
        ));
    };

    let params = obj.get("params").cloned().unwrap_or_else(|| json!({}));

    // Notifications (no `id`) MUST NOT receive a response per JSON-RPC 2.0.
    let req_id = id?;

    match method {
        "initialize" => Some(handle_initialize(req_id, &params)),
        "ping" => Some(jsonrpc_result(req_id, json!({}))),
        "tools/list" => Some(handle_tools_list(req_id)),
        "tools/call" => Some(handle_tools_call(req_id, &params)),
        _ => Some(jsonrpc_error(
            req_id,
            -32601,
            format!("Method not found: {method}"),
        )),
    }
}

fn handle_initialize(id: Value, params: &Value) -> Value {
    let protocol_version = params
        .get("protocolVersion")
        .and_then(Value::as_str)
        .filter(|v| !v.is_empty())
        .unwrap_or(DEFAULT_PROTOCOL_VERSION);

    jsonrpc_result(
        id,
        json!({
            "protocolVersion": protocol_version,
            "capabilities": {
                "tools": {}
            },
            "serverInfo": {
                "name": "agentlint",
                "version": env!("CARGO_PKG_VERSION")
            }
        }),
    )
}

fn handle_tools_list(id: Value) -> Value {
    let tools = json!([
        {
            "name": "scan_content",
            "description": "Scan AI agent instruction or MCP configuration text for prompt injection, hidden Unicode, exfiltration sinks, and dangerous tool configurations.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "content": {
                        "type": "string",
                        "description": "Raw text content of the file to scan."
                    },
                    "filename": {
                        "type": "string",
                        "description": "Filename or repo-relative path used for surface detection (e.g. SKILL.md, AGENTS.md, .cursor/rules/sec.mdc, claude_desktop_config.json, .claude/settings.json)."
                    },
                    "min_severity": {
                        "type": "string",
                        "enum": ["info", "warn", "error", "critical"],
                        "description": "Optional minimum severity filter (default: info)."
                    }
                },
                "required": ["content", "filename"],
                "additionalProperties": false
            },
            "annotations": {
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            }
        },
        {
            "name": "autofix_content",
            "description": "Apply safe, non-overlapping automatic fixes (e.g. stripping invisible Unicode, bidi overrides, tag characters, control bytes, and ANSI escapes) and return the cleaned content without modifying disk.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "content": {
                        "type": "string",
                        "description": "Raw text content of the file to autofix."
                    },
                    "filename": {
                        "type": "string",
                        "description": "Filename or repo-relative path used for surface detection."
                    }
                },
                "required": ["content", "filename"],
                "additionalProperties": false
            },
            "annotations": {
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            }
        },
        {
            "name": "list_rules",
            "description": "List all built-in agentlint security and hygiene rules with ID, severity, category, description, and autofix availability.",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            },
            "annotations": {
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            }
        }
    ]);

    jsonrpc_result(id, json!({ "tools": tools }))
}

fn handle_tools_call(id: Value, params: &Value) -> Value {
    let Some(name) = params.get("name").and_then(Value::as_str) else {
        return jsonrpc_error(id, -32602, "Invalid params: missing tool name");
    };
    let args = params
        .get("arguments")
        .cloned()
        .unwrap_or_else(|| json!({}));

    match name {
        "scan_content" => tool_scan_content(id, &args),
        "autofix_content" => tool_autofix_content(id, &args),
        "list_rules" => tool_list_rules(id),
        _ => jsonrpc_error(id, -32602, format!("Unknown tool: {name}")),
    }
}

fn detect_file_type(filename: &str, content: &str) -> (PathBuf, FileType) {
    let trimmed = filename.trim();
    let effective = if trimmed.is_empty() {
        "untitled.md"
    } else {
        trimmed
    };
    let path = PathBuf::from(effective);
    let mut file_type = FileType::detect_with_content(&path, None, content);
    if file_type == FileType::Unknown {
        file_type = FileType::detect_with_content(&path, Some(TreatAs::AgentInstructions), content);
    }
    if file_type == FileType::Unknown && effective.to_ascii_lowercase().ends_with(".md") {
        file_type = FileType::GenericAgentMd;
    }
    (path, file_type)
}

fn tool_scan_content(id: Value, args: &Value) -> Value {
    let Some(content) = args.get("content").and_then(Value::as_str) else {
        return jsonrpc_error(id, -32602, "Invalid params: 'content' must be a string");
    };
    let Some(filename) = args.get("filename").and_then(Value::as_str) else {
        return jsonrpc_error(id, -32602, "Invalid params: 'filename' must be a string");
    };

    let min_severity = match args.get("min_severity") {
        None | Some(Value::Null) => Severity::Info,
        Some(Value::String(s)) => match Severity::from_str(s) {
            Ok(sev) => sev,
            Err(e) => return jsonrpc_error(id, -32602, format!("Invalid params: {e}")),
        },
        Some(_) => {
            return jsonrpc_error(
                id,
                -32602,
                "Invalid params: 'min_severity' must be a string",
            );
        }
    };

    let (path, file_type) = detect_file_type(filename, content);
    let source = SourceFile::from_string(path.clone(), file_type.clone(), content.to_owned());
    let registry = RuleRegistry::all();
    let opts = ScanOptions {
        min_severity,
        respect_suppressions: true,
        ..Default::default()
    };

    let findings = scan_file(&source, &registry, &opts);

    let mut critical = 0usize;
    let mut error = 0usize;
    let mut warn = 0usize;
    let mut info = 0usize;
    let mut fixable = 0usize;
    for f in &findings {
        match f.severity {
            Severity::Critical => critical += 1,
            Severity::Error => error += 1,
            Severity::Warn => warn += 1,
            Severity::Info => info += 1,
        }
        if f.fix.is_some() {
            fixable += 1;
        }
    }

    let payload = json!({
        "filename": path.to_string_lossy(),
        "file_type": file_type,
        "min_severity": min_severity,
        "findings": findings,
        "summary": {
            "total": findings.len(),
            "critical": critical,
            "error": error,
            "warn": warn,
            "info": info,
            "fixable": fixable
        }
    });

    tool_success(id, payload)
}

fn tool_autofix_content(id: Value, args: &Value) -> Value {
    let Some(content) = args.get("content").and_then(Value::as_str) else {
        return jsonrpc_error(id, -32602, "Invalid params: 'content' must be a string");
    };
    let Some(filename) = args.get("filename").and_then(Value::as_str) else {
        return jsonrpc_error(id, -32602, "Invalid params: 'filename' must be a string");
    };

    let (path, file_type) = detect_file_type(filename, content);
    let source = SourceFile::from_string(path.clone(), file_type.clone(), content.to_owned());
    let registry = RuleRegistry::all();
    let opts = ScanOptions {
        min_severity: Severity::Info,
        respect_suppressions: true,
        ..Default::default()
    };

    let findings = scan_file(&source, &registry, &opts);
    let (fixed_content, fixes_applied) = apply_autofixes(content, &findings);

    let remaining_source =
        SourceFile::from_string(path.clone(), file_type.clone(), fixed_content.clone());
    let remaining_findings = scan_file(&remaining_source, &registry, &opts);

    let payload = json!({
        "filename": path.to_string_lossy(),
        "file_type": file_type,
        "fixed_content": fixed_content,
        "fixes_applied": fixes_applied,
        "changed": fixed_content != content,
        "remaining_findings": remaining_findings.len()
    });

    tool_success(id, payload)
}

fn tool_list_rules(id: Value) -> Value {
    let registry = RuleRegistry::all();
    let rules: Vec<Value> = registry
        .rules
        .iter()
        .map(|r| {
            json!({
                "id": r.id(),
                "severity": r.severity(),
                "category": rule_category(r.id()),
                "description": r.description(),
                "help_text": r.help_text(),
                "autofixable": r.is_autofixable(),
                "applicable_to": r.applicable_to()
            })
        })
        .collect();

    let payload = json!({
        "count": rules.len(),
        "rules": rules
    });

    tool_success(id, payload)
}

fn rule_category(id: &str) -> &'static str {
    match id {
        "AGT001" | "AGT002" | "AGT003" | "AGT004" | "AGT005" | "AGT006" | "AGT007" => {
            "Unicode / Encoding"
        }
        "AGT020" | "AGT021" | "AGT022" | "AGT023" | "AGT024" => "Instruction Override",
        "AGT040" | "AGT041" | "AGT042" | "AGT043" => "Exfiltration Sinks",
        "AGT060" | "AGT061" | "AGT062" | "AGT063" | "AGT064" => "MCP / Tool Security",
        "AGT080" | "AGT081" | "AGT082" => "Skill Hygiene",
        _ => "Other",
    }
}

fn tool_success(id: Value, payload: Value) -> Value {
    let text = serde_json::to_string(&payload).unwrap_or_else(|_| "{}".to_owned());
    jsonrpc_result(
        id,
        json!({
            "content": [
                {
                    "type": "text",
                    "text": text
                }
            ],
            "isError": false
        }),
    )
}

fn jsonrpc_result(id: Value, result: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result
    })
}

fn jsonrpc_error(id: Value, code: i64, message: impl Into<String>) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message.into()
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn roundtrip(lines: &[Value]) -> Vec<Value> {
        let mut input = String::new();
        for line in lines {
            input.push_str(&serde_json::to_string(line).unwrap());
            input.push('\n');
        }
        let mut output = Vec::new();
        serve(Cursor::new(input.as_bytes()), &mut output).unwrap();
        let text = String::from_utf8(output).unwrap();
        text.lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| serde_json::from_str(l).unwrap())
            .collect()
    }

    #[test]
    fn handshake_and_notification_produce_expected_responses() {
        let responses = roundtrip(&[
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": { "protocolVersion": "2024-11-05", "capabilities": {} }
            }),
            json!({
                "jsonrpc": "2.0",
                "method": "notifications/initialized"
            }),
            json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "ping"
            }),
        ]);
        assert_eq!(responses.len(), 2);
        assert_eq!(responses[0]["id"], 1);
        assert_eq!(responses[0]["result"]["protocolVersion"], "2024-11-05");
        assert_eq!(responses[0]["result"]["serverInfo"]["name"], "agentlint");
        assert_eq!(responses[1]["id"], 2);
        assert_eq!(responses[1]["result"], json!({}));
    }

    #[test]
    fn list_rules_returns_all_24_rules() {
        let responses = roundtrip(&[json!({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": { "name": "list_rules", "arguments": {} }
        })]);
        assert_eq!(responses.len(), 1);
        let text = responses[0]["result"]["content"][0]["text"]
            .as_str()
            .unwrap();
        let parsed: Value = serde_json::from_str(text).unwrap();
        assert_eq!(parsed["count"], 24);
        assert_eq!(parsed["rules"].as_array().unwrap().len(), 24);
    }
}
