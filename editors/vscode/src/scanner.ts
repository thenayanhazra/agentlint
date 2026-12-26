import * as path from "node:path";

export type Severity = "info" | "warn" | "error" | "critical";
export type DiagnosticSeverityName = "error" | "warning" | "information";

export interface FindingSpan {
  byte_start: number;
  byte_end: number;
  line: number;
  col_start: number;
  col_end: number;
}

export interface FindingFix {
  kind: "delete" | "replace";
  replacement?: string;
}

export interface RawFinding {
  rule_id: string;
  severity: Severity;
  message: string;
  span: FindingSpan;
  source_file: string;
  fix: FindingFix | null;
  help: string | null;
}

export interface SeverityCounts {
  critical: number;
  error: number;
  warn: number;
  info: number;
  total: number;
}

export interface WasmScanResponse {
  version: string;
  filename: string;
  file_type: string;
  findings: RawFinding[];
  counts: SeverityCounts;
  fixable_count: number;
  fixed_content: string;
  fixes_applied: number;
}

export interface RuleInfo {
  id: string;
  name: string;
  category: string;
  severity: Severity;
  description: string;
  help_text: string;
  autofixable: boolean;
  applicable_to: string[];
}

export interface PositionSpec {
  line: number;
  character: number;
}

export interface RangeSpec {
  start: PositionSpec;
  end: PositionSpec;
}

export interface FixEditSpec {
  title: string;
  range: RangeSpec;
  replacement: string;
}

export interface DiagnosticSpec {
  ruleId: string;
  severity: DiagnosticSeverityName;
  rawSeverity: Severity;
  message: string;
  help: string | null;
  range: RangeSpec;
  fix: FixEditSpec | null;
}

export interface ScanDocumentResult {
  version: string;
  filename: string;
  fileType: string;
  counts: SeverityCounts;
  diagnostics: DiagnosticSpec[];
  fixableCount: number;
  fixedContent: string;
  fixesApplied: number;
}

export interface AgentlintWasmModule {
  scan_content(
    filename: string,
    content: string,
    min_severity: string,
    respect_suppressions: boolean
  ): string;
  list_rules(): string;
  version(): string;
}

let cachedWasm: AgentlintWasmModule | null = null;

/**
 * Load the compiled agentlint-wasm Node.js bindings from `editors/vscode/pkg`.
 */
export function loadWasmModule(pkgEntryPath?: string): AgentlintWasmModule {
  if (!pkgEntryPath && cachedWasm) {
    return cachedWasm;
  }
  const resolved =
    pkgEntryPath ?? path.resolve(__dirname, "..", "pkg", "agentlint_wasm.js");
  // eslint-disable-next-line @typescript-eslint/no-require-imports
  const mod = require(resolved) as AgentlintWasmModule;
  if (
    typeof mod.scan_content !== "function" ||
    typeof mod.list_rules !== "function"
  ) {
    throw new Error(
      `Invalid agentlint-wasm module at ${resolved}: missing expected exports`
    );
  }
  if (!pkgEntryPath) {
    cachedWasm = mod;
  }
  return mod;
}

const TARGET_FILE_RE =
  /(^|\/)(skill|agents|claude|gemini)\.md$|(^|\/)\.(cursor|cline|windsurf)rules$|(^|\/)\.cursor\/rules\/.+\.mdc$|(^|\/)\.windsurf\/rules\/.+\.md$|(^|\/)\.clinerules\/.+\.md$|(^|\/)\.github\/copilot-instructions\.md$|(^|\/)\.claude\/settings(\.local)?\.json$|(^|\/).*(claude_desktop_config|desktop_config|mcp).*\.json$/i;

/**
 * Return true if the given file path matches a supported AI agent instruction
 * or MCP configuration surface.
 */
export function isTargetAgentFile(filePath: string): boolean {
  const normalized = filePath.replace(/\\/g, "/");
  return TARGET_FILE_RE.test(normalized);
}

/**
 * Map an agentlint severity string to a VS Code diagnostic severity tier.
 */
export function mapSeverity(severity: Severity): DiagnosticSeverityName {
  switch (severity) {
    case "critical":
    case "error":
      return "error";
    case "warn":
      return "warning";
    case "info":
    default:
      return "information";
  }
}

/**
 * Convert a UTF-8 byte offset (as emitted by Rust agentlint-core) into a
 * 0-based (line, UTF-16 character) position suitable for VS Code Ranges.
 */
export function byteOffsetToPosition(
  content: string,
  byteOffset: number
): PositionSpec {
  const clamped = Math.max(0, byteOffset);
  let bytePos = 0;
  let line = 0;
  let character = 0;

  for (let i = 0; i < content.length; ) {
    if (bytePos >= clamped) {
      break;
    }
    const codePoint = content.codePointAt(i)!;
    const utf16Len = codePoint > 0xffff ? 2 : 1;
    const utf8Len =
      codePoint <= 0x7f
        ? 1
        : codePoint <= 0x7ff
          ? 2
          : codePoint <= 0xffff
            ? 3
            : 4;

    if (bytePos + utf8Len > clamped) {
      break;
    }
    bytePos += utf8Len;

    if (codePoint === 0x0a) {
      line += 1;
      character = 0;
    } else {
      character += utf16Len;
    }
    i += utf16Len;
  }

  return { line, character };
}

/**
 * Convert a RawFinding into a VS Code-independent DiagnosticSpec.
 */
export function findingToDiagnosticSpec(
  content: string,
  finding: RawFinding
): DiagnosticSpec {
  const start = byteOffsetToPosition(content, finding.span.byte_start);
  const rawEnd = byteOffsetToPosition(content, finding.span.byte_end);
  const end =
    rawEnd.line < start.line ||
    (rawEnd.line === start.line && rawEnd.character <= start.character)
      ? { line: start.line, character: start.character + 1 }
      : rawEnd;

  const range: RangeSpec = { start, end };

  let fix: FixEditSpec | null = null;
  if (finding.fix) {
    const replacement =
      finding.fix.kind === "replace" ? (finding.fix.replacement ?? "") : "";
    const actionLabel =
      finding.fix.kind === "delete"
        ? `agentlint: Remove ${finding.rule_id} hidden/unsafe characters`
        : `agentlint: Replace ${finding.rule_id} span`;
    fix = {
      title: actionLabel,
      range: { start, end: rawEnd },
      replacement,
    };
  }

  return {
    ruleId: finding.rule_id,
    severity: mapSeverity(finding.severity),
    rawSeverity: finding.severity,
    message: finding.message,
    help: finding.help,
    range,
    fix,
  };
}

/**
 * Scan document content through agentlint-wasm and return mapped diagnostic specs
 * plus the autofixed document preview.
 */
export function scanDocumentContent(
  filename: string,
  content: string,
  minSeverity: Severity = "warn",
  respectSuppressions = true,
  wasm?: AgentlintWasmModule
): ScanDocumentResult {
  const mod = wasm ?? loadWasmModule();
  const raw = mod.scan_content(
    filename,
    content,
    minSeverity,
    respectSuppressions
  );
  const parsed = JSON.parse(raw) as WasmScanResponse;
  const diagnostics = parsed.findings.map((finding) =>
    findingToDiagnosticSpec(content, finding)
  );

  return {
    version: parsed.version,
    filename: parsed.filename,
    fileType: parsed.file_type,
    counts: parsed.counts,
    diagnostics,
    fixableCount: parsed.fixable_count,
    fixedContent: parsed.fixed_content,
    fixesApplied: parsed.fixes_applied,
  };
}

/**
 * Return metadata for all built-in agentlint rules from agentlint-wasm.
 */
export function listBuiltinRules(wasm?: AgentlintWasmModule): RuleInfo[] {
  const mod = wasm ?? loadWasmModule();
  return JSON.parse(mod.list_rules()) as RuleInfo[];
}
