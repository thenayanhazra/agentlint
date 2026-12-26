import * as vscode from "vscode";

import {
  DiagnosticSeverityName,
  DiagnosticSpec,
  isTargetAgentFile,
  scanDocumentContent,
  Severity,
} from "./scanner";

const DIAGNOSTIC_SOURCE = "agentlint";

function toVscodeSeverity(
  sev: DiagnosticSeverityName
): vscode.DiagnosticSeverity {
  switch (sev) {
    case "error":
      return vscode.DiagnosticSeverity.Error;
    case "warning":
      return vscode.DiagnosticSeverity.Warning;
    case "information":
    default:
      return vscode.DiagnosticSeverity.Information;
  }
}

function toVscodeRange(spec: DiagnosticSpec["range"]): vscode.Range {
  return new vscode.Range(
    new vscode.Position(spec.start.line, spec.start.character),
    new vscode.Position(spec.end.line, spec.end.character)
  );
}

function getConfig(): { minSeverity: Severity; enableOnSave: boolean } {
  const cfg = vscode.workspace.getConfiguration("agentlint");
  const rawSev = cfg.get<string>("minSeverity", "warn");
  const minSeverity: Severity =
    rawSev === "info" ||
    rawSev === "warn" ||
    rawSev === "error" ||
    rawSev === "critical"
      ? rawSev
      : "warn";
  const enableOnSave = cfg.get<boolean>("enableOnSave", true);
  return { minSeverity, enableOnSave };
}

class AgentlintCodeActionProvider implements vscode.CodeActionProvider {
  public static readonly providedCodeActionKinds = [
    vscode.CodeActionKind.QuickFix,
  ];

  constructor(private readonly specsByUri: Map<string, DiagnosticSpec[]>) {}

  provideCodeActions(
    document: vscode.TextDocument,
    range: vscode.Range
  ): vscode.CodeAction[] {
    const specs = this.specsByUri.get(document.uri.toString()) ?? [];
    const actions: vscode.CodeAction[] = [];

    for (const spec of specs) {
      if (!spec.fix) {
        continue;
      }
      const diagRange = toVscodeRange(spec.range);
      if (!diagRange.intersection(range)) {
        continue;
      }

      const action = new vscode.CodeAction(
        spec.fix.title,
        vscode.CodeActionKind.QuickFix
      );
      const edit = new vscode.WorkspaceEdit();
      edit.replace(
        document.uri,
        toVscodeRange(spec.fix.range),
        spec.fix.replacement
      );
      action.edit = edit;
      action.isPreferred = true;
      actions.push(action);
    }

    if (specs.some((s) => s.fix !== null)) {
      const fixAll = new vscode.CodeAction(
        "agentlint: Autofix all safe findings in file",
        vscode.CodeActionKind.QuickFix
      );
      fixAll.command = {
        command: "agentlint.autofixFile",
        title: "Autofix Safe Findings in Current File",
      };
      actions.push(fixAll);
    }

    return actions;
  }
}

export function activate(context: vscode.ExtensionContext): void {
  const diagnostics =
    vscode.languages.createDiagnosticCollection(DIAGNOSTIC_SOURCE);
  const specsByUri = new Map<string, DiagnosticSpec[]>();

  const scanDocument = (
    document: vscode.TextDocument,
    force = false
  ): number => {
    if (document.uri.scheme !== "file" && document.uri.scheme !== "untitled") {
      return 0;
    }
    const relPath = vscode.workspace.asRelativePath(document.uri, false);
    if (!force && !isTargetAgentFile(relPath)) {
      diagnostics.delete(document.uri);
      specsByUri.delete(document.uri.toString());
      return 0;
    }

    const { minSeverity } = getConfig();
    const result = scanDocumentContent(
      relPath,
      document.getText(),
      minSeverity,
      true
    );

    const vscodeDiags = result.diagnostics.map((spec) => {
      const diag = new vscode.Diagnostic(
        toVscodeRange(spec.range),
        spec.help ? `${spec.message} (${spec.help})` : spec.message,
        toVscodeSeverity(spec.severity)
      );
      diag.source = DIAGNOSTIC_SOURCE;
      diag.code = {
        value: spec.ruleId,
        target: vscode.Uri.parse(
          `https://github.com/thenayanhazra/agentlint/blob/main/RULES.md#${spec.ruleId.toLowerCase()}`
        ),
      };
      return diag;
    });

    diagnostics.set(document.uri, vscodeDiags);
    specsByUri.set(document.uri.toString(), result.diagnostics);
    return vscodeDiags.length;
  };

  const scanCommand = vscode.commands.registerCommand(
    "agentlint.scanFile",
    () => {
      const editor = vscode.window.activeTextEditor;
      if (!editor) {
        vscode.window.showInformationMessage(
          "agentlint: No active file to scan."
        );
        return;
      }
      const count = scanDocument(editor.document, true);
      if (count === 0) {
        vscode.window.showInformationMessage(
          "agentlint: No security findings detected."
        );
      } else {
        vscode.window.showWarningMessage(
          `agentlint: Found ${count} finding(s) in ${vscode.workspace.asRelativePath(editor.document.uri, false)}.`
        );
      }
    }
  );

  const autofixCommand = vscode.commands.registerCommand(
    "agentlint.autofixFile",
    async () => {
      const editor = vscode.window.activeTextEditor;
      if (!editor) {
        vscode.window.showInformationMessage(
          "agentlint: No active file to autofix."
        );
        return;
      }
      const doc = editor.document;
      const relPath = vscode.workspace.asRelativePath(doc.uri, false);
      const original = doc.getText();
      const result = scanDocumentContent(relPath, original, "info", true);

      if (result.fixesApplied === 0 || result.fixedContent === original) {
        vscode.window.showInformationMessage(
          "agentlint: No autofixable findings in this file."
        );
        return;
      }

      const fullRange = new vscode.Range(
        doc.positionAt(0),
        doc.positionAt(original.length)
      );
      const edit = new vscode.WorkspaceEdit();
      edit.replace(doc.uri, fullRange, result.fixedContent);
      await vscode.workspace.applyEdit(edit);
      scanDocument(doc, true);
      vscode.window.showInformationMessage(
        `agentlint: Applied ${result.fixesApplied} autofix(es).`
      );
    }
  );

  const onOpen = vscode.workspace.onDidOpenTextDocument((doc) => {
    if (getConfig().enableOnSave) {
      scanDocument(doc, false);
    }
  });

  const onSave = vscode.workspace.onDidSaveTextDocument((doc) => {
    if (getConfig().enableOnSave) {
      scanDocument(doc, false);
    }
  });

  const onClose = vscode.workspace.onDidCloseTextDocument((doc) => {
    diagnostics.delete(doc.uri);
    specsByUri.delete(doc.uri.toString());
  });

  const onConfigChange = vscode.workspace.onDidChangeConfiguration((event) => {
    if (event.affectsConfiguration("agentlint")) {
      for (const doc of vscode.workspace.textDocuments) {
        if (getConfig().enableOnSave) {
          scanDocument(doc, false);
        }
      }
    }
  });

  const codeActionProvider = vscode.languages.registerCodeActionsProvider(
    [{ scheme: "file" }, { scheme: "untitled" }],
    new AgentlintCodeActionProvider(specsByUri),
    {
      providedCodeActionKinds:
        AgentlintCodeActionProvider.providedCodeActionKinds,
    }
  );

  // Scan already-open target documents on activation.
  if (getConfig().enableOnSave) {
    for (const doc of vscode.workspace.textDocuments) {
      scanDocument(doc, false);
    }
  }

  context.subscriptions.push(
    diagnostics,
    scanCommand,
    autofixCommand,
    onOpen,
    onSave,
    onClose,
    onConfigChange,
    codeActionProvider
  );
}

export function deactivate(): void {
  // DiagnosticCollection and listeners are disposed via context.subscriptions.
}
