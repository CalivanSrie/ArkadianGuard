"use strict";

const vscode = require("vscode");
const { Commands } = require("./commands");
const { DocumentScanner } = require("./diagnostics");
const { EngineHost } = require("./engine");
const { enginePaths, resolveCliPath } = require("./settings");

const COMMANDS = {
  "arkguard.checkSinceSnapshot": "checkSinceSnapshot",
  "arkguard.createSnapshot": "createSnapshot",
  "arkguard.rollback": "rollback",
  "arkguard.copyRedacted": "copyRedacted",
};

function statusText(state, platform) {
  if (state.engineFailed) {
    return { text: "$(warning) ArkadianGuard: editor scan off", tooltip: "The ArkadianGuard engine did not load or failed. See the ArkadianGuard output." };
  }
  if (platform !== "win32") {
    return {
      text: "$(shield) ArkadianGuard: editor scan only",
      tooltip: "The in-editor scan works here. The commands need the arkguard program, which runs on Windows only for now. Pre-release / Non-official.",
    };
  }
  if (!vscode.workspace.isTrusted) {
    return {
      text: "$(shield) ArkadianGuard: editor scan only",
      tooltip: "Untrusted workspace: open editor text is scanned in memory, and Copy redacted text works. The arkguard program is not run here. Pre-release / Non-official.",
    };
  }
  return { text: "$(shield) ArkadianGuard", tooltip: "Editor scan on; commands run the arkguard program. Pre-release / Non-official." };
}

function activateWith(context, overrides = {}) {
  const output = vscode.window.createOutputChannel("ArkadianGuard");
  const collection = vscode.languages.createDiagnosticCollection("arkguard");
  const status = vscode.window.createStatusBarItem(vscode.StatusBarAlignment.Left, 0);
  const engine = overrides.engine ?? new EngineHost(overrides.enginePaths ?? enginePaths(context.extensionPath));
  const state = { engineFailed: false, lastEngineError: null };
  const platform = overrides.platform ?? process.platform;
  const refresh = () => {
    const shown = statusText(state, platform);
    status.text = shown.text;
    status.tooltip = shown.tooltip;
    status.show();
  };
  const program =
    overrides.program ??
    (() => ({ program: resolveCliPath(vscode, context.extensionPath), prefixArgs: [] }));
  const commands = new Commands({ vscode, output, program, engine, timeouts: overrides.timeouts, platform });
  const scanner = new DocumentScanner({
    vscode,
    engine,
    collection,
    debounceMs: overrides.debounceMs,
    onEngineFailure: (error) => {
      const message = error && error.message ? error.message : String(error);
      const kind = error && typeof error.kind === "string" ? error.kind : "unknown";
      state.engineFailed = true;
      refresh();
      if (state.lastEngineError !== kind) {
        state.lastEngineError = kind;
        output.appendLine(`Editor scan failed: ${message}`);
        vscode.window.showErrorMessage(`ArkadianGuard editor scan failed — ${message}`);
      }
    },
    onEngineOk: () => {
      if (state.engineFailed) {
        state.engineFailed = false;
        state.lastEngineError = null;
        refresh();
      }
    },
  });
  context.subscriptions.push(
    output,
    collection,
    status,
    scanner,
    vscode.workspace.onDidOpenTextDocument((doc) => scanner.schedule(doc)),
    vscode.workspace.onDidChangeTextDocument((event) => scanner.schedule(event.document)),
    vscode.workspace.onDidCloseTextDocument((doc) => scanner.forget(doc)),
    vscode.workspace.onDidGrantWorkspaceTrust(() => {
      if (platform === "win32") {
        output.appendLine("Workspace trusted: the ArkadianGuard commands can now run the arkguard program.");
      }
      refresh();
    }),
    ...Object.entries(COMMANDS).map(([id, method]) => vscode.commands.registerCommand(id, () => commands[method]())),
  );
  if (platform !== "win32") {
    output.appendLine("The arkguard program runs on Windows only for now: only the in-editor scan and Copy redacted text work here.");
  } else if (!vscode.workspace.isTrusted) {
    output.appendLine("Untrusted workspace: only the in-memory editor scan is on. The arkguard program is not run here.");
  }
  refresh();
  for (const doc of vscode.workspace.textDocuments) {
    scanner.schedule(doc);
  }
  return { output, collection, status, engine, scanner, commands, state };
}

function activate(context) {
  activateWith(context);
}

function deactivate() {
  return undefined;
}

module.exports = { activate, deactivate, activateWith, COMMANDS };
