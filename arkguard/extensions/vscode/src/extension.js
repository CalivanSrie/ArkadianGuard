"use strict";

const vscode = require("vscode");
const { Commands } = require("./commands");
const { DocumentScanner } = require("./diagnostics");
const { EngineHost } = require("./engine");
const { QuickFixes, REPLACE_COMMAND } = require("./quickfix");
const { enginePaths, resolveCliPath } = require("./settings");
const { StatusEntry } = require("./status");
const { FINDINGS_VIEW, FindingsTree, OPEN_PLACE, READ_TERMS, SnapshotsTree } = require("./views");

const COMMANDS = {
  "arkguard.checkSinceSnapshot": "checkSinceSnapshot",
  "arkguard.createSnapshot": "createSnapshot",
  "arkguard.rollback": "rollback",
  "arkguard.copyRedacted": "copyRedacted",
};

const REFRESH_SNAPSHOTS = "arkguard.refreshSnapshots";

function activateWith(context, overrides = {}) {
  const output = vscode.window.createOutputChannel("ArkadianGuard");
  const collection = vscode.languages.createDiagnosticCollection("arkguard");
  const engine = overrides.engine ?? new EngineHost(overrides.enginePaths ?? enginePaths(context.extensionPath));
  const state = { engineFailed: false, lastEngineError: null };
  const platform = overrides.platform ?? process.platform;
  const program =
    overrides.program ??
    (() => ({ program: resolveCliPath(vscode, context.extensionPath), prefixArgs: [] }));
  const commands = new Commands({
    vscode,
    output,
    program,
    engine,
    timeouts: overrides.timeouts,
    platform,
    onCheck: (check) => snapshots.remember(check),
    onSnapshots: () => snapshots.refresh(),
  });
  const scanner = new DocumentScanner({
    vscode,
    engine,
    collection,
    debounceMs: overrides.debounceMs,
    onEngineFailure: (error) => {
      const message = error && error.message ? error.message : String(error);
      const kind = error && typeof error.kind === "string" ? error.kind : "unknown";
      state.engineFailed = true;
      status.refresh();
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
        status.refresh();
      }
    },
    onResults: () => {
      findings.refresh();
      status.refresh();
    },
  });
  const failed = () => state.engineFailed;
  const stateOf = (doc) => scanner.stateOf(doc);
  const status = new StatusEntry({ vscode, platform, stateOf, failed, command: `${FINDINGS_VIEW}.focus` });
  const findings = new FindingsTree({
    vscode,
    results: () => [...scanner.results.values()],
    failed,
    waiting: () => vscode.workspace.textDocuments.some((doc) => stateOf(doc).state === "waiting"),
  });
  const snapshots = new SnapshotsTree({ vscode, commands, platform });
  const quickFixes = new QuickFixes({ vscode, stateOf, notify: (kind, message) => commands.notify(kind, message) });
  const look = (doc) => {
    scanner.schedule(doc);
    findings.refreshMessage();
    status.refresh();
  };
  context.subscriptions.push(
    output,
    collection,
    status,
    scanner,
    findings,
    snapshots,
    quickFixes.register(),
    vscode.window.onDidChangeActiveTextEditor(() => status.refresh()),
    vscode.window.onDidChangeActiveNotebookEditor(() => status.refresh()),
    vscode.workspace.onDidChangeWorkspaceFolders(() => snapshots.refresh()),
    vscode.workspace.onDidOpenTextDocument((doc) => look(doc)),
    vscode.workspace.onDidChangeTextDocument((event) => look(event.document)),
    vscode.workspace.onDidCloseTextDocument((doc) => {
      scanner.forget(doc);
      findings.refreshMessage();
      status.refresh();
    }),
    vscode.workspace.onDidGrantWorkspaceTrust(() => {
      if (platform === "win32") {
        output.appendLine("Workspace trusted: the ArkadianGuard commands can now run the arkguard program.");
      }
      status.refresh();
      snapshots.refresh();
    }),
    ...Object.entries(COMMANDS).map(([id, method]) => vscode.commands.registerCommand(id, (chosen) => commands[method](chosen))),
    vscode.commands.registerCommand(REFRESH_SNAPSHOTS, () => snapshots.refresh()),
    vscode.commands.registerCommand(READ_TERMS, () => commands.readTerms()),
    vscode.commands.registerCommand(OPEN_PLACE, (uri, range) => commands.openPlace(uri, range)),
    vscode.commands.registerCommand(REPLACE_COMMAND, (asked) => quickFixes.replaceFinding(asked)),
  );
  if (platform !== "win32") {
    output.appendLine("The arkguard program runs on Windows only for now: only the in-editor scan and Copy redacted text work here.");
  } else if (!vscode.workspace.isTrusted) {
    output.appendLine("Untrusted workspace: only the in-memory editor scan is on. The arkguard program is not run here.");
  }
  status.refresh();
  for (const doc of vscode.workspace.textDocuments) {
    look(doc);
  }
  return { output, collection, status: status.item, engine, scanner, commands, findings, snapshots, state };
}

function activate(context) {
  activateWith(context);
}

function deactivate() {
  return undefined;
}

module.exports = { activate, deactivate, activateWith, COMMANDS };
