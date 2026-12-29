"use strict";

const path = require("node:path");
const { NOTEBOOK_CELL } = require("./diagnostics");
const present = require("./present");
const { plural, plain, reasonWords, snapshotReason } = require("./words");

const FINDINGS_VIEW = "arkguard.findings";
const SNAPSHOTS_VIEW = "arkguard.snapshots";
const OPEN_PLACE = "arkguard.openPlace";
const READ_TERMS = "arkguard.readTerms";
const KIND_WORDS = {
  secret: "Secret",
  pii: "Personal data",
  environment: "Detail of this computer",
  unicode: "Hidden or look-alike characters",
};
const COLOR_LOOK = {
  green: { icon: "pass", color: "testing.iconPassed", word: "green" },
  yellow: { icon: "warning", color: "problemsWarningIcon.foreground", word: "yellow" },
  red: { icon: "error", color: "problemsErrorIcon.foreground", word: "red" },
};

function kindWords(kind) {
  return KIND_WORDS[kind] ?? "Finding";
}

function countFindings(results) {
  return results.reduce((sum, result) => sum + result.findings.length, 0);
}

function themeIcon(vscode, icon, color) {
  return new vscode.ThemeIcon(icon, new vscode.ThemeColor(color));
}

function severityIcon(vscode, severity) {
  switch (severity) {
    case vscode.DiagnosticSeverity.Error:
      return themeIcon(vscode, "error", "problemsErrorIcon.foreground");
    case vscode.DiagnosticSeverity.Warning:
      return themeIcon(vscode, "warning", "problemsWarningIcon.foreground");
    default:
      return themeIcon(vscode, "info", "problemsInfoIcon.foreground");
  }
}

function leaf(vscode, label, { id, description, tooltip, icon, command, contextValue } = {}) {
  const item = new vscode.TreeItem(label, vscode.TreeItemCollapsibleState.None);
  item.id = id;
  item.description = description;
  item.tooltip = tooltip ?? label;
  item.iconPath = icon;
  item.command = command;
  item.contextValue = contextValue;
  return spoken(item, label);
}

function spoken(item, label, ...more) {
  item.accessibilityInformation = { label: [label, item.description, ...more].filter((part) => part).join(", ") };
  return item;
}

class FindingsTree {
  constructor({ vscode, results, failed, waiting }) {
    this.vscode = vscode;
    this.results = results;
    this.failed = failed;
    this.waiting = waiting;
    this.changed = new vscode.EventEmitter();
    this.onDidChangeTreeData = this.changed.event;
    this.view = vscode.window.createTreeView(FINDINGS_VIEW, { treeDataProvider: this, showCollapseAll: true });
    this.refresh();
  }

  refresh() {
    const results = this.results();
    const found = countFindings(results);
    this.view.badge = found > 0 ? { value: found, tooltip: `${plural(found, "finding")} in the open files` } : undefined;
    this.refreshMessage();
    this.changed.fire(undefined);
  }

  refreshMessage() {
    const message = this.messageFor(this.results());
    if (this.view.message !== message) {
      this.view.message = message;
    }
  }

  messageFor(results) {
    if (this.failed()) {
      return "The editor scan is off, so open files are not checked. The reason is in the ArkadianGuard output.";
    }
    if (results.some((r) => r.findings.length + r.notChecked.length > 0)) {
      return undefined;
    }
    if (this.waiting()) {
      return "Checking the open files.";
    }
    if (results.length === 0) {
      return "Open a file: its text is checked on this computer for secrets, personal data and hidden characters.";
    }
    return "Nothing found. Checked: open files of this computer, unsaved editors and notebook cells.";
  }

  getChildren(node) {
    if (node === undefined) {
      return this.results()
        .filter((r) => r.findings.length + r.notChecked.length > 0)
        .sort((a, b) => a.uri.toString().localeCompare(b.uri.toString()))
        .map((result) => ({ type: "file", result }));
    }
    if (node.type !== "file") {
      return [];
    }
    const { result } = node;
    return [
      ...result.findings
        .map((finding, index) => ({ type: "finding", result, finding, index }))
        .sort((a, b) => a.finding.range.start.line - b.finding.range.start.line || a.index - b.index),
      ...result.notChecked.map((text, index) => ({ type: "unread", result, text, index })),
    ];
  }

  getTreeItem(node) {
    return { file: () => this.fileItem(node), finding: () => this.findingItem(node), unread: () => this.unreadItem(node) }[node.type]();
  }

  fileItem({ result }) {
    const { uri, findings, notChecked } = result;
    const name = path.basename(uri.fsPath);
    const cell = uri.scheme === NOTEBOOK_CELL;
    const item = new this.vscode.TreeItem(uri.scheme === "untitled" ? name : uri, this.vscode.TreeItemCollapsibleState.Expanded);
    item.resourceUri = uri;
    const folder = path.posix.dirname(this.vscode.workspace.asRelativePath(cell ? this.vscode.Uri.file(uri.fsPath) : uri).replaceAll("\\", "/"));
    item.id = uri.toString();
    item.iconPath = this.vscode.ThemeIcon.File;
    item.description = [...(folder === "." ? [] : [folder]), ...(cell ? ["notebook cell"] : [])].join(" · ");
    const state = [
      ...(findings.length > 0 ? [plural(findings.length, "finding")] : []),
      ...(notChecked.length > 0 ? ["not fully checked"] : []),
    ];
    item.tooltip = [uri.fsPath, ...state].join("\n");
    return cell ? item : spoken(item, name, ...state);
  }

  findingItem({ result, finding, index }) {
    const line = finding.range.start.line + 1;
    const cell = result.uri.scheme === NOTEBOOK_CELL;
    return leaf(this.vscode, kindWords(finding.kind), {
      id: `${result.uri.toString()}#${index}`,
      description: `${finding.rule} · line ${line}`,
      tooltip: `${kindWords(finding.kind)} (${finding.rule}), line ${line}. The value itself is never shown here.${cell ? " Open the notebook to go to the cell." : ""}`,
      icon: severityIcon(this.vscode, finding.severity),
      command: cell ? undefined : { command: OPEN_PLACE, title: "Go to the finding", arguments: [result.uri, finding.range] },
    });
  }

  unreadItem({ result, text, index }) {
    return leaf(this.vscode, "Not checked", {
      id: `${result.uri.toString()}#unread${index}`,
      description: text,
      tooltip: text,
      icon: themeIcon(this.vscode, "question", "problemsWarningIcon.foreground"),
    });
  }

  dispose() {
    this.view.dispose();
    this.changed.dispose();
  }
}

class SnapshotsTree {
  constructor({ vscode, commands, platform }) {
    this.vscode = vscode;
    this.commands = commands;
    this.platform = platform;
    this.checks = new Map();
    this.changed = new vscode.EventEmitter();
    this.onDidChangeTreeData = this.changed.event;
    this.view = vscode.window.createTreeView(SNAPSHOTS_VIEW, { treeDataProvider: this, showCollapseAll: false });
    this.refresh();
  }

  refresh() {
    this.view.message = this.unavailable();
    this.changed.fire(undefined);
  }

  remember(check) {
    this.checks.set(check.folder, check);
    this.refresh();
  }

  unavailable() {
    if (this.platform !== "win32") {
      return "Snapshots need the arkguard program, which runs on Windows only for now.";
    }
    if (!this.vscode.workspace.isTrusted) {
      return "ArkadianGuard does not run its program in an untrusted workspace. Trust this workspace to see its snapshots.";
    }
    if (this.commands.folders().length === 0) {
      return "Open a folder on this computer to see its snapshots.";
    }
    return undefined;
  }

  async getChildren(node) {
    if (node === undefined) {
      if (this.unavailable() !== undefined) {
        return [];
      }
      const folders = this.commands.folders();
      return folders.length === 1
        ? this.folderChildren(folders[0].uri.fsPath)
        : folders.map((f) => ({ type: "folder", name: f.name, folder: f.uri.fsPath }));
    }
    if (node.type === "folder") {
      return this.folderChildren(node.folder);
    }
    if (node.type === "check") {
      return node.check.outcome.report.verdict.reasons.map((reason, index) => ({ type: "reason", check: node.check, reason, index }));
    }
    return [];
  }

  async folderChildren(folder) {
    const check = this.checks.get(folder);
    const last = check ? [{ type: "check", check }] : [];
    let list;
    try {
      list = await this.commands.listSnapshots(folder);
    } catch (error) {
      return [...last, { type: error && error.kind === "terms" ? "terms" : "problem", folder, error }];
    }
    const newest = [...list.snapshots].sort((a, b) => (Number(b.created_unix_ms) || 0) - (Number(a.created_unix_ms) || 0));
    return [
      ...last,
      ...(list.interrupted ? [{ type: "interrupted", folder }] : []),
      ...newest.map((snapshot) => ({ type: "snapshot", folder, id: snapshot.id, snapshot })),
    ];
  }

  getTreeItem(node) {
    return {
      folder: () => this.folderItem(node),
      check: () => this.checkItem(node),
      reason: () => this.reasonItem(node),
      terms: () => this.termsItem(node),
      problem: () => this.problemItem(node),
      interrupted: () => this.interruptedItem(node),
      snapshot: () => this.snapshotItem(node),
    }[node.type]();
  }

  folderItem({ name, folder }) {
    const item = new this.vscode.TreeItem(name, this.vscode.TreeItemCollapsibleState.Expanded);
    item.id = `folder ${folder}`;
    item.tooltip = folder;
    item.iconPath = this.vscode.ThemeIcon.Folder;
    return item;
  }

  checkItem({ check }) {
    const { verdict } = check.outcome.report;
    const nothing = present.nothingChanged(check.outcome);
    const look = COLOR_LOOK[verdict.color];
    const label = nothing ? "Last check: no change found" : `Last check: ${look.word}`;
    const item = new this.vscode.TreeItem(
      label,
      nothing || verdict.reasons.length === 0 ? this.vscode.TreeItemCollapsibleState.None : this.vscode.TreeItemCollapsibleState.Collapsed,
    );
    item.id = `check ${check.folder} ${check.at}`;
    item.description = present.when(check.at);
    item.tooltip = [
      ...(nothing ? [] : [plain(verdict.summary)]),
      `Compared with snapshot ${check.id} at ${present.when(check.at)}. Changes made after that are not in this result.`,
    ].join("\n");
    item.iconPath = nothing ? themeIcon(this.vscode, "info", "problemsInfoIcon.foreground") : themeIcon(this.vscode, look.icon, look.color);
    return spoken(item, label, ...(nothing ? [] : [plural(verdict.reasons.length, "reason")]));
  }

  reasonItem({ check, reason, index }) {
    const look = COLOR_LOOK[reason.color] ?? COLOR_LOOK.yellow;
    const words = reasonWords(reason);
    const file = typeof reason.path === "string" ? reason.path : undefined;
    const line = Number.isInteger(reason.line) && reason.line > 0 ? reason.line : undefined;
    const at = new this.vscode.Position((line ?? 1) - 1, 0);
    return leaf(this.vscode, file === undefined ? words : `${file}${line === undefined ? "" : `:${line}`}`, {
      id: `reason ${check.folder} ${check.at} ${index}`,
      description: file === undefined ? undefined : words,
      tooltip: `${look.word}: ${words}`,
      icon: themeIcon(this.vscode, look.icon, look.color),
      command:
        file === undefined
          ? undefined
          : {
              command: OPEN_PLACE,
              title: "Open the file",
              arguments: [this.vscode.Uri.file(path.join(check.folder, ...file.split("/"))), new this.vscode.Range(at, at)],
            },
    });
  }

  termsItem({ folder }) {
    return leaf(this.vscode, "Read and accept the terms first", {
      id: `terms ${folder}`,
      tooltip: "The arkguard program shows its terms of use in its own window. Only you can accept them there.",
      icon: new this.vscode.ThemeIcon("law"),
      command: { command: READ_TERMS, title: "Read and accept" },
    });
  }

  problemItem({ folder, error }) {
    const message = error && error.message ? error.message : String(error);
    return leaf(this.vscode, "The snapshots could not be read", {
      id: `problem ${folder}`,
      description: message,
      tooltip: message,
      icon: themeIcon(this.vscode, "warning", "problemsWarningIcon.foreground"),
    });
  }

  interruptedItem({ folder }) {
    return leaf(this.vscode, "An interrupted job is waiting", {
      id: `interrupted ${folder}`,
      description: "run arkguard snapshot recover in your own terminal",
      tooltip: "A snapshot or rollback was stopped before it ended, so files may be partly changed. The whole command is in the ArkadianGuard output.",
      icon: themeIcon(this.vscode, "warning", "problemsWarningIcon.foreground"),
    });
  }

  snapshotItem({ folder, snapshot }) {
    const { id, label, files, truncated } = snapshot;
    return leaf(this.vscode, label === "" ? id : label, {
      id: `snapshot ${folder} ${id}`,
      description: `${present.when(snapshot.created_unix_ms)}${truncated ? " · incomplete" : ""}`,
      tooltip: [
        `Snapshot ${id}`,
        `${present.when(snapshot.created_unix_ms)} · ${plural(files, "file")} · ${snapshotReason(snapshot.reason)}`,
        ...(truncated ? ["Incomplete: it cannot be used to roll back."] : []),
      ].join("\n"),
      icon: new this.vscode.ThemeIcon("history"),
      contextValue: truncated ? "snapshot.incomplete" : "snapshot.whole",
    });
  }

  dispose() {
    this.view.dispose();
    this.changed.dispose();
  }
}

module.exports = { FindingsTree, SnapshotsTree, FINDINGS_VIEW, SNAPSHOTS_VIEW, OPEN_PLACE, READ_TERMS, countFindings };
