"use strict";

const { NOTEBOOK_CELL } = require("./diagnostics");
const { plural } = require("./words");

const CHECKED = "Checked are open files of this computer, unsaved editors and notebook cells.";
const LABEL = "Pre-release / Non-official.";
const WAITING = "Checking the newest text.";

class StatusEntry {
  constructor({ vscode, platform, stateOf, failed, command }) {
    this.vscode = vscode;
    this.platform = platform;
    this.stateOf = stateOf;
    this.failed = failed;
    this.front = [];
    this.item = vscode.window.createStatusBarItem(vscode.StatusBarAlignment.Left, 0);
    this.item.name = "ArkadianGuard";
    this.item.command = command;
  }

  refresh() {
    this.front = this.documentsInFront();
    const shown = this.shown();
    this.item.text = `$(${shown.icon}) ArkadianGuard${shown.words ? `: ${shown.words}` : ""}`;
    this.item.tooltip = shown.lines.join("\n");
    this.item.accessibilityInformation = { label: [`ArkadianGuard${shown.words ? `: ${shown.words}` : ""}.`, ...shown.lines].join(" ") };
    this.item.show();
  }

  documentsInFront() {
    const notebook = this.vscode.window.activeNotebookEditor;
    const editor = this.vscode.window.activeTextEditor;
    if (editor && editor.document.uri.scheme === "output") {
      return this.front.filter((doc) => this.vscode.workspace.textDocuments.includes(doc));
    }
    if (notebook && (!editor || editor.document.uri.scheme === NOTEBOOK_CELL)) {
      return notebook.notebook.getCells().map((cell) => cell.document);
    }
    return editor ? [editor.document] : [];
  }

  shown() {
    if (this.failed()) {
      return { icon: "warning", words: "editor scan off", lines: ["The ArkadianGuard engine did not load or failed. See the ArkadianGuard output."] };
    }
    const seen = this.front.map((doc) => this.stateOf(doc));
    const results = seen.filter((s) => s.result).map((s) => s.result);
    const count = results.reduce((sum, result) => sum + result.findings.length, 0);
    const notChecked = [...new Set(results.flatMap((result) => result.notChecked))];
    const waiting = seen.some((s) => s.state === "waiting") ? [WAITING] : [];
    if (count > 0) {
      const place = this.front[0].uri.scheme === NOTEBOOK_CELL ? "notebook" : "file";
      const found = `${plural(count, "finding")} in this ${place}. Click to see ${count === 1 ? "it" : "them"}.`;
      return { icon: "warning", words: String(count), lines: [found, ...notChecked, ...waiting] };
    }
    if (seen.some((s) => s.state === "never")) {
      return { icon: "circle-slash", words: "not checked", lines: ["This kind of document is not checked.", CHECKED] };
    }
    if (notChecked.length > 0) {
      return { icon: "question", words: "not checked", lines: [...notChecked, ...waiting] };
    }
    const { words, line } = this.ready();
    return { icon: waiting.length > 0 ? "sync" : "shield", words, lines: [...waiting, CHECKED, line, LABEL] };
  }

  ready() {
    if (this.platform !== "win32") {
      return { words: "editor scan only", line: "The commands need the arkguard program, which runs on Windows only for now." };
    }
    if (!this.vscode.workspace.isTrusted) {
      return { words: "editor scan only", line: "Untrusted workspace: the arkguard program is not run here, but Copy redacted text works." };
    }
    return { words: "", line: "The commands run the arkguard program." };
  }

  dispose() {
    this.item.dispose();
  }
}

module.exports = { StatusEntry };
