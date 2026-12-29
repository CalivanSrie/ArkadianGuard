"use strict";

const { NOTEBOOK_CELL, SCANNED_SCHEMES, SOURCE } = require("./diagnostics");

const COPY_COMMAND = "arkguard.copyRedacted";
const REPLACE_COMMAND = "arkguard.replaceFinding";
const PLACEHOLDER = /\[\[ARKGUARD:([A-Za-z0-9._-]+):(\d{1,6})\]\]/g;

function samePlace(a, b) {
  return a.line === b.line && a.character === b.character;
}

function sameRange(a, b) {
  return samePlace(a.start, b.start) && samePlace(a.end, b.end);
}

function nextPlaceholder(text, rule) {
  let highest = 0;
  for (const found of text.matchAll(PLACEHOLDER)) {
    if (found[1] === rule) {
      highest = Math.max(highest, Number(found[2]));
    }
  }
  return `[[ARKGUARD:${rule}:${highest + 1}]]`;
}

class QuickFixes {
  constructor({ vscode, stateOf, notify }) {
    this.vscode = vscode;
    this.stateOf = stateOf;
    this.notify = notify;
  }

  register() {
    return this.vscode.languages.registerCodeActionsProvider(
      [...SCANNED_SCHEMES].map((scheme) => ({ scheme })),
      this,
      { providedCodeActionKinds: [this.vscode.CodeActionKind.QuickFix] },
    );
  }

  provideCodeActions(doc, _range, context) {
    const exact = this.exactPlaces(doc);
    const actions = context.diagnostics
      .filter((d) => d.source === SOURCE && exact.some((e) => e.rule === d.code && sameRange(e, d.range)))
      .map((d) => this.replaceAction(doc, d));
    if (actions.length > 0) {
      const title = `Copy the whole ${doc.uri.scheme === NOTEBOOK_CELL ? "cell" : "file"}, redacted`;
      const copy = new this.vscode.CodeAction(title, this.vscode.CodeActionKind.QuickFix);
      copy.command = { command: COPY_COMMAND, title, arguments: [{ wholeFile: true }] };
      actions.push(copy);
    }
    return actions;
  }

  exactPlaces(doc) {
    const { state, result } = this.stateOf(doc);
    return state === "done" ? result.exact : [];
  }

  replaceAction(doc, diagnostic) {
    const title = `Replace with ${nextPlaceholder(doc.getText(), diagnostic.code)}`;
    const action = new this.vscode.CodeAction(title, this.vscode.CodeActionKind.QuickFix);
    action.command = {
      command: REPLACE_COMMAND,
      title,
      arguments: [{ uri: doc.uri, version: doc.version, rule: diagnostic.code, range: diagnostic.range }],
    };
    action.diagnostics = [diagnostic];
    return action;
  }

  async replaceFinding(asked) {
    if (!asked || !asked.uri || !asked.range || !asked.range.start || !asked.range.end) {
      return;
    }
    const doc = this.vscode.workspace.textDocuments.find((d) => d.uri.toString() === asked.uri.toString());
    const place =
      doc && doc.version === asked.version
        ? this.exactPlaces(doc).find((e) => e.rule === asked.rule && sameRange(e, asked.range))
        : undefined;
    let done = false;
    if (place) {
      const edit = new this.vscode.WorkspaceEdit();
      edit.replace(doc.uri, new this.vscode.Range(place.start, place.end), nextPlaceholder(doc.getText(), place.rule));
      done = await this.vscode.workspace.applyEdit(edit);
    }
    if (!done) {
      this.notify("warning", "ArkadianGuard replaced nothing, because this place is not as it was at the last check. Open the light bulb again.");
    }
  }
}

module.exports = { QuickFixes, nextPlaceholder, REPLACE_COMMAND };
