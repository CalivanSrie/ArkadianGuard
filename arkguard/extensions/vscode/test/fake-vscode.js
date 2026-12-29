"use strict";

const Module = require("node:module");
const path = require("node:path");

class Position {
  constructor(line, character) {
    this.line = line;
    this.character = character;
  }
}

class Range {
  constructor(a, b, c, d) {
    if (a instanceof Position) {
      this.start = a;
      this.end = b;
    } else {
      this.start = new Position(a, b);
      this.end = new Position(c, d);
    }
  }

  get isEmpty() {
    return this.start.line === this.end.line && this.start.character === this.end.character;
  }
}

class Selection extends Range {}

class Diagnostic {
  constructor(range, message, severity) {
    this.range = range;
    this.message = message;
    this.severity = severity;
  }
}

class Uri {
  constructor(scheme, fsPath) {
    this.scheme = scheme;
    this.fsPath = fsPath;
  }

  static file(p) {
    return new Uri("file", path.resolve(p));
  }

  toString() {
    return `${this.scheme}:${this.fsPath}`;
  }
}

class Emitter {
  constructor() {
    this.listeners = [];
    this.event = (listener) => {
      this.listeners.push(listener);
      return { dispose: () => (this.listeners = this.listeners.filter((l) => l !== listener)) };
    };
  }

  fire(value) {
    for (const listener of this.listeners) {
      listener(value);
    }
  }
}

class EventEmitter extends Emitter {
  dispose() {
    this.listeners = [];
  }
}

class ThemeColor {
  constructor(id) {
    this.id = id;
  }
}

class ThemeIcon {
  constructor(id, color) {
    this.id = id;
    this.color = color;
  }
}
ThemeIcon.File = new ThemeIcon("file");
ThemeIcon.Folder = new ThemeIcon("folder");

class TreeItem {
  constructor(labelOrUri, collapsibleState) {
    if (labelOrUri instanceof Uri) {
      this.resourceUri = labelOrUri;
    } else {
      this.label = labelOrUri;
    }
    this.collapsibleState = collapsibleState;
  }
}

class CodeAction {
  constructor(title, kind) {
    this.title = title;
    this.kind = kind;
  }
}

class WorkspaceEdit {
  constructor() {
    this.edits = [];
  }

  replace(uri, range, text) {
    this.edits.push({ uri, range, text });
  }
}

class FakeDocument {
  constructor(uri, text) {
    this.uri = uri;
    this.version = 1;
    this.isDirty = false;
    this.text = text;
  }

  setText(text) {
    this.text = text;
    this.version += 1;
    this.isDirty = true;
  }

  lines() {
    return this.text.split(/\r?\n/);
  }

  get lineCount() {
    return this.lines().length;
  }

  lineAt(index) {
    const line = this.lines()[index];
    return { text: line, range: new Range(index, 0, index, line.length) };
  }

  offsetAt(position) {
    const lines = this.text.split("\n");
    let offset = 0;
    for (let i = 0; i < position.line; i += 1) {
      offset += lines[i].length + 1;
    }
    return offset + position.character;
  }

  positionAt(offset) {
    const before = this.text.slice(0, offset).split("\n");
    return new Position(before.length - 1, before[before.length - 1].length);
  }

  getText(range) {
    if (!range) {
      return this.text;
    }
    return this.text.slice(this.offsetAt(range.start), this.offsetAt(range.end));
  }
}

function createFakeVscode({ trusted = true, folders = [], settings = {} } = {}) {
  const events = {
    open: new Emitter(),
    change: new Emitter(),
    close: new Emitter(),
    trust: new Emitter(),
    folders: new Emitter(),
    editor: new Emitter(),
    notebook: new Emitter(),
  };
  const views = new Map();
  const codeActions = [];
  const calls = { info: [], warning: [], error: [], quickPick: [], inputBox: [], clipboard: [], shown: [], applied: [] };
  const answers = { quickPick: [], inputBox: [], warning: [], error: [] };
  const handlers = new Map();
  const collections = [];
  const outputs = [];
  const answer = (queue, fallback) => {
    if (queue.length === 0) {
      return fallback;
    }
    return queue.shift();
  };
  const vscode = {
    Position,
    Range,
    Selection,
    Diagnostic,
    Uri,
    EventEmitter,
    ThemeColor,
    ThemeIcon,
    TreeItem,
    CodeAction,
    WorkspaceEdit,
    CodeActionKind: { QuickFix: "quickfix" },
    TreeItemCollapsibleState: { None: 0, Collapsed: 1, Expanded: 2 },
    DiagnosticSeverity: { Error: 0, Warning: 1, Information: 2, Hint: 3 },
    StatusBarAlignment: { Left: 1, Right: 2 },
    workspace: {
      isTrusted: trusted,
      workspaceFolders: folders.map((f, index) => ({ uri: Uri.file(f), name: path.basename(f), index })),
      textDocuments: [],
      getConfiguration: (section) => ({
        get: (key, fallback) => {
          const entry = settings[`${section}.${key}`];
          if (!entry) {
            return fallback;
          }
          return entry.workspaceFolderValue ?? entry.workspaceValue ?? entry.globalValue ?? fallback;
        },
        inspect: (key) => ({ key: `${section}.${key}`, defaultValue: "", ...(settings[`${section}.${key}`] ?? {}) }),
      }),
      onDidOpenTextDocument: events.open.event,
      onDidChangeTextDocument: events.change.event,
      onDidCloseTextDocument: events.close.event,
      onDidGrantWorkspaceTrust: events.trust.event,
      onDidChangeWorkspaceFolders: events.folders.event,
      applyEdit: async (edit) => {
        calls.applied.push(edit);
        for (const { uri, range, text } of edit.edits) {
          const doc = vscode.workspace.textDocuments.find((d) => d.uri.toString() === uri.toString());
          control.changeDocument(doc, doc.text.slice(0, doc.offsetAt(range.start)) + text + doc.text.slice(doc.offsetAt(range.end)));
        }
        return true;
      },
      asRelativePath: (uri) => {
        const root = vscode.workspace.workspaceFolders.find((f) => uri.scheme === f.uri.scheme && uri.fsPath.startsWith(f.uri.fsPath + path.sep));
        return root ? path.relative(root.uri.fsPath, uri.fsPath) : uri.fsPath;
      },
    },
    window: {
      activeTextEditor: undefined,
      activeNotebookEditor: undefined,
      onDidChangeActiveTextEditor: events.editor.event,
      onDidChangeActiveNotebookEditor: events.notebook.event,
      createTreeView: (id, options) => {
        const view = { id, options, badge: undefined, message: undefined, disposed: false, dispose: () => (view.disposed = true) };
        views.set(id, view);
        return view;
      },
      showTextDocument: async (uri, options) => {
        calls.shown.push({ uri, options });
        if (uri.fsPath.endsWith(".gone")) {
          throw new Error("no such file");
        }
      },
      createOutputChannel: (name) => {
        const channel = { name, lines: [], shown: 0, appendLine: (l) => channel.lines.push(l), append: (t) => channel.lines.push(t), show: () => (channel.shown += 1), clear: () => (channel.lines = []), dispose: () => {} };
        outputs.push(channel);
        return channel;
      },
      createStatusBarItem: () => ({ text: "", tooltip: "", visible: false, show() { this.visible = true; }, hide() { this.visible = false; }, dispose() {} }),
      showInformationMessage: async (message, ...rest) => {
        calls.info.push({ message, rest });
        return undefined;
      },
      showWarningMessage: async (message, ...rest) => {
        calls.warning.push({ message, rest });
        const options = rest[0];
        if (options && typeof options === "object" && options.modal) {
          return answer(answers.warning, undefined);
        }
        return undefined;
      },
      showErrorMessage: async (message, ...rest) => {
        calls.error.push({ message, rest });
        return answer(answers.error, undefined);
      },
      showQuickPick: async (items, options) => {
        const resolved = await items;
        calls.quickPick.push({ items: resolved, options });
        const pick = answer(answers.quickPick, undefined);
        return typeof pick === "function" ? pick(resolved) : pick;
      },
      showInputBox: async (options) => {
        calls.inputBox.push(options);
        return answer(answers.inputBox, undefined);
      },
    },
    languages: {
      registerCodeActionsProvider: (selector, provider, metadata) => {
        codeActions.push({ selector, provider, metadata });
        return { dispose: () => {} };
      },
      createDiagnosticCollection: (name) => {
        const map = new Map();
        const collection = {
          name,
          map,
          set: (uri, diagnostics) => map.set(uri.toString(), diagnostics),
          get: (uri) => map.get(uri.toString()),
          delete: (uri) => map.delete(uri.toString()),
          clear: () => map.clear(),
          dispose: () => map.clear(),
        };
        collections.push(collection);
        return collection;
      },
    },
    commands: {
      registerCommand: (id, handler) => {
        handlers.set(id, handler);
        return { dispose: () => handlers.delete(id) };
      },
      executeCommand: (id, ...args) => handlers.get(id)(...args),
    },
    env: {
      clipboard: {
        writeText: async (text) => {
          calls.clipboard.push(text);
        },
      },
    },
  };
  const control = {
    calls,
    answers,
    handlers,
    collections,
    outputs,
    events,
    views,
    codeActions,
    async tree(id, node) {
      const provider = views.get(id).options.treeDataProvider;
      const nodes = await provider.getChildren(node);
      return nodes.map((n) => ({ node: n, item: provider.getTreeItem(n) }));
    },
    openDocument(uri, text) {
      const doc = new FakeDocument(uri, text);
      vscode.workspace.textDocuments.push(doc);
      events.open.fire(doc);
      return doc;
    },
    changeDocument(doc, text) {
      doc.setText(text);
      events.change.fire({ document: doc });
    },
    closeDocument(doc) {
      vscode.workspace.textDocuments = vscode.workspace.textDocuments.filter((d) => d !== doc);
      events.close.fire(doc);
    },
    setEditor(doc, selection) {
      vscode.window.activeTextEditor = doc ? { document: doc, selection: selection ?? new Selection(0, 0, 0, 0) } : undefined;
      events.editor.fire(vscode.window.activeTextEditor);
    },
    setNotebook(cells) {
      vscode.window.activeNotebookEditor = cells ? { notebook: { getCells: () => cells.map((document) => ({ document })) } } : undefined;
      events.notebook.fire(vscode.window.activeNotebookEditor);
    },
    grantTrust() {
      vscode.workspace.isTrusted = true;
      events.trust.fire();
    },
    output() {
      return outputs[0].lines.join("\n");
    },
    allMessages() {
      return [...calls.info, ...calls.warning, ...calls.error].map((c) => c.message);
    },
  };
  return { vscode, control, FakeDocument };
}

let installed = null;
const originalLoad = Module._load;

function install(vscode) {
  installed = vscode;
  Module._load = function load(request, parent, isMain) {
    if (request === "vscode") {
      if (installed === null) {
        throw new Error("no fake vscode installed");
      }
      return installed;
    }
    return originalLoad.call(this, request, parent, isMain);
  };
}

function freshExtension(vscode) {
  install(vscode);
  const src = path.join(__dirname, "..", "src");
  for (const key of Object.keys(require.cache)) {
    if (key.startsWith(src)) {
      delete require.cache[key];
    }
  }
  return require(path.join(src, "extension.js"));
}

module.exports = { createFakeVscode, install, freshExtension, Uri, Range, Selection, Position };
