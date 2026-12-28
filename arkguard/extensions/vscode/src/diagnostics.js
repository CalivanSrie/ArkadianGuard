"use strict";

const { ENGINE_MAX_INPUT_BYTES, ENGINE_REQUEST_MARGIN_BYTES, SCAN_DEBOUNCE_MS, scanLevelFor } = require("./settings");

const SOURCE = "ArkadianGuard";
const SCANNED_SCHEMES = new Set(["file", "untitled", "vscode-notebook-cell"]);
const TOO_LARGE = "ArkadianGuard did not check this text: the file is too large for the editor scan";
const RULE_ID = /^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$/;
const KINDS = new Set(["secret", "pii", "environment"]);
const NOT_CHECKED = {
  "too-large": TOO_LARGE,
  memory: "ArkadianGuard did not check this text: the engine ran out of memory",
  stopped: "ArkadianGuard did not check this text: the engine stopped",
  load: "ArkadianGuard did not check this text: the engine did not load",
};

function safeRuleId(value) {
  return typeof value === "string" && RULE_ID.test(value) ? value : "unknown-rule";
}

function safeKind(value) {
  return KINDS.has(value) ? value : "unknown-kind";
}

function severityOf(vscode, severity) {
  switch (severity) {
    case "critical":
    case "high":
      return vscode.DiagnosticSeverity.Error;
    case "medium":
      return vscode.DiagnosticSeverity.Warning;
    default:
      return vscode.DiagnosticSeverity.Information;
  }
}

function make(vscode, range, message, severity, code) {
  const diagnostic = new vscode.Diagnostic(range, message, severity);
  diagnostic.source = SOURCE;
  if (code !== undefined) {
    diagnostic.code = code;
  }
  return diagnostic;
}

function topOfFile(vscode) {
  return new vscode.Range(0, 0, 0, 0);
}

function offsetOk(value, length) {
  return Number.isInteger(value) && value >= 0 && value <= length;
}

function lineRange(vscode, doc, line) {
  if (!Number.isInteger(line) || line < 1 || line > doc.lineCount) {
    return topOfFile(vscode);
  }
  return doc.lineAt(line - 1).range;
}

function fromScan(vscode, doc, length, scan) {
  const out = [];
  if (!Array.isArray(scan.findings)) {
    out.push(make(vscode, topOfFile(vscode), "ArkadianGuard could not read the engine's secret scan answer", vscode.DiagnosticSeverity.Warning));
    return out;
  }
  for (const finding of scan.findings) {
    const ruleId = safeRuleId(finding.rule_id);
    const kind = safeKind(finding.category);
    const range =
      offsetOk(finding.start, length) && offsetOk(finding.end, length) && finding.start <= finding.end
        ? new vscode.Range(doc.positionAt(finding.start), doc.positionAt(finding.end))
        : lineRange(vscode, doc, finding.line);
    out.push(make(vscode, range, `${ruleId} (${kind})`, severityOf(vscode, finding.severity), ruleId));
  }
  if (scan.truncated === true) {
    out.push(
      make(
        vscode,
        topOfFile(vscode),
        "ArkadianGuard reached its finding limit: the rest of this text was not checked for secrets",
        vscode.DiagnosticSeverity.Warning,
      ),
    );
  }
  return out;
}

function fromCheckText(vscode, doc, answer) {
  const runs = Array.isArray(answer.runs) ? answer.runs : [];
  const run = runs.find((r) => r && r.check === "unicode");
  if (!run) {
    return [make(vscode, topOfFile(vscode), "ArkadianGuard's hidden character check did not run", vscode.DiagnosticSeverity.Warning)];
  }
  if (!run.status || run.status.status !== "completed" || !Array.isArray(run.findings)) {
    return [
      make(vscode, topOfFile(vscode), "ArkadianGuard's hidden character check did not complete", vscode.DiagnosticSeverity.Warning),
    ];
  }
  return run.findings.map((finding) => {
    const ruleId = safeRuleId(finding.rule_id);
    return make(vscode, lineRange(vscode, doc, finding.line), `${ruleId} (unicode)`, severityOf(vscode, finding.severity), ruleId);
  });
}

function tooLargeForEngine(text) {
  const limit = ENGINE_MAX_INPUT_BYTES - ENGINE_REQUEST_MARGIN_BYTES;
  if (text.length > limit) {
    return true;
  }
  return Buffer.byteLength(JSON.stringify(text), "utf8") > limit;
}

class DocumentScanner {
  constructor({ vscode, engine, collection, debounceMs = SCAN_DEBOUNCE_MS, onEngineFailure, onEngineOk }) {
    this.vscode = vscode;
    this.engine = engine;
    this.collection = collection;
    this.debounceMs = debounceMs;
    this.onEngineFailure = onEngineFailure;
    this.onEngineOk = onEngineOk;
    this.timers = new Map();
    this.pending = new Set();
    this.closed = new Set();
    this.running = new Map();
    this.queued = new Map();
  }

  scannable(doc) {
    return SCANNED_SCHEMES.has(doc.uri.scheme);
  }

  schedule(doc) {
    if (!this.scannable(doc)) {
      return;
    }
    const key = doc.uri.toString();
    this.closed.delete(key);
    clearTimeout(this.timers.get(key));
    this.timers.set(
      key,
      setTimeout(() => {
        this.timers.delete(key);
        this.track(this.request(doc));
      }, this.debounceMs),
    );
  }

  track(promise) {
    this.pending.add(promise);
    promise.finally(() => this.pending.delete(promise));
    return promise;
  }

  request(doc) {
    const key = doc.uri.toString();
    const running = this.running.get(key);
    if (running) {
      this.queued.set(key, doc);
      return running;
    }
    const job = this.drain(key, doc);
    this.running.set(key, job);
    return job;
  }

  async drain(key, first) {
    let doc = first;
    try {
      while (doc) {
        await this.scanNow(doc);
        doc = this.queued.get(key);
        this.queued.delete(key);
      }
    } finally {
      this.running.delete(key);
      this.queued.delete(key);
      this.closed.delete(key);
    }
  }

  async scanNow(doc) {
    const key = doc.uri.toString();
    const version = doc.version;
    const stale = () => this.closed.has(key) || doc.version !== version;
    if (stale()) {
      return;
    }
    const text = doc.getText();
    if (tooLargeForEngine(text)) {
      this.collection.set(doc.uri, [make(this.vscode, topOfFile(this.vscode), TOO_LARGE, this.vscode.DiagnosticSeverity.Warning)]);
      return;
    }
    let diagnostics;
    try {
      const scan = await this.engine.scan(text, scanLevelFor({ scheme: doc.uri.scheme, name: doc.uri.fsPath, languageId: doc.languageId }));
      if (stale()) {
        return;
      }
      const check = await this.engine.checkText(text);
      diagnostics = [...fromScan(this.vscode, doc, text.length, scan), ...fromCheckText(this.vscode, doc, check)];
      this.onEngineOk();
    } catch (error) {
      const kind = error && error.kind;
      const known = NOT_CHECKED[kind];
      const message = known ?? "ArkadianGuard did not check this text: the engine refused or failed (see the ArkadianGuard output)";
      diagnostics = [make(this.vscode, topOfFile(this.vscode), message, this.vscode.DiagnosticSeverity.Warning)];
      if (kind !== "too-large") {
        this.onEngineFailure(error);
      }
    }
    if (stale()) {
      return;
    }
    this.collection.set(doc.uri, diagnostics);
  }

  forget(doc) {
    const key = doc.uri.toString();
    clearTimeout(this.timers.get(key));
    this.timers.delete(key);
    this.queued.delete(key);
    if (this.running.has(key)) {
      this.closed.add(key);
    }
    this.collection.delete(doc.uri);
  }

  async idle() {
    while (this.timers.size > 0 || this.pending.size > 0) {
      await new Promise((resolve) => setTimeout(resolve, Math.max(5, this.debounceMs)));
      await Promise.allSettled([...this.pending]);
    }
  }

  dispose() {
    for (const timer of this.timers.values()) {
      clearTimeout(timer);
    }
    this.timers.clear();
  }
}

module.exports = { DocumentScanner, fromScan, fromCheckText, tooLargeForEngine, SOURCE, TOO_LARGE };
