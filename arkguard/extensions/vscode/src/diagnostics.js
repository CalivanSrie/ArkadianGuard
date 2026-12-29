"use strict";

const { ENGINE_MAX_INPUT_BYTES, ENGINE_REQUEST_MARGIN_BYTES, SCAN_DEBOUNCE_MS, SCAN_MAX_WAIT_MS, scanLevelFor } = require("./settings");

const SOURCE = "ArkadianGuard";
const NOTEBOOK_CELL = "vscode-notebook-cell";
const SCANNED_SCHEMES = new Set(["file", "untitled", NOTEBOOK_CELL]);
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

const KIND_OF = /^\S+ \(([a-z-]+)\)$/;

function findingOf(diagnostic) {
  const kind = typeof diagnostic.code === "string" ? KIND_OF.exec(diagnostic.message)?.[1] : undefined;
  return kind === undefined ? undefined : { rule: diagnostic.code, kind, range: diagnostic.range, severity: diagnostic.severity };
}

function exactRanges(doc, length, scan) {
  if (!Array.isArray(scan.findings)) {
    return [];
  }
  return scan.findings
    .filter((f) => offsetOk(f.start, length) && offsetOk(f.end, length) && f.start < f.end)
    .map((f) => ({ rule: safeRuleId(f.rule_id), start: doc.positionAt(f.start), end: doc.positionAt(f.end) }));
}

function tooLargeForEngine(text) {
  const limit = ENGINE_MAX_INPUT_BYTES - ENGINE_REQUEST_MARGIN_BYTES;
  if (text.length > limit) {
    return true;
  }
  return Buffer.byteLength(JSON.stringify(text), "utf8") > limit;
}

class DocumentScanner {
  constructor({ vscode, engine, collection, debounceMs = SCAN_DEBOUNCE_MS, maxWaitMs = SCAN_MAX_WAIT_MS, onEngineFailure, onEngineOk, onResults = () => {} }) {
    this.vscode = vscode;
    this.engine = engine;
    this.collection = collection;
    this.debounceMs = debounceMs;
    this.maxWaitMs = maxWaitMs;
    this.waiting = new Map();
    this.current = new Map();
    this.onEngineFailure = onEngineFailure;
    this.onEngineOk = onEngineOk;
    this.onResults = onResults;
    this.results = new Map();
    this.timers = new Map();
    this.pending = new Set();
    this.closed = new Set();
    this.running = new Map();
    this.queued = new Map();
  }

  scannable(doc) {
    return SCANNED_SCHEMES.has(doc.uri.scheme);
  }

  publish(doc, version, diagnostics, exact = []) {
    this.collection.set(doc.uri, diagnostics);
    this.results.set(doc.uri.toString(), {
      doc,
      uri: doc.uri,
      version,
      exact,
      findings: diagnostics.map(findingOf).filter((f) => f !== undefined),
      notChecked: diagnostics.filter((d) => findingOf(d) === undefined).map((d) => d.message),
    });
    this.onResults();
  }

  schedule(doc) {
    if (!this.scannable(doc)) {
      return;
    }
    const key = doc.uri.toString();
    this.closed.delete(key);
    this.current.set(key, doc);
    clearTimeout(this.timers.get(key));
    const now = Date.now();
    const since = this.waiting.get(key) ?? now;
    this.waiting.set(key, since);
    this.timers.set(
      key,
      setTimeout(
        () => {
          this.timers.delete(key);
          this.waiting.delete(key);
          this.track(this.request(doc));
        },
        Math.max(0, Math.min(this.debounceMs, since + this.maxWaitMs - now)),
      ),
    );
  }

  stateOf(doc) {
    if (!this.scannable(doc)) {
      return { state: "never" };
    }
    const found = this.results.get(doc.uri.toString());
    const result = found && found.doc === doc ? found : undefined;
    return result && result.version === doc.version ? { state: "done", result } : { state: "waiting", result };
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
    const stale = () => this.closed.has(key) || this.current.get(key) !== doc || doc.version !== version;
    if (stale()) {
      return;
    }
    const text = doc.getText();
    if (tooLargeForEngine(text)) {
      this.publish(doc, version, [make(this.vscode, topOfFile(this.vscode), TOO_LARGE, this.vscode.DiagnosticSeverity.Warning)]);
      return;
    }
    let diagnostics;
    let exact = [];
    try {
      const scan = await this.engine.scan(text, scanLevelFor({ scheme: doc.uri.scheme, name: doc.uri.fsPath, languageId: doc.languageId }));
      if (stale()) {
        return;
      }
      const check = await this.engine.checkText(text);
      diagnostics = [...fromScan(this.vscode, doc, text.length, scan), ...fromCheckText(this.vscode, doc, check)];
      exact = exactRanges(doc, text.length, scan);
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
    this.publish(doc, version, diagnostics, exact);
  }

  forget(doc) {
    const key = doc.uri.toString();
    clearTimeout(this.timers.get(key));
    this.timers.delete(key);
    this.waiting.delete(key);
    this.current.delete(key);
    this.queued.delete(key);
    if (this.running.has(key)) {
      this.closed.add(key);
    }
    this.collection.delete(doc.uri);
    if (this.results.delete(key)) {
      this.onResults();
    }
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

module.exports = { DocumentScanner, fromScan, fromCheckText, tooLargeForEngine, NOTEBOOK_CELL, SCANNED_SCHEMES, SOURCE, TOO_LARGE };
