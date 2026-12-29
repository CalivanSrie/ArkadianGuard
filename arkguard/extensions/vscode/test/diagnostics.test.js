"use strict";

const { test } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const h = require("./harness");
const { Uri, Selection } = require("./fake-vscode");
const { COPY_LEVEL, DATA_EXTENSIONS, SCAN_LEVEL, scanLevelFor } = require("../src/settings");

const MIXED = "p\u0430ssword";
const TEXT = `first line\nconst key = "${h.SECRET}";\nlet x = 1;\u202e hi\nvar ${MIXED} = 2;\n`;

function diagnosticsOf(s, doc) {
  return s.api.collection.get(doc.uri) ?? [];
}

function fileUri(s, name) {
  return Uri.file(path.join(s.workspace, name));
}

test("vsc_6 diagnostics name the rule id and kind, never the matched text", async (t) => {
  const s = h.setup();
  t.after(s.cleanup);
  const doc = s.control.openDocument(fileUri(s, "a.js"), TEXT);
  await s.api.scanner.idle();
  const diagnostics = diagnosticsOf(s, doc);
  const messages = diagnostics.map((d) => d.message).sort();
  assert.deepEqual(messages, ["aws-access-key-id (secret)", "hidden-unicode (unicode)", "mixed-script-identifier (unicode)"]);
  const secret = diagnostics.find((d) => d.code === "aws-access-key-id");
  assert.deepEqual([secret.range.start.line, secret.range.start.character], [1, 13]);
  assert.deepEqual([secret.range.end.line, secret.range.end.character], [1, 13 + h.SECRET.length]);
  assert.equal(diagnostics.find((d) => d.code === "hidden-unicode").range.start.line, 2);
  assert.equal(diagnostics.find((d) => d.code === "mixed-script-identifier").range.start.line, 3);
  const everything = JSON.stringify(diagnostics);
  for (const leaked of [h.SECRET, "ARKGUARDFAKE", MIXED, "\u202e", "U+202E", "key ="]) {
    assert.ok(!everything.includes(leaked), `diagnostics hold ${JSON.stringify(leaked)}`);
  }
  assert.ok(diagnostics.every((d) => d.source === "ArkadianGuard"));
  assert.equal(secret.severity, s.vscode.DiagnosticSeverity.Error);
});

test("red_1 the editor marks and hides what every shared case says, and leaves the rest alone", async (t) => {
  const cases = JSON.parse(fs.readFileSync(path.join(h.ARKGUARD_ROOT, "fixtures", "redaction", "shared_cases.json"), "utf8"));
  const s = h.setup();
  t.after(s.cleanup);
  const kinds = [
    ["js", "strict"],
    ["txt", "data"],
  ];
  const opened = cases.flatMap((shared, i) =>
    kinds
      .filter(([, level]) => shared.levels.includes(level))
      .map(([ext, level]) => ({ shared, level, doc: s.control.openDocument(fileUri(s, `case${i}.${ext}`), shared.text) })),
  );
  await s.api.scanner.idle();
  for (const { shared, level, doc } of opened) {
    const marked = diagnosticsOf(s, doc).filter((d) => !d.message.endsWith("(unicode)"));
    assert.equal(marked.length > 0, shared.gone.length > 0, `${shared.name} (${level})`);
    const covered = marked.map((d) => [doc.offsetAt(d.range.start), doc.offsetAt(d.range.end)]).sort((a, b) => b[0] - a[0]);
    const left = covered.reduce((text, [start, end]) => text.slice(0, start) + text.slice(end), shared.text);
    assert.deepEqual(shared.gone.filter((part) => left.includes(part)), [], `${shared.name} (${level})`);
  }
  for (const { name, text, gone, stays } of cases) {
    s.control.setEditor(s.control.openDocument(fileUri(s, "copy.txt"), text));
    await s.run("arkguard.copyRedacted");
    const copied = s.control.calls.clipboard.at(-1);
    assert.deepEqual(gone.filter((part) => copied.includes(part)), [], name);
    assert.deepEqual(stays.filter((part) => !copied.includes(part)), [], name);
  }
  assert.equal(s.control.calls.clipboard.length, cases.length);
});

test("vsc_6 typing without a pause does not put the scan off for ever", async (t) => {
  const { createFakeVscode } = require("./fake-vscode");
  const { DocumentScanner } = require("../src/diagnostics");
  const { vscode, control } = createFakeVscode();
  const scans = [];
  const engine = {
    scan: async (text) => {
      scans.push(text);
      return { findings: [] };
    },
    checkText: async () => ({ runs: [{ check: "unicode", status: { status: "completed" }, findings: [] }] }),
  };
  const collection = vscode.languages.createDiagnosticCollection("x");
  const scanner = new DocumentScanner({ vscode, engine, collection, debounceMs: 1_000, maxWaitMs: 60, onEngineFailure: () => {}, onEngineOk: () => {} });
  t.after(() => scanner.dispose());
  const doc = control.openDocument(Uri.file(path.resolve("typed.js")), "");
  const start = Date.now();
  while (scans.length === 0 && Date.now() - start < 900) {
    doc.setText(`${doc.getText()}a`);
    scanner.schedule(doc);
    await new Promise((resolve) => setTimeout(resolve, 10));
  }
  assert.ok(scans.length > 0, "no scan while the user kept typing");
});

test("vsc_6 edits rescan, closing clears, and only file, untitled and notebook cell text is scanned", async (t) => {
  const s = h.setup();
  t.after(s.cleanup);
  const doc = s.control.openDocument(fileUri(s, "b.js"), "clean\n");
  const untitled = s.control.openDocument(new Uri("untitled", "Untitled-1"), `k ${h.SECRET}\n`);
  const output = s.control.openDocument(new Uri("output", "ArkadianGuard"), `k ${h.SECRET}\n`);
  await s.api.scanner.idle();
  assert.deepEqual(diagnosticsOf(s, doc), []);
  assert.equal(diagnosticsOf(s, untitled).length, 1);
  assert.equal(s.api.collection.get(output.uri), undefined);
  s.control.changeDocument(doc, `clean\nk ${h.SECRET}\n`);
  await s.api.scanner.idle();
  assert.equal(diagnosticsOf(s, doc)[0].message, "aws-access-key-id (secret)");
  s.control.closeDocument(doc);
  assert.equal(s.api.collection.get(doc.uri), undefined);
});

test("vsc_6 an engine that fails is shown once, marks the file as not checked and turns the status off", async (t) => {
  let n = 0;
  const failure = () => Object.assign(new Error(`the engine could not reserve memory, try ${(n += 1)}`), { kind: "memory" });
  const engine = { scan: async () => Promise.reject(failure()), checkText: async () => ({ runs: [] }), redact: async () => Promise.reject(failure()) };
  const s = h.setup({ engine });
  t.after(s.cleanup);
  const doc = s.control.openDocument(fileUri(s, "c.js"), `k ${h.SECRET}\n`);
  await s.api.scanner.idle();
  s.control.changeDocument(doc, `k ${h.SECRET} more\n`);
  await s.api.scanner.idle();
  const [only] = diagnosticsOf(s, doc);
  assert.equal(only.message, "ArkadianGuard did not check this text: the engine ran out of memory");
  assert.equal(s.control.calls.error.length, 1);
  assert.match(s.control.calls.error[0].message, /editor scan failed — the engine could not reserve memory, try 1/);
  assert.match(s.api.status.text, /editor scan off/);
});

test("vsc_6 an engine file that is missing is reported, not silent", async (t) => {
  const s = h.setup();
  t.after(s.cleanup);
  s.api.engine.paths.wasm = path.join(s.workspace, "none.wasm");
  const doc = s.control.openDocument(fileUri(s, "d.js"), "text\n");
  await s.api.scanner.idle();
  assert.equal(diagnosticsOf(s, doc)[0].message, "ArkadianGuard did not check this text: the engine did not load");
  assert.match(s.control.calls.error[0].message, /the engine file could not be read from .*none\.wasm/);
});

test("vsc_6 a hidden character check that did not complete is shown", async (t) => {
  const engine = {
    scan: async () => ({ findings: [], truncated: true }),
    checkText: async () => ({ runs: [{ check: "unicode", status: { status: "failed", error: "x" }, findings: [] }] }),
  };
  const s = h.setup({ engine });
  t.after(s.cleanup);
  const doc = s.control.openDocument(fileUri(s, "e.js"), "text\n");
  await s.api.scanner.idle();
  const messages = diagnosticsOf(s, doc).map((d) => d.message);
  assert.ok(messages.some((m) => /finding limit/.test(m)));
  assert.ok(messages.some((m) => /hidden character check did not complete/.test(m)));
});

test("vsc_6 rule ids that do not look like rule ids are not copied into diagnostics", async (t) => {
  const engine = {
    scan: async () => ({ findings: [{ rule_id: `x ${h.SECRET}`, category: h.SECRET, severity: "high", line: 1, start: 0, end: 2 }], truncated: false }),
    checkText: async () => ({ runs: [{ check: "unicode", status: { status: "completed" }, findings: [{ rule_id: MIXED, line: 99, severity: "medium" }] }] }),
  };
  const s = h.setup({ engine });
  t.after(s.cleanup);
  const doc = s.control.openDocument(fileUri(s, "f.js"), "ab\n");
  await s.api.scanner.idle();
  const diagnostics = diagnosticsOf(s, doc);
  assert.deepEqual(diagnostics.map((d) => d.message), ["unknown-rule (unknown-kind)", "unknown-rule (unicode)"]);
  assert.ok(!JSON.stringify(diagnostics).includes(h.SECRET));
});

test("vsc_1 an untrusted workspace still scans open editors in memory", async (t) => {
  const s = h.setup({ trusted: false });
  t.after(s.cleanup);
  const doc = s.control.openDocument(fileUri(s, "g.js"), `k ${h.SECRET}\n`);
  await s.api.scanner.idle();
  assert.equal(diagnosticsOf(s, doc)[0].message, "aws-access-key-id (secret)");
  s.control.setEditor(doc);
  await s.run("arkguard.copyRedacted");
  assert.equal(s.control.calls.clipboard.length, 1);
  assert.equal(s.records().length, 0);
});

test("vsc_7 unsaved editor text never reaches the program's command line or stdin", async (t) => {
  const s = h.setup({
    plan: [
      { when: ["snapshot", "list"], json: h.snapshotList() },
      { when: ["check"], exit: 2, json: h.checkBody("red") },
      { when: ["snapshot", "create"], unless: ["--confirm"], json: h.createPlan() },
      { when: ["snapshot", "create", "--confirm"], json: h.created() },
      { when: ["rollback"], unless: ["--confirm"], json: h.rollbackPreview() },
      { when: ["rollback", "--confirm"], json: h.rollbackOutcome() },
    ],
  });
  t.after(s.cleanup);
  const doc = s.control.openDocument(fileUri(s, "h.js"), "saved\n");
  const unsaved = `token ghp_ARKGUARDFAKE000000000000000000000000 and ${h.SECRET}\n`;
  s.control.changeDocument(doc, unsaved);
  assert.ok(doc.isDirty);
  s.control.setEditor(doc);
  await s.api.scanner.idle();
  assert.equal(diagnosticsOf(s, doc).length, 2);
  assert.equal(s.records().length, 0, "the editor scan started the program");
  const pickA = (items) => items.find((i) => i.id === h.SNAP_A);
  s.control.answers.quickPick.push(pickA, (items) => items[0], pickA);
  s.control.answers.inputBox.push("");
  s.control.answers.warning.push("Create snapshot", "Roll back");
  for (const id of ["arkguard.checkSinceSnapshot", "arkguard.createSnapshot", "arkguard.rollback", "arkguard.copyRedacted"]) {
    await s.run(id);
  }
  const records = s.records();
  assert.equal(records.length, 7);
  for (const record of records) {
    const seen = JSON.stringify(record);
    assert.ok(!seen.includes("ARKGUARDFAKE"), `the program saw unsaved text: ${seen}`);
    assert.equal(record.stdin, "");
  }
  assert.ok(!s.control.output().includes("ARKGUARDFAKE"));
});

test("vsc_9 copy redacted puts placeholders on the clipboard, never the secret", async (t) => {
  const s = h.setup();
  t.after(s.cleanup);
  const doc = s.control.openDocument(fileUri(s, "i.js"), `line one\nkey ${h.SECRET} end\n`);
  s.control.setEditor(doc, new Selection(1, 0, 1, 4 + h.SECRET.length));
  await s.run("arkguard.copyRedacted");
  assert.equal(s.control.calls.clipboard[0], "key [[ARKGUARD:aws-access-key-id:1]]");
  assert.match(s.control.calls.info.at(-1).message, /Copied the selection with 1 value replaced/);
  s.control.setEditor(doc);
  await s.run("arkguard.copyRedacted");
  assert.equal(s.control.calls.clipboard[1], "line one\nkey [[ARKGUARD:aws-access-key-id:1]] end\n");
  assert.ok(!s.control.calls.clipboard.join("").includes(h.SECRET));
});

test("vsc_9 text that could not be fully checked is not copied", async (t) => {
  const engine = {
    scan: async () => ({ findings: [], truncated: false }),
    checkText: async () => ({ runs: [{ check: "unicode", status: { status: "completed" }, findings: [] }] }),
    redact: async () => ({ text: "withheld", withheld: true, placeholders: [] }),
  };
  const s = h.setup({ engine });
  t.after(s.cleanup);
  const doc = s.control.openDocument(fileUri(s, "j.js"), "x\n");
  s.control.setEditor(doc);
  await s.run("arkguard.copyRedacted");
  assert.equal(s.control.calls.clipboard.length, 0);
  assert.match(s.control.calls.error[0].message, /copied nothing/);
});

test("vsc_9 copy with no open editor says so", async (t) => {
  const s = h.setup();
  t.after(s.cleanup);
  await s.run("arkguard.copyRedacted");
  assert.equal(s.control.calls.clipboard.length, 0);
  assert.match(s.control.calls.info[0].message, /Open a file first/);
});

test("vsc_6 a file over the engine limit is marked as not checked without a popup or turning the status off", async (t) => {
  const calls = { scan: 0, check: 0 };
  const engine = {
    scan: async () => {
      calls.scan += 1;
      return { findings: [], truncated: false };
    },
    checkText: async () => {
      calls.check += 1;
      return { runs: [{ check: "unicode", status: { status: "completed" }, findings: [] }] };
    },
  };
  const s = h.setup({ engine });
  t.after(s.cleanup);
  const { ENGINE_MAX_INPUT_BYTES } = require("../src/settings");
  const big = s.control.openDocument(fileUri(s, "big.txt"), "a".repeat(ENGINE_MAX_INPUT_BYTES));
  const escaped = s.control.openDocument(fileUri(s, "escaped.txt"), "\u0001".repeat(Math.ceil(ENGINE_MAX_INPUT_BYTES / 5)));
  const small = s.control.openDocument(fileUri(s, "small.txt"), "fine\n");
  await s.api.scanner.idle();
  s.control.changeDocument(big, "b".repeat(ENGINE_MAX_INPUT_BYTES + 10));
  await s.api.scanner.idle();
  for (const doc of [big, escaped]) {
    assert.deepEqual(diagnosticsOf(s, doc).map((d) => d.message), ["ArkadianGuard did not check this text: the file is too large for the editor scan"]);
  }
  assert.deepEqual(diagnosticsOf(s, small), []);
  assert.deepEqual(calls, { scan: 1, check: 1 });
  assert.equal(s.control.calls.error.length, 0);
  assert.doesNotMatch(s.api.status.text, /editor scan off/);
});

test("vsc_6 a too-large answer from the engine is per file; other failures are shown once per kind", async (t) => {
  let kind = "too-large";
  const engine = {
    scan: async () => Promise.reject(Object.assign(new Error(`failed as ${kind}`), { kind })),
    checkText: async () => ({ runs: [] }),
  };
  const s = h.setup({ engine });
  t.after(s.cleanup);
  const doc = s.control.openDocument(fileUri(s, "k.js"), "x\n");
  await s.api.scanner.idle();
  assert.equal(diagnosticsOf(s, doc)[0].message, "ArkadianGuard did not check this text: the file is too large for the editor scan");
  assert.equal(s.control.calls.error.length, 0);
  assert.doesNotMatch(s.api.status.text, /editor scan off/);
  kind = "stopped";
  s.control.changeDocument(doc, "y\n");
  await s.api.scanner.idle();
  kind = "refused";
  s.control.changeDocument(doc, "z\n");
  await s.api.scanner.idle();
  s.control.changeDocument(doc, "zz\n");
  await s.api.scanner.idle();
  assert.deepEqual(s.control.calls.error.map((c) => c.message), [
    "ArkadianGuard editor scan failed — failed as stopped",
    "ArkadianGuard editor scan failed — failed as refused",
  ]);
});

test("vsc_6 stale scans do not queue up: one in flight and the newest pending per file", async (t) => {
  const seen = { scan: [], check: [] };
  let release;
  const gate = new Promise((resolve) => (release = resolve));
  const engine = {
    scan: async (text) => {
      seen.scan.push(text);
      if (seen.scan.length === 1) {
        await gate;
      }
      return { findings: [], truncated: false };
    },
    checkText: async (text) => {
      seen.check.push(text);
      return { runs: [{ check: "unicode", status: { status: "completed" }, findings: [] }] };
    },
  };
  const s = h.setup({ engine });
  t.after(s.cleanup);
  const doc = s.control.openDocument(fileUri(s, "l.js"), "v1\n");
  await new Promise((resolve) => setTimeout(resolve, 20));
  for (const text of ["v2\n", "v3\n", "v4\n", "v5\n"]) {
    s.control.changeDocument(doc, text);
    await new Promise((resolve) => setTimeout(resolve, 15));
  }
  await new Promise((resolve) => setTimeout(resolve, 150));
  assert.equal(s.api.scanner.running.size, 1);
  assert.equal(s.api.scanner.queued.size, 1);
  release();
  await s.api.scanner.idle();
  assert.deepEqual(seen.scan, ["v1\n", "v5\n"]);
  assert.deepEqual(seen.check, ["v5\n"]);
  assert.equal(s.api.scanner.running.size, 0);
  assert.equal(s.api.scanner.queued.size, 0);
});

test("vsc_6 closing a file during a scan drops its result and forgets the file once the scan settles", async (t) => {
  let release;
  const gate = new Promise((resolve) => (release = resolve));
  const engine = {
    scan: async () => {
      await gate;
      return { findings: [{ rule_id: "aws-access-key-id", category: "secret", severity: "high", line: 1, start: 0, end: 1 }], truncated: false };
    },
    checkText: async () => ({ runs: [{ check: "unicode", status: { status: "completed" }, findings: [] }] }),
  };
  const s = h.setup({ engine });
  t.after(s.cleanup);
  const doc = s.control.openDocument(fileUri(s, "m.js"), "x\n");
  await new Promise((resolve) => setTimeout(resolve, 20));
  s.control.closeDocument(doc);
  assert.equal(s.api.scanner.closed.size, 1);
  release();
  await s.api.scanner.idle();
  assert.equal(s.api.collection.get(doc.uri), undefined);
  assert.equal(s.api.scanner.closed.size, 0);
  const other = s.control.openDocument(fileUri(s, "n.js"), "y\n");
  s.control.closeDocument(other);
  assert.equal(s.api.scanner.closed.size, 0);
});

test("vsc_6 notebook cells are scanned like files", async (t) => {
  const s = h.setup();
  t.after(s.cleanup);
  const cell = s.control.openDocument(new Uri("vscode-notebook-cell", path.join(s.workspace, "book.ipynb#cell1")), `k = "${h.SECRET}"\n`);
  await s.api.scanner.idle();
  assert.deepEqual(diagnosticsOf(s, cell).map((d) => d.message), ["aws-access-key-id (secret)"]);
});

test("vsc_9 a redact answer that is not an object copies nothing and says so", async (t) => {
  for (const answer of [null, "text", 42, ["x"]]) {
    const engine = { scan: async () => ({ findings: [] }), checkText: async () => ({ runs: [] }), redact: async () => answer };
    const s = h.setup({ engine });
    const doc = s.control.openDocument(fileUri(s, "o.js"), "x\n");
    s.control.setEditor(doc);
    await s.run("arkguard.copyRedacted");
    assert.equal(s.control.calls.clipboard.length, 0);
    assert.match(s.control.calls.error[0].message, /copied nothing: the engine's answer has an unexpected shape/);
    s.cleanup();
  }
  t.diagnostic("null, text, number and list checked");
});

test("vsc_6 level strict leaves a short bare value alone and marks the same value in quotes", async (t) => {
  const s = h.setup();
  t.after(s.cleanup);
  const bare = await s.api.engine.scan("password=hunter2", SCAN_LEVEL);
  assert.deepEqual(bare.findings, []);
  const quoted = await s.api.engine.scan('password = "hunter2"', SCAN_LEVEL);
  assert.equal(quoted.findings.length, 1);
  for (const text of ["password=hunter2", 'password = "hunter2"']) {
    assert.doesNotMatch((await s.api.engine.redact(text, COPY_LEVEL)).text, /hunter2/);
  }
});

test("vsc_6 text and settings files also mark a literal password without quotes, and code files do not", async (t) => {
  const s = h.setup();
  t.after(s.cleanup);
  const line = "host=db\npassword=hunter2\n";
  const rules = async (doc) => {
    await s.api.scanner.idle();
    return diagnosticsOf(s, doc).map((d) => [d.message, d.range.start.line, d.range.start.character]);
  };
  const marked = [["secret-assignment (secret)", 1, 9]];
  assert.deepEqual(await rules(s.control.openDocument(fileUri(s, "notes.txt"), line)), marked);
  assert.deepEqual(await rules(s.control.openDocument(fileUri(s, "App.INI"), line)), marked);
  assert.deepEqual(await rules(s.control.openDocument(fileUri(s, "app.py"), line)), []);
  const draft = s.control.openDocument(new Uri("untitled", "Untitled-1"), line);
  assert.deepEqual(await rules(draft), []);
  draft.languageId = "plaintext";
  s.control.changeDocument(draft, line);
  assert.deepEqual(await rules(draft), marked);
});

test("vsc_6 the editor and the program treat the same file names as text and settings files", () => {
  const source = fs.readFileSync(path.join(h.ARKGUARD_ROOT, "crates", "core", "src", "secrets.rs"), "utf8");
  const list = /const DATA_EXTENSIONS: &\[&str\] = &\[([^\]]*)\]/.exec(source)[1].match(/"([^"]+)"/g).map((name) => JSON.parse(name));
  assert.deepEqual([...DATA_EXTENSIONS].sort(), list.sort());
  for (const [name, level] of [["C:\\x\\.env.local", "data"], ["/x/a.txt/b.js", "strict"], ["x.txt.sh", "strict"], ["txt", "strict"], ["notes.txt. ", "data"], [".env", "data"]]) {
    assert.equal(scanLevelFor({ scheme: "file", name }), level, name);
  }
  assert.equal(scanLevelFor({ scheme: "vscode-notebook-cell", name: "a.txt", languageId: "plaintext" }), "strict");
});
