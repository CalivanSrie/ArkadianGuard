"use strict";

const { test } = require("node:test");
const assert = require("node:assert/strict");
const path = require("node:path");
const h = require("./harness");
const { Selection, Uri } = require("./fake-vscode");
const { nextPlaceholder } = require("../src/quickfix");

function fixesFor(s, doc, diagnostics = s.api.collection.get(doc.uri)) {
  const [{ provider }] = s.control.codeActions;
  return provider.provideCodeActions(doc, undefined, { diagnostics });
}

function choose(s, action) {
  return s.control.handlers.get(action.command.command)(...action.command.arguments);
}

async function opened(t, text, uri) {
  const s = h.setup();
  t.after(s.cleanup);
  const doc = s.control.openDocument(uri ?? Uri.file(path.join(s.workspace, "a.js")), text);
  await s.api.scanner.idle();
  return { s, doc };
}

test("vsc_19 a secret can be replaced by its placeholder, and nothing but the secret changes", async (t) => {
  const { s, doc } = await opened(t, `const key = "${h.SECRET}";\r\nconst other = 1;\r\n`);
  const [replace, copy, ...rest] = fixesFor(s, doc);
  assert.deepEqual(rest, []);
  assert.equal(replace.title, "Replace with [[ARKGUARD:aws-access-key-id:1]]");
  assert.equal(replace.kind, "quickfix");
  assert.ok(!JSON.stringify([replace, copy]).includes(h.SECRET));
  assert.equal(s.control.calls.applied.length, 0);
  await choose(s, replace);
  assert.equal(doc.getText(), 'const key = "[[ARKGUARD:aws-access-key-id:1]]";\r\nconst other = 1;\r\n');
  await s.api.scanner.idle();
  assert.deepEqual(s.api.collection.get(doc.uri), []);
  assert.deepEqual(s.control.allMessages(), []);
});

test("vsc_19 the copy in the light bulb takes the whole file, also when the secret is selected, and says cell in a notebook", async (t) => {
  const text = `const key = "${h.SECRET}";\nconst other = 1;\n`;
  const { s, doc } = await opened(t, text);
  const copy = fixesFor(s, doc).at(-1);
  assert.equal(copy.title, "Copy the whole file, redacted");
  s.control.setEditor(doc, new Selection(0, 13, 0, 13 + h.SECRET.length));
  await choose(s, copy);
  assert.deepEqual(s.control.calls.clipboard, ['const key = "[[ARKGUARD:aws-access-key-id:1]]";\nconst other = 1;\n']);
  assert.match(s.control.calls.info[0].message, /^Copied the file with 1 value/);
  const cell = s.control.openDocument(new Uri("vscode-notebook-cell", path.join(s.workspace, "n.ipynb")), text);
  await s.api.scanner.idle();
  const copyCell = fixesFor(s, cell).at(-1);
  assert.equal(copyCell.title, "Copy the whole cell, redacted");
  s.control.setEditor(cell);
  await choose(s, copyCell);
  assert.match(s.control.calls.info[1].message, /^Copied the cell with 1 value/);
});

test("vsc_19 the fix is offered for the schemes that are scanned, and nothing is changed without a click", async (t) => {
  const { s, doc } = await opened(t, `k ${h.SECRET}\n`);
  const [{ selector, metadata }] = s.control.codeActions;
  assert.deepEqual(selector.map((f) => f.scheme).sort(), ["file", "untitled", "vscode-notebook-cell"]);
  assert.deepEqual(metadata.providedCodeActionKinds, ["quickfix"]);
  assert.equal(doc.version, 1);
  assert.equal(s.control.calls.clipboard.length, 0);
});

test("vsc_19 a fix chosen after the text changed replaces nothing and says so", async (t) => {
  const { s, doc } = await opened(t, `k ${h.SECRET}\n`);
  const [replace] = fixesFor(s, doc);
  s.control.changeDocument(doc, `an AI wrote a new first line\nk ${h.SECRET}\n`);
  await choose(s, replace);
  await s.api.scanner.idle();
  await choose(s, replace);
  assert.equal(doc.getText(), `an AI wrote a new first line\nk ${h.SECRET}\n`);
  assert.equal(s.control.calls.applied.length, 0);
  assert.equal(s.control.calls.warning.length, 2);
  assert.match(s.control.calls.warning[0].message, /replaced nothing, because this place is not as it was at the last check/);
});

test("vsc_19 a result of a file that was closed is never used for the same file opened again", async (t) => {
  const gates = [];
  const engine = {
    scan: () => new Promise((resolve) => gates.push(resolve)),
    checkText: async () => ({ runs: [{ check: "unicode", status: { status: "completed" }, findings: [] }] }),
  };
  const found = { findings: [{ rule_id: "jwt", category: "secret", severity: "high", line: 1, start: 0, end: 8 }], truncated: false };
  const s = h.setup({ engine });
  t.after(s.cleanup);
  const uri = Uri.file(path.join(s.workspace, "a.js"));
  const first = s.control.openDocument(uri, "eyJ.a.b= 1;\n");
  while (gates.length < 1) {
    await new Promise((resolve) => setTimeout(resolve, 5));
  }
  s.control.closeDocument(first);
  const again = s.control.openDocument(uri, "let keep = 1;\n");
  gates[0](found);
  while (gates.length < 2) {
    await new Promise((resolve) => setTimeout(resolve, 5));
  }
  assert.equal(again.version, first.version);
  assert.equal(s.api.collection.get(uri), undefined);
  assert.equal(s.api.scanner.stateOf(again).state, "waiting");
  const range = { start: { line: 0, character: 0 }, end: { line: 0, character: 8 } };
  await s.control.handlers.get("arkguard.replaceFinding")({ uri, version: 1, rule: "jwt", range });
  assert.equal(again.getText(), "let keep = 1;\n");
  gates[1]({ findings: [], truncated: false });
  await s.api.scanner.idle();
  assert.deepEqual(s.api.collection.get(uri), []);
  assert.equal(s.api.scanner.stateOf(again).state, "done");
});

test("vsc_19 a call from elsewhere replaces only what the last scan found", async (t) => {
  const { s, doc } = await opened(t, `k ${h.SECRET} rest\n`);
  const [{ command }] = fixesFor(s, doc);
  const [asked] = command.arguments;
  const run = (change) => s.control.handlers.get(command.command)(change === undefined ? undefined : { ...asked, ...change });
  await run(undefined);
  await run({ rule: "email-address" });
  await run({ range: {} });
  await run({ range: { start: { line: 0, character: 0 }, end: { line: 0, character: 5 } } });
  await run({ uri: Uri.file(path.join(s.workspace, "other.js")) });
  assert.equal(s.control.calls.applied.length, 0);
  assert.equal(doc.version, 1);
});

test("vsc_19 no fix is offered for text that changed after the scan, for hidden characters or for another tool", async (t) => {
  const { s, doc } = await opened(t, `k ${h.SECRET}\nlet x = 1;\u202e hi\n`);
  const all = s.api.collection.get(doc.uri);
  const hidden = all.filter((d) => d.code === "hidden-unicode");
  assert.equal(hidden.length, 1);
  assert.deepEqual(fixesFor(s, doc, hidden), []);
  assert.deepEqual(fixesFor(s, doc, all.map((d) => ({ ...d, source: "another tool" }))), []);
  assert.deepEqual(fixesFor(s, doc, []), []);
  doc.setText(`moved k ${h.SECRET}\n`);
  assert.deepEqual(fixesFor(s, doc, all), []);
});

test("vsc_19 a finding whose place is not exact is not replaced", async (t) => {
  const engine = {
    scan: async () => ({ findings: [{ rule_id: "aws-access-key-id", category: "secret", severity: "high", line: 1 }], truncated: false }),
    checkText: async () => ({ runs: [{ check: "unicode", status: { status: "completed" }, findings: [] }] }),
  };
  const s = h.setup({ engine });
  t.after(s.cleanup);
  const doc = s.control.openDocument(Uri.file(path.join(s.workspace, "a.js")), "whole line that must stay\n");
  await s.api.scanner.idle();
  assert.equal(s.api.collection.get(doc.uri).length, 1);
  assert.deepEqual(fixesFor(s, doc), []);
});

test("vsc_19 placeholders are numbered after the ones already in the text", () => {
  assert.equal(nextPlaceholder("", "jwt"), "[[ARKGUARD:jwt:1]]");
  assert.equal(nextPlaceholder("[[ARKGUARD:jwt:2]] [[ARKGUARD:npm-token:9]] [[ARKGUARD:jwt:1]]", "jwt"), "[[ARKGUARD:jwt:3]]");
  assert.equal(nextPlaceholder(`[[ARKGUARD:jwt:${"9".repeat(25)}]] [[ARKGUARD:jwt:4]]`, "jwt"), "[[ARKGUARD:jwt:5]]");
});
