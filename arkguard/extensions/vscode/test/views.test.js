"use strict";

const { test } = require("node:test");
const assert = require("node:assert/strict");
const path = require("node:path");
const h = require("./harness");
const { Uri } = require("./fake-vscode");

const FINDINGS = "arkguard.findings";
const SNAPSHOTS = "arkguard.snapshots";
const TWO = `const key = "${h.SECRET}";\nlet x = 1;\u202e hi\n`;
const CLEAN = "Nothing found. Checked: open files of this computer, unsaved editors and notebook cells.";
const LIST = { when: ["snapshot", "list"], json: h.snapshotList() };

function ready(t, options) {
  const s = h.setup(options);
  t.after(s.cleanup);
  return s;
}

function open(s, name, text) {
  return s.control.openDocument(Uri.file(path.join(s.workspace, name)), text);
}

function viewOf(s, id) {
  return s.control.views.get(id);
}

test("vsc_18 the status bar counts the findings of the file in front and stays quiet when there are none", async (t) => {
  const s = ready(t);
  assert.equal(s.api.status.text, "$(shield) ArkadianGuard");
  assert.equal(s.api.status.command, "arkguard.findings.focus");
  assert.equal(s.api.status.backgroundColor, undefined);
  const bad = open(s, "bad.js", TWO);
  const clean = open(s, "clean.js", "let a = 1;\n");
  await s.api.scanner.idle();
  assert.equal(s.api.status.text, "$(shield) ArkadianGuard");
  s.control.setEditor(bad);
  assert.equal(s.api.status.text, "$(warning) ArkadianGuard: 2");
  assert.match(s.api.status.tooltip, /^2 findings in this file\. Click to see them\.$/);
  assert.equal(s.api.status.accessibilityInformation.label, "ArkadianGuard: 2. 2 findings in this file. Click to see them.");
  s.control.setEditor(clean);
  assert.equal(s.api.status.text, "$(shield) ArkadianGuard");
  s.control.setEditor(bad);
  s.control.changeDocument(bad, "let a = 1;\n");
  await s.api.scanner.idle();
  assert.equal(s.api.status.text, "$(shield) ArkadianGuard");
  assert.deepEqual(s.control.allMessages(), []);
});

test("vsc_18 a file that was not checked is never shown as clean", async (t) => {
  const engine = {
    scan: async () => {
      throw Object.assign(new Error("too large"), { kind: "too-large" });
    },
    checkText: async () => ({ runs: [] }),
  };
  const s = ready(t, { engine });
  const doc = open(s, "big.js", "x\n");
  await s.api.scanner.idle();
  s.control.setEditor(doc);
  assert.equal(s.api.status.text, "$(question) ArkadianGuard: not checked");
  assert.match(s.api.status.tooltip, /did not check this text/);
  assert.equal(viewOf(s, FINDINGS).message, undefined);
  const [file] = await s.control.tree(FINDINGS);
  const [unread] = await s.control.tree(FINDINGS, file.node);
  assert.equal(unread.item.label, "Not checked");
  assert.equal(viewOf(s, FINDINGS).badge, undefined);
});

test("vsc_18 the findings view lists file, kind, rule and line, never the value, and a click goes to the place", async (t) => {
  const s = ready(t);
  assert.match(viewOf(s, FINDINGS).message, /^Open a file: /);
  open(s, "clean.js", "let a = 1;\n");
  await s.api.scanner.idle();
  assert.equal(viewOf(s, FINDINGS).message, CLEAN);
  assert.equal(viewOf(s, FINDINGS).badge, undefined);
  const bad = open(s, path.join("src", "bad.js"), TWO);
  await s.api.scanner.idle();
  assert.equal(viewOf(s, FINDINGS).message, undefined);
  assert.deepEqual(viewOf(s, FINDINGS).badge, { value: 2, tooltip: "2 findings in the open files" });
  const files = await s.control.tree(FINDINGS);
  assert.equal(files.length, 1);
  assert.equal(files[0].item.resourceUri, bad.uri);
  assert.equal(files[0].item.description, "src");
  const found = await s.control.tree(FINDINGS, files[0].node);
  assert.deepEqual(
    found.map(({ item }) => [item.label, item.description, item.iconPath.id, item.iconPath.color.id]),
    [
      ["Secret", "aws-access-key-id · line 1", "error", "problemsErrorIcon.foreground"],
      ["Hidden or look-alike characters", "hidden-unicode · line 2", "error", "problemsErrorIcon.foreground"],
    ],
  );
  assert.deepEqual(
    [...files, ...found].map(({ item }) => item.accessibilityInformation.label),
    ["bad.js, src, 2 findings", "Secret, aws-access-key-id · line 1", "Hidden or look-alike characters, hidden-unicode · line 2"],
  );
  assert.equal(new Set([...files, ...found].map(({ item }) => item.id)).size, 3);
  const everything = JSON.stringify([...files, ...found].map(({ item }) => item));
  for (const leaked of [h.SECRET, "ARKGUARDFAKE", "\u202e", "key ="]) {
    assert.ok(!everything.includes(leaked), `the view holds ${JSON.stringify(leaked)}`);
  }
  const { command, arguments: args } = found[0].item.command;
  await s.control.handlers.get(command)(...args);
  assert.equal(s.control.calls.shown[0].uri, bad.uri);
  assert.deepEqual([s.control.calls.shown[0].options.selection.start.line, s.control.calls.shown[0].options.selection.start.character], [0, 13]);
  s.control.closeDocument(bad);
  assert.deepEqual(await s.control.tree(FINDINGS), []);
  assert.equal(viewOf(s, FINDINGS).message, CLEAN);
});

test("vsc_18 the findings view says so when the engine is off, and a notebook cell has no broken link", async (t) => {
  const engine = {
    scan: async () => {
      throw Object.assign(new Error("gone"), { kind: "load" });
    },
    checkText: async () => ({ runs: [] }),
  };
  const off = ready(t, { engine });
  open(off, "a.js", "x\n");
  await off.api.scanner.idle();
  assert.match(viewOf(off, FINDINGS).message, /^The editor scan is off/);
  const s = ready(t);
  const cell = s.control.openDocument(new Uri("vscode-notebook-cell", path.join(s.workspace, "n.ipynb")), `k = "${h.SECRET}"\n`);
  await s.api.scanner.idle();
  const [file] = await s.control.tree(FINDINGS);
  assert.equal(file.node.result.uri, cell.uri);
  assert.equal(file.item.description, "notebook cell");
  const [finding] = await s.control.tree(FINDINGS, file.node);
  assert.equal(finding.item.command, undefined);
  assert.match(finding.item.tooltip, /Open the notebook/);
});

test("vsc_18 a place that cannot be opened is said once, and a call without a place does nothing", async (t) => {
  const s = ready(t);
  await s.control.handlers.get("arkguard.openPlace")(Uri.file(path.join(s.workspace, "x.gone")), {});
  assert.match(s.control.calls.warning[0].message, /could not open this file as text/);
  await s.control.handlers.get("arkguard.openPlace")();
  assert.equal(s.control.calls.shown.length, 1);
});

test("vsc_18 the program starts only when the snapshot view is shown, never in an untrusted workspace or on another system", async (t) => {
  const s = ready(t, { plan: [LIST] });
  assert.equal(s.records().length, 0);
  assert.equal((await s.control.tree(SNAPSHOTS)).length, 2);
  assert.equal(s.records().length, 1);
  for (const [options, said] of [
    [{ trusted: false }, /untrusted workspace/],
    [{ platform: "linux" }, /Windows only/],
    [{ folders: [] }, /^Open a folder/],
  ]) {
    const none = ready(t, { plan: [LIST], ...options });
    assert.match(viewOf(none, SNAPSHOTS).message, said);
    assert.deepEqual(await none.control.tree(SNAPSHOTS), []);
    assert.equal(none.records().length, 0);
  }
  const later = ready(t, { plan: [LIST], trusted: false });
  later.control.grantTrust();
  assert.equal(viewOf(later, SNAPSHOTS).message, undefined);
  assert.equal((await later.control.tree(SNAPSHOTS)).length, 2);
});

test("vsc_18 snapshots are listed newest first, and an incomplete one offers no rollback", async (t) => {
  const json = h.snapshotList();
  json.snapshots[0].truncated = true;
  const s = ready(t, { plan: [{ when: ["snapshot", "list"], json }] });
  const rows = await s.control.tree(SNAPSHOTS);
  assert.deepEqual(rows.map(({ item }) => [item.label, item.contextValue]), [
    ["label 1", "snapshot.whole"],
    ["label 0", "snapshot.incomplete"],
  ]);
  assert.match(rows[1].item.description, /^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d · incomplete$/);
  assert.match(rows[0].item.tooltip, new RegExp(`^Snapshot ${h.SNAP_B}\n`));
  assert.ok(rows.every(({ item }) => item.command === undefined));
});

test("vsc_18 check and rollback from a row use that snapshot and still ask everything else", async (t) => {
  const s = ready(t, {
    plan: [
      LIST,
      { when: ["check"], exit: 2, json: h.checkBody() },
      { when: ["rollback"], json: h.rollbackPreview() },
    ],
  });
  const [newest] = await s.control.tree(SNAPSHOTS);
  s.control.answers.quickPick.push((items) => items[0]);
  await s.control.handlers.get("arkguard.checkSinceSnapshot")(newest.node);
  assert.equal(s.control.calls.quickPick.length, 1);
  assert.equal(s.control.calls.quickPick[0].options.placeHolder, "Where was the AI meant to make changes?");
  const checked = s.records().map((r) => r.argv).find((a) => a[0] === "check");
  assert.equal(checked[checked.indexOf("--since") + 1], h.SNAP_B);
  await s.control.handlers.get("arkguard.rollback")(newest.node);
  assert.equal(s.control.calls.warning.at(-1).rest[0].modal, true);
  const rolled = s.records().map((r) => r.argv).filter((a) => a[0] === "rollback");
  assert.deepEqual(rolled.map((a) => a[1]), [h.SNAP_B]);
  assert.ok(rolled.every((a) => !a.includes("--confirm")));
});

test("vsc_18 a row that names another folder or no snapshot id is not used", async (t) => {
  const s = ready(t, { plan: [LIST] });
  for (const chosen of [{ folder: path.resolve("elsewhere"), id: h.SNAP_A }, { folder: s.workspace, id: "--confirm" }, "text", {}]) {
    await s.control.handlers.get("arkguard.rollback")(chosen);
  }
  assert.equal(s.control.calls.quickPick.length, 4);
  assert.ok(s.records().every((r) => r.argv[0] === "snapshot"));
});

test("vsc_18 the last check stays in the view with its color in words, its reasons and the time", async (t) => {
  const s = ready(t, { plan: [LIST, { when: ["check"], exit: 2, json: h.checkBody() }] });
  const refreshed = [];
  viewOf(s, SNAPSHOTS).options.treeDataProvider.onDidChangeTreeData(() => refreshed.push(1));
  s.control.answers.quickPick.push((items) => items[0], (items) => items[0]);
  await s.run("arkguard.checkSinceSnapshot");
  assert.equal(refreshed.length, 1);
  const [last, ...rest] = await s.control.tree(SNAPSHOTS);
  assert.equal(rest.length, 2);
  assert.equal(last.item.label, "Last check: red");
  assert.deepEqual([last.item.iconPath.id, last.item.iconPath.color.id], ["error", "problemsErrorIcon.foreground"]);
  assert.match(last.item.tooltip, new RegExp(`red summary\nCompared with snapshot ${h.SNAP_A} at .*Changes made after that are not in this result\\.`));
  const reasons = await s.control.tree(SNAPSHOTS, last.node);
  assert.deepEqual(reasons.map(({ item }) => [item.label, item.description]), [
    ["src/config.js:7", "secret found"],
    ["deps check skipped", undefined],
  ]);
  const { command, arguments: args } = reasons[0].item.command;
  await s.control.handlers.get(command)(...args);
  assert.equal(s.control.calls.shown[0].uri.fsPath, path.join(s.workspace, "src", "config.js"));
  assert.equal(s.control.calls.shown[0].options.selection.start.line, 6);
  assert.equal(reasons[1].item.command, undefined);
});

test("vsc_18 a list that cannot be read is a row, not a message, and terms not accepted lead to the terms", async (t) => {
  const broken = ready(t, { plan: [{ when: ["snapshot", "list"], raw: "not json" }] });
  const [problem] = await broken.control.tree(SNAPSHOTS);
  assert.equal(problem.item.label, "The snapshots could not be read");
  assert.ok(problem.item.description.length > 0);
  assert.deepEqual(broken.control.allMessages(), []);
  const terms = ready(t, { plan: [{ when: ["snapshot", "list"], ...h.TERMS }, { when: ["setup"], json: { terms: "done-now" } }] });
  const [row] = await terms.control.tree(SNAPSHOTS);
  assert.equal(row.item.label, "Read and accept the terms first");
  assert.deepEqual(terms.control.allMessages(), []);
  assert.equal(terms.records().length, 1);
  await terms.control.handlers.get(row.item.command.command)();
  assert.equal(terms.records().at(-1).argv[0], "setup");
  assert.match(terms.control.calls.info[0].message, /terms are accepted/);
});

test("vsc_18 an interrupted job is shown, and its command is written to the output once", async (t) => {
  const json = { ...h.snapshotList(), interrupted: { op: "rollback" } };
  const s = ready(t, { plan: [{ when: ["snapshot", "list"], json }] });
  const [first] = await s.control.tree(SNAPSHOTS);
  await s.control.tree(SNAPSHOTS);
  assert.equal(first.item.label, "An interrupted job is waiting");
  assert.equal(s.control.output().split("In a PowerShell window:").length, 2);
});

test("vsc_18 the list waits for a write that is running, so a job in progress is not called interrupted", async (t) => {
  const s = ready(t, {
    plan: [
      { when: ["--confirm"], json: h.created(), sleepMs: 300, noteEnd: true },
      { when: ["snapshot", "create"], json: h.createPlan() },
      LIST,
    ],
  });
  let changes = 0;
  viewOf(s, SNAPSHOTS).options.treeDataProvider.onDidChangeTreeData(() => (changes += 1));
  s.control.answers.inputBox.push("x");
  s.control.answers.warning.push("Create snapshot");
  const creating = s.run("arkguard.createSnapshot");
  while (!s.records().some((r) => r.argv.includes("--confirm"))) {
    await new Promise((resolve) => setTimeout(resolve, 5));
  }
  const rows = s.control.tree(SNAPSHOTS);
  await creating;
  assert.equal((await rows).length, 2);
  assert.ok(changes >= 1);
  assert.deepEqual(s.records().map((r) => r.argv.slice(0, 2).join(" ")), ["snapshot create", "snapshot create", "ended snapshot", "snapshot list"]);
});

test("vsc_18 a notebook counts the findings of all its cells, and its rows keep the editor's own cell names", async (t) => {
  const s = ready(t);
  const book = path.join(s.workspace, "n.ipynb");
  const cells = [`a = "${h.SECRET}"\n`, "b = 1\n", `c = "${h.SECRET}"\n`].map((text, i) => {
    const uri = new Uri("vscode-notebook-cell", book);
    uri.toString = () => `vscode-notebook-cell:${book}#${i}`;
    return s.control.openDocument(uri, text);
  });
  s.control.setNotebook(cells);
  assert.equal(s.api.status.text, "$(sync) ArkadianGuard");
  await s.api.scanner.idle();
  assert.equal(s.api.status.text, "$(warning) ArkadianGuard: 2");
  assert.match(s.api.status.tooltip, /^2 findings in this notebook\./);
  s.control.setEditor(cells[1]);
  assert.equal(s.api.status.text, "$(warning) ArkadianGuard: 2");
  const rows = await s.control.tree(FINDINGS);
  assert.deepEqual(rows.map(({ item }) => [item.label, item.resourceUri, item.accessibilityInformation]), [
    [undefined, cells[0].uri, undefined],
    [undefined, cells[2].uri, undefined],
  ]);
  s.control.setNotebook(undefined);
  s.control.setEditor(open(s, "clean.js", "let a = 1;\n"));
  await s.api.scanner.idle();
  assert.equal(s.api.status.text, "$(shield) ArkadianGuard");
});

test("vsc_18 a click into the output does not change what the status says about the file", async (t) => {
  const s = ready(t);
  const bad = open(s, "bad.js", TWO);
  await s.api.scanner.idle();
  s.control.setEditor(bad);
  s.control.setEditor(s.control.openDocument(new Uri("output", "ArkadianGuard"), "text\n"));
  assert.equal(s.api.status.text, "$(warning) ArkadianGuard: 2");
  s.control.closeDocument(bad);
  assert.equal(s.api.status.text, "$(shield) ArkadianGuard");
  assert.match(s.api.status.tooltip, /^Checked are open files of this computer/);
});

test("vsc_18 an unsaved text is named by the editor's own number, never by its first line", async (t) => {
  const s = ready(t);
  s.control.openDocument(new Uri("untitled", "Untitled-1"), `${h.SECRET}\n`);
  await s.api.scanner.idle();
  const [file] = await s.control.tree(FINDINGS);
  assert.equal(file.item.label, "Untitled-1");
  assert.ok(!JSON.stringify(file.item).includes("ARKGUARDFAKE"));
});

test("vsc_18 text that is not checked, or not checked yet, never looks clean", async (t) => {
  const s = ready(t);
  for (const scheme of ["vscode-vfs", "git"]) {
    s.control.setEditor(s.control.openDocument(new Uri(scheme, "/repo/a.js"), `k ${h.SECRET}\n`));
    assert.equal(s.api.status.text, "$(circle-slash) ArkadianGuard: not checked", scheme);
    assert.match(s.api.status.tooltip, /This kind of document is not checked/);
  }
  const doc = open(s, "a.js", "let a = 1;\n");
  s.control.setEditor(doc);
  assert.equal(s.api.status.text, "$(sync) ArkadianGuard");
  assert.match(s.api.status.tooltip, /^Checking the newest text\./);
  assert.equal(viewOf(s, FINDINGS).message, "Checking the open files.");
  await s.api.scanner.idle();
  assert.equal(s.api.status.text, "$(shield) ArkadianGuard");
  assert.match(viewOf(s, FINDINGS).message, /^Nothing found\. Checked: open files of this computer/);
  s.control.changeDocument(doc, `let a = "${h.SECRET}";\n`);
  assert.equal(s.api.status.text, "$(sync) ArkadianGuard");
  assert.equal(viewOf(s, FINDINGS).message, "Checking the open files.");
  await s.api.scanner.idle();
  assert.equal(s.api.status.text, "$(warning) ArkadianGuard: 1");
  s.control.changeDocument(doc, "let a = 1;\n");
  assert.equal(s.api.status.text, "$(warning) ArkadianGuard: 1");
  assert.match(s.api.status.tooltip, /Checking the newest text\.$/);
  await s.api.scanner.idle();
  s.control.setEditor(undefined);
  assert.equal(s.api.status.text, "$(shield) ArkadianGuard");
});

test("vsc_18 several folders each get their own list", async (t) => {
  const s = ready(t, { plan: [LIST], folders: [path.resolve("one"), path.resolve("two")] });
  const folders = await s.control.tree(SNAPSHOTS);
  assert.deepEqual(folders.map(({ item }) => item.label), ["one", "two"]);
  assert.equal(s.records().length, 0);
  const rows = await s.control.tree(SNAPSHOTS, folders[1].node);
  assert.equal(rows[0].node.folder, path.resolve("two"));
});

test("vsc_18 what the extension holds is given back when it is switched off", () => {
  const s = h.setup();
  s.cleanup();
  assert.ok(viewOf(s, FINDINGS).disposed && viewOf(s, SNAPSHOTS).disposed);
});
