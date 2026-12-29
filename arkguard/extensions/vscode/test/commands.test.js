"use strict";

const { test } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const h = require("./harness");

const pickA = (items) => items.find((i) => i.id === h.SNAP_A);
const anywhere = (items) => items.find((i) => i.whole === true);
const somewhere = (items) => items.find((i) => i.whole === false);
const ANYWHERE = "--scope=**:add,modify,delete,rename";

function argsOf(record) {
  const i = record.argv.indexOf("--workspace");
  return record.argv.slice(0, i);
}

test("vsc_1 an untrusted workspace never starts the arkguard program and says why", async (t) => {
  const s = h.setup({ trusted: false, plan: [{ when: ["snapshot", "list"], json: h.snapshotList() }] });
  t.after(s.cleanup);
  s.control.answers.quickPick.push(pickA, pickA);
  s.control.answers.inputBox.push("");
  s.control.answers.warning.push("Create snapshot", "Roll back");
  for (const id of ["arkguard.checkSinceSnapshot", "arkguard.createSnapshot", "arkguard.rollback"]) {
    await s.run(id);
  }
  assert.equal(s.records().length, 0);
  assert.equal(s.control.calls.warning.length, 3);
  for (const call of s.control.calls.warning) {
    assert.match(call.message, /untrusted workspace/);
    assert.equal(call.rest.length, 0);
  }
  assert.match(s.api.status.text, /editor scan only/);
  assert.match(s.control.output(), /Untrusted workspace: only the in-memory editor scan is on/);
});

for (const platform of ["linux", "darwin"]) {
  test(`plat_1 on ${platform} no command starts the arkguard program and each says it needs Windows`, async (t) => {
    const s = h.setup({ platform, plan: [{ when: ["snapshot", "list"], json: h.snapshotList() }] });
    t.after(s.cleanup);
    for (const id of ["arkguard.checkSinceSnapshot", "arkguard.createSnapshot", "arkguard.rollback"]) {
      await s.run(id);
    }
    assert.equal(s.records().length, 0);
    assert.equal(s.control.calls.warning.length, 3);
    for (const call of s.control.calls.warning) {
      assert.match(call.message, /runs on Windows only for now/);
      assert.match(call.message, /in-editor scan and Copy redacted text work/);
      assert.equal(call.rest.length, 0);
    }
    assert.equal(s.control.calls.quickPick.length, 0);
    assert.match(s.api.status.text, /editor scan only/);
    assert.match(s.api.status.tooltip, /Windows only for now/);
    assert.match(s.control.output(), /runs on Windows only for now/);
  });
}

test("plat_1 on win32 the commands still run the program", async (t) => {
  const s = h.setup({ platform: "win32", plan: [{ when: ["snapshot", "list"], json: h.snapshotList([]) }] });
  t.after(s.cleanup);
  await s.run("arkguard.checkSinceSnapshot");
  assert.deepEqual(argsOf(s.records()[0]), ["snapshot", "list"]);
  assert.equal(s.control.calls.warning.length, 0);
  assert.doesNotMatch(s.api.status.text, /editor scan only/);
  assert.doesNotMatch(s.control.output(), /Windows only/);
});

test("plat_1 a platform refusal from the program is shown as its own message", async (t) => {
  const s = h.setup({ plan: [h.PLATFORM] });
  t.after(s.cleanup);
  await s.run("arkguard.checkSinceSnapshot");
  const [error] = s.control.calls.error;
  assert.match(error.message, /Check AI changes failed — ArkadianGuard's program runs on Windows only for now/);
  assert.doesNotMatch(error.message, /exit 77/);
});

test("vsc_1 trusting the workspace later lets the commands run the program", async (t) => {
  const s = h.setup({ trusted: false, plan: [{ when: ["snapshot", "list"], json: h.snapshotList([]) }] });
  t.after(s.cleanup);
  await s.run("arkguard.checkSinceSnapshot");
  assert.equal(s.records().length, 0);
  s.control.grantTrust();
  assert.doesNotMatch(s.api.status.text, /editor scan only/);
  await s.run("arkguard.checkSinceSnapshot");
  assert.deepEqual(argsOf(s.records()[0]), ["snapshot", "list"]);
  assert.match(s.control.calls.info[0].message, /no snapshots of this folder yet/);
});

test("vsc_3 arguments reach the program exactly as given, with no shell, started in the program's own folder", async (t) => {
  const s = h.setup({ plan: [{ when: ["snapshot", "list"], json: h.snapshotList([]) }] });
  t.after(s.cleanup);
  await s.run("arkguard.rollback");
  const [record] = s.records();
  assert.deepEqual(record.argv, ["snapshot", "list", "--workspace", s.workspace, "--json"]);
  assert.equal(path.resolve(record.cwd), path.resolve(path.dirname(process.execPath)));
  assert.equal(record.stdin, "");
});

test("vsc_4 snapshot create previews, asks in a modal, then confirms with the preview's plan id", async (t) => {
  const s = h.setup({
    plan: [
      { when: ["snapshot", "create", "--confirm", h.PLAN_ID], json: h.created() },
      { when: ["snapshot", "create"], unless: ["--confirm"], json: h.createPlan() },
    ],
  });
  t.after(s.cleanup);
  s.control.answers.inputBox.push("--before AI");
  s.control.answers.warning.push("Create snapshot");
  await s.run("arkguard.createSnapshot");
  const records = s.records();
  assert.equal(records.length, 2);
  assert.deepEqual(argsOf(records[0]), ["snapshot", "create", "--label=--before AI"]);
  assert.deepEqual(argsOf(records[1]), ["snapshot", "create", "--label=--before AI", "--confirm", h.PLAN_ID]);
  const modal = s.control.calls.warning.find((c) => c.rest[0] && c.rest[0].modal);
  assert.ok(modal, "a modal was shown");
  assert.match(modal.rest[0].detail, /2 files .* will be kept/);
  assert.match(modal.rest[0].detail, /\.env — a secret file by its name \(dotenv\), so no copy is kept/);
  assert.equal(modal.rest[1], "Create snapshot");
  assert.match(s.control.output(), /Snapshot preview for/);
  assert.match(s.control.calls.info.at(-1).message, new RegExp(`snapshot ${h.SNAP_A} created`));
});

test("vsc_4 cancelling the snapshot modal runs no confirm", async (t) => {
  const s = h.setup({ plan: [{ when: ["snapshot", "create"], unless: ["--confirm"], json: h.createPlan() }] });
  t.after(s.cleanup);
  s.control.answers.inputBox.push("");
  s.control.answers.warning.push(undefined);
  await s.run("arkguard.createSnapshot");
  const records = s.records();
  assert.equal(records.length, 1);
  assert.ok(!records[0].argv.includes("--confirm"));
  assert.deepEqual(argsOf(records[0]), ["snapshot", "create", "--label=created in the editor"]);
  assert.match(s.control.output(), /Snapshot not created: cancelled/);
});

test("vsc_4 escaping the label box runs nothing", async (t) => {
  const s = h.setup({ plan: [] });
  t.after(s.cleanup);
  s.control.answers.inputBox.push(undefined);
  await s.run("arkguard.createSnapshot");
  assert.equal(s.records().length, 0);
});

test("vsc_4 rollback previews, asks in a modal, then confirms with the plan id", async (t) => {
  const s = h.setup({
    plan: [
      { when: ["snapshot", "list"], json: h.snapshotList() },
      { when: ["rollback", h.SNAP_A, "--confirm", h.PLAN_ID], json: h.rollbackOutcome() },
      { when: ["rollback", h.SNAP_A], unless: ["--confirm"], json: h.rollbackPreview() },
    ],
  });
  t.after(s.cleanup);
  s.control.answers.quickPick.push(pickA);
  s.control.answers.warning.push("Roll back");
  await s.run("arkguard.rollback");
  const records = s.records().map(argsOf);
  assert.deepEqual(records, [
    ["snapshot", "list"],
    ["rollback", h.SNAP_A],
    ["rollback", h.SNAP_A, "--confirm", h.PLAN_ID],
  ]);
  const modal = s.control.calls.warning.find((c) => c.rest[0] && c.rest[0].modal);
  assert.match(modal.rest[0].detail, /Files to create: 1 · overwrite: 1 · delete: 1\./);
  assert.match(modal.rest[0].detail, /src\/ai-added\.js/);
  assert.match(s.control.calls.info.at(-1).message, /rolled .* back to snapshot/);
});

test("vsc_4 cancelling the rollback modal runs no confirm", async (t) => {
  const s = h.setup({
    plan: [
      { when: ["snapshot", "list"], json: h.snapshotList() },
      { when: ["rollback"], unless: ["--confirm"], json: h.rollbackPreview() },
    ],
  });
  t.after(s.cleanup);
  s.control.answers.quickPick.push(pickA);
  s.control.answers.warning.push(undefined);
  await s.run("arkguard.rollback");
  assert.ok(s.records().every((r) => !r.argv.includes("--confirm")));
  assert.equal(s.records().length, 2);
  assert.match(s.control.output(), /Rollback not done: cancelled/);
});

test("vsc_4 a rollback the program refuses offers no confirm", async (t) => {
  const s = h.setup({
    plan: [
      { when: ["snapshot", "list"], json: h.snapshotList() },
      { when: ["rollback"], unless: ["--confirm"], exit: 77, json: h.rollbackPreview({ allowed: false }) },
    ],
  });
  t.after(s.cleanup);
  s.control.answers.quickPick.push(pickA);
  s.control.answers.warning.push("Roll back");
  await s.run("arkguard.rollback");
  assert.equal(s.records().length, 2);
  assert.ok(!s.control.calls.warning.some((c) => c.rest[0] && c.rest[0].modal));
  assert.match(s.control.calls.error[0].message, /refuses this rollback now/);
});

test("vsc_4 an empty rollback plan asks nothing and writes nothing", async (t) => {
  const s = h.setup({
    plan: [
      { when: ["snapshot", "list"], json: h.snapshotList() },
      { when: ["rollback"], unless: ["--confirm"], json: h.rollbackPreview({ empty: true }) },
    ],
  });
  t.after(s.cleanup);
  s.control.answers.quickPick.push(pickA);
  s.control.answers.warning.push("Roll back");
  await s.run("arkguard.rollback");
  assert.equal(s.records().length, 2);
  assert.ok(!s.control.calls.warning.some((c) => c.rest[0] && c.rest[0].modal));
  assert.match(s.control.calls.info[0].message, /Nothing to roll back/);
});

test("vsc_4 a plan id that is not a plan id is refused before any confirm", async (t) => {
  const s = h.setup({
    plan: [
      { when: ["snapshot", "create"], unless: ["--confirm"], json: h.createPlan("--overwrite") },
      { when: ["--confirm"], json: h.created() },
    ],
  });
  t.after(s.cleanup);
  s.control.answers.inputBox.push("");
  s.control.answers.warning.push("Create snapshot");
  await s.run("arkguard.createSnapshot");
  assert.equal(s.records().length, 1);
  assert.match(s.control.calls.error[0].message, /unexpected shape \(plan id\)/);
});

test("vsc_4 a rollback that fails part way is shown as failed", async (t) => {
  const s = h.setup({
    plan: [
      { when: ["snapshot", "list"], json: h.snapshotList() },
      { when: ["--confirm"], exit: 73, json: h.rollbackOutcome({ failures: [{ path: "src/a.js", detail: "locked" }] }) },
      { when: ["rollback"], json: h.rollbackPreview() },
    ],
  });
  t.after(s.cleanup);
  s.control.answers.quickPick.push(pickA);
  s.control.answers.warning.push("Roll back");
  await s.run("arkguard.rollback");
  assert.match(s.control.calls.error[0].message, /could not finish the rollback\. Files that failed: 1\./);
  assert.match(s.control.output(), /failed: src\/a\.js — locked/);
});

for (const [label, answer] of [
  ["the terms kind", h.TERMS],
  ["an older program's refusal", h.OLD_TERMS],
]) {
  test(`vsc_5 terms not accepted (${label}): the user is sent to their own terminal and nothing accepts them`, async (t) => {
    const s = h.setup({ plan: [answer] });
    t.after(s.cleanup);
    for (const id of ["arkguard.checkSinceSnapshot", "arkguard.createSnapshot", "arkguard.rollback"]) {
      s.control.answers.inputBox.push("");
      await s.run(id);
    }
    const errors = s.control.calls.error.map((c) => c.message);
    assert.equal(errors.length, 3);
    for (const message of errors) {
      assert.match(message, /Run "arkguard license" in your own terminal/);
      assert.match(message, /never accepts them for you/);
      assert.ok(message.includes(`stands for the full path: ${process.execPath}`), message);
    }
    for (const record of s.records()) {
      assert.ok(!record.argv.includes("license"));
      assert.ok(!record.argv.includes("--accept"));
    }
  });
}

const READ_TERMS = "Read and accept";
const SETUP_DONE = { terms: "done-now", terms_version: "Version 3", project: null, next: "go back", warnings: [] };

async function soon(met) {
  for (let i = 0; i < 250 && !met(); i += 1) {
    await new Promise((resolve) => setTimeout(resolve, 20));
  }
  assert.ok(met(), "it did not happen in time");
}

test("vsc_5 a click opens the program's own window with the terms, and the extension accepts nothing itself", async (t) => {
  const s = h.setup({ plan: [{ when: ["setup"], json: SETUP_DONE }, h.TERMS] });
  t.after(s.cleanup);
  s.control.answers.error.push(READ_TERMS);
  await s.run("arkguard.checkSinceSnapshot");
  const [asked] = s.control.calls.error;
  assert.deepEqual(asked.rest, [READ_TERMS]);
  assert.match(asked.message, /Or choose "Read and accept" here: the program then shows the terms in its own window, and only you can accept them there\./);
  await soon(() => s.control.calls.info.length > 0);
  assert.match(s.control.calls.info[0].message, /terms are accepted\. Now run your command again/);
  assert.deepEqual(s.records().map((r) => r.argv), [
    ["snapshot", "list", "--workspace", s.workspace, "--json"],
    ["setup", "--json"],
  ]);
  assert.ok(s.control.output().includes("In a PowerShell window: "), "the command for the user's own terminal stays");
});

test("vsc_5 without a click no window is asked for, and an older program's refusal offers none", async (t) => {
  for (const [answer, offered] of [
    [h.TERMS, [READ_TERMS]],
    [h.OLD_TERMS, []],
  ]) {
    const s = h.setup({ plan: [answer] });
    t.after(s.cleanup);
    await s.run("arkguard.checkSinceSnapshot");
    await new Promise((resolve) => setTimeout(resolve, 50));
    assert.deepEqual(s.control.calls.error[0].rest, offered);
    assert.equal(/Read and accept/.test(s.control.calls.error[0].message), offered.length > 0);
    assert.equal(s.records().length, 1);
  }
});

test("vsc_5 terms left unaccepted in the window can be opened again, and the command stays at hand", async (t) => {
  const declined = { exit: 77, json: { error: { kind: "terms", message: "the Terms of Use were not accepted, so no acceptance was recorded" } } };
  const s = h.setup({ plan: [{ when: ["setup"], ...declined }, h.TERMS] });
  t.after(s.cleanup);
  s.control.answers.error.push(READ_TERMS);
  s.control.answers.inputBox.push("");
  await s.run("arkguard.createSnapshot");
  await soon(() => s.control.calls.warning.length > 0);
  const [again] = s.control.calls.warning;
  assert.match(again.message, /terms are not accepted yet, so its commands do not run\. The command to read and accept them in your own terminal/);
  assert.deepEqual(again.rest, [READ_TERMS]);
  assert.match(s.control.output(), /The terms are not accepted: the Terms of Use were not accepted, so no acceptance was recorded/);
  assert.equal(s.control.calls.info.length, 0);
});

test("vsc_5 a program without the window says so and gives the command", async (t) => {
  const s = h.setup({ plan: [{ when: ["setup"], exit: 64, stderr: "unknown command \"setup\"\n" }, h.TERMS] });
  t.after(s.cleanup);
  s.control.answers.error.push(READ_TERMS);
  await s.run("arkguard.checkSinceSnapshot");
  await soon(() => s.control.calls.warning.length > 0);
  assert.match(s.control.calls.warning[0].message, /too old to show them in a window/);
  assert.deepEqual(s.control.calls.warning[0].rest, []);
  assert.match(s.control.output(), /older than the extension and has no window for the terms/);
  assert.equal(s.control.output().match(/In a PowerShell window: /g).length, 2);
});

test("vsc_5 an answer of setup that is not the expected one is an error, not an acceptance", async (t) => {
  for (const bad of [{ json: { terms: "yes" } }, { json: {} }, { exit: 77, json: { error: { kind: "refused", message: "the window is already open" } } }]) {
    const s = h.setup({ plan: [{ when: ["setup"], ...bad }, h.TERMS] });
    t.after(s.cleanup);
    s.control.answers.error.push(READ_TERMS);
    await s.run("arkguard.checkSinceSnapshot");
    await soon(() => s.control.calls.error.length > 1);
    assert.match(s.control.calls.error[1].message, /Read and accept the terms failed/);
    assert.equal(s.control.calls.info.length, 0);
  }
});

test("vsc_5 while the window with the terms is open another command waits for it", async (t) => {
  const s = h.setup({ plan: [{ when: ["setup"], sleepMs: 600, json: SETUP_DONE }, h.TERMS] });
  t.after(s.cleanup);
  s.control.answers.error.push(READ_TERMS);
  await s.run("arkguard.checkSinceSnapshot");
  await soon(() => s.records().length > 1);
  await s.run("arkguard.checkSinceSnapshot");
  assert.match(s.control.calls.warning[0].message, /already running a command/);
  await soon(() => s.control.calls.info.length > 0);
  assert.equal(s.records().length, 2);
});

test("vsc_5 another refusal shows the program's own message", async (t) => {
  const s = h.setup({ plan: [{ exit: 77, json: { error: { kind: "refused", message: "this workspace is shared" } } }] });
  t.after(s.cleanup);
  await s.run("arkguard.checkSinceSnapshot");
  assert.match(s.control.calls.error[0].message, /this workspace is shared \(refused, exit 77\)/);
  assert.doesNotMatch(s.control.calls.error[0].message, /arkguard license/);
});

test("vsc_8 check shows the program's verdict with reasons tied to file and line", async (t) => {
  const s = h.setup({
    plan: [
      { when: ["snapshot", "list"], json: h.snapshotList() },
      { when: ["check", "--since", h.SNAP_A], exit: 2, json: h.checkBody("red"), stderr: "warning from the program\n" },
    ],
  });
  t.after(s.cleanup);
  s.control.answers.quickPick.push(pickA, anywhere);
  await s.run("arkguard.checkSinceSnapshot");
  assert.deepEqual(argsOf(s.records()[1]), ["check", "--since", h.SNAP_A, ANYWHERE]);
  const out = s.control.output();
  assert.match(out, /verdict: RED — red summary/);
  assert.ok(out.includes(`${path.join(s.workspace, "src", "config.js")}:7 — secret found (found by: secrets)`));
  assert.match(out, /dependencies: skipped \(no lock file\)/);
  assert.match(out, /arkguard: warning from the program/);
  assert.match(s.control.calls.error[0].message, /verdict: RED — red summary \(2 reasons/);
});

test("vsc_8 a green and a yellow verdict are shown as the program gave them", async (t) => {
  for (const [color, exit, kind] of [["green", 0, "info"], ["yellow", 1, "warning"]]) {
    const s = h.setup({
      plan: [
        { when: ["snapshot", "list"], json: h.snapshotList() },
        { when: ["check"], exit, json: h.checkBody(color) },
      ],
    });
    s.control.answers.quickPick.push(pickA, anywhere);
    await s.run("arkguard.checkSinceSnapshot");
    assert.match(s.control.calls[kind].at(-1).message, new RegExp(`verdict: ${color.toUpperCase()}`));
    s.cleanup();
  }
  t.diagnostic("green and yellow checked");
});

test("vsc_8 a verdict that does not match the exit code is reported, not shown as checked", async (t) => {
  const s = h.setup({
    plan: [
      { when: ["snapshot", "list"], json: h.snapshotList() },
      { when: ["check"], exit: 0, json: h.checkBody("red") },
    ],
  });
  t.after(s.cleanup);
  s.control.answers.quickPick.push(pickA, anywhere);
  await s.run("arkguard.checkSinceSnapshot");
  assert.match(s.control.calls.error[0].message, /does not match its exit code/);
  assert.doesNotMatch(s.control.output(), /verdict: RED/);
});

test("vsc_8 cancelling the snapshot pick runs no check", async (t) => {
  const s = h.setup({ plan: [{ when: ["snapshot", "list"], json: h.snapshotList() }] });
  t.after(s.cleanup);
  s.control.answers.quickPick.push(undefined);
  await s.run("arkguard.checkSinceSnapshot");
  assert.equal(s.records().length, 1);
});

test("vsc_3 with several folders the user picks one and cancelling runs nothing", async (t) => {
  const first = h.tempDir("arkguard-f1-");
  const second = h.tempDir("arkguard-f2-");
  const s = h.setup({ folders: [first, second], plan: [{ when: ["snapshot", "list"], json: h.snapshotList([]) }] });
  t.after(() => {
    s.cleanup();
    fs.rmSync(first, { recursive: true, force: true });
    fs.rmSync(second, { recursive: true, force: true });
  });
  s.control.answers.quickPick.push(undefined, (items) => items[1]);
  await s.run("arkguard.checkSinceSnapshot");
  assert.equal(s.records().length, 0);
  await s.run("arkguard.checkSinceSnapshot");
  assert.equal(s.records()[0].argv[s.records()[0].argv.indexOf("--workspace") + 1], second);
});

test("vsc_3 the program gets only the environment it needs", async (t) => {
  const saved = { ARKGUARD_HOME: process.env.ARKGUARD_HOME, ARKGUARD_VSC_LEAK: process.env.ARKGUARD_VSC_LEAK };
  process.env.ARKGUARD_HOME = path.join(h.tempDir("arkguard-home-"), "home");
  process.env.ARKGUARD_VSC_LEAK = h.SECRET;
  const s = h.setup({ plan: [{ when: ["snapshot", "list"], json: h.snapshotList([]) }] });
  t.after(() => {
    s.cleanup();
    for (const [key, value] of Object.entries(saved)) {
      if (value === undefined) {
        delete process.env[key];
      } else {
        process.env[key] = value;
      }
    }
  });
  await s.run("arkguard.checkSinceSnapshot");
  const [record] = s.records();
  const windows = process.platform === "win32";
  const fold = (k) => (windows ? k.toUpperCase() : k);
  const keys = record.envKeys.map(fold);
  assert.ok(keys.includes(fold("ARKGUARD_HOME")));
  for (const key of ["ARKGUARD_VSC_LEAK", "NODE_OPTIONS"]) {
    assert.ok(!keys.includes(fold(key)), `the program got ${key}`);
  }
  const { CHILD_ENV_KEYS, WINDOWS_ADDED_ENV_KEYS, childEnv } = require("../src/cli");
  const addedByTheSystem = { win32: WINDOWS_ADDED_ENV_KEYS, darwin: ["__CF_USER_TEXT_ENCODING"] }[process.platform] ?? [];
  const allowed = [...CHILD_ENV_KEYS, ...addedByTheSystem].map(fold);
  assert.ok(keys.every((k) => allowed.includes(k)), record.envKeys.join(","));
  if (windows) {
    assert.equal(record.pathValue, childEnv().PATH);
  } else {
    assert.equal(record.pathValue, null, "the program got PATH");
  }
});

test("vsc_3 on Windows the program gets only the system folder as PATH, never the editor's PATH", () => {
  const { childEnv } = require("../src/cli");
  const source = { PATH: "C:\\Users\\me\\bin;C:\\work\\repo", SystemRoot: "C:\\Windows", ARKGUARD_VSC_LEAK: "x" };
  assert.deepEqual(childEnv(source, "win32"), { SystemRoot: "C:\\Windows", PATH: "C:\\Windows\\System32" });
  assert.equal(childEnv({ PATH: "C:\\bin" }, "win32").PATH, "");
  assert.equal(childEnv({ PATH: "C:\\bin", SystemRoot: "C:\\Windows;C:\\evil" }, "win32").PATH, "");
  assert.equal(childEnv({ PATH: "C:\\bin", SystemRoot: "\\\\host\\share" }, "win32").PATH, "");
  assert.equal("PATH" in childEnv(source, "linux"), false);
});

test("vsc_3 a write that times out says its result is unknown and how to recover", async (t) => {
  const s = h.setup({
    timeouts: { write: 300 },
    plan: [
      { when: ["snapshot", "create", "--confirm"], sleepMs: 5000, json: h.created() },
      { when: ["snapshot", "create"], unless: ["--confirm"], json: h.createPlan() },
    ],
  });
  t.after(s.cleanup);
  s.control.answers.inputBox.push("");
  s.control.answers.warning.push("Create snapshot");
  await s.run("arkguard.createSnapshot");
  const message = s.control.calls.error[0].message;
  assert.match(message, /its result is unknown\. It may have changed files: run "arkguard snapshot recover" in your own terminal/);
  assert.doesNotMatch(s.control.allMessages().join("\n"), /created\./);
});

test("vsc_3 a read that times out does not ask for recovery", async (t) => {
  const s = h.setup({ timeouts: { read: 300 }, plan: [{ when: ["snapshot", "list"], sleepMs: 5000, json: h.snapshotList() }] });
  t.after(s.cleanup);
  await s.run("arkguard.checkSinceSnapshot");
  assert.match(s.control.calls.error[0].message, /result is unknown/);
  assert.doesNotMatch(s.control.calls.error[0].message, /recover/);
});

test("vsc_4 a rollback preview whose allowed flag does not match its exit code offers no confirm", async (t) => {
  for (const [exit, allowed] of [[0, false], [77, true]]) {
    const s = h.setup({
      plan: [
        { when: ["snapshot", "list"], json: h.snapshotList() },
        { when: ["rollback"], unless: ["--confirm"], exit, json: h.rollbackPreview({ allowed }) },
        { when: ["--confirm"], json: h.rollbackOutcome() },
      ],
    });
    s.control.answers.quickPick.push(pickA);
    s.control.answers.warning.push("Roll back");
    await s.run("arkguard.rollback");
    assert.equal(s.records().length, 2);
    assert.ok(!s.control.calls.warning.some((c) => c.rest[0] && c.rest[0].modal));
    assert.match(s.control.calls.error[0].message, new RegExp(`preview \\(allowed: ${allowed}\\) does not match its exit code \\(${exit}\\)`));
    s.cleanup();
  }
  t.diagnostic("both mismatches checked");
});

test("vsc_4 a rollback result that does not match its exit code is reported as an error", async (t) => {
  for (const [exit, failures] of [[0, [{ path: "src/a.js", detail: "locked" }]], [73, []]]) {
    const s = h.setup({
      plan: [
        { when: ["snapshot", "list"], json: h.snapshotList() },
        { when: ["--confirm"], exit, json: h.rollbackOutcome({ failures }) },
        { when: ["rollback"], json: h.rollbackPreview() },
      ],
    });
    s.control.answers.quickPick.push(pickA);
    s.control.answers.warning.push("Roll back");
    await s.run("arkguard.rollback");
    assert.equal(s.control.calls.error.length, 1);
    assert.match(s.control.calls.error[0].message, new RegExp(`does not match its exit code \\(${exit}\\) — the folder's state is unknown`));
    assert.ok(!s.control.calls.info.some((c) => /rolled .* back/.test(c.message)));
    s.cleanup();
  }
  t.diagnostic("both mismatches checked");
});

test("vsc_3 answers with wrongly typed fields are reported as unexpected", async (t) => {
  const shapes = require("../src/shapes");
  const badCreated = h.created();
  badCreated.snapshot.files = "2";
  const badSafety = h.rollbackOutcome();
  badSafety.outcome.safety_snapshot = { id: h.SNAP_B };
  const badDetail = h.rollbackOutcome({ failures: [{ path: "src/a.js", detail: { text: "x" } }] });
  for (const [check, body, what] of [
    [shapes.created, badCreated, "snapshot files"],
    [shapes.rollbackOutcome, badSafety, "safety snapshot"],
    [shapes.rollbackOutcome, badDetail, "failure detail"],
  ]) {
    assert.throws(() => check(body), (e) => e.kind === "invalid-json" && e.message.includes(`unexpected shape (${what})`));
  }
  const nullSafety = h.rollbackOutcome();
  nullSafety.outcome.safety_snapshot = null;
  assert.equal(shapes.rollbackOutcome(nullSafety), nullSafety);
  const s = h.setup({
    plan: [
      { when: ["snapshot", "create", "--confirm"], json: badCreated },
      { when: ["snapshot", "create"], unless: ["--confirm"], json: h.createPlan() },
    ],
  });
  t.after(s.cleanup);
  s.control.answers.inputBox.push("");
  s.control.answers.warning.push("Create snapshot");
  await s.run("arkguard.createSnapshot");
  assert.match(s.control.calls.error[0].message, /unexpected shape \(snapshot files\)/);
  assert.ok(!s.control.calls.info.some((c) => /created/.test(c.message)));
});

const HELD = { path: "src/a.js", reason: { kind: "not-capturable", reason: { kind: "contains-secret", rules: ["aws-access-key-id"] } } };

function rollbackSetup(t, preview, outcome, exit = 0) {
  const s = h.setup({
    plan: [
      { when: ["snapshot", "list"], json: h.snapshotList() },
      ...(outcome ? [{ when: ["--confirm"], exit, json: outcome }] : []),
      { when: ["rollback"], json: preview },
    ],
  });
  t.after(s.cleanup);
  s.control.answers.quickPick.push(pickA);
  s.control.answers.warning.push("Roll back");
  return s;
}

test("vsc_4 a file that cannot be rolled back is never reported as matching the snapshot", async (t) => {
  for (const reason of [HELD.reason, { kind: "new-not-capturable", reason: { kind: "contains-secret", rules: ["x"] } }, { kind: "not-a-file" }]) {
    const preview = h.rollbackPreview({ empty: true });
    preview.plan.untouched = [{ path: "src/a.js", reason }];
    const s = rollbackSetup(t, preview);
    await s.run("arkguard.rollback");
    assert.equal(s.control.calls.info.length, 0);
    const [shown] = s.control.calls.warning;
    assert.match(shown.message, /Nothing was rolled back, and .* does not match snapshot/);
    assert.match(shown.message, /Files left as they are: 1\./);
    assert.equal(/move the secret out yourself/.test(shown.message), reason === HELD.reason);
    assert.ok(!s.control.allMessages().some((m) => /already match/.test(m)));
    assert.match(s.control.output(), /not restored \(1\)/);
  }
});

test("vsc_4 a rollback that left a file with a secret in it says so and how to finish", async (t) => {
  const preview = h.rollbackPreview();
  preview.plan.untouched = [HELD];
  const outcome = h.rollbackOutcome();
  outcome.outcome.untouched = [HELD];
  const s = rollbackSetup(t, preview, outcome, 73);
  await s.run("arkguard.rollback");
  assert.equal(s.control.calls.info.length, 0);
  assert.equal(s.control.calls.error.length, 0);
  const shown = s.control.calls.warning.at(-1).message;
  assert.match(shown, /rolled .* back to snapshot 0123456789abcdef, except for 1 file left as it is\. A file that now holds a secret is not overwritten/);
  assert.ok(!/could not finish/.test(shown));
});

test("vsc_4 a rollback with a file that failed is still an error, also when others were left as they are", async (t) => {
  const outcome = h.rollbackOutcome({ failures: [{ path: "src/a.js", detail: "locked" }] });
  outcome.outcome.untouched = [HELD];
  const s = rollbackSetup(t, h.rollbackPreview(), outcome, 73);
  await s.run("arkguard.rollback");
  assert.match(s.control.calls.error[0].message, /could not finish the rollback\. Files that failed: 1\. Files not restored: 1\./);
});

test("vsc_4 messages name the files a snapshot did not keep and the program's warnings", async (t) => {
  const kept = [{ path: ".env", reason: { kind: "sensitive", rule_id: "dotenv" } }];
  const same = h.rollbackPreview({ empty: true });
  same.plan.not_in_snapshot = kept;
  const nothing = rollbackSetup(t, same);
  await nothing.run("arkguard.rollback");
  assert.match(nothing.control.calls.info[0].message, /the files that snapshot .* kept already match .* skipped, so they were not checked or changed: 1\./);

  const preview = h.rollbackPreview();
  preview.plan.not_in_snapshot = kept;
  const done = rollbackSetup(t, preview, { ...h.rollbackOutcome(), warnings: ["log not written"] });
  await done.run("arkguard.rollback");
  const modal = done.control.calls.warning.find((c) => c.rest[0] && c.rest[0].modal);
  assert.match(modal.rest[0].detail, /Files that the snapshot skipped, so they are not checked or changed: 1\./);
  assert.match(done.control.calls.info[0].message, /skipped, so they were not checked or changed: 1\. See the warnings/);

  for (const truncated of [false, true]) {
    const body = h.created();
    body.snapshot.truncated = truncated;
    const s = h.setup({ plan: [{ when: ["--confirm"], json: body }, { when: ["snapshot", "create"], json: h.createPlan() }] });
    t.after(s.cleanup);
    s.control.answers.inputBox.push("");
    s.control.answers.warning.push("Create snapshot");
    await s.run("arkguard.createSnapshot");
    const shown = truncated ? s.control.calls.warning.at(-1) : s.control.calls.info[0];
    assert.match(shown.message, /created\. Files kept: 2\. Files skipped, so a rollback cannot bring them back: 1\./);
    assert.equal(/cannot be used to roll back/.test(shown.message), truncated);
  }
});

test("vsc_4 a message left open does not hold up the next command, and a command that still runs does", async (t) => {
  const s = h.setup({ plan: [{ when: ["snapshot", "list"], json: h.snapshotList([]) }] });
  t.after(s.cleanup);
  const seen = [];
  for (const name of ["showInformationMessage", "showWarningMessage", "showErrorMessage"]) {
    s.vscode.window[name] = (message) => {
      seen.push(message);
      return new Promise(() => {});
    };
  }
  const late = (job) => Promise.race([job.then(() => "done"), new Promise((resolve) => setTimeout(resolve, 20000, "held up").unref())]);
  assert.equal(await late(s.run("arkguard.rollback")), "done");
  assert.equal(await late(s.run("arkguard.checkSinceSnapshot")), "done");
  assert.equal(s.records().length, 2);
  assert.equal(seen.filter((m) => /no snapshots of this folder yet/.test(m)).length, 2);
  s.setPlan([{ exit: 77, json: { error: { kind: "refused", message: "no" } } }]);
  assert.equal(await late(s.run("arkguard.rollback")), "done");
  assert.equal(await late(s.run("arkguard.rollback")), "done");
  assert.equal(s.records().length, 4);
  assert.ok(!seen.some((m) => /already running/.test(m)));
  const first = s.run("arkguard.rollback");
  await s.run("arkguard.checkSinceSnapshot");
  assert.ok(seen.some((m) => /already running a command/.test(m)));
  await first;
  assert.equal(s.records().length, 5);
});

test("vsc_4 a message the editor refuses to show is written to the output", async (t) => {
  const s = h.setup({ plan: [{ when: ["snapshot", "list"], json: h.snapshotList([]) }] });
  t.after(s.cleanup);
  for (const show of [() => Promise.reject(new Error("gone")), () => { throw new Error("gone"); }]) {
    s.vscode.window.showInformationMessage = show;
    await s.run("arkguard.rollback");
    await new Promise((resolve) => setTimeout(resolve, 5));
  }
  assert.equal(s.control.output().match(/A message could not be shown \(gone\): There are no snapshots/g).length, 2);
});

test("vsc_4 an interrupted job is never hidden behind nothing to roll back", async (t) => {
  for (const untouched of [[], [HELD]]) {
    const preview = h.rollbackPreview({ empty: true });
    preview.plan.untouched = untouched;
    preview.interrupted = { op_id: "op1", restore_point: h.SNAP_A };
    const s = rollbackSetup(t, preview);
    await s.run("arkguard.rollback");
    assert.equal(s.control.calls.info.length, 0);
    assert.match(s.control.calls.warning[0].message, /an interrupted job is still recorded .*arkguard snapshot recover/);
  }
});

test("vsc_8 a green verdict with warnings from the program is shown as a warning", async (t) => {
  const body = h.checkBody("green");
  body.warnings = ["an earlier job stopped halfway"];
  const s = h.setup({ plan: [{ when: ["snapshot", "list"], json: h.snapshotList() }, { when: ["check"], json: body }] });
  t.after(s.cleanup);
  s.control.answers.quickPick.push(pickA, anywhere);
  await s.run("arkguard.checkSinceSnapshot");
  assert.equal(s.control.calls.info.length, 0);
  assert.match(s.control.calls.warning[0].message, /verdict: GREEN .* See the warnings/);
});

test("vsc_4 a message that fails after the output is gone breaks nothing", async (t) => {
  const s = h.setup({ plan: [{ when: ["snapshot", "list"], json: h.snapshotList([]) }] });
  t.after(s.cleanup);
  let fail;
  s.vscode.window.showInformationMessage = () => new Promise((resolve, reject) => (fail = reject));
  await s.run("arkguard.rollback");
  const lost = [];
  const note = (error) => lost.push(error);
  process.on("unhandledRejection", note);
  t.after(() => process.off("unhandledRejection", note));
  s.control.outputs[0].appendLine = () => {
    throw new Error("Channel has been closed");
  };
  fail(new Error("gone"));
  await new Promise((resolve) => setTimeout(resolve, 20));
  assert.deepEqual(lost, []);
});

function checkSetup(t, rules) {
  const s = h.setup({ plan: [{ when: ["snapshot", "list"], json: h.snapshotList() }, ...rules] });
  t.after(s.cleanup);
  return s;
}

function scopeReason(rule, file, color = "red") {
  return { color, source: "finding", check: "scope", rule_id: rule, path: file, line: null, message: `${rule} message`, adjusted_from: null, event: null };
}

function redBody(reasons, hints = []) {
  const body = h.checkBody("red");
  body.report.verdict.reasons = reasons;
  body.report.verdict.change_set_id = hints[0]?.change_set_id ?? "cs1";
  body.hints = hints;
  return body;
}

test("vsc_12 a change that was meant is green and one that was not is red, and every check names a place", async (t) => {
  const s = checkSetup(t, [
    { when: ["check", "--scope=src:add,modify,delete,rename", "--scope=src/**:add,modify,delete,rename"], json: h.checkBody("green") },
    { when: ["check", "--scope=docs/**:add,modify,delete,rename"], exit: 2, json: redBody([scopeReason("out-of-scope", "src/a.js")]) },
    { when: ["check", ANYWHERE], json: h.checkBody("green") },
  ]);
  s.control.answers.quickPick.push(pickA, somewhere, pickA, somewhere, pickA, anywhere);
  s.control.answers.inputBox.push("src", "docs");
  for (let i = 0; i < 3; i += 1) {
    await s.run("arkguard.checkSinceSnapshot");
  }
  assert.equal(s.control.calls.info.filter((c) => /verdict: GREEN/.test(c.message)).length, 2);
  assert.match(s.control.calls.error[0].message, /verdict: RED/);
  const checks = s.records().filter((r) => r.argv[0] === "check");
  assert.equal(checks.length, 3);
  assert.ok(checks.every((r) => r.argv.some((a) => a.startsWith("--scope="))));
  const out = s.control.output();
  assert.match(out, /changes expected: only in src\n/);
  assert.match(out, /changes expected: anywhere in this folder\n/);
  assert.match(out, /src[\\/]a\.js — changed outside the places you named: undo it/);
  assert.equal(out.match(/name that place too/g).length, 1);
  assert.equal(s.control.calls.quickPick[1].items[0].whole, true);
  assert.equal(s.control.calls.inputBox[1].value, "src");
  assert.equal(s.control.calls.inputBox[1].ignoreFocusOut, true);
  assert.equal(typeof s.control.calls.inputBox[1].validateInput(""), "string");
  assert.equal(s.control.calls.inputBox[1].validateInput("src"), undefined);
  assert.match(out, /Nothing named "docs" is in /);
});

test("vsc_12 an unanswered question about the places checks nothing and shows no verdict", async (t) => {
  const s = checkSetup(t, [{ when: ["check"], json: h.checkBody("green") }]);
  s.control.answers.quickPick.push(pickA, undefined, pickA, somewhere, pickA, somewhere, pickA, somewhere);
  s.control.answers.inputBox.push(undefined, " , ", "../other");
  for (let i = 0; i < 4; i += 1) {
    await s.run("arkguard.checkSinceSnapshot");
  }
  assert.ok(s.records().every((r) => r.argv[0] !== "check"));
  assert.ok(!s.control.allMessages().some((m) => /verdict/.test(m)));
  assert.equal(s.control.calls.warning.filter((c) => /^Nothing was checked\. /.test(c.message)).length, 2);
  assert.equal(s.control.output().match(/Nothing was checked: /g).length, 4);
});

test("vsc_12 typed places become globs of this folder only", () => {
  const { readPlaces } = require("../src/scope");
  const K = ":add,modify,delete,rename";
  const globs = (text) => readPlaces(text).globs.map((g) => {
    assert.ok(g.endsWith(K));
    return g.slice(0, -K.length);
  });
  assert.deepEqual(globs("src/"), ["src", "src/**"]);
  assert.deepEqual(globs(".\\src\\app.js; \"docs\", src/app.js"), ["src/app.js", "src/app.js/**", "docs", "docs/**"]);
  assert.deepEqual(globs("*.css"), ["**/*.css", "**/*.css/**"]);
  assert.deepEqual(globs("src/**"), ["src/**"]);
  assert.deepEqual(globs("\"a,b.txt\", \u201Cmy docs\u201D"), ["a,b.txt", "a,b.txt/**", "my docs", "my docs/**"]);
  assert.deepEqual(globs("./*.css"), ["*.css", "*.css/**"]);
  assert.equal(readPlaces("./*.css").text, "only in ./*.css");
  assert.deepEqual(globs("src/./a.js"), ["src/a.js", "src/a.js/**"]);
  assert.deepEqual(globs("app/[...slug]"), ["app/[[][.][.][.]slug[]]", "app/[[][.][.][.]slug[]]/**"]);
  assert.equal(readPlaces("src, *.css").text, "only in src, *.css (in any folder)");
  assert.deepEqual(globs("app/[id]/{a}.tsx"), ["app/[[]id[]]/[{]a[}].tsx", "app/[[]id[]]/[{]a[}].tsx/**"]);
  for (const bad of ["", " ,; ", "/etc", "C:\\work\\a", "\\\\server\\x", "src/../..", ".", "./", "src:add", "src, ..", "*", "**", "*.*", "**/*", "?*", "\"src, docs"]) {
    const read = readPlaces(bad);
    assert.equal(typeof read.problem, "string", bad);
    assert.equal(read.globs, undefined, bad);
  }
});

test("vsc_12 no change since the snapshot is said plainly", async (t) => {
  const body = h.checkBody("yellow");
  body.report.change_set.files = 0;
  body.report.verdict.reasons = [{ color: "yellow", source: "change-set", check: null, rule_id: null, path: null, line: null, message: "nothing changed", adjusted_from: null, event: null }];
  const s = checkSetup(t, [{ when: ["check"], exit: 1, json: body }]);
  s.control.answers.quickPick.push(pickA, anywhere, pickA, anywhere);
  await s.run("arkguard.checkSinceSnapshot");
  assert.match(s.control.calls.warning[0].message, /found no change since snapshot .* nothing to check/);
  body.report.verdict.reasons.push(scopeReason("new-sensitive-file", ".env", "yellow"));
  s.setPlan([{ when: ["snapshot", "list"], json: h.snapshotList() }, { when: ["check"], exit: 1, json: body }]);
  await s.run("arkguard.checkSinceSnapshot");
  assert.match(s.control.calls.warning[1].message, /verdict: YELLOW/);
});

const CS = "00112233aabbccdd";
const ACK = { kind: "acknowledge-critical", change_set_id: CS, paths: ["package.json", "ci/other.yml"] };

test("vsc_13 a critical file stays red until the user ticks it, and only the ticked file is confirmed", async (t) => {
  const red = redBody(
    [scopeReason("critical-file", "package.json"), scopeReason("critical-file", "ci/other.yml"), scopeReason("blocked", "ci/other.yml")],
    [ACK],
  );
  const s = checkSetup(t, [
    { when: ["check", `--ack-set=${CS}`, "--ack=package.json", ANYWHERE], exit: 1, json: h.checkBody("yellow") },
    { when: ["check"], unless: [`--ack-set=${CS}`], exit: 2, json: red },
  ]);
  let press;
  s.vscode.window.showErrorMessage = (message, ...rest) => {
    s.control.calls.error.push({ message, rest });
    return new Promise((resolve) => (press = resolve));
  };
  s.control.answers.quickPick.push(pickA, anywhere);
  await s.run("arkguard.checkSinceSnapshot");
  const [shown] = s.control.calls.error;
  assert.deepEqual(shown.rest, ["Confirm files you have read"]);
  assert.match(shown.message, /stay red until you have read their change and pressed "Confirm files you have read": package\.json\./);
  assert.match(s.control.output(), /hint: open each of these files and read its change yourself .*: package\.json · these files cannot be confirmed yet, .*: ci\/other\.yml\n/);
  const before = s.records().length;
  s.control.answers.quickPick.push((items) => items);
  press("Confirm files you have read");
  for (let i = 0; i < 200 && s.control.calls.warning.length === 0; i += 1) {
    await new Promise((resolve) => setTimeout(resolve, 20));
  }
  const offered = s.control.calls.quickPick.at(-1);
  assert.equal(offered.options.canPickMany, true);
  assert.deepEqual(offered.items, [{ label: "package.json", description: "changed", path: "package.json" }]);
  assert.equal(offered.options.ignoreFocusOut, true);
  assert.deepEqual(argsOf(s.records()[before]), ["check", "--since", h.SNAP_A, ANYWHERE, `--ack-set=${CS}`, "--ack=package.json"]);
  assert.match(s.control.calls.warning[0].message, /verdict: YELLOW/);
});

test("vsc_13 closing the message or ticking nothing confirms nothing", async (t) => {
  for (const [choice, ticked] of [[undefined, []], ["Confirm files you have read", []], ["Confirm files you have read", undefined]]) {
    const s = checkSetup(t, [{ when: ["check"], exit: 2, json: redBody([scopeReason("critical-file", "package.json")], [ACK]) }]);
    s.vscode.window.showErrorMessage = () => new Promise((resolve) => setTimeout(resolve, 5, choice));
    s.control.answers.quickPick.push(pickA, anywhere, ticked);
    await s.run("arkguard.checkSinceSnapshot");
    await new Promise((resolve) => setTimeout(resolve, 30));
    assert.equal(s.records().filter((r) => r.argv[0] === "check").length, 1);
    assert.ok(!s.records().some((r) => r.argv.some((a) => a.startsWith("--ack"))));
    assert.equal(/No critical file confirmed/.test(s.control.output()), choice !== undefined);
    assert.deepEqual(s.control.calls.warning.map((c) => c.rest), choice === undefined ? [] : [["Confirm files you have read"]]);
  }
});

test("vsc_13 a confirmation hint of the wrong shape is reported, not used", async (t) => {
  for (const hint of [{ ...ACK, change_set_id: "x" }, { ...ACK, paths: "package.json" }]) {
    const s = checkSetup(t, [{ when: ["check"], exit: 2, json: redBody([scopeReason("critical-file", "package.json")], [hint]) }]);
    s.control.answers.quickPick.push(pickA, anywhere);
    await s.run("arkguard.checkSinceSnapshot");
    assert.match(s.control.calls.error[0].message, /unexpected shape \(hints\)/);
  }
});

test("vsc_14 each step for the user's own terminal comes with the whole command", async (t) => {
  const { powershellLine } = require("../src/present");
  assert.equal(powershellLine("C:\\it's \u2019 $x\\arkguard.exe", ["snapshot", "recover", "--workspace", "D:\\my work"]), "& 'C:\\it''s \u2019\u2019 $x\\arkguard.exe' snapshot recover --workspace 'D:\\my work'");
  const terms = h.setup({ plan: [h.TERMS] });
  t.after(terms.cleanup);
  await terms.run("arkguard.checkSinceSnapshot");
  assert.ok(terms.control.output().includes(`In a PowerShell window: ${powershellLine(process.execPath, ["license"])}`));
  const recover = (s) => `In a PowerShell window: ${powershellLine(process.execPath, ["snapshot", "recover", "--workspace", s.workspace])}`;
  const refused = checkSetup(t, [{ when: ["rollback"], exit: 77, json: h.rollbackPreview({ allowed: false }) }]);
  refused.control.answers.quickPick.push(pickA);
  await refused.run("arkguard.rollback");
  assert.ok(refused.control.output().includes(recover(refused)));
  const slow = h.setup({
    timeouts: { write: 300 },
    plan: [
      { when: ["snapshot", "create", "--confirm"], sleepMs: 5000, json: h.created() },
      { when: ["snapshot", "create"], json: h.createPlan() },
    ],
  });
  t.after(slow.cleanup);
  slow.control.answers.inputBox.push("");
  slow.control.answers.warning.push("Create snapshot");
  await slow.run("arkguard.createSnapshot");
  assert.ok(slow.control.output().includes(recover(slow)));
});

async function pressed(s, press) {
  const before = s.records().length;
  press();
  for (let i = 0; i < 300 && s.records().length === before; i += 1) {
    await new Promise((resolve) => setTimeout(resolve, 20));
  }
  for (let i = 0; i < 300 && s.api.commands.busy; i += 1) {
    await new Promise((resolve) => setTimeout(resolve, 10));
  }
  return argsOf(s.records()[before]);
}

function critical(paths) {
  return redBody(paths.map((p) => scopeReason("critical-file", p)), [{ ...ACK, paths }]);
}

test("vsc_13 files confirmed one at a time stay confirmed, in the places named before", async (t) => {
  const s = checkSetup(t, [
    { when: ["check", "--ack=package.json", "--ack=Makefile"], exit: 1, json: h.checkBody("yellow") },
    { when: ["check", "--ack=package.json"], exit: 2, json: critical(["Makefile"]) },
    { when: ["check"], exit: 2, json: critical(["Makefile", "package.json"]) },
  ]);
  let press;
  s.vscode.window.showErrorMessage = (message, label) => new Promise((resolve) => (press = () => resolve(label)));
  s.control.answers.quickPick.push(pickA, somewhere);
  s.control.answers.inputBox.push("lib");
  await s.run("arkguard.checkSinceSnapshot");
  const scope = ["--scope=lib:add,modify,delete,rename", "--scope=lib/**:add,modify,delete,rename"];
  s.control.answers.quickPick.push((items) => items.filter((i) => i.path === "package.json"), (items) => items);
  assert.deepEqual(await pressed(s, press), ["check", "--since", h.SNAP_A, ...scope, `--ack-set=${CS}`, "--ack=package.json"]);
  assert.ok(!s.control.allMessages().some((m) => /was not used/.test(m)));
  assert.deepEqual(await pressed(s, press), ["check", "--since", h.SNAP_A, ...scope, `--ack-set=${CS}`, "--ack=package.json", "--ack=Makefile"]);
  assert.match(s.control.calls.warning[0].message, /verdict: YELLOW/);
});

test("vsc_13 earlier ticks are dropped when the changes are no longer the same", async (t) => {
  const later = critical(["Makefile"]);
  later.hints[0].change_set_id = "ffffffffffffffff";
  later.report.verdict.change_set_id = "ffffffffffffffff";
  const s = checkSetup(t, [
    { when: ["check", "--ack=package.json"], exit: 2, json: later },
    { when: ["check"], exit: 2, json: critical(["Makefile", "package.json"]) },
  ]);
  let press;
  const shown = [];
  s.vscode.window.showErrorMessage = (message, label) => {
    shown.push(message);
    return new Promise((resolve) => (press = () => resolve(label)));
  };
  s.control.answers.quickPick.push(pickA, anywhere, (items) => items.slice(1), (items) => items);
  await s.run("arkguard.checkSinceSnapshot");
  await pressed(s, press);
  assert.match(shown.at(-1), /your confirmation was not used/);
  assert.deepEqual((await pressed(s, press)).slice(4), ["--ack-set=ffffffffffffffff", "--ack=Makefile"]);
});

test("vsc_13 a binary file is not offered, and a confirmation waits while another command runs", async (t) => {
  const body = critical(["config/a.bin", "package.json"]);
  body.report.findings = [scopeReason("binary-change", "config/a.bin", "yellow")];
  body.report.verdict.items = [{ path: "package.json", change: { kind: "renamed", from: "old.json" }, status: { status: "blocked" } }];
  const s = checkSetup(t, [{ when: ["check"], exit: 2, json: body }]);
  let press;
  s.vscode.window.showErrorMessage = (message, label) => new Promise((resolve) => (press = () => resolve(label)));
  s.control.answers.quickPick.push(pickA, anywhere);
  await s.run("arkguard.checkSinceSnapshot");
  assert.match(s.control.output(), /these files cannot be read as text, so they stay red: .*: config\/a\.bin\n/);
  s.api.commands.busy = true;
  press();
  await new Promise((resolve) => setTimeout(resolve, 20));
  assert.match(s.control.calls.warning[0].message, /already running a command/);
  assert.deepEqual(s.control.calls.warning[0].rest, ["Confirm files you have read"]);
  assert.equal(s.records().length, 2);
  s.api.commands.busy = false;
  s.control.answers.quickPick.push([]);
  await s.api.commands.confirmCritical("f", h.SNAP_A, { globs: [], text: "" }, { id: CS, files: [{ path: "package.json", change: "renamed from old.json" }], done: [] });
  assert.equal(s.control.calls.quickPick.at(-1).items[0].description, "renamed from old.json");
});

test("vsc_12 what could not be read is listed and counted, also when nothing else changed", async (t) => {
  for (const files of [1, 0]) {
    const body = h.checkBody(files ? "green" : "yellow");
    body.report.change_set.files = files;
    body.report.scope = { not_checked: ["code logic cannot be checked — a person must review", ".env: sensitive file — cannot tell whether it changed"] };
    body.report.verdict.reasons = files ? [] : [{ color: "yellow", source: "change-set", check: null, rule_id: null, path: null, line: null, message: "a complete unified diff", adjusted_from: null, event: null }];
    const s = checkSetup(t, [{ when: ["check"], exit: files ? 0 : 1, json: body }]);
    s.control.answers.quickPick.push(pickA, anywhere);
    await s.run("arkguard.checkSinceSnapshot");
    assert.match(s.control.allMessages()[0], /Not checked this time: 1, listed in the ArkadianGuard output\./);
    assert.match(s.control.output(), /What was not checked this time \(1\):\n {4}\.env: sensitive file.*\n {2}What is never checked \(1\):\n {4}code logic /);
    assert.doesNotMatch(s.control.output(), /unified diff/);
  }
});

function finding(check, rule, file, message, severity = "low") {
  return { check, rule_id: rule, severity, path: file, line: null, message, evidence: null, event: null };
}

test("vsc_15 when nothing changed the message and the output say the same, with no verdict", async (t) => {
  const body = h.checkBody("yellow");
  body.report.change_set.files = 0;
  body.report.verdict.summary = "Review 1 issue(s) before use";
  body.report.verdict.reasons = [{ color: "yellow", source: "change-set", check: null, rule_id: null, path: null, line: null, message: "nothing changed to check", adjusted_from: null, event: null }];
  const s = checkSetup(t, [{ when: ["check"], exit: 1, json: body }]);
  s.control.answers.quickPick.push(pickA, anywhere);
  await s.run("arkguard.checkSinceSnapshot");
  assert.match(s.control.calls.warning[0].message, /found no change .* nothing to check/);
  assert.match(s.control.output(), /result: no change found in the files it can read, so there was nothing to check/);
  assert.doesNotMatch(s.control.output(), /verdict|YELLOW|Review|reasons|What was checked/);
});

test("vsc_15 every finding that is counted is also explained", async (t) => {
  const unread = "syntax of .txt was not checked (this version checks only JSON and TOML)";
  const body = h.checkBody("green");
  body.report.verdict.reasons = [];
  body.report.verdict.checks = [
    { check: "integrity", required: true, state: { status: "completed" }, rules_version: null, findings: 1 },
    { check: "syntax", required: true, state: { status: "completed" }, rules_version: null, findings: 1 },
    { check: "deps", required: true, state: { status: "completed" }, rules_version: null, findings: 0 },
  ];
  body.report.findings = [finding("integrity", "sensitive-not-tracked", "a.js", "a note for you (DAT-1)"), finding("syntax", "syntax-not-checked", null, unread)];
  body.report.scope = { not_checked: [unread, "the project's tests or build were not run (the L1 isolated area does not exist in this version yet)"] };
  const s = checkSetup(t, [{ when: ["check"], json: body }]);
  s.control.answers.quickPick.push(pickA, anywhere);
  await s.run("arkguard.checkSinceSnapshot");
  const out = s.control.output();
  assert.match(out, /reasons: none\n {2}What was checked:\n {4}reading of the changes: 1 note below\n {4}file syntax: 1 part not checked, listed under "What is never checked"\n {4}dependencies: nothing found\n/);
  assert.match(out, /Notes \(they do not change the color\):\n {4}a\.js: a note for you\n {2}What is never checked \(2\):\n {4}syntax of \.txt was not checked/);
  assert.match(out, /the project's own tests and build were not run\n/);
  assert.doesNotMatch(out, /findings|L1|DAT-1/);
});

test("vsc_15 rule codes and counts are written for a person", () => {
  const { plain, plural, reasonWords, leftOutWords, snapshotReason } = require("../src/words");
  assert.equal(plain("Stop: 1 issue(s) to fix before use and 2 file(s) more (SBX-9)"), "Stop: 1 issue to fix before use and 2 files more");
  assert.equal(plain("not shown (prevents secrets leaking on screen) and UTF-8 (not UTF-16)"), "not shown (prevents secrets leaking on screen) and UTF-8 (not UTF-16)");
  assert.equal(plural(1, "reason") + plural(0, "reason"), "1 reason0 reasons");
  const reason = (rule, message, color = "red") => reasonWords({ check: "scope", rule_id: rule, color, message });
  const critical = "critical file (dependency-manifest, build-script) — needs per-file confirmation before applying (SCP-3)";
  assert.equal(reason("critical-file", critical), "changed a package list, a build or run script: read the change yourself, then confirm the file");
  assert.match(reason("critical-file", `${critical} · the user confirmed this file — still review the diff`, "yellow"), /: you confirmed that you read this change, so nothing more is asked for this file; it stays yellow because no check can say that it is safe$/);
  assert.match(reason("blocked", "do not apply: out of scope and a critical file (config)"), /^changed a settings file outside the places you named/);
  assert.equal(reason("blocked", "do not apply: sensitive file (env-file) — AI may not change it"), "do not apply: sensitive file (env-file) — AI may not change it");
  assert.equal(
    reason("required-extension", "extend the scope before applying: in the same folder as src/a.js, which is in scope", "yellow"),
    "changed outside the places you named, but in the same folder as src/a.js, which is in a place you named: check that it was meant",
  );
  assert.equal(leftOutWords({ kind: "not-capturable", reason: { kind: "contains-secret", rules: ["x"] } }), "the file now cannot be backed up: holds a secret (x), so no copy is kept");
  assert.match(leftOutWords({ kind: "new-not-capturable", reason: { kind: "too-large" } }), /^a new file that cannot be backed up, so it stays where it is: too large/);
  assert.equal(leftOutWords({ kind: "something-new", detail: "why" }), "something-new: why");
  assert.equal(snapshotReason("before-rollback"), "made before a rollback");
});

test("vsc_15 every kind of critical file the program knows has a name for a person", () => {
  const rules = fs.readFileSync(path.join(h.ARKGUARD_ROOT, "crates", "core", "rules", "critical.toml"), "utf8");
  const ids = [...rules.matchAll(/^id = "([^"]+)"/gm)].map((m) => m[1]);
  assert.ok(ids.length > 5);
  const { reasonWords } = require("../src/words");
  for (const id of ids) {
    const words = reasonWords({ check: "scope", rule_id: "critical-file", color: "red", message: `critical file (${id}) — x` });
    assert.ok(!words.includes(` ${id}:`), words);
  }
});

test("vsc_15 the text over the tick list is short enough to be read whole", async (t) => {
  const s = checkSetup(t, [{ when: ["check"], exit: 2, json: critical(["package.json"]) }]);
  s.vscode.window.showErrorMessage = (message, label) => new Promise((resolve) => setTimeout(resolve, 5, label));
  s.control.answers.quickPick.push(pickA, anywhere, []);
  await s.run("arkguard.checkSinceSnapshot");
  await new Promise((resolve) => setTimeout(resolve, 40));
  const { options } = s.control.calls.quickPick.at(-1);
  assert.ok(options.placeHolder.length <= 45, options.placeHolder);
  assert.match(options.title, /stays open/);
});

test("vsc_15 a file name is never rewritten", async (t) => {
  const { plain } = require("../src/words");
  assert.equal(plain("ACME (ISO-27001).pem and server (RSA-4096).pem"), "ACME (ISO-27001).pem and server (RSA-4096).pem");
  assert.equal(plain("notes 2 file(s) (DAT-1).txt: kept out (DAT-1)", "notes 2 file(s) (DAT-1).txt"), "notes 2 file(s) (DAT-1).txt: kept out");
  const file = "notes 2 file(s) (DAT-1).pem";
  const body = h.checkBody("green");
  body.report.verdict.reasons = [];
  body.report.findings = [finding("integrity", "sensitive-not-tracked", file, `${file}: sensitive file (DAT-1)`)];
  body.report.scope = { not_checked: [`${file}: sensitive file (DAT-1)`] };
  const s = checkSetup(t, [{ when: ["check"], json: body }]);
  s.control.answers.quickPick.push(pickA, anywhere);
  await s.run("arkguard.checkSinceSnapshot");
  assert.ok(s.control.output().includes(`    ${file}: sensitive file\n`), s.control.output());
});

test("vsc_15 a moved file and a file that cannot be confirmed get advice that can work", async (t) => {
  const body = redBody([scopeReason("out-of-scope", "src/m.js"), scopeReason("critical-file", "package.json"), { ...scopeReason("x", "package.json"), check: "secrets" }], [{ ...ACK, paths: ["package.json"] }]);
  body.report.verdict.items = [{ path: "src/m.js", change: { kind: "renamed", from: "docs/m.js" }, status: { status: "blocked" } }];
  const s = checkSetup(t, [{ when: ["check"], exit: 2, json: body }]);
  s.control.answers.quickPick.push(pickA, anywhere);
  await s.run("arkguard.checkSinceSnapshot");
  const out = s.control.output();
  assert.match(out, / — moved here from docs\/m\.js, and at least one of the two is outside the places you named: undo the move/);
  assert.match(out, / — .*it stays red, and cannot be confirmed here; the hint below says why/);
  assert.match(out, /hint: these files cannot be confirmed yet, .*: package\.json\n/);
  assert.doesNotMatch(out, /then confirm the file/);
  assert.deepEqual(s.control.calls.error[0].rest, []);
});

test("vsc_15 what the program adds about the result is never dropped", async (t) => {
  const body = h.checkBody("yellow");
  body.report.change_set.incomplete = true;
  body.report.verdict.notes = ["the critical file confirmation belongs to another change set (0011) — not used · confirm again after viewing this diff", "policy note (POL-2)"];
  body.warnings = ["an earlier job stopped halfway (SBX-9)"];
  const twin = { ...body.report.verdict.reasons[0] };
  body.report.findings = [twin, { ...twin, line: 9, message: "second place" }, { ...twin, rule_id: "other", message: "other rule" }, finding("integrity", "note", null, "the walk was incomplete")];
  const s = checkSetup(t, [{ when: ["check"], exit: 1, json: body }]);
  s.control.answers.quickPick.push(pickA, anywhere);
  await s.run("arkguard.checkSinceSnapshot");
  const out = s.control.output();
  assert.match(out, /\(incomplete: some changes may be missing\)/);
  assert.match(out, /note: your confirmation was for an earlier state of these changes, so it was not used/);
  assert.match(out, /note: policy note\n/);
  assert.match(out, /warning: an earlier job stopped halfway\n/);
  assert.match(out, /second place\n {4}.*other rule\n/);
  assert.match(out, /What was not checked this time \(1\):\n {4}the walk was incomplete\n/);
});

test("vsc_15 no change found is not said when the program weakens a rule", async (t) => {
  const { nothingChanged } = require("../src/present");
  const body = h.checkBody("yellow");
  body.report.change_set.files = 0;
  body.report.verdict.reasons = [{ color: "yellow", source: "change-set", path: null, message: "x" }];
  assert.equal(nothingChanged(body), true);
  body.report.verdict.reductions = [{ key: "a" }];
  assert.equal(nothingChanged(body), false);
  body.report.verdict.reductions = [];
  body.report.change_set.incomplete = true;
  assert.equal(nothingChanged(body), false);
});

test("vsc_15 an incomplete snapshot and files that cannot be restored are always named", () => {
  const present = require("../src/present");
  const list = h.snapshotList();
  list.snapshots[0].truncated = true;
  assert.match(present.snapshotItems(list)[0].detail, /3 files · made by you · incomplete, cannot be used to roll back/);
  const preview = h.rollbackPreview();
  preview.plan.untouched = [HELD];
  assert.match(present.rollbackPlanDetail(preview), /Files that cannot be restored and stay as they are: 1\./);
});

test("vsc_15 a text that is not UTF-8 gets the advice for the side that is not", () => {
  const { reasonWords } = require("../src/words");
  const bad = "encoding is not UTF-8/UTF-16 (never guessed)";
  const words = (text) => reasonWords({ check: "integrity", rule_id: "partially-parsed-item", color: "red", path: "run.bat", message: `only partly parsed: ${text} — fix the patch or drop this entry` });
  assert.equal(words(`content after the change: ${bad}`), "the file is not saved as UTF-8, so it could not be read: save it as UTF-8 and check again, or undo the change");
  assert.equal(
    words(`content before the change: ${bad}`),
    "the copy in the snapshot is not saved as UTF-8, so the two cannot be compared: read the whole file yourself, then make a new snapshot to go on from, or undo the change",
  );
  const both = words(`content before the change: ${bad} · content after the change: unreadable: X`);
  assert.match(both, /cannot be compared · content after the change: unreadable: X: read the whole file/);
  assert.doesNotMatch(words("content before the change: 9 bytes (over 5)"), /UTF-8|patch/);
});

test("vsc_16 a file that only has to be read and confirmed is not called an issue to fix", async (t) => {
  const cases = [
    [["package.json"], [], "Stop: 1 issue(s) to fix before use", "Stop: before use, read 1 changed file yourself and confirm it"],
    [["Makefile", "package.json"], [], "Stop: 2 issue(s) to fix before use and 1 more to review", "Stop: before use, read 2 changed files yourself and confirm them, and review 1 more issue"],
    [["package.json"], [scopeReason("out-of-scope", "a.js", "red")], "Stop: 2 issue(s) to fix before use · policy weakens protection in 1 place(s)", "Stop: before use, fix 1 issue, then read 1 changed file yourself and confirm it · policy weakens protection in 1 place"],
    [[], [scopeReason("out-of-scope", "a.js", "red")], "Stop: 1 issue(s) to fix before use", "Stop: 1 issue to fix before use"],
  ];
  for (const [paths, more, summary, wanted] of cases) {
    const body = critical(paths);
    body.report.verdict.reasons.push(...more);
    body.report.verdict.summary = summary;
    body.hints = paths.length > 0 ? body.hints : [];
    const s = checkSetup(t, [{ when: ["check"], exit: 2, json: body }]);
    s.control.answers.quickPick.push(pickA, anywhere);
    await s.run("arkguard.checkSinceSnapshot");
    assert.ok(s.control.output().includes(`verdict: RED — ${wanted}\n`), s.control.output());
    assert.ok(s.control.calls.error[0].message.includes(`RED — ${wanted} (`), s.control.calls.error[0].message);
  }
});

test("vsc_16 a confirmed file is not listed as work left, and yellow is not made to sound safe", async (t) => {
  const done = (name) => ({ ...scopeReason("critical-file", name, "yellow"), message: "critical file (dependency-manifest) — needs per-file confirmation before applying (SCP-3) · the user confirmed this file — still review the diff" });
  const other = scopeReason("out-of-scope", "a.js", "yellow");
  const rests = (what) => `, and the checks list nothing else to review. The result stays yellow because only you have judged ${what}: the checks know only some patterns, and the project's tests were not run`;
  const cases = [
    ["yellow", [], [done("package.json")], "Review 1 issue(s) before use", `You confirmed that you read 1 changed file${rests("that change")}`],
    ["yellow", [], [done("Makefile"), done("package.json")], "Review 2 issue(s) before use · policy weakens protection in 1 place(s)", `You confirmed that you read 2 changed files${rests("those changes")} · policy weakens protection in 1 place`],
    ["yellow", [], [done("package.json"), other], "Review 2 issue(s) before use", "Review 1 more issue before use; you confirmed that you read 1 changed file"],
    ["yellow", [], [other], "Review 1 issue(s) before use", "Review 1 issue before use"],
    ["red", ["Makefile"], [done("package.json")], "Stop: 1 issue(s) to fix before use and 1 more to review", "Stop: before use, read 1 changed file yourself and confirm it; you confirmed that you read 1 changed file"],
    ["red", ["Makefile"], [done("package.json"), other], "Stop: 1 issue(s) to fix before use and 2 more to review", "Stop: before use, read 1 changed file yourself and confirm it, and review 1 more issue; you confirmed that you read 1 changed file"],
    ["red", [], [scopeReason("out-of-scope", "b.js", "red"), done("package.json")], "Stop: 1 issue(s) to fix before use and 1 more to review", "Stop: before use, fix 1 issue; you confirmed that you read 1 changed file"],
  ];
  for (const [color, paths, more, summary, wanted] of cases) {
    const body = color === "red" ? critical(paths) : h.checkBody("yellow");
    body.report.verdict.reasons = [...(paths.length > 0 ? body.report.verdict.reasons : []), ...more];
    body.report.verdict.summary = summary;
    body.hints = paths.length > 0 ? body.hints : [];
    const s = checkSetup(t, [{ when: ["check"], exit: color === "red" ? 2 : 1, json: body }]);
    s.control.answers.quickPick.push(pickA, anywhere);
    await s.run("arkguard.checkSinceSnapshot");
    const shown = `${color.toUpperCase()} — ${wanted}`;
    assert.ok(s.control.output().includes(`verdict: ${shown}\n`), s.control.output());
    assert.ok(s.control.allMessages()[0].includes(`verdict: ${shown} (`), s.control.allMessages()[0]);
    assert.doesNotMatch(s.control.output(), /still look at|still review/);
  }
});

test("vsc_16 yellow after a confirmation says in the verdict itself how many parts were not checked", async (t) => {
  for (const [lines, wanted] of [[[".env: sensitive file"], "1 part was"], [[".env: sensitive file", "b.json: too large"], "2 parts were"]]) {
    const body = h.checkBody("yellow");
    body.report.verdict.reasons = [{ ...scopeReason("critical-file", "package.json", "yellow"), message: "critical file (dependency-manifest) · the user confirmed this file — still review the diff" }];
    body.report.verdict.summary = "Review 1 issue(s) before use";
    body.report.scope = { not_checked: [...lines, "code logic cannot be checked — a person must review"] };
    const s = checkSetup(t, [{ when: ["check"], exit: 1, json: body }]);
    s.control.answers.quickPick.push(pickA, anywhere);
    await s.run("arkguard.checkSinceSnapshot");
    const said = `YELLOW — You confirmed that you read 1 changed file, and the checks list nothing else to review, but ${wanted} not checked this time. The result stays yellow`;
    assert.ok(s.control.output().includes(said), s.control.output());
    assert.ok(s.control.allMessages()[0].includes(said), s.control.allMessages()[0]);
  }
});

test("vsc_16 a part that was not checked is announced under the heading that lists it", async (t) => {
  const never = "syntax of .txt was not checked (this version checks only JSON and TOML)";
  const now = "a.js: content after the change: unreadable";
  const body = h.checkBody("green");
  body.report.verdict.reasons = [];
  body.report.verdict.checks = ["integrity", "syntax"].map((check) => ({ check, required: true, state: { status: "completed" }, rules_version: null, findings: 1 }));
  body.report.findings = [finding("integrity", "note", null, now), finding("syntax", "syntax-not-checked", null, never), finding("syntax", "syntax-not-checked", null, "b.json: too large")];
  body.report.scope = { not_checked: [never, "b.json: too large"] };
  const s = checkSetup(t, [{ when: ["check"], json: body }]);
  s.control.answers.quickPick.push(pickA, anywhere);
  await s.run("arkguard.checkSinceSnapshot");
  const out = s.control.output();
  assert.ok(out.includes('reading of the changes: 1 part not checked, listed under "What was not checked this time"\n'), out);
  assert.ok(out.includes('file syntax: 1 part not checked, listed under "What was not checked this time" · 1 part not checked, listed under "What is never checked"\n'), out);
  assert.match(out, /What was not checked this time \(2\):\n {4}a\.js: .*\n {4}b\.json: too large\n {2}What is never checked \(1\):\n {4}syntax of \.txt was not checked/);
  assert.doesNotMatch(out, /not checked, listed below/);
});

test("vsc_16 the message and the output name the button, the files and where the change can be read", async (t) => {
  const s = checkSetup(t, [{ when: ["check"], exit: 2, json: critical(["a/package.json", "b/package.json", "c/package.json", "d/package.json", "Makefile"]) }]);
  s.control.answers.quickPick.push(pickA, anywhere);
  await s.run("arkguard.checkSinceSnapshot");
  const { message, rest } = s.control.calls.error[0];
  assert.ok(message.includes(`pressed "${rest[0]}": `), message);
  assert.match(message, /: [^:]+, [^:]+, [^:]+ and 2 more\./);
  assert.match(s.control.output(), new RegExp(`hint: open each of these files .*Source Control view.*press "${rest[0]}" on the ArkadianGuard message; if the message is gone, run the check again`));
});

test("vsc_16 the count in the message is the count under the heading of the same name, and no reasons are announced when there are none", async (t) => {
  const body = h.checkBody("green");
  body.report.verdict.reasons = [];
  body.report.findings = [finding("integrity", "note", null, "the walk was incomplete")];
  body.report.scope = {
    not_checked: [
      ".env: sensitive file — content not kept",
      "syntax of (no extension), .txt was not checked (this version checks only JSON and TOML) — let the project's build/tests check it",
      "code logic cannot be checked — a person must review",
    ],
  };
  const s = checkSetup(t, [{ when: ["check"], json: body }]);
  s.control.answers.quickPick.push(pickA, anywhere);
  await s.run("arkguard.checkSinceSnapshot");
  const message = s.control.allMessages()[0];
  const counted = /Not checked this time: (\d+)/.exec(message)[1];
  assert.equal(counted, "2");
  assert.ok(s.control.output().includes(`What was not checked this time (${counted}):\n    the walk was incomplete\n    .env: `), s.control.output());
  assert.match(s.control.output(), /What is never checked \(2\):\n {4}syntax of files without an extension, \.txt was not checked: this version checks only JSON and TOML\n/);
  assert.doesNotMatch(message, /0 reasons|reasons in/);
});

const COLLAPSED = 60;
const countsNamed = (text) => (text.match(/not checked this time: \d+|\d+ parts? (?:was|were) not checked this time/gi) ?? []).length;

async function checkedWith(t, color, { unread = [], confirmed = false, files = 1 } = {}) {
  const body = h.checkBody(color);
  body.report.findings = [];
  body.report.scope = { not_checked: [...unread, "code logic cannot be checked — a person must review"] };
  body.report.change_set.files = files;
  if (color === "green") {
    body.report.verdict.reasons = [];
  }
  if (confirmed) {
    body.report.verdict.reasons = [{ ...scopeReason("critical-file", "package.json", "yellow"), message: "critical file (dependency-manifest) · the user confirmed this file — still review the diff" }];
    body.report.verdict.summary = "Review 1 issue(s) before use";
  }
  if (files === 0) {
    body.report.verdict.reasons = [{ color: "yellow", source: "change-set", check: null, rule_id: null, path: null, line: null, message: "nothing changed to check", adjusted_from: null, event: null }];
  }
  const s = checkSetup(t, [{ when: ["check"], exit: { green: 0, yellow: 1, red: 2 }[color], json: body }]);
  s.control.answers.quickPick.push(pickA, anywhere);
  await s.run("arkguard.checkSinceSnapshot");
  return { message: s.control.allMessages()[0], lines: s.control.output().split("\n").filter(Boolean) };
}

test("vsc_17 a collapsed message already says that something was not checked, and says how much once", async (t) => {
  const unread = [".env: sensitive file", "b.json: too large"];
  for (const [color, options] of [["green", {}], ["yellow", {}], ["yellow", { confirmed: true }]]) {
    const { message } = await checkedWith(t, color, { unread, ...options });
    const seen = message.slice(0, COLLAPSED);
    assert.match(seen, /^Not everything was checked · ArkadianGuard verdict: /, message);
    assert.ok(seen.includes(color.toUpperCase()), seen);
    assert.equal(countsNamed(message), 1, message);
    assert.match(message, /ArkadianGuard output\./);
    const all = await checkedWith(t, color, options);
    assert.match(all.message, /^ArkadianGuard verdict: /);
    assert.doesNotMatch(all.message, /not checked this time|not everything/i);
  }
});

test("vsc_17 no change found also says at once that something was not checked", async (t) => {
  const some = await checkedWith(t, "yellow", { unread: [".env: sensitive file"], files: 0 });
  assert.match(some.message.slice(0, COLLAPSED), /^Not everything was checked · ArkadianGuard found no change/);
  assert.equal(countsNamed(some.message), 1);
  const none = await checkedWith(t, "yellow", { files: 0 });
  assert.match(none.message, /^ArkadianGuard found no change/);
});

test("vsc_17 a red message starts with the verdict", async (t) => {
  const { message } = await checkedWith(t, "red", { unread: [".env: sensitive file"] });
  assert.match(message, /^ArkadianGuard verdict: RED/);
  assert.match(message, /Not checked this time: 1,/);
});

test("vsc_17 the last line of the output repeats the result, because the editor opens the output at its end", async (t) => {
  for (const [color, options] of [["green", {}], ["yellow", {}], ["yellow", { confirmed: true }], ["red", {}]]) {
    for (const unread of [[], [".env: sensitive file", "b.json: too large"]]) {
      const { lines } = await checkedWith(t, color, { unread, ...options });
      const verdict = lines.find((l) => l.startsWith("  verdict: ")).slice("  verdict: ".length);
      const last = lines.at(-1);
      assert.ok(last.startsWith(`  result: ${verdict}`), last);
      assert.equal(countsNamed(last), unread.length > 0 ? 1 : 0, last);
      assert.equal(lines.filter((l) => l.startsWith("  result: ")).length, 1);
    }
  }
});

test("vsc_16 a secret file is counted whatever its name is", () => {
  const { notCheckedText } = require("../src/present");
  const body = h.checkBody("green");
  body.report.findings = [];
  body.report.scope = { not_checked: ["no online registry.env: sensitive file", "syntax of a was not checked/.env: sensitive file", "code logic cannot be checked — a person must review"] };
  assert.match(notCheckedText(body), /Not checked this time: 2,/);
});

test("vsc_16 the time of a snapshot is the time of this computer", () => {
  const present = require("../src/present");
  const list = h.snapshotList();
  const at = new Date(2026, 11, 28, 0, 5, 9);
  list.snapshots[0].created_unix_ms = at.getTime();
  assert.match(present.snapshotItems(list)[0].detail, /^2026-12-28 00:05:09 · /);
  list.snapshots[0].created_unix_ms = 9e15;
  assert.match(present.snapshotItems(list)[0].detail, /^unknown time · /);
});
