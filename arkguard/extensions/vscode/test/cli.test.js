"use strict";

const { test } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const h = require("./harness");
const { callCli, runCli, CliError, isTermsRefusal } = require("../src/cli");

function fake(t, rules) {
  const dir = h.tempDir("arkguard-cli-");
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const record = path.join(dir, "record.jsonl");
  const plan = path.join(dir, "plan.json");
  fs.writeFileSync(record, "");
  fs.writeFileSync(plan, JSON.stringify(rules));
  return {
    dir,
    record,
    records: () =>
      fs
        .readFileSync(record, "utf8")
        .trim()
        .split("\n")
        .filter((l) => l !== "")
        .map((l) => JSON.parse(l)),
    options: (extra = {}) => ({ program: process.execPath, prefixArgs: [h.FAKE_CLI, record, plan], args: ["scan"], cwd: dir, ...extra }),
  };
}

const rejectsWith = (kind, pattern) => (error) => {
  assert.ok(error instanceof CliError, `not a CliError: ${error}`);
  assert.equal(error.kind, kind);
  if (pattern) {
    assert.match(error.message, pattern);
  }
  return true;
};

test("vsc_3 a program that runs too long is stopped and reported", async (t) => {
  const f = fake(t, [{ sleepMs: 5000, json: { ok: 1 } }]);
  const started = Date.now();
  await assert.rejects(callCli(f.options({ timeoutMs: 300 }), [0]), rejectsWith("timeout", /did not finish within 0\.3 s/));
  assert.ok(Date.now() - started < 4000);
});

test("vsc_3 output over the size cap is stopped and reported", async (t) => {
  const f = fake(t, [{ flood: 4 * 1024 * 1024 }]);
  await assert.rejects(callCli(f.options({ maxOutputBytes: 256 * 1024 }), [0]), rejectsWith("too-large", /more than 262144 bytes/));
});

test("vsc_3 output that is not one JSON object is reported", async (t) => {
  for (const [raw, pattern] of [
    ["not json", /not valid JSON/],
    ["[1,2]", /not a JSON object/],
    ["null", /not a JSON object/],
    ['{"a":1}{"b":2}', /not valid JSON/],
    ["", /no JSON answer/],
  ]) {
    const f = fake(t, [{ raw }]);
    await assert.rejects(callCli(f.options(), [0]), (e) => e instanceof CliError && pattern.test(e.message));
  }
});

test("vsc_3 output that is not UTF-8 is reported", async (t) => {
  const f = fake(t, [{ rawHex: "7b2261223a2280227d" }]);
  await assert.rejects(callCli(f.options(), [0]), (e) => e instanceof CliError && e.kind === "invalid-json");
});

test("vsc_3 an exit code the command does not expect is reported", async (t) => {
  const f = fake(t, [{ exit: 3, json: { fine: true } }]);
  await assert.rejects(callCli(f.options(), [0]), rejectsWith("unexpected-exit", /exit 3/));
});

test("vsc_3 an error answer is reported with the program's message and kind", async (t) => {
  const f = fake(t, [{ exit: 66, json: { error: { kind: "not-found", message: "no such snapshot" } }, stderr: "detail line\n" }]);
  await assert.rejects(callCli(f.options(), [0, 66]), (e) => {
    rejectsWith("cli", /no such snapshot \(not-found, exit 66\)/)(e);
    assert.match(e.stderr, /detail line/);
    return true;
  });
});

test("vsc_5 the terms kind is recognised without relying on the message", async (t) => {
  const f = fake(t, [{ exit: 77, json: { error: { kind: "terms", message: "the terms were not accepted" } } }]);
  await assert.rejects(callCli(f.options(), [0]), rejectsWith("terms", /the terms were not accepted\. Run "arkguard license" in your own terminal/));
});

test("vsc_5 an older program's terms refusal is still recognised by its message", async (t) => {
  const f = fake(t, [{ exit: 77, json: { error: { kind: "refused", message: "Terms of Use: not accepted yet" } } }]);
  await assert.rejects(callCli(f.options(), [0]), rejectsWith("terms", /Run "arkguard license" in your own terminal/));
});

test("vsc_5 a terms answer whose exit code is not 77 is shown as the program's error", async (t) => {
  const f = fake(t, [{ exit: 65, json: { error: { kind: "terms", message: "Terms of Use: not accepted yet" } } }]);
  await assert.rejects(callCli(f.options(), [0]), rejectsWith("cli", /Terms of Use: not accepted yet \(terms, exit 65\)/));
});

test("vsc_5 another kind of error that mentions the terms is not taken as the terms refusal", async (t) => {
  const f = fake(t, [{ exit: 77, json: { error: { kind: "input", message: "Terms of Use: wrong code" } } }]);
  await assert.rejects(callCli(f.options(), [0]), rejectsWith("cli", /Terms of Use: wrong code \(input, exit 77\)/));
});

test("vsc_5 an older program's refusal whose message is not text is not taken as the terms refusal", async (t) => {
  for (const message of [undefined, null, 5, ["Terms of Use: not accepted yet"], { text: "Terms of Use" }]) {
    assert.equal(isTermsRefusal({ kind: "refused", message }, 77), false, String(message));
  }
  assert.equal(isTermsRefusal({ kind: "refused", message: "Terms of Use: not accepted yet" }, 77), true);
  assert.equal(isTermsRefusal({ kind: "terms", message: 5 }, 77), true);
  const f = fake(t, [{ exit: 77, json: { error: { kind: "refused", message: 5 } } }]);
  await assert.rejects(callCli(f.options(), [0]), rejectsWith("invalid-json", /unknown shape \(exit 77\)/));
});

test("plat_1 the program's platform refusal is recognised by its kind and exit 77", async (t) => {
  const f = fake(t, [h.PLATFORM]);
  await assert.rejects(callCli(f.options(), [0]), rejectsWith("platform", /^ArkadianGuard's program runs on Windows only for now — /));
});

test("plat_1 a platform answer whose exit code is not 77 is shown as the program's error", async (t) => {
  const f = fake(t, [{ exit: 65, json: { error: { kind: "platform", message: "runs on Windows only" } } }]);
  await assert.rejects(callCli(f.options(), [0]), rejectsWith("cli", /runs on Windows only \(platform, exit 65\)/));
});

test("vsc_3 a missing program is reported with its path", async (t) => {
  const f = fake(t, []);
  const missing = path.join(f.dir, "arkguard-missing");
  await assert.rejects(
    runCli({ program: missing, args: ["scan"], cwd: process.cwd() }),
    rejectsWith("not-found", new RegExp(missing.replace(/[\\^$.*+?()[\]{}|]/g, "\\$&"))),
  );
});

test("vsc_3 arguments must be a list of text", async () => {
  await assert.rejects(runCli({ program: process.execPath, args: "scan --json" }), rejectsWith("usage"));
  await assert.rejects(runCli({ program: process.execPath, args: ["scan", 1] }), rejectsWith("usage"));
});

test("vsc_3 the program gets no stdin and no shell", async (t) => {
  const f = fake(t, [{ json: { ok: true } }]);
  const tricky = ["a b", "$(echo x)", "x; y", "& z", "\"q\"", "%PATH%"];
  const result = await callCli(f.options({ args: tricky }), [0]);
  assert.deepEqual(result.body, { ok: true });
  const [record] = f.records();
  assert.deepEqual(record.argv, tricky);
  assert.equal(record.stdin, "");
});
