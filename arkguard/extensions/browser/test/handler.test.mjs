import { test } from "node:test";
import assert from "node:assert/strict";
import { EngineError } from "../../engine/arkguard-engine.mjs";
import { createHandler } from "../src/background/handler.mjs";
import { MAX_TEXT_UNITS } from "../src/lib/protocol.mjs";
import { PLACEHOLDER_RULES } from "../src/lib/replace.mjs";
import {
  EXTENSION_ID,
  LISTED_SENDER,
  TEST_SITE,
  engine,
  findingValues,
  realHandler,
  sharedCases,
  webCases,
  plain,
} from "./helpers.mjs";

function withoutText(answer) {
  const { text, ...rest } = answer;
  return JSON.stringify(rest);
}

test("brw_3 every changed website case comes back changed through the handler, and unchanged cases pass clean", async () => {
  const handle = realHandler();
  assert.ok(webCases.length >= 45);
  for (const [input, expected] of webCases) {
    const scan = await handle(plain({ arkguard: 1, op: "scan", text: input }), LISTED_SENDER);
    assert.equal(scan.ok, true, JSON.stringify(scan));
    assert.equal(scan.complete, true);
    if (input === expected) {
      assert.equal(scan.total, 0, `the website leaves ${JSON.stringify(input)} alone`);
      continue;
    }
    assert.ok(scan.total > 0, `nothing found in ${JSON.stringify(input)}`);
    const rules = scan.kinds.map((kind) => kind.rule);
    const out = await handle(plain({ arkguard: 1, op: "redact", text: input, rules }), LISTED_SENDER);
    assert.equal(out.ok, true, JSON.stringify(out));
    assert.notEqual(out.text, input, `nothing hidden in ${JSON.stringify(input)}`);
    assert.equal(out.text, (await engine.redact(input, "report")).text);
    assert.match(out.text, /\[\[ARKGUARD:[a-z0-9-]+:\d+\]\]/);
  }
});

test("red_1 the browser extension hides what every shared case says, and leaves the rest alone", async () => {
  const handle = realHandler();
  for (const { name, text, gone, stays } of sharedCases) {
    const scan = await handle(plain({ arkguard: 1, op: "scan", text }), LISTED_SENDER);
    assert.equal(scan.ok, true, name);
    if (gone.length === 0) {
      assert.equal(scan.total, 0, name);
      continue;
    }
    const out = await handle(plain({ arkguard: 1, op: "redact", text, rules: scan.kinds.map((kind) => kind.rule) }), LISTED_SENDER);
    assert.equal(out.ok, true, `${name}: ${JSON.stringify(out)}`);
    assert.deepEqual(gone.filter((part) => out.text.includes(part)), [], name);
    assert.deepEqual(stays.filter((part) => !out.text.includes(part)), [], name);
  }
});

test("brw_4 values never appear in an answer except inside the redacted text", async () => {
  const handle = realHandler();
  for (const [input] of webCases) {
    const values = (await findingValues(input)).filter((value) => value.length >= 3);
    const scan = await handle({ arkguard: 1, op: "scan", text: input }, LISTED_SENDER);
    const scanJson = JSON.stringify(scan);
    for (const value of values) {
      assert.ok(!scanJson.includes(value), `the scan answer for ${JSON.stringify(input)} carries a value`);
    }
    if (scan.total > 0) {
      const rules = scan.kinds.map((kind) => kind.rule);
      const out = await handle({ arkguard: 1, op: "redact", text: input, rules }, LISTED_SENDER);
      for (const value of values) {
        assert.ok(!withoutText(out).includes(value), `the redact answer for ${JSON.stringify(input)} carries a value`);
      }
    }
  }
  const leaky = createHandler({
    extensionId: EXTENSION_ID,
    loadSites: async () => [TEST_SITE],
    loadEngine: async () => ({
      scan: async (text) => {
        throw new EngineError(`refused ${text}`, "refused");
      },
    }),
  });
  const refused = await leaky({ arkguard: 1, op: "scan", text: "password=hunter2" }, LISTED_SENDER);
  assert.equal(refused.ok, false);
  assert.ok(!JSON.stringify(refused).includes("hunter2"));
});

test("brw_4 only the chosen kinds are replaced", async () => {
  const handle = realHandler();
  const text = "key AKIAARKGUARDFAKE0001 and password=hunter2";
  const scan = await handle({ arkguard: 1, op: "scan", text }, LISTED_SENDER);
  const rules = scan.kinds.map((kind) => kind.rule);
  assert.ok(rules.length >= 2);
  const aws = rules.find((rule) => rule.startsWith("aws"));
  const out = await handle({ arkguard: 1, op: "redact", text, rules: [aws] }, LISTED_SENDER);
  assert.equal(out.ok, true);
  assert.ok(!out.text.includes("AKIAARKGUARDFAKE0001"));
  assert.ok(out.text.includes("hunter2"));
  assert.deepEqual(out.replaced, [{ rule: aws, count: 1 }]);
});

test("brw_5 an engine refusal or failure is reported and never claims the text was checked", async () => {
  const handle = realHandler();
  const refused = await handle({ arkguard: 1, op: "scan", text: "\ud800 password=hunter2" }, LISTED_SENDER);
  assert.equal(refused.ok, false);
  assert.equal(refused.reason, "engine-refused");
  assert.equal(refused.checked, undefined);
  assert.match(refused.message, /Nothing was checked/);
  assert.ok(!JSON.stringify(refused).includes("hunter2"));

  const tooLarge = await handle({ arkguard: 1, op: "scan", text: "a".repeat(MAX_TEXT_UNITS - 8) }, LISTED_SENDER);
  assert.equal(tooLarge.reason, "too-large");
  const overLimit = await handle({ arkguard: 1, op: "scan", text: "a".repeat(MAX_TEXT_UNITS + 1) }, LISTED_SENDER);
  assert.equal(overLimit.reason, "too-large");

  let loads = 0;
  const flaky = realHandler({
    loadEngine: async () => {
      loads += 1;
      if (loads === 1) {
        throw new Error("the package lost its engine");
      }
      return engine;
    },
  });
  const failed = await flaky({ arkguard: 1, op: "scan", text: "pin: 1660" }, LISTED_SENDER);
  assert.equal(failed.ok, false);
  assert.equal(failed.reason, "engine-failed");
  assert.match(failed.message, /Nothing was checked/);
  const again = await flaky({ arkguard: 1, op: "scan", text: "pin: 1660" }, LISTED_SENDER);
  assert.equal(again.ok, true);
  assert.equal(loads, 2);
  await flaky({ arkguard: 1, op: "scan", text: "pin: 1660" }, LISTED_SENDER);
  assert.equal(loads, 2);
});

test("brw_5 a cut-short scan, findings that do not fit and a disagreeing engine replace nothing", async () => {
  const fake = (scan, redact) =>
    createHandler({
      extensionId: EXTENSION_ID,
      loadSites: async () => [TEST_SITE],
      loadEngine: async () => ({ scan: async () => scan, redact: async () => redact }),
    });
  const finding = { rule_id: "generic-password", category: "secret", severity: "high", line: 1, start: 9, end: 16 };
  const text = "password=hunter2";
  const cut = fake({ truncated: true, findings: [finding] }, { text: "x", withheld: true });
  const cutScan = await cut({ arkguard: 1, op: "scan", text }, LISTED_SENDER);
  assert.equal(cutScan.complete, false);
  const cutRedact = await cut({ arkguard: 1, op: "redact", text, rules: ["generic-password"] }, LISTED_SENDER);
  assert.equal(cutRedact.reason, "not-complete");
  const outside = fake({ truncated: false, findings: [{ ...finding, end: 99 }] }, { text });
  assert.equal((await outside({ arkguard: 1, op: "scan", text }, LISTED_SENDER)).reason, "mismatch");
  const disagree = fake({ truncated: false, findings: [finding] }, { text: "password=[[ARKGUARD:other:1]]" });
  const out = await disagree({ arkguard: 1, op: "redact", text, rules: ["generic-password"] }, LISTED_SENDER);
  assert.equal(out.reason, "mismatch");
  assert.equal(out.text, undefined);
});

test("brw_25 a placeholder ArkadianGuard wrote is not found again, and a real value beside it still is", async () => {
  const handle = realHandler();
  const scan = async (text) => handle({ arkguard: 1, op: "scan", text }, LISTED_SENDER);
  const redact = async (text) => {
    const rules = (await scan(text)).kinds.map((kind) => kind.rule);
    return handle({ arkguard: 1, op: "redact", text, rules }, LISTED_SENDER);
  };
  for (const text of ["login password=hunter2", "password is hunter2", "Authorization: Bearer hunter2hunter2hunter2", "token=AKIAARKGUARDFAKE0001"]) {
    assert.ok((await scan(text)).total > 0, text);
    const out = await redact(text);
    assert.equal(out.ok, true, text);
    assert.equal((await scan(out.text)).total, 0, out.text);
  }
  const own = "[[ARKGUARD:secret-assignment:1]]";
  for (const text of [`password=${own}hunter2`, `password=hunter2${own}`, "password=[[ARKGUARD:hunter2:1]]", "password=[[ARKGUARD:secret-assignment:123456789]]"]) {
    assert.ok((await scan(text)).total > 0, text);
  }
  for (const text of [`password is hunter2${own}`, `password is hunter2;${own}`, `password is ${own}hunter2`]) {
    assert.ok((await scan(text)).total > 0, text);
    const out = await redact(text);
    assert.equal(out.ok, true, `${text} ${JSON.stringify(out)}`);
    assert.ok(!out.text.includes("hunter2"), out.text);
  }
  for (const text of [`password: ${own}\nnext line`, `password is ${own} and then some words`]) {
    assert.equal((await scan(text)).total, 0, text);
  }
  const mixed = await redact(`old password=${own} new password=hunter2`);
  assert.equal(mixed.ok, true, JSON.stringify(mixed));
  assert.equal(mixed.text, `old password=${own} new password=[[ARKGUARD:secret-assignment:2]]`);
});

test("brw_25 words and addresses around a placeholder stay whole, and Replace never cuts into a placeholder", async () => {
  const handle = realHandler();
  const scan = async (text) => handle({ arkguard: 1, op: "scan", text }, LISTED_SENDER);
  const thai = "\u0e04\u0e23\u0e31\u0e1a";
  const secret = `ghp_${"ARKGUARDFAKE".repeat(3)}`;
  const texts = [
    `use ${secret}${thai}`,
    `use ${secret}/repo`,
    `use **${secret}**`,
    "postgres://app:Tr0ub4dor3x@db.realcorp.co.th:5432/main",
    `https://${secret}@github.com/a/b.git`,
    `https://me:${secret}@github.com/a/b.git`,
  ];
  for (const text of texts) {
    const first = await scan(text);
    assert.ok(first.total > 0, text);
    const out = await handle({ arkguard: 1, op: "redact", text, rules: first.kinds.map((kind) => kind.rule) }, LISTED_SENDER);
    assert.equal(out.ok, true, `${text} ${JSON.stringify(out)}`);
    assert.doesNotMatch(out.text, /ghp_|Tr0ub4dor/, text);
    assert.equal((await scan(out.text)).total, 0, out.text);
  }
  const own = "[[ARKGUARD:github-token:1]]";
  assert.ok((await scan(`x?token=${own}&password=hunter2`)).total > 0);
  for (const text of [`${own}${thai} password=hunter2`, `${own}john@realcorp.co.th`, `password=hunter2${own}${thai}`, `password is hunter2${own} ${thai}`]) {
    const found = await scan(text);
    assert.ok(found.total > 0, text);
    const out = await handle({ arkguard: 1, op: "redact", text, rules: found.kinds.map((kind) => kind.rule) }, LISTED_SENDER);
    assert.equal(out.ok, true, `${text} ${JSON.stringify(out)}`);
    assert.doesNotMatch(out.text, /hunter2|john/, text);
    assert.doesNotMatch(out.text.replaceAll(/\[\[ARKGUARD:[a-z-]+:\d+\]\]/g, ""), /ARKGUARD|\[\[|\]\]/, out.text);
  }
});

test("brw_25 a value typed right after, right before or between placeholders of any kind is found and replaced", async () => {
  const handle = realHandler();
  const ask = (op, text, rules) => handle({ arkguard: 1, op, text, ...(rules ? { rules } : {}) }, LISTED_SENDER);
  const values = ["0812345678", "081-234-5678", "4111111111111111", "1101700230708", "203.0.113.77", "password=hunter2"];
  const missed = [];
  for (const rule of PLACEHOLDER_RULES) {
    const own = `[[ARKGUARD:${rule}:1]]`;
    assert.equal((await ask("scan", `x ${own}${own} y ${own}, z`)).total, 0, rule);
    for (const value of values) {
      for (const text of [`x ${own}${value} y`, `x ${value}${own} y`, `x ${own}${value}${own} y`]) {
        const found = await ask("scan", text);
        if (found.total === 0) {
          missed.push(text);
          continue;
        }
        const out = await ask("redact", text, found.kinds.map((kind) => kind.rule));
        assert.equal(out.ok, true, `${text} ${JSON.stringify(out)}`);
        assert.ok(!out.text.includes(value.replace("password=", "")), out.text);
        assert.equal((await ask("scan", out.text)).total, 0, out.text);
      }
    }
  }
  assert.deepEqual(missed, []);
  for (const text of ["[[ARKGUARD:jwt:1]]password is hunter2", "[[ARKGUARD:jwt:1]],password is hunter2", "[[ARKGUARD:secret-label:1]]:password is hunter2"]) {
    assert.ok((await ask("scan", text)).total > 0, text);
  }
});

test("brw_25 a value beside a broken or made-up placeholder of any kind is found, and Replace takes it out", async () => {
  const handle = realHandler();
  const ask = (op, text, rules) => handle({ arkguard: 1, op, text, ...(rules ? { rules } : {}) }, LISTED_SENDER);
  const shapes = [
    (rule) => `[[ARKGUARD:${rule}]]`,
    (rule) => `[[ARKGUARD:${rule}:0]]`,
    (rule) => `[[ARKGUARD:${rule}:1234567]]`,
    (rule) => `[[ARKGUARD:${rule}:1]`,
    (rule) => `[[ARKGUARD:${rule}:1`,
    (rule) => `[ARKGUARD:${rule}:1]]`,
    (rule) => `[[arkguard:${rule}:1]]`,
    (rule) => `[[ARKGUARD: ${rule} : 1 ]]`,
    (rule) => `[[ARKGUARD:made-up-${rule}:1]]`,
  ];
  const missed = [];
  for (const rule of PLACEHOLDER_RULES) {
    for (const shape of shapes) {
      const marker = shape(rule);
      for (const value of ["password is hunter2", "081-234-5678", "203.0.113.77"]) {
        for (const text of [`x ${marker}${value} y`, `x ${value}${marker} y`]) {
          const found = await ask("scan", text);
          if (found.total === 0) {
            missed.push(text);
            continue;
          }
          const out = await ask("redact", text, found.kinds.map((kind) => kind.rule));
          assert.equal(out.ok, true, text);
          assert.ok(!out.text.includes(value.replace("password is ", "")), `${text} became ${out.text}`);
        }
      }
    }
  }
  assert.deepEqual(missed, []);
  assert.equal((await ask("scan", "the word ARKGUARD: and [[ARKGUARD:made-up:1]] alone")).total, 0);
});

test("brw_25 Replace is not refused when the words between two placeholders read as a value", async () => {
  const handle = realHandler();
  const ask = (op, text, rules) => handle({ arkguard: 1, op, text, ...(rules ? { rules } : {}) }, LISTED_SENDER);
  const secret = `ghp_${"ARKGUARDFAKE".repeat(3)}`;
  const own = "[[ARKGUARD:github-token:1]]";
  for (const [text, expected] of [
    [`password=${own}&token=${secret}`, `password=${own}[[ARKGUARD:secret-assignment:1]][[ARKGUARD:github-token:2]]`],
    [`https://x.co/?password=${own}&token=${secret} end`, `https://x.co/?password=${own}[[ARKGUARD:secret-assignment:1]][[ARKGUARD:github-token:2]] end`],
    [`password=${own}/${secret} and ${secret}`, `password=${own}[[ARKGUARD:secret-assignment:1]][[ARKGUARD:github-token:2]] and [[ARKGUARD:github-token:2]]`],
  ]) {
    const found = await ask("scan", text);
    assert.ok(found.total > 0, text);
    const out = await ask("redact", text, found.kinds.map((kind) => kind.rule));
    assert.equal(out.ok, true, `${text} ${JSON.stringify(out)}`);
    assert.equal(out.text, expected);
    let rebuilt = "";
    let position = 0;
    for (const edit of out.edits) {
      rebuilt += text.slice(position, edit.start) + edit.token;
      position = edit.end;
    }
    assert.equal(rebuilt + text.slice(position), expected);
    assert.equal((await ask("scan", out.text)).total, 0, out.text);
  }
});

test("brw_6 a page that is not on the list gets not checked here", async () => {
  const handle = realHandler();
  const request = { arkguard: 1, op: "scan", text: "password=hunter2" };
  const cases = [
    { ...LISTED_SENDER, url: "https://other.example.test/c/1" },
    { ...LISTED_SENDER, url: "http://chat.example.test/c/1" },
    { ...LISTED_SENDER, url: "https://chat.example.test.evil.test/" },
    { ...LISTED_SENDER, frameId: 2 },
    { ...LISTED_SENDER, tab: undefined },
    { id: EXTENSION_ID, url: "chrome-extension://arkguardtestextensionid/popup/popup.html" },
  ];
  for (const sender of cases) {
    const out = await handle(request, sender);
    assert.equal(out.ok, false);
    assert.equal(out.reason, "not-checked-here", JSON.stringify(sender));
  }
  const empty = realHandler({ loadSites: async () => [] });
  assert.equal((await empty(request, LISTED_SENDER)).reason, "not-checked-here");
  const broken = realHandler({ loadSites: async () => [{ id: "x" }] });
  assert.equal((await broken(request, LISTED_SENDER)).reason, "not-checked-here");
  const stranger = await handle(request, { ...LISTED_SENDER, id: "another-extension" });
  assert.equal(stranger.reason, "bad-request");
});

test("brw_7 malformed messages are refused before the engine runs", async () => {
  let loads = 0;
  const handle = realHandler({
    loadEngine: async () => {
      loads += 1;
      return engine;
    },
  });
  const bad = [
    null,
    "scan",
    42,
    [],
    {},
    { op: "scan", text: "x" },
    { arkguard: 2, op: "scan", text: "x" },
    { arkguard: 1, op: "delete", text: "x" },
    { arkguard: 1, op: "__proto__", text: "x" },
    { arkguard: 1, op: "scan" },
    { arkguard: 1, op: "scan", text: 5 },
    { arkguard: 1, op: "scan", text: "x", level: "strict" },
    { arkguard: 1, op: "scan", text: "x", rules: ["a"] },
    { arkguard: 1, op: "redact", text: "x" },
    { arkguard: 1, op: "redact", text: "x", rules: [] },
    { arkguard: 1, op: "redact", text: "x", rules: "aws" },
    { arkguard: 1, op: "redact", text: "x", rules: ["Bad Rule"] },
    { arkguard: 1, op: "redact", text: "x", rules: ["a", "a"] },
    { arkguard: 1, op: "redact", text: "x", rules: [1] },
    { arkguard: 1, op: "restore", text: "x", values: [] },
    { arkguard: 1, op: "version" },
  ];
  for (const message of bad) {
    const out = await handle(message, LISTED_SENDER);
    assert.equal(out.ok, false, JSON.stringify(message));
    assert.equal(out.reason, "bad-request", JSON.stringify(message));
  }
  assert.equal(loads, 0);
});
