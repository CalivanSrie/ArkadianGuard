import { test } from "node:test";
import assert from "node:assert/strict";
import { buildRedacted, checkFindings, summarizeKinds, FindingError } from "../src/lib/replace.mjs";
import { readFile } from "node:fs/promises";
import path from "node:path";
import { REPO_ROOT, engine, webCases } from "./helpers.mjs";

const f = (rule_id, start, end, category = "secret", severity = "high") => ({
  rule_id,
  category,
  severity,
  line: 1,
  start,
  end,
});

test("brw_8 the text is rebuilt from UTF-16 offsets around emoji and non-Latin text", () => {
  const text = "\u0e23\u0e2b\u0e31\u0e2a \u{1F600} key AKIAARKGUARDFAKE0001 end";
  const start = text.indexOf("AKIA");
  const out = buildRedacted(text, [f("aws-access-key-id", start, start + 20)], ["aws-access-key-id"]);
  assert.equal(out.text, "\u0e23\u0e2b\u0e31\u0e2a \u{1F600} key [[ARKGUARD:aws-access-key-id:1]] end");
  assert.deepEqual(out.replaced, [{ rule: "aws-access-key-id", count: 1 }]);
});

test("brw_8 the same value keeps its number and other values count up per kind", () => {
  const text = "a=X1 b=Y2 c=X1 d=Z3";
  const findings = [f("k", 2, 4), f("k", 7, 9), f("k", 12, 14), f("j", 17, 19)];
  const out = buildRedacted(text, findings, ["k", "j"]);
  assert.equal(out.text, "a=[[ARKGUARD:k:1]] b=[[ARKGUARD:k:2]] c=[[ARKGUARD:k:1]] d=[[ARKGUARD:j:1]]");
  const some = buildRedacted(text, findings, ["j"]);
  assert.equal(some.text, "a=X1 b=Y2 c=X1 d=[[ARKGUARD:j:1]]");
  assert.throws(() => buildRedacted("abcdef", [f("k", 0, 4), f("j", 2, 6)], ["k", "j"]), FindingError);
  const inside = buildRedacted("abcdef", [f("k", 0, 6), f("j", 2, 4)], ["k", "j"]);
  assert.equal(inside.text, "[[ARKGUARD:k:1]]");
  const unchosen = buildRedacted("abcdef", [f("k", 0, 4), f("j", 2, 6)], ["j"]);
  assert.equal(unchosen.text, "ab[[ARKGUARD:j:1]]");
});

test("brw_8 findings that do not fit the text are refused", () => {
  const bad = [
    [f("k", 0, 99)],
    [f("k", 3, 3)],
    [f("k", -1, 2)],
    [f("k", 0.5, 2)],
    [f("Bad Rule", 0, 2)],
    [f("k", 0, 2, "money")],
    [f("k", 0, 2, "secret", "urgent")],
    [null],
    "not a list",
  ];
  for (const findings of bad) {
    assert.throws(() => checkFindings("abcdef", findings), FindingError);
  }
});

test("brw_8 the rebuilt text equals the engine's own redaction for every website case", async () => {
  for (const [input] of webCases) {
    const scan = await engine.scan(input, "report");
    const rules = [...new Set(scan.findings.map((finding) => finding.rule_id))];
    const built = buildRedacted(input, scan.findings, rules);
    assert.equal(built.text, (await engine.redact(input, "report")).text, JSON.stringify(input));
  }
});

test("brw_25 the kinds a placeholder may name are exactly the kinds the engine finds in text", async () => {
  const { PLACEHOLDER_RULES } = await import("../src/lib/replace.mjs");
  const rules = await readFile(path.join(REPO_ROOT, "crates", "core", "rules", "secrets.toml"), "utf8");
  const labels = await readFile(path.join(REPO_ROOT, "crates", "core", "src", "labels.rs"), "utf8");
  const content = [...rules.matchAll(/^\[\[content\]\]\r?\nid = "([^"]+)"/gm)].map((match) => match[1]);
  const coded = [...labels.matchAll(/_RULE: &str = "([^"]+)"/g)].map((match) => match[1]);
  assert.ok(content.length > 20 && coded.length === 2);
  assert.deepEqual([...PLACEHOLDER_RULES].sort(), [...content, ...coded].sort());
});

test("brw_25 a finding that partly overlaps a known one keeps the part the known one does not cover", async () => {
  const { findingsBesidePlaceholders } = await import("../src/lib/replace.mjs");
  const own = "[[ARKGUARD:github-token:1]]";
  const text = `${own}abc def`;
  const at = text.indexOf("abc");
  const found = findingsBesidePlaceholders(text, [f("k", at, at + 3)], [[f("j", at - 5, text.length)]]);
  assert.deepEqual(
    found.map((finding) => [finding.rule_id, text.slice(finding.start, finding.end)]),
    [["k", "abc"], ["j", " def"]],
  );
  assert.equal(buildRedacted(text, found, ["k", "j"]).text, `${own}[[ARKGUARD:k:1]][[ARKGUARD:j:1]]`);
});

test("brw_8 kinds are summed per rule with the worst severity first", () => {
  const kinds = summarizeKinds([
    f("b-rule", 0, 1, "pii", "low"),
    f("a-rule", 1, 2, "secret", "critical"),
    f("b-rule", 2, 3, "pii", "medium"),
  ]);
  assert.deepEqual(kinds, [
    { rule: "a-rule", category: "secret", severity: "critical", count: 1 },
    { rule: "b-rule", category: "pii", severity: "medium", count: 2 },
  ]);
});
