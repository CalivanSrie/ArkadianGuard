"use strict";

const fs = require("node:fs");

const [recordFile, planFile, ...argv] = process.argv.slice(2);
let stdin = null;
try {
  stdin = fs.readFileSync(0, "utf8");
} catch (error) {
  stdin = `unreadable: ${error.code}`;
}
fs.appendFileSync(recordFile, `${JSON.stringify({ argv, cwd: process.cwd(), stdin, envKeys: Object.keys(process.env).sort(), pathValue: process.env.PATH ?? null })}\n`);
const rules = JSON.parse(fs.readFileSync(planFile, "utf8"));
const rule = rules.find(
  (r) => (r.when ?? []).every((t) => argv.includes(t)) && !(r.unless ?? []).some((t) => argv.includes(t)),
);
if (!rule) {
  process.stdout.write(JSON.stringify({ error: { kind: "input", message: `fake: no rule for ${argv.join(" ")}` } }));
  process.exit(64);
}
if (rule.stderr) {
  process.stderr.write(rule.stderr);
}
const finish = () => {
  if (rule.flood) {
    const chunk = "x".repeat(64 * 1024);
    let left = rule.flood;
    const pump = () => {
      while (left > 0) {
        left -= chunk.length;
        if (!process.stdout.write(chunk)) {
          process.stdout.once("drain", pump);
          return;
        }
      }
      process.exitCode = rule.exit ?? 0;
    };
    pump();
    return;
  }
  if (rule.rawHex !== undefined) {
    process.stdout.write(Buffer.from(rule.rawHex, "hex"));
  } else if (rule.raw !== undefined) {
    process.stdout.write(rule.raw);
  } else if (rule.json !== undefined) {
    process.stdout.write(`${JSON.stringify(rule.json, null, 2)}\n`);
  }
  if (rule.noteEnd) {
    fs.appendFileSync(recordFile, `${JSON.stringify({ argv: ["ended", ...argv] })}\n`);
  }
  process.exitCode = rule.exit ?? 0;
};
if (rule.sleepMs) {
  setTimeout(finish, rule.sleepMs);
} else {
  finish();
}
