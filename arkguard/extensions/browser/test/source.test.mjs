import { test } from "node:test";
import assert from "node:assert/strict";
import { readdir, readFile } from "node:fs/promises";
import path from "node:path";
import { EXTENSION_ROOT } from "./helpers.mjs";

async function sourceFiles(folder) {
  const out = [];
  for (const entry of await readdir(folder, { withFileTypes: true })) {
    if (entry.name === "dist" || entry.name === "node_modules") {
      continue;
    }
    const full = path.join(folder, entry.name);
    if (entry.isDirectory()) {
      out.push(...(await sourceFiles(full)));
    } else {
      out.push(full);
    }
  }
  return out;
}

const HTML_COMMENT = ["<", "!--"].join("");
const LINE_COMMENT = new RegExp(String.raw`^\s*(//|/\*|\*/|${HTML_COMMENT})`);
const files = await sourceFiles(EXTENSION_ROOT);
const code = files.filter((file) => /\.(mjs|js|cjs|html|css)$/.test(file));
const read = async (file) => [path.relative(EXTENSION_ROOT, file), await readFile(file, "utf8")];

test("brw_14 no comments, no Thai script and no byte-order mark in the extension's files", async () => {
  assert.ok(code.length >= 15);
  for (const file of code) {
    const [name, text] = await read(file);
    for (const line of text.split("\n")) {
      assert.ok(!LINE_COMMENT.test(line), `${name} has a comment: ${line}`);
      assert.ok(!/\s\/\/\s/.test(line), `${name} has a trailing comment: ${line}`);
    }
    assert.ok(!text.includes(HTML_COMMENT), `${name} has an HTML comment`);
  }
  for (const file of files) {
    const [name, text] = await read(file);
    assert.ok(!/[\u0e00-\u0e7f]/.test(text), `${name} has Thai script`);
    assert.ok(!text.startsWith("\ufeff"), `${name} starts with a byte-order mark`);
  }
});

test("brw_15 no network, remote code, dynamic code, storage or page HTML injection in the extension's code", async () => {
  for (const file of code.filter((item) => item.includes(`${path.sep}src${path.sep}`))) {
    const [name, text] = await read(file);
    assert.ok(!/\beval\s*\(|new Function\b|\binnerHTML\b|outerHTML|insertAdjacentHTML|document\.write/.test(text), `${name} builds code or HTML from strings`);
    assert.ok(!/XMLHttpRequest|WebSocket|EventSource|sendBeacon|importScripts/.test(text), `${name} can reach the network`);
    assert.ok(!/chrome\.storage|localStorage|sessionStorage|indexedDB|caches\.|document\.cookie/.test(text), `${name} keeps data`);
    assert.ok(!/console\.(log|info|warn|error|debug)/.test(text), `${name} logs`);
    assert.ok(!/https?:\/\/[a-z0-9]/i.test(text), `${name} names a web address`);
    const fetches = text.match(/fetch\([^)]*\)?/g) ?? [];
    for (const call of fetches) {
      assert.match(call, /^fetch\(chrome\.runtime\.getURL\(/, `${name} fetches something other than its own package`);
    }
    assert.ok(!/import\(/.test(text), `${name} imports code at run time`);
    assert.ok(!/from\s+["']https?:/.test(text), `${name} imports remote code`);
  }
  const html = await readFile(path.join(EXTENSION_ROOT, "src", "popup", "popup.html"), "utf8");
  assert.ok(!/<script>(?!<)/.test(html) && !/\son[a-z]+=/.test(html), "the popup has inline script");
});
