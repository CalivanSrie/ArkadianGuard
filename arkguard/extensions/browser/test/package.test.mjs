import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, readFile, writeFile, readdir, mkdir, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { pathToFileURL, fileURLToPath } from "node:url";
import path from "node:path";
import { build } from "../scripts/build.mjs";
import { manifestFor, siteStatus, validateSites, matchesUrl, SiteListError } from "../src/lib/sites.mjs";
import { popupText } from "../src/lib/popup-text.mjs";
import { EXTENSION_ID, EXTENSION_ROOT, REPO_ROOT, LISTED_SENDER, TEST_SITE, WASM_PATH, webCases, findingValues } from "./helpers.mjs";

const baseManifest = JSON.parse(await readFile(path.join(EXTENSION_ROOT, "manifest.json"), "utf8"));
const shippedSites = JSON.parse(await readFile(path.join(EXTENSION_ROOT, "src", "sites", "sites.json"), "utf8"));

async function filesUnder(folder) {
  const out = [];
  for (const entry of await readdir(folder, { withFileTypes: true })) {
    const full = path.join(folder, entry.name);
    if (entry.isDirectory()) {
      out.push(...(await filesUnder(full)));
    } else {
      out.push(full);
    }
  }
  return out;
}

function checkPreRelease(manifest) {
  assert.equal(manifest.manifest_version, 3);
  assert.equal(manifest.name, "ArkadianGuard");
  assert.equal(manifest.version, "0.9.1");
  assert.equal(manifest.version_name, "0.9.1-alpha.1");
  assert.match(manifest.version_name, /-(dev|internal|preview|alpha|beta|rc)/);
  assert.ok(Number(manifest.minimum_chrome_version) >= 111);
  assert.equal(manifest.author, undefined);
  assert.equal(manifest.homepage_url, undefined);
  assert.ok(!/official|stable|production ready|general availability/i.test(JSON.stringify(manifest)));
}

test("brw_1 the shipped manifest asks for activeTab only, reaches the listed sites only through their content scripts and is marked pre-release", async () => {
  assert.equal(shippedSites.length, 8);
  const built = manifestFor(baseManifest, shippedSites);
  assert.equal(baseManifest.content_scripts, undefined);
  assert.deepEqual(
    built.content_scripts.map((script) => script.matches),
    shippedSites.map((site) => site.matches),
  );
  for (const script of built.content_scripts) {
    assert.equal(script.matches.length, 1);
    assert.match(script.matches[0], /^https:\/\/[a-z0-9.-]+\/\*$/);
    assert.equal(script.all_frames, false);
    assert.equal(script.world, "ISOLATED");
  }
  for (const manifest of [baseManifest, built]) {
    checkPreRelease(manifest);
    assert.deepEqual(manifest.permissions, ["activeTab"]);
    assert.equal(manifest.host_permissions, undefined);
    assert.equal(manifest.optional_permissions, undefined);
    assert.equal(manifest.optional_host_permissions, undefined);
    assert.equal(manifest.web_accessible_resources, undefined);
    assert.equal(manifest.externally_connectable, undefined);
    assert.deepEqual(manifest.background, { service_worker: "background/worker.mjs", type: "module" });
    assert.equal(
      manifest.content_security_policy.extension_pages,
      "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; connect-src 'self'; style-src 'self'; img-src 'self'; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
    );
    assert.equal(manifest.content_security_policy.sandbox, undefined);
  }
});

test("brw_2 a listed site gets content scripts for its own https address only, and broad patterns are refused", () => {
  const manifest = manifestFor(baseManifest, [TEST_SITE]);
  assert.deepEqual(manifest.content_scripts, [
    {
      matches: ["https://chat.example.test/*"],
      js: ["content/core.js", "content/dom.js", "sites/test-chat.js", "content/main.js"],
      run_at: "document_start",
      all_frames: false,
      world: "ISOLATED",
    },
  ]);
  assert.equal(manifest.host_permissions, undefined);
  assert.deepEqual(manifest.permissions, ["activeTab"]);
  for (const pattern of ["<all_urls>", "*://*/*", "https://*/*", "http://chat.example.test/*", "https://chat.example.test/", "https://*.test/*x/*", "file:///*", "https://chat.example.test:8443/*", "https://*.chat.example.test/*", "https://*.example.test/c/*"]) {
    assert.throws(() => manifestFor(baseManifest, [{ ...TEST_SITE, matches: [pattern] }]), SiteListError, pattern);
  }
  for (const broken of [{ ...TEST_SITE, checked: "" }, { ...TEST_SITE, id: "Bad" }, { ...TEST_SITE, extra: 1 }, [TEST_SITE, TEST_SITE]].map((x) => (Array.isArray(x) ? x : [x]))) {
    assert.throws(() => validateSites(broken), SiteListError);
  }
  assert.equal(matchesUrl("https://a.chat.example.test/x", "https://*.chat.example.test/*"), false);
  assert.equal(matchesUrl("https://a.chat.example.test/x", "https://chat.example.test/*"), false);
  assert.equal(matchesUrl("https://chat.example.test/x", "https://chat.example.test/*"), true);
  assert.equal(matchesUrl("https://chat.example.test.evil.test/x", "https://chat.example.test/*"), false);
  assert.equal(matchesUrl("https://user@chat.example.test/x", "https://chat.example.test/*"), false);
});

test("brw_6 a page off the list is not checked here, a listed one is named, and the popup lists the sites", () => {
  for (const url of ["https://chat.example.test/c/1", "https://example.org/", "http://localhost:3000/", "file:///tmp/a.html", "http://chatgpt.com/", "https://copilot.microsoft.com/", "https://perplexity.ai/", "https://x.chatgpt.com/"]) {
    const status = siteStatus(url, shippedSites);
    assert.equal(status.state, "not-checked-here", url);
    const view = popupText(status, shippedSites);
    assert.equal(view.state, "Not checked here");
    assert.match(view.sites, /^Sites checked: ChatGPT, Claude, Gemini, Microsoft Copilot, Perplexity, DeepSeek, Mistral Le Chat, Grok\.$/);
  }
  for (const [url, name] of [["https://chatgpt.com/c/1", "ChatGPT"], ["https://copilot.com/chats/x", "Microsoft Copilot"], ["https://www.perplexity.ai/", "Perplexity"], ["https://chat.mistral.ai/work", "Mistral Le Chat"]]) {
    assert.equal(popupText(siteStatus(url, shippedSites), shippedSites).state, `Checked here: ${name}`);
  }
  assert.match(popupText(siteStatus("", []), []).sites, /No sites are listed yet/);
  assert.equal(siteStatus("", shippedSites).state, "unknown");
  assert.equal(popupText({ state: "unknown" }, shippedSites).state, "Not checked here");
  const listed = siteStatus("https://chat.example.test/c/1", [TEST_SITE]);
  assert.deepEqual(listed, { state: "checked", id: "test-chat", name: "Test chat" });
  assert.equal(popupText(listed, [TEST_SITE]).state, "Checked here: Test chat");
  assert.match(popupText(listed, [TEST_SITE]).detail, /without a file field on the page are not seen/);
});

test("brw_13 the build copies the engine into an ignored folder, writes the manifest and refuses to wipe other folders", async () => {
  const scratch = await mkdtemp(path.join(tmpdir(), "arkguard-browser-"));
  try {
    const out = path.join(scratch, "dist");
    const { manifest } = await build({ out, wasm: WASM_PATH });
    const files = (await filesUnder(out)).map((file) => path.relative(out, file).split(path.sep).join("/")).sort();
    assert.deepEqual(files, [
      ".arkguard-browser-build",
      "background/handler.mjs",
      "background/worker.mjs",
      "content/core.js",
      "content/dom.js",
      "content/main.js",
      "engine/arkguard-engine.mjs",
      "engine/arkguard_wasm.wasm",
      "icons/icon-128.png",
      "icons/icon-16.png",
      "icons/icon-32.png",
      "icons/icon-48.png",
      "lib/popup-text.mjs",
      "lib/protocol.mjs",
      "lib/replace.mjs",
      "lib/sites.mjs",
      "manifest.json",
      "popup/popup.css",
      "popup/popup.html",
      "popup/popup.mjs",
      ...shippedSites.map((site) => `sites/${site.id}.js`),
      "sites/sites.json",
    ].sort());
    assert.deepEqual(JSON.parse(await readFile(path.join(out, "manifest.json"), "utf8")), manifest);
    assert.deepEqual(await readFile(path.join(out, "engine", "arkguard_wasm.wasm")), await readFile(WASM_PATH));
    await build({ out, wasm: WASM_PATH });
    const other = path.join(scratch, "other");
    await mkdir(other);
    await writeFile(path.join(other, "keep.txt"), "keep");
    await assert.rejects(build({ out: other, wasm: WASM_PATH }), /not an ArkadianGuard build folder/);
    assert.equal(await readFile(path.join(other, "keep.txt"), "utf8"), "keep");
    for (const kept of [EXTENSION_ROOT, path.join(EXTENSION_ROOT, "src"), REPO_ROOT, path.dirname(REPO_ROOT), path.join(EXTENSION_ROOT, "src", "..")]) {
      await assert.rejects(build({ out: kept, wasm: WASM_PATH }), /holds the extension's own files/, kept);
    }
    assert.ok((await readdir(path.join(EXTENSION_ROOT, "src"))).includes("content"));
    await assert.rejects(build({ out, wasm: path.join(EXTENSION_ROOT, "manifest.json") }), /not a WebAssembly file/);
    const ignore = await readFile(path.join(EXTENSION_ROOT, ".gitignore"), "utf8");
    assert.ok(ignore.split(/\r?\n/).includes("dist/"));
  } finally {
    await rm(scratch, { recursive: true, force: true });
  }
});

test("brw_3 the built service worker loads the real engine lazily and answers through chrome.runtime messaging", async () => {
  const scratch = await mkdtemp(path.join(tmpdir(), "arkguard-browser-"));
  const saved = { chrome: globalThis.chrome, fetch: globalThis.fetch };
  try {
    const out = path.join(scratch, "dist");
    await build({ out, wasm: WASM_PATH });
    let reads = 0;
    globalThis.fetch = async (url) => {
      reads += 1;
      return new Response(await readFile(fileURLToPath(url)));
    };
    const start = async (tag) => {
      let listener = null;
      globalThis.chrome = {
        runtime: {
          id: EXTENSION_ID,
          getURL: (file) => pathToFileURL(path.join(out, file)).href,
          onMessage: { addListener: (fn) => (listener = fn) },
        },
      };
      await import(`${pathToFileURL(path.join(out, "background", "worker.mjs")).href}?start=${tag}`);
      return (message, sender) =>
        new Promise((resolve) => {
          assert.equal(listener(message, sender, resolve), true);
        });
    };
    const shipped = await start("empty");
    assert.equal(reads, 0);
    const refused = await shipped({ arkguard: 1, op: "scan", text: "password=hunter2" }, LISTED_SENDER);
    assert.equal(refused.reason, "not-checked-here");

    await writeFile(path.join(out, "sites", "sites.json"), JSON.stringify([TEST_SITE]));
    const send = await start("listed");
    for (const [input, expected] of webCases) {
      const scan = await send({ arkguard: 1, op: "scan", text: input }, LISTED_SENDER);
      assert.equal(scan.ok, true);
      if (input === expected) {
        assert.equal(scan.total, 0);
        continue;
      }
      const out2 = await send({ arkguard: 1, op: "redact", text: input, rules: scan.kinds.map((k) => k.rule) }, LISTED_SENDER);
      assert.notEqual(out2.text, input, JSON.stringify(input));
      const { text, ...rest } = out2;
      for (const value of (await findingValues(input)).filter((v) => v.length >= 3)) {
        assert.ok(!JSON.stringify(rest).includes(value) && !JSON.stringify(scan).includes(value));
      }
    }
    const readsAfterFirstStart = reads;
    const restarted = await start("restarted");
    await restarted({ arkguard: 1, op: "scan", text: "pin: 1660" }, LISTED_SENDER);
    assert.equal(reads, readsAfterFirstStart + 2);
  } finally {
    globalThis.chrome = saved.chrome;
    globalThis.fetch = saved.fetch;
    await rm(scratch, { recursive: true, force: true });
  }
});
