import { test } from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import path from "node:path";
import vm from "node:vm";
import { validateSites, parsePattern, siteStatus } from "../src/lib/sites.mjs";
import { askPage, pageStatus, popupText } from "../src/lib/popup-text.mjs";
import { EXTENSION_ID, EXTENSION_ROOT, LISTED_SENDER, loadContent, plain, realHandler, until } from "./helpers.mjs";
import { h, makeDocument } from "./minidom.mjs";

const shipped = validateSites(JSON.parse(await readFile(path.join(EXTENSION_ROOT, "src", "sites", "sites.json"), "utf8")));
const mainCode = await readFile(path.join(EXTENSION_ROOT, "src", "content", "main.js"), "utf8");
const ASK = { arkguard: 1, op: "status" };
const POPUP = { id: EXTENSION_ID, url: `chrome-extension://${EXTENSION_ID}/popup/popup.html` };
const urlOf = (id) => `https://${parsePattern(shipped.find((site) => site.id === id).matches[0]).host}/`;
const never = () => new Promise(() => {});

class FakeEvent {
  constructor(type, init = {}) {
    this.type = type;
    Object.assign(this, init);
  }
}

const chatBox = () => h("form", {}, h("div", { class: "ProseMirror", contenteditable: "true" }), h("button", { type: "submit" }));

async function startPage({ id = "chatgpt", doc = makeDocument(chatBox()), host, handle, before, breakPage = () => {} } = {}) {
  const url = urlOf(id);
  const answerer = handle ?? realHandler({ loadSites: async () => shipped });
  const heard = [];
  const requests = [];
  const listeners = [];
  const context = await loadContent(["content/core.js", "content/dom.js", `sites/${id}.js`], {
    Event: FakeEvent,
    InputEvent: FakeEvent,
    KeyboardEvent: FakeEvent,
    TextDecoder,
    setTimeout,
    document: doc,
    location: { hostname: host ?? new URL(url).hostname },
    addEventListener: (type) => listeners.push(type),
    chrome: {
      runtime: {
        id: EXTENSION_ID,
        onMessage: { addListener: (listener) => heard.push(listener) },
        sendMessage: async (message) => {
          requests.push(plain(message));
          return plain(await answerer(plain(message), { ...LISTED_SENDER, url }));
        },
      },
    },
  }, before);
  breakPage(context);
  vm.runInContext(mainCode, context);
  const send = (message = ASK, sender = POPUP) =>
    new Promise((resolve, reject) => {
      const waits = heard.map((listener) => listener(message, sender, (answer) => resolve(plain(answer))));
      if (!waits.includes(true)) {
        reject(new Error("Could not establish connection. Receiving end does not exist."));
      }
    });
  return { doc, url, heard, requests, listeners, send };
}

async function popupOn(page, loading = false) {
  const answer = await askPage({ sendMessage: (tabId, message) => page.send(message) }, 7, never);
  return popupText(pageStatus(siteStatus(page.url, shipped), answer, loading), shipped);
}

test("brw_26 checked here is shown only when the page's own checker answers, its test check works and it sees the chat box", async () => {
  const page = await startPage();
  assert.deepEqual(await page.send(), { arkguard: 1, op: "status", id: "chatgpt", state: "ready", typing: false });
  assert.deepEqual(page.requests, [{ arkguard: 1, op: "scan", text: "" }]);
  const view = await popupOn(page);
  assert.equal(view.code, "checked");
  assert.equal(view.state, "Checked here: ChatGPT");
  const missing = popupText(pageStatus(siteStatus(page.url, shipped), null, false), shipped);
  assert.equal(missing.code, "not-running");
  assert.equal(missing.state, "Not checked here yet");
  assert.match(missing.detail, /Reload the page/);
  const loading = popupText(pageStatus(siteStatus(page.url, shipped), null, true), shipped);
  assert.equal(loading.code, "loading");
  assert.match(loading.detail, /still loading/);
});

test("brw_26 a page with no chat box is not called checked, and is once the box appears", async () => {
  const doc = makeDocument(h("form", {}, h("input", { type: "password" }), h("button", { type: "submit" })));
  const page = await startPage({ doc });
  const before = await popupOn(page);
  assert.equal(before.code, "no-box");
  assert.equal(before.state, "No chat box seen yet");
  assert.match(before.detail, /treat it as not checked/);
  const box = chatBox();
  const field = box.querySelector("div");
  field.checkVisibility = () => false;
  doc.querySelector("form").append(box);
  assert.equal((await popupOn(page)).code, "no-box");
  field.checkVisibility = () => true;
  assert.equal((await popupOn(page)).code, "checked");
});

test("brw_26 every listed site's checker answers with the id the popup expects", async () => {
  for (const { id } of shipped) {
    const page = await startPage({ id, doc: makeDocument(h("main", {})) });
    assert.deepEqual(await page.send(), { arkguard: 1, op: "status", id, state: "no-box", typing: id === "copilot" }, id);
  }
});

test("brw_26 a checker that cannot reach the engine or cannot start is not called checked", async () => {
  const broken = await startPage({
    handle: realHandler({
      loadSites: async () => shipped,
      loadEngine: async () => {
        throw new Error("no engine");
      },
    }),
  });
  assert.equal((await popupOn(broken)).code, "check-failed");
  const gone = await startPage({
    handle: async () => {
      throw new Error("Extension context invalidated.");
    },
  });
  assert.equal((await popupOn(gone)).code, "check-failed");
  const unreadable = await startPage();
  unreadable.doc.querySelectorAll = () => {
    throw new Error("page got in the way");
  };
  assert.equal((await popupOn(unreadable)).code, "check-failed");
  const blocked = await startPage({ breakPage: (context) => delete context.ArkadianGuard.dom });
  const view = await popupOn(blocked);
  assert.equal(view.code, "blocked");
  assert.match(view.detail, /stops sending/);
  assert.ok(blocked.listeners.includes("submit"));
});

test("brw_26 only the extension's own popup gets an answer, only to the exact question, and an unlisted host stays silent", async () => {
  const page = await startPage();
  for (const [message, sender] of [
    [ASK, { ...POPUP, id: "another-extension" }],
    [ASK, { ...POPUP, tab: { id: 7 } }],
    [ASK, null],
    [null, POPUP],
    ["status", POPUP],
    [{ ...ASK, extra: 1 }, POPUP],
    [{ arkguard: 2, op: "status" }, POPUP],
    [{ arkguard: 1, op: "scan" }, POPUP],
  ]) {
    await assert.rejects(page.send(message, sender), /Receiving end/, JSON.stringify([message, sender]));
  }
  assert.deepEqual(page.requests, []);
  const other = await startPage({ host: "chat.example.org" });
  assert.equal(other.heard.length, 0);
  assert.equal((await popupOn(other)).code, "not-running");
});

test("brw_26 answers that are late, broken or from another site's checker are not trusted", async () => {
  const listed = siteStatus(urlOf("chatgpt"), shipped);
  const ready = { arkguard: 1, op: "status", id: "chatgpt", state: "ready" };
  assert.equal(pageStatus(listed, ready, false).state, "checked");
  for (const answer of [undefined, null, true, "ready", {}, { ...ready, id: "claude" }, { ...ready, id: undefined }, { ...ready, arkguard: 2 }, { ...ready, op: "scan" }, { ...ready, state: "checked" }, { ...ready, state: "toString" }]) {
    assert.equal(pageStatus(listed, answer ?? null, false).state, "not-running", JSON.stringify(answer));
  }
  assert.deepEqual(pageStatus({ state: "not-checked-here" }, ready, false), { state: "not-checked-here" });
  assert.deepEqual(pageStatus({ state: "unknown" }, ready, false), { state: "unknown" });
  const asked = [];
  const tabs = {
    sendMessage: (...rest) => {
      asked.push(rest);
      return never();
    },
  };
  assert.equal(await askPage(tabs, 7, async () => undefined), null);
  assert.deepEqual(asked, [[7, ASK, { frameId: 0 }]]);
  assert.equal(await askPage({ sendMessage: () => { throw new Error("no tab"); } }, 7, never), null);
});

test("brw_26 the popup page asks the tab again while it is open and follows what the page answers", async () => {
  const saved = Object.fromEntries(["document", "chrome", "fetch", "addEventListener"].map((name) => [name, globalThis[name]]));
  const parts = Object.fromEntries(["release", "state", "detail", "sites"].map((id) => [id, { textContent: "", dataset: {} }]));
  const closers = [];
  const seen = [];
  const turns = [
    () => Promise.reject(new Error("Receiving end does not exist")),
    async () => ({ arkguard: 1, op: "status", id: "chatgpt", state: "no-box" }),
    async () => ({ arkguard: 1, op: "status", id: "chatgpt", state: "ready" }),
  ];
  let turn = 0;
  let failQuery = false;
  try {
    globalThis.document = { getElementById: (id) => parts[id] };
    globalThis.addEventListener = (type, listener) => type === "pagehide" && closers.push(listener);
    globalThis.fetch = async () => new Response(JSON.stringify(shipped));
    globalThis.chrome = {
      runtime: { getURL: (file) => file, getManifest: () => ({ version: "0.9.2", version_name: "0.9.2-alpha.1" }) },
      tabs: {
        query: async () => {
          if (failQuery) {
            throw new Error("no window");
          }
          return [{ id: 7, url: urlOf("chatgpt"), status: "complete" }];
        },
        sendMessage: () => {
          seen.push(parts.state.dataset.state);
          const answer = turns[Math.min(turn, turns.length - 1)]();
          turn += 1;
          return answer;
        },
      },
    };
    await import("../src/popup/popup.mjs");
    await until(() => parts.state.dataset.state === "checked", "the popup to follow the page");
    assert.deepEqual(seen.slice(0, 3), [undefined, "not-running", "no-box"]);
    assert.equal(parts.state.textContent, "Checked here: ChatGPT");
    turns.push(async () => ({ arkguard: 1, op: "status", id: "chatgpt", state: "empty" }));
    await until(() => parts.state.dataset.state === "empty", "the popup to show the empty box");
    assert.doesNotMatch(parts.detail.textContent, /writing box/);
    turns.push(async () => ({ arkguard: 1, op: "status", id: "chatgpt", state: "empty", saves: true }));
    await until(() => /writing box/.test(parts.detail.textContent), "the popup to add the note under the same title");
    failQuery = true;
    await until(() => parts.state.dataset.state === "unknown", "the popup to drop an old answer");
    assert.equal(closers.length, 1);
  } finally {
    closers.forEach((close) => close());
    Object.assign(globalThis, saved);
  }
});

test("brw_26 an open writing box on ChatGPT is not shown as fully checked, and other sites and a page without one are unchanged", async () => {
  const note = h("div", { class: "ProseMirror", contenteditable: "true", role: "textbox" });
  const doc = makeDocument(h("body", {}, chatBox(), h("aside", {}, note)));
  const page = await startPage({ doc });
  assert.deepEqual(await page.send(), { arkguard: 1, op: "status", id: "chatgpt", state: "ready", typing: false, saves: true });
  const view = await popupOn(page);
  assert.equal(view.code, "send-only");
  assert.equal(view.state, "Only the chat box is checked: ChatGPT");
  assert.match(view.detail, /ChatGPT can save what is in it to its server while you write/);
  assert.match(view.detail, /Do not type or paste secrets there/);
  note.checkVisibility = () => false;
  assert.equal((await popupOn(page)).code, "checked");
  note.checkVisibility = () => true;
  note.setAttribute("aria-readonly", "true");
  assert.equal((await popupOn(page)).code, "checked");
  note.setAttribute("aria-readonly", "false");
  const second = makeDocument(h("body", {}, chatBox(), chatBox()));
  assert.equal((await popupOn(await startPage({ doc: second }))).code, "send-only");
  const wrapped = makeDocument(h("body", {}, h("div", { contenteditable: "true" }, chatBox())));
  assert.equal((await popupOn(await startPage({ doc: wrapped }))).code, "checked");
  const odd = await startPage({ doc: makeDocument(h("body", {}, chatBox(), h("textarea", {}))) });
  Object.defineProperty(odd.doc.querySelector("textarea"), "readOnly", { get() { throw new Error("page got in the way"); } });
  assert.equal((await popupOn(odd)).code, "send-only");
  doc.querySelector("form").querySelector("button").remove();
  const empty = await popupOn(page);
  assert.equal(empty.code, "empty");
  assert.match(empty.detail, /such as a writing box/);
  doc.querySelector("form").remove();
  const alone = await popupOn(page);
  assert.equal(alone.code, "no-box");
  assert.match(alone.detail, /such as a writing box/);
  note.remove();
  assert.doesNotMatch((await popupOn(page)).detail, /writing box/);
  const other = await startPage({ id: "mistral", doc: makeDocument(h("body", {}, chatBox(), h("aside", {}, h("div", { contenteditable: "true" })))) });
  assert.equal((await popupOn(other)).code, "checked");
});
