import { test } from "node:test";
import assert from "node:assert/strict";
import { readFile, readdir } from "node:fs/promises";
import path from "node:path";
import vm from "node:vm";
import { validateSites, parsePattern } from "../src/lib/sites.mjs";
import { EXTENSION_ROOT, LISTED_SENDER, engine, loadContent, plain, pressUntilChecked, realHandler, until } from "./helpers.mjs";
import { h, makeDocument } from "./minidom.mjs";

const shipped = JSON.parse(await readFile(path.join(EXTENSION_ROOT, "src", "sites", "sites.json"), "utf8"));
const mainCode = await readFile(path.join(EXTENSION_ROOT, "src", "content", "main.js"), "utf8");
const SECRET = "deploy key AKIAARKGUARDFAKE0001 for the bucket";
const CLEAN = "what is a good name for a cat";

class FakeEvent {
  constructor(type, init = {}) {
    this.type = type;
    Object.assign(this, init);
  }
}

const globals = () => ({ Event: FakeEvent, InputEvent: FakeEvent, KeyboardEvent: FakeEvent, TextDecoder, setTimeout });
const hostOf = (site) => parsePattern(site.matches[0]).host;
const siteById = (id) => shipped.find((site) => site.id === id);

async function adapterFor(id) {
  const context = await loadContent(["content/core.js", "content/dom.js", `sites/${id}.js`], globals());
  const adapters = context.ArkadianGuard.adapters;
  assert.equal(adapters.length, 1);
  return adapters[0];
}

async function startSite(id, doc, choose = () => "pass") {
  const site = siteById(id);
  const host = hostOf(site);
  const listeners = [];
  const dialogs = [];
  const requests = [];
  const handle = realHandler({ loadSites: async () => shipped });
  const sender = { ...LISTED_SENDER, url: `https://${host}/` };
  const sendMessage = async (message) => {
    requests.push(message.op);
    return plain(await handle(plain(message), sender));
  };
  const context = await loadContent(["content/core.js", "content/dom.js", `sites/${id}.js`], {
    ...globals(),
    document: doc,
    location: { hostname: host },
    addEventListener: (type, listener) => listeners.push({ type, listener }),
    chrome: { runtime: { sendMessage } },
  });
  const space = context.ArkadianGuard;
  space.dom = Object.freeze({
    ...space.dom,
    showDialog: async (unused, model) => {
      dialogs.push(plain(model));
      return { action: choose(model), unticked: [] };
    },
  });
  vm.runInContext(mainCode, context);
  const fire = (type, init) => {
    const event = {
      type,
      prevented: false,
      preventDefault() {
        this.prevented = true;
      },
      stopImmediatePropagation() {},
      ...init,
    };
    for (const entry of listeners.filter((item) => item.type === type)) {
      entry.listener(event);
    }
    return event;
  };
  return { dialogs, requests, fire, adapter: space.adapters[0] };
}

const enter = (target) => ({ key: "Enter", target, shiftKey: false, altKey: false, ctrlKey: false, metaKey: false });
const typed = (text) => [h("p", {}, text)];

const fixtures = {
  chatgpt: (text) => {
    const composer = h("div", { class: "ProseMirror", contenteditable: "true", "data-composer-markdown": "", id: "prompt-textarea" }, ...typed(text));
    const send = h("button", { type: "submit", "data-testid": "send-button" });
    const other = h("button", { type: "button", "aria-label": "Attach" });
    const decoy = h("textarea", { name: "search-chats" });
    const doc = makeDocument(h("body", {}, h("nav", {}, h("button", { type: "button" }), decoy), h("main", {}, h("form", {}, composer, other, send))));
    return { doc, composer, send, other, decoy };
  },
  claude: (text) => {
    const composer = h("div", { class: "ProseMirror", contenteditable: "true", "data-testid": "chat-input" }, ...typed(text));
    const send = h("button", { "data-testid": "chat-input-send", type: "submit" });
    const other = h("button", { type: "button", "data-testid": "input-menu-plus" });
    const decoy = h("input", { type: "text", placeholder: "Search" });
    const doc = makeDocument(h("body", {}, h("nav", {}, decoy), h("form", {}, h("fieldset", {}, composer, other, send))));
    return { doc, composer, send, other, decoy };
  },
  gemini: (text) => {
    const composer = h("div", { class: "ql-editor textarea", contenteditable: "true", role: "textbox" }, ...typed(text));
    const send = h("button", { class: "mdc-icon-button" });
    const other = h("button", { class: "upload-card-button" });
    const decoy = h("div", { contenteditable: "true", class: "notes" });
    const doc = makeDocument(
      h("body", {}, decoy, h("input-area-v2", {}, h("rich-textarea", {}, composer), other, h("gem-icon-button", { class: "send-button" }, send))),
    );
    return { doc, composer, send, other, decoy };
  },
  copilot: (text) => {
    const composer = h("span", { id: "m365-chat-editor-target-element", contenteditable: "true", "data-lexical-editor": "true", role: "textbox" }, ...typed(text));
    const send = h("button", { class: "fai-SendButton", type: "button" });
    const other = h("button", { class: "fai-AttachButton", type: "button" });
    const decoy = h("textarea", { placeholder: "Feedback" });
    const doc = makeDocument(h("body", {}, h("aside", {}, decoy), h("div", { class: "composer" }, composer, other, send)), {
      decorate: (value) => `\u200b${value}\u200d`,
    });
    return { doc, composer, send, other, decoy };
  },
  perplexity: (text) => {
    const composer = h("div", { contenteditable: "true", "data-lexical-editor": "true", role: "textbox", id: "ask-input" }, ...typed(text));
    const send = h("button", { type: "button", "aria-label": "Submit", class: "bg-super rounded-full" });
    const other = h("button", { type: "button", "aria-label": "Attach", class: "rounded-md" });
    const decoy = h("input", { type: "search", placeholder: "Search threads" });
    const link = h("a", { href: "/discover" });
    const doc = makeDocument(h("body", {}, h("nav", {}, decoy, link), h("div", { class: "rounded-3xl" }, composer, h("div", {}, other, send))));
    return { doc, composer, send, other, decoy, link };
  },
  deepseek: (text) => {
    const composer = h("textarea", { name: "search", placeholder: "Message DeepSeek" }, text);
    const send = h("div", { role: "button", class: "ds-button ds-button--primary ds-button--filled", "aria-disabled": "false" });
    const other = h("div", { role: "button", class: "ds-button ds-button--secondary" });
    const decoy = h("input", { type: "text", name: "rename" });
    const doc = makeDocument(h("body", {}, h("aside", {}, decoy), h("div", { class: "composer" }, composer, other, send)));
    return { doc, composer, send, other, decoy };
  },
  mistral: (text) => {
    const composer = h("div", { class: "ProseMirror rich-text-editor", contenteditable: "true" }, ...typed(text));
    const send = h("button", { type: "submit" });
    const other = h("button", { type: "button" });
    const decoy = h("div", { contenteditable: "true", class: "canvas-editor" });
    const doc = makeDocument(h("body", {}, h("section", {}, decoy), h("form", {}, composer, other, send)));
    return { doc, composer, send, other, decoy };
  },
  grok: (text) => {
    const composer = h("div", { contenteditable: "true", "data-query-bar-editor": "", class: "tiptap" }, ...typed(text));
    const send = h("button", { "data-testid": "chat-submit", "data-composer-action": "send", type: "submit" });
    const other = h("button", { type: "button", "aria-label": "Attach" });
    const decoy = h("div", { contenteditable: "true", class: "rename" });
    const doc = makeDocument(h("body", {}, decoy, h("form", {}, h("div", { "data-testid": "chat-input" }, composer), other, send)));
    return { doc, composer, send, other, decoy };
  },
};

test("brw_19 every listed site has its adapter, one exact https host, and the date of the owner's live check", async () => {
  validateSites(shipped);
  assert.deepEqual(shipped.map((site) => site.id).sort(), Object.keys(fixtures).sort());
  const files = (await readdir(path.join(EXTENSION_ROOT, "src", "sites"))).filter((name) => name.endsWith(".js")).sort();
  assert.deepEqual(files, shipped.map((site) => `${site.id}.js`).sort());
  for (const site of shipped) {
    assert.equal(site.matches.length, 1, site.id);
    assert.equal(parsePattern(site.matches[0]).pathPrefix, "/", site.id);
    assert.equal(site.checked, "2026-12-12", site.id);
    const adapter = await adapterFor(site.id);
    assert.equal(adapter.id, site.id);
    assert.deepEqual([...adapter.hosts], [hostOf(site)]);
  }
  assert.equal(hostOf(siteById("copilot")), "copilot.com");
});

test("brw_19 each adapter finds the chat box and send button the owner saw, and not the other fields and buttons on the page", async () => {
  for (const id of Object.keys(fixtures)) {
    const adapter = await adapterFor(id);
    const page = fixtures[id]("hello there");
    assert.deepEqual([...adapter.inputs(page.doc)], [page.composer], id);
    assert.equal(adapter.findInput(page.doc), page.composer, id);
    assert.equal(adapter.isInput(page.composer.children[0] ?? page.composer), true, id);
    assert.equal(adapter.isInput(page.decoy), false, id);
    assert.equal(adapter.isInput(page.send), false, id);
    assert.equal(adapter.readText(page.composer), "hello there", id);
    assert.equal(adapter.isSendButton(page.send, page.doc), true, id);
    assert.equal(adapter.inputForPress(page.doc, page.send), page.composer, id);
    if (id !== "perplexity") {
      assert.equal(adapter.isSendButton(page.other, page.doc), false, id);
      assert.equal(adapter.isSendButton(page.decoy, page.doc), false, id);
      assert.equal(adapter.send(page.doc, { kind: "key", input: page.composer }), true, id);
      assert.equal(page.send.clicks, 1, id);
      assert.equal(adapter.send(page.doc, { kind: "click", button: page.send, input: page.composer }), true, id);
      assert.equal(page.send.clicks, 2, id);
      page.send.setAttribute(page.send.localName === "button" ? "disabled" : "aria-disabled", page.send.localName === "button" ? "" : "true");
      assert.equal(adapter.send(page.doc, { kind: "click", button: page.send, input: page.composer }), false, id);
      assert.equal(adapter.send(page.doc, { kind: "key", key: "Enter", input: page.composer }), true, id);
      assert.equal(page.composer.events.at(-1).key, "Enter", id);
      assert.equal(page.send.clicks, 2, id);
    }
  }
});

test("brw_19 on every site, Enter and the send button with a secret wait for the user, and the checked text is sent", async () => {
  for (const id of Object.keys(fixtures)) {
    const viaKey = fixtures[id](SECRET);
    const keyed = await startSite(id, viaKey.doc);
    const pressedIn = viaKey.composer.children[0] ?? viaKey.composer;
    assert.equal(keyed.fire("keydown", enter(pressedIn)).prevented, true, id);
    await until(() => keyed.dialogs.length === 1, `${id} dialog`);
    assert.match(keyed.dialogs[0].title, /found/i, id);
    if (id === "perplexity") {
      await until(() => pressedIn.events.some((event) => event.type === "keydown"), "the replayed Enter");
      assert.equal(pressedIn.events.find((event) => event.type === "keydown").key, "Enter");
    } else {
      await until(() => viaKey.send.clicks === 1, `${id} send`);
    }

    const viaButton = fixtures[id](SECRET);
    const clicked = await startSite(id, viaButton.doc, () => "cancel");
    assert.equal(clicked.fire("click", { target: viaButton.send }).prevented, true, id);
    await until(() => clicked.dialogs.length === 1, `${id} dialog`);
    await new Promise((resolve) => setTimeout(resolve, 20));
    assert.equal(viaButton.send.clicks, 0, id);

    const clean = fixtures[id](CLEAN);
    const passed = await startSite(id, clean.doc);
    assert.equal(passed.fire("click", { target: clean.send }).prevented, true, id);
    await until(() => clean.send.clicks === 1, `${id} clean send`);
    assert.equal(passed.dialogs.length, 0, id);
  }
});

test("brw_19 a contenteditable site takes the replaced text, and the box is checked before the send button is pressed", async () => {
  for (const id of ["chatgpt", "claude", "gemini", "mistral", "grok", "copilot"]) {
    const page = fixtures[id](SECRET);
    page.composer.innerText = SECRET;
    const run = await startSite(id, page.doc, (model) => (model.actions.some((action) => action.id === "replace") ? "replace" : "cancel"));
    run.fire("keydown", enter(page.composer));
    await until(() => page.composer.innerText.includes("[[ARKGUARD:"), `${id} replaced`);
    assert.ok(!page.composer.innerText.includes("AKIAARKGUARDFAKE0001"), id);
    const pressEnter = () => {
      assert.equal(page.send.clicks, 0, id);
      run.fire("keydown", enter(page.composer));
    };
    await pressUntilChecked(pressEnter, run.requests, `${id} second press to be checked`);
    assert.equal(page.doc.activeElement, page.composer, id);
    await until(() => page.send.clicks === 1, `${id} send after the second press`);
    assert.equal(run.dialogs.length, 1, id);
  }
  const area = fixtures.deepseek(SECRET);
  const run = await startSite("deepseek", area.doc, () => "replace");
  run.fire("keydown", enter(area.composer));
  await until(() => area.composer.value.includes("[[ARKGUARD:"), "deepseek replaced");
  const pressEnter = () => {
    assert.equal(area.send.clicks, 0);
    run.fire("keydown", enter(area.composer));
  };
  await pressUntilChecked(pressEnter, run.requests, "deepseek second press to be checked");
  await until(() => area.send.clicks === 1, "deepseek send after the second press");
});

test("brw_9 the box that is checked is the one the user typed in or the one in the pressed button's form", async () => {
  const adapter = await adapterFor("chatgpt");
  const first = h("div", { class: "ProseMirror", contenteditable: "true" }, "old message being edited");
  const firstSend = h("button", { type: "submit" });
  const second = h("div", { class: "ProseMirror", contenteditable: "true" }, SECRET);
  const secondSend = h("button", { type: "submit" });
  const doc = makeDocument(h("body", {}, h("form", {}, first, firstSend), h("form", {}, second, secondSend)));
  assert.equal(adapter.findInput(doc), null);
  assert.equal(adapter.inputForPress(doc, secondSend), second);
  assert.equal(adapter.inputForPress(doc, firstSend), first);
  assert.equal(adapter.send(doc, { kind: "key", input: second }), true);
  assert.equal(adapter.send(doc, { kind: "click", button: secondSend, input: second }), true);
  assert.equal(secondSend.clicks, 2);
  assert.equal(firstSend.clicks, 0);

  const run = await startSite("chatgpt", doc, () => "cancel");
  assert.equal(run.fire("keydown", enter(second)).prevented, true);
  await until(() => run.dialogs.length === 1, "the dialog for the box typed in");
  assert.match(run.dialogs[0].title, /found/i);

  const loose = h("div", { class: "ProseMirror", contenteditable: "true" }, SECRET);
  const looseOther = h("div", { class: "ProseMirror", contenteditable: "true" }, "also typed");
  const outside = h("button", { type: "submit" });
  const unclear = makeDocument(h("body", {}, h("form", {}, loose, looseOther, outside)));
  assert.equal(adapter.inputForPress(unclear, outside), null);
  const stopped = await startSite("chatgpt", unclear, () => "pass");
  assert.equal(stopped.fire("click", { target: outside }).prevented, true);
  await until(() => stopped.dialogs.length === 1, "the could not read dialog");
  assert.match(stopped.dialogs[0].title, /could not read/);
  assert.equal(outside.clicks, 0);
});

test("brw_9 a broad send selector presses only the button the user pressed, never another one", async () => {
  const page = fixtures.deepseek(CLEAN);
  const second = h("div", { role: "button", class: "ds-button ds-button--primary" });
  page.doc.documentElement.children[0].append(h("footer", {}, second));
  const run = await startSite("deepseek", page.doc, () => "pass");
  assert.equal(run.fire("click", { target: second }).prevented, true);
  await until(() => second.clicks === 1, "the pressed button");
  assert.equal(page.send.clicks, 0);
  run.fire("keydown", enter(page.composer));
  await until(() => page.composer.events.some((event) => event.type === "keydown"), "Enter replayed into the box");
  assert.equal(run.dialogs.length, 0);
  assert.equal(page.send.clicks, 0);
  assert.equal(second.clicks, 1);
});

test("brw_20 Perplexity: with text in the box every button is checked first and pressed again, Enter is replayed, links and empty boxes pass", async () => {
  const adapter = await adapterFor("perplexity");
  assert.equal(adapter.sendButtonUnknown, true);
  const empty = fixtures.perplexity("");
  assert.equal(adapter.isSendButton(empty.send, empty.doc), false);
  assert.equal(adapter.isSendButton(empty.other, empty.doc), false);
  const run = await startSite("perplexity", empty.doc);
  assert.equal(run.fire("click", { target: empty.other }).prevented, false);

  const page = fixtures.perplexity(CLEAN);
  assert.equal(adapter.isSendButton(page.other, page.doc), true);
  assert.equal(adapter.isSendButton(page.link, page.doc), false);
  const clean = await startSite("perplexity", page.doc);
  assert.equal(clean.fire("click", { target: page.link }).prevented, false);
  assert.equal(clean.fire("click", { target: page.other }).prevented, true);
  await until(() => page.other.clicks === 1, "the attach button pressed again");
  assert.equal(page.send.clicks, 0);
  assert.equal(clean.fire("keydown", enter(page.composer)).prevented, true);
  await until(() => page.composer.events.some((event) => event.type === "keydown"), "the replayed Enter");
  const replayed = page.composer.events.find((event) => event.type === "keydown");
  assert.equal(replayed.key, "Enter");
  assert.equal(replayed.bubbles, true);

  const secret = fixtures.perplexity(SECRET);
  const held = await startSite("perplexity", secret.doc, () => "cancel");
  assert.equal(held.fire("click", { target: secret.other }).prevented, true);
  await until(() => held.dialogs.length === 1, "the found dialog");
  await new Promise((resolve) => setTimeout(resolve, 20));
  assert.equal(secret.other.clicks, 0);
  assert.equal(secret.send.clicks, 0);

  const gone = fixtures.perplexity(CLEAN);
  gone.send.remove();
  assert.equal(adapter.send(gone.doc, { kind: "click", button: gone.send, input: gone.composer }), false);
  assert.equal(adapter.send(gone.doc, { kind: "submit", input: gone.composer }), false);
  const loadedContext = await loadContent(["content/core.js", "content/dom.js"], globals());
  assert.throws(
    () => loadedContext.ArkadianGuard.dom.defineAdapter({ id: "x", hosts: ["x"], input: "a", sendButton: "b", sendButtonUnknown: true }),
    (error) => error.name === "TypeError",
  );
});

test("brw_21 on every site invisible marks are dropped before the scan, so a secret split by one is still found", async () => {
  const split = "deploy key AKIAARKG\u200bUARD\u00adFAKE\u20600001 now";
  const joined = "deploy key AKIAARKGUARDFAKE0001 now";
  assert.equal((await engine.scan(split, "report")).findings.length, 0);
  assert.ok((await engine.scan(joined, "report")).findings.length > 0);
  for (const id of Object.keys(fixtures)) {
    const adapter = await adapterFor(id);
    const page = fixtures[id](split);
    assert.equal(adapter.readText(page.composer), joined, id);
    const run = await startSite(id, page.doc, () => "cancel");
    run.fire("keydown", enter(page.composer));
    await until(() => run.dialogs.length === 1, `${id} found dialog`);
    assert.match(run.dialogs[0].title, /found/i, id);
  }
  const context = await loadContent(["content/core.js", "content/dom.js"], globals());
  const { sameText } = context.ArkadianGuard.dom;
  assert.equal(sameText("\u200bab\u200d\ufeff", "ab"), true);
  assert.equal(sameText("one\n\ntwo\n", "one\ntwo"), true);
  assert.equal(sameText("ab", "a b"), false);
});

test("brw_9 Enter never presses a send button that belongs to another box with unchecked text", async () => {
  const adapter = await adapterFor("chatgpt");
  const other = h("div", { class: "ProseMirror", contenteditable: "true" }, SECRET);
  const otherSend = h("button", { type: "submit" });
  const typed = h("div", { class: "ProseMirror", contenteditable: "true" }, "fixed typo");
  const typedSave = h("button", { type: "button" });
  const doc = makeDocument(h("body", {}, h("form", {}, other, otherSend), h("form", {}, typed, typedSave)));
  assert.equal(adapter.send(doc, { kind: "key", input: typed }), true);
  assert.equal(typed.events.at(-1).type, "keydown");
  assert.equal(otherSend.clicks, 0);
  const run = await startSite("chatgpt", doc, () => "pass");
  run.fire("keydown", enter(typed));
  await until(() => typed.events.filter((event) => event.type === "keydown").length === 2, "Enter replayed into the checked box");
  assert.equal(run.dialogs.length, 0);
  typed.innerText = "";
  run.fire("keydown", enter(typed));
  await new Promise((resolve) => setTimeout(resolve, 30));
  assert.equal(otherSend.clicks, 0);
  assert.equal(typedSave.clicks, 0);

  const deepseek = await adapterFor("deepseek");
  const loose = h("textarea", { placeholder: "note" }, SECRET);
  const box = h("textarea", { name: "search", placeholder: "Message" }, "hello");
  const button = h("div", { role: "button", class: "ds-button ds-button--primary" });
  const page = makeDocument(h("body", {}, loose, box, button));
  assert.equal(deepseek.send(page, { kind: "key", input: box }), false);
  loose.value = "";
  assert.equal(deepseek.send(page, { kind: "key", input: box }), true);
  assert.equal(button.clicks, 1);
});

test("brw_9 Enter or Space on a focused send button, and Ctrl or Alt with Enter in the box, are checked before anything leaves", async () => {
  const page = fixtures.deepseek(SECRET);
  const run = await startSite("deepseek", page.doc, () => "cancel");
  assert.equal(run.fire("keydown", { key: " ", target: page.send }).prevented, true);
  await until(() => run.dialogs.length === 1, "the found dialog");
  await new Promise((resolve) => setTimeout(resolve, 20));
  assert.equal(page.send.clicks, 0);
  const clean = fixtures.deepseek(CLEAN);
  const passed = await startSite("deepseek", clean.doc);
  assert.equal(passed.fire("keydown", { key: "Enter", target: clean.send }).prevented, true);
  await until(() => clean.send.clicks === 1, "the send button pressed after the check");
  assert.equal(passed.fire("keydown", { key: "a", target: clean.send }).prevented, false);

  const box = fixtures.claude(SECRET);
  const held = await startSite("claude", box.doc, () => "cancel");
  assert.equal(held.fire("keydown", { ...enter(box.composer), ctrlKey: true }).prevented, true);
  await until(() => held.dialogs.length === 1, "the found dialog");
  await new Promise((resolve) => setTimeout(resolve, 20));
  assert.equal(box.composer.events.length, 0);
  assert.equal(box.send.clicks, 0);
  const alt = fixtures.claude(CLEAN);
  const replayed = await startSite("claude", alt.doc);
  assert.equal(replayed.fire("keydown", { ...enter(alt.composer), altKey: true }).prevented, true);
  await until(() => alt.composer.events.some((event) => event.type === "keydown"), "the replayed Alt+Enter");
  const event = alt.composer.events.find((item) => item.type === "keydown");
  assert.equal(event.altKey, true);
  assert.equal(event.ctrlKey, false);
  assert.equal(alt.send.clicks, 0);
  assert.equal(replayed.fire("keydown", { ...enter(alt.composer), shiftKey: true }).prevented, false);
});

test("brw_21 every kind of invisible or format mark inside a secret is dropped before the scan", async () => {
  const marks = ["\u200b", "\u200e", "\u202e", "\u2066", "\u2061", "\u180e", "\u034f", "\ufe0f", "\u{e0041}", "\u{e0100}", "\u3164", "\u00ad", "\u2060", "\ufeff"];
  for (const mark of marks) {
    const page = fixtures.deepseek(`deploy key AKIAARKG${mark}UARDFAKE0001 now`);
    const run = await startSite("deepseek", page.doc, () => "cancel");
    run.fire("keydown", enter(page.composer));
    await until(() => run.dialogs.length === 1, `the found dialog for ${mark.codePointAt(0).toString(16)}`);
    assert.match(run.dialogs[0].title, /found/i);
    assert.equal(page.send.clicks, 0);
  }
});

test("brw_9 keyup and keypress of a guarded key are held too, and keyboard focus on ordinary buttons is left alone", async () => {
  const page = fixtures.deepseek(SECRET);
  const run = await startSite("deepseek", page.doc, () => "cancel");
  assert.equal(run.fire("keydown", { key: " ", target: page.send }).prevented, true);
  assert.equal(run.fire("keyup", { key: " ", target: page.send }).prevented, true);
  assert.equal(run.fire("keypress", { key: "Enter", target: page.send }).prevented, true);
  assert.equal(run.fire("keyup", { key: "Enter", target: page.composer }).prevented, true);
  assert.equal(run.fire("keyup", { key: "a", target: page.composer }).prevented, false);
  assert.equal(run.fire("keyup", { key: "Enter", target: page.other }).prevented, false);

  const chat = fixtures.chatgpt(SECRET);
  const held = await startSite("chatgpt", chat.doc, () => "cancel");
  assert.equal(held.fire("click", { target: chat.other }).prevented, false);
  assert.equal(held.fire("keydown", { key: "Enter", target: chat.other }).prevented, false);
  assert.equal(held.fire("keydown", { key: "Enter", target: chat.send }).prevented, false);
  assert.equal(held.fire("keydown", { ...enter(chat.composer), metaKey: true }).prevented, true);
  await until(() => held.dialogs.length === 1, "the dialog for Meta+Enter");
  const extra = h("button", {});
  chat.send.parentNode.append(extra);
  assert.equal(held.fire("click", { target: extra }).prevented, true);
});

test("brw_9 a re-drawn send button, a send button outside the box's form, and two boxes in one form", async () => {
  const adapter = await adapterFor("claude");
  const page = fixtures.claude(CLEAN);
  const fresh = h("button", { "data-testid": "chat-input-send", type: "submit" });
  page.send.parentNode.append(fresh);
  page.send.remove();
  assert.equal(adapter.send(page.doc, { kind: "click", button: page.send, input: page.composer }), true);
  assert.equal(fresh.clicks, 1);

  const box = h("div", { "data-testid": "chat-input", contenteditable: "true" }, "hello");
  const outside = h("button", { "data-testid": "chat-input-send" });
  const doc = makeDocument(h("body", {}, h("form", {}, box), outside));
  assert.equal(adapter.send(doc, { kind: "key", input: box }), true);
  assert.equal(outside.clicks, 1);
  const loose = h("div", { "data-testid": "chat-input", contenteditable: "true" }, SECRET);
  doc.documentElement.children[0].append(loose);
  assert.equal(adapter.send(doc, { kind: "key", input: box }), true);
  assert.equal(outside.clicks, 1);
  assert.equal(box.events.at(-1).type, "keydown");
  assert.equal(adapter.send(doc, { kind: "click", button: h("button", {}), input: box }), false);

  const chat = await adapterFor("chatgpt");
  const first = h("div", { class: "ProseMirror", contenteditable: "true" }, SECRET);
  const second = h("div", { class: "ProseMirror", contenteditable: "true" }, "hello");
  const send = h("button", { type: "submit" });
  const shared = makeDocument(h("body", {}, h("form", {}, first, second, send)));
  assert.equal(chat.send(shared, { kind: "key", input: second }), false);
  assert.equal(send.clicks, 0);
});

function editorModel(page, kind) {
  const model = { state: page.composer.innerText, selection: "end", sent: [] };
  const doc = page.doc;
  const plainExec = doc.execCommand.bind(doc);
  doc.execCommand = (command, ui, value) => {
    if (kind === "lexical") {
      if (command === "selectAll") {
        setTimeout(() => {
          model.selection = "all";
        }, 0);
        return true;
      }
      if (command === "insertText") {
        model.state = model.selection === "all" ? value : model.state + value;
        model.selection = "end";
        page.composer.innerText = model.state;
        return true;
      }
      return false;
    }
    const done = plainExec(command, ui, value);
    if (command === "insertText") {
      const shown = page.composer.innerText;
      queueMicrotask(() => {
        if (kind === "reverting") {
          setTimeout(() => {
            page.composer.innerText = model.state;
          }, 20);
        } else if (kind === "slow") {
          setTimeout(() => {
            model.state = shown;
          }, 300);
        } else {
          model.state = shown;
        }
      });
    }
    return done;
  };
  page.send.addEventListener("click", () => model.sent.push(model.state));
  return model;
}

const replaceFirst = (model) => (model.actions.some((action) => action.id === "replace") ? "replace" : "cancel");

test("brw_22 Replace never presses send itself: the box holds the replaced text and the user's next press is checked again", async () => {
  const editors = [
    ["chatgpt", "prosemirror"],
    ["claude", "prosemirror"],
    ["gemini", "prosemirror"],
    ["mistral", "prosemirror"],
    ["grok", "prosemirror"],
    ["copilot", "lexical"],
    ["perplexity", "lexical"],
    ["chatgpt", "slow"],
  ];
  for (const [id, kind] of editors) {
    const page = fixtures[id](SECRET);
    const model = editorModel(page, kind);
    const run = await startSite(id, page.doc, replaceFirst);
    run.fire("click", { target: page.send });
    await until(() => page.composer.innerText.includes("[[ARKGUARD:") || run.dialogs.length > 1, `${id} to replace`);
    await until(() => !model.state.includes("AKIA") || run.dialogs.length > 1, `${id} editor to take the text`);
    const pressSend = () => {
      assert.equal(run.dialogs.length, 1, `${id} ${kind}`);
      assert.equal(model.sent.length, 0, `${id} ${kind}`);
      run.fire("click", { target: page.send });
    };
    await pressUntilChecked(pressSend, run.requests, `${id} second press to be checked`);
    await until(() => model.sent.length > 0 || run.dialogs.length > 1, `${id} to send`);
    assert.equal(run.dialogs.length, 1, `${id} ${kind}`);
    assert.doesNotMatch(model.sent[0], /AKIA/, `${id} ${kind}`);
    assert.match(model.sent[0], /\[\[ARKGUARD:/, `${id} ${kind}`);
  }
});

test("brw_22 an editor that puts its old text back is never sent, and the user is told", async () => {
  const page = fixtures.chatgpt(SECRET);
  const model = editorModel(page, "reverting");
  const run = await startSite("chatgpt", page.doc, replaceFirst);
  run.fire("keydown", enter(page.composer));
  await until(() => run.dialogs.length === 2, "the refusal");
  assert.match(run.dialogs[1].message, /did not take the replaced text/);
  assert.equal(model.sent.length, 0);
  assert.equal(page.send.clicks, 0);
  assert.match(page.composer.innerText, /AKIA/);

  const moved = fixtures.chatgpt(SECRET);
  const elsewhere = h("div", { contenteditable: "true", class: "note" });
  moved.doc.documentElement.children[0].append(elsewhere);
  const away = editorModel(moved, "prosemirror");
  const plainExec = moved.doc.execCommand;
  moved.doc.execCommand = (command, ui, value) => {
    const done = plainExec(command, ui, value);
    if (command === "selectAll") {
      moved.doc.activeElement = elsewhere;
    }
    return done;
  };
  const stray = await startSite("chatgpt", moved.doc, replaceFirst);
  stray.fire("click", { target: moved.send });
  await until(() => stray.dialogs.length === 2, "the refusal when focus moved");
  assert.equal(away.sent.length, 0);
  assert.match(moved.composer.innerText, /AKIA/);
  assert.equal(elsewhere.innerText, "");

  const busy = fixtures.chatgpt(SECRET);
  const typing = editorModel(busy, "prosemirror");
  const plainInsert = busy.doc.execCommand;
  busy.doc.execCommand = (command, ui, value) => {
    const done = plainInsert(command, ui, value);
    if (command === "insertText") {
      setTimeout(() => {
        busy.composer.innerText = `${busy.composer.innerText} AKIAARKGUARDFAKE0002`;
      }, 30);
    }
    return done;
  };
  const typed = await startSite("chatgpt", busy.doc, replaceFirst);
  typed.fire("keydown", enter(busy.composer));
  assert.equal(typed.fire("keydown", enter(busy.composer)).prevented, true);
  await until(() => typed.dialogs.length === 2, "the refusal when the user typed during the wait");
  assert.equal(typing.sent.length, 0);
});

test("brw_9 a box nested in another matching box counts once, and Keep editing gives the box its focus back", async () => {
  const adapter = await adapterFor("mistral");
  const inner = h("div", { class: "ProseMirror", contenteditable: "true" }, h("p", {}, CLEAN));
  const outer = h("div", { class: "rich-text-editor", contenteditable: "true" }, inner);
  const send = h("button", { type: "submit" });
  const doc = makeDocument(h("body", {}, h("form", {}, outer, send)));
  assert.equal(adapter.inputs(doc).length, 1);
  assert.equal(adapter.inputFor(inner.children[0]), outer);
  assert.equal(adapter.send(doc, { kind: "key", key: "Enter", input: adapter.inputFor(inner) }), true);
  assert.equal(send.clicks, 1);

  const claude = await adapterFor("claude");
  const editor = h("div", { class: "ProseMirror", contenteditable: "true" }, h("p", {}, CLEAN));
  const wrapper = h("div", { "data-testid": "chat-input" }, editor);
  const claudeSend = h("button", { "data-testid": "chat-input-send", type: "submit" });
  const wrapped = makeDocument(h("body", {}, h("form", {}, wrapper, claudeSend)));
  assert.equal(claude.inputFor(editor.children[0]), editor);
  assert.equal(claude.readText(claude.inputFor(editor)), CLEAN);
  assert.equal(claude.send(wrapped, { kind: "key", key: "Enter", input: editor }), true);
  assert.equal(claudeSend.clicks, 1);

  const page = fixtures.chatgpt(SECRET);
  const run = await startSite("chatgpt", page.doc, () => "cancel");
  page.doc.activeElement = null;
  run.fire("keydown", enter(page.composer));
  await until(() => page.doc.activeElement === page.composer, "focus back in the box");
  assert.equal(page.send.clicks, 0);
});

test("brw_20 Perplexity: buttons that open a menu or popup are not checked as sends", async () => {
  const adapter = await adapterFor("perplexity");
  const page = fixtures.perplexity(SECRET);
  const menu = h("button", { type: "button", "aria-haspopup": "menu" });
  const toggle = h("button", { type: "button", "aria-expanded": "false" });
  const notPopup = h("button", { type: "button", "aria-haspopup": "false" });
  const submitMenu = h("button", { type: "submit", "aria-haspopup": "menu" });
  page.composer.parentNode.append(menu, toggle, notPopup, submitMenu);
  assert.equal(adapter.isSendButton(menu, page.doc), false);
  assert.equal(adapter.isSendButton(toggle, page.doc), true);
  assert.equal(adapter.isSendButton(submitMenu, page.doc), true);
  assert.equal(adapter.isSendButton(notPopup, page.doc), true);
  assert.equal(adapter.isSendButton(page.send, page.doc), true);
  const run = await startSite("perplexity", page.doc, () => "cancel");
  assert.equal(run.fire("click", { target: menu }).prevented, false);
  assert.equal(run.fire("click", { target: page.send }).prevented, true);
});

function paragraphEditor(page, lines) {
  const { doc, composer } = page;
  composer.childNodes = [];
  for (const line of lines) {
    composer.append(h("p", {}, line));
  }
  Object.defineProperty(composer, "innerText", {
    get: () => composer.children.map((block) => block.innerText).join("\n\n"),
  });
  let range = null;
  const inside = () => {
    const nodes = composer.children.flatMap((block) => block.childNodes);
    return { nodes, first: nodes.indexOf(range.from), last: nodes.indexOf(range.to) };
  };
  doc.getSelection = () => ({
    setBaseAndExtent: (from, start, to, end) => {
      range = { from, start, to, end };
    },
    toString: () => {
      const { nodes, first, last } = inside();
      return nodes
        .slice(first, last + 1)
        .map((node) => node.data.slice(node === range.from ? range.start : 0, node === range.to ? range.end : undefined))
        .join("\n\n");
    },
  });
  doc.execCommand = (command, ui, value) => {
    if (command === "selectAll") {
      range = null;
      return true;
    }
    if (range === null) {
      composer.childNodes = [];
      composer.append(h("p", {}, value.replaceAll("\n", "")));
      return true;
    }
    const { nodes, first, last } = inside();
    const tail = range.to.data.slice(range.end);
    range.from.data = range.from.data.slice(0, range.start) + value + tail;
    for (const node of nodes.slice(first + 1, last + 1)) {
      node.parentNode.remove();
    }
    return true;
  };
  return composer;
}

test("brw_23 Replace changes only the found values, so paragraphs stay apart in editors that drop line breaks", async () => {
  const key = ["-----BEGIN PRIVATE KEY-----", "MIIBVgIBADANBgkqhkiG9w0BAQEFAASCAUAwggE8AgEAAkEA", "-----END PRIVATE KEY-----"];
  const cases = [
    [["one password=hunter2 end", "two", "three AKIAARKGUARDFAKE0001 x"], /^one password=\[\[ARKGUARD:secret-assignment:1\]\] end\n\ntwo\n\nthree \[\[ARKGUARD:aws-access-key-id:1\]\] x$/],
    [["here", ...key, "bye"], /^here\n\n\[\[ARKGUARD:private-key-block:1\]\]\n\nbye$/],
  ];
  for (const id of ["copilot", "perplexity", "chatgpt"]) {
    for (const [lines, want] of cases) {
      const page = fixtures[id]("x");
      paragraphEditor(page, lines);
      const run = await startSite(id, page.doc, replaceFirst);
      run.fire("click", { target: page.send });
      await until(() => page.composer.innerText.includes("[[ARKGUARD:"), `${id} to replace`);
      const pressSend = () => {
        assert.equal(run.dialogs.length, 1, id);
        assert.equal(page.send.clicks, 0, id);
        run.fire("click", { target: page.send });
      };
      await pressUntilChecked(pressSend, run.requests, `${id} second press to be checked`);
      assert.match(page.composer.innerText, want, id);
      await until(() => page.send.clicks === 1, `${id} to send`);
      assert.equal(run.dialogs.length, 1, id);
    }
  }
});

test("brw_21 a mark right after a secret does not break Replace", async () => {
  const cases = [
    [["key AKIAARKGUARDFAKE0001\u200b", "mail bob.smith@corp-mail.com thanks"], /^key \[\[ARKGUARD:aws-access-key-id:1\]\]\u200b?\n\nmail \[\[ARKGUARD:email-address:1\]\] thanks$/],
    [["password=hunter2\u200b and", "mail bob.smith@corp-mail.com thanks"], /^password=\[\[ARKGUARD:secret-assignment:1\]\]\u200b? and\n\nmail \[\[ARKGUARD:email-address:1\]\] thanks$/],
  ];
  for (const [lines, want] of cases) {
    const page = fixtures.chatgpt("x");
    paragraphEditor(page, lines);
    const run = await startSite("chatgpt", page.doc, replaceFirst);
    run.fire("click", { target: page.send });
    await until(() => page.composer.innerText.includes("email-address"), "the replacement");
    await pressUntilChecked(() => run.fire("click", { target: page.send }), run.requests, "the second press to be checked");
    assert.match(page.composer.innerText, want);
    await until(() => page.send.clicks === 1, "the send");
    assert.equal(run.dialogs.length, 1);
  }
});

test("brw_23 text typed while the values are being replaced is kept, and nothing is sent", async () => {
  const page = fixtures.copilot("x");
  paragraphEditor(page, ["one password=hunter2 end", "two"]);
  const selection = page.doc.getSelection();
  let typedOnce = false;
  page.doc.getSelection = () => ({
    toString: selection.toString,
    setBaseAndExtent: (...range) => {
      selection.setBaseAndExtent(...range);
      if (!typedOnce) {
        typedOnce = true;
        page.composer.append(h("p", {}, "typed meanwhile"));
      }
    },
  });
  const run = await startSite("copilot", page.doc, replaceFirst);
  run.fire("click", { target: page.send });
  await until(() => run.dialogs.length === 2, "the refusal");
  assert.match(run.dialogs[1].message, /nothing was sent/);
  assert.match(page.composer.innerText, /typed meanwhile$/);
  assert.equal(page.send.clicks, 0);
});

test("brw_22 a tab whose timers run once a second still sees that the box took the text", async () => {
  let clock = 0;
  const context = await loadContent(["content/core.js", "content/dom.js"], {
    ...globals(),
    Date: { now: () => clock },
    setTimeout: (done, ms) =>
      setTimeout(() => {
        clock += Math.max(1000, ms);
        done();
      }, 1),
  });
  const { dom } = context.ArkadianGuard;
  const page = fixtures.deepseek(SECRET);
  assert.deepEqual(plain(await dom.writeText(page.composer, "clean text", page.doc)), { ok: true });
  const stuck = { value: "old", isConnected: true, focus() {}, dispatchEvent() {} };
  const proto = Object.create({}, { value: { set() {}, get: () => "old" } });
  Object.setPrototypeOf(stuck, proto);
  assert.equal((await dom.writeText(stuck, "new", page.doc)).ok, false);
});

test("brw_24 Copilot: Enter presses the site's own send button when another submit button is on the page", async () => {
  const page = fixtures.copilot(CLEAN);
  const feedback = h("button", { type: "submit" });
  page.doc.documentElement.children[0].append(h("footer", {}, feedback));
  const run = await startSite("copilot", page.doc);
  run.fire("keydown", enter(page.composer));
  await until(() => page.send.clicks === 1, "the send button");
  assert.equal(feedback.clicks, 0);
  assert.equal(run.dialogs.length, 0);
  for (const hide of [(button) => button.setAttribute("disabled", ""), (button) => { button.checkVisibility = () => false; }, (button) => button.remove()]) {
    const other = fixtures.copilot(CLEAN);
    const unrelated = h("button", { type: "submit" });
    other.doc.documentElement.children[0].append(h("footer", {}, unrelated));
    hide(other.send);
    const again = await startSite("copilot", other.doc);
    again.fire("keydown", enter(other.composer));
    await until(() => other.composer.events.some((event) => event.type === "keydown"), "Enter replayed into the box");
    assert.equal(unrelated.clicks, 0);
  }
});

test("brw_24 Enter that the site does not act on is never silent, and Enter that worked says nothing", async () => {
  const stuck = fixtures.perplexity(CLEAN);
  const quiet = await startSite("perplexity", stuck.doc);
  const gone = fixtures.perplexity(CLEAN);
  const worked = await startSite("perplexity", gone.doc);
  gone.composer.addEventListener("keydown", () => {
    gone.composer.innerText = "";
  });
  worked.fire("keydown", enter(gone.composer));
  await until(() => gone.composer.innerText === "", "the Enter the site acted on");
  quiet.fire("keydown", enter(stuck.composer));
  await until(() => quiet.dialogs.length > 0, "the notice about the text left in the box");
  assert.equal(quiet.dialogs.length, 1);
  assert.match(quiet.dialogs[0].message, /still in the chat box/);
  assert.equal(worked.dialogs.length, 0);
});
