import { test } from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import path from "node:path";
import vm from "node:vm";
import { validateSites, parsePattern, siteStatus } from "../src/lib/sites.mjs";
import { pageStatus, popupText } from "../src/lib/popup-text.mjs";
import { EXTENSION_ID, EXTENSION_ROOT, LISTED_SENDER, loadContent, plain, realHandler, until } from "./helpers.mjs";
import { h, makeDocument } from "./minidom.mjs";

const shipped = validateSites(JSON.parse(await readFile(path.join(EXTENSION_ROOT, "src", "sites", "sites.json"), "utf8")));
const mainCode = await readFile(path.join(EXTENSION_ROOT, "src", "content", "main.js"), "utf8");
const SECRET = "old question password=hunter2";
const CLEAN = "old question about cats";
const hostOf = (id) => parsePattern(shipped.find((site) => site.id === id).matches[0]).host;
const settle = () => new Promise((resolve) => setTimeout(resolve, 40));

class FakeEvent {
  constructor(type, init = {}) {
    this.type = type;
    Object.assign(this, init);
  }
}

class FakeTransfer {
  constructor(text) {
    this.data = new Map(text === undefined ? [] : [["text/plain", text]]);
    this.files = [];
  }

  get types() {
    return [...this.data.keys()];
  }

  getData(type) {
    return this.data.get(type) ?? "";
  }

  setData(type, value) {
    this.data.set(type, value);
  }
}

async function start(id, doc, choose = () => "cancel", slow = 0) {
  const host = hostOf(id);
  const listeners = [];
  const heard = [];
  const dialogs = [];
  const requests = [];
  const handle = realHandler({ loadSites: async () => shipped });
  const context = await loadContent(["content/core.js", "content/dom.js", `sites/${id}.js`], {
    Event: FakeEvent,
    InputEvent: FakeEvent,
    KeyboardEvent: FakeEvent,
    ClipboardEvent: FakeEvent,
    DataTransfer: FakeTransfer,
    TextDecoder,
    setTimeout,
    document: doc,
    location: { hostname: host },
    addEventListener: (type, listener) => listeners.push({ type, listener }),
    chrome: {
      runtime: {
        id: EXTENSION_ID,
        onMessage: { addListener: (listener) => heard.push(listener) },
        sendMessage: async (message) => {
          requests.push(message.op);
          if (slow > 0) {
            await new Promise((resolve) => setTimeout(resolve, slow));
          }
          return plain(await handle(plain(message), { ...LISTED_SENDER, url: `https://${host}/` }));
        },
      },
    },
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
  const popup = async () => {
    const answer = await new Promise((resolve) => heard[0]({ arkguard: 1, op: "status" }, { id: EXTENSION_ID }, (value) => resolve(plain(value))));
    return popupText(pageStatus(siteStatus(`https://${host}/`, shipped), answer, false), shipped);
  };
  return { dialogs, requests, fire, popup };
}

const enter = (target, more = {}) => ({ key: "Enter", target, shiftKey: false, altKey: false, ctrlKey: false, metaKey: false, ...more });

function copilotPage(text, label = "\u0e2a\u0e48\u0e07") {
  const composer = h("span", { class: "fai-EditorInput__input", role: "textbox", contenteditable: "true", "data-lexical-editor": "true", "data-copilot-initial-focus": "" }, ...(text === "" ? [] : [h("p", {}, text)]));
  const send = h("button", { type: "button", "aria-label": label, class: "dFZqQ2Zp dlNidkUz", style: "anchor-name: --popover-anchor-_r_k_;" });
  const menu = h("button", { type: "button", "aria-haspopup": "menu" });
  const doc = makeDocument(h("body", {}, h("nav", {}, h("button", { type: "button" })), h("div", {}, composer, menu, send)));
  return { doc, composer, send, menu };
}

function claudePage(text) {
  const main = h("div", { class: "ProseMirror", contenteditable: "true", "data-testid": "chat-input" });
  const edit = h("textarea", { class: "cds-reset block resize-none border-0 bg-transparent p-0" }, text);
  const about = h("button", { type: "button", "aria-label": "About saving" });
  const cancel = h("button", { type: "button" }, "Cancel");
  const save = h("button", { type: "button" }, "Save");
  const send = h("button", { type: "submit", "data-testid": "chat-input-send" });
  const doc = makeDocument(h("body", {}, h("div", { class: "conversation" }, h("div", {}, edit, about, cancel, save)), h("form", {}, h("fieldset", {}, main, send))));
  return { doc, main, edit, about, cancel, save, send };
}

test("brw_27 Copilot: a click on its present send button is checked whatever its label's language", async () => {
  for (const label of ["\u0e2a\u0e48\u0e07", "Send", "Senden", "\u9001\u4fe1"]) {
    const held = copilotPage(SECRET, label);
    const run = await start("copilot", held.doc);
    assert.equal(run.fire("click", { target: held.send }).prevented, true, label);
    await until(() => run.dialogs.length === 1, "the found dialog");
    assert.match(run.dialogs[0].title, /found/i);
    await settle();
    assert.equal(held.send.clicks, 0);
    const clean = copilotPage(CLEAN, label);
    const passed = await start("copilot", clean.doc);
    assert.equal(passed.fire("click", { target: clean.send }).prevented, true);
    await until(() => clean.send.clicks === 1, "the clean send");
    assert.equal(passed.dialogs.length, 0);
  }
  const typed = copilotPage(SECRET);
  const keyed = await start("copilot", typed.doc);
  assert.equal(keyed.fire("keydown", enter(typed.composer)).prevented, true);
  await until(() => keyed.dialogs.length === 1, "the dialog for Enter");
  const empty = copilotPage("");
  const quiet = await start("copilot", empty.doc);
  assert.equal(quiet.fire("click", { target: empty.send }).prevented, false);
  const menu = copilotPage(SECRET);
  assert.equal((await start("copilot", menu.doc)).fire("click", { target: menu.menu }).prevented, false);
});

test("brw_27 Claude: an edited old message is checked on Save and on Enter, and Cancel is not held up", async () => {
  const saved = claudePage(SECRET);
  const run = await start("claude", saved.doc);
  run.fire("input", { target: saved.edit });
  assert.equal(run.fire("click", { target: saved.save }).prevented, true);
  await until(() => run.dialogs.length === 1, "the dialog for Save");
  assert.match(run.dialogs[0].title, /found/i);
  await settle();
  assert.equal(saved.save.clicks, 0);
  assert.equal(run.fire("click", { target: saved.cancel }).prevented, false);
  assert.equal(run.dialogs.length, 1);

  const entered = claudePage(SECRET);
  const keyed = await start("claude", entered.doc);
  assert.equal(keyed.fire("keydown", enter(entered.edit)).prevented, true);
  await until(() => keyed.dialogs.length === 1, "the dialog for Enter");
  assert.equal(entered.edit.events.length, 0);

  const clean = claudePage(CLEAN);
  const passed = await start("claude", clean.doc);
  passed.fire("input", { target: clean.edit });
  assert.equal(passed.fire("click", { target: clean.save }).prevented, true);
  await until(() => clean.save.clicks === 1, "the clean save");
  assert.equal(passed.dialogs.length, 0);
  assert.equal(clean.send.clicks, 0);
});

test("brw_27 on every site an edit box outside a form is checked on any button press and on Enter once it was typed in", async () => {
  for (const { id } of shipped) {
    for (const make of [() => h("textarea", { class: "edit" }, SECRET), () => h("div", { class: "edit", contenteditable: "true" }, h("p", {}, SECRET))]) {
      const edit = make();
      if (id === "deepseek" && edit.localName === "textarea") {
        edit.setAttribute("aria-label", "edit");
      }
      const save = h("button", { type: "button" }, "\u0e1a\u0e31\u0e19\u0e17\u0e36\u0e01");
      const doc = makeDocument(h("body", {}, h("div", {}, edit, save)));
      const run = await start(id, doc);
      assert.equal(run.fire("click", { target: save }).prevented, false, `${id} an untouched box`);
      run.fire("input", { target: edit });
      assert.equal(run.fire("click", { target: save }).prevented, true, id);
      await until(() => run.dialogs.length === 1, `${id} dialog for save`);
      await settle();
      assert.equal(save.clicks, 0, id);
      assert.equal(run.fire("keydown", enter(edit)).prevented, true, id);
      await until(() => run.dialogs.length === 2, `${id} dialog for Enter`);
    }
  }
});

test("brw_27 on every site a changed send button is still checked while the chat box holds text", async () => {
  const boxes = {
    chatgpt: () => h("div", { class: "ProseMirror", contenteditable: "true" }),
    claude: () => h("div", { contenteditable: "true", "data-testid": "chat-input" }),
    mistral: () => h("div", { class: "ProseMirror", contenteditable: "true" }),
    gemini: () => h("div", { class: "ql-editor", contenteditable: "true", role: "textbox" }),
    copilot: () => h("span", { contenteditable: "true", "data-lexical-editor": "true" }),
    perplexity: () => h("div", { contenteditable: "true", "data-lexical-editor": "true" }),
    deepseek: () => h("textarea", { name: "search" }),
    grok: () => h("div", { contenteditable: "true", "data-query-bar-editor": "" }),
  };
  for (const { id } of shipped) {
    const box = boxes[id]();
    const changed = h("div", { role: "button", class: "x9f1" });
    const around = id === "gemini" ? h("rich-textarea", {}, box) : box;
    const doc = makeDocument(h("body", {}, h("form", {}, around, changed)));
    const run = await start(id, doc);
    assert.equal(run.fire("click", { target: changed }).prevented, false, `${id} empty`);
    if (!["copilot", "perplexity"].includes(id)) {
      const empty = await run.popup();
      assert.equal(empty.code, "empty", id);
      assert.doesNotMatch(empty.state, /check/i);
    }
    if (box.localName === "textarea") {
      box.value = SECRET;
    } else {
      box.append(h("p", {}, SECRET));
    }
    if (!["copilot", "perplexity"].includes(id)) {
      assert.equal((await run.popup()).code, "no-send", id);
    }
    assert.equal(run.fire("click", { target: changed }).prevented, true, id);
    await until(() => run.dialogs.length === 1, `${id} dialog`);
    await settle();
    assert.equal(changed.clicks, 0, id);
    assert.equal(run.fire("keydown", { key: " ", target: changed }).prevented, true, `${id} space`);
    await until(() => run.dialogs.length === 2, `${id} dialog for space`);
    assert.equal(run.fire("keyup", { key: " ", target: changed }).prevented, true, `${id} keyup`);
  }
});

test("brw_27 sign-in, search and untouched forms are left alone, and text that was allowed or found clean is not asked about again until it changes", async () => {
  const page = claudePage(SECRET);
  const search = h("input", { type: "search" });
  const find = h("button", { type: "button" });
  page.doc.querySelector("body").append(h("div", {}, search, find));
  let answer = "pass";
  const run = await start("claude", page.doc, () => answer);
  run.fire("input", { target: search });
  assert.equal(run.fire("click", { target: find }).prevented, false);
  assert.equal(run.fire("keydown", enter(search)).prevented, false);
  run.fire("input", { target: page.edit });
  run.fire("click", { target: page.about });
  await until(() => page.about.clicks === 1, "the allowed press");
  await settle();
  assert.ok(run.dialogs[0].actions.some((action) => action.label === "Continue unchanged"));
  assert.equal(run.fire("click", { target: page.about }).prevented, false);
  assert.equal(run.dialogs.length, 1);
  answer = "cancel";
  assert.equal(run.fire("click", { target: page.save }).prevented, true);
  await until(() => run.dialogs.length === 2, "the dialog for another button");
  await settle();
  assert.equal(page.save.clicks, 0);
  page.edit.value = CLEAN;
  run.fire("input", { target: page.edit });
  run.fire("click", { target: page.about });
  await until(() => page.about.clicks === 2, "the clean press");
  await settle();
  assert.equal(run.fire("click", { target: page.save }).prevented, false);
  page.edit.value = SECRET;
  run.fire("input", { target: page.edit });
  assert.equal(run.fire("click", { target: page.save }).prevented, true);
  await until(() => run.dialogs.length === 3, "the dialog after typing again");

  const login = makeDocument(h("body", {}, h("form", {}, h("input", { type: "email" }), h("input", { type: "password" }), h("button", { type: "submit" }))));
  const signIn = await start("claude", login);
  signIn.fire("input", { target: login.querySelector("input") });
  assert.equal(signIn.fire("click", { target: login.querySelector("button") }).prevented, false);
  assert.equal(signIn.requests.length, 0);
});

test("brw_27 the popup says when the send button is not recognised, and that Copilot sends text while it is typed", async () => {
  const page = copilotPage("");
  const copilot = await (await start("copilot", page.doc)).popup();
  assert.equal(copilot.code, "send-only");
  assert.equal(copilot.state, "Checked on send only: Microsoft Copilot");
  assert.match(copilot.detail, /before you press send/);
  const claude = claudePage("");
  assert.equal((await (await start("claude", claude.doc)).popup()).code, "checked");
  claude.send.remove();
  assert.equal((await (await start("claude", claude.doc)).popup()).code, "empty");
  claude.doc.querySelector('[data-testid="chat-input"]').append(h("p", {}, CLEAN));
  const lost = await (await start("claude", claude.doc)).popup();
  assert.equal(lost.code, "no-send");
  assert.equal(lost.state, "Send button not recognised yet");
  assert.doesNotMatch(lost.state, /Checked/);
});

test("brw_27 a filled edit box is checked too when its button looks like the site's send button or a draft waits in the chat box", async () => {
  for (const draft of ["", CLEAN]) {
    const edit = h("div", { class: "edit", contenteditable: "true" }, h("p", {}, SECRET));
    const save = h("div", { role: "button", class: "ds-button ds-button--primary" });
    const chat = h("textarea", { name: "search" }, draft);
    const doc = makeDocument(h("body", {}, h("div", {}, edit, save), h("footer", {}, chat, h("div", { role: "button", class: "ds-button ds-button--primary" }))));
    const run = await start("deepseek", doc);
    run.fire("input", { target: edit });
    assert.equal(run.fire("click", { target: save }).prevented, true);
    await until(() => run.dialogs.length === 1, "the DeepSeek dialog");
    await settle();
    assert.equal(save.clicks, 0);

    const box = h("div", { contenteditable: "true", "data-lexical-editor": "true" }, ...(draft === "" ? [] : [h("p", {}, draft)]));
    const other = h("textarea", { class: "edit" }, SECRET);
    const keep = h("button", { type: "button" }, "Save");
    const perplexity = await start("perplexity", makeDocument(h("body", {}, h("div", {}, other, keep), box)));
    perplexity.fire("input", { target: other });
    assert.equal(perplexity.fire("click", { target: keep }).prevented, true);
    await until(() => perplexity.dialogs.length === 1, "the Perplexity dialog");
    await settle();
    assert.equal(keep.clicks, 0);
  }
});

test("brw_27 a send button that belongs to another box does not make a box look covered", async () => {
  const edit = h("div", { contenteditable: "true", "data-composer-markdown": "" }, h("p", {}, SECRET));
  const save = h("button", { type: "button" }, "Save");
  const main = h("form", {}, h("div", { class: "ProseMirror", contenteditable: "true" }), h("button", { type: "submit" }));
  const chatgpt = await start("chatgpt", makeDocument(h("body", {}, h("div", {}, edit, save), main)));
  assert.equal((await chatgpt.popup()).code, "no-send");
  assert.equal(chatgpt.fire("click", { target: save }).prevented, true);
  await until(() => chatgpt.dialogs.length === 1, "the ChatGPT dialog");

  const old = h("div", { class: "ql-editor", contenteditable: "true" }, h("p", {}, SECRET));
  const update = h("button", { type: "button" });
  const composer = h("section", {}, h("rich-textarea", {}, h("div", { class: "ql-editor", contenteditable: "true" })), h("gem-icon-button", { class: "send-button" }, h("button", {})));
  const gemini = await start("gemini", makeDocument(h("body", {}, h("section", {}, h("rich-textarea", {}, old), update), composer)));
  assert.equal(gemini.fire("click", { target: update }).prevented, true);
  await until(() => gemini.dialogs.length === 1, "the Gemini dialog");
});

test("brw_27 an unknown editor inside a known wrapper that cannot be read is checked", async () => {
  const inner = h("div", { contenteditable: "true" }, h("p", {}, SECRET));
  const button = h("button", { type: "button" });
  const run = await start("copilot", makeDocument(h("body", {}, h("div", { id: "m365-chat-editor-target-element" }, h("div", {}, inner)), button)));
  run.fire("input", { target: inner });
  assert.equal(run.fire("click", { target: button }).prevented, true);
  await until(() => run.dialogs.length === 1, "the dialog");
});

test("brw_27 Enter in a side editor asks once for the same secret, checks every line and asks for a new one, and its buttons stay checked", async () => {
  const note = h("div", { class: "canvas", contenteditable: "true" }, h("p", {}, SECRET));
  const share = h("button", { type: "button" });
  const other = h("button", { type: "button" });
  const page = makeDocument(h("body", {}, h("aside", {}, note, share, other)));
  note.dispatchEvent = (event) => {
    note.events.push(event);
    if (event.type === "keydown") {
      note.append("\n");
    }
    return false;
  };
  const run = await start("mistral", page, () => "pass");
  for (const [turn, extra, dialogs] of [[1, "", 1], [2, "one more line", 1], [3, "password=another9Secret", 2], [4, "last line", 2]]) {
    note.append(extra);
    assert.equal(run.fire("keydown", enter(note)).prevented, true);
    await until(() => note.events.length === turn, `the replayed Enter ${turn}`);
    await settle();
    assert.equal(run.dialogs.length, dialogs, `after Enter ${turn}`);
  }
  for (const [button, dialogs] of [[share, 3], [other, 4], [share, 4], [other, 4]]) {
    const held = run.fire("click", { target: button }).prevented;
    if (held) {
      const clicks = button.clicks;
      await until(() => button.clicks === clicks + 1, "the press");
      await settle();
    }
    assert.equal(run.dialogs.length, dialogs);
  }
});

test("brw_27 a side note that was allowed is not asked about on every chat send", async () => {
  const note = h("div", { contenteditable: "true" }, h("p", {}, SECRET));
  const chat = h("textarea", { name: "search" }, "hello there");
  const send = h("div", { role: "button", class: "ds-button ds-button--primary" });
  const run = await start("deepseek", makeDocument(h("body", {}, h("aside", {}, note), h("footer", {}, chat, send))), () => "pass");
  run.fire("input", { target: note });
  for (const turn of [1, 2, 3]) {
    assert.equal(run.fire("click", { target: send }).prevented, true);
    await until(() => send.clicks === turn, "the send");
    await settle();
    assert.equal(run.dialogs.length, 1);
  }
});

test("brw_27 text that the site keeps changing does not lock the page's buttons, but a secret in it still asks", async () => {
  for (const secret of [false, true]) {
    const canvas = h("div", { contenteditable: "true" }, h("p", {}, "start"));
    const stop = h("button", { type: "button" });
    const answers = [];
    const run = await start("mistral", makeDocument(h("body", {}, canvas, stop)), () => answers.shift() ?? "cancel");
    run.fire("input", { target: canvas });
    let turn = 0;
    const timer = setInterval(() => canvas.append(secret && turn === 2 ? ` ${SECRET}` : ` word${(turn += 1)}`), 1);
    if (secret) {
      canvas.append(` ${SECRET}`);
    }
    try {
      assert.equal(run.fire("click", { target: stop }).prevented, true);
      await until(() => stop.clicks === 1 || run.dialogs.length === 1, "the press or the dialog");
    } finally {
      clearInterval(timer);
    }
    await settle();
    assert.equal(stop.clicks, secret ? 0 : 1);
    assert.equal(run.dialogs.length, secret ? 1 : 0);
  }
});

test("brw_27 a button elsewhere on the page does not count as the send button, and a link inside a row keeps its own press", async () => {
  const chat = h("textarea", { name: "search" }, SECRET);
  const changed = h("div", { role: "button", class: "new-look" });
  const side = h("div", { role: "button", class: "ds-button ds-button--primary" });
  const link = h("a", { href: "/chat/1" }, "Chat 1");
  const rename = h("input", { type: "text" });
  const row = h("div", { role: "button" }, link, rename);
  const run = await start("deepseek", makeDocument(h("body", {}, h("div", { id: "root" }, h("nav", {}, side, row), h("footer", {}, chat, changed)))));
  assert.equal((await run.popup()).code, "no-send");
  assert.equal(run.fire("click", { target: link }).prevented, false);
  assert.equal(run.fire("keydown", { target: rename, key: " " }).prevented, false);
  assert.equal(run.fire("click", { target: changed }).prevented, true);
  await until(() => run.dialogs.length === 1, "the dialog");
  await settle();
  assert.equal(changed.clicks, 0);
});

test("brw_27 a paste into an edit box and an edit box drawn again both keep it checked", async () => {
  const pasted = claudePage(SECRET);
  const run = await start("claude", pasted.doc);
  run.fire("paste", { target: pasted.edit, clipboardData: { files: [], types: ["text/plain"], getData: () => "password=hunter2" } });
  assert.equal(run.fire("click", { target: pasted.save }).prevented, true);
  await until(() => run.dialogs.length === 1, "the dialog after a paste");

  const drawn = claudePage(SECRET);
  const again = await start("claude", drawn.doc);
  again.fire("input", { target: drawn.edit });
  const home = drawn.edit.parentNode;
  drawn.edit.remove();
  home.append(h("textarea", { class: "cds-reset" }, SECRET));
  assert.equal(again.fire("click", { target: drawn.save }).prevented, true);
  await until(() => again.dialogs.length === 1, "the dialog for the new box");
});

test("brw_27 a loose press never turns into a send when its button is gone, and a disabled one says nothing", async () => {
  const page = claudePage("");
  const edit = h("textarea", {}, CLEAN);
  const tool = h("button", { type: "button" });
  const submit = h("button", { type: "submit" });
  page.doc.querySelector("body").append(h("form", {}, edit, tool, submit));
  const run = await start("claude", page.doc);
  run.fire("input", { target: edit });
  assert.equal(run.fire("click", { target: tool }).prevented, true);
  tool.remove();
  await until(() => run.dialogs.length === 1, "the message that the press was lost");
  assert.equal(submit.clicks + page.send.clicks, 0);

  const off = copilotPage(CLEAN);
  off.send.setAttribute("aria-disabled", "true");
  const quiet = await start("copilot", off.doc);
  assert.equal(quiet.fire("click", { target: off.send }).prevented, true);
  await settle();
  assert.equal(quiet.dialogs.length, 0);
  assert.equal(off.send.clicks, 0);
});

test("brw_27 fast Enter presses in a side editor lose no line, and Enter goes straight through once the text is known", async () => {
  const note = h("div", { contenteditable: "true" }, h("p", {}, "para one"));
  const run = await start("mistral", makeDocument(h("body", {}, h("aside", {}, note))));
  note.dispatchEvent = (event) => {
    note.events.push(event);
    note.append("\n");
    return false;
  };
  for (const turn of [1, 2, 3]) {
    assert.equal(run.fire("keydown", enter(note)).prevented, true, `Enter ${turn}`);
  }
  await until(() => note.events.length === 3, "every Enter");
  await settle();
  assert.equal(run.dialogs.length, 0);

  note.append("two");
  run.fire("input", { target: note });
  await quiet(run);
  for (const type of ["keydown", "keypress", "keyup"]) {
    assert.equal(run.fire(type, enter(note)).prevented, false, type);
  }
  note.append("\npassword=hunter2");
  run.fire("input", { target: note });
  await quiet(run);
  assert.equal(run.fire("keydown", enter(note)).prevented, true);
  await until(() => run.dialogs.length === 1, "the dialog for the secret");
});

test("brw_27 an editor swapped for another view stays checked, and one that was already there is left alone", async () => {
  const page = claudePage(SECRET);
  const about = h("div", { contenteditable: "true" }, h("p", {}, "password=hunter2"));
  page.doc.querySelector("body").append(about);
  const run = await start("claude", page.doc);
  run.fire("input", { target: page.edit });
  await settle();
  page.edit.value = "";
  page.edit.remove();
  assert.equal(run.fire("click", { target: page.save }).prevented, false);

  const again = claudePage(SECRET);
  const next = await start("claude", again.doc);
  next.fire("input", { target: again.edit });
  await settle();
  const place = again.edit.parentNode;
  again.edit.value = "";
  again.edit.remove();
  place.append(h("textarea", {}, `# ${SECRET}`));
  assert.equal(next.fire("click", { target: again.save }).prevented, true);
  await until(() => next.dialogs.length === 1, "the dialog for the new view");
});

test("brw_27 a box that stops being readable or gets a send button during the check is not pressed on unchecked", async () => {
  const page = copilotPage("hello");
  const run = await start("copilot", page.doc);
  assert.equal(run.fire("click", { target: page.send }).prevented, true);
  page.composer.append(` ${SECRET}`);
  page.send.parentNode.append(h("button", { class: "fai-SendButton" }));
  await until(() => run.dialogs.length === 1, "a message");
  await settle();
  assert.equal(page.send.clicks, 0);
});

test("brw_27 pressing Enter twice in an edit box that sends on Enter sends once", async () => {
  const page = claudePage(SECRET);
  let sends = 0;
  page.edit.dispatchEvent = (event) => {
    sends += event.type === "keydown" ? 1 : 0;
    return false;
  };
  const run = await start("claude", page.doc, () => "pass");
  assert.equal(run.fire("keydown", enter(page.edit)).prevented, true);
  assert.equal(run.fire("keydown", enter(page.edit)).prevented, true);
  await until(() => sends === 1, "the send");
  await settle();
  await settle();
  assert.equal(sends, 1);
  assert.equal(run.dialogs.length, 1);
});

async function quiet(run) {
  const total = () => run.requests.length + run.dialogs.length;
  for (let seen = total(), turns = 0; turns < 60; turns = total() === seen ? turns + 1 : 0) {
    seen = total();
    await new Promise((resolve) => setTimeout(resolve, 5));
  }
}

async function typeFast(run, note, keys, pause) {
  for (const key of keys) {
    const pressed = run.fire("keydown", { ...enter(note), key });
    if (!pressed.prevented) {
      if (key === "Backspace") {
        const text = note.innerText.slice(0, -1);
        note.childNodes = [];
        note.append(text);
      } else {
        note.append(key === "Enter" ? "\n" : key);
      }
      run.fire("input", { target: note });
    }
    await new Promise((resolve) => setTimeout(resolve, pause));
  }
}

function writingBox(text = "") {
  const note = h("div", { class: "ProseMirror", contenteditable: "true", role: "textbox", "aria-multiline": "true" }, ...(text === "" ? [] : [text]));
  const doc = makeDocument(h("body", {}, h("aside", {}, note)));
  doc.execCommand = (command, ui, value) => {
    if (command !== "insertText") {
      return false;
    }
    note.append(value);
    return true;
  };
  note.dispatchEvent = (event) => {
    if (event.type === "keydown") {
      note.append("\n");
    }
    return false;
  };
  return { note, doc };
}

test("brw_27 letters typed while Enter is checked stay behind it, and fast typing in a writing box raises no dialog", async () => {
  for (const [pause, slow] of [[0, 4], [1, 12], [3, 40], [0, 0]]) {
    const { note, doc } = writingBox();
    const run = await start("chatgpt", doc, undefined, slow);
    const lines = Array.from({ length: 12 }, (unused, index) => `row ${index + 1}\u0e01\u0e49`);
    await typeFast(run, note, lines.flatMap((line) => [...line, "Enter"]), pause);
    await until(() => note.innerText.replaceAll("\n", "").length >= lines.join("").length, "every letter");
    await settle();
    await settle();
    assert.equal(note.innerText.trimEnd(), lines.join("\n"), `pause ${pause}, check ${slow}`);
    assert.deepEqual(run.dialogs, []);
  }
});

test("brw_27 Backspace undoes a letter or a line that is still waiting, and letters are kept when the held Enter is refused", async () => {
  for (const slow of [2, 20, 45]) {
    for (const pause of [0, 1, 7, 15.6, 31]) {
      const { note, doc } = writingBox("one");
      const run = await start("chatgpt", doc, undefined, slow);
      await typeFast(run, note, ["Enter", "t", "x", "Backspace", "w", "o", "Enter", "Backspace", "!"], pause);
      await until(() => note.innerText === "one\ntwo!", `"one, two!", pause ${pause}, check ${slow}`);
      await quiet(run);
      assert.equal(note.innerText, "one\ntwo!", `pause ${pause}, check ${slow}`);
    }
  }

  const kept = writingBox(SECRET);
  const refused = await start("chatgpt", kept.doc, undefined, 20);
  await typeFast(refused, kept.note, ["Enter", "a", "b"], 0);
  await until(() => refused.dialogs.length === 1, "the dialog");
  await settle();
  assert.equal(kept.note.innerText, `${SECRET}ab`);
});

test("brw_27 letters behind a refused Enter or beside a missed paste are kept, and a shortcut is not typed", async () => {
  const { note, doc } = writingBox("one");
  const run = await start("chatgpt", doc, undefined, 20);
  await typeFast(run, note, ["Enter", ..."\u0020password=hunter2", "Enter", "a", "Enter", "b"], 0);
  await until(() => run.dialogs.length === 1, "the dialog");
  await until(() => note.innerText === "one\n password=hunter2ab", "every letter without the refused lines");

  const other = writingBox("one");
  const press = h("button", { type: "button" });
  other.doc.querySelector("body").append(press);
  const loose = await start("chatgpt", other.doc, undefined, 20);
  loose.fire("input", { target: other.note });
  await until(() => loose.requests.length > 0, "the background check");
  await settle();
  other.note.append(" two");
  loose.fire("click", { target: press });
  await typeFast(loose, other.note, ["Enter", "h", "i"], 0);
  await until(() => other.note.innerText.replaceAll("\n", "") === "one twohi", "the letters after the press");

  const third = writingBox("one");
  const pasted = await start("chatgpt", third.doc, undefined, 20);
  pasted.fire("keydown", enter(third.note));
  pasted.fire("keydown", { ...enter(third.note), key: "x" });
  pasted.fire("paste", { target: third.note, clipboardData: { files: [{ name: "a.png" }], types: ["Files"], getData: () => "" } });
  pasted.fire("keydown", { ...enter(third.note), key: "y" });
  assert.equal(pasted.fire("keydown", { ...enter(third.note, { ctrlKey: true, altKey: true }), key: "1" }).prevented, false);
  await until(() => pasted.dialogs.length === 1, "the notice about the paste");
  await until(() => third.note.innerText === "one\nxy", "both letters");
});

class Editor {
  constructor(text) {
    this.text = text;
    this.caret = text.length;
    this.anchor = text.length;
  }

  get low() {
    return Math.min(this.caret, this.anchor);
  }

  get high() {
    return Math.max(this.caret, this.anchor);
  }

  put(added) {
    const at = this.low;
    this.text = this.text.slice(0, at) + added + this.text.slice(this.high);
    this.caret = at + added.length;
    this.anchor = this.caret;
  }

  move(way, step, extend) {
    if (step === "lineboundary") {
      const end = this.text.indexOf("\n", this.caret);
      this.caret = way === "backward" ? this.text.lastIndexOf("\n", this.caret - 1) + 1 : end < 0 ? this.text.length : end;
      if (way === "backward" && this.caret > this.text.length) {
        this.caret = 0;
      }
    } else if (!extend && this.low !== this.high) {
      this.caret = way === "backward" ? this.low : this.high;
    } else {
      this.caret = Math.max(0, Math.min(this.text.length, this.caret + (way === "backward" ? -1 : 1)));
    }
    if (!extend) {
      this.anchor = this.caret;
    }
  }

  remove(way) {
    if (this.low === this.high) {
      this.move(way, "character", true);
    }
    this.put("");
  }

  press({ key, shiftKey, paste }) {
    const moves = { ArrowLeft: ["backward", "character"], ArrowRight: ["forward", "character"], Home: ["backward", "lineboundary"], End: ["forward", "lineboundary"] };
    if (paste !== undefined) {
      this.put(paste);
    } else if (key === "Enter") {
      this.put("\n");
    } else if (key === "Backspace" || key === "Delete") {
      this.remove(key === "Backspace" ? "backward" : "forward");
    } else if (moves[key] !== undefined) {
      this.move(...moves[key], shiftKey === true);
    } else {
      this.put(key);
    }
  }
}

function modelBox(text, handlesKeys) {
  const editor = new Editor(text);
  const note = h("div", { class: "ProseMirror", contenteditable: "true", role: "textbox" }, text);
  const doc = makeDocument(h("body", {}, h("aside", {}, note)));
  const show = () => {
    note.childNodes = [];
    note.append(editor.text);
  };
  const plainPress = (event) => {
    editor.press(event);
    show();
  };
  note.focus = () => {
    doc.activeElement = note;
  };
  note.focus();
  doc.getSelection = () => ({
    isCollapsed: editor.low === editor.high,
    toString: () => editor.text.slice(editor.low, editor.high),
    modify: (how, way, step) => editor.move(way, step, how === "extend"),
  });
  doc.execCommand = (command, ui, value) => {
    const edits = {
      insertText: () => editor.put(value),
      insertParagraph: () => editor.put("\n"),
      insertLineBreak: () => editor.put("\n"),
      delete: () => editor.remove("backward"),
      forwardDelete: () => editor.remove("forward"),
    };
    edits[command]();
    show();
    return true;
  };
  note.dispatchEvent = (event) => {
    if (event.type === "keydown" && handlesKeys) {
      plainPress(event);
      return false;
    }
    return true;
  };
  return { note, doc, editor, plainPress };
}

const EDIT_KEYS = ["a", "\u0e01", "\u0e49", " ", "Enter", "Enter", "Enter", "Backspace", "Backspace", "Delete", "ArrowLeft", "ArrowLeft", "ArrowRight", "Home", "End", "Shift+Enter", "Shift+ArrowLeft", "Shift+Home", "paste"];

function randomKeys(seed, length) {
  let state = seed;
  return Array.from({ length }, () => {
    state = (state * 1103515245 + 12345) % 2147483648;
    const name = EDIT_KEYS[Math.floor((state / 2147483648) * EDIT_KEYS.length)];
    return name === "paste" ? { key: "v", paste: "P\nQ" } : { key: name.replace("Shift+", ""), shiftKey: name.startsWith("Shift+") };
  });
}

test("brw_27 every order of typing, deleting, caret moves and pastes around a checked Enter gives the same text as without the check", async () => {
  const rounds = [];
  for (let seed = 1; seed <= 60; seed += 1) {
    rounds.push(async () => {
      const keys = randomKeys(seed * 7919, 24);
      const slow = [0, 3, 18, 40][seed % 4];
      const pause = [0, 2, 15.6][seed % 3];
      const box = modelBox("start", seed % 2 === 0);
      const expected = new Editor("start");
      const run = await start("chatgpt", box.doc, undefined, slow);
      for (const press of keys) {
        expected.press(press);
        const init = { ...enter(box.note), ...press };
        const event = press.paste === undefined ? run.fire("keydown", init) : run.fire("paste", { target: box.note, clipboardData: new FakeTransfer(press.paste) });
        if (!event.prevented) {
          box.plainPress(press);
          run.fire("input", { target: box.note });
        }
        await new Promise((resolve) => setTimeout(resolve, pause));
      }
      await until(() => box.editor.text === expected.text && box.editor.caret === expected.caret, `seed ${seed}, pause ${pause}, check ${slow}: ${JSON.stringify([keys.map(({ key, shiftKey, paste }) => (paste === undefined ? `${shiftKey ? "S+" : ""}${key}` : "paste")), box.editor.text, box.editor.caret, expected.text, expected.caret])}`);
      assert.deepEqual(run.dialogs, []);
    });
  }
  await Promise.all(rounds.map((round) => round()));
});

test("brw_27 no order of keys around a checked Enter lets a secret reach the site's own Enter", async () => {
  let refused = 0;
  const rounds = Array.from({ length: 40 }, (unused, index) => async () => {
    const seed = index + 1;
    const box = modelBox("start", true);
    const leaks = [];
    const note = (event) => {
      if (event.type === "keydown" && event.key === "Enter" && event.shiftKey !== true && /password=hunter2(?!\w)/.test(box.editor.text)) {
        leaks.push(box.editor.text);
      }
    };
    const site = box.note.dispatchEvent;
    box.note.dispatchEvent = (event) => {
      note(event);
      return site(event);
    };
    const run = await start("claude", box.doc, undefined, [0, 5, 25][seed % 3]);
    const keys = [...randomKeys(seed * 104729, 6), { key: "Enter" }, ...[..."\u0020password=hunter2"].map((key) => ({ key })), { key: "Enter" }, ...randomKeys(seed * 15485863, 10), { key: "Enter" }];
    for (const press of keys) {
      const event = press.paste === undefined ? run.fire("keydown", { ...enter(box.note), ...press }) : run.fire("paste", { target: box.note, clipboardData: new FakeTransfer(press.paste) });
      if (!event.prevented) {
        note({ type: "keydown", ...press });
        box.plainPress(press);
        run.fire("input", { target: box.note });
      }
      await new Promise((resolve) => setTimeout(resolve, [0, 1, 15.6][seed % 3]));
    }
    await quiet(run);
    refused += run.dialogs.length;
    assert.deepEqual(leaks, [], `seed ${seed}`);
  });
  await Promise.all(rounds.map((round) => round()));
  assert.ok(refused >= 30, `${refused} dialogs`);
});

test("brw_27 a key replayed behind a refused Enter cannot send through the site's own form or button", async () => {
  for (const way of ["submit", "click"]) {
    const box = modelBox("start password=hunter2", true);
    box.note.setAttribute("class", "edit");
    const button = h("button", { type: "submit" });
    const form = h("form", {}, box.note, button);
    box.doc.querySelector("aside").append(form);
    const run = await start("claude", box.doc, undefined, 20);
    let sent = 0;
    const site = box.note.dispatchEvent;
    box.note.dispatchEvent = (event) => {
      if (event.type === "keydown" && event.key === "Enter") {
        const next = way === "submit" ? run.fire("submit", { target: form, submitter: button }) : run.fire("click", { target: button });
        sent += next.prevented ? 0 : 1;
      }
      return site(event);
    };
    run.fire("keydown", enter(box.note));
    assert.equal(run.fire("keydown", enter(box.note, { shiftKey: true })).prevented, true);
    await until(() => run.dialogs.length >= 1, "the dialog");
    await quiet(run);
    assert.equal(sent, 0, way);
  }
});

test("brw_27 Backspace after typing over a selection, shortcuts of other layouts and a paste without plain text behave while Enter is held", async () => {
  const box = modelBox("one", false);
  const run = await start("chatgpt", box.doc, undefined, 25);
  for (const press of [{ key: "Enter" }, { key: "t" }, { key: "w" }, { key: "ArrowLeft", shiftKey: true }, { key: "a" }, { key: "Backspace" }]) {
    assert.equal(run.fire("keydown", { ...enter(box.note), ...press }).prevented, true, press.key);
  }
  await until(() => box.editor.text === "one\nt", "the text without the letter");

  const other = modelBox("one", false);
  const commands = [];
  const known = other.doc.execCommand;
  other.doc.execCommand = (command, ui, value) => {
    commands.push(command);
    return ["undo", "redo"].includes(command) || known(command, ui, value);
  };
  const layouts = await start("chatgpt", other.doc, undefined, 25);
  layouts.fire("keydown", enter(other.note));
  layouts.fire("keydown", { ...enter(other.note, { ctrlKey: true }), key: "z", code: "KeyY" });
  layouts.fire("keydown", { ...enter(other.note, { ctrlKey: true }), key: "\u0e1c", code: "KeyZ" });
  assert.equal(layouts.fire("keydown", { ...enter(other.note, { ctrlKey: true }), key: "c", code: "KeyI" }).prevented, false);
  await until(() => commands.length >= 3, "the three commands");
  assert.deepEqual(commands, ["insertParagraph", "undo", "undo"]);

  const html = modelBox("one", false);
  const pasted = await start("chatgpt", html.doc, undefined, 25);
  const transfer = new FakeTransfer();
  transfer.setData("text/html", "<b>x</b>");
  pasted.fire("keydown", enter(html.note));
  assert.equal(pasted.fire("paste", { target: html.note, clipboardData: transfer }).prevented, true);
  await until(() => pasted.dialogs.length === 1, "the notice");
  assert.equal(pasted.dialogs[0].title, "Something was left out");
});

test("brw_27 a queued Enter checks every box that holds text by then, and a site that trims the box on send gets one send", async () => {
  const first = h("textarea", {}, "one");
  const second = h("textarea", {}, "");
  const doc = makeDocument(h("body", {}, h("form", {}, first, second)));
  let sends = 0;
  first.dispatchEvent = () => {
    sends += 1;
    return false;
  };
  const run = await start("claude", doc, undefined, 20);
  for (const key of ["Enter", "Backspace", "Enter"]) {
    assert.equal(run.fire("keydown", { ...enter(first), key }).prevented, true, key);
  }
  second.value = SECRET;
  await until(() => run.dialogs.length === 1, "the dialog for the second box");
  await quiet(run);
  assert.equal(sends, 0);

  const box = h("textarea", {}, "start ");
  const page = makeDocument(h("body", {}, h("div", {}, box)));
  let trimmed = 0;
  box.dispatchEvent = () => {
    trimmed += 1;
    box.value = "start";
    return false;
  };
  const twice = await start("claude", page, undefined, 20);
  twice.fire("keydown", enter(box));
  twice.fire("keydown", enter(box));
  await until(() => trimmed === 1, "the send");
  await quiet(twice);
  assert.equal(trimmed, 1);
});

test("brw_27 what waits behind an Enter that the site sends late is not sent with it", async () => {
  await Promise.all([0, 5, 60, 250].flatMap((late) =>
    ["paste", "keys"].map(async (added) => {
      const box = modelBox("start", true);
      const sent = [];
      box.note.dispatchEvent = (event) => {
        if (event.type === "keydown" && event.key === "Enter") {
          setTimeout(() => {
            sent.push(box.editor.text);
            Object.assign(box.editor, new Editor(""));
            box.note.childNodes = [];
          }, late);
          return false;
        }
        return true;
      };
      const run = await start("claude", box.doc, undefined, 25);
      run.fire("keydown", enter(box.note));
      if (added === "paste") {
        assert.equal(run.fire("paste", { target: box.note, clipboardData: new FakeTransfer(" password=hunter2") }).prevented, true);
      } else {
        [..." password=hunter2"].forEach((key) => run.fire("keydown", { ...enter(box.note), key }));
      }
      await until(() => box.editor.text === " password=hunter2", `the ${added}, sent after ${late} ms`);
      assert.deepEqual(sent, ["start"], `${added}, ${late}`);
    }),
  ));
});

test("brw_27 a box outside any form that is filled while a press is checked stops the press", async () => {
  const first = h("textarea", {}, CLEAN);
  const second = h("textarea", {}, "");
  const save = h("button", { type: "button" });
  const run = await start("claude", makeDocument(h("body", {}, first, second, save)), undefined, 25);
  run.fire("input", { target: first });
  assert.equal(run.fire("click", { target: save }).prevented, true);
  second.value = SECRET;
  run.fire("input", { target: second });
  await until(() => run.dialogs.length === 1, "the dialog");
  await quiet(run);
  assert.equal(save.clicks, 0);
});

test("brw_27 two Enters over a selection, or in a box that locks itself while sending, send once without a notice", async () => {
  for (const locks of [false, true]) {
    const box = modelBox("start", true);
    let sends = 0;
    box.note.dispatchEvent = (event) => {
      if (event.type === "keydown" && event.key === "Enter") {
        sends += 1;
        box.editor.anchor = box.editor.caret;
        if (locks) {
          box.note.setAttribute("contenteditable", "false");
        }
      }
      return false;
    };
    const run = await start("claude", box.doc, undefined, 20);
    box.editor.anchor = locks ? box.editor.caret : 0;
    run.fire("keydown", enter(box.note));
    run.fire("keydown", enter(box.note));
    await until(() => sends === 1, "the send");
    await new Promise((resolve) => setTimeout(resolve, 1200));
    await quiet(run);
    assert.equal(sends, 1, `locks ${locks}`);
    assert.deepEqual(run.dialogs, []);
  }
});

test("brw_27 a site that reads its box some time after Enter gets the text of that Enter only, in every order of keys", async () => {
  const rounds = Array.from({ length: 60 }, (unused, index) => async () => {
    const seed = index + 1;
    const late = [5, 20, 60][seed % 3];
    const box = modelBox("start ", true);
    let natives = 0;
    let sends = 0;
    box.note.dispatchEvent = (event) => {
      if (event.type !== "keydown") {
        return true;
      }
      if (event.key !== "Enter" || event.shiftKey === true) {
        box.plainPress(event);
        return false;
      }
      const at = box.editor.text;
      const before = natives;
      if (seed % 2 === 0) {
        box.editor.text = at.trim();
        box.editor.caret = Math.min(box.editor.caret, box.editor.text.length);
        box.editor.anchor = box.editor.caret;
      }
      setTimeout(() => {
        if (natives === before) {
          assert.equal(box.editor.text.trim(), at.trim(), `seed ${seed}`);
          sends += 1;
        }
        Object.assign(box.editor, new Editor(""));
        box.note.childNodes = [];
      }, late);
      return false;
    };
    const run = await start("claude", box.doc, undefined, [5, 25][seed % 2]);
    for (const press of [{ key: "Enter" }, ...randomKeys(seed * 6151, 12)]) {
      const event = press.paste === undefined ? run.fire("keydown", { ...enter(box.note), ...press }) : run.fire("paste", { target: box.note, clipboardData: new FakeTransfer(press.paste) });
      if (!event.prevented) {
        natives += 1;
        box.plainPress(press);
        run.fire("input", { target: box.note });
      }
    }
    await quiet(run);
    assert.ok(sends > 0, `seed ${seed}`);
  });
  await Promise.all(rounds.map((round) => round()));
});

test("brw_27 the site's own send still goes through when its button is drawn again beside an open edit box", async () => {
  const page = claudePage(CLEAN);
  page.doc.querySelector('[data-testid="chat-input"]').append(h("p", {}, CLEAN));
  const run = await start("claude", page.doc, undefined, 25);
  run.fire("input", { target: page.edit });
  assert.equal(run.fire("click", { target: page.send }).prevented, true);
  const again = h("button", { type: "submit", "data-testid": "chat-input-send" });
  const home = page.send.parentNode;
  page.send.remove();
  home.append(again);
  await until(() => again.clicks === 1, "the new button");
  assert.deepEqual(run.dialogs, []);
});

test("brw_27 a secret that waits behind a passed Enter goes in only after a second, whatever the site did with the box", async () => {
  const sites = {
    "adds a mark": (box) => box.editor.put("."),
    "drops the blank ends": (box) => Object.assign(box.editor, new Editor(box.editor.text.trim())),
    "locks the box": (box) => box.note.setAttribute("contenteditable", "false"),
    "only drops the selection": (box) => Object.assign(box.editor, { anchor: box.editor.caret }),
  };
  await Promise.all(Object.entries(sites).flatMap(([name, act]) =>
    ["Enter", "Ctrl+Enter"].map(async (first) => {
      const box = modelBox("start ", true);
      box.editor.anchor -= name === "only drops the selection" ? 1 : 0;
      const sent = [];
      box.note.dispatchEvent = (event) => {
        if (event.type !== "keydown" || event.key !== "Enter") {
          return true;
        }
        act(box);
        box.note.childNodes = [];
        box.note.append(box.editor.text);
        setTimeout(() => {
          sent.push(box.editor.text);
          box.note.setAttribute("contenteditable", "true");
        }, 300);
        return false;
      };
      const run = await start("claude", box.doc, undefined, 25);
      run.fire("keydown", enter(box.note, { ctrlKey: first === "Ctrl+Enter" }));
      if (first === "Ctrl+Enter") {
        run.fire("keydown", enter(box.note));
      }
      run.fire("paste", { target: box.note, clipboardData: new FakeTransfer(" password=hunter2") });
      await until(() => sent.length > 0, name);
      await quiet(run);
      await new Promise((resolve) => setTimeout(resolve, 1200));
      assert.ok(sent.every((text) => !text.includes("hunter2")), `${name}, ${first}: ${JSON.stringify(sent)}`);
    }),
  ));
});

test("brw_27 a waiting undo or a paste without plain text waits a second too, and nonstop typing does not keep letters waiting", async () => {
  await Promise.all(["undo", "html"].map(async (kind) => {
    const box = modelBox("start", true);
    const sent = [];
    const site = box.note.dispatchEvent;
    box.note.dispatchEvent = (event) => {
      if (event.type === "keydown" && event.key === "Enter") {
        box.editor.put(".");
        setTimeout(() => sent.push(box.editor.text), 300);
        return false;
      }
      if (event.type === "paste" || event.key === "z") {
        box.editor.put(" password=hunter2");
        return false;
      }
      return site(event);
    };
    const run = await start("claude", box.doc, undefined, 25);
    run.fire("keydown", enter(box.note));
    if (kind === "undo") {
      run.fire("keydown", { ...enter(box.note, { ctrlKey: true }), key: "z", code: "KeyZ" });
    } else {
      const transfer = new FakeTransfer();
      transfer.setData("text/html", "<b>password=hunter2</b>");
      run.fire("paste", { target: box.note, clipboardData: transfer });
    }
    await until(() => box.editor.text.includes("hunter2"), kind);
    assert.deepEqual(sent, ["start."], kind);
  }));

  const box = modelBox("start", true);
  const run = await start("claude", box.doc, undefined, 40);
  run.fire("keydown", enter(box.note));
  let typed = 0;
  let shown = 0;
  while (typed < 400 && shown === 0) {
    const event = run.fire("keydown", { ...enter(box.note), key: "a" });
    if (!event.prevented) {
      box.plainPress({ key: "a" });
    }
    typed += 1;
    await new Promise((resolve) => setTimeout(resolve, 10));
    shown = box.editor.text.length - "start\n".length;
  }
  assert.ok(typed < 400, "letters appear while typing goes on");
  await until(() => box.editor.text === `start\n${"a".repeat(typed)}`, "every letter once");
});

test("brw_27 a secret typed letter by letter at the start of a box is seen whole although its first letters went in already", async () => {
  const box = modelBox("start of the text", true);
  const sent = [];
  box.note.dispatchEvent = (event) => {
    if (event.type === "keydown" && event.key === "Enter") {
      box.editor.put(".");
      box.note.childNodes = [];
      box.note.append(box.editor.text);
      box.editor.caret = 0;
      box.editor.anchor = 0;
      setTimeout(() => sent.push(box.editor.text), 600);
    }
    return false;
  };
  const run = await start("claude", box.doc, undefined, 25);
  run.fire("keydown", enter(box.note));
  const secret = `AKIA${"Z7Q2M4X9K3P6W8R5"} `;
  const press = (keys) => [...keys].forEach((key) => assert.equal(run.fire("keydown", { ...enter(box.note), key }).prevented, true, key));
  press(secret.slice(0, 5));
  await until(() => box.editor.text.includes("start of the text."), "the passed Enter");
  for (let at = 5; at < secret.length; at += 4) {
    const requests = run.requests.length;
    await until(() => run.requests.length > requests, "the check of the waiting letters");
    press(secret.slice(at, at + 4));
  }
  await until(() => sent.length === 1, "the late read");
  assert.ok(!sent[0].includes(secret.trim()), sent[0]);
  await until(() => box.editor.text.includes(secret.trim()), "every letter later");
});
