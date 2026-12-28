import { test } from "node:test";
import assert from "node:assert/strict";
import { validateRequest } from "../src/lib/protocol.mjs";
import { PLACEHOLDER_RULES } from "../src/lib/replace.mjs";
import { LISTED_SENDER, loadContent, plain, pressUntilChecked, realHandler, findingValues, until } from "./helpers.mjs";

class FakeEvent {
  constructor(type, init = {}) {
    this.type = type;
    Object.assign(this, init);
  }
}

const baseGlobals = () => ({ Event: FakeEvent, InputEvent: FakeEvent, KeyboardEvent: FakeEvent, TextDecoder, setTimeout });

function textArea(initial) {
  const proto = {
    get value() {
      return this.stored;
    },
    set value(next) {
      this.stored = String(next);
    },
  };
  const area = Object.create(proto);
  area.stored = initial;
  area.events = [];
  Object.defineProperty(area, "value", {
    get() {
      return this.stored;
    },
    set() {},
  });
  area.closest = (selector) => (selector === "#prompt" ? area : null);
  area.dispatchEvent = (event) => area.events.push(event.type);
  area.focus = () => {};
  return area;
}

const QUICK = { timing: { limit: 300, gap: 5 } };

function fakePage(initial) {
  const area = textArea(initial);
  const button = {
    disabled: false,
    clicks: [],
    click() {
      this.clicks.push(area.stored);
    },
    closest: (selector) => (selector === "#send" ? button : null),
  };
  const docListeners = [];
  const doc = {
    querySelector: (selector) => (selector === "#prompt" ? area : selector === "#send" ? button : null),
    querySelectorAll: (selector) => (selector === "#prompt" ? [area] : selector === "#send" ? [button] : []),
    documentElement: { append() {} },
    execCommand: () => false,
    addEventListener: (type, listener, capture) => docListeners.push({ type, listener, capture }),
  };
  return { area, button, doc, docListeners };
}

async function startPage({ initial = "", choose = () => "cancel", handle = realHandler(), adapter = true, spec = {}, globals = {}, before } = {}) {
  const page = fakePage(initial);
  const listeners = [];
  const dialogs = [];
  const answers = [];
  const requests = [];
  const context = await loadContent(["content/core.js", "content/dom.js"], {
    ...baseGlobals(),
    ...globals,
    document: page.doc,
    location: { hostname: "chat.example.test" },
    addEventListener: (type, listener, capture) => listeners.push({ type, listener, capture }),
    chrome: {
      runtime: {
        sendMessage: async (message) => {
          requests.push(message.op);
          const answer = await handle(plain(message), LISTED_SENDER);
          answers.push(answer);
          return plain(answer);
        },
      },
    },
  }, before);
  const space = context.ArkadianGuard;
  if (adapter) {
    space.dom.defineAdapter({ id: "test-chat", hosts: ["chat.example.test"], input: "#prompt", sendButton: "#send", ...spec });
  }
  space.dom = Object.freeze({
    ...space.dom,
    showDialog: async (doc, model) => {
      dialogs.push(plain(model));
      return { action: choose(model), unticked: [] };
    },
  });
  const { readFile } = await import("node:fs/promises");
  const { EXTENSION_ROOT } = await import("./helpers.mjs");
  const path = await import("node:path");
  const { default: vm } = await import("node:vm");
  vm.runInContext(await readFile(path.join(EXTENSION_ROOT, "src", "content", "main.js"), "utf8"), context);
  const fire = (type, init) => {
    const event = {
      type,
      prevented: false,
      preventDefault() {
        this.prevented = true;
      },
      stopImmediatePropagation() {
        this.stopped = true;
      },
      ...init,
    };
    for (const entry of listeners.filter((item) => item.type === type)) {
      entry.listener(event);
    }
    return event;
  };
  return { ...page, listeners, dialogs, answers, requests, fire, context };
}

const enter = (target) => ({ key: "Enter", target, shiftKey: false, altKey: false, ctrlKey: false, metaKey: false });

test("brw_9 found data is replaced only after the user agrees, and values stay out of every answer", async () => {
  const text = "deploy with key AKIAARKGUARDFAKE0001 please";
  const page = await startPage({ initial: text, choose: () => "replace" });
  assert.deepEqual(
    page.listeners.map((item) => [item.type, item.capture]),
    [["keydown", true], ["keyup", true], ["keypress", true], ["click", true], ["submit", true], ["paste", true], ["drop", true], ["input", true], ["change", true]],
  );
  assert.deepEqual(
    page.docListeners.map((item) => [item.type, item.capture]),
    [["input", true], ["change", true]],
  );
  const event = page.fire("keydown", enter(page.area));
  assert.equal(event.prevented, true);
  await until(() => page.area.stored.includes("[[ARKGUARD:"), "the replaced text");
  assert.equal(page.dialogs.length, 1);
  const pressEnter = () => {
    assert.equal(page.button.clicks.length, 0);
    page.fire("keydown", enter(page.area));
  };
  await pressUntilChecked(pressEnter, page.requests, "the second press to be checked");
  await until(() => page.button.clicks.length === 1, "the send button");
  assert.equal(page.dialogs.length, 1);
  assert.equal(page.dialogs[0].state, "found");
  assert.equal(page.dialogs[0].actions[0].label, "Replace, then press send");
  assert.deepEqual(
    page.dialogs[0].actions.map((action) => action.id),
    ["replace", "pass", "cancel"],
  );
  assert.ok(!JSON.stringify(page.dialogs).includes("AKIAARKGUARDFAKE0001"));
  assert.equal(page.button.clicks[0], "deploy with key [[ARKGUARD:aws-access-key-id:1]] please");
  assert.deepEqual(page.area.events, ["input"]);
  const values = await findingValues(text);
  for (const answer of page.answers) {
    const { text: redacted, ...rest } = answer;
    for (const value of values) {
      assert.ok(!JSON.stringify(rest).includes(value));
    }
  }
});

test("brw_9 the user can send unchanged or keep editing, and clean text goes straight through", async () => {
  const text = "password=hunter2";
  const unchanged = await startPage({ initial: text, choose: () => "pass" });
  unchanged.fire("keydown", enter(unchanged.area));
  await until(() => unchanged.button.clicks.length === 1, "the send button");
  assert.equal(unchanged.button.clicks[0], text);

  const keep = await startPage({ initial: text, choose: () => "cancel" });
  keep.fire("click", { target: keep.button });
  await until(() => keep.dialogs.length === 1, "the dialog");
  await new Promise((resolve) => setTimeout(resolve, 30));
  assert.equal(keep.button.clicks.length, 0);
  assert.equal(keep.area.stored, text);

  const clean = await startPage({ initial: "we need to pass the test" });
  clean.fire("keydown", enter(clean.area));
  await until(() => clean.button.clicks.length === 1, "the send button");
  assert.equal(clean.dialogs.length, 0);

  const shift = await startPage({ initial: text });
  const typed = shift.fire("keydown", { ...enter(shift.area), shiftKey: true });
  assert.equal(typed.prevented, false);
});

test("brw_9 an engine failure is shown as not checked and nothing is sent unless the user says so", async () => {
  const broken = realHandler({
    loadEngine: async () => {
      throw new Error("gone");
    },
  });
  const page = await startPage({ initial: "password=hunter2", choose: () => "cancel", handle: broken });
  page.fire("keydown", enter(page.area));
  await until(() => page.dialogs.length === 1, "the dialog");
  assert.equal(page.dialogs[0].state, "failed");
  assert.match(page.dialogs[0].message, /not checked/);
  assert.ok(!/found|replaced/i.test(page.dialogs[0].title));
  await new Promise((resolve) => setTimeout(resolve, 30));
  assert.equal(page.button.clicks.length, 0);

  const sendAnyway = await startPage({ initial: "password=hunter2", choose: () => "pass", handle: broken });
  sendAnyway.fire("keydown", enter(sendAnyway.area));
  await until(() => sendAnyway.button.clicks.length === 1, "the send button");
  assert.equal(sendAnyway.button.clicks[0], "password=hunter2");
});

test("brw_6 the content script does nothing on a host that has no adapter", async () => {
  const page = await startPage({ adapter: false });
  assert.equal(page.listeners.length, 0);
});

test("brw_10 files: plain text is scanned before it is attached, anything else is marked not scanned", async () => {
  const context = await loadContent(["content/core.js"], baseGlobals());
  const { classifyFile, readableText } = context.ArkadianGuard.core;
  const scanned = [
    { name: "notes.txt", type: "text/plain", size: 10 },
    { name: "data.json", type: "application/json", size: 10 },
    { name: ".env.local", type: "", size: 10 },
    { name: "deploy.ps1", type: "", size: 10 },
    { name: "app.py", type: "application/octet-stream", size: 10 },
    { name: "README.md", type: "text/markdown; charset=utf-8", size: 10 },
  ];
  for (const file of scanned) {
    assert.equal(classifyFile(file).scan, true, file.name);
  }
  const skipped = [
    { name: "report.pdf", type: "application/pdf", size: 10 },
    { name: "plan.docx", type: "application/vnd.openxmlformats-officedocument.wordprocessingml.document", size: 10 },
    { name: "shot.png", type: "image/png", size: 10 },
    { name: "bundle.zip", type: "application/zip", size: 10 },
    { name: "blob", type: "", size: 10 },
    { name: "notes.txt", type: "text/plain", size: 2 * 1024 * 1024 },
    { name: "notes.txt", type: "text/plain", size: Number.NaN },
    { name: "fake.txt", type: "image/png", size: 10 },
  ];
  for (const file of skipped) {
    const decision = classifyFile(file);
    assert.equal(decision.scan, false, file.name);
    assert.match(decision.reason, /not scanned/);
  }
  assert.equal(readableText("plain text"), true);
  assert.equal(readableText("bin\u0000ary"), false);
  assert.equal(readableText("bad \ufffd byte"), false);
});

test("brw_10 a chosen text file with a secret waits for the user, and a binary file is reported not scanned", async () => {
  const file = (name, type, text) => {
    const bytes = new TextEncoder().encode(text);
    return { name, type, size: bytes.length, arrayBuffer: async () => bytes.buffer };
  };
  const field = (files) => ({ type: "file", files, value: "chosen", dispatched: [], dispatchEvent(event) { this.dispatched.push(event.type); } });

  const refused = await startPage({ choose: () => "cancel" });
  const secretField = field([file("keys.env", "", "AWS_KEY=AKIAARKGUARDFAKE0001\n")]);
  const event = refused.fire("change", { target: secretField });
  assert.equal(event.stopped, true);
  await until(() => secretField.value === "", "the file to be removed");
  assert.equal(refused.dialogs[0].state, "file-found");
  assert.ok(!JSON.stringify(refused.dialogs).includes("AKIAARKGUARDFAKE0001"));
  assert.deepEqual(secretField.dispatched, []);

  const attached = await startPage({ choose: () => "attach" });
  const imageField = field([{ name: "shot.png", type: "image/png", size: 4, arrayBuffer: async () => new ArrayBuffer(4) }]);
  attached.fire("change", { target: imageField });
  await until(() => imageField.dispatched.length === 1, "the change to be passed on");
  assert.equal(attached.dialogs[0].state, "not-scanned");
  assert.match(attached.dialogs[0].files[0].note, /Not scanned/);
  assert.equal(attached.answers.length, 0);

  const clean = await startPage();
  const cleanField = field([file("notes.txt", "text/plain", "we need to pass the test")]);
  clean.fire("change", { target: cleanField });
  await until(() => cleanField.dispatched.length === 1, "the change to be passed on");
  assert.equal(clean.dialogs.length, 0);
});

test("brw_11 the adapter finds its box and button and writes text the way the page sees typing", async () => {
  const context = await loadContent(["content/core.js", "content/dom.js"], baseGlobals());
  const { dom } = context.ArkadianGuard;
  const adapter = dom.defineAdapter({ id: "test-chat", hosts: ["chat.example.test"], input: "#prompt", sendButton: "#send" });
  assert.equal(context.ArkadianGuard.adapters.length, 1);
  assert.equal(adapter.matchesHost("chat.example.test"), true);
  assert.equal(adapter.matchesHost("other.example.test"), false);
  assert.equal(adapter.isSendKey({ key: "Enter" }), true);
  assert.equal(adapter.isSendKey({ key: "Enter", isComposing: true }), false);
  assert.equal(adapter.isSendKey({ key: "Enter", ctrlKey: true }), false);
  const page = fakePage("x");
  assert.equal(adapter.send(page.doc, { kind: "key", input: page.area }), true);
  page.button.disabled = true;
  assert.equal(adapter.send(page.doc, { kind: "click", button: page.button, input: page.area }), false);
  assert.equal(adapter.send(page.doc, { kind: "key", key: "Enter", input: page.area }), true);
  assert.equal(page.area.events.at(-1), "keydown");
  assert.equal(adapter.send(page.doc, { kind: "key", key: "Tab", input: page.area }), false);
  for (const spec of [{}, { id: "Bad", hosts: ["a"], input: "a", sendButton: "b" }, { id: "a", hosts: [], input: "a", sendButton: "b" }, { id: "a", hosts: ["a"], input: "", sendButton: "b" }]) {
    assert.throws(() => dom.defineAdapter(spec), (error) => error.name === "TypeError");
  }

  const area = textArea("old");
  assert.equal((await dom.writeText(area, "new text", page.doc, QUICK)).ok, true);
  assert.equal(area.stored, "new text");
  assert.deepEqual([...area.events], ["input"]);

  const editor = { isContentEditable: true, innerText: "old", events: [], focus() {}, dispatchEvent(event) { this.events.push(event.type); } };
  const editorDoc = {
    activeElement: editor,
    execCommand: (command, ui, value) => {
      if (command === "insertText") {
        editor.innerText = value;
      }
      return true;
    },
  };
  assert.equal((await dom.writeText(editor, "line one\nline two", editorDoc, QUICK)).ok, true);
  assert.equal(editor.innerText, "line one\nline two");

  const stubborn = { isContentEditable: true, innerText: "old", focus() {}, dispatchEvent() {} };
  Object.defineProperty(stubborn, "textContent", { set() {} });
  const refused = await dom.writeText(stubborn, "new", { execCommand: () => false }, QUICK);
  assert.equal(refused.ok, false);
  assert.match(refused.message, /nothing was (replaced or )?sent/);
  assert.equal((await dom.writeText(null, "x", page.doc)).ok, false);
});

test("brw_9 the dialog model: kinds without values, a safe default and explicit choices", async () => {
  const context = await loadContent(["content/core.js"], baseGlobals());
  const { scanDialog, decide, checkAnswer } = context.ArkadianGuard.core;
  const found = scanDialog(
    {
      arkguard: 1,
      ok: true,
      op: "scan",
      checked: true,
      complete: true,
      total: 3,
      kinds: [
        { rule: "aws-access-key-id", category: "secret", severity: "critical", count: 1 },
        { rule: "email", category: "pii", severity: "medium", count: 2 },
      ],
    },
    "send",
  );
  assert.equal(found.state, "found");
  assert.equal(found.defaultAction, "replace");
  assert.deepEqual(plain(found.kinds.map((kind) => kind.label)), ["Secret: AWS access key", "Personal data: email"]);
  assert.deepEqual(plain(decide(found, "replace", [])), { do: "redact", rules: ["aws-access-key-id", "email"] });
  assert.deepEqual(plain(decide(found, "replace", ["email"])), { do: "redact", rules: ["aws-access-key-id"] });
  assert.deepEqual(plain(decide(found, "pass")), { do: "pass" });
  assert.deepEqual(plain(decide(found, "cancel")), { do: "stop" });
  assert.deepEqual(plain(decide(found, "replace", ["aws-access-key-id", "email"])), { do: "stop" });
  assert.equal(found.selectionAction, "replace");
  assert.deepEqual(plain(decide(found, "attach")), { do: "stop" });
  assert.deepEqual(plain(decide(found, undefined)), { do: "stop" });

  const failed = scanDialog({ arkguard: 1, ok: false, reason: "engine-failed", message: "The engine could not run." }, "paste");
  assert.equal(failed.state, "failed");
  assert.equal(failed.defaultAction, "cancel");
  assert.match(failed.message, /not checked/);
  assert.ok(!failed.actions.some((action) => action.id === "replace"));

  const partial = scanDialog({ arkguard: 1, ok: true, op: "scan", checked: true, complete: false, total: 1, kinds: [{ rule: "x", category: "secret", severity: "high", count: 1 }] }, "send");
  assert.equal(partial.state, "incomplete");
  assert.deepEqual(plain(decide(partial, "replace")), { do: "stop" });

  for (const broken of [null, {}, { arkguard: 1, ok: true, op: "redact" }, { arkguard: 1, ok: true, op: "scan", checked: true, complete: true, kinds: [{ rule: "x", category: "secret", count: 0 }] }, { arkguard: 1, ok: false }]) {
    const checked = checkAnswer(broken, "scan");
    assert.equal(checked.ok, false);
    assert.equal(scanDialog(checked, "send").state, "failed");
  }
});

test("brw_12 requests built by the content script are the ones the service worker accepts", async () => {
  const context = await loadContent(["content/core.js"], baseGlobals());
  const { scanRequest, redactRequest, checkAnswer } = context.ArkadianGuard.core;
  const scan = validateRequest(plain(scanRequest("hello")));
  assert.equal(scan.ok, true);
  const redact = validateRequest(plain(redactRequest("hello", ["aws-access-key-id"])));
  assert.equal(redact.ok, true);
  const handle = realHandler();
  const answer = await handle(plain(scanRequest("password=hunter2")), LISTED_SENDER);
  assert.equal(checkAnswer(answer, "scan"), answer);
  const out = await handle(plain(redactRequest("password=hunter2", answer.kinds.map((kind) => kind.rule))), LISTED_SENDER);
  assert.equal(checkAnswer(out, "redact"), out);
});

const settle = () => new Promise((resolve) => setTimeout(resolve, 30));

test("brw_9 text that changes while it is checked is not sent, and a submit with no chat box is stopped", async () => {
  let page;
  page = await startPage({
    initial: "password=hunter2",
    choose: () => {
      page.area.stored = "password=other";
      return "pass";
    },
  });
  page.fire("keydown", enter(page.area));
  await until(() => page.dialogs.length === 2, "the changed dialog");
  assert.match(page.dialogs[1].title, /changed/);
  assert.equal(page.button.clicks.length, 0);

  const real = realHandler();
  let clean;
  clean = await startPage({
    initial: "we need to pass the test",
    handle: async (message, sender) => {
      clean.area.stored = "key AKIAARKGUARDFAKE0001";
      return real(message, sender);
    },
  });
  clean.fire("click", { target: clean.button });
  await until(() => clean.dialogs.length === 1, "the changed dialog");
  assert.match(clean.dialogs[0].title, /changed/);
  assert.equal(clean.button.clicks.length, 0);

  const missing = await startPage({ initial: "x" });
  const unknown = { localName: "textarea", value: "password=hunter2", closest: () => null };
  missing.doc.querySelectorAll = (selector) => (selector === "#send" ? [missing.button] : selector.startsWith("textarea") ? [unknown] : []);
  const submitted = missing.fire("submit", { target: { contains: () => false } });
  assert.equal(submitted.prevented, true);
  await until(() => missing.dialogs.length === 1, "the could not read dialog");
  assert.match(missing.dialogs[0].title, /could not read/);
  assert.equal(missing.answers.length, 0);
});

class FakeTransfer {
  constructor() {
    this.files = [];
    this.data = {};
    this.items = { add: (file) => this.files.push(file) };
  }
  setData(type, value) {
    this.data[type] = value;
  }
}

const transferGlobals = { DataTransfer: FakeTransfer, ClipboardEvent: FakeEvent, DragEvent: FakeEvent };
const image = () => ({ name: "shot.png", type: "image/png", size: 4, arrayBuffer: async () => new ArrayBuffer(4) });
const editorNode = () => {
  const node = { dispatched: [], dispatchEvent: (event) => node.dispatched.push(event) };
  node.closest = (selector) => (selector === "#prompt" ? node : null);
  return node;
};

test("brw_10 the text of a paste that also has files is checked before the paste is passed on", async () => {
  const clipboard = { files: [image()], getData: (type) => (type === "text/plain" ? "key AKIAARKGUARDFAKE0001" : "") };
  const refused = await startPage({ globals: transferGlobals, choose: (model) => (model.state === "not-scanned" ? "attach" : "cancel") });
  const target = editorNode();
  assert.equal(refused.fire("paste", { target, clipboardData: clipboard }).prevented, true);
  await until(() => refused.dialogs.length === 2, "the text dialog");
  assert.equal(refused.dialogs[1].state, "found");
  await settle();
  assert.equal(target.dispatched.length, 0);

  const replaced = await startPage({ globals: transferGlobals, choose: (model) => (model.state === "not-scanned" ? "attach" : "replace") });
  const into = editorNode();
  replaced.fire("paste", { target: into, clipboardData: clipboard });
  await until(() => into.dispatched.length === 1, "the paste to be passed on");
  assert.equal(into.dispatched[0].clipboardData.data["text/plain"], "key [[ARKGUARD:aws-access-key-id:1]]");
  assert.equal(into.dispatched[0].clipboardData.files.length, 1);
});

test("brw_10 files pasted while the focus is outside the chat box are checked, and text pasted there is left alone", async () => {
  const bytes = new TextEncoder().encode("password=hunter2\n");
  const secretFile = { name: "prod.env", type: "", size: bytes.length, arrayBuffer: async () => bytes.buffer };
  const outsideNode = (more = {}) => {
    const node = { dispatched: [], closest: () => null, focus() {}, ...more };
    node.dispatchEvent = (event) => {
      node.dispatched.push(event);
      return node.taken !== true;
    };
    return node;
  };
  const refused = await startPage({ globals: transferGlobals, choose: () => "cancel" });
  const target = outsideNode();
  const pasted = refused.fire("paste", { target, clipboardData: { files: [secretFile], getData: () => "" } });
  assert.equal(pasted.prevented, true);
  assert.equal(pasted.stopped, true);
  await until(() => refused.dialogs.length === 1, "the file dialog");
  assert.equal(refused.dialogs[0].state, "file-found");
  await settle();
  assert.equal(target.dispatched.length, 0);

  const attached = await startPage({ globals: transferGlobals, choose: () => "attach" });
  const page = outsideNode({ taken: true });
  attached.fire("paste", { target: page, clipboardData: { files: [secretFile], getData: () => "" } });
  await until(() => page.dispatched.length === 1, "the paste to be passed on");
  assert.equal(page.dispatched[0].clipboardData.files.length, 1);

  const cells = { files: [image()], getData: (type) => (type === "text/plain" ? "a\tb" : "") };
  const field = await startPage({ globals: transferGlobals, choose: () => "attach" });
  const inserted = [];
  field.doc.execCommand = (command, unused, value) => inserted.push([command, value]) > 0;
  const search = outsideNode({ tagName: "INPUT" });
  field.fire("paste", { target: search, clipboardData: cells });
  await until(() => inserted.length === 1, "the text to reach the field the page left alone");
  assert.deepEqual(inserted, [["insertText", "a\tb"]]);
  field.fire("paste", { target: outsideNode({ tagName: "INPUT", taken: true }), clipboardData: cells });
  await until(() => field.dialogs.length === 2, "the second dialog");
  await settle();
  assert.equal(inserted.length, 1);

  const typing = refused.fire("paste", { target: outsideNode(), clipboardData: { files: [], getData: () => "password=hunter2" } });
  assert.equal(typing.prevented, false);
  assert.equal(refused.dialogs.length, 1);
});

test("brw_10 a file field is held from its first input event, also inside a shadow root, and passed on once", async () => {
  const field = (files) => ({ type: "file", files, value: "chosen", dispatched: [], dispatchEvent(event) { this.dispatched.push(event.type); } });
  const attached = await startPage({ choose: () => "attach" });
  const shadowField = field([image()]);
  const host = {};
  const first = attached.fire("input", { target: host, composedPath: () => [shadowField, host] });
  const second = attached.fire("change", { target: shadowField });
  assert.equal(first.stopped, true);
  assert.equal(second.stopped, true);
  await until(() => shadowField.dispatched.length === 2, "the events to be passed on");
  assert.deepEqual(shadowField.dispatched, ["input", "change"]);
  assert.equal(attached.dialogs.length, 1);

  const refused = await startPage({ choose: () => "cancel" });
  const held = field([image()]);
  refused.fire("input", { target: held });
  await until(() => held.value === "", "the file to be removed");
  assert.deepEqual(held.dispatched, []);
  const typing = refused.fire("input", { target: refused.area });
  assert.equal(typing.prevented, false);
});

test("brw_11 shadow-root targets, extra send keys and the plain-text write fallback", async () => {
  const page = await startPage({ initial: "password=hunter2", choose: () => "pass" });
  const host = {};
  assert.equal(page.fire("keydown", { ...enter(host), composedPath: () => [page.area, host] }).prevented, true);
  await until(() => page.button.clicks.length === 1, "the send button");
  const clicked = await startPage({ initial: "password=hunter2", choose: () => "pass" });
  assert.equal(clicked.fire("click", { target: host, composedPath: () => [clicked.button, host] }).prevented, true);
  await until(() => clicked.button.clicks.length === 1, "the send button");

  const plainEnter = await startPage({ initial: "x" });
  assert.equal(plainEnter.fire("keydown", { ...enter(plainEnter.area), shiftKey: true }).prevented, false);
  assert.equal(plainEnter.fire("keydown", { ...enter(plainEnter.area), ctrlKey: true }).prevented, true);
  await until(() => plainEnter.area.events.includes("keydown"), "the replayed Ctrl+Enter");
  assert.equal(plainEnter.button.clicks.length, 0);
  const ctrlEnter = await startPage({ initial: "x", spec: { sendKeys: [{ key: "Enter", ctrlKey: true }] } });
  assert.equal(ctrlEnter.fire("keydown", { ...enter(ctrlEnter.area), ctrlKey: true }).prevented, true);
  assert.equal(ctrlEnter.fire("keydown", { ...enter(ctrlEnter.area), shiftKey: true }).prevented, false);
  assert.equal(ctrlEnter.fire("keydown", { ...enter(ctrlEnter.area), isComposing: true }).prevented, false);

  const context = await loadContent(["content/core.js", "content/dom.js"], baseGlobals());
  const { dom } = context.ArkadianGuard;
  assert.throws(() => dom.defineAdapter({ id: "a", hosts: ["a"], input: "a", sendButton: "b", sendKeys: [{ key: "Enter", ctrlKey: "yes" }] }), (error) => error.name === "TypeError");
  assert.equal(dom.defineAdapter({ id: "a", hosts: ["a"], input: "a", sendButton: "b" }).allowTextContentWrite, false);
  assert.equal(dom.defineAdapter({ id: "b", hosts: ["b"], input: "a", sendButton: "b", allowTextContentWrite: true }).allowTextContentWrite, true);
  const editor = () => {
    const node = { isContentEditable: true, written: "old", focus() {}, dispatchEvent() {} };
    Object.defineProperty(node, "innerText", { get: () => node.written });
    Object.defineProperty(node, "textContent", { set: (value) => (node.written = value) });
    return node;
  };
  const refusedEditor = editor();
  const refused = await dom.writeText(refusedEditor, "new", { execCommand: () => false }, QUICK);
  assert.equal(refused.ok, false);
  assert.equal(refusedEditor.written, "old");
  const allowedEditor = editor();
  assert.equal((await dom.writeText(allowedEditor, "new", { execCommand: () => false }, { allowTextContentWrite: true, ...QUICK })).ok, true);
  assert.equal(allowedEditor.written, "new");
});

test("brw_16 an element named ArkadianGuard cannot take over the shared state, and a foreign state fails closed", async () => {
  const clobbered = await startPage({
    initial: "password=hunter2",
    choose: () => "pass",
    before: (context) => {
      const element = { tagName: "DIV", adapters: [], dom: { defineAdapter() {} } };
      const named = Object.create(Object.getPrototypeOf(context), { ArkadianGuard: { value: element, configurable: true } });
      Object.setPrototypeOf(context, named);
    },
  });
  assert.equal(clobbered.context.ArkadianGuard.tagName, undefined);
  assert.equal(clobbered.context.ArkadianGuard.adapters.length, 1);
  clobbered.fire("keydown", enter(clobbered.area));
  await until(() => clobbered.button.clicks.length === 1, "the send button");
  assert.equal(clobbered.dialogs[0].state, "found");

  const alerts = [];
  const foreign = await startPage({
    adapter: false,
    globals: { ArkadianGuard: { adapters: [], core: {}, dom: {} }, alert: (message) => alerts.push(message) },
  });
  assert.equal(foreign.context.ArkadianGuard.core.scanDialog, undefined);
  assert.equal(foreign.context.ArkadianGuard.dom.defineAdapter, undefined);
  const box = { tagName: "TEXTAREA" };
  assert.equal(foreign.fire("keydown", { key: "Enter", target: box }).prevented, true);
  assert.equal(foreign.fire("click", { target: { closest: (selector) => (selector.includes("button") ? {} : null) } }).prevented, true);
  assert.equal(foreign.fire("submit", { target: {} }).prevented, true);
  assert.equal(foreign.fire("paste", { target: box }).prevented, true);
  const fileField = { type: "file", value: "chosen" };
  assert.equal(foreign.fire("change", { target: fileField }).prevented, true);
  assert.equal(fileField.value, "");
  assert.equal(alerts.length, 4);
  assert.match(alerts[0], /could not read/);
  assert.equal(foreign.answers.length, 0);
  assert.equal(foreign.dialogs.length, 0);
});

function fakeDialogDom({ modal = true } = {}) {
  const observers = [];
  const created = [];
  const node = (tag) => {
    const element = {
      tagName: tag.toUpperCase(),
      children: [],
      attributes: {},
      listeners: {},
      parent: null,
      isConnected: false,
      styles: {},
      append(...kids) {
        for (const kid of kids) {
          element.children.push(kid);
          if (typeof kid === "object") {
            kid.parent = element;
          }
        }
      },
      remove() {
        element.isConnected = false;
        if (element.parent) {
          element.parent.children = element.parent.children.filter((kid) => kid !== element);
        }
      },
      setAttribute(name, value) {
        element.attributes[name] = value;
      },
      addEventListener(type, listener) {
        (element.listeners[type] ??= []).push(listener);
      },
      emit(type, init = {}) {
        const event = { type, isTrusted: true, defaultPrevented: false, preventDefault() { this.defaultPrevented = true; }, stopPropagation() {}, ...init };
        for (const listener of element.listeners[type] ?? []) {
          listener(event);
        }
        return event;
      },
      focus() {
        doc.focused = element;
      },
      attachShadow(options) {
        element.shadowMode = options.mode;
        element.shadow = node("#shadow");
        return element.shadow;
      },
    };
    element.style = { setProperty: (name, value, priority) => (element.styles[name] = [value, priority]) };
    if (modal && tag === "dialog") {
      element.showModal = () => {
        element.modal = true;
      };
    }
    created.push(element);
    return element;
  };
  const documentElement = node("html");
  documentElement.append = (kid) => {
    documentElement.children.push(kid);
    kid.parent = documentElement;
    kid.isConnected = true;
  };
  const doc = { createElement: node, documentElement };
  class FakeObserver {
    constructor(callback) {
      this.callback = callback;
      this.active = false;
      observers.push(this);
    }
    observe(target, options) {
      this.active = target === doc && options.childList === true && options.subtree === true;
    }
    disconnect() {
      this.active = false;
    }
  }
  const notify = () => observers.filter((item) => item.active).forEach((item) => item.callback([]));
  const find = (tag) => created.filter((element) => element.tagName === tag);
  return { doc, notify, find, globals: { CSSStyleSheet: class { replaceSync() {} }, MutationObserver: FakeObserver } };
}

test("brw_17 the dialog sits in the top layer, ignores synthetic presses, needs a ticked kind, and removal counts as cancel", async () => {
  const fake = fakeDialogDom();
  const context = await loadContent(["content/core.js", "content/dom.js"], { ...baseGlobals(), ...fake.globals });
  const { core, dom } = context.ArkadianGuard;
  const model = core.scanDialog(
    {
      arkguard: 1,
      ok: true,
      op: "scan",
      checked: true,
      complete: true,
      total: 2,
      kinds: [
        { rule: "aws-access-key-id", category: "secret", severity: "critical", count: 1 },
        { rule: "email", category: "pii", severity: "medium", count: 1 },
      ],
    },
    "send",
  );
  let answer = null;
  dom.showDialog(fake.doc, model).then((value) => (answer = value));
  const [host] = fake.find("ARKADIANGUARD-DIALOG");
  const [panel] = fake.find("DIALOG");
  assert.equal(host.isConnected, true);
  assert.equal(host.shadowMode, "closed");
  assert.equal(panel.modal, true);
  assert.equal(host.shadow.children[0], panel);
  for (const name of ["display", "visibility", "opacity", "position"]) {
    assert.equal(host.styles[name][1], "important", name);
  }
  assert.equal(host.styles.display[0], "block");
  const buttons = fake.find("BUTTON");
  const [replace, pass] = buttons;
  replace.onclick({ isTrusted: false });
  panel.emit("keydown", { key: "Escape", isTrusted: false });
  panel.emit("cancel", { isTrusted: false });
  await settle();
  assert.equal(answer, null);
  const boxes = fake.find("INPUT");
  for (const box of boxes) {
    box.checked = false;
    box.emit("change");
  }
  assert.equal(replace.disabled, true);
  replace.onclick({ isTrusted: true });
  await settle();
  assert.equal(answer, null);
  boxes[1].checked = true;
  boxes[1].emit("change");
  assert.equal(replace.disabled, false);
  pass.onclick({ isTrusted: true });
  await until(() => answer !== null, "the answer");
  assert.deepEqual(plain(answer), { action: "pass", unticked: ["aws-access-key-id"] });
  assert.equal(host.isConnected, false);

  const removed = fakeDialogDom();
  const second = await loadContent(["content/core.js", "content/dom.js"], { ...baseGlobals(), ...removed.globals });
  let gone = null;
  second.ArkadianGuard.dom.showDialog(removed.doc, { title: "t", message: "m", kinds: [], actions: [{ id: "pass", label: "Go" }, { id: "cancel", label: "Stop" }], defaultAction: "pass" }).then((value) => (gone = value));
  removed.find("ARKADIANGUARD-DIALOG")[0].remove();
  removed.notify();
  await until(() => gone !== null, "the cancel");
  assert.equal(gone.action, "cancel");

  const old = fakeDialogDom({ modal: false });
  const third = await loadContent(["content/core.js", "content/dom.js"], { ...baseGlobals(), ...old.globals });
  let escaped = null;
  third.ArkadianGuard.dom.showDialog(old.doc, { title: "t", message: "m", kinds: [], actions: [{ id: "cancel", label: "OK" }], defaultAction: "cancel" }).then((value) => (escaped = value));
  const [fallback] = old.find("DIALOG");
  assert.equal(fallback.attributes.open, "");
  assert.equal(fallback.parent.className, "backdrop");
  fallback.emit("keydown", { key: "Escape" });
  await until(() => escaped !== null, "the escape");
  assert.equal(escaped.action, "cancel");
});

test("brw_17_a_held_enter_does_not_answer_the_dialog", async () => {
  const fake = fakeDialogDom();
  const context = await loadContent(["content/core.js", "content/dom.js"], { ...baseGlobals(), ...fake.globals });
  let answer = null;
  context.ArkadianGuard.dom
    .showDialog(fake.doc, { title: "t", message: "m", kinds: [], actions: [{ id: "replace", label: "Go" }, { id: "cancel", label: "Stop" }], defaultAction: "replace" })
    .then((value) => (answer = value));
  const [panel] = fake.find("DIALOG");
  const press = (init) => {
    if (!panel.emit("keydown", init).defaultPrevented) {
      fake.doc.focused.onclick({ isTrusted: true });
    }
  };
  press({ key: "Enter", repeat: true });
  press({ key: " ", repeat: true });
  await settle();
  assert.equal(answer, null);
  press({ key: "Enter", repeat: false });
  await until(() => answer !== null, "a fresh Enter to answer");
  assert.equal(answer.action, "replace");
});

test("brw_18 text dropped outside the chat box is stopped, and text dropped into it is checked", async () => {
  const secret = (type) => (type === "text/plain" ? "AKIAARKGUARDFAKE0001" : "");
  const outside = await startPage();
  const dropped = outside.fire("drop", { target: { closest: () => null }, dataTransfer: { files: [], getData: secret } });
  assert.equal(dropped.prevented, true);
  await until(() => outside.dialogs.length === 1, "the drop dialog");
  assert.match(outside.dialogs[0].message, /into the chat box/);
  assert.equal(outside.answers.length, 0);
  const rich = outside.fire("drop", { target: { closest: () => null }, dataTransfer: { files: [], getData: (type) => (type === "text/html" ? "<b>x</b>" : "") } });
  assert.equal(rich.prevented, true);
  const empty = outside.fire("drop", { target: { closest: () => null }, dataTransfer: { files: [], getData: () => "" } });
  assert.equal(empty.prevented, false);

  const inside = await startPage({ choose: () => "cancel" });
  assert.equal(inside.fire("drop", { target: inside.area, dataTransfer: { files: [], getData: secret } }).prevented, true);
  await until(() => inside.dialogs.length === 1, "the scan dialog");
  assert.equal(inside.dialogs[0].state, "found");
});

test("brw_10 a file drop that is not attached hands the page an empty drop, so its drop area closes with nothing attached", async () => {
  const refused = await startPage({ globals: transferGlobals, choose: () => "cancel" });
  const target = editorNode();
  const dropped = refused.fire("drop", { target, clientX: 3, clientY: 4, dataTransfer: { files: [image()], getData: () => "" } });
  assert.equal(dropped.prevented, true);
  await until(() => target.dispatched.length === 1, "the empty drop");
  assert.equal(target.dispatched[0].type, "drop");
  assert.equal(target.dispatched[0].dataTransfer.files.length, 0);
  assert.equal(target.dispatched[0].clientX, 3);
  assert.equal(refused.dialogs.length, 1);

  const attached = await startPage({ globals: transferGlobals, choose: () => "attach" });
  const into = editorNode();
  attached.fire("drop", { target: into, dataTransfer: { files: [image()], getData: () => "" } });
  await until(() => into.dispatched.length === 1, "the drop to be passed on");
  assert.equal(into.dispatched[0].dataTransfer.files.length, 1);
  await settle();
  assert.equal(into.dispatched.length, 1);
});

test("brw_9 every kind the dialog can show has its own plain name, not the rule's id", async () => {
  const context = await loadContent(["content/core.js"], baseGlobals());
  const { scanDialog } = context.ArkadianGuard.core;
  const label = (rule) => scanDialog({ arkguard: 1, ok: true, op: "scan", checked: true, complete: true, total: 1, kinds: [{ rule, category: "secret", severity: "high", count: 1 }] }, "send").kinds[0].label;
  const rules = [...PLACEHOLDER_RULES];
  const labels = rules.map(label);
  assert.equal(new Set(labels).size, rules.length);
  assert.deepEqual(rules.filter((rule) => label(rule) === `Secret: ${rule}`), []);
  assert.equal(label("secret-assignment"), "Secret: password, key or code");
  assert.equal(label("constructor"), "Secret: constructor");
});
