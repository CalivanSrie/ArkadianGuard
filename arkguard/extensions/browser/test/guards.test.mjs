import { test } from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import path from "node:path";
import vm from "node:vm";
import { parsePattern } from "../src/lib/sites.mjs";
import { EXTENSION_ROOT, LISTED_SENDER, loadContent, plain, realHandler, until } from "./helpers.mjs";
import { h, makeDocument } from "./minidom.mjs";

const shipped = JSON.parse(await readFile(path.join(EXTENSION_ROOT, "src", "sites", "sites.json"), "utf8"));
const mainCode = await readFile(path.join(EXTENSION_ROOT, "src", "content", "main.js"), "utf8");
const SECRET = "deploy key AKIAARKGUARDFAKE0001 for the bucket";
const CLEAN = "what is a good name for a cat";
const REPLACED = "[[ARKGUARD:aws-access-key-id:1]]";
const settle = (ms = 40) => new Promise((resolve) => setTimeout(resolve, ms));

class FakeEvent {
  constructor(type, init = {}) {
    this.type = type;
    Object.assign(this, init);
  }
}

class FakeTransfer {
  constructor() {
    this.files = [];
    this.data = {};
    this.items = { add: (file) => this.files.push(file) };
  }
  setData(type, value) {
    this.data[type] = value;
  }
  getData(type) {
    return this.data[type] ?? "";
  }
}

const globals = () => ({
  Event: FakeEvent,
  InputEvent: FakeEvent,
  KeyboardEvent: FakeEvent,
  ClipboardEvent: FakeEvent,
  DragEvent: FakeEvent,
  DataTransfer: FakeTransfer,
  TextDecoder,
  setTimeout,
});

async function start(id, doc, choose = () => "cancel", onScan = () => {}) {
  const host = parsePattern(shipped.find((site) => site.id === id).matches[0]).host;
  const listeners = [];
  const dialogs = [];
  const scanned = [];
  const handle = realHandler({ loadSites: async () => shipped });
  const context = await loadContent(["content/core.js", "content/dom.js", `sites/${id}.js`], {
    ...globals(),
    document: doc,
    location: { hostname: host },
    addEventListener: (type, listener) => listeners.push({ type, listener }),
    chrome: {
      runtime: {
        sendMessage: async (message) => {
          scanned.push(message.text);
          await onScan(message);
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
  return { dialogs, scanned, fire, adapter: space.adapters[0] };
}

const enter = (target) => ({ key: "Enter", target, shiftKey: false, altKey: false, ctrlKey: false, metaKey: false });
const replaceFirst = (model) => (model.actions.some((action) => action.id === "replace") ? "replace" : "cancel");
const keysIn = (node) => node.events.filter((event) => event.type === "keydown");
const clipboard = (text, more = {}) => ({ files: [], getData: (type) => (type === "text/plain" ? text : ""), ...more });
const image = () => ({ name: "shot.png", type: "image/png", size: 4, arrayBuffer: async () => new ArrayBuffer(4) });

function textFile(name, text, type = "text/plain") {
  const bytes = new TextEncoder().encode(text);
  return { name, type, size: bytes.length, arrayBuffer: async () => bytes.buffer };
}

function claudePage(text, ...more) {
  const box = h("div", { "data-testid": "chat-input", class: "ProseMirror", contenteditable: "true" }, text);
  const send = h("button", { "data-testid": "chat-input-send", type: "submit" });
  const form = h("form", {}, box, send);
  const doc = makeDocument(h("body", {}, ...more, form));
  return { box, send, form, doc };
}

test("brw_9_a_form_on_a_page_without_a_chat_box_is_left_alone", async () => {
  for (const id of ["chatgpt", "claude", "copilot", "deepseek", "gemini", "grok", "mistral", "perplexity"]) {
    const button = h("button", { type: "submit" });
    const password = h("input", { type: "password" });
    password.value = "hunter2hunter2";
    const form = h("form", {}, h("input", { type: "email" }), password, h("textarea", {}, ""), button);
    const page = await start(id, makeDocument(h("body", {}, form)));
    assert.equal(page.fire("click", { target: button }).prevented, false, id);
    assert.equal(page.fire("submit", { target: form, submitter: button }).prevented, false, id);
    assert.equal(page.dialogs.length, 0, id);

    const about = h("textarea", { name: "about" }, SECRET);
    const save = h("button", { type: "submit" });
    const settings = h("form", {}, about, save);
    const filled = await start(id, makeDocument(h("body", {}, settings)));
    assert.equal(filled.fire("submit", { target: settings, submitter: save }).prevented, true, id);
    await until(() => filled.dialogs.length === 1, `${id} the filled editor to be checked`);
    assert.match(filled.dialogs[0].title, /found/i, id);
    await settle();
    assert.equal(save.clicks, 0, id);
  }
  const stray = h("textarea", {}, CLEAN);
  const outside = h("form", {}, h("button", { type: "submit" }));
  const unclear = await start("claude", makeDocument(h("body", {}, stray, outside)));
  assert.equal(unclear.fire("submit", { target: outside }).prevented, true);
  await until(() => unclear.dialogs.length === 1, "the could not read dialog");
  assert.match(unclear.dialogs[0].title, /could not read/);
});

test("brw_9_a_filled_editor_in_the_pressed_form_is_the_one_checked", async () => {
  const editing = (text, editor = h("textarea", {}, text)) => {
    const save = h("button", { type: "submit" });
    const form = h("form", {}, editor, save);
    return { ...claudePage("", form), edit: editor, save, editForm: form };
  };
  for (const act of ["click", "submit", "keydown"]) {
    for (const editor of [undefined, h("div", { contenteditable: "true" }, SECRET)]) {
      const page = editing(SECRET, editor);
      const run = await start("claude", page.doc);
      const event = { click: { target: page.save }, submit: { target: page.editForm, submitter: page.save }, keydown: enter(page.edit) }[act];
      assert.equal(run.fire(act, event).prevented, true, act);
      await until(() => run.dialogs.length === 1, `${act} to be checked`);
      assert.match(run.dialogs[0].title, /found/i, act);
      await settle();
      assert.equal(page.save.clicks, 0, act);
      assert.equal(page.send.clicks, 0, act);
      assert.equal(keysIn(page.edit).length, 0, act);
    }
  }

  const clicked = editing(CLEAN);
  const byClick = await start("claude", clicked.doc);
  byClick.fire("click", { target: clicked.save });
  await until(() => clicked.save.clicks === 1, "the pressed button");
  assert.deepEqual(byClick.scanned, [CLEAN]);
  assert.equal(clicked.send.clicks, 0);

  const submitted = editing(CLEAN);
  const bySubmit = await start("claude", submitted.doc);
  bySubmit.fire("submit", { target: submitted.editForm, submitter: submitted.save });
  await until(() => submitted.save.clicks === 1, "the form's own button");
  assert.equal(submitted.send.clicks, 0);

  const typed = editing(CLEAN);
  const lines = [];
  typed.doc.execCommand = (command, unused, value) => lines.push([command, value]) > 0;
  typed.doc.activeElement = typed.edit;
  const byKey = await start("claude", typed.doc);
  byKey.fire("keydown", enter(typed.edit));
  await until(() => keysIn(typed.edit).length === 1, "the replayed Enter");
  assert.deepEqual(lines, [["insertText", "\n"]]);
  assert.equal(typed.save.clicks, 0);
  assert.equal(typed.send.clicks, 0);
  assert.equal(byKey.fire("keydown", { ...enter(typed.edit), shiftKey: true }).prevented, false);

  const replaced = editing(SECRET);
  const byReplace = await start("claude", replaced.doc, replaceFirst);
  byReplace.fire("click", { target: replaced.save });
  await until(() => replaced.edit.value.includes(REPLACED), "the replaced text");
  assert.equal(replaced.save.clicks, 0);

  const both = claudePage(CLEAN);
  const extra = h("textarea", {}, SECRET);
  both.form.append(extra);
  for (const [act, event] of [["click", { target: both.send }], ["keydown", enter(both.box)]]) {
    const run = await start("claude", both.doc);
    run.fire(act, event);
    await until(() => run.dialogs.length === 1, `${act} to check the second editor too`);
    assert.match(run.dialogs[0].title, /found/i);
    await settle();
    assert.equal(both.send.clicks, 0);
  }

  const hidden = editing(SECRET);
  hidden.edit.checkVisibility = () => false;
  const token = await start("claude", hidden.doc);
  hidden.box.innerText = CLEAN;
  token.fire("click", { target: hidden.save });
  await until(() => hidden.save.clicks === 1, "the button of a form whose editor is hidden");
  assert.deepEqual(token.scanned, [CLEAN]);
});

test("brw_9_enter_in_an_open_suggestion_menu_is_replayed_not_sent", async () => {
  for (const mark of [{ "aria-activedescendant": "option-1" }, { "aria-expanded": "true" }]) {
    const open = (text) => {
      const page = claudePage(text, h("div", { role: "listbox" }, h("div", { role: "option", id: "option-1" })));
      for (const [name, value] of Object.entries(mark)) {
        page.box.setAttribute(name, value);
      }
      return page;
    };
    const page = open("/sum");
    const run = await start("claude", page.doc);
    assert.equal(run.fire("keydown", enter(page.box)).prevented, true);
    await until(() => keysIn(page.box).length === 1, "the replayed Enter");
    await settle();
    assert.equal(page.send.clicks, 0);
    assert.deepEqual(run.scanned, ["/sum"]);

    const secret = open(SECRET);
    const held = await start("claude", secret.doc);
    assert.equal(held.fire("keydown", enter(secret.box)).prevented, true);
    await until(() => held.dialogs.length === 1, "the text to be checked before the key is passed on");
    await settle();
    assert.equal(keysIn(secret.box).length, 0);
    assert.equal(secret.send.clicks, 0);
  }
  const closed = claudePage(CLEAN);
  closed.box.setAttribute("aria-expanded", "true");
  const run = await start("claude", closed.doc);
  run.fire("keydown", enter(closed.box));
  await until(() => closed.send.clicks === 1, "the send button when no menu is on the page");
});

test("brw_9_enter_in_an_empty_box_is_left_alone", async () => {
  const page = claudePage(" ");
  const run = await start("claude", page.doc);
  for (const event of [enter(page.box), { ...enter(page.box), ctrlKey: true }]) {
    assert.equal(run.fire("keydown", event).prevented, false);
    assert.equal(run.fire("keypress", event).prevented, false);
    assert.equal(run.fire("keyup", event).prevented, false);
  }
  await settle();
  assert.equal(page.send.clicks, 0);
  assert.equal(run.scanned.length, 0);

  page.box.innerText = CLEAN;
  page.send.addEventListener("click", () => {
    page.box.innerText = "";
  });
  assert.equal(run.fire("keydown", enter(page.box)).prevented, true);
  await until(() => page.send.clicks === 1, "the send button");
  assert.equal(run.fire("keyup", enter(page.box)).prevented, true);
});

test("brw_9_a_late_submit_of_the_checked_text_passes_once_and_changed_text_never_does", async () => {
  const late = async (change = () => {}, times = 1) => {
    const page = claudePage(CLEAN);
    const submits = [];
    const run = await start("claude", page.doc);
    page.send.addEventListener("click", () => {
      if (page.send.clicks === 1) {
        setTimeout(() => {
          change(page);
          for (let count = 0; count < times; count += 1) {
            submits.push(run.fire("submit", { target: page.form }).prevented);
          }
        }, 5);
      }
    });
    run.fire("click", { target: page.send });
    await until(() => submits.length === times, "the late submit");
    await settle();
    return { page, run, submits };
  };
  const same = await late();
  assert.deepEqual(same.submits, [false]);
  assert.equal(same.page.send.clicks, 1);
  assert.deepEqual((await late(undefined, 2)).submits, [false, true]);

  const changed = await late((page) => {
    page.box.innerText = SECRET;
  });
  assert.deepEqual(changed.submits, [true]);
  await until(() => changed.run.dialogs.length === 1, "the changed text to be checked");
  assert.equal(changed.page.send.clicks, 1);

  const marked = await late((page) => {
    page.box.innerText = `${CLEAN}\u200b`;
  });
  assert.deepEqual(marked.submits, [true]);

  const other = await late((page) => {
    page.form = h("form", {}, h("textarea", {}, SECRET), h("button", { type: "submit" }));
    page.doc.documentElement.children[0].append(page.form);
  });
  assert.deepEqual(other.submits, [true]);
});

test("brw_9_a_late_submit_long_after_the_press_is_checked_again", async () => {
  const page = claudePage(CLEAN);
  const run = await start("claude", page.doc);
  run.fire("click", { target: page.send });
  await until(() => page.send.clicks === 1, "the send button");
  await settle(1050);
  assert.equal(run.fire("submit", { target: page.form }).prevented, true);
});

test("brw_11_a_box_inside_an_open_shadow_root_is_found_and_sent", async () => {
  const inner = claudePage(CLEAN);
  const outer = makeDocument(h("body", {}, h("chat-app", {})));
  const host = outer.querySelector("chat-app");
  const shadow = { host, querySelectorAll: inner.doc.querySelectorAll };
  for (const node of inner.doc.documentElement.descendants()) {
    node.getRootNode = () => shadow;
  }
  host.getRootNode = () => outer;
  const run = await start("claude", outer);
  assert.deepEqual([...run.adapter.inputs(outer, inner.box)], [inner.box]);
  run.fire("keydown", { ...enter(host), composedPath: () => [inner.box, host] });
  await until(() => inner.send.clicks === 1, "the send button in the shadow root");
  assert.equal(run.dialogs.length, 0);
});

test("brw_21_invisible_marks_are_dropped_from_pastes_and_files_before_the_scan", async () => {
  for (const mark of ["\u200b", "\u00ad", "\u180b", "\u180f", "\u17b4", "\u17b5", "\ufe0f", "\u{e0100}"]) {
    const name = mark.codePointAt(0).toString(16);
    const split = `\u{1F469}\u200d\u{1F4BB} key AKIAARKG${mark}UARDFAKE0001 end\ufe0f`;
    const page = claudePage("");
    const run = await start("claude", page.doc, replaceFirst);
    run.fire("paste", { target: page.box, clipboardData: clipboard(split) });
    await until(() => page.box.innerText !== "" || run.dialogs.length > 1, `the paste with ${name}`);
    assert.equal(page.box.innerText, `\u{1F469}\u200d\u{1F4BB} key ${REPLACED} end\ufe0f`, name);

    const field = { type: "file", files: [textFile("a.txt", split)], value: "a.txt", dispatchEvent() {} };
    run.fire("change", { target: field });
    await until(() => field.value === "", `the file with ${name}`);
    assert.equal(run.dialogs.at(-1).state, "file-found", name);

    const typed = claudePage(split);
    const box = await start("claude", typed.doc);
    box.fire("keydown", enter(typed.box));
    await until(() => box.dialogs.length === 1, `the typed text with ${name}`);
    assert.match(box.dialogs[0].title, /found/i, name);
  }
  const clean = claudePage("");
  const run = await start("claude", clean.doc);
  run.fire("paste", { target: clean.box, clipboardData: clipboard("hi \u{1F469}\u200d\u{1F4BB}") });
  await until(() => clean.box.innerText !== "", "the clean paste");
  assert.equal(clean.box.innerText, "hi \u{1F469}\u200d\u{1F4BB}");
});

test("brw_21_a_secret_that_only_a_mark_sets_apart_is_still_found", async () => {
  const glued = "note\u200bAKIAARKGUARDFAKE0001";
  const page = claudePage("");
  const run = await start("claude", page.doc, replaceFirst);
  run.fire("paste", { target: page.box, clipboardData: clipboard(glued) });
  await until(() => page.box.innerText !== "", "the paste");
  assert.equal(page.box.innerText, `note\u200b${REPLACED}`);
  const field = { type: "file", files: [textFile("a.txt", glued)], value: "a.txt", dispatchEvent() {} };
  run.fire("change", { target: field });
  await until(() => field.value === "", "the file");
  const typed = claudePage(glued);
  const box = await start("claude", typed.doc);
  box.fire("keydown", enter(typed.box));
  await until(() => box.dialogs.length === 1, "the typed text");
  assert.equal(typed.send.clicks, 0);
});

test("brw_10_files_swapped_during_the_check_are_checked_again", async () => {
  const chosen = (files) => ({ type: "file", files, value: "chosen", dispatched: [], dispatchEvent(event) { this.dispatched.push([event.type, this.files.map((file) => file.name)]); } });
  const clean = textFile("clean.txt", CLEAN);
  const secret = textFile("secret.txt", SECRET);
  const field = chosen([clean]);
  const page = claudePage("");
  const run = await start("claude", page.doc, undefined, () => {
    field.files = [secret];
  });
  run.fire("change", { target: field });
  await until(() => run.dialogs.length === 1, "the swapped file to be checked");
  assert.equal(run.dialogs[0].state, "file-found");
  await until(() => field.value === "", "the file to be removed");
  assert.deepEqual(field.dispatched, []);

  const swapped = chosen([clean]);
  const again = await start("claude", claudePage("").doc, undefined, (message) => {
    swapped.files = message.text === CLEAN ? [textFile("other.txt", "hello")] : swapped.files;
  });
  again.fire("change", { target: swapped });
  await until(() => swapped.dispatched.length === 1, "the second set of files");
  assert.deepEqual(swapped.dispatched, [["change", ["other.txt"]]]);
  assert.equal(again.scanned.length, 2);

  const restless = chosen([clean]);
  const never = await start("claude", claudePage("").doc, undefined, () => {
    restless.files = [textFile("again.txt", CLEAN)];
  });
  never.fire("change", { target: restless });
  await until(() => never.dialogs.length === 1, "the notice");
  assert.match(never.dialogs[0].message, /kept changing/);
  assert.equal(restless.value, "");
  assert.deepEqual(restless.dispatched, []);
});

test("brw_10_text_pasted_with_files_reaches_the_box_once", async () => {
  const both = (text) => clipboard(text, { files: [image()] });
  const attach = (model) => (model.actions.some((action) => action.id === "attach") ? "attach" : "replace");
  const left = claudePage("");
  const run = await start("claude", left.doc, attach);
  run.fire("paste", { target: left.box, clipboardData: both(SECRET) });
  await until(() => left.box.innerText !== "", "the text the page left alone");
  await settle(80);
  assert.equal(left.box.innerText, SECRET.replace("AKIAARKGUARDFAKE0001", REPLACED));

  for (const [name, answer] of [["prevented", false], ["written without a word", true]]) {
    const page = claudePage("");
    const taking = await start("claude", page.doc, attach);
    page.box.dispatchEvent = (event) => {
      if (event.type === "paste") {
        const write = () => page.box.append(event.clipboardData.getData("text/plain"));
        if (answer) {
          setTimeout(write, 10);
        } else {
          write();
        }
      }
      return answer;
    };
    taking.fire("paste", { target: page.box, clipboardData: both(CLEAN) });
    await until(() => page.box.innerText !== "", `the page's own paste (${name})`);
    await settle(120);
    assert.equal(page.box.innerText, CLEAN, name);
  }
});

test("brw_10_a_file_dropped_on_a_file_field_is_put_in_the_field", async () => {
  const drop = async (more, files, prevented = false) => {
    const input = h("input", { type: "file" });
    Object.assign(input, { type: "file", files: [], accept: "", multiple: false }, more);
    if (more.off) {
      input.setAttribute("disabled", "");
    }
    input.dispatchEvent = (event) => {
      input.events.push(event);
      return !(prevented && event.type === "drop");
    };
    const page = claudePage("", input);
    const run = await start("claude", page.doc, () => "attach");
    run.fire("drop", { target: input, dataTransfer: { files, getData: () => "" } });
    await until(() => input.events.length > 0, "the drop");
    await settle();
    return { names: input.files.map((file) => file.name), events: input.events.map((event) => event.type), dialogs: run.dialogs };
  };
  const note = textFile("note.txt", CLEAN);
  const list = textFile("list.csv", "a,b", "text/csv");
  assert.deepEqual(await drop({}, [note]), { names: ["note.txt"], events: ["drop", "input", "change"], dialogs: [] });
  assert.deepEqual((await drop({ multiple: true }, [note, list])).names, ["note.txt", "list.csv"]);
  const one = await drop({}, [note, list]);
  assert.deepEqual(one.names, ["note.txt"]);
  assert.match(one.dialogs[0].message, /took 1 of the 2/);
  assert.deepEqual((await drop({ multiple: true, accept: ".csv, image/*" }, [note, list])).names, ["list.csv"]);
  assert.deepEqual((await drop({ accept: "text/plain" }, [list, note])).names, ["note.txt"]);
  assert.deepEqual((await drop({ off: true }, [note])).names, []);
  const taken = await drop({}, [note], true);
  assert.deepEqual([taken.names, taken.events], [[], ["drop"]]);
});

const secondBox = (text) => h("div", { class: "ProseMirror", contenteditable: "true" }, text);

async function heldWithFinding(page, act, event, what) {
  const run = await start(page.site ?? "claude", page.doc);
  assert.equal(run.fire(act, event).prevented, true, what);
  await until(() => run.dialogs.length === 1, `${what} to be checked`);
  assert.match(run.dialogs[0].title, /found/i, what);
  assert.deepEqual(run.dialogs[0].kinds.map((kind) => kind.rule), ["aws-access-key-id"], what);
  await settle();
  return run;
}

test("brw_12_a_form_control_named_like_a_dom_method_fails_closed", async () => {
  for (const name of ["querySelectorAll", "contains", "getRootNode", "closest", "parentNode", "localName", "form", "isConnected"]) {
    for (const act of ["click", "keydown", "submit"]) {
      const page = claudePage(SECRET);
      if (name === "localName" || name === "parentNode") {
        const real = page.form[name];
        Object.setPrototypeOf(page.form, Object.create(Object.getPrototypeOf(page.form), { [name]: { get: () => real, set() {} } }));
      }
      Object.defineProperty(page.form, name, { value: h("input", { name }) });
      const event = { click: { target: page.send }, keydown: enter(page.box), submit: { target: page.form, submitter: page.send } }[act];
      await heldWithFinding(page, act, event, `${act} with a control named ${name}`);
      assert.equal(page.send.clicks, 0);
    }
  }
  const page = claudePage(SECRET);
  page.doc.querySelectorAll = h("img", { name: "querySelectorAll" });
  const every = [page.doc.documentElement, ...page.doc.documentElement.descendants()];
  Object.setPrototypeOf(page.doc, { querySelectorAll: (list) => every.filter((node) => node.matches(list)) });
  await heldWithFinding(page, "click", { target: page.send }, "an image named querySelectorAll");
});

test("brw_12_a_handler_that_throws_stops_the_event_and_says_so", async () => {
  const boom = () => {
    throw new Error("the page is broken");
  };
  const broken = () => Object.defineProperty(h("button", {}), "parentNode", { get: boom });
  const events = [
    ["click", () => ({ target: broken() })],
    ["submit", () => ({ target: broken() })],
    ["keydown", () => enter(broken())],
    ["paste", (box) => ({ target: box, clipboardData: { files: [], getData: boom } })],
    ["drop", (box) => ({ target: box, dataTransfer: { files: [], getData: boom } })],
    ["change", () => Object.defineProperty({ type: "file", value: "a.txt" }, "files", { get: boom })],
    ["input", () => Object.defineProperty({ type: "file", value: "a.txt" }, "files", { get: boom })],
  ];
  for (const [act, make] of events) {
    const page = claudePage(CLEAN);
    const run = await start("claude", page.doc);
    const made = make(page.box);
    const field = ["change", "input"].includes(act) ? made : null;
    assert.equal(run.fire(act, field === null ? made : { target: field }).prevented, true, act);
    await until(() => run.dialogs.length === 1, `${act} to be explained`);
    assert.match(run.dialogs[0].title, /could not read/, act);
    assert.equal(field?.value ?? "", "", act);
  }
  const page = claudePage(CLEAN);
  const run = await start("claude", page.doc);
  for (const act of ["keyup", "keypress"]) {
    assert.equal(run.fire(act, enter(broken())).prevented, true, act);
  }
  assert.equal(run.fire("keydown", { ...enter(broken()), key: "a" }).prevented, false);
  assert.equal(run.dialogs.length, 0);
  run.fire("click", { target: page.send });
  await until(() => page.send.clicks === 1, "the guard to work after an error");
});

test("brw_9_menu_enter_checks_every_filled_box_in_the_form", async () => {
  const page = claudePage(CLEAN, h("div", { role: "listbox" }));
  page.form.append(secondBox(SECRET));
  page.box.setAttribute("aria-expanded", "true");
  await heldWithFinding(page, "keydown", enter(page.box), "Enter in a menu");
  assert.equal(keysIn(page.box).length, 0);
  page.box.setAttribute("aria-expanded", "false");
  for (const key of ["ctrlKey", "altKey", "metaKey"]) {
    await heldWithFinding(page, "keydown", { ...enter(page.box), [key]: true }, key);
    assert.equal(keysIn(page.box).length, 0, key);
  }
});

test("brw_9_a_stray_editor_does_not_hide_the_chat_box_outside_the_form", async () => {
  const pageOf = (site, draft, note) => {
    const box = site === "grok" ? h("div", { "data-query-bar-editor": "", contenteditable: "true" }, draft) : h("div", { "data-lexical-editor": "true", contenteditable: "true" }, draft);
    const send = h("button", site === "grok" ? { "data-testid": "chat-submit" } : { type: "button" });
    const form = h("form", {}, h("textarea", {}, note), send);
    return { site, send, form, doc: makeDocument(h("body", {}, box, form)) };
  };
  for (const site of ["grok", "perplexity"]) {
    for (const [draft, note] of [[SECRET, CLEAN], [CLEAN, SECRET]]) {
      const page = pageOf(site, draft, note);
      await heldWithFinding(page, "click", { target: page.send }, site);
      assert.equal(page.send.clicks, 0, site);
    }
    const clean = pageOf(site, CLEAN, "a note");
    const run = await start(site, clean.doc);
    run.fire("click", { target: clean.send });
    await until(() => clean.send.clicks === 1, `${site} with clean text`);
    assert.deepEqual(run.scanned, ["a note", CLEAN], site);
  }
  const save = h("button", { type: "submit" });
  const feedback = h("form", {}, h("textarea", {}, CLEAN), save);
  const box = h("rich-textarea", {}, h("div", { class: "ql-editor", contenteditable: "true" }, SECRET));
  const other = await start("gemini", makeDocument(h("body", {}, box, feedback)));
  other.fire("click", { target: save });
  await until(() => save.clicks === 1, "a button that is not the send button");
  assert.deepEqual(other.scanned, [CLEAN]);
});

test("brw_9_an_editor_filled_during_the_check_stops_the_send", async () => {
  for (const make of [() => h("textarea", {}, ""), () => secondBox("")]) {
    for (const act of ["click", "keydown", "submit"]) {
      const page = claudePage(CLEAN);
      const late = make();
      page.form.append(late);
      const run = await start("claude", page.doc, undefined, () => {
        if (late.localName === "textarea") {
          late.value = SECRET;
        } else {
          late.innerText = SECRET;
        }
      });
      run.fire(act, { click: { target: page.send }, keydown: enter(page.box), submit: { target: page.form, submitter: page.send } }[act]);
      await until(() => run.dialogs.length === 1, `${act} to be stopped`);
      assert.match(run.dialogs[0].title, /changed while/, act);
      await settle();
      assert.equal(page.send.clicks, 0, act);
    }
  }
});

test("brw_21_send_unchanged_names_kinds_from_both_scans", async () => {
  const text = "mail bob.smith@corp-mail.com note\u200bAKIAARKGUARDFAKE0001 end";
  const kindsOf = (dialog) => dialog.kinds.map((kind) => [kind.rule, kind.count]).sort();
  const both = [["aws-access-key-id", 1], ["email-address", 1]];
  const typed = claudePage(text);
  const run = await start("claude", typed.doc, () => "pass");
  run.fire("click", { target: typed.send });
  await until(() => typed.send.clicks === 1, "the text sent unchanged");
  assert.equal(run.dialogs.length, 1);
  assert.deepEqual(kindsOf(run.dialogs[0]), both);

  const pasted = claudePage("");
  const paste = await start("claude", pasted.doc, replaceFirst);
  paste.fire("paste", { target: pasted.box, clipboardData: clipboard(text) });
  await until(() => pasted.box.innerText !== "" || paste.dialogs.length > 1, "the replaced paste");
  assert.deepEqual(kindsOf(paste.dialogs[0]), both);
  assert.equal(pasted.box.innerText, `mail [[ARKGUARD:email-address:1]] note\u200b${REPLACED} end`);

  const keys = claudePage("");
  const two = await start("claude", keys.doc, replaceFirst);
  two.fire("paste", { target: keys.box, clipboardData: clipboard("AKIAARKG\u200bUARDFAKE0001 and note\u200bAKIAARKGUARDFAKE0002 end") });
  await until(() => keys.box.innerText !== "" || two.dialogs.length > 1, "both keys replaced");
  assert.equal(keys.box.innerText, `${REPLACED} and note\u200b[[ARKGUARD:aws-access-key-id:2]] end`);
});

test("brw_21_edits_from_two_scans_join_into_edits_of_the_first_text", async () => {
  const context = await loadContent(["content/core.js", "content/dom.js"], globals());
  const { applyEdits, joinEdits } = context.ArkadianGuard.dom;
  const raw = "aa BB cc DD ee FF gg";
  const first = [{ start: 3, end: 5, token: "[long:1]" }, { start: 15, end: 17, token: "x" }];
  const middle = applyEdits(raw, first);
  const at = middle.indexOf("DD");
  for (const second of [[{ start: at, end: at + 2, token: "[d]" }], [{ start: 0, end: at, token: "[all]" }], []]) {
    const joined = joinEdits(first, second);
    assert.equal(applyEdits(raw, joined), applyEdits(middle, second));
  }
});

test("brw_9_enter_in_an_empty_box_checks_the_other_filled_boxes", async () => {
  for (const other of [() => secondBox(SECRET), () => h("textarea", {}, SECRET)]) {
    const page = claudePage("");
    page.form.append(other());
    await heldWithFinding(page, "keydown", enter(page.box), "Enter in the empty box");
    assert.equal(keysIn(page.box).length, 0);
    assert.equal(page.send.clicks, 0);
  }
  const page = claudePage("");
  page.form.append(secondBox(CLEAN));
  const run = await start("claude", page.doc);
  assert.equal(run.fire("keydown", enter(page.box)).prevented, true);
  await until(() => keysIn(page.box).length === 1, "Enter passed on to the empty box");
  assert.equal(page.send.clicks, 0);
  assert.equal(run.dialogs.length, 0);
});

test("brw_9_a_send_button_whose_chat_box_is_only_in_a_shadow_root_is_stopped", async () => {
  const pageOf = (text) => {
    const inner = claudePage(text);
    inner.send.remove();
    const send = h("button", { "data-testid": "chat-input-send" });
    const signIn = h("button", { type: "submit" });
    const doc = makeDocument(h("body", {}, h("chat-app", {}), send, h("form", {}, h("input", { type: "email" }), signIn)));
    const host = doc.querySelector("chat-app");
    host.shadowRoot = { host, querySelectorAll: inner.doc.querySelectorAll };
    return { doc, send, signIn };
  };
  const page = pageOf(SECRET);
  const run = await start("claude", page.doc);
  assert.equal(run.fire("click", { target: page.send }).prevented, true);
  await until(() => run.dialogs.length === 1, "the could not read dialog");
  assert.match(run.dialogs[0].title, /could not read/);
  await settle();
  assert.equal(page.send.clicks, 0);
  const empty = pageOf("");
  const quiet = await start("claude", empty.doc);
  assert.equal(quiet.fire("click", { target: empty.send }).prevented, false);
  assert.equal(quiet.fire("click", { target: empty.signIn }).prevented, false);
});

test("brw_9_an_editor_tied_to_the_form_by_attribute_is_checked", async () => {
  const send = h("button", { type: "submit" });
  const form = h("form", { id: "f" }, send);
  const box = Object.assign(h("textarea", { name: "search", form: "f" }, SECRET), { form });
  const known = { site: "deepseek", doc: makeDocument(h("body", {}, box, form)) };
  const note = h("button", { type: "submit" });
  const edit = h("form", { id: "e" }, note);
  const stray = Object.assign(h("textarea", { form: "e" }, SECRET), { form: edit });
  const unknown = claudePage("", edit, stray);
  for (const [page, button, owner, field] of [[known, send, form, box], [unknown, note, edit, stray]]) {
    await heldWithFinding(page, "click", { target: button }, "click");
    await heldWithFinding(page, "submit", { target: owner, submitter: button }, "submit");
    await heldWithFinding(page, "keydown", enter(field), "Enter");
    assert.equal(button.clicks, 0);
  }
});

test("brw_9_text_in_nested_editors_is_not_hidden_by_the_one_around_or_inside", async () => {
  const area = h("textarea", {}, SECRET);
  const save = h("button", { type: "submit" });
  const inside = claudePage("", h("form", {}, h("div", { contenteditable: "true" }, area), save));
  await heldWithFinding(inside, "click", { target: save }, "a text area in an empty editor");
  await heldWithFinding(inside, "keydown", enter(area), "Enter in that text area");
  assert.equal(save.clicks, 0);

  const around = claudePage(CLEAN);
  const wrapper = h("div", { contenteditable: "true" }, SECRET);
  around.box.remove();
  wrapper.append(around.box);
  around.form.append(wrapper);
  await heldWithFinding(around, "click", { target: around.send }, "an editor around the chat box");
  await heldWithFinding(around, "keydown", enter(around.box), "Enter in the chat box");
  assert.equal(around.send.clicks, 0);

  const within = claudePage(CLEAN);
  within.box.append(h("textarea", {}, SECRET));
  await heldWithFinding(within, "click", { target: within.send }, "a text area in the chat box");

  const plainWrapper = claudePage(CLEAN);
  const same = h("div", { contenteditable: "true" });
  plainWrapper.box.remove();
  same.append(plainWrapper.box);
  plainWrapper.form.append(same);
  const run = await start("claude", plainWrapper.doc);
  run.fire("click", { target: plainWrapper.send });
  await until(() => plainWrapper.send.clicks === 1, "the send button");
  assert.deepEqual(run.scanned, [CLEAN]);
});

test("brw_10_nothing_pasted_or_chosen_vanishes_silently", async () => {
  const page = claudePage("");
  const run = await start("claude", page.doc);
  const rich = { files: [], types: ["text/html"], getData: (type) => (type === "text/html" ? "<b>hello</b>" : "") };
  assert.equal(run.fire("paste", { target: page.box, clipboardData: rich }).prevented, true);
  await until(() => run.dialogs.length === 1, "the notice for text without a plain form");
  assert.match(run.dialogs[0].title, /Nothing was pasted/);
  await settle();

  const during = [
    (current, box) => current.fire("paste", { target: box, clipboardData: clipboard("two") }),
    (current, box) => current.fire("drop", { target: box, dataTransfer: clipboard("two") }),
    (current, box) => current.fire("drop", { target: box, dataTransfer: { files: [image()], getData: () => "" } }),
    (current) => {
      const field = { type: "file", files: [image()], value: "x", dispatchEvent() {} };
      current.fire("change", { target: field });
      assert.equal(field.value, "");
    },
  ];
  for (const act of during) {
    const other = claudePage("");
    const busy = await start("claude", other.doc);
    busy.fire("paste", { target: other.box, clipboardData: clipboard("one") });
    act(busy, other.box);
    await until(() => busy.dialogs.length === 1, "the notice about what was left out");
    assert.match(busy.dialogs[0].message, /Add it again/);
    await settle();
    assert.equal(other.box.innerText, "one");
    assert.equal(busy.dialogs.length, 1);
  }
});
