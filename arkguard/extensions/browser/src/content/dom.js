(function (root) {
  "use strict";
  const STYLE = `
:host { all: initial; }
.backdrop { position: fixed; inset: 0; background: rgba(0, 0, 0, 0.45); display: flex; align-items: center; justify-content: center; z-index: 2147483647; }
.box { visibility: visible; opacity: 1; box-sizing: border-box; font: 15px/1.45 system-ui, sans-serif; background: #fff; color: #1b1b1b; max-width: max(36em, 24vw); width: calc(100% - 2em); max-height: calc(100% - 1em); overflow: auto; overflow-wrap: anywhere; border: none; border-radius: 10px; padding: 1.1em 1.25em; box-shadow: 0 10px 40px rgba(0, 0, 0, 0.35); }
.box::backdrop { background: rgba(0, 0, 0, 0.45); }
.backdrop .box { position: static; display: block; margin: 0; }
h2 { margin: 0 0 0.5em; font-size: 1.15em; }
p { margin: 0 0 0.8em; }
ul { margin: 0 0 1em; padding: 0; list-style: none; max-height: 15em; overflow: auto; }
li { padding: 0.2em 0; }
label { display: flex; gap: 0.5em; align-items: center; min-width: 0; }
.tag { font-size: 0.87em; color: #555; }
.actions { display: flex; flex-wrap: wrap; gap: 0.5em; justify-content: flex-end; }
button { font: inherit; max-width: 100%; padding: 0.45em 0.9em; border-radius: 6px; border: 1px solid #888; background: #f3f3f3; color: #111; cursor: pointer; }
button.main { background: #1d4ed8; border-color: #1d4ed8; color: #fff; }
button:focus-visible { outline: 3px solid #f59e0b; outline-offset: 2px; }
button:disabled { opacity: 0.5; cursor: not-allowed; }
`;
  const HOST_STYLE = [
    ["display", "block"],
    ["visibility", "visible"],
    ["opacity", "1"],
    ["position", "fixed"],
    ["inset", "0"],
    ["z-index", "2147483647"],
    ["pointer-events", "auto"],
  ];
  const MODIFIERS = ["shiftKey", "altKey", "ctrlKey", "metaKey"];
  const DEFAULT_SEND_KEY = Object.freeze({ key: "Enter" });
  const PRESSABLE = 'button, [role="button"], input[type="submit"]';
  const LOOSE_PRESSABLE = `${PRESSABLE}, input[type="button"]`;
  const EDIT_COMMANDS = Object.freeze({ Backspace: "delete", Delete: "forwardDelete", KeyZ: "undo", KeyY: "redo", KeyA: "selectAll", KeyB: "bold", KeyI: "italic", KeyU: "underline" });
  const CARET_MOVES = Object.freeze({
    ArrowLeft: ["backward", "character"],
    ArrowRight: ["forward", "character"],
    ArrowUp: ["backward", "line"],
    ArrowDown: ["forward", "line"],
    Home: ["backward", "lineboundary"],
    End: ["forward", "lineboundary"],
  });
  const OWN_ACTION = "a[href], input, select, textarea, [contenteditable]";
  const SIDE_AREAS = 'nav, aside, header, [role="navigation"], [role="banner"], [role="complementary"]';
  const WHOLE_PAGE_IDS = new Set(["root", "app", "__next", "__nuxt"]);
  const EDITORS = "textarea, [contenteditable]";
  const CANCEL_LABELS = new Set([
    "cancel", "abbrechen", "annuler", "cancelar", "annulla", "annuleren", "anuluj", "batal", "iptal", "i\u0307ptal", "avbryt",
    "\u0e22\u0e01\u0e40\u0e25\u0e34\u0e01", "\u30ad\u30e3\u30f3\u30bb\u30eb", "\ucde8\uc18c", "\u53d6\u6d88", "h\u1ee7y", "hu\u1ef7",
    "\u043e\u0442\u043c\u0435\u043d\u0430", "\u043e\u0442\u043c\u0435\u043d\u0438\u0442\u044c", "\u0441\u043a\u0430\u0441\u0443\u0432\u0430\u0442\u0438",
  ]);
  const OWNED = ["textarea", "input", "button"];
  const MENUS = '[role="listbox"], [role="menu"], [role="tree"], [role="grid"]';
  const INVISIBLE = /[\p{Cf}\p{Default_Ignorable_Code_Point}]/gu;
  const INVISIBLE_ONE = /[\p{Cf}\p{Default_Ignorable_Code_Point}]/u;

  function inherited(node, name) {
    let proto = node === null || node === undefined ? null : Object.getPrototypeOf(Object(node));
    while (proto) {
      const descriptor = Object.getOwnPropertyDescriptor(proto, name);
      if (descriptor !== undefined) {
        return descriptor;
      }
      proto = Object.getPrototypeOf(proto);
    }
    return null;
  }

  function call(node, name, ...rest) {
    const known = inherited(node, name)?.value;
    const method = typeof known === "function" ? known : node?.[name];
    return typeof method === "function" ? method.apply(node, rest) : undefined;
  }

  function prop(node, name) {
    const getter = inherited(node, name)?.get;
    return getter === undefined ? node?.[name] : getter.call(node);
  }

  function isEditable(element) {
    if (!element || OWNED.includes(prop(element, "localName"))) {
      return false;
    }
    return prop(element, "isContentEditable") === true || call(element, "getAttribute", "contenteditable") === "true";
  }

  function readText(element) {
    if (!element) {
      return null;
    }
    if (isEditable(element)) {
      return String(element.innerText ?? "");
    }
    return typeof element.value === "string" ? element.value : null;
  }

  function nativeValueSetter(element) {
    let proto = Object.getPrototypeOf(element);
    while (proto) {
      const descriptor = Object.getOwnPropertyDescriptor(proto, "value");
      if (descriptor?.set) {
        return descriptor.set;
      }
      proto = Object.getPrototypeOf(proto);
    }
    return null;
  }

  function sameText(a, b) {
    const flat = (text) => String(text).replace(INVISIBLE, "").replace(/\r\n?/g, "\n").replace(/\n+/g, "\n").replace(/\n$/, "");
    return flat(a) === flat(b);
  }

  function unmarked(raw) {
    if (!INVISIBLE_ONE.test(raw)) {
      return { text: raw, at: null };
    }
    const parts = [];
    const at = [];
    let offset = 0;
    for (const char of raw) {
      if (!INVISIBLE_ONE.test(char)) {
        parts.push(char);
        for (let unit = 0; unit < char.length; unit += 1) {
          at.push(offset + unit);
        }
      }
      offset += char.length;
    }
    return { text: parts.join(""), at };
  }

  function editsInRaw(edits, at) {
    return at === null ? edits : edits.map(({ start, end, token }) => ({ start: at[start], end: at[end - 1] + 1, token }));
  }

  function joinEdits(first, second) {
    let shift = 0;
    const marks = first.map((edit) => {
      const at = edit.start + shift;
      shift += edit.token.length - (edit.end - edit.start);
      return { edit, at, until: at + edit.token.length };
    });
    const before = (at) => marks.filter((mark) => mark.until <= at).reduce((sum, { edit }) => sum + edit.end - edit.start - edit.token.length, at);
    const kept = marks.filter(({ at, until }) => !second.some(({ start, end }) => start < until && at < end)).map(({ edit }) => edit);
    const moved = second.map(({ start, end, token }) => ({ start: before(start), end: before(end), token }));
    return [...kept, ...moved].sort((a, b) => a.start - b.start);
  }

  const SETTLE = Object.freeze({ limit: 1500, gap: 50, steady: 2, reads: 5 });
  const MAX_EDITS = 30;
  const MAX_EDIT_WORK = 2000000;
  const BLANK = /[\s\p{Cf}\p{Default_Ignorable_Code_Point}]/u;

  function pause(ms) {
    return new Promise((resolve) => root.setTimeout(resolve, ms));
  }

  function frame() {
    if (typeof root.requestAnimationFrame !== "function") {
      return pause(16);
    }
    return Promise.race([new Promise((resolve) => root.requestAnimationFrame(() => resolve())), pause(50)]);
  }

  function focusedIn(element, doc) {
    const active = prop(call(element, "getRootNode"), "activeElement") ?? prop(doc, "activeElement") ?? null;
    return active !== null && (active === element || element.contains?.(active) === true);
  }

  async function holds(element, text, timing) {
    const started = Date.now();
    let steady = 0;
    for (let reads = 0; reads < timing.reads || Date.now() - started < timing.limit; reads += 1) {
      await frame();
      await pause(timing.gap);
      if (element.isConnected !== false && sameText(readText(element), text)) {
        steady += 1;
        if (steady >= timing.steady) {
          return true;
        }
      } else {
        steady = 0;
      }
    }
    return false;
  }

  function solid(text) {
    return [...String(text)].filter((char) => !BLANK.test(char)).join("");
  }

  function solidUnits(element) {
    const units = [];
    const walk = (node) => {
      if (node.nodeType === 3) {
        let offset = 0;
        for (const char of node.data) {
          if (!BLANK.test(char)) {
            for (let unit = 0; unit < char.length; unit += 1) {
              units.push({ node, offset: offset + unit, char: char[unit] });
            }
          }
          offset += char.length;
        }
        return;
      }
      for (const child of node.childNodes ?? []) {
        walk(child);
      }
    };
    walk(element);
    return units;
  }

  function applyEdits(text, edits) {
    const parts = [];
    let position = 0;
    for (const { start, end, token } of edits) {
      if (!Number.isSafeInteger(start) || !Number.isSafeInteger(end) || start < position || end <= start || end > text.length || typeof token !== "string") {
        return null;
      }
      parts.push(text.slice(position, start), token);
      position = end;
    }
    parts.push(text.slice(position));
    return parts.join("");
  }

  function locate(element, text, start, end) {
    const units = solidUnits(element);
    if (units.map((unit) => unit.char).join("") !== solid(text)) {
      return null;
    }
    const from = solid(text.slice(0, start)).length;
    const to = from + solid(text.slice(start, end)).length;
    return to > from ? { first: units[from], last: units[to - 1] } : null;
  }

  function selectionOf(element, doc) {
    return call(call(element, "getRootNode"), "getSelection") ?? call(doc, "getSelection") ?? null;
  }

  async function showsSolid(element, text, timing) {
    const want = solid(text);
    const started = Date.now();
    for (let reads = 0; reads < timing.reads || Date.now() - started < timing.limit; reads += 1) {
      await frame();
      if (element.isConnected !== false && solid(readText(element)) === want) {
        return true;
      }
      await pause(timing.gap);
    }
    return false;
  }

  async function replaceRanges(element, text, edits, doc, timing) {
    let current = text;
    for (const edit of [...edits].reverse()) {
      const untouched = current === text;
      const stopped = untouched ? "unchanged" : "partial";
      const place = locate(element, current, edit.start, edit.end);
      const selection = selectionOf(element, doc);
      if (place === null || typeof selection?.setBaseAndExtent !== "function") {
        return stopped;
      }
      selection.setBaseAndExtent(place.first.node, place.first.offset, place.last.node, place.last.offset + 1);
      await pause(0);
      await frame();
      if (element.isConnected === false || locate(element, current, edit.start, edit.end) === null) {
        return "partial";
      }
      if (!focusedIn(element, doc) || solid(selection.toString()) !== solid(current.slice(edit.start, edit.end))) {
        return stopped;
      }
      if (call(doc, "execCommand", "insertText", false, edit.token) !== true) {
        return stopped;
      }
      current = current.slice(0, edit.start) + edit.token + current.slice(edit.end);
      if (!(await showsSolid(element, current, timing))) {
        return "partial";
      }
    }
    const units = solidUnits(element);
    const end = units[units.length - 1];
    if (end !== undefined) {
      selectionOf(element, doc)?.setBaseAndExtent(end.node, end.offset + 1, end.node, end.offset + 1);
    }
    return "done";
  }

  async function writeText(element, text, doc, options) {
    if (!element) {
      return { ok: false, message: "The chat box was not found, so nothing was replaced or sent." };
    }
    const timing = { ...SETTLE, ...(options?.timing ?? {}) };
    element.focus?.();
    const { from, edits } = options ?? {};
    const editable = isEditable(element);
    const fits =
      editable &&
      typeof from === "string" &&
      Array.isArray(edits) &&
      edits.length > 0 &&
      edits.length <= MAX_EDITS &&
      edits.length * from.length <= MAX_EDIT_WORK &&
      applyEdits(from, edits) === text;
    const ranged = fits ? await replaceRanges(element, from, edits, doc, timing) : "unchanged";
    if (ranged === "partial") {
      return { ok: false, message: "The chat box did not take all of the replaced text, so nothing was sent. Check the box before you send." };
    }
    if (ranged === "done") {
      return (await holds(element, text, timing))
        ? { ok: true }
        : { ok: false, message: "The chat box did not take the replaced text, so nothing was sent. Check the box before you send." };
    }
    if (editable) {
      const selected = call(doc, "execCommand", "selectAll", false) === true;
      if (selected) {
        await pause(0);
        await frame();
      }
      const ready = selected && element.isConnected !== false && focusedIn(element, doc);
      const inserted = ready && call(doc, "execCommand", "insertText", false, text) === true;
      if (!inserted) {
        if (options?.allowTextContentWrite !== true) {
          return { ok: false, message: "The chat box could not be changed, so nothing was replaced or sent." };
        }
        element.textContent = text;
        element.dispatchEvent(new root.InputEvent("input", { bubbles: true, inputType: "insertReplacementText" }));
      }
    } else {
      const setter = nativeValueSetter(element);
      if (setter === null) {
        return { ok: false, message: "The chat box could not be changed, so nothing was replaced or sent." };
      }
      setter.call(element, text);
      element.dispatchEvent(new root.Event("input", { bubbles: true }));
    }
    if (!(await holds(element, text, timing))) {
      return {
        ok: false,
        message: "The chat box did not take the replaced text, so nothing was sent. Check the box before you send.",
      };
    }
    return { ok: true };
  }

  function insertText(element, text, doc) {
    if (!element) {
      return { ok: false, message: "The chat box was not found. Nothing was pasted." };
    }
    element.focus?.();
    if (call(doc, "execCommand", "insertText", false, text) === true) {
      return { ok: true };
    }
    return { ok: false, message: "The text could not be pasted into the chat box. Nothing was pasted." };
  }

  function sendKeyList(id, sendKeys) {
    if (sendKeys === undefined) {
      return [];
    }
    const fits =
      Array.isArray(sendKeys) &&
      sendKeys.every(
        (gesture) =>
          gesture !== null &&
          typeof gesture === "object" &&
          typeof gesture.key === "string" &&
          gesture.key !== "" &&
          Object.keys(gesture).every((name) => name === "key" || (MODIFIERS.includes(name) && typeof gesture[name] === "boolean")),
      );
    if (!fits) {
      throw new TypeError(`adapter ${id} has send keys that are not key names with modifier flags`);
    }
    return sendKeys.map((gesture) => Object.freeze({ ...gesture }));
  }

  function keyFits(gesture, event) {
    return event.key === gesture.key && !event.isComposing && MODIFIERS.every((name) => Boolean(event[name]) === Boolean(gesture[name]));
  }

  function defineAdapter(spec) {
    const { id, hosts, input } = spec ?? {};
    if (typeof id !== "string" || !/^[a-z0-9]+(?:-[a-z0-9]+)*$/.test(id)) {
      throw new TypeError("an adapter needs an id of lower-case words with dashes");
    }
    if (!Array.isArray(hosts) || hosts.length === 0 || !hosts.every((host) => typeof host === "string" && host !== "")) {
      throw new TypeError(`adapter ${id} needs its host names`);
    }
    const buttonUnknown = spec.sendButtonUnknown === true;
    if (buttonUnknown && spec.sendButton !== undefined) {
      throw new TypeError(`adapter ${id} names a send button and also says it has none`);
    }
    const sendButton = buttonUnknown ? PRESSABLE : spec.sendButton;
    if (typeof input !== "string" || input === "" || typeof sendButton !== "string" || sendButton === "") {
      throw new TypeError(`adapter ${id} needs selectors for the input box and the send button`);
    }
    if (spec.mainSendButton !== undefined && (buttonUnknown || typeof spec.mainSendButton !== "string" || spec.mainSendButton === "")) {
      throw new TypeError(`adapter ${id} needs a selector for its main send button`);
    }
    if (space === null) {
      throw new TypeError("ArkadianGuard could not start on this page");
    }
    const gestures = [DEFAULT_SEND_KEY, ...sendKeyList(id, spec.sendKeys)];
    const custom = typeof spec.isSendKey === "function" ? spec.isSendKey : null;
    const connected = (node) => Boolean(node) && prop(node, "isConnected") !== false;
    const off = (button) => button.disabled === true || button.getAttribute?.("aria-disabled") === "true";
    const readable = (element) => isEditable(element) || typeof element?.value === "string";
    const rootsOf = (doc, near) => {
      const roots = [doc];
      for (let home = call(near, "getRootNode") ?? null; home !== null && !roots.includes(home) && home.host; home = call(home.host, "getRootNode") ?? null) {
        roots.push(home);
      }
      return roots;
    };
    const query = (home, selector) => [...(call(home, "querySelectorAll", selector) ?? [])];
    const collect = (doc, near, selector) => [...new Set(rootsOf(doc, near).flatMap((home) => query(home, selector)))];
    const contains = (outer, node) => call(outer, "contains", node) === true;
    const closest = (node, selector) => call(node, "closest", selector) ?? null;
    const above = (node, selector) => closest(prop(node, "parentNode"), selector);
    const read = (element) => {
      const text = readText(element);
      return text === null ? null : text.replace(INVISIBLE, "");
    };
    const filled = (element) => (read(element) ?? "").trim() !== "";
    const shown = (element) => call(element, "checkVisibility", { visibilityProperty: true }) !== false;
    const covers = (outer, field) => solid(read(outer) ?? "").includes(solid(read(field) ?? ""));
    const outermost = (all) =>
      all.filter(
        (field) => !all.some((outer) => outer !== field && readable(outer) && contains(outer, field) && (covers(outer, field) || !shown(field))),
      );
    const tidy = (all) => outermost(all.filter((field) => readable(field) || !all.some((inner) => inner !== field && readable(inner) && contains(field, inner))));
    const inputs = (doc, near) => tidy(collect(doc, near, input));
    const inputFor = (node) => {
      let found = closest(node, input);
      for (let outer = found === null ? null : above(found, input); outer !== null; outer = above(outer, input)) {
        if (readable(outer) && covers(outer, found)) {
          found = outer;
        }
      }
      return found;
    };
    const opensMenu = (element) => {
      const popup = element.getAttribute?.("aria-haspopup");
      const submit = (element.getAttribute?.("type") ?? "").toLowerCase() === "submit";
      return !submit && ["true", "menu", "listbox", "dialog", "tree", "grid"].includes(popup);
    };
    const formOf = (node) => (OWNED.includes(prop(node, "localName")) ? node.form : null) ?? closest(node, "form");
    const belongs = (form, node) => contains(form, node) || formOf(node) === form;
    const within = (form, fields) => (form === null ? [] : fields.filter((field) => belongs(form, field)));
    const unknownEditor = (element) => {
      if ((prop(element, "localName") !== "textarea" && !isEditable(element)) || element.disabled === true || element.readOnly === true) {
        return false;
      }
      const known = inputFor(element);
      return known === null || (known !== element && (!readable(known) || !covers(known, element)));
    };
    const addsText = (field, known) => {
      const inner = known.filter((box) => contains(field, box));
      return inner.length === 0 || solid(read(field) ?? "") !== inner.map((box) => solid(read(box) ?? "")).join("");
    };
    const filledStrays = (elements, known) =>
      outermost(elements.filter((field) => unknownEditor(field) && shown(field) && filled(field) && addsText(field, known)));
    const straysIn = (doc, form, known) =>
      form === null ? [] : filledStrays([...new Set([...query(form, EDITORS), ...within(form, collect(doc, form, EDITORS))])], known);
    const strayFor = (node) => {
      let found = null;
      for (let next = closest(node, EDITORS); next !== null; next = above(next, EDITORS)) {
        if (unknownEditor(next) && (found === null || covers(next, found))) {
          found = next;
        }
      }
      return found;
    };
    const shadowOf = (element) => {
      try {
        return prop(element, "shadowRoot") ?? root.chrome?.dom?.openOrClosedShadowRoot?.(element) ?? null;
      } catch {
        return null;
      }
    };
    const holdsShadowText = (doc) => {
      const homes = [doc];
      for (const home of homes) {
        homes.push(...query(home, "*").map(shadowOf).filter((shadow) => shadow !== null));
      }
      return homes
        .slice(1)
        .some((home) => tidy(query(home, input)).some((field) => read(field) === null || filled(field)) || filledStrays(query(home, EDITORS), []).length > 0);
    };
    const submits = (element) => {
      const type = (element.getAttribute?.("type") ?? "submit").toLowerCase();
      return (element.localName === "button" && type === "submit") || (element.localName === "input" && type === "submit");
    };
    const sharesForm = (form, doc) => {
      const all = inputs(doc, form);
      return within(form, all).some(filled) || straysIn(doc, form, all).length > 0;
    };
    const ownSend = (node) => node !== null && closest(node, sendButton) === node;
    const buttonFor = (node, doc) => {
      const named = closest(node, sendButton);
      if (buttonUnknown) {
        return named !== null && !opensMenu(named) ? named : null;
      }
      if (named !== null) {
        return named;
      }
      const pressable = closest(node, PRESSABLE);
      return pressable !== null && submits(pressable) && sharesForm(formOf(pressable), doc ?? node?.ownerDocument) ? pressable : null;
    };
    const boxesForPress = (doc, pressed) => {
      const all = inputs(doc, pressed);
      const form = formOf(pressed);
      const inForm = within(form, all);
      const strays = straysIn(doc, form, all);
      if (strays.length > 0) {
        const known = inForm.filter((field) => read(field) === null || filled(field));
        const outside = inForm.length === 0 && ownSend(pressed) ? all.filter(filled) : [];
        return known.length > 1 ? null : [...known, ...strays, ...outside];
      }
      const scope = inForm.length > 0 ? inForm : all;
      if (scope.length === 0) {
        const unseen = filledStrays(collect(doc, pressed, EDITORS), all).length > 0 || (ownSend(pressed) && holdsShadowText(doc));
        return unseen ? null : [];
      }
      if (scope.length === 1) {
        return [scope[0]];
      }
      const withText = scope.filter(filled);
      if (withText.length === 1) {
        return withText;
      }
      return withText.length === 0 ? [scope[0]] : null;
    };
    const boxesForKey = (doc, field) => {
      const all = inputs(doc, field);
      const form = formOf(field);
      return [field, ...[...within(form, all).filter(filled), ...straysIn(doc, form, all)].filter((other) => other !== field)];
    };
    const boxesForSubmit = (doc, form) => {
      const all = inputs(doc, form);
      const owned = within(form ?? null, all).length > 0;
      return owned || all.length === 0 || straysIn(doc, formOf(form), all).length > 0 ? boxesForPress(doc, form) : [];
    };
    const filledNow = (doc, form, near) => {
      const all = inputs(doc, form ?? near);
      const inForm = within(form, all);
      return [...(inForm.length > 0 ? inForm : all).filter(filled), ...straysIn(doc, form, all)];
    };
    const inputForPress = (doc, pressed) => {
      const boxes = boxesForPress(doc, pressed);
      return boxes?.length === 1 ? boxes[0] : null;
    };
    const isSendButton = (node, doc) => {
      const page = doc ?? node?.ownerDocument;
      const button = buttonFor(node, page);
      if (button === null) {
        return false;
      }
      if (buttonUnknown) {
        const all = inputs(page, button);
        return all.some(filled) || straysIn(page, formOf(button), all).length > 0;
      }
      return boxesForPress(page, button)?.length !== 0;
    };
    const present = (doc, field) => inputs(doc, field).includes(field) || (connected(field) && strayFor(field) === field);
    const menuOpen = (doc, field) => {
      const points = (field.getAttribute?.("aria-activedescendant") ?? "") !== "" || field.getAttribute?.("aria-expanded") === "true";
      return points && collect(doc, field, MENUS).some(shown);
    };
    const pressAgain = (button) => {
      if (!connected(button) || off(button)) {
        return false;
      }
      button.click();
      return true;
    };
    const addLine = (doc, field) => {
      if (!focusedIn(field, doc)) {
        return;
      }
      if (isEditable(field)) {
        call(doc, "execCommand", "insertParagraph", false);
      } else {
        call(doc, "execCommand", "insertText", false, "\n");
      }
    };
    const submitAgain = (field, submitter) => {
      const form = formOf(field);
      if (!connected(field) || form === null) {
        return false;
      }
      if (connected(submitter) && belongs(form, submitter)) {
        return pressAgain(submitter);
      }
      if (typeof (inherited(form, "requestSubmit")?.value ?? form.requestSubmit) !== "function") {
        return false;
      }
      call(form, "requestSubmit");
      return true;
    };
    const replayKey = (doc, { input: field, keys, target: into }) => {
      if (!connected(field)) {
        return false;
      }
      const target = connected(into) && (into === field || field.contains?.(into) === true) ? into : field;
      const plain = MODIFIERS.every((name) => keys?.[name] !== true);
      const before = readText(field);
      const left = target.dispatchEvent(
        new root.KeyboardEvent("keydown", {
          key: "Enter",
          code: "Enter",
          keyCode: 13,
          which: 13,
          bubbles: true,
          cancelable: true,
          composed: true,
          ...Object.fromEntries(MODIFIERS.map((name) => [name, keys?.[name] === true])),
        }),
      );
      if (left !== false && plain && inputFor(field) === null && connected(field) && readText(field) === before) {
        addLine(doc, field);
      }
      return true;
    };
    const letterOf = (event) => (/^[a-z]$/i.test(event.key ?? "") ? `Key${event.key.toUpperCase()}` : (event.code ?? ""));
    const movesCaret = (event) => Object.hasOwn(CARET_MOVES, event.key);
    const editsText = (event) =>
      Object.hasOwn(CARET_MOVES, event.key) ||
      event.key === "Backspace" ||
      event.key === "Delete" ||
      (event.key === "Enter" && event.shiftKey === true && !event.ctrlKey && !event.altKey && !event.metaKey) ||
      ((event.ctrlKey === true) !== (event.metaKey === true) && event.altKey !== true && Object.hasOwn(EDIT_COMMANDS, letterOf(event)) && letterOf(event).startsWith("Key"));
    const bringsBack = (press) => ["KeyZ", "KeyY"].includes(letterOf(press)) && (press.ctrlKey || press.metaKey);
    const cutsText = (event) => (event.ctrlKey === true || event.metaKey === true) && event.altKey !== true && letterOf(event) === "KeyX";
    const keyCopy = (event) => ({
      key: event.key,
      code: event.code ?? "",
      keyCode: event.keyCode ?? 0,
      which: event.which ?? event.keyCode ?? 0,
      ...Object.fromEntries(MODIFIERS.map((name) => [name, event[name] === true])),
    });
    const moveCaret = (doc, { key, shiftKey, ctrlKey, altKey }) => {
      const [way, step] = CARET_MOVES[key];
      const far = ctrlKey || altKey;
      const reach = !far ? step : step === "character" ? "word" : step === "line" ? "paragraph" : "documentboundary";
      call(call(doc, "getSelection"), "modify", shiftKey ? "extend" : "move", way, reach);
    };
    const pressEdit = (doc, { input: field, press, target: into }, mark) => {
      const target = connected(into) && (into === field || field.contains?.(into) === true) ? into : field;
      const event = new root.KeyboardEvent("keydown", { ...press, bubbles: true, cancelable: true, composed: true });
      event[mark] = true;
      if (target.dispatchEvent(event) === false) {
        return true;
      }
      if (!focusedIn(field, doc)) {
        return false;
      }
      if (Object.hasOwn(CARET_MOVES, press.key)) {
        moveCaret(doc, press);
      } else if (press.key === "Enter") {
        call(doc, "execCommand", isEditable(field) ? "insertLineBreak" : "insertText", false, isEditable(field) ? null : "\n");
      } else {
        const command = letterOf(press) === "KeyZ" && press.shiftKey ? "redo" : (EDIT_COMMANDS[press.key] ?? EDIT_COMMANDS[letterOf(press)]);
        if ((command === "delete" || command === "forwardDelete") && (press.ctrlKey || press.altKey) && call(doc, "getSelection")?.isCollapsed !== false) {
          moveCaret(doc, { ...press, key: command === "delete" ? "ArrowLeft" : "ArrowRight", shiftKey: true });
        }
        call(doc, "execCommand", command, false, null);
      }
      return true;
    };
    const named = (buttons) =>
      spec.mainSendButton === undefined ? buttons : buttons.filter((button) => button.matches?.(spec.mainSendButton) === true);
    const wholePage = (node) => ["body", "html", "main"].includes(prop(node, "localName")) || (WHOLE_PAGE_IDS.has(node.getAttribute?.("id")) && prop(prop(node, "parentNode"), "localName") === "body");
    const knownSends = (doc, field) => {
      const all = named(collect(doc, field, sendButton).filter(shown));
      const form = formOf(field);
      if (form !== null) {
        return within(form, all);
      }
      const boxes = inputs(doc, field);
      return all.filter((button) => {
        const side = closest(button, SIDE_AREAS);
        if (formOf(button) !== null || (side !== null && !contains(side, field))) {
          return false;
        }
        for (let home = prop(button, "parentNode"); home && !wholePage(home); home = prop(home, "parentNode")) {
          if (boxes.some((box) => contains(home, box))) {
            return contains(home, field);
          }
        }
        return false;
      });
    };
    const usable = (doc, near) => inputs(doc, near).filter((field) => readable(field) && shown(field));
    const seesBox = (doc) => usable(doc, null).length > 0;
    const seesSend = (doc) => {
      const boxes = usable(doc, null);
      return boxes.length > 0 && (buttonUnknown || spec.anyButtonMaySend === true || boxes.every((field) => knownSends(doc, field).length > 0));
    };
    const boxesEmpty = (doc) => !usable(doc, null).some(filled);
    const boxesWithoutSend = (doc, near) => (buttonUnknown ? [] : inputs(doc, near).filter((field) => filled(field) && knownSends(doc, field).length === 0));
    const isStray = (field) => connected(field) && unknownEditor(field) && shown(field) && filled(field);
    const cancels = (button) => {
      const labels = [prop(button, "textContent"), button.getAttribute?.("aria-label")].map((label) => (label ?? "").trim().toLowerCase()).filter((label) => label !== "");
      return labels.length > 0 && labels.every((label) => CANCEL_LABELS.has(label));
    };
    const pressableAt = (node) => {
      const button = closest(node, LOOSE_PRESSABLE);
      const inner = closest(node, OWN_ACTION);
      const own = inner !== null && inner.getAttribute?.("contenteditable") !== "false" && inner !== button && button !== null && contains(button, inner);
      return button === null || own || opensMenu(button) ? null : button;
    };
    const ownButton = (doc, field) => {
      if (!connected(field)) {
        return null;
      }
      const ready = collect(doc, field, sendButton).filter((button) => !off(button) && shown(button));
      const form = formOf(field);
      const inForm = within(form, ready);
      if (inForm.length === 0 && inputFor(field) === null) {
        return null;
      }
      const scoped = named(inForm.length > 0 ? inForm : ready);
      if (scoped.length !== 1) {
        return null;
      }
      const others = inputs(doc, field).filter((other) => other !== field && filled(other));
      const safe =
        inForm.length > 0
          ? others.every((other) => !belongs(form, other))
          : others.length === 0;
      return safe ? scoped[0] : null;
    };
    const aloneInForm = (doc, field) => {
      if (!connected(field)) {
        return false;
      }
      const form = formOf(field);
      const others = inputs(doc, field).filter((other) => other !== field && filled(other));
      return form === null ? others.length === 0 : others.every((other) => !belongs(form, other));
    };
    const adapter = Object.freeze({
      id,
      hosts: Object.freeze([...hosts]),
      allowTextContentWrite: spec.allowTextContentWrite === true,
      sendButtonUnknown: buttonUnknown,
      matchesHost: (hostname) => hosts.includes(hostname),
      inputs,
      seesBox,
      seesSend,
      boxesEmpty,
      editsText,
      movesCaret,
      cutsText,
      bringsBack,
      keyCopy,
      pressEdit,
      sendsWhileTyping: spec.sendsWhileTyping === true,
      seesSavingEditor: (doc) => {
        if (spec.otherEditorsSave !== true) {
          return false;
        }
        try {
          const known = inputs(doc, null);
          const wraps = (field) => known.some((box) => contains(field, box)) && !addsText(field, known);
          return (
            usable(doc, null).length > 1 ||
            collect(doc, null, EDITORS).some((field) => unknownEditor(field) && shown(field) && call(field, "getAttribute", "aria-readonly") !== "true" && !wraps(field))
          );
        } catch {
          return true;
        }
      },
      boxesWithoutSend,
      isStray,
      pressableAt,
      cancels,
      off,
      strays: (doc) => outermost(collect(doc, null, EDITORS).filter(isStray)),
      ownsPress: (button, boxes) => {
        const form = formOf(button);
        return form !== null && boxes.some((field) => belongs(form, field));
      },
      inputFor,
      buttonFor,
      inputForPress,
      boxesForPress,
      boxesForKey,
      boxesForSubmit,
      filledNow,
      strayFor,
      formOf,
      present,
      menuOpen,
      readText: read,
      findInput: (doc) => {
        const all = inputs(doc);
        return all.length === 1 ? all[0] : null;
      },
      isInput: (node) => inputFor(node) !== null,
      isSendButton,
      isSendKey: (event) => gestures.some((gesture) => keyFits(gesture, event)) || custom?.(event) === true,
      isOtherEnter: (event) =>
        event.key === "Enter" && !event.isComposing && (event.ctrlKey === true || event.metaKey === true || event.altKey === true),
      native: (node) => ["button", "input"].includes(node?.localName),
      send: (doc, gesture) => {
        if (gesture?.kind === "click") {
          if (connected(gesture.button)) {
            return pressAgain(gesture.button);
          }
          if (buttonUnknown || gesture.loose === true) {
            return false;
          }
          const fresh = ownButton(doc, gesture.input ?? null);
          return fresh === null ? false : pressAgain(fresh);
        }
        if (gesture?.kind === "replay" || (buttonUnknown && gesture?.kind === "key")) {
          return replayKey(doc, gesture);
        }
        if (gesture?.kind === "submit" && gesture.input && inputFor(gesture.input) === null) {
          return submitAgain(gesture.input, gesture.submitter);
        }
        if (buttonUnknown) {
          return false;
        }
        const button = ownButton(doc, gesture?.input ?? null);
        if (button !== null) {
          return pressAgain(button);
        }
        const enter = gesture?.kind === "key" && (gesture.key === undefined || gesture.key === "Enter");
        return enter && aloneInForm(doc, gesture.input ?? null) ? replayKey(doc, gesture) : false;
      },
    });
    space.adapters.push(adapter);
    return adapter;
  }

  function make(doc, tag, props, children) {
    const element = call(doc, "createElement", tag);
    Object.assign(element, props ?? {});
    for (const child of children ?? []) {
      element.append(child);
    }
    return element;
  }

  function showDialog(doc, model) {
    return new Promise((resolve) => {
      const host = call(doc, "createElement", "arkadianguard-dialog");
      for (const [name, value] of HOST_STYLE) {
        host.style?.setProperty?.(name, value, "important");
      }
      const shadow = host.attachShadow({ mode: "closed" });
      const sheet = new root.CSSStyleSheet();
      sheet.replaceSync(STYLE);
      shadow.adoptedStyleSheets = [sheet];
      const unticked = new Set();
      const items = [];
      const boxes = [];
      for (const kind of model.kinds ?? []) {
        const text = `${kind.label} (${kind.count})`;
        if (model.selectable) {
          const box = make(doc, "input", { type: "checkbox", checked: true });
          boxes.push([box, kind.rule]);
          items.push(make(doc, "li", {}, [make(doc, "label", {}, [box, text])]));
        } else {
          items.push(make(doc, "li", { textContent: text }));
        }
      }
      for (const file of model.files ?? []) {
        items.push(make(doc, "li", {}, [make(doc, "strong", { textContent: file.name }), " ", make(doc, "span", { className: "tag", textContent: file.note })]));
      }
      let finished = false;
      let watcher = null;
      const finish = (actionId) => {
        if (finished) {
          return;
        }
        finished = true;
        watcher?.disconnect();
        host.remove();
        resolve({ action: actionId, unticked: [...unticked] });
      };
      const buttons = model.actions.map((action) => {
        const button = make(doc, "button", {
          type: "button",
          textContent: action.label,
          className: action.id === model.defaultAction ? "main" : "",
        });
        button.onclick = (event) => {
          if (event?.isTrusted === true && button.disabled !== true) {
            finish(action.id);
          }
        };
        return button;
      });
      const selectionIndex = model.selectable ? model.actions.findIndex((action) => action.id === model.selectionAction) : -1;
      const selectionButton = selectionIndex >= 0 ? buttons[selectionIndex] : null;
      const refresh = () => {
        if (selectionButton) {
          selectionButton.disabled = unticked.size >= boxes.length;
        }
      };
      for (const [box, rule] of boxes) {
        box.addEventListener("change", () => {
          if (box.checked) {
            unticked.delete(rule);
          } else {
            unticked.add(rule);
          }
          refresh();
        });
      }
      refresh();
      const panel = make(doc, "dialog", { className: "box" }, [
        make(doc, "h2", { textContent: model.title, id: "arkadianguard-title" }),
        make(doc, "p", { textContent: model.message }),
        make(doc, "ul", {}, items),
        make(doc, "p", { className: "tag", textContent: "ArkadianGuard pre-release. Values are never shown or kept." }),
        make(doc, "div", { className: "actions" }, buttons),
      ]);
      panel.setAttribute("role", "alertdialog");
      panel.setAttribute("aria-modal", "true");
      panel.setAttribute("aria-labelledby", "arkadianguard-title");
      panel.addEventListener("keydown", (event) => {
        event.stopPropagation();
        if (event.repeat === true && (event.key === "Enter" || event.key === " ")) {
          event.preventDefault();
          return;
        }
        if (event.isTrusted === true && event.key === "Escape") {
          finish("cancel");
        }
      });
      panel.addEventListener("cancel", (event) => {
        event.preventDefault();
        if (event.isTrusted === true) {
          finish("cancel");
        }
      });
      panel.addEventListener("close", () => finish("cancel"));
      const modal = typeof panel.showModal === "function";
      shadow.append(modal ? panel : make(doc, "div", { className: "backdrop" }, [panel]));
      prop(doc, "documentElement").append(host);
      let opened = false;
      if (modal) {
        try {
          panel.showModal();
          opened = true;
        } catch {
          opened = false;
        }
      }
      if (!opened) {
        panel.setAttribute("open", "");
      }
      if (typeof root.MutationObserver === "function") {
        watcher = new root.MutationObserver(() => {
          if (!host.isConnected) {
            finish("cancel");
          }
        });
        watcher.observe(doc, { childList: true, subtree: true });
      }
      const index = model.actions.findIndex((action) => action.id === model.defaultAction);
      const first = buttons[index >= 0 && buttons[index].disabled !== true ? index : buttons.length - 1];
      first?.focus();
    });
  }

  const KEY = Symbol.for("arkadianguard.space");

  function sharedSpace() {
    if (Object.hasOwn(root, KEY)) {
      const known = root[KEY];
      const fits =
        known !== null &&
        typeof known === "object" &&
        Object.getPrototypeOf(known) === Object.prototype &&
        known[KEY] === true &&
        Object.hasOwn(root, "ArkadianGuard") &&
        root.ArkadianGuard === known;
      return fits ? known : null;
    }
    if (Object.hasOwn(root, "ArkadianGuard")) {
      return null;
    }
    const created = { adapters: [], [KEY]: true };
    Object.defineProperty(root, KEY, { value: created });
    Object.defineProperty(root, "ArkadianGuard", { value: created });
    return created;
  }

  const space = sharedSpace();
  if (space !== null) {
    space.dom = Object.freeze({ readText, writeText, insertText, defineAdapter, showDialog, sameText, unmarked, editsInRaw, applyEdits, joinEdits, solid });
  }
})(globalThis);
