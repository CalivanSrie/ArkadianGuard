(function (root) {
  "use strict";
  const KEY = Symbol.for("arkadianguard.space");
  const doc = root.document;
  const NOT_READ = "ArkadianGuard could not read the chat box";

  function trustedSpace() {
    const space = Object.hasOwn(root, KEY) ? root[KEY] : null;
    const fits =
      space !== null &&
      typeof space === "object" &&
      Object.getPrototypeOf(space) === Object.prototype &&
      space[KEY] === true &&
      Array.isArray(space.adapters) &&
      Boolean(space.core) &&
      Boolean(space.dom);
    return fits ? space : null;
  }

  function origin(event) {
    const path = typeof event.composedPath === "function" ? event.composedPath() : [];
    return path.length > 0 ? path[0] : event.target;
  }

  function hits(event, check) {
    return check(origin(event), doc) || check(event.target, doc);
  }

  function pick(event, find) {
    return find(origin(event), doc) ?? find(event.target, doc);
  }

  function stop(event) {
    event.preventDefault();
    event.stopImmediatePropagation();
  }

  function answerPopup(state) {
    const runtime = root.chrome?.runtime;
    runtime?.onMessage?.addListener((message, sender, sendResponse) => {
      const asked =
        message !== null &&
        typeof message === "object" &&
        Object.keys(message).length === 2 &&
        message.arkguard === 1 &&
        message.op === "status" &&
        sender?.id === runtime.id &&
        !sender.tab;
      if (!asked) {
        return false;
      }
      state().then(sendResponse, () => sendResponse({ arkguard: 1, op: "status", state: "failed" }));
      return true;
    });
  }

  function failClosed() {
    answerPopup(async () => ({ arkguard: 1, op: "status", state: "blocked" }));
    const blocked = (event) => {
      stop(event);
      root.alert?.(`${NOT_READ}. Nothing was checked or sent. Reload the page.`);
    };
    const pressable = (node) => Boolean(node?.closest?.('button, [role="button"], input[type="submit"]'));
    root.addEventListener("keydown", (event) => {
      if (event.key === "Enter" && hits(event, takesText)) {
        blocked(event);
      }
    }, true);
    root.addEventListener("click", (event) => {
      if (hits(event, pressable)) {
        blocked(event);
      }
    }, true);
    for (const type of ["submit", "paste", "drop"]) {
      root.addEventListener(type, blocked, true);
    }
    for (const type of ["input", "change"]) {
      root.addEventListener(type, (event) => {
        const field = origin(event);
        if (field?.type === "file") {
          stop(event);
          field.value = "";
        }
      }, true);
    }
  }

  const space = trustedSpace();
  if (space === null) {
    failClosed();
    return;
  }
  const { core, dom } = space;
  const adapter = space.adapters.find((candidate) => candidate.matchesHost(root.location.hostname));
  if (!adapter) {
    return;
  }
  const PASS = Symbol("arkadianguard-pass");
  const held = new WeakMap();
  const LEFT_MS = 2500;
  const LATE_SUBMIT_MS = 1000;
  const TAKE_MS = 50;
  const FILE_ROUNDS = 3;
  let busy = false;
  let passing = false;
  let turns = 0;
  let missed = false;
  let heldKey = null;
  let lateSubmit = null;
  let freeKey = null;
  let lineOutcome = null;
  let sentText = null;
  let sentIn = null;
  let heldLine = null;
  let holdingIn = null;
  const waiting = [];
  const typedIn = new Map();
  const allowed = new WeakMap();
  const agreed = new WeakMap();
  const typedCount = new WeakMap();
  const CHECK_ROUNDS = 3;
  const LINE_ROUNDS = 10;
  const TAKE_LINE_TURNS = 100;
  const looking = new WeakSet();
  const lookAgain = new WeakSet();
  const looked = new WeakMap();
  const LOOK_CHARS_PER_MS = 1000;

  async function ask(request, op) {
    try {
      return core.checkAnswer(await root.chrome.runtime.sendMessage(request), op);
    } catch {
      return core.failure(
        "engine-failed",
        "The ArkadianGuard background could not be reached. Reload the page and try again.",
      );
    }
  }

  async function tell(title, message) {
    await dom.showDialog(doc, { title, message, kinds: [], actions: [{ id: "cancel", label: "OK" }], defaultAction: "cancel" });
  }

  function readings(raw) {
    const clean = dom.unmarked(raw);
    return clean.text === raw ? [clean] : [clean, { text: raw, at: null }];
  }

  function mergeKinds(answers) {
    const kinds = new Map();
    for (const kind of answers.flatMap((answer) => (answer.ok === true ? answer.kinds : []))) {
      if (kind.count > (kinds.get(kind.rule)?.count ?? 0)) {
        kinds.set(kind.rule, kind);
      }
    }
    return [...kinds.values()];
  }

  function dialogFor(answers, purpose) {
    const kinds = mergeKinds(answers);
    const merged = { ok: true, kinds, total: kinds.length, complete: answers.every((answer) => answer.ok !== true || answer.complete === true) };
    const found = core.scanDialog(merged, purpose);
    const failed = answers.find((answer) => answer.ok !== true);
    return failed === undefined ? found : { ...core.scanDialog(failed, purpose), kinds: found.kinds };
  }

  async function redactReadings(raw, scans, rules) {
    let text = raw;
    let edits = [];
    for (const { marked } of scans.filter(({ answer }) => answer.kinds.some((kind) => rules.includes(kind.rule)))) {
      const read = marked ? { text, at: null } : dom.unmarked(text);
      const redacted = await ask(core.redactRequest(read.text, rules), "redact");
      if (redacted.ok !== true) {
        return { message: `${redacted.message} Nothing was sent.` };
      }
      const step = dom.editsInRaw(redacted.edits, read.at);
      const next = dom.applyEdits(text, step);
      const all = dom.joinEdits(edits, step);
      if (next === null || dom.unmarked(next).text !== dom.unmarked(redacted.text).text || dom.applyEdits(raw, all) !== next) {
        return { message: "ArkadianGuard could not build the replaced text safely. Nothing was replaced or sent." };
      }
      text = next;
      edits = all;
    }
    return { text, edits };
  }

  async function secretsIn(raw, scans) {
    const found = new Set();
    for (const { marked, answer } of scans) {
      const read = marked ? { text: raw, at: null } : dom.unmarked(raw);
      if (answer.kinds.length === 0) {
        continue;
      }
      const redacted = await ask(core.redactRequest(read.text, answer.kinds.map((kind) => kind.rule)), "redact");
      if (redacted.ok !== true || redacted.edits.length === 0) {
        return null;
      }
      redacted.edits.forEach(({ start, end }) => found.add(read.text.slice(start, end)));
    }
    return found;
  }

  async function scanAll(raw) {
    const scans = [];
    for (const read of readings(raw)) {
      scans.push({ marked: read.text === raw, answer: await ask(core.scanRequest(read.text), "scan") });
    }
    return scans;
  }

  async function knownText(field, raw) {
    const scans = await scanAll(raw);
    const { state } = dialogFor(scans.map(({ answer }) => answer), "send");
    const seen = acceptedIn(field);
    const secrets = state === "found" && seen.size > 0 ? await secretsIn(raw, scans) : null;
    return state === "clean" || (secrets !== null && [...secrets].every((secret) => seen.has(secret)));
  }

  async function lookAt(field) {
    const raw = field.isConnected === false ? null : dom.readText(field);
    if (raw === null || !adapter.isStray(field)) {
      return;
    }
    typedIn.set(field, { raw, others: new WeakSet(adapter.strays(doc)) });
    if (await knownText(field, raw)) {
      looked.set(field, raw);
    }
  }

  function lookSoon(field) {
    if (looking.has(field)) {
      lookAgain.add(field);
      return;
    }
    looking.add(field);
    const wait = Math.ceil((typedIn.get(field)?.raw?.length ?? 0) / LOOK_CHARS_PER_MS);
    root.setTimeout(() => {
      lookAgain.delete(field);
      lookAt(field)
        .catch(() => {})
        .finally(() => {
          looking.delete(field);
          if (lookAgain.has(field)) {
            lookSoon(field);
          }
        });
    }, wait);
  }

  async function checkText(raw, purpose, seen = null, undone = () => false) {
    const scans = await scanAll(raw);
    const dialog = dialogFor(scans.map(({ answer }) => answer), purpose);
    if (dialog.state === "clean") {
      return { do: "pass", text: raw, clean: true };
    }
    const secrets = seen !== null && dialog.state === "found" ? await secretsIn(raw, scans) : null;
    if (secrets !== null && [...secrets].every((secret) => seen.has(secret))) {
      return { do: "pass", text: raw, known: true };
    }
    if (undone()) {
      return { do: "stop", text: raw };
    }
    const choice = await dom.showDialog(doc, dialog);
    const decision = core.decide(dialog, choice.action, choice.unticked);
    if (decision.do !== "redact") {
      if (decision.do === "pass") {
        secrets?.forEach((secret) => seen.add(secret));
      }
      return { do: decision.do, text: raw };
    }
    const redacted = await redactReadings(raw, scans, decision.rules);
    if (redacted.message !== undefined) {
      await tell("Nothing was replaced", redacted.message);
      return { do: "stop", text: raw };
    }
    return { do: "pass", text: redacted.text, edits: redacted.edits };
  }

  function watchLeft(input, text) {
    const turn = turns;
    root.setTimeout(() => {
      if (!busy && turn === turns && unchanged(input, text)) {
        run(() =>
          tell(
            "The text is still in the box",
            "ArkadianGuard checked the text and passed your send on, but the text is still in the chat box. Look at the conversation first: if the text was not sent, press the send button.",
          ),
        );
      }
    }, LEFT_MS);
  }

  function sendNow(gesture) {
    passing = true;
    try {
      return adapter.send(doc, gesture);
    } finally {
      passing = false;
    }
  }

  function unchanged(input, expected) {
    return adapter.present(doc, input) && dom.sameText(adapter.readText(input), expected);
  }

  async function changedWhileChecked() {
    await tell("The text changed while it was checked", "The chat box changed before it could be sent, so nothing was sent. Press send again to check the new text.");
  }

  function empty(field) {
    return adapter.readText(field)?.trim() === "";
  }

  function focusBox(field) {
    if (field?.isConnected !== false) {
      field?.focus?.();
    }
  }

  async function replaceIn(field, raw, result) {
    const written = await dom.writeText(field, result.text, doc, {
      allowTextContentWrite: adapter.allowTextContentWrite,
      from: raw,
      edits: result.edits,
    });
    if (!written.ok) {
      await tell("Nothing was sent", written.message);
      return;
    }
    focusBox(field);
  }

  function remember(field, raw, button) {
    const known = allowed.get(field);
    const same = known?.raw === raw ? known : { raw, clean: false, buttons: new Set() };
    same.clean ||= button === null;
    if (button !== null) {
      same.buttons.add(button);
    }
    allowed.set(field, same);
  }

  function notAllowed(field, button) {
    const known = allowed.get(field);
    return known === undefined || known.raw !== dom.readText(field) || !(known.clean || known.buttons.has(button));
  }

  function acceptedIn(field) {
    if (!agreed.has(field)) {
      agreed.set(field, new Set());
    }
    return agreed.get(field);
  }

  function typedSoFar(field) {
    return typedCount.get(field) ?? 0;
  }

  async function guardSend(gesture, round = 1) {
    const boxes = round === 1 && gesture.stray !== true ? gesture.boxes : gesture.again();
    if (round > 1 && boxes.length === 0) {
      if (gesture.last.every(empty)) {
        sentIn = heldText();
        sendNow(gesture);
      } else {
        await changedWhileChecked();
      }
      return;
    }
    if (boxes === null || boxes.length === 0 || boxes.some((field) => adapter.readText(field) === null)) {
      await tell(NOT_READ, "The text was not checked and was not sent. If more than one box on this page holds text, empty the others first.");
      return;
    }
    const form = gesture.form ?? adapter.formOf(gesture.button) ?? adapter.formOf(gesture.input);
    const near = gesture.button ?? gesture.input;
    const before = adapter.filledNow(doc, form, near);
    const typed = boxes.filter((field) => !empty(field)).map((field) => ({ field, raw: dom.readText(field), count: typedSoFar(field) }));
    if (typed.length === 0) {
      const raw = dom.readText(gesture.input);
      sentIn = heldText();
      sendNow(gesture);
      if (gesture.stray === true) {
        lineOutcome = stillHolds(gesture.input, raw) ? "sent" : "added";
        sentText = raw;
      }
      return;
    }
    const clean = new Set();
    const quiet = new Set();
    let changing = false;
    gesture.last = typed.map(({ field }) => field);
    gesture.seen ??= new Map(typed.map(({ field }) => [field, new Set()]));
    const seenIn = (field) => (gesture.stray === true ? acceptedIn(field) : gesture.loose === true ? (gesture.seen.get(field) ?? null) : null);
    const allUnchanged = () => typed.every(({ field, raw }) => unchanged(field, raw));
    const boxesNow = gesture.now ?? gesture.again;
    const noneAdded = () => {
      const now = boxesNow === undefined ? [] : boxesNow();
      return (
        now !== null &&
        now.every((field) => empty(field) || typed.some((item) => item.field === field)) &&
        adapter.filledNow(doc, form, near).every((field) => before.includes(field))
      );
    };
    for (const { field, raw } of typed) {
      const result = await checkText(raw, gesture.loose === true ? "press" : "send", seenIn(field), () => gesture.undone === true);
      if (gesture.undone === true) {
        return;
      }
      if (result.do !== "pass") {
        focusBox(field);
        return;
      }
      if (result.clean === true) {
        clean.add(field);
      }
      const settled = result.clean === true || result.known === true;
      if (settled) {
        quiet.add(field);
      }
      if (!allUnchanged() || !noneAdded()) {
        const bySite = typed.every(({ field: item, count }) => typedSoFar(item) === count);
        if (gesture.again !== undefined && round < (gesture.stray === true ? LINE_ROUNDS : CHECK_ROUNDS) && result.text === raw) {
          await guardSend(gesture, round + 1);
          return;
        }
        if (gesture.loose !== true || !settled || !bySite || !noneAdded()) {
          await changedWhileChecked();
          focusBox(gesture.input);
          return;
        }
        changing = true;
      }
      if (result.text !== raw) {
        gesture.writing = true;
        await replaceIn(field, raw, result);
        return;
      }
    }
    if (changing && quiet.size !== typed.length) {
      await changedWhileChecked();
      return;
    }
    if (gesture.loose === true && gesture.button.isConnected !== false && adapter.off(gesture.button)) {
      return;
    }
    const over = gesture.stray === true && selectsBlank(gesture.input);
    const inputRaw = dom.readText(gesture.input);
    sentIn = heldText();
    if (!sendNow(gesture)) {
      sentIn = null;
      await tell(
        "Press send again",
        allUnchanged()
          ? "ArkadianGuard could not press the send button for you. The text in the box is the checked text."
          : "ArkadianGuard could not press the send button for you, and the text in the box changed. Check it before you send.",
      );
      return;
    }
    if (gesture.kind === "click") {
      typed.filter(({ field }) => gesture.loose === true || adapter.isStray(field)).forEach(({ field, raw }) => remember(field, raw, clean.has(field) ? null : gesture.button));
    }
    if (gesture.stray === true) {
      const raw = inputRaw;
      lineOutcome = (over && !selects(gesture.input)) || !stillHolds(gesture.input, raw) ? "added" : "sent";
      sentText = raw;
      looked.set(gesture.input, raw);
    }
    lateSubmit = { forms: [gesture.form, adapter.formOf(gesture.button), adapter.formOf(gesture.input)], typed, until: Date.now() + LATE_SUBMIT_MS };
    if (gesture.kind === "key" || gesture.menu === true) {
      watchLeft(gesture.input, typed[0].raw);
    }
  }

  function wasChecked(form, boxes) {
    const known = lateSubmit;
    lateSubmit = null;
    return (
      known !== null &&
      Date.now() <= known.until &&
      known.forms.includes(form) &&
      boxes.filter((field) => !empty(field)).every((field) => known.typed.some((item) => item.field === field && item.raw === dom.readText(field)))
    );
  }

  function run(task) {
    busy = true;
    turns += 1;
    const guarded = async () => {
      try {
        await task();
      } catch {
        await tell(NOT_READ, "Something on this page stopped the check. Look at the chat box and the conversation before you send again.").catch(() => {});
      }
    };
    guarded().finally(async () => {
      const outcome = heldLine?.undone === true ? "undone" : lineOutcome;
      lineOutcome = null;
      heldLine = null;
      const line = await nextLine(outcome).catch(() => {
        missed = true;
        waiting.length = 0;
        return null;
      });
      busy = false;
      if (line !== null) {
        heldLine = line;
        run(() => guardSend(line));
        return;
      }
      holdingIn = null;
      if (missed) {
        missed = false;
        run(() =>
          tell("Something was left out", "Text or a file that you typed, pasted, dropped or chose while ArkadianGuard was checking was not added. Add it again."),
        );
      }
    });
  }

  function writesElsewhere(field) {
    const active = doc.activeElement ?? null;
    return active !== null && takesText(active) && active !== field && field.contains?.(active) !== true;
  }

  function putBack(item) {
    const { input } = item;
    if (input.isConnected === false || writesElsewhere(input)) {
      return false;
    }
    if (typeof item.text === "string") {
      return dom.insertText(input, item.text, doc).ok;
    }
    markTyped(input);
    if (item.press !== undefined) {
      return adapter.pressEdit(doc, item, PASS);
    }
    const target = item.target?.isConnected !== false && input.contains?.(item.target) === true ? item.target : input;
    const left = replay(target, () => new root.ClipboardEvent("paste", { clipboardData: item.transfer, bubbles: true, cancelable: true, composed: true }));
    return left === false || (item.plain !== "" && dom.insertText(input, item.plain, doc).ok);
  }

  function heldText() {
    return holdingIn === null ? null : { raw: dom.readText(holdingIn) };
  }

  function stillHolds(field, raw) {
    const now = dom.readText(field);
    return now === null || sameButEnds(now, raw);
  }

  function pause(ms) {
    return new Promise((resolve) => root.setTimeout(resolve, ms));
  }

  async function untilTaken(field, raw) {
    let turns = 0;
    for (; turns < TAKE_LINE_TURNS && waiting.length > 0 && field.isConnected !== false && stillHolds(field, raw); turns += 1) {
      await pause(10);
    }
    return TAKE_LINE_TURNS - turns;
  }

  async function safeToAdd({ input, text, plain, press, before = "" }) {
    if (press !== undefined) {
      return !adapter.bringsBack(press);
    }
    const added = text ?? plain;
    const now = dom.readText(input);
    if (added === "") {
      return false;
    }
    const at = typeof input.selectionStart === "number" ? input.selectionStart : null;
    const joined = before + added;
    const texts = now === null ? [joined] : at === null ? [joined, now + added] : [joined, now + added, now.slice(0, at) + added + now.slice(input.selectionEnd)];
    for (const whole of new Set(texts)) {
      if (!(await knownText(input, whole))) {
        return false;
      }
    }
    return true;
  }

  async function nextLine(outcome) {
    let fresh = outcome === "undone" || outcome === "added";
    const taken = sentIn;
    sentIn = null;
    let left = taken === null ? 0 : TAKE_LINE_TURNS;
    if (taken !== null && holdingIn !== null && outcome !== "undone" && outcome !== "added") {
      left = await untilTaken(holdingIn, taken.raw);
    }
    while (waiting.length > 0) {
      await pause(0);
      if (waiting.length === 0) {
        break;
      }
      const item = waiting[0];
      if (item.kind === undefined && left > 0) {
        const { text } = item;
        const safe = await safeToAdd(item);
        for (; !safe && left > 0; left -= 1) {
          await pause(10);
        }
        if (waiting[0] !== item || (item.text !== text && !item.text?.startsWith(text))) {
          continue;
        }
        if (item.text !== text) {
          waiting.unshift({ ...item, text });
          item.text = item.text.slice(text.length);
          item.before = (item.before ?? "") + text;
        }
      }
      const next = waiting.shift();
      if (item.kind === undefined) {
        const added = putBack(next);
        missed = missed || !(added || (item.press !== undefined && adapter.movesCaret(item.press)));
        fresh ||= added && !(item.press !== undefined && adapter.movesCaret(item.press));
      } else if (outcome !== null && adapter.strayFor(item.input) === item.input && (fresh || !sameButEnds(dom.readText(item.input), sentText))) {
        return item;
      }
    }
    return null;
  }

  function typesText(event) {
    const alone = event.ctrlKey === true && event.altKey === true && event.getModifierState?.("AltGraph") === true;
    return event.key?.length === 1 && !event.isComposing && event.metaKey !== true && (alone || (event.ctrlKey !== true && event.altKey !== true));
  }

  function sameButEnds(now, raw) {
    return now === raw || (raw !== null && now === raw.trim());
  }

  function selects(field) {
    if (typeof field.selectionStart === "number") {
      return field.selectionStart !== field.selectionEnd;
    }
    return doc.getSelection?.()?.isCollapsed === false;
  }

  function selectsBlank(field) {
    if (!selects(field)) {
      return false;
    }
    const chosen = typeof field.selectionStart === "number" ? dom.readText(field)?.slice(field.selectionStart, field.selectionEnd) : String(doc.getSelection?.() ?? "");
    return (chosen ?? "x").trim() === "";
  }

  function heldBehindLine(event, input) {
    if (!busy || holdingIn === null || input !== holdingIn || event.isComposing || adapter.isSendKey(event) || adapter.isOtherEnter(event)) {
      return false;
    }
    const last = waiting.at(-1);
    if (last === undefined && heldLine?.undone === true) {
      return false;
    }
    if (typesText(event)) {
      if (last?.text === undefined) {
        waiting.push({ input, text: event.key });
      } else {
        last.text += event.key;
      }
      return true;
    }
    if (!adapter.editsText(event)) {
      return last !== undefined && adapter.cutsText(event);
    }
    const plainBack = event.key === "Backspace" && !event.ctrlKey && !event.altKey && !event.metaKey;
    const mayReplace = waiting.length === 1 ? selects(input) : waiting.at(-2)?.press !== undefined;
    if (plainBack && mayReplace && last !== undefined && last.press === undefined) {
      waiting.push({ input, press: adapter.keyCopy(event), target: origin(event) });
    } else if (plainBack && last?.text !== undefined) {
      last.text = [...last.text].slice(0, -1).join("");
      if (last.text === "") {
        waiting.pop();
      }
    } else if (plainBack && last?.kind !== undefined) {
      waiting.pop();
    } else if (plainBack && last === undefined && heldLine !== null && heldLine.writing !== true && !selects(input)) {
      heldLine.undone = true;
    } else {
      waiting.push({ input, press: adapter.keyCopy(event), target: origin(event) });
    }
    return true;
  }

  function holdPaste(event) {
    const input = pick(event, adapter.strayFor);
    if (!busy || holdingIn === null || input !== holdingIn || (event.clipboardData?.files?.length ?? 0) > 0 || (heldLine?.undone === true && waiting.length === 0)) {
      return false;
    }
    const transfer = new root.DataTransfer();
    for (const type of event.clipboardData?.types ?? []) {
      if (type !== "Files") {
        transfer.setData(type, event.clipboardData.getData(type));
      }
    }
    stop(event);
    waiting.push({ input, transfer, plain: event.clipboardData?.getData("text/plain") ?? "", target: origin(event) });
    return true;
  }

  function guardFrom(event, gesture) {
    stop(event);
    if (!busy) {
      waiting.length = 0;
      holdingIn = gesture.stray === true ? gesture.input : null;
      heldLine = gesture.stray === true ? gesture : null;
      run(() => guardSend(gesture));
    } else if (gesture.stray === true) {
      holdingIn ??= gesture.input;
      waiting.push(gesture);
    }
  }

  function pressGesture(event) {
    const button = pick(event, adapter.buttonFor);
    const now = () => {
      const known = adapter.boxesForPress(doc, button);
      return known === null || adapter.ownsPress(button, known) ? known : [...new Set([...known, ...straysFor(button).filter((field) => notAllowed(field, button))])];
    };
    const boxes = now();
    const owned = boxes !== null && adapter.ownsPress(button, boxes);
    return { kind: "click", button, boxes, now: () => (owned && button.isConnected === false ? [] : now()), input: boxes?.[0] ?? null };
  }

  function markTyped(field) {
    allowed.delete(field);
    typedCount.set(field, typedSoFar(field) + 1);
    if (adapter.isStray(field)) {
      if (!typedIn.has(field)) {
        typedIn.set(field, null);
      }
      lookSoon(field);
    }
  }

  function noteTyped(event) {
    const stray = pick(event, adapter.strayFor);
    const field = stray ?? pick(event, adapter.inputFor);
    if (field !== null) {
      allowed.delete(field);
      typedCount.set(field, typedSoFar(field) + 1);
    }
    if (stray !== null) {
      if (!typedIn.has(stray)) {
        typedIn.set(stray, null);
      }
      if (event.type !== "keydown") {
        lookSoon(stray);
      }
    }
  }

  function straysFor(button) {
    const gone = [...typedIn].filter(([field]) => field.isConnected === false);
    if (gone.length > 0) {
      gone.forEach(([field]) => typedIn.delete(field));
      const texts = gone.flatMap(([field, last]) => [dom.readText(field), last?.raw]).filter((text) => (text ?? "").trim() !== "");
      const isNew = (field) => gone.some(([, last]) => last !== null && !last.others.has(field));
      adapter
        .strays(doc)
        .filter((field) => isNew(field) || texts.some((text) => dom.solid(text) === dom.solid(dom.readText(field))))
        .forEach((field) => typedIn.set(field, null));
    }
    return adapter.cancels(button) ? [] : [...typedIn.keys()].filter(adapter.isStray);
  }

  function looseGesture(event) {
    const button = pick(event, adapter.pressableAt);
    if (button === null) {
      return null;
    }
    const again = () => [...adapter.boxesWithoutSend(doc, button), ...straysFor(button)].filter((field) => notAllowed(field, button));
    const boxes = again();
    return boxes.length === 0 ? null : { kind: "click", loose: true, button, boxes, again, input: boxes[0] };
  }

  function boxOf(event) {
    return pick(event, adapter.inputFor) ?? pick(event, adapter.strayFor);
  }

  function onKeyDown(event) {
    if (passing || event[PASS]) {
      return;
    }
    heldKey = null;
    freeKey = null;
    const input = boxOf(event);
    if (input !== null) {
      if (heldBehindLine(event, input)) {
        stop(event);
        return;
      }
      noteTyped(event);
      const send = adapter.isSendKey(event);
      if (!send && !adapter.isOtherEnter(event)) {
        return;
      }
      const boxes = adapter.boxesForKey(doc, input);
      if (boxes.every(empty) && !(busy && holdingIn === input)) {
        return;
      }
      if (!busy && plainEnter(event) && boxes.every((field) => empty(field) || (adapter.inputFor(field) === null && looked.get(field)?.trimEnd() === dom.readText(field)?.trimEnd()))) {
        freeKey = event.key;
        return;
      }
      heldKey = event.key;
      const keys = { shiftKey: event.shiftKey === true, altKey: event.altKey === true, ctrlKey: event.ctrlKey === true, metaKey: event.metaKey === true };
      const known = adapter.inputFor(input) !== null;
      const menu = known && send && event.key === "Enter" && adapter.menuOpen(doc, input);
      const kind = send && known && !menu && !empty(input) ? "key" : "replay";
      guardFrom(event, { kind, menu, stray: !known && send, again: !known && send ? () => adapter.boxesForKey(doc, input) : undefined, input, boxes, key: event.key, keys, target: origin(event) });
      return;
    }
    if (activatesButton(event)) {
      guardFrom(event, pressGesture(event));
      return;
    }
    const loose = keyPress(event) && !adapter.native(pick(event, adapter.pressableAt)) ? looseGesture(event) : null;
    if (loose !== null) {
      heldKey = event.key;
      guardFrom(event, loose);
    }
  }

  function plainEnter(event) {
    return event.key === "Enter" && adapter.isSendKey(event) && !adapter.isOtherEnter(event);
  }

  function keyPress(event) {
    return (event.key === "Enter" || event.key === " ") && !event.isComposing;
  }

  function activatesButton(event) {
    return (
      keyPress(event) &&
      hits(event, adapter.isSendButton) &&
      !adapter.native(pick(event, adapter.buttonFor))
    );
  }

  function onKeyAfter(event) {
    if (passing || event[PASS]) {
      return;
    }
    if (freeKey !== null && freeKey === event.key) {
      return;
    }
    const box = adapter.isSendKey(event) || adapter.isOtherEnter(event) ? boxOf(event) : null;
    const inBox = box !== null && (heldKey === event.key || !empty(box));
    const onLoose = box === null && heldKey === event.key && pick(event, adapter.pressableAt) !== null;
    if (inBox || onLoose || activatesButton(event)) {
      stop(event);
    }
  }

  function onClick(event) {
    if (passing || event[PASS]) {
      return;
    }
    const gesture = hits(event, adapter.isSendButton) ? pressGesture(event) : looseGesture(event);
    if (gesture !== null) {
      guardFrom(event, gesture);
    }
  }

  function onSubmit(event) {
    if (passing || event[PASS]) {
      return;
    }
    const form = event.target;
    const boxes = adapter.boxesForSubmit(doc, form);
    if (boxes !== null && (boxes.every(empty) || wasChecked(form, boxes))) {
      return;
    }
    guardFrom(event, { kind: "submit", boxes, input: boxes?.[0] ?? null, form, submitter: event.submitter ?? null });
  }

  async function readFile(file) {
    const decision = core.classifyFile(file);
    if (!decision.scan) {
      return { name: decision.name, outcome: "not-scanned", reason: decision.reason };
    }
    let text;
    try {
      text = new TextDecoder("utf-8", { fatal: true }).decode(await file.arrayBuffer());
    } catch {
      return { name: decision.name, outcome: "not-scanned", reason: "the file is not plain UTF-8 text" };
    }
    if (!core.readableText(text)) {
      return { name: decision.name, outcome: "not-scanned", reason: "the file is not plain text" };
    }
    const answers = [];
    for (const read of readings(text)) {
      const answer = await ask(core.scanRequest(read.text), "scan");
      if (answer.ok !== true) {
        return { name: decision.name, outcome: "failed", reason: answer.message };
      }
      if (answer.complete !== true) {
        return { name: decision.name, outcome: "failed", reason: "the file has more findings than can be checked at once." };
      }
      answers.push(answer);
    }
    const kinds = mergeKinds(answers);
    return kinds.length > 0 ? { name: decision.name, outcome: "found", kinds } : { name: decision.name, outcome: "clean" };
  }

  async function checkFiles(files) {
    const results = [];
    for (const file of files) {
      results.push(await readFile(file));
    }
    const dialog = core.fileDialog(results);
    if (dialog.state === "clean") {
      return true;
    }
    const choice = await dom.showDialog(doc, dialog);
    return core.decide(dialog, choice.action).do === "pass";
  }

  function replay(target, makeEvent) {
    const event = makeEvent();
    event[PASS] = true;
    passing = true;
    try {
      return target.dispatchEvent(event);
    } finally {
      passing = false;
    }
  }

  function takesText(node) {
    return node?.isContentEditable === true || node?.tagName === "TEXTAREA" || node?.tagName === "INPUT";
  }

  function releaseDrag(target, point) {
    const event = new root.DragEvent("drop", { dataTransfer: new root.DataTransfer(), bubbles: true, cancelable: true, composed: true, ...point });
    event[PASS] = true;
    target.dispatchEvent(event);
  }

  function transferOf(files) {
    const transfer = new root.DataTransfer();
    for (const file of files) {
      transfer.items.add(file);
    }
    return transfer;
  }

  function copiesIn(field, text) {
    const part = dom.solid(text);
    return part === "" ? 0 : dom.solid(adapter.readText(field) ?? "").split(part).length - 1;
  }

  async function pasteWithFiles(target, field, files, text) {
    if (!(await checkFiles(files))) {
      return;
    }
    const checked = text === "" ? { do: "pass", text } : await checkText(text, "paste");
    if (checked.do !== "pass") {
      return;
    }
    const transfer = transferOf(files);
    if (text !== "") {
      transfer.setData("text/plain", checked.text);
    }
    const before = field === null ? 0 : copiesIn(field, checked.text);
    const taken = !replay(target, () => new root.ClipboardEvent("paste", { clipboardData: transfer, bubbles: true, cancelable: true, composed: true }));
    if (taken || text === "") {
      return;
    }
    if (field !== null) {
      await new Promise((resolve) => root.setTimeout(resolve, TAKE_MS));
      if (copiesIn(field, checked.text) > before) {
        return;
      }
    }
    const into = field ?? (takesText(target) ? target : null);
    if (into !== null && !dom.insertText(into, checked.text, doc).ok) {
      await tell("Nothing was pasted", "The text could not be pasted into that field.");
    }
  }

  function onPaste(event) {
    if (passing || event[PASS]) {
      return;
    }
    if (holdPaste(event)) {
      return;
    }
    noteTyped(event);
    const data = event.clipboardData;
    const files = [...(data?.files ?? [])];
    const inBox = hits(event, adapter.isInput);
    if (!inBox && files.length === 0) {
      return;
    }
    const text = data?.getData("text/plain") ?? "";
    const other = text === "" && files.length === 0 && ((data?.getData("text/html") ?? "") !== "" || (data?.types?.length ?? 0) > 0);
    stop(event);
    if (busy) {
      missed ||= text !== "" || files.length > 0 || other;
      return;
    }
    const target = origin(event);
    const field = pick(event, adapter.inputFor);
    run(async () => {
      if (files.length > 0) {
        await pasteWithFiles(target, field, files, text);
        return;
      }
      if (text === "") {
        if (other) {
          await tell("Nothing was pasted", "The clipboard holds no plain text, so ArkadianGuard could not check it and nothing was pasted. Copy it as plain text and paste again.");
        }
        return;
      }
      const result = await checkText(text, "paste");
      if (result.do !== "pass") {
        return;
      }
      const pasted = dom.insertText(field, result.text, doc);
      if (!pasted.ok) {
        await tell("Nothing was pasted", pasted.message);
      }
    });
  }

  function dropText(event, data) {
    const text = data?.getData?.("text/plain") ?? "";
    const rich = data?.getData?.("text/html") ?? "";
    if (text === "" && rich === "") {
      return;
    }
    stop(event);
    if (busy) {
      missed = true;
      return;
    }
    if (!hits(event, adapter.isInput)) {
      run(() => tell("Nothing was dropped", "Drop text into the chat box to have it checked."));
      return;
    }
    if (text === "") {
      run(() => tell("Nothing was dropped", "ArkadianGuard could not read the dropped text, so it was not checked or dropped."));
      return;
    }
    const field = pick(event, adapter.inputFor);
    run(async () => {
      const result = await checkText(text, "paste");
      if (result.do === "pass") {
        const dropped = dom.insertText(field, result.text, doc);
        if (!dropped.ok) {
          await tell("Nothing was dropped", dropped.message);
        }
      }
    });
  }

  function accepted(field, file) {
    const wanted = String(field.accept ?? "").toLowerCase().split(",").map((part) => part.trim()).filter((part) => part !== "");
    const name = String(file.name ?? "").toLowerCase();
    const type = String(file.type ?? "").toLowerCase().split(";")[0].trim();
    return (
      wanted.length === 0 ||
      wanted.some((part) => {
        if (part.startsWith(".")) {
          return name.endsWith(part);
        }
        return part === "*/*" || (part.endsWith("/*") ? type.startsWith(part.slice(0, -1)) : type === part);
      })
    );
  }

  async function dropInField(field, files) {
    const fits = field.disabled === true ? [] : files.filter((file) => accepted(field, file));
    const kept = field.multiple === true ? fits : fits.slice(0, 1);
    if (kept.length > 0) {
      field.files = transferOf(kept).files;
      for (const type of ["input", "change"]) {
        replay(field, () => new root.Event(type, { bubbles: true, composed: type === "input" }));
      }
    }
    if (kept.length < files.length) {
      await tell("Not every file was added", `The file field took ${kept.length} of the ${files.length} files dropped on it.`);
    }
  }

  function onDrop(event) {
    if (passing || event[PASS]) {
      return;
    }
    noteTyped(event);
    const data = event.dataTransfer;
    const files = [...(data?.files ?? [])];
    if (files.length === 0) {
      dropText(event, data);
      return;
    }
    stop(event);
    const target = origin(event);
    const point = { clientX: event.clientX, clientY: event.clientY };
    if (busy) {
      missed = true;
      releaseDrag(target, point);
      return;
    }
    run(async () => {
      if (!(await checkFiles(files))) {
        releaseDrag(target, point);
        return;
      }
      const left = replay(target, () => new root.DragEvent("drop", { dataTransfer: transferOf(files), bubbles: true, cancelable: true, composed: true, ...point }));
      if (left !== false && target?.tagName === "INPUT" && target.type === "file") {
        await dropInField(target, files);
      }
    });
  }

  function sameFiles(field, files) {
    const now = [...(field.files ?? [])];
    return files !== null && now.length === files.length && now.every((file, index) => file === files[index]);
  }

  function onFile(event) {
    const field = origin(event);
    if (passing || event[PASS]) {
      return;
    }
    if (field?.type !== "file") {
      noteTyped(event);
      return;
    }
    const waiting = held.get(field);
    if (waiting) {
      stop(event);
      waiting.add(event.type);
      return;
    }
    if (!field.files || field.files.length === 0) {
      return;
    }
    stop(event);
    if (busy) {
      missed = true;
      field.value = "";
      return;
    }
    const types = new Set([event.type]);
    held.set(field, types);
    run(async () => {
      try {
        let files = null;
        for (let round = 0; round < FILE_ROUNDS && !sameFiles(field, files); round += 1) {
          files = [...(field.files ?? [])];
          if (!(await checkFiles(files))) {
            field.value = "";
            return;
          }
        }
        if (!sameFiles(field, files)) {
          field.value = "";
          await tell("Nothing was attached", "The chosen files kept changing while they were checked, so nothing was attached. Choose them again.");
          return;
        }
        for (const type of ["input", "change"].filter((name) => types.has(name))) {
          replay(field, () => new root.Event(type, { bubbles: true, composed: type === "input" }));
        }
      } finally {
        held.delete(field);
      }
    });
  }

  function mayLeave(event) {
    if (["keydown", "keyup", "keypress"].includes(event.type)) {
      return !event.isComposing && (event.key === "Enter" || event.key === " " || adapter.isSendKey(event));
    }
    return !["input", "change"].includes(event.type) || origin(event)?.type === "file";
  }

  function closed(handler) {
    return (event) => {
      try {
        handler(event);
      } catch {
        if (!mayLeave(event)) {
          return;
        }
        stop(event);
        if (["input", "change"].includes(event.type)) {
          origin(event).value = "";
        }
        if (busy) {
          missed ||= ["paste", "drop", "input", "change"].includes(event.type);
        } else if (!["keyup", "keypress"].includes(event.type)) {
          run(() => tell(NOT_READ, "Something on this page got in the way, so nothing was checked, added or sent. Reload the page if this happens again."));
        }
      }
    };
  }

  root.addEventListener("keydown", closed(onKeyDown), true);
  root.addEventListener("keyup", closed(onKeyAfter), true);
  root.addEventListener("keypress", closed(onKeyAfter), true);
  root.addEventListener("click", closed(onClick), true);
  root.addEventListener("submit", closed(onSubmit), true);
  root.addEventListener("paste", closed(onPaste), true);
  root.addEventListener("drop", closed(onDrop), true);
  const onFileSafely = closed(onFile);
  for (const target of [root, doc]) {
    target.addEventListener("input", onFileSafely, true);
    target.addEventListener("change", onFileSafely, true);
  }
  answerPopup(async () => {
    const tried = await ask(core.scanRequest(""), "scan");
    const state = tried.ok !== true ? "failed" : !adapter.seesBox(doc) ? "no-box" : adapter.seesSend(doc) ? "ready" : adapter.boxesEmpty(doc) ? "empty" : "no-send";
    return { arkguard: core.PROTOCOL_VERSION, op: "status", id: adapter.id, state, typing: adapter.sendsWhileTyping, ...(adapter.seesSavingEditor(doc) ? { saves: true } : {}) };
  });
})(globalThis);
