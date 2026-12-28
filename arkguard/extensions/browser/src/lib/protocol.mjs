export const PROTOCOL_VERSION = 1;
export const SCAN_LEVEL = "report";
export const MAX_TEXT_UNITS = 4 * 1024 * 1024;
export const MAX_RULES = 200;
export const RULE_ID = /^[a-z0-9]+(?:-[a-z0-9]+)*$/;

export const REASONS = Object.freeze({
  "bad-request": "ArkadianGuard did not understand the request. Nothing was checked.",
  "not-checked-here": "ArkadianGuard does not check this site. Nothing was checked.",
  "too-large": "The text is too large for ArkadianGuard to check. Nothing was checked.",
  "engine-refused": "The ArkadianGuard engine refused the text. Nothing was checked.",
  "engine-failed": "The ArkadianGuard engine could not run. Nothing was checked.",
  "not-complete": "The text has more findings than ArkadianGuard can check at once. It was not fully checked and nothing was replaced.",
  "mismatch": "ArkadianGuard could not build the replaced text safely. Nothing was replaced.",
});

const REQUEST_KEYS = Object.freeze({
  scan: ["arkguard", "op", "text"],
  redact: ["arkguard", "op", "text", "rules"],
});

function isPlainObject(value) {
  return (
    value !== null &&
    typeof value === "object" &&
    !Array.isArray(value) &&
    (Object.getPrototypeOf(value) === Object.prototype || Object.getPrototypeOf(value) === null)
  );
}

export function refusal(reason) {
  const message = REASONS[reason] ?? REASONS["engine-failed"];
  return { arkguard: PROTOCOL_VERSION, ok: false, reason: reason in REASONS ? reason : "engine-failed", message };
}

export function validateRequest(message) {
  if (!isPlainObject(message)) {
    return { ok: false, answer: refusal("bad-request") };
  }
  if (message.arkguard !== PROTOCOL_VERSION) {
    return { ok: false, answer: refusal("bad-request") };
  }
  const allowed = REQUEST_KEYS[message.op];
  if (!Object.hasOwn(REQUEST_KEYS, message.op) || !allowed) {
    return { ok: false, answer: refusal("bad-request") };
  }
  const keys = Object.keys(message);
  if (keys.length !== allowed.length || !keys.every((key) => allowed.includes(key))) {
    return { ok: false, answer: refusal("bad-request") };
  }
  if (typeof message.text !== "string") {
    return { ok: false, answer: refusal("bad-request") };
  }
  if (message.text.length > MAX_TEXT_UNITS) {
    return { ok: false, answer: refusal("too-large") };
  }
  if (message.op === "redact") {
    const rules = message.rules;
    if (
      !Array.isArray(rules) ||
      rules.length === 0 ||
      rules.length > MAX_RULES ||
      !rules.every((rule) => typeof rule === "string" && RULE_ID.test(rule)) ||
      new Set(rules).size !== rules.length
    ) {
      return { ok: false, answer: refusal("bad-request") };
    }
    return { ok: true, request: { op: "redact", text: message.text, rules: [...rules] } };
  }
  return { ok: true, request: { op: "scan", text: message.text } };
}

export function reasonForEngineError(error) {
  if (error?.name !== "EngineError") {
    return "engine-failed";
  }
  if (error.kind === "too-large") {
    return "too-large";
  }
  if (error.kind === "refused" || error.kind === "usage") {
    return "engine-refused";
  }
  return "engine-failed";
}

export function scanAnswer(kinds, complete) {
  const total = kinds.reduce((sum, kind) => sum + kind.count, 0);
  return { arkguard: PROTOCOL_VERSION, ok: true, op: "scan", checked: true, complete, total, kinds };
}

export function redactAnswer(text, replaced, edits) {
  return { arkguard: PROTOCOL_VERSION, ok: true, op: "redact", text, replaced, edits };
}
