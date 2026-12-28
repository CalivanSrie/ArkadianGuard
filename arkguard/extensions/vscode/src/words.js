"use strict";

const CRITICAL_KINDS = {
  "ai-instructions": "an AI instruction file",
  "ci-cd": "an automatic build file (CI)",
  "dependency-manifest": "a package list",
  "build-script": "a build or run script",
  installer: "an install script",
  "git-hooks": "a file that Git runs by itself",
  "ide-tasks": "an editor settings or task file",
  auth: "sign-in or permission code",
  config: "a settings file",
  "arkguard-policy": "ArkadianGuard's own rules",
};
const CONFIRMED = "the user confirmed this file";
const CRITICAL = /critical file \(([^)]*)\)/;
const RULE_CODE = / ?(?:· )?\((?:SCP|POL|DAT|SBX|TST|ETH|REL)-\d+(?: · (?:SCP|POL|DAT|SBX|TST|ETH|REL)-\d+)*\)/g;
const COUNTED = /\b(\d+) (issue|file|place)\(s\)/g;
const NOT_RUN = /^the project's tests or build were not run\b.*$/;
const OLD_CONFIRMATION = /^the critical file confirmation belongs to another change set\b.*$/;
const SYNTAX = /^(syntax of .+ was not checked) \((this version checks only JSON and TOML)\) — let the project's build\/tests check it$/;
const TAIL = / — fix the patch or drop this entry$/;
const NOT_UTF8 = /content (?:before|after) the change: encoding is not UTF-8/;
const BEFORE_NOT_UTF8 = /content before the change: encoding is not UTF-8\/UTF-16 \(never guessed\)/;
const AFTER_NOT_UTF8 = /content after the change: encoding is not UTF-8\/UTF-16 \(never guessed\)/;
const CHECKS = {
  integrity: "reading of the changes",
  scope: "expected places and critical files",
  completeness: "unfinished code",
  commands: "risky commands",
  network: "network access",
  injection: "hidden instructions for an AI",
  unicode: "hidden characters",
  secrets: "secrets",
  "blast-radius": "size and deletions",
  deps: "dependencies",
  syntax: "file syntax",
};
const REASONS = {
  baseline: "first snapshot",
  manual: "made by you",
  "before-apply": "made before changes were written",
  "before-rollback": "made before a rollback",
};

function plural(count, one, many = `${one}s`) {
  return `${count} ${count === 1 ? one : many}`;
}

function plain(text, name = "") {
  const parts = name === "" ? [String(text)] : String(text).split(name);
  return parts
    .map((part) =>
      part
        .replace(RULE_CODE, "")
        .replace(COUNTED, (whole, count, word) => plural(Number(count), word))
        .replace(SYNTAX, (whole, what, only) => `${what.replace("(no extension)", "files without an extension")}: ${only}`)
        .replace(NOT_RUN, "the project's own tests and build were not run")
        .replace(OLD_CONFIRMATION, "your confirmation was for an earlier state of these changes, so it was not used: read them and confirm again"),
    )
    .join(name);
}

function checkName(id) {
  return CHECKS[id] ?? String(id);
}

function isConfirmed(reason) {
  return reason.check === "scope" && reason.rule_id === "critical-file" && reason.color === "yellow" && String(reason.message).includes(CONFIRMED);
}

function summaryWords(verdict, waiting, unread) {
  const confirmed = verdict.reasons.filter(isConfirmed).length;
  const summary = plain(verdict.summary);
  if (waiting === 0 && confirmed === 0) {
    return summary;
  }
  const read = `you confirmed that you read ${plural(confirmed, "changed file")}`;
  const rest = verdict.reasons.filter((r) => r.color === "red").length - waiting;
  const steps = [
    ...(rest > 0 ? [`fix ${plural(rest, "issue")}`] : []),
    ...(waiting > 0 ? [`read ${plural(waiting, "changed file")} yourself and confirm ${waiting === 1 ? "it" : "them"}`] : []),
  ].join(", then ");
  return summary
    .replace(/^Stop: \d+ issues? to fix before use(?: and (\d+) more to review)?/, (whole, yellow) => {
      const more = Number(yellow ?? 0) - confirmed;
      return `Stop: before use, ${steps}${more > 0 ? `, and review ${plural(more, "more issue")}` : ""}${confirmed > 0 ? `; ${read}` : ""}`;
    })
    .replace(/^Review (\d+) issues? before use/, (whole, yellow) => {
      const more = Number(yellow) - confirmed;
      return more > 0
        ? `Review ${plural(more, "more issue")} before use; ${read}`
        : `Y${read.slice(1)}, and the checks list nothing else to review${unread > 0 ? `, but ${plural(unread, "part was", "parts were")} not checked this time` : ""}. The result stays yellow because only you have judged ${confirmed === 1 ? "that change" : "those changes"}: the checks know only some patterns, and the project's tests were not run`;
    });
}

function criticalKind(message) {
  const ids = (CRITICAL.exec(message) ?? [])[1];
  return ids ? ids.split(", ").map((id) => CRITICAL_KINDS[id] ?? id).join(", ") : "an important file";
}

function outsideWords(message, kind, from) {
  if (from !== undefined) {
    return `moved here from ${from}${kind}, and at least one of the two is outside the places you named: undo the move, or check again and name both places`;
  }
  const near = /^extend the scope before applying: (.*), which is in scope$/.exec(message);
  return near
    ? `changed outside the places you named, but ${near[1]}, which is in a place you named: check that it was meant`
    : `changed${kind} outside the places you named: undo it, or check again and name this place too`;
}

function encodingWords(message) {
  const old = BEFORE_NOT_UTF8.test(message);
  const advice = old
    ? "read the whole file yourself, then make a new snapshot to go on from, or undo the change"
    : "save it as UTF-8 and check again, or undo the change";
  const said = message
    .replace(/^only partly parsed: /, "")
    .replace(TAIL, "")
    .replace(BEFORE_NOT_UTF8, "the copy in the snapshot is not saved as UTF-8, so the two cannot be compared")
    .replace(AFTER_NOT_UTF8, "the file is not saved as UTF-8, so it could not be read");
  return `${said}: ${advice}`;
}

function reasonWords(reason, { from, confirmable = true } = {}) {
  const message = String(reason.message);
  const file = typeof reason.path === "string" ? reason.path : "";
  if (reason.check === "scope") {
    if (reason.rule_id === "critical-file") {
      const kind = criticalKind(message);
      if (message.includes(CONFIRMED)) {
        return `changed ${kind}: you confirmed that you read this change, so nothing more is asked for this file; it stays yellow because no check can say that it is safe`;
      }
      return confirmable
        ? `changed ${kind}: read the change yourself, then confirm the file`
        : `changed ${kind}: it stays red, and cannot be confirmed here; the hint below says why`;
    }
    if (reason.rule_id === "out-of-scope" || reason.rule_id === "required-extension") {
      return outsideWords(message, "", from);
    }
    if (reason.rule_id === "blocked" && CRITICAL.test(message)) {
      return outsideWords(message, from === undefined ? ` ${criticalKind(message)}` : ` (${criticalKind(message)})`, from);
    }
  }
  if (reason.check === "integrity" && NOT_UTF8.test(message)) {
    return encodingWords(plain(message, file));
  }
  if (reason.check === "deps" && reason.rule_id === "unverified-dependency") {
    return `${plain(message, file)} (how: "New packages" in the README of this extension)`;
  }
  return plain(message, file).replace(TAIL, " — undo this change, or look at the file yourself");
}

function leftOutWords(reason) {
  if (typeof reason === "string") {
    return reason;
  }
  if (reason === null || typeof reason !== "object") {
    return "no reason given";
  }
  switch (reason.kind) {
    case "sensitive":
      return `a secret file by its name (${reason.rule_id}), so no copy is kept`;
    case "contains-secret":
      return `holds a secret (${(reason.rules ?? []).join(", ")}), so no copy is kept`;
    case "too-large":
      return "too large to keep a copy";
    case "budget-exceeded":
      return "the size limit of one snapshot was reached";
    case "unreadable":
      return `could not be read${typeof reason.detail === "string" ? ` (${reason.detail})` : ""}`;
    case "not-capturable":
      return `the file now cannot be backed up: ${leftOutWords(reason.reason)}`;
    case "new-not-capturable":
      return `a new file that cannot be backed up, so it stays where it is: ${leftOutWords(reason.reason)}`;
    case "not-a-file":
      return "not an ordinary file now";
    default:
      return [String(reason.kind ?? "unknown"), typeof reason.detail === "string" ? reason.detail : ""].filter((x) => x !== "").join(": ");
  }
}

module.exports = { plural, plain, checkName, summaryWords, reasonWords, leftOutWords, snapshotReason: (id) => REASONS[id] ?? String(id) };
