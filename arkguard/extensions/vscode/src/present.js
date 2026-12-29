"use strict";

const path = require("node:path");
const { WHOLE_TEXT } = require("./scope");
const { plural, plain, checkName, summaryWords, reasonWords, leftOutWords, snapshotReason } = require("./words");

const MODAL_PATHS = 12;
const NAMED_FILES = 3;
const NOT_THIS_TIME = "What was not checked this time";
const NEVER = "What is never checked";
const CONFIRM_FILES = "Confirm files you have read";

function bytes(n) {
  if (!Number.isFinite(n)) {
    return "unknown size";
  }
  if (n < 1024) {
    return `${n} B`;
  }
  if (n < 1024 * 1024) {
    return `${(n / 1024).toFixed(1)} KB`;
  }
  return `${(n / (1024 * 1024)).toFixed(1)} MB`;
}

function when(ms) {
  if (!Number.isFinite(ms) || Number.isNaN(new Date(ms).getTime())) {
    return "unknown time";
  }
  const at = new Date(ms);
  const two = (n) => String(n).padStart(2, "0");
  return `${at.getFullYear()}-${two(at.getMonth() + 1)}-${two(at.getDate())} ${two(at.getHours())}:${two(at.getMinutes())}:${two(at.getSeconds())}`;
}

function hasSecret(reason) {
  return reason !== null && typeof reason === "object" && (reason.kind === "contains-secret" || hasSecret(reason.reason ?? null));
}

function secretHint(untouched) {
  return untouched.some((u) => u.reason !== null && typeof u.reason === "object" && u.reason.kind === "not-capturable" && hasSecret(u.reason))
    ? " A file that now holds a secret is not overwritten: move the secret out yourself, then roll back again."
    : "";
}

function notKeptText(count) {
  return count > 0 ? ` Files that the snapshot skipped, so they were not checked or changed: ${count}.` : "";
}

function warningText(warnings) {
  return warnings.length > 0 ? " See the warnings in the ArkadianGuard output." : "";
}

function pathList(title, paths, limit = Infinity) {
  if (paths.length === 0) {
    return [];
  }
  const shown = paths.slice(0, limit);
  const lines = [`${title} (${paths.length}):`, ...shown.map((p) => `  ${p}`)];
  if (paths.length > shown.length) {
    lines.push(`  and ${paths.length - shown.length} more (see the ArkadianGuard output)`);
  }
  return lines;
}

function snapshotItems(list) {
  return list.snapshots.map((s) => ({
    label: s.label,
    description: s.id,
    detail: `${when(s.created_unix_ms)} · ${plural(s.files, "file")} · ${snapshotReason(s.reason)}${s.truncated ? " · incomplete, cannot be used to roll back" : ""}`,
    id: s.id,
  }));
}

function snapshotPlanLines(folder, view) {
  const plan = view.plan;
  const summary = plan.summary;
  return [
    `Snapshot preview for ${folder} (plan ${plan.id}, label "${plan.label}")`,
    `  keep ${plural(summary.files, "file")} (${bytes(summary.bytes)})`,
    ...(summary.truncated ? ["  warning: the capture limit was reached; not every file would be kept"] : []),
    ...pathList("  skipped", summary.skipped.map((s) => `${s.path} — ${leftOutWords(s.reason)}`)).map((l) => `  ${l}`),
    ...pathList("  kept", plan.keep.map((k) => `${k.path} (${bytes(k.size)})`)).map((l) => `  ${l}`),
  ];
}

function snapshotPlanDetail(view) {
  const summary = view.plan.summary;
  return [
    `${plural(summary.files, "file")} (${bytes(summary.bytes)}) will be kept in ArkadianVault, the encrypted store on this computer.`,
    `${plural(summary.skipped.length, "file")} skipped.`,
    "Files that .gitignore names, and dependency and secret folders, are not kept and not counted.",
    ...(summary.truncated ? ["Warning: the capture limit was reached, so not every file is kept and this snapshot cannot be used to roll back."] : []),
    ...pathList("Skipped", summary.skipped.map((s) => `${s.path} — ${leftOutWords(s.reason)}`), MODAL_PATHS),
    `Plan ${view.plan.id}. The full list is in the ArkadianGuard output.`,
  ].join("\n");
}

function untouchedLines(untouched) {
  return untouched.map((u) => `${u.path} — ${leftOutWords(u.reason)}`);
}

function rollbackPlanLines(folder, preview) {
  const plan = preview.plan;
  return [
    `Rollback preview for ${folder} to snapshot ${plan.snapshot_id} (plan ${plan.id})`,
    `  allowed: ${preview.allowed ? "yes" : "no"}`,
    ...(preview.interrupted ? [`  an interrupted job is waiting: ${preview.interrupted.op_id ?? "unknown"} (restore point ${preview.interrupted.restore_point ?? "unknown"})`] : []),
    `  unchanged files: ${plan.unchanged}`,
    `  safety snapshot of the current files: ${plural(plan.safety_snapshot.files, "file")} (${bytes(plan.safety_snapshot.bytes)})`,
    ...pathList("create", plan.create).map((l) => `  ${l}`),
    ...pathList("overwrite", plan.overwrite).map((l) => `  ${l}`),
    ...pathList("delete", plan.delete).map((l) => `  ${l}`),
    ...pathList("not restored", untouchedLines(plan.untouched)).map((l) => `  ${l}`),
    ...pathList("not in the snapshot", plan.not_in_snapshot.map((s) => `${s.path} — ${leftOutWords(s.reason)}`)).map((l) => `  ${l}`),
  ];
}

function rollbackPlanDetail(preview) {
  const plan = preview.plan;
  return [
    `Files to create: ${plan.create.length} · overwrite: ${plan.overwrite.length} · delete: ${plan.delete.length}.`,
    `The files this rollback overwrites or deletes are kept first, in a safety snapshot of the folder (${plural(plan.safety_snapshot.files, "file")}).`,
    ...(plan.untouched.length > 0 ? [`Files that cannot be restored and stay as they are: ${plan.untouched.length}.`] : []),
    ...(plan.not_in_snapshot.length > 0 ? [`Files that the snapshot skipped, so they are not checked or changed: ${plan.not_in_snapshot.length}.`] : []),
    ...pathList("Delete", plan.delete, MODAL_PATHS),
    ...pathList("Overwrite", plan.overwrite, MODAL_PATHS),
    ...pathList("Create", plan.create, MODAL_PATHS),
    ...pathList("Not restored", untouchedLines(plan.untouched), MODAL_PATHS),
    `Plan ${plan.id}. The full list is in the ArkadianGuard output.`,
  ].join("\n");
}

function powershellLine(program, args) {
  const quoted = (word) => (/^[A-Za-z0-9_-]+$/.test(word) ? word : `'${word.replace(/['\u2018-\u201B]/g, "$&$&")}'`);
  return ["&", `'${program.replace(/['\u2018-\u201B]/g, "$&$&")}'`, ...args.map(quoted)].join(" ");
}

function nothingChanged(outcome) {
  const { change_set: changes, verdict } = outcome.report;
  return (
    changes.files === 0 &&
    changes.incomplete !== true &&
    (verdict.reductions ?? []).length === 0 &&
    verdict.color === "yellow" &&
    verdict.reasons.length === 1 &&
    verdict.reasons[0].source === "change-set" &&
    typeof verdict.reasons[0].path !== "string"
  );
}

function confirmable(outcome) {
  const hint = (outcome.hints ?? []).find((h) => h && h.kind === "acknowledge-critical");
  if (!hint) {
    return undefined;
  }
  const { reasons, items } = outcome.report.verdict;
  const red = reasons.filter((r) => r.color === "red");
  const onlyCritical = (p) => red.filter((r) => r.path === p).every((r) => r.check === "scope" && r.rule_id === "critical-file");
  const binary = (p) => [...reasons, ...(outcome.report.findings ?? [])].some((r) => r.path === p && r.rule_id === "binary-change");
  const unreadable = hint.paths.filter((p) => onlyCritical(p) && binary(p));
  const files = hint.paths
    .filter((p) => onlyCritical(p) && !binary(p))
    .map((p) => ({ path: p, change: changeText((items ?? []).find((i) => i && i.path === p)) }));
  return { id: hint.change_set_id, files, unreadable, done: [] };
}

function changeText(item) {
  const change = item && item.change ? item.change : {};
  return change.kind === "renamed" && typeof change.from === "string" ? `renamed from ${change.from}` : String(change.kind ?? "changed");
}

const GENERAL_LIMITS = [/^syntax of .+ was not checked \(this version checks only/, /^the project's tests or build were not run/, /^code logic cannot be checked — /, /^no online registry was queried — /];

function uncheckedLines(report) {
  const lines = [...(report.scope?.not_checked ?? [])];
  for (const f of report.findings ?? []) {
    if (f.check === "integrity" && f.rule_id === "note" && typeof f.message === "string" && !lines.includes(f.message)) {
      lines.unshift(f.message);
    }
  }
  const general = (line) => GENERAL_LIMITS.some((known) => known.test(line));
  return { all: lines, now: lines.filter((line) => !general(line)), never: lines.filter(general) };
}

function saysHowMany(text) {
  return / parts? (?:was|were) not checked this time/.test(text);
}

function notCheckedText(outcome, before = "") {
  const { now } = uncheckedLines(outcome.report);
  if (now.length === 0) {
    return "";
  }
  return saysHowMany(before)
    ? " What was not checked is listed in the ArkadianGuard output."
    : ` Not checked this time: ${now.length}, listed in the ArkadianGuard output.`;
}

function notCheckedFirst(outcome) {
  return uncheckedLines(outcome.report).now.length > 0 && outcome.report.verdict.color !== "red" ? "Not everything was checked · " : "";
}

function resultLine(verdict, summary, unread) {
  const left = unread > 0 && !saysHowMany(summary) ? ` · not checked this time: ${unread}, listed above` : "";
  return `  result: ${verdict.color.toUpperCase()} — ${summary}${left}`;
}

function verdictText(outcome, critical) {
  const { verdict } = outcome.report;
  const reasons = verdict.reasons.length > 0 ? ` (${plural(verdict.reasons.length, "reason")} in the ArkadianGuard output)` : "";
  return `${verdict.color.toUpperCase()} — ${summaryWords(verdict, waitingReasons(verdict, critical), uncheckedLines(outcome.report).now.length)}${reasons}.`;
}

function waitingReasons(verdict, critical) {
  return critical ? verdict.reasons.filter((r) => r.color === "red" && critical.files.some((f) => f.path === r.path)).length : 0;
}

function criticalText(critical) {
  if (!critical || critical.files.length === 0) {
    return "";
  }
  const names = critical.files.slice(0, NAMED_FILES).map((f) => f.path);
  const more = critical.files.length - names.length;
  return ` Important files, such as package lists, scripts and settings, stay red until you have read their change and pressed "${CONFIRM_FILES}": ${names.join(", ")}${more > 0 ? ` and ${more} more` : ""}.`;
}

function hintText(hint, critical) {
  if (hint && hint.kind === "no-scope") {
    return "no place was named where changes were expected, so every change counts as unexpected";
  }
  if (hint && hint.kind === "acknowledge-critical") {
    const ready = critical ? critical.files.map((f) => f.path) : [];
    const binary = critical ? critical.unreadable : [];
    const rest = hint.paths.filter((p) => !ready.includes(p) && !binary.includes(p));
    return [
      ...(ready.length > 0
        ? [
            `open each of these files and read its change yourself (in a Git project the Source Control view shows it), then press "${CONFIRM_FILES}" on the ArkadianGuard message; if the message is gone, run the check again. They stay red until then: ${ready.join(", ")}`,
          ]
        : []),
      ...(rest.length > 0
        ? [`these files cannot be confirmed yet, because they are red for another reason too: take care of that first, or undo the change: ${rest.join(", ")}`]
        : []),
      ...(binary.length > 0
        ? [`these files cannot be read as text, so they stay red: check where they came from, or undo the change: ${binary.join(", ")}`]
        : []),
    ].join(" · ");
  }
  return hint && typeof hint.kind === "string" ? hint.kind : "see the CLI";
}

function where(folder, reason) {
  if (typeof reason.path !== "string") {
    return "(no file)";
  }
  const file = path.join(folder, ...reason.path.split("/"));
  return Number.isInteger(reason.line) ? `${file}:${reason.line}` : file;
}

function sameFinding(a, b) {
  return a.check === b.check && a.rule_id === b.rule_id && (a.path ?? null) === (b.path ?? null) && (a.line ?? null) === (b.line ?? null);
}

function checkCounts(check, reasons, extra, unread) {
  const counted = reasons.filter((r) => r.source === "finding" && r.check === check.check).length;
  const mine = extra.filter((f) => f.check === check.check);
  const listed = mine.filter((f) => unread.all.includes(f.message)).length;
  const under = (title, lines) => {
    const found = mine.filter((f) => lines.includes(f.message)).length;
    return found > 0 ? [`${plural(found, "part")} not checked, listed under "${title}"`] : [];
  };
  const parts = [
    ...(counted > 0 ? [`${plural(counted, "reason")} above`] : []),
    ...(mine.length > listed ? [`${plural(mine.length - listed, "note")} below`] : []),
    ...under(NOT_THIS_TIME, unread.now),
    ...under(NEVER, unread.never),
  ];
  return parts.length > 0 ? parts.join(" · ") : "nothing found";
}

function nameIn(line, items) {
  return (items ?? []).find((i) => i && typeof i.path === "string" && i.path !== "" && line.startsWith(`${i.path} `))?.path ?? "";
}

function checkedLines(verdict, findings, unread) {
  const extra = findings.filter((f) => !verdict.reasons.some((r) => sameFinding(r, f)));
  const lines = ["  What was checked:"];
  for (const check of verdict.checks) {
    const state = check.state && typeof check.state === "object" ? check.state : {};
    const why = state.reason ?? state.error;
    lines.push(
      state.status === "completed"
        ? `    ${checkName(check.check)}: ${checkCounts(check, verdict.reasons, extra, unread)}`
        : `    ${checkName(check.check)}: ${state.status ?? "unknown"}${why ? ` (${plain(why)})` : ""}`,
    );
  }
  const notes = extra.filter((f) => typeof f.message === "string" && !unread.all.includes(f.message));
  if (notes.length > 0) {
    lines.push("  Notes (they do not change the color):");
    lines.push(...notes.map((f) => `    ${typeof f.path === "string" && !f.message.startsWith(f.path) ? `${f.path}: ` : ""}${reasonWords(f)}`));
  }
  return lines;
}

function checkLines(folder, snapshotId, outcome, places) {
  const report = outcome.report;
  const verdict = report.verdict;
  const critical = confirmable(outcome);
  const unread = uncheckedLines(report);
  const nameOf = (line) => (report.findings ?? []).find((f) => typeof f.path === "string" && f.path !== "" && line.startsWith(`${f.path}:`))?.path ?? "";
  const context = (reason) => {
    const change = (verdict.items ?? []).find((i) => i && i.path === reason.path)?.change;
    return {
      from: change && change.kind === "renamed" && typeof change.from === "string" ? change.from : undefined,
      confirmable: critical !== undefined && critical.files.some((f) => f.path === reason.path),
    };
  };
  const unchanged = nothingChanged(outcome);
  const summary = summaryWords(verdict, waitingReasons(verdict, critical), unread.now.length);
  const lines = [`Check of ${folder} since snapshot ${snapshotId}`, `  changes expected: ${places}`, `  ${report.release_status}`];
  if (unchanged) {
    lines.push("  result: no change found in the files it can read, so there was nothing to check");
  } else {
    lines.push(
      `  verdict: ${verdict.color.toUpperCase()} — ${summary}`,
      `  changed: ${plural(report.change_set.files, "file")}, +${report.change_set.lines_added} -${report.change_set.lines_removed} lines${report.change_set.incomplete ? " (incomplete: some changes may be missing)" : ""}`,
      verdict.reasons.length === 0 ? "  reasons: none" : `  reasons (${verdict.reasons.length}):`,
    );
    for (const reason of verdict.reasons) {
      const found = typeof reason.check === "string" && reason.check !== "scope" && reason.source === "finding" ? ` (found by: ${checkName(reason.check)})` : "";
      const empty = reason.source === "change-set" && report.change_set.files === 0 && typeof reason.path !== "string";
      lines.push(`    [${reason.color}] ${where(folder, reason)} — ${empty ? "no change found in the files that can be read" : reasonWords(reason, context(reason))}${found}`);
    }
    lines.push(...checkedLines(verdict, report.findings ?? [], unread));
  }
  for (const [title, list] of [
    [NOT_THIS_TIME, unread.now],
    [NEVER, unread.never],
  ]) {
    if (list.length > 0) {
      lines.push(`  ${title} (${list.length}):`, ...list.map((line) => `    ${plain(line, nameOf(line))}`));
    }
  }
  for (const note of verdict.notes ?? []) {
    lines.push(`  note: ${plain(note, nameIn(note, verdict.items))}`);
  }
  for (const warning of outcome.warnings ?? []) {
    lines.push(`  warning: ${plain(warning)}`);
  }
  for (const hint of outcome.hints ?? []) {
    lines.push(`  hint: ${hintText(hint, critical)}`);
  }
  if (places !== WHOLE_TEXT && verdict.reasons.some((r) => r.check === "scope" && ["out-of-scope", "blocked", "required-extension"].includes(r.rule_id))) {
    lines.push("  hint: if a change outside the expected places was meant, run the check again and name that place too, for a moved file both places");
  }
  if (!unchanged) {
    lines.push(`  ${report.disclaimer}`, resultLine(verdict, summary, unread.now.length));
  }
  return lines;
}

module.exports = {
  CONFIRM_FILES,
  verdictText,
  bytes,
  when,
  snapshotItems,
  snapshotPlanLines,
  snapshotPlanDetail,
  rollbackPlanLines,
  rollbackPlanDetail,
  checkLines,
  powershellLine,
  nothingChanged,
  confirmable,
  criticalText,
  notCheckedText,
  notCheckedFirst,
  secretHint,
  notKeptText,
  warningText,
};
