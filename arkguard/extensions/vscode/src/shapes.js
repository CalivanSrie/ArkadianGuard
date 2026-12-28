"use strict";

const { CliError } = require("./cli");
const { ID_PATTERN } = require("./settings");

const COLORS = ["green", "yellow", "red"];
const COLOR_EXIT = { green: 0, yellow: 1, red: 2 };

function fail(what) {
  return new CliError("invalid-json", `the arkguard program's answer has an unexpected shape (${what})`);
}

function need(condition, what) {
  if (!condition) {
    throw fail(what);
  }
}

function isObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function isId(value) {
  return typeof value === "string" && ID_PATTERN.test(value);
}

function isCount(value) {
  return Number.isInteger(value) && value >= 0;
}

function allStrings(value) {
  return Array.isArray(value) && value.every((v) => typeof v === "string");
}

function allPathed(value) {
  return Array.isArray(value) && value.every((v) => isObject(v) && typeof v.path === "string");
}

function snapshotList(body) {
  need(Array.isArray(body.snapshots), "snapshots");
  for (const s of body.snapshots) {
    need(isObject(s) && isId(s.id), "snapshot id");
    need(typeof s.label === "string" && isCount(s.files), "snapshot label or files");
  }
  need(body.interrupted === null || isObject(body.interrupted), "interrupted");
  return body;
}

function capture(summary) {
  need(isObject(summary) && isCount(summary.files) && isCount(summary.bytes), "capture summary");
  need(typeof summary.truncated === "boolean" && allPathed(summary.skipped), "capture summary");
}

function createPlan(body) {
  need(isObject(body.plan) && isId(body.plan.id), "plan id");
  need(typeof body.plan.label === "string" && allPathed(body.plan.keep), "plan files");
  capture(body.plan.summary);
  return body;
}

function created(body) {
  need(isObject(body.snapshot) && isId(body.snapshot.id), "snapshot");
  need(isCount(body.snapshot.files) && isCount(body.snapshot.excluded), "snapshot files");
  need(typeof body.snapshot.truncated === "boolean", "snapshot files");
  need(allStrings(body.warnings), "warnings");
  return body;
}

function rollbackPreview(body, exitCode) {
  const plan = body.plan;
  need(isObject(plan) && isId(plan.id) && isId(plan.snapshot_id), "plan id");
  need(allStrings(plan.create) && allStrings(plan.overwrite) && allStrings(plan.delete), "plan files");
  need(isCount(plan.unchanged) && allPathed(plan.untouched) && allPathed(plan.not_in_snapshot), "plan files");
  capture(plan.safety_snapshot);
  need(typeof body.allowed === "boolean", "allowed");
  need(body.interrupted === null || isObject(body.interrupted), "interrupted");
  if ((exitCode === 0) !== body.allowed) {
    throw new CliError(
      "invalid-json",
      `the arkguard program's rollback preview (allowed: ${body.allowed}) does not match its exit code (${exitCode}) — nothing is rolled back`,
      { exitCode },
    );
  }
  return body;
}

function rollbackOutcome(body) {
  const outcome = body.outcome;
  need(isObject(outcome) && isCount(outcome.written) && isCount(outcome.deleted), "outcome");
  need(outcome.safety_snapshot === null || isId(outcome.safety_snapshot), "safety snapshot");
  need(allPathed(outcome.failures) && allPathed(outcome.untouched), "outcome files");
  need(outcome.failures.every((f) => typeof f.detail === "string"), "failure detail");
  need(allStrings(body.warnings), "warnings");
  return body;
}

function rollbackExit(body, exitCode) {
  const outcome = body.outcome;
  const complete = outcome.failures.length === 0 && outcome.untouched.length === 0;
  if ((exitCode === 0) !== complete) {
    throw new CliError(
      "invalid-json",
      `the arkguard program's rollback result (${outcome.failures.length} failed, ${outcome.untouched.length} not restored) does not match its exit code (${exitCode}) — the folder's state is unknown; see the ArkadianGuard output`,
      { exitCode },
    );
  }
  return body;
}

function checkOutcome(body, exitCode) {
  const report = body.report;
  need(allStrings(body.warnings), "warnings");
  need(isObject(report) && isObject(report.verdict), "report");
  const verdict = report.verdict;
  need(COLORS.includes(verdict.color), "verdict color");
  need(typeof verdict.summary === "string" && typeof verdict.decision === "string", "verdict");
  need(Array.isArray(verdict.reasons) && verdict.reasons.every((r) => isObject(r) && typeof r.message === "string"), "reasons");
  need(Array.isArray(verdict.checks) && verdict.checks.every(isObject), "checks");
  need(report.scope === undefined || report.scope.not_checked === undefined || allStrings(report.scope.not_checked), "not checked");
  need(report.findings === undefined || (Array.isArray(report.findings) && report.findings.every(isObject)), "findings");
  need(body.hints === undefined || Array.isArray(body.hints), "hints");
  for (const hint of body.hints ?? []) {
    need(!isObject(hint) || hint.kind !== "acknowledge-critical" || (isId(hint.change_set_id) && allStrings(hint.paths)), "hints");
  }
  need(isObject(report.change_set) && typeof report.release_status === "string", "report");
  if (COLOR_EXIT[verdict.color] !== exitCode) {
    throw new CliError(
      "invalid-json",
      `the arkguard program's verdict (${verdict.color}) does not match its exit code (${exitCode}) — nothing is shown as checked`,
      { exitCode },
    );
  }
  return body;
}

function termsDone(body) {
  need(body.terms === "done-now" || body.terms === "done-before", "terms");
  return body;
}

module.exports = { isObject, isId, termsDone, snapshotList, createPlan, created, rollbackPreview, rollbackOutcome, rollbackExit, checkOutcome };
