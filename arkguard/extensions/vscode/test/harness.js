"use strict";

const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { createFakeVscode, freshExtension } = require("./fake-vscode");

const EXTENSION_DIR = path.resolve(__dirname, "..");
const ARKGUARD_ROOT = path.resolve(EXTENSION_DIR, "..", "..");
const FAKE_CLI = path.join(__dirname, "fake-arkguard.js");
const BUILT_ENGINE = {
  loader: path.join(ARKGUARD_ROOT, "extensions", "engine", "arkguard-engine.mjs"),
  wasm: process.env.ARKGUARD_WASM ?? path.join(ARKGUARD_ROOT, "target", "wasm32-unknown-unknown", "release", "arkguard_wasm.wasm"),
};
const REAL_ENGINE = installedEngine();

function installedEngine() {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "arkguard-ext-install-"));
  process.on("exit", () => fs.rmSync(root, { recursive: true, force: true }));
  const native = path.join(root, "native");
  fs.mkdirSync(native);
  const installed = { root, loader: path.join(native, "arkguard-engine.mjs"), wasm: path.join(native, "arkguard_wasm.wasm") };
  fs.copyFileSync(BUILT_ENGINE.loader, installed.loader);
  if (fs.existsSync(BUILT_ENGINE.wasm)) {
    fs.copyFileSync(BUILT_ENGINE.wasm, installed.wasm);
  }
  return installed;
}
const SNAP_A = "0123456789abcdef";
const SNAP_B = "fedcba9876543210";
const PLAN_ID = "aaaabbbbccccdddd";
const SECRET = "AKIAARKGUARDFAKE0001";

function tempDir(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function snapshotList(ids = [SNAP_A, SNAP_B]) {
  return {
    workspace_id: "ws",
    snapshots: ids.map((id, i) => ({
      id,
      created_unix_ms: 1765000000000 + i,
      reason: "manual",
      label: `label ${i}`,
      state: "open",
      files: 3,
      excluded: 0,
      truncated: false,
    })),
    incomplete: [],
    interrupted: null,
  };
}

function capture(files = 2) {
  return { files, bytes: 2048, skipped: [{ path: ".env", reason: { kind: "sensitive", rule_id: "dotenv" } }], truncated: false };
}

function createPlan(id = PLAN_ID) {
  return {
    workspace_id: "ws",
    plan: { id, label: "manual", keep: [{ path: "src/a.js", size: 10 }, { path: "src/b.js", size: 20 }], summary: capture() },
  };
}

function created() {
  return {
    workspace_id: "ws",
    snapshot: { id: SNAP_A, created_unix_ms: 1, reason: "manual", label: "manual", state: "open", files: 2, excluded: 1, truncated: false },
    warnings: [],
  };
}

function rollbackPreview({ allowed = true, empty = false, id = PLAN_ID } = {}) {
  return {
    workspace_id: "ws",
    plan: {
      id,
      snapshot_id: SNAP_A,
      create: empty ? [] : ["src/new.js"],
      overwrite: empty ? [] : ["src/a.js"],
      delete: empty ? [] : ["src/ai-added.js"],
      unchanged: 4,
      untouched: [],
      not_in_snapshot: [],
      safety_snapshot: capture(5),
    },
    interrupted: allowed ? null : { op: "rollback", op_id: "op1", restore_point: SNAP_B, target: null, started_unix_ms: 1, files: [] },
    allowed,
  };
}

function rollbackOutcome({ failures = [] } = {}) {
  return {
    workspace_id: "ws",
    snapshot_id: SNAP_A,
    outcome: { safety_snapshot: SNAP_B, written: 2, deleted: 1, failures, untouched: [] },
    warnings: [],
  };
}

function checkBody(color = "red") {
  return {
    workspace_id: "ws",
    report: {
      tool: "ArkadianGuard",
      engine_version: "0.9.1-alpha.1",
      release_status: "Pre-release / Non-official",
      disclaimer: "No warranty.",
      change_set: { id: "cs1", source: {}, files: 2, lines_added: 5, lines_removed: 1, incomplete: false, invalid_sections: 0 },
      verdict: {
        change_set_id: "cs1",
        color,
        decision: color === "red" ? "deny" : color === "yellow" ? "ask" : "allow",
        summary: `${color} summary`,
        reasons: [
          { color, source: "finding", check: "secrets", rule_id: "aws-access-key-id", path: "src/config.js", line: 7, message: "secret found", adjusted_from: null, event: null },
          { color: "yellow", source: "check", check: "deps", rule_id: null, path: null, line: null, message: "deps check skipped", adjusted_from: null, event: null },
        ],
        items: [],
        checks: [
          { check: "secrets", required: true, state: { status: "completed" }, rules_version: 3, findings: 1 },
          { check: "deps", required: false, state: { status: "skipped", reason: "no lock file" }, rules_version: null, findings: 0 },
        ],
        info_findings: 0,
        policy_hash: "h",
        reductions: [],
        notes: [],
      },
      findings: [],
      scope: {},
      disclosure: [],
      workspace: null,
    },
    policy_track: null,
    hints: [],
    warnings: [],
  };
}

const TERMS = {
  exit: 77,
  json: { error: { kind: "terms", message: "Terms of Use: not accepted yet — read and accept them before use: arkguard license" } },
};

const PLATFORM = {
  exit: 77,
  json: {
    error: {
      kind: "platform",
      message:
        "ArkadianGuard's program runs on Windows only for now — on macOS and Linux use the browser extension or the VS Code extension's in-editor scan, which work without this program",
    },
  },
};

const OLD_TERMS = {
  exit: 77,
  json: { error: { kind: "refused", message: "Terms of Use: not accepted yet — read and accept them before use: arkguard license" } },
};

function setup({ trusted = true, plan = [], settings = {}, engine, enginePaths, timeouts, folders, platform = "win32" } = {}) {
  const dir = tempDir("arkguard-vsc-");
  const workspace = path.join(dir, "work space & $(echo pwned); x");
  fs.mkdirSync(workspace);
  const record = path.join(dir, "record.jsonl");
  const planFile = path.join(dir, "plan.json");
  fs.writeFileSync(record, "");
  fs.writeFileSync(planFile, JSON.stringify(plan));
  const { vscode, control } = createFakeVscode({ trusted, folders: folders ?? [workspace], settings });
  const extension = freshExtension(vscode);
  const context = { extensionPath: EXTENSION_DIR, subscriptions: [] };
  const api = extension.activateWith(context, {
    program: () => ({ program: process.execPath, prefixArgs: [FAKE_CLI, record, planFile] }),
    enginePaths: enginePaths ?? REAL_ENGINE,
    engine,
    debounceMs: 1,
    timeouts,
    platform,
  });
  return {
    vscode,
    control,
    api,
    extension,
    context,
    workspace,
    setPlan: (rules) => fs.writeFileSync(planFile, JSON.stringify(rules)),
    records: () =>
      fs
        .readFileSync(record, "utf8")
        .split("\n")
        .filter((l) => l.trim() !== "")
        .map((l) => JSON.parse(l)),
    run: (id) => control.handlers.get(id)(),
    cleanup: () => {
      for (const d of context.subscriptions) {
        if (d && typeof d.dispose === "function") {
          d.dispose();
        }
      }
      fs.rmSync(dir, { recursive: true, force: true });
    },
  };
}

module.exports = {
  setup,
  tempDir,
  snapshotList,
  createPlan,
  created,
  rollbackPreview,
  rollbackOutcome,
  checkBody,
  TERMS,
  OLD_TERMS,
  PLATFORM,
  SNAP_A,
  SNAP_B,
  PLAN_ID,
  SECRET,
  FAKE_CLI,
  REAL_ENGINE,
  BUILT_ENGINE,
  EXTENSION_DIR,
  ARKGUARD_ROOT,
};
