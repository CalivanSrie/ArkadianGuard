"use strict";

const path = require("node:path");

const SECTION = "arkguard";
const CLI_PATH_KEY = "cliPath";
const NATIVE_FOLDER = "native";
const WASM_FILE = "arkguard_wasm.wasm";
const LOADER_FILE = "arkguard-engine.mjs";
const ENGINE_MAX_INPUT_BYTES = 4 * 1024 * 1024;
const ENGINE_REQUEST_MARGIN_BYTES = 256;
const READ_TIMEOUT_MS = 120 * 1000;
const WORK_TIMEOUT_MS = 10 * 60 * 1000;
const WRITE_TIMEOUT_MS = 30 * 60 * 1000;
const TERMS_TIMEOUT_MS = 60 * 60 * 1000;
const MAX_OUTPUT_BYTES = 16 * 1024 * 1024;
const MAX_STDERR_BYTES = 64 * 1024;
const SCAN_DEBOUNCE_MS = 400;
const SCAN_MAX_WAIT_MS = 2_000;
const SCAN_LEVEL = "strict";
const DATA_LEVEL = "data";
const DATA_EXTENSIONS = new Set([
  "txt", "text", "log", "md", "markdown", "rst", "adoc", "ini", "cfg", "conf", "config", "cnf",
  "properties", "env", "yaml", "yml", "toml", "json", "jsonc", "json5", "tfvars", "csv", "tsv",
]);
const DATA_LANGUAGES = new Set(["plaintext", "markdown", "log", "ini", "properties", "dotenv", "yaml", "toml", "json", "jsonc"]);
const COPY_LEVEL = "report";
const ID_PATTERN = /^[0-9a-f]{16}$/;

class SettingError extends Error {
  constructor(message) {
    super(message);
    this.name = "SettingError";
  }
}

function programName(platform) {
  return platform === "win32" ? "arkguard.exe" : "arkguard";
}

function defaultCliPath(extensionPath, platform = process.platform) {
  return path.join(extensionPath, NATIVE_FOLDER, programName(platform));
}

function enginePaths(extensionPath) {
  const root = path.resolve(extensionPath);
  return {
    root,
    loader: path.join(root, NATIVE_FOLDER, LOADER_FILE),
    wasm: path.join(root, NATIVE_FOLDER, WASM_FILE),
  };
}

function scanLevelFor({ scheme, name, languageId }) {
  if (scheme !== "file") {
    return scheme === "untitled" && DATA_LANGUAGES.has(languageId) ? DATA_LEVEL : SCAN_LEVEL;
  }
  const base = String(name ?? "").split(/[\\/]/).pop().replace(/[ .]+$/, "").toLowerCase();
  const dot = base.lastIndexOf(".");
  return base.startsWith(".env.") || (dot >= 0 && DATA_EXTENSIONS.has(base.slice(dot + 1))) ? DATA_LEVEL : SCAN_LEVEL;
}

function checkWindowsPath(chosen) {
  if (/^[\\/]{2}/.test(chosen)) {
    throw new SettingError(
      `the setting arkguard.cliPath must be a path on a drive of this computer, like C:\\Tools\\arkguard.exe, not a network (UNC) path "${chosen}"`,
    );
  }
  if (!/^[A-Za-z]:[\\/]/.test(chosen)) {
    throw new SettingError(
      `the setting arkguard.cliPath must be a full path that starts with a drive letter, like C:\\Tools\\arkguard.exe, not "${chosen}"`,
    );
  }
}

function resolveCliPath(vscode, extensionPath, platform = process.platform) {
  const inspected = vscode.workspace.getConfiguration(SECTION).inspect(CLI_PATH_KEY);
  const chosen = inspected ? inspected.globalValue : undefined;
  if (chosen === undefined || chosen === null || chosen === "") {
    return defaultCliPath(extensionPath, platform);
  }
  if (typeof chosen !== "string") {
    throw new SettingError("the setting arkguard.cliPath must be text: the full path of the arkguard program");
  }
  if (platform === "win32") {
    checkWindowsPath(chosen);
    return chosen;
  }
  if (!path.isAbsolute(chosen)) {
    throw new SettingError(`the setting arkguard.cliPath must be a full path, not "${chosen}"`);
  }
  return chosen;
}

module.exports = {
  SECTION,
  CLI_PATH_KEY,
  NATIVE_FOLDER,
  WASM_FILE,
  LOADER_FILE,
  ENGINE_MAX_INPUT_BYTES,
  ENGINE_REQUEST_MARGIN_BYTES,
  READ_TIMEOUT_MS,
  WORK_TIMEOUT_MS,
  WRITE_TIMEOUT_MS,
  TERMS_TIMEOUT_MS,
  MAX_OUTPUT_BYTES,
  MAX_STDERR_BYTES,
  SCAN_DEBOUNCE_MS,
  SCAN_MAX_WAIT_MS,
  SCAN_LEVEL,
  DATA_LEVEL,
  DATA_EXTENSIONS,
  scanLevelFor,
  COPY_LEVEL,
  ID_PATTERN,
  SettingError,
  defaultCliPath,
  enginePaths,
  resolveCliPath,
};
