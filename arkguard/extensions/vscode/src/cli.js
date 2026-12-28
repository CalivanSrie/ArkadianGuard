"use strict";

const childProcess = require("node:child_process");
const { MAX_OUTPUT_BYTES, MAX_STDERR_BYTES, READ_TIMEOUT_MS } = require("./settings");

const EXIT_USAGE = 64;
const EXIT_REFUSED = 77;
const TERMS_PREFIX = "Terms of Use";
const TERMS_KIND = "terms";
const OLD_TERMS_KIND = "refused";
const PLATFORM_KIND = "platform";
const CHILD_ENV_KEYS = [
  "SystemRoot",
  "windir",
  "TEMP",
  "TMP",
  "TMPDIR",
  "USERPROFILE",
  "USERNAME",
  "HOME",
  "LOCALAPPDATA",
  "APPDATA",
  "ARKGUARD_HOME",
  "ARKGUARD_NO_WINDOW",
  "CI",
  "XDG_CONFIG_HOME",
  "GIT_CONFIG_GLOBAL",
  "GIT_CONFIG_SYSTEM",
  "CDPATH",
  "PATHEXT",
  "RIPGREP_CONFIG_PATH",
  "LANG",
  "LC_ALL",
];
const UNKNOWN_WRITE =
  '. It may have changed files: run "arkguard snapshot recover" in your own terminal to see what is left and clean it up';

class CliError extends Error {
  constructor(kind, message, details = {}) {
    super(message);
    this.name = "CliError";
    this.kind = kind;
    this.exitCode = details.exitCode;
    this.stderr = details.stderr ?? "";
    this.programMessage = details.programMessage;
    this.hasTermsWindow = details.hasTermsWindow === true;
  }
}

function seconds(ms) {
  return Math.round(ms / 100) / 10;
}

const WINDOWS_ADDED_ENV_KEYS = [
  "HOMEDRIVE",
  "HOMEPATH",
  "LOGONSERVER",
  "PATH",
  "SYSTEMDRIVE",
  "SYSTEMROOT",
  "TEMP",
  "USERDOMAIN",
  "USERNAME",
  "USERPROFILE",
  "WINDIR",
];

function windowsPath(source) {
  const root = source.SystemRoot ?? source.SYSTEMROOT ?? source.windir ?? source.WINDIR;
  return typeof root === "string" && /^[A-Za-z]:\\[^;]*$/.test(root) ? `${root.replace(/\\+$/, "")}\\System32` : "";
}

function childEnv(source = process.env, platform = process.platform) {
  const env = {};
  for (const key of CHILD_ENV_KEYS) {
    const value = source[key];
    if (typeof value === "string") {
      env[key] = value;
    }
  }
  if (platform === "win32") {
    env.PATH = windowsPath(source);
  }
  return env;
}

function runCli({
  program,
  prefixArgs = [],
  args,
  cwd,
  timeoutMs = READ_TIMEOUT_MS,
  maxOutputBytes = MAX_OUTPUT_BYTES,
  maxStderrBytes = MAX_STDERR_BYTES,
  writes = false,
  sourceEnv = process.env,
}) {
  if (!Array.isArray(args) || args.some((a) => typeof a !== "string")) {
    return Promise.reject(new CliError("usage", "the arguments for the arkguard program must be a list of text"));
  }
  return new Promise((resolve, reject) => {
    let child;
    try {
      child = childProcess.spawn(program, [...prefixArgs, ...args], {
        cwd,
        env: childEnv(sourceEnv),
        shell: false,
        windowsHide: true,
        stdio: ["ignore", "pipe", "pipe"],
      });
    } catch (error) {
      reject(new CliError("spawn", `the arkguard program could not be started (${error.message})`));
      return;
    }
    const out = [];
    let outBytes = 0;
    const err = [];
    let errBytes = 0;
    let failure = null;
    let settled = false;
    const finish = (fn) => {
      if (!settled) {
        settled = true;
        clearTimeout(timer);
        fn();
      }
    };
    const stop = (error) => {
      if (failure === null) {
        failure = error;
        child.kill("SIGKILL");
      }
    };
    const timer = setTimeout(() => {
      stop(
        new CliError(
          "timeout",
          `the arkguard program did not finish within ${seconds(timeoutMs)} s and was stopped — its result is unknown${writes ? UNKNOWN_WRITE : ""}`,
        ),
      );
    }, timeoutMs);
    child.stdout.on("data", (chunk) => {
      if (failure !== null) {
        return;
      }
      outBytes += chunk.length;
      if (outBytes > maxOutputBytes) {
        stop(
          new CliError(
            "too-large",
            `the arkguard program wrote more than ${maxOutputBytes} bytes and was stopped — its result is unknown${writes ? UNKNOWN_WRITE : ""}`,
          ),
        );
        return;
      }
      out.push(chunk);
    });
    child.stderr.on("data", (chunk) => {
      if (errBytes < maxStderrBytes) {
        const room = maxStderrBytes - errBytes;
        err.push(chunk.subarray(0, room));
        errBytes += Math.min(room, chunk.length);
      }
    });
    child.on("error", (error) => {
      const kind = error.code === "ENOENT" ? "not-found" : "spawn";
      const message =
        kind === "not-found"
          ? `the arkguard program was not found at ${program}`
          : `the arkguard program could not be started (${error.message})`;
      finish(() => reject(new CliError(kind, message)));
    });
    child.on("close", (code, signal) => {
      const stderr = Buffer.concat(err).toString("utf8");
      finish(() => {
        if (failure !== null) {
          failure.stderr = stderr;
          reject(failure);
          return;
        }
        if (code === null) {
          reject(new CliError("stopped", `the arkguard program was stopped (${signal})`, { stderr }));
          return;
        }
        resolve({ code, stdout: Buffer.concat(out), stderr });
      });
    });
  });
}

function parseBody(stdout, exitCode, stderr) {
  let text;
  try {
    text = new TextDecoder("utf-8", { fatal: true }).decode(stdout);
  } catch {
    throw new CliError("invalid-json", `the arkguard program wrote output that is not UTF-8 text (exit ${exitCode})`, {
      exitCode,
      stderr,
    });
  }
  if (text.trim() === "") {
    throw new CliError("no-output", `the arkguard program wrote no JSON answer (exit ${exitCode})`, {
      exitCode,
      stderr,
    });
  }
  let body;
  try {
    body = JSON.parse(text);
  } catch (error) {
    throw new CliError("invalid-json", `the arkguard program's answer is not valid JSON (exit ${exitCode}: ${error.message})`, {
      exitCode,
      stderr,
    });
  }
  if (body === null || typeof body !== "object" || Array.isArray(body)) {
    throw new CliError("invalid-json", `the arkguard program's answer is not a JSON object (exit ${exitCode})`, {
      exitCode,
      stderr,
    });
  }
  return body;
}

function isTermsRefusal(error, exitCode) {
  if (exitCode !== EXIT_REFUSED) {
    return false;
  }
  if (error.kind === TERMS_KIND) {
    return true;
  }
  return error.kind === OLD_TERMS_KIND && typeof error.message === "string" && error.message.startsWith(TERMS_PREFIX);
}

function errorFromBody(body, exitCode, stderr, program) {
  const error = body.error;
  if (error === undefined) {
    return null;
  }
  if (error === null || typeof error !== "object" || typeof error.message !== "string") {
    return new CliError("invalid-json", `the arkguard program reported an error in an unknown shape (exit ${exitCode})`, {
      exitCode,
      stderr,
    });
  }
  if (isTermsRefusal(error, exitCode)) {
    return new CliError(
      "terms",
      `${error.message}. Run "arkguard license" in your own terminal to read the terms; this extension never accepts them for you. "arkguard" stands for the full path: ${program}`,
      { exitCode, stderr, programMessage: error.message, hasTermsWindow: error.kind === TERMS_KIND },
    );
  }
  if (exitCode === EXIT_REFUSED && error.kind === PLATFORM_KIND) {
    return new CliError("platform", error.message, { exitCode, stderr });
  }
  const kind = typeof error.kind === "string" ? error.kind : "unknown";
  return new CliError("cli", `${error.message} (${kind}, exit ${exitCode})`, { exitCode, stderr });
}

async function callCli(options, okExits) {
  const { code, stdout, stderr } = await runCli(options);
  const body = parseBody(stdout, code, stderr);
  const refusal = errorFromBody(body, code, stderr, options.program);
  if (refusal !== null) {
    throw refusal;
  }
  if (!okExits.includes(code)) {
    throw new CliError("unexpected-exit", `the arkguard program ended with exit ${code}, which this command does not expect`, {
      exitCode: code,
      stderr,
    });
  }
  return { code, body, stderr };
}

module.exports = { CliError, EXIT_USAGE, EXIT_REFUSED, CHILD_ENV_KEYS, WINDOWS_ADDED_ENV_KEYS, childEnv, runCli, callCli, parseBody, isTermsRefusal };
