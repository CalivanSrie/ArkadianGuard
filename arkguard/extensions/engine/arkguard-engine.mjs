export const ABI_VERSION = 1;
export const MAX_INPUT_BYTES = 4 * 1024 * 1024;
export const LEVELS = Object.freeze(["strict", "data", "loose", "report"]);

export class EngineError extends Error {
  constructor(message, kind) {
    super(message);
    this.name = "EngineError";
    this.kind = kind;
  }
}

const encoder = new TextEncoder();
const decoder = new TextDecoder("utf-8", { fatal: true });

function checkExports(exports) {
  for (const name of ["memory", "ark_alloc", "ark_free", "ark_call"]) {
    const want = name === "memory" ? "object" : "function";
    if (typeof exports?.[name] !== want) {
      throw new EngineError(`the engine file has no ${name} — it is not the ArkadianGuard engine`, "load");
    }
  }
  return exports;
}

function describe(value) {
  if (typeof value === "string") {
    return value;
  }
  try {
    return JSON.stringify(value) ?? String(value);
  } catch {
    return String(value);
  }
}

function callOnce(exports, request) {
  let json;
  try {
    json = JSON.stringify(request);
  } catch {
    throw new EngineError("the request could not be written as JSON — nothing was checked", "usage");
  }
  const input = encoder.encode(json);
  if (input.length > MAX_INPUT_BYTES) {
    throw new EngineError(
      `the request is ${input.length} bytes, over the limit of ${MAX_INPUT_BYTES} — nothing was checked`,
      "too-large",
    );
  }
  const inPtr = exports.ark_alloc(input.length);
  if (inPtr === 0) {
    throw new EngineError("the engine could not reserve memory — nothing was checked", "memory");
  }
  new Uint8Array(exports.memory.buffer, inPtr, input.length).set(input);
  const packed = exports.ark_call(inPtr, input.length);
  exports.ark_free(inPtr, input.length);
  if (packed === 0n) {
    throw new EngineError("the engine could not write its answer — nothing was checked", "memory");
  }
  const outPtr = Number(packed >> 32n);
  const outLen = Number(packed & 0xffffffffn);
  let text;
  try {
    text = decoder.decode(new Uint8Array(exports.memory.buffer, outPtr, outLen).slice());
  } finally {
    exports.ark_free(outPtr, outLen);
  }
  let answer;
  try {
    answer = JSON.parse(text);
  } catch {
    throw new EngineError("the engine answered with something that is not JSON — nothing was checked", "stopped");
  }
  if (answer?.ok !== true) {
    throw new EngineError(describe(answer?.error ?? "the engine refused the request"), "refused");
  }
  return answer;
}

export function createEngine(instantiate) {
  let exports = null;
  let calls = Promise.resolve();
  async function run(request) {
    if (exports === null) {
      exports = checkExports(await instantiate());
    }
    try {
      return callOnce(exports, request);
    } catch (error) {
      if (!(error instanceof EngineError)) {
        exports = null;
        throw new EngineError(
          `the engine stopped (${describe(error?.message ?? error)}) — nothing was checked; it starts fresh on the next call`,
          "stopped",
        );
      }
      throw error;
    }
  }
  function call(request) {
    const next = calls.then(() => run(request));
    calls = next.catch(() => undefined);
    return next;
  }
  function needLevel(level) {
    if (!LEVELS.includes(level)) {
      throw new EngineError(`level must be one of ${LEVELS.join(", ")}`, "usage");
    }
  }
  return Object.freeze({
    call,
    version: () => call({ op: "version" }),
    scan: async (text, level) => {
      needLevel(level);
      return call({ op: "scan", text, level });
    },
    redact: async (text, level, { keepValues = false } = {}) => {
      needLevel(level);
      return call({ op: "redact", text, level, keep_values: keepValues });
    },
    restore: (text, values) => call({ op: "restore", text, values }),
    checkText: (text) => call({ op: "check_text", text }),
  });
}

export async function loadEngine(wasmBytes) {
  const module = await WebAssembly.compile(wasmBytes);
  const engine = createEngine(async () => (await WebAssembly.instantiate(module, {})).exports);
  const version = await engine.version();
  if (version.abi !== ABI_VERSION) {
    throw new EngineError(
      `the engine file speaks version ${version.abi}, this loader speaks ${ABI_VERSION}`,
      "load",
    );
  }
  return engine;
}
