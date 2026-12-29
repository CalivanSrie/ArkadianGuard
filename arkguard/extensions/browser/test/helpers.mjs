import { readFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import path from "node:path";
import vm from "node:vm";
import { loadEngine } from "../../engine/arkguard-engine.mjs";
import { createHandler } from "../src/background/handler.mjs";

const here = path.dirname(fileURLToPath(import.meta.url));
export const EXTENSION_ROOT = path.resolve(here, "..");
export const REPO_ROOT = path.resolve(EXTENSION_ROOT, "..", "..");
export const WASM_PATH =
  process.env.ARKGUARD_WASM ?? path.join(REPO_ROOT, "target", "wasm32-unknown-unknown", "release", "arkguard_wasm.wasm");
export const EXTENSION_ID = "arkguardtestextensionid";
export const TEST_SITE = Object.freeze({
  id: "test-chat",
  name: "Test chat",
  matches: ["https://chat.example.test/*"],
  checked: "2026-12-11",
});
export const LISTED_SENDER = Object.freeze({
  id: EXTENSION_ID,
  tab: { id: 7 },
  frameId: 0,
  url: "https://chat.example.test/c/1",
});

export const wasmBytes = await readFile(WASM_PATH);
export const engine = await loadEngine(wasmBytes);
export const webCases = JSON.parse(await readFile(path.join(REPO_ROOT, "fixtures", "redaction", "web_cases.json"), "utf8"));
export const sharedCases = JSON.parse(await readFile(path.join(REPO_ROOT, "fixtures", "redaction", "shared_cases.json"), "utf8"));

export function realHandler(overrides = {}) {
  return createHandler({
    extensionId: EXTENSION_ID,
    loadEngine: async () => loadEngine(wasmBytes),
    loadSites: async () => [TEST_SITE],
    ...overrides,
  });
}

export async function findingValues(text) {
  const scan = await engine.scan(text, "report");
  return scan.findings.map((finding) => text.slice(finding.start, finding.end));
}

export async function loadContent(files, globals = {}, before = () => {}) {
  const context = vm.createContext({ ...globals });
  before(context);
  for (const file of files) {
    const code = await readFile(path.join(EXTENSION_ROOT, "src", file), "utf8");
    vm.runInContext(code, context, { filename: file });
  }
  return context;
}

const WAIT_LIMIT_MS = 30_000;

export async function until(check, what) {
  const deadline = performance.now() + WAIT_LIMIT_MS;
  while (!check()) {
    if (performance.now() > deadline) {
      throw new Error(`timed out waiting for ${what}`);
    }
    await new Promise((resolve) => setTimeout(resolve, 5));
  }
}

export async function pressUntilChecked(press, requests, what) {
  const before = requests.length;
  await until(() => {
    press();
    return requests.length > before;
  }, what);
}

export function plain(value) {
  return JSON.parse(JSON.stringify(value));
}
