import { cp, mkdir, readFile, rm, stat, writeFile, readdir } from "node:fs/promises";
import { fileURLToPath, pathToFileURL } from "node:url";
import path from "node:path";
import { manifestFor } from "../src/lib/sites.mjs";

const here = path.dirname(fileURLToPath(import.meta.url));
export const EXTENSION_ROOT = path.resolve(here, "..");
const REPO_ROOT = path.resolve(EXTENSION_ROOT, "..", "..");
export const DEFAULT_OUT = path.join(EXTENSION_ROOT, "dist");
export const DEFAULT_WASM = path.join(REPO_ROOT, "target", "wasm32-unknown-unknown", "release", "arkguard_wasm.wasm");
const ENGINE_LOADER = path.join(REPO_ROOT, "extensions", "engine", "arkguard-engine.mjs");
const MARKER = ".arkguard-browser-build";
const WASM_MAGIC = [0x00, 0x61, 0x73, 0x6d];

async function exists(target) {
  try {
    await stat(target);
    return true;
  } catch {
    return false;
  }
}

async function clearOut(out) {
  if (!(await exists(out))) {
    return;
  }
  const entries = await readdir(out);
  if (entries.length > 0 && !entries.includes(MARKER)) {
    throw new Error(`${out} is not an ArkadianGuard build folder; it was left as it is`);
  }
  await rm(out, { recursive: true, force: true });
}

function holds(folder, inner) {
  const relation = path.relative(folder, inner);
  return relation === "" || (!relation.startsWith("..") && !path.isAbsolute(relation));
}

function checkOut(out) {
  const target = path.resolve(out);
  for (const kept of [path.join(EXTENSION_ROOT, "src"), EXTENSION_ROOT, REPO_ROOT]) {
    if (holds(target, kept)) {
      throw new Error(`${target} holds the extension's own files; choose another build folder`);
    }
  }
  return target;
}

export async function build({ out = DEFAULT_OUT, wasm = process.env.ARKGUARD_WASM ?? DEFAULT_WASM } = {}) {
  out = checkOut(out);
  const bytes = await readFile(wasm).catch(() => {
    throw new Error(`the engine ${wasm} was not found; build it with: cargo build -p arkguard-wasm --target wasm32-unknown-unknown --release`);
  });
  if (bytes.length < 8 || !WASM_MAGIC.every((byte, index) => bytes[index] === byte)) {
    throw new Error(`${wasm} is not a WebAssembly file`);
  }
  const base = JSON.parse(await readFile(path.join(EXTENSION_ROOT, "manifest.json"), "utf8"));
  const sites = JSON.parse(await readFile(path.join(EXTENSION_ROOT, "src", "sites", "sites.json"), "utf8"));
  const manifest = manifestFor(base, sites);
  for (const site of sites) {
    if (!(await exists(path.join(EXTENSION_ROOT, "src", "sites", `${site.id}.js`)))) {
      throw new Error(`site ${site.id} is listed but src/sites/${site.id}.js is missing`);
    }
  }
  await clearOut(out);
  await mkdir(out, { recursive: true });
  await writeFile(path.join(out, MARKER), "");
  await cp(path.join(EXTENSION_ROOT, "src"), out, { recursive: true });
  await mkdir(path.join(out, "engine"), { recursive: true });
  await cp(ENGINE_LOADER, path.join(out, "engine", "arkguard-engine.mjs"));
  await writeFile(path.join(out, "engine", "arkguard_wasm.wasm"), bytes);
  await writeFile(path.join(out, "manifest.json"), `${JSON.stringify(manifest, null, 2)}\n`);
  return { out, manifest };
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const args = process.argv.slice(2);
  const options = {};
  for (let i = 0; i < args.length; i += 2) {
    if (args[i] === "--out" && args[i + 1]) {
      options.out = path.resolve(args[i + 1]);
    } else if (args[i] === "--wasm" && args[i + 1]) {
      options.wasm = path.resolve(args[i + 1]);
    } else {
      console.error("usage: node scripts/build.mjs [--out <folder>] [--wasm <arkguard_wasm.wasm>]");
      process.exit(2);
    }
  }
  try {
    const { out } = await build(options);
    console.log(`ArkadianGuard browser extension (pre-release) built in ${out}`);
  } catch (error) {
    console.error(error.message);
    process.exit(1);
  }
}
