import { execFileSync, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { pathToFileURL } from "node:url";
import { unzip } from "../extensions/pack/unzip.mjs";

export const ROOT = path.resolve(import.meta.dirname, "..");
const WASM_TARGET = "wasm32-unknown-unknown";
const PROGRAM = "arkguard.exe";
const ENGINE = "arkguard_wasm.wasm";
const MACHINE_CODE = /\.(?:exe|wasm|dll|node|com|scr|sys)$/i;
const sha256 = (bytes) => createHash("sha256").update(bytes).digest("hex");

export function flagsFor({ root, home, cargoHome, target }) {
  const names = [`--remap-path-prefix=${home}=/home`, `--remap-path-prefix=${cargoHome}=/cargo`, `--remap-path-prefix=${root}=/arkguard`];
  const linker = ["control-flow-guard=yes", "target-feature=+crt-static", "link-arg=/DEBUG:NONE", "link-arg=/Brepro"].flatMap((flag) => ["-C", flag]);
  return target === WASM_TARGET ? names : [...linker, ...names];
}

function build(crate, target) {
  const home = os.homedir();
  const folder = path.join(ROOT, "target", "rebuild");
  const env = { ...process.env, CARGO_TARGET_DIR: folder };
  delete env.RUSTFLAGS;
  env.CARGO_ENCODED_RUSTFLAGS = flagsFor({ root: ROOT, home, cargoHome: process.env.CARGO_HOME ?? path.join(home, ".cargo"), target }).join("\x1f");
  const done = spawnSync("cargo", ["build", "--release", "--locked", "-p", crate, ...(target ? ["--target", target] : [])], { cwd: ROOT, env, stdio: "inherit", windowsHide: true });
  if (done.status !== 0) {
    throw new Error(`cargo could not build ${crate}`);
  }
  return path.join(folder, ...(target ? [target] : []), "release");
}

export function compare(made, packageBytes, source = new Set()) {
  const rows = [];
  for (const [name, bytes] of unzip(packageBytes)) {
    const hash = sha256(bytes);
    if (MACHINE_CODE.test(name)) {
      const expected = made[path.posix.basename(name)];
      rows.push({ name, released: hash, result: expected === undefined ? "not built here" : expected === hash ? "the same" : "DIFFERENT" });
    } else {
      rows.push({ name, released: hash, result: source.has(hash) ? "in the source" : "not compared" });
    }
  }
  if (!rows.some((row) => MACHINE_CODE.test(row.name))) {
    throw new Error("the package holds neither the program nor the engine, so nothing was compared");
  }
  return rows;
}

export const proves = (rows) => rows.filter((row) => MACHINE_CODE.test(row.name)).every((row) => row.result === "the same");

function sourceHashes() {
  const files = execFileSync("git", ["-C", ROOT, "ls-files", "-z"], { encoding: "utf8", windowsHide: true, maxBuffer: 1 << 28 }).split("\0");
  return new Set(files.filter((file) => file !== "").map((file) => sha256(readFileSync(path.join(ROOT, file)))));
}

function main(args) {
  const out = path.join(ROOT, "target", "rebuild", "out");
  mkdirSync(out, { recursive: true });
  const made = {};
  const keep = (file, folder) => {
    const bytes = readFileSync(path.join(folder, file));
    writeFileSync(path.join(out, file), bytes);
    made[file] = sha256(bytes);
  };
  if (process.platform === "win32") {
    keep(PROGRAM, build("arkguard-cli"));
  }
  keep(ENGINE, build("arkguard-wasm", WASM_TARGET));
  for (const [file, hash] of Object.entries(made)) {
    console.log(`${hash}  ${file}`);
  }
  const source = args.length > 0 ? sourceHashes() : new Set();
  let proved = true;
  for (const file of args) {
    const rows = compare(made, readFileSync(file), source);
    console.log(`\n${path.basename(file)}`);
    for (const row of rows) {
      console.log(`  ${row.result}: ${row.name}${row.result === "DIFFERENT" ? ` (${row.released})` : ""}`);
    }
    const open = rows.filter((row) => row.result === "not compared").length;
    console.log(proves(rows) ? "  => the program and the engine in it are the ones built here" : "  => NOT proved: see the lines above");
    if (open > 0) {
      console.log(`  => ${open} other file(s) are made while packing and were not compared: read them yourself`);
    }
    proved &&= proves(rows);
  }
  process.exitCode = proved ? 0 : 1;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main(process.argv.slice(2));
}
