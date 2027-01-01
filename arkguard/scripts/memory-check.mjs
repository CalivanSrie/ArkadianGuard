import { execFileSync, spawnSync } from "node:child_process";
import { existsSync, mkdirSync, readdirSync, writeFileSync } from "node:fs";
import path from "node:path";

const ROOT = path.resolve(import.meta.dirname, "..");
const TARGET = "x86_64-pc-windows-msvc";
const RUNTIME = "clang_rt.asan_dynamic-x86_64.dll";
const NOT_UNDER_THE_SANITIZER = [
  "rel_7_a_closed_window_leaves_no_memory_behind",
  "helper_opens_and_closes_many_windows",
  "cc_10_the_window_outlives_the_hook_and_holds_none_of_its_handles",
  "cc_10_a_job_that_keeps_its_children_still_lets_the_window_start",
];

function runtimeFolder() {
  const vswhere = path.join(process.env["ProgramFiles(x86)"] ?? "", "Microsoft Visual Studio", "Installer", "vswhere.exe");
  const places = execFileSync(vswhere, ["-all", "-products", "*", "-property", "installationPath"], { encoding: "utf8", windowsHide: true });
  for (const place of places.split(/\r?\n/).filter(Boolean)) {
    const tools = path.join(place, "VC", "Tools", "MSVC");
    for (const version of existsSync(tools) ? readdirSync(tools).sort().reverse() : []) {
      const folder = path.join(tools, version, "bin", "Hostx64", "x64");
      if (existsSync(path.join(folder, RUNTIME))) {
        return folder;
      }
    }
  }
  throw new Error(`${RUNTIME} was not found: add the C++ AddressSanitizer in the Visual Studio Installer`);
}

if (process.platform !== "win32") {
  throw new Error("this checks the Windows calls, so it runs on Windows only");
}
const work = path.join(ROOT, "target", "memory-check");
mkdirSync(work, { recursive: true });
const env = { ...process.env, PATH: `${runtimeFolder()};${process.env.PATH}`, CARGO_TARGET_DIR: work, RUSTFLAGS: "-Zsanitizer=address" };
const run = (command, args, options = {}) => spawnSync(command, args, { cwd: ROOT, env, windowsHide: true, ...options });

const probe = path.join(work, "probe.rs");
writeFileSync(probe, "fn main() { let v = vec![1u8; 8]; let p = v.as_ptr(); drop(v); println!(\"{}\", unsafe { std::ptr::read_volatile(p) }); }\n");
const made = run("rustc", ["+nightly", "-Zsanitizer=address", "--target", TARGET, "-o", path.join(work, "probe.exe"), probe], { stdio: "inherit" });
const caught = made.status === 0 && run(path.join(work, "probe.exe"), [], { encoding: "utf8" });
if (!caught || caught.status === 0 || !caught.stderr.includes("heap-use-after-free")) {
  throw new Error("the sanitizer did not catch a mistake made on purpose, so its silence would prove nothing");
}
console.log("the sanitizer catches a mistake made on purpose");

const tests = run("cargo", ["+nightly", "test", "--locked", "-p", "arkguard-winsec", "--lib", "--target", TARGET, "--", "--test-threads=3", ...NOT_UNDER_THE_SANITIZER.flatMap((name) => ["--skip", name])], { stdio: "inherit" });
process.exitCode = tests.status ?? 1;
