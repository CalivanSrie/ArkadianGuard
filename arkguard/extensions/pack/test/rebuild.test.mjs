import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { compare, flagsFor, proves } from "../../../scripts/rebuild.mjs";
import { zip } from "../zip.mjs";

const sha256 = (text) => createHash("sha256").update(text).digest("hex");
const place = { root: "C:\\work\\arkguard", home: "C:\\Users\\someone", cargoHome: "D:\\cargo" };

test("gate_1 the build names no folder of the computer and stamps no time into the program", () => {
  const flags = flagsFor(place);
  for (const flag of ["link-arg=/Brepro", "link-arg=/DEBUG:NONE", "control-flow-guard=yes", "target-feature=+crt-static"]) {
    assert.equal(flags[flags.indexOf(flag) - 1], "-C", flag);
  }
  for (const [folder, name] of [[place.home, "/home"], [place.cargoHome, "/cargo"], [place.root, "/arkguard"]]) {
    assert.ok(flags.includes(`--remap-path-prefix=${folder}=${name}`), folder);
  }
  const engine = flagsFor({ ...place, target: "wasm32-unknown-unknown" });
  assert.ok(engine.length === 3 && engine.every((flag) => flag.startsWith("--remap-path-prefix=")));
});

test("gate_1 a released file that differs from the one built here is named, and a package without them proves nothing", () => {
  const made = { "arkguard.exe": sha256("program"), "arkguard_wasm.wasm": sha256("engine") };
  const release = zip([
    { name: "extension/native/arkguard.exe", bytes: Buffer.from("program") },
    { name: "extension/native/arkguard_wasm.wasm", bytes: Buffer.from("another engine") },
    { name: "extension/readme.md", bytes: Buffer.from("words") },
  ]);
  const results = (rows) => rows.map((row) => [row.name, row.result]);
  const rows = compare(made, release, new Set([sha256("words")]));
  assert.deepEqual(results(rows), [
    ["extension/native/arkguard.exe", "the same"],
    ["extension/native/arkguard_wasm.wasm", "DIFFERENT"],
    ["extension/readme.md", "in the source"],
  ]);
  assert.equal(proves(rows), false);
  assert.equal(compare(made, release).at(-1).result, "not compared");
  const same = zip([{ name: "a/arkguard_wasm.wasm", bytes: Buffer.from("engine") }]);
  assert.equal(proves(compare(made, same)), true);
  for (const [name, text] of [["a/ARKGUARD.EXE", "program"], ["a/helper.dll", "x"], ["a/arkguard.exe", "another"]]) {
    const odd = zip([{ name: "a/arkguard_wasm.wasm", bytes: Buffer.from("engine") }, { name, bytes: Buffer.from(text) }]);
    assert.equal(proves(compare(made, odd)), false, name);
  }
  assert.equal(proves(compare({ "arkguard_wasm.wasm": sha256("engine") }, release)), false);
  const empty = zip([{ name: "extension/readme.md", bytes: Buffer.from("words") }]);
  assert.throws(() => compare(made, empty), /nothing was compared/);
});
