import { test, after } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { execFileSync } from "node:child_process";
import { cp, mkdir, mkdtemp, readFile, readdir, rm, writeFile } from "node:fs/promises";
import { homedir, hostname } from "node:os";
import path from "node:path";
import { pathToFileURL } from "node:url";
import * as packer from "../pack.mjs";
import { PUBLIC_NAMES, RELEASE_REPO } from "../file-lists.mjs";
import { unzip } from "../unzip.mjs";
import { zip } from "../zip.mjs";

const { REPO_ROOT } = packer;
const COMMIT = "0123456789abcdef0123456789abcdef01234567";
const source = { commit: COMMIT, changed: "" };
const pack = (options) => packer.pack({ source, ...options });

const EMPTY_WASM = Buffer.from([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]);
await mkdir(path.join(REPO_ROOT, "target", "tmp"), { recursive: true });
const root = await mkdtemp(path.join(REPO_ROOT, "target", "tmp", "pack-test-"));
after(() => rm(root, { recursive: true, force: true }));

async function fakeParts(name, extra = {}) {
  const parts = path.join(root, name);
  const files = {
    "arkguard.exe": "MZ fake program",
    "arkguard_wasm.wasm": EMPTY_WASM,
    "engine/THIRD-PARTY-NOTICES.txt": "engine notices",
    "engine/third-party/rust-std-COPYRIGHT-library.html": "<p>engine</p>",
    "program/THIRD-PARTY-NOTICES.txt": "program notices",
    "program/third-party/rust-std-COPYRIGHT-library.html": "<p>program</p>",
    ...extra,
  };
  const hashes = {};
  for (const [file, bytes] of Object.entries(files)) {
    if (bytes !== null) {
      await mkdir(path.dirname(path.join(parts, file)), { recursive: true });
      await writeFile(path.join(parts, file), bytes);
      hashes[file] = createHash("sha256").update(bytes).digest("hex");
    }
  }
  await writeRecord(parts, { files: hashes });
  return parts;
}

async function writeRecord(parts, changes) {
  await writeFile(path.join(parts, "PARTS.json"), JSON.stringify({ record: 1, version: "0.9.3-alpha.1", commit: COMMIT, ...changes }));
}

async function packerInACopy(name) {
  const copy = path.join(root, name);
  const left = new Set(["native", "node_modules", "dist"]);
  for (const item of ["extensions", "plugin", "legal", "LICENSE", "NOTICE", "TRADEMARKS.md"]) {
    await cp(path.join(REPO_ROOT, item), path.join(copy, item), { recursive: true, filter: (from) => !left.has(path.basename(from)) });
  }
  const copied = await import(pathToFileURL(path.join(copy, "extensions", "pack", "pack.mjs")).href);
  return { copy, pack: (options) => copied.pack({ source, ...options }) };
}

test("pkg_1 the three packages hold what each extension needs, with the licence and the third-party notices", async () => {
  const out = path.join(root, "out");
  const { packages, version } = await pack({ parts: await fakeParts("whole"), out });
  assert.match(version, /-alpha\.1$/);
  const [browser, vscode, plugin] = await Promise.all(packages.map(async (item) => unzip(await readFile(path.join(out, item.file)))));

  const manifest = JSON.parse(browser.get("manifest.json"));
  for (const script of manifest.content_scripts.flatMap((entry) => entry.js)) {
    assert.ok(browser.has(script), script);
  }
  for (const icon of Object.values(manifest.icons)) {
    assert.ok(browser.has(icon), icon);
  }
  for (const name of [manifest.background.service_worker, manifest.action.default_popup, "engine/arkguard_wasm.wasm", "LICENSE", "NOTICE", "third-party/engine/THIRD-PARTY-NOTICES.txt"]) {
    assert.ok(browser.has(name), name);
  }
  for (const [files, prefix] of [[browser, ""], [vscode, "extension/"], [plugin, "arkguard/"]]) {
    for (const name of ["TRADEMARKS.md", "legal/PRIVACY-EXTENSIONS.md"]) {
      assert.ok(files.has(`${prefix}${name}`), name);
    }
  }
  assert.ok(![...browser.keys()].some((name) => name.startsWith(".") || name.includes("test")));

  const code = JSON.parse(vscode.get("extension/package.json"));
  for (const name of [code.icon, "src/extension.js", "native/arkguard.exe", "native/arkguard_wasm.wasm", "native/arkguard-engine.mjs", "LICENSE.txt", "NOTICE", "third-party/engine/THIRD-PARTY-NOTICES.txt", "third-party/program/THIRD-PARTY-NOTICES.txt"]) {
    assert.ok(vscode.has(`extension/${name}`), name);
  }
  assert.ok(vscode.has("[Content_Types].xml"));
  const described = vscode.get("extension.vsixmanifest").toString("utf8");
  assert.match(described, /Id="arkguard" Version="0\.9\.3-alpha\.1" Publisher="arkadianguard" TargetPlatform="win32-x64"/);
  assert.match(described, /PreRelease" Value="true"/);
  assert.ok(![...vscode.keys()].some((name) => name.startsWith("extension/test/")));

  for (const name of [".claude-plugin/plugin.json", "hooks/hooks.json", "native/arkguard.exe", "LICENSE", "NOTICE", "third-party/program/THIRD-PARTY-NOTICES.txt"]) {
    assert.ok(plugin.has(`arkguard/${name}`), name);
  }
});

test("pkg_9 the scan-only editor package is the editor package without the Windows program, for every system without a package of its own", async () => {
  const program = Buffer.from("MZ only for Windows");
  const { packages, version } = await pack({ parts: await fakeParts("scan-only", { "arkguard.exe": program }), out: path.join(root, "scan-only-out") });
  const [whole, scan] = [packages[1], packages[3]];
  assert.equal(scan.file, `arkadianguard-vscode-${version}-scan-only.vsix`);
  const full = unzip(whole.bytes);
  const files = unzip(scan.bytes);
  const left = [...full.keys()].filter((name) => !files.has(name)).sort();
  assert.deepEqual(left, ["extension/native/arkguard.exe", "extension/third-party/program/THIRD-PARTY-NOTICES.txt", "extension/third-party/program/third-party/rust-std-COPYRIGHT-library.html"]);
  assert.deepEqual([...files.keys()].filter((name) => !full.has(name)), []);
  const described = ["extension.vsixmanifest", "[Content_Types].xml"];
  for (const [name, bytes] of files) {
    assert.equal(bytes.includes(program), false, name);
    if (!described.includes(name)) {
      assert.deepEqual(bytes, full.get(name), name);
    }
  }
  const manifest = files.get("extension.vsixmanifest").toString("utf8");
  assert.equal(manifest, full.get("extension.vsixmanifest").toString("utf8").replace(' TargetPlatform="win32-x64"', ""));
  assert.doesNotMatch(manifest, /TargetPlatform/);
  assert.match(manifest, /PreRelease" Value="true"/);
  assert.doesNotMatch(files.get("[Content_Types].xml").toString("utf8"), /\.exe/);
});

test("pkg_7 the editor package is laid out as the vsce tool lays it out, and every file it names is inside", async () => {
  const { packages } = await pack({ parts: await fakeParts("layout"), out: path.join(root, "layout-out") });
  const files = unzip(packages[1].bytes);
  const described = files.get("extension.vsixmanifest").toString("utf8");
  const code = JSON.parse(files.get("extension/package.json"));
  const properties = Object.fromEntries([...described.matchAll(/<Property Id="([^"]+)" Value="([^"]*)"\/>/g)].map(([, id, value]) => [id, value]));
  assert.deepEqual(properties, {
    "Microsoft.VisualStudio.Code.Engine": code.engines.vscode,
    "Microsoft.VisualStudio.Code.ExtensionDependencies": "",
    "Microsoft.VisualStudio.Code.ExtensionPack": "",
    "Microsoft.VisualStudio.Code.ExtensionKind": "workspace",
    "Microsoft.VisualStudio.Code.LocalizedLanguages": "",
    "Microsoft.VisualStudio.Code.EnabledApiProposals": "",
    "Microsoft.VisualStudio.Code.PreRelease": "true",
    "Microsoft.VisualStudio.Code.ExecutesCode": "true",
    "Microsoft.VisualStudio.Services.Links.Source": "https://github.com/CalivanSrie/ArkadianGuard.git",
    "Microsoft.VisualStudio.Services.Links.Getstarted": "https://github.com/CalivanSrie/ArkadianGuard.git",
    "Microsoft.VisualStudio.Services.Links.GitHub": "https://github.com/CalivanSrie/ArkadianGuard.git",
    "Microsoft.VisualStudio.Services.Links.Support": "https://github.com/CalivanSrie/ArkadianGuard/issues",
    "Microsoft.VisualStudio.Services.Links.Learn": "https://arkadianguard.com",
    "Microsoft.VisualStudio.Services.GitHubFlavoredMarkdown": "true",
    "Microsoft.VisualStudio.Services.Content.Pricing": "Free",
  });
  for (const field of ["extensionDependencies", "extensionPack", "extensionKind", "enabledApiProposals", "browser", "pricing", "markdown", "qna", "sponsor", "galleryBanner", "badges"]) {
    assert.equal(code[field], undefined, `${field} has to be written into extension.vsixmanifest too`);
  }
  assert.equal(code.contributes.localizations, undefined);
  const assets = Object.fromEntries([...described.matchAll(/<Asset Type="([^"]+)" Path="([^"]+)" Addressable="true"\/>/g)].map(([, type, name]) => [type, name]));
  assert.deepEqual(assets, {
    "Microsoft.VisualStudio.Code.Manifest": "extension/package.json",
    "Microsoft.VisualStudio.Services.Content.Details": "extension/README.md",
    "Microsoft.VisualStudio.Services.Content.Changelog": "extension/CHANGELOG.md",
    "Microsoft.VisualStudio.Services.Content.License": "extension/LICENSE.txt",
    "Microsoft.VisualStudio.Services.Icons.Default": `extension/${code.icon}`,
  });
  const license = described.match(/<License>([^<]+)<\/License>/)[1];
  assert.equal(license, "extension/LICENSE.txt");
  for (const name of Object.values(assets)) {
    assert.ok(files.has(name), name);
  }
  assert.deepEqual(files.get(license), await readFile(path.join(REPO_ROOT, "LICENSE")));
  const types = files.get("[Content_Types].xml").toString("utf8");
  assert.ok(!types.includes("Override"));
  const typed = new Set([...types.matchAll(/<Default Extension="(\.[a-z]+)" ContentType="[a-z]+\/[a-z+-]+"\/>/g)].map(([, extension]) => extension));
  const used = new Set([...files.keys()].filter((name) => name !== "[Content_Types].xml").map((name) => path.posix.extname(name)).filter((extension) => extension !== ""));
  assert.deepEqual([...typed].sort(), [...used].sort());
});

test("pkg_2 the same input gives the same bytes, and the listed hashes are the hashes of the files", async () => {
  const parts = await fakeParts("same");
  const first = path.join(root, "first");
  const second = path.join(root, "second");
  await pack({ parts, out: first });
  await pack({ parts, out: second });
  const names = (await readdir(first)).sort();
  assert.equal(names.length, 5);
  for (const name of names) {
    assert.deepEqual(await readFile(path.join(first, name)), await readFile(path.join(second, name)), name);
  }
  const sums = (await readFile(path.join(first, "SHA256SUMS.txt"), "utf8")).trim().split("\n");
  assert.equal(sums.length, 4);
  for (const line of sums) {
    const [hash, name] = line.split("  ");
    assert.equal(createHash("sha256").update(await readFile(path.join(first, name))).digest("hex"), hash);
  }
});

test("pkg_3 a missing part or a user folder name in a text file stops the packing before anything is written", async () => {
  const out = path.join(root, "refused");
  await assert.rejects(pack({ parts: await fakeParts("no-program", { "arkguard.exe": null }), out }), /arkguard\.exe was not found/);
  await assert.rejects(pack({ parts: await fakeParts("no-notice", { "engine/THIRD-PARTY-NOTICES.txt": null }), out }), /THIRD-PARTY-NOTICES\.txt was not found/);
  const leaked = await fakeParts("leak", { "engine/THIRD-PARTY-NOTICES.txt": "built in C:\\Users\\someone\\x" });
  await assert.rejects(pack({ parts: leaked, out }), /names a folder of a user/);
  const page = await fakeParts("leak-page", { "engine/third-party/a.html": "<p>C:\\Users\\someone\\x</p>" });
  await assert.rejects(pack({ parts: page, out }), /names a folder of a user/);
  await assert.rejects(readdir(out), { code: "ENOENT" });
});

test("pkg_4 a package refuses unsafe and doubled names", () => {
  for (const name of ["../x", "/x", "a\\b", "c:x", "a//b", ""]) {
    assert.throws(() => zip([{ name, bytes: "x" }]), /not a safe name/);
  }
  assert.throws(() => zip([{ name: "A", bytes: "x" }, { name: "a", bytes: "y" }]), /twice/);
});

test("pkg_4 a package refuses names that Windows or an unpacking program reads in another way", () => {
  const names = [
    "a\u0000b", "a\nb", "a\u001bb", "con", "CON.txt", "x/nul", "aux.js", "com1.log", "lpt9", "a.", "a/b./c", "a ", " a", "a b", "~/x", "%2e%2e/x",
    "a/../b", "./a", "a/", "a\u202egnp.exe", "\uff0e\uff0e/x", "caf\u00e9", "a*b", "a?b", "a\"b", "a<b", "a|b", "a".repeat(201),
  ];
  const taken = names.filter((name) => {
    try {
      zip([{ name, bytes: "x" }]);
      return true;
    } catch (error) {
      assert.match(error.message, /not a safe name/);
      return false;
    }
  });
  assert.deepEqual(taken, []);
  assert.throws(() => zip([{ name: "a", bytes: "x" }, { name: "a/b", bytes: "y" }]), /used in two ways/);
  assert.throws(() => zip([{ name: "a-b", bytes: "x" }, { name: "A-b/c", bytes: "y" }]), /used in two ways/);
  assert.throws(() => zip([{ name: "Legal/a", bytes: "x" }, { name: "legal/b", bytes: "y" }]), /used in two ways/);
  assert.ok(zip([{ name: "[Content_Types].xml", bytes: "x" }, { name: ".claude-plugin/plugin.json", bytes: "y" }, { name: "console.js", bytes: "z" }]).length > 0);
});

test("pkg_2 a file is marked as a program for macOS and Linux only when that is asked for", () => {
  const marks = (file) => {
    const bytes = zip([file]);
    const entry = bytes.readUInt32LE(bytes.length - 6);
    return { system: bytes[entry + 5], mode: bytes.readUInt32LE(entry + 38) >>> 16, bytes };
  };
  const plain = marks({ name: "native/arkguard", bytes: "x" });
  assert.deepEqual([plain.system, plain.mode], [0, 0]);
  for (const mode of [0o644, 0o755]) {
    const marked = marks({ name: "native/arkguard", bytes: "x", mode });
    assert.deepEqual([marked.system, marked.mode], [3, 0o100000 | mode]);
    assert.equal(unzip(marked.bytes).get("native/arkguard").toString(), "x");
  }
  for (const mode of [0, 0o777, 0o4755, 0o100755, "755", null]) {
    assert.throws(() => zip([{ name: "a", bytes: "x", mode }]), /asks for permissions/, String(mode));
  }
});

test("pkg_1 every package carries the terms of use and a README", async () => {
  const { packages } = await pack({ parts: await fakeParts("documents"), out: path.join(root, "documents-out") });
  const terms = await readFile(path.join(REPO_ROOT, "legal", "TERMS-OF-USE.md"));
  for (const [index, prefix] of ["", "extension/", "arkguard/", "extension/"].entries()) {
    const files = unzip(packages[index].bytes);
    assert.deepEqual(files.get(`${prefix}legal/TERMS-OF-USE.md`), terms, packages[index].file);
    assert.ok(files.has(`${prefix}README.md`), packages[index].file);
    assert.match(files.get(`${prefix}README.md`).toString("utf8"), /It is an aid and does not catch everything\. Check your text yourself before you send it; what you send, run or allow is your responsibility\./, packages[index].file);
    const privacy = files.get(`${prefix}legal/PRIVACY-EXTENSIONS.md`).toString("utf8");
    for (const text of [terms.toString("utf8"), privacy]) {
      assert.doesNotMatch(text, /\bdraft\b|lawyer|PRIVACY-NOTICE\.md/i, packages[index].file);
      assert.match(text, /not catch every/, packages[index].file);
      assert.match(text, /send (us|the developer) nothing/, packages[index].file);
    }
  }
});

test("pkg_5 a file that is not on a package's list stops the packing, and so does a file that is missing", async () => {
  const { copy, pack: packCopy } = await packerInACopy("foreign");
  const parts = await fakeParts("foreign-parts");
  const out = path.join(root, "foreign-out");
  const packed = [];
  for (const name of [
    "plugin/claude-code/.env",
    "plugin/claude-code/.claude/settings.local.json",
    "plugin/claude-code/debug.log",
    "plugin/claude-code/hooks/hooks.json.bak",
    "extensions/vscode/.env",
    "extensions/vscode/.vscode/launch.json",
    "extensions/vscode/old.vsix",
    "extensions/vscode/src/notes.md",
    "extensions/browser/src/.env",
    "extensions/browser/src/content/.env",
    "extensions/browser/src/sites/extra.js",
  ]) {
    const planted = path.join(copy, name);
    await mkdir(path.dirname(planted), { recursive: true });
    await writeFile(planted, "PASSWORD=ARKGUARD-FAKE");
    const refusal = await packCopy({ parts, out }).then(() => null, (error) => error.message);
    if (refusal === null) {
      packed.push(name);
    } else {
      assert.match(refusal, /not on its list/);
      assert.ok(refusal.includes(name.split("/").pop()), refusal);
    }
    await rm(planted);
  }
  assert.deepEqual(packed, []);
  const extraPart = await fakeParts("foreign-extra", { "program/left-over.pdb": "x" });
  await assert.rejects(packCopy({ parts: extraPart, out }), /not on its list.*left-over\.pdb/);
  await assert.rejects(readdir(out), { code: "ENOENT" });
  assert.equal((await packCopy({ parts, out })).packages.length, 4);
  await rm(path.join(copy, "extensions", "vscode", "src", "shapes.js"));
  await assert.rejects(packCopy({ parts, out }), /lack files.*src\/shapes\.js/);
});

test("pkg_3 a user folder is found in every spelling, in text files and inside the program, as UTF-8 and as UTF-16", async () => {
  const spellings = [
    "C:\\Users\\someone\\x", "c:\\users\\someone", "D:\\Users\\someone\\x", "z:/Users/someone/x", "C:\\\\Users\\\\someone\\\\x", "C:\\\\\\\\Users\\\\\\\\someone",
    "C:\\/Users\\/someone", "file:///C:/Users/someone/x", "file:///c%3A/Users/someone/x", "C%3A%5CUsers%5Csomeone", "/c/Users/someone/x", "/mnt/c/Users/someone/x",
    "/mnt/d/users/someone", "/cygdrive/c/Users/someone", "/Users/someone/x", "\\Users\\someone\\x", "\\\\?\\C:\\Users\\someone", "\\\\server\\C$\\Users\\someone",
    "\\\\wsl$\\Ubuntu\\home\\someone", "//wsl.localhost/Ubuntu/home/someone", "/home/someone/x", "/home/7someone", "/var/home/someone",
    "C:\\Documents and Settings\\someone\\x", "file:///C:/Documents%20and%20Settings/someone", "C:\\Users\\SOMEON~1\\x", "C:\\Users\\\u0e01\u0e02\u0e04\\x",
    "C:\\u005cUsers\\u005csomeone", "C:Users\\someone",
  ];
  const { localData, patternsOfThisComputer } = await import("../local-paths.mjs");
  const patterns = patternsOfThisComputer(REPO_ROOT);
  const missed = [];
  const attempt = (bytes, label) => {
    if (localData(bytes, patterns) === null) {
      missed.push(label);
    }
  };
  const program = (bytes) => Buffer.concat([Buffer.from("MZ\u0000\u0001"), bytes, Buffer.from([0, 0, 0, 0])]);
  for (const spelling of spellings) {
    const wide = Buffer.from(spelling, "utf16le");
    attempt(Buffer.from(`built in "${spelling}"`), `text ${spelling}`);
    attempt(program(Buffer.from(spelling)), `program ${spelling}`);
    attempt(program(wide), `program UTF-16 ${spelling}`);
    attempt(program(Buffer.concat([Buffer.from("x"), wide])), `program UTF-16 at an odd place ${spelling}`);
    attempt(program(Buffer.from(wide).swap16()), `program UTF-16 big-endian ${spelling}`);
  }
  assert.deepEqual(missed, []);
});

test("pkg_3 a user folder, the project folder or the computer name in any part stops the packing, also inside the program", async () => {
  const parts = await fakeParts("spellings");
  const files = JSON.parse(await readFile(path.join(parts, "PARTS.json"), "utf8")).files;
  const out = path.join(root, "spellings-out");
  const missed = [];
  const attempt = async (file, bytes, label) => {
    const before = await readFile(path.join(parts, file));
    await writeFile(path.join(parts, file), bytes);
    await writeRecord(parts, { files: { ...files, [file]: createHash("sha256").update(bytes).digest("hex") } });
    const refusal = await pack({ parts, out }).then(() => null, (error) => error.message);
    if (refusal === null) {
      missed.push(label);
    } else {
      assert.match(refusal, /names a folder of a user/, label);
      assert.ok(!refusal.includes("someone"), refusal);
    }
    await writeFile(path.join(parts, file), before);
  };
  const program = (bytes) => Buffer.concat([Buffer.from("MZ\u0000\u0001"), bytes, Buffer.from([0, 0, 0, 0])]);
  for (const spelling of ["c:\\users\\someone", "z:/USERS/someone/x", "file:///c%3A/Users/someone", "/mnt/c/Users/someone", "/c/Users/someone", "/Users/someone/x"]) {
    await attempt("engine/THIRD-PARTY-NOTICES.txt", Buffer.from(`built in "${spelling}"`), `text ${spelling}`);
    await attempt("arkguard.exe", program(Buffer.from(spelling)), `program ${spelling}`);
    await attempt("arkguard.exe", program(Buffer.from(spelling, "utf16le")), `program UTF-16 ${spelling}`);
  }
  await attempt("arkguard.exe", program(Buffer.from(REPO_ROOT)), "the project folder");
  await attempt("arkguard.exe", program(Buffer.from(REPO_ROOT.replaceAll("\\", "/").toUpperCase())), "the project folder in capitals");
  await attempt("arkguard.exe", program(Buffer.from(homedir(), "utf16le")), "the home folder");
  if (hostname().length >= 3) {
    await attempt("program/THIRD-PARTY-NOTICES.txt", Buffer.from(`made on ${hostname().toLowerCase()}.`), "the computer name");
  }
  assert.deepEqual(missed, []);
  await assert.rejects(readdir(out), { code: "ENOENT" });
});

test("pkg_3 a computer named like the GitHub account or the release page can still pack", async () => {
  const [account] = RELEASE_REPO.split("/");
  const parts = await fakeParts("same-name");
  for (const [at, computer] of [account, account.toUpperCase(), RELEASE_REPO.toLowerCase()].entries()) {
    const { packages } = await pack({ parts, computer, out: path.join(root, `same-name-out-${at}`) });
    assert.ok(unzip(packages[2].bytes).get("arkguard/README.md").includes(`/plugin marketplace add ${RELEASE_REPO}`));
  }
});

test("pkg_3 only the whole name of the release page is let through, the computer name anywhere else still stops the packing", async () => {
  const { localData, patternsOfThisComputer } = await import("../local-paths.mjs");
  const [account, project] = RELEASE_REPO.split("/");
  const patterns = patternsOfThisComputer(REPO_ROOT, { computer: account, known: RELEASE_REPO });
  const forms = (text) => [Buffer.from(text), Buffer.from(text, "utf16le"), Buffer.concat([Buffer.from("x"), Buffer.from(text, "utf16le")]), Buffer.from(text, "utf16le").swap16()];
  const stopped = (text) => forms(text).map((bytes) => localData(bytes, patterns) !== null);
  for (const text of [RELEASE_REPO, `add ${RELEASE_REPO}\n`, `\`/plugin marketplace add ${RELEASE_REPO}\`, then`, `"${RELEASE_REPO}" '${RELEASE_REPO}'`]) {
    assert.deepEqual(stopped(`see ${text} here`), [false, false, false, false], text);
  }
  const strays = [
    account, `made on ${account}.`, account.toLowerCase(), `${RELEASE_REPO} built on ${account}`, `${account} ${RELEASE_REPO}`, `${account}/other`, `\\\\${account}\\${project}`,
    `${RELEASE_REPO}-staging`, `${RELEASE_REPO}2`, `${RELEASE_REPO}/target/x`, `${RELEASE_REPO}.log`, `//${RELEASE_REPO}`, `\\\\${RELEASE_REPO}`, `x/${RELEASE_REPO}`, `me@${RELEASE_REPO}`,
    RELEASE_REPO.toLowerCase(), RELEASE_REPO.toUpperCase(), `https://github.com/${RELEASE_REPO}`, `${RELEASE_REPO}${RELEASE_REPO}`,
  ];
  for (const text of strays) {
    assert.deepEqual(stopped(text), [true, true, true, true], text);
  }
  const parts = await fakeParts("stray-name", { "arkguard.exe": `MZ built on ${account}` });
  await assert.rejects(pack({ parts, computer: account, out: path.join(root, "stray-name-out") }), /arkguard\.exe.*names a folder of a user/);
});

test("pkg_3 the two public addresses in the manifest are let through whole, and nothing that only starts like them", async () => {
  const { localData, patternsOfThisComputer } = await import("../local-paths.mjs");
  const [account] = RELEASE_REPO.split("/");
  const patterns = patternsOfThisComputer(REPO_ROOT, { computer: account, known: PUBLIC_NAMES });
  const stopped = (text) => localData(Buffer.from(text), patterns) !== null;
  assert.deepEqual(PUBLIC_NAMES, [RELEASE_REPO, `https://github.com/${RELEASE_REPO}.git`, `https://github.com/${RELEASE_REPO}/issues`]);
  for (const name of PUBLIC_NAMES) {
    assert.ok(!stopped(`{ "url": "${name}" }`) && !stopped(`<Property Value="${name}"/>`), name);
    for (const stray of [`${name}/x`, `${name}2`, `-${name}`, `${name}#${account}`, `${name} on ${account}`, name.toLowerCase(), name.replace("https:", "file:")]) {
      assert.equal(stopped(`"${stray}"`), stray !== name, stray);
    }
  }
  assert.ok(stopped(`"https://github.com/${RELEASE_REPO}"`) && stopped(`"https://github.com/${account}"`));
});

test("pkg_3_a_user_folder_that_starts_with_punctuation_or_percent_encoding_is_found", async () => {
  const { localData } = await import("../local-paths.mjs");
  const spellings = [
    "C:\\Users\\.dev\\x", "/home/.hid/x", "/home/-x/y", "/home/(me)/y", "/home/~me/y", "C:\\Users\\#dev\\x", "C:\\Users\\!dev", "C:\\Users\\@dev", "/home/+=dev",
    "file:///C:/Users/%2Edev/x", "file:///home/%28me%29/x", "file:///home/%73omeone/x", "file:///home/%252Edev/x",
  ];
  const missed = spellings.filter((spelling) => localData(Buffer.from(`at "${spelling}"`)) === null || localData(Buffer.from(spelling, "utf16le")) === null);
  assert.deepEqual(missed, []);
  const lookalikes = ["/home/../x", "/home/./x", "/home/...", "C:\\Users\\%USERNAME%\\x", "/home/$USER/x", "/home/{user}/x", "/users/[id]", "/home/' + name", "/users/?id=1", "/users/)"];
  assert.deepEqual(lookalikes.filter((text) => localData(Buffer.from(text)) !== null), []);
});

test("pkg_3 words that only look like a user folder do not stop the packing", async () => {
  const text = 'C:\\Users\\<name>\\x %USERPROFILE%\\x C:\\Users\\%USERNAME% $HOME/x /home/$USER /home/ "home/page" https://example.test/users the users/groups list [A-Z]:\\\\{1,2}users\\\\{1,2}[^x]';
  const parts = await fakeParts("examples", { "engine/THIRD-PARTY-NOTICES.txt": text, "arkguard.exe": `MZ ${text} "/home/dev/app"` });
  assert.equal((await pack({ parts, out: path.join(root, "examples-out") })).packages.length, 4);
  const developer = await fakeParts("examples-text", { "engine/THIRD-PARTY-NOTICES.txt": "/home/dev/app" });
  await assert.rejects(pack({ parts: developer, out: path.join(root, "examples-text-out") }), /names a folder of a user/);
});

test("pkg_6 parts are packed only when their record says which commit they come from and fits every file", async () => {
  const out = path.join(root, "origin-out");
  const reasons = {};
  const attempt = async (name, change, options = {}) => {
    const parts = await fakeParts(`origin-${name}`);
    await change(parts);
    reasons[name] = await pack({ parts, out, ...options }).then(() => null, (error) => error.message);
  };
  const other = "f".repeat(40);
  await attempt("no-record", (parts) => rm(path.join(parts, "PARTS.json")));
  await attempt("broken-record", (parts) => writeFile(path.join(parts, "PARTS.json"), "{"));
  await attempt("no-commit", (parts) => writeRecord(parts, { commit: undefined, files: {} }));
  await attempt("changed-program", (parts) => writeFile(path.join(parts, "arkguard.exe"), "not even a program"));
  await attempt("extra-file", (parts) => writeFile(path.join(parts, "program", "left-over.pdb"), "x"));
  await attempt("lost-file", (parts) => rm(path.join(parts, "program", "third-party", "rust-std-COPYRIGHT-library.html")));
  await attempt("other-commit", () => {}, { source: { commit: other, changed: "" } });
  await attempt("uncommitted", () => {}, { source: { commit: COMMIT, changed: " M extensions/vscode/src/cli.js" } });
  await attempt("other-version", async (parts) => {
    const { files } = JSON.parse(await readFile(path.join(parts, "PARTS.json"), "utf8"));
    await writeRecord(parts, { files, version: "0.8.0-dev" });
  });
  const wanted = {
    "no-record": /not known where the parts come from/,
    "broken-record": /not known where the parts come from/,
    "no-commit": /not known where the parts come from/,
    "changed-program": /arkguard\.exe.*is not the file that was built/,
    "extra-file": /left-over\.pdb.*is not the file that was built/,
    "lost-file": /rust-std-COPYRIGHT-library\.html was not found/,
    "other-commit": /built from commit 0123456789abcdef.* but the source is at ffff/,
    uncommitted: /not committed.*\n.*cli\.js/,
    "other-version": /version 0\.8\.0-dev, but the extensions are 0\.9\.3-alpha\.1/,
  };
  assert.deepEqual(Object.keys(wanted).filter((name) => reasons[name] === null), []);
  for (const [name, pattern] of Object.entries(wanted)) {
    assert.match(reasons[name], pattern, name);
  }
  await assert.rejects(readdir(out), { code: "ENOENT" });
});

test("pkg_6 the state of the source is its commit and the files that are not committed", async () => {
  const repo = path.join(root, "state");
  await mkdir(repo);
  const git = (...args) => execFileSync("git", ["-C", repo, ...args], { encoding: "utf8", windowsHide: true }).trim();
  git("init", "--quiet");
  await writeFile(path.join(repo, "a.txt"), "a");
  git("add", "a.txt");
  git("-c", "user.name=t", "-c", "user.email=t@example.test", "-c", "commit.gpgsign=false", "commit", "--quiet", "-m", "a");
  assert.deepEqual(packer.sourceState(repo), { commit: git("rev-parse", "HEAD"), changed: "" });
  await writeFile(path.join(repo, ".env"), "x");
  assert.match(packer.sourceState(repo).changed, /\.env/);
});
