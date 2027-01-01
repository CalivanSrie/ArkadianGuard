import { test, after } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdir, mkdtemp, readFile, readdir, rm, writeFile } from "node:fs/promises";
import path from "node:path";
import { RELEASE_REPO } from "../file-lists.mjs";
import { REPO_ROOT, vscodeFiles } from "../pack.mjs";
import { VSCE_FOLDER, checkChangelog, checkStorePackage, packStore, storeVersion } from "../store.mjs";
import { unzip } from "../unzip.mjs";
import { zip } from "../zip.mjs";

const COMMIT = "0123456789abcdef0123456789abcdef01234567";
const source = { commit: COMMIT, changed: "" };
const VERSION = JSON.parse(await readFile(path.join(REPO_ROOT, "extensions", "vscode", "package.json"), "utf8")).version;
const sha256 = (bytes) => createHash("sha256").update(bytes).digest("hex");
await mkdir(path.join(REPO_ROOT, "target", "tmp"), { recursive: true });
const root = await mkdtemp(path.join(REPO_ROOT, "target", "tmp", "store-test-"));
after(() => rm(root, { recursive: true, force: true }));

const PARTS = {
  "arkguard.exe": Buffer.from("MZ fake program"),
  "arkguard_wasm.wasm": Buffer.from([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]),
  "engine/THIRD-PARTY-NOTICES.txt": Buffer.from("engine notices"),
  "engine/third-party/rust-std-COPYRIGHT-library.html": Buffer.from("<p>engine</p>"),
  "program/THIRD-PARTY-NOTICES.txt": Buffer.from("program notices"),
  "program/third-party/rust-std-COPYRIGHT-library.html": Buffer.from("<p>program</p>"),
};
const memory = { folder: "memory", files: new Map(Object.entries(PARTS)) };

async function fakeParts(name, version = VERSION) {
  const folder = path.join(root, name);
  const files = {};
  for (const [file, bytes] of Object.entries(PARTS)) {
    await mkdir(path.dirname(path.join(folder, file)), { recursive: true });
    await writeFile(path.join(folder, file), bytes);
    files[file] = sha256(bytes);
  }
  await writeFile(path.join(folder, "PARTS.json"), JSON.stringify({ record: 1, version, commit: COMMIT, files }));
  return folder;
}

async function filesUnder(folder, prefix = "") {
  const out = [];
  for (const entry of await readdir(folder, { withFileTypes: true })) {
    const full = path.join(folder, entry.name);
    out.push(...(entry.isDirectory() ? await filesUnder(full, `${prefix}${entry.name}/`) : [{ name: `${prefix}${entry.name}`, bytes: await readFile(full) }]));
  }
  return out;
}

const whole = (await vscodeFiles(memory, storeVersion(VERSION))).files;
const scanOnly = (await vscodeFiles(memory, storeVersion(VERSION), null)).files;

function likeVsce(change = (files) => files) {
  return async (stage, out, target) => {
    const expected = target === "win32-x64" ? whole : scanOnly;
    const plainManifest = expected.find((file) => file.name === "extension.vsixmanifest").bytes.toString("utf8");
    const renamed = { LICENSE: "LICENSE.txt", "README.md": "readme.md", "CHANGELOG.md": "changelog.md" };
    const files = (await filesUnder(stage)).map((file) => ({ name: `extension/${renamed[file.name] ?? file.name}`, bytes: file.bytes }));
    const manifest = plainManifest.replace("extension/README.md", "extension/readme.md").replace("extension/CHANGELOG.md", "extension/changelog.md").replaceAll("&#39;", "&apos;");
    files.push({ name: "extension.vsixmanifest", bytes: Buffer.from(manifest) }, { name: "[Content_Types].xml", bytes: expected.find((file) => file.name === "[Content_Types].xml").bytes });
    await writeFile(out, zip(change(files)));
  };
}

test("pkg_8 only a version with a label other than -dev, below 1.0.0, gets a store number", () => {
  assert.equal(storeVersion("0.9.0-alpha.1"), "0.9.0");
  assert.equal(storeVersion("0.11.3-rc.2"), "0.11.3");
  for (const version of ["0.8.0-alpha.1", "0.10.3-rc.2"]) {
    assert.throws(() => storeVersion(version), /cannot go to a store as a pre-release: .* odd one/, version);
  }
  for (const version of ["0.9.0-dev", "0.9.0", "1.0.0-preview.1", "1.0.0", "0.9.0-nightly.1", "0.9-preview.1", "0.9.0-alpha.1+x", ""]) {
    assert.throws(() => storeVersion(version), /cannot go to a store/, version);
  }
});

test("pkg_8 the store folder holds the editor package, the plugin and a catalog that names the plugin by its hash", async () => {
  const out = path.join(root, "store-out");
  const { packages, store } = await packStore({ parts: await fakeParts("whole"), out, source, run: likeVsce() });
  assert.equal(store, "0.9.4");
  assert.deepEqual((await readdir(out)).sort(), [packages[0].file, packages[3].file, "SHA256SUMS.txt", "github-release", "marketplace.json"].sort());
  const [editor, plugin, catalog] = await Promise.all(packages.map((item) => readFile(path.join(out, item.file))));
  const files = unzip(editor);
  assert.equal(JSON.parse(files.get("extension/package.json")).version, "0.9.4");
  const described = files.get("extension.vsixmanifest").toString("utf8");
  assert.match(described, /Version="0\.9\.4" Publisher="arkadianguard" TargetPlatform="win32-x64"/);
  assert.match(described, /PreRelease" Value="true"/);
  assert.match(described, /<GalleryFlags>Public Preview</);
  assert.equal(JSON.parse(unzip(plugin).get("arkguard/.claude-plugin/plugin.json")).version, VERSION);
  const [entry] = JSON.parse(catalog).plugins;
  assert.equal(entry.name, JSON.parse(unzip(plugin).get("arkguard/.claude-plugin/plugin.json")).name);
  assert.equal(entry.version, undefined);
  assert.deepEqual(entry.source, {
    source: "archive",
    url: `https://github.com/CalivanSrie/ArkadianGuard/releases/download/v${VERSION}/${path.posix.basename(packages[1].file)}`,
    sha256: sha256(plugin),
  });
  assert.equal(
    await readFile(path.join(out, "github-release", "SHA256SUMS"), "utf8"),
    `${sha256(plugin)}  ${path.posix.basename(packages[1].file)}\n${sha256(editor)}  ${packages[0].file}\n`,
  );
  assert.ok((await readFile(path.join(out, "github-release", packages[0].file))).equals(editor));
  for (const line of (await readFile(path.join(out, "SHA256SUMS.txt"), "utf8")).trim().split("\n")) {
    const [hash, name] = line.split("  ");
    assert.equal(sha256(await readFile(path.join(out, name))), hash);
  }
});

test("pkg_9 the store folder also holds the scan-only editor package, with no program and no system named", async () => {
  const asked = [];
  const vsce = likeVsce();
  const { packages } = await packStore({
    parts: await fakeParts("scan-store"),
    out: path.join(root, "scan-store-out"),
    source,
    run: (stage, out, target) => {
      asked.push(target);
      return vsce(stage, out, target);
    },
  });
  assert.deepEqual(asked, ["win32-x64", null]);
  assert.equal(packages[3].file, `arkadianguard-vscode-${VERSION}-scan-only-store.vsix`);
  const files = unzip(packages[3].bytes);
  assert.equal(JSON.parse(files.get("extension/package.json")).version, "0.9.4");
  assert.doesNotMatch(files.get("extension.vsixmanifest").toString("utf8"), /TargetPlatform/);
  assert.equal([...files.keys()].some((name) => name.endsWith(".exe") || name.includes("/program/")), false);
  assert.ok(unzip(packages[0].bytes).has("extension/native/arkguard.exe"));
});

test("pkg_9 a scan-only package that names a system, or that holds the program, is not kept", async () => {
  const parts = await fakeParts("scan-changed");
  const out = path.join(root, "scan-changed-out");
  const onlyScan = (change) => (stage, file, target) => likeVsce(target === null ? change : undefined)(stage, file, target);
  const named = (files) => files.map((file) => (file.name === "extension.vsixmanifest" ? { ...file, bytes: Buffer.from(file.bytes.toString("utf8").replace('Publisher="arkadianguard"', 'Publisher="arkadianguard" TargetPlatform="win32-x64"')) } : file));
  await assert.rejects(packStore({ parts, out, source, run: onlyScan(named) }), /does not describe the extension as expected/);
  await assert.rejects(packStore({ parts, out, source, run: onlyScan((files) => [...files, { name: "extension/native/arkguard.exe", bytes: "MZ" }]) }), /not on its list.*arkguard\.exe/);
  await assert.rejects(readdir(out), { code: "ENOENT" });
});

test("pkg_8 a package that vsce changed, or that describes the extension in another way, is not kept", async () => {
  const parts = await fakeParts("changed");
  const out = path.join(root, "changed-out");
  const edit = (name, from, to) => (files) => files.map((file) => (file.name === name ? { ...file, bytes: Buffer.from(file.bytes.toString("utf8").replace(from, to)) } : file));
  const attempts = {
    "an extra file": [(files) => [...files, { name: "extension/extra.js", bytes: "x" }], /not on its list.*extra\.js/],
    "a lost file": [(files) => files.filter((file) => file.name !== "extension/src/cli.js"), /lack files.*cli\.js/],
    "a changed source": [edit("extension/src/cli.js", '"use strict"', '"use  strict"'), /cli\.js.*was changed by vsce/],
    "another version": [edit("extension.vsixmanifest", 'Version="0.9.4"', 'Version="0.9.5"'), /does not describe the extension as expected/],
    "no pre-release mark": [edit("extension.vsixmanifest", /<Property Id="[^"]*PreRelease"[^>]*>/, ""), /does not describe the extension as expected/],
    "another target": [edit("extension.vsixmanifest", "win32-x64", "linux-x64"), /does not describe the extension as expected/],
    "the mark only in a comment": [edit("extension.vsixmanifest", /(<Property Id="[^"]*PreRelease"[^>]*>)/, "<!--$1-->"), /does not describe the extension as expected/],
    "a second mark that says no": [edit("extension.vsixmanifest", /(<Property Id="[^"]*)PreRelease" Value="true"/, '$1PreRelease" Value="false"/>$1PreRelease" Value="true"'), /does not describe the extension as expected/],
    "a dependency": [edit("extension.vsixmanifest", "<Dependencies/>", '<Dependencies><Dependency Id="a.b"/></Dependencies>'), /does not describe the extension as expected/],
    "other content types": [edit("[Content_Types].xml", "application/javascript", "text/html"), /does not describe the extension as expected/],
    "a page text under another name": [edit("extension.vsixmanifest", "extension/readme.md", "extension/README.md"), /its page text is/],
    "two README files": [(files) => [...files, { name: "extension/README.md", bytes: "x" }], /is in the package twice/],
    "another product": [edit("extension.vsixmanifest", '<InstallationTarget Id="Microsoft.VisualStudio.Code"', '<InstallationTarget Id="Microsoft.VisualStudio.Pro"'), /does not describe the extension as expected/],
  };
  for (const [name, [change, reason]] of Object.entries(attempts)) {
    await assert.rejects(packStore({ parts, out, source, run: likeVsce(change) }), reason, name);
  }
  await assert.rejects(readdir(out), { code: "ENOENT" });
  assert.equal((await readdir(path.join(REPO_ROOT, "target", "dist"))).filter((name) => name.startsWith("store-stage-")).length, 0);
});

test("pkg_8 a computer named like the GitHub account makes the store files, and its name in any other place still stops them", async () => {
  const [account] = RELEASE_REPO.split("/");
  const parts = await fakeParts("same-name");
  const out = path.join(root, "same-name-out");
  assert.equal((await packStore({ parts, out, source, computer: account, run: likeVsce() })).packages.length, 5);
  const program = Buffer.from(`MZ built on ${account}`);
  const files = { ...JSON.parse(await readFile(path.join(parts, "PARTS.json"), "utf8")).files, "arkguard.exe": sha256(program) };
  await writeFile(path.join(parts, "arkguard.exe"), program);
  await writeFile(path.join(parts, "PARTS.json"), JSON.stringify({ record: 1, version: VERSION, commit: COMMIT, files }));
  await assert.rejects(packStore({ parts, out, source, computer: account, run: likeVsce() }), /arkguard\.exe.*names a folder of a user/);
});

test("pkg_8 a -dev build, parts of another commit and files that are not committed never become store files", async () => {
  const out = path.join(root, "refused-out");
  const run = () => assert.fail("vsce was started");
  await assert.rejects(packStore({ parts: await fakeParts("dev", "0.9.0-dev"), out, source, run }), /cannot go to a store/);
  await assert.rejects(packStore({ parts: await fakeParts("commit"), out, source: { commit: "f".repeat(40), changed: "" }, run }), /built from commit/);
  await assert.rejects(packStore({ parts: await fakeParts("dirty"), out, source: { commit: COMMIT, changed: " M x" }, run }), /not committed/);
  await assert.rejects(readdir(out), { code: "ENOENT" });
});

test("pkg_8 a failed run leaves no store files of an earlier run, and a folder with other files is left alone", async () => {
  const out = path.join(root, "again-out");
  const parts = await fakeParts("again");
  await packStore({ parts, out, source, run: likeVsce() });
  await packStore({ parts, out, source, run: likeVsce() });
  await assert.rejects(packStore({ parts, out, source, run: () => Promise.reject(new Error("no package")) }), /no package/);
  assert.deepEqual(await readdir(out), ["github-release"]);
  assert.deepEqual(await readdir(path.join(out, "github-release")), []);
  await packStore({ parts, out, source, run: likeVsce() });
  await writeFile(path.join(out, "github-release", "SHA256SUMS.sig"), "signature");
  await assert.rejects(packStore({ parts, out, source, run: likeVsce() }), /holds other files \(SHA256SUMS\.sig\)/);
  assert.equal((await readdir(path.join(out, "github-release"))).length, 4);
  assert.equal((await readdir(out)).length, 5);
  await rm(path.join(out, "github-release", "SHA256SUMS.sig"));
  await writeFile(path.join(out, "mine.txt"), "x");
  await assert.rejects(packStore({ parts, out, source, run: likeVsce() }), /holds other files \(mine\.txt\)/);
  assert.equal((await readdir(out)).length, 6);
});

test("pkg_8 the store page says what is new in this very version", async () => {
  const text = await readFile(path.join(REPO_ROOT, "extensions", "vscode", "CHANGELOG.md"), "utf8");
  checkChangelog(text, VERSION);
  assert.throws(() => checkChangelog(text, "0.9.99-alpha.1"), new RegExp(`is ${VERSION.replaceAll(".", "\\.")}, not 0\\.9\\.99-alpha\\.1`));
  assert.throws(() => checkChangelog(`# Changelog\n\n## Next\n\n${text}`, VERSION), /is Next, not/);
  assert.throws(() => checkChangelog("# Changelog\n", VERSION), /is missing, not/);
});

test("pkg_8 a damaged package is refused, not read in part", async () => {
  const bytes = zip([{ name: "a.txt", bytes: "hello hello hello" }]);
  assert.equal(unzip(bytes).get("a.txt").toString(), "hello hello hello");
  const flipped = Buffer.from(bytes);
  flipped.writeUInt32LE(1, bytes.readUInt32LE(bytes.length - 6) + 16);
  assert.throws(() => unzip(flipped), /check value/);
  assert.throws(() => unzip(bytes.subarray(0, bytes.length - 1)), /damaged/);
  assert.throws(() => unzip(Buffer.alloc(3)), /damaged/);
  const renamed = Buffer.from(bytes);
  renamed.write("b", 30);
  assert.throws(() => unzip(renamed), /another name inside/);
  assert.throws(() => unzip(Buffer.concat([Buffer.from("x"), bytes])), /damaged/);
  const list = bytes.readUInt32LE(bytes.length - 6);
  const hidden = Buffer.concat([bytes.subarray(0, list), Buffer.from("hidden"), bytes.subarray(list)]);
  hidden.writeUInt32LE(list + 6, hidden.length - 6);
  assert.throws(() => unzip(hidden), /its list does not name/);
  assert.throws(() => checkStorePackage("x", unzip(bytes), []), /not on its list/);
  assert.throws(() => checkStorePackage("x", new Map([["extension/readme.md", bytes], ["extension/README.md", bytes]]), []), /README twice/);
});

test("pkg_8 vsce is pinned to one version, every package of it to a hash from the npm registry, and none of it can be committed", async () => {
  const wanted = JSON.parse(await readFile(path.join(VSCE_FOLDER, "package.json"), "utf8"));
  const lock = JSON.parse(await readFile(path.join(VSCE_FOLDER, "package-lock.json"), "utf8"));
  assert.equal(wanted.private, true);
  assert.deepEqual(Object.keys(wanted.devDependencies), ["@vscode/vsce"]);
  assert.match(wanted.devDependencies["@vscode/vsce"], /^\d+\.\d+\.\d+$/);
  assert.equal(lock.packages["node_modules/@vscode/vsce"].version, wanted.devDependencies["@vscode/vsce"]);
  for (const [name, item] of Object.entries(lock.packages)) {
    if (name !== "") {
      assert.match(item.resolved, /^https:\/\/registry\.npmjs\.org\//, name);
      assert.match(item.integrity, /^sha512-/, name);
    }
  }
  assert.equal((await readFile(path.join(VSCE_FOLDER, ".gitignore"), "utf8")).trim(), "node_modules/");
});
