import { test, after } from "node:test";
import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, sign } from "node:crypto";
import { cp, mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { zip } from "../../arkguard/extensions/pack/zip.mjs";
import { STORES, confirm } from "./confirm.mjs";
import { releaseKeys, verifyRelease, versionOf } from "./verify-release.mjs";

const here = import.meta.dirname;
const source = path.resolve(here, "..", "..", "arkguard");
const TAG = "v0.9.3-alpha.1";
const EDITOR = "arkadianguard-vscode-0.9.3-alpha.1-win32-x64-store.vsix";
const KEYS = releaseKeys(await readFile(path.join(source, "crates", "core", "rules", "release-keys.toml"), "utf8"));
const pair = generateKeyPairSync("ed25519");
const MINE = [pair.publicKey.export({ format: "der", type: "spki" }).toString("base64")];
const sha256 = (bytes) => createHash("sha256").update(bytes).digest("hex");
const root = await mkdtemp(path.join(tmpdir(), "stores-test-"));
after(() => rm(root, { recursive: true, force: true }));

function editor(change = {}) {
  const body = { publisher: "arkadianguard", name: "arkguard", version: "0.9.3", ...change };
  return zip([{ name: "extension/package.json", bytes: Buffer.from(JSON.stringify(body)) }]);
}

async function release(name, { files = { [EDITOR]: editor() }, sums } = {}) {
  const folder = path.join(root, name);
  await mkdir(folder);
  for (const [file, bytes] of Object.entries(files)) {
    await writeFile(path.join(folder, file), bytes);
  }
  const text = Buffer.from(sums ?? Object.entries(files).map(([file, bytes]) => `${sha256(bytes)}  ${file}\n`).join(""));
  await writeFile(path.join(folder, "SHA256SUMS"), text);
  await writeFile(path.join(folder, "SHA256SUMS.sig"), sign(null, text, pair.privateKey));
  return folder;
}

const check = (folder, tag = TAG) => verifyRelease({ folder, tag, keys: MINE });
const workflow = async (name) => (await readFile(path.join(here, "..", "workflows", name), "utf8")).replaceAll("\r\n", "\n");

test("a signed editor package of the asked version is accepted", async () => {
  const folder = await release("good");
  assert.deepEqual(await check(folder), [path.join(folder, EDITOR)]);
});

test("the real keys accept the real signature of a published release, and nothing signed with another key", async () => {
  const folder = path.join(root, "published");
  await cp(path.join(source, "fixtures", "signing", "published-0.9.0-alpha.1"), folder, { recursive: true });
  await assert.rejects(verifyRelease({ folder, tag: "v0.9.0-alpha.1", keys: KEYS }), /holds no editor package of 0\.9\.0-alpha\.1/);
  await assert.rejects(verifyRelease({ folder: await release("other-key"), tag: TAG, keys: KEYS }), /not signed with a release key/);
});

test("a changed list, a changed package, or one that is not listed is refused", async () => {
  const late = await release("late");
  await writeFile(path.join(late, "SHA256SUMS"), `${"0".repeat(64)}  ${EDITOR}\n`);
  await assert.rejects(check(late), /not signed with a release key/);
  const swapped = await release("swapped");
  await writeFile(path.join(swapped, EDITOR), editor({ description: "changed" }));
  await assert.rejects(check(swapped), /is not the signed editor package/);
  const extra = await release("extra");
  await writeFile(path.join(extra, "arkadianguard-vscode-0.9.3-alpha.1-extra.vsix"), editor());
  await assert.rejects(check(extra), /extra\.vsix is not the signed editor package/);
  await assert.rejects(check(await release("bad-line", { sums: `${sha256(editor())} *${EDITOR}\n` })), /not one hash and one file name/);
  const twice = `${sha256(editor())}  ${EDITOR}\n`;
  await assert.rejects(check(await release("twice", { sums: twice + twice })), /not one hash and one file name/);
});

test("another version, another extension, or a tag that no store may get is refused", async () => {
  const folder = await release("version");
  await assert.rejects(check(folder, "v0.9.4-alpha.1"), /is not the signed editor package of 0\.9\.4-alpha\.1/);
  for (const tag of ["", "0.9.3-alpha.1", "v0.9.3", "v0.9.3-dev", "v1.0.0-rc.1", "v1.0.0", "v0.10.0-alpha.1", "v0.9.3-alpha.1/x", "v0.9.3-alpha.1 --help", "../v0.9.3-alpha.1"]) {
    await assert.rejects(check(folder, tag), /is not one of a pre-release that a store may get/, tag);
  }
  assert.deepEqual(versionOf(TAG), { version: "0.9.3-alpha.1", store: "0.9.3" });
  for (const [name, change] of Object.entries({ publisher: { publisher: "someone" }, name: { name: "other" }, number: { version: "0.9.2" } })) {
    await assert.rejects(check(await release(`inside-${name}`, { files: { [EDITOR]: editor(change) } })), /is not arkadianguard\.arkguard 0\.9\.3 inside/);
  }
});

test("a revoked key signs nothing any more, and a list of keys that cannot be read checks nothing", () => {
  const entry = (key, more = "") => `[[key]]\npurpose = "release"\nkey = "${key}"\n${more}added = "2026-12-28"\n`;
  assert.equal(KEYS.length, 2);
  assert.deepEqual(releaseKeys(entry("BBBB") + entry("AAAA") + entry("BBBB", "revoked = true\n")), ["AAAA"]);
  assert.deepEqual(releaseKeys(entry("AAAA", "revoked = false\n")), ["AAAA"]);
  assert.throws(() => releaseKeys(entry("BBBB", "revoked = true\n")), /holds no key in use/);
  for (const text of [
    "",
    entry(""),
    '[[key]]\npurpose = "recipient"\nkey = "AAAA"\n',
    entry("AAAA") + entry("BBBB", "revoked  =  true\n"),
    entry("BBBB") + entry("BBBB", "revoked = true\n").replace("purpose = ", "purpose  = "),
  ]) {
    assert.throws(() => releaseKeys(text), /could not be read/);
  }
});

test("the public file has to be the signed one, and a store that is late or shows another page is waited for", async () => {
  const scan = "arkadianguard-vscode-0.9.3-alpha.1-scan-only-store.vsix";
  const folder = await release("public", { files: { [EDITOR]: editor(), [scan]: editor({ description: "scan only" }) } });
  const files = await check(folder);
  assert.deepEqual(files.map((file) => path.basename(file)), [scan, EDITOR]);
  const bytesOf = Object.fromEntries(await Promise.all(files.map(async (file) => [path.basename(file), await readFile(file)])));
  const said = [];
  const answer = (bytes) => ({ ok: true, status: 200, arrayBuffer: async () => bytes });
  const late = [() => ({ ok: false, status: 404 }), () => Promise.reject(new Error("no network")), () => answer(Buffer.from("<html>")), () => answer(Buffer.alloc(0))];
  for (const [shop, address] of Object.entries(STORES)) {
    const places = { [address("0.9.3", "win32-x64")]: EDITOR, [address("0.9.3", "universal")]: scan };
    assert.equal(Object.keys(places).length, 2, shop);
    const asked = [];
    const get = async (url) => {
      asked.push(url);
      return asked.length <= late.length ? late[asked.length - 1]() : answer(bytesOf[places[url]]);
    };
    const base = { shop, tag: TAG, files, pause: 1, say: (line) => said.push(line) };
    await confirm({ ...base, get });
    assert.equal(asked.length, late.length + files.length, shop);
    await assert.rejects(confirm({ ...base, tries: 2, get: async () => answer(Buffer.from("other")) }), new RegExp(`is not the signed file [0-9a-f]{64} after 2 tries · the last answer was: ${sha256("other")}`));
    await assert.rejects(confirm({ ...base, tries: 2, get: late[0] }), /after 2 tries · the last answer was: the store answered 404/);
    await assert.rejects(confirm({ ...base, tries: 1, get: async () => answer(bytesOf[EDITOR]) }), /for universal is not the signed file/);
  }
  assert.equal(said.filter((line) => line.includes(EDITOR)).length, 2);
  await assert.rejects(confirm({ shop: "Another store", tag: TAG, files }), /nothing to compare/);
  await assert.rejects(confirm({ shop: "Open VSX", tag: TAG, files: [] }), /nothing to compare/);
  await assert.rejects(confirm({ shop: "Open VSX", tag: "v0.9.5-alpha.1", files }), /is not an editor package of 0\.9\.5-alpha\.1/);
});

test("the publishing workflow makes nothing, starts only from a release, and only two jobs may log in", async () => {
  const text = await workflow("publish-editor.yml");
  const [head, ...rest] = text.split(/\n {2}(?=(?:guard|login|check|publish|confirm):\n)/);
  const jobs = Object.fromEntries(rest.map((job) => [job.slice(0, job.indexOf(":")), job]));
  assert.match(head, /\non:\n {2}release:\n {4}types:\n {6}- published\n {2}workflow_dispatch:\n\npermissions: \{\}\n/);
  assert.match(head, /\nconcurrency:\n {2}group: publish-editor-\$\{\{ github\.event\.release\.tag_name \|\| 'login' \}\}\n {2}cancel-in-progress: false\n/);
  assert.deepEqual(Object.keys(jobs), ["guard", "login", "check", "publish", "confirm"]);
  for (const [name, job] of Object.entries(jobs)) {
    const mayLogIn = ["login", "publish"].includes(name);
    assert.equal(job.includes("id-token: write"), mayLogIn, name);
    assert.equal(job.includes("\n    environment: stores\n"), mayLogIn, name);
  }
  assert.ok(!/uses:|node |npm /.test(jobs.guard));
  assert.match(jobs.guard, /compare\/refs\/heads\/main\.\.\.\$GITHUB_SHA" --jq \.status \| grep -qxE 'behind\|identical'\n/);
  assert.match(jobs.guard, /contents\/\.github\/workflows\/publish-editor\.yml"\n {10}now="\$\(gh api "\$file\?ref=refs\/heads\/main" --jq \.sha\)"\n {10}here="\$\(gh api "\$file\?ref=\$GITHUB_SHA" --jq \.sha\)"\n[^\n]+\n {10}test "\$\{#now\}" -eq 40 && test "\$now" = "\$here"\n/);
  assert.match(jobs.guard, /environments\/stores\/deployment-branch-policies"[^\n]+\n[^\n]+\n {10}test "\$open" = "branch main, tag v\*"\n/);
  assert.match(jobs.login, /\n {4}needs: guard\n {4}if: github\.event_name == 'workflow_dispatch' && github\.ref == 'refs\/heads\/main'\n/);
  assert.ok(!/vsce publish|ovsx publish|gh release/.test(jobs.login));
  assert.match(jobs.check, /\n {4}needs: guard\n {4}if: github\.event_name == 'release'\n/);
  assert.match(jobs.publish, /\n {4}needs: check\n/);
  assert.match(jobs.confirm, /\n {4}needs:\n {6}- check\n {6}- publish\n {4}if: \$\{\{ !cancelled\(\) && needs\.check\.result == 'success' \}\}\n/);
  const order = ["release download", "verify-release.mjs", "vsce publish --oidc --pre-release --skip-duplicate --packagePath", "ovsx publish --trusted-publishing --skip-duplicate --packagePath"].map((step) => jobs.publish.indexOf(step));
  assert.ok(order[0] > 0 && order.every((place, i) => i === 0 || place > order[i - 1]), order.join(" "));
  assert.ok(!/cargo|vsce package|secrets\.|VSCE_PAT|OVSX_PAT|pack\.mjs|store\.mjs|continue-on-error/.test(text));
  assert.match(jobs.confirm, /confirm\.mjs "\$STORE" "\$TAG" "\$\{files\[@\]\}"\n?$/);
  const shops = Object.keys(STORES).map((shop) => ` {10}- ${shop}\n`).join("");
  for (const name of ["publish", "confirm"]) {
    assert.match(jobs[name], new RegExp(`\n {4}strategy:\n {6}fail-fast: false\n {6}matrix:\n {8}store:\n${shops} {4}steps:\n`), name);
  }
});

test("the workflow runs no file of this project before it has compared all of them with the hashes it holds", async () => {
  const text = await workflow("publish-editor.yml");
  const block = (name) => new RegExp(`\n {2}${name}: \\|-\n((?: {4}\\S.*\n)+)`).exec(text)[1].split("\n").filter(Boolean).map((line) => line.trim());
  const hashes = block("HASHES").map((line) => line.split("  "));
  assert.deepEqual(block("FILES"), hashes.map(([, file]) => `/${file}`));
  for (const [hash, file] of hashes) {
    const now = (await readFile(path.join(here, "..", "..", file), "utf8")).replaceAll("\r\n", "\n");
    assert.equal(sha256(now), hash, `${file} was changed: put its new hash in publish-editor.yml`);
  }
  const known = new Set(hashes.map(([, file]) => file));
  for (const file of [...known].filter((name) => name.endsWith(".mjs"))) {
    const code = await readFile(path.join(here, "..", "..", file), "utf8");
    for (const [, from] of code.matchAll(/(?:\bfrom|\bimport)\s*\(?\s*["'](\.[^"']+)["']/g)) {
      assert.ok(known.has(path.posix.join(path.posix.dirname(file), from)), `${file} loads ${from}`);
    }
  }
  const jobs = text.slice(text.indexOf("\njobs:\n")).split(/\n {2}(?=[a-z]+:\n)/).slice(1);
  assert.equal(jobs.length, 5);
  for (const job of jobs.filter((part) => !part.startsWith("guard:"))) {
    const steps = job.slice(job.indexOf("\n    steps:\n")).trimEnd().split(/\n {6}- /).slice(1);
    assert.match(steps[0], /^uses: actions\/checkout@[0-9a-f]{40}\n {8}with:\n {10}persist-credentials: false\n {10}sparse-checkout: \$\{\{ env\.FILES \}\}\n {10}sparse-checkout-cone-mode: false$/);
    assert.match(steps[1], /^name: [^\n]+\n {8}run: sha256sum --check --strict <<< "\$HASHES"$/);
    assert.match(steps[2], /^uses: actions\/setup-node@[0-9a-f]{40}\n {8}with:\n {10}node-version: \d+\.\d+\.\d+\n {10}package-manager-cache: false$/);
    assert.ok(steps.length > 3 && steps.slice(3).every((step) => !step.includes("uses:")));
  }
});

test("no workflow puts a value of its own into a script, and every action is fixed by its commit", async () => {
  for (const name of ["ci.yml", "publish-editor.yml"]) {
    const text = await workflow(name);
    const scripts = [...text.matchAll(/^( *)(?:- )?run:(.*(?:\n\1 .*)*)/gm)].map(([, , body]) => body);
    assert.equal(scripts.length, text.match(/\brun:/g).length, name);
    assert.deepEqual(scripts.filter((body) => body.includes("${{")), [], name);
    const uses = text.split("\n").filter((line) => line.includes("uses:"));
    assert.ok(uses.length > 0, name);
    for (const line of uses) {
      assert.match(line, /^ +(?:- )?uses: actions\/[a-z-]+(?:\/[a-z-]+)?@[0-9a-f]{40}$/, name);
    }
  }
  assert.doesNotMatch(await workflow("ci.yml"), /id-token|environment:|secrets\.|: write/);
});

test("every publishing tool is fixed by version and hash", async () => {
  const tools = JSON.parse(await readFile(path.join(here, "package.json"), "utf8")).devDependencies;
  const locked = JSON.parse(await readFile(path.join(here, "package-lock.json"), "utf8")).packages;
  for (const [name, version] of Object.entries(tools)) {
    assert.equal(locked[`node_modules/${name}`].version, version);
  }
  for (const [name, item] of Object.entries(locked).filter(([key]) => key !== "")) {
    assert.match(item.integrity, /^sha512-/, name);
    assert.match(item.resolved, /^https:\/\/registry\.npmjs\.org\//, name);
  }
});
