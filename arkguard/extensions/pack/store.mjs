import { execFile } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdir, mkdtemp, readFile, readdir, rm, writeFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { promisify } from "node:util";
import { PACKAGE_FILES, RELEASE_REPO, checkFileList } from "./file-lists.mjs";
import { DEFAULT_PARTS, PLATFORM, REPO_ROOT, SCAN_ONLY, checkNoLocalData, checkSource, pluginFiles, readParts, sourceState, vscodeFiles } from "./pack.mjs";
import { unzip } from "./unzip.mjs";
import { zip } from "./zip.mjs";

const here = path.dirname(fileURLToPath(import.meta.url));
export const VSCE_FOLDER = path.join(here, "vsce");
export const DEFAULT_STORE_OUT = path.join(REPO_ROOT, "target", "dist", "store-packages");
const VSCE_ENTRY = path.join(VSCE_FOLDER, "node_modules", "@vscode", "vsce", "vsce");
const FIXED_TIME = "1767225600";
const REMOVE = { recursive: true, force: true, maxRetries: 5, retryDelay: 200 };
const REMOVE_FILE = { force: true, maxRetries: 5, retryDelay: 200 };
const RELEASE_FOLDER = "github-release";
const OWN_FILE = /^(arkadianguard-vscode-[\w.-]+-store\.vsix|marketplace\.json|SHA256SUMS\.txt)$/;
const OWN_RELEASE_FILE = /^(arkadianguard-claude-code-[\w.-]+\.zip|arkadianguard-vscode-[\w.-]+-store\.vsix|SHA256SUMS)$/;
const sha256 = (bytes) => createHash("sha256").update(bytes).digest("hex");

export function storeVersion(version) {
  const found = /^(0\.\d+\.\d+)-(internal|preview|alpha|beta|rc)(\.\d+)?$/.exec(version);
  if (found === null) {
    throw new Error(`${version} cannot go to a store: it needs a pre-release label other than -dev (REL-8), and a version from 1.0.0 needs the owner's own order (REL-1)`);
  }
  if (Number(found[1].split(".")[1]) % 2 === 0) {
    throw new Error(`${version} cannot go to a store as a pre-release: the Marketplace keeps even middle numbers for releases, so use an odd one, such as 0.9 or 0.11 (REL-8)`);
  }
  return found[1];
}

async function runVsce(stage, out, target) {
  const wanted = JSON.parse(await readFile(path.join(VSCE_FOLDER, "package.json"), "utf8")).devDependencies["@vscode/vsce"];
  const found = await readFile(path.join(path.dirname(VSCE_ENTRY), "package.json"), "utf8").then((text) => JSON.parse(text).version, () => null);
  if (found !== wanted) {
    throw new Error(`vsce ${wanted} was not found in ${VSCE_FOLDER} (found: ${found ?? "nothing"}); install it there with: npm ci --ignore-scripts`);
  }
  const args = [VSCE_ENTRY, "package", ...(target === null ? [] : ["--target", target]), "--pre-release", "--no-dependencies", "--allow-missing-repository", "--out", out];
  await promisify(execFile)(process.execPath, args, { cwd: stage, env: { ...process.env, SOURCE_DATE_EPOCH: FIXED_TIME }, windowsHide: true, timeout: 300_000, maxBuffer: 16 * 1024 * 1024 }).catch((error) => {
    throw new Error(`vsce made no package:\n${error.stdout ?? ""}${error.stderr ?? error.message}`);
  });
}

const readmeName = (text) => text.replaceAll("extension/readme.md", "extension/README.md").replaceAll("extension/changelog.md", "extension/CHANGELOG.md");
const plain = (bytes) => readmeName(bytes.toString("utf8")).replaceAll("&apos;", "&#39;").replace(/[ \t\r\n]*(\/?>|<)[ \t\r\n]*/g, "$1").trim();

export function checkStorePackage(name, made, expected, listed = PACKAGE_FILES.vscode) {
  const files = new Map([...made].map(([file, bytes]) => [readmeName(file), bytes]));
  if (files.size !== made.size) {
    throw new Error(`${name} holds the README twice, or the changelog, so nothing was kept`);
  }
  checkFileList(name, [...files.keys()].map((file) => ({ name: file })), listed);
  const readme = [...made.keys()].find((file) => readmeName(file) === "extension/README.md");
  if (readme !== undefined && !made.get("extension.vsixmanifest").includes(`Path="${readme}"`)) {
    throw new Error(`${name} does not describe the extension as expected: its page text is ${readme}`);
  }
  for (const file of expected) {
    const bytes = files.get(file.name);
    if (["[Content_Types].xml", "extension.vsixmanifest"].includes(file.name)) {
      if (plain(bytes) !== plain(file.bytes)) {
        throw new Error(`${file.name} in ${name} does not describe the extension as expected:\n${plain(bytes)}\n${plain(file.bytes)}`);
      }
    } else if (!bytes.equals(file.bytes)) {
      throw new Error(`${file.name} in ${name} was changed by vsce, so nothing was kept`);
    }
  }
}

export function checkChangelog(text, version) {
  const newest = /^## (\S+)/m.exec(text)?.[1] ?? "missing";
  if (newest !== version) {
    throw new Error(`the first entry in the changelog of the editor extension is ${newest}, not ${version}, and people read it in the store`);
  }
}

async function editorPackage(read, version, file, run, computer, target, listed) {
  const expected = (await vscodeFiles(read, storeVersion(version), target)).files;
  if (!expected.find((item) => item.name === "extension/README.md").bytes.includes(`\`${version}\``)) {
    throw new Error(`the README of the editor extension does not name ${version}, and the store page has to (REL-2)`);
  }
  checkChangelog(expected.find((item) => item.name === "extension/CHANGELOG.md").bytes.toString("utf8"), version);
  await mkdir(path.join(REPO_ROOT, "target", "dist"), { recursive: true });
  const work = await mkdtemp(path.join(REPO_ROOT, "target", "dist", "store-stage-"));
  try {
    const stage = path.join(work, "extension");
    for (const item of expected.filter(({ name }) => name.startsWith("extension/"))) {
      const place = path.join(work, item.name === "extension/LICENSE.txt" ? "extension/LICENSE" : item.name);
      await mkdir(path.dirname(place), { recursive: true });
      await writeFile(place, item.bytes);
    }
    const out = path.join(work, "made.vsix");
    await run(stage, out, target);
    const bytes = await readFile(out);
    const made = unzip(bytes);
    checkStorePackage(file, made, expected, listed);
    checkNoLocalData(file, [...made].map(([name, body]) => ({ name, bytes: body })), computer);
    return bytes;
  } finally {
    await rm(work, REMOVE);
  }
}

export function marketplace(version, file, hash) {
  return {
    name: "arkadianguard",
    description: "ArkadianGuard plugin for Claude Code. Pre-release / Non-official.",
    owner: { name: "ArkadianHaus" },
    plugins: [
      {
        name: "arkguard",
        description: "Checks every Claude Code tool call on this computer: ask or deny, never allow. Windows only for now. Pre-release / Non-official.",
        source: { source: "archive", url: `https://github.com/${RELEASE_REPO}/releases/download/v${version}/${file}`, sha256: hash },
      },
    ],
  };
}

async function entries(folder) {
  return readdir(folder, { withFileTypes: true }).catch((error) => {
    if (error.code === "ENOENT") {
      return [];
    }
    throw error;
  });
}

async function clearOut(out) {
  const release = path.join(out, RELEASE_FOLDER);
  const top = await entries(out);
  const inner = top.some((entry) => entry.name === RELEASE_FOLDER && entry.isDirectory()) ? await entries(release) : [];
  const files = [...top.filter((entry) => entry.name !== RELEASE_FOLDER || !entry.isDirectory()).map((entry) => ({ entry, own: OWN_FILE, folder: out })), ...inner.map((entry) => ({ entry, own: OWN_RELEASE_FILE, folder: release }))];
  const foreign = files.filter(({ entry, own }) => !entry.isFile() || !own.test(entry.name)).map(({ entry }) => entry.name);
  if (foreign.length > 0) {
    throw new Error(`${out} holds other files (${foreign.join(", ")}), so nothing was made or removed; move them first`);
  }
  for (const { entry, folder } of files) {
    await rm(path.join(folder, entry.name), REMOVE_FILE);
  }
}

export async function packStore({ parts = DEFAULT_PARTS, out = DEFAULT_STORE_OUT, source = sourceState(), run = runVsce, computer } = {}) {
  await clearOut(out);
  const read = await readParts(parts);
  const { version } = read;
  storeVersion(version);
  checkSource(read, JSON.parse(await readFile(path.join(REPO_ROOT, "extensions", "vscode", "package.json"), "utf8")).version, source);
  const made = await pluginFiles(read);
  checkSource(read, made.version, source);
  const zipName = `arkadianguard-claude-code-${version}-${PLATFORM}.zip`;
  checkNoLocalData(zipName, made.files, computer);
  checkFileList(zipName, made.files, PACKAGE_FILES.plugin);
  const editorName = `arkadianguard-vscode-${version}-${PLATFORM}-store.vsix`;
  const editor = await editorPackage(read, version, editorName, run, computer, PLATFORM, PACKAGE_FILES.vscode);
  const scanName = `arkadianguard-vscode-${version}-${SCAN_ONLY}-store.vsix`;
  const scan = await editorPackage(read, version, scanName, run, computer, null, PACKAGE_FILES.vscodeScan);
  const plugin = zip(made.files);
  const catalog = Buffer.from(`${JSON.stringify(marketplace(version, zipName, sha256(plugin)), null, 2)}\n`);
  const packages = Object.entries({ [editorName]: editor, [`${RELEASE_FOLDER}/${zipName}`]: plugin, "marketplace.json": catalog, [scanName]: scan, [`${RELEASE_FOLDER}/${editorName}`]: editor }).map(([file, bytes]) => ({ file, bytes, sha256: sha256(bytes) }));
  try {
    await mkdir(path.join(out, RELEASE_FOLDER), { recursive: true });
    for (const item of packages) {
      await writeFile(path.join(out, item.file), item.bytes);
    }
    await writeFile(path.join(out, RELEASE_FOLDER, "SHA256SUMS"), `${sha256(plugin)}  ${zipName}\n${sha256(editor)}  ${editorName}\n`);
    await writeFile(path.join(out, "SHA256SUMS.txt"), packages.map((item) => `${item.sha256}  ${item.file}\n`).join(""));
  } catch (error) {
    await clearOut(out);
    throw error;
  }
  return { out, version, store: storeVersion(version), commit: read.commit, packages };
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    const { out, store, commit, packages } = await packStore();
    for (const item of packages) {
      console.log(`${item.sha256}  ${item.file}  ${item.bytes.length} bytes`);
    }
    console.log(`store files (${store}, pre-release) of commit ${commit} in ${out} (nothing was published)`);
  } catch (error) {
    console.error(error.message);
    process.exit(1);
  }
}
