import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdir, mkdtemp, readFile, readdir, rm, writeFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { build } from "../browser/scripts/build.mjs";
import { BUILD_MARKER, KNOWN_EXAMPLES, LEGAL, PACKAGE_FILES, PARTS_RECORD, PUBLIC_NAMES, checkFileList } from "./file-lists.mjs";
import { localData, patternsOfThisComputer } from "./local-paths.mjs";
import { zip } from "./zip.mjs";

const here = path.dirname(fileURLToPath(import.meta.url));
export const REPO_ROOT = path.resolve(here, "..", "..");
export const DEFAULT_PARTS = path.join(REPO_ROOT, "target", "dist", "extension-parts");
export const DEFAULT_OUT = path.join(REPO_ROOT, "target", "dist", "extension-packages");
export const PLATFORM = "win32-x64";
export const SCAN_ONLY = "scan-only";
const MAKE_PARTS = "make the parts again with: cargo xtask extension-parts";
const sha256 = (bytes) => createHash("sha256").update(bytes).digest("hex");

async function filesIn(folder, prefix = "", skip = () => false) {
  const out = [];
  for (const entry of await readdir(folder, { withFileTypes: true })) {
    const name = `${prefix}${entry.name}`;
    const full = path.join(folder, entry.name);
    if (skip(name)) {
      continue;
    }
    if (entry.isDirectory()) {
      out.push(...(await filesIn(full, `${name}/`, skip)));
    } else if (entry.isFile()) {
      out.push({ name, bytes: await readFile(full) });
    } else {
      throw new Error(`${full} is not a plain file, so it was not packed`);
    }
  }
  return out;
}

const under = (folder, files) => files.map((file) => ({ name: `${folder}/${file.name}`, bytes: file.bytes }));

async function legalFiles() {
  return Promise.all(LEGAL.map(async (name) => ({ name, bytes: await readFile(path.join(REPO_ROOT, name)) })));
}

export function sourceState(root = REPO_ROOT) {
  const git = (...args) => execFileSync("git", ["--no-optional-locks", "-C", root, ...args], { encoding: "utf8", windowsHide: true, stdio: ["ignore", "pipe", "pipe"] }).trim();
  return { commit: git("rev-parse", "HEAD"), changed: git("status", "--porcelain") };
}

function readRecord(parts, bytes) {
  let record;
  try {
    record = JSON.parse(bytes.toString("utf8"));
  } catch {
    record = null;
  }
  const { version, commit, files } = record ?? {};
  const fits =
    record?.record === 1 &&
    typeof version === "string" &&
    /^[0-9a-f]{40,64}$/.test(commit) &&
    files !== null &&
    typeof files === "object" &&
    Object.values(files).every((hash) => /^[0-9a-f]{64}$/.test(hash));
  if (!fits) {
    throw new Error(`${PARTS_RECORD} in ${parts} could not be read, so it is not known where the parts come from; ${MAKE_PARTS}`);
  }
  return { version, commit, files: new Map(Object.entries(files)) };
}

export async function readParts(parts) {
  const found = new Map((await filesIn(parts).catch((error) => (error.code === "ENOENT" ? [] : Promise.reject(error)))).map((file) => [file.name, file.bytes]));
  const recordBytes = found.get(PARTS_RECORD);
  if (recordBytes === undefined) {
    throw new Error(`${PARTS_RECORD} was not found in ${parts}, so it is not known where the parts come from; ${MAKE_PARTS}`);
  }
  const { version, commit, files } = readRecord(parts, recordBytes);
  found.delete(PARTS_RECORD);
  for (const [name, bytes] of found) {
    if (files.get(name) !== sha256(bytes)) {
      throw new Error(`${name} in ${parts} is not the file that was built; ${MAKE_PARTS}`);
    }
  }
  const missing = [...files.keys()].find((name) => !found.has(name));
  if (missing !== undefined) {
    throw new Error(`${missing} was not found in ${parts}; ${MAKE_PARTS}`);
  }
  return { version, commit, folder: parts, files: found };
}

function part(parts, name) {
  const bytes = parts.files.get(name);
  if (bytes === undefined) {
    throw new Error(`${name} was not found in ${parts.folder}; ${MAKE_PARTS}`);
  }
  return bytes;
}

function notices(parts, folders) {
  return folders.flatMap((folder) => {
    part(parts, `${folder}/THIRD-PARTY-NOTICES.txt`);
    return [...parts.files].filter(([name]) => name.startsWith(`${folder}/`)).map(([name, bytes]) => ({ name: `third-party/${name}`, bytes }));
  });
}

export function checkNoLocalData(name, files, computer) {
  const patterns = patternsOfThisComputer(REPO_ROOT, { computer, known: PUBLIC_NAMES });
  for (const file of files) {
    const base = file.name.split("/").pop();
    if (localData(file.bytes, patterns, KNOWN_EXAMPLES[base]) !== null) {
      throw new Error(`${file.name} in ${name} names a folder of a user on this computer, or the computer itself, so nothing was packed`);
    }
  }
}

export function checkSource(parts, version, source) {
  if (source.changed !== "") {
    throw new Error(`there are files that are not committed, so the packages would match no commit:\n${source.changed}`);
  }
  if (parts.commit !== source.commit) {
    throw new Error(`the parts were built from commit ${parts.commit}, but the source is at ${source.commit}; ${MAKE_PARTS}`);
  }
  if (parts.version !== version) {
    throw new Error(`the parts are version ${parts.version}, but the extensions are ${version}; ${MAKE_PARTS}`);
  }
}

async function browserFiles(parts) {
  await mkdir(path.join(REPO_ROOT, "target", "dist"), { recursive: true });
  const stage = await mkdtemp(path.join(REPO_ROOT, "target", "dist", "browser-stage-"));
  try {
    const wasm = path.join(stage, "arkguard_wasm.wasm");
    await writeFile(wasm, part(parts, "arkguard_wasm.wasm"));
    const { manifest } = await build({ out: path.join(stage, "browser"), wasm });
    const files = await filesIn(path.join(stage, "browser"), "", (name) => name === BUILD_MARKER);
    const readme = { name: "README.md", bytes: await readFile(path.join(REPO_ROOT, "extensions", "browser", "README.md")) };
    return { version: manifest.version_name, files: [...files, readme, ...(await legalFiles()), ...notices(parts, ["engine"])] };
  } finally {
    await rm(stage, { recursive: true, force: true });
  }
}

const xml = (text) => String(text).replace(/[&<>"']/g, (char) => `&#${char.charCodeAt(0)};`);

function vsixManifest(manifest, target) {
  const platform = target === null ? "" : ` TargetPlatform="${target}"`;
  return `<?xml version="1.0" encoding="utf-8"?>
<PackageManifest Version="2.0.0" xmlns="http://schemas.microsoft.com/developer/vsx-schema/2011" xmlns:d="http://schemas.microsoft.com/developer/vsx-schema-design/2011">
  <Metadata>
    <Identity Language="en-US" Id="${xml(manifest.name)}" Version="${xml(manifest.version)}" Publisher="${xml(manifest.publisher)}"${platform}/>
    <DisplayName>${xml(manifest.displayName)}</DisplayName>
    <Description xml:space="preserve">${xml(manifest.description)}</Description>
    <Tags>${xml(manifest.keywords.join(","))}</Tags>
    <Categories>${xml(manifest.categories.join(","))}</Categories>
    <GalleryFlags>Public Preview</GalleryFlags>
    <Properties>
      <Property Id="Microsoft.VisualStudio.Code.Engine" Value="${xml(manifest.engines.vscode)}"/>
      <Property Id="Microsoft.VisualStudio.Code.ExtensionDependencies" Value=""/>
      <Property Id="Microsoft.VisualStudio.Code.ExtensionPack" Value=""/>
      <Property Id="Microsoft.VisualStudio.Code.ExtensionKind" Value="workspace"/>
      <Property Id="Microsoft.VisualStudio.Code.LocalizedLanguages" Value=""/>
      <Property Id="Microsoft.VisualStudio.Code.EnabledApiProposals" Value=""/>
      <Property Id="Microsoft.VisualStudio.Code.PreRelease" Value="true"/>
      <Property Id="Microsoft.VisualStudio.Code.ExecutesCode" Value="true"/>
      <Property Id="Microsoft.VisualStudio.Services.Links.Source" Value="${xml(manifest.repository.url)}"/>
      <Property Id="Microsoft.VisualStudio.Services.Links.Getstarted" Value="${xml(manifest.repository.url)}"/>
      <Property Id="Microsoft.VisualStudio.Services.Links.GitHub" Value="${xml(manifest.repository.url)}"/>
      <Property Id="Microsoft.VisualStudio.Services.Links.Support" Value="${xml(manifest.bugs.url)}"/>
      <Property Id="Microsoft.VisualStudio.Services.Links.Learn" Value="${xml(manifest.homepage)}"/>
      <Property Id="Microsoft.VisualStudio.Services.GitHubFlavoredMarkdown" Value="true"/>
      <Property Id="Microsoft.VisualStudio.Services.Content.Pricing" Value="Free"/>
    </Properties>
    <License>extension/LICENSE.txt</License>
    <Icon>extension/${xml(manifest.icon)}</Icon>
  </Metadata>
  <Installation>
    <InstallationTarget Id="Microsoft.VisualStudio.Code"/>
  </Installation>
  <Dependencies/>
  <Assets>
    <Asset Type="Microsoft.VisualStudio.Code.Manifest" Path="extension/package.json" Addressable="true"/>
    <Asset Type="Microsoft.VisualStudio.Services.Content.Details" Path="extension/README.md" Addressable="true"/>
    <Asset Type="Microsoft.VisualStudio.Services.Content.Changelog" Path="extension/CHANGELOG.md" Addressable="true"/>
    <Asset Type="Microsoft.VisualStudio.Services.Content.License" Path="extension/LICENSE.txt" Addressable="true"/>
    <Asset Type="Microsoft.VisualStudio.Services.Icons.Default" Path="extension/${xml(manifest.icon)}" Addressable="true"/>
  </Assets>
</PackageManifest>
`;
}

const CONTENT_TYPES = Object.freeze({
  ".html": "text/html",
  ".js": "application/javascript",
  ".json": "application/json",
  ".md": "text/markdown",
  ".mjs": "application/javascript",
  ".png": "image/png",
  ".svg": "image/svg+xml",
  ".txt": "text/plain",
  ".vsixmanifest": "text/xml",
  ".wasm": "application/wasm",
});

function contentTypes(files) {
  const extensions = new Set(files.map(({ name }) => path.posix.extname(name).toLowerCase()).filter((extension) => extension !== ""));
  const defaults = [...extensions].sort().map((extension) => `<Default Extension="${xml(extension)}" ContentType="${CONTENT_TYPES[extension] ?? "application/octet-stream"}"/>`);
  return `<?xml version="1.0" encoding="utf-8"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">${defaults.join("")}</Types>
`;
}

export async function vscodeFiles(parts, storeVersion = null, target = PLATFORM) {
  const root = path.join(REPO_ROOT, "extensions", "vscode");
  const manifest = JSON.parse(await readFile(path.join(root, "package.json"), "utf8"));
  const own = await filesIn(root, "", (name) => ["native", "test", "node_modules", ".gitignore"].includes(name));
  const { version } = manifest;
  if (storeVersion !== null) {
    manifest.version = storeVersion;
    own.find((file) => file.name === "package.json").bytes = Buffer.from(`${JSON.stringify(manifest, null, 2)}\n`);
  }
  const program = target === PLATFORM;
  const native = [
    ...(program ? [{ name: "native/arkguard.exe", bytes: part(parts, "arkguard.exe") }] : []),
    { name: "native/arkguard_wasm.wasm", bytes: part(parts, "arkguard_wasm.wasm") },
    { name: "native/arkguard-engine.mjs", bytes: await readFile(path.join(REPO_ROOT, "extensions", "engine", "arkguard-engine.mjs")) },
  ];
  const legal = (await legalFiles()).map((file) => (file.name === "LICENSE" ? { ...file, name: "LICENSE.txt" } : file));
  const inside = under("extension", [...own, ...native, ...legal, ...notices(parts, program ? ["engine", "program"] : ["engine"])]);
  const files = [...inside, { name: "extension.vsixmanifest", bytes: Buffer.from(vsixManifest(manifest, target)) }];
  return { version, files: [...files, { name: "[Content_Types].xml", bytes: Buffer.from(contentTypes(files)) }] };
}

export async function pluginFiles(parts) {
  const root = path.join(REPO_ROOT, "plugin", "claude-code");
  const manifest = JSON.parse(await readFile(path.join(root, ".claude-plugin", "plugin.json"), "utf8"));
  const own = await filesIn(root, "", (name) => name === "native");
  const files = [
    ...own,
    { name: "native/arkguard.exe", bytes: part(parts, "arkguard.exe") },
    ...(await legalFiles()),
    ...notices(parts, ["program"]),
  ];
  return { version: manifest.version, files: under("arkguard", files) };
}

export async function pack({ parts = DEFAULT_PARTS, out = DEFAULT_OUT, source = sourceState(), computer } = {}) {
  const read = await readParts(parts);
  const made = {
    browser: await browserFiles(read),
    vscode: await vscodeFiles(read),
    plugin: await pluginFiles(read),
    vscodeScan: await vscodeFiles(read, null, null),
  };
  const versions = new Set(Object.values(made).map((item) => item.version));
  if (versions.size !== 1) {
    throw new Error(`the three extensions have different versions: ${[...versions].join(", ")}`);
  }
  const [version] = versions;
  if (!/-(dev|internal|preview|alpha|beta|rc)/.test(version)) {
    throw new Error(`${version} has no pre-release label; an official package needs the owner's own order (REL-1)`);
  }
  const packages = [
    { file: `arkadianguard-browser-${version}.zip`, files: made.browser.files, listed: PACKAGE_FILES.browser },
    { file: `arkadianguard-vscode-${version}-${PLATFORM}.vsix`, files: made.vscode.files, listed: PACKAGE_FILES.vscode },
    { file: `arkadianguard-claude-code-${version}-${PLATFORM}.zip`, files: made.plugin.files, listed: PACKAGE_FILES.plugin },
    { file: `arkadianguard-vscode-${version}-${SCAN_ONLY}.vsix`, files: made.vscodeScan.files, listed: PACKAGE_FILES.vscodeScan },
  ];
  for (const item of packages) {
    checkNoLocalData(item.file, item.files, computer);
    checkFileList(item.file, item.files, item.listed);
    item.bytes = zip(item.files);
    item.sha256 = sha256(item.bytes);
  }
  checkSource(read, version, source);
  await mkdir(out, { recursive: true });
  for (const item of packages) {
    await writeFile(path.join(out, item.file), item.bytes);
  }
  await writeFile(path.join(out, "SHA256SUMS.txt"), packages.map((item) => `${item.sha256}  ${item.file}\n`).join(""));
  return { out, version, commit: read.commit, packages };
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    const { out, commit, packages } = await pack();
    for (const item of packages) {
      console.log(`${item.sha256}  ${item.file}  ${item.bytes.length} bytes  ${item.files.length} files`);
    }
    console.log(`pre-release packages of commit ${commit} in ${out} (nothing was published)`);
  } catch (error) {
    console.error(error.message);
    process.exit(1);
  }
}
