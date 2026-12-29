import { createHash, createPublicKey, verify } from "node:crypto";
import { readFile, readdir } from "node:fs/promises";
import path from "node:path";
import { pathToFileURL } from "node:url";
import { unzip } from "../../arkguard/extensions/pack/unzip.mjs";

const KEY_LIST = path.resolve(import.meta.dirname, "..", "..", "arkguard", "crates", "core", "rules", "release-keys.toml");
const SUM_LINE = /^([0-9a-f]{64}) {2}([A-Za-z0-9][A-Za-z0-9._-]*)$/;
export const EXTENSION = Object.freeze({ publisher: "arkadianguard", name: "arkguard" });
const PACKAGE = /^arkadianguard-vscode-(.+)-(win32-x64|scan-only)-store\.vsix$/;

export function platformOf(file, version) {
  const [, made, kind] = PACKAGE.exec(path.basename(file)) ?? [];
  if (made !== version) {
    return null;
  }
  return kind === "scan-only" ? "universal" : kind;
}

export function versionOf(tag) {
  const [, version, store, middle] = /^v((0\.(\d+)\.\d+)-(?:internal|preview|alpha|beta|rc)(?:\.\d+)?)$/.exec(tag) ?? [];
  if (version === undefined || Number(middle) % 2 === 0) {
    throw new Error(`the tag ${JSON.stringify(tag)} is not one of a pre-release that a store may get, so nothing may be published`);
  }
  return { version, store };
}

export function releaseKeys(text) {
  const all = text
    .split("[[key]]")
    .slice(1)
    .map((part) => ({
      purpose: /^purpose = "([a-z]+)"$/m.exec(part)?.[1],
      key: /^key = "([A-Za-z0-9+/=]+)"$/m.exec(part)?.[1],
      revoked: /revoked/.test(part) ? /^revoked = (true|false)$/m.exec(part)?.[1] : "false",
    }));
  const listed = all.filter((entry) => entry.purpose === undefined || entry.purpose === "release");
  const withdrawn = listed.filter((entry) => entry.revoked === "true").map((entry) => entry.key);
  const keys = listed.map((entry) => entry.key).filter((key) => !withdrawn.includes(key));
  if (keys.length === 0 || listed.some((entry) => Object.values(entry).includes(undefined))) {
    throw new Error("the list of release keys could not be read or holds no key in use, so nothing was checked");
  }
  return keys;
}

function signedBy(keys, sums, signature) {
  return keys.some((key) => verify(null, sums, createPublicKey({ key: Buffer.from(key, "base64"), format: "der", type: "spki" }), signature));
}

function listedHashes(sums) {
  const listed = new Map();
  for (const line of sums.toString("utf8").split("\n").filter((text) => text !== "")) {
    const [, hash, name] = SUM_LINE.exec(line) ?? [];
    if (name === undefined || listed.has(name)) {
      throw new Error("SHA256SUMS holds a line that is not one hash and one file name, so nothing may be published");
    }
    listed.set(name, hash);
  }
  return listed;
}

export async function verifyRelease({ folder, tag, keys }) {
  const { version, store } = versionOf(tag);
  const sums = await readFile(path.join(folder, "SHA256SUMS"));
  if (!signedBy(keys, sums, await readFile(path.join(folder, "SHA256SUMS.sig")))) {
    throw new Error("SHA256SUMS is not signed with a release key of ArkadianGuard, so nothing may be published");
  }
  const listed = listedHashes(sums);
  const found = (await readdir(folder)).filter((name) => name.endsWith(".vsix")).sort();
  if (found.length === 0) {
    throw new Error(`the release holds no editor package of ${version}`);
  }
  for (const name of found) {
    const bytes = await readFile(path.join(folder, name));
    if (platformOf(name, version) === null || listed.get(name) !== createHash("sha256").update(bytes).digest("hex")) {
      throw new Error(`${name} is not the signed editor package of ${version}, so nothing may be published`);
    }
    const inside = JSON.parse(unzip(bytes).get("extension/package.json"));
    if (inside.publisher !== EXTENSION.publisher || inside.name !== EXTENSION.name || inside.version !== store) {
      throw new Error(`${name} is not ${EXTENSION.publisher}.${EXTENSION.name} ${store} inside, so nothing may be published`);
    }
  }
  return found.map((name) => path.join(folder, name));
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    const [folder = ".", tag = ""] = process.argv.slice(2);
    const keys = releaseKeys(await readFile(KEY_LIST, "utf8"));
    console.log((await verifyRelease({ folder: path.resolve(folder), tag, keys })).join("\n"));
  } catch (error) {
    console.error(error.message);
    process.exit(1);
  }
}
