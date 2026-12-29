import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";
import path from "node:path";
import { pathToFileURL } from "node:url";
import { EXTENSION, platformOf, versionOf } from "./verify-release.mjs";

const { publisher, name } = EXTENSION;
const sha256 = (bytes) => createHash("sha256").update(bytes).digest("hex");

export const STORES = Object.freeze({
  "Visual Studio Marketplace": (store, platform) =>
    `https://marketplace.visualstudio.com/_apis/public/gallery/publishers/${publisher}/vsextensions/${name}/${store}/vspackage${platform === "universal" ? "" : `?targetPlatform=${platform}`}`,
  "Open VSX": (store, platform) =>
    `https://open-vsx.org/api/${publisher}/${name}/${platform}/${store}/file/${publisher}.${name}-${store}${platform === "universal" ? "" : `@${platform}`}.vsix`,
});

async function hashOf(url, get) {
  const answer = await get(url);
  if (!answer.ok) {
    throw new Error(`the store answered ${answer.status}`);
  }
  return sha256(Buffer.from(await answer.arrayBuffer()));
}

export async function confirm({ shop, tag, files, tries = 40, pause = 30_000, get = fetch, say = console.log }) {
  const { version, store } = versionOf(tag);
  if (!Object.hasOwn(STORES, shop) || files.length === 0) {
    throw new Error(`nothing to compare: store ${JSON.stringify(shop)}, ${files.length} files`);
  }
  for (const file of files) {
    const platform = platformOf(file, version);
    if (platform === null) {
      throw new Error(`${path.basename(file)} is not an editor package of ${version}`);
    }
    const wanted = sha256(await readFile(file));
    const url = STORES[shop](store, platform);
    let last = "";
    for (let round = 1; last !== wanted; round += 1) {
      last = await hashOf(url, get).catch((error) => error.message);
      if (last !== wanted && round >= tries) {
        throw new Error(`${shop}: ${store} for ${platform} is not the signed file ${wanted} after ${tries} tries · the last answer was: ${last}`);
      }
      if (last !== wanted) {
        await new Promise((resolve) => setTimeout(resolve, pause));
      }
    }
    say(`${shop}: ${store} for ${platform} is public, and it is the signed file ${path.basename(file)} (${wanted})`);
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const [shop = "", tag = "", ...files] = process.argv.slice(2);
  try {
    await confirm({ shop, tag, files });
  } catch (error) {
    console.error(error.message);
    process.exit(1);
  }
}
