export const RELEASE_REPO = "CalivanSrie/ArkadianGuard";
export const PUBLIC_NAMES = Object.freeze([RELEASE_REPO, `https://github.com/${RELEASE_REPO}.git`, `https://github.com/${RELEASE_REPO}/issues`]);
export const PARTS_RECORD = "PARTS.json";
export const BUILD_MARKER = ".arkguard-browser-build";
export const LEGAL = Object.freeze([
  "LICENSE",
  "NOTICE",
  "TRADEMARKS.md",
  "legal/PRIVACY-EXTENSIONS.md",
  "legal/TERMS-OF-USE.md",
]);
export const KNOWN_EXAMPLES = Object.freeze({ "arkguard.exe": Object.freeze(["/home/dev"]) });

const noticesOf = (folder) => [`third-party/${folder}/THIRD-PARTY-NOTICES.txt`, `third-party/${folder}/third-party/rust-std-COPYRIGHT-library.html`];
const inside = (folder, names) => names.map((name) => `${folder}/${name}`);

const EDITOR = Object.freeze([
  "[Content_Types].xml",
  "extension.vsixmanifest",
  ...inside("extension", [
    "CHANGELOG.md",
    "README.md",
    "media/arkguard.svg",
    "media/icon.png",
    "native/arkguard-engine.mjs",
    "native/arkguard_wasm.wasm",
    "package.json",
    "src/cli.js",
    "src/commands.js",
    "src/diagnostics.js",
    "src/engine.js",
    "src/extension.js",
    "src/present.js",
    "src/quickfix.js",
    "src/scope.js",
    "src/settings.js",
    "src/shapes.js",
    "src/status.js",
    "src/views.js",
    "src/words.js",
    ...LEGAL.map((name) => (name === "LICENSE" ? "LICENSE.txt" : name)),
    ...noticesOf("engine"),
  ]),
]);

export const PACKAGE_FILES = Object.freeze({
  browser: Object.freeze([
    "README.md",
    "background/handler.mjs",
    "background/worker.mjs",
    "content/core.js",
    "content/dom.js",
    "content/main.js",
    "engine/arkguard-engine.mjs",
    "engine/arkguard_wasm.wasm",
    "icons/icon-128.png",
    "icons/icon-16.png",
    "icons/icon-32.png",
    "icons/icon-48.png",
    "lib/popup-text.mjs",
    "lib/protocol.mjs",
    "lib/replace.mjs",
    "lib/sites.mjs",
    "manifest.json",
    "popup/popup.css",
    "popup/popup.html",
    "popup/popup.mjs",
    "sites/chatgpt.js",
    "sites/claude.js",
    "sites/copilot.js",
    "sites/deepseek.js",
    "sites/gemini.js",
    "sites/grok.js",
    "sites/mistral.js",
    "sites/perplexity.js",
    "sites/sites.json",
    ...LEGAL,
    ...noticesOf("engine"),
  ]),
  vscode: Object.freeze([...EDITOR, ...inside("extension", ["native/arkguard.exe", ...noticesOf("program")])]),
  vscodeScan: EDITOR,
  plugin: Object.freeze(
    inside("arkguard", [
      ".claude-plugin/plugin.json",
      "README.md",
      "hooks/hooks.json",
      "native/arkguard.exe",
      ...LEGAL,
      ...noticesOf("program"),
    ]),
  ),
});

export function checkFileList(name, files, listed) {
  const found = new Set(files.map((file) => file.name));
  const extra = [...found].filter((file) => !listed.includes(file)).sort();
  const missing = listed.filter((file) => !found.has(file));
  if (extra.length > 0) {
    throw new Error(`${name} would hold files that are not on its list, so nothing was packed: ${extra.join(", ")}; remove them, or add them to extensions/pack/file-lists.mjs`);
  }
  if (missing.length > 0) {
    throw new Error(`${name} would lack files that are on its list, so nothing was packed: ${missing.join(", ")}`);
  }
}
