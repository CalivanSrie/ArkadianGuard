"use strict";

const { test } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const h = require("./harness");
const { createFakeVscode } = require("./fake-vscode");
const settings = require("../src/settings");

const NETWORK_MODULE = new RegExp('require\\("(node:)?(http|https|http2|net|tls|dgram|dns)"\\)');
const REQUIRE_CALL = new RegExp('require\\("([^"]+)"\\)', "g");
const manifest = JSON.parse(fs.readFileSync(path.join(h.EXTENSION_DIR, "package.json"), "utf8"));

function files(dir) {
  const out = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (entry.name === "native" || entry.name === "node_modules") {
      continue;
    }
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      out.push(...files(full));
    } else {
      out.push(full);
    }
  }
  return out;
}

function commentsIn(source) {
  const found = [];
  const stack = ["code"];
  const depth = [0];
  let line = 1;
  for (let i = 0; i < source.length; i += 1) {
    const c = source[i];
    const next = source[i + 1];
    const state = stack[stack.length - 1];
    if (c === "\n") {
      line += 1;
    }
    if (state === "code") {
      if (c === "/" && (next === "/" || next === "*")) {
        found.push(line);
      } else if (c === '"' || c === "'") {
        stack.push(c);
      } else if (c === "`") {
        stack.push("`");
      } else if (c === "{") {
        depth[depth.length - 1] += 1;
      } else if (c === "}") {
        if (depth[depth.length - 1] === 0 && stack.length > 1) {
          stack.pop();
          depth.pop();
        } else {
          depth[depth.length - 1] -= 1;
        }
      }
    } else if (c === "\\") {
      i += 1;
    } else if (state === "`" && c === "$" && next === "{") {
      stack.push("code");
      depth.push(0);
      i += 1;
    } else if (c === state) {
      stack.pop();
    }
  }
  return found;
}

test("vsc_2 the program path is machine scoped, restricted when untrusted and defaults to native", () => {
  const setting = manifest.contributes.configuration.properties["arkguard.cliPath"];
  assert.equal(setting.scope, "machine");
  assert.equal(setting.default, "");
  assert.deepEqual(manifest.capabilities.untrustedWorkspaces.restrictedConfigurations, ["arkguard.cliPath"]);
  assert.equal(settings.defaultCliPath("/x/ext", "win32"), path.join("/x/ext", "native", "arkguard.exe"));
  assert.equal(settings.defaultCliPath("/x/ext", "linux"), path.join("/x/ext", "native", "arkguard"));
  const engine = settings.enginePaths(h.EXTENSION_DIR);
  assert.equal(engine.root, h.EXTENSION_DIR);
  assert.equal(engine.loader, path.join(h.EXTENSION_DIR, "native", "arkguard-engine.mjs"));
  assert.equal(engine.wasm, path.join(h.EXTENSION_DIR, "native", "arkguard_wasm.wasm"));
  assert.match(fs.readFileSync(path.join(h.EXTENSION_DIR, ".gitignore"), "utf8"), /^native\/$/m);
});

test("vsc_2 workspace values for the program path are ignored", () => {
  const evil = path.resolve(h.EXTENSION_DIR, "evil-program");
  const { vscode } = createFakeVscode({
    settings: { "arkguard.cliPath": { workspaceValue: evil, workspaceFolderValue: evil } },
  });
  assert.equal(settings.resolveCliPath(vscode, "/x/ext", "linux"), path.join("/x/ext", "native", "arkguard"));
  const mine = path.resolve("/opt/arkguard/arkguard");
  const { vscode: user } = createFakeVscode({ settings: { "arkguard.cliPath": { globalValue: mine, workspaceValue: evil } } });
  assert.equal(settings.resolveCliPath(user, "/x/ext", "linux"), mine);
});

test("vsc_2 a relative or non-text program path is refused", () => {
  for (const globalValue of ["arkguard", "./native/arkguard", 42]) {
    const { vscode } = createFakeVscode({ settings: { "arkguard.cliPath": { globalValue } } });
    assert.throws(() => settings.resolveCliPath(vscode, "/x/ext"), settings.SettingError);
  }
});

test("vsc_2 on Windows the program path must start with a drive letter; network and root-relative paths are refused", () => {
  for (const [globalValue, pattern] of [
    ["\\\\host\\share\\arkguard.exe", /network \(UNC\) path/],
    ["//host/share/arkguard.exe", /network \(UNC\) path/],
    ["\\\\?\\C:\\arkguard.exe", /network \(UNC\) path/],
    ["\\arkguard.exe", /starts with a drive letter/],
    ["/opt/arkguard", /starts with a drive letter/],
    ["C:arkguard.exe", /starts with a drive letter/],
    ["arkguard.exe", /starts with a drive letter/],
  ]) {
    const { vscode } = createFakeVscode({ settings: { "arkguard.cliPath": { globalValue } } });
    assert.throws(
      () => settings.resolveCliPath(vscode, "C:\\ext", "win32"),
      (e) => e instanceof settings.SettingError && pattern.test(e.message),
      globalValue,
    );
  }
  for (const globalValue of ["C:\\Tools\\arkguard.exe", "d:/tools/arkguard.exe"]) {
    const { vscode } = createFakeVscode({ settings: { "arkguard.cliPath": { globalValue } } });
    assert.equal(settings.resolveCliPath(vscode, "C:\\ext", "win32"), globalValue);
  }
});

test("vsc_2 the engine loader and engine file are loaded only from inside the extension folder", async (t) => {
  const { EngineHost } = require("../src/engine");
  const outsideLoader = new EngineHost({ ...h.REAL_ENGINE, loader: h.BUILT_ENGINE.loader });
  await assert.rejects(outsideLoader.scan("x", "strict"), (e) => e.kind === "load" && /engine loader at .* is outside the extension folder/.test(e.message));
  const outsideWasm = new EngineHost({ ...h.REAL_ENGINE, wasm: h.BUILT_ENGINE.wasm });
  await assert.rejects(outsideWasm.scan("x", "strict"), (e) => e.kind === "load" && /engine file at .* is outside the extension folder/.test(e.message));
  const dir = h.tempDir("arkguard-ext-link-");
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const root = path.join(dir, "ext");
  fs.mkdirSync(path.join(root, "native"), { recursive: true });
  const outside = path.join(dir, "outside.mjs");
  fs.copyFileSync(h.REAL_ENGINE.loader, outside);
  fs.copyFileSync(h.REAL_ENGINE.loader, path.join(root, "native", "arkguard-engine.mjs"));
  fs.writeFileSync(path.join(dir, "outside.wasm"), "not wasm");
  try {
    fs.symlinkSync(path.join(dir, "outside.wasm"), path.join(root, "native", "arkguard_wasm.wasm"));
  } catch (error) {
    t.skip(`symlinks are not available here (${error.code})`);
    return;
  }
  const linked = new EngineHost(settings.enginePaths(root));
  await assert.rejects(linked.scan("x", "strict"), (e) => e.kind === "load" && /engine file at .* is outside the extension folder/.test(e.message));
  fs.rmSync(path.join(root, "native", "arkguard_wasm.wasm"));
  fs.copyFileSync(h.REAL_ENGINE.wasm, path.join(root, "native", "arkguard_wasm.wasm"));
  fs.rmSync(path.join(root, "native", "arkguard-engine.mjs"));
  fs.symlinkSync(outside, path.join(root, "native", "arkguard-engine.mjs"));
  await assert.rejects(linked.scan("x", "strict"), (e) => e.kind === "load" && /engine loader at .* is outside the extension folder/.test(e.message));
  fs.rmSync(path.join(root, "native", "arkguard-engine.mjs"));
  fs.copyFileSync(outside, path.join(root, "native", "arkguard-engine.mjs"));
  const answer = await linked.scan(`k ${h.SECRET}`, "strict");
  assert.equal(answer.findings[0].rule_id, "aws-access-key-id");
});

test("vsc_2 an engine loader outside the extension folder is reported, not silent", async (t) => {
  const s = h.setup({ enginePaths: { ...h.REAL_ENGINE, loader: h.BUILT_ENGINE.loader } });
  t.after(s.cleanup);
  const doc = s.control.openDocument(require("./fake-vscode").Uri.file(path.join(s.workspace, "a.js")), "text\n");
  await s.api.scanner.idle();
  assert.equal(s.api.collection.get(doc.uri)[0].message, "ArkadianGuard did not check this text: the engine did not load");
  assert.match(s.control.calls.error[0].message, /engine loader at .* is outside the extension folder/);
  assert.match(s.api.status.text, /editor scan off/);
});

test("vsc_2 the extension runs the program from its native folder and reports when it is missing", async (t) => {
  const { freshExtension } = require("./fake-vscode");
  const dir = h.tempDir("arkguard-ext-");
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const evil = path.join(dir, "evil");
  const { vscode, control } = createFakeVscode({
    folders: [dir],
    settings: { "arkguard.cliPath": { workspaceValue: evil } },
  });
  const extension = freshExtension(vscode);
  const context = { extensionPath: path.join(dir, "ext"), subscriptions: [] };
  extension.activateWith(context, { platform: "win32", engine: { scan: async () => ({ findings: [] }), checkText: async () => ({ runs: [] }) } });
  await control.handlers.get("arkguard.checkSinceSnapshot")();
  assert.match(control.calls.error[0].message, /was not found at .*native.arkguard/);
  assert.doesNotMatch(control.calls.error[0].message, /evil/);
});

test("vsc_2 a relative program path in user settings is reported and nothing runs", async (t) => {
  const { freshExtension } = require("./fake-vscode");
  const dir = h.tempDir("arkguard-ext-");
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const { vscode, control } = createFakeVscode({ folders: [dir], settings: { "arkguard.cliPath": { globalValue: "arkguard" } } });
  const extension = freshExtension(vscode);
  extension.activateWith({ extensionPath: dir, subscriptions: [] }, { platform: "win32", engine: {} });
  await control.handlers.get("arkguard.rollback")();
  assert.match(control.calls.error[0].message, /must be a full path/);
});

test("vsc_10 the manifest is pre-release, Apache-2.0, has no npm dependencies and declares workspace trust", () => {
  assert.equal(manifest.name, "arkguard");
  assert.equal(manifest.displayName, "ArkadianGuard");
  assert.match(manifest.version, /^\d+\.\d+\.\d+-(dev|internal|preview|alpha|beta|rc)/);
  assert.equal(manifest.license, "Apache-2.0");
  assert.equal(manifest.publisher, "arkadianguard");
  assert.equal(manifest.preview, true);
  assert.equal(manifest.private, true);
  for (const key of ["author", "contributors", "dependencies", "devDependencies", "optionalDependencies", "peerDependencies", "bundledDependencies", "scripts", "extensionDependencies", "extensionPack"]) {
    assert.equal(manifest[key], undefined, `package.json has ${key}`);
  }
  assert.equal(manifest.capabilities.untrustedWorkspaces.supported, "limited");
  assert.ok(fs.existsSync(path.join(h.EXTENSION_DIR, manifest.main)));
  const text = JSON.stringify(manifest).toLowerCase();
  for (const word of ["stable", "official release", "production ready", "general availability", "telemetry", "http:", "mailto:", ".com\"@"]) {
    assert.ok(!text.includes(word), `package.json says ${word}`);
  }
  assert.deepEqual([manifest.homepage, manifest.repository, manifest.bugs], [
    "https://arkadianguard.com",
    { type: "git", url: "https://github.com/CalivanSrie/ArkadianGuard.git" },
    { url: "https://github.com/CalivanSrie/ArkadianGuard/issues" },
  ]);
  assert.equal(text.split("https:").length - 1, 3, "only the three links of the project are in package.json");
  assert.ok(text.includes("non-official"));
  assert.deepEqual(
    manifest.contributes.commands.map((c) => c.command).sort(),
    ["arkguard.checkSinceSnapshot", "arkguard.copyRedacted", "arkguard.createSnapshot", "arkguard.refreshSnapshots", "arkguard.rollback"],
  );
});

test("vsc_18 the views, their buttons and the drawing named in the manifest all exist", () => {
  const { viewsContainers, views, viewsWelcome, menus, commands } = manifest.contributes;
  const { control, vscode } = createFakeVscode();
  const extension = require("./fake-vscode").freshExtension(vscode);
  extension.activateWith({ extensionPath: h.EXTENSION_DIR, subscriptions: [] }, { platform: "win32", engine: {} });
  const declared = views.arkguard.map((v) => v.id);
  assert.deepEqual([...control.views.keys()].sort(), [...declared].sort());
  assert.deepEqual(Object.keys(views), viewsContainers.activitybar.map((c) => c.id));
  for (const icon of [...viewsContainers.activitybar, ...views.arkguard].map((x) => x.icon)) {
    const drawing = fs.readFileSync(path.join(h.EXTENSION_DIR, icon), "utf8");
    assert.match(drawing, /^<svg [^>]*width="24" height="24"/);
    assert.deepEqual(drawing.split('fill="').slice(1).map((part) => part.split('"')[0]), ["currentColor"]);
    assert.ok(!/<script|href|<image|<style/i.test(drawing));
  }
  const known = commands.map((c) => c.command);
  for (const id of known) {
    assert.ok(control.handlers.has(id), `${id} has no handler`);
  }
  for (const entry of Object.values(menus).flat()) {
    assert.ok(known.includes(entry.command), `${entry.command} is in a menu but not declared`);
  }
  for (const entry of [...menus["view/title"], ...menus["view/item/context"].filter((e) => e.group.startsWith("inline"))]) {
    assert.match(commands.find((c) => c.command === entry.command).icon, /^\$\([a-z-]+\)$/);
  }
  for (const entry of viewsWelcome) {
    assert.ok(declared.includes(entry.view));
    for (const [, target] of entry.contents.matchAll(/\]\(([^)]*)\)/g)) {
      assert.ok(known.includes(target.replace(/^command:/, "")), target);
    }
  }
  assert.ok(menus["view/item/context"].filter((e) => e.command === "arkguard.rollback").every((e) => e.when.endsWith("viewItem == snapshot.whole")));
});

test("vsc_10 code files have no comments, no Thai script and use no network module", () => {
  const all = files(h.EXTENSION_DIR);
  assert.ok(all.some((f) => f.endsWith("extension.js")));
  for (const file of all) {
    const source = fs.readFileSync(file, "utf8");
    assert.ok(!/[\u0E00-\u0E7F]/.test(source), `${file} has Thai script`);
    assert.ok(!/[\u200B-\u200F\u202A-\u202E\u2066-\u2069\uFEFF]/.test(source), `${file} has hidden characters`);
    if (file.endsWith(".js")) {
      assert.deepEqual(commentsIn(source), [], `${file} has comments`);
    }
  }
  for (const file of all.filter((f) => f.includes(`${path.sep}src${path.sep}`))) {
    const source = fs.readFileSync(file, "utf8");
    assert.ok(!NETWORK_MODULE.test(source), `${file} loads a network module`);
    assert.ok(!/\bfetch\(|WebSocket|XMLHttpRequest/.test(source), `${file} uses the network`);
    const required = [...source.matchAll(REQUIRE_CALL)].map((m) => m[1]);
    for (const name of required) {
      assert.ok(name === "vscode" || name.startsWith("node:") || name.startsWith("./"), `${file} requires ${name}`);
    }
  }
});

test("vsc_10 the comment finder finds comments", () => {
  assert.deepEqual(commentsIn('const a = 1;\nconst b = "//no";\n// yes\n'), [3]);
  assert.deepEqual(commentsIn("const t = `${x ? `/*` : '//'}`; /* c */"), [1]);
});

const SHARED_API = [
  "CodeAction",
  "CodeActionKind.QuickFix",
  "Diagnostic",
  "DiagnosticSeverity.Error",
  "DiagnosticSeverity.Information",
  "DiagnosticSeverity.Warning",
  "EventEmitter",
  "Position",
  "Range",
  "StatusBarAlignment.Left",
  "ThemeColor",
  "ThemeIcon",
  "ThemeIcon.File",
  "ThemeIcon.Folder",
  "TreeItem",
  "TreeItemCollapsibleState.Collapsed",
  "TreeItemCollapsibleState.Expanded",
  "TreeItemCollapsibleState.None",
  "Uri.file",
  "WorkspaceEdit",
  "commands.registerCommand",
  "env.clipboard",
  "languages.createDiagnosticCollection",
  "languages.registerCodeActionsProvider",
  "window",
  "window.activeNotebookEditor",
  "window.activeTextEditor",
  "window.createOutputChannel",
  "window.createStatusBarItem",
  "window.createTreeView",
  "window.onDidChangeActiveNotebookEditor",
  "window.onDidChangeActiveTextEditor",
  "window.showErrorMessage",
  "window.showInformationMessage",
  "window.showInputBox",
  "window.showQuickPick",
  "window.showTextDocument",
  "window.showWarningMessage",
  "workspace.applyEdit",
  "workspace.asRelativePath",
  "workspace.getConfiguration",
  "workspace.isTrusted",
  "workspace.onDidChangeTextDocument",
  "workspace.onDidChangeWorkspaceFolders",
  "workspace.onDidCloseTextDocument",
  "workspace.onDidGrantWorkspaceTrust",
  "workspace.onDidOpenTextDocument",
  "workspace.textDocuments",
  "workspace.workspaceFolders",
];
const ANTIGRAVITY_BASE = [1, 107];

test("vsc_11 one package fits VS Code and Antigravity IDE: a minimum version below both and no editor-specific part", () => {
  const minimum = /^\^(\d+)\.(\d+)\.\d+$/.exec(manifest.engines.vscode);
  assert.ok(minimum, manifest.engines.vscode);
  assert.deepEqual(Object.keys(manifest.engines), ["vscode"]);
  assert.equal(Number(minimum[1]), ANTIGRAVITY_BASE[0]);
  assert.ok(Number(minimum[2]) <= ANTIGRAVITY_BASE[1], manifest.engines.vscode);
  assert.equal(manifest.enabledApiProposals, undefined);
  const used = new Set();
  for (const file of files(path.join(h.EXTENSION_DIR, "src"))) {
    const source = fs.readFileSync(file, "utf8");
    for (const found of source.matchAll(/\bvscode\.([A-Za-z]+(?:\.[A-Za-z]+)?)/g)) {
      used.add(found[1]);
    }
    assert.ok(!/vscode\s*(?:\?\.|\[)|\}\s*=\s*(?:this\.)?vscode\b|\b(?:const|let)\s+\w+\s*=\s*(?:this\.)?vscode\b(?:\.\w+)?\s*;|require\("vscode"\)\s*\./.test(source), `${file} hides which interface part it uses`);
    assert.ok(!/antigravity|\bcursor\b|windsurf|appName|appHost|uriScheme|["'`](?:vscode|workbench|antigravity)[.:]|executeCommand/i.test(source), `${file} depends on one editor`);
  }
  assert.deepEqual([...used].sort(), SHARED_API);
  assert.deepEqual(manifest.activationEvents, ["onStartupFinished"]);
  assert.equal(manifest.extensionKind, undefined);
});
