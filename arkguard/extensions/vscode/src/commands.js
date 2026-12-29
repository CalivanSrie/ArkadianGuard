"use strict";

const fs = require("node:fs");
const path = require("node:path");
const { callCli, EXIT_USAGE } = require("./cli");
const { NOTEBOOK_CELL } = require("./diagnostics");
const shapes = require("./shapes");
const present = require("./present");
const { WHOLE_FOLDER, WHOLE_TEXT, readPlaces } = require("./scope");
const { plural, plain, leftOutWords } = require("./words");
const { COPY_LEVEL, READ_TIMEOUT_MS, TERMS_TIMEOUT_MS, WORK_TIMEOUT_MS, WRITE_TIMEOUT_MS } = require("./settings");

const UNTRUSTED =
  "ArkadianGuard does not run the arkguard program in an untrusted workspace, because the program reads the workspace's own rule files. Only the in-memory editor scan and Copy redacted text work. Trust this workspace to check changes, create snapshots or roll back.";
const STDERR_LINES = 20;
const WINDOWS_ONLY =
  "The ArkadianGuard program runs on Windows only for now, so this command does not run here. The in-editor scan and Copy redacted text work without the program.";

const DEFAULT_LABEL = "created in the editor";
const RECOVER = ["snapshot", "recover"];
const READ_TERMS = "Read and accept";

class Commands {
  constructor({ vscode, output, program, engine, timeouts = {}, platform = process.platform, onCheck = () => {}, onSnapshots = () => {} }) {
    this.vscode = vscode;
    this.onCheck = onCheck;
    this.onSnapshots = onSnapshots;
    this.platform = platform;
    this.output = output;
    this.program = program;
    this.engine = engine;
    this.timeouts = {
      read: timeouts.read ?? READ_TIMEOUT_MS,
      work: timeouts.work ?? WORK_TIMEOUT_MS,
      write: timeouts.write ?? WRITE_TIMEOUT_MS,
      terms: timeouts.terms ?? TERMS_TIMEOUT_MS,
    };
    this.busy = false;
    this.writing = Promise.resolve();
    this.toldInterrupted = new Set();
    this.lastPlaces = new Map();
  }

  log(lines) {
    for (const line of Array.isArray(lines) ? lines : [lines]) {
      this.output.appendLine(line);
    }
  }

  logStderr(stderr) {
    const lines = String(stderr ?? "")
      .split(/\r?\n/)
      .filter((l) => l.trim() !== "");
    for (const line of lines.slice(0, STDERR_LINES)) {
      this.output.appendLine(`  arkguard: ${line}`);
    }
    if (lines.length > STDERR_LINES) {
      this.output.appendLine(`  arkguard: (${lines.length - STDERR_LINES} more lines not shown)`);
    }
  }

  terminalLine(args, folder) {
    const line = present.powershellLine(this.program().program, folder ? [...args, "--workspace", folder] : args);
    this.log(`  In a PowerShell window: ${line}`);
  }

  notify(kind, message, action) {
    const show = {
      info: this.vscode.window.showInformationMessage,
      warning: this.vscode.window.showWarningMessage,
      error: this.vscode.window.showErrorMessage,
    }[kind];
    const lost = (error) => {
      try {
        this.log(`A message could not be shown (${error && error.message ? error.message : error}): ${message}`);
      } catch {
        return;
      }
    };
    try {
      const shown = action ? show.call(this.vscode.window, message, action.label) : show.call(this.vscode.window, message);
      Promise.resolve(shown)
        .then((choice) => (action && choice === action.label ? action.run() : undefined))
        .catch(lost);
    } catch (error) {
      lost(error);
    }
  }

  report(what, error) {
    const message = error && error.message ? error.message : String(error);
    this.log(`${what} failed: ${message}`);
    if (error && error.stderr) {
      this.logStderr(error.stderr);
    }
    if (error && error.kind === "terms") {
      this.terminalLine(["license"]);
    }
    if (error && error.recoverFolder) {
      this.terminalLine(RECOVER, error.recoverFolder);
    }
    this.output.show(true);
    const window = Boolean(error && error.hasTermsWindow);
    const click = window ? ` Or choose "${READ_TERMS}" here: the program then shows the terms in its own window, and only you can accept them there.` : "";
    this.notify("error", `ArkadianGuard: ${what} failed — ${message}${click}`, window ? this.termsAction() : undefined);
  }

  termsAction() {
    return { label: READ_TERMS, run: () => this.readTerms() };
  }

  readTerms() {
    const again = this.termsAction();
    return this.guarded("Read and accept the terms", async () => {
      const { program, prefixArgs } = this.program();
      this.log("The arkguard program shows its terms of use in its own window. Read them to the end; only you can accept them there.");
      try {
        const { body, stderr } = await callCli(
          { program, prefixArgs, args: ["setup", "--json"], cwd: path.dirname(program), timeoutMs: this.timeouts.terms },
          [0],
        );
        this.logStderr(stderr);
        shapes.termsDone(body);
      } catch (error) {
        const tooOld = error.kind === "no-output" && error.exitCode === EXIT_USAGE;
        if (error.kind !== "terms" && !tooOld) {
          throw error;
        }
        this.logStderr(error.stderr);
        this.log(tooOld ? "This arkguard program is older than the extension and has no window for the terms." : `The terms are not accepted: ${error.programMessage}`);
        this.terminalLine(["license"]);
        this.notify(
          "warning",
          `The ArkadianGuard terms are not accepted yet, so its commands do not run.${tooOld ? " This arkguard program is too old to show them in a window." : ""} The command to read and accept them in your own terminal is in the ArkadianGuard output.`,
          tooOld ? undefined : again,
        );
        return;
      }
      this.log("The terms are accepted.");
      this.onSnapshots();
      this.notify("info", "The ArkadianGuard terms are accepted. Now run your command again.");
    }, again);
  }

  async guarded(what, job, again) {
    if (this.platform !== "win32") {
      this.log(`${what}: not run — ${WINDOWS_ONLY}`);
      this.notify("warning", WINDOWS_ONLY);
      return;
    }
    if (!this.vscode.workspace.isTrusted) {
      this.log(`${what}: not run — ${UNTRUSTED}`);
      this.notify("warning", UNTRUSTED);
      return;
    }
    if (this.busy) {
      this.notify("warning", "ArkadianGuard is already running a command. Wait for it to finish, or answer its open question.", again);
      return;
    }
    this.busy = true;
    try {
      await job();
    } catch (error) {
      this.report(what, error);
    } finally {
      this.busy = false;
    }
  }

  folders() {
    return (this.vscode.workspace.workspaceFolders ?? []).filter((f) => f.uri.scheme === "file");
  }

  async pickFolder() {
    const folders = this.folders();
    if (folders.length === 0) {
      this.notify("warning", "ArkadianGuard needs a workspace folder on this computer. Open a folder first.");
      return undefined;
    }
    if (folders.length === 1) {
      return folders[0].uri.fsPath;
    }
    const picked = await this.vscode.window.showQuickPick(
      folders.map((f) => ({ label: f.name, description: f.uri.fsPath, folder: f.uri.fsPath })),
      { placeHolder: "Which workspace folder?" },
    );
    return picked ? picked.folder : undefined;
  }

  async cli(folder, args, okExits, timeoutMs) {
    const { program, prefixArgs } = this.program();
    const writes = args.includes("--confirm");
    let result;
    try {
      const running = callCli(
        {
          program,
          prefixArgs,
          args: [...args, "--workspace", folder, "--json"],
          cwd: path.dirname(program),
          timeoutMs,
          writes,
        },
        okExits,
      );
      if (writes) {
        const ended = () => this.onSnapshots();
        this.writing = running.then(ended, ended);
      }
      result = await running;
    } catch (error) {
      if (writes && ["timeout", "too-large", "stopped"].includes(error.kind)) {
        error.recoverFolder = folder;
      }
      throw error;
    }
    this.logStderr(result.stderr);
    return result;
  }

  async readSnapshots(folder) {
    const { body } = await this.cli(folder, ["snapshot", "list"], [0], this.timeouts.read);
    return shapes.snapshotList(body);
  }

  tellInterrupted(folder) {
    this.log(`An interrupted snapshot job is waiting in ${folder}. Run "arkguard snapshot recover" in your own terminal to see it.`);
    this.terminalLine(RECOVER, folder);
  }

  async listSnapshots(folder) {
    await this.writing;
    const list = await this.readSnapshots(folder);
    if (!list.interrupted) {
      this.toldInterrupted.delete(folder);
    } else if (!this.toldInterrupted.has(folder)) {
      this.toldInterrupted.add(folder);
      this.tellInterrupted(folder);
    }
    return list;
  }

  async pickTarget(chosen, placeHolder) {
    const known = chosen && shapes.isId(chosen.id) && this.folders().some((f) => f.uri.fsPath === chosen.folder);
    if (known) {
      return { folder: chosen.folder, id: chosen.id };
    }
    const folder = await this.pickFolder();
    const id = folder ? await this.pickSnapshot(folder, placeHolder) : undefined;
    return id ? { folder, id } : undefined;
  }

  async pickSnapshot(folder, placeHolder) {
    const list = await this.readSnapshots(folder);
    if (list.interrupted) {
      this.tellInterrupted(folder);
    }
    if (list.snapshots.length === 0) {
      this.notify(
        "info",
        'There are no snapshots of this folder yet. Run "ArkadianGuard: Create a snapshot" first. A snapshot can only show and undo what changes after it.',
      );
      return undefined;
    }
    const picked = await this.vscode.window.showQuickPick(present.snapshotItems(list), { placeHolder });
    if (!picked || !shapes.isId(picked.id)) {
      return undefined;
    }
    return picked.id;
  }

  async pickPlaces(folder) {
    const picked = await this.vscode.window.showQuickPick(
      [
        {
          label: "Anywhere in this folder",
          detail: "Start here if the AI could work on the whole project. The changed files it can read are still checked for secrets, risky commands and critical files.",
          whole: true,
        },
        {
          label: "Only some files or folders…",
          detail: "You name them next. A change anywhere else then counts against the result.",
          whole: false,
        },
      ],
      { placeHolder: "Where was the AI meant to make changes?" },
    );
    if (!picked) {
      return undefined;
    }
    if (picked.whole) {
      return { globs: WHOLE_FOLDER, text: WHOLE_TEXT };
    }
    const typed = await this.vscode.window.showInputBox({
      prompt: "Files or folders the AI was meant to change, from the top of the folder, with commas between them. A folder counts with everything in it. * stands for any name.",
      placeHolder: "src, docs/guide.md, *.css",
      value: this.lastPlaces.get(folder) ?? "",
      ignoreFocusOut: true,
      validateInput: (text) => readPlaces(text).problem,
    });
    if (typed === undefined) {
      return undefined;
    }
    const places = readPlaces(typed);
    if (places.problem) {
      this.notify("warning", `Nothing was checked. ${places.problem}.`);
      return undefined;
    }
    this.lastPlaces.set(folder, typed);
    for (const name of places.named.filter((n) => !fs.existsSync(path.join(folder, ...n.split("/"))))) {
      this.log(`Nothing named "${name}" is in ${folder} now. That is fine for a file that was deleted or not made yet; otherwise check the spelling.`);
    }
    return places;
  }

  async runCheck(folder, id, places, ack) {
    const scopeArgs = places.globs.map((g) => `--scope=${g}`);
    const ackArgs = ack ? [`--ack-set=${ack.id}`, ...ack.paths.map((p) => `--ack=${p}`)] : [];
    const { code, body } = await this.cli(folder, ["check", "--since", id, ...scopeArgs, ...ackArgs], [0, 1, 2], this.timeouts.work);
    const outcome = shapes.checkOutcome(body, code);
    this.onCheck({ folder, id, outcome, at: Date.now() });
    this.log(present.checkLines(folder, id, outcome, places.text));
    this.output.show(true);
    const verdict = outcome.report.verdict;
    const first = present.notCheckedFirst(outcome);
    if (present.nothingChanged(outcome)) {
      const unread = present.notCheckedText(outcome);
      this.notify(
        "warning",
        `${first}ArkadianGuard found no change since snapshot ${id} in the files it can read, so there was nothing to check.${unread}${present.warningText(outcome.warnings)}`,
      );
      return;
    }
    const critical = present.confirmable(outcome);
    if (critical && ack && ack.id === critical.id) {
      critical.done = ack.paths;
    }
    const unused = ack && ack.id !== verdict.change_set_id ? " The files changed again, so your confirmation was not used." : "";
    const verdictText = present.verdictText(outcome, critical);
    const message = `${first}ArkadianGuard verdict: ${verdictText}${unused}${present.criticalText(critical)}${present.notCheckedText(outcome, verdictText)}${present.warningText(outcome.warnings)}`;
    this.notify(
      verdict.color === "green" ? (outcome.warnings.length > 0 ? "warning" : "info") : verdict.color === "yellow" ? "warning" : "error",
      message,
      critical && critical.files.length > 0 ? this.confirmAction(folder, id, places, critical) : undefined,
    );
  }

  confirmAction(folder, id, places, critical) {
    return { label: present.CONFIRM_FILES, run: () => this.confirmCritical(folder, id, places, critical) };
  }

  confirmCritical(folder, id, places, critical) {
    const again = this.confirmAction(folder, id, places, critical);
    return this.guarded("Confirm critical files", async () => {
      const picked = await this.vscode.window.showQuickPick(
        critical.files.map((f) => ({ label: f.path, description: f.change, path: f.path })),
        {
          canPickMany: true,
          ignoreFocusOut: true,
          title: "Confirm files (this list stays open while you read them)",
          placeHolder: "Tick what you have read and want to keep",
        },
      );
      if (!picked || picked.length === 0) {
        this.log("No critical file confirmed: the result stays as it was.");
        this.notify("warning", "ArkadianGuard confirmed nothing: the result stays red.", again);
        return;
      }
      await this.runCheck(folder, id, places, { id: critical.id, paths: [...critical.done, ...picked.map((p) => p.path)] });
    }, again);
  }

  checkSinceSnapshot(chosen) {
    return this.guarded("Check AI changes", async () => {
      const target = await this.pickTarget(chosen, "Check the changes made since which snapshot?");
      if (!target) {
        return;
      }
      const { folder, id } = target;
      const places = await this.pickPlaces(folder);
      if (!places) {
        this.log("Nothing was checked: the question about where changes were expected was not answered.");
        return;
      }
      await this.runCheck(folder, id, places);
    });
  }

  createSnapshot() {
    return this.guarded("Create a snapshot", async () => {
      const folder = await this.pickFolder();
      if (!folder) {
        return;
      }
      const label = await this.vscode.window.showInputBox({
        prompt: `Name of the snapshot (empty = "${DEFAULT_LABEL}")`,
        placeHolder: "before the AI edits",
      });
      if (label === undefined) {
        return;
      }
      const labelArgs = [`--label=${label.trim() === "" ? DEFAULT_LABEL : label}`];
      const preview = await this.cli(folder, ["snapshot", "create", ...labelArgs], [0], this.timeouts.work);
      const view = shapes.createPlan(preview.body);
      this.log(present.snapshotPlanLines(folder, view));
      this.output.show(true);
      const choice = await this.vscode.window.showWarningMessage(
        `Create an ArkadianGuard snapshot of ${folder}?`,
        { modal: true, detail: present.snapshotPlanDetail(view) },
        "Create snapshot",
      );
      if (choice !== "Create snapshot") {
        this.log("Snapshot not created: cancelled.");
        return;
      }
      const done = await this.cli(
        folder,
        ["snapshot", "create", ...labelArgs, "--confirm", view.plan.id],
        [0],
        this.timeouts.write,
      );
      const result = shapes.created(done.body);
      this.log([`Snapshot ${result.snapshot.id} created (${plural(result.snapshot.files, "file")}).`, ...result.warnings.map((w) => `  warning: ${plain(w)}`)]);
      const { files, excluded, truncated } = result.snapshot;
      this.notify(
        truncated ? "warning" : "info",
        `ArkadianGuard snapshot ${result.snapshot.id} created. Files kept: ${files}.${excluded > 0 ? ` Files skipped, so a rollback cannot bring them back: ${excluded}.` : ""}${truncated ? " The capture limit was reached: this snapshot is incomplete and cannot be used to roll back." : ""}${present.warningText(result.warnings)}`,
      );
    });
  }

  rollback(chosen) {
    return this.guarded("Roll back", async () => {
      const target = await this.pickTarget(chosen, "Roll the folder back to which snapshot?");
      if (!target) {
        return;
      }
      const { folder, id } = target;
      const { code, body } = await this.cli(folder, ["rollback", id], [0, 77], this.timeouts.work);
      const preview = shapes.rollbackPreview(body, code);
      this.log(present.rollbackPlanLines(folder, preview));
      this.output.show(true);
      const plan = preview.plan;
      if (!preview.allowed || preview.interrupted) {
        this.terminalLine(RECOVER, folder);
      }
      if (!preview.allowed) {
        this.notify(
          "error",
          'ArkadianGuard refuses this rollback now: an interrupted job must be finished first. Run "arkguard snapshot recover" in your own terminal. The full command is in the ArkadianGuard output.',
        );
        return;
      }
      if (plan.create.length + plan.overwrite.length + plan.delete.length === 0) {
        if (preview.interrupted) {
          this.notify(
            "warning",
            `Nothing was rolled back: an interrupted job is still recorded for ${folder}, so its files may be partly changed. Run "arkguard snapshot recover" in your own terminal. See the ArkadianGuard output.`,
          );
          return;
        }
        if (plan.untouched.length > 0) {
          this.notify(
            "warning",
            `Nothing was rolled back, and ${folder} does not match snapshot ${id}. Files left as they are: ${plan.untouched.length}.${present.secretHint(plan.untouched)} See the ArkadianGuard output for each file and its reason.`,
          );
          return;
        }
        this.notify(
          "info",
          `Nothing to roll back: the files that snapshot ${id} kept already match ${folder}.${present.notKeptText(plan.not_in_snapshot.length)}`,
        );
        return;
      }
      const choice = await this.vscode.window.showWarningMessage(
        `Roll ${folder} back to snapshot ${id}?`,
        { modal: true, detail: present.rollbackPlanDetail(preview) },
        "Roll back",
      );
      if (choice !== "Roll back") {
        this.log("Rollback not done: cancelled.");
        return;
      }
      const done = await this.cli(folder, ["rollback", id, "--confirm", plan.id], [0, 73], this.timeouts.write);
      const result = shapes.rollbackOutcome(done.body);
      const outcome = result.outcome;
      this.log([
        `Rollback to ${id}: ${plural(outcome.written, "file")} written, ${outcome.deleted} deleted.`,
        ...(outcome.safety_snapshot ? [`  safety snapshot: ${outcome.safety_snapshot}`] : []),
        ...outcome.failures.map((f) => `  failed: ${f.path} — ${f.detail}`),
        ...outcome.untouched.map((u) => `  not restored: ${u.path} — ${leftOutWords(u.reason)}`),
        ...result.warnings.map((w) => `  warning: ${plain(w)}`),
      ]);
      shapes.rollbackExit(result, done.code);
      if (done.code === 0) {
        this.notify(
          "info",
          `ArkadianGuard rolled ${folder} back to snapshot ${id}.${present.notKeptText(plan.not_in_snapshot.length)}${present.warningText(result.warnings)}`,
        );
      } else if (outcome.failures.length === 0) {
        this.notify(
          "warning",
          `ArkadianGuard rolled ${folder} back to snapshot ${id}, except for ${plural(outcome.untouched.length, "file")} left as ${outcome.untouched.length === 1 ? "it is" : "they are"}.${present.secretHint(outcome.untouched)} See the ArkadianGuard output for each file and its reason.${present.notKeptText(plan.not_in_snapshot.length)}`,
        );
      } else {
        this.notify(
          "error",
          `ArkadianGuard could not finish the rollback. Files that failed: ${outcome.failures.length}. Files not restored: ${outcome.untouched.length}.${present.secretHint(outcome.untouched)} See the ArkadianGuard output.`,
        );
      }
    });
  }

  async openPlace(uri, range) {
    if (!uri || !range) {
      return;
    }
    try {
      await this.vscode.window.showTextDocument(uri, { selection: range });
    } catch (error) {
      this.log(`${uri.fsPath} could not be opened: ${error && error.message ? error.message : error}`);
      this.notify("warning", "ArkadianGuard could not open this file as text. It may be deleted, moved or not a text file.");
    }
  }

  async copyRedacted(options) {
    const editor = this.vscode.window.activeTextEditor;
    if (!editor) {
      this.notify("info", "Open a file first: ArkadianGuard copies the selection or the whole file.");
      return;
    }
    const doc = editor.document;
    const selection = editor.selection;
    const whole = !selection || selection.isEmpty || Boolean(options && options.wholeFile === true);
    const text = whole ? doc.getText() : doc.getText(selection);
    let out;
    try {
      out = await this.engine.redact(text, COPY_LEVEL);
    } catch (error) {
      this.report("Copy redacted text", error);
      return;
    }
    if (!shapes.isObject(out)) {
      this.notify(
        "error",
        "ArkadianGuard copied nothing: the engine's answer has an unexpected shape, so the text is not known to be safe to share.",
      );
      return;
    }
    if (out.withheld === true || typeof out.text !== "string" || !Array.isArray(out.placeholders)) {
      this.notify(
        "error",
        "ArkadianGuard copied nothing: the text could not be fully checked, so it is not safe to share.",
      );
      return;
    }
    await this.vscode.env.clipboard.writeText(out.text);
    this.notify(
      "info",
      `Copied the ${whole ? (doc.uri.scheme === NOTEBOOK_CELL ? "cell" : "file") : "selection"} with ${plural(out.placeholders.length, "value")} replaced by placeholders.`,
    );
  }
}

module.exports = { Commands, UNTRUSTED, WINDOWS_ONLY };
