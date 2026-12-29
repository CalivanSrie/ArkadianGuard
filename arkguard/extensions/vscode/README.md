# ArkadianGuard for VS Code and Antigravity IDE

**Pre-release / Non-official.** Version `0.9.3-alpha.1`; extension stores show it as `0.9.3` with a pre-release mark. For testing and evaluation. Free and open source under Apache-2.0.

One extension for both editors, tried on 2026-12-29 in VS Code 1.151.1 and in Antigravity IDE 2.10.0 on Windows. **It is an aid and does not catch everything. Check your text yourself before you send it; what you send, run or allow is your responsibility.** It comes as it is, without warranty (`legal/TERMS-OF-USE.md`).

It runs on your own computer and needs no account. It makes no network requests and sends nothing to the developer. It decides nothing itself: verdicts come from the `arkguard` program (`--json`) or from the ArkadianGuard engine (WebAssembly), both inside the extension.

## Start here

1. Install the extension and open a folder you trust. The editor scan works at once: findings show in the Problems list and in the ArkadianGuard side bar (the shield), and the status bar shows `ArkadianGuard` with the number of findings in the file in front. Click it to see them. When nothing is found it stays quiet.
2. The snapshot and check commands run the `arkguard` program, on Windows only. It asks you to accept its terms of use once: choose **Read and accept** on the message, and the program opens its own window with the terms. Read to the end, then **Accept** can be clicked. The extension never accepts for you. If you prefer a terminal, or no window opens: in a PowerShell window, set `$arkguard` to the full path of `native\arkguard.exe` in the extension's folder (under `%USERPROFILE%\.vscode\extensions\` for VS Code; other editors use their own folder), run `& $arkguard license` and read the terms. If you accept them, run `& $arkguard license --accept` followed by the code it prints at the end.
3. Open the ArkadianGuard side bar, or the Command Palette and type **ArkadianGuard**: create a snapshot before an AI changes your files, check the changes after, and roll back if you do not want them. A snapshot cannot show or undo what changed before it was made.
4. The check first asks where the AI was meant to make changes. Choose **Anywhere in this folder** if you are not sure.

Questions and problems: `support@arkadianguard.com`. What is read and stored: `legal/PRIVACY-EXTENSIONS.md` in the extension's folder.

## What it does

- **Secrets and hidden characters as diagnostics** for open files, untitled editors and notebook cells (each cell is checked as its own text), checked in memory by the WebAssembly engine (secret scan at the engine level `strict`, or `data` for text and settings files, hidden and look-alike characters from the text check) a moment after each edit. A diagnostic names the rule id and its kind only (`aws-access-key-id (secret)`, `hidden-unicode (unicode)`), never the matched text, because other extensions read the Problems list. In text and settings files (`.txt` `.md` `.log` `.ini` `.cfg` `.conf` `.yaml` `.toml` `.json` `.csv` and similar) a password without quotes, such as `password=hunter2`, is marked too. In source code it is not, because there it is usually a variable; the same value in quotes is. **Copy redacted text** hides both everywhere. Unsaved text never leaves the editor process: it is not passed to a program, a command line or a temp file. A file too large for the engine (its request would be over 4 MiB) is not sent to the engine: it gets one "not checked: the file is too large for the editor scan" diagnostic, without a popup. Only one scan per file runs at a time; edits made meanwhile are checked once, as their newest version.
- **The side bar** has two lists, made of the editor's own parts, so they follow your theme and work with the keyboard and a screen reader.
  - **Findings in Open Files**: each file with its findings, by kind, rule and line. Click one to go to the place. The value itself is never shown there. A file that could not be checked is listed as "Not checked".
  - **Snapshots**: the snapshots of this folder, newest first, with buttons to check the changes since one or to roll back to it. The last check stays at the top with its color in words, its reasons and its time; changes made after that time are not in it. The `arkguard` program is started for this list only when the list is shown. A list that cannot be read is shown as a line, not as a message.
- **The light bulb on a finding** offers two things: **Replace with** a placeholder such as `[[ARKGUARD:aws-access-key-id:1]]`, which changes that value and nothing else and can be undone like any edit, and **Copy the whole file, redacted**. Nothing changes until you choose it. Replacing a value does not take it out of older versions of the file: a real key that was saved, shared or committed has to be replaced where it was made. Hidden characters get no such button, because removing them can break the text.
- **ArkadianGuard: Check AI changes since a snapshot** runs `arkguard check --since <snapshot> --json` and writes the verdict, its reasons with `file:line`, and the state of every check to the ArkadianGuard output.
  - It first asks where changes were expected: **Anywhere in this folder**, or **Only some files or folders…**, which you name from the top of the folder with commas between them (`src, docs/guide.md, *.css`). A folder counts with everything in it, `*` stands for any name, and a pattern without a slash, like `*.css`, counts in every folder (`./*.css` only at the top). Put a name that holds a comma in double quotes. A change anywhere else then counts against the result. If you do not answer, nothing is checked.
  - Not looked at: files that `.gitignore` names, and dependency folders such as `node_modules`. Secret files such as `.env` are not read, so the check cannot tell whether an existing one changed. The message counts these secret files and the output lists them; ignored and dependency files are not listed.
  - Green means that the checks found nothing they know, not that the change is safe. When a check could not look at everything, the message starts with "Not everything was checked", the verdict says how many, and the output lists what was left out: **What was not checked this time** for these changes, and **What is never checked** for the limits of this version. A deleted file is always at least yellow.
  - Some kinds of file are red whenever they change, because they can change how your project is built, run or checked: package lists, build and install scripts, CI, settings, sign-in code and AI instruction files. Read the change yourself, then press **Confirm files you have read** on the message and tick the files. They then count as yellow, which is the lowest such a file gets: nothing more is asked for it, and the judgment about it is yours. The confirmation belongs to that result only, so a new check asks again. Nothing is ticked for you, and if the changes are no longer the ones that were checked, the confirmation is not used. The extension does not show the change itself: use Source Control or the editor's own compare. A binary file cannot be read by eye, so it is not offered and stays red.
- **ArkadianGuard: Create a snapshot** and **ArkadianGuard: Roll back to a snapshot** run the preview first (no `--confirm`), write the whole plan to the output, show a summary in a modal dialog, and only on your click run again with `--confirm <plan id>` from that preview. Cancel runs nothing more. A rollback the program refuses, or one with nothing to change, asks nothing. A file that now holds a secret cannot be backed up, so the program does not overwrite it: the extension then says how many files were left as they are, or that the folder does not match the snapshot. Move the secret out yourself, then roll back again.
- **ArkadianGuard: Copy redacted text** copies the selection (or the whole file) with secrets and personal data replaced by `[[ARKGUARD:<rule>:<n>]]` placeholders (engine level `report`). Text that could not be fully checked is not copied.

When the terms of use are not accepted, the program answers with exit 77. The message then offers **Read and accept**, which runs `arkguard setup`: the program shows the terms in its own window, and only a click there accepts them. The extension waits for that window for up to 60 minutes and starts no other command meanwhile. It also writes the full command for a PowerShell window (`arkguard license`) to the ArkadianGuard output. It never accepts the terms itself, and it never runs `arkguard approve`. It asks only about the terms: setting a project up (`arkguard init`) is for Claude Code, and the commands here do not need it.

## New packages

A new npm or PyPI package in your package list is red, because the program cannot confirm on this computer that the name is real, and it never asks the internet. Look the name up in the registry yourself. If it is the package you want, allow it by name:

1. Run `& $arkguard policy show` (`$arkguard` as in step 2 above) and open the file it names after `user layer file`. Make the file if it is not there.
2. Write the names in it, like this, and check again:

```toml
version = 1
[deps]
allow = ["npm:left-pad", "pypi:requests"]
```

The package list itself is still a critical file: read its change and confirm it.

## macOS and Linux

The `arkguard` program runs on Windows only for now. On macOS and Linux the in-editor scan and Copy redacted text work, because they use only the engine; the commands that need the program start nothing and say that they need Windows, and the status bar shows "editor scan only". If a program does answer that it runs on Windows only (exit 77, error kind `platform`), the extension shows that message as it is.

## Workspace trust

In an untrusted workspace (Restricted Mode) only the in-memory editor scan and Copy redacted text work. The commands that run the `arkguard` program say that they are off, because the program reads the workspace's own rule files; the status bar shows "editor scan only". Trusting the workspace turns them on.

## The program path

`arkguard.cliPath` is a machine setting: only your user or machine settings count, so a workspace cannot point it at another program. It must be a full path. Empty (the default) means `native\arkguard.exe` inside this extension folder. The extension never looks for the program in the workspace or on PATH. On Windows it must start with a drive letter (`C:\Tools\arkguard.exe`); network (UNC) paths and paths that start with `\` are refused. It starts the program without a shell, from the program's own folder, with its arguments as a list, no input, only the environment variables it reads (no `PATH`; on Windows, where Node always passes a few system variables, `PATH` is only the system folder), a time limit (2 minutes for the snapshot list, 10 for checks and previews, 30 for writes, 60 for the window with the terms) and a 16 MB output limit; an answer that is not one JSON object, a time-out, oversized output, an unexpected exit code or an answer that does not match its exit code is shown as an error. A snapshot or rollback that is stopped while writing is reported as unknown, with the advice to run `arkguard snapshot recover` in your own terminal; the full command is in the ArkadianGuard output.

## Install from a file

The same file is for VS Code and Antigravity IDE. It asks for an editor built on VS Code 1.90 or newer, and it uses only the common extension interface, nothing that belongs to one editor.

Choose **Extensions: Install from VSIX** in the editor and pick the `.vsix` file. The program and the engine are inside; nothing else has to be built.

## For developers: try it from the source

From the `arkguard` folder:

1. On Windows, build the program: `cargo build -p arkguard-cli --release`, then copy `target\release\arkguard.exe` into `extensions\vscode\native\`. On macOS and Linux skip this step: the program runs on Windows only for now.
2. Build the engine: `cargo build -p arkguard-wasm --target wasm32-unknown-unknown --release`, then copy `target/wasm32-unknown-unknown/release/arkguard_wasm.wasm` into `extensions/vscode/native/`.
3. Copy the engine loader `extensions/engine/arkguard-engine.mjs` into `extensions/vscode/native/` as well. The extension loads the loader and the engine only from its own `native` folder, and refuses them (with an error, not silently) when their real path, after links, is outside the extension folder.
4. Start VS Code with `code --extensionDevelopmentPath=<full path of extensions/vscode>` and open a project folder.

`native/` is in `.gitignore`: built programs are never committed.

Tests: `node --test extensions/vscode/test/*.test.js` (Node 22). They use a fake `vscode` module, a fake `arkguard` program (`test/fake-arkguard.js`) and the real engine from `target/wasm32-unknown-unknown/release/` (or `ARKGUARD_WASM`), copied with the loader into the `native` folder of a temporary extension folder.

## Not confirmed yet

- **Read and accept** in Antigravity IDE. It was tried in VS Code, and the rest of the commands in both.
- Use inside your normal editor data: the tries ran in a separate data folder and profile. In both editors the scan, the commands, the dialogs and their messages worked. VS Code opened the new folder in Restricted Mode without asking; Antigravity IDE asked whether to trust it.
- Editors older than the ones tried (Antigravity IDE 2.10.0 is built on VS Code 1.107.0): 1.90 is the oldest version the package accepts, not one it was run on.
- An installation from an extension store. There is a package for Windows x64 only.
- VS Code Remote (WSL, SSH, containers), where the extension host runs on another system; other editors that load VS Code extensions than Antigravity IDE.
- How long starting the program takes on Windows (the editor scan does not start it; only the commands and the shown snapshot list do).
- The side bar and the light bulb in an installed package: they were tried on 2026-12-29 in both editors with the extension loaded from its source folder, in a dark, a light and a high contrast theme in VS Code and in the dark theme in Antigravity IDE.
