# Changelog

ArkadianGuard for VS Code and Antigravity IDE. Every version so far is a **pre-release / non-official**; extension stores show the number without the label. The changes of the whole project, with the Claude Code plugin, are at https://arkadianguard.com/changelog.

## 0.9.4-alpha.1 (2027-01-01)

- The `arkguard` program inside is the one of this version. What changed in it is for the Claude Code plugin: while your own rules cannot be used, calls wait for your answer and no longer go on with a warning only.
- The editor scan and the commands work as before.

## 0.9.3-alpha.1 (2026-12-29)

- **New: a side bar.** **Findings in Open Files** lists what was found, and a click goes to the line. **Snapshots** lists the snapshots of the folder, with buttons to check the changes since one or to roll back, and keeps the last check at the top.
- **New: the status bar** shows how many findings the file in front has, and says when a file could not be checked.
- **New: the light bulb on a finding** replaces the value with a placeholder, or copies the whole file with the secrets hidden. Nothing changes until you choose it, and Undo takes it back.
- Notebooks: the status bar counts the findings of all cells together, and the side bar names the cell.
- A rollback that leaves some files as they were now says so as a warning. Before, it read like a failure.
- The privacy notice is version 7: the list of snapshots starts the `arkguard` program too, while it is shown in a folder you trust. Nothing new is read, kept or sent.

## 0.9.2-alpha.1 (2026-12-29)

- The `arkguard` program inside is the one of this version. What changed in it is for the Claude Code plugin: rules that an administrator locked for the computer can no longer be hidden, and rules that cannot be used are said in the chat.
- The editor scan and the commands work as before.

## 0.9.1-alpha.1 (2026-12-29)

**Please update from 0.9.0: this version hides secrets that the first one let through.**

- Secrets are found when terminal colors, a written `\n` or `%22`, or letters of another script stand right in front of them, and when invisible characters split them.
- Passwords in JSON and settings files that hold a quote, `;`, `,`, `<` or `>` are hidden whole.
- **Read and accept** opens the terms in the program's own window. The button works only after you have read to the end.
- The message after a check starts with "Not everything was checked" when a part could not be checked.

## 0.9.0-alpha.1 (2026-12-28)

First published version: secrets and hidden characters in open editors, a check of what an AI changed since a snapshot, snapshots with rollback, and copying redacted text.
