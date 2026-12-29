# ArkadianGuard Extensions Privacy Notice

Version 7 · 2026-12-29 · applies to the ArkadianGuard extensions `0.9.*` (shown without the label in extension stores, for example `0.9.1` · Pre-release / Non-official): the browser extension, the editor extension (VS Code and Antigravity IDE) and the Claude Code plugin

- **Who is responsible**: Natthaphak Phongsakhot, a natural person in Thailand, operating under the ArkadianHaus brand
- **Contact**: `legal@arkadianguard.com` · please start the subject with `[PRIVACY]`

## Short summary

- The extensions work on your own computer. They send the developer nothing: no text, no files, no usage data, no crash reports. There is no account.
- They make no network requests of their own, and the `arkguard` program inside the editor extension and the plugin holds no network code.
- They do not catch every secret or all personal data. Check your text yourself before you send it.
- What they keep is on your computer and under your control. We cannot see it, so we cannot look it up, restore or delete it for you.
- If you use them with other people's data, or set them up for other people or an organization, you decide what is read and kept there, and telling those people and answering their requests is up to you.

## Browser extension

- **What it reads**, on the listed AI chat sites only: text in the chat box and other text boxes of the page, text you paste or drop, and plain-text files up to 1 MB that you attach. Of larger files and files not named like plain text it reads the name, type and size only.
- **The toolbar popup** reads the address of the current tab while it is open, and asks the page's checker whether it works. It gets no text.
- **Where it stays**: in the memory of the browser. Some of it stays in the memory of the page until you reload or close it. Nothing is written to disk.

## Editor extension (VS Code and Antigravity IDE)

- **What it reads**: the text of documents open in the editor, in memory, also in a folder you have not trusted. The commands to check, create a snapshot and roll back start the `arkguard` program, and so does the list of snapshots in the side bar while you have it open in a folder you trust. The program reads the project folder and its own settings, and the check looks up package names in the Cargo and Go caches of your user folder.
- **What shows**: the Problems list, which other extensions can read, names the kind of finding, never the value. The ArkadianGuard output shows paths, snapshot labels and messages, and the editor may keep it in its own log files.
- **Clipboard**: Copy redacted text puts text on the clipboard. Your system may keep or sync the clipboard, by your settings.

## Claude Code plugin

- **What it reads**: its own settings and your rules, the rules an administrator locked for the computer (`agent-policy.locked.txt`), each tool call Claude Code is about to run and its result, the file a tool is about to change, the project's Claude Code settings, the Git settings of the project, your account and the computer with the files they include and, for some search and Git commands, the files those commands could read.
- **What still reaches the model**: what you type yourself, the error text of a failed call, pictures, anything Claude Code adds without a tool call, and any secret the rules do not recognise.

## What the `arkguard` program keeps on your computer

The browser extension keeps nothing. The editor extension's commands and the plugin use this program. It keeps the following on your computer only: on Windows in `%APPDATA%\ArkadianGuard` and `%LOCALAPPDATA%\ArkadianGuard`, on macOS in `~/Library/Application Support/ArkadianGuard`, on Linux in `~/.local/share/ArkadianGuard`, or in the folder set in `ARKGUARD_HOME`. So far the program runs only on Windows. What this notice says about macOS and Linux applies to the versions that run there. The desktop program uses the same folders and has its own notice.

| What | Holds | Kept |
|---|---|---|
| `config` | your settings and rules, the paths of folders you set up, and your acceptance of the terms (version, hash and time). A rule you remember for an AI agent also holds the id of your user account | until you delete it |
| `vault` | snapshots, and copies of files taken before an AI tool's write is allowed or put to you. On Windows, file content is encrypted for your Windows account. On macOS and Linux, it is encrypted with a key that lies in the same folder and is closed to other users of the computer except its administrator: whoever gets a copy of the whole `vault` folder, for example from a backup, can open it. Files in which the program finds a secret are left out, but a secret it does not recognise, a password without quotes such as `password=...`, and personal data can be inside | snapshots: until you delete the `vault` folder · copies before an AI write: up to 365 days, within a size limit |
| `logs` | what the program did, with time, paths and your user name. In folders you set up, also each decision about an AI tool's action with its command, path or web address (up to 300 characters, recognised secrets replaced) and a hash of its full input. Remembering a rule logs that rule and the id of your user account. Logs are not encrypted | decisions: up to 365 days · crash reports: 30 days · the rest: until you delete them |
| `state`, `cache`, `temp` | paths of folders you used, counts and working files | until you delete them |
| marks of the logs: on Windows in the Application event log; on macOS and Linux, or when `ARKGUARD_HOME` names another folder, in the file `logs/anchors.txt` | an entry number and a hash that show whether a log was cut. No log content. Also an id made from the folder's path, which someone who guesses the path could match. Windows adds the computer name to its event log | event log: managed by Windows · file: until you delete it |

Old decisions are removed when a new decision is logged, old copies when a new copy is made for the same project, and old crash reports when a new crash happens. Until then they stay. Removing an extension does not delete these folders. If you delete them, everything in the table is gone except the Windows event log entries, and your snapshots cannot be restored.

## What others receive

Text you send to an AI service goes to that service under its own privacy notice. Some send or save text before you press send: Microsoft Copilot was seen doing this on 2026-12-26 and ChatGPT's writing box on 2026-12-27. The extensions cannot stop that. Your browser, editor, Claude Code and the store you install from have their own notices.

## If you write to us

We receive personal data only if you contact us: your address and what you put in the message. You do not have to give any, but without it we cannot answer. Please leave secrets out.

- **Used for**: answering you, fixing the problem, and legal claims if there are any. The legal grounds are your request and our legitimate interest in answering and fixing.
- **Who sees it**: our email provider, which may store it outside Thailand, and authorities where the law requires it. We do not sell it.
- **Kept**: up to 2 years after the matter is closed, or 3 years for bug and security reports, and longer only if a legal claim or the law needs it.
- **Your rights**: you may ask for access, a copy, transfer, correction, deletion or restriction, object, withdraw a consent you gave, and complain to Thailand's Personal Data Protection Committee. Write to the address above. If you want to send a request by post or hand it over, ask there for the place.
