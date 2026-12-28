# ArkadianGuard features in detail

The short version is in the [main README](../README.md). These parts work in the current Windows engine. Each extension takes the parts its host tool can use; the table at the end shows which.

## 🚦 Arkadian Policy Engine for agent actions

- Every action an AI agent asks for, such as reading a file, writing a file or running a command, gets one of **ALLOW**, **ALLOW_WITH_AUDIT**, **REQUIRE_APPROVAL** or **DENY**, with the rule that decided it and the reason
- Commands pass only through an **allowlist**; wrapped, encoded or unusual command lines ask first instead of slipping through
- Paths are judged by where they **really lead** on disk: junctions, symbolic links and short 8.3 names are resolved before a rule applies, and a file with more than one hard link needs approval
- Rule layers: rules an administrator locked for the machine, then your rules for the workspace, then the built-in rules. Secret files and ambiguous paths never go below REQUIRE_APPROVAL
- A remembered approval covers **one exact action**, is logged every time it is used, and never widens anything else
- Works on Windows with **[Claude Code hooks](https://code.claude.com/docs/en/hooks)**, through the plugin or in a stricter mode through `arkguard run claude`: it can ask or deny before a tool call runs, never allows one on your behalf, and redacts the secrets it recognises in the results of successful tool calls. When a check itself fails, the call is blocked or its result is withheld. Claude Code does not let a hook rewrite the error text of a failed tool call, so commands that could expose a secret that way ask before they run

## 🔑 Secret and personal data redaction

- 25 secret patterns, 5 personal-data patterns and 7 patterns for machine and network identifiers (IP addresses, computer and host names, user names, home folders), plus 14 rules for sensitive file names such as `.env` files, private keys and cloud credentials
- Finds secrets by **label and key name** as well, including loosely typed labels, look-alike spellings and Thai labels
- Finds them behind terminal colours, written escapes such as `\n` and `%22`, and letters of another script, and when invisible characters or PowerShell's own line wrapping split them
- Replaces each secret with a numbered placeholder such as `[[ARKGUARD:<kind>:<n>]]`; within one text, the same value gets the same number
- Finds passwords **without quotes** in text and settings files too, such as `password=hunter2` in a `.txt`, `.md`, `.yaml` or `.json` file. In source code, where that is usually a variable, it looks for quoted values
- Never writes detected secret values into logs, reports or ArkadianVault; where a file with a secret has to be recognised later, only a keyed fingerprint of it is kept

## 🔍 Checks on AI-written changes

- 11 checks on every change set: integrity, scope, completeness, commands, network, prompt injection, hidden Unicode ([Trojan Source](https://trojansource.codes/) characters, and Greek or Cyrillic letters mixed into Latin names), secrets, blast radius, dependencies and syntax (JSON and TOML today; other languages are reported as not checked yet)
- A verdict of 🟢 green, 🟡 yellow or 🔴 red, with every reason pointing to the check and the finding behind it, including the rule and the line where there is one, plus a machine-readable `decision` for other tools
- **Fail closed**: a required check that fails, is skipped or does not run turns the verdict red
- **Says what it left out**: when a check could look at only part of the changes, the verdict says how many checks that was, and the report lists what was not checked this time apart from what is never checked
- **You say where the AI was meant to work**: anywhere in the folder, or only in the files and folders you name. A change anywhere else counts against the result
- Important files, such as AI instruction files, CI pipelines, build scripts and package lists, stay red until you have read the change yourself and confirmed the file

## 🗄️ ArkadianVault

- Keeps a copy of a file **before an AI agent's write tool changes it**, encrypted for your Windows account, so the edit can be undone. Files that hold a detected secret are not copied, and the write asks first instead; files changed by shell commands or scripts the agent runs are not covered
- Whole-workspace snapshots with preview, apply and rollback; every state change shows a preview and takes a snapshot first
- Restores keep the current file first and check every hash

## 📜 Evidence and reports

- Audit and security logs with a **hash chain**; anchors of the chain are kept on the same machine outside the log files (in the Windows event log), and an exported copy of a log can be checked from its folder alone
- Reports in Markdown, JSON and HTML that state exactly what was checked and what was not

## 📐 How the rules are kept

- **No guessing**: pattern rules are versioned data separate from the code, and every rule in the rule files has test cases it must catch and cases it must not
- **Not a network proxy**: ArkadianGuard works inside or beside your AI tools and never routes your traffic through a server of its own

## 🧭 What each extension filters

| Extension | What it filters |
|---|---|
| 🤖 **Claude Code plugin** | Tool calls of the agent before they run, results of successful tool calls before the model sees them, copies of files before the agent's write tools change them |
| 🧩 **Editor extension** for VS Code and Antigravity IDE | Changes the AI made in the workspace, secrets and hidden characters in the editor, snapshots with rollback |
| 🌐 **Browser extension** (Chrome and Edge first) | Text, pastes and plain-text files before they leave the page of an AI chat site: ChatGPT, Claude, Gemini, Microsoft Copilot, Perplexity, DeepSeek, Mistral Le Chat and Grok |

The extensions share one engine written in Rust. The browser extension and the editor scan run its text part (secret and personal data detection, redaction and the text checks) compiled to WebAssembly on your own computer, with no network requests of their own.

ArkadianGuard started as a desktop program with its own screen. It is now a set of filtering extensions that run inside the tools people already use with AI, because the checks matter most at the moment the AI acts. The earlier desktop screen and its installer are paused while the work focuses on the extensions.
