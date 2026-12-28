<div align="center">

# 🛡️ ArkadianGuard 🛡️

**Local-first safety filters for AI agents and AI chats, built as extensions for Claude Code, VS Code, Antigravity IDE and the web browser.**

[![Status: pre-release](https://img.shields.io/badge/status-pre--release-orange)](#-status)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)
[![Rust 1.99](https://img.shields.io/badge/rust-1.99-orange?logo=rust)](#-status)
[![Platform: Windows](https://img.shields.io/badge/platform-Windows-0078D4)](#-status)
[![Release: 0.9.0-alpha.1](https://img.shields.io/badge/release-0.9.0--alpha.1-8A63D2)](https://github.com/CalivanSrie/ArkadianGuard/releases/tag/v0.9.0-alpha.1)

⛨&#xFE0E; ⚿ ⚖&#xFE0E; ⛓&#xFE0E; ⌕ ⎌ ⛨&#xFE0E;

**[🧭 See where ArkadianGuard is going](#-direction-from-desktop-program-to-extensions)**

[Install](#-install) · [Features](#-features) · [Direction](#-direction-from-desktop-program-to-extensions) · [Source](#-source) · [Roadmap](#-roadmap) · [Principles](#-principles) · [Status](#-status) · [Credits](#-credits) · [License](#-license)

</div>

ArkadianGuard checks what an AI wants to do before it touches real work: the commands and file edits an AI agent asks for, the code it writes, and the text you are about to send to an AI chat. Every decision comes from rules you can read and tests that run, not from another AI.

> [!IMPORTANT]
> ArkadianGuard is a **pre-release** project. The first version, `0.9.0-alpha.1`, is out on Windows for **Claude Code** and **VS Code**: see [Install](#-install). The source code of the engine and all three extensions is in [`arkguard/`](arkguard).

## 🚀 Install

**Claude Code plugin** (Windows x64). In Claude Code:

```text
/plugin marketplace add CalivanSrie/ArkadianGuard
/plugin install arkguard@arkadianguard
```

Then accept the terms and set up your project: the first message from ArkadianGuard shows the full command to copy. Until the terms are accepted, every tool call is blocked. The [release page](https://github.com/CalivanSrie/ArkadianGuard/releases/tag/v0.9.0-alpha.1) has the files, their SHA-256 and how to check the signature.

**VS Code extension** (Windows x64). Install it from the [Visual Studio Marketplace](https://marketplace.visualstudio.com/items?itemName=arkadianguard.arkguard), where it shows as a pre-release `0.9.0`. The editor scan works at once; the commands to check, take a snapshot and roll back ask you to accept the terms first.

**Antigravity IDE** gets the same extension from Open VSX. It is waiting there for approval of the publisher name and cannot be installed from it yet.

## ✨ Features

These parts already work in the current Windows engine. Each extension takes the parts its host tool can use; the [direction](#-direction-from-desktop-program-to-extensions) section shows which.

### 🚦 Arkadian Policy Engine for agent actions

- Every action an AI agent asks for, such as reading a file, writing a file or running a command, gets one of **ALLOW**, **ALLOW_WITH_AUDIT**, **REQUIRE_APPROVAL** or **DENY**, with the rule that decided it and the reason
- Commands pass only through an **allowlist**; wrapped, encoded or unusual command lines ask first instead of slipping through
- Paths are judged by where they **really lead** on disk: junctions, symbolic links and short 8.3 names are resolved before a rule applies, and a file with more than one hard link needs approval
- Rule layers: rules an administrator locked for the machine, then your rules for the workspace, then the built-in rules. Secret files and ambiguous paths never go below REQUIRE_APPROVAL
- A remembered approval covers **one exact action**, is logged every time it is used, and never widens anything else
- Works on Windows with **[Claude Code hooks](https://code.claude.com/docs/en/hooks)**, through the plugin or in a stricter mode through `arkguard run claude`: it can ask or deny before a tool call runs, never allows one on your behalf, and redacts the secrets it recognises in the results of successful tool calls. When a check itself fails, the call is blocked or its result is withheld. Claude Code does not let a hook rewrite the error text of a failed tool call, so commands that could expose a secret that way ask before they run

### 🔑 Secret and personal data redaction

- 25 secret patterns, 5 personal-data patterns and 7 patterns for machine and network identifiers (IP addresses, computer and host names, user names, home folders), plus 14 rules for sensitive file names such as `.env` files, private keys and cloud credentials
- Finds secrets by **label and key name** as well, including loosely typed labels, look-alike spellings and Thai labels
- Replaces each secret with a numbered placeholder such as `[[ARKGUARD:<kind>:<n>]]`; within one text, the same value gets the same number
- Finds passwords **without quotes** in text and settings files too, such as `password=hunter2` in a `.txt`, `.md`, `.yaml` or `.json` file. In source code, where that is usually a variable, it looks for quoted values
- Never writes detected secret values into logs, reports or ArkadianVault; where a file with a secret has to be recognised later, only a keyed fingerprint of it is kept

### 🔍 Checks on AI-written changes

- 11 checks on every change set: integrity, scope, completeness, commands, network, prompt injection, hidden Unicode ([Trojan Source](https://trojansource.codes/) characters, and Greek or Cyrillic letters mixed into Latin names), secrets, blast radius, dependencies and syntax (JSON and TOML today; other languages are reported as not checked yet)
- A verdict of 🟢 green, 🟡 yellow or 🔴 red, with every reason pointing to the check and the finding behind it, including the rule and the line where there is one, plus a machine-readable `decision` for other tools
- **Fail closed**: a required check that fails, is skipped or does not run turns the verdict red
- **Says what it left out**: when a check could look at only part of the changes, the verdict says how many checks that was, and the report lists what was not checked this time apart from what is never checked
- **You say where the AI was meant to work**: anywhere in the folder, or only in the files and folders you name. A change anywhere else counts against the result
- Important files, such as AI instruction files, CI pipelines, build scripts and package lists, stay red until you have read the change yourself and confirmed the file

### 🗄️ ArkadianVault

- Keeps a copy of a file **before an AI agent's write tool changes it**, encrypted for your Windows account, so the edit can be undone. Files that hold a detected secret are not copied, and the write asks first instead; files changed by shell commands or scripts the agent runs are not covered
- Whole-workspace snapshots with preview, apply and rollback; every state change shows a preview and takes a snapshot first
- Restores keep the current file first and check every hash

### 📜 Evidence and reports

- Audit and security logs with a **hash chain**; anchors of the chain are kept on the same machine outside the log files (in the Windows event log), and an exported copy of a log can be checked from its folder alone
- Reports in Markdown, JSON and HTML that state exactly what was checked and what was not

## 🧭 Direction: from desktop program to extensions

ArkadianGuard started as a desktop program with its own screen. It is now a set of **filtering extensions** that run inside the tools people already use with AI, because the checks matter most at the moment the AI acts.

| Phase | Extension | What it filters | Status |
|---|---|---|---|
| A | 🤖 **Claude Code plugin** | Tool calls of the agent before they run, results of successful tool calls before the model sees them, copies of files before the agent's write tools change them | ✅ Built and tried in Claude Code · [pre-release out](https://github.com/CalivanSrie/ArkadianGuard/releases/tag/v0.9.0-alpha.1) |
| B | 🧩 **Editor extension** for VS Code and Antigravity IDE | Changes the AI made in the workspace, secrets and hidden characters in the editor, snapshots with rollback | ✅ Built and tried in VS Code 1.151 and Antigravity IDE 2.10 · [pre-release out for VS Code](https://marketplace.visualstudio.com/items?itemName=arkadianguard.arkguard) · Open VSX waiting for approval |
| C | 🌐 **Browser extension** (Chrome and Edge first) | Text, pastes and plain-text files before they leave the page of an AI chat site: ChatGPT, Claude, Gemini, Microsoft Copilot, Perplexity, DeepSeek, Mistral Le Chat and Grok | ✅ Built and tried on the 8 sites in Chrome · store release later |

> [!NOTE]
> The extensions share one engine written in Rust. The browser extension and the editor scan run its text part, secret and personal data detection, redaction and the text checks, compiled to WebAssembly on your own computer, with no network requests of their own.

What will stay the same in every extension:

- **No paid tiers**: no safety feature is held back behind an edition
- **Your data stays on your machine**: no telemetry, no analytics, no account
- **You decide**: the extensions warn, ask, redact or stop; they never approve on your behalf

The earlier desktop screen and its installer are paused while the work focuses on the extensions.

## 🧱 Source

[`arkguard/`](arkguard) holds the source of version `0.9.0-alpha.1`: the engine and the command line program in Rust, the three extensions, their tests and the rule files.

```powershell
git clone https://github.com/CalivanSrie/ArkadianGuard
cd ArkadianGuard\arkguard
cargo build --locked -p arkguard-cli --release
```

[arkguard/README.md](arkguard/README.md) explains the folders, how to build each part and how to run every test. [CHANGELOG.md](CHANGELOG.md) lists what changed, [CONTRIBUTING.md](CONTRIBUTING.md) says how to report a bug and [SECURITY.md](SECURITY.md) how to report a vulnerability.

ArkadianGuard is developed and tested in a private repository and published here one version at a time, so the history here shows releases, not every step.

## 🗺️ Roadmap

1. ✅ Split the engine into a pure part (text, rules, redaction) and a disk part, with every existing test still passing
2. ✅ **Phase A**: Claude Code plugin with hooks
3. ✅ WebAssembly build of the pure part, tested with the matching test cases
4. ✅ **Phase B**: one editor extension for VS Code and Antigravity IDE that calls the same engine and shows the same answers as the command line
5. ✅ **Phase C**: browser extension for 8 AI chat sites, each site read live before it was listed
6. ✅ Trial of each extension in the real tools on Windows
7. 🔄 First pre-release, `0.9.0-alpha.1`: the Claude Code plugin from this repository (out), the editor extension from the Visual Studio Marketplace (out) and Open VSX (waiting for approval)
8. Browser extension in the Chrome and Edge stores
9. `/arkguard` commands for the Claude Code plugin
10. macOS and Linux builds of the command line, when a phase needs them

The order of the open steps may change as each phase is checked.

> [!TIP]
> Want to follow along? Watch this repository with **Watch → Custom → Releases** to hear about new releases.

## ⚖️ Principles

- **No AI inside**: every decision is a deterministic rule, so it can be explained and tested
- **Not a network proxy**: it works inside or beside your AI tools and never routes your traffic through a server of its own
- **No silent gaps**: anything that could not be checked is reported as not checked
- **No guessing**: pattern rules are versioned data separate from the code, and every rule in the rule files has test cases it must catch and cases it must not
- **Honest limits**: ArkadianGuard helps you assess risk. It is not a guarantee of security and cannot catch every problem, so a person should still review AI output before using it

> [!WARNING]
> ArkadianGuard is not meant to help hide AI use from teachers, employers or work-checking systems.

## 📌 Status

- Version `0.9.0-alpha.1`, **pre-release** (there is no official release yet)
- The engine is written in Rust 1.99 and runs on Windows; the browser extension and the editor scan use its WebAssembly build
- The three extensions are built, pass their tests and have been tried in the real tools: Claude Code, VS Code, Antigravity IDE, and the 8 chat sites in Chrome
- Download: the Claude Code plugin from [Releases](https://github.com/CalivanSrie/ArkadianGuard/releases), and the VS Code extension from the [Visual Studio Marketplace](https://marketplace.visualstudio.com/items?itemName=arkadianguard.arkguard). The browser extension is not in the stores yet
- Questions and problems: `support@arkadianguard.com` · website: [arkadianguard.com](https://arkadianguard.com)

## 🙏 Credits

The extensions are built with these open source projects. Every package carries a `THIRD-PARTY-NOTICES.txt` that names each library inside it, with the full license texts.

- [Rust](https://github.com/rust-lang/rust) (MIT OR Apache-2.0): the language of the engine and its standard library
- [regex](https://github.com/rust-lang/regex) (MIT OR Apache-2.0): runs the rules for secrets, personal data and commands
- [globset and ignore](https://github.com/BurntSushi/ripgrep) (Unlicense OR MIT): file patterns and `.gitignore` rules
- [serde](https://github.com/serde-rs/serde) and [serde_json](https://github.com/serde-rs/json) (MIT OR Apache-2.0): read and write JSON
- [toml](https://github.com/toml-rs/toml) (MIT OR Apache-2.0): reads the rule files and checks TOML syntax
- [similar](https://github.com/mitsuhiko/similar) (Apache-2.0): finds the changed lines
- [sha2](https://github.com/RustCrypto/hashes) and [hmac](https://github.com/RustCrypto/MACs) (MIT OR Apache-2.0): file hashes, the log chain and keyed fingerprints
- [ed25519-dalek](https://github.com/dalek-cryptography/curve25519-dalek) (BSD-3-Clause) and [base64](https://github.com/marshallpierce/rust-base64) (MIT OR Apache-2.0): check the signature of a release
- [getrandom](https://github.com/rust-random/getrandom) (MIT OR Apache-2.0): makes the random key of ArkadianVault
- [windows-sys](https://github.com/microsoft/windows-rs) (MIT OR Apache-2.0): Windows functions, such as encryption for your account
- [sha1](https://github.com/RustCrypto/hashes) (MIT OR Apache-2.0) and [miniz_oxide](https://github.com/Frommi/miniz_oxide) (MIT OR Zlib OR Apache-2.0): local history, a part of the paused desktop program that is still in this source
- [vsce](https://github.com/microsoft/vscode-vsce) (MIT): makes the store package of the editor extension; our own packer follows its manifest layout
- [Git](https://git-scm.com/) (GPL-2.0) and [GNU Coreutils](https://www.gnu.org/software/coreutils/coreutils.html) (GPL-3.0-or-later): names of command options, read mostly from the help and manual pages of these tools, so that the policy can recognise them. None of their code is included

> [!NOTE]
> Some parts of ArkadianGuard may resemble or be adapted from other open source projects. The known sources are credited here and in [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md). If you find your work here without complete credit, please [open an issue](https://github.com/CalivanSrie/ArkadianGuard/issues/new/choose). It will be checked and the credit added.

### 📚 References

- [OWASP Top 10 for LLM Applications 2025](https://genai.owasp.org/llm-top-10/): used to map the threats the checks cover
- [Trojan Source](https://trojansource.codes/): the attack behind the hidden character check
- [Claude Code hooks](https://code.claude.com/docs/en/hooks) and [plugins](https://code.claude.com/docs/en/plugins/overview): the interface of the Claude Code plugin

## 📜 License

Copyright (c) 2026 Natthaphak Phongsakhot (ArkadianHaus)

Licensed under the [Apache License 2.0](LICENSE). If you redistribute ArkadianGuard or a work based on it, follow the conditions in `LICENSE`, including keeping the [NOTICE](NOTICE) file, which credits the original work.

The names ArkadianGuard, ArkadianVault, Arkadian Policy Engine and ArkadianHaus and the ArkadianGuard logo are not licensed under the Apache License, except as Section 6 of the license allows for describing the origin of the work and reproducing the NOTICE file.

The software is provided "as is", without warranty of any kind, and the authors are not liable for any damage arising from its use, as far as the law allows. ArkadianGuard is an aid and does not catch everything: check your text and files yourself. What you send, run or allow is your decision and your responsibility.

> [!NOTE]
> ArkadianGuard is an independent project and is not affiliated with Anthropic, Microsoft or Google. External pull requests are not accepted yet. To report a security issue, follow [SECURITY.md](SECURITY.md).

---

<div align="center">

**ArkadianGuard · Powered by ArkadianHaus**

</div>
