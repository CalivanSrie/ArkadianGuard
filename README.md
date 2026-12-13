<div align="center">

# 🛡️ ArkadianGuard 🛡️

**Local-first safety filters for AI agents and AI chats, built as extensions for Claude Code, VS Code and the web browser.**

[![Status: pre-release](https://img.shields.io/badge/status-pre--release-orange)](#-status)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)
[![Rust 1.99](https://img.shields.io/badge/rust-1.99-orange?logo=rust)](#-status)
[![Platform: Windows](https://img.shields.io/badge/platform-Windows-0078D4)](#-status)
[![Extensions: built, in testing](https://img.shields.io/badge/extensions-built%2C%20in%20testing-8A63D2)](#-direction-from-desktop-program-to-extensions)

⛨&#xFE0E; ⚿ ⚖&#xFE0E; ⛓&#xFE0E; ⌕ ⎌ ⛨&#xFE0E;

**[🧭 See where ArkadianGuard is going](#-direction-from-desktop-program-to-extensions)**

[Features](#-features) · [Direction](#-direction-from-desktop-program-to-extensions) · [Roadmap](#-roadmap) · [Principles](#-principles) · [Status](#-status) · [License](#-license)

</div>

ArkadianGuard checks what an AI wants to do before it touches real work: the commands and file edits an AI agent asks for, the code it writes, and the text you are about to send to an AI chat. Every decision comes from rules you can read and tests that run, not from another AI.

> [!IMPORTANT]
> ArkadianGuard is a **pre-release** project. There are no downloads yet. The code is published here phase by phase, as each extension becomes ready.

## ✨ Features

These parts already work in the current Windows engine. Each extension takes the parts its host tool can use; the [direction](#-direction-from-desktop-program-to-extensions) section shows which.

### 🚦 Arkadian Policy Engine for agent actions

- Every action an AI agent asks for, such as reading a file, writing a file or running a command, gets one of **ALLOW**, **ALLOW_WITH_AUDIT**, **REQUIRE_APPROVAL** or **DENY**, with the rule that decided it and the reason
- Commands pass only through an **allowlist**; wrapped, encoded or unusual command lines ask first instead of slipping through
- Paths are judged by where they **really lead** on disk: junctions, symbolic links and short 8.3 names are resolved before a rule applies, and a file with more than one hard link needs approval
- Rule layers: rules an administrator locked for the machine, then your rules for the workspace, then the built-in rules. Secret files and ambiguous paths never go below REQUIRE_APPROVAL
- A remembered approval covers **one exact action**, is logged every time it is used, and never widens anything else
- Works today with **[Claude Code hooks](https://code.claude.com/docs/en/hooks)** when Claude Code is started through `arkguard run claude` on Windows: it can ask or deny before a tool call runs, redacts secrets in the results of successful tool calls, and fails closed when the hook fails. Claude Code does not let a hook rewrite the error text of a failed tool call, so commands that could expose a secret that way ask before they run

### 🔑 Secret and personal data redaction

- 25 secret patterns, 5 personal-data patterns and 7 patterns for machine and network identifiers (IP addresses, computer and host names, user names, home folders), plus 14 rules for sensitive file names such as `.env` files, private keys and cloud credentials
- Finds secrets by **label and key name** as well, including loosely typed labels, look-alike spellings and Thai labels
- Replaces each secret with a numbered placeholder such as `[[ARKGUARD:<kind>:<n>]]`; within one text, the same value gets the same number
- Never writes detected secret values into logs, reports or ArkadianVault; where a file with a secret has to be recognised later, only a keyed fingerprint of it is kept

### 🔍 Checks on AI-written changes

- 11 checks on every change set: integrity, scope, completeness, commands, network, prompt injection, hidden Unicode ([Trojan Source](https://trojansource.codes/) and [look-alike characters](https://www.unicode.org/reports/tr39/)), secrets, blast radius, dependencies and syntax (JSON and TOML today; other languages are reported as not checked yet)
- A verdict of 🟢 green, 🟡 yellow or 🔴 red, with every reason pointing to the check and the finding behind it, including the rule and the line where there is one, plus a machine-readable `decision` for other tools
- **Fail closed**: a required check that did not run completely turns the verdict red
- Important files, such as AI instruction files, CI pipelines, build scripts and git hooks, need your confirmation one by one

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
| A | 🤖 **Claude Code plugin** | Tool calls of the agent before they run, results of successful tool calls before the model sees them, copies of files before the agent's write tools change them | Built · live run next |
| B | 🧩 **VS Code extension** | Changes the AI made in the workspace, secrets and hidden characters in the editor, snapshots with rollback | Built · trial in VS Code next |
| C | 🌐 **Browser extension** (Chrome and Edge first) | Text and pastes before they leave the page of an AI chat site: ChatGPT, Claude, Gemini, Microsoft Copilot, Perplexity, DeepSeek, Mistral Le Chat and Grok | Built · trial on each site |

> [!NOTE]
> The extensions share one engine written in Rust. The browser extension and the VS Code editor scan run its text part, secret and personal data detection, redaction and the text checks, compiled to WebAssembly on your own computer, with no network requests of their own.

What will stay the same in every extension:

- **No paid tiers**: no safety feature is held back behind an edition
- **Your data stays on your machine**: no telemetry, no analytics, no account
- **You decide**: the extensions warn, ask, redact or stop; they never approve on your behalf

The earlier desktop screen and its installer are paused while the work focuses on the extensions.

## 🗺️ Roadmap

1. ✅ Split the engine into a pure part (text, rules, redaction) and a disk part, with every existing test still passing
2. ✅ **Phase A**: Claude Code plugin with hooks
3. ✅ WebAssembly build of the pure part, tested with the matching test cases
4. ✅ **Phase B**: VS Code extension that calls the same engine and shows the same answers as the command line
5. ✅ **Phase C**: browser extension for 8 AI chat sites, each site read live before it was listed
6. Trial of each extension in the real tool, then the first published release
7. `/arkguard` commands for the Claude Code plugin
8. macOS and Linux builds of the command line, when a phase needs them

The order of the open steps may change as each phase is checked.

> [!TIP]
> Want to follow along? Watch this repository with **Watch → Custom → Releases** to hear when the first extension is published.

## ⚖️ Principles

- **No AI inside**: every decision is a deterministic rule, so it can be explained and tested
- **Not a network proxy**: it works inside or beside your AI tools and never routes your traffic through a server of its own
- **No silent gaps**: anything that could not be checked is reported as not checked
- **No guessing**: pattern rules are versioned data separate from the code, and every rule in the rule files has test cases it must catch and cases it must not
- **Honest limits**: ArkadianGuard helps you assess risk. It is not a guarantee of security and cannot catch every problem, so a person should still review AI output before using it

> [!WARNING]
> ArkadianGuard is not meant to help hide AI use from teachers, employers or work-checking systems.

## 📌 Status

- Version `0.9.0-dev`, **pre-release** (there is no official release yet)
- The engine is written in Rust 1.99 and runs on Windows; the browser extension and the VS Code editor scan use its WebAssembly build
- The three extensions are built and pass their tests; they are being tried in the real tools before any release
- No build is offered for download yet

## 🙏 Resources

- [OWASP Top 10 for Large Language Model Applications](https://genai.owasp.org/llm-top-10/), used to map the threats the checks cover
- [Trojan Source](https://trojansource.codes/) and [Unicode Technical Standard #39](https://www.unicode.org/reports/tr39/), the basis of the hidden Unicode checks
- [Claude Code hooks](https://code.claude.com/docs/en/hooks) and [plugins](https://code.claude.com/docs/en/plugins), the interface phase A builds on

## 📜 License

Copyright (c) 2026 Natthaphak Phongsakhot (ArkadianHaus)

Licensed under the [Apache License 2.0](LICENSE). If you redistribute ArkadianGuard or a work based on it, follow the conditions in `LICENSE`, including keeping the [NOTICE](NOTICE) file, which credits the original work.

The names ArkadianGuard, ArkadianVault, Arkadian Policy Engine and ArkadianHaus and the ArkadianGuard logo are not licensed under the Apache License, except as Section 6 of the license allows for describing the origin of the work and reproducing the NOTICE file.

The software is provided "as is", without warranty of any kind, and the authors are not liable for any damage arising from its use, as far as the law allows. You are responsible for how you use it.

> [!NOTE]
> ArkadianGuard is an independent project and is not affiliated with Anthropic, Microsoft or Google. External pull requests are not accepted yet. To report a security issue, use **Report a vulnerability** on the Security tab of this repository.

---

<div align="center">

**ArkadianGuard · Powered by ArkadianHaus**

</div>
