<div align="center">

# 🛡️ ArkadianGuard 🛡️

**Local-first safety filters for AI agents and AI chats, built as extensions for Claude Code, VS Code, Antigravity IDE and the web browser.**

[![Status: pre-release](https://img.shields.io/badge/status-pre--release-orange)](#-status-and-roadmap)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)
[![Rust 1.99](https://img.shields.io/badge/rust-1.99-orange?logo=rust)](#-source)
[![Platform: Windows](https://img.shields.io/badge/platform-Windows-0078D4)](#-help-wanted)
[![Release: 0.9.2-alpha.1](https://img.shields.io/badge/release-0.9.2--alpha.1-8A63D2)](https://github.com/CalivanSrie/ArkadianGuard/releases/tag/v0.9.2-alpha.1)

⛨&#xFE0E; ⚿ ⚖&#xFE0E; ⛓&#xFE0E; ⌕ ⎌ ⛨&#xFE0E;

[Install](#-install) · [What it does](#-what-it-does) · [Where it works](#-where-it-works) · [Help wanted](#-help-wanted) · [Principles](#%EF%B8%8F-principles) · [Roadmap](#-status-and-roadmap) · [Source](#-source) · [Credits](#-credits) · [License](#-license)

</div>

ArkadianGuard checks what an AI wants to do **before** it touches real work, and hides the passwords and keys it recognises before the AI sees them. Every decision comes from rules you can read, not from another AI, and ArkadianGuard runs entirely on your own computer.

<div align="center">

![Claude Code reads a settings file and gets a placeholder in place of the password. Then it wants to run git push --force, and ArkadianGuard stops it and asks for confirmation.](docs/media/claude-code.gif)

<sub>The published plugin in a real Claude Code session. The password is made up and the waiting time is shortened.</sub>

</div>

## 🚀 Install

> [!IMPORTANT]
> This is a **pre-release** for Windows x64. There is no official release yet.

**Claude Code plugin.** In Claude Code:

```text
/plugin marketplace add CalivanSrie/ArkadianGuard
/plugin install arkguard@arkadianguard
```

Then ask Claude for something in your project. A window with the terms opens: read to the end and click **Accept**. A second window asks whether to set up this project. After that, ask Claude again.

> [!NOTE]
> **Why is every tool call blocked at first?** On purpose. ArkadianGuard starts checking only after you agree to its terms, and until then it lets nothing through unchecked.

**VS Code extension.** Get it from the [Visual Studio Marketplace](https://marketplace.visualstudio.com/items?itemName=arkadianguard.arkguard), where it shows as a pre-release. The scan of open files works at once.

**Antigravity IDE** gets the same extension from Open VSX. It is waiting there for approval of the publisher name and cannot be installed from it yet.

The [release page](https://github.com/CalivanSrie/ArkadianGuard/releases/tag/v0.9.2-alpha.1) has the files, their SHA-256 and how to check the signature. [CHANGELOG.md](CHANGELOG.md) says what is new.

**Already on an earlier version?** Please update. `0.9.0-alpha.1` lets through secrets that later versions hide, and up to `0.9.1-alpha.1` the chat did not say when your own rules, or rules an administrator locked, were not used. VS Code updates the extension by itself unless you turned that off. For the Claude Code plugin, run these in a terminal and start Claude Code again:

```text
claude plugin marketplace update arkadianguard
claude plugin update arkguard@arkadianguard
```

## ✨ What it does

- 🚦 **Stops risky actions.** Destructive, network, hidden or unknown commands ask you first. The agent's file tools are denied secret files such as `.env` and everything outside your project
- 🔑 **Hides secrets.** Passwords, keys and tokens become a placeholder such as `[[ARKGUARD:<kind>:1]]` in what the AI reads
- 🔍 **Checks what the AI changed.** 11 checks give a 🟢 green, 🟡 yellow or 🔴 red verdict with the reason for each finding
- 🗄️ **Lets you undo.** ArkadianVault keeps an encrypted copy of a file before an AI agent's write tool changes it, and snapshots roll a whole folder back
- 📜 **Shows its work.** Logs with a hash chain, and reports that say what was checked and what was not

<div align="center">

![VS Code with a notes file open. ArkadianGuard underlines a password and an API key and lists both in the Problems panel.](docs/media/vscode-scan.png)

<sub>The VS Code extension marks secrets while you write. Both values are made up.</sub>

</div>

All of it in detail, with the limits of each part: **[docs/FEATURES.md](docs/FEATURES.md)**

## 🧩 Where it works

| Extension | Windows | macOS and Linux |
|---|---|---|
| 🤖 **Claude Code plugin** | ✅ [Pre-release out](https://github.com/CalivanSrie/ArkadianGuard/releases/tag/v0.9.2-alpha.1) | Not yet: needs the `arkguard` program |
| 🧩 **VS Code and Antigravity IDE** | ✅ [Pre-release out for VS Code](https://marketplace.visualstudio.com/items?itemName=arkadianguard.arkguard) · Open VSX waiting for approval | The scan of open files is built to work there. No package yet |
| 🌐 **Browser** (Chrome and Edge first): ChatGPT, Claude, Gemini, Microsoft Copilot, Perplexity, DeepSeek, Mistral Le Chat and Grok | 🔄 Built and tried on the 8 sites in Chrome · waiting for review in the Chrome and Edge stores | Needs no program. Not tried there yet |

## 🤝 Help wanted

- **macOS and Linux.** The `arkguard` program runs on Windows only for now, because its checks on links, folders and file permissions have to be just as strict elsewhere before they can be trusted. The source already compiles on both and most of its tests pass there, now with the encrypted vault too. If you use macOS or Linux and would like to try early builds, [open an issue](https://github.com/CalivanSrie/ArkadianGuard/issues/new/choose)
- **A secret or a command it misses.** [Suggest a rule](https://github.com/CalivanSrie/ArkadianGuard/issues/new/choose) with a made-up example. This is the most useful thing you can send, and it needs no code
- **Bugs and ideas** are welcome as issues too. Pull requests from outside are not accepted for now; [CONTRIBUTING.md](CONTRIBUTING.md) says how to help

## ⚖️ Principles

- **No AI inside**: every decision is a deterministic rule, so it can be explained and tested
- **Your data stays on your machine**: no telemetry, no analytics, no account, and no traffic through a server of ours
- **You decide**: it warns, asks, redacts or stops; it never approves on your behalf
- **No silent gaps**: anything that could not be checked is reported as not checked
- **No paid tiers**: no safety feature is held back behind an edition
- **Honest limits**: ArkadianGuard helps you assess risk. It is not a guarantee of security and cannot catch every problem, so a person should still review AI output before using it

> [!WARNING]
> ArkadianGuard is not meant to help hide AI use from teachers, employers or work-checking systems.

## 📌 Status and roadmap

Version `0.9.2-alpha.1`, pre-release. The three extensions are built, pass their tests and have been tried in the real tools on Windows: Claude Code, VS Code, Antigravity IDE, and the 8 chat sites in Chrome.

1. 🔄 Open VSX, so that Antigravity IDE can install the extension
2. 🔄 Browser extension in the Chrome and Edge stores
3. The scan of open files in VS Code on macOS and Linux
4. `/arkguard` commands for the Claude Code plugin
5. 🔄 The full program on macOS and Linux, step by step

The order may change as each part is checked. Watch this repository with **Watch → Custom → Releases** to hear about new versions.

Questions and problems: `support@arkadianguard.com` · website: [arkadianguard.com](https://arkadianguard.com)

## 🧱 Source

[`arkguard/`](arkguard) holds the source of version `0.9.2-alpha.1`: the engine and the command line program in Rust, the three extensions, their tests and the rule files.

```powershell
git clone https://github.com/CalivanSrie/ArkadianGuard
cd ArkadianGuard\arkguard
cargo build --locked -p arkguard-cli --release
```

[arkguard/README.md](arkguard/README.md) explains the folders, how to build each part and how to run every test. [CHANGELOG.md](CHANGELOG.md) lists what changed and [SECURITY.md](SECURITY.md) says how to report a vulnerability.

ArkadianGuard is developed and tested in a private repository and published here one version at a time, so the history here shows releases, not every step.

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
- [zeroize](https://github.com/RustCrypto/utils) (Apache-2.0 OR MIT): clears keys from memory after use
- [chacha20poly1305](https://github.com/RustCrypto/AEADs) (Apache-2.0 OR MIT): encrypts ArkadianVault on macOS and Linux. In this source only, not in a package yet
- [windows-sys](https://github.com/microsoft/windows-rs) (MIT OR Apache-2.0): Windows functions, such as encryption for your account and the window with the terms
- [libc](https://github.com/rust-lang/libc) (MIT OR Apache-2.0) and [rustix](https://github.com/bytecodealliance/rustix) (Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT): files and folders on macOS and Linux. In this source only, not in a package yet
- [unicode-normalization](https://github.com/unicode-rs/unicode-normalization) ((MIT OR Apache-2.0) AND Unicode-3.0): file names that macOS treats as the same. In this source only, not in a package yet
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
> ArkadianGuard is an independent project and is not affiliated with Anthropic, Microsoft or Google.

---

<div align="center">

**ArkadianGuard · Powered by ArkadianHaus**

</div>
