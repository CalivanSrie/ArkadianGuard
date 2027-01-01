<div align="center">

# 🛡️ ArkadianGuard 🛡️

**Local-first safety filters for AI agents and AI chats, built as extensions for Claude Code, VS Code, Antigravity IDE and the web browser.**

[![Status: pre-release](https://img.shields.io/badge/status-pre--release-orange)](#-status-and-roadmap)
[![CI](https://github.com/CalivanSrie/ArkadianGuard/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/CalivanSrie/ArkadianGuard/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)
[![Rust 1.101](https://img.shields.io/badge/rust-1.101-orange?logo=rust)](#-source)
[![Platform: Windows](https://img.shields.io/badge/platform-Windows-0078D4)](#-help-wanted)
[![Release: 0.9.4-alpha.1](https://img.shields.io/badge/release-0.9.4--alpha.1-8A63D2)](https://github.com/CalivanSrie/ArkadianGuard/releases/tag/v0.9.4-alpha.1)

⛨&#xFE0E; ⚿ ⚖&#xFE0E; ⛓&#xFE0E; ⌕ ⎌ ⛨&#xFE0E;

[Install](#-install) · [Update or remove](#-update-turn-off-or-remove) · [What it does](#-what-it-does) · [Where it works](#-where-it-works) · [FAQ](#-faq) · [Help wanted](#-help-wanted) · [Principles](#%EF%B8%8F-principles) · [Roadmap](#-status-and-roadmap) · [Source](#-source) · [Credits](#-credits) · [License](#-license)

</div>

ArkadianGuard checks what an AI wants to do **before** it touches real work, and hides the passwords and keys it recognises before the AI sees them. Every decision comes from rules you can read, not from another AI, and ArkadianGuard runs entirely on your own computer.

<div align="center">

![Claude Code reads a settings file and gets a placeholder in place of the password. Then it wants to run git push --force, and ArkadianGuard stops it and asks for confirmation.](docs/media/claude-code.gif)

<sub>The published plugin in a real Claude Code session. The password is made up and the waiting time is shortened.</sub>

</div>

The same in text, with the real messages:

```text
Claude wants to run    git push --force
ArkadianGuard          REQUIRE_APPROVAL RULE-DESTRUCTIVE-OR-NET-INTERCEPT — Destructive or network command. Waiting for you to confirm.

Claude wants to read   .env
ArkadianGuard          DENY RULE-SECRET-LEAK-BLOCK — Secret file. Agents are not allowed to read it.

In settings.txt        password=hunter2
What Claude gets       password=[[ARKGUARD:secret-assignment:1]]
```

## 🚀 Install

> [!IMPORTANT]
> This is a **pre-release** for Windows x64. There is no official release yet.

**You need** 64-bit Windows and one of these tools. No account and no administrator rights. Only the browser extension does without Windows.

| Tool | Tried with |
|---|---|
| Windows | 11 (10 has not been tried) |
| Claude Code | 2.1.302 and 2.1.358 |
| VS Code | 1.151.1 (1.90 is the oldest it accepts) |
| [Antigravity IDE](https://antigravity.google), Google's code editor built on VS Code | 2.10.0 |
| Chrome or Edge | Chrome (111 is the oldest it accepts) |

### Claude Code

Type these two lines in Claude Code:

```text
/plugin marketplace add CalivanSrie/ArkadianGuard
/plugin install arkguard@arkadianguard
```

1. Ask Claude for something in your project. A window with the terms opens: read to the end and click **Accept**
2. A second window asks whether to set up this project
3. Ask Claude again

Until you accept the terms, every tool call is blocked. That is on purpose: nothing goes through unchecked.

### VS Code and Antigravity IDE

It is the same extension in both. Get it from the [Visual Studio Marketplace](https://marketplace.visualstudio.com/items?itemName=arkadianguard.arkguard) for VS Code or from [Open VSX](https://open-vsx.org/extension/arkadianguard/arkguard) for Antigravity IDE, or search for **ArkadianGuard** in the Extensions view. The scan of open files works at once.

### Chrome and Edge

Get it from the [Chrome Web Store](https://chromewebstore.google.com/detail/arkadianguard/hdgphekeeklilkbnomdfpaakgbanjefg) or from [Edge Add-ons](https://microsoftedge.microsoft.com/addons/detail/mphiopbmainiphcnilkaodhbhhfoamgi). It checks what you send on 8 AI chat sites.

Both stores review every version before it goes out, so they can be behind this page for some days. The store page shows its version, and the browser updates it by itself.

### Files

The [release page](https://github.com/CalivanSrie/ArkadianGuard/releases/tag/v0.9.4-alpha.1) has the plugin and the editor extension as files, their SHA-256 and how to check the signature.

## 🔄 Update, turn off or remove

**Update.** Please do, because every version so far closed gaps of the one before: [CHANGELOG.md](CHANGELOG.md) says which. Editors and browsers update the extension by themselves unless you turned that off. For Claude Code, run this in a terminal and start Claude Code again:

```text
claude plugin marketplace update arkadianguard
claude plugin update arkguard@arkadianguard
```

**Turn off or remove.** In an editor or a browser, use its list of extensions. For Claude Code, run one of these and start it again:

```text
claude plugin disable arkguard@arkadianguard
claude plugin uninstall arkguard@arkadianguard
```

After that Claude Code works as it did before. ArkadianGuard adds no files to your project. Your settings, copies of files and logs stay in `%APPDATA%\ArkadianGuard` and `%LOCALAPPDATA%\ArkadianGuard`. Delete both folders if you do not need the copies any more: they cannot be restored afterwards. The [privacy notice](arkguard/legal/PRIVACY-EXTENSIONS.md) lists everything that is kept and for how long.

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

**A verdict** in VS Code or Antigravity IDE looks like this:

```text
RED — Stop: before use, read 1 changed file yourself and confirm it
  package.json — changed a package list: read the change yourself, then confirm the file
```

**In the side bar**, the shield lists the findings of your open files and the snapshots of the folder. The light bulb on a finding replaces the value with a placeholder.

**Getting a file back.** In an editor, choose a snapshot in the side bar and roll back to it, or open the Command Palette and choose **ArkadianGuard: Roll back to a snapshot**. For a file that Claude Code changed, open PowerShell in the folder of your project:

```powershell
$arkguard = (Get-ChildItem "$env:USERPROFILE\.claude\plugins\cache\arkadianguard\arkguard\*\native\arkguard.exe" | Sort-Object LastWriteTime | Select-Object -Last 1).FullName
& $arkguard vault
& $arkguard vault restore <id>
```

The first command lists the copies. The second shows what would change and prints the line that does it. The file as it is now is kept first, so this can be undone too.

All of it in detail, with the limits of each part: **[docs/FEATURES.md](docs/FEATURES.md)**

## 🧩 Where it works

| Extension | Windows | macOS and Linux |
|---|---|---|
| 🤖 **Claude Code plugin** | ✅ [Pre-release out](https://github.com/CalivanSrie/ArkadianGuard/releases/tag/v0.9.4-alpha.1) | Not yet: needs the `arkguard` program |
| 🧩 **VS Code and Antigravity IDE** | ✅ Pre-release out for [VS Code](https://marketplace.visualstudio.com/items?itemName=arkadianguard.arkguard) and [Antigravity IDE](https://open-vsx.org/extension/arkadianguard/arkguard) | The scan of open files is built to work there. No package yet |
| 🌐 **Browser** (Chrome and Edge first): ChatGPT, Claude, Gemini, Microsoft Copilot, Perplexity, DeepSeek, Mistral Le Chat and Grok | ✅ Pre-release out for [Chrome](https://chromewebstore.google.com/detail/arkadianguard/hdgphekeeklilkbnomdfpaakgbanjefg) and [Edge](https://microsoftedge.microsoft.com/addons/detail/mphiopbmainiphcnilkaodhbhhfoamgi) · tried on the 8 sites in Chrome | Needs no program, so it can be installed. Not tried there yet |

## ❓ FAQ

**It asks about something harmless. What can I do?** Say yes in Claude Code, and it runs that one time. For a command you use all the time, set `$arkguard` as in [Getting a file back](#-what-it-does) and run `& $arkguard approve`: it lists what was asked and remembers one exact command for this project. You can also write rules of your own. A denied call cannot be answered, so do that step yourself. If a rule is wrong, please [say so](https://github.com/CalivanSrie/ArkadianGuard/issues/new?template=suggest-a-rule.yml).

**Can a log or a bug report give away a secret?** ArkadianGuard never writes the secret values it recognises into its logs and reports. Commands, paths and your user name are in them, and so is a secret it did not recognise. Read them through before you share them, and never paste a real secret into an issue. Report a gap in the protection [privately](SECURITY.md).

**How is this different from writing my own Claude Code hooks?** A hook only starts a program, and what that program checks is up to you. ArkadianGuard is such a program, ready to use: tested rules for secrets, commands and paths, links followed to where they really lead, results cleaned before Claude reads them, a copy before each write, and a log. If it cannot run, Claude Code blocks the call.

## 🤝 Help wanted

- **A secret or a command it misses.** [Suggest a rule](https://github.com/CalivanSrie/ArkadianGuard/issues/new?template=suggest-a-rule.yml) with a made-up example. This is the most useful thing you can send, and it needs no code. For example: "`acme_live_4f9c2b7e81d05a36c9e2` should be hidden, because keys of Acme start with `acme_live_`. `acme_live_docs` should stay readable"
- **macOS and Linux.** The `arkguard` program runs on Windows only for now, because its checks on links, folders and file permissions have to be just as strict elsewhere before they can be trusted. The source already compiles on both and most of its tests pass there, now with the encrypted vault too. If you would like to try early builds, [tell us about your system](https://github.com/CalivanSrie/ArkadianGuard/issues/new?template=mac-linux.yml)
- **Bugs** go into the [bug form](https://github.com/CalivanSrie/ArkadianGuard/issues/new?template=bug-report.yml), and ideas are welcome as issues too. Pull requests from outside are not accepted for now; [CONTRIBUTING.md](CONTRIBUTING.md) says how to help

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

Version `0.9.4-alpha.1`, pre-release. The three extensions are built, pass their tests and have been tried in the real tools on Windows: Claude Code, VS Code, Antigravity IDE, and the 8 chat sites in Chrome.

1. 🔄 Releases whose origin anyone can check: the program can already be rebuilt from this source byte for byte
2. The scan of open files in VS Code on macOS and Linux
3. `/arkguard` commands for the Claude Code plugin
4. 🔄 The full program on macOS and Linux, step by step

The order may change as each part is checked. Watch this repository with **Watch → Custom → Releases** to hear about new versions.

Questions and problems: `support@arkadianguard.com` · website: [arkadianguard.com](https://arkadianguard.com)

## 🧱 Source

[`arkguard/`](arkguard) holds the source of version `0.9.4-alpha.1`: the engine and the command line program in Rust, the three extensions, their tests and the rule files.

```powershell
git clone https://github.com/CalivanSrie/ArkadianGuard
cd ArkadianGuard\arkguard
cargo build --locked -p arkguard-cli --release
```

[arkguard/README.md](arkguard/README.md) explains the folders, how to build each part and how to run every test. [CHANGELOG.md](CHANGELOG.md) lists what changed and [SECURITY.md](SECURITY.md) says how to report a vulnerability. [docs/ASSURANCE.md](docs/ASSURANCE.md) says what ArkadianGuard protects, what it does not, and how to check that the released files come from this source. [GOVERNANCE.md](GOVERNANCE.md) says who decides.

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

Copyright (c) 2026–2027 Natthaphak Phongsakhot (ArkadianHaus)

Licensed under the [Apache License 2.0](LICENSE). If you redistribute ArkadianGuard or a work based on it, follow the conditions in `LICENSE`, including keeping the [NOTICE](NOTICE) file, which credits the original work.

The names ArkadianGuard, ArkadianVault, Arkadian Policy Engine and ArkadianHaus and the ArkadianGuard logo are not licensed under the Apache License, except as Section 6 of the license allows for describing the origin of the work and reproducing the NOTICE file.

The software is provided "as is", without warranty of any kind, and the authors are not liable for any damage arising from its use, as far as the law allows. ArkadianGuard is an aid and does not catch everything: check your text and files yourself. What you send, run or allow is your decision and your responsibility.

ArkadianGuard is an independent project and is not affiliated with Anthropic, Microsoft or Google.

---

<div align="center">

**ArkadianGuard · Powered by ArkadianHaus**

</div>
