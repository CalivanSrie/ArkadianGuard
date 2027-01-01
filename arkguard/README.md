# ArkadianGuard source

The engine, the command line program and the three extensions of version `0.9.4-alpha.1` (Pre-release / Non-official). What ArkadianGuard does and how to install it is in the [main README](../README.md).

## Layout

| Folder | What it holds |
|---|---|
| `crates/core` | all the logic: policy engine, redaction, checks on changes, snapshots, ArkadianVault, logs, reports. No network code |
| `crates/core/rules` | the rule files: secrets, agent policy, allowed commands, critical files |
| `crates/cli` | the `arkguard` program: reads the arguments, calls the core, shows the answer |
| `crates/winsec` | the parts that call the system directly: the window with the terms, encryption for the account, file permissions, event log, named pipe and clipboard on Windows, and files and folders on macOS and Linux |
| `crates/wasm` | the text part of the engine as WebAssembly, for the editor scan and the browser extension |
| `plugin/claude-code` | the Claude Code plugin: its manifest and hooks |
| `extensions/vscode` | the extension for VS Code and Antigravity IDE |
| `extensions/browser` | the browser extension for Chrome and Edge |
| `extensions/engine` | the loader of the WebAssembly engine |
| `extensions/pack` | the packers of the three extensions |
| `legal` | the Terms of Use and the Extensions Privacy Notice that go into every package |
| `fixtures`, `assets` | test data. Every secret in it is made up |
| `crates/gui` | one settings file of the paused desktop program that a test of the core still reads |

## Build

You need Windows x64, [Rust](https://rustup.rs) (the version in `rust-toolchain.toml` is chosen for you) and [Node.js](https://nodejs.org) 22 or newer. Run these from this folder.

The program:

```powershell
cargo build --locked -p arkguard-cli --release
```

It is `target\release\arkguard.exe`. The engine for the editor scan and the browser:

```powershell
rustup target add wasm32-unknown-unknown
cargo build --locked -p arkguard-wasm --target wasm32-unknown-unknown --release
```

To check that the program and the engine inside a release were made from this source, check out the tag of that release and give the file to the rebuild script. It builds both with the settings of a release, compares them byte for byte, and lists the files that it could not compare:

```powershell
node scripts\rebuild.mjs <the .zip or .vsix of the release>
```

The script is newer than 0.9.3-alpha.1. For that release, copy it into the `scripts` folder of the tag.

How to try each extension from the source is in its own README: [Claude Code plugin](plugin/claude-code/README.md), [editor extension](extensions/vscode/README.md), [browser extension](extensions/browser/README.md).

## Test

```powershell
pwsh -NoProfile -File scripts\check.ps1
```

It runs the formatter, `clippy`, every Rust test, the extension tests in Node, and the license and advisory checks. The last two need `cargo install cargo-deny cargo-audit`. One step compiles the program for macOS and Linux and needs `rustup target add x86_64-unknown-linux-gnu aarch64-apple-darwin`.

On macOS and Linux the extension tests pass and `cargo test --locked --workspace` runs, but about 30 Rust tests fail there because they need Windows, most of them about drive letters, junctions and how Windows shells read a word. The program itself refuses to run there, so 23 tests that start it are skipped.

`fuzz/run.sh <seconds>` feeds random input to the parts that read text from outside. It needs Linux, `rustup toolchain install nightly` and `cargo install cargo-fuzz`. A problem it finds is kept in `fuzz/artifacts`. `node scripts/memory-check.mjs` runs the tests of the Windows calls with the address sanitizer of Visual Studio.

Test names start with the rule they prove, for example `red_4_…` for redaction or `agp_13_…` for the agent policy. The code has no comments on purpose: names and tests say what it does.
