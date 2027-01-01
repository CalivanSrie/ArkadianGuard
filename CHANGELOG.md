# Changelog

Versions with a label such as `-alpha.1` are pre-releases. There is no official release yet.

## [0.9.4-alpha.1] - 2027-01-01

For Windows x64. **Please update** if you use the Claude Code plugin with rules of your own: one bad line in the file switched them off, `DENY` rules too, and calls went on.

### Security

- **While your own rules cannot be used, nothing that the rules check goes on without a question.** What the built-in rules block stays blocked. Before, one bad line in the file switched all of your rules off, your `DENY` rules too, and the calls went on with a warning only. `arkguard policy rules check` says which line it is
- **A file with your own rules whose lines end the way old Mac programs end them** was read as one rule that matches nothing, and saved without a word. So a `DENY` in it protected nothing. Such a file is now refused with the reason. If you imported rules from such a file, look at `arkguard policy rules`
- These commands ran without a question and now ask: `java version` (it starts a program called `version` from the folder, `java --version` is fine), `hostname <name>`, `npm run env` (it prints every environment variable), and options that write over a file: `tree -o`, `tree -R`, `cargo test -- --logfile` and `cargo fmt -- --print-config`
- Plain data is cleared from the memory that Windows gives back when ArkadianVault is opened

### Added

- `scripts/rebuild.mjs` builds the program and the engine, compares them byte for byte with the ones inside a released package, and lists what it could not compare
- Fuzz targets for the parts that read text from outside, and a check of the Windows calls with the address sanitizer
- [docs/ASSURANCE.md](docs/ASSURANCE.md) says what ArkadianGuard protects, what it does not, and how to check that

### Changed

- Built with Rust 1.101.0 and the newest versions of the libraries

## [0.9.3-alpha.1] - 2026-12-29

For Windows x64. **Please update**: in rare cases the earlier versions keep a copy of the wrong file, or let an agent read a folder beside your project without a question.

### Security

- **A folder or file whose name ends with a dot or a space** (`documents.\a.txt`): before a write, ArkadianVault kept a copy of `documents\a.txt`, which can be another file, and asked nothing. The write now asks first and says that no copy is kept. The same holds for `notes.txt.::$DATA`. Versions `0.9.0` to `0.9.2` have this problem
- Commands that go through such a name when it is on the disk now ask, also when the name is written in its short form (`PROJEC~2`), when a path holds several such names, or when a name of only dots stands before a `..`. Before, a command such as `cat ../project./notes.txt` could read the folder beside the project without a question
- `notes.txt:$abc`, with one colon, is a hidden part of the file and not the file. It is now refused
- A Glob pattern with a space in a folder name, such as `<project> - Copy/*.md`, could list file names outside the project. The pattern is now checked as a whole

### Fixed

- **Projects opened by a short Windows name** (`C:\Users\RUNNER~1\…`): no copy was kept before a write, every command asked, and `arkguard approve` remembered nothing. The name is now read as the full one. Versions `0.9.0` to `0.9.2` have this problem
- A question about a write without a copy no longer says that a snapshot was taken, and gives its reason once
- A search pattern that names tens of thousands of places asks at once. Before, it took 25 seconds until it was blocked
- Editor extension: a rollback that leaves some files as they were is a warning now. Before, it read like a failure

### Added

- **Editor extension:** a side bar with the findings of your open files and the snapshots of the folder, the number of findings in the status bar, and a light bulb that replaces a value with a placeholder or copies the whole file with the secrets hidden
- The release holds the editor extension as a signed file too. A workflow in this repository sends exactly that file to the Visual Studio Marketplace and Open VSX, and then compares what the stores give out with it
- One set of test texts that the Claude Code plugin, the editor extension, the browser extension and the engine all have to pass

### Changed

- The Extensions Privacy Notice is version 7: the list of snapshots in the side bar starts the `arkguard` program too, while you have it open in a folder you trust. Nothing new is read, kept or sent

## [0.9.2-alpha.1] - 2026-12-29

For Windows x64. **Please update** if you keep your own rules for Claude Code, or if an administrator locks rules for your computer.

### Security

- Rules that an administrator locked for the computer can no longer be hidden by starting Claude Code with another `SystemDrive` variable. The program now takes the place from Windows itself. Both earlier versions have this problem
- When the file with the locked rules is there but cannot be used, because it is not safe, not readable or has a bad line, nothing that the rules check is let through without asking, your own ALLOW rules included. Before, the calls went on without the locked rules. In the modes `auto` and `bypassPermissions` such a question becomes a refusal
- A folder for locked rules that ordinary users could change is now reported even after the file in it was deleted

### Fixed

- When your own rules file or the locked rules cannot be used, Claude Code now shows it in the chat at every call. Before, the warning went to a place that Claude Code does not show
- `arkguard policy rules` names the place where it looks for locked rules, and `arkguard policy check-paths` says when its counts do not hold because the locked rules cannot be used

### Changed

- The Extensions Privacy Notice is version 6. It now names the settings and rules the Claude Code plugin reads, which it read before too, and says where the program will keep its data on macOS and Linux. On Windows nothing that is read or kept changed
- macOS and Linux: ArkadianVault works there with a key in a file of your account, and rules can be locked by root. On Linux 897 Rust tests pass, 31 still need Windows, and 23 wait until the program may run there. It still refuses to run on both until every part is as strict as on Windows

## [0.9.1-alpha.1] - 2026-12-29

For Windows x64. **Please update from `0.9.0-alpha.1`**: this version hides secrets that the first one let through.

### Security

- Secrets are now hidden when terminal colours, a written `\n` or `%22`, or letters of another script stand right in front of them, and when invisible characters or PowerShell's own line wrapping split them
- Passwords in JSON and settings files that hold a quote, `;`, `,`, `<` or `>` are now hidden whole. Before, the end could stay readable
- The copy kept before an agent's write is now always a copy of the file that is written. For a name with `%` and two hex digits, such as `a%20b.txt`, another file was looked at, and the old content was not kept
- Links whose name starts with a space, lists of files in PowerShell, and names with `%`, typographic dashes or letters outside English no longer get past the folder check or your own DENY and ASK rules
- `arkguard run claude` now also checks a `.Claude` folder written in other letter cases, linked skills, agents and commands, and agents that switch on bypass mode or start MCP servers

### Added

- **Accept the terms with a click.** The first tool call in Claude Code opens a window with the terms, and VS Code offers **Read and accept**. The button works only after you have read to the end. The commands still work, and nobody who accepted the terms before has to do it again
- `arkguard setup` opens that window yourself
- `arkguard verify` knows the key that signs the releases on this page

### Changed

- In VS Code, the message after a check starts with "Not everything was checked" when a part could not be checked, so it is not cut off
- The task list tools of Claude Code no longer ask, because they touch no files and run no commands
- The program compiles on macOS and Linux, and most of its tests pass there (821; 125 still need Windows, most of them because of the encrypted vault). It refuses to run there until every part is as strict as on Windows
- The Extensions Privacy Notice is version 5 and covers every `0.9` version. What is read and kept is the same

### Removed

- The modules of the paused desktop program are no longer in this source. They are still in the source of `0.9.0-alpha.1`

## [0.9.0-alpha.1] - 2026-12-28

First published version, for Windows x64.

### Added

- **Claude Code plugin**: asks about or denies a tool call before it runs, replaces the secrets it recognises in results before Claude reads them, and keeps a copy of a file before a write tool changes it
- **VS Code extension**: marks secrets and hidden characters in open files, checks what changed since a snapshot, creates snapshots and rolls back, copies redacted text
- **Source code** of the engine, the command line program and all three extensions. The browser extension is built and tested, and not in the stores yet

[0.9.2-alpha.1]: https://github.com/CalivanSrie/ArkadianGuard/releases/tag/v0.9.2-alpha.1
[0.9.1-alpha.1]: https://github.com/CalivanSrie/ArkadianGuard/releases/tag/v0.9.1-alpha.1
[0.9.0-alpha.1]: https://github.com/CalivanSrie/ArkadianGuard/releases/tag/v0.9.0-alpha.1
