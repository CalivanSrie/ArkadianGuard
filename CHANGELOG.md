# Changelog

Versions with a label such as `-alpha.1` are pre-releases. There is no official release yet.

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
