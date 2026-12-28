# Changelog

Versions with a label such as `-alpha.1` are pre-releases. There is no official release yet.

## [0.9.0-alpha.1] - 2026-12-28

First published version, for Windows x64.

### Added

- **Claude Code plugin**: asks about or denies a tool call before it runs, replaces the secrets it recognises in results before Claude reads them, and keeps a copy of a file before a write tool changes it
- **VS Code extension**: marks secrets and hidden characters in open files, checks what changed since a snapshot, creates snapshots and rolls back, copies redacted text
- **Source code** of the engine, the command line program and all three extensions. The browser extension is built and tested, and not in the stores yet

[0.9.0-alpha.1]: https://github.com/CalivanSrie/ArkadianGuard/releases/tag/v0.9.0-alpha.1
