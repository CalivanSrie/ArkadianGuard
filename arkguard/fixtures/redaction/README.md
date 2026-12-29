# Redaction cases

`web_cases.json` holds the redaction cases of the ArkadianGuard website. Thai text in it is written with `\uXXXX` escapes.

Each entry is `[input, website output]`. `crates/core/tests/redaction_web.rs` checks that what the website hides is also gone from the output of the program, and that inputs the website leaves alone stay unchanged. The placeholders differ on purpose (`[[ARKGUARD:<rule>:<n>]]`).

`shared_cases.json` is one set that every channel must meet: what Claude Code gets back (`crates/core/src/agent_claude.rs`), the WebAssembly engine (`crates/wasm/tests/engine.rs`, `extensions/engine/test`), the editor extension (`extensions/vscode/test`) and the browser extension (`extensions/browser/test`). `gone` must not be in the output, `stays` must be, and an entry with an empty `gone` must come back unchanged, at each of its `levels`. A text that got through in one channel is added here, so all of them are tested with it. The entries with terminal colors, a written line break, a web code or a letter of another script got through in `0.9.0-alpha.1`.

The values are made up and are not real credentials.
