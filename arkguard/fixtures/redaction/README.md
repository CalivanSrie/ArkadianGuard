# Redaction cases

`web_cases.json` holds the redaction cases of the ArkadianGuard website. Thai text in it is written with `\uXXXX` escapes.

Each entry is `[input, website output]`. `crates/core/tests/redaction_web.rs` checks that what the website hides is also gone from the output of the program, and that inputs the website leaves alone stay unchanged. The placeholders differ on purpose (`[[ARKGUARD:<rule>:<n>]]`).

The values are made up and are not real credentials.
