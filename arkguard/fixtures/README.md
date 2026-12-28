# Test data

Every secret here is made up. Most contain `ARKGUARDFAKE`. The ArkadianGuard scanner finds them when it scans this folder, and other secret scanners may too: that is intended.

- `basic-repo`: a small sample project (Python, `package.json`, a shortened lock file, `requirements.txt`, CI) that the patches are applied to. It is never installed or run, and its package versions are old on purpose
- `patches`: patches of the kind an AI tends to give, one kind of problem in each, named after it. `01-clean.diff` must have no finding of medium level or above
- `claude-code`: hook inputs recorded from a real Claude Code 2.1.302 session, with the personal paths replaced
- `redaction`: cases for the redaction rules
- `signing`: Ed25519 test vectors made with `openssl` from throwaway keys. Only the public keys were kept. `published-0.9.0-alpha.1` holds the hash list and the signature of that release, to prove that the key in the program checks them. Never convert the line endings of this folder

`crates/core/tests/fixtures.rs` copies `basic-repo` to a temporary folder for each test, so nothing here is changed.
