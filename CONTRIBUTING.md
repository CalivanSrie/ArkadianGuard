# Contributing

Bug reports, rule suggestions and ideas are welcome as issues. Pull requests from outside are not accepted for now, because the code is developed in a private repository and published here one version at a time.

## Suggest a rule

The rules decide what ArkadianGuard recognises, so an example it misses is the most useful thing you can send. No code is needed: open the form [**Suggest a rule**](https://github.com/CalivanSrie/ArkadianGuard/issues/new?template=suggest-a-rule.yml) and give one made-up example that should match and, if you can, one that should not. Both can become test cases of the rule. For example:

- should match: `acme_live_4f9c2b7e81d05a36c9e2`, because keys of Acme start with `acme_live_`
- should not match: `acme_live_docs`

## Try it on macOS or Linux

The `arkguard` program runs on Windows only for now. If you would like to try early builds on macOS or Linux, open the form [**Help with macOS or Linux**](https://github.com/CalivanSrie/ArkadianGuard/issues/new?template=mac-linux.yml).

## Report a bug

Open the [bug form](https://github.com/CalivanSrie/ArkadianGuard/issues/new?template=bug-report.yml) with:

- the version (`arkguard --version`), Windows version, and the version of Claude Code, VS Code or the browser
- what you did, what happened and what you expected
- the rule name in the message, if there is one

**Never paste a real secret.** Replace it with a made-up value of the same shape. Look through logs and screenshots for names, paths and keys before you attach them.

For a vulnerability, follow [SECURITY.md](SECURITY.md) instead.

## Small things to start with

A rule for a secret format that is missing, one example that is wrongly found, or a sentence in the documentation that is hard to understand: each helps, and none needs the whole code base. If you want to look at the code first, the rule files in [`arkguard/crates/core/rules`](arkguard/crates/core/rules) are the easiest part to read.

## Build and test

[arkguard/README.md](arkguard/README.md) says how to build and test the source.

## What every change has to meet

These rules apply to the maintainer too:

- **New behaviour comes with tests.** A rule needs one example that matches and one that does not. The name of a test starts with the rule it proves.
- **A fixed bug leaves a test behind** that fails on the old code and passes on the new.
- `arkguard/scripts/check.ps1` passes: format, `clippy` without a warning, all tests, licenses and known vulnerabilities.
- No test is removed, skipped or loosened to make a change pass.
- No network code in the program, no `unsafe` outside `crates/winsec` and the WebAssembly boundary, and a new dependency only with a reason.
- A change to the policy, the redaction or the files ArkadianGuard keeps gets a second, separate look at these questions: what can an agent still do around it, and what happens when the check itself fails?

Everyone here follows the [code of conduct](CODE_OF_CONDUCT.md). [GOVERNANCE.md](GOVERNANCE.md) says who decides.
