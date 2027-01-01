# How ArkadianGuard is run

ArkadianGuard is a project of one independent developer. This page says who decides what, so that nobody has to guess.

## Roles

| Role | Who | What they do |
|---|---|---|
| Owner and maintainer | [CalivanSrie](https://github.com/CalivanSrie) | decides what goes in, writes and merges the code, signs and publishes every release, answers reports |
| Contributor | anyone who opens an issue | reports bugs, suggests rules and ideas |

There is no second maintainer. AI tools help to write and review the code. They are tools and not people: no review by another person is claimed for any change.

## Decisions

- The owner decides, and a change that matters to users is explained in [CHANGELOG.md](CHANGELOG.md).
- When safety and convenience disagree, the stricter answer wins: what cannot be checked is asked about or blocked.
- A release is made only on the owner's order. A green test run never publishes anything by itself.

## Access

- Only the owner can write to this repository and hold the release key. Sign-in to GitHub needs a second step.
- The release key is kept away from GitHub. Its public half is in [`release-keys.toml`](arkguard/crates/core/rules/release-keys.toml) and inside the program.

## If the owner cannot continue

No successor is named yet, so releases would stop. The source, its tests and the way to build the released files are public under the Apache License 2.0, so anyone may continue the work under another name (see [TRADEMARKS.md](TRADEMARKS.md)).
