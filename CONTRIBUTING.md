# Contributing

Bug reports, rule suggestions and ideas are welcome as issues. Pull requests from outside are not accepted for now, because the code is developed in a private repository and published here one version at a time.

## Suggest a rule

The rules decide what ArkadianGuard recognises, so an example it misses is the most useful thing you can send. No code is needed: [open an issue](https://github.com/CalivanSrie/ArkadianGuard/issues/new/choose), choose **Suggest a rule**, and give one made-up example that should match and, if you can, one that should not. Both can become test cases of the rule.

## Try it on macOS or Linux

The `arkguard` program runs on Windows only for now. If you would like to try early builds on macOS or Linux, choose **Help with macOS or Linux** on the same page.

## Report a bug

[Open an issue](https://github.com/CalivanSrie/ArkadianGuard/issues/new/choose) with:

- the version (`arkguard --version`), Windows version, and the version of Claude Code, VS Code or the browser
- what you did, what happened and what you expected
- the rule name in the message, if there is one

**Never paste a real secret.** Replace it with a made-up value of the same shape. Look through logs and screenshots for names, paths and keys before you attach them.

For a vulnerability, follow [SECURITY.md](SECURITY.md) instead.

## Build and test

[arkguard/README.md](arkguard/README.md) says how to build and test the source.
