# Security

## Report a vulnerability

Please do not open a public issue. Use **Report a vulnerability** on the [Security tab](https://github.com/CalivanSrie/ArkadianGuard/security), or write to `support@arkadianguard.com` with a subject that starts with `[SECURITY]`.

Say what you did, what happened and what you expected, with the version (`arkguard --version`). Use made-up secrets in your examples, never real ones.

This is a project of one independent developer. Reports are read and answered as soon as possible, without a promised time.

## What counts

- A tool call, path or command that should be asked about or denied and is let through
- A secret that the rules should recognise and that still reaches the AI, a log or a report
- A way for an agent, a project folder or a web page to change ArkadianGuard's own rules, approvals or records
- Code that runs from a project folder because ArkadianGuard looked there

ArkadianGuard does not claim to find every secret or stop every harmful action. A secret format that has no rule yet is a missing rule: please open a normal issue for it, with a made-up value.

## Versions

Only the newest published version gets fixes.
