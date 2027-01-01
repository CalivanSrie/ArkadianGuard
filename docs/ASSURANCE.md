# Why ArkadianGuard can be trusted, and where that ends

This page names what ArkadianGuard protects, what it does not, and the evidence for both. It is a self-assessment by the project, made with the help of AI tools. It is not an audit or a penetration test by someone independent, and no standard has certified the project.

## What it has to do

1. An AI agent does not read a secret file, leave the project folder, or run a command that is not on the allowed list, without a question to you.
2. A secret that a rule recognises does not reach the AI, a log or a report.
3. An agent, a project folder or a web page cannot quietly change ArkadianGuard's own rules, approvals or records.
4. When something cannot be checked, the answer is a question or a block, never silence.

## Where the boundaries are

| From outside | How it is treated |
|---|---|
| What an agent wants to do (tool calls, commands, paths) | not trusted: read by the policy before it runs |
| What a tool gives back, text you scan or send | not trusted: searched for secrets before it goes on |
| The project folder, its Git settings, links, patches | not trusted: read with limits, links judged by where they lead |
| Your own rules, and rules an administrator locked | trusted after they are read without one error; locked rules only if no ordinary user can change them |
| Your Windows account | **trusted**. A program that already runs as you can change ArkadianGuard's files. The records make that visible, they do not prevent it |

## How the design follows known principles

- **Deny by default:** commands run without a question only from a list of allowed ones.
- **Fail closed:** a hook that cannot finish its check blocks the call. While a file with your own or with locked rules cannot be used, nothing that the rules check goes on without a question, and what the built-in rules block stays blocked.
- **Little to attack:** the program has no network code, and the checks fail if one of the common network libraries gets in.
- **Least privilege:** it runs as an ordinary user and never asks for administrator rights. The browser extension may only run on the chat sites it lists.
- **One place decides:** the same engine serves the command line, Claude Code, the editor and the browser.

## Common weaknesses

Compared with the [CWE Top 25 of 2026](https://cwe.mitre.org/top25/archive/2026/2026_cwe_top25.html). Four do not apply: there is no SQL (CWE-89), no PHP (CWE-98), no upload (CWE-434) and no server that fetches addresses for others (CWE-918).

| Weakness | What counters it |
|---|---|
| Memory errors (416, 787, 122, 121, 125) | Rust. `crates/core` forbids `unsafe`, and the program itself has none. Calls to the system are kept in `crates/winsec`, and the WebAssembly boundary in one file |
| Command and code injection (78, 77, 94) | programs are started with a list of arguments, never through a shell. Nothing evaluates text as code |
| Script in a page (79) | the browser extension writes text, never HTML. Reports escape every value and carry a strict content policy |
| Paths (22) | every path is resolved first and then judged, also through links, short names, streams and odd spellings |
| Input (20, 502) | sizes, depths and counts are limited. Data is read into fixed types, and unknown fields in rules are errors |
| Access (306, 284, 862, 863, 287, 288, 269) | the local service accepts only the same user on the same computer. The policy is checked on every call |
| Leaks (200) | redaction before output, logs and reports |
| Protection that fails (693) | the biggest risk of a tool like this. See below |

## What we know does not hold

- A secret in a format without a rule is not found. A new harmful command that looks like an allowed one may pass.
- Allowed build and test commands (`cargo test`, `npm test`) run code that the agent may have changed.
- Real gaps were found and fixed: a way to hide locked rules (fixed in 0.9.2), names that end with a dot (fixed in 0.9.3), and a broken file with your own rules that let calls go on (fixed in 0.9.4). Each is in the [changelog](../CHANGELOG.md). More will be found.
- The Windows program has no Authenticode signature, so Windows may warn about an unknown publisher.

## Evidence you can check

- **Tests:** more than 1,000 in Rust and more than 300 for the extensions. Names start with the rule they prove. CI runs them on every change of the code.
- **The released program comes from this source:** `node scripts/rebuild.mjs <release file>` in `arkguard` builds the program and the engine and compares them byte for byte with the ones inside the release. On 2027-01-01 both were the same in the files of 0.9.3-alpha.1 from GitHub and from the Visual Studio Marketplace, built on the computer of the project. The script also lists the other files: the ones that are in the source as they are, and the few that are made while packing and were not compared. Check out the tag of the release first, because another compiler gives another file.
- **Fuzzing:** `arkguard/fuzz` feeds random input to the parts that read text from outside, with the address sanitizer. It runs on Linux. The Windows calls in `crates/winsec` are not fuzzed; their tests run with the address sanitizer (`scripts/memory-check.mjs`), some of them on thousands of damaged inputs.
- **Dependencies:** licenses, sources and known vulnerabilities are checked by CI, also once a week without a change.
- **Signatures:** every release has a signed list of SHA-256 hashes. The signature says who released the files. There is no SLSA provenance yet.

Found something that is wrong here? [SECURITY.md](../SECURITY.md) says how to tell us.
