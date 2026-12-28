# ArkadianGuard plugin for Claude Code

Status: **Pre-release / Non-official** (`0.9.2-alpha.1`) · Windows only for now · for testing and evaluation · questions: `support@arkadianguard.com`.

It runs on your own computer and sends nothing to the developer. **It is an aid and does not catch everything. Check your text yourself before you send it; what you send, run or allow is your responsibility.** It comes as it is, without warranty (`legal/TERMS-OF-USE.md`).

The plugin runs `arkguard hook claude-code` on every tool call of every Claude Code session where it is enabled:

- PreToolUse `*`: silent, ask or deny — never allow (CC-4) · when your rules file cannot be used, a warning shows in the chat at every call; when rules that an administrator locked for the computer cannot be used, every call that the rules check and would let through asks too (AGP-11)
- PostToolUse `*`: secrets that ArkadianGuard recognises are replaced in the result before Claude reads it (CC-11; what is and is not recognised is listed below); a check that fails withholds the whole result (CC-10)
- PostToolUseFailure `*`: a note when the error text holds a secret (it cannot be replaced)

Hooks run in exec form with a 30 s timeout and `onFailure: block`, the same tool entries `arkguard run claude` passes with `--settings`, without its `SessionStart` entry and `disableAllHooks: false` (test `cc_5_the_plugin_hooks_are_the_run_settings_with_the_session_folder`).

## What is hidden from Claude, and what is not

| Where Claude sees the text | Hidden | Not hidden |
|---|---|---|
| Every result | known key and token formats (AWS, GitHub and others), passwords in URLs, `password = "…"` with 6 characters or more in quotes, `DB_PASSWORD=x12` style names in capitals, personal data such as card and ID numbers | formats the rules do not know, some values that look like a placeholder (`changeme1`, `secret`) |
| Shell output | the above, and also `password=x` without quotes, `password is x`, login pairs | the second and later words of a password without quotes, a password in a table cell or an XML tag |
| Read, Edit, Write and Grep of text and settings files (`.txt` `.md` `.log` `.ini` `.cfg` `.conf` `.yaml` `.toml` `.json` `.csv` and similar) | the first row, and also a literal password without quotes: `password=hunter2`, `Password: hunter2`, `"db_password": "hunter22"` | a password written as a sentence (`the password is x`), one of letters only after a colon or in the middle of a line, a longer JSON name whose value has letters only, most JSON values with a space, a password in a table cell or an XML tag, or on the line after its name, one shaped like a path, date, number, template or call |
| Read, Edit, Write and Grep of source code and of files with no or another extension | the first row | a password without quotes (`password=hunter2`), because in code that is usually a variable; a quoted name longer than the known ones (`{"db_password": "x"}`) |

Secret detection is never complete. Keep real passwords out of files that Claude may read, or put them in `.env`, which Claude may not read at all.

When a line was hidden, Claude sees `[[ARKGUARD:…]]` in its place. It can edit the other lines, but it may be unable to edit a file in which every line is hidden, because the Edit tool needs a visible line to refer to. Edit such a file yourself. A write that adds such a placeholder to a workspace file that holds a value of that kind is denied; every other write that holds a placeholder asks you first (RED-4).

## Install

Install the public pre-release inside Claude Code with `/plugin marketplace add CalivanSrie/ArkadianGuard` and then `/plugin install arkguard@arkadianguard`. Then ask Claude for something, accept the terms and set up your project as in step 2 below.

## Try it

Written against the hooks of Claude Code 2.1.323; older versions may not run them the same way.

1. Copy this folder outside every project you work in. The packaged plugin already has `native\arkguard.exe`; from the source, build it and copy it there. The hook refuses to work when the program is inside the session folder or the workspace it checks, because the agent could replace it. It is never put in a `bin\` folder: that folder is on the agent's own PATH, and the agent must not be able to run `arkguard approve` or change rules (APR-3).
2. Start Claude Code in the project folder with `claude --plugin-dir <this folder>` (one session; not needed when the plugin is installed) and ask for something. ArkadianGuard starts only after you agree to its terms, so the first tool call is blocked and a window with the terms opens. Read to the end: **Accept** can be clicked only there. A second window then asks, separately, whether to set up this project. After that, go back to Claude Code and ask again. `arkguard run claude` refuses `--plugin-dir`; use one or the other.

The window opens by itself once in a session, and never while one is open. It does not open where nobody can see it (a service, SSH, a locked screen), when the variable `ARKGUARD_NO_WINDOW`, `CI` or `ARKGUARD_HOME` is set, or when the project's own `.claude` settings set `env` or cannot be read. If you choose **Not now** or close it, it does not open by itself for 24 hours; you can still open it yourself. Tool calls stay blocked either way, and the message holds the full command for a PowerShell window. To do it all in a terminal: set `$arkguard` to the full path of `native\arkguard.exe`, run `& $arkguard license`, read the terms, and if you accept them run `& $arkguard license --accept` followed by the code it prints at the end. Then set up the project: `& $arkguard init --workspace <folder> --agent claude-code`. `& $arkguard setup --workspace <folder> --agent claude-code` opens the window again.

Claude cannot do this for you: every tool call is blocked before you accept, and later `arkguard setup`, `license` and `init` always wait for your OK (APR-3).

## macOS and Linux

Do not enable the plugin there. Its hooks start `native\arkguard.exe`, a Windows program, so on macOS and Linux the hook program cannot start at all and no tool call is checked by ArkadianGuard. Whether Claude Code then blocks the call (the hooks set `onFailure: block`) or lets it through is not confirmed: that needs one live run, which uses AI quota and waits for the owner's approval. A macOS or Linux build of `arkguard` would not help either: it refuses every command but `help` and `--version` (exit 77, PLAT-1), and `arkguard hook` turns that refusal into a block (exit 2) or a withheld result, never a pass.

## What the session folder decides

Claude Code gives the hook `${CLAUDE_PROJECT_DIR}`, the folder the session started in (CC-18):

- set up: the workspace checks, as with `run claude`
- set up for another agent, or a damaged setup (here or in a parent): the hook fails closed
- a subfolder of a set-up workspace: that workspace's checks; shell commands and relative paths ask, because they are judged from the workspace folder (CC-8)
- not set up anywhere above: every tool call asks with the reason and the `arkguard init` command; results are still cleaned of secrets
- a `.claude\settings.json` or `settings.local.json` in the session folder or the set-up workspace that sets hooks, helpers, plugins, `env`, MCP auto-enable, `disableAllHooks` or bypass mode: every call is denied until it is removed · this includes your own user folder, where Claude Code keeps your own settings, so do not start a session there
- `ARKGUARD_HOME` set to a folder inside the project, or to one with no ArkadianGuard settings: the hook fails closed

When Claude Code reports `bypassPermissions` or `auto` permission mode, a question could be approved without the user reading it, so every ask becomes a deny (CC-17) — in a folder that is not set up, that means every tool call is denied.

## What only `arkguard run claude` enforces

The plugin cannot refuse how Claude Code was started. Use `arkguard run claude` (the strict mode) where these matter:

- Claude Code options that turn hooks or checks off: `--bare`, `--safe-mode`, `--dangerously-skip-permissions`, `--settings`, `--plugin-dir`, `--agents`, `CLAUDE_CODE_SIMPLE`
- `disableAllHooks` or `enabledPlugins` set to false in a settings file: no hook runs, so the plugin cannot notice or warn
- `.claude\skills`, `agents` and `commands` definitions with shell lines: checked at launch by `run claude`, not on every call by the plugin
- `claude.exe` taken only from PATH folders outside the workspace
- another plugin can approve a call this one blocked, or replace a cleaned result, unless managed settings are in place
- skill `!` shell lines (the `PreSkillShellCommand` event) are not checked yet — by `run claude` either
- a tool result reaches Claude unchecked if Claude Code stops the hook first (a user interrupt gives hooks 10 s)
- decisions in a folder that is not set up are not written to the agent log

## Not confirmed yet

Checked against the Claude Code documentation, not yet in a live run (needs the owner's approval to use AI quota): what Claude Code does when the hook program cannot start (macOS and Linux) · plugin hooks with `args`, `${CLAUDE_PROJECT_DIR}` and `onFailure` behave as `--settings` hooks · what `ask` does in `auto` mode · whether a project that turns the plugin off shows any warning · the `/arkguard:status`, `/arkguard:check` and `/arkguard:activity` commands (not built: their shell lines pass Claude Code's permission checks and their output goes to the model).
