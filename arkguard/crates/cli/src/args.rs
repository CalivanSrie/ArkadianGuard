use arkguard_core::log_export::ExportRequest;
use arkguard_core::logs::ChainKind;
use arkguard_core::ops::approve::Pick;
use std::ffi::OsString;
use std::path::PathBuf;

pub const USAGE: &str = "\
ArkadianGuard — check AI-assisted work before real use (runs locally, sends no data out)

Usage: arkguard <command> [options]

Commands
  scan                                   scan the workspace for sensitive files and secrets (read-only)
  context --task <task> | --include <glob>…  build a redacted context to give to the AI
          [--max-files N] [--max-kb N] [--out <file> [--overwrite]]
  snapshot create [--label <label>] [--confirm <plan-id>]   no --confirm = preview the files to keep/skip
  snapshot list | show <id>
  snapshot verify [<id>]                 test a restore: decrypt + check the hash of every file (workspace untouched)
  snapshot export <id> --out <new folder> [--confirm <plan-id>]   export files (unencrypted · no --confirm = preview)
  snapshot recover [--confirm <plan-id>]   clean up the vault after a job stopped halfway (no --confirm = preview)
  workspace history                      folder moved or its drive letter changed? find its old history (read-only)
  workspace link <id> --confirm <plan-id> [--old-folder-gone]   use that history here (the old data is not moved or changed)
  workspace unlink [--confirm <plan-id>]   stop using it (no --confirm = preview · the history stays in the vault)
  check (--patch <file|-> | --since <snapshot>) [--scope <glob>…]
        [--ack-set <change-set> --ack <path>…] [--report <file> [--format md|html|json] [--overwrite]]
                                         check changes → exit 0 green · 1 yellow · 2 red
  apply --patch <file|-> [--scope …] [--ack …] [--confirm <plan-id>]
                                         no --confirm = preview · with it = really write (always snapshots first)
  accept --since <snapshot> --confirm <change-set> [--scope …]   accept changes the AI made in the workspace
  rollback <snapshot> [--confirm <plan-id>]   no --confirm = preview
  setup [--workspace <folder>] [--agent claude-code]   opens a window: read the terms of use to the end and accept them,
                                         then (with a folder) choose whether to set that project up · Not now = exit 77
  license [--accept <code>]               terms of use — must be accepted before other commands (exit 77 if not accepted)
  verify <kit folder> [--key <file.pub>]   check the signature + hashes of a distribution kit (fail = exit 77)
  policy show | check <file>             policy of the patch checks
  policy eval <action> <target>          what an AI agent may do: ALLOW · ALLOW_WITH_AUDIT (exit 0) · REQUIRE_APPROVAL (1) · DENY (2)
  policy rules                           your agent rules for this workspace + the built-in ones
  policy rules import <file|-> [--confirm <plan-id>]   rule lines or a JSON export (website or ours) · no --confirm = preview
  policy rules export [--out <file> [--overwrite]]   as JSON (the website can read it)
  policy rules clear [--confirm <plan-id>]   no --confirm = preview
  policy rules check [<file>]            each problem with its line and how to fix it (no file = this workspace's rules)
  policy check-paths [--stdin]           every file as if the agent read it (walk, or a list on stdin: git ls-files | …)
  diag [--out <file> --confirm <id> [--overwrite]]   diagnostics (no --out = preview)
  init --agent claude-code [--vault-quota <n>-snapshots,<n>GB[,<n>days] [--allow-vault-shrink]] [--preset rust|node|python]
                                         set the workspace up for an AI agent (at most 100000 snapshots · 100 GB ·
                                         365 days) · --preset adds starting rules for that kind of project
  run claude [-- <options of claude>]    start Claude Code with every tool call checked by ArkadianGuard
  hook claude-code --workspace <folder>  used by Claude Code itself: checks one tool call from stdin
  hook claude-code --project <folder>    the same from the Claude Code plugin: <folder> is where the session
                                         started · a folder not set up asks before every tool call
                                         terms not accepted: every tool call is blocked, and the setup window opens
                                         once per session (set ARKGUARD_NO_WINDOW=1 to keep it closed)
  activity [--follow]                    what the agent did here (asked · blocked · ran · secrets hidden)
                                         --follow = live from the arkadianguard service
  service                                run the arkadianguard service (run claude starts it by itself)
  vault [list] [--search <name>]         ArkadianVault: copies taken before the agent wrote a file + space used
  vault restore <id> [--confirm <plan-id>]   put a copy back (no --confirm = preview · the file now is kept first)
  redaction [show]                       redaction rules (secrets · personal data · machine identifiers) and which are on
  redaction set <rule> on|off [--confirm <plan-id>]   personal-data / machine rules only — secrets always stay hidden
                                         (applies to what the AI sees · logs and diag reports keep every rule)
  log verify [audit|security|agent]      check the hash chain of the logs (all three if none is named)
  log export <audit|security|agent> [--since YYYY-MM-DD (UTC)] [--format jsonl|csv] [--out <folder> --confirm <plan-id>]
                                         a copy that can be checked elsewhere (no --out = preview · csv = + a sheet to read)
  log verify-export <folder> [--here]    check an exported folder (needs only the folder · --here = also against
                                         the anchors of this machine, which ties the export to its origin)
  approve                                actions the agent was asked about here (newest first)
  approve <n> | --call <id> | --command <line> | --file <path> --action <action>  [--confirm <plan-id>]
                                         remember exactly that action for this workspace (logged each time ·
                                         no --confirm = preview · --confirm only in your own terminal window)
  help · --version

Global options
  --workspace, -w <folder>     default = the current folder (setup: no folder = only the terms)
  --json                      output as JSON (the same data as the GUI)
  --debug                     turn on a temporary debug log (deleted when the command ends)

scope: <glob> or <glob>:add,modify,delete,rename (no kind = add,modify)
Other exit codes: 64 usage error · 65 input rejected · 66 not found · 70 internal error · 73 cannot write/incomplete · 75 try again (changed after preview / log locked) · 77 refused (a rule · terms not accepted · Windows only)";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PatchArg {
    File(PathBuf),
    Stdin,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Source {
    Patch(PatchArg),
    Since(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ack {
    pub set: String,
    pub paths: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    Help,
    Version,
    Scan,
    Context {
        task: Option<String>,
        include: Vec<String>,
        max_files: Option<usize>,
        max_bytes: Option<u64>,
        out: Option<PathBuf>,
        overwrite: bool,
    },
    SnapshotCreate {
        label: Option<String>,
        confirm: Option<String>,
    },
    WorkspaceHistory,
    WorkspaceLink {
        id: String,
        confirm: String,
        old_folder_gone: bool,
    },
    WorkspaceUnlink {
        confirm: Option<String>,
    },
    SnapshotList,
    SnapshotShow {
        id: String,
    },
    SnapshotRecover {
        confirm: Option<String>,
    },
    SnapshotVerify {
        id: Option<String>,
    },
    SnapshotExport {
        id: String,
        out: PathBuf,
        confirm: Option<String>,
    },
    Check {
        source: Source,
        scope: Vec<String>,
        ack: Option<Ack>,
        report: Option<PathBuf>,
        format: Option<String>,
        overwrite: bool,
    },
    Apply {
        patch: PatchArg,
        scope: Vec<String>,
        ack: Option<Ack>,
        confirm: Option<String>,
    },
    Accept {
        since: String,
        scope: Vec<String>,
        ack: Option<Ack>,
        confirm: String,
    },
    Rollback {
        snapshot: String,
        confirm: Option<String>,
    },
    License {
        accept: Option<String>,
    },
    Setup {
        agent: String,
    },
    Verify {
        folder: PathBuf,
        key: Option<PathBuf>,
    },
    PolicyShow,
    PolicyCheck {
        file: PathBuf,
    },
    PolicyEval {
        action: String,
        target: String,
    },
    PolicyRulesShow,
    PolicyRulesImport {
        source: PatchArg,
        confirm: Option<String>,
    },
    PolicyRulesExport {
        out: Option<PathBuf>,
        overwrite: bool,
    },
    PolicyRulesClear {
        confirm: Option<String>,
    },
    PolicyRulesCheck {
        file: Option<PathBuf>,
    },
    PolicyCheckPaths {
        stdin: bool,
    },
    Diag {
        out: Option<PathBuf>,
        confirm: Option<String>,
        overwrite: bool,
    },
    Init {
        agent: String,
        quota: Option<String>,
        allow_shrink: bool,
        preset: Option<String>,
    },
    Hook {
        agent: String,
        project: Option<PathBuf>,
    },
    Run {
        agent: String,
        args: Vec<String>,
    },
    Service,
    Activity {
        follow: bool,
    },
    VaultList {
        search: Option<String>,
    },
    VaultRestore {
        id: String,
        confirm: Option<String>,
    },
    LogVerify {
        kind: Option<ChainKind>,
    },
    LogExport {
        request: ExportRequest,
        out: Option<PathBuf>,
        confirm: Option<String>,
    },
    LogVerifyExport {
        folder: PathBuf,
        here: bool,
    },
    RedactionShow,
    RedactionSet {
        rule: String,
        on: bool,
        confirm: Option<String>,
    },
    Approve {
        pick: Option<Pick>,
        confirm: Option<String>,
    },
}

impl Command {
    pub fn name(&self) -> &'static str {
        match self {
            Command::Help => "help",
            Command::Version => "version",
            Command::Scan => "scan",
            Command::Context { .. } => "context",
            Command::SnapshotCreate { .. } => "snapshot create",
            Command::WorkspaceHistory => "workspace history",
            Command::WorkspaceLink { .. } => "workspace link",
            Command::WorkspaceUnlink { .. } => "workspace unlink",
            Command::SnapshotList => "snapshot list",
            Command::SnapshotShow { .. } => "snapshot show",
            Command::SnapshotRecover { .. } => "snapshot recover",
            Command::SnapshotVerify { .. } => "snapshot verify",
            Command::SnapshotExport { .. } => "snapshot export",
            Command::Check { .. } => "check",
            Command::Apply { .. } => "apply",
            Command::Accept { .. } => "accept",
            Command::Rollback { .. } => "rollback",
            Command::License { .. } => "license",
            Command::Setup { .. } => "setup",
            Command::Verify { .. } => "verify",
            Command::PolicyShow => "policy show",
            Command::PolicyCheck { .. } => "policy check",
            Command::PolicyEval { .. } => "policy eval",
            Command::PolicyRulesShow => "policy rules",
            Command::PolicyRulesImport { .. } => "policy rules import",
            Command::PolicyRulesExport { .. } => "policy rules export",
            Command::PolicyRulesClear { .. } => "policy rules clear",
            Command::PolicyRulesCheck { .. } => "policy rules check",
            Command::PolicyCheckPaths { .. } => "policy check-paths",
            Command::Diag { .. } => "diag",
            Command::Init { .. } => "init",
            Command::Hook { .. } => "hook",
            Command::Run { .. } => "run",
            Command::Service => "service",
            Command::Activity { .. } => "activity",
            Command::VaultList { .. } => "vault list",
            Command::VaultRestore { .. } => "vault restore",
            Command::Approve { .. } => "approve",
            Command::LogVerify { .. } => "log verify",
            Command::LogExport { .. } => "log export",
            Command::LogVerifyExport { .. } => "log verify-export",
            Command::RedactionShow => "redaction",
            Command::RedactionSet { .. } => "redaction set",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Parsed {
    pub workspace: Option<PathBuf>,
    pub json: bool,
    pub debug: bool,
    pub command: Command,
}

fn chain_kind(name: &str) -> Result<ChainKind, UsageError> {
    match name {
        "audit" => Ok(ChainKind::Audit),
        "security" => Ok(ChainKind::Security),
        "agent" => Ok(ChainKind::Agent),
        other => Err(usage(format!(
            "log {other:?}: write audit, security or agent"
        ))),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsageError(pub String);

fn usage(message: impl Into<String>) -> UsageError {
    UsageError(message.into())
}

const FLAGS: &[&str] = &[
    "--json",
    "--debug",
    "--overwrite",
    "--allow-vault-shrink",
    "--here",
    "--stdin",
    "--follow",
    "--old-folder-gone",
    "--help",
    "-h",
    "--version",
    "-V",
];
const VALUED: &[&str] = &[
    "--workspace",
    "-w",
    "--project",
    "--task",
    "--include",
    "--max-files",
    "--max-kb",
    "--out",
    "--label",
    "--patch",
    "--since",
    "--scope",
    "--ack",
    "--ack-set",
    "--report",
    "--format",
    "--confirm",
    "--accept",
    "--key",
    "--agent",
    "--vault-quota",
    "--search",
    "--call",
    "--command",
    "--file",
    "--action",
    "--preset",
];
const REPEATABLE: &[&str] = &["--include", "--scope", "--ack"];

struct Opts {
    items: Vec<(String, Option<String>)>,
}

impl Opts {
    fn flag(&mut self, names: &[&str]) -> bool {
        let before = self.items.len();
        self.items.retain(|(n, _)| !names.contains(&n.as_str()));
        self.items.len() != before
    }

    fn many(&mut self, name: &str) -> Vec<String> {
        let mut out = Vec::new();
        self.items.retain(|(n, v)| {
            if n == name {
                out.push(v.clone().unwrap_or_default());
                false
            } else {
                true
            }
        });
        out
    }

    fn one(&mut self, names: &[&str]) -> Result<Option<String>, UsageError> {
        let mut values = Vec::new();
        for name in names {
            values.extend(self.many(name));
        }
        match values.len() {
            0 => Ok(None),
            1 => Ok(values.pop()),
            _ => Err(usage(format!("{} may be given only once", names[0]))),
        }
    }

    fn finish(self, command: &str) -> Result<(), UsageError> {
        match self.items.first() {
            None => Ok(()),
            Some((name, _)) => Err(usage(format!(
                "{name} cannot be used with the {command} command"
            ))),
        }
    }
}

fn agent_name(given: Option<String>, command: &str, supported: &str) -> Result<String, UsageError> {
    match given {
        Some(name) if name == supported => Ok(name),
        Some(name) => Err(usage(format!(
            "{command} {name:?} is not supported — this build supports {command} {supported}"
        ))),
        None => Err(usage(format!(
            "{command} needs the agent: {command} {supported}"
        ))),
    }
}

fn number<T: std::str::FromStr>(
    name: &str,
    value: Option<String>,
) -> Result<Option<T>, UsageError> {
    value
        .map(|v| {
            v.parse::<T>()
                .map_err(|_| usage(format!("{name} must be a number, not {v:?}")))
        })
        .transpose()
}

fn patch_arg(value: String) -> PatchArg {
    if value == "-" {
        PatchArg::Stdin
    } else {
        PatchArg::File(PathBuf::from(value))
    }
}

fn ack(opts: &mut Opts) -> Result<Option<Ack>, UsageError> {
    let set = opts.one(&["--ack-set"])?;
    let paths = opts.many("--ack");
    match (set, paths.is_empty()) {
        (None, true) => Ok(None),
        (Some(set), false) => Ok(Some(Ack { set, paths })),
        (None, false) => Err(usage(
            "--ack needs --ack-set <change-set id> as shown in the check result (the confirmation is bound to the change set)",
        )),
        (Some(_), true) => Err(usage("--ack-set needs at least one --ack <path>")),
    }
}

fn no_more(positionals: &[String], command: &str) -> Result<(), UsageError> {
    match positionals.first() {
        None => Ok(()),
        Some(extra) => Err(usage(format!(
            "the {command} command does not take {extra:?}"
        ))),
    }
}

pub fn parse(args: impl IntoIterator<Item = OsString>) -> Result<Parsed, UsageError> {
    let mut words = Vec::new();
    for arg in args {
        match arg.into_string() {
            Ok(s) => words.push(s),
            Err(raw) => {
                return Err(usage(format!(
                    "argument {} is not valid Unicode",
                    raw.to_string_lossy()
                )));
            }
        }
    }
    let mut positionals = Vec::new();
    let mut items = Vec::new();
    let mut passthrough: Option<Vec<String>> = None;
    let mut iter = words.into_iter();
    while let Some(word) = iter.next() {
        if word == "--" {
            passthrough = Some(iter.by_ref().collect());
            break;
        }
        if !word.starts_with('-') || word == "-" {
            positionals.push(word);
            continue;
        }
        let (name, inline) = match word.split_once('=') {
            Some((n, v)) if n.starts_with("--") => (n.to_owned(), Some(v.to_owned())),
            _ => (word.clone(), None),
        };
        if FLAGS.contains(&name.as_str()) {
            if inline.is_some() {
                return Err(usage(format!("{name} takes no value")));
            }
            items.push((name, None));
        } else if VALUED.contains(&name.as_str()) {
            let value = match inline {
                Some(v) => v,
                None => iter
                    .next()
                    .ok_or_else(|| usage(format!("{name} needs a value after it")))?,
            };
            items.push((name, Some(value)));
        } else {
            return Err(usage(format!("unknown option {name}")));
        }
    }
    for (name, _) in &items {
        let count = items.iter().filter(|(n, _)| n == name).count();
        if count > 1 && !REPEATABLE.contains(&name.as_str()) {
            return Err(usage(format!("{name} may be given only once")));
        }
    }
    let mut opts = Opts { items };
    let workspace = opts.one(&["--workspace", "-w"])?.map(PathBuf::from);
    let json = opts.flag(&["--json"]);
    let debug = opts.flag(&["--debug"]);
    let help = opts.flag(&["--help", "-h"]);
    let version = opts.flag(&["--version", "-V"]);

    let mut pos = positionals.into_iter();
    let first = pos.next();
    let rest: Vec<String> = pos.collect();
    let command = if help || first.as_deref() == Some("help") {
        Command::Help
    } else if version {
        Command::Version
    } else {
        let Some(first) = first else {
            return Err(usage("no command given"));
        };
        command(&first, rest, &mut opts)?
    };
    let command = match (command, passthrough) {
        (Command::Run { agent, .. }, Some(args)) => Command::Run { agent, args },
        (_, Some(_)) => return Err(usage("-- is only for run (options passed on to the agent)")),
        (command, None) => command,
    };
    if let Command::Hook { project, .. } = &command {
        match (workspace.is_some(), project.is_some()) {
            (false, false) => {
                return Err(usage(
                    "hook needs --workspace <folder> or, from the plugin, --project <folder>",
                ));
            }
            (true, true) => {
                return Err(usage("hook takes --workspace or --project, not both"));
            }
            _ => {}
        }
    }
    let name = command.name();
    opts.finish(name)?;
    Ok(Parsed {
        workspace,
        json,
        debug,
        command,
    })
}

fn command(first: &str, rest: Vec<String>, opts: &mut Opts) -> Result<Command, UsageError> {
    let mut rest = rest.into_iter();
    let cmd = match first {
        "scan" => Command::Scan,
        "context" => {
            let task = opts.one(&["--task"])?;
            let include = opts.many("--include");
            if task.is_none() && include.is_empty() {
                return Err(usage("context needs --task or --include"));
            }
            let max_bytes = number::<u64>("--max-kb", opts.one(&["--max-kb"])?)?
                .map(|kb| {
                    kb.checked_mul(1024)
                        .ok_or_else(|| usage("--max-kb is too large"))
                })
                .transpose()?;
            Command::Context {
                task,
                include,
                max_files: number("--max-files", opts.one(&["--max-files"])?)?,
                max_bytes,
                out: opts.one(&["--out"])?.map(PathBuf::from),
                overwrite: opts.flag(&["--overwrite"]),
            }
        }
        "workspace" => match rest.next().as_deref() {
            Some("history") => Command::WorkspaceHistory,
            Some("link") => Command::WorkspaceLink {
                id: rest.next().ok_or_else(|| {
                    usage("workspace link needs the id that workspace history lists")
                })?,
                confirm: opts.one(&["--confirm"])?.ok_or_else(|| {
                    usage("workspace link needs --confirm <plan id> from workspace history")
                })?,
                old_folder_gone: opts.flag(&["--old-folder-gone"]),
            },
            Some("unlink") => Command::WorkspaceUnlink {
                confirm: opts.one(&["--confirm"])?,
            },
            _ => {
                return Err(usage(
                    "workspace must be followed by history, link or unlink",
                ));
            }
        },
        "snapshot" => match rest.next().as_deref() {
            Some("create") => Command::SnapshotCreate {
                label: opts.one(&["--label"])?,
                confirm: opts.one(&["--confirm"])?,
            },
            Some("list") => Command::SnapshotList,
            Some("show") => Command::SnapshotShow {
                id: rest
                    .next()
                    .ok_or_else(|| usage("snapshot show needs an id"))?,
            },
            Some("recover") => Command::SnapshotRecover {
                confirm: opts.one(&["--confirm"])?,
            },
            Some("verify") => Command::SnapshotVerify { id: rest.next() },
            Some("export") => Command::SnapshotExport {
                id: rest
                    .next()
                    .ok_or_else(|| usage("snapshot export needs an id"))?,
                out: opts
                    .one(&["--out"])?
                    .map(PathBuf::from)
                    .ok_or_else(|| usage("snapshot export needs --out <new folder>"))?,
                confirm: opts.one(&["--confirm"])?,
            },
            _ => {
                return Err(usage(
                    "snapshot must be followed by create, list, show, verify, export or recover",
                ));
            }
        },
        "check" => {
            let patch = opts.one(&["--patch"])?;
            let since = opts.one(&["--since"])?;
            let source = match (patch, since) {
                (Some(p), None) => Source::Patch(patch_arg(p)),
                (None, Some(s)) => Source::Since(s),
                _ => return Err(usage("check needs exactly one of --patch or --since")),
            };
            let report = opts.one(&["--report"])?.map(PathBuf::from);
            let format = opts.one(&["--format"])?;
            let overwrite = opts.flag(&["--overwrite"]);
            if report.is_none() && (format.is_some() || overwrite) {
                return Err(usage("--format and --overwrite go with --report"));
            }
            Command::Check {
                source,
                scope: opts.many("--scope"),
                ack: ack(opts)?,
                report,
                format,
                overwrite,
            }
        }
        "apply" => Command::Apply {
            patch: patch_arg(
                opts.one(&["--patch"])?
                    .ok_or_else(|| usage("apply needs --patch <file|->"))?,
            ),
            scope: opts.many("--scope"),
            ack: ack(opts)?,
            confirm: opts.one(&["--confirm"])?,
        },
        "accept" => Command::Accept {
            since: opts
                .one(&["--since"])?
                .ok_or_else(|| usage("accept needs --since <snapshot>"))?,
            scope: opts.many("--scope"),
            ack: ack(opts)?,
            confirm: opts.one(&["--confirm"])?.ok_or_else(|| {
                usage("accept needs --confirm <change-set id> as shown by check --since")
            })?,
        },
        "rollback" => Command::Rollback {
            snapshot: rest
                .next()
                .ok_or_else(|| usage("rollback needs a snapshot id"))?,
            confirm: opts.one(&["--confirm"])?,
        },
        "license" => Command::License {
            accept: opts.one(&["--accept"])?,
        },
        "setup" => Command::Setup {
            agent: opts
                .one(&["--agent"])?
                .unwrap_or_else(|| "claude-code".to_owned()),
        },
        "verify" => Command::Verify {
            folder: PathBuf::from(
                rest.next()
                    .ok_or_else(|| usage("verify needs the kit folder"))?,
            ),
            key: opts.one(&["--key"])?.map(PathBuf::from),
        },
        "policy" => match rest.next().as_deref() {
            Some("show") => Command::PolicyShow,
            Some("check") => Command::PolicyCheck {
                file: PathBuf::from(
                    rest.next()
                        .ok_or_else(|| usage("policy check needs a file"))?,
                ),
            },
            Some("eval") => {
                let (Some(action), Some(target)) = (rest.next(), rest.next()) else {
                    return Err(usage(
                        "policy eval needs the action and its target, e.g. policy eval read_file .env",
                    ));
                };
                Command::PolicyEval { action, target }
            }
            Some("check-paths") => Command::PolicyCheckPaths {
                stdin: opts.flag(&["--stdin"]),
            },
            Some("rules") => match rest.next().as_deref() {
                None => Command::PolicyRulesShow,
                Some("import") => Command::PolicyRulesImport {
                    source: patch_arg(rest.next().ok_or_else(|| {
                        usage("policy rules import needs a file (or - for stdin)")
                    })?),
                    confirm: opts.one(&["--confirm"])?,
                },
                Some("export") => {
                    let out = opts.one(&["--out"])?.map(PathBuf::from);
                    let overwrite = opts.flag(&["--overwrite"]);
                    if overwrite && out.is_none() {
                        return Err(usage("--overwrite goes with --out"));
                    }
                    Command::PolicyRulesExport { out, overwrite }
                }
                Some("clear") => Command::PolicyRulesClear {
                    confirm: opts.one(&["--confirm"])?,
                },
                Some("check") => Command::PolicyRulesCheck {
                    file: rest.next().map(PathBuf::from),
                },
                Some(other) => {
                    return Err(usage(format!(
                        "policy rules {other:?} is not a command — use import, export, clear or check"
                    )));
                }
            },
            _ => {
                return Err(usage(
                    "policy must be followed by show, check, eval, rules or check-paths",
                ));
            }
        },
        "diag" => {
            let out = opts.one(&["--out"])?.map(PathBuf::from);
            let confirm = opts.one(&["--confirm"])?;
            let overwrite = opts.flag(&["--overwrite"]);
            if out.is_some() != confirm.is_some() {
                return Err(usage(
                    "diag --out goes with --confirm <id> as shown in the preview (run diag first)",
                ));
            }
            if overwrite && out.is_none() {
                return Err(usage("--overwrite goes with --out"));
            }
            Command::Diag {
                out,
                confirm,
                overwrite,
            }
        }
        "init" => Command::Init {
            agent: opts
                .one(&["--agent"])?
                .ok_or_else(|| usage("init needs --agent claude-code"))?,
            quota: opts.one(&["--vault-quota"])?,
            allow_shrink: opts.flag(&["--allow-vault-shrink"]),
            preset: opts.one(&["--preset"])?,
        },
        "hook" => Command::Hook {
            agent: agent_name(rest.next(), "hook", "claude-code")?,
            project: opts.one(&["--project"])?.map(PathBuf::from),
        },
        "run" => Command::Run {
            agent: agent_name(rest.next(), "run", "claude")?,
            args: Vec::new(),
        },
        "service" => Command::Service,
        "activity" => Command::Activity {
            follow: opts.flag(&["--follow"]),
        },
        "vault" => match rest.next().as_deref() {
            None | Some("list") => Command::VaultList {
                search: opts.one(&["--search"])?,
            },
            Some("restore") => Command::VaultRestore {
                id: rest
                    .next()
                    .ok_or_else(|| usage("vault restore needs a copy id (see arkguard vault)"))?,
                confirm: opts.one(&["--confirm"])?,
            },
            Some(other) => {
                return Err(usage(format!(
                    "vault {other:?} is not a command — use list or restore"
                )));
            }
        },
        "log" => match rest.next().as_deref() {
            Some("verify") => {
                let kind = rest.next().map(|k| chain_kind(&k)).transpose()?;
                Command::LogVerify { kind }
            }
            Some("export") => {
                let Some(kind) = rest.next() else {
                    return Err(usage("log export needs a log: audit, security or agent"));
                };
                let kind = chain_kind(&kind)?;
                let out = opts.one(&["--out"])?.map(PathBuf::from);
                let confirm = opts.one(&["--confirm"])?;
                if out.is_some() != confirm.is_some() {
                    return Err(usage(
                        "log export --out goes with --confirm <id> as shown in the preview (run it without them first)",
                    ));
                }
                let csv = match opts.one(&["--format"])?.as_deref() {
                    None | Some("jsonl") => false,
                    Some("csv") => true,
                    Some(other) => {
                        return Err(usage(format!("--format {other:?}: write jsonl or csv")));
                    }
                };
                Command::LogExport {
                    request: ExportRequest {
                        kind,
                        since: opts.one(&["--since"])?,
                        csv,
                    },
                    out,
                    confirm,
                }
            }
            Some("verify-export") => {
                let Some(folder) = rest.next() else {
                    return Err(usage("log verify-export needs the exported folder"));
                };
                Command::LogVerifyExport {
                    folder: PathBuf::from(folder),
                    here: opts.flag(&["--here"]),
                }
            }
            _ => {
                return Err(usage(
                    "log needs a command: verify, export or verify-export",
                ));
            }
        },
        "redaction" => match rest.next().as_deref() {
            None | Some("show") => Command::RedactionShow,
            Some("set") => {
                let (Some(rule), Some(state)) = (rest.next(), rest.next()) else {
                    return Err(usage(
                        "redaction set needs a rule and on or off, e.g. redaction set email-address off",
                    ));
                };
                let on = match state.as_str() {
                    "on" => true,
                    "off" => false,
                    other => {
                        return Err(usage(format!(
                            "redaction set {rule} {other:?}: write on or off"
                        )));
                    }
                };
                Command::RedactionSet {
                    rule,
                    on,
                    confirm: opts.one(&["--confirm"])?,
                }
            }
            Some(other) => {
                return Err(usage(format!(
                    "redaction {other:?} is not a command — use show or set"
                )));
            }
        },
        "approve" => {
            let call = opts.one(&["--call"])?;
            let command = opts.one(&["--command"])?;
            let file = opts.one(&["--file"])?;
            let action = opts.one(&["--action"])?;
            let listed = rest.next();
            if action.is_some() != file.is_some() {
                return Err(usage(
                    "approve --file <path> goes with --action <read_file|write_file|edit_file|…>",
                ));
            }
            let mut picks = Vec::new();
            if let Some(n) = listed {
                let n = n.parse::<usize>().ok().filter(|n| *n >= 1).ok_or_else(|| {
                    usage(format!(
                        "approve {n:?}: give the number shown by arkguard approve"
                    ))
                })?;
                picks.push(Pick::Listed(n));
            }
            picks.extend(call.map(Pick::Call));
            picks.extend(command.map(Pick::Command));
            if let (Some(path), Some(action)) = (file, action) {
                picks.push(Pick::File { action, path });
            }
            if picks.len() > 1 {
                return Err(usage(
                    "approve takes one of: a number, --call, --command or --file",
                ));
            }
            let confirm = opts.one(&["--confirm"])?;
            if confirm.is_some() && picks.is_empty() {
                return Err(usage(
                    "approve --confirm goes with what the preview was for (a number, --call, --command or --file)",
                ));
            }
            Command::Approve {
                pick: picks.pop(),
                confirm,
            }
        }
        other => return Err(usage(format!("unknown command {other:?}"))),
    };
    no_more(&rest.collect::<Vec<_>>(), cmd.name())?;
    Ok(cmd)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(args: &[&str]) -> Result<Parsed, UsageError> {
        parse(args.iter().map(OsString::from))
    }

    #[test]
    fn io_2_parses_commands_and_global_options_anywhere() {
        let got = p(&[
            "--json",
            "check",
            "--patch",
            "-",
            "--scope",
            "src/**",
            "--scope=docs/*.md",
            "-w",
            "C:\\x",
        ])
        .unwrap();
        assert!(got.json);
        assert_eq!(got.workspace, Some(PathBuf::from("C:\\x")));
        assert_eq!(
            got.command,
            Command::Check {
                source: Source::Patch(PatchArg::Stdin),
                scope: vec!["src/**".into(), "docs/*.md".into()],
                ack: None,
                report: None,
                format: None,
                overwrite: false,
            }
        );
        assert_eq!(p(&["--version"]).unwrap().command, Command::Version);
        assert_eq!(p(&["help"]).unwrap().command, Command::Help);
        assert_eq!(
            p(&["rollback", "abc", "--confirm", "id1"]).unwrap().command,
            Command::Rollback {
                snapshot: "abc".into(),
                confirm: Some("id1".into())
            }
        );
        assert_eq!(
            p(&[
                "snapshot",
                "create",
                "--label",
                "before edit",
                "--confirm",
                "id2"
            ])
            .unwrap()
            .command,
            Command::SnapshotCreate {
                label: Some("before edit".into()),
                confirm: Some("id2".into())
            }
        );
        assert_eq!(
            p(&["snapshot", "create"]).unwrap().command,
            Command::SnapshotCreate {
                label: None,
                confirm: None
            }
        );
    }

    #[test]
    fn io_2_setup_takes_a_folder_and_an_agent_and_nothing_else() {
        for (words, workspace, agent) in [
            (&["setup"][..], None, "claude-code"),
            (
                &["setup", "--workspace", "C:\\a b"],
                Some("C:\\a b"),
                "claude-code",
            ),
            (
                &["setup", "--agent", "other", "-w", "x"],
                Some("x"),
                "other",
            ),
        ] {
            let got = p(words).unwrap();
            assert_eq!(got.workspace, workspace.map(PathBuf::from));
            assert_eq!(
                got.command,
                Command::Setup {
                    agent: agent.to_owned()
                }
            );
        }
        for bad in [
            &["setup", "--accept", "x"][..],
            &["setup", "--confirm", "x"],
            &["setup", "C:\\x"],
            &["setup", "--agent"],
            &["setup", "--project", "x"],
        ] {
            assert!(p(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn io_2_wrong_usage_is_rejected_with_reason() {
        for bad in [
            &[][..],
            &["frobnicate"],
            &["scan", "--patch", "x"],
            &["scan", "--nope"],
            &["scan", "extra"],
            &["check"],
            &["check", "--patch", "a", "--since", "b"],
            &["check", "--patch"],
            &["check", "--patch", "a", "--patch", "b"],
            &["check", "--patch", "a", "--ack", "x"],
            &["check", "--patch", "a", "--format", "md"],
            &["apply"],
            &["accept", "--since", "s"],
            &["snapshot"],
            &["snapshot", "show"],
            &["policy", "check"],
            &["policy", "eval", "read_file"],
            &["policy", "eval", "a", "b", "c"],
            &["policy", "rules", "nope"],
            &["policy", "rules", "import"],
            &["policy", "rules", "export", "--overwrite"],
            &["policy", "check-paths", "--confirm", "x"],
            &["policy", "eval", "a", "b", "--stdin"],
            &["diag", "--out", "x"],
            &["context"],
            &["context", "--task", "t", "--max-files", "abc"],
            &["--json=yes", "scan"],
        ] {
            assert!(p(bad).is_err(), "{bad:?}");
        }
    }

    #[cfg(windows)]
    #[test]
    fn io_2_non_unicode_argument_is_a_usage_error() {
        use std::os::windows::ffi::OsStringExt;
        let bad = OsString::from_wide(&[0xD800]);
        assert!(
            parse(vec![
                OsString::from("check"),
                OsString::from("--patch"),
                bad
            ])
            .is_err()
        );
    }

    #[test]
    fn agent_policy_commands_parse() {
        assert_eq!(
            p(&["policy", "eval", "rm -rf build", "build"])
                .unwrap()
                .command,
            Command::PolicyEval {
                action: "rm -rf build".into(),
                target: "build".into()
            }
        );
        assert_eq!(
            p(&["policy", "rules"]).unwrap().command,
            Command::PolicyRulesShow
        );
        assert_eq!(
            p(&["policy", "rules", "import", "-", "--confirm", "abc"])
                .unwrap()
                .command,
            Command::PolicyRulesImport {
                source: PatchArg::Stdin,
                confirm: Some("abc".into())
            }
        );
        assert_eq!(
            p(&["policy", "check-paths", "--stdin"]).unwrap().command,
            Command::PolicyCheckPaths { stdin: true }
        );
    }

    #[test]
    fn ack_needs_both_set_and_paths() {
        let got = p(&[
            "check",
            "--since",
            "s",
            "--ack-set",
            "cs",
            "--ack",
            "a",
            "--ack",
            "b",
        ])
        .unwrap();
        let Command::Check { ack, .. } = got.command else {
            panic!()
        };
        assert_eq!(
            ack,
            Some(Ack {
                set: "cs".into(),
                paths: vec!["a".into(), "b".into()]
            })
        );
    }
}
