mod args;
mod output;

use args::{Ack, Command, Parsed, PatchArg, Source};
use arkguard_core::agent_claude::{HOOK_TIMEOUT_SECONDS, MAX_HOOK_INPUT_BYTES};
use arkguard_core::agent_policy::Decision;
use arkguard_core::agent_rules;
use arkguard_core::appdirs::display_path;
use arkguard_core::local_history;
use arkguard_core::log_export;
use arkguard_core::logs::{self, Channel, DebugLog};
use arkguard_core::ops::context::{self, ContextRequest};
use arkguard_core::ops::{self, AckInput, CheckInput, CheckSource, Env, ErrorKind, OpError, diag};
use arkguard_core::ops::{adapter, agent};
use arkguard_core::paths::WorkspaceRoot;
use arkguard_core::report::Format;
use arkguard_core::secrets::SecretRules;
use arkguard_core::text::{Decoded, decode};
use arkguard_winsec::WinSecError;
use output::Human;
use std::io::{Read, Write};
use std::panic::AssertUnwindSafe;
use std::path::Path;
use std::process::ExitCode;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::time::{Duration, Instant};

const EXIT_USAGE: u8 = 64;
const MAX_STDIN_PATCH: u64 = 64 * 1024 * 1024;
const ACTIVITY_ITEMS: usize = 50;
const DEFAULT_SNAPSHOT_LABEL: &str = "created from the CLI";

static HOOK_INPUT: OnceLock<Result<Vec<u8>, String>> = OnceLock::new();
static HOOK_ANSWERED: AtomicBool = AtomicBool::new(false);
static HOOK_EXIT: AtomicU8 = AtomicU8::new(NO_HOOK_EXIT);
const NO_HOOK_EXIT: u8 = u8::MAX;
const HOOK_WATCHDOG_SECONDS: u64 = HOOK_TIMEOUT_SECONDS - 5;
const HOOK_WRITE_WAIT: Duration = Duration::from_secs(3);

fn claim_hook_answer() -> bool {
    !HOOK_ANSWERED.swap(true, Ordering::SeqCst)
}

fn settle_hook(code: u8) -> u8 {
    HOOK_EXIT.store(code, Ordering::SeqCst);
    code
}

fn settled_hook_exit(wait: Duration) -> u8 {
    settled_exit(&HOOK_EXIT, wait)
}

fn settled_exit(exit: &AtomicU8, wait: Duration) -> u8 {
    let until = Instant::now() + wait;
    loop {
        let code = exit.load(Ordering::SeqCst);
        if code != NO_HOOK_EXIT {
            return code;
        }
        if Instant::now() >= until {
            return output::EXIT_HOOK_BLOCK;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn hook_input_bytes() -> &'static [u8] {
    match HOOK_INPUT.get() {
        Some(Ok(bytes)) => bytes,
        _ => &[],
    }
}

fn write_reply(out: &mut impl Write, text: &str) -> bool {
    writeln!(out, "{text}").and_then(|()| out.flush()).is_ok()
}

fn write_reply_within<W: Write + Send + 'static>(mut out: W, text: String, wait: Duration) -> bool {
    let (sent, written) = std::sync::mpsc::channel();
    let started = std::thread::Builder::new().spawn(move || {
        let _ = sent.send(write_reply(&mut out, &text));
    });
    started.is_ok() && written.recv_timeout(wait).unwrap_or(false)
}

fn note(text: &str) {
    let _ = writeln!(std::io::stderr(), "{text}");
}

fn answer_withheld(why: &str) -> Option<bool> {
    (adapter::is_post_tool_call(hook_input_bytes()) && claim_hook_answer())
        .then(|| write_withheld(why))
}

fn write_withheld(why: &str) -> bool {
    let input = hook_input_bytes();
    if !adapter::is_post_tool_call(input) {
        return false;
    }
    let written = write_reply_within(
        std::io::stdout(),
        adapter::withheld_post_answer(input, why),
        HOOK_WRITE_WAIT,
    );
    if written {
        settle_hook(0);
        note(&format!("⚠ {why} — the tool result was withheld"));
    }
    written
}

fn watchdog_answer(
    withhold: impl FnOnce(&str) -> Option<bool>,
    claim: impl FnOnce() -> bool,
    settled: impl FnOnce() -> u8,
) -> u8 {
    let why = format!(
        "ArkadianGuard did not finish checking this result within {HOOK_WATCHDOG_SECONDS} s"
    );
    match withhold(&why) {
        Some(true) => 0,
        Some(false) => settle_hook(output::EXIT_HOOK_BLOCK),
        None if claim() => {
            note(&format!(
                "ArkadianGuard did not finish checking this tool call within {HOOK_WATCHDOG_SECONDS} s — blocked"
            ));
            settle_hook(output::EXIT_HOOK_BLOCK)
        }
        None => settled(),
    }
}

fn start_hook_watchdog() {
    std::thread::spawn(|| {
        std::thread::sleep(Duration::from_secs(HOOK_WATCHDOG_SECONDS));
        let deadline = Instant::now() + HOOK_WRITE_WAIT;
        let code = watchdog_answer(answer_withheld, claim_hook_answer, || {
            settled_hook_exit(HOOK_WRITE_WAIT)
        });
        let _no_more_writes =
            adapter::stop_writes(deadline.saturating_duration_since(Instant::now()));
        std::process::exit(i32::from(code));
    });
}

fn hook_exit_code(
    run_code: u8,
    claim: impl FnOnce() -> bool,
    withhold: impl FnOnce(&str) -> bool,
    settled: impl FnOnce() -> u8,
) -> u8 {
    if !claim() {
        return settled();
    }
    let why = if run_code == 0 {
        "ArkadianGuard ended without answering this tool call".to_owned()
    } else {
        format!("ArkadianGuard could not check this result (exit {run_code})")
    };
    if withhold(&why) {
        0
    } else {
        output::EXIT_HOOK_BLOCK
    }
}

fn read_hook_input() -> Result<Vec<u8>, String> {
    let mut bytes = Vec::new();
    std::io::stdin()
        .lock()
        .take(MAX_HOOK_INPUT_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("cannot read the hook input from stdin: {e}"))?;
    Ok(bytes)
}

fn limit_dll_search() -> Result<(), String> {
    match arkguard_winsec::limit_dll_search_to_system32() {
        Ok(()) => Ok(()),
        Err(WinSecError::Unsupported) if !cfg!(windows) => Ok(()),
        Err(e) => Err(format!(
            "error: ArkadianGuard stopped before doing anything: it could not limit where Windows loads DLLs from to the system folder ({e})"
        )),
    }
}

fn main() -> ExitCode {
    let dll_search = limit_dll_search();
    logs::install_panic_hook(|message| eprintln!("{message}"));
    let is_hook = std::env::args_os().nth(1).is_some_and(|a| a == "hook");
    if is_hook {
        start_hook_watchdog();
        let _ = HOOK_INPUT.set(read_hook_input());
    }
    let code = match dll_search {
        Ok(()) => std::panic::catch_unwind(run).unwrap_or(output::EXIT_INTERNAL),
        Err(why) => {
            eprintln!("{why}");
            output::EXIT_INTERNAL
        }
    };
    let code = if is_hook {
        hook_exit_code(code, claim_hook_answer, write_withheld, || {
            settled_hook_exit(HOOK_WRITE_WAIT + Duration::from_secs(1))
        })
    } else {
        code
    };
    ExitCode::from(code)
}

fn run() -> u8 {
    let parsed = match args::parse(std::env::args_os().skip(1)) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("{} — see usage: arkguard help", e.0);
            return EXIT_USAGE;
        }
    };
    match parsed.command {
        Command::Help => {
            println!("{}", args::USAGE);
            return 0;
        }
        Command::Version => {
            println!("{}", output::version());
            return 0;
        }
        _ => {}
    }
    if let Some(refused) = hook_position_refusal(&parsed.command, HOOK_INPUT.get().is_some()) {
        eprintln!("{refused}");
        return output::EXIT_HOOK_BLOCK;
    }
    if let Some(refused) = ops::platform_refusal(cfg!(windows)) {
        return output::fail(&refused, parsed.json);
    }
    let env = match Env::from_env(Channel::Cli) {
        Ok(env) => env,
        Err(e) => return output::fail(&e, parsed.json),
    };
    if env.dirs.overridden {
        let home = env.dirs.config.parent().unwrap_or(&env.dirs.config);
        eprintln!(
            "⚠ the data store was moved by ARKGUARD_HOME → {}",
            display_path(home)
        );
    }
    let debug = if parsed.debug {
        match DebugLog::enable(&env.dirs) {
            Ok(d) => {
                eprintln!(
                    "⚠ debug log is on (redacted · deleted when the command ends) in {}",
                    display_path(&env.dirs.logs)
                );
                d
            }
            Err(e) => {
                eprintln!("⚠ could not turn on the debug log: {e}");
                DebugLog::disabled()
            }
        }
    } else {
        DebugLog::disabled()
    };
    debug_line(&debug, &format!("start {}", parsed.command.name()));
    let started = Instant::now();
    let code = std::panic::catch_unwind(AssertUnwindSafe(|| execute(&env, &parsed)))
        .unwrap_or(output::EXIT_INTERNAL);
    debug_line(
        &debug,
        &format!("exit {code} after {} ms", started.elapsed().as_millis()),
    );
    if let Err(e) = debug.finish() {
        eprintln!("⚠ could not delete the debug log: {e}");
    }
    code
}

const HOOK_NOT_FIRST: &str = "error: `hook` must be the first argument (arkguard hook claude-code …, options after it) — this tool call is blocked";

fn hook_position_refusal(command: &Command, started_as_hook: bool) -> Option<&'static str> {
    (matches!(command, Command::Hook { .. }) && !started_as_hook).then_some(HOOK_NOT_FIRST)
}

fn debug_line(debug: &DebugLog, message: &str) {
    if !debug.enabled() {
        return;
    }
    let written = SecretRules::builtin()
        .map_err(|e| e.to_string())
        .and_then(|rules| debug.write(rules, message).map_err(|e| e.to_string()));
    if let Err(e) = written {
        eprintln!("⚠ could not write the debug log: {e}");
    }
}

fn emit(
    json: bool,
    to_json: impl FnOnce() -> Result<String, OpError>,
    human: Human,
    code: u8,
) -> u8 {
    if json {
        match to_json() {
            Ok(text) => println!("{text}"),
            Err(e) => return output::fail(&e, true),
        }
    } else {
        print!("{}", human.out);
        for line in &human.err {
            eprintln!("{line}");
        }
    }
    code
}

fn workspace(env: &Env, p: &Parsed) -> Result<WorkspaceRoot, OpError> {
    let dir = match &p.workspace {
        Some(dir) => dir.clone(),
        None => std::env::current_dir().map_err(|e| {
            OpError::new(
                ErrorKind::Input,
                format!("cannot find the current folder: {e}"),
            )
        })?,
    };
    ops::open_workspace(env, &dir)
}

fn read_stdin_text(max: u64, what: &str) -> Result<String, OpError> {
    let mut bytes = Vec::new();
    std::io::stdin()
        .lock()
        .take(max + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| {
            OpError::new(
                ErrorKind::Input,
                format!("cannot read the {what} from stdin: {e}"),
            )
        })?;
    text_within(bytes, max, &format!("the {what} from stdin"))
}

fn read_file_text(path: &Path, max: u64) -> Result<String, OpError> {
    let shown = display_path(path);
    let file = std::fs::File::open(path).map_err(|e| {
        let kind = if e.kind() == std::io::ErrorKind::NotFound {
            ErrorKind::NotFound
        } else {
            ErrorKind::Input
        };
        OpError::new(kind, format!("cannot read {shown}: {e}"))
    })?;
    let mut bytes = Vec::new();
    file.take(max + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| OpError::new(ErrorKind::Input, format!("cannot read {shown}: {e}")))?;
    text_within(bytes, max, &shown)
}

fn text_within(bytes: Vec<u8>, max: u64, what: &str) -> Result<String, OpError> {
    if bytes.len() as u64 > max {
        return Err(OpError::new(
            ErrorKind::Input,
            format!("{what} is larger than {} KB", max / 1024),
        ));
    }
    String::from_utf8(bytes)
        .map_err(|_| OpError::new(ErrorKind::Input, format!("{what} is not UTF-8 text")))
}

fn read_stdin_patch() -> Result<String, OpError> {
    let mut bytes = Vec::new();
    std::io::stdin()
        .lock()
        .take(MAX_STDIN_PATCH + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| {
            OpError::new(
                ErrorKind::Input,
                format!("cannot read the patch from stdin: {e}"),
            )
        })?;
    if bytes.len() as u64 > MAX_STDIN_PATCH {
        return Err(OpError::new(
            ErrorKind::Input,
            "patch from stdin is larger than 64 MiB — split the patch",
        ));
    }
    match decode(&bytes) {
        Decoded::Text { text, .. } => Ok(text),
        Decoded::Binary => Err(OpError::new(
            ErrorKind::Input,
            "stdin data is binary, not a patch",
        )),
        Decoded::InvalidEncoding => Err(OpError::new(
            ErrorKind::Input,
            "the patch from stdin is not UTF-8 or UTF-16 with BOM",
        )),
    }
}

fn check_input(
    source: &Source,
    scope: &[String],
    ack: Option<&Ack>,
) -> Result<CheckInput, OpError> {
    let source = match source {
        Source::Patch(PatchArg::File(path)) => CheckSource::PatchFile(path.clone()),
        Source::Patch(PatchArg::Stdin) => CheckSource::PatchText(read_stdin_patch()?),
        Source::Since(id) => CheckSource::SinceSnapshot(id.clone()),
    };
    Ok(CheckInput {
        source,
        scope: scope.to_vec(),
        ack: ack.map(|a| AckInput {
            change_set_id: a.set.clone(),
            paths: a.paths.clone(),
        }),
    })
}

fn report_format(format: Option<&str>, path: &Path) -> Result<Format, OpError> {
    match format {
        Some(f) => Format::parse(f).ok_or_else(|| {
            OpError::new(
                ErrorKind::Input,
                format!("unknown --format {f:?} — use md, html or json"),
            )
        }),
        None => Ok(path
            .extension()
            .and_then(|e| e.to_str())
            .and_then(Format::parse)
            .unwrap_or(Format::Markdown)),
    }
}

fn execute(env: &Env, p: &Parsed) -> u8 {
    match dispatch(env, p) {
        Ok(code) => code,
        Err(e) => output::fail(&e, p.json),
    }
}

fn dispatch(env: &Env, p: &Parsed) -> Result<u8, OpError> {
    let json = p.json;
    if !matches!(
        p.command,
        Command::Help | Command::Version | Command::License { .. }
    ) {
        ops::require_license(env).map_err(|mut e| {
            if matches!(p.command, Command::Hook { .. }) {
                e.message.push_str(&adapter::own_program_line(&["license"]));
            }
            e
        })?;
    }
    let code = match &p.command {
        Command::Help | Command::Version => 0,
        Command::Verify { folder, key } => {
            let o = ops::verify_distribution(env, folder, key.as_deref())?;
            let code = if o.report.ok { 0 } else { output::EXIT_REFUSED };
            emit(
                json,
                || ops::to_json(&o),
                output::verify_distribution(&o),
                code,
            )
        }
        Command::License { accept } => match accept {
            None => {
                let o = ops::license_view(env);
                emit(json, || ops::to_json(&o), output::license(&o), 0)
            }
            Some(code) => {
                let o = ops::license_accept(env, code)?;
                emit(json, || ops::to_json(&o), output::license_accepted(&o), 0)
            }
        },
        Command::Scan => {
            let o = ops::scan(env, &workspace(env, p)?)?;
            emit(json, || ops::to_json(&o), output::scan(&o), 0)
        }
        Command::Context {
            task,
            include,
            max_files,
            max_bytes,
            out,
            overwrite,
        } => {
            let root = workspace(env, p)?;
            let mut req = ContextRequest::new(task.as_deref().unwrap_or(""), include.clone());
            if let Some(n) = max_files {
                req.max_files = *n;
            }
            if let Some(b) = max_bytes {
                req.max_bytes = *b;
                req.per_file_bytes = req.per_file_bytes.min(*b);
            }
            let bundle = context::build(env, &root, &req)?;
            match out {
                Some(path) => {
                    let saved = context::save(env, &bundle, path, *overwrite)?;
                    let mut human = output::context(&bundle, false);
                    human.out.push_str(&output::saved(&saved).out);
                    if json {
                        eprintln!("saved: {}", saved.path);
                    }
                    emit(json, || ops::to_json(&bundle), human, 0)
                }
                None => emit(
                    json,
                    || ops::to_json(&bundle),
                    output::context(&bundle, true),
                    0,
                ),
            }
        }
        Command::SnapshotCreate { label, confirm } => {
            let label = label.as_deref().unwrap_or(DEFAULT_SNAPSHOT_LABEL);
            let root = workspace(env, p)?;
            match confirm {
                None => {
                    let o = ops::snapshot_plan(env, &root, label)?;
                    emit(json, || ops::to_json(&o), output::snapshot_plan(&o), 0)
                }
                Some(id) => {
                    let o = ops::snapshot_create(env, &root, label, id)?;
                    emit(json, || ops::to_json(&o), output::snapshot_created(&o), 0)
                }
            }
        }
        Command::WorkspaceHistory => {
            let o = ops::ws_link::search(env, &workspace(env, p)?);
            emit(json, || ops::to_json(&o), output::workspace_history(&o), 0)
        }
        Command::WorkspaceLink {
            id,
            confirm,
            old_folder_gone,
        } => {
            let o = ops::ws_link::link(env, &workspace(env, p)?, id, confirm, *old_folder_gone)?;
            emit(json, || ops::to_json(&o), output::workspace_linked(&o), 0)
        }
        Command::WorkspaceUnlink { confirm } => {
            let root = workspace(env, p)?;
            match confirm {
                None => {
                    let o = ops::ws_link::unlink_plan(env, &root)?;
                    emit(
                        json,
                        || ops::to_json(&o),
                        output::workspace_unlink_plan(&o),
                        0,
                    )
                }
                Some(id) => {
                    let o = ops::ws_link::unlink(env, &root, id)?;
                    emit(json, || ops::to_json(&o), output::workspace_unlinked(&o), 0)
                }
            }
        }
        Command::SnapshotList => {
            let o = ops::snapshot_list(env, &workspace(env, p)?)?;
            emit(json, || ops::to_json(&o), output::snapshot_list(&o), 0)
        }
        Command::SnapshotShow { id } => {
            let o = ops::snapshot_show(env, &workspace(env, p)?, id)?;
            emit(json, || ops::to_json(&o), output::snapshot_show(&o), 0)
        }
        Command::SnapshotVerify { id } => {
            let o = ops::snapshot_verify(env, &workspace(env, p)?, id.as_deref())?;
            let code = if o.report.all_ok() {
                0
            } else {
                output::EXIT_WRITE
            };
            emit(json, || ops::to_json(&o), output::snapshot_verify(&o), code)
        }
        Command::SnapshotExport { id, out, confirm } => {
            let root = workspace(env, p)?;
            match confirm {
                None => {
                    let o = ops::snapshot_export_plan(env, &root, id, out)?;
                    emit(json, || ops::to_json(&o), output::export_plan(&o), 0)
                }
                Some(confirm) => {
                    let o = ops::snapshot_export(env, &root, id, out, confirm)?;
                    let code = if o.outcome.failure.is_none() {
                        0
                    } else {
                        output::EXIT_WRITE
                    };
                    emit(json, || ops::to_json(&o), output::export_done(&o), code)
                }
            }
        }
        Command::SnapshotRecover { confirm } => {
            let root = workspace(env, p)?;
            match confirm {
                None => {
                    let o = ops::snapshot_recover_plan(env, &root)?;
                    emit(
                        json,
                        || ops::to_json(&o),
                        output::recover_plan(&o, &root.display()),
                        0,
                    )
                }
                Some(id) => {
                    let o = ops::snapshot_recover(env, &root, id)?;
                    emit(json, || ops::to_json(&o), output::recover_done(&o), 0)
                }
            }
        }
        Command::Check {
            source,
            scope,
            ack,
            report,
            format,
            overwrite,
        } => {
            let format = report
                .as_ref()
                .map(|path| report_format(format.as_deref(), path))
                .transpose()?;
            let root = workspace(env, p)?;
            let o = ops::check(env, &root, &check_input(source, scope, ack.as_ref())?)?;
            let mut code = output::color_exit(o.color());
            let mut human = output::check(&o);
            if let (Some(path), Some(format)) = (report, format) {
                match ops::save_report(env, &o.report, format, path, *overwrite) {
                    Ok(saved) => {
                        eprintln!("report {}", output::saved(&saved).out.trim_end());
                        human
                            .err
                            .extend(saved.warnings.iter().map(|w| format!("⚠ {w}")));
                    }
                    Err(e) => {
                        eprintln!("could not save the report: {}", e.message);
                        code = output::error_exit(e.kind);
                    }
                }
            }
            emit(json, || ops::to_json(&o), human, code)
        }
        Command::Apply {
            patch,
            scope,
            ack,
            confirm,
        } => {
            let root = workspace(env, p)?;
            let input = check_input(&Source::Patch(patch.clone()), scope, ack.as_ref())?;
            match confirm {
                None => {
                    let plan = ops::apply_plan(env, &root, &input)?;
                    let code = if plan.allowed() {
                        0
                    } else {
                        output::EXIT_REFUSED
                    };
                    emit(
                        json,
                        || ops::to_json(&plan),
                        output::apply_plan(&plan),
                        code,
                    )
                }
                Some(id) => {
                    let o = ops::apply_execute(env, &root, &input, id)?;
                    let code = if o.failure.is_some() {
                        output::EXIT_WRITE
                    } else {
                        0
                    };
                    emit(json, || ops::to_json(&o), output::apply_done(&o), code)
                }
            }
        }
        Command::Accept {
            since,
            scope,
            ack,
            confirm,
        } => {
            let root = workspace(env, p)?;
            let input = check_input(&Source::Since(since.clone()), scope, ack.as_ref())?;
            let o = ops::accept(env, &root, &input, confirm)?;
            emit(json, || ops::to_json(&o), output::accept(&o), 0)
        }
        Command::Rollback { snapshot, confirm } => {
            let root = workspace(env, p)?;
            match confirm {
                None => {
                    let o = ops::rollback_plan(env, &root, snapshot)?;
                    let code = if o.allowed { 0 } else { output::EXIT_REFUSED };
                    emit(json, || ops::to_json(&o), output::rollback_plan(&o), code)
                }
                Some(id) => {
                    let o = ops::rollback_execute(env, &root, snapshot, id)?;
                    let code = if o.outcome.failures.is_empty() && o.outcome.untouched.is_empty() {
                        0
                    } else {
                        output::EXIT_WRITE
                    };
                    emit(json, || ops::to_json(&o), output::rollback_done(&o), code)
                }
            }
        }
        Command::PolicyShow => {
            let root = match workspace(env, p) {
                Ok(root) => Some(root),
                Err(e) if p.workspace.is_none() => {
                    eprintln!("⚠ the workspace policy layer was not used: {}", e.message);
                    None
                }
                Err(e) => return Err(e),
            };
            let o = ops::policy_show(env, root.as_ref())?;
            emit(json, || ops::to_json(&o), output::policy_show(&o), 0)
        }
        Command::PolicyCheck { file } => {
            let o = ops::policy_check(file)?;
            let code = if !o.accepted {
                65
            } else if o.issues.is_empty() && o.reductions.is_empty() {
                0
            } else {
                1
            };
            emit(json, || ops::to_json(&o), output::policy_check(&o), code)
        }
        Command::PolicyEval { action, target } => {
            let o = agent::eval(env, &workspace(env, p)?, action, target)?;
            let code = match o.verdict.decision {
                Decision::Allow | Decision::AllowWithAudit => 0,
                Decision::RequireApproval => 1,
                Decision::Deny => 2,
            };
            emit(json, || ops::to_json(&o), output::agent_eval(&o), code)
        }
        Command::PolicyRulesShow => {
            let o = agent::rules_show(env, &workspace(env, p)?)?;
            emit(json, || ops::to_json(&o), output::agent_rules(&o), 0)
        }
        Command::PolicyRulesImport { source, confirm } => {
            let root = workspace(env, p)?;
            let content = match source {
                PatchArg::Stdin => read_stdin_text(agent_rules::MAX_FILE_BYTES as u64, "rules")?,
                PatchArg::File(path) => read_file_text(path, agent_rules::MAX_FILE_BYTES as u64)?,
            };
            match confirm {
                None => {
                    let plan = agent::rules_import_plan(env, &root, &content)?;
                    emit(
                        json,
                        || ops::to_json(&plan),
                        output::agent_import_plan(&plan),
                        0,
                    )
                }
                Some(id) => {
                    let saved = agent::rules_import(env, &root, &content, id)?;
                    emit(
                        json,
                        || ops::to_json(&saved),
                        output::agent_rules_saved(&saved),
                        0,
                    )
                }
            }
        }
        Command::PolicyRulesExport { out, overwrite } => {
            let o = agent::rules_export(env, &workspace(env, p)?, out.as_deref(), *overwrite)?;
            emit(json, || ops::to_json(&o), output::agent_export(&o), 0)
        }
        Command::PolicyRulesClear { confirm } => {
            let root = workspace(env, p)?;
            match confirm {
                None => {
                    let plan = agent::rules_clear_plan(env, &root)?;
                    emit(
                        json,
                        || ops::to_json(&plan),
                        output::agent_clear_plan(&plan),
                        0,
                    )
                }
                Some(id) => {
                    let saved = agent::rules_clear(env, &root, id)?;
                    emit(
                        json,
                        || ops::to_json(&saved),
                        output::agent_rules_saved(&saved),
                        0,
                    )
                }
            }
        }
        Command::PolicyCheckPaths { stdin } => {
            let root = workspace(env, p)?;
            let list: Option<Vec<String>> = if *stdin {
                let text = read_stdin_text(MAX_STDIN_PATCH, "path list")?;
                Some(text.lines().map(str::to_owned).collect())
            } else {
                None
            };
            let o = agent::check_paths(env, &root, list.as_deref())?;
            let r = &o.report;
            let code = if r.deny > 0 {
                2
            } else if r.require_approval > 0 {
                1
            } else {
                0
            };
            emit(
                json,
                || ops::to_json(&o),
                output::agent_check_paths(&o),
                code,
            )
        }
        Command::Diag {
            out,
            confirm,
            overwrite,
        } => match (out, confirm) {
            (Some(path), Some(id)) => {
                let saved = diag::save(env, path, id, *overwrite)?;
                emit(json, || ops::to_json(&saved), output::saved(&saved), 0)
            }
            _ => {
                let preview = diag::preview(env)?;
                emit(
                    json,
                    || ops::to_json(&preview),
                    output::diag_preview(&preview),
                    0,
                )
            }
        },
        Command::Init {
            agent,
            quota,
            allow_shrink,
            preset,
        } => {
            let shown = p
                .workspace
                .as_ref()
                .map_or_else(|| ".".to_owned(), |w| w.display().to_string());
            if let Some(kind) = preset {
                agent::preset(kind)?;
            }
            let root = workspace(env, p)?;
            let mut o =
                adapter::init_with(env, &root, &shown, agent, quota.as_deref(), *allow_shrink)?;
            if let Some(kind) = preset {
                o.preset = Some(agent::add_preset(env, &root, kind)?);
            }
            emit(json, || ops::to_json(&o), output::init(&o), 0)
        }
        Command::PolicyRulesCheck { file } => {
            let root = workspace(env, p)?;
            let content = match file {
                Some(path) => Some((
                    read_file_text(path, agent_rules::MAX_FILE_BYTES as u64)?,
                    path.display().to_string(),
                )),
                None => None,
            };
            let o = agent::rules_check(
                env,
                &root,
                content.as_ref().map(|(t, n)| (t.as_str(), n.clone())),
            )?;
            let code = if o.ok { 0 } else { 65 };
            emit(
                json,
                || ops::to_json(&o),
                output::agent_rules_check(&o),
                code,
            )
        }
        Command::Hook { project, .. } => {
            let input = match HOOK_INPUT.get() {
                Some(Ok(bytes)) if bytes.len() > MAX_HOOK_INPUT_BYTES => {
                    return Err(OpError::new(
                        ErrorKind::Input,
                        format!(
                            "the hook input is over {} MB — not checked",
                            MAX_HOOK_INPUT_BYTES / (1024 * 1024)
                        ),
                    ));
                }
                Some(Ok(bytes)) => bytes.clone(),
                Some(Err(why)) => return Err(OpError::new(ErrorKind::Input, why.clone())),
                None => read_stdin_bytes(MAX_HOOK_INPUT_BYTES as u64, "hook input")?,
            };
            let o = match project {
                Some(dir) => adapter::plugin_hook(env, dir, &input)?,
                None => adapter::hook_or_withhold(env, &workspace(env, p)?, &input)?,
            };
            if !claim_hook_answer() {
                return Ok(settled_hook_exit(HOOK_WRITE_WAIT + Duration::from_secs(1)));
            }
            if let Some(answer) = o.answer.to_json()
                && !write_reply(&mut std::io::stdout().lock(), &answer)
            {
                return Ok(settle_hook(output::EXIT_HOOK_BLOCK));
            }
            settle_hook(0);
            for warning in &o.warnings {
                note(&format!("⚠ {warning}"));
            }
            0
        }
        Command::Run { args, .. } => run_agent(env, p, args)?,
        Command::Service => {
            ops::service::serve(|_| {
                eprintln!(
                    "arkadianguard service running (a pipe only this Windows user can open) — Ctrl+C to stop"
                );
            })?;
            0
        }
        Command::VaultList { search } => {
            let o = ops::adapter::vault_list(env, &workspace(env, p)?, search.as_deref())?;
            emit(json, || ops::to_json(&o), output::vault_list(&o), 0)
        }
        Command::VaultRestore { id, confirm } => {
            let root = workspace(env, p)?;
            match confirm {
                None => {
                    let o = ops::adapter::vault_restore_plan(env, &root, id)?;
                    emit(json, || ops::to_json(&o), output::vault_restore_plan(&o), 0)
                }
                Some(plan) => {
                    let o = ops::adapter::vault_restore(env, &root, id, plan)?;
                    emit(json, || ops::to_json(&o), output::vault_restored(&o), 0)
                }
            }
        }
        Command::LogVerify { kind } => {
            let o = ops::verify_logs(env, *kind)?;
            let code = if o.ok { 0 } else { output::EXIT_REFUSED };
            emit(json, || ops::to_json(&o), output::log_verify(&o), code)
        }
        Command::LogExport {
            request,
            out,
            confirm,
        } => match (out, confirm) {
            (Some(out), Some(id)) => {
                let o = log_export::export(env, request, out, id)?;
                emit(json, || ops::to_json(&o), output::log_exported(&o), 0)
            }
            _ => {
                let o = log_export::plan(env, request)?;
                emit(json, || ops::to_json(&o), output::log_export_plan(&o), 0)
            }
        },
        Command::LogVerifyExport { folder, here } => {
            let o = log_export::verify_export(folder, here.then_some(&env.dirs))?;
            let code = if o.ok { 0 } else { output::EXIT_REFUSED };
            emit(
                json,
                || ops::to_json(&o),
                output::log_export_check(&o),
                code,
            )
        }
        Command::RedactionShow => {
            let o = ops::redaction::show(env)?;
            emit(json, || ops::to_json(&o), output::redaction(&o), 0)
        }
        Command::RedactionSet { rule, on, confirm } => match confirm {
            None => {
                let o = ops::redaction::set_plan(env, rule, *on)?;
                emit(json, || ops::to_json(&o), output::redaction_plan(&o), 0)
            }
            Some(id) => {
                let o = ops::redaction::set(env, rule, *on, id)?;
                emit(json, || ops::to_json(&o), output::redaction_set(&o), 0)
            }
        },
        Command::Approve { pick, confirm } => {
            let root = workspace(env, p)?;
            match (pick, confirm) {
                (None, _) => {
                    let o = ops::approve::asked(env, &root)?;
                    emit(json, || ops::to_json(&o), output::approve_list(&o), 0)
                }
                (Some(pick), None) => {
                    let o = ops::approve::plan(env, &root, pick)?;
                    emit(json, || ops::to_json(&o), output::approve_plan(&o), 0)
                }
                (Some(pick), Some(plan)) => {
                    use std::io::IsTerminal;
                    let interactive =
                        std::io::stdin().is_terminal() && std::io::stdout().is_terminal();
                    let o = ops::approve::confirm(env, &root, pick, plan, interactive)?;
                    emit(json, || ops::to_json(&o), output::approved(&o), 0)
                }
            }
        }
        Command::Activity { follow: false } => {
            let root = workspace(env, p)?;
            let o = ops::service::activity(
                env,
                &arkguard_core::snapshot::workspace_id(&root),
                ACTIVITY_ITEMS,
            )?;
            emit(json, || ops::to_json(&o), output::activity(&o), 0)
        }
        Command::Activity { follow: true } => {
            let connected = ops::service::follow(|item| {
                let line = if json {
                    ops::to_json(item).unwrap_or_default()
                } else {
                    output::activity_line(item)
                };
                println!("{line}");
                true
            })?;
            if !connected {
                return Err(OpError::new(
                    ErrorKind::NotFound,
                    "the arkadianguard service is not running — it runs while `arkguard run claude` does, or start `arkguard service`",
                ));
            }
            0
        }
    };
    Ok(code)
}

fn read_stdin_bytes(max: u64, what: &str) -> Result<Vec<u8>, OpError> {
    let mut bytes = Vec::new();
    std::io::stdin()
        .lock()
        .take(max + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| {
            OpError::new(
                ErrorKind::Input,
                format!("cannot read the {what} from stdin: {e}"),
            )
        })?;
    if bytes.len() as u64 > max {
        return Err(OpError::new(
            ErrorKind::Input,
            format!("the {what} is larger than {} MB", max / (1024 * 1024)),
        ));
    }
    Ok(bytes)
}

fn history_point(env: &Env, root: &WorkspaceRoot, reason: &local_history::Reason, when: &str) {
    match local_history::checkpoint(env, root, reason) {
        Ok(Some(point)) => eprintln!("local history saved a point: {}", point.subject),
        Ok(None) => {}
        Err(e) => eprintln!(
            "note: local history could not save a point {when} ({}) — the run goes on",
            e.message
        ),
    }
}

fn run_agent(env: &Env, p: &Parsed, args: &[String]) -> Result<u8, OpError> {
    let root = workspace(env, p)?;
    let exe = std::env::current_exe().map_err(|e| {
        OpError::new(
            ErrorKind::Storage,
            format!("cannot find this program's own file ({e})"),
        )
    })?;
    let path_var = std::env::var_os("PATH").unwrap_or_default();
    let plan = adapter::run_plan(env, &root, &exe, &path_var, args)?;
    std::thread::spawn(|| {
        if let Err(e) = ops::service::serve(|_| {}) {
            eprintln!("note: {} — live activity goes to that one", e.message);
        }
    });
    eprintln!("watch it live in another window: arkguard activity --follow");
    if !local_history::settings(env, &root).asked {
        eprintln!(
            "note: local history is off for this project — turn it on in ArkadianGuard (History page) to save a point before and after each run"
        );
    }
    let running = local_history::running(env, &root);
    if let Err(e) = &running {
        eprintln!(
            "note: this run could not be marked for local history ({}) — a restore in ArkadianGuard is not blocked while it works",
            e.message
        );
    }
    history_point(
        env,
        &root,
        &local_history::Reason::BeforeRun,
        "before this run",
    );
    eprintln!(
        "ArkadianGuard checks every tool call of Claude Code in {} (pre-release · decisions: ask / deny in Claude Code)",
        root.display()
    );
    let mut command = std::process::Command::new(&plan.program);
    command.args(&plan.args).current_dir(root.path());
    for name in &plan.env_remove {
        command.env_remove(name);
    }
    let status = command.status().map_err(|e| {
        OpError::new(
            ErrorKind::Storage,
            format!("cannot start {} ({e})", plan.program.display()),
        )
    })?;
    history_point(
        env,
        &root,
        &local_history::Reason::AfterRun,
        "after this run",
    );
    drop(running);
    Ok(status
        .code()
        .and_then(|c| u8::try_from(c).ok())
        .unwrap_or(output::EXIT_INTERNAL))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sec_1_main_limits_the_dll_search_before_anything_else() {
        let source = include_str!("main.rs").replace("\r\n", "\n");
        let (_, body) = source
            .split_once("\nfn main() -> ExitCode {\n")
            .expect("main.rs has fn main");
        let (body, _) = body.split_once("\n}\n").expect("fn main ends");
        let first = body.lines().map(str::trim).find(|line| !line.is_empty());
        assert_eq!(first, Some("let dll_search = limit_dll_search();"));
        assert_eq!(body.matches("catch_unwind(run)").count(), 1, "{body}");
        assert!(
            body.contains("Ok(()) => std::panic::catch_unwind(run)"),
            "{body}"
        );
        let (_, helper) = source
            .split_once("\nfn limit_dll_search() -> Result<(), String> {\n")
            .expect("main.rs has limit_dll_search");
        let (helper, _) = helper.split_once("\n}\n").expect("limit_dll_search ends");
        assert!(
            helper.contains("arkguard_winsec::limit_dll_search_to_system32()"),
            "{helper}"
        );
        assert!(
            helper.contains("Err(WinSecError::Unsupported) if !cfg!(windows) => Ok(())"),
            "{helper}"
        );
    }

    #[test]
    fn sec_1_the_dll_search_limit_holds_on_windows_and_is_not_needed_elsewhere() {
        assert_eq!(limit_dll_search(), Ok(()));
    }

    #[test]
    fn sec_1_the_build_script_sets_the_dependent_load_flag_for_msvc_binaries() {
        let script = include_str!("../build.rs").replace("\r\n", "\n");
        assert!(
            script.contains("cargo:rustc-link-arg-bins=/DEPENDENTLOADFLAG:0x800"),
            "{script}"
        );
        assert!(
            script.contains("cargo_cfg(\"CARGO_CFG_TARGET_OS\") == \"windows\""),
            "{script}"
        );
        assert!(
            script.contains("cargo_cfg(\"CARGO_CFG_TARGET_ENV\") == \"msvc\""),
            "{script}"
        );
    }

    #[test]
    fn plat_1_off_windows_every_command_but_help_and_version_is_refused_with_exit_77() {
        let refused = ops::platform_refusal(false).expect("refused off Windows");
        assert_eq!(refused.kind, ErrorKind::Platform);
        assert_eq!(output::error_exit(refused.kind), output::EXIT_REFUSED);
        assert_eq!(ops::platform_refusal(true), None);
        let source = include_str!("main.rs").replace("\r\n", "\n");
        let (_, body) = source
            .split_once("\nfn run() -> u8 {\n")
            .expect("main.rs has fn run");
        let (body, _) = body.split_once("\n}\n").expect("fn run ends");
        let at = |needle: &str| body.find(needle).unwrap_or_else(|| panic!("{needle}"));
        let version = at("Command::Version => {");
        let hook_first = at("hook_position_refusal(&parsed.command, HOOK_INPUT.get().is_some())");
        let gate = at("ops::platform_refusal(cfg!(windows))");
        let env = at("Env::from_env(Channel::Cli)");
        assert!(
            version < hook_first && hook_first < gate && gate < env,
            "{body}"
        );
        assert_eq!(body.matches("platform_refusal").count(), 1, "{body}");
    }

    fn parsed_command(words: &[&str]) -> Command {
        args::parse(words.iter().map(std::ffi::OsString::from))
            .expect("parsed")
            .command
    }

    #[test]
    fn cc_10_a_hook_not_started_with_hook_first_is_blocked() {
        for words in [
            &["--json", "hook", "claude-code", "--project", "C:/p"][..],
            &["-w", "C:/w", "hook", "claude-code"],
            &["--debug", "hook", "claude-code", "--workspace", "C:/w"],
        ] {
            let command = parsed_command(words);
            assert!(matches!(command, Command::Hook { .. }), "{words:?}");
            assert_eq!(
                hook_position_refusal(&command, false),
                Some(HOOK_NOT_FIRST),
                "{words:?}"
            );
        }
        assert!(HOOK_NOT_FIRST.contains("`hook` must be the first argument"));
        assert!(HOOK_NOT_FIRST.ends_with("this tool call is blocked"));
    }

    #[test]
    fn cc_10_a_hook_started_with_hook_first_and_other_commands_pass_the_position_check() {
        let hook = parsed_command(&["hook", "claude-code", "--json", "--project", "C:/p"]);
        assert_eq!(hook_position_refusal(&hook, true), None);
        assert_eq!(
            hook_position_refusal(&parsed_command(&["--json", "scan"]), false),
            None
        );
        assert_eq!(
            hook_position_refusal(&parsed_command(&["scan"]), true),
            None
        );
        assert_eq!(
            hook_position_refusal(&parsed_command(&["--json", "hook", "--help"]), false),
            None
        );
    }

    #[test]
    fn plat_1_a_refused_hook_still_blocks_or_withholds() {
        let free = || true;
        let unsettled = || -> u8 { panic!("an unclaimed answer must not wait for a settle") };
        assert_eq!(
            hook_exit_code(output::EXIT_REFUSED, free, |_| false, unsettled),
            output::EXIT_HOOK_BLOCK
        );
        assert_eq!(
            hook_exit_code(
                output::EXIT_REFUSED,
                free,
                |why| why.contains("exit 77"),
                unsettled
            ),
            0
        );
    }

    #[test]
    fn cc_11_a_hook_that_already_replied_keeps_its_exit_code() {
        let never = |_: &str| -> bool { panic!("a settled reply must not be answered again") };
        let taken = || false;
        let free = || true;
        let unsettled = || -> u8 { panic!("an unclaimed answer must not wait for a settle") };
        assert_eq!(hook_exit_code(output::EXIT_INTERNAL, taken, never, || 0), 0);
        assert_eq!(hook_exit_code(2, taken, never, || 0), 0);
        assert_eq!(
            hook_exit_code(0, taken, never, || output::EXIT_HOOK_BLOCK),
            output::EXIT_HOOK_BLOCK
        );
        assert_eq!(hook_exit_code(70, free, |_| true, unsettled), 0);
        assert_eq!(
            hook_exit_code(70, free, |_| false, unsettled),
            output::EXIT_HOOK_BLOCK
        );
        assert_eq!(
            hook_exit_code(0, free, |_| false, unsettled),
            output::EXIT_HOOK_BLOCK
        );
    }

    #[test]
    fn cc_11_an_answer_claimed_by_the_watchdog_waits_for_its_exit_code() {
        let mut waited = false;
        let code = hook_exit_code(
            70,
            || false,
            |_| panic!("the watchdog's answer must not be written again"),
            || {
                waited = true;
                0
            },
        );
        assert_eq!((code, waited), (0, true));
        let late = std::thread::spawn(|| {
            std::thread::sleep(Duration::from_millis(50));
            HOOK_EXIT.store(0, Ordering::SeqCst);
        });
        HOOK_EXIT.store(NO_HOOK_EXIT, Ordering::SeqCst);
        assert_eq!(settled_hook_exit(Duration::from_secs(5)), 0);
        late.join().unwrap();
        HOOK_EXIT.store(NO_HOOK_EXIT, Ordering::SeqCst);
        assert_eq!(
            settled_hook_exit(Duration::from_millis(20)),
            output::EXIT_HOOK_BLOCK
        );
        let no_wait = || -> u8 { panic!("a claimed answer must not wait for another") };
        assert_eq!(
            watchdog_answer(|_| Some(true), || panic!("already withheld"), no_wait),
            0
        );
        assert_eq!(
            watchdog_answer(|_| None, || true, no_wait),
            output::EXIT_HOOK_BLOCK
        );
        assert_eq!(HOOK_EXIT.load(Ordering::SeqCst), output::EXIT_HOOK_BLOCK);
        HOOK_EXIT.store(NO_HOOK_EXIT, Ordering::SeqCst);
        assert_eq!(
            watchdog_answer(|_| Some(false), || panic!("already claimed"), no_wait),
            output::EXIT_HOOK_BLOCK
        );
        let mut waited = false;
        let code = watchdog_answer(
            |_| None,
            || false,
            || {
                waited = true;
                output::EXIT_HOOK_BLOCK
            },
        );
        assert_eq!((code, waited), (output::EXIT_HOOK_BLOCK, true));
        assert_eq!(watchdog_answer(|_| None, || false, || 0), 0);
        HOOK_EXIT.store(NO_HOOK_EXIT, Ordering::SeqCst);
    }

    const _: () = assert!(HOOK_WATCHDOG_SECONDS + HOOK_WRITE_WAIT.as_secs() < HOOK_TIMEOUT_SECONDS);

    #[test]
    fn cc_11_the_watchdog_waits_for_an_answer_flushed_after_one_second() {
        let exit = std::sync::Arc::new(AtomicU8::new(NO_HOOK_EXIT));
        let late = std::sync::Arc::clone(&exit);
        let settler = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(1500));
            late.store(0, Ordering::SeqCst);
        });
        assert_eq!(settled_exit(&exit, HOOK_WRITE_WAIT), 0);
        settler.join().unwrap();
        let never = AtomicU8::new(NO_HOOK_EXIT);
        assert_eq!(
            settled_exit(&never, Duration::from_millis(30)),
            output::EXIT_HOOK_BLOCK
        );
    }

    #[test]
    fn cc_11_a_withheld_answer_that_cannot_be_written_in_time_is_not_counted_as_sent() {
        struct Stuck;
        impl Write for Stuck {
            fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
                std::thread::sleep(Duration::from_secs(30));
                Err(std::io::Error::other("stuck"))
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let started = Instant::now();
        assert!(!write_reply_within(
            Stuck,
            "{}".to_owned(),
            Duration::from_millis(200)
        ));
        assert!(started.elapsed() < Duration::from_secs(5));
        assert!(write_reply_within(
            Vec::new(),
            "{}".to_owned(),
            Duration::from_secs(5)
        ));
    }

    #[test]
    fn cc_11_a_reply_that_cannot_be_written_is_not_counted_as_sent() {
        struct Broken;
        impl Write for Broken {
            fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
                Err(std::io::Error::other("closed"))
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        assert!(!write_reply(&mut Broken, "{}"));
        let mut sink = Vec::new();
        assert!(write_reply(&mut sink, "{\"a\":1}"));
        assert_eq!(sink, b"{\"a\":1}\n");
    }
}
