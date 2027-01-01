use crate::agent_fs::{CheckPathsReport, check_paths as walk_paths, evaluate_on_disk};
use crate::agent_locked::{self, LockedState};
use crate::agent_policy::{AgentVerdict, Decision, RuleSet, RuleSource, Workspace};
use crate::agent_rules::{self, LineError, MAX_FILE_BYTES, RuleTarget, UserRules};
use crate::appdirs::display_path;
use crate::digest::sha256_hex;
use crate::fsutil::write_atomic;
use crate::logs::AuditRecord;
use crate::ops::{Env, ErrorKind, OpError, write_user_file};
use crate::paths::WorkspaceRoot;
use crate::snapshot::workspace_id;
use serde::Serialize;
use std::io::Read;
use std::path::{Path, PathBuf};

const RULES_DIR: &str = "agent-rules";
const PLAN_ID_LEN: usize = 16;
pub const MAX_INPUT_BYTES: usize = 64 * 1024;

pub(crate) fn builtin() -> Result<&'static RuleSet, OpError> {
    RuleSet::builtin().map_err(|e| {
        OpError::new(
            ErrorKind::Internal,
            format!("built-in agent rules are damaged: {e} — reinstall the program"),
        )
    })
}

fn home_folder() -> Result<PathBuf, OpError> {
    let home = arkguard_winsec::profile_folder().map_err(|e| {
        OpError::new(
            ErrorKind::Storage,
            format!("cannot find your user folder ({e}) — the program cannot tell where ~ points, so it does not guess"),
        )
    })?;
    Ok(if cfg!(unix) {
        std::fs::canonicalize(&home).unwrap_or(home)
    } else {
        home
    })
}

pub fn workspace(root: &WorkspaceRoot) -> Result<Workspace, OpError> {
    let home = home_folder()?;
    Workspace::of_this_system(&root.path().to_string_lossy(), &home.to_string_lossy())
        .map_err(|e| OpError::new(ErrorKind::Input, e))
}

pub(crate) fn shorten(ws: &Workspace, text: &str) -> String {
    let windows_form = ws
        .home
        .strip_prefix('/')
        .map(|h| h.replace('/', "\\"))
        .unwrap_or_default();
    let once = replace_home(text, &ws.home);
    if windows_form.is_empty() {
        once
    } else {
        replace_home(&once, &windows_form)
    }
}

fn replace_home(text: &str, home: &str) -> String {
    let lower = text.to_ascii_lowercase();
    let needle = home.to_ascii_lowercase();
    if needle.is_empty() {
        return text.to_owned();
    }
    let mut out = String::with_capacity(text.len());
    let mut at = 0;
    while let Some(found) = lower[at..].find(&needle) {
        let start = at + found;
        let end = start + needle.len();
        let whole = text[end..]
            .chars()
            .next()
            .is_none_or(|c| !(c.is_alphanumeric() || matches!(c, '.' | '_' | '-')));
        out.push_str(&text[at..start]);
        out.push_str(if whole { "~" } else { &text[start..end] });
        at = end;
    }
    out.push_str(&text[at..]);
    out
}

fn rules_file(env: &Env, wid: &str) -> PathBuf {
    env.dirs.config.join(RULES_DIR).join(format!("{wid}.txt"))
}

pub(crate) fn has_rules(env: &Env, wid: &str) -> bool {
    rules_file(env, wid).exists()
}

pub(crate) fn rules_ids(env: &Env) -> Vec<String> {
    crate::agent_adapter::ids_in(&env.dirs.config.join(RULES_DIR), ".txt")
}

struct Stored {
    path: PathBuf,
    text: Option<String>,
    rules: Option<UserRules>,
    problems: Vec<LineError>,
}

fn read_text(path: &Path) -> Result<Option<String>, String> {
    let file = match arkguard_winsec::open_ordinary(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.to_string()),
    };
    let mut bytes = Vec::new();
    file.take(MAX_FILE_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| e.to_string())?;
    if bytes.len() > MAX_FILE_BYTES {
        return Err(format!("over {} KB", MAX_FILE_BYTES / 1024));
    }
    String::from_utf8(bytes)
        .map(Some)
        .map_err(|_| "not UTF-8 text".to_owned())
}

fn load(env: &Env, wid: &str) -> Stored {
    let path = rules_file(env, wid);
    match read_text(&path) {
        Ok(None) => Stored {
            path,
            text: None,
            rules: None,
            problems: Vec::new(),
        },
        Ok(Some(text)) => match agent_rules::parse_for_this_system(&text, RuleSource::User) {
            Ok(mut rules) => {
                if cfg!(unix)
                    && let Ok(home) = home_folder()
                {
                    rules.find_real_places(&home.to_string_lossy(), crate::agent_fs::real_glob);
                }
                Stored {
                    path,
                    text: Some(text),
                    rules: Some(rules),
                    problems: Vec::new(),
                }
            }
            Err(problems) => Stored {
                path,
                text: Some(text),
                rules: None,
                problems,
            },
        },
        Err(why) => Stored {
            path,
            text: None,
            rules: None,
            problems: vec![LineError {
                line: 0,
                message: format!("cannot read the file: {why}"),
            }],
        },
    }
}

fn problems_text(problems: &[LineError]) -> String {
    problems
        .iter()
        .map(|p| {
            if p.line == 0 {
                p.message.clone()
            } else {
                format!("line {}: {}", p.line, p.message)
            }
        })
        .collect::<Vec<_>>()
        .join(" · ")
}

fn stored_warning(stored: &Stored) -> Option<String> {
    (!stored.problems.is_empty()).then(|| {
        format!(
            "your agent rules in {} are not used (fix or clear them): {}",
            display_path(&stored.path),
            problems_text(&stored.problems)
        )
    })
}

const USER_RULES_NOT_USED: &str = "USER-RULES-NOT-USED";

fn hold_back_without_user_rules(stored: &Stored, verdict: &mut AgentVerdict) {
    if stored.problems.is_empty() || verdict.decision >= Decision::RequireApproval {
        return;
    }
    verdict.decision = Decision::RequireApproval;
    USER_RULES_NOT_USED.clone_into(&mut verdict.rule_id);
    verdict.reason = "Your own agent rules for this workspace cannot be used, so what they forbid is not known. Until they can be, nothing that the rules check is let through without asking. `arkguard policy rules check` says what is wrong.".to_owned();
    verdict.source = RuleSource::User;
    verdict.lowered = false;
}

#[derive(Debug, Clone, Serialize)]
pub struct EvalView {
    pub workspace_id: String,
    pub action: String,
    pub target: String,
    pub verdict: AgentVerdict,
    pub user_rules: usize,
    pub warnings: Vec<String>,
}

pub fn eval(
    env: &Env,
    root: &WorkspaceRoot,
    action: &str,
    target: &str,
) -> Result<EvalView, OpError> {
    for (what, text) in [("action", action), ("target", target)] {
        if text.len() > MAX_INPUT_BYTES {
            return Err(OpError::new(
                ErrorKind::Input,
                format!(
                    "the {what} is longer than {} KB — not checked",
                    MAX_INPUT_BYTES / 1024
                ),
            ));
        }
    }
    let rules = builtin()?;
    let ws = workspace(root)?;
    let wid = workspace_id(root);
    let stored = load(env, &wid);
    let locked = agent_locked::load();
    let layers: Vec<&UserRules> = locked.rules.iter().chain(stored.rules.iter()).collect();
    let mut verdict = evaluate_on_disk(rules, &ws, &layers, action, target);
    hold_back_without_user_rules(&stored, &mut verdict);
    locked.hold_back(&mut verdict);
    verdict.canonical_path = shorten(&ws, &verdict.canonical_path);
    verdict.reason = shorten(&ws, &verdict.reason);
    Ok(EvalView {
        workspace_id: wid,
        action: action.to_owned(),
        target: target.to_owned(),
        verdict,
        user_rules: stored.rules.as_ref().map_or(0, |r| r.rules.len()),
        warnings: locked
            .warning()
            .into_iter()
            .chain(stored_warning(&stored))
            .collect(),
    })
}

pub(crate) struct LoadedLayers {
    locked: Option<UserRules>,
    user: Option<UserRules>,
}

impl LoadedLayers {
    pub(crate) fn list(&self) -> Vec<&UserRules> {
        self.locked.iter().chain(self.user.iter()).collect()
    }
}

pub(crate) fn load_layers(env: &Env, root: &WorkspaceRoot) -> LoadedLayers {
    LoadedLayers {
        locked: agent_locked::load().rules,
        user: load(env, &workspace_id(root)).rules,
    }
}

pub(crate) fn usable_rules_text(env: &Env, wid: &str) -> Result<String, OpError> {
    let stored = load(env, wid);
    if let Some(w) = stored_warning(&stored) {
        return Err(OpError::new(
            ErrorKind::Refused,
            format!("{w} — run arkguard policy rules check to see how"),
        ));
    }
    Ok(stored.text.unwrap_or_default())
}

pub(crate) fn with_block(text: &str, block: &str) -> String {
    let mut out = text.to_owned();
    if !out.is_empty() && !out.ends_with('\n') {
        out.push('\n');
    }
    out.push_str(block);
    out
}

pub(crate) fn eval_with_text(
    root: &WorkspaceRoot,
    text: &str,
    action: &str,
    target: &str,
) -> Result<AgentVerdict, OpError> {
    let rules = builtin()?;
    let ws = workspace(root)?;
    let user = agent_rules::parse_for_this_system(text, RuleSource::User)
        .map_err(|p| OpError::new(ErrorKind::Refused, problems_text(&p)))?;
    let locked = agent_locked::load();
    let layers: Vec<&UserRules> = locked.rules.iter().chain(std::iter::once(&user)).collect();
    let mut verdict = evaluate_on_disk(rules, &ws, &layers, action, target);
    locked.hold_back(&mut verdict);
    Ok(verdict)
}

pub(crate) fn store_rules_text(
    env: &Env,
    wid: &str,
    expected: &str,
    text: &str,
) -> Result<String, OpError> {
    let stored = load(env, wid);
    if stored.text.as_deref().unwrap_or("") != expected {
        return Err(OpError::new(
            ErrorKind::Changed,
            "your agent rules changed after the preview — run the preview again",
        ));
    }
    let path = rules_file(env, wid);
    std::fs::create_dir_all(path.parent().unwrap_or(&path))
        .and_then(|()| write_atomic(&path, text.as_bytes()))
        .map_err(|e| storage(&path, &e))?;
    Ok(display_path(&path))
}

#[derive(Debug, Clone, Serialize)]
pub struct RuleLine {
    pub line: usize,
    pub decision: Decision,
    #[serde(rename = "match")]
    pub target: RuleTarget,
    pub glob: String,
}

fn lines_of(rules: &UserRules) -> Vec<RuleLine> {
    rules
        .rules
        .iter()
        .map(|r| RuleLine {
            line: r.line,
            decision: r.decision,
            target: r.target,
            glob: r.glob.clone(),
        })
        .collect()
}

#[derive(Debug, Clone, Serialize)]
pub struct BuiltInLine {
    pub id: String,
    pub decision: Decision,
    pub source: RuleSource,
    pub matches: String,
    pub doc_en: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct RulesView {
    pub workspace_id: String,
    pub file: String,
    pub exists: bool,
    pub rules: Vec<RuleLine>,
    pub problems: Vec<LineError>,
    pub built_in: Vec<BuiltInLine>,
    pub floors: Vec<String>,
    pub locked_file: String,
    pub locked: LockedState,
    pub locked_rules: Vec<RuleLine>,
}

pub fn rules_show(env: &Env, root: &WorkspaceRoot) -> Result<RulesView, OpError> {
    let rules = builtin()?;
    let wid = workspace_id(root);
    let stored = load(env, &wid);
    let locked = agent_locked::load();
    let built_in = rules
        .rules
        .iter()
        .chain([&rules.default])
        .map(|r| BuiltInLine {
            id: r.id.clone(),
            decision: r.decision,
            source: r.source,
            matches: r.matches.clone(),
            doc_en: r.doc_en.clone(),
        })
        .collect();
    Ok(RulesView {
        file: display_path(&stored.path),
        exists: stored.text.is_some(),
        rules: stored.rules.as_ref().map(lines_of).unwrap_or_default(),
        problems: stored.problems,
        built_in,
        locked_file: locked.file,
        locked: locked.state,
        locked_rules: locked.rules.as_ref().map(lines_of).unwrap_or_default(),
        floors: agent_rules::FLOOR_RULES
            .iter()
            .map(|s| (*s).to_owned())
            .collect(),
        workspace_id: wid,
    })
}

#[derive(Debug, Clone, Serialize)]
pub struct ImportPlan {
    pub workspace_id: String,
    pub plan_id: String,
    pub rules: Vec<RuleLine>,
    pub may_loosen: Vec<RuleLine>,
    pub replaces: usize,
    pub file: String,
}

fn plan_id(text: &str, wid: &str) -> String {
    sha256_hex(format!("agent-rules\n{wid}\n{text}").as_bytes())[..PLAN_ID_LEN].to_owned()
}

fn input_error(problems: &[LineError]) -> OpError {
    OpError::new(
        ErrorKind::Input,
        format!(
            "the rules cannot be used (nothing was changed): {}",
            problems_text(problems)
        ),
    )
}

pub fn rules_import_plan(
    env: &Env,
    root: &WorkspaceRoot,
    content: &str,
) -> Result<ImportPlan, OpError> {
    let wid = workspace_id(root);
    let text = agent_rules::import(content).map_err(|p| input_error(&p))?;
    let parsed =
        agent_rules::parse_for_this_system(&text, RuleSource::User).map_err(|p| input_error(&p))?;
    if parsed.rules.is_empty() {
        return Err(OpError::new(
            ErrorKind::Input,
            "there are no rules in it — to remove your rules use: policy rules clear",
        ));
    }
    let stored = load(env, &wid);
    let normal = agent_rules::to_text(&parsed);
    let lines = lines_of(&parsed);
    Ok(ImportPlan {
        plan_id: plan_id(&normal, &wid),
        may_loosen: lines
            .iter()
            .filter(|l| l.decision <= Decision::AllowWithAudit)
            .cloned()
            .collect(),
        rules: lines,
        replaces: stored.rules.as_ref().map_or(0, |r| r.rules.len()),
        file: display_path(&stored.path),
        workspace_id: wid,
    })
}

#[derive(Debug, Clone, Serialize)]
pub struct RulesSaved {
    pub workspace_id: String,
    pub file: String,
    pub rules: usize,
    pub warnings: Vec<String>,
}

pub fn rules_import(
    env: &Env,
    root: &WorkspaceRoot,
    content: &str,
    confirm: &str,
) -> Result<RulesSaved, OpError> {
    crate::ws_link::refuse_if_shared(env, root)?;
    let plan = rules_import_plan(env, root, content)?;
    if plan.plan_id != confirm {
        return Err(OpError::new(
            ErrorKind::Changed,
            "the confirmation does not match these rules — run the preview again and use the id it shows",
        ));
    }
    let wid = plan.workspace_id.clone();
    let path = rules_file(env, &wid);
    let parsed = agent_rules::parse(
        &agent_rules::import(content).map_err(|p| input_error(&p))?,
        RuleSource::User,
        true,
    )
    .map_err(|p| input_error(&p))?;
    let text = agent_rules::to_text(&parsed);
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(|e| storage(&path, &e))?;
    }
    write_atomic(&path, text.as_bytes()).map_err(|e| storage(&path, &e))?;
    let mut warnings = Vec::new();
    env.audit(
        AuditRecord {
            action: "agent-rules-import".to_owned(),
            target: Some(wid.clone()),
            input_hash: Some(sha256_hex(text.as_bytes())),
            policy_hash: None,
            rules: Vec::new(),
            result: "saved".to_owned(),
            detail: Some(format!(
                "{} rules · {} may loosen",
                plan.rules.len(),
                plan.may_loosen.len()
            )),
        },
        &mut warnings,
    );
    Ok(RulesSaved {
        workspace_id: wid,
        file: display_path(&path),
        rules: parsed.rules.len(),
        warnings,
    })
}

#[derive(Debug, Clone, Serialize)]
pub struct LineNote {
    pub line: usize,
    pub text: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct RulesCheckView {
    pub file: String,
    pub exists: bool,
    pub ok: bool,
    pub rules: usize,
    pub problems: Vec<LineNote>,
    pub notes: Vec<LineNote>,
}

fn fix_hint(message: &str) -> &'static str {
    if message.starts_with("write a decision") {
        "write it as: ASK cmd:npm publish*   or   DENY **/*.pem"
    } else if message.starts_with("unknown decision") {
        "start the line with DENY, ASK, AUDIT or ALLOW"
    } else if message.starts_with("too many wildcards") || message.starts_with("the pattern is") {
        "use a shorter pattern, or split it into several lines"
    } else if message.contains("rules —") || message.contains(" KB") {
        "remove rules you do not need (one rule per line)"
    } else if message.starts_with("cannot read") {
        "check that the file is UTF-8 text and that you can open it"
    } else {
        "remove unusual characters from the pattern"
    }
}

pub fn rules_check(
    env: &Env,
    root: &WorkspaceRoot,
    content: Option<(&str, String)>,
) -> Result<RulesCheckView, OpError> {
    let (file, text, read_problem) = match content {
        Some((text, name)) => (name, Some(text.to_owned()), None),
        None => {
            let stored = load(env, &workspace_id(root));
            let read = stored
                .problems
                .iter()
                .find(|p| p.line == 0 && stored.text.is_none())
                .cloned();
            (display_path(&stored.path), stored.text, read)
        }
    };
    let exists = text.is_some() || read_problem.is_some();
    let cut = |s: &str| s.chars().take(120).collect::<String>();
    let raw_lines: Vec<&str> = text.as_deref().unwrap_or("").lines().collect();
    let line_text = |n: usize| {
        raw_lines
            .get(n.wrapping_sub(1))
            .map_or(String::new(), |l| cut(l))
    };
    let mut problems: Vec<LineNote> = read_problem
        .map(|p| LineNote {
            line: 0,
            text: String::new(),
            message: format!("{} — {}", p.message, fix_hint(&p.message)),
        })
        .into_iter()
        .collect();
    let mut notes = Vec::new();
    let mut rules = 0;
    if let Some(text) = &text {
        let lines = if text.trim_start().starts_with(['{', '[']) {
            agent_rules::import(text)
        } else {
            Ok(text.clone())
        };
        match lines.and_then(|t| agent_rules::parse_for_this_system(&t, RuleSource::User)) {
            Ok(parsed) => {
                rules = parsed.rules.len();
                let mut seen: Vec<(RuleTarget, String, usize)> = Vec::new();
                for r in &parsed.rules {
                    let key = r.glob.to_lowercase();
                    if let Some((_, _, first)) =
                        seen.iter().find(|(t, g, _)| *t == r.target && *g == key)
                    {
                        notes.push(LineNote {
                            line: r.line,
                            text: cut(&r.text),
                            message: format!(
                                "line {first} has the same pattern and comes first — this line never applies (remove one)"
                            ),
                        });
                    } else {
                        seen.push((r.target, key, r.line));
                    }
                    if r.decision <= Decision::AllowWithAudit {
                        notes.push(LineNote {
                            line: r.line,
                            text: cut(&r.text),
                            message: "can let the agent do more than the built-in rules — marked in the agent log each time it does (secret files and unclear paths still ask)".to_owned(),
                        });
                    }
                }
            }
            Err(errors) => problems.extend(errors.into_iter().map(|e| LineNote {
                line: e.line,
                text: if e.line == 0 {
                    String::new()
                } else {
                    line_text(e.line)
                },
                message: format!("{} — {}", e.message, fix_hint(&e.message)),
            })),
        }
    }
    Ok(RulesCheckView {
        file,
        exists,
        ok: problems.is_empty(),
        rules,
        problems,
        notes,
    })
}

pub const PRESETS: &[(&str, &[&str])] = &[
    (
        "rust",
        &[
            "ASK build.rs   # cargo build / test run it",
            "ASK .cargo/config.toml   # can name a runner or wrapper that cargo starts",
            "ASK .cargo/config",
            "ASK rust-toolchain.toml   # can point at a toolchain folder that cargo then runs",
            "ASK rust-toolchain",
            "AUDIT cmd:rustup show",
            "AUDIT cmd:rustup --version",
        ],
    ),
    (
        "node",
        &[
            "ASK .husky/**   # git commit runs these hooks",
            "AUDIT cmd:node --version",
            "AUDIT cmd:node -v",
        ],
    ),
    (
        "python",
        &[
            "AUDIT cmd:python --version",
            "AUDIT cmd:py --version",
            "AUDIT cmd:pip --version",
            "AUDIT cmd:pip list",
            "AUDIT cmd:pip freeze",
        ],
    ),
];

pub fn preset(kind: &str) -> Result<(&'static str, &'static [&'static str]), OpError> {
    PRESETS
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case(kind))
        .copied()
        .ok_or_else(|| {
            OpError::new(
                ErrorKind::Input,
                format!(
                    "no preset {kind:?} — choose one of: {}",
                    PRESETS
                        .iter()
                        .map(|(n, _)| *n)
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
            )
        })
}

#[derive(Debug, Clone, Serialize)]
pub struct PresetAdded {
    pub preset: String,
    pub added: usize,
    pub may_loosen: usize,
    pub file: String,
    pub warnings: Vec<String>,
}

pub fn add_preset(env: &Env, root: &WorkspaceRoot, kind: &str) -> Result<PresetAdded, OpError> {
    crate::ws_link::refuse_if_shared(env, root)?;
    let (name, lines) = preset(kind)?;
    let wid = workspace_id(root);
    let current = usable_rules_text(env, &wid)?;
    let marker = format!("# preset {name}");
    let file = display_path(&rules_file(env, &wid));
    if current.lines().any(|l| l.trim() == marker) {
        return Ok(PresetAdded {
            preset: name.to_owned(),
            added: 0,
            may_loosen: 0,
            file,
            warnings: Vec::new(),
        });
    }
    let block = format!(
        "{marker}\n# chosen at arkguard init · edit or remove any line · arkguard policy rules check\n{}\n",
        lines.join("\n")
    );
    let text = with_block(&current, &block);
    agent_rules::parse_for_this_system(&text, RuleSource::User).map_err(|p| input_error(&p))?;
    let may_loosen = lines
        .iter()
        .filter(|l| l.starts_with("AUDIT") || l.starts_with("ALLOW"))
        .count();
    let mut warnings = Vec::new();
    crate::logs::audit(
        &env.dirs,
        env.channel,
        &AuditRecord {
            action: "agent-rules-preset".to_owned(),
            target: Some(wid.clone()),
            input_hash: Some(sha256_hex(block.as_bytes())),
            policy_hash: None,
            rules: Vec::new(),
            result: "started".to_owned(),
            detail: Some(format!(
                "{name}: {} rules · {may_loosen} may loosen",
                lines.len()
            )),
        },
    )
    .map_err(crate::ops::audit_before_write)?;
    let file = store_rules_text(env, &wid, &current, &text)?;
    env.audit(
        AuditRecord {
            action: "agent-rules-preset".to_owned(),
            target: Some(wid),
            input_hash: None,
            policy_hash: None,
            rules: Vec::new(),
            result: "saved".to_owned(),
            detail: None,
        },
        &mut warnings,
    );
    Ok(PresetAdded {
        preset: name.to_owned(),
        added: lines.len(),
        may_loosen,
        file,
        warnings,
    })
}

fn storage(path: &Path, e: &std::io::Error) -> OpError {
    OpError::new(
        ErrorKind::Storage,
        format!("cannot write {}: {e}", display_path(path)),
    )
}

#[derive(Debug, Clone, Serialize)]
pub struct ClearPlan {
    pub workspace_id: String,
    pub plan_id: String,
    pub file: String,
    pub rules: Vec<RuleLine>,
    pub problems: Vec<LineError>,
}

pub fn rules_clear_plan(env: &Env, root: &WorkspaceRoot) -> Result<ClearPlan, OpError> {
    let wid = workspace_id(root);
    let stored = load(env, &wid);
    let Some(text) = &stored.text else {
        if stored.problems.is_empty() {
            return Err(OpError::new(
                ErrorKind::NotFound,
                "this workspace has no agent rules of yours",
            ));
        }
        return Ok(ClearPlan {
            plan_id: plan_id("<unreadable>", &wid),
            file: display_path(&stored.path),
            rules: Vec::new(),
            problems: stored.problems,
            workspace_id: wid,
        });
    };
    Ok(ClearPlan {
        plan_id: plan_id(text, &wid),
        file: display_path(&stored.path),
        rules: stored.rules.as_ref().map(lines_of).unwrap_or_default(),
        problems: stored.problems.clone(),
        workspace_id: wid,
    })
}

pub fn rules_clear(env: &Env, root: &WorkspaceRoot, confirm: &str) -> Result<RulesSaved, OpError> {
    crate::ws_link::refuse_if_shared(env, root)?;
    let plan = rules_clear_plan(env, root)?;
    if plan.plan_id != confirm {
        return Err(OpError::new(
            ErrorKind::Changed,
            "the confirmation does not match the rules stored now — run the preview again",
        ));
    }
    let path = rules_file(env, &plan.workspace_id);
    std::fs::remove_file(&path).map_err(|e| storage(&path, &e))?;
    let mut warnings = Vec::new();
    env.audit(
        AuditRecord {
            action: "agent-rules-clear".to_owned(),
            target: Some(plan.workspace_id.clone()),
            input_hash: None,
            policy_hash: None,
            rules: Vec::new(),
            result: "removed".to_owned(),
            detail: Some(format!("{} rules", plan.rules.len())),
        },
        &mut warnings,
    );
    Ok(RulesSaved {
        workspace_id: plan.workspace_id,
        file: plan.file,
        rules: 0,
        warnings,
    })
}

#[derive(Debug, Clone, Serialize)]
pub struct Exported {
    pub json: String,
    pub rules: usize,
    pub saved_to: Option<String>,
}

pub fn rules_export(
    env: &Env,
    root: &WorkspaceRoot,
    out: Option<&Path>,
    overwrite: bool,
) -> Result<Exported, OpError> {
    let wid = workspace_id(root);
    let stored = load(env, &wid);
    if !stored.problems.is_empty() {
        return Err(OpError::new(
            ErrorKind::Refused,
            format!(
                "the stored rules are not used, so they are not exported: {}",
                problems_text(&stored.problems)
            ),
        ));
    }
    let Some(rules) = stored.rules else {
        return Err(OpError::new(
            ErrorKind::NotFound,
            "this workspace has no agent rules of yours to export",
        ));
    };
    let json = agent_rules::export(&rules);
    let saved_to = match out {
        Some(path) => Some(write_user_file(path, &json, overwrite)?),
        None => None,
    };
    Ok(Exported {
        json,
        rules: rules.rules.len(),
        saved_to,
    })
}

#[derive(Debug, Clone, Serialize)]
pub struct CheckPathsView {
    pub workspace_id: String,
    pub source: &'static str,
    pub report: CheckPathsReport,
    pub warnings: Vec<String>,
}

pub fn check_paths(
    env: &Env,
    root: &WorkspaceRoot,
    list: Option<&[String]>,
) -> Result<CheckPathsView, OpError> {
    let rules = builtin()?;
    let ws = workspace(root)?;
    let wid = workspace_id(root);
    let stored = load(env, &wid);
    let locked = agent_locked::load();
    let layers: Vec<&UserRules> = locked.rules.iter().chain(stored.rules.iter()).collect();
    let mut report = walk_paths(rules, &ws, &layers, root.path(), list);
    for f in &mut report.findings {
        f.reason = shorten(&ws, &f.reason);
    }
    let mut warnings: Vec<String> = locked
        .warning()
        .into_iter()
        .chain(locked.holds_back().then(|| {
            "until that is put right, the paths counted here as let through are asked about instead".to_owned()
        }))
        .chain(stored_warning(&stored))
        .collect();
    if report.cut_short {
        warnings.push(format!(
            "the list was cut short (at most {} paths are checked · {} findings are listed) — counts cover only what was checked",
            crate::agent_fs::MAX_CHECKED_PATHS,
            crate::agent_fs::MAX_LISTED
        ));
    }
    Ok(CheckPathsView {
        workspace_id: wid,
        source: if list.is_some() { "list" } else { "walk" },
        report,
        warnings,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ops::tests::setup;

    #[test]
    fn arc_4_rules_import_needs_the_preview_id_and_is_audited() {
        let s = setup();
        let (env, root) = (&s.env, &s.root);
        let content = "DENY **/*.sqlite\nALLOW tests/**\n";
        let plan = rules_import_plan(env, root, content).unwrap();
        assert_eq!(
            (plan.rules.len(), plan.may_loosen.len(), plan.replaces),
            (2, 1, 0)
        );
        assert!(!rules_file(env, &plan.workspace_id).exists());
        assert_eq!(
            rules_import(env, root, content, "0000000000000000")
                .unwrap_err()
                .kind,
            ErrorKind::Changed
        );
        assert!(!rules_file(env, &plan.workspace_id).exists());
        let saved = rules_import(env, root, content, &plan.plan_id).unwrap();
        assert_eq!(saved.rules, 2);
        let v = eval(env, root, "read_file", "db/app.sqlite").unwrap();
        assert_eq!(
            (v.verdict.decision, v.verdict.rule_id.as_str(), v.user_rules),
            (Decision::Deny, "CUSTOM-L1", 2)
        );
        let log: String = std::fs::read_dir(&env.dirs.logs)
            .unwrap()
            .map(|e| std::fs::read_to_string(e.unwrap().path()).unwrap_or_default())
            .collect();
        assert!(log.contains("agent-rules-import"), "audit: {log}");
        let exported = rules_export(env, root, None, false).unwrap();
        assert_eq!(
            rules_import_plan(env, root, &exported.json)
                .unwrap()
                .plan_id,
            plan.plan_id
        );
        let clear = rules_clear_plan(env, root).unwrap();
        assert_eq!(
            rules_clear(env, root, "x").unwrap_err().kind,
            ErrorKind::Changed
        );
        rules_clear(env, root, &clear.plan_id).unwrap();
        assert_eq!(
            eval(env, root, "read_file", "db/app.sqlite")
                .unwrap()
                .verdict
                .decision,
            Decision::Allow
        );
        assert_eq!(
            rules_clear_plan(env, root).unwrap_err().kind,
            ErrorKind::NotFound
        );
    }

    #[test]
    fn apr_4_rules_check_names_each_problem_line_and_how_to_fix_it() {
        let s = setup();
        let (env, root) = (&s.env, &s.root);
        let none = rules_check(env, root, None).unwrap();
        assert!(!none.exists && none.ok);
        let path = rules_file(env, &workspace_id(root));
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, "ASK cmd:npm publish*\nMAYBE x\nALLOW\n").unwrap();
        let bad = rules_check(env, root, None).unwrap();
        assert!(bad.exists && !bad.ok);
        assert_eq!(
            bad.problems
                .iter()
                .map(|p| (p.line, p.text.as_str()))
                .collect::<Vec<_>>(),
            [(2, "MAYBE x"), (3, "ALLOW")]
        );
        assert!(bad.problems[0].message.contains("start the line with DENY"));
        assert!(bad.problems[1].message.contains("write it as:"));
        std::fs::write(
            &path,
            "ASK cmd:npm publish*\nAUDIT src/**   # mine\nask CMD:NPM PUBLISH*\n",
        )
        .unwrap();
        let good = rules_check(env, root, None).unwrap();
        assert!(good.ok && good.problems.is_empty());
        assert_eq!(good.rules, 3);
        assert_eq!(
            good.notes.iter().map(|n| n.line).collect::<Vec<_>>(),
            [2, 3]
        );
        assert!(
            good.notes[1]
                .message
                .contains("line 1 has the same pattern")
        );
        let other = rules_check(env, root, Some(("DENY\n", "x.txt".to_owned()))).unwrap();
        assert_eq!((other.file.as_str(), other.ok), ("x.txt", false));
    }

    #[test]
    fn apr_5_presets_add_narrow_rules_once_and_open_no_code_running_command() {
        let s = setup();
        let (env, root) = (&s.env, &s.root);
        for (name, lines) in PRESETS {
            let text = lines.join("\n");
            let parsed = agent_rules::parse(&text, RuleSource::User, true).unwrap();
            assert!(
                parsed.rules.iter().all(|r| r.decision != Decision::Allow),
                "{name}: ALLOW would skip the log"
            );
        }
        assert_eq!(preset("cobol").unwrap_err().kind, ErrorKind::Input);
        for kind in ["rust", "node", "python"] {
            let added = add_preset(env, root, kind).unwrap();
            assert!(added.added > 0, "{kind}");
            assert_eq!(add_preset(env, root, kind).unwrap().added, 0, "{kind}");
        }
        let decision = |a: &str, t: &str| eval(env, root, a, t).unwrap().verdict.decision;
        assert_eq!(decision("python --version", "."), Decision::AllowWithAudit);
        assert_eq!(decision("pip list", "."), Decision::AllowWithAudit);
        for runs_code in [
            "pip list --python ./evil.bat",
            "pip list > .claude/settings.json",
            "PIP LIST",
            "pip show x --log .git/hooks/pre-commit",
            "pytest",
            "python -m pytest",
            "npx tsc",
            "npm ci",
            "pip install x",
            "python x.py",
        ] {
            assert_eq!(
                decision(runs_code, "."),
                Decision::RequireApproval,
                "{runs_code}"
            );
        }
        assert_eq!(
            decision("write_file", "build.rs"),
            Decision::RequireApproval
        );
        assert_eq!(
            decision("edit_file", "crates/x/build.rs"),
            Decision::RequireApproval
        );
        assert_eq!(
            decision("write_file", ".husky/pre-commit"),
            Decision::RequireApproval
        );
        assert_eq!(
            decision("write_file", "src/main.rs"),
            Decision::AllowWithAudit
        );
        let log: String = std::fs::read_dir(&env.dirs.logs)
            .unwrap()
            .map(|e| std::fs::read_to_string(e.unwrap().path()).unwrap_or_default())
            .collect();
        assert!(log.contains("agent-rules-preset"), "audit: {log}");
        let path = rules_file(env, &workspace_id(root));
        std::fs::write(&path, "MAYBE x\n").unwrap();
        assert_eq!(
            add_preset(env, root, "rust").unwrap_err().kind,
            ErrorKind::Refused
        );
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "MAYBE x\n");
    }

    #[test]
    fn pol_3_a_broken_rules_file_is_not_used_and_said_every_time() {
        let s = setup();
        let (env, root) = (&s.env, &s.root);
        let path = rules_file(env, &workspace_id(root));
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, "DENY **\nMAYBE x\n").unwrap();
        let v = eval(env, root, "read_file", "src/a.rs").unwrap();
        assert_eq!(
            (v.verdict.decision, v.verdict.rule_id.as_str(), v.user_rules),
            (Decision::RequireApproval, USER_RULES_NOT_USED, 0)
        );
        let denied = eval(env, root, "read_file", ".env").unwrap().verdict;
        assert_eq!(
            (denied.decision, denied.rule_id.as_str()),
            (Decision::Deny, "RULE-SECRET-LEAK-BLOCK")
        );
        assert!(
            v.warnings[0].contains("are not used") && v.warnings[0].contains("line 2"),
            "{:?}",
            v.warnings
        );
        assert!(!rules_show(env, root).unwrap().problems.is_empty());
        assert_eq!(
            rules_export(env, root, None, false).unwrap_err().kind,
            ErrorKind::Refused
        );
        let plan = rules_clear_plan(env, root).unwrap();
        rules_clear(env, root, &plan.plan_id).unwrap();
        assert!(!path.exists());
        let after = eval(env, root, "read_file", "src/a.rs").unwrap();
        assert_eq!(after.verdict.decision, Decision::Allow);
    }

    #[test]
    fn dat_1_results_write_the_user_folder_as_tilde() {
        let ws = Workspace::windows("I:\\w", "C:\\Users\\Bob").unwrap();
        assert_eq!(shorten(&ws, "/c:/users/bob/.ssh/id_rsa"), "~/.ssh/id_rsa");
        assert_eq!(
            shorten(
                &ws,
                "the path /c:/Users/Bob leads to /c:/Users/Bob/x on disk"
            ),
            "the path ~ leads to ~/x on disk"
        );
        assert_eq!(shorten(&ws, "/c:/Users/Bobby/x"), "/c:/Users/Bobby/x");
        assert_eq!(shorten(&ws, "/c:/Users/Bob.old/x"), "/c:/Users/Bob.old/x");
        assert_eq!(
            shorten(&ws, "(C:\\Users\\bob\\x is outside the workspace)"),
            "(~\\x is outside the workspace)"
        );
    }

    #[test]
    fn io_1_overlong_actions_and_targets_are_refused_not_checked() {
        let s = setup();
        let long = "a".repeat(MAX_INPUT_BYTES + 1);
        assert_eq!(
            eval(&s.env, &s.root, &long, ".").unwrap_err().kind,
            ErrorKind::Input
        );
        assert_eq!(
            eval(&s.env, &s.root, "read_file", &long).unwrap_err().kind,
            ErrorKind::Input
        );
        assert!(eval(&s.env, &s.root, "read_file", &"a".repeat(MAX_INPUT_BYTES)).is_ok());
    }

    #[test]
    fn pol_3_bad_imports_change_nothing() {
        let s = setup();
        let (env, root) = (&s.env, &s.root);
        for bad in [
            "MAYBE x",
            "",
            "# only a comment",
            r#"{"format":"x","version":1,"rules":[]}"#,
        ] {
            assert_eq!(
                rules_import_plan(env, root, bad).unwrap_err().kind,
                ErrorKind::Input,
                "{bad}"
            );
        }
        assert!(!rules_file(env, &workspace_id(root)).exists());
    }

    #[test]
    fn agp_10_check_paths_through_ops_finds_secret_files() {
        let s = setup();
        let (env, root) = (&s.env, &s.root);
        std::fs::write(root.path().join(".env"), "X=1").unwrap();
        let v = check_paths(env, root, None).unwrap();
        assert_eq!(v.source, "walk");
        assert!(
            v.report
                .findings
                .iter()
                .any(|f| f.path == ".env" && f.decision == Decision::Deny),
            "{v:?}"
        );
    }

    #[test]
    fn agp_11_check_paths_says_that_its_counts_do_not_hold_without_the_locked_rules() {
        let s = setup();
        let (env, root) = (&s.env, &s.root);
        let said = |rules: Option<&str>| {
            agent_locked::tests::with_a_locked_folder_of_an_ordinary_user(rules, || {
                check_paths(env, root, None).unwrap().warnings.join("\n")
            })
        };
        let with_a_file = said(Some("DENY cmd:git push*\n"));
        assert!(with_a_file.contains("are not used"), "{with_a_file}");
        assert!(
            with_a_file.contains("counted here as let through are asked about instead"),
            "{with_a_file}"
        );
        let folder_only = said(None);
        assert!(folder_only.contains("are not used"), "{folder_only}");
        assert!(!folder_only.contains("asked about"), "{folder_only}");
        assert!(check_paths(env, root, None).unwrap().warnings.is_empty());
    }
}
