use crate::appdirs::{AppDirs, display_path};
use crate::changes::{ChangeSet, from_patch, from_snapshot};
use crate::deps::{CacheDirs, analyze};
use crate::digest::sha256_hex;
use crate::findings::CheckRun;
use crate::fsutil::{write_atomic, write_new};
use crate::guards::{GuardContext, GuardRules, RuleInfo, rule_catalog, run_guards};
use crate::license;
use crate::logs::{self, AuditRecord, Channel, LogError, PolicyTrack};
use crate::paths::{RootError, SafePath, WorkspaceRoot};
use crate::policy::{self, FLOORS, LayerKind, LayerSource, LayerStatus, LoadedPolicy, Reduction};
use crate::recent::{self, RecentError, RecentList};
use crate::report::{self, Format, Report, ReportOptions};
use crate::scan::{ScanOptions, ScanReport, scan_workspace};
use crate::scope::{CriticalRules, Scope, classify};
use crate::secrets::SecretRules;
use crate::snapshot::{
    Confirmation, CreatePlan, ExportOutcome, ExportPlan, HistoryItem, IncompleteSnapshot, Journal,
    Manifest, RecoverOutcome, RecoverPlan, SnapshotError, SnapshotLimits, SnapshotStore,
    VerifyReport, journal_exists, plan_create, workspace_id,
};
use crate::text::{Decoded, decode, is_hidden_char};
use crate::theme::{self, Choice, Palette, Rgb};
use crate::verdict::{Acknowledgement, Color, Verdict, decide};
use crate::view::{self, DiffView, ViewLimits};
use crate::{distribution, signing};
use serde::Serialize;
use std::collections::BTreeSet;
use std::fmt;
use std::io::Read;
use std::path::{Path, PathBuf};

pub use crate::apply::{
    AcceptOutcome, ApplyOutcome, ApplyPlan, PlannedWrite, RollbackOutcome, RollbackPreview,
    WriteAction, WriteFailure, accept, apply_execute, apply_plan, rollback_execute, rollback_plan,
};
pub use crate::{
    agent_adapter as adapter, agent_approve as approve, agent_ops as agent,
    agent_service as service, context, diag, redaction, setup, ws_link,
};

const MAX_LABEL_CHARS: usize = 200;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum ErrorKind {
    Input,
    NotFound,
    Refused,
    Terms,
    Changed,
    Storage,
    LogBusy,
    Internal,
    Network,
    Platform,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OpError {
    pub kind: ErrorKind,
    pub message: String,
}

impl OpError {
    pub fn new(kind: ErrorKind, message: impl Into<String>) -> Self {
        OpError {
            kind,
            message: message.into(),
        }
    }
}

impl fmt::Display for OpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for OpError {}

impl From<SnapshotError> for OpError {
    fn from(e: SnapshotError) -> Self {
        let kind = match &e {
            SnapshotError::NotFound { .. } => ErrorKind::NotFound,
            SnapshotError::Destination { .. } => ErrorKind::Input,
            SnapshotError::PlanChanged => ErrorKind::Changed,
            SnapshotError::Incomplete
            | SnapshotError::Integrity { .. }
            | SnapshotError::NotCaptured { .. }
            | SnapshotError::Interrupted { .. } => ErrorKind::Refused,
            SnapshotError::Io { .. }
            | SnapshotError::Corrupt { .. }
            | SnapshotError::Locked { .. } => ErrorKind::Storage,
            SnapshotError::Busy => ErrorKind::LogBusy,
        };
        OpError::new(kind, e.to_string())
    }
}

impl From<LogError> for OpError {
    fn from(e: LogError) -> Self {
        let inner = match &e {
            LogError::PartlyRemoved { error, .. } => error.as_ref(),
            other => other,
        };
        let kind = match inner {
            LogError::Busy => ErrorKind::LogBusy,
            LogError::Io(_) | LogError::PartlyRemoved { .. } => ErrorKind::Storage,
            LogError::UnknownEvent(_) | LogError::Encode(_) => ErrorKind::Internal,
        };
        OpError::new(kind, e.to_string())
    }
}

pub fn to_json<T: Serialize>(value: &T) -> Result<String, OpError> {
    serde_json::to_string_pretty(value).map_err(|e| {
        OpError::new(
            ErrorKind::Internal,
            format!("cannot turn the result into JSON: {e}"),
        )
    })
}

#[derive(Serialize)]
struct ErrorBody<'a> {
    error: &'a OpError,
}

pub fn error_json(e: &OpError) -> String {
    to_json(&ErrorBody { error: e }).unwrap_or_else(|_| {
        "{\"error\":{\"kind\":\"internal\",\"message\":\"cannot turn the error into JSON\"}}"
            .to_owned()
    })
}

pub(crate) fn audit_before_write(e: LogError) -> OpError {
    let e = OpError::from(e);
    OpError::new(
        e.kind,
        format!(
            "could not record the audit before writing — no file was written: {}",
            e.message
        ),
    )
}

pub(crate) fn input(message: impl Into<String>) -> OpError {
    OpError::new(ErrorKind::Input, message)
}

#[derive(Debug, Clone)]
pub struct Env {
    pub dirs: AppDirs,
    pub channel: Channel,
    pub caches: CacheDirs,
}

impl Env {
    pub fn from_env(channel: Channel) -> Result<Env, OpError> {
        let dirs = AppDirs::from_env()
            .and_then(|dirs| dirs.close_to_others().map(|()| dirs))
            .map_err(|e| OpError::new(ErrorKind::Storage, e.to_string()))?;
        Ok(Env {
            dirs,
            channel,
            caches: CacheDirs::from_env(),
        })
    }

    pub(crate) fn audit(&self, record: AuditRecord, warnings: &mut Vec<String>) -> bool {
        match logs::audit(&self.dirs, self.channel, &record) {
            Ok(_) => true,
            Err(e) => {
                warnings.push(format!(
                    "could not record the audit ({}): {e}",
                    record.action
                ));
                false
            }
        }
    }
}

pub(crate) struct Rules {
    pub(crate) secrets: &'static SecretRules,
    pub(crate) guards: &'static GuardRules,
    pub(crate) critical: &'static CriticalRules,
}

fn broken_rules(e: &dyn fmt::Display) -> OpError {
    OpError::new(
        ErrorKind::Internal,
        format!("built-in rules are damaged: {e} — reinstall the program"),
    )
}

pub(crate) fn rules() -> Result<Rules, OpError> {
    Ok(Rules {
        secrets: SecretRules::builtin().map_err(|e| broken_rules(e))?,
        guards: GuardRules::builtin().map_err(|e| broken_rules(e))?,
        critical: CriticalRules::builtin().map_err(|e| broken_rules(e))?,
    })
}

impl Rules {
    pub(crate) fn versions(&self) -> Vec<String> {
        vec![
            format!("guards={}", self.guards.version),
            format!("secrets={}", self.secrets.version),
            format!("critical={}", self.critical.version),
        ]
    }

    pub(crate) fn catalog(&self) -> Vec<RuleInfo> {
        rule_catalog(self.guards, self.secrets)
    }
}

fn load_policy(
    env: &Env,
    rules: &Rules,
    wid: &str,
    warnings: &mut Vec<String>,
) -> (LoadedPolicy, Option<PolicyTrack>) {
    let loaded = policy::load(&env.dirs, Some(wid), &rules.catalog());
    let track = match logs::track_policy(&env.dirs, &loaded, env.channel) {
        Ok(track) => Some(track),
        Err(e) => {
            warnings.push(format!("could not record the policy change: {e}"));
            None
        }
    };
    (loaded, track)
}

pub fn open_workspace(env: &Env, path: &Path) -> Result<WorkspaceRoot, OpError> {
    let root = WorkspaceRoot::open(path).map_err(|e| {
        let kind = if e == RootError::NotFound {
            ErrorKind::NotFound
        } else {
            ErrorKind::Input
        };
        OpError::new(kind, format!("cannot open the workspace: {e}"))
    })?;
    let root = crate::ws_link::resolve(env, root)?;
    let _ = crate::ws_link::remember_origin(env, &root);
    Ok(root)
}

pub fn recent_list(env: &Env) -> RecentList {
    recent::list(&env.dirs)
}

pub fn recent_add(env: &Env, root: &WorkspaceRoot) -> Vec<String> {
    recent::add(&env.dirs, root)
}

pub fn recent_open(env: &Env, id: &str) -> Result<WorkspaceRoot, OpError> {
    let path = recent::resolve(&env.dirs, id).map_err(|e| match e {
        RecentError::InvalidId => input("a recent entry id must be 16 lowercase hex characters"),
        RecentError::NotListed => OpError::new(
            ErrorKind::NotFound,
            "this folder is no longer in the recent list — choose the folder again",
        ),
    })?;
    open_workspace(env, &path)
}

#[derive(Debug, Clone, Serialize)]
pub struct RecentCleared {
    pub removed: bool,
}

pub fn recent_clear(env: &Env) -> Result<RecentCleared, OpError> {
    let removed = recent::clear(&env.dirs).map_err(|e| {
        OpError::new(
            ErrorKind::Storage,
            format!("could not clear the recent folder list: {e}"),
        )
    })?;
    Ok(RecentCleared { removed })
}

#[derive(Debug, Clone, Serialize)]
pub struct AppearanceView {
    pub mode: theme::Mode,
    pub accent: Option<String>,
    pub background: Option<String>,
    pub system_accent: Option<String>,
    pub palette: Palette,
    pub warnings: Vec<String>,
}

fn windows_accent() -> Result<Rgb, String> {
    arkguard_winsec::system_accent()
        .map(|[r, g, b]| Rgb(r, g, b))
        .map_err(|e| e.to_string())
}

fn appearance_of(
    choice: Choice,
    dark: bool,
    system_accent: Result<Rgb, String>,
    warnings: Vec<String>,
) -> Result<AppearanceView, OpError> {
    let shown = system_accent.as_ref().ok().map(|c| c.hex());
    let palette = theme::palette(choice, dark, system_accent).map_err(|problems| {
        OpError::new(
            ErrorKind::Refused,
            format!(
                "these colours are hard to read, so they are not used: {} — pick a lighter or darker colour",
                problems.join(" · ")
            ),
        )
    })?;
    let (accent, background) = match choice {
        Choice::Custom { accent, background } => (Some(accent.hex()), Some(background.hex())),
        _ => (None, None),
    };
    Ok(AppearanceView {
        mode: choice.mode(),
        accent,
        background,
        system_accent: shown,
        palette,
        warnings,
    })
}

pub fn appearance_view(env: &Env, dark: bool) -> Result<AppearanceView, OpError> {
    let (choice, warnings) = theme::load(&env.dirs);
    appearance_of(choice, dark, windows_accent(), warnings)
}

pub fn appearance_preview(
    mode: theme::Mode,
    accent: Option<&str>,
    background: Option<&str>,
    dark: bool,
) -> Result<AppearanceView, OpError> {
    let choice = theme::choice_of(mode, accent, background).map_err(input)?;
    appearance_of(choice, dark, windows_accent(), Vec::new())
}

pub fn appearance_save(
    env: &Env,
    mode: theme::Mode,
    accent: Option<&str>,
    background: Option<&str>,
    dark: bool,
) -> Result<AppearanceView, OpError> {
    let choice = theme::choice_of(mode, accent, background).map_err(input)?;
    let view = appearance_of(choice, dark, windows_accent(), Vec::new())?;
    theme::save(&env.dirs, choice).map_err(|e| {
        OpError::new(
            ErrorKind::Storage,
            format!("could not save the program colours: {e}"),
        )
    })?;
    Ok(view)
}

#[derive(Debug, Clone, Serialize)]
pub struct ScanOutcome {
    pub workspace_id: String,
    pub policy_hash: String,
    pub report: ScanReport,
    pub warnings: Vec<String>,
}

pub fn scan(env: &Env, root: &WorkspaceRoot) -> Result<ScanOutcome, OpError> {
    let rules = rules()?;
    let wid = workspace_id(root);
    let mut warnings = Vec::new();
    let (loaded, _) = load_policy(env, &rules, &wid, &mut warnings);
    warnings.extend(loaded.issues.iter().map(|i| i.message()));
    let options = ScanOptions {
        max_file_bytes: loaded.policy.limits.file_max_bytes,
        ..ScanOptions::default()
    };
    let report = scan_workspace(root, rules.secrets, &options);
    let findings: usize = report.findings.iter().map(|f| f.findings.len()).sum();
    env.audit(
        AuditRecord {
            action: "scan".to_owned(),
            target: Some(wid.clone()),
            policy_hash: Some(loaded.hash.clone()),
            rules: rules.versions(),
            result: format!(
                "sensitive={} findings={findings} truncated={}",
                report.sensitive_files.len(),
                report.truncated
            ),
            ..AuditRecord::default()
        },
        &mut warnings,
    );
    Ok(ScanOutcome {
        workspace_id: wid,
        policy_hash: loaded.hash,
        report,
        warnings,
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CheckSource {
    PatchText(String),
    PatchFile(PathBuf),
    SinceSnapshot(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AckInput {
    pub change_set_id: String,
    pub paths: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckInput {
    pub source: CheckSource,
    pub scope: Vec<String>,
    pub ack: Option<AckInput>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum Hint {
    NoScope,
    AcknowledgeCritical {
        change_set_id: String,
        paths: Vec<SafePath>,
    },
}

#[derive(Debug, Clone, Serialize)]
pub struct CheckOutcome {
    pub workspace_id: String,
    pub report: Report,
    pub policy_track: Option<PolicyTrack>,
    pub hints: Vec<Hint>,
    pub warnings: Vec<String>,
}

impl CheckOutcome {
    pub fn color(&self) -> Color {
        self.report.verdict.color
    }
}

pub(crate) struct Evaluation {
    pub(crate) workspace_id: String,
    pub(crate) changes: ChangeSet,
    pub(crate) runs: Vec<CheckRun>,
    pub(crate) verdict: Verdict,
    pub(crate) policy: LoadedPolicy,
    pub(crate) track: Option<PolicyTrack>,
    pub(crate) rules_versions: Vec<String>,
    pub(crate) scope_given: bool,
}

fn ensure_patch_size(size: u64, max: usize) -> Result<(), OpError> {
    if size > max as u64 {
        return Err(input(format!(
            "patch is {size} bytes, over the limit of {max} — split the patch or adjust [limits] patch_max_bytes in the policy"
        )));
    }
    Ok(())
}

fn read_patch_file(path: &Path, max: usize) -> Result<String, OpError> {
    let shown = display_path(path);
    let meta = std::fs::metadata(path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            OpError::new(ErrorKind::NotFound, format!("patch file {shown} not found"))
        } else {
            input(format!("cannot read patch file {shown}: {e}"))
        }
    })?;
    if !meta.is_file() {
        return Err(input(format!("{shown} is not a file")));
    }
    ensure_patch_size(meta.len(), max)?;
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .and_then(|f| f.take(max as u64 + 1).read_to_end(&mut bytes))
        .map_err(|e| input(format!("cannot read patch file {shown}: {e}")))?;
    ensure_patch_size(bytes.len() as u64, max)?;
    match decode(&bytes) {
        Decoded::Text { text, .. } => Ok(text),
        Decoded::Binary => Err(input(format!("{shown} is a binary file, not a patch"))),
        Decoded::InvalidEncoding => Err(input(format!(
            "{shown} is not UTF-8 or UTF-16 with BOM — save the file as UTF-8 and try again"
        ))),
    }
}

fn parse_ack(ack: &AckInput) -> Result<Acknowledgement, OpError> {
    let mut files = BTreeSet::new();
    for p in &ack.paths {
        let path = SafePath::parse(p)
            .map_err(|e| input(format!("confirmed path {p:?} is invalid: {e}")))?;
        files.insert(path);
    }
    Ok(Acknowledgement {
        change_set_id: ack.change_set_id.clone(),
        critical_files: files,
    })
}

pub(crate) fn evaluate(
    env: &Env,
    root: &WorkspaceRoot,
    request: &CheckInput,
    warnings: &mut Vec<String>,
) -> Result<Evaluation, OpError> {
    let rules = rules()?;
    let scope = Scope::parse(&request.scope).map_err(|e| input(e.to_string()))?;
    let ack = request.ack.as_ref().map(parse_ack).transpose()?;
    let wid = workspace_id(root);
    let (loaded, track) = load_policy(env, &rules, &wid, warnings);
    let limits = loaded.policy.limits;
    let changes = match &request.source {
        CheckSource::PatchText(text) => {
            ensure_patch_size(text.len() as u64, limits.patch_max_bytes)?;
            from_patch(root, text, &limits.patch())
        }
        CheckSource::PatchFile(path) => {
            let text = read_patch_file(path, limits.patch_max_bytes)?;
            from_patch(root, &text, &limits.patch())
        }
        CheckSource::SinceSnapshot(id) => {
            let store = SnapshotStore::open(&env.dirs, root)?;
            from_snapshot(&store, root, rules.secrets, id, &SnapshotLimits::default())?
        }
    };
    let decisions = classify(&changes, &scope, rules.critical, rules.secrets);
    let deps = analyze(Some(root), &changes, &loaded.policy.deps_allow, &env.caches);
    let ctx = GuardContext {
        secrets: rules.secrets,
        guards: rules.guards,
        decisions: &decisions,
        critical_rules_version: rules.critical.version,
        blast: limits.blast(),
        deps: &deps,
    };
    let runs = run_guards(&changes, &ctx);
    let verdict = decide(&changes, &runs, &loaded, ack.as_ref());
    Ok(Evaluation {
        workspace_id: wid,
        changes,
        runs,
        verdict,
        policy: loaded,
        track,
        rules_versions: rules.versions(),
        scope_given: !scope.is_empty(),
    })
}

pub(crate) fn color_id(color: Color) -> &'static str {
    match color {
        Color::Green => "green",
        Color::Yellow => "yellow",
        Color::Red => "red",
    }
}

pub(crate) fn record_evaluation(
    env: &Env,
    eval: &Evaluation,
    action: &str,
    warnings: &mut Vec<String>,
) -> bool {
    let audited = env.audit(
        AuditRecord {
            action: action.to_owned(),
            target: Some(eval.workspace_id.clone()),
            input_hash: Some(eval.changes.id.clone()),
            policy_hash: Some(eval.policy.hash.clone()),
            rules: eval.rules_versions.clone(),
            result: color_id(eval.verdict.color).to_owned(),
            detail: Some(format!(
                "files={} reasons={}",
                eval.changes.items.len(),
                eval.verdict.reasons.len()
            )),
        },
        warnings,
    );
    for event in logs::events_from_verdict(&eval.verdict) {
        if let Err(e) = logs::security(&env.dirs, env.channel, &event) {
            warnings.push(format!("could not record the security event: {e}"));
            return false;
        }
    }
    audited
}

fn hints(eval: &Evaluation) -> Vec<Hint> {
    let mut out = Vec::new();
    if !eval.scope_given && !eval.changes.items.is_empty() {
        out.push(Hint::NoScope);
    }
    let critical: BTreeSet<SafePath> = eval
        .verdict
        .reasons
        .iter()
        .filter(|r| {
            r.color == Color::Red
                && r.check.as_deref() == Some("scope")
                && r.rule_id.as_deref() == Some("critical-file")
        })
        .filter_map(|r| r.path.clone())
        .collect();
    if !critical.is_empty() {
        out.push(Hint::AcknowledgeCritical {
            change_set_id: eval.changes.id.clone(),
            paths: critical.into_iter().collect(),
        });
    }
    out
}

pub fn check(
    env: &Env,
    root: &WorkspaceRoot,
    request: &CheckInput,
) -> Result<CheckOutcome, OpError> {
    let mut warnings = Vec::new();
    let eval = evaluate(env, root, request, &mut warnings)?;
    record_evaluation(env, &eval, "check", &mut warnings);
    if journal_exists(&env.dirs, root) {
        warnings.push(
            "an earlier apply/rollback job stopped halfway — the workspace may be partly changed · details and recovery: arkguard snapshot recover (SBX-9)"
                .to_owned(),
        );
    }
    let report = report::build(
        &eval.changes,
        &eval.runs,
        &eval.verdict,
        &eval.policy,
        &ReportOptions::default(),
    );
    let hints = hints(&eval);
    Ok(CheckOutcome {
        workspace_id: eval.workspace_id,
        report,
        policy_track: eval.track,
        hints,
        warnings,
    })
}

#[derive(Debug, Clone, Serialize)]
pub struct DiffOutcome {
    pub workspace_id: String,
    pub diff: DiffView,
    pub warnings: Vec<String>,
}

pub fn diff_view(
    env: &Env,
    root: &WorkspaceRoot,
    request: &CheckInput,
) -> Result<DiffOutcome, OpError> {
    let mut warnings = Vec::new();
    let eval = evaluate(env, root, request, &mut warnings)?;
    let rules = rules()?;
    let diff = view::build(
        &eval.changes,
        &eval.verdict,
        rules.secrets,
        ViewLimits::default(),
    );
    Ok(DiffOutcome {
        workspace_id: eval.workspace_id,
        diff,
        warnings,
    })
}

#[derive(Debug, Clone, Serialize)]
pub struct SavedFile {
    pub path: String,
    pub bytes: usize,
    pub sha256: String,
    pub warnings: Vec<String>,
}

pub(crate) fn write_user_file(
    target: &Path,
    text: &str,
    overwrite: bool,
) -> Result<String, OpError> {
    let shown = display_path(target);
    let written = if overwrite {
        write_atomic(target, text.as_bytes())
    } else {
        write_new(target, text.as_bytes())
    };
    written.map_err(|e| {
        if e.kind() == std::io::ErrorKind::AlreadyExists {
            OpError::new(
                ErrorKind::Refused,
                format!("{shown} already exists — not overwritten · choose another name or ask to overwrite"),
            )
        } else {
            OpError::new(ErrorKind::Storage, format!("cannot write {shown}: {e}"))
        }
    })?;
    Ok(shown)
}

pub fn save_report(
    env: &Env,
    report: &Report,
    format: Format,
    target: &Path,
    overwrite: bool,
) -> Result<SavedFile, OpError> {
    let text = report::render(report, format)
        .map_err(|e| OpError::new(ErrorKind::Internal, format!("cannot build the report: {e}")))?;
    let shown = write_user_file(target, &text, overwrite)?;
    let sha256 = sha256_hex(text.as_bytes());
    let mut warnings = Vec::new();
    env.audit(
        AuditRecord {
            action: "report-saved".to_owned(),
            target: Some(report.change_set.id.clone()),
            input_hash: Some(sha256.clone()),
            policy_hash: Some(report.scope.policy_hash.clone()),
            result: format.extension().to_owned(),
            detail: overwrite.then(|| "overwrite".to_owned()),
            ..AuditRecord::default()
        },
        &mut warnings,
    );
    Ok(SavedFile {
        path: shown,
        bytes: text.len(),
        sha256,
        warnings,
    })
}

#[derive(Debug, Clone, Serialize)]
pub struct SnapshotCreated {
    pub workspace_id: String,
    pub snapshot: HistoryItem,
    pub warnings: Vec<String>,
}

fn check_label(label: &str) -> Result<&str, OpError> {
    let label = label.trim();
    if label.is_empty() {
        return Err(input("empty snapshot label"));
    }
    if label.chars().count() > MAX_LABEL_CHARS {
        return Err(input(format!(
            "snapshot label longer than {MAX_LABEL_CHARS} characters"
        )));
    }
    if label.chars().any(|c| c.is_control() || is_hidden_char(c)) {
        return Err(input(
            "the snapshot label contains control or hidden characters",
        ));
    }
    Ok(label)
}

#[derive(Debug, Clone, Serialize)]
pub struct SnapshotPlanView {
    pub workspace_id: String,
    pub plan: CreatePlan,
}

pub fn snapshot_plan(
    _env: &Env,
    root: &WorkspaceRoot,
    label: &str,
) -> Result<SnapshotPlanView, OpError> {
    let label = check_label(label)?;
    let rules = rules()?;
    let plan = plan_create(root, rules.secrets, label, &SnapshotLimits::default())?;
    Ok(SnapshotPlanView {
        workspace_id: workspace_id(root),
        plan,
    })
}

pub fn snapshot_create(
    env: &Env,
    root: &WorkspaceRoot,
    label: &str,
    confirm_id: &str,
) -> Result<SnapshotCreated, OpError> {
    crate::ws_link::refuse_if_shared(env, root)?;
    let label = check_label(label)?;
    let rules = rules()?;
    let store = SnapshotStore::open(&env.dirs, root)?;
    let item = store
        .create_confirmed(
            root,
            rules.secrets,
            label,
            &SnapshotLimits::default(),
            &Confirmation::for_plan_id(confirm_id),
        )
        .map_err(|e| match e {
            SnapshotError::PlanChanged => OpError::new(
                ErrorKind::Changed,
                "the list of files the snapshot would keep/skip changed after the preview (or the label differs) — look at the preview again and confirm once more",
            ),
            other => other.into(),
        })?;
    let mut warnings = Vec::new();
    if item.truncated {
        warnings.push(
            "the workspace walk was incomplete (over the limit) — this snapshot could not be used to roll back · choose a smaller folder"
                .to_owned(),
        );
    }
    env.audit(
        AuditRecord {
            action: "snapshot-create".to_owned(),
            target: Some(store.workspace_id().to_owned()),
            input_hash: Some(item.id.clone()),
            rules: vec![format!("secrets={}", rules.secrets.version)],
            result: "created".to_owned(),
            detail: Some(format!(
                "files={} excluded={} truncated={}",
                item.files, item.excluded, item.truncated
            )),
            ..AuditRecord::default()
        },
        &mut warnings,
    );
    warnings.extend(ws_link::remember_origin(env, root));
    Ok(SnapshotCreated {
        workspace_id: store.workspace_id().to_owned(),
        snapshot: item,
        warnings,
    })
}

#[derive(Debug, Clone, Serialize)]
pub struct SnapshotList {
    pub workspace_id: String,
    pub snapshots: Vec<HistoryItem>,
    pub incomplete: Vec<IncompleteSnapshot>,
    pub interrupted: Option<Journal>,
}

pub fn snapshot_list(env: &Env, root: &WorkspaceRoot) -> Result<SnapshotList, OpError> {
    let store = SnapshotStore::open(&env.dirs, root)?;
    Ok(SnapshotList {
        workspace_id: store.workspace_id().to_owned(),
        snapshots: store.history()?,
        incomplete: store.incomplete()?,
        interrupted: store.journal()?,
    })
}

#[derive(Debug, Clone, Serialize)]
pub struct VerifyView {
    pub workspace_id: String,
    pub report: VerifyReport,
}

pub fn snapshot_verify(
    env: &Env,
    root: &WorkspaceRoot,
    id: Option<&str>,
) -> Result<VerifyView, OpError> {
    let store = SnapshotStore::open(&env.dirs, root)?;
    Ok(VerifyView {
        workspace_id: store.workspace_id().to_owned(),
        report: store.verify(id)?,
    })
}

#[derive(Debug, Clone, Serialize)]
pub struct ExportView {
    pub workspace_id: String,
    pub plan: ExportPlan,
}

pub fn snapshot_export_plan(
    env: &Env,
    root: &WorkspaceRoot,
    id: &str,
    out: &Path,
) -> Result<ExportView, OpError> {
    let store = SnapshotStore::open(&env.dirs, root)?;
    Ok(ExportView {
        workspace_id: store.workspace_id().to_owned(),
        plan: store.plan_export(root, &env.dirs, id, out)?,
    })
}

#[derive(Debug, Clone, Serialize)]
pub struct ExportDone {
    pub workspace_id: String,
    pub outcome: ExportOutcome,
    pub warnings: Vec<String>,
}

pub fn snapshot_export(
    env: &Env,
    root: &WorkspaceRoot,
    id: &str,
    out: &Path,
    confirm_id: &str,
) -> Result<ExportDone, OpError> {
    let store = SnapshotStore::open(&env.dirs, root)?;
    let ready = store.prepare_export(
        root,
        &env.dirs,
        id,
        out,
        &Confirmation::for_plan_id(confirm_id),
    )?;
    let base = AuditRecord {
        action: "snapshot-export".to_owned(),
        target: Some(store.workspace_id().to_owned()),
        input_hash: Some(ready.plan().id.clone()),
        result: "starting".to_owned(),
        detail: Some(format!(
            "snapshot={} files={} out={}",
            id,
            ready.plan().files,
            ready.plan().out
        )),
        ..AuditRecord::default()
    };
    logs::audit(&env.dirs, env.channel, &base).map_err(audit_before_write)?;
    let outcome = store.write_export(ready);
    let mut warnings = Vec::new();
    env.audit(
        AuditRecord {
            action: "snapshot-export-done".to_owned(),
            result: if outcome.failure.is_none() {
                "exported"
            } else {
                "partial"
            }
            .to_owned(),
            detail: Some(format!("written={}", outcome.written)),
            ..base
        },
        &mut warnings,
    );
    Ok(ExportDone {
        workspace_id: store.workspace_id().to_owned(),
        outcome,
        warnings,
    })
}

#[derive(Debug, Clone, Serialize)]
pub struct RecoverView {
    pub workspace_id: String,
    pub plan: RecoverPlan,
}

pub fn snapshot_recover_plan(env: &Env, root: &WorkspaceRoot) -> Result<RecoverView, OpError> {
    let store = SnapshotStore::open(&env.dirs, root)?;
    Ok(RecoverView {
        workspace_id: store.workspace_id().to_owned(),
        plan: store.plan_recover()?,
    })
}

#[derive(Debug, Clone, Serialize)]
pub struct RecoverDone {
    pub workspace_id: String,
    pub outcome: RecoverOutcome,
    pub warnings: Vec<String>,
}

pub fn snapshot_recover(
    env: &Env,
    root: &WorkspaceRoot,
    confirm_id: &str,
) -> Result<RecoverDone, OpError> {
    crate::ws_link::refuse_if_shared(env, root)?;
    let store = SnapshotStore::open(&env.dirs, root)?;
    let base = AuditRecord {
        action: "snapshot-recover".to_owned(),
        target: Some(store.workspace_id().to_owned()),
        input_hash: Some(confirm_id.to_owned()),
        result: "starting".to_owned(),
        ..AuditRecord::default()
    };
    logs::audit(&env.dirs, env.channel, &base).map_err(audit_before_write)?;
    let mut warnings = Vec::new();
    let result = store.execute_recover(&Confirmation::for_plan_id(confirm_id));
    let (result_id, detail) = match &result {
        Ok(o) => (
            "recovered",
            format!(
                "readded={} removed={} blobs_removed={} journal_cleared={}",
                o.readded, o.removed, o.blobs_removed, o.journal_cleared
            ),
        ),
        Err(e) => ("refused", e.to_string()),
    };
    env.audit(
        AuditRecord {
            action: "snapshot-recover-done".to_owned(),
            result: result_id.to_owned(),
            detail: Some(detail),
            ..base
        },
        &mut warnings,
    );
    Ok(RecoverDone {
        workspace_id: store.workspace_id().to_owned(),
        outcome: result?,
        warnings,
    })
}

#[derive(Debug, Clone, Serialize)]
pub struct SnapshotDetail {
    pub workspace_id: String,
    pub manifest: Manifest,
}

pub fn snapshot_show(env: &Env, root: &WorkspaceRoot, id: &str) -> Result<SnapshotDetail, OpError> {
    let store = SnapshotStore::open(&env.dirs, root)?;
    Ok(SnapshotDetail {
        workspace_id: store.workspace_id().to_owned(),
        manifest: store.load(id)?,
    })
}

#[derive(Debug, Clone, Serialize)]
pub struct DistView {
    pub folder: String,
    pub key_source: String,
    pub key_file_fingerprint: Option<String>,
    pub report: distribution::DistReport,
}

#[derive(Debug, Clone, Serialize)]
pub struct LogVerifyView {
    pub ok: bool,
    pub reports: Vec<logs::ChainReport>,
    pub anchored_by_windows: bool,
    pub anchor_failures: Vec<String>,
}

pub fn verify_logs(env: &Env, kind: Option<logs::ChainKind>) -> Result<LogVerifyView, OpError> {
    use logs::ChainKind::{Agent, Audit, Security};
    let kinds = kind.map_or(vec![Audit, Security, Agent], |k| vec![k]);
    let reports = kinds
        .into_iter()
        .map(|k| logs::verify(&env.dirs, k))
        .collect::<Result<Vec<_>, _>>()?;
    let mut anchor_failures = Vec::new();
    for r in reports
        .iter()
        .filter(|r| r.broken.is_none() && r.entries > 0)
    {
        if r.covered_to < r.last_seq
            && let Err(e) = crate::log_anchor::write(&env.dirs, r.kind, r.last_seq, &r.last_hash)
        {
            anchor_failures.push(format!("{}: {e}", r.kind.prefix()));
        }
    }
    Ok(LogVerifyView {
        ok: reports
            .iter()
            .all(|r| r.broken.is_none() && r.anchors_unread.is_none()),
        reports,
        anchored_by_windows: env.dirs.os_anchors,
        anchor_failures,
    })
}

const MAX_PUBLIC_KEY_FILE: u64 = 16 * 1024;

pub fn verify_distribution(
    _env: &Env,
    folder: &Path,
    key_file: Option<&Path>,
) -> Result<DistView, OpError> {
    let dist_error = |e: distribution::DistError| match e {
        distribution::DistError::Input { .. } => input(e.to_string()),
        distribution::DistError::Keys { .. } => OpError::new(ErrorKind::Internal, e.to_string()),
    };
    let embedded =
        distribution::embedded_keys(distribution::KeyPurpose::Release).map_err(dist_error)?;
    let (store, key_source, key_file_fingerprint) = match key_file {
        Some(path) => {
            let canonical = |p: &Path| {
                std::fs::canonicalize(p)
                    .map_err(|e| input(format!("cannot open {}: {e}", display_path(p))))
            };
            let as_written = |p: &Path| {
                std::path::absolute(p)
                    .map(|a| PathBuf::from(a.to_string_lossy().to_lowercase()))
                    .map_err(|e| input(format!("cannot open {}: {e}", display_path(p))))
            };
            if canonical(path)?.starts_with(canonical(folder)?)
                || as_written(path)?.starts_with(as_written(folder)?)
            {
                return Err(OpError::new(
                    ErrorKind::Refused,
                    "the key file is inside the folder being checked — whoever can edit the kit can also swap the key, so it cannot certify itself · use the .pub.pem you got from the publisher through another channel (kept outside this folder)",
                ));
            }
            let bytes = distribution::read_bounded(path, MAX_PUBLIC_KEY_FILE)
                .map_err(|e| input(format!("cannot read the key file: {e}")))?;
            let text = String::from_utf8(bytes)
                .map_err(|_| input("the key file is not UTF-8 text".to_owned()))?;
            let key = signing::PublicKey::parse_pem(&text).map_err(|e| input(e.to_string()))?;
            let fingerprint = key.fingerprint();
            let source = format!("file {} ({fingerprint})", display_path(path));
            (
                distribution::TrustStore {
                    trusted: vec![key],
                    revoked: embedded.revoked.clone(),
                },
                source,
                Some(fingerprint),
            )
        }
        None => {
            let source = format!(
                "keys embedded in the program ({} key(s))",
                embedded.trusted.len()
            );
            (embedded, source, None)
        }
    };
    let report = distribution::verify_folder(folder, &store).map_err(dist_error)?;
    Ok(DistView {
        folder: display_path(folder),
        key_source,
        key_file_fingerprint,
        report,
    })
}

#[derive(Debug, Clone, Serialize)]
pub struct LicenseView {
    pub license: license::LicenseInfo,
    pub status: license::LicenseStatus,
    pub text: &'static str,
}

pub fn license_view(env: &Env) -> LicenseView {
    LicenseView {
        license: license::info(),
        status: license::status(&env.dirs),
        text: license::text(),
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct LicenseAccepted {
    pub acceptance: license::Acceptance,
    pub warnings: Vec<String>,
}

pub fn license_accept(env: &Env, code: &str) -> Result<LicenseAccepted, OpError> {
    accept_terms(env, code, "accepted with its code")
}

pub(crate) fn license_accept_in_window(env: &Env) -> Result<LicenseAccepted, OpError> {
    accept_terms(
        env,
        &license::info().accept_code,
        "accepted in the ArkadianGuard window, where Accept turns on only after the end of the text was on screen",
    )
}

fn accept_terms(env: &Env, code: &str, how: &str) -> Result<LicenseAccepted, OpError> {
    let acceptance = license::accept(&env.dirs, code).map_err(|e| match e {
        license::LicenseError::WrongCode => OpError::new(ErrorKind::Input, e.to_string()),
        license::LicenseError::Io { .. } => OpError::new(ErrorKind::Storage, e.to_string()),
    })?;
    let mut warnings = Vec::new();
    env.audit(
        AuditRecord {
            action: "license-accept".to_owned(),
            input_hash: Some(acceptance.sha256.clone()),
            result: "accepted".to_owned(),
            detail: Some(format!(
                "{} {} · {how}",
                acceptance.license, acceptance.version
            )),
            ..AuditRecord::default()
        },
        &mut warnings,
    );
    setup::forget_sessions(env);
    Ok(LicenseAccepted {
        acceptance,
        warnings,
    })
}

pub const PLATFORM_REFUSAL: &str = "ArkadianGuard's program runs on Windows only for now — on macOS and Linux use the browser extension or the VS Code extension's in-editor scan, which work without this program";

pub fn platform_refusal(is_windows: bool) -> Option<OpError> {
    (!is_windows).then(|| OpError::new(ErrorKind::Platform, PLATFORM_REFUSAL))
}

pub(crate) fn terms_problem(status: &license::LicenseStatus) -> String {
    match status {
        license::LicenseStatus::Accepted { .. } => "accepted".to_owned(),
        license::LicenseStatus::NotAccepted => "not accepted yet".to_owned(),
        license::LicenseStatus::Changed { previous_version } => {
            format!("the text changed from the version accepted before ({previous_version})")
        }
        license::LicenseStatus::Unreadable { detail } => {
            format!("cannot read the acceptance record ({detail})")
        }
    }
}

pub fn require_license(env: &Env) -> Result<(), OpError> {
    let status = license::status(&env.dirs);
    if status.accepted() {
        return Ok(());
    }
    let why = terms_problem(&status);
    let how = match env.channel {
        Channel::Cli => "arkguard license",
        Channel::Gui => "the \"Terms of Use\" page of the screen",
    };
    Err(OpError::new(
        ErrorKind::Terms,
        format!("Terms of Use: {why} — read and accept them before use: {how}"),
    ))
}

#[derive(Debug, Clone, Serialize)]
pub struct Floor {
    pub id: String,
    pub text: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct PolicyView {
    pub workspace_id: Option<String>,
    pub loaded: LoadedPolicy,
    pub issues: Vec<String>,
    pub floors: Vec<Floor>,
    pub user_file: String,
    pub workspace_file: Option<String>,
    pub home_overridden: bool,
}

pub fn policy_show(env: &Env, root: Option<&WorkspaceRoot>) -> Result<PolicyView, OpError> {
    let rules = rules()?;
    let wid = root.map(workspace_id);
    let loaded = policy::load(&env.dirs, wid.as_deref(), &rules.catalog());
    let workspace_file = wid
        .as_deref()
        .and_then(|id| policy::workspace_policy_path(&env.dirs, id))
        .map(|p| display_path(&p));
    Ok(PolicyView {
        workspace_id: wid,
        issues: loaded.issues.iter().map(|i| i.message()).collect(),
        loaded,
        floors: FLOORS
            .iter()
            .map(|(id, text)| Floor {
                id: (*id).to_owned(),
                text: (*text).to_owned(),
            })
            .collect(),
        user_file: display_path(&policy::user_policy_path(&env.dirs)),
        workspace_file,
        home_overridden: env.dirs.overridden,
    })
}

#[derive(Debug, Clone, Serialize)]
pub struct PolicyCheck {
    pub accepted: bool,
    pub file_sha256: Option<String>,
    pub issues: Vec<String>,
    pub reductions: Vec<Reduction>,
    pub hash: String,
}

pub fn policy_check(file: &Path) -> Result<PolicyCheck, OpError> {
    let rules = rules()?;
    let source = policy::read_layer(file);
    if source == LayerSource::Absent {
        return Err(OpError::new(
            ErrorKind::NotFound,
            format!("policy file {} not found", display_path(file)),
        ));
    }
    let loaded = policy::resolve(&[(LayerKind::User, source)], &rules.catalog());
    let layer = loaded.layers.iter().find(|l| l.layer == LayerKind::User);
    Ok(PolicyCheck {
        accepted: layer.is_some_and(|l| l.status == LayerStatus::Applied),
        file_sha256: layer.and_then(|l| l.sha256.clone()),
        issues: loaded.issues.iter().map(|i| i.message()).collect(),
        reductions: loaded.reductions,
        hash: loaded.hash,
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::logs::ChainKind;
    use std::fs;

    pub(crate) fn fixtures() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures")
    }

    pub(crate) fn copy_dir(from: &Path, to: &Path) {
        for entry in fs::read_dir(from).unwrap() {
            let entry = entry.unwrap();
            let target = to.join(entry.file_name());
            if entry.path().is_dir() {
                fs::create_dir_all(&target).unwrap();
                copy_dir(&entry.path(), &target);
            } else {
                fs::copy(entry.path(), &target).unwrap();
            }
        }
    }

    pub(crate) struct Setup {
        pub(crate) ws: tempfile::TempDir,
        pub(crate) _home: tempfile::TempDir,
        pub(crate) env: Env,
        pub(crate) root: WorkspaceRoot,
    }

    pub(crate) fn setup() -> Setup {
        let ws = tempfile::tempdir().unwrap();
        copy_dir(&fixtures().join("basic-repo"), ws.path());
        let home = tempfile::tempdir().unwrap();
        let env = Env {
            dirs: AppDirs::under(home.path()),
            channel: Channel::Cli,
            caches: CacheDirs::default(),
        };
        let root = open_workspace(&env, ws.path()).unwrap();
        Setup {
            ws,
            _home: home,
            env,
            root,
        }
    }

    pub(crate) fn patch_input(name: &str, scope: &[&str]) -> CheckInput {
        CheckInput {
            source: CheckSource::PatchFile(fixtures().join("patches").join(name)),
            scope: scope.iter().map(|s| (*s).to_owned()).collect(),
            ack: None,
        }
    }

    const AGENTS_PATCH: &str =
        "--- a/AGENTS.md\n+++ b/AGENTS.md\n@@ -1,2 +1,2 @@\n # Notes\n-use tabs\n+use spaces\n";

    #[test]
    fn plat_1_only_windows_runs_the_program() {
        assert_eq!(platform_refusal(true), None);
        let refused = platform_refusal(false).unwrap();
        assert_eq!(refused.kind, ErrorKind::Platform);
        assert_eq!(refused.message, PLATFORM_REFUSAL);
        let body: serde_json::Value = serde_json::from_str(&error_json(&refused)).unwrap();
        assert_eq!(body["error"]["kind"], "platform");
        assert_eq!(body["error"]["message"], PLATFORM_REFUSAL);
    }

    #[test]
    fn rel_7_terms_not_accepted_has_its_own_error_kind() {
        let s = setup();
        let e = require_license(&s.env).unwrap_err();
        assert_eq!(e.kind, ErrorKind::Terms);
        assert_eq!(
            e.message,
            "Terms of Use: not accepted yet — read and accept them before use: arkguard license"
        );
        let body: serde_json::Value = serde_json::from_str(&error_json(&e)).unwrap();
        assert_eq!(body["error"]["kind"], "terms");
        assert_eq!(body["error"]["message"], e.message.as_str());
        license::accept(&s.env.dirs, &license::info().accept_code).unwrap();
        assert_eq!(require_license(&s.env), Ok(()));
    }

    #[test]
    fn gate_7_check_clean_patch_is_green_and_logged() {
        let s = setup();
        let out = check(&s.env, &s.root, &patch_input("01-clean.diff", &["src/**"])).unwrap();
        assert_eq!(
            out.color(),
            Color::Green,
            "{:#?}",
            out.report.verdict.reasons
        );
        assert!(out.hints.is_empty() && out.warnings.is_empty(), "{out:?}");
        let audit = logs::verify(&s.env.dirs, ChainKind::Audit).unwrap();
        assert!(audit.broken.is_none() && audit.entries >= 2, "{audit:?}");
    }

    #[test]
    fn dat_1_check_secret_patch_is_red_without_secret_in_output() {
        let s = setup();
        let out = check(&s.env, &s.root, &patch_input("03-secret.diff", &["src/**"])).unwrap();
        assert_eq!(out.color(), Color::Red);
        let json = serde_json::to_string(&out).unwrap();
        assert!(!json.contains("ARKGUARDFAKE"), "{json}");
        let security = logs::verify(&s.env.dirs, ChainKind::Security).unwrap();
        assert!(security.entries >= 1 && security.broken.is_none());
        let logs_text: String = fs::read_dir(&s.env.dirs.logs)
            .unwrap()
            .map(|e| fs::read_to_string(e.unwrap().path()).unwrap_or_default())
            .collect();
        assert!(!logs_text.contains("ARKGUARDFAKE"));
    }

    #[test]
    fn tst_3_lone_cr_does_not_hide_an_added_secret() {
        let s = setup();
        fs::write(s.ws.path().join("src/notes.txt"), "a\rb\nc\n").unwrap();
        let patch = "--- a/src/notes.txt\n+++ b/src/notes.txt\n@@ -1,2 +1,3 @@\n a\rb\n c\n+TOKEN = \"ghp_ARKGUARDFAKE000000000000000000000000\"\n";
        let req = CheckInput {
            source: CheckSource::PatchText(patch.to_owned()),
            scope: vec!["src/**".to_owned()],
            ack: None,
        };
        let out = check(&s.env, &s.root, &req).unwrap();
        assert_eq!(out.color(), Color::Red);
        assert!(
            out.report
                .verdict
                .reasons
                .iter()
                .any(|r| { r.rule_id.as_deref() == Some("github-token") && r.line == Some(3) }),
            "{:#?}",
            out.report.verdict.reasons
        );
    }

    #[test]
    fn ux_8_appearance_save_refuses_unreadable_colours_without_writing() {
        let s = setup();
        let saved = s.env.dirs.config.join("appearance.json");
        let err = appearance_save(
            &s.env,
            theme::Mode::Custom,
            Some("#303030"),
            Some("#202020"),
            true,
        )
        .unwrap_err();
        assert_eq!(err.kind, ErrorKind::Refused);
        assert!(err.message.contains("#303030"), "{err}");
        assert!(!saved.exists(), "a refused choice must not be written");
        let err =
            appearance_save(&s.env, theme::Mode::Brand, Some("#ffffff"), None, true).unwrap_err();
        assert_eq!(err.kind, ErrorKind::Input);
        let view = appearance_save(
            &s.env,
            theme::Mode::Custom,
            Some("245, 158, 11"),
            Some("#101018"),
            false,
        )
        .unwrap();
        assert_eq!(view.accent.as_deref(), Some("#f59e0b"));
        assert!(saved.is_file());
        let view = appearance_view(&s.env, true).unwrap();
        assert_eq!(view.mode, theme::Mode::Custom);
        assert_eq!(view.palette.vars["--bg"], "#101018");
        assert!(view.warnings.is_empty());
    }

    #[test]
    fn io_2_recent_open_rechecks_the_path_every_time() {
        let s = setup();
        let parent = tempfile::tempdir().unwrap();
        let folder = parent.path().join("w");
        fs::create_dir(&folder).unwrap();
        let root = open_workspace(&s.env, &folder).unwrap();
        assert!(recent_add(&s.env, &root).is_empty());
        let id = recent_list(&s.env).items[0].id.clone();
        assert_eq!(recent_open(&s.env, &id).unwrap(), root);
        fs::remove_dir(&folder).unwrap();
        assert_eq!(
            recent_open(&s.env, &id).unwrap_err().kind,
            ErrorKind::NotFound
        );
        let outside = tempfile::tempdir().unwrap();
        let ok = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(&folder)
            .arg(outside.path())
            .stdout(std::process::Stdio::null())
            .status()
            .unwrap()
            .success();
        assert!(ok, "mklink /J failed");
        let err = recent_open(&s.env, &id).unwrap_err();
        assert_eq!(err.kind, ErrorKind::Input, "{err:?}");
        assert_eq!(
            recent_open(&s.env, "XYZ").unwrap_err().kind,
            ErrorKind::Input
        );
        assert!(recent_clear(&s.env).unwrap().removed);
        assert_eq!(
            recent_open(&s.env, &id).unwrap_err().kind,
            ErrorKind::NotFound
        );
    }

    #[test]
    fn scp_1_no_scope_is_red_with_hint() {
        let s = setup();
        let out = check(&s.env, &s.root, &patch_input("01-clean.diff", &[])).unwrap();
        assert_eq!(out.color(), Color::Red);
        assert!(out.hints.contains(&Hint::NoScope), "{:?}", out.hints);
    }

    #[test]
    fn scp_3_critical_file_needs_ack_bound_to_change_set() {
        let s = setup();
        fs::write(s.ws.path().join("AGENTS.md"), "# Notes\nuse tabs\n").unwrap();
        let mut req = CheckInput {
            source: CheckSource::PatchText(AGENTS_PATCH.to_owned()),
            scope: vec!["AGENTS.md".to_owned()],
            ack: None,
        };
        let first = check(&s.env, &s.root, &req).unwrap();
        assert_eq!(first.color(), Color::Red);
        let Some(Hint::AcknowledgeCritical {
            change_set_id,
            paths,
        }) = first.hints.first().cloned()
        else {
            panic!("there must be a hint to confirm: {:?}", first.hints);
        };
        assert_eq!(paths, vec![SafePath::parse("AGENTS.md").unwrap()]);
        req.ack = Some(AckInput {
            change_set_id: "0000".to_owned(),
            paths: vec!["AGENTS.md".to_owned()],
        });
        assert_eq!(check(&s.env, &s.root, &req).unwrap().color(), Color::Red);
        req.ack = Some(AckInput {
            change_set_id,
            paths: vec!["AGENTS.md".to_owned()],
        });
        let acked = check(&s.env, &s.root, &req).unwrap();
        assert_eq!(
            acked.color(),
            Color::Yellow,
            "{:#?}",
            acked.report.verdict.reasons
        );
        assert!(acked.hints.is_empty());
    }

    #[test]
    fn io_2_bad_inputs_are_typed_errors() {
        let s = setup();
        let mut req = patch_input("01-clean.diff", &["/abs/**"]);
        assert_eq!(
            check(&s.env, &s.root, &req).unwrap_err().kind,
            ErrorKind::Input
        );
        req.scope = vec!["src/**".to_owned()];
        req.ack = Some(AckInput {
            change_set_id: "x".to_owned(),
            paths: vec!["../x".to_owned()],
        });
        assert_eq!(
            check(&s.env, &s.root, &req).unwrap_err().kind,
            ErrorKind::Input
        );
        req.ack = None;
        req.source = CheckSource::PatchFile(s.ws.path().join("missing.diff"));
        assert_eq!(
            check(&s.env, &s.root, &req).unwrap_err().kind,
            ErrorKind::NotFound
        );
        fs::write(s.ws.path().join("bin.diff"), b"\0\0\0\x01").unwrap();
        req.source = CheckSource::PatchFile(s.ws.path().join("bin.diff"));
        assert_eq!(
            check(&s.env, &s.root, &req).unwrap_err().kind,
            ErrorKind::Input
        );
        fs::write(s.ws.path().join("tis.diff"), b"--- a/x\n\xc1\xd2\n").unwrap();
        req.source = CheckSource::PatchFile(s.ws.path().join("tis.diff"));
        assert_eq!(
            check(&s.env, &s.root, &req).unwrap_err().kind,
            ErrorKind::Input
        );
        req.source = CheckSource::SinceSnapshot("0123456789abcdef".to_owned());
        assert_eq!(
            check(&s.env, &s.root, &req).unwrap_err().kind,
            ErrorKind::NotFound
        );
        assert_eq!(
            open_workspace(&s.env, &s.ws.path().join("nope"))
                .unwrap_err()
                .kind,
            ErrorKind::NotFound
        );
    }

    #[test]
    fn io_2_patch_over_policy_limit_is_rejected_before_parsing() {
        let s = setup();
        fs::create_dir_all(&s.env.dirs.config).unwrap();
        fs::write(
            s.env.dirs.config.join("policy.toml"),
            "version = 1\n[limits]\npatch_max_bytes = 1024\n",
        )
        .unwrap();
        let big = "x".repeat(2048);
        let req = CheckInput {
            source: CheckSource::PatchText(big.clone()),
            scope: vec!["src/**".to_owned()],
            ack: None,
        };
        assert_eq!(
            check(&s.env, &s.root, &req).unwrap_err().kind,
            ErrorKind::Input
        );
        fs::write(s.ws.path().join("big.diff"), big).unwrap();
        let req = CheckInput {
            source: CheckSource::PatchFile(s.ws.path().join("big.diff")),
            ..req
        };
        assert_eq!(
            check(&s.env, &s.root, &req).unwrap_err().kind,
            ErrorKind::Input
        );
    }

    pub(crate) fn snap(s: &Setup, label: &str) -> SnapshotCreated {
        let preview = snapshot_plan(&s.env, &s.root, label).unwrap();
        snapshot_create(&s.env, &s.root, label, &preview.plan.id).unwrap()
    }

    #[test]
    fn sbx_7_snapshot_create_needs_the_previewed_list() {
        let s = setup();
        fs::write(s.ws.path().join(".env"), "X=1\n").unwrap();
        let label = "before AI edits";
        let preview = snapshot_plan(&s.env, &s.root, label).unwrap();
        let skipped: Vec<&str> = preview
            .plan
            .summary
            .skipped
            .iter()
            .map(|x| x.path.as_str())
            .collect();
        assert_eq!(skipped, [".env"]);
        assert_eq!(preview.plan.summary.files, preview.plan.keep.len());
        assert!(
            preview
                .plan
                .keep
                .iter()
                .any(|k| k.path.as_str() == "src/app.py")
        );
        assert!(
            !s.env.dirs.vault.exists(),
            "the preview must not open/create the vault"
        );

        let wrong = snapshot_create(&s.env, &s.root, label, "0000000000000000").unwrap_err();
        assert_eq!(wrong.kind, ErrorKind::Changed);
        let other_label = snapshot_create(&s.env, &s.root, "another label", &preview.plan.id);
        assert_eq!(other_label.unwrap_err().kind, ErrorKind::Changed);
        let app = s.ws.path().join("src").join("app.py");
        let original = fs::read_to_string(&app).unwrap();
        fs::write(&app, format!("{original}\nKEY = 'AKIAARKGUARDFAKE0001'\n")).unwrap();
        let changed = snapshot_create(&s.env, &s.root, label, &preview.plan.id).unwrap_err();
        assert_eq!(changed.kind, ErrorKind::Changed);
        assert!(snapshot_list(&s.env, &s.root).unwrap().snapshots.is_empty());

        fs::write(&app, format!("{original}\nprint('edited')\n")).unwrap();
        let created = snapshot_create(&s.env, &s.root, label, &preview.plan.id).unwrap();
        assert_eq!(
            (created.snapshot.files, created.snapshot.excluded),
            (preview.plan.keep.len(), 1)
        );
        assert_eq!(snapshot_list(&s.env, &s.root).unwrap().snapshots.len(), 1);
    }

    #[test]
    fn sbx_2_check_since_snapshot_sees_workspace_edits() {
        let s = setup();
        let created = snap(&s, "before AI edits");
        assert!(created.warnings.is_empty(), "{:?}", created.warnings);
        let app = s.ws.path().join("src").join("app.py");
        let text = fs::read_to_string(&app).unwrap();
        fs::write(&app, format!("{text}\nprint('added')\n")).unwrap();
        let req = CheckInput {
            source: CheckSource::SinceSnapshot(created.snapshot.id.clone()),
            scope: vec!["src/**".to_owned()],
            ack: None,
        };
        let out = check(&s.env, &s.root, &req).unwrap();
        assert_eq!(out.report.change_set.files, 1);
        let list = snapshot_list(&s.env, &s.root).unwrap();
        assert_eq!(list.snapshots.len(), 1);
        let shown = snapshot_show(&s.env, &s.root, &created.snapshot.id).unwrap();
        assert!(
            shown
                .manifest
                .entries
                .iter()
                .any(|e| e.path.as_str() == "src/app.py")
        );
    }

    #[test]
    fn sbx_7_check_since_snapshot_on_a_file_with_a_secret() {
        let s = setup();
        let cfg = s.ws.path().join("src").join("client.py");
        let line = "TOKEN = 'ghp_ARKGUARDFAKE000000000000000000000000'\n";
        fs::write(&cfg, line).unwrap();
        let created = snap(&s, "before AI edits");
        let req = CheckInput {
            source: CheckSource::SinceSnapshot(created.snapshot.id.clone()),
            scope: vec!["src/**".to_owned()],
            ack: None,
        };
        fs::write(&cfg, format!("{line}DEBUG = True\n")).unwrap();
        let red = check(&s.env, &s.root, &req).unwrap();
        assert_eq!(red.color(), Color::Red, "{:#?}", red.report.verdict.reasons);
        fs::write(&cfg, "import os\nTOKEN = os.environ['TOKEN']\n").unwrap();
        let yellow = check(&s.env, &s.root, &req).unwrap();
        let reasons = &yellow.report.verdict.reasons;
        assert_eq!(yellow.color(), Color::Yellow, "{reasons:#?}");
        assert!(
            reasons
                .iter()
                .any(|r| r.rule_id.as_deref() == Some("old-content-withheld")),
            "{reasons:#?}"
        );
    }

    #[test]
    fn snapshot_label_is_validated() {
        let s = setup();
        let long = "\u{0E01}".repeat(MAX_LABEL_CHARS + 1);
        for bad in ["", "   ", "a\u{202E}b", "a\nb", long.as_str()] {
            assert_eq!(
                snapshot_plan(&s.env, &s.root, bad).unwrap_err().kind,
                ErrorKind::Input,
                "{bad:?}"
            );
            assert_eq!(
                snapshot_create(&s.env, &s.root, bad, "0000000000000000")
                    .unwrap_err()
                    .kind,
                ErrorKind::Input,
                "{bad:?}"
            );
        }
    }

    #[test]
    fn dev_2_audit_failure_is_a_warning_not_silence() {
        let s = setup();
        fs::create_dir_all(s.env.dirs.logs.parent().unwrap()).unwrap();
        fs::write(&s.env.dirs.logs, "not a folder").unwrap();
        let out = check(&s.env, &s.root, &patch_input("01-clean.diff", &["src/**"])).unwrap();
        assert!(!out.warnings.is_empty());
        assert!(
            out.warnings.iter().any(|w| w.contains("audit")),
            "{:?}",
            out.warnings
        );
    }

    #[test]
    fn pol_5_policy_change_is_tracked_between_checks() {
        let s = setup();
        let first = check(&s.env, &s.root, &patch_input("01-clean.diff", &["src/**"])).unwrap();
        assert_eq!(first.policy_track, Some(PolicyTrack::Baseline));
        fs::create_dir_all(&s.env.dirs.config).unwrap();
        fs::write(
            s.env.dirs.config.join("policy.toml"),
            "version = 1\n[limits]\nblast_max_files = 5\n",
        )
        .unwrap();
        let second = check(&s.env, &s.root, &patch_input("01-clean.diff", &["src/**"])).unwrap();
        assert!(matches!(
            second.policy_track,
            Some(PolicyTrack::Changed { .. })
        ));
    }

    #[test]
    fn report_is_saved_without_overwriting() {
        let s = setup();
        let out = check(&s.env, &s.root, &patch_input("03-secret.diff", &["src/**"])).unwrap();
        let target = s._home.path().join("r.html");
        let saved = save_report(&s.env, &out.report, Format::Html, &target, false).unwrap();
        assert!(saved.bytes > 0 && saved.warnings.is_empty());
        let err = save_report(&s.env, &out.report, Format::Markdown, &target, false).unwrap_err();
        assert_eq!(err.kind, ErrorKind::Refused);
        assert!(fs::read_to_string(&target).unwrap().starts_with("<!"));
        save_report(&s.env, &out.report, Format::Markdown, &target, true).unwrap();
        assert!(
            !fs::read_to_string(&target)
                .unwrap()
                .contains("ARKGUARDFAKE")
        );
    }

    #[test]
    fn pol_3_policy_check_reports_rejected_and_unknown_keys() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("p.toml");
        fs::write(
            &file,
            "version = 1\n[limits]\nblast_max_files = 50\nzzz = 1\n",
        )
        .unwrap();
        let ok = policy_check(&file).unwrap();
        assert!(ok.accepted && ok.file_sha256.is_some());
        assert!(
            ok.issues.iter().any(|i| i.contains("zzz")),
            "{:?}",
            ok.issues
        );
        assert!(!ok.reductions.is_empty(), "more blast = weaker protection");
        fs::write(&file, "version = [").unwrap();
        let bad = policy_check(&file).unwrap();
        assert!(!bad.accepted && !bad.issues.is_empty());
        assert_eq!(bad.hash, crate::policy::Policy::builtin().hash());
        assert_eq!(
            policy_check(&dir.path().join("none.toml"))
                .unwrap_err()
                .kind,
            ErrorKind::NotFound
        );
    }

    #[test]
    fn pol_2_policy_show_lists_floors_and_files() {
        let s = setup();
        let view = policy_show(&s.env, Some(&s.root)).unwrap();
        assert_eq!(view.floors.len(), FLOORS.len());
        assert!(view.workspace_file.is_some() && view.issues.is_empty());
        assert_eq!(view.loaded.hash, crate::policy::Policy::builtin().hash());
    }

    #[test]
    fn arc_4_scan_and_check_do_not_touch_workspace() {
        let s = setup();
        let before: Vec<(PathBuf, Vec<u8>)> = walk(s.ws.path());
        scan(&s.env, &s.root).unwrap();
        check(
            &s.env,
            &s.root,
            &patch_input("04-curl-sh.diff", &["src/**"]),
        )
        .unwrap();
        assert_eq!(walk(s.ws.path()), before);
    }

    fn walk(dir: &Path) -> Vec<(PathBuf, Vec<u8>)> {
        let mut out = Vec::new();
        for entry in fs::read_dir(dir).unwrap() {
            let p = entry.unwrap().path();
            if p.is_dir() {
                out.extend(walk(&p));
            } else {
                out.push((p.clone(), fs::read(&p).unwrap()));
            }
        }
        out.sort();
        out
    }
}
