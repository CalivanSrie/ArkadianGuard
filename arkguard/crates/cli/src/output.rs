use arkguard_core::agent_locked::LockedState;
use arkguard_core::agent_policy::{Decision, RuleSource};
use arkguard_core::agent_rules::RuleTarget;
use arkguard_core::agent_vault::{Current, RestorePlan};
use arkguard_core::changes::{ChangeKind, ItemStatus};
use arkguard_core::distribution::{FileState as DistFileState, SignatureCheck as DistSignature};
use arkguard_core::license::LicenseStatus;
use arkguard_core::log_export::{ExportCheck, ExportPlan, LogExported};
use arkguard_core::ops::adapter::{InitView, VaultRestored, VaultView, own_program_line};
use arkguard_core::ops::agent::{
    CheckPathsView, ClearPlan, EvalView, Exported, ImportPlan, LineNote, RuleLine, RulesCheckView,
    RulesSaved, RulesView,
};
use arkguard_core::ops::approve::{ApprovePlan, Approved, AskedView};
use arkguard_core::ops::context::ContextBundle;
use arkguard_core::ops::diag::DiagPreview;
use arkguard_core::ops::redaction::{RedactionView, SetDone, SetPlan};
use arkguard_core::ops::service::{ActivityItem, ActivityView};
use arkguard_core::ops::setup::{SetupView, StepState};
use arkguard_core::ops::{
    AcceptOutcome, ApplyOutcome, ApplyPlan, CheckOutcome, DistView, ErrorKind, ExportDone,
    ExportView, Hint, LicenseAccepted, LicenseView, OpError, PolicyCheck, PolicyView, RecoverDone,
    RecoverView, RollbackOutcome, RollbackPreview, SavedFile, ScanOutcome, SnapshotCreated,
    SnapshotDetail, SnapshotList, SnapshotPlanView, VerifyView, WriteAction, error_json,
};
use arkguard_core::recipient::{self, RecipientState};
use arkguard_core::release;
use arkguard_core::report::ETH_1;
use arkguard_core::secrets::{Category, Tier};
use arkguard_core::snapshot::{CaptureSummary, FileAction, FileState, IncompleteState, Journal};
use arkguard_core::text::is_hidden_char;
use arkguard_core::verdict::Color;
use arkguard_core::ws_link::{HistorySearch, Linked, UnlinkPlan, Unlinked};
use arkguard_core::{ENGINE_VERSION, POLICY_ENGINE_NAME, PRODUCT_NAME, VAULT_NAME};
use std::fmt::Debug;

pub const EXIT_INTERNAL: u8 = 70;
pub const EXIT_HOOK_BLOCK: u8 = 2;
pub const EXIT_REFUSED: u8 = 77;
pub const EXIT_WRITE: u8 = 73;

pub fn error_exit(kind: ErrorKind) -> u8 {
    match kind {
        ErrorKind::Input => 65,
        ErrorKind::NotFound => 66,
        ErrorKind::Internal => EXIT_INTERNAL,
        ErrorKind::Storage => EXIT_WRITE,
        ErrorKind::Changed | ErrorKind::LogBusy | ErrorKind::Network => 75,
        ErrorKind::Refused | ErrorKind::Terms | ErrorKind::Platform => EXIT_REFUSED,
    }
}

pub fn color_exit(color: Color) -> u8 {
    match color {
        Color::Green => 0,
        Color::Yellow => 1,
        Color::Red => 2,
    }
}

pub fn fail(e: &OpError, json: bool) -> u8 {
    if json {
        println!("{}", error_json(e));
    } else {
        eprintln!("error: {}", e.message);
    }
    error_exit(e.kind)
}

#[derive(Default)]
pub struct Human {
    pub out: String,
    pub err: Vec<String>,
}

impl Human {
    fn line(&mut self, text: impl AsRef<str>) {
        self.out.push_str(text.as_ref());
        self.out.push('\n');
    }

    fn warn(&mut self, warnings: &[String]) {
        self.err.extend(warnings.iter().map(|w| format!("⚠ {w}")));
    }
}

fn kebab(value: &impl Debug) -> String {
    let mut out = String::new();
    for (i, ch) in format!("{value:?}").chars().enumerate() {
        if ch.is_ascii_uppercase() {
            if i > 0 {
                out.push('-');
            }
            out.push(ch.to_ascii_lowercase());
        } else {
            out.push(ch);
        }
    }
    out
}

fn color_label(color: Color) -> &'static str {
    match color {
        Color::Green => "🟢 green",
        Color::Yellow => "🟡 yellow",
        Color::Red => "🔴 red",
    }
}

fn dot(color: Color) -> &'static str {
    match color {
        Color::Green => "🟢",
        Color::Yellow => "🟡",
        Color::Red => "🔴",
    }
}

fn change_label(change: &ChangeKind) -> String {
    match change {
        ChangeKind::Added => "added".to_owned(),
        ChangeKind::Modified => "modified".to_owned(),
        ChangeKind::Deleted => "deleted".to_owned(),
        ChangeKind::Renamed { from } => format!("renamed from {from}"),
    }
}

fn status_label(status: &ItemStatus) -> String {
    match status {
        ItemStatus::Extracted => "extracted (not fully checked)".to_owned(),
        ItemStatus::PartiallyParsed { reasons } => {
            format!("partially-parsed — {}", reasons.join(" · "))
        }
        ItemStatus::Invalid { reasons } => format!("invalid — {}", reasons.join(" · ")),
        ItemStatus::Blocked { reasons } => format!("blocked — {}", reasons.join(" · ")),
        ItemStatus::SafeToReview => {
            "safe-to-review (ready for human review; does not mean safe)".to_owned()
        }
    }
}

pub fn utc(ms: u64) -> String {
    let secs = ms / 1000;
    let days = i64::try_from(secs / 86_400).unwrap_or(0);
    let rem = secs % 86_400;
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02} {:02}:{:02} UTC",
        rem / 3600,
        (rem % 3600) / 60
    )
}

fn saved_line(saved: &SavedFile) -> String {
    format!(
        "saved: {} ({} bytes · sha256 {})",
        saved.path,
        saved.bytes,
        &saved.sha256[..16.min(saved.sha256.len())]
    )
}

pub fn saved(saved: &SavedFile) -> Human {
    let mut h = Human::default();
    h.line(saved_line(saved));
    h.warn(&saved.warnings);
    h
}

pub fn scan(o: &ScanOutcome) -> Human {
    let r = &o.report;
    let mut h = Human::default();
    h.line(format!(
        "workspace scan {} — indexed {} files · read {} files · rules version {}",
        o.workspace_id, r.files_indexed, r.files_content_scanned, r.rules_version
    ));
    if r.sensitive_files.is_empty() {
        h.line("sensitive files by name: none found");
    } else {
        h.line(format!(
            "sensitive files by name ({}):",
            r.sensitive_files.len()
        ));
        for f in &r.sensitive_files {
            let ignored = if f.git_ignored {
                " · in .gitignore"
            } else {
                ""
            };
            h.line(format!(
                "  {} — {} ({}){ignored}",
                f.path,
                f.rule_id,
                kebab(&f.severity)
            ));
        }
    }
    let total: usize = r.findings.iter().map(|f| f.findings.len()).sum();
    if total == 0 {
        h.line("secrets / personal data in file content: none found by the current rules");
    } else {
        h.line(format!(
            "secrets / personal data in file content ({total}):"
        ));
        for file in &r.findings {
            for f in &file.findings {
                h.line(format!(
                    "  {}:{} — {} ({}) value {}… {} characters long",
                    file.path,
                    f.line,
                    f.rule_id,
                    kebab(&f.severity),
                    f.masked.prefix,
                    f.masked.chars
                ));
            }
        }
    }
    if !r.content_skipped.is_empty() || !r.walk_skipped.is_empty() {
        h.line(format!(
            "not read: {} file contents · {} folders/files not walked into (see details with --json)",
            r.content_skipped.len(),
            r.walk_skipped.len()
        ));
    }
    if r.truncated {
        h.err.push(
            "⚠ incomplete scan (over the limit) — this result does not cover the whole workspace"
                .to_owned(),
        );
    }
    h.warn(&o.warnings);
    h
}

fn hint_lines(hints: &[Hint]) -> Vec<String> {
    hints
        .iter()
        .map(|hint| match hint {
            Hint::NoScope => {
                "no scope declared — every change counts as out of scope · add --scope <glob>, e.g. --scope \"src/**\"".to_owned()
            }
            Hint::AcknowledgeCritical {
                change_set_id,
                paths,
            } => {
                let acks: Vec<String> = paths.iter().map(|p| format!("--ack \"{p}\"")).collect();
                format!(
                    "critical files need per-file confirmation after viewing the diff: add --ack-set {change_set_id} {}",
                    acks.join(" ")
                )
            }
        })
        .collect()
}

fn verdict_lines(h: &mut Human, verdict: &arkguard_core::verdict::Verdict) {
    h.line(format!(
        "verdict: {} — {}",
        color_label(verdict.color),
        verdict.summary
    ));
    for r in &verdict.reasons {
        let rule = match (&r.check, &r.rule_id) {
            (Some(c), Some(id)) => format!("[{c}/{id}] "),
            (Some(c), None) => format!("[{c}] "),
            _ => String::new(),
        };
        let place = match (&r.path, r.line) {
            (Some(p), Some(l)) => format!("{p}:{l} — "),
            (Some(p), None) => format!("{p} — "),
            _ => String::new(),
        };
        let adjusted = r
            .adjusted_from
            .map(|l| format!(" (adjusted from {})", kebab(&l)))
            .unwrap_or_default();
        h.line(format!(
            "  {} {rule}{place}{}{adjusted}",
            dot(r.color),
            r.message
        ));
    }
    for reduction in &verdict.reductions {
        h.err.push(format!(
            "⚠ policy weakens protection: {} from {} to {} (layer {})",
            reduction.key,
            reduction.from,
            reduction.to,
            kebab(&reduction.layer)
        ));
    }
    for note in &verdict.notes {
        h.line(format!("  note: {note}"));
    }
}

pub fn check(o: &CheckOutcome) -> Human {
    let r = &o.report;
    let mut h = Human::default();
    h.line(format!(
        "change set {} — {} file(s) (+{} −{})",
        r.change_set.id, r.change_set.files, r.change_set.lines_added, r.change_set.lines_removed
    ));
    verdict_lines(&mut h, &r.verdict);
    if !r.verdict.items.is_empty() {
        h.line("files:");
        for item in &r.verdict.items {
            h.line(format!(
                "  {} ({}) — {}",
                item.path,
                change_label(&item.change),
                status_label(&item.status)
            ));
        }
    }
    for line in hint_lines(&o.hints) {
        h.line(format!("→ {line}"));
    }
    h.line("not checked:");
    for item in &r.scope.not_checked {
        h.line(format!("  - {item}"));
    }
    h.line(ETH_1);
    h.warn(&o.warnings);
    h
}

fn write_label(action: WriteAction) -> &'static str {
    match action {
        WriteAction::Create => "create",
        WriteAction::Modify => "modify",
        WriteAction::Delete => "delete",
    }
}

pub fn apply_plan(plan: &ApplyPlan) -> Human {
    let mut h = Human::default();
    h.line(format!(
        "apply preview (change set {}) — no file changed yet",
        plan.change_set_id
    ));
    verdict_lines(&mut h, &plan.verdict);
    h.line("will write:");
    for w in &plan.writes {
        let enc = w
            .encoding
            .map(|e| format!(" · {}", kebab(&e)))
            .unwrap_or_default();
        h.line(format!("  {} {}{enc}", write_label(w.action), w.path));
    }
    capture_summary(&mut h, "snapshot before writing", &plan.snapshot);
    if plan.allowed() {
        h.line(format!(
            "→ to really do it: run the same command with --confirm {} (always snapshots before writing · undo with rollback)",
            plan.id
        ));
    } else {
        h.line("cannot apply because:");
        for b in &plan.blockers {
            h.line(format!("  ✗ {b}"));
        }
    }
    h.warn(&plan.warnings);
    h
}

pub fn apply_done(o: &ApplyOutcome) -> Human {
    let mut h = Human::default();
    h.line(format!(
        "applied {} file(s) (verdict {}) · snapshot before apply in {VAULT_NAME}: {}",
        o.done.len(),
        color_label(o.color),
        o.snapshot_id
    ));
    for w in &o.done {
        h.line(format!("  ✓ {} {}", write_label(w.action), w.path));
    }
    if let Some(f) = &o.failure {
        h.line(format!("  ✗ {} — {}", f.path, f.detail));
        for p in &o.not_attempted {
            h.line(format!("  · not touched yet {p}"));
        }
        h.line(format!(
            "→ apply incomplete — everything can be undone: arkguard rollback {}",
            o.snapshot_id
        ));
    } else {
        h.line(format!(
            "→ check the result, then accept: arkguard check --since {0} … then arkguard accept --since {0} --confirm <change-set> · undo: arkguard rollback {0}",
            o.snapshot_id
        ));
    }
    h.warn(&o.warnings);
    h
}

pub fn accept(o: &AcceptOutcome) -> Human {
    let mut h = Human::default();
    h.line(format!(
        "changes accepted (change set {} · {}) — snapshot {} is confirmed",
        o.change_set_id,
        color_label(o.color),
        o.snapshot_id
    ));
    h.warn(&o.warnings);
    h
}

pub fn rollback_plan(p: &RollbackPreview) -> Human {
    let plan = &p.plan;
    let mut h = Human::default();
    h.line(format!(
        "rollback preview to snapshot {} — no file changed yet",
        plan.snapshot_id
    ));
    for (label, list) in [
        ("restore", &plan.create),
        ("overwrite", &plan.overwrite),
        ("delete", &plan.delete),
    ] {
        for path in list {
            h.line(format!("  {label} {path}"));
        }
    }
    h.line(format!("  unchanged: {} file(s)", plan.unchanged));
    for u in &plan.untouched {
        h.line(format!("  not touched {} — {}", u.path, u.reason));
    }
    if !plan.not_in_snapshot.is_empty() {
        h.line(format!(
            "  the snapshot did not keep {} file(s) (e.g. sensitive files) — cannot be rolled back",
            plan.not_in_snapshot.len()
        ));
    }
    if !plan.is_empty() {
        capture_summary(
            &mut h,
            "snapshot before rollback (undoes the rollback)",
            &plan.safety_snapshot,
        );
    }
    if let Some(j) = &p.interrupted {
        interrupted_lines(&mut h, j);
    }
    if !p.allowed {
        h.line("✗ cannot roll back to this snapshot while a job is pending — only to the recovery snapshot above");
    } else if plan.is_empty() && plan.complete() {
        h.line("→ nothing to roll back — the files the snapshot kept already match the workspace");
    } else if plan.is_empty() {
        h.line("⚠ nothing can be rolled back, but the workspace still does not match the snapshot — the \"not touched\" files above must be handled by you");
    } else {
        if !plan.complete() {
            h.line("⚠ the rollback will still be incomplete — the \"not touched\" files above must be handled by you");
        }
        h.line(format!(
            "→ to really do it: arkguard rollback {} --confirm {} (always snapshots the current state before rolling back)",
            plan.snapshot_id, plan.id
        ));
    }
    h
}

pub fn rollback_done(o: &RollbackOutcome) -> Human {
    let r = &o.outcome;
    let mut h = Human::default();
    h.line(format!(
        "rolled back to {} — wrote {} · deleted {}",
        o.snapshot_id, r.written, r.deleted
    ));
    if let Some(safety) = &r.safety_snapshot {
        h.line(format!(
            "snapshot before rollback: {safety} (the rollback can be undone)"
        ));
    }
    for f in &r.failures {
        h.line(format!("  ✗ {} — {}", f.path, f.detail));
    }
    for u in &r.untouched {
        h.line(format!("  not touched {} — {}", u.path, u.reason));
    }
    if !r.failures.is_empty() || !r.untouched.is_empty() {
        h.line(
            "⚠ incomplete rollback — the workspace does not match the snapshot for the files above",
        );
    }
    h.warn(&o.warnings);
    h
}

const MAX_KEEP_LINES: usize = 20;

fn capture_summary(h: &mut Human, title: &str, s: &CaptureSummary) {
    h.line(format!(
        "{title}: will keep {} file(s) ({} bytes) · will not keep {} file(s)",
        s.files,
        s.bytes,
        s.skipped.len()
    ));
    for x in &s.skipped {
        h.line(format!("  not kept {} — {}", x.path, x.reason));
    }
    if s.truncated {
        h.line("  ⚠ the workspace walk was incomplete (over the limit) — this snapshot cannot be used to roll back");
    }
}

pub fn snapshot_plan(o: &SnapshotPlanView) -> Human {
    let plan = &o.plan;
    let mut h = Human::default();
    h.line(format!(
        "snapshot preview \"{}\" in {VAULT_NAME} — not created yet",
        plan.label
    ));
    capture_summary(&mut h, "list", &plan.summary);
    for k in plan.keep.iter().take(MAX_KEEP_LINES) {
        h.line(format!("  keep {} ({} bytes)", k.path, k.size));
    }
    if plan.keep.len() > MAX_KEEP_LINES {
        h.line(format!(
            "  … {} more file(s) (see all with --json)",
            plan.keep.len() - MAX_KEEP_LINES
        ));
    }
    let sealed = if cfg!(windows) {
        "with this Windows account"
    } else {
        "with a key file in the vault folder that only your user may open"
    };
    h.line(format!(
        "note: secrets are checked only for known patterns — not 100% · stored files are encrypted {sealed}"
    ));
    h.line(format!(
        "→ to really create it: run the same command (same label) with --confirm {}",
        plan.id
    ));
    h
}

pub fn snapshot_created(o: &SnapshotCreated) -> Human {
    let s = &o.snapshot;
    let mut h = Human::default();
    h.line(format!(
        "created snapshot {0} in {VAULT_NAME} — kept {1} file(s) · not kept {2} file(s) (sensitive name/secret found/too large/unreadable — see the list: arkguard snapshot show {0})",
        s.id, s.files, s.excluded
    ));
    h.warn(&o.warnings);
    h
}

pub fn snapshot_list(o: &SnapshotList) -> Human {
    let mut h = Human::default();
    if o.snapshots.is_empty() {
        h.line(format!("workspace {} has no snapshot yet", o.workspace_id));
    }
    for s in &o.snapshots {
        let truncated = if s.truncated { " · incomplete" } else { "" };
        h.line(format!(
            "{}  {}  {:<16} {:<9} {} file(s){truncated}  {}",
            s.id,
            utc(s.created_unix_ms),
            kebab(&s.reason),
            kebab(&s.state),
            s.files,
            s.label
        ));
    }
    for x in &o.incomplete {
        h.line(format!(
            "{}  {}  not finished ({})",
            x.id,
            utc(x.since_unix_ms),
            incomplete_label(x.state)
        ));
    }
    if o.incomplete.iter().any(|x| {
        !matches!(
            x.state,
            IncompleteState::InProgress | IncompleteState::Unreadable
        )
    }) {
        h.line("→ clean up: arkguard snapshot recover (always previews first)");
    }
    if let Some(j) = &o.interrupted {
        interrupted_lines(&mut h, j);
    }
    h
}

fn interrupted_lines(h: &mut Human, j: &Journal) {
    h.line(format!(
        "⚠ the {} job {} started {} stopped halfway — the workspace may be partly changed (it is not one transaction)",
        j.op,
        j.op_id,
        utc(j.started_unix_ms)
    ));
    for f in &j.files {
        let state = match f.state {
            FileState::Pending => "not done/uncertain",
            FileState::Done => "done",
            FileState::Failed => "failed",
        };
        let action = match f.action {
            FileAction::Write => "write",
            FileAction::Delete => "delete",
        };
        h.line(format!("  {action} {} — {state}", f.path));
    }
    h.line(format!(
        "→ undo that job: arkguard rollback {} · or check it yourself and clear the record: arkguard snapshot recover",
        j.restore_point
    ));
}

fn incomplete_label(state: IncompleteState) -> &'static str {
    match state {
        IncompleteState::InProgress => "being created by another program — not touched",
        IncompleteState::Recoverable => {
            "complete but missing from the history — recover adds it back"
        }
        IncompleteState::Broken => {
            "stopped halfway or damaged — recover clears its status file and moves a damaged manifest to the quarantine folder (kept, not deleted)"
        }
        IncompleteState::Leftover => {
            "a status file was left behind — recover deletes that status file"
        }
        IncompleteState::Unreadable => {
            "the manifest cannot be read right now (it may be locked by another program or saved in another format) — kept, not touched, and no unreferenced content is deleted this round · try again later"
        }
    }
}

pub fn verify_distribution(o: &DistView) -> Human {
    let r = &o.report;
    let mut h = Human::default();
    h.line(format!("checking kit {} · key: {}", o.folder, o.key_source));
    match &r.signature {
        DistSignature::Verified { fingerprint } => h.line(format!(
            "  ✓ the SHA256SUMS signature is valid — signer {fingerprint}"
        )),
        DistSignature::Failed { reason } => h.line(format!("  ✗ signature: {reason}")),
        DistSignature::NoTrustedKey => h.line(
            "  ✗ no trusted key to check with — this program version has no embedded publisher key yet · give --key <file.pub.pem> obtained from the publisher, then compare the fingerprint",
        ),
    }
    for f in &r.files {
        let state = match f.state {
            DistFileState::Ok => continue,
            DistFileState::Mismatch => "hash mismatch (changed)",
            DistFileState::Missing => "file missing",
            DistFileState::NotAFile => "not a regular file (folder/link)",
        };
        h.line(format!("  ✗ {} — {state}", f.path));
    }
    for u in &r.unlisted {
        h.line(format!(
            "  ✗ {u} — not in the signed list (not certified · do not run it)"
        ));
    }
    if let Some(m) = &r.manifest {
        let field = |k: &str| m.get(k).map_or("-", String::as_str);
        h.line(format!(
            "  version {} · status {} · channel {}",
            field("version"),
            field("release_status"),
            field("channel")
        ));
    }
    h.line(format!(
        "{} ({} file(s) in the list)",
        if r.ok {
            "→ pass"
        } else {
            "→ fail — do not install or run the files in this folder"
        },
        r.files.len()
    ));
    if let Some(fp) = &o.key_file_fingerprint {
        h.line(format!(
            "⚠ the key came from the given file: compare fingerprint {fp} with what the publisher announces through another channel (not a file shipped with the kit) before trusting this result"
        ));
    }
    h.line(format!("note: {}", r.meaning));
    h
}

pub fn license(o: &LicenseView) -> Human {
    let mut h = Human::default();
    let status = match &o.status {
        LicenseStatus::Accepted { accepted_unix_ms } => {
            format!("accepted at {}", utc(*accepted_unix_ms))
        }
        LicenseStatus::NotAccepted => "not accepted yet".to_owned(),
        LicenseStatus::Changed { previous_version } => {
            format!(
                "the text changed from the version accepted before ({previous_version}) — accept again"
            )
        }
        LicenseStatus::Unreadable { detail } => {
            format!("cannot read the acceptance record ({detail}) — accept again")
        }
    };
    h.line(format!(
        "Terms of Use ({}) · SHA-256 {} · status: {status}",
        o.license.version, o.license.sha256
    ));
    for line in recipient_lines(recipient::current()) {
        h.line(line);
    }
    h.line("");
    for line in o.text.lines() {
        h.line(line);
    }
    h.line("");
    if !o.status.accepted() {
        h.line(format!(
            "→ read it all, then accept: arkguard license --accept {}  (not accepted = do not install or use)",
            o.license.accept_code
        ));
        h.line(full_command(&[
            "license",
            "--accept",
            o.license.accept_code.as_str(),
        ]));
    }
    h
}

pub fn setup(o: &SetupView) -> Human {
    let mut h = Human::default();
    if o.nothing_to_do() {
        h.line("Everything is done already, so nothing was asked.");
    }
    h.line(match o.terms {
        StepState::DoneNow => format!(
            "Terms of Use {} accepted in the window (recorded on this machine)",
            o.terms_version
        ),
        StepState::DoneBefore => {
            format!("Terms of Use {}: accepted before", o.terms_version)
        }
    });
    if let Some(project) = &o.project {
        let folder = shown(&project.folder);
        h.line(match (&project.covered_by, project.state) {
            (Some(parent), _) => format!(
                "{folder} is inside a folder that is set up: {}",
                shown(parent)
            ),
            (None, StepState::DoneNow) => format!("{folder} is set up now"),
            (None, StepState::DoneBefore) => format!("{folder} was set up before"),
        });
    }
    h.line(format!("next: {}", o.next));
    h.warn(&o.warnings);
    h
}

fn full_command(args: &[&str]) -> String {
    format!(" {}", own_program_line(args))
}

pub fn license_accepted(o: &LicenseAccepted) -> Human {
    let mut h = Human::default();
    h.line(format!(
        "Terms of Use {} accepted (recorded on this machine · you will be asked again whenever the text changes)",
        o.acceptance.version
    ));
    h.warn(&o.warnings);
    h
}

pub fn snapshot_verify(o: &VerifyView) -> Human {
    let mut h = Human::default();
    if o.report.checked.is_empty() {
        h.line(format!(
            "workspace {} has no snapshot to check",
            o.workspace_id
        ));
    }
    for c in &o.report.checked {
        let status = if c.is_ok() {
            "✓ complete"
        } else {
            "✗ problems found"
        };
        h.line(format!(
            "{status} {} ({} · {}) — decrypted and matching hash {}/{} file(s) · not in the snapshot since creation: {} file(s)",
            c.id,
            utc(c.created_unix_ms),
            c.label,
            c.ok,
            c.files,
            c.not_included
        ));
        if let Some(e) = &c.manifest_error {
            h.line(format!("  ✗ manifest: {e}"));
        }
        for p in &c.problems {
            h.line(format!("  ✗ {} — {}", p.path, p.problem));
        }
    }
    if !o.report.all_ok() {
        h.line("→ snapshots with problems cannot roll back/export those files · create a new snapshot, and check whether another program changes the vault");
    }
    h
}

pub fn export_plan(o: &ExportView) -> Human {
    let plan = &o.plan;
    let mut h = Human::default();
    h.line(format!(
        "export preview of snapshot {} → {} — nothing written yet",
        plan.snapshot_id, plan.out
    ));
    h.line(format!(
        "  will write {} file(s) ({} bytes) into the files\\ folder + summary file export-summary.json · every file's hash checked before and after writing",
        plan.files, plan.bytes
    ));
    for x in &plan.not_included {
        h.line(format!("  not in the snapshot: {} — {}", x.path, x.reason));
    }
    if plan.truncated {
        h.line("  ⚠ this snapshot's workspace walk was incomplete at creation — only what was kept can be exported");
    }
    h.line("⚠ exported files are unencrypted — keep them somewhere safe and delete them when no longer needed");
    h.line(format!(
        "→ to really do it: run the same command with --confirm {}",
        plan.id
    ));
    h
}

pub fn export_done(o: &ExportDone) -> Human {
    let r = &o.outcome;
    let mut h = Human::default();
    h.line(format!("exported {} file(s) → {}", r.written, r.out));
    if let Some(s) = &r.summary {
        h.line(format!("summary file: {s}"));
    }
    if let Some(f) = &r.failure {
        h.line(format!(
            "  ✗ stopped at {} — {} (files already written stay in the destination folder)",
            f.path, f.detail
        ));
    }
    h.warn(&o.warnings);
    h
}

pub fn recover_plan(o: &RecoverView, workspace: &str) -> Human {
    let plan = &o.plan;
    let mut h = Human::default();
    h.line(format!(
        "{VAULT_NAME} cleanup preview (workspace {}) — nothing changed yet",
        o.workspace_id
    ));
    for item in &plan.readd {
        h.line(format!(
            "  add back to the history {} ({} · {})",
            item.id,
            utc(item.created_unix_ms),
            item.label
        ));
    }
    for x in plan
        .remove
        .iter()
        .chain(&plan.in_progress)
        .chain(&plan.unreadable)
    {
        h.line(format!("  {} — {}", x.id, incomplete_label(x.state)));
    }
    for q in &plan.quarantined {
        h.line(format!(
            "  quarantine/{q} — a damaged manifest kept aside from earlier cleanups (not deleted · no unreferenced content is deleted while it is there)"
        ));
    }
    if plan.orphan_blobs > 0 {
        h.line(format!(
            "  delete {} encrypted content file(s) no snapshot references",
            plan.orphan_blobs
        ));
    }
    if plan.operation_running {
        h.line("⚠ an apply/rollback/recover job from another window is in progress — the job record seen may be that job's · this preview cannot be confirmed");
    }
    if let Some(j) = &plan.journal {
        interrupted_lines(&mut h, j);
        h.line("  confirming recover = clear this job record (you confirm the workspace was checked) — files are not rolled back");
    }
    if let Some(detail) = &plan.journal_unreadable {
        h.line(format!(
            "⚠ the apply/rollback job record is unreadable ({detail}) — unknown how far that job got"
        ));
        h.line(
            "  confirming recover = clear this unreadable record (check the workspace yourself first, e.g. git diff) — files are not rolled back",
        );
    }
    if plan.operation_running {
        h.line("→ wait for that job to finish, then run arkguard snapshot recover again");
    } else if plan.is_empty() {
        h.line("→ nothing to clean up");
    } else {
        h.line(format!(
            "→ to really do it: arkguard snapshot recover --confirm {}",
            plan.id
        ));
        h.line(full_command(&[
            "snapshot",
            "recover",
            "--confirm",
            plan.id.as_str(),
            "--workspace",
            workspace,
        ]));
    }
    h
}

pub fn recover_done(o: &RecoverDone) -> Human {
    let r = &o.outcome;
    let mut h = Human::default();
    h.line(format!(
        "cleaned up — added back {} · cleared unfinished {} (damaged manifests moved to quarantine/) · deleted unreferenced content {}{}",
        r.readded,
        r.removed,
        r.blobs_removed,
        if r.journal_cleared {
            " · the record of the job that stopped halfway was cleared"
        } else {
            ""
        }
    ));
    h.warn(&o.warnings);
    h
}

pub fn snapshot_show(o: &SnapshotDetail) -> Human {
    let m = &o.manifest;
    let mut h = Human::default();
    h.line(format!(
        "{VAULT_NAME} · snapshot {} · {} · {} · {}",
        m.id,
        utc(m.created_unix_ms),
        kebab(&m.reason),
        m.label
    ));
    for e in &m.entries {
        h.line(format!("  {} ({} bytes)", e.path, e.size));
    }
    for x in &m.excluded {
        h.line(format!("  not kept {} — {}", x.path, x.reason));
    }
    h
}

pub fn policy_show(v: &PolicyView) -> Human {
    let p = &v.loaded.policy;
    let mut h = Human::default();
    h.line(format!(
        "{POLICY_ENGINE_NAME} · policy hash {}",
        v.loaded.hash
    ));
    for layer in &v.loaded.layers {
        h.line(format!(
            "  layer {} — {}",
            kebab(&layer.layer),
            kebab(&layer.status)
        ));
    }
    h.line(format!("user layer file: {}", v.user_file));
    if let Some(f) = &v.workspace_file {
        h.line(format!("workspace layer file: {f}"));
    }
    let l = &p.limits;
    h.line(format!(
        "limits: blast_max_files {} · blast_max_lines {} · reformat_min_lines {} · patch_max_bytes {} · patch_max_files {} · file_max_bytes {}",
        l.blast_max_files, l.blast_max_lines, l.reformat_min_lines, l.patch_max_bytes, l.patch_max_files, l.file_max_bytes
    ));
    for (rule, level) in &p.rules {
        h.line(format!("  rule {rule} = {}", level.as_str()));
    }
    for entry in &p.deps_allow {
        h.line(format!("  allow {entry}"));
    }
    h.line("floors that cannot be adjusted (POL-2):");
    for f in &v.floors {
        h.line(format!("  {} — {}", f.id, f.text));
    }
    for r in &v.loaded.reductions {
        h.err.push(format!(
            "⚠ policy weakens protection: {} from {} to {} (layer {})",
            r.key,
            r.from,
            r.to,
            kebab(&r.layer)
        ));
    }
    if v.home_overridden {
        h.err
            .push("⚠ the data store was moved by ARKGUARD_HOME".to_owned());
    }
    h.warn(&v.issues);
    h
}

pub fn policy_check(c: &PolicyCheck) -> Human {
    let mut h = Human::default();
    if c.accepted {
        h.line(format!(
            "the policy file is usable — policy hash when used as the user layer {}",
            c.hash
        ));
    } else {
        h.line("the policy file is unusable as a whole (POL-3) — if put in place, the built-in values would be used instead");
    }
    for i in &c.issues {
        h.line(format!("  ✗ {i}"));
    }
    for r in &c.reductions {
        h.line(format!(
            "  ⚠ weakens protection: {} from {} to {}",
            r.key, r.from, r.to
        ));
    }
    h
}

pub fn version() -> String {
    version_for(recipient::current())
}

pub fn version_for(state: &RecipientState) -> String {
    let channel = release::channel().unwrap_or("unknown — the version has no label (REL-2)");
    let mut lines = vec![
        format!("arkguard {}", state.display_version(ENGINE_VERSION)),
        format!("{PRODUCT_NAME} · {} · channel {channel}", release::STATUS),
    ];
    lines.extend(release::LABEL.iter().map(|l| (*l).to_owned()));
    lines.extend(recipient_lines(state));
    lines.join("\n")
}

pub fn recipient_lines(state: &RecipientState) -> Vec<String> {
    match state {
        RecipientState::None => Vec::new(),
        RecipientState::Valid { recipient, expired } => {
            let who = match &recipient.organization {
                Some(org) => format!("{} ({org})", recipient.name),
                None => recipient.name.clone(),
            };
            let ends = recipient
                .evaluation_ends
                .as_deref()
                .unwrap_or("no end date");
            let mut lines = vec![format!(
                "kit for: {who} · code r.{} · issued {} · evaluation until {ends} (UTC)",
                recipient.id, recipient.issued
            )];
            if *expired {
                lines.push(format!("⚠ {}", recipient::EXPIRED_NOTICE));
            }
            lines
        }
        RecipientState::Unreadable { detail } => vec![format!(
            "⚠ the recipient data of this kit is unreadable: {detail} — check the kit with VERIFY.md or contact the licensor"
        )],
    }
}

pub fn diag_preview(p: &DiagPreview) -> Human {
    let mut h = Human::default();
    h.line(&p.text);
    h.err.push(format!(
        "above is the complete content of the diagnostics (not saved yet) — to save: arkguard diag --out <file.json> --confirm {}",
        p.id
    ));
    h
}

pub fn context(b: &ContextBundle, to_stdout: bool) -> Human {
    let mut h = Human::default();
    let mut summary = vec![format!(
        "context: {} file(s) ({} bytes · sha256 {}) · held back {} file(s)",
        b.included.len(),
        b.text.len(),
        &b.sha256[..16.min(b.sha256.len())],
        b.blocked.len()
    )];
    for f in &b.included {
        let redacted = if f.placeholders.is_empty() {
            String::new()
        } else {
            format!(" · {} secret(s) replaced", f.placeholders.len())
        };
        summary.push(format!("  sent {}{redacted}", f.path));
    }
    for f in &b.blocked {
        summary.push(format!("  held back {} — {}", f.path, f.message));
    }
    summary.extend(b.not_checked.iter().map(|n| format!("  not checked: {n}")));
    if to_stdout {
        h.out = b.text.clone();
        h.err.extend(summary);
    } else {
        for line in summary {
            h.line(line);
        }
    }
    h.warn(&b.warnings);
    h
}

fn decision_label(d: Decision) -> &'static str {
    match d {
        Decision::Allow => "🟢 ALLOW",
        Decision::AllowWithAudit => "🔵 ALLOW_WITH_AUDIT",
        Decision::RequireApproval => "🟡 REQUIRE_APPROVAL",
        Decision::Deny => "🔴 DENY",
    }
}

fn shown(text: &str) -> String {
    text.chars()
        .map(|c| {
            if c.is_control() || is_hidden_char(c) {
                format!("\\u{{{:x}}}", u32::from(c))
            } else {
                c.to_string()
            }
        })
        .collect()
}

fn rule_line(r: &RuleLine) -> String {
    let cmd = if r.target == RuleTarget::Command {
        "cmd:"
    } else {
        ""
    };
    format!("  line {}: {} {cmd}{}", r.line, r.decision, shown(&r.glob))
}

pub fn init(o: &InitView) -> Human {
    let mut h = Human::default();
    for line in &o.lines {
        h.line(shown(line));
    }
    if o.updated {
        h.err
            .push("this workspace was set up before — its setup was updated".to_owned());
    }
    if let Some(p) = &o.preset {
        h.line(if p.added == 0 {
            format!("[AUDIT] Preset {} was added before — nothing changed", p.preset)
        } else {
            format!(
                "[AUDIT] Preset {}: {} rules added to {} ({} looser than built-in, logged each time) — see arkguard policy rules",
                p.preset,
                p.added,
                shown(&p.file),
                p.may_loosen
            )
        });
        h.err.extend(p.warnings.iter().map(|w| format!("⚠ {w}")));
    }
    h.line("next: arkguard run claude (inside this folder, or with --workspace) · with the ArkadianGuard plugin on, start Claude Code in this folder as usual instead");
    h
}

pub fn agent_rules_check(o: &RulesCheckView) -> Human {
    let mut h = Human::default();
    if !o.exists {
        h.line(format!(
            "no rules file ({}) — only the built-in rules apply",
            shown(&o.file)
        ));
        return h;
    }
    h.line(if o.ok {
        format!("{}: {} rule(s), usable ✓", shown(&o.file), o.rules)
    } else {
        format!(
            "{}: {} problem(s) — the whole file is NOT used until they are fixed",
            shown(&o.file),
            o.problems.len()
        )
    });
    let line = |n: &LineNote| {
        if n.line == 0 {
            format!("  {}", shown(&n.message))
        } else {
            format!(
                "  line {}: {}\n      {}",
                n.line,
                shown(&n.text),
                shown(&n.message)
            )
        }
    };
    for p in &o.problems {
        h.line(line(p));
    }
    if !o.notes.is_empty() {
        h.line("notes:");
        for n in &o.notes {
            h.line(line(n));
        }
    }
    h
}

fn clock(time_ms: u64) -> String {
    let s = (time_ms / 1000) % 86_400;
    format!("{:02}:{:02}:{:02}", s / 3600, (s / 60) % 60, s % 60)
}

pub fn activity_line(i: &ActivityItem) -> String {
    let decision = match (&i.decision, i.event.as_str()) {
        (Some(d), _) => d.clone(),
        (None, "post-tool") if !i.redacted.is_empty() => "SECRETS HIDDEN".to_owned(),
        (None, "post-tool") => "ran".to_owned(),
        (None, "post-tool-failed") if !i.redacted.is_empty() => {
            "⚠ SECRET IN AN ERROR — could not be hidden".to_owned()
        }
        (None, "post-tool-failed") => "ran (failed)".to_owned(),
        (None, "vault-snapshot") => "COPY KEPT".to_owned(),
        (None, "vault-prune") => "OLD COPY REMOVED".to_owned(),
        (None, "vault-restore") => "RESTORED".to_owned(),
        (None, _) => "-".to_owned(),
    };
    let mut line = format!(
        "{} UTC  {:<10} {}",
        clock(i.time_ms),
        shown(&i.tool),
        decision
    );
    if let Some(rule) = &i.rule {
        line.push_str(&format!(" {}", shown(rule)));
    }
    if i.lowered {
        line.push_str(" (your rule — looser than built-in)");
    }
    if !i.what.is_empty() {
        line.push_str(&format!("  {}", shown(&i.what)));
    }
    if !i.redacted.is_empty() {
        line.push_str(&format!("  (hidden: {})", i.redacted.join(", ")));
    }
    if let Some(outcome) = &i.outcome {
        line.push_str(&format!("  → {outcome}"));
    }
    line
}

pub fn activity(o: &ActivityView) -> Human {
    let mut h = Human::default();
    if o.items.is_empty() {
        h.line(format!(
            "no agent activity logged for this workspace yet (kept for {} days)",
            o.days_kept
        ));
    }
    for item in &o.items {
        h.line(activity_line(item));
    }
    if o.unreadable > 0 {
        h.err.push(format!(
            "⚠ {} line(s) of the agent log could not be read",
            o.unreadable
        ));
    }
    h
}

fn size_text(bytes: u64) -> String {
    match bytes {
        b if b >= 1024 * 1024 * 1024 => format!("{:.1} GB", b as f64 / (1024.0 * 1024.0 * 1024.0)),
        b if b >= 1024 * 1024 => format!("{:.1} MB", b as f64 / (1024.0 * 1024.0)),
        b if b >= 1024 => format!("{:.1} KB", b as f64 / 1024.0),
        b => format!("{b} bytes"),
    }
}

pub fn vault_list(o: &VaultView) -> Human {
    let mut h = Human::default();
    let u = &o.usage;
    h.line(format!(
        "{VAULT_NAME}: {} / {} copies ({} / {}) · kept {} days",
        u.snapshots,
        u.quota.snapshots,
        size_text(u.bytes),
        size_text(u.quota.bytes),
        u.quota.retention_days
    ));
    if u.clock_wrong {
        h.warn(&["this computer's clock looks wrong (before 2026-10-01, or behind copies it made) — copies are removed by age later than their days say (none while it reads before 2026-10-01) until it is set right · set the date and time in Windows Settings".to_owned()]);
    }
    if u.untrusted_times > 0 {
        h.warn(&[format!(
            "{} copy(ies) were made while the clock was wrong — they are removed by age only after their days plus how far the clock was off, or once a copy made after them is (the copy and size limits still apply)",
            u.untrusted_times
        )]);
    }
    if o.snapshots.is_empty() {
        h.line(match &o.search {
            Some(s) => format!("no copy matches {:?}", shown(s)),
            None => "no copies yet — one is taken just before the agent writes a file".to_owned(),
        });
    }
    for s in &o.snapshots {
        let what = match &s.sha256 {
            Some(hash) => format!("{} · sha256 {}…", size_text(s.size), &hash[..16]),
            None => "did not exist yet (restoring deletes the file)".to_owned(),
        };
        h.line(format!(
            "{}  {} UTC  {}  ({what})",
            s.id,
            clock(s.created_unix_ms),
            shown(&s.path)
        ));
    }
    if !o.snapshots.is_empty() {
        h.line("restore one: arkguard vault restore <id>   (a preview first)");
    }
    h
}

pub fn vault_restore_plan(o: &RestorePlan) -> Human {
    let mut h = Human::default();
    h.line(format!(
        "restore {} from copy {} (taken {} UTC)",
        shown(&o.snapshot.path),
        o.snapshot.id,
        clock(o.snapshot.created_unix_ms)
    ));
    if o.unchanged {
        h.line("the file is already the same as this copy — nothing to do");
        return h;
    }
    match (&o.snapshot.sha256, o.lines_removed, o.lines_restored) {
        (None, ..) => {
            h.line("the file did not exist when the copy was taken — restoring DELETES it")
        }
        (Some(_), Some(removed), Some(restored)) => {
            h.line(format!("lines: −{removed} now · +{restored} from the copy"))
        }
        _ => h.line("binary content — no line count"),
    }
    match &o.current {
        Current::Kept { .. } => {
            h.line("the file as it is now is kept first, so this restore can be undone")
        }
        Current::Missing => h.line("the file does not exist now"),
        Current::NotKept { why } => h.line(format!(
            "⚠ the file as it is now CANNOT be kept ({}) — restoring loses it for good",
            shown(&why.to_string())
        )),
    }
    h.line("the copy stays in the vault (it can be restored again)");
    h.line(format!(
        "to restore: arkguard vault restore {} --confirm {}",
        o.snapshot.id, o.plan_id
    ));
    h
}

pub fn vault_restored(o: &VaultRestored) -> Human {
    let mut h = Human::default();
    let r = &o.outcome;
    h.line(if r.unchanged {
        format!("{} was already the same — nothing written", shown(&r.path))
    } else if r.deleted {
        format!(
            "{} deleted (copy {} says it did not exist) ✓",
            shown(&r.path),
            r.from
        )
    } else {
        format!(
            "{} restored from copy {} — hash checked, swapped in ✓",
            shown(&r.path),
            r.from
        )
    });
    if let Some(b) = &r.before_restore {
        h.line(format!(
            "the file as it was is copy {} (restore it to undo)",
            b.id
        ));
    }
    for p in &r.pruned {
        h.line(format!(
            "old copy {} ({}) removed to make room",
            p.snapshot.id,
            shown(&p.snapshot.path)
        ));
    }
    h.err.extend(o.warnings.iter().map(|w| format!("⚠ {w}")));
    h
}

pub fn log_verify(o: &arkguard_core::ops::LogVerifyView) -> Human {
    let mut h = Human::default();
    for r in &o.reports {
        let name = r.kind.prefix();
        match &r.broken {
            None => {
                h.line(format!(
                    "{name}: chain intact — {} entries in {} files · {} anchors matched",
                    r.entries, r.files, r.anchors_matched
                ));
                if r.anchors_older > 0 {
                    h.line(format!(
                        "  {} older anchors: their entries were removed by retention",
                        r.anchors_older
                    ));
                }
                if r.anchors_missing > 0 {
                    h.err.push(format!(
                        "⚠ {name}: {} of {} expected anchors are gone — never written, or overwritten in the Windows log",
                        r.anchors_missing, r.anchors_expected
                    ));
                }
                if r.last_seq > r.covered_to {
                    h.line(format!(
                        "  entries after {} had no anchor when checked: a change to them cannot be seen",
                        r.covered_to
                    ));
                }
            }
            Some(b) => h.err.push(format!(
                "✗ {name}: BROKEN at {} line {} — {}",
                b.file, b.line, b.reason
            )),
        }
        if r.torn_lines > 0 {
            h.err.push(format!(
                "⚠ {name}: {} damaged line ends are kept in {name}.torn, outside the chain — see the security log",
                r.torn_lines
            ));
        }
        if let Some(why) = &r.anchors_unread {
            h.err.push(format!(
                "⚠ {name}: anchors could not be read ({why}) — only the chain itself was checked"
            ));
        }
    }
    h.err.extend(
        o.anchor_failures
            .iter()
            .map(|f| format!("⚠ anchor not written — {f}")),
    );
    h.line(if o.anchored_by_windows {
        "anchors: Windows event log · a program can push old ones out by filling that log, and an administrator can clear it"
    } else {
        "anchors: a file in this data store, as open to change as the log · a cut or rewrite is caught only if that file was left alone"
    });
    h
}

pub fn log_export_plan(o: &ExportPlan) -> Human {
    let mut h = Human::default();
    let m = &o.manifest;
    h.line(format!(
        "{}: {} entries (seq {}–{}) · {} anchors in the range{}",
        m.log,
        m.entries,
        m.first_seq,
        m.last_seq,
        m.anchors.len(),
        if o.csv { " · + readable.csv" } else { "" }
    ));
    h.warn(&m.warnings);
    h.line(format!(
        "to write: arkguard log export {} --out <new folder> --confirm {}{}{}",
        m.log,
        o.plan_id,
        m.since
            .as_ref()
            .map_or_else(String::new, |s| format!(" --since {s}")),
        if o.csv { " --format csv" } else { "" }
    ));
    h
}

pub fn log_exported(o: &LogExported) -> Human {
    let mut h = Human::default();
    h.line(format!(
        "saved: {} ({} entries · sha256 {})",
        o.folder,
        o.entries,
        &o.file_sha256[..16]
    ));
    h.line(format!("files: {}", o.files.join(" · ")));
    h.warn(&o.warnings);
    h.line("check it anywhere: arkguard log verify-export <folder>");
    h
}

pub fn log_export_check(o: &ExportCheck) -> Human {
    let mut h = Human::default();
    if o.ok {
        h.line(format!(
            "export intact — {} entries · {} anchors matched",
            o.entries, o.anchors_matched
        ));
    }
    h.err.extend(o.problems.iter().map(|p| format!("✗ {p}")));
    h.warn(&o.warnings);
    match o.here_matched {
        Some(n) => h.line(format!("{n} lines match the anchors of this machine")),
        None => h.line(format!("this {}", o.limit)),
    }
    h
}

pub fn redaction(o: &RedactionView) -> Human {
    let mut h = Human::default();
    h.line(format!("settings: {}", shown(&o.file)));
    for r in &o.rules {
        let kind = match r.category {
            Category::Secret => "secret",
            Category::Pii => "personal data",
            Category::Environment => "machine identifier",
        };
        let where_ = match r.tier {
            Tier::Strict => "everywhere",
            Tier::Data => "text and settings files, logs and shell output",
            Tier::Loose => "logs and shell output",
            Tier::Report => "diagnostic reports",
        };
        let state = match (r.on, r.can_turn_off) {
            (_, false) => "on (always)",
            (true, true) => "on",
            (false, true) => "OFF",
        };
        h.line(format!(
            "  {:<28} {:<20} {:<22} {state}",
            r.id, kind, where_
        ));
    }
    h.line("turn one off (personal data / machine identifiers only): arkguard redaction set <rule> off");
    h.err.extend(
        o.problems
            .iter()
            .map(|p| format!("⚠ {p} — the file is not used, every rule stays on")),
    );
    h
}

pub fn redaction_plan(o: &SetPlan) -> Human {
    let mut h = Human::default();
    h.line(format!(
        "turn {} {} — for what the AI sees (logs and diagnostic reports keep every rule)",
        o.rule,
        if o.on { "on" } else { "OFF" }
    ));
    h.line(format!("{} will hold:", shown(&o.file)));
    for line in o.text.lines() {
        h.line(format!("  {}", shown(line)));
    }
    h.line(format!(
        "to save: arkguard redaction set {} {} --confirm {}",
        o.rule,
        if o.on { "on" } else { "off" },
        o.plan_id
    ));
    h
}

pub fn redaction_set(o: &SetDone) -> Human {
    let mut h = Human::default();
    h.line(format!(
        "{} is now {} ✓ (recorded in the audit log)",
        o.plan.rule,
        if o.plan.on { "on" } else { "off" }
    ));
    h.err.extend(o.warnings.iter().map(|w| format!("⚠ {w}")));
    h
}

pub fn approve_list(o: &AskedView) -> Human {
    let mut h = Human::default();
    if o.items.is_empty() {
        h.line("nothing was asked about in this workspace (in the agent log kept on this machine)");
    }
    for a in &o.items {
        h.line(format!(
            "{:>2}. {} UTC  {}  {}  ({})",
            a.n,
            clock(a.time_ms),
            shown(&a.tool),
            shown(&a.what),
            a.rule.as_deref().unwrap_or("-")
        ));
        if let Some(call) = &a.call {
            h.line(format!(
                "    call {}  (arkguard approve --call {})",
                shown(call),
                shown(call)
            ));
        }
        if let Some(why) = &a.not_rememberable {
            h.line(format!("    cannot be remembered: {}", shown(why)));
        }
    }
    if o.items.iter().any(|a| a.not_rememberable.is_none()) {
        h.line("remember one for this workspace: arkguard approve <n>   (a preview first)");
    }
    if o.unreadable > 0 {
        h.err
            .push(format!("⚠ {} log line(s) could not be read", o.unreadable));
    }
    h
}

pub fn approve_plan(o: &ApprovePlan) -> Human {
    let mut h = Human::default();
    h.line(if o.target == "." {
        format!(
            "remember the command {:?} for this workspace",
            shown(&o.action)
        )
    } else {
        format!(
            "remember {} {} for this workspace",
            o.action,
            shown(&o.target)
        )
    });
    h.line(format!(
        "today: {} ({}) → after: {} — still written to the log every time",
        o.now, o.now_rule, o.after
    ));
    h.line(format!("rule line added: {}", shown(&o.rule_line)));
    if let Some(call) = &o.call {
        h.line(format!("from the agent's call {}", shown(call)));
    }
    h.line("exactly this action only — anything else is checked as before");
    h.line(format!(
        "to remember it (type it yourself in your own terminal window): arkguard approve … --confirm {}",
        o.plan_id
    ));
    h
}

pub fn approved(o: &Approved) -> Human {
    let mut h = Human::default();
    h.line(format!(
        "remembered: {} — added to {} ✓",
        shown(&o.plan.rule_line),
        shown(&o.file)
    ));
    h.line("who confirmed it and when is in the audit log (agent-rule-approve)");
    h.err.extend(o.warnings.iter().map(|w| format!("⚠ {w}")));
    h
}

pub fn agent_eval(o: &EvalView) -> Human {
    let v = &o.verdict;
    let mut h = Human::default();
    h.line(format!(
        "{} — rule {}",
        decision_label(v.decision),
        v.rule_id
    ));
    h.line(format!("  {}", shown(&v.reason)));
    h.line(format!(
        "  {} {}",
        if v.is_url { "URL" } else { "canonical path" },
        shown(&v.canonical_path)
    ));
    if let Some(why) = v.ambiguous {
        h.line(format!("  the path is ambiguous: {why}"));
    }
    if v.lowered {
        let built_in = v
            .built_in
            .as_ref()
            .map(|b| format!("{} ({})", b.decision, b.rule_id))
            .unwrap_or_default();
        h.err.push(format!(
            "⚠ a rule of yours makes this looser than the built-in rules alone: {built_in}"
        ));
    }
    if v.floor_applied {
        h.err.push("⚠ a rule tried to go below the lowest level allowed (POL-2) — raised to REQUIRE_APPROVAL".to_owned());
    }
    h.warn(&o.warnings);
    h
}

pub fn agent_rules(o: &RulesView) -> Human {
    let mut h = Human::default();
    h.line(format!(
        "{POLICY_ENGINE_NAME} · agent rules · workspace {}",
        o.workspace_id
    ));
    match &o.locked {
        LockedState::Absent => h.line(format!(
            "no rules locked by an administrator (looked for in {})",
            o.locked_file
        )),
        LockedState::Used { rules } => {
            h.line(format!(
                "locked rules from your administrator ({}) — {rules}, checked before yours:",
                o.locked_file
            ));
            for r in &o.locked_rules {
                h.line(rule_line(r));
            }
        }
        LockedState::NotUsed { why, file_is_there } => h.err.push(format!(
            "⚠ the locked agent rules in {} are not used: {why}{}",
            o.locked_file,
            if *file_is_there {
                " · until this is put right, nothing an AI agent does that the rules check is let through without asking"
            } else {
                ""
            }
        )),
        LockedState::Unsupported { why } => h.err.push(format!(
            "⚠ the locked agent rules are not looked for: {why}"
        )),
    }
    if o.exists {
        h.line(format!(
            "your rules ({}) — checked first, top to bottom:",
            o.file
        ));
        for r in &o.rules {
            h.line(rule_line(r));
        }
    } else {
        h.line(format!(
            "your rules: none (import with: arkguard policy rules import <file> · they go to {})",
            o.file
        ));
    }
    for p in &o.problems {
        h.err.push(format!(
            "⚠ your rules are not used — {}{}",
            if p.line == 0 {
                String::new()
            } else {
                format!("line {}: ", p.line)
            },
            p.message
        ));
    }
    h.line("built-in rules (then the default):");
    for r in &o.built_in {
        let from = if r.source == RuleSource::Program {
            " · added by the program"
        } else {
            ""
        };
        h.line(format!("  {} {}{from} — {}", r.decision, r.id, r.doc_en));
    }
    h.line(format!(
        "lowest level your rules can set for {} = REQUIRE_APPROVAL (POL-2)",
        o.floors.join(", ")
    ));
    h
}

pub fn agent_import_plan(o: &ImportPlan) -> Human {
    let mut h = Human::default();
    h.line(format!(
        "preview — {} rules would replace the {} in use now ({})",
        o.rules.len(),
        o.replaces,
        o.file
    ));
    for r in &o.rules {
        h.line(rule_line(r));
    }
    if !o.may_loosen.is_empty() {
        h.err.push(format!(
            "⚠ {} rule(s) can make answers looser than the built-in rules (ALLOW / AUDIT) — each such answer will be marked",
            o.may_loosen.len()
        ));
    }
    h.line(format!(
        "nothing saved yet — to save: arkguard policy rules import <the same file> --confirm {}",
        o.plan_id
    ));
    h
}

pub fn agent_clear_plan(o: &ClearPlan) -> Human {
    let mut h = Human::default();
    h.line(format!(
        "preview — remove your {} rule(s) in {}",
        o.rules.len(),
        o.file
    ));
    for r in &o.rules {
        h.line(rule_line(r));
    }
    h.line(format!(
        "nothing removed yet — to remove: arkguard policy rules clear --confirm {}",
        o.plan_id
    ));
    h
}

pub fn agent_rules_saved(o: &RulesSaved) -> Human {
    let mut h = Human::default();
    if o.rules == 0 {
        h.line(format!("✓ your agent rules were removed ({})", o.file));
    } else {
        h.line(format!("✓ saved {} rule(s) to {}", o.rules, o.file));
    }
    h.warn(&o.warnings);
    h
}

pub fn agent_export(o: &Exported) -> Human {
    let mut h = Human::default();
    match &o.saved_to {
        Some(path) => h.line(format!("✓ exported {} rule(s) to {path}", o.rules)),
        None => h.out.push_str(&o.json),
    }
    h
}

pub fn agent_check_paths(o: &CheckPathsView) -> Human {
    let r = &o.report;
    let mut h = Human::default();
    h.line(format!(
        "checked {} path(s) as if the agent read them ({}) — ALLOW {} · ALLOW_WITH_AUDIT {} · REQUIRE_APPROVAL {} · DENY {}",
        r.checked,
        if o.source == "list" { "the list given" } else { "the workspace on disk" },
        r.allow,
        r.allow_with_audit,
        r.require_approval,
        r.deny
    ));
    for f in &r.findings {
        h.line(format!(
            "  {} {} — {} ({})",
            decision_label(f.decision),
            shown(&f.path),
            shown(&f.reason),
            f.rule_id
        ));
    }
    for n in &r.notes {
        h.line(format!("  note: {}", shown(n)));
    }
    h.warn(&o.warnings);
    h
}

pub fn workspace_history(o: &HistorySearch) -> Human {
    let mut h = Human::default();
    h.line(format!(
        "History of {} from an old location — read-only, nothing changed",
        o.folder
    ));
    if o.linked {
        h.line(format!(
            "  this folder is linked: it uses the history of {} (to stop: arkguard workspace unlink)",
            o.id
        ));
    } else if o.own_data {
        h.line("  this folder has history of its own — it is not linked to another (that would hide it)");
    } else if o.candidates.is_empty() {
        h.line("  no history of a moved folder matches this one");
    }
    for c in &o.candidates {
        let at = if c.old_paths.is_empty() {
            "old location not recorded".to_owned()
        } else {
            c.old_paths.join(" · ")
        };
        h.line(format!("  {} — was at {at}", c.id));
        h.line(format!(
            "    {} snapshot(s) · {} agent copy(ies) · rules: {} · agent setup: {} · {} of {} of its files are in this folder",
            c.snapshots,
            c.agent_copies,
            if c.has_rules { "yes" } else { "no" },
            if c.has_setup { "yes" } else { "no" },
            c.found,
            c.checked
        ));
        if c.old_location_unknown {
            h.line("    where it was is not recorded, so a copy cannot be told from a move — first check that the old folder exists nowhere (another drive, a backup)");
            h.line(format!(
                "    to use it here: arkguard workspace link {} --confirm {} --old-folder-gone",
                c.id, c.plan_id
            ));
        } else {
            h.line(format!(
                "    to use it here: arkguard workspace link {} --confirm {}",
                c.id, c.plan_id
            ));
        }
    }
    for n in &o.not_offered {
        h.line(format!("  not offered: {} — {}", n.id, n.why));
    }
    h.warn(&o.warnings);
    h
}

pub fn workspace_linked(o: &Linked) -> Human {
    let mut h = Human::default();
    h.line(format!(
        "{} now uses the history of {} (link saved in {}) — the old data was not moved or changed",
        o.folder, o.id, o.file
    ));
    h.line("  to undo: arkguard workspace unlink");
    h.warn(&o.warnings);
    h
}

pub fn workspace_unlink_plan(o: &UnlinkPlan) -> Human {
    let mut h = Human::default();
    h.line(format!(
        "Unlink preview — nothing changed yet: {} would stop using the history of {} (only {} is deleted · that history stays in the vault and can be linked again)",
        o.folder, o.id, o.file
    ));
    h.line(format!(
        "  to unlink: arkguard workspace unlink --confirm {}",
        o.plan_id
    ));
    h
}

pub fn workspace_unlinked(o: &Unlinked) -> Human {
    let mut h = Human::default();
    h.line(format!(
        "{} no longer uses the history of {} — that history is still in the vault (arkguard workspace history finds it again)",
        o.folder, o.previous_id
    ));
    h.warn(&o.warnings);
    h
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ux_1_agent_text_cannot_redraw_the_terminal() {
        let fake = "x\u{1b}[2K\r\u{1f7e2} ALLOW \u{202e}txt.exe";
        let out = shown(fake);
        assert!(
            !out.chars().any(|c| c.is_control() || is_hidden_char(c)),
            "{out}"
        );
        assert!(
            out.contains("\\u{1b}") && out.contains("\\u{d}") && out.contains("\\u{202e}"),
            "{out}"
        );
        assert_eq!(shown("src/main.rs"), "src/main.rs");
    }

    #[test]
    fn sbx_9_recover_preview_says_damaged_manifests_are_quarantined_not_deleted() {
        use arkguard_core::snapshot::{IncompleteSnapshot, RecoverPlan};
        let item = |id: &str, state| IncompleteSnapshot {
            id: id.to_owned(),
            since_unix_ms: 0,
            state,
        };
        let view = RecoverView {
            workspace_id: "w".to_owned(),
            plan: RecoverPlan {
                id: "p".to_owned(),
                readd: Vec::new(),
                remove: vec![item("broken1", IncompleteState::Broken)],
                in_progress: Vec::new(),
                unreadable: vec![item("other1", IncompleteState::Unreadable)],
                orphan_blobs: 0,
                quarantined: vec!["old1.dpapi".to_owned()],
                journal: None,
                journal_unreadable: None,
                operation_running: false,
            },
        };
        let text = recover_plan(&view, r"C:\my work").out;
        assert!(!text.contains("recover deletes it"), "{text}");
        assert!(
            text.contains("broken1 — stopped halfway or damaged")
                && text.contains("quarantine folder (kept, not deleted)"),
            "{text}"
        );
        assert!(
            text.contains("other1 — ") && text.contains("saved in another format) — kept"),
            "{text}"
        );
        assert!(text.contains("quarantine/old1.dpapi — "), "{text}");
        assert!(
            text.contains(r" snapshot recover --confirm p --workspace 'C:\my work'"),
            "{text}"
        );
    }

    #[test]
    fn utc_dates() {
        assert_eq!(utc(0), "1970-01-01 00:00 UTC");
        assert_eq!(utc(1_759_485_600_000), "2025-10-03 10:00 UTC");
        assert_eq!(utc(951_782_400_000), "2000-02-29 00:00 UTC");
    }

    #[test]
    fn rel_10_version_shows_the_recipient_and_warns_after_the_evaluation_ends() {
        let person = recipient::Recipient {
            format: recipient::FORMAT,
            id: "abcd2345".to_owned(),
            name: "Somchai Tester".to_owned(),
            organization: None,
            issued: "2026-10-24".to_owned(),
            evaluation_ends: Some("2026-11-23".to_owned()),
            version: ENGINE_VERSION.to_owned(),
        };
        let valid = |expired| RecipientState::Valid {
            recipient: person.clone(),
            expired,
        };
        let text = version_for(&valid(false));
        let first = text.lines().next().unwrap();
        assert_eq!(first, format!("arkguard {ENGINE_VERSION}+r.abcd2345"));
        assert!(
            text.contains("kit for: Somchai Tester · code r.abcd2345"),
            "{text}"
        );
        assert!(!text.contains(recipient::EXPIRED_NOTICE));
        assert!(version_for(&valid(true)).contains(recipient::EXPIRED_NOTICE));
        let broken = version_for(&RecipientState::Unreadable {
            detail: "hash mismatch".to_owned(),
        });
        assert!(broken.starts_with(&format!("arkguard {ENGINE_VERSION}\n")));
        assert!(broken.contains("unreadable: hash mismatch"));
        let plain = version_for(&RecipientState::None);
        assert_eq!(
            plain.lines().count(),
            4,
            "not a per-recipient kit = no recipient line"
        );
    }

    #[test]
    fn kebab_matches_json_names() {
        assert_eq!(kebab(&WriteAction::Create), "create");
        assert_eq!(
            kebab(&arkguard_core::snapshot::SnapshotReason::BeforeApply),
            "before-apply"
        );
    }

    #[test]
    fn exit_codes_are_distinct_from_verdict_colors() {
        for kind in [
            ErrorKind::Input,
            ErrorKind::NotFound,
            ErrorKind::Refused,
            ErrorKind::Terms,
            ErrorKind::Changed,
            ErrorKind::Storage,
            ErrorKind::LogBusy,
            ErrorKind::Internal,
            ErrorKind::Network,
            ErrorKind::Platform,
        ] {
            assert!(error_exit(kind) > 2, "{kind:?}");
        }
    }
}
