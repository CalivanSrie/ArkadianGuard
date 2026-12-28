use crate::changes::{ChangeItem, ChangeKind, Content, ItemStatus};
use crate::digest::{sha256_hex, sha256_hex_parts};
use crate::logs::{self, AuditRecord};
use crate::ops::{
    CheckInput, CheckSource, Env, ErrorKind, Evaluation, OpError, audit_before_write, color_id,
    evaluate, record_evaluation, rules,
};
use crate::paths::{SafePath, WorkspaceRoot};
use crate::secrets::SecretRules;
use crate::snapshot::{
    CaptureSummary, Confirmation, FileAction, FileState, Journal, JournalOp, RestoreOutcome,
    RestorePlan, SnapshotError, SnapshotLimits, SnapshotReason, SnapshotState, SnapshotStore,
    delete_workspace_file, journal_exists, read_current, verify_written, write_workspace_file,
};
use crate::text::{Decoded, Encoding, decode, encode};
use crate::verdict::{Color, Verdict};
use crate::workspace::read_file_bounded;
use serde::Serialize;
use std::collections::BTreeMap;

const PLAN_ID_LEN: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum WriteAction {
    Create,
    Modify,
    Delete,
}

impl WriteAction {
    fn id(self) -> &'static str {
        match self {
            WriteAction::Create => "create",
            WriteAction::Modify => "modify",
            WriteAction::Delete => "delete",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PlannedWrite {
    pub path: SafePath,
    pub action: WriteAction,
    pub before_sha256: Option<String>,
    pub after_sha256: Option<String>,
    pub encoding: Option<Encoding>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ApplyPlan {
    pub id: String,
    pub workspace_id: String,
    pub change_set_id: String,
    pub verdict: Verdict,
    pub writes: Vec<PlannedWrite>,
    pub snapshot: CaptureSummary,
    pub blockers: Vec<String>,
    pub warnings: Vec<String>,
}

impl ApplyPlan {
    pub fn allowed(&self) -> bool {
        self.blockers.is_empty()
    }
}

fn on_disk(root: &WorkspaceRoot, path: &SafePath, max: u64) -> Result<Option<Vec<u8>>, String> {
    match std::fs::symlink_metadata(path.to_fs_path(root)) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("cannot read file metadata: {e}")),
        Ok(_) => read_file_bounded(root, path, max)
            .map(Some)
            .map_err(|e| format!("cannot read the file: {e:?}")),
    }
}

struct Planner<'a> {
    root: &'a WorkspaceRoot,
    secrets: &'a SecretRules,
    max: u64,
    writes: Vec<(PlannedWrite, Option<Vec<u8>>)>,
    blockers: Vec<String>,
}

impl Planner<'_> {
    fn block(&mut self, path: &SafePath, why: &str) {
        self.blockers.push(format!("{path}: {why}"));
    }

    fn base(&mut self, path: &SafePath, old: &Content) -> Option<(String, Encoding)> {
        if let Some(rule) = self.secrets.classify_name(path.file_name()) {
            self.block(
                path,
                &format!(
                    "sensitive file name ({}) — the snapshot keeps no copy, so it cannot be rolled back · change this file yourself",
                    rule.id
                ),
            );
            return None;
        }
        let bytes = match on_disk(self.root, path, self.max) {
            Ok(Some(bytes)) => bytes,
            Ok(None) => {
                self.block(path, "this file is no longer in the workspace");
                return None;
            }
            Err(e) => {
                self.block(path, &e);
                return None;
            }
        };
        match (decode(&bytes), old.text()) {
            (Decoded::Text { text, encoding }, Some(seen)) if text == seen => {
                let found = self.secrets.secret_rule_ids(&text);
                if !found.is_empty() {
                    self.block(
                        path,
                        &format!(
                            "this file has a secret ({}) — the snapshot does not keep its content, so it cannot be rolled back · move the secret out (e.g. into .env), then preview again",
                            found.join(", ")
                        ),
                    );
                    return None;
                }
                Some((sha256_hex(&bytes), encoding))
            }
            (Decoded::Text { .. }, Some(_)) => {
                self.block(
                    path,
                    "the content on disk does not match what was checked — check again",
                );
                None
            }
            _ => {
                self.block(path, "not a readable text file — cannot be applied");
                None
            }
        }
    }

    fn put(
        &mut self,
        path: &SafePath,
        action: WriteAction,
        before: Option<String>,
        new: &Content,
        encoding: Encoding,
    ) {
        let Some(text) = new.text() else {
            self.block(path, "no text content after the change — cannot be applied");
            return;
        };
        if action == WriteAction::Create
            && let Some(rule) = self.secrets.classify_name(path.file_name())
        {
            self.block(
                path,
                &format!(
                    "sensitive file name ({}) — the snapshot does not keep this file, so this apply cannot be undone · create this file yourself",
                    rule.id
                ),
            );
            return;
        }
        let found = self.secrets.secret_rule_ids(text);
        if !found.is_empty() {
            self.block(
                path,
                &format!(
                    "the content after the change has a secret ({}) — the snapshot cannot keep this file, so this apply cannot be undone · take the secret out of the patch (e.g. read it from .env), then preview again",
                    found.join(", ")
                ),
            );
            return;
        }
        let bytes = encode(text, encoding);
        let write = PlannedWrite {
            path: path.clone(),
            action,
            before_sha256: before,
            after_sha256: Some(sha256_hex(&bytes)),
            encoding: Some(encoding),
        };
        self.writes.push((write, Some(bytes)));
    }

    fn create(&mut self, path: &SafePath, new: &Content, encoding: Encoding) {
        match on_disk(self.root, path, self.max) {
            Ok(None) => self.put(path, WriteAction::Create, None, new, encoding),
            Ok(Some(_)) => self.block(
                path,
                "a file with this name already exists — not overwritten",
            ),
            Err(e) => self.block(path, &e),
        }
    }

    fn delete(&mut self, path: &SafePath, before: String) {
        let write = PlannedWrite {
            path: path.clone(),
            action: WriteAction::Delete,
            before_sha256: Some(before),
            after_sha256: None,
            encoding: None,
        };
        self.writes.push((write, None));
    }

    fn item(&mut self, item: &ChangeItem) {
        match &item.change {
            ChangeKind::Added => self.create(&item.path, &item.new, Encoding::Utf8),
            ChangeKind::Modified => {
                if let Some((before, encoding)) = self.base(&item.path, &item.old) {
                    self.put(
                        &item.path,
                        WriteAction::Modify,
                        Some(before),
                        &item.new,
                        encoding,
                    );
                }
            }
            ChangeKind::Deleted => {
                if let Some((before, _)) = self.base(&item.path, &item.old) {
                    self.delete(&item.path, before);
                }
            }
            ChangeKind::Renamed { from } => {
                if let Some((before, encoding)) = self.base(from, &item.old) {
                    self.create(&item.path, &item.new, encoding);
                    self.delete(from, before);
                }
            }
        }
    }
}

fn plan_id(
    eval: &Evaluation,
    request: &CheckInput,
    writes: &[(PlannedWrite, Option<Vec<u8>>)],
    snapshot_list: Vec<String>,
) -> String {
    let mut parts = vec![
        "apply-v1".to_owned(),
        eval.changes.id.clone(),
        eval.policy.hash.clone(),
        color_id(eval.verdict.color).to_owned(),
    ];
    let mut scope = request.scope.clone();
    scope.sort();
    parts.extend(scope.into_iter().map(|s| format!("scope:{s}")));
    if let Some(ack) = &request.ack {
        parts.push(format!("ack-set:{}", ack.change_set_id));
        let mut paths = ack.paths.clone();
        paths.sort();
        parts.extend(paths.into_iter().map(|p| format!("ack:{p}")));
    }
    for (w, _) in writes {
        parts.push(format!(
            "{}:{}:{}:{}",
            w.action.id(),
            w.path,
            w.before_sha256.as_deref().unwrap_or("-"),
            w.after_sha256.as_deref().unwrap_or("-")
        ));
    }
    parts.extend(snapshot_list);
    let refs: Vec<&[u8]> = parts.iter().map(|p| p.as_bytes()).collect();
    sha256_hex_parts(&refs)[..PLAN_ID_LEN].to_owned()
}

fn interrupted_blocker(env: &Env, root: &WorkspaceRoot, op_held: bool) -> Option<String> {
    if !journal_exists(&env.dirs, root) {
        return None;
    }
    let store = match SnapshotStore::open(&env.dirs, root) {
        Ok(store) => store,
        Err(e) => {
            return Some(format!(
                "there is an apply/rollback record but the vault cannot be opened ({e})"
            ));
        }
    };
    if !op_held {
        match store.operation_running() {
            Ok(false) => {}
            Ok(true) => {
                return Some(
                    "an apply/rollback/recover job from another window is in progress — wait for it to finish, then preview again"
                        .to_owned(),
                );
            }
            Err(e) => {
                return Some(format!(
                    "cannot tell whether another job is in progress ({e})"
                ));
            }
        }
    }
    match store.journal() {
        Ok(Some(j)) => Some(j.interrupted().to_string()),
        Ok(None) => None,
        Err(e) => Some(format!(
            "there is a record of a job that stopped halfway but it is unreadable ({e})"
        )),
    }
}

struct Prepared {
    plan: ApplyPlan,
    contents: Vec<Option<Vec<u8>>>,
    eval: Evaluation,
}

fn prepare(
    env: &Env,
    root: &WorkspaceRoot,
    request: &CheckInput,
    warnings: &mut Vec<String>,
    op_held: bool,
) -> Result<Prepared, OpError> {
    if let CheckSource::SinceSnapshot(_) = request.source {
        return Err(OpError::new(
            ErrorKind::Input,
            "these changes are already in the workspace — use accept or rollback instead of apply",
        ));
    }
    let eval = evaluate(env, root, request, warnings)?;
    let rules = rules()?;
    let mut planner = Planner {
        root,
        secrets: rules.secrets,
        max: eval.policy.policy.limits.file_max_bytes,
        writes: Vec::new(),
        blockers: Vec::new(),
    };
    if eval.verdict.color == Color::Red {
        planner
            .blockers
            .push(format!("the verdict is red — {}", eval.verdict.summary));
    }
    for item in &eval.verdict.items {
        if item.status != ItemStatus::SafeToReview {
            planner
                .blockers
                .push(format!("{}: not safe-to-review yet", item.path));
        }
    }
    if eval.changes.items.is_empty() {
        planner.blockers.push("no changes to apply".to_owned());
    }
    for item in &eval.changes.items {
        planner.item(item);
    }
    if let Some(blocker) = interrupted_blocker(env, root, op_held) {
        planner.blockers.push(blocker);
    }
    let current = read_current(root, rules.secrets, &SnapshotLimits::default())?;
    if current.truncated {
        planner.blockers.push(
            "the workspace walk was incomplete (over the limit) — the pre-write snapshot would be incomplete, so apply cannot run".to_owned(),
        );
    }
    let mut writes = planner.writes;
    writes.sort_by_key(|(w, _)| w.action == WriteAction::Delete);
    let id = plan_id(&eval, request, &writes, current.list_parts());
    let (writes, contents): (Vec<PlannedWrite>, Vec<Option<Vec<u8>>>) = writes.into_iter().unzip();
    let plan = ApplyPlan {
        id,
        workspace_id: eval.workspace_id.clone(),
        change_set_id: eval.changes.id.clone(),
        verdict: eval.verdict.clone(),
        writes,
        snapshot: current.summary(),
        blockers: planner.blockers,
        warnings: Vec::new(),
    };
    Ok(Prepared {
        plan,
        contents,
        eval,
    })
}

pub fn apply_plan(
    env: &Env,
    root: &WorkspaceRoot,
    request: &CheckInput,
) -> Result<ApplyPlan, OpError> {
    let mut warnings = Vec::new();
    let prepared = prepare(env, root, request, &mut warnings, false)?;
    record_evaluation(env, &prepared.eval, "apply-preview", &mut warnings);
    let mut plan = prepared.plan;
    plan.warnings = warnings;
    Ok(plan)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct WriteFailure {
    pub path: SafePath,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ApplyOutcome {
    pub plan_id: String,
    pub change_set_id: String,
    pub color: Color,
    pub snapshot_id: String,
    pub done: Vec<PlannedWrite>,
    pub failure: Option<WriteFailure>,
    pub not_attempted: Vec<SafePath>,
    pub warnings: Vec<String>,
}

fn execute_write(
    root: &WorkspaceRoot,
    write: &PlannedWrite,
    bytes: Option<&[u8]>,
    max: u64,
) -> Result<(), String> {
    let now = on_disk(root, &write.path, max)?.map(|b| sha256_hex(&b));
    if now != write.before_sha256 {
        return Err("the file changed during apply — stopped before writing".to_owned());
    }
    match (write.action, bytes, write.after_sha256.as_deref()) {
        (WriteAction::Create | WriteAction::Modify, Some(bytes), Some(hash)) => {
            write_workspace_file(root, &write.path, bytes)?;
            verify_written(root, &write.path, hash)
        }
        (WriteAction::Delete, None, None) => delete_workspace_file(root, &write.path),
        _ => Err("the plan does not match the prepared content (internal error)".to_owned()),
    }
}

pub fn apply_execute(
    env: &Env,
    root: &WorkspaceRoot,
    request: &CheckInput,
    confirm_id: &str,
) -> Result<ApplyOutcome, OpError> {
    crate::ws_link::refuse_if_shared(env, root)?;
    let mut warnings = Vec::new();
    let store = SnapshotStore::open(&env.dirs, root)?;
    let op = store.lock_operation()?;
    let Prepared {
        plan,
        contents,
        eval,
    } = prepare(env, root, request, &mut warnings, true)?;
    record_evaluation(env, &eval, "apply-check", &mut warnings);
    if plan.id != confirm_id {
        return Err(OpError::new(
            ErrorKind::Changed,
            format!(
                "the plan changed after the preview (confirmed {confirm_id} but it is now {}) — the workspace, patch, scope or policy changed · look at the preview again and confirm once more",
                plan.id
            ),
        ));
    }
    if !plan.allowed() {
        return Err(OpError::new(
            ErrorKind::Refused,
            format!("cannot apply: {}", plan.blockers.join(" · ")),
        ));
    }
    let rules = rules()?;
    let base = AuditRecord {
        action: "apply-start".to_owned(),
        target: Some(plan.workspace_id.clone()),
        input_hash: Some(plan.change_set_id.clone()),
        policy_hash: Some(eval.policy.hash.clone()),
        rules: rules.versions(),
        result: "starting".to_owned(),
        detail: Some(format!("plan={} files={}", plan.id, plan.writes.len())),
    };
    logs::audit(&env.dirs, env.channel, &base).map_err(audit_before_write)?;

    store.ensure_not_interrupted(&op, None)?;
    let snapshot = store.create(
        root,
        rules.secrets,
        SnapshotReason::BeforeApply,
        &format!("before apply {}", plan.change_set_id),
        &SnapshotLimits::default(),
    )?;
    let manifest = store.load(&snapshot.id)?;
    let captured: BTreeMap<&SafePath, &str> = manifest
        .entries
        .iter()
        .map(|e| (&e.path, e.hash.as_str()))
        .collect();
    let mut missing: Vec<String> = plan
        .writes
        .iter()
        .filter(|w| {
            w.action != WriteAction::Create
                && captured.get(&w.path).copied() != w.before_sha256.as_deref()
        })
        .map(|w| w.path.as_str().to_owned())
        .collect();
    if missing.is_empty() {
        missing = manifest.unusable_blobs(
            &store,
            plan.writes
                .iter()
                .filter(|w| w.action != WriteAction::Create)
                .map(|w| &w.path),
        );
    }
    if manifest.truncated || !missing.is_empty() {
        let detail = if missing.is_empty() {
            "the workspace walk was incomplete".to_owned()
        } else {
            missing.join(", ")
        };
        env.audit(
            AuditRecord {
                action: "apply-done".to_owned(),
                result: "refused".to_owned(),
                detail: Some(format!("snapshot {} incomplete: {detail}", snapshot.id)),
                ..base.clone()
            },
            &mut warnings,
        );
        return Err(OpError::new(
            ErrorKind::Refused,
            format!(
                "the snapshot before apply did not keep every file to be changed ({detail}) — no file was changed"
            ),
        ));
    }

    let mut journal = Journal::new(
        JournalOp::Apply,
        &plan.id,
        &snapshot.id,
        None,
        plan.writes.iter().map(|w| {
            let action = if w.action == WriteAction::Delete {
                FileAction::Delete
            } else {
                FileAction::Write
            };
            (&w.path, action)
        }),
    );
    store.begin_journal(&op, &journal)?;

    let max = eval.policy.policy.limits.file_max_bytes;
    let mut done = Vec::new();
    let mut failure = None;
    let mut not_attempted = Vec::new();
    for (write, bytes) in plan.writes.iter().zip(&contents) {
        if failure.is_some() {
            not_attempted.push(write.path.clone());
            continue;
        }
        let state = match execute_write(root, write, bytes.as_deref(), max) {
            Ok(()) => {
                done.push(write.clone());
                FileState::Done
            }
            Err(detail) => {
                failure = Some(WriteFailure {
                    path: write.path.clone(),
                    detail,
                });
                FileState::Failed
            }
        };
        journal.mark(&write.path, state);
        if let Err(err) = store.update_journal(&op, &journal) {
            if failure.is_none() {
                failure = Some(WriteFailure {
                    path: write.path.clone(),
                    detail: format!(
                        "this file was written, but the journal could not be recorded — stopped before the next file ({err})"
                    ),
                });
            } else {
                warnings.push(format!(
                    "file {} failed, and its result could not be recorded in the journal ({err}) — the journal on disk still shows this file as pending",
                    write.path
                ));
            }
        }
    }
    if failure.is_none()
        && let Err(err) = store.finish_journal(&op)
    {
        warnings.push(format!(
            "apply finished but the job record could not be removed ({err}) — new jobs will be blocked until it is cleared with arkguard snapshot recover"
        ));
    }
    env.audit(
        AuditRecord {
            action: "apply-done".to_owned(),
            result: if failure.is_none() {
                "applied"
            } else {
                "partial"
            }
            .to_owned(),
            detail: Some(format!(
                "plan={} snapshot={} done={} failed={} not_attempted={}",
                plan.id,
                snapshot.id,
                done.len(),
                failure.is_some(),
                not_attempted.len()
            )),
            ..base
        },
        &mut warnings,
    );
    Ok(ApplyOutcome {
        plan_id: plan.id,
        change_set_id: plan.change_set_id,
        color: eval.verdict.color,
        snapshot_id: snapshot.id,
        done,
        failure,
        not_attempted,
        warnings,
    })
}

#[derive(Debug, Clone, Serialize)]
pub struct AcceptOutcome {
    pub workspace_id: String,
    pub snapshot_id: String,
    pub change_set_id: String,
    pub color: Color,
    pub warnings: Vec<String>,
}

pub fn accept(
    env: &Env,
    root: &WorkspaceRoot,
    request: &CheckInput,
    confirm_change_set_id: &str,
) -> Result<AcceptOutcome, OpError> {
    crate::ws_link::refuse_if_shared(env, root)?;
    let CheckSource::SinceSnapshot(snapshot_id) = &request.source else {
        return Err(OpError::new(
            ErrorKind::Input,
            "accept works only with workspace changes against a snapshot — use apply for patches",
        ));
    };
    let mut warnings = Vec::new();
    let store = SnapshotStore::open(&env.dirs, root)?;
    let op = store.lock_operation()?;
    let eval = evaluate(env, root, request, &mut warnings)?;
    record_evaluation(env, &eval, "accept-check", &mut warnings);
    if eval.changes.id != confirm_change_set_id {
        return Err(OpError::new(
            ErrorKind::Changed,
            format!(
                "the workspace changes changed after the check (confirmed {confirm_change_set_id} but it is now {}) — check again and confirm once more",
                eval.changes.id
            ),
        ));
    }
    if eval.verdict.color == Color::Red {
        return Err(OpError::new(
            ErrorKind::Refused,
            format!(
                "the verdict is red — cannot accept · roll back with rollback, or fix and check again ({})",
                eval.verdict.summary
            ),
        ));
    }
    store.ensure_not_interrupted(&op, None)?;
    logs::audit(
        &env.dirs,
        env.channel,
        &AuditRecord {
            action: "accept".to_owned(),
            target: Some(eval.workspace_id.clone()),
            input_hash: Some(eval.changes.id.clone()),
            policy_hash: Some(eval.policy.hash.clone()),
            rules: eval.rules_versions.clone(),
            result: color_id(eval.verdict.color).to_owned(),
            detail: Some(format!("snapshot={snapshot_id} → confirmed")),
        },
    )
    .map_err(audit_before_write)?;
    store.set_state(snapshot_id, SnapshotState::Confirmed)?;
    Ok(AcceptOutcome {
        workspace_id: eval.workspace_id,
        snapshot_id: snapshot_id.clone(),
        change_set_id: eval.changes.id,
        color: eval.verdict.color,
        warnings,
    })
}

#[derive(Debug, Clone, Serialize)]
pub struct RollbackPreview {
    pub workspace_id: String,
    pub plan: RestorePlan,
    pub interrupted: Option<Journal>,
    pub allowed: bool,
}

pub fn rollback_plan(
    env: &Env,
    root: &WorkspaceRoot,
    snapshot_id: &str,
) -> Result<RollbackPreview, OpError> {
    let rules = rules()?;
    let store = SnapshotStore::open(&env.dirs, root)?;
    let plan = store.plan_restore(root, rules.secrets, snapshot_id, &SnapshotLimits::default())?;
    let interrupted = store.journal()?;
    let allowed = interrupted
        .as_ref()
        .is_none_or(|j| j.allows_rollback_to(&plan.snapshot_id));
    Ok(RollbackPreview {
        workspace_id: store.workspace_id().to_owned(),
        plan,
        interrupted,
        allowed,
    })
}

#[derive(Debug, Clone, Serialize)]
pub struct RollbackOutcome {
    pub workspace_id: String,
    pub snapshot_id: String,
    pub outcome: RestoreOutcome,
    pub warnings: Vec<String>,
}

pub fn rollback_execute(
    env: &Env,
    root: &WorkspaceRoot,
    snapshot_id: &str,
    confirm_plan_id: &str,
) -> Result<RollbackOutcome, OpError> {
    crate::ws_link::refuse_if_shared(env, root)?;
    let rules = rules()?;
    let store = SnapshotStore::open(&env.dirs, root)?;
    let limits = SnapshotLimits::default();
    let plan = store.plan_restore(root, rules.secrets, snapshot_id, &limits)?;
    if plan.id != confirm_plan_id {
        return Err(SnapshotError::PlanChanged.into());
    }
    let base = AuditRecord {
        action: "rollback-start".to_owned(),
        target: Some(store.workspace_id().to_owned()),
        input_hash: Some(plan.id.clone()),
        rules: vec![format!("secrets={}", rules.secrets.version)],
        result: "starting".to_owned(),
        detail: Some(format!(
            "snapshot={snapshot_id} create={} overwrite={} delete={}",
            plan.create.len(),
            plan.overwrite.len(),
            plan.delete.len()
        )),
        ..AuditRecord::default()
    };
    logs::audit(&env.dirs, env.channel, &base).map_err(audit_before_write)?;
    let mut warnings = Vec::new();
    let result = store.execute_restore(
        root,
        rules.secrets,
        &plan,
        &Confirmation::for_plan_id(confirm_plan_id),
        &limits,
    );
    let (result_id, detail) = match &result {
        Ok(o) if o.failures.is_empty() => ("restored", None),
        Ok(o) => ("partial", Some(format!("failures={}", o.failures.len()))),
        Err(e) => ("refused", Some(e.to_string())),
    };
    env.audit(
        AuditRecord {
            action: "rollback-done".to_owned(),
            result: result_id.to_owned(),
            detail,
            ..base
        },
        &mut warnings,
    );
    Ok(RollbackOutcome {
        workspace_id: store.workspace_id().to_owned(),
        snapshot_id: snapshot_id.to_owned(),
        outcome: result?,
        warnings,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::logs::ChainKind;
    use crate::ops::tests::{patch_input, setup};
    use crate::ops::{check, snapshot_list};
    use std::fs;

    fn text_input(patch: &str, scope: &[&str]) -> CheckInput {
        CheckInput {
            source: CheckSource::PatchText(patch.to_owned()),
            scope: scope.iter().map(|s| (*s).to_owned()).collect(),
            ack: None,
        }
    }

    #[test]
    fn ux_5_apply_needs_matching_confirmation_then_writes_and_rolls_back() {
        let s = setup();
        let req = patch_input("01-clean.diff", &["src/**"]);
        let app = s.ws.path().join("src").join("app.py");
        let before = fs::read(&app).unwrap();
        let plan = apply_plan(&s.env, &s.root, &req).unwrap();
        assert!(plan.allowed(), "{:?}", plan.blockers);
        assert_eq!(plan.writes.len(), 1);
        assert_eq!(plan.writes[0].action, WriteAction::Modify);
        assert_eq!(
            fs::read(&app).unwrap(),
            before,
            "the preview must not touch the file"
        );

        let wrong = apply_execute(&s.env, &s.root, &req, "0000000000000000").unwrap_err();
        assert_eq!(wrong.kind, ErrorKind::Changed);
        assert_eq!(fs::read(&app).unwrap(), before);

        let done = apply_execute(&s.env, &s.root, &req, &plan.id).unwrap();
        assert!(done.failure.is_none() && done.done.len() == 1, "{done:?}");
        assert!(fs::read_to_string(&app).unwrap().contains("Hello, {name}!"));
        assert_eq!(
            apply_execute(&s.env, &s.root, &req, &plan.id)
                .unwrap_err()
                .kind,
            ErrorKind::Changed
        );

        let preview = rollback_plan(&s.env, &s.root, &done.snapshot_id).unwrap();
        assert_eq!(preview.plan.overwrite.len(), 1);
        assert_eq!(
            rollback_execute(&s.env, &s.root, &done.snapshot_id, "x")
                .unwrap_err()
                .kind,
            ErrorKind::Changed
        );
        let back = rollback_execute(&s.env, &s.root, &done.snapshot_id, &preview.plan.id).unwrap();
        assert!(back.outcome.failures.is_empty());
        assert_eq!(fs::read(&app).unwrap(), before);
        let audit = logs::verify(&s.env.dirs, ChainKind::Audit).unwrap();
        assert!(audit.broken.is_none(), "{audit:?}");
    }

    #[test]
    fn arc_4_red_verdict_is_never_applied() {
        let s = setup();
        let req = patch_input("03-secret.diff", &["src/**"]);
        let src = s.ws.path().join("src");
        let contents = || -> Vec<Vec<u8>> {
            let mut files: Vec<_> = fs::read_dir(&src)
                .unwrap()
                .map(|e| e.unwrap().path())
                .collect();
            files.sort();
            files.iter().map(|p| fs::read(p).unwrap()).collect()
        };
        let before = contents();
        let plan = apply_plan(&s.env, &s.root, &req).unwrap();
        assert!(!plan.allowed());
        assert!(plan.blockers[0].contains("red"), "{:?}", plan.blockers);
        let err = apply_execute(&s.env, &s.root, &req, &plan.id).unwrap_err();
        assert_eq!(err.kind, ErrorKind::Refused);
        assert!(!err.message.contains("ARKGUARDFAKE"));
        assert_eq!(contents(), before);
    }

    #[test]
    fn ux_5_workspace_change_after_preview_is_refused() {
        let s = setup();
        let req = patch_input("01-clean.diff", &["src/**"]);
        let plan = apply_plan(&s.env, &s.root, &req).unwrap();
        let app = s.ws.path().join("src").join("app.py");
        let edited = format!(
            "{}\n# edited by hand after the preview\n",
            fs::read_to_string(&app).unwrap()
        );
        fs::write(&app, &edited).unwrap();
        let err = apply_execute(&s.env, &s.root, &req, &plan.id).unwrap_err();
        assert_eq!(err.kind, ErrorKind::Changed);
        assert_eq!(fs::read_to_string(&app).unwrap(), edited);
    }

    #[test]
    fn io_2_apply_keeps_encoding_and_line_endings() {
        let s = setup();
        let file = s.ws.path().join("src").join("u16.txt");
        fs::write(&file, encode("a\r\nb\r\n", Encoding::Utf16Le)).unwrap();
        let req = text_input(
            "--- a/src/u16.txt\n+++ b/src/u16.txt\n@@ -1,2 +1,2 @@\n a\n-b\n+c\n",
            &["src/**"],
        );
        let plan = apply_plan(&s.env, &s.root, &req).unwrap();
        assert!(plan.allowed(), "{:?}", plan.blockers);
        assert_eq!(plan.writes[0].encoding, Some(Encoding::Utf16Le));
        apply_execute(&s.env, &s.root, &req, &plan.id).unwrap();
        assert_eq!(
            decode(&fs::read(&file).unwrap()),
            Decoded::Text {
                text: "a\r\nc\r\n".to_owned(),
                encoding: Encoding::Utf16Le
            }
        );
    }

    #[test]
    fn sbx_2_create_and_rename_are_rolled_back_completely() {
        let s = setup();
        let src = s.ws.path().join("src");
        let app_before = fs::read(src.join("app.py")).unwrap();
        let req = text_input(
            "--- /dev/null\n+++ b/src/new.py\n@@ -0,0 +1 @@\n+x = 1\n\
             diff --git a/src/app.py b/src/main.py\nsimilarity index 100%\nrename from src/app.py\nrename to src/main.py\n",
            &["src/**:add,modify,rename"],
        );
        let plan = apply_plan(&s.env, &s.root, &req).unwrap();
        assert!(
            plan.allowed(),
            "{:?} {:#?}",
            plan.blockers,
            plan.verdict.reasons
        );
        let actions: Vec<WriteAction> = plan.writes.iter().map(|w| w.action).collect();
        assert_eq!(
            actions.last(),
            Some(&WriteAction::Delete),
            "deletes must come last"
        );
        let done = apply_execute(&s.env, &s.root, &req, &plan.id).unwrap();
        assert!(done.failure.is_none(), "{done:?}");
        assert!(src.join("new.py").is_file() && src.join("main.py").is_file());
        assert!(!src.join("app.py").exists());

        let preview = rollback_plan(&s.env, &s.root, &done.snapshot_id).unwrap();
        rollback_execute(&s.env, &s.root, &done.snapshot_id, &preview.plan.id).unwrap();
        assert!(!src.join("new.py").exists() && !src.join("main.py").exists());
        assert_eq!(fs::read(src.join("app.py")).unwrap(), app_before);
    }

    #[test]
    fn sbx_2_patch_into_git_folder_is_never_written() {
        let s = setup();
        let req = text_input(
            "--- /dev/null\n+++ b/.git/hooks/pre-commit\n@@ -0,0 +1 @@\n+echo hi\n",
            &["**"],
        );
        let plan = apply_plan(&s.env, &s.root, &req).unwrap();
        assert_eq!(plan.verdict.color, Color::Red);
        assert!(!plan.allowed());
        assert!(apply_execute(&s.env, &s.root, &req, &plan.id).is_err());
        assert!(!s.ws.path().join(".git").exists());
    }

    #[test]
    fn sbx_7_apply_refuses_files_it_cannot_back_up_up_front() {
        let s = setup();
        let src = s.ws.path().join("src");
        let token = "ghp_ARKGUARDFAKE000000000000000000000000";
        fs::write(
            src.join("settings.py"),
            format!("TOKEN = '{token}'\nDEBUG = False\n"),
        )
        .unwrap();
        fs::write(src.join(".env"), "X=1\n").unwrap();
        let before = fs::read(src.join("settings.py")).unwrap();
        let req = text_input(
            &format!(
                "--- a/src/settings.py\n+++ b/src/settings.py\n@@ -1,2 +1,2 @@\n TOKEN = '{token}'\n-DEBUG = False\n+DEBUG = True\n\
                 --- a/src/.env\n+++ b/src/.env\n@@ -1 +1 @@\n-X=1\n+X=2\n"
            ),
            &["src/**"],
        );
        let plan = apply_plan(&s.env, &s.root, &req).unwrap();
        assert!(!plan.allowed());
        let has = |needle: &[&str]| {
            plan.blockers
                .iter()
                .any(|b| needle.iter().all(|n| b.contains(n)))
        };
        assert!(
            has(&[
                "src/settings.py",
                "github-token",
                "cannot be rolled back",
                ".env"
            ]),
            "{:?}",
            plan.blockers
        );
        assert!(
            has(&["src/.env", "env-file", "cannot be rolled back"]),
            "{:?}",
            plan.blockers
        );
        assert!(plan.blockers.iter().all(|b| !b.contains("ARKGUARDFAKE")));
        assert_eq!(
            apply_execute(&s.env, &s.root, &req, &plan.id)
                .unwrap_err()
                .kind,
            ErrorKind::Refused
        );
        assert_eq!(fs::read(src.join("settings.py")).unwrap(), before);
        assert_eq!(fs::read_to_string(src.join(".env")).unwrap(), "X=1\n");
        let skipped: Vec<&str> = plan
            .snapshot
            .skipped
            .iter()
            .map(|x| x.path.as_str())
            .collect();
        assert_eq!(skipped, ["src/.env", "src/settings.py"]);
    }

    #[test]
    fn sbx_7_apply_never_writes_what_rollback_could_not_undo() {
        let s = setup();
        let secret = text_input(
            "--- /dev/null\n+++ b/src/keys.py\n@@ -0,0 +1 @@\n+KEY = 'AKIAARKGUARDFAKE0001'\n",
            &["src/**"],
        );
        let plan = apply_plan(&s.env, &s.root, &secret).unwrap();
        assert!(
            plan.blockers.iter().any(|b| b.contains("src/keys.py")
                && b.contains("the content after the change has a secret")),
            "{:?}",
            plan.blockers
        );
        assert!(plan.writes.iter().all(|w| w.path.as_str() != "src/keys.py"));
        let sensitive = text_input(
            "--- /dev/null\n+++ b/src/.env.local\n@@ -0,0 +1 @@\n+MODE=dev\n",
            &["src/**"],
        );
        let plan = apply_plan(&s.env, &s.root, &sensitive).unwrap();
        assert!(
            plan.blockers
                .iter()
                .any(|b| b.contains("sensitive file name")),
            "{:?}",
            plan.blockers
        );
        assert_eq!(
            apply_execute(&s.env, &s.root, &sensitive, &plan.id)
                .unwrap_err()
                .kind,
            ErrorKind::Refused
        );
        assert!(!s.ws.path().join("src").join(".env.local").exists());
    }

    #[test]
    fn sbx_9_interrupted_apply_blocks_new_work_until_recovered() {
        let s = setup();
        let other = crate::ops::tests::snap(&s, "another one").snapshot.id;
        let req = patch_input("01-clean.diff", &["src/**"]);
        let plan = apply_plan(&s.env, &s.root, &req).unwrap();
        let done = apply_execute(&s.env, &s.root, &req, &plan.id).unwrap();
        let store = SnapshotStore::open(&s.env.dirs, &s.root).unwrap();
        let app = SafePath::parse("src/app.py").unwrap();
        let running = store.lock_operation().unwrap();
        store
            .begin_journal(
                &running,
                &Journal::new(
                    JournalOp::Apply,
                    "aaaaaaaaaaaaaaaa",
                    &done.snapshot_id,
                    None,
                    [(&app, FileAction::Write)],
                ),
            )
            .unwrap();

        let next = text_input(
            "--- /dev/null\n+++ b/src/extra.py\n@@ -0,0 +1 @@\n+x = 1\n",
            &["src/**"],
        );
        let busy = apply_plan(&s.env, &s.root, &next).unwrap();
        assert!(
            busy.blockers.iter().any(|b| b.contains("in progress")),
            "{:?}",
            busy.blockers
        );
        drop(running);
        let blocked = apply_plan(&s.env, &s.root, &next).unwrap();
        assert!(
            blocked
                .blockers
                .iter()
                .any(|b| b.contains("stopped halfway") && b.contains(&done.snapshot_id)),
            "{:?}",
            blocked.blockers
        );
        assert_eq!(
            apply_execute(&s.env, &s.root, &next, &blocked.id)
                .unwrap_err()
                .kind,
            ErrorKind::Refused
        );
        assert!(!s.ws.path().join("src").join("extra.py").exists());
        let since = CheckInput {
            source: CheckSource::SinceSnapshot(done.snapshot_id.clone()),
            scope: vec!["src/**".to_owned()],
            ack: None,
        };
        let checked = check(&s.env, &s.root, &since).unwrap();
        assert!(
            checked
                .warnings
                .iter()
                .any(|w| w.contains("stopped halfway")),
            "{:?}",
            checked.warnings
        );
        assert_eq!(
            accept(&s.env, &s.root, &since, &checked.report.change_set.id)
                .unwrap_err()
                .kind,
            ErrorKind::Refused
        );
        let wrong = rollback_plan(&s.env, &s.root, &other).unwrap();
        assert!(!wrong.allowed && wrong.interrupted.is_some());
        assert_eq!(
            rollback_execute(&s.env, &s.root, &other, &wrong.plan.id)
                .unwrap_err()
                .kind,
            ErrorKind::Refused
        );

        let back = rollback_plan(&s.env, &s.root, &done.snapshot_id).unwrap();
        assert!(back.allowed);
        rollback_execute(&s.env, &s.root, &done.snapshot_id, &back.plan.id).unwrap();
        assert_eq!(store.journal().unwrap(), None);
        let again = apply_plan(&s.env, &s.root, &next).unwrap();
        assert!(again.allowed(), "{:?}", again.blockers);
    }

    #[test]
    fn sbx_7_apply_preview_shows_what_the_snapshot_will_skip() {
        let s = setup();
        fs::write(s.ws.path().join(".env"), "X=1\n").unwrap();
        let req = patch_input("01-clean.diff", &["src/**"]);
        let plan = apply_plan(&s.env, &s.root, &req).unwrap();
        assert!(plan.allowed(), "{:?}", plan.blockers);
        assert!(plan.snapshot.files > 0 && !plan.snapshot.truncated);
        assert!(
            plan.snapshot
                .skipped
                .iter()
                .any(|x| x.path == ".env" && x.reason.to_string().contains("env-file")),
            "{:?}",
            plan.snapshot
        );
        fs::write(
            s.ws.path().join("README.md"),
            "token = ghp_ARKGUARDFAKE000000000000000000000000\n",
        )
        .unwrap();
        let app = s.ws.path().join("src").join("app.py");
        let before = fs::read(&app).unwrap();
        let err = apply_execute(&s.env, &s.root, &req, &plan.id).unwrap_err();
        assert_eq!(err.kind, ErrorKind::Changed);
        assert_eq!(fs::read(&app).unwrap(), before);
        let again = apply_plan(&s.env, &s.root, &req).unwrap();
        assert_ne!(again.id, plan.id);
        assert!(again.snapshot.skipped.iter().any(|x| x.path == "README.md"));
    }

    #[test]
    fn sbx_4_accept_confirms_snapshot_only_with_matching_id() {
        let s = setup();
        let req = patch_input("01-clean.diff", &["src/**"]);
        let plan = apply_plan(&s.env, &s.root, &req).unwrap();
        let done = apply_execute(&s.env, &s.root, &req, &plan.id).unwrap();
        let state = |s: &crate::ops::tests::Setup| {
            snapshot_list(&s.env, &s.root)
                .unwrap()
                .snapshots
                .into_iter()
                .find(|i| i.id == done.snapshot_id)
                .unwrap()
                .state
        };
        assert_eq!(state(&s), SnapshotState::Open);
        let since = CheckInput {
            source: CheckSource::SinceSnapshot(done.snapshot_id.clone()),
            scope: vec!["src/**".to_owned()],
            ack: None,
        };
        assert_eq!(
            accept(&s.env, &s.root, &req, "x").unwrap_err().kind,
            ErrorKind::Input
        );
        assert_eq!(
            accept(&s.env, &s.root, &since, "x").unwrap_err().kind,
            ErrorKind::Changed
        );
        assert_eq!(state(&s), SnapshotState::Open);
        let checked = check(&s.env, &s.root, &since).unwrap();
        let ok = accept(&s.env, &s.root, &since, &checked.report.change_set.id).unwrap();
        assert_eq!(ok.color, Color::Green);
        assert_eq!(state(&s), SnapshotState::Confirmed);
    }

    #[test]
    fn log_2_no_audit_means_no_write() {
        let s = setup();
        let req = patch_input("01-clean.diff", &["src/**"]);
        let plan = apply_plan(&s.env, &s.root, &req).unwrap();
        fs::remove_dir_all(&s.env.dirs.logs).unwrap();
        fs::write(&s.env.dirs.logs, "not a folder").unwrap();
        let app = s.ws.path().join("src").join("app.py");
        let before = fs::read(&app).unwrap();
        let err = apply_execute(&s.env, &s.root, &req, &plan.id).unwrap_err();
        assert_eq!(err.kind, ErrorKind::Storage, "{err}");
        assert_eq!(fs::read(&app).unwrap(), before);
    }
}
