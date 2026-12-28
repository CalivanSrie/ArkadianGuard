use crate::appdirs::AppDirs;
use crate::digest::{is_sha256_hex, sha256_hex, sha256_hex_parts};
use crate::fsutil::{now_unix_ms, unique_suffix, write_atomic};
use crate::paths::{SafePath, WorkspaceRoot, special_entry};
use crate::secrets::SecretRules;
use crate::text::{Decoded, decode};
use crate::vault::{self, Purpose, VaultError, VaultKey};
use crate::workspace::{DirRules, ReadError, WalkLimits, index_workspace, read_file_bounded};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fmt;
use std::fs;
use std::path::PathBuf;

mod extract;
mod journal;
pub use extract::{
    BlobProblem, ExportFailure, ExportOutcome, ExportPlan, ExportReady, FileProblem, SnapshotCheck,
    VerifyReport,
};
pub use journal::{FileAction, FileState, Journal, JournalFile, JournalOp, journal_exists};

const MANIFEST_FORMAT: u32 = 2;
const ID_LEN: usize = 16;
const META_LOCK: &str = ".lock";
const BLOB_LOCK: &str = ".blobs.lock";
const OP_LOCK: &str = ".op.lock";
const PENDING_EXT: &str = "pending";
const LOCK_TRIES: u32 = 200;
const LOCK_WAIT: std::time::Duration = std::time::Duration::from_millis(50);

pub(crate) struct VaultLock {
    _file: fs::File,
}

pub(crate) struct OpLock {
    _lock: VaultLock,
}

#[derive(Clone, Copy)]
pub(crate) enum LockMode {
    Shared,
    Exclusive,
}

fn try_lock(file: &fs::File, mode: LockMode) -> Result<bool, SnapshotError> {
    let result = match mode {
        LockMode::Shared => file.try_lock_shared(),
        LockMode::Exclusive => file.try_lock(),
    };
    match result {
        Ok(()) => Ok(true),
        Err(fs::TryLockError::WouldBlock) => Ok(false),
        Err(fs::TryLockError::Error(err)) => Err(io(err)),
    }
}

pub(crate) fn acquire(path: &std::path::Path, mode: LockMode) -> Result<VaultLock, SnapshotError> {
    let file = fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(path)
        .map_err(io)?;
    for _ in 0..LOCK_TRIES {
        if try_lock(&file, mode)? {
            return Ok(VaultLock { _file: file });
        }
        std::thread::sleep(LOCK_WAIT);
    }
    Err(SnapshotError::Busy)
}

fn modified_unix_ms(path: &std::path::Path) -> u64 {
    fs::metadata(path)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct SnapshotLimits {
    pub per_file_max: u64,
    pub total_max: u64,
    pub walk: WalkLimits,
}

impl Default for SnapshotLimits {
    fn default() -> Self {
        SnapshotLimits {
            per_file_max: 50 * 1024 * 1024,
            total_max: 1024 * 1024 * 1024,
            walk: WalkLimits::default(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SnapshotReason {
    Baseline,
    Manual,
    BeforeApply,
    BeforeRollback,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SnapshotState {
    Open,
    Confirmed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum ExcludeReason {
    Sensitive { rule_id: String },
    ContainsSecret { rules: Vec<String> },
    TooLarge { size: u64, max: u64 },
    BudgetExceeded { size: u64 },
    Unreadable { detail: String },
}

impl fmt::Display for ExcludeReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ExcludeReason::Sensitive { rule_id } => {
                write!(f, "sensitive file name ({rule_id}) — no copy kept")
            }
            ExcludeReason::ContainsSecret { rules } => {
                write!(
                    f,
                    "secret found in the content ({}) — no copy of the whole file kept",
                    rules.join(", ")
                )
            }
            ExcludeReason::TooLarge { size, max } => {
                write!(f, "{size} bytes (per-file limit {max})")
            }
            ExcludeReason::BudgetExceeded { size } => {
                write!(
                    f,
                    "over the snapshot's total limit (this file is {size} bytes)"
                )
            }
            ExcludeReason::Unreadable { detail } => write!(f, "unreadable: {detail}"),
        }
    }
}

impl ExcludeReason {
    fn plan_tag(&self) -> String {
        match self {
            ExcludeReason::Sensitive { rule_id } => format!("sensitive:{rule_id}"),
            ExcludeReason::ContainsSecret { rules } => format!("secret:{}", rules.join(",")),
            ExcludeReason::TooLarge { .. } => "too-large".to_owned(),
            ExcludeReason::BudgetExceeded { .. } => "budget".to_owned(),
            ExcludeReason::Unreadable { .. } => "unreadable".to_owned(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Excluded {
    pub path: String,
    pub reason: ExcludeReason,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ExcludedFile {
    path: String,
    reason: ExcludeReason,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    fingerprint: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Entry {
    pub path: SafePath,
    pub hash: String,
    pub size: u64,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct EntryFile {
    path: String,
    hash: String,
    size: u64,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ManifestFile {
    format: u32,
    id: String,
    workspace_id: String,
    created_unix_ms: u64,
    reason: SnapshotReason,
    label: String,
    truncated: bool,
    entries: Vec<EntryFile>,
    excluded: Vec<ExcludedFile>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Manifest {
    pub id: String,
    pub created_unix_ms: u64,
    pub reason: SnapshotReason,
    pub label: String,
    pub truncated: bool,
    pub entries: Vec<Entry>,
    pub excluded: Vec<Excluded>,
    #[serde(skip)]
    pub(crate) withheld: BTreeMap<SafePath, String>,
}

impl Manifest {
    pub(crate) fn unusable_blobs<'a>(
        &self,
        store: &SnapshotStore,
        paths: impl IntoIterator<Item = &'a SafePath>,
    ) -> Vec<String> {
        let by_path: BTreeMap<String, &str> = self
            .entries
            .iter()
            .map(|e| (e.path.key(), e.hash.as_str()))
            .collect();
        paths
            .into_iter()
            .filter(|p| {
                by_path
                    .get(&p.key())
                    .is_none_or(|hash| store.read_verified_blob(hash).is_none())
            })
            .map(|p| p.as_str().to_owned())
            .collect()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HistoryItem {
    pub id: String,
    pub created_unix_ms: u64,
    pub reason: SnapshotReason,
    pub label: String,
    pub state: SnapshotState,
    pub files: usize,
    pub excluded: usize,
    pub truncated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum SnapshotError {
    Io {
        detail: String,
    },
    Corrupt {
        detail: String,
    },
    NotFound {
        id: String,
    },
    Incomplete,
    PlanChanged,
    Integrity {
        paths: Vec<String>,
    },
    NotCaptured {
        paths: Vec<String>,
    },
    Locked {
        detail: String,
    },
    Busy,
    Destination {
        detail: String,
    },
    Interrupted {
        op: JournalOp,
        op_id: String,
        restore_point: String,
    },
}

impl fmt::Display for SnapshotError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SnapshotError::Io { detail } => {
                write!(f, "cannot read/write the snapshot store: {detail}")
            }
            SnapshotError::Corrupt { detail } => {
                write!(
                    f,
                    "snapshot data is malformed or was tampered with: {detail}"
                )
            }
            SnapshotError::NotFound { id } => write!(f, "snapshot {id} not found"),
            SnapshotError::Incomplete => write!(
                f,
                "the workspace or snapshot is incomplete (over the limit) — no rollback, so no wrong file is deleted"
            ),
            SnapshotError::PlanChanged => {
                write!(
                    f,
                    "the workspace changed after the preview, or the wrong plan was confirmed — please preview again"
                )
            }
            SnapshotError::Integrity { paths } => write!(
                f,
                "stored file content does not match its hash (may have been tampered with): {} — nothing was written",
                paths.join(", ")
            ),
            SnapshotError::NotCaptured { paths } => write!(
                f,
                "cannot back up these files before rolling back: {} — nothing was written",
                paths.join(", ")
            ),
            SnapshotError::Locked { detail } => write!(f, "cannot open ArkadianVault: {detail}"),
            SnapshotError::Busy => write!(
                f,
                "ArkadianVault is in use by another program (e.g. the GUI is creating a snapshot) — try again"
            ),
            SnapshotError::Destination { detail } => write!(f, "unusable destination: {detail}"),
            SnapshotError::Interrupted {
                op,
                op_id,
                restore_point,
            } => write!(
                f,
                "the earlier {op} job {op_id} stopped halfway — the workspace may be partly changed · undo that job: arkguard rollback {restore_point} · or check the workspace yourself and clear the record: arkguard snapshot recover"
            ),
        }
    }
}

impl From<VaultError> for SnapshotError {
    fn from(err: VaultError) -> Self {
        SnapshotError::Locked {
            detail: err.to_string(),
        }
    }
}

impl std::error::Error for SnapshotError {}

pub(crate) fn io(err: std::io::Error) -> SnapshotError {
    SnapshotError::Io {
        detail: err.to_string(),
    }
}

pub(crate) fn corrupt(detail: impl Into<String>) -> SnapshotError {
    SnapshotError::Corrupt {
        detail: detail.into(),
    }
}

fn initial_state(reason: SnapshotReason) -> SnapshotState {
    match reason {
        SnapshotReason::Baseline | SnapshotReason::Manual => SnapshotState::Confirmed,
        SnapshotReason::BeforeApply | SnapshotReason::BeforeRollback => SnapshotState::Open,
    }
}

fn workspace_dir(dirs: &AppDirs, root: &WorkspaceRoot) -> PathBuf {
    dirs.vault
        .join(vault::LAYOUT_DIR)
        .join("workspaces")
        .join(workspace_id(root))
}

pub fn workspace_id(root: &WorkspaceRoot) -> String {
    root.id().to_owned()
}

pub(crate) fn workspace_id_of(display: &str) -> String {
    crate::paths::path_id_of(display)
}

pub(crate) fn is_valid_id(id: &str) -> bool {
    id.len() == ID_LEN && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

pub(crate) struct Captured {
    pub(crate) entries: BTreeMap<SafePath, (String, u64)>,
    pub(crate) excluded: Vec<Excluded>,
    pub(crate) withheld: BTreeMap<SafePath, String>,
    pub(crate) truncated: bool,
}

impl Captured {
    pub(crate) fn summary(&self) -> CaptureSummary {
        CaptureSummary {
            files: self.entries.len(),
            bytes: self
                .entries
                .values()
                .fold(0u64, |sum, (_, size)| sum.saturating_add(*size)),
            skipped: self.excluded.clone(),
            truncated: self.truncated,
        }
    }

    pub(crate) fn list_parts(&self) -> Vec<String> {
        let mut parts = vec![format!("truncated:{}", self.truncated)];
        parts.extend(self.entries.keys().map(|p| format!("k:{p}")));
        parts.extend(
            self.excluded
                .iter()
                .map(|x| format!("x:{}:{}", x.path, x.reason.plan_tag())),
        );
        parts
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CaptureSummary {
    pub files: usize,
    pub bytes: u64,
    pub skipped: Vec<Excluded>,
    pub truncated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct KeepFile {
    pub path: SafePath,
    pub size: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CreatePlan {
    pub id: String,
    pub label: String,
    pub keep: Vec<KeepFile>,
    pub summary: CaptureSummary,
}

pub(crate) fn secrets_in(rules: &SecretRules, bytes: &[u8]) -> Vec<String> {
    match decode(bytes) {
        Decoded::Text { text, .. } => rules.secret_rule_ids(&text),
        Decoded::Binary | Decoded::InvalidEncoding => {
            let mut found = rules.secret_rule_ids(&String::from_utf8_lossy(bytes));
            if bytes.contains(&0) {
                let without_nul: Vec<u8> = bytes.iter().copied().filter(|b| *b != 0).collect();
                for id in rules.secret_rule_ids(&String::from_utf8_lossy(&without_nul)) {
                    if !found.contains(&id) {
                        found.push(id);
                    }
                }
            }
            found
        }
    }
}

fn create_plan_id(workspace_id: &str, label: &str, captured: &Captured) -> String {
    let mut parts = vec![
        "snapshot-create-v1".to_owned(),
        workspace_id.to_owned(),
        format!("label:{label}"),
    ];
    parts.extend(captured.list_parts());
    let refs: Vec<&[u8]> = parts.iter().map(|p| p.as_bytes()).collect();
    sha256_hex_parts(&refs)[..ID_LEN].to_owned()
}

pub fn plan_create(
    root: &WorkspaceRoot,
    rules: &SecretRules,
    label: &str,
    limits: &SnapshotLimits,
) -> Result<CreatePlan, SnapshotError> {
    let current = read_current(root, rules, limits)?;
    Ok(CreatePlan {
        id: create_plan_id(&workspace_id(root), label, &current),
        label: label.to_owned(),
        keep: current
            .entries
            .iter()
            .map(|(path, (_, size))| KeepFile {
                path: path.clone(),
                size: *size,
            })
            .collect(),
        summary: current.summary(),
    })
}

pub(crate) fn read_current(
    root: &WorkspaceRoot,
    rules: &SecretRules,
    limits: &SnapshotLimits,
) -> Result<Captured, SnapshotError> {
    capture(root, rules, limits, |_, _, _| Ok(()))
}

pub(crate) fn capture(
    root: &WorkspaceRoot,
    rules: &SecretRules,
    limits: &SnapshotLimits,
    sink: impl FnMut(&SafePath, &[u8], &str) -> Result<(), SnapshotError>,
) -> Result<Captured, SnapshotError> {
    capture_with(root, rules, limits, &[], sink)
}

fn under_pruned_dir(rules: &SecretRules, path: &SafePath) -> bool {
    let parts: Vec<&str> = path.as_str().split('/').collect();
    parts[..parts.len().saturating_sub(1)].iter().any(|part| {
        let lower = part.to_lowercase();
        rules.secret_dirs().contains(&lower) || rules.dependency_dirs().contains(&lower)
    })
}

fn hidden_file_size(root: &WorkspaceRoot, rules: &SecretRules, path: &SafePath) -> Option<u64> {
    if under_pruned_dir(rules, path) || check_parents(root, path, false).is_err() {
        return None;
    }
    let meta = fs::symlink_metadata(path.to_fs_path(root)).ok()?;
    (special_entry(&meta).is_none() && meta.is_file()).then_some(meta.len())
}

fn capture_with(
    root: &WorkspaceRoot,
    rules: &SecretRules,
    limits: &SnapshotLimits,
    also: &[&SafePath],
    mut sink: impl FnMut(&SafePath, &[u8], &str) -> Result<(), SnapshotError>,
) -> Result<Captured, SnapshotError> {
    let mut index = index_workspace(
        root,
        DirRules {
            secret_dirs: rules.secret_dirs(),
            dependency_dirs: rules.dependency_dirs(),
        },
        limits.walk,
    );
    if !index.truncated && !also.is_empty() {
        let mut known: HashSet<String> = index.files.iter().map(|f| f.path.key()).collect();
        for path in also {
            if known.contains(&path.key()) {
                continue;
            }
            if let Some(size) = hidden_file_size(root, rules, path) {
                known.insert(path.key());
                index.files.push(crate::workspace::IndexedFile {
                    path: (*path).clone(),
                    size,
                });
            }
        }
        index.files.sort_by(|a, b| a.path.cmp(&b.path));
    }
    let mut entries = BTreeMap::new();
    let mut excluded = Vec::new();
    let mut withheld = BTreeMap::new();
    let mut total = 0u64;
    for file in &index.files {
        let path = file.path.as_str().to_owned();
        let reason = if let Some(rule) = rules.classify_name(file.path.file_name()) {
            Some(ExcludeReason::Sensitive {
                rule_id: rule.id.clone(),
            })
        } else if file.size > limits.per_file_max {
            Some(ExcludeReason::TooLarge {
                size: file.size,
                max: limits.per_file_max,
            })
        } else if total.saturating_add(file.size) > limits.total_max {
            Some(ExcludeReason::BudgetExceeded { size: file.size })
        } else {
            None
        };
        if let Some(reason) = reason {
            excluded.push(Excluded { path, reason });
            continue;
        }
        match read_file_bounded(root, &file.path, limits.per_file_max) {
            Ok(bytes) => {
                let hash = sha256_hex(&bytes);
                let found = secrets_in(rules, &bytes);
                if !found.is_empty() {
                    withheld.insert(file.path.clone(), hash);
                    excluded.push(Excluded {
                        path,
                        reason: ExcludeReason::ContainsSecret { rules: found },
                    });
                    continue;
                }
                sink(&file.path, &bytes, &hash)?;
                let size = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
                total = total.saturating_add(size);
                entries.insert(file.path.clone(), (hash, size));
            }
            Err(ReadError::TooLarge { size, max }) => excluded.push(Excluded {
                path,
                reason: ExcludeReason::TooLarge { size, max },
            }),
            Err(err) => excluded.push(Excluded {
                path,
                reason: ExcludeReason::Unreadable {
                    detail: format!("{err:?}"),
                },
            }),
        }
    }
    Ok(Captured {
        entries,
        excluded,
        withheld,
        truncated: index.truncated,
    })
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Untouched {
    pub path: String,
    pub reason: UntouchedReason,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum UntouchedReason {
    NotCapturable { reason: ExcludeReason },
    NewNotCapturable { reason: ExcludeReason },
    NotAFile,
}

impl fmt::Display for UntouchedReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            UntouchedReason::NotCapturable {
                reason: reason @ ExcludeReason::ContainsSecret { .. },
            } => write!(
                f,
                "cannot be backed up now: {reason} · to roll this file back, move the secret out yourself (e.g. into .env), then preview again"
            ),
            UntouchedReason::NotCapturable { reason } => {
                write!(
                    f,
                    "cannot be backed up now: {reason} — once overwritten it could not come back, so it is not touched"
                )
            }
            UntouchedReason::NewNotCapturable { reason } => write!(
                f,
                "a new file after the snapshot that cannot be backed up: {reason} — rollback does not delete it (once deleted it could not come back) · check it, then delete or move it yourself if you did not create it"
            ),
            UntouchedReason::NotAFile => write!(f, "now a folder or link — not overwritten"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RestorePlan {
    pub id: String,
    pub snapshot_id: String,
    pub create: Vec<SafePath>,
    pub overwrite: Vec<SafePath>,
    pub delete: Vec<SafePath>,
    pub unchanged: usize,
    pub untouched: Vec<Untouched>,
    pub not_in_snapshot: Vec<Excluded>,
    pub safety_snapshot: CaptureSummary,
}

impl RestorePlan {
    pub fn is_empty(&self) -> bool {
        self.create.is_empty() && self.overwrite.is_empty() && self.delete.is_empty()
    }

    pub fn complete(&self) -> bool {
        self.untouched.is_empty()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Confirmation {
    plan_id: String,
}

impl Confirmation {
    pub fn for_plan_id(plan_id: &str) -> Self {
        Confirmation {
            plan_id: plan_id.to_owned(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RestoreFailure {
    pub path: String,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RestoreOutcome {
    pub safety_snapshot: Option<String>,
    pub written: usize,
    pub deleted: usize,
    pub failures: Vec<RestoreFailure>,
    pub untouched: Vec<Untouched>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct IncompleteSnapshot {
    pub id: String,
    pub since_unix_ms: u64,
    pub state: IncompleteState,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum IncompleteState {
    InProgress,
    Recoverable,
    Broken,
    Unreadable,
    Leftover,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RecoverPlan {
    pub id: String,
    pub readd: Vec<HistoryItem>,
    pub remove: Vec<IncompleteSnapshot>,
    pub in_progress: Vec<IncompleteSnapshot>,
    pub unreadable: Vec<IncompleteSnapshot>,
    pub orphan_blobs: usize,
    pub quarantined: Vec<String>,
    pub journal: Option<Journal>,
    pub journal_unreadable: Option<String>,
    pub operation_running: bool,
}

impl RecoverPlan {
    pub fn is_empty(&self) -> bool {
        self.readd.is_empty()
            && self.remove.is_empty()
            && self.orphan_blobs == 0
            && self.journal.is_none()
            && self.journal_unreadable.is_none()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RecoverOutcome {
    pub readded: usize,
    pub removed: usize,
    pub blobs_removed: usize,
    pub journal_cleared: bool,
}

#[derive(Debug, Clone)]
pub struct SnapshotStore {
    dir: PathBuf,
    workspace_id: String,
    key: VaultKey,
}

impl SnapshotStore {
    pub fn open(dirs: &AppDirs, root: &WorkspaceRoot) -> Result<Self, SnapshotError> {
        let key = VaultKey::open_or_create(&dirs.vault.join(vault::LAYOUT_DIR))?;
        let workspace_id = workspace_id(root);
        let dir = workspace_dir(dirs, root);
        fs::create_dir_all(dir.join("blobs")).map_err(io)?;
        fs::create_dir_all(dir.join("snapshots")).map_err(io)?;
        Ok(SnapshotStore {
            dir,
            workspace_id,
            key,
        })
    }

    pub fn workspace_id(&self) -> &str {
        &self.workspace_id
    }

    pub(crate) fn fingerprint(&self, sha256: &str) -> String {
        self.key.keyed_id("fingerprint", sha256.as_bytes())
    }

    fn blob_name(&self, hash: &str) -> String {
        self.key.keyed_id("blob", hash.as_bytes())
    }

    fn blob_path(&self, hash: &str) -> PathBuf {
        let name = self.blob_name(hash);
        self.dir.join("blobs").join(&name[..2]).join(name)
    }

    fn manifest_path(&self, id: &str) -> PathBuf {
        self.dir.join("snapshots").join(format!("{id}.dpapi"))
    }

    fn history_path(&self) -> PathBuf {
        self.dir.join("history.dpapi")
    }

    fn put_blob(&self, bytes: &[u8], hash: &str) -> Result<(), SnapshotError> {
        let path = self.blob_path(hash);
        if path.is_file() && self.read_blob_checked(hash).is_ok() {
            return Ok(());
        }
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(io)?;
        }
        let sealed = self.key.seal(Purpose::Blob, bytes)?;
        write_atomic(&path, &sealed).map_err(io)
    }

    pub(crate) fn read_verified_blob(&self, hash: &str) -> Option<Vec<u8>> {
        self.read_blob_checked(hash).ok()
    }

    fn read_sealed(
        &self,
        path: &std::path::Path,
        purpose: Purpose,
        what: &str,
    ) -> Result<Option<Vec<u8>>, SnapshotError> {
        let sealed = match fs::read(path) {
            Ok(bytes) => bytes,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(io(err)),
        };
        self.key
            .open(purpose, &sealed)
            .map(Some)
            .map_err(|e| corrupt(format!("{what}: cannot decrypt — the data was tampered with or belongs to another account ({e})")))
    }

    fn write_sealed(
        &self,
        path: &std::path::Path,
        purpose: Purpose,
        bytes: &[u8],
    ) -> Result<(), SnapshotError> {
        let sealed = self.key.seal(purpose, bytes)?;
        write_atomic(path, &sealed).map_err(io)
    }

    pub fn create_confirmed(
        &self,
        root: &WorkspaceRoot,
        rules: &SecretRules,
        label: &str,
        limits: &SnapshotLimits,
        confirmation: &Confirmation,
    ) -> Result<HistoryItem, SnapshotError> {
        let fresh = read_current(root, rules, limits)?;
        if create_plan_id(&self.workspace_id, label, &fresh) != confirmation.plan_id {
            return Err(SnapshotError::PlanChanged);
        }
        self.build(
            root,
            rules,
            limits,
            SnapshotReason::Manual,
            label,
            Some(&confirmation.plan_id),
            &[],
        )
    }

    pub(crate) fn create(
        &self,
        root: &WorkspaceRoot,
        rules: &SecretRules,
        reason: SnapshotReason,
        label: &str,
        limits: &SnapshotLimits,
    ) -> Result<HistoryItem, SnapshotError> {
        self.build(root, rules, limits, reason, label, None, &[])
    }

    fn pending_path(&self, id: &str) -> PathBuf {
        self.dir
            .join("snapshots")
            .join(format!("{id}.{PENDING_EXT}"))
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "the rollback safety snapshot must also capture files the snapshot holds but the walk now hides"
    )]
    fn build(
        &self,
        root: &WorkspaceRoot,
        rules: &SecretRules,
        limits: &SnapshotLimits,
        reason: SnapshotReason,
        label: &str,
        expected_plan: Option<&str>,
        also: &[&SafePath],
    ) -> Result<HistoryItem, SnapshotError> {
        let _blobs = acquire(&self.dir.join(BLOB_LOCK), LockMode::Shared)?;
        let id = sha256_hex_parts(&[
            self.workspace_id.as_bytes(),
            unique_suffix().as_bytes(),
            label.as_bytes(),
        ])[..ID_LEN]
            .to_owned();
        let marker = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(self.pending_path(&id))
            .map_err(io)?;
        marker.lock().map_err(io)?;
        let captured = capture_with(root, rules, limits, also, |_, bytes, hash| {
            self.put_blob(bytes, hash)
        })?;
        if let Some(expected) = expected_plan
            && create_plan_id(&self.workspace_id, label, &captured) != expected
        {
            return Err(SnapshotError::PlanChanged);
        }
        let item = self.save_manifest(&id, &captured, reason, label)?;
        drop(marker);
        let _ = fs::remove_file(self.pending_path(&id));
        Ok(item)
    }

    fn save_manifest(
        &self,
        id: &str,
        captured: &Captured,
        reason: SnapshotReason,
        label: &str,
    ) -> Result<HistoryItem, SnapshotError> {
        let created_unix_ms = now_unix_ms();
        let id = id.to_owned();
        let entries: Vec<EntryFile> = captured
            .entries
            .iter()
            .map(|(path, (hash, size))| EntryFile {
                path: path.as_str().to_owned(),
                hash: hash.clone(),
                size: *size,
            })
            .collect();
        let fingerprints: BTreeMap<&str, String> = captured
            .withheld
            .iter()
            .map(|(path, sha)| (path.as_str(), self.fingerprint(sha)))
            .collect();
        let excluded: Vec<ExcludedFile> = captured
            .excluded
            .iter()
            .map(|x| ExcludedFile {
                path: x.path.clone(),
                reason: x.reason.clone(),
                fingerprint: fingerprints.get(x.path.as_str()).cloned(),
            })
            .collect();
        let manifest = ManifestFile {
            format: MANIFEST_FORMAT,
            id: id.clone(),
            workspace_id: self.workspace_id.clone(),
            created_unix_ms,
            reason,
            label: label.to_owned(),
            truncated: captured.truncated,
            entries,
            excluded,
        };
        let json = serde_json::to_vec_pretty(&manifest).map_err(|e| corrupt(e.to_string()))?;
        self.write_sealed(&self.manifest_path(&id), Purpose::Manifest, &json)?;
        let item = HistoryItem {
            id,
            created_unix_ms,
            reason,
            label: label.to_owned(),
            state: initial_state(reason),
            files: manifest.entries.len(),
            excluded: manifest.excluded.len(),
            truncated: manifest.truncated,
        };
        let _meta = self.lock_meta()?;
        let mut history = self.history()?;
        history.push(item.clone());
        self.save_history(&history)?;
        Ok(item)
    }

    pub(crate) fn lock_meta(&self) -> Result<VaultLock, SnapshotError> {
        acquire(&self.dir.join(META_LOCK), LockMode::Exclusive)
    }

    pub(crate) fn lock_operation(&self) -> Result<OpLock, SnapshotError> {
        Ok(OpLock {
            _lock: acquire(&self.dir.join(OP_LOCK), LockMode::Exclusive)?,
        })
    }

    pub fn operation_running(&self) -> Result<bool, SnapshotError> {
        let file = match fs::OpenOptions::new()
            .read(true)
            .open(self.dir.join(OP_LOCK))
        {
            Ok(file) => file,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(err) => return Err(io(err)),
        };
        Ok(!try_lock(&file, LockMode::Exclusive)?)
    }

    pub fn history(&self) -> Result<Vec<HistoryItem>, SnapshotError> {
        let Some(bytes) = self.read_sealed(&self.history_path(), Purpose::History, "history")?
        else {
            return Ok(Vec::new());
        };
        let items: Vec<HistoryItem> =
            serde_json::from_slice(&bytes).map_err(|e| corrupt(format!("history: {e}")))?;
        let mut seen = HashSet::new();
        if let Some(bad) = items
            .iter()
            .find(|i| !is_valid_id(&i.id) || !seen.insert(i.id.clone()))
        {
            return Err(corrupt(format!(
                "history: invalid or duplicate id {:?}",
                bad.id
            )));
        }
        Ok(items)
    }

    fn save_history(&self, items: &[HistoryItem]) -> Result<(), SnapshotError> {
        let json = serde_json::to_vec_pretty(items).map_err(|e| corrupt(e.to_string()))?;
        self.write_sealed(&self.history_path(), Purpose::History, &json)
    }

    pub fn set_state(&self, id: &str, state: SnapshotState) -> Result<(), SnapshotError> {
        let _meta = self.lock_meta()?;
        let mut history = self.history()?;
        let item = history
            .iter_mut()
            .find(|i| i.id == id)
            .ok_or_else(|| SnapshotError::NotFound { id: id.to_owned() })?;
        item.state = state;
        self.save_history(&history)
    }

    pub fn load(&self, id: &str) -> Result<Manifest, SnapshotError> {
        if !is_valid_id(id) {
            return Err(SnapshotError::NotFound { id: id.to_owned() });
        }
        let Some(bytes) = self.read_sealed(&self.manifest_path(id), Purpose::Manifest, id)? else {
            return Err(SnapshotError::NotFound { id: id.to_owned() });
        };
        let file: ManifestFile =
            serde_json::from_slice(&bytes).map_err(|e| corrupt(format!("{id}: {e}")))?;
        if file.format != MANIFEST_FORMAT {
            return Err(corrupt(format!(
                "{id}: manifest format version {} cannot be used by this program version (supported: {MANIFEST_FORMAT}) — create a new snapshot",
                file.format
            )));
        }
        if file.id != id || file.workspace_id != self.workspace_id {
            return Err(corrupt(format!("{id}: id or workspace does not match")));
        }
        let mut seen = HashSet::new();
        let mut entries = Vec::with_capacity(file.entries.len());
        for e in file.entries {
            let path = SafePath::parse(&e.path)
                .map_err(|err| corrupt(format!("{id}: path {:?} rejected ({err})", e.path)))?;
            if !is_sha256_hex(&e.hash) {
                return Err(corrupt(format!("{id}: malformed hash of {path}")));
            }
            if !seen.insert(path.key()) {
                return Err(corrupt(format!("{id}: duplicate path {path}")));
            }
            entries.push(Entry {
                path,
                hash: e.hash,
                size: e.size,
            });
        }
        entries.sort_by(|a, b| a.path.cmp(&b.path));
        let mut excluded = Vec::with_capacity(file.excluded.len());
        let mut withheld = BTreeMap::new();
        for x in file.excluded {
            let path = SafePath::parse(&x.path).map_err(|err| {
                corrupt(format!("{id}: skipped path {:?} rejected ({err})", x.path))
            })?;
            match (&x.reason, x.fingerprint) {
                (ExcludeReason::ContainsSecret { rules }, Some(fp))
                    if !rules.is_empty() && is_sha256_hex(&fp) =>
                {
                    if withheld.insert(path, fp).is_some() {
                        return Err(corrupt(format!("{id}: duplicate skipped path {}", x.path)));
                    }
                }
                (ExcludeReason::ContainsSecret { .. }, _) | (_, Some(_)) => {
                    return Err(corrupt(format!(
                        "{id}: data of skipped file {} is inconsistent (fingerprint)",
                        x.path
                    )));
                }
                (_, None) => {}
            }
            excluded.push(Excluded {
                path: x.path,
                reason: x.reason,
            });
        }
        Ok(Manifest {
            id: file.id,
            created_unix_ms: file.created_unix_ms,
            reason: file.reason,
            label: file.label,
            truncated: file.truncated,
            entries,
            excluded,
            withheld,
        })
    }

    pub fn plan_restore(
        &self,
        root: &WorkspaceRoot,
        rules: &SecretRules,
        id: &str,
        limits: &SnapshotLimits,
    ) -> Result<RestorePlan, SnapshotError> {
        let manifest = self.load(id)?;
        let also: Vec<&SafePath> = manifest.entries.iter().map(|e| &e.path).collect();
        let current = capture_with(root, rules, limits, &also, |_, _, _| Ok(()))?;
        if manifest.truncated || current.truncated {
            return Err(SnapshotError::Incomplete);
        }
        let not_capturable: BTreeMap<String, &ExcludeReason> = current
            .excluded
            .iter()
            .map(|x| (x.path.to_lowercase(), &x.reason))
            .collect();
        let excluded_in_snapshot: BTreeSet<String> = manifest
            .excluded
            .iter()
            .map(|x| x.path.to_lowercase())
            .collect();
        let in_snapshot: BTreeSet<String> = manifest.entries.iter().map(|e| e.path.key()).collect();
        let current_by_key: BTreeMap<String, (&SafePath, &String)> = current
            .entries
            .iter()
            .map(|(path, (hash, _))| (path.key(), (path, hash)))
            .collect();

        let mut create = Vec::new();
        let mut overwrite = Vec::new();
        let mut unchanged = 0usize;
        let mut untouched = Vec::new();
        for entry in &manifest.entries {
            let found = current
                .entries
                .get_key_value(&entry.path)
                .map(|(path, (hash, _))| (path, hash))
                .or_else(|| current_by_key.get(&entry.path.key()).copied());
            match found {
                Some((path, hash)) if *hash == entry.hash && *path == entry.path => unchanged += 1,
                Some(_) => overwrite.push(entry.path.clone()),
                None => {
                    if let Some(reason) = not_capturable.get(&entry.path.key()) {
                        untouched.push(Untouched {
                            path: entry.path.as_str().to_owned(),
                            reason: UntouchedReason::NotCapturable {
                                reason: (*reason).clone(),
                            },
                        });
                    } else if fs::symlink_metadata(entry.path.to_fs_path(root)).is_ok() {
                        untouched.push(Untouched {
                            path: entry.path.as_str().to_owned(),
                            reason: UntouchedReason::NotAFile,
                        });
                    } else {
                        create.push(entry.path.clone());
                    }
                }
            }
        }
        let delete: Vec<SafePath> = current
            .entries
            .keys()
            .filter(|p| !in_snapshot.contains(&p.key()) && !excluded_in_snapshot.contains(&p.key()))
            .cloned()
            .collect();
        for x in &current.excluded {
            let lower = x.path.to_lowercase();
            let known = in_snapshot.contains(&lower) || excluded_in_snapshot.contains(&lower);
            if !known {
                untouched.push(Untouched {
                    path: x.path.clone(),
                    reason: UntouchedReason::NewNotCapturable {
                        reason: x.reason.clone(),
                    },
                });
            }
        }
        untouched.sort_by(|a, b| a.path.cmp(&b.path));

        let mut parts: Vec<Vec<u8>> = vec![b"restore-v1".to_vec(), id.as_bytes().to_vec()];
        for p in &create {
            parts.push(format!("c:{p}").into_bytes());
        }
        for p in overwrite.iter().chain(delete.iter()) {
            let (now, hash) = current
                .entries
                .get_key_value(p)
                .map(|(path, (hash, _))| (path, hash))
                .or_else(|| current_by_key.get(&p.key()).copied())
                .map_or(("", ""), |(path, hash)| (path.as_str(), hash.as_str()));
            parts.push(format!("m:{p}:{now}:{hash}").into_bytes());
        }
        for u in &untouched {
            parts.push(format!("u:{}", u.path).into_bytes());
        }
        parts.extend(current.list_parts().into_iter().map(String::into_bytes));
        let refs: Vec<&[u8]> = parts.iter().map(Vec::as_slice).collect();
        let plan_id = sha256_hex_parts(&refs)[..ID_LEN].to_owned();

        Ok(RestorePlan {
            id: plan_id,
            snapshot_id: manifest.id,
            create,
            overwrite,
            delete,
            unchanged,
            untouched,
            not_in_snapshot: manifest.excluded,
            safety_snapshot: current.summary(),
        })
    }

    pub fn execute_restore(
        &self,
        root: &WorkspaceRoot,
        rules: &SecretRules,
        plan: &RestorePlan,
        confirmation: &Confirmation,
        limits: &SnapshotLimits,
    ) -> Result<RestoreOutcome, SnapshotError> {
        if confirmation.plan_id != plan.id {
            return Err(SnapshotError::PlanChanged);
        }
        let op = self.lock_operation()?;
        let fresh = self.plan_restore(root, rules, &plan.snapshot_id, limits)?;
        if fresh.id != plan.id {
            return Err(SnapshotError::PlanChanged);
        }
        self.ensure_not_interrupted(&op, Some(&fresh.snapshot_id))?;
        if fresh.is_empty() {
            if fresh.complete() {
                self.finish_journal(&op)?;
            }
            return Ok(RestoreOutcome {
                safety_snapshot: None,
                written: 0,
                deleted: 0,
                failures: Vec::new(),
                untouched: fresh.untouched,
            });
        }
        let manifest = self.load(&fresh.snapshot_id)?;
        let wanted: BTreeSet<&SafePath> =
            fresh.create.iter().chain(fresh.overwrite.iter()).collect();
        let to_write: Vec<&Entry> = manifest
            .entries
            .iter()
            .filter(|e| wanted.contains(&e.path))
            .collect();
        let corrupted: Vec<String> = to_write
            .iter()
            .filter(|e| self.read_verified_blob(&e.hash).is_none())
            .map(|e| e.path.as_str().to_owned())
            .collect();
        if !corrupted.is_empty() {
            return Err(SnapshotError::Integrity { paths: corrupted });
        }

        let also: Vec<&SafePath> = manifest.entries.iter().map(|e| &e.path).collect();
        let safety = self.build(
            root,
            rules,
            limits,
            SnapshotReason::BeforeRollback,
            &format!("before rolling back to {}", fresh.snapshot_id),
            None,
            &also,
        )?;
        let safety_manifest = self.load(&safety.id)?;
        let captured: BTreeSet<String> = safety_manifest
            .entries
            .iter()
            .map(|e| e.path.key())
            .collect();
        let not_captured: Vec<String> = fresh
            .overwrite
            .iter()
            .chain(fresh.delete.iter())
            .filter(|p| !captured.contains(&p.key()))
            .map(|p| p.as_str().to_owned())
            .collect();
        if safety_manifest.truncated || !not_captured.is_empty() {
            return Err(SnapshotError::NotCaptured {
                paths: not_captured,
            });
        }
        let unusable =
            safety_manifest.unusable_blobs(self, fresh.overwrite.iter().chain(fresh.delete.iter()));
        if !unusable.is_empty() {
            return Err(SnapshotError::Integrity { paths: unusable });
        }

        let mut journal = Journal::new(
            JournalOp::Rollback,
            &fresh.id,
            &safety.id,
            Some(&fresh.snapshot_id),
            to_write
                .iter()
                .map(|e| (&e.path, FileAction::Write))
                .chain(fresh.delete.iter().map(|p| (p, FileAction::Delete))),
        );
        self.begin_journal(&op, &journal)?;

        let mut failures = Vec::new();
        let mut written = 0usize;
        let mut deleted = 0usize;
        let steps = to_write
            .iter()
            .map(|e| (&e.path, Some(e)))
            .chain(fresh.delete.iter().map(|p| (p, None)));
        for (path, entry) in steps {
            let result = match entry {
                Some(entry) => match self.read_verified_blob(&entry.hash) {
                    Some(bytes) => match_name_case(root, path)
                        .and_then(|()| write_workspace_file(root, path, &bytes))
                        .and_then(|()| verify_written(root, path, &entry.hash)),
                    None => Err("stored content did not match its hash during writing".to_owned()),
                },
                None => delete_workspace_file(root, path),
            };
            let state = match result {
                Ok(()) => {
                    if entry.is_some() {
                        written += 1;
                    } else {
                        deleted += 1;
                    }
                    FileState::Done
                }
                Err(detail) => {
                    failures.push(RestoreFailure {
                        path: path.as_str().to_owned(),
                        detail,
                    });
                    FileState::Failed
                }
            };
            journal.mark(path, state);
            if let Err(err) = self.update_journal(&op, &journal) {
                failures.push(RestoreFailure {
                    path: path.as_str().to_owned(),
                    detail: format!(
                        "could not record the journal — stopped before the next file ({err})"
                    ),
                });
                break;
            }
        }
        if failures.is_empty()
            && let Err(err) = self.finish_journal(&op)
        {
            failures.push(RestoreFailure {
                path: "(journal)".to_owned(),
                detail: format!(
                    "rollback finished but the job record could not be removed ({err}) — clear it with arkguard snapshot recover"
                ),
            });
        }
        Ok(RestoreOutcome {
            safety_snapshot: Some(safety.id),
            written,
            deleted,
            failures,
            untouched: fresh.untouched,
        })
    }

    fn orphan_blobs(&self, extra: &[String]) -> Result<Vec<PathBuf>, SnapshotError> {
        let mut referenced = HashSet::new();
        let ids: Vec<String> = self.history()?.into_iter().map(|h| h.id).collect();
        for id in ids.iter().chain(extra) {
            for entry in self.load(id)?.entries {
                referenced.insert(self.blob_name(&entry.hash));
            }
        }
        let mut orphans = Vec::new();
        for shard in fs::read_dir(self.dir.join("blobs")).map_err(io)? {
            let shard = shard.map_err(io)?.path();
            if !shard.is_dir() {
                continue;
            }
            for blob in fs::read_dir(&shard).map_err(io)? {
                let blob = blob.map_err(io)?.path();
                let name = blob.file_name().and_then(|n| n.to_str()).unwrap_or("");
                if is_sha256_hex(name) && !referenced.contains(name) {
                    orphans.push(blob);
                }
            }
        }
        orphans.sort();
        Ok(orphans)
    }

    fn marker_busy(&self, id: &str) -> Result<bool, SnapshotError> {
        let file = match fs::OpenOptions::new()
            .read(true)
            .open(self.pending_path(id))
        {
            Ok(file) => file,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => return Ok(true),
            Err(err) => return Err(io(err)),
        };
        Ok(!try_lock(&file, LockMode::Exclusive)?)
    }

    pub fn incomplete(&self) -> Result<Vec<IncompleteSnapshot>, SnapshotError> {
        let history: HashSet<String> = self.history()?.into_iter().map(|h| h.id).collect();
        let mut markers = BTreeSet::new();
        let mut manifests = BTreeSet::new();
        for entry in fs::read_dir(self.dir.join("snapshots")).map_err(io)? {
            let path = entry.map_err(io)?.path();
            let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("");
            let ext = path.extension().and_then(|s| s.to_str()).unwrap_or("");
            if !is_valid_id(stem) {
                continue;
            }
            if ext == PENDING_EXT {
                markers.insert(stem.to_owned());
            } else if ext == "dpapi" {
                manifests.insert(stem.to_owned());
            }
        }
        let candidates: BTreeSet<&String> = markers
            .iter()
            .chain(manifests.iter().filter(|id| !history.contains(*id)))
            .collect();
        let mut out = Vec::with_capacity(candidates.len());
        for id in candidates {
            let has_marker = markers.contains(id);
            let state = if has_marker && self.marker_busy(id)? {
                IncompleteState::InProgress
            } else if history.contains(id) {
                IncompleteState::Leftover
            } else if !manifests.contains(id) {
                IncompleteState::Broken
            } else {
                match self.load(id) {
                    Ok(_) => IncompleteState::Recoverable,
                    Err(SnapshotError::Corrupt { .. }) if self.foreign_format(id) => {
                        IncompleteState::Unreadable
                    }
                    Err(SnapshotError::Corrupt { .. } | SnapshotError::NotFound { .. }) => {
                        IncompleteState::Broken
                    }
                    Err(_) => IncompleteState::Unreadable,
                }
            };
            let since_unix_ms = if has_marker {
                modified_unix_ms(&self.pending_path(id))
            } else {
                modified_unix_ms(&self.manifest_path(id))
            };
            out.push(IncompleteSnapshot {
                id: id.clone(),
                since_unix_ms,
                state,
            });
        }
        Ok(out)
    }

    fn foreign_format(&self, id: &str) -> bool {
        let Ok(Some(bytes)) = self.read_sealed(&self.manifest_path(id), Purpose::Manifest, id)
        else {
            return false;
        };
        serde_json::from_slice::<serde_json::Value>(&bytes)
            .ok()
            .and_then(|v| v.get("format").and_then(serde_json::Value::as_u64))
            .is_some_and(|format| format != u64::from(MANIFEST_FORMAT))
    }

    fn quarantine_dir(&self) -> PathBuf {
        self.dir.join("quarantine")
    }

    pub fn quarantined(&self) -> Result<Vec<String>, SnapshotError> {
        let entries = match fs::read_dir(self.quarantine_dir()) {
            Ok(entries) => entries,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(err) => return Err(io(err)),
        };
        let mut names = Vec::new();
        for entry in entries {
            names.push(
                entry
                    .map_err(io)?
                    .file_name()
                    .to_string_lossy()
                    .into_owned(),
            );
        }
        names.sort();
        Ok(names)
    }

    fn quarantine_manifest(&self, id: &str) -> Result<(), SnapshotError> {
        let from = self.manifest_path(id);
        if !from.exists() {
            return Ok(());
        }
        let dir = self.quarantine_dir();
        fs::create_dir_all(&dir).map_err(io)?;
        let mut to = dir.join(format!("{id}.dpapi"));
        if to.exists() {
            to = dir.join(format!("{id}-{}.dpapi", unique_suffix()));
        }
        fs::rename(&from, &to).map_err(io)
    }

    fn history_item_of(&self, id: &str) -> Result<HistoryItem, SnapshotError> {
        let m = self.load(id)?;
        Ok(HistoryItem {
            id: m.id,
            created_unix_ms: m.created_unix_ms,
            reason: m.reason,
            label: m.label,
            state: initial_state(m.reason),
            files: m.entries.len(),
            excluded: m.excluded.len(),
            truncated: m.truncated,
        })
    }

    fn recover_parts(
        &self,
        op: Option<&OpLock>,
    ) -> Result<(RecoverPlan, Vec<PathBuf>), SnapshotError> {
        let mut readd = Vec::new();
        let mut remove = Vec::new();
        let mut in_progress = Vec::new();
        let mut unreadable = Vec::new();
        for item in self.incomplete()? {
            match item.state {
                IncompleteState::InProgress => in_progress.push(item),
                IncompleteState::Unreadable => unreadable.push(item),
                IncompleteState::Recoverable => readd.push(self.history_item_of(&item.id)?),
                IncompleteState::Broken | IncompleteState::Leftover => remove.push(item),
            }
        }
        readd.sort_by_key(|h| h.created_unix_ms);
        let quarantined = self.quarantined()?;
        let to_quarantine = remove
            .iter()
            .any(|x| x.state == IncompleteState::Broken && self.manifest_path(&x.id).exists());
        let orphans = if in_progress.is_empty()
            && unreadable.is_empty()
            && quarantined.is_empty()
            && !to_quarantine
        {
            let ids: Vec<String> = readd.iter().map(|h| h.id.clone()).collect();
            self.orphan_blobs(&ids)?
        } else {
            Vec::new()
        };
        let mut parts = vec!["recover-v1".to_owned()];
        parts.extend(readd.iter().map(|h| format!("readd:{}", h.id)));
        parts.extend(
            remove
                .iter()
                .map(|x| format!("remove:{}:{:?}", x.id, x.state)),
        );
        parts.extend(in_progress.iter().map(|x| format!("busy:{}", x.id)));
        parts.extend(unreadable.iter().map(|x| format!("unreadable:{}", x.id)));
        parts.extend(quarantined.iter().map(|q| format!("quarantined:{q}")));
        parts.extend(orphans.iter().map(|p| {
            format!(
                "blob:{}",
                p.file_name().and_then(|n| n.to_str()).unwrap_or("")
            )
        }));
        let (journal, journal_unreadable) = match self.read_journal() {
            Ok(journal) => (journal, None),
            Err(SnapshotError::Corrupt { detail }) => (None, Some(detail)),
            Err(err) => return Err(err),
        };
        if let Some(j) = &journal {
            parts.push(format!("journal:{}:{}", j.op, j.op_id));
            parts.extend(
                j.files
                    .iter()
                    .map(|f| format!("jf:{}:{:?}:{:?}", f.path, f.action, f.state)),
            );
        }
        if let Some(detail) = &journal_unreadable {
            parts.push(format!("journal-unreadable:{detail}"));
        }
        let operation_running = op.is_none() && self.operation_running()?;
        if operation_running {
            parts.push("operation-running".to_owned());
        }
        let refs: Vec<&[u8]> = parts.iter().map(|p| p.as_bytes()).collect();
        let plan = RecoverPlan {
            id: sha256_hex_parts(&refs)[..ID_LEN].to_owned(),
            readd,
            remove,
            in_progress,
            unreadable,
            orphan_blobs: orphans.len(),
            quarantined,
            journal,
            journal_unreadable,
            operation_running,
        };
        Ok((plan, orphans))
    }

    pub fn plan_recover(&self) -> Result<RecoverPlan, SnapshotError> {
        Ok(self.recover_parts(None)?.0)
    }

    pub fn execute_recover(
        &self,
        confirmation: &Confirmation,
    ) -> Result<RecoverOutcome, SnapshotError> {
        let op = self.lock_operation()?;
        let _blobs = acquire(&self.dir.join(BLOB_LOCK), LockMode::Exclusive)?;
        let _meta = self.lock_meta()?;
        let (plan, orphans) = self.recover_parts(Some(&op))?;
        if plan.id != confirmation.plan_id {
            return Err(SnapshotError::PlanChanged);
        }
        if !plan.readd.is_empty() {
            let mut history = self.history()?;
            history.extend(plan.readd.iter().cloned());
            self.save_history(&history)?;
        }
        let remove_if_exists = |path: PathBuf| match fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(io(err)),
        };
        for item in &plan.readd {
            remove_if_exists(self.pending_path(&item.id))?;
        }
        for item in &plan.remove {
            remove_if_exists(self.pending_path(&item.id))?;
            if item.state == IncompleteState::Broken {
                self.quarantine_manifest(&item.id)?;
            }
        }
        for blob in &orphans {
            remove_if_exists(blob.clone())?;
        }
        let clear_journal = plan.journal.is_some() || plan.journal_unreadable.is_some();
        if clear_journal {
            self.finish_journal(&op)?;
        }
        Ok(RecoverOutcome {
            readded: plan.readd.len(),
            removed: plan.remove.len(),
            blobs_removed: orphans.len(),
            journal_cleared: clear_journal,
        })
    }
}

fn hold_dir(path: &std::path::Path) -> Result<fs::File, String> {
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_SHARE_READ_WRITE: u32 = 0x3;
        const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        options
            .share_mode(FILE_SHARE_READ_WRITE)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let refused = |detail: String| {
        format!(
            "{} is not a real folder (may be a link) or is being changed: {detail}",
            path.display()
        )
    };
    let opened = if cfg!(unix) {
        arkguard_winsec::open_without_following(path)
    } else {
        options.open(path)
    };
    let dir = opened.map_err(|e| refused(e.to_string()))?;
    let meta = dir.metadata().map_err(|e| refused(e.to_string()))?;
    if special_entry(&meta).is_some() || !meta.is_dir() {
        return Err(refused("not a plain folder".to_owned()));
    }
    Ok(dir)
}

pub(crate) fn check_parents(
    root: &WorkspaceRoot,
    path: &SafePath,
    create_missing: bool,
) -> Result<Vec<fs::File>, String> {
    let parts: Vec<&str> = path.as_str().split('/').collect();
    let mut current = root.path().to_path_buf();
    let mut held = vec![hold_dir(&current)?];
    for part in &parts[..parts.len().saturating_sub(1)] {
        current.push(part);
        match fs::symlink_metadata(&current) {
            Ok(meta) => {
                if special_entry(&meta).is_some() || !meta.is_dir() {
                    return Err(format!(
                        "{} is not a real folder (may be a link)",
                        current.display()
                    ));
                }
            }
            Err(err) if create_missing && err.kind() == std::io::ErrorKind::NotFound => {
                match held.last() {
                    Some(parent) if cfg!(unix) => {
                        crate::paths::opened_inside(root, parent)?;
                        arkguard_winsec::make_folder_in(parent, part.as_ref())
                    }
                    _ => fs::create_dir(&current),
                }
                .map_err(|e| e.to_string())?;
            }
            Err(err) => return Err(err.to_string()),
        }
        held.push(hold_dir(&current)?);
    }
    if let Some(last) = held.last() {
        crate::paths::opened_inside(root, last)?;
    }
    Ok(held)
}

fn match_name_case(root: &WorkspaceRoot, path: &SafePath) -> Result<(), String> {
    let target = path.to_fs_path(root);
    if fs::symlink_metadata(&target).is_err() {
        return Ok(());
    }
    let (Some(wanted), Some(parent)) = (target.file_name(), target.parent()) else {
        return Ok(());
    };
    let held = check_parents(root, path, false)?;
    let wanted_folded = wanted.to_string_lossy().to_lowercase();
    let mut others = Vec::new();
    for entry in fs::read_dir(parent).map_err(|e| e.to_string())? {
        let name = entry.map_err(|e| e.to_string())?.file_name();
        if name == wanted {
            return Ok(());
        }
        if name.to_string_lossy().to_lowercase() == wanted_folded {
            others.push(name);
        }
    }
    let actual = match others.as_slice() {
        [] => return Ok(()),
        [one] => one.clone(),
        _ => {
            return Err("more than one file differs from this name only by letter case".to_owned());
        }
    };
    let old = parent.join(&actual);
    let meta = fs::symlink_metadata(&old).map_err(|e| e.to_string())?;
    if special_entry(&meta).is_some() || !meta.is_file() {
        return Err("the file with the other letter case is not a regular file".to_owned());
    }
    let renamed = match held.last() {
        Some(folder) if cfg!(unix) => arkguard_winsec::rename_in_folder(folder, &actual, wanted),
        _ => fs::rename(&old, &target),
    };
    renamed.map_err(|e| {
        format!(
            "cannot rename {} back to {}: {e}",
            actual.to_string_lossy(),
            wanted.to_string_lossy()
        )
    })
}

pub(crate) fn write_workspace_file(
    root: &WorkspaceRoot,
    path: &SafePath,
    bytes: &[u8],
) -> Result<(), String> {
    let held = check_parents(root, path, true)?;
    let target = path.to_fs_path(root);
    if let Ok(meta) = fs::symlink_metadata(&target)
        && (special_entry(&meta).is_some() || !meta.is_file())
    {
        return Err("the destination is not a regular file".to_owned());
    }
    match (held.last(), target.file_name()) {
        (Some(folder), Some(name)) if cfg!(unix) => {
            crate::fsutil::write_atomic_in(folder, name, bytes)
        }
        _ => write_atomic(&target, bytes),
    }
    .map_err(|e| e.to_string())
}

pub(crate) fn verify_written(
    root: &WorkspaceRoot,
    path: &SafePath,
    hash: &str,
) -> Result<(), String> {
    let mut file = arkguard_winsec::open_without_following(&path.to_fs_path(root))
        .map_err(|e| e.to_string())?;
    crate::paths::opened_inside(root, &file)?;
    let mut bytes = Vec::new();
    std::io::Read::read_to_end(&mut file, &mut bytes).map_err(|e| e.to_string())?;
    if sha256_hex(&bytes) == hash {
        Ok(())
    } else {
        Err("hash mismatch after writing".to_owned())
    }
}

pub(crate) fn delete_workspace_file(root: &WorkspaceRoot, path: &SafePath) -> Result<(), String> {
    let held = check_parents(root, path, false)?;
    let target = path.to_fs_path(root);
    let meta = fs::symlink_metadata(&target).map_err(|e| e.to_string())?;
    if special_entry(&meta).is_some() || !meta.is_file() {
        return Err("not a regular file — not deleted".to_owned());
    }
    match (held.last(), target.file_name()) {
        (Some(folder), Some(name)) if cfg!(unix) => arkguard_winsec::remove_in_folder(folder, name),
        _ => fs::remove_file(&target),
    }
    .map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    struct Fixture {
        _home: tempfile::TempDir,
        ws: tempfile::TempDir,
        dirs: AppDirs,
        root: WorkspaceRoot,
        store: SnapshotStore,
    }

    fn write(root: &Path, rel: &str, content: &str) {
        let path = root.join(rel);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, content).unwrap();
    }

    fn rules() -> &'static SecretRules {
        SecretRules::builtin().unwrap()
    }

    fn fixture() -> Fixture {
        let home = tempfile::tempdir().unwrap();
        let ws = tempfile::tempdir().unwrap();
        write(ws.path(), "a.txt", "alpha");
        write(ws.path(), "b.txt", "beta");
        write(ws.path(), "same1.txt", "same");
        write(ws.path(), "same2.txt", "same");
        write(ws.path(), "src/lib.rs", "pub fn x() {}");
        write(ws.path(), ".env", "TOKEN=ARKGUARDFAKE");
        let dirs = AppDirs::under(home.path());
        let root = WorkspaceRoot::open(ws.path()).unwrap();
        let store = SnapshotStore::open(&dirs, &root).unwrap();
        Fixture {
            _home: home,
            ws,
            dirs,
            root,
            store,
        }
    }

    fn snap(f: &Fixture) -> HistoryItem {
        f.store
            .create(
                &f.root,
                rules(),
                SnapshotReason::Baseline,
                "base",
                &SnapshotLimits::default(),
            )
            .unwrap()
    }

    fn tree(root: &Path) -> BTreeMap<String, Vec<u8>> {
        let mut out = BTreeMap::new();
        let mut stack = vec![root.to_path_buf()];
        while let Some(dir) = stack.pop() {
            for e in fs::read_dir(&dir).unwrap() {
                let p = e.unwrap().path();
                if p.is_dir() {
                    stack.push(p);
                } else {
                    let rel = p.strip_prefix(root).unwrap().display().to_string();
                    out.insert(rel, fs::read(&p).unwrap());
                }
            }
        }
        out
    }

    #[test]
    fn sbx_2_snapshot_captures_files_and_excludes_sensitive() {
        let f = fixture();
        let item = snap(&f);
        assert_eq!(item.state, SnapshotState::Confirmed);
        let m = f.store.load(&item.id).unwrap();
        let paths: Vec<&str> = m.entries.iter().map(|e| e.path.as_str()).collect();
        assert_eq!(
            paths,
            ["a.txt", "b.txt", "same1.txt", "same2.txt", "src/lib.rs"]
        );
        assert_eq!(m.excluded.len(), 1);
        assert_eq!(m.excluded[0].path, ".env");
        assert!(matches!(
            m.excluded[0].reason,
            ExcludeReason::Sensitive { .. }
        ));
        let blobs: usize = fs::read_dir(f.store.dir.join("blobs"))
            .unwrap()
            .map(|s| fs::read_dir(s.unwrap().path()).unwrap().count())
            .sum();
        assert_eq!(blobs, 4);
        let all = tree(&f.dirs.vault);
        assert!(
            all.values()
                .all(|v| !String::from_utf8_lossy(v).contains("ARKGUARDFAKE"))
        );
    }

    #[test]
    fn sbx_8_vault_is_encrypted_at_rest() {
        let f = fixture();
        let item = snap(&f);
        let all = tree(&f.dirs.vault);
        for needle in ["alpha", "beta", "pub fn x", "src/lib.rs", "a.txt", "base"] {
            assert!(
                all.values()
                    .all(|v| !v.windows(needle.len()).any(|w| w == needle.as_bytes())),
                "{needle:?} is readable in the vault"
            );
        }
        let plain_hash = sha256_hex(b"alpha");
        assert!(
            all.iter().all(|(name, v)| !name.contains(&plain_hash)
                && !String::from_utf8_lossy(v).contains(&plain_hash)),
            "vault names/content must not contain the files' content SHA-256"
        );
        let m = f.store.load(&item.id).unwrap();
        for e in &m.entries {
            assert!(f.store.read_verified_blob(&e.hash).is_some(), "{}", e.path);
        }
        assert!(
            !f.dirs.vault.join(vault::LEGACY_PLAIN_DIR).exists(),
            "must never create an unencrypted vault"
        );
    }

    const FAKE_TOKEN: &str = "ghp_ARKGUARDFAKE000000000000000000000000";

    fn has(bytes: &[u8], needle: &str) -> bool {
        bytes.windows(needle.len()).any(|w| w == needle.as_bytes())
    }

    #[test]
    fn sbx_7_files_with_secrets_are_skipped_with_reason_and_never_copied() {
        let f = fixture();
        write(
            f.ws.path(),
            "src/config.py",
            &format!("API = '{FAKE_TOKEN}'\n"),
        );
        let mut binary = vec![0u8, 159, 146, 150, 0, 1, 2];
        binary.extend_from_slice(b" key=AKIAARKGUARDFAKE0001 ");
        binary.extend_from_slice(&[0, 255, 0]);
        fs::write(f.ws.path().join("blob.bin"), &binary).unwrap();
        write(
            f.ws.path(),
            "contacts.txt",
            "somchai.fake@arkguard-fake.co.th\n",
        );
        write(f.ws.path(), ".bash_history", "export TOKEN=x\n");
        let item = snap(&f);
        let m = f.store.load(&item.id).unwrap();
        let reason = |p: &str| {
            m.excluded
                .iter()
                .find(|x| x.path == p)
                .map(|x| x.reason.clone())
        };
        assert_eq!(
            reason("src/config.py"),
            Some(ExcludeReason::ContainsSecret {
                rules: vec!["github-token".into()]
            })
        );
        assert_eq!(
            reason("blob.bin"),
            Some(ExcludeReason::ContainsSecret {
                rules: vec!["aws-access-key-id".into()]
            })
        );
        assert_eq!(
            reason(".bash_history"),
            Some(ExcludeReason::Sensitive {
                rule_id: "personal-history".into()
            })
        );
        assert!(m.entries.iter().any(|e| e.path.as_str() == "contacts.txt"));
        assert_eq!((item.files, item.excluded), (6, 4));
        let withheld: Vec<&str> = m.withheld.keys().map(SafePath::as_str).collect();
        assert_eq!(withheld, ["blob.bin", "src/config.py"]);

        for e in &m.entries {
            let bytes = f.store.read_verified_blob(&e.hash).unwrap();
            assert!(!has(&bytes, "ARKGUARDFAKE"), "{}", e.path);
        }
        let config = fs::read(f.ws.path().join("src/config.py")).unwrap();
        assert!(!f.store.blob_path(&sha256_hex(&config)).exists());
        let blobs: usize = fs::read_dir(f.store.dir.join("blobs"))
            .unwrap()
            .map(|s| fs::read_dir(s.unwrap().path()).unwrap().count())
            .sum();
        assert_eq!(blobs, 5);

        let json = serde_json::to_string(&m).unwrap();
        assert!(json.contains("contains-secret") && !json.contains("fingerprint"));
        for fp in m.withheld.values() {
            assert!(!json.contains(fp.as_str()));
        }
        assert!(
            reason("src/config.py")
                .unwrap()
                .to_string()
                .contains("github-token")
        );
    }

    #[test]
    fn sbx_7_rollback_never_overwrites_a_file_that_now_has_a_secret() {
        let f = fixture();
        let item = snap(&f);
        write(f.ws.path(), "a.txt", "key = AKIAARKGUARDFAKE0001\n");
        let before = tree(f.ws.path());
        let limits = SnapshotLimits::default();
        let plan = f
            .store
            .plan_restore(&f.root, rules(), &item.id, &limits)
            .unwrap();
        assert!(plan.overwrite.is_empty() && plan.is_empty(), "{plan:?}");
        let untouched = plan.untouched.iter().find(|u| u.path == "a.txt").unwrap();
        assert!(matches!(
            &untouched.reason,
            UntouchedReason::NotCapturable {
                reason: ExcludeReason::ContainsSecret { .. }
            }
        ));
        assert!(untouched.reason.to_string().contains("move the secret out"));
        let skipped: Vec<&str> = plan
            .safety_snapshot
            .skipped
            .iter()
            .map(|x| x.path.as_str())
            .collect();
        assert_eq!(skipped, [".env", "a.txt"]);
        let outcome = f
            .store
            .execute_restore(
                &f.root,
                rules(),
                &plan,
                &Confirmation::for_plan_id(&plan.id),
                &limits,
            )
            .unwrap();
        assert_eq!((outcome.written, outcome.deleted), (0, 0));
        assert_eq!(tree(f.ws.path()), before);
    }

    #[test]
    fn io_1_withheld_entries_and_old_format_are_validated() {
        let f = fixture();
        write(
            f.ws.path(),
            "src/config.py",
            &format!("API = '{FAKE_TOKEN}'\n"),
        );
        let item = snap(&f);
        let path = f.store.manifest_path(&item.id);
        let plain = String::from_utf8(
            f.store
                .key
                .open(Purpose::Manifest, &fs::read(&path).unwrap())
                .unwrap(),
        )
        .unwrap();
        let reseal = |text: &str| {
            fs::write(
                &path,
                f.store
                    .key
                    .seal(Purpose::Manifest, text.as_bytes())
                    .unwrap(),
            )
            .unwrap();
        };
        let fp = f
            .store
            .load(&item.id)
            .unwrap()
            .withheld
            .values()
            .next()
            .unwrap()
            .clone();
        let no_fp = plain.replace(
            &format!("\"fingerprint\": \"{fp}\""),
            "\"fingerprint\": null",
        );
        assert_ne!(no_fp, plain);
        reseal(&no_fp);
        assert!(matches!(
            f.store.load(&item.id),
            Err(SnapshotError::Corrupt { .. })
        ));
        let bad_fp = plain.replace(&fp, "not-a-fingerprint");
        reseal(&bad_fp);
        assert!(matches!(
            f.store.load(&item.id),
            Err(SnapshotError::Corrupt { .. })
        ));
        reseal(&plain.replace(&format!("\"format\": {MANIFEST_FORMAT}"), "\"format\": 1"));
        match f.store.load(&item.id) {
            Err(SnapshotError::Corrupt { detail }) => {
                assert!(detail.contains("create a new snapshot"), "{detail}");
            }
            other => panic!("{other:?}"),
        }
        reseal(&plain);
        assert!(f.store.load(&item.id).is_ok());
    }

    #[test]
    fn ux_5_plan_is_a_read_only_preview() {
        let f = fixture();
        let item = snap(&f);
        write(f.ws.path(), "a.txt", "ALPHA changed");
        fs::remove_file(f.ws.path().join("b.txt")).unwrap();
        write(f.ws.path(), "new.txt", "new");
        let before = tree(f.ws.path());
        let plan = f
            .store
            .plan_restore(&f.root, rules(), &item.id, &SnapshotLimits::default())
            .unwrap();
        assert_eq!(
            tree(f.ws.path()),
            before,
            "the preview must not change the workspace (ARC-4)"
        );
        let s = |v: &[SafePath]| v.iter().map(|p| p.as_str().to_owned()).collect::<Vec<_>>();
        assert_eq!(s(&plan.overwrite), ["a.txt"]);
        assert_eq!(s(&plan.create), ["b.txt"]);
        assert_eq!(s(&plan.delete), ["new.txt"]);
        assert_eq!(plan.unchanged, 3);
        assert_eq!(plan.not_in_snapshot.len(), 1);
    }

    #[test]
    fn sbx_3_restore_needs_matching_confirmation_and_is_reversible() {
        let f = fixture();
        let original = tree(f.ws.path());
        let item = snap(&f);
        write(f.ws.path(), "a.txt", "ALPHA changed");
        fs::remove_file(f.ws.path().join("b.txt")).unwrap();
        write(f.ws.path(), "new.txt", "new");
        let changed = tree(f.ws.path());
        let limits = SnapshotLimits::default();
        let plan = f
            .store
            .plan_restore(&f.root, rules(), &item.id, &limits)
            .unwrap();

        let wrong = Confirmation::for_plan_id("0000000000000000");
        assert_eq!(
            f.store
                .execute_restore(&f.root, rules(), &plan, &wrong, &limits),
            Err(SnapshotError::PlanChanged)
        );
        assert_eq!(tree(f.ws.path()), changed);

        let ok = Confirmation::for_plan_id(&plan.id);
        let outcome = f
            .store
            .execute_restore(&f.root, rules(), &plan, &ok, &limits)
            .unwrap();
        assert!(outcome.failures.is_empty(), "{:?}", outcome.failures);
        assert_eq!((outcome.written, outcome.deleted), (2, 1));
        assert_eq!(tree(f.ws.path()), original);

        let safety = outcome.safety_snapshot.unwrap();
        let history = f.store.history().unwrap();
        let s = history.iter().find(|h| h.id == safety).unwrap();
        assert_eq!(
            (s.reason, s.state),
            (SnapshotReason::BeforeRollback, SnapshotState::Open)
        );
        let back = f
            .store
            .plan_restore(&f.root, rules(), &safety, &limits)
            .unwrap();
        f.store
            .execute_restore(
                &f.root,
                rules(),
                &back,
                &Confirmation::for_plan_id(&back.id),
                &limits,
            )
            .unwrap();
        assert_eq!(tree(f.ws.path()), changed);
    }

    #[test]
    fn ux_5_stale_preview_is_refused() {
        let f = fixture();
        let item = snap(&f);
        write(f.ws.path(), "a.txt", "changed");
        let limits = SnapshotLimits::default();
        let plan = f
            .store
            .plan_restore(&f.root, rules(), &item.id, &limits)
            .unwrap();
        write(f.ws.path(), "a.txt", "changed again after preview");
        assert_eq!(
            f.store.execute_restore(
                &f.root,
                rules(),
                &plan,
                &Confirmation::for_plan_id(&plan.id),
                &limits
            ),
            Err(SnapshotError::PlanChanged)
        );
    }

    #[test]
    fn sbx_2_tampered_blob_means_nothing_is_written() {
        let f = fixture();
        let item = snap(&f);
        let m = f.store.load(&item.id).unwrap();
        let a = m
            .entries
            .iter()
            .find(|e| e.path.as_str() == "a.txt")
            .unwrap();
        let evil = f.store.key.seal(Purpose::Blob, b"evil").unwrap();
        fs::write(f.store.blob_path(&a.hash), evil).unwrap();
        write(f.ws.path(), "a.txt", "changed");
        write(f.ws.path(), "b.txt", "changed too");
        let before = tree(f.ws.path());
        let limits = SnapshotLimits::default();
        let plan = f
            .store
            .plan_restore(&f.root, rules(), &item.id, &limits)
            .unwrap();
        let err = f
            .store
            .execute_restore(
                &f.root,
                rules(),
                &plan,
                &Confirmation::for_plan_id(&plan.id),
                &limits,
            )
            .unwrap_err();
        assert_eq!(
            err,
            SnapshotError::Integrity {
                paths: vec!["a.txt".into()]
            }
        );
        assert_eq!(tree(f.ws.path()), before);
    }

    #[test]
    fn io_1_tampered_manifest_is_rejected() {
        let f = fixture();
        let item = snap(&f);
        let path = f.store.manifest_path(&item.id);
        let plain = f
            .store
            .key
            .open(Purpose::Manifest, &fs::read(&path).unwrap())
            .unwrap();
        let text = String::from_utf8(plain)
            .unwrap()
            .replace("\"a.txt\"", "\"../../evil.txt\"");
        fs::write(
            &path,
            f.store
                .key
                .seal(Purpose::Manifest, text.as_bytes())
                .unwrap(),
        )
        .unwrap();
        assert!(matches!(
            f.store.load(&item.id),
            Err(SnapshotError::Corrupt { .. })
        ));
        let mut raw = fs::read(&path).unwrap();
        let middle = raw.len() / 2;
        raw[middle] ^= 0x01;
        fs::write(&path, raw).unwrap();
        assert!(matches!(
            f.store.load(&item.id),
            Err(SnapshotError::Corrupt { .. })
        ));
        assert!(matches!(
            f.store.load("../../x"),
            Err(SnapshotError::NotFound { .. })
        ));
    }

    #[test]
    fn dev_2_incomplete_workspace_is_not_restored() {
        let f = fixture();
        let item = snap(&f);
        let tiny = SnapshotLimits {
            walk: WalkLimits {
                max_entries: 2,
                max_depth: 64,
            },
            ..SnapshotLimits::default()
        };
        assert_eq!(
            f.store.plan_restore(&f.root, rules(), &item.id, &tiny),
            Err(SnapshotError::Incomplete)
        );
    }

    #[test]
    fn sbx_3_files_that_cannot_be_backed_up_are_never_touched() {
        let f = fixture();
        let item = snap(&f);
        write(f.ws.path(), "huge.bin", &"x".repeat(2000));
        write(f.ws.path(), "a.txt", &"y".repeat(2000));
        let limits = SnapshotLimits {
            per_file_max: 1000,
            ..SnapshotLimits::default()
        };
        let plan = f
            .store
            .plan_restore(&f.root, rules(), &item.id, &limits)
            .unwrap();
        assert!(plan.delete.iter().all(|p| p.as_str() != "huge.bin"));
        assert!(plan.untouched.iter().any(|u| u.path == "huge.bin"
            && matches!(u.reason, UntouchedReason::NewNotCapturable { .. })));
        assert!(plan.overwrite.iter().all(|p| p.as_str() != "a.txt"));
        assert!(plan.untouched.iter().any(|u| u.path == "a.txt"));
    }

    #[test]
    fn sbx_7_new_files_that_cannot_be_backed_up_are_listed_never_deleted() {
        let f = fixture();
        let item = snap(&f);
        let limits = SnapshotLimits::default();
        let clean = f
            .store
            .plan_restore(&f.root, rules(), &item.id, &limits)
            .unwrap();
        assert!(clean.is_empty() && clean.complete());
        write(
            f.ws.path(),
            "src/keys.py",
            &format!("API = '{FAKE_TOKEN}'\n"),
        );
        write(f.ws.path(), ".env.local", "MODE=ARKGUARDFAKE\n");
        let before = tree(f.ws.path());
        let plan = f
            .store
            .plan_restore(&f.root, rules(), &item.id, &limits)
            .unwrap();
        assert!(plan.is_empty() && !plan.complete(), "{plan:?}");
        assert_ne!(
            plan.id, clean.id,
            "the untouched list is part of what is confirmed"
        );
        let listed: Vec<&str> = plan
            .untouched
            .iter()
            .filter(|u| matches!(u.reason, UntouchedReason::NewNotCapturable { .. }))
            .map(|u| u.path.as_str())
            .collect();
        assert_eq!(listed, [".env.local", "src/keys.py"]);
        assert!(
            plan.untouched[0]
                .reason
                .to_string()
                .contains("rollback does not delete it")
        );
        let outcome = f
            .store
            .execute_restore(
                &f.root,
                rules(),
                &plan,
                &Confirmation::for_plan_id(&plan.id),
                &limits,
            )
            .unwrap();
        assert_eq!((outcome.written, outcome.deleted), (0, 0));
        assert_eq!(outcome.untouched, plan.untouched);
        assert_eq!(tree(f.ws.path()), before);
    }

    #[test]
    fn sbx_7_utf16_without_bom_is_scanned_too() {
        let f = fixture();
        let text = format!("API = '{FAKE_TOKEN}'\n");
        let utf16: Vec<u8> = text.encode_utf16().flat_map(u16::to_le_bytes).collect();
        fs::write(f.ws.path().join("src").join("conf.dat"), &utf16).unwrap();
        let item = snap(&f);
        let m = f.store.load(&item.id).unwrap();
        assert!(m.entries.iter().all(|e| e.path.as_str() != "src/conf.dat"));
        assert!(m.excluded.iter().any(|x| x.path == "src/conf.dat"
            && matches!(x.reason, ExcludeReason::ContainsSecret { .. })));
    }

    #[test]
    fn sbx_2_corrupt_existing_blob_is_rewritten_not_reused() {
        let f = fixture();
        let item = snap(&f);
        let m = f.store.load(&item.id).unwrap();
        let a = m
            .entries
            .iter()
            .find(|e| e.path.as_str() == "a.txt")
            .unwrap();
        let a_path = SafePath::parse("a.txt").unwrap();
        let evil = f.store.key.seal(Purpose::Blob, b"evil").unwrap();
        fs::write(f.store.blob_path(&a.hash), evil).unwrap();
        assert_eq!(m.unusable_blobs(&f.store, [&a_path]), ["a.txt"]);
        let again = snap(&f);
        assert_eq!(
            f.store.read_verified_blob(&a.hash).as_deref(),
            Some(&b"alpha"[..])
        );
        let m2 = f.store.load(&again.id).unwrap();
        assert!(m2.unusable_blobs(&f.store, [&a_path]).is_empty());
        assert!(m.unusable_blobs(&f.store, [&a_path]).is_empty());
    }

    #[cfg(windows)]
    #[test]
    fn sbx_3_delete_never_follows_a_junction_in_the_middle() {
        let f = fixture();
        let outside = tempfile::tempdir().unwrap();
        fs::write(outside.path().join("lib.rs"), "outside").unwrap();
        fs::remove_dir_all(f.ws.path().join("src")).unwrap();
        let ok = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(f.ws.path().join("src"))
            .arg(outside.path())
            .stdout(std::process::Stdio::null())
            .status()
            .unwrap()
            .success();
        assert!(ok);
        let err =
            delete_workspace_file(&f.root, &SafePath::parse("src/lib.rs").unwrap()).unwrap_err();
        assert!(err.contains("is not a real folder"), "{err}");
        assert!(outside.path().join("lib.rs").is_file());
    }

    #[cfg(windows)]
    #[test]
    fn sbx_9_unreadable_manifest_is_never_treated_as_broken() {
        use std::os::windows::fs::OpenOptionsExt;
        let f = fixture();
        let limits = SnapshotLimits::default();
        snap(&f);
        let b = f
            .store
            .create(&f.root, rules(), SnapshotReason::Manual, "B", &limits)
            .unwrap();
        let without_b: Vec<HistoryItem> = f
            .store
            .history()
            .unwrap()
            .into_iter()
            .filter(|h| h.id != b.id)
            .collect();
        f.store.save_history(&without_b).unwrap();
        f.store
            .put_blob(b"orphan content", &sha256_hex(b"orphan content"))
            .unwrap();
        let held = fs::OpenOptions::new()
            .read(true)
            .share_mode(0)
            .open(f.store.manifest_path(&b.id))
            .unwrap();
        let states: Vec<IncompleteState> = f
            .store
            .incomplete()
            .unwrap()
            .into_iter()
            .map(|x| x.state)
            .collect();
        assert_eq!(states, [IncompleteState::Unreadable]);
        let plan = f.store.plan_recover().unwrap();
        assert_eq!(
            (plan.unreadable.len(), plan.remove.len(), plan.orphan_blobs),
            (1, 0, 0)
        );
        let out = f
            .store
            .execute_recover(&Confirmation::for_plan_id(&plan.id))
            .unwrap();
        assert_eq!((out.removed, out.blobs_removed), (0, 0));
        drop(held);
        assert!(f.store.manifest_path(&b.id).is_file());
        let plan = f.store.plan_recover().unwrap();
        assert_eq!((plan.readd.len(), plan.orphan_blobs), (1, 1));
    }

    #[test]
    fn sbx_9_interrupted_creation_is_listed_then_recovered() {
        let f = fixture();
        let limits = SnapshotLimits::default();
        let a = snap(&f);
        let dead = "1111111111111111";
        fs::write(f.store.pending_path(dead), b"").unwrap();
        f.store
            .put_blob(b"orphan content", &sha256_hex(b"orphan content"))
            .unwrap();
        let b = f
            .store
            .create(&f.root, rules(), SnapshotReason::BeforeApply, "B", &limits)
            .unwrap();
        let without_b: Vec<HistoryItem> = f
            .store
            .history()
            .unwrap()
            .into_iter()
            .filter(|h| h.id != b.id)
            .collect();
        f.store.save_history(&without_b).unwrap();
        fs::write(f.store.pending_path(&b.id), b"").unwrap();
        let busy_id = "2222222222222222";
        let busy = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(f.store.pending_path(busy_id))
            .unwrap();
        busy.lock().unwrap();

        let states: BTreeMap<String, IncompleteState> = f
            .store
            .incomplete()
            .unwrap()
            .into_iter()
            .map(|x| (x.id, x.state))
            .collect();
        let expected: BTreeMap<String, IncompleteState> = [
            (dead.to_owned(), IncompleteState::Broken),
            (busy_id.to_owned(), IncompleteState::InProgress),
            (b.id.clone(), IncompleteState::Recoverable),
        ]
        .into();
        assert_eq!(states, expected);
        let plan = f.store.plan_recover().unwrap();
        assert_eq!(plan.in_progress.len(), 1);
        assert_eq!(
            plan.orphan_blobs, 0,
            "a creation in progress = no blobs deleted this round"
        );

        drop(busy);
        fs::remove_file(f.store.pending_path(busy_id)).unwrap();
        let plan = f.store.plan_recover().unwrap();
        assert_eq!(
            (plan.readd.len(), plan.remove.len(), plan.orphan_blobs),
            (1, 1, 1)
        );
        assert_eq!(plan.readd[0].state, SnapshotState::Open);
        assert_eq!(
            f.store
                .execute_recover(&Confirmation::for_plan_id("0000000000000000")),
            Err(SnapshotError::PlanChanged)
        );
        assert_eq!(
            f.store.incomplete().unwrap().len(),
            2,
            "wrong id = nothing touched"
        );
        let out = f
            .store
            .execute_recover(&Confirmation::for_plan_id(&plan.id))
            .unwrap();
        assert_eq!((out.readded, out.removed, out.blobs_removed), (1, 1, 1));
        assert!(f.store.incomplete().unwrap().is_empty());
        let ids: Vec<String> = f
            .store
            .history()
            .unwrap()
            .into_iter()
            .map(|h| h.id)
            .collect();
        assert_eq!(ids, [a.id.clone(), b.id.clone()]);
        for id in &ids {
            for e in &f.store.load(id).unwrap().entries {
                assert!(
                    f.store.read_verified_blob(&e.hash).is_some(),
                    "{id} {}",
                    e.path
                );
            }
        }
        assert!(f.store.plan_recover().unwrap().is_empty());
    }

    #[test]
    fn sbx_8_verify_tests_every_blob_without_touching_the_workspace() {
        let f = fixture();
        let item = snap(&f);
        let before = tree(f.ws.path());
        let report = f.store.verify(None).unwrap();
        assert!(report.all_ok(), "{report:?}");
        assert_eq!(report.checked[0].ok, report.checked[0].files);
        assert_eq!(report.checked[0].not_included, 1);
        let m = f.store.load(&item.id).unwrap();
        let hash = |p: &str| {
            m.entries
                .iter()
                .find(|e| e.path.as_str() == p)
                .unwrap()
                .hash
                .clone()
        };
        fs::write(
            f.store.blob_path(&hash("a.txt")),
            f.store.key.seal(Purpose::Blob, b"evil").unwrap(),
        )
        .unwrap();
        fs::remove_file(f.store.blob_path(&hash("b.txt"))).unwrap();
        fs::write(f.store.blob_path(&hash("src/lib.rs")), b"not dpapi").unwrap();
        let report = f.store.verify(Some(&item.id)).unwrap();
        assert!(!report.all_ok());
        let problems: BTreeMap<&str, BlobProblem> = report.checked[0]
            .problems
            .iter()
            .map(|p| (p.path.as_str(), p.problem))
            .collect();
        let expected: BTreeMap<&str, BlobProblem> = [
            ("a.txt", BlobProblem::Mismatch),
            ("b.txt", BlobProblem::Missing),
            ("src/lib.rs", BlobProblem::Unreadable),
        ]
        .into();
        assert_eq!(problems, expected);
        assert_eq!(tree(f.ws.path()), before);
        assert!(matches!(
            f.store.verify(Some("0123456789abcdef")),
            Err(SnapshotError::NotFound { .. })
        ));
    }

    #[test]
    fn sbx_8_export_writes_verified_copies_to_a_new_folder() {
        let f = fixture();
        write(
            f.ws.path(),
            "src/config.py",
            &format!("API = '{FAKE_TOKEN}'\n"),
        );
        let item = snap(&f);
        let outside = tempfile::tempdir().unwrap();
        let out = outside.path().join("export");
        let refused = |dest: &Path| {
            matches!(
                f.store.plan_export(&f.root, &f.dirs, &item.id, dest),
                Err(SnapshotError::Destination { .. })
            )
        };
        assert!(refused(&f.ws.path().join("x")), "inside the workspace");
        assert!(refused(&f.dirs.vault.join("x")), "inside the vault");
        assert!(
            refused(&f.dirs.logs.join("x")),
            "inside the program's logs (step 8 item 13)"
        );
        assert!(
            refused(&f.dirs.config.join("x")),
            "inside the settings folder"
        );
        fs::create_dir_all(outside.path().join("busy")).unwrap();
        fs::write(outside.path().join("busy").join("a"), "x").unwrap();
        assert!(refused(&outside.path().join("busy")), "already has files");

        let plan = f
            .store
            .plan_export(&f.root, &f.dirs, &item.id, &out)
            .unwrap();
        assert_eq!(plan.files, 5);
        assert!(plan.not_included.iter().any(|x| x.path == "src/config.py"));
        assert!(!out.exists(), "the preview writes nothing");
        assert!(matches!(
            f.store.prepare_export(
                &f.root,
                &f.dirs,
                &item.id,
                &out,
                &Confirmation::for_plan_id("0000000000000000")
            ),
            Err(SnapshotError::PlanChanged)
        ));
        let ready = f
            .store
            .prepare_export(
                &f.root,
                &f.dirs,
                &item.id,
                &out,
                &Confirmation::for_plan_id(&plan.id),
            )
            .unwrap();
        let outcome = f.store.write_export(ready);
        assert!(outcome.failure.is_none(), "{outcome:?}");
        assert_eq!(outcome.written, 5);
        let exported = tree(&out.join("files"));
        let original = tree(f.ws.path());
        assert_eq!(exported.len(), 5);
        for (path, bytes) in &exported {
            assert_eq!(original.get(path), Some(bytes), "{path}");
        }
        let summary = fs::read_to_string(out.join("export-summary.json")).unwrap();
        assert!(summary.contains("src/config.py") && summary.contains("contains-secret"));
        assert!(!summary.contains("ARKGUARDFAKE") && !summary.contains("fingerprint"));
        assert!(
            refused(&out),
            "exporting again to the same place = not overwritten"
        );

        let out2 = outside.path().join("export2");
        let m = f.store.load(&item.id).unwrap();
        fs::remove_file(f.store.blob_path(&m.entries[0].hash)).unwrap();
        let plan2 = f
            .store
            .plan_export(&f.root, &f.dirs, &item.id, &out2)
            .unwrap();
        assert!(matches!(
            f.store.prepare_export(
                &f.root,
                &f.dirs,
                &item.id,
                &out2,
                &Confirmation::for_plan_id(&plan2.id)
            ),
            Err(SnapshotError::Integrity { .. })
        ));
        assert!(!out2.exists());
    }

    #[cfg(windows)]
    #[test]
    fn sbx_8_export_never_writes_through_a_junction() {
        let f = fixture();
        let item = snap(&f);
        let outside = tempfile::tempdir().unwrap();
        let elsewhere = tempfile::tempdir().unwrap();
        let out = outside.path().join("export");
        let plan = f
            .store
            .plan_export(&f.root, &f.dirs, &item.id, &out)
            .unwrap();
        let ready = f
            .store
            .prepare_export(
                &f.root,
                &f.dirs,
                &item.id,
                &out,
                &Confirmation::for_plan_id(&plan.id),
            )
            .unwrap();
        fs::create_dir(&out).unwrap();
        let ok = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(out.join("files"))
            .arg(elsewhere.path())
            .stdout(std::process::Stdio::null())
            .status()
            .unwrap()
            .success();
        assert!(ok);
        let outcome = f.store.write_export(ready);
        assert_eq!(outcome.written, 0);
        assert!(
            outcome
                .failure
                .as_ref()
                .is_some_and(|x| x.detail.contains("is not a real folder")),
            "{outcome:?}"
        );
        assert_eq!(fs::read_dir(elsewhere.path()).unwrap().count(), 0);
    }

    #[test]
    fn sbx_9_journal_is_validated_and_cleared_by_recover() {
        let f = fixture();
        let item = snap(&f);
        let a = SafePath::parse("a.txt").unwrap();
        let mut j = Journal::new(
            JournalOp::Apply,
            "aaaaaaaaaaaaaaaa",
            &item.id,
            None,
            [(&a, FileAction::Write)],
        );
        let running = f.store.lock_operation().unwrap();
        f.store.begin_journal(&running, &j).unwrap();
        j.mark(&a, FileState::Done);
        f.store.update_journal(&running, &j).unwrap();
        assert_eq!(f.store.journal().unwrap(), Some(j.clone()));
        assert!(journal_exists(&f.dirs, &f.root));
        let busy = f.store.plan_recover().unwrap();
        assert!(busy.operation_running && busy.journal.is_some());
        drop(running);
        assert!(!f.store.plan_recover().unwrap().operation_running);
        assert_eq!(
            f.store
                .execute_recover(&Confirmation::for_plan_id(&busy.id)),
            Err(SnapshotError::PlanChanged)
        );
        assert_eq!(f.store.journal().unwrap(), Some(j.clone()));
        let op = f.store.lock_operation().unwrap();
        assert!(matches!(
            f.store.ensure_not_interrupted(&op, None),
            Err(SnapshotError::Interrupted { .. })
        ));
        assert!(f.store.ensure_not_interrupted(&op, Some(&item.id)).is_ok());
        let path = f.store.journal_path();
        let plain = String::from_utf8(
            f.store
                .key
                .open(Purpose::Journal, &fs::read(&path).unwrap())
                .unwrap(),
        )
        .unwrap();
        for bad in [
            plain.replace("\"a.txt\"", "\"../evil.txt\""),
            plain.replace("\"op\": \"apply\"", "\"op\": \"rollback\""),
        ] {
            assert_ne!(bad, plain);
            fs::write(
                &path,
                f.store.key.seal(Purpose::Journal, bad.as_bytes()).unwrap(),
            )
            .unwrap();
            assert!(matches!(
                f.store.journal(),
                Err(SnapshotError::Corrupt { .. })
            ));
        }
        assert!(matches!(
            f.store.ensure_not_interrupted(&op, Some(&item.id)),
            Err(SnapshotError::Corrupt { detail }) if detail.contains("arkguard snapshot recover")
        ));
        drop(op);
        let plan = f.store.plan_recover().unwrap();
        assert!(plan.journal.is_none() && !plan.is_empty());
        assert!(
            plan.journal_unreadable
                .as_deref()
                .is_some_and(|d| d.contains("journal"))
        );
        let out = f
            .store
            .execute_recover(&Confirmation::for_plan_id(&plan.id))
            .unwrap();
        assert!(out.journal_cleared);
        assert!(!journal_exists(&f.dirs, &f.root));

        let op = f.store.lock_operation().unwrap();
        f.store.begin_journal(&op, &j).unwrap();
        drop(op);
        let plan = f.store.plan_recover().unwrap();
        assert!(!plan.is_empty());
        assert_eq!(
            plan.journal.as_ref().map(|x| x.op_id.as_str()),
            Some("aaaaaaaaaaaaaaaa")
        );
        let out = f
            .store
            .execute_recover(&Confirmation::for_plan_id(&plan.id))
            .unwrap();
        assert!(out.journal_cleared);
        assert_eq!(f.store.journal().unwrap(), None);
        assert!(!journal_exists(&f.dirs, &f.root));
    }

    #[cfg(windows)]
    #[test]
    fn sbx_9_failed_rollback_leaves_a_journal_and_only_recovery_is_allowed() {
        let f = fixture();
        let limits = SnapshotLimits::default();
        let first = snap(&f);
        write(f.ws.path(), "a.txt", "changed");
        let other = f
            .store
            .create(
                &f.root,
                rules(),
                SnapshotReason::Manual,
                "another one",
                &limits,
            )
            .unwrap();
        let outside = tempfile::tempdir().unwrap();
        fs::remove_dir_all(f.ws.path().join("src")).unwrap();
        let ok = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(f.ws.path().join("src"))
            .arg(outside.path())
            .stdout(std::process::Stdio::null())
            .status()
            .unwrap()
            .success();
        assert!(ok);
        let plan = f
            .store
            .plan_restore(&f.root, rules(), &first.id, &limits)
            .unwrap();
        let outcome = f
            .store
            .execute_restore(
                &f.root,
                rules(),
                &plan,
                &Confirmation::for_plan_id(&plan.id),
                &limits,
            )
            .unwrap();
        assert!(outcome.failures.iter().any(|x| x.path == "src/lib.rs"));
        let j = f
            .store
            .journal()
            .unwrap()
            .expect("some files failed = pending journal");
        assert_eq!(j.op, JournalOp::Rollback);
        assert_eq!(j.target.as_deref(), Some(first.id.as_str()));
        assert_eq!(Some(j.restore_point.clone()), outcome.safety_snapshot);
        let state = |p: &str| j.files.iter().find(|x| x.path == p).map(|x| x.state);
        assert_eq!(state("a.txt"), Some(FileState::Done));
        assert_eq!(state("src/lib.rs"), Some(FileState::Failed));

        let elsewhere = f
            .store
            .plan_restore(&f.root, rules(), &other.id, &limits)
            .unwrap();
        assert!(matches!(
            f.store.execute_restore(
                &f.root,
                rules(),
                &elsewhere,
                &Confirmation::for_plan_id(&elsewhere.id),
                &limits
            ),
            Err(SnapshotError::Interrupted { .. })
        ));

        let back = f
            .store
            .plan_restore(&f.root, rules(), &j.restore_point, &limits)
            .unwrap();
        let undone = f
            .store
            .execute_restore(
                &f.root,
                rules(),
                &back,
                &Confirmation::for_plan_id(&back.id),
                &limits,
            )
            .unwrap();
        assert!(undone.failures.is_empty(), "{:?}", undone.failures);
        assert_eq!(
            fs::read_to_string(f.ws.path().join("a.txt")).unwrap(),
            "changed"
        );
        assert_eq!(
            f.store.journal().unwrap(),
            None,
            "recovery finished = journal cleared"
        );
    }

    #[test]
    fn sbx_9_concurrent_creations_keep_every_history_item() {
        let f = fixture();
        let limits = SnapshotLimits::default();
        std::thread::scope(|scope| {
            for t in 0..4 {
                let store = f.store.clone();
                let root = &f.root;
                let limits = &limits;
                scope.spawn(move || {
                    for i in 0..3 {
                        store
                            .create(
                                root,
                                rules(),
                                SnapshotReason::Manual,
                                &format!("t{t}-{i}"),
                                limits,
                            )
                            .unwrap();
                    }
                });
            }
        });
        assert_eq!(f.store.history().unwrap().len(), 12);
        assert!(f.store.incomplete().unwrap().is_empty());
    }

    #[cfg(windows)]
    #[test]
    fn io_2_restore_does_not_write_through_junction() {
        let f = fixture();
        let item = snap(&f);
        let outside = tempfile::tempdir().unwrap();
        fs::remove_dir_all(f.ws.path().join("src")).unwrap();
        let ok = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(f.ws.path().join("src"))
            .arg(outside.path())
            .stdout(std::process::Stdio::null())
            .status()
            .unwrap()
            .success();
        assert!(ok);
        let limits = SnapshotLimits::default();
        let plan = f
            .store
            .plan_restore(&f.root, rules(), &item.id, &limits)
            .unwrap();
        let outcome = f
            .store
            .execute_restore(
                &f.root,
                rules(),
                &plan,
                &Confirmation::for_plan_id(&plan.id),
                &limits,
            )
            .unwrap();
        assert!(outcome.failures.iter().any(|x| x.path == "src/lib.rs"));
        assert_eq!(
            fs::read_dir(outside.path()).unwrap().count(),
            0,
            "must never write through a junction outside the workspace"
        );
    }

    fn rollback(f: &Fixture, id: &str) -> (RestorePlan, RestoreOutcome) {
        let limits = SnapshotLimits::default();
        let plan = f.store.plan_restore(&f.root, rules(), id, &limits).unwrap();
        let outcome = f
            .store
            .execute_restore(
                &f.root,
                rules(),
                &plan,
                &Confirmation::for_plan_id(&plan.id),
                &limits,
            )
            .unwrap();
        (plan, outcome)
    }

    fn names(dir: &Path) -> Vec<String> {
        let mut out: Vec<String> = fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        out.sort();
        out
    }

    #[test]
    fn sbx_3_case_only_rename_is_restored_never_deleted() {
        let f = fixture();
        write(f.ws.path(), "README.md", "original readme");
        let item = snap(&f);
        fs::rename(f.ws.path().join("README.md"), f.ws.path().join("tmp.md")).unwrap();
        fs::rename(f.ws.path().join("tmp.md"), f.ws.path().join("readme.md")).unwrap();
        write(f.ws.path(), "readme.md", "agent text");
        let (plan, outcome) = rollback(&f, &item.id);
        assert!(plan.delete.is_empty(), "{:?}", plan.delete);
        assert!(plan.untouched.is_empty(), "{:?}", plan.untouched);
        assert_eq!(plan.overwrite, [SafePath::parse("README.md").unwrap()]);
        assert!(outcome.failures.is_empty(), "{:?}", outcome.failures);
        assert!(names(f.ws.path()).contains(&"README.md".to_owned()));
        assert!(!names(f.ws.path()).contains(&"readme.md".to_owned()));
        assert_eq!(
            fs::read_to_string(f.ws.path().join("README.md")).unwrap(),
            "original readme"
        );
        let safety = f
            .store
            .load(outcome.safety_snapshot.as_deref().unwrap())
            .unwrap();
        let kept: Vec<&str> = safety.entries.iter().map(|e| e.path.as_str()).collect();
        assert!(kept.contains(&"readme.md"), "{kept:?}");
    }

    #[test]
    fn sbx_3_case_only_rename_with_same_content_gets_its_name_back() {
        let f = fixture();
        write(f.ws.path(), "Notes.txt", "same");
        let item = snap(&f);
        fs::rename(f.ws.path().join("Notes.txt"), f.ws.path().join("notes.txt")).unwrap();
        let (plan, outcome) = rollback(&f, &item.id);
        assert!(plan.delete.is_empty());
        assert!(outcome.failures.is_empty(), "{:?}", outcome.failures);
        assert!(names(f.ws.path()).contains(&"Notes.txt".to_owned()));
    }

    #[test]
    fn sbx_3_case_match_keeps_an_exact_name_and_skips_a_missing_one() {
        let f = fixture();
        write(f.ws.path(), "Exact.txt", "x");
        super::match_name_case(&f.root, &SafePath::parse("Exact.txt").unwrap()).unwrap();
        assert!(names(f.ws.path()).contains(&"Exact.txt".to_owned()));
        super::match_name_case(&f.root, &SafePath::parse("Missing.txt").unwrap()).unwrap();
        assert!(!f.ws.path().join("Missing.txt").exists());
    }

    #[cfg(windows)]
    #[test]
    fn sbx_3_case_match_never_follows_a_junction_with_another_letter_case() {
        let f = fixture();
        let outside = tempfile::tempdir().unwrap();
        fs::write(outside.path().join("keep.txt"), "outside").unwrap();
        let bystander = outside
            .path()
            .file_name()
            .unwrap()
            .to_string_lossy()
            .into_owned();
        write(f.ws.path(), &bystander, "unrelated");
        let ok = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(f.ws.path().join("data.txt"))
            .arg(outside.path())
            .stdout(std::process::Stdio::null())
            .status()
            .unwrap()
            .success();
        assert!(ok);
        let result = super::match_name_case(&f.root, &SafePath::parse("Data.txt").unwrap());
        assert!(result.is_err(), "{result:?}");
        assert!(names(f.ws.path()).contains(&"data.txt".to_owned()));
        assert!(!names(f.ws.path()).contains(&"Data.txt".to_owned()));
        assert_eq!(names(outside.path()), ["keep.txt"]);
        assert_eq!(
            fs::read_to_string(f.ws.path().join(&bystander)).unwrap(),
            "unrelated"
        );
        fs::remove_dir(f.ws.path().join("data.txt")).unwrap();
    }

    #[test]
    fn sbx_3_file_hidden_by_gitignore_after_snapshot_is_restored() {
        let f = fixture();
        write(f.ws.path(), "keep.txt", "original");
        write(f.ws.path(), "gen/out.txt", "original out");
        let item = snap(&f);
        write(f.ws.path(), ".gitignore", "keep.txt\ngen/\n");
        write(f.ws.path(), "keep.txt", "changed by agent");
        write(f.ws.path(), "gen/out.txt", "changed out");
        let (plan, outcome) = rollback(&f, &item.id);
        assert!(plan.untouched.is_empty(), "{:?}", plan.untouched);
        assert!(outcome.failures.is_empty(), "{:?}", outcome.failures);
        assert_eq!(
            fs::read_to_string(f.ws.path().join("keep.txt")).unwrap(),
            "original"
        );
        assert_eq!(
            fs::read_to_string(f.ws.path().join("gen/out.txt")).unwrap(),
            "original out"
        );
        assert!(!f.ws.path().join(".gitignore").exists());
        let safety = f
            .store
            .load(outcome.safety_snapshot.as_deref().unwrap())
            .unwrap();
        let kept: BTreeMap<&str, &str> = safety
            .entries
            .iter()
            .map(|e| (e.path.as_str(), e.hash.as_str()))
            .collect();
        assert_eq!(
            kept.get("keep.txt").copied(),
            Some(sha256_hex(b"changed by agent").as_str())
        );
    }

    fn sealed_manifest(f: &Fixture, id: &str, json: &serde_json::Value) {
        f.store
            .write_sealed(
                &f.store.manifest_path(id),
                Purpose::Manifest,
                &serde_json::to_vec(json).unwrap(),
            )
            .unwrap();
    }

    #[test]
    fn sbx_9_newer_manifest_format_is_kept_with_its_blobs() {
        let f = fixture();
        let a = snap(&f);
        let gone = f.store.load(&a.id).unwrap();
        let without: Vec<HistoryItem> = Vec::new();
        f.store.save_history(&without).unwrap();
        let id = "2222222222222222";
        sealed_manifest(
            &f,
            id,
            &serde_json::json!({
                "format": MANIFEST_FORMAT + 1,
                "id": id,
                "workspace_id": f.store.workspace_id(),
                "future_field": true,
                "entries": [],
            }),
        );
        fs::remove_file(f.store.manifest_path(&a.id)).unwrap();
        let plan = f.store.plan_recover().unwrap();
        assert_eq!(
            plan.unreadable
                .iter()
                .map(|x| x.id.as_str())
                .collect::<Vec<_>>(),
            [id]
        );
        assert!(plan.remove.is_empty());
        assert_eq!(plan.orphan_blobs, 0);
        f.store
            .execute_recover(&Confirmation::for_plan_id(&plan.id))
            .unwrap();
        assert!(f.store.manifest_path(id).is_file());
        assert!(
            gone.entries
                .iter()
                .all(|e| f.store.blob_path(&e.hash).is_file())
        );
    }

    #[test]
    fn sbx_9_corrupt_manifest_is_quarantined_not_deleted() {
        let f = fixture();
        let a = snap(&f);
        let kept = f.store.load(&a.id).unwrap();
        f.store.save_history(&[]).unwrap();
        fs::write(f.store.manifest_path(&a.id), b"garbage, not sealed").unwrap();
        let plan = f.store.plan_recover().unwrap();
        assert_eq!(plan.remove.len(), 1);
        assert_eq!(plan.remove[0].state, IncompleteState::Broken);
        assert_eq!(plan.orphan_blobs, 0, "blobs of a quarantined manifest stay");
        f.store
            .execute_recover(&Confirmation::for_plan_id(&plan.id))
            .unwrap();
        assert!(!f.store.manifest_path(&a.id).exists());
        let moved = f.store.quarantine_dir().join(format!("{}.dpapi", a.id));
        assert_eq!(fs::read(&moved).unwrap(), b"garbage, not sealed");
        assert!(
            kept.entries
                .iter()
                .all(|e| f.store.blob_path(&e.hash).is_file())
        );
        let again = f.store.plan_recover().unwrap();
        assert_eq!(again.quarantined, [format!("{}.dpapi", a.id)]);
        assert_eq!(again.orphan_blobs, 0);
    }

    #[cfg(windows)]
    #[test]
    fn io_2_parent_folders_are_held_while_writing() {
        let f = fixture();
        let path = SafePath::parse("src/new.txt").unwrap();
        let held = check_parents(&f.root, &path, true).unwrap();
        let swapped = fs::rename(f.ws.path().join("src"), f.ws.path().join("src-moved"));
        assert!(
            swapped.is_err(),
            "a held parent folder must not be replaceable"
        );
        drop(held);
        write_workspace_file(&f.root, &path, b"x").unwrap();
        verify_written(&f.root, &path, &sha256_hex(b"x")).unwrap();
        fs::rename(f.ws.path().join("src"), f.ws.path().join("src-moved")).unwrap();
    }

    #[test]
    fn sbx_8_export_refuses_program_folders_named_in_another_letter_case() {
        let f = fixture();
        let item = snap(&f);
        let target = f.dirs.temp.clone();
        assert!(
            !target.exists(),
            "the test needs a folder that does not exist yet"
        );
        let shouted =
            target.with_file_name(target.file_name().unwrap().to_string_lossy().to_uppercase());
        assert_ne!(shouted, target);
        assert!(matches!(
            f.store
                .plan_export(&f.root, &f.dirs, &item.id, &shouted.join("x")),
            Err(SnapshotError::Destination { .. })
        ));
    }
}
