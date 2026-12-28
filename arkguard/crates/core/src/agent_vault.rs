use crate::appdirs::AppDirs;
use crate::digest::{is_sha256_hex, sha256_hex, sha256_hex_parts};
use crate::fsutil::{
    StampTrust, age_point, clock_is_plausible, now_unix_ms, stamp_trust, unique_suffix,
    write_atomic,
};
use crate::paths::{SafePath, WorkspaceRoot, special_entry};
use crate::secrets::SecretRules;
use crate::snapshot::{
    LockMode, SnapshotError, acquire, check_parents, corrupt, io, is_valid_id, secrets_in,
    workspace_id,
};
use crate::text::{Decoded, decode, split_lines};
use crate::vault::{self, Purpose, VaultKey};
use crate::workspace::{ReadError, read_file_bounded};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fmt;
use std::fs;
use std::io::Write;
use std::path::PathBuf;

const INDEX_FORMAT: u32 = 1;
const ID_LEN: usize = 16;
const LOCK: &str = ".lock";
pub const PER_FILE_MAX: u64 = 50 * 1024 * 1024;
pub const DEFAULT_RETENTION_DAYS: u32 = crate::limits::LIMITS.vault_days;
const DAY_MS: u64 = 24 * 60 * 60 * 1000;
const MAX_TOOL_CHARS: usize = 64;
const MAX_CALL_CHARS: usize = 200;
const SECRET_PATHS: &[&str] = &[".kube/config"];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Quota {
    pub snapshots: u32,
    pub bytes: u64,
    pub retention_days: u32,
}

impl Quota {
    pub fn new(snapshots: u32, gb: u32) -> Quota {
        Quota {
            snapshots,
            bytes: u64::from(gb) * 1024 * 1024 * 1024,
            retention_days: DEFAULT_RETENTION_DAYS,
        }
    }

    pub fn kept_for(snapshots: u32, gb: u32, days: u32) -> Quota {
        Quota {
            retention_days: days,
            ..Quota::new(snapshots, gb)
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum FileReason {
    AgentWrite,
    BeforeRestore,
    UserDelete,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileSnapshot {
    pub id: String,
    pub created_unix_ms: u64,
    pub path: String,
    pub sha256: Option<String>,
    pub size: u64,
    pub reason: FileReason,
    pub tool: String,
    pub call: Option<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub stamped_behind: bool,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub stamped_behind_ms: u64,
}

#[allow(clippy::trivially_copy_pass_by_ref)]
fn is_zero(n: &u64) -> bool {
    *n == 0
}

#[allow(clippy::trivially_copy_pass_by_ref)]
fn is_false(b: &bool) -> bool {
    !*b
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct IndexFile {
    format: u32,
    workspace_id: String,
    snapshots: Vec<FileSnapshot>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum NotKept {
    Sensitive { rule_id: String },
    ContainsSecret { rules: Vec<String> },
    TooLarge { size: u64, max: u64 },
    OverQuota { size: u64, max: u64 },
    NotRegular { detail: String },
    Unreadable { detail: String },
    VaultFull { copies: usize },
    NoRoomLeft { copies: usize },
}

impl fmt::Display for NotKept {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            NotKept::Sensitive { rule_id } => write!(f, "sensitive file name ({rule_id})"),
            NotKept::ContainsSecret { rules } => {
                write!(f, "the file has a secret ({})", rules.join(", "))
            }
            NotKept::TooLarge { size, max } => {
                write!(f, "{size} bytes (per-file limit {max})")
            }
            NotKept::OverQuota { size, max } => {
                write!(f, "{size} bytes is more than the vault quota ({max} bytes)")
            }
            NotKept::NotRegular { detail } => write!(f, "{detail}"),
            NotKept::Unreadable { detail } => write!(f, "unreadable: {detail}"),
            NotKept::VaultFull { copies } => write!(
                f,
                "the vault is full ({copies} copies) and each is the only copy of its file, so none was removed — raise the quota with arkguard init --vault-quota, or wait until copies are 30 days old"
            ),
            NotKept::NoRoomLeft { copies } => write!(
                f,
                "the vault has no room left ({copies} copies) and older copies are never removed to make room here"
            ),
        }
    }
}

impl NotKept {
    fn tag(&self) -> String {
        match self {
            NotKept::Sensitive { rule_id } => format!("sensitive:{rule_id}"),
            NotKept::ContainsSecret { rules } => format!("secret:{}", rules.join(",")),
            NotKept::TooLarge { .. } => "too-large".to_owned(),
            NotKept::OverQuota { .. } => "over-quota".to_owned(),
            NotKept::NotRegular { .. } => "not-regular".to_owned(),
            NotKept::Unreadable { .. } => "unreadable".to_owned(),
            NotKept::VaultFull { .. } => "vault-full".to_owned(),
            NotKept::NoRoomLeft { .. } => "no-room-left".to_owned(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum PruneReason {
    Expired,
    Quota,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Pruned {
    pub snapshot: FileSnapshot,
    pub reason: PruneReason,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "result", rename_all = "kebab-case")]
pub enum Taken {
    Kept {
        snapshot: FileSnapshot,
        pruned: Vec<Pruned>,
    },
    NotKept {
        why: NotKept,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Usage {
    pub snapshots: usize,
    pub bytes: u64,
    pub expired: usize,
    pub clock_wrong: bool,
    pub untrusted_times: usize,
    pub oldest_unix_ms: Option<u64>,
    pub quota: Quota,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Room {
    pub live_copies: usize,
    pub live_bytes: u64,
    pub expired: usize,
    pub fits: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum Current {
    Missing,
    Kept { sha256: String, size: u64 },
    NotKept { why: NotKept },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RestorePlan {
    pub plan_id: String,
    pub snapshot: FileSnapshot,
    pub current: Current,
    pub unchanged: bool,
    pub lines_removed: Option<usize>,
    pub lines_restored: Option<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RestoreOutcome {
    pub path: String,
    pub from: String,
    pub before_restore: Option<FileSnapshot>,
    pub pruned: Vec<Pruned>,
    pub deleted: bool,
    pub unchanged: bool,
}

#[derive(Debug, Clone)]
pub struct AgentVault {
    dir: PathBuf,
    workspace_id: String,
    key: VaultKey,
}

impl AgentVault {
    pub fn held(
        dirs: &AppDirs,
        root: &WorkspaceRoot,
        quota: &Quota,
    ) -> Result<Option<Usage>, SnapshotError> {
        let dir = dirs
            .vault
            .join(vault::LAYOUT_DIR)
            .join("agent")
            .join(workspace_id(root));
        if !dir.is_dir() {
            return Ok(None);
        }
        Self::open(dirs, root)?.usage(quota).map(Some)
    }

    pub fn open(dirs: &AppDirs, root: &WorkspaceRoot) -> Result<Self, SnapshotError> {
        let key = VaultKey::open_or_create(&dirs.vault.join(vault::LAYOUT_DIR))?;
        let workspace_id = workspace_id(root);
        let dir = dirs
            .vault
            .join(vault::LAYOUT_DIR)
            .join("agent")
            .join(&workspace_id);
        fs::create_dir_all(dir.join("blobs")).map_err(io)?;
        Ok(AgentVault {
            dir,
            workspace_id,
            key,
        })
    }

    pub fn workspace_id(&self) -> &str {
        &self.workspace_id
    }

    fn blob_path(&self, hash: &str) -> PathBuf {
        let name = self.key.keyed_id("agent-blob", hash.as_bytes());
        self.dir.join("blobs").join(&name[..2]).join(name)
    }

    fn index_path(&self) -> PathBuf {
        self.dir.join("index.dpapi")
    }

    fn put_blob(&self, bytes: &[u8], hash: &str) -> Result<(), SnapshotError> {
        let path = self.blob_path(hash);
        if path.is_file() && self.read_blob(hash).is_ok() {
            return Ok(());
        }
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(io)?;
        }
        let sealed = self.key.seal(Purpose::Blob, bytes)?;
        write_atomic(&path, &sealed).map_err(io)
    }

    fn read_blob(&self, hash: &str) -> Result<Vec<u8>, SnapshotError> {
        let integrity = |p: &str| SnapshotError::Integrity {
            paths: vec![p.to_owned()],
        };
        let sealed = fs::read(self.blob_path(hash)).map_err(|_| integrity("content missing"))?;
        let bytes = self
            .key
            .open(Purpose::Blob, &sealed)
            .map_err(|_| integrity("content cannot be decrypted"))?;
        if sha256_hex(&bytes) == hash {
            Ok(bytes)
        } else {
            Err(integrity("content does not match its SHA-256"))
        }
    }

    fn index(&self) -> Result<Vec<FileSnapshot>, SnapshotError> {
        let sealed = match fs::read(self.index_path()) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(io(e)),
        };
        let bytes = self.key.open(Purpose::History, &sealed).map_err(|e| {
            corrupt(format!(
                "file snapshot index: cannot decrypt — tampered with or another account's ({e})"
            ))
        })?;
        let file: IndexFile = serde_json::from_slice(&bytes)
            .map_err(|e| corrupt(format!("file snapshot index: {e}")))?;
        if file.format != INDEX_FORMAT || file.workspace_id != self.workspace_id {
            return Err(corrupt(
                "file snapshot index: wrong format or another workspace's index",
            ));
        }
        for s in &file.snapshots {
            check_row(s)?;
        }
        Ok(file.snapshots)
    }

    fn save_index(&self, snapshots: &[FileSnapshot]) -> Result<(), SnapshotError> {
        let file = IndexFile {
            format: INDEX_FORMAT,
            workspace_id: self.workspace_id.clone(),
            snapshots: snapshots.to_vec(),
        };
        let json = serde_json::to_vec(&file).map_err(|e| corrupt(e.to_string()))?;
        let sealed = self.key.seal(Purpose::History, &json)?;
        write_atomic(&self.index_path(), &sealed).map_err(io)
    }

    fn lock(&self) -> Result<crate::snapshot::VaultLock, SnapshotError> {
        acquire(&self.dir.join(LOCK), LockMode::Exclusive)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn take(
        &self,
        root: &WorkspaceRoot,
        rules: &SecretRules,
        path: &SafePath,
        quota: &Quota,
        reason: FileReason,
        tool: &str,
        call: Option<&str>,
    ) -> Result<Taken, SnapshotError> {
        let _lock = self.lock()?;
        self.take_locked(
            root,
            rules,
            path,
            quota,
            reason,
            tool,
            call,
            LiveCopies::MayRemove,
        )
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "same inputs as take, which callers already pass one by one"
    )]
    pub fn take_keeping_live(
        &self,
        root: &WorkspaceRoot,
        rules: &SecretRules,
        path: &SafePath,
        quota: &Quota,
        reason: FileReason,
        tool: &str,
        call: Option<&str>,
    ) -> Result<Taken, SnapshotError> {
        let _lock = self.lock()?;
        self.take_locked(
            root,
            rules,
            path,
            quota,
            reason,
            tool,
            call,
            LiveCopies::Keep,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn take_locked(
        &self,
        root: &WorkspaceRoot,
        rules: &SecretRules,
        path: &SafePath,
        quota: &Quota,
        reason: FileReason,
        tool: &str,
        call: Option<&str>,
        live: LiveCopies,
    ) -> Result<Taken, SnapshotError> {
        let content = match read_keepable(root, rules, path, quota)? {
            Ok(content) => content,
            Err(why) => return Ok(Taken::NotKept { why }),
        };
        let now = now_unix_ms();
        let id = sha256_hex_parts(&[
            self.workspace_id.as_bytes(),
            unique_suffix().as_bytes(),
            path.as_str().as_bytes(),
        ])[..ID_LEN]
            .to_owned();
        let snapshot = FileSnapshot {
            id,
            created_unix_ms: now,
            path: path.as_str().to_owned(),
            sha256: content.as_ref().map(|(h, _)| h.clone()),
            size: content
                .as_ref()
                .map_or(0, |(_, b)| u64::try_from(b.len()).unwrap_or(u64::MAX)),
            reason,
            tool: tool.chars().take(MAX_TOOL_CHARS).collect(),
            call: call.map(|c| c.chars().take(MAX_CALL_CHARS).collect()),
            stamped_behind: false,
            stamped_behind_ms: 0,
        };
        let mut snapshots = self.index()?;
        let mut snapshot = snapshot;
        if let Some(StampTrust::Behind { by_ms }) = trust_with_now(&snapshots, now).last().copied()
        {
            snapshot.stamped_behind_ms = by_ms;
        }
        let pruned = match make_room_with(&mut snapshots, &snapshot, quota, now, live) {
            Ok(p) => p,
            Err(why) => return Ok(Taken::NotKept { why }),
        };
        if let Some((hash, bytes)) = &content {
            self.put_blob(bytes, hash)?;
        }
        snapshots.push(snapshot.clone());
        self.save_index(&snapshots)?;
        self.delete_unreferenced(&snapshots, &pruned);
        Ok(Taken::Kept { snapshot, pruned })
    }

    fn delete_unreferenced(&self, kept: &[FileSnapshot], pruned: &[Pruned]) {
        let used: BTreeSet<&str> = kept.iter().filter_map(|s| s.sha256.as_deref()).collect();
        for p in pruned {
            if let Some(hash) = p.snapshot.sha256.as_deref()
                && !used.contains(hash)
            {
                let _ = fs::remove_file(self.blob_path(hash));
            }
        }
    }

    pub fn list(&self, search: Option<&str>) -> Result<Vec<FileSnapshot>, SnapshotError> {
        let needle = search.map(str::to_lowercase);
        let mut found: Vec<FileSnapshot> = self
            .index()?
            .into_iter()
            .filter(|s| {
                needle
                    .as_deref()
                    .is_none_or(|n| s.path.to_lowercase().contains(n))
            })
            .collect();
        found.reverse();
        Ok(found)
    }

    pub fn usage(&self, quota: &Quota) -> Result<Usage, SnapshotError> {
        let snapshots = self.index()?;
        let now = now_unix_ms();
        let cutoff = expiry_cutoff(quota, now);
        Ok(Usage {
            snapshots: snapshots.len(),
            bytes: unique_bytes(snapshots.iter()),
            expired: expired_flags(&snapshots, cutoff, now)
                .into_iter()
                .filter(|e| *e)
                .count(),
            clock_wrong: clock_behind(&snapshots, now),
            untrusted_times: trust(&snapshots, now)
                .into_iter()
                .filter(|t| *t != StampTrust::Trusted)
                .count(),
            oldest_unix_ms: snapshots.iter().map(|s| s.created_unix_ms).min(),
            quota: *quota,
        })
    }

    pub fn room_for(&self, quota: &Quota, files: usize, bytes: u64) -> Result<Room, SnapshotError> {
        let snapshots = self.index()?;
        let now = now_unix_ms();
        let expired = expired_flags(&snapshots, expiry_cutoff(quota, now), now);
        let live: Vec<&FileSnapshot> = snapshots
            .iter()
            .zip(&expired)
            .filter(|(_, e)| !**e)
            .map(|(s, _)| s)
            .collect();
        let live_bytes = unique_bytes(live.iter().copied());
        let max_count = usize::try_from(quota.snapshots).unwrap_or(usize::MAX);
        Ok(Room {
            live_copies: live.len(),
            live_bytes,
            expired: snapshots.len() - live.len(),
            fits: live.len().saturating_add(files) <= max_count
                && live_bytes.saturating_add(bytes) <= quota.bytes,
        })
    }

    fn find(&self, id: &str) -> Result<FileSnapshot, SnapshotError> {
        self.index()?
            .into_iter()
            .find(|s| s.id == id)
            .ok_or_else(|| SnapshotError::NotFound { id: id.to_owned() })
    }

    pub fn plan_restore(
        &self,
        root: &WorkspaceRoot,
        rules: &SecretRules,
        quota: &Quota,
        id: &str,
    ) -> Result<RestorePlan, SnapshotError> {
        let snapshot = self.find(id)?;
        let path = SafePath::parse(&snapshot.path).map_err(|e| corrupt(e.to_string()))?;
        let old = match &snapshot.sha256 {
            Some(hash) => Some(self.read_blob(hash)?),
            None => None,
        };
        let (current, now_bytes) = match read_keepable(root, rules, &path, quota)? {
            Ok(None) => (Current::Missing, None),
            Ok(Some((sha256, bytes))) => {
                let size = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
                let trial = FileSnapshot {
                    id: String::new(),
                    created_unix_ms: now_unix_ms(),
                    path: snapshot.path.clone(),
                    sha256: Some(sha256.clone()),
                    size,
                    reason: FileReason::BeforeRestore,
                    tool: String::new(),
                    call: None,
                    stamped_behind: false,
                    stamped_behind_ms: 0,
                };
                let mut rows = self.index()?;
                match make_room(&mut rows, &trial, quota, trial.created_unix_ms) {
                    Ok(_) => (Current::Kept { sha256, size }, Some(bytes)),
                    Err(why) => (Current::NotKept { why }, Some(bytes)),
                }
            }
            Err(why) => {
                let bytes = read_file_bounded(root, &path, PER_FILE_MAX).ok();
                (Current::NotKept { why }, bytes)
            }
        };
        let unchanged = match (&old, &now_bytes, &current) {
            (None, None, Current::Missing) => true,
            (Some(o), Some(n), _) => o == n,
            _ => false,
        };
        let (lines_removed, lines_restored) = line_counts(now_bytes.as_deref(), old.as_deref());
        let stamp = fs::symlink_metadata(path.to_fs_path(root))
            .ok()
            .map(|m| {
                let t = m
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map_or(0, |d| d.as_nanos());
                format!("{}:{t}", m.len())
            })
            .unwrap_or_default();
        let plan_id = plan_id(
            &self.workspace_id,
            &snapshot,
            &current,
            now_bytes.as_deref(),
            &stamp,
        );
        Ok(RestorePlan {
            plan_id,
            snapshot,
            current,
            unchanged,
            lines_removed,
            lines_restored,
        })
    }

    pub fn execute_restore(
        &self,
        root: &WorkspaceRoot,
        rules: &SecretRules,
        quota: &Quota,
        id: &str,
        confirmed_plan: &str,
    ) -> Result<RestoreOutcome, SnapshotError> {
        let _lock = self.lock()?;
        let plan = self.plan_restore(root, rules, quota, id)?;
        if plan.plan_id != confirmed_plan {
            return Err(SnapshotError::PlanChanged);
        }
        let snapshot = plan.snapshot;
        let path = SafePath::parse(&snapshot.path).map_err(|e| corrupt(e.to_string()))?;
        let mut outcome = RestoreOutcome {
            path: snapshot.path.clone(),
            from: snapshot.id.clone(),
            before_restore: None,
            pruned: Vec::new(),
            deleted: false,
            unchanged: plan.unchanged,
        };
        if plan.unchanged {
            return Ok(outcome);
        }
        if let Current::Kept { .. } = plan.current {
            match self.take_locked(
                root,
                rules,
                &path,
                quota,
                FileReason::BeforeRestore,
                "restore",
                None,
                LiveCopies::MayRemove,
            )? {
                Taken::Kept { snapshot, pruned } => {
                    outcome.before_restore = Some(snapshot);
                    outcome.pruned = pruned;
                }
                Taken::NotKept { .. } => return Err(SnapshotError::PlanChanged),
            }
        }
        match &snapshot.sha256 {
            None => {
                if !matches!(plan.current, Current::Missing) {
                    crate::snapshot::delete_workspace_file(root, &path)
                        .map_err(|detail| SnapshotError::Io { detail })?;
                    outcome.deleted = true;
                }
            }
            Some(hash) => {
                let bytes = self.read_blob(hash)?;
                swap_in(root, &path, &bytes, hash)?;
            }
        }
        Ok(outcome)
    }
}

fn check_row(s: &FileSnapshot) -> Result<(), SnapshotError> {
    let bad = |what: &str| corrupt(format!("file snapshot index: {what} ({})", s.id));
    if !is_valid_id(&s.id) {
        return Err(bad("bad id"));
    }
    if SafePath::parse(&s.path).map(|p| p.as_str() == s.path) != Ok(true) {
        return Err(bad("bad path"));
    }
    match &s.sha256 {
        Some(h) if !is_sha256_hex(h) => return Err(bad("bad SHA-256")),
        None if s.size != 0 => return Err(bad("a missing file with a size")),
        _ => {}
    }
    if s.tool.chars().count() > MAX_TOOL_CHARS
        || s.call
            .as_ref()
            .is_some_and(|c| c.chars().count() > MAX_CALL_CHARS)
    {
        return Err(bad("text too long"));
    }
    Ok(())
}

type Keepable = Result<Option<(String, Vec<u8>)>, NotKept>;

pub fn keep_refusal(
    root: &WorkspaceRoot,
    rules: &SecretRules,
    path: &SafePath,
    quota: &Quota,
) -> Result<Option<NotKept>, SnapshotError> {
    Ok(match read_keepable(root, rules, path, quota)? {
        Ok(Some(_)) => None,
        Ok(None) => Some(NotKept::Unreadable {
            detail: "the file no longer exists".to_owned(),
        }),
        Err(why) => Some(why),
    })
}

fn read_keepable(
    root: &WorkspaceRoot,
    rules: &SecretRules,
    path: &SafePath,
    quota: &Quota,
) -> Result<Keepable, SnapshotError> {
    if let Some(rule) = rules.classify_name(path.file_name()) {
        return Ok(Err(NotKept::Sensitive {
            rule_id: rule.id.clone(),
        }));
    }
    let key = path.key();
    if SECRET_PATHS
        .iter()
        .any(|s| key == *s || key.ends_with(&format!("/{s}")))
    {
        return Ok(Err(NotKept::Sensitive {
            rule_id: "kube-config".to_owned(),
        }));
    }
    let parts: Vec<&str> = path.as_str().split('/').collect();
    if let Some(dir) = parts[..parts.len().saturating_sub(1)].iter().find(|p| {
        rules
            .secret_dirs()
            .iter()
            .any(|d| d.eq_ignore_ascii_case(p))
    }) {
        return Ok(Err(NotKept::Sensitive {
            rule_id: format!("secret-folder:{dir}"),
        }));
    }
    let mut current = root.path().to_path_buf();
    for part in &parts[..parts.len().saturating_sub(1)] {
        current.push(part);
        match fs::symlink_metadata(&current) {
            Ok(meta) if special_entry(&meta).is_none() && meta.is_dir() => {}
            Ok(_) => {
                return Ok(Err(NotKept::NotRegular {
                    detail: format!("{} is not a real folder (may be a link)", current.display()),
                }));
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Ok(None)),
            Err(e) => {
                return Ok(Err(NotKept::Unreadable {
                    detail: format!("{}: {e}", current.display()),
                }));
            }
        }
    }
    let bytes = match read_file_bounded(root, path, PER_FILE_MAX) {
        Ok(b) => b,
        Err(ReadError::Io { detail }) => {
            return if fs::symlink_metadata(path.to_fs_path(root))
                .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound)
            {
                Ok(Ok(None))
            } else {
                Ok(Err(NotKept::Unreadable { detail }))
            };
        }
        Err(ReadError::TooLarge { size, max }) => {
            return Ok(Err(NotKept::TooLarge { size, max }));
        }
        Err(other) => {
            return Ok(Err(NotKept::NotRegular {
                detail: format!("not a regular file ({other:?})"),
            }));
        }
    };
    let size = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    if size > quota.bytes {
        return Ok(Err(NotKept::OverQuota {
            size,
            max: quota.bytes,
        }));
    }
    let found = secrets_in(rules, &bytes);
    if !found.is_empty() {
        return Ok(Err(NotKept::ContainsSecret { rules: found }));
    }
    Ok(Ok(Some((sha256_hex(&bytes), bytes))))
}

fn unique_bytes<'a>(snapshots: impl Iterator<Item = &'a FileSnapshot>) -> u64 {
    let mut seen = BTreeSet::new();
    snapshots
        .filter(|s| s.sha256.as_ref().is_some_and(|h| seen.insert(h.clone())))
        .map(|s| s.size)
        .fold(0u64, u64::saturating_add)
}

fn expiry_cutoff(quota: &Quota, now: u64) -> u64 {
    if !clock_is_plausible(now) {
        return 0;
    }
    now.saturating_sub(u64::from(quota.retention_days).saturating_mul(DAY_MS))
}

fn clock_behind(snapshots: &[FileSnapshot], now: u64) -> bool {
    !clock_is_plausible(now)
        || snapshots
            .iter()
            .any(|s| s.created_unix_ms > now.saturating_add(DAY_MS))
}

fn expired_flags(snapshots: &[FileSnapshot], cutoff: u64, now: u64) -> Vec<bool> {
    let own: Vec<bool> = snapshots
        .iter()
        .zip(trust(snapshots, now))
        .map(|(s, t)| age_point(s.created_unix_ms, t).is_some_and(|p| p < cutoff))
        .collect();
    let mut later = false;
    let mut out = vec![false; own.len()];
    for i in (0..own.len()).rev() {
        later |= own[i];
        out[i] = later;
    }
    out
}

fn trust_with_now(snapshots: &[FileSnapshot], now: u64) -> Vec<StampTrust> {
    let items = snapshots
        .iter()
        .map(|s| (s.created_unix_ms, s.stamped_behind_ms))
        .chain([(now, 0)]);
    let mut out = stamp_trust(items);
    for (t, s) in out.iter_mut().zip(snapshots) {
        if s.stamped_behind && *t == StampTrust::Trusted {
            *t = StampTrust::Unknown;
        }
    }
    out
}

fn trust(snapshots: &[FileSnapshot], now: u64) -> Vec<StampTrust> {
    let mut out = trust_with_now(snapshots, now);
    out.pop();
    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LiveCopies {
    MayRemove,
    Keep,
}

fn make_room(
    snapshots: &mut Vec<FileSnapshot>,
    new: &FileSnapshot,
    quota: &Quota,
    now: u64,
) -> Result<Vec<Pruned>, NotKept> {
    make_room_with(snapshots, new, quota, now, LiveCopies::MayRemove)
}

fn make_room_with(
    snapshots: &mut Vec<FileSnapshot>,
    new: &FileSnapshot,
    quota: &Quota,
    now: u64,
    live: LiveCopies,
) -> Result<Vec<Pruned>, NotKept> {
    let mut pruned = Vec::new();
    let cutoff = expiry_cutoff(quota, now);
    let marks = trust(snapshots, now);
    let expired_now = expired_flags(snapshots, cutoff, now);
    let (expired, kept): (Vec<_>, Vec<_>) = std::mem::take(snapshots)
        .into_iter()
        .zip(marks.into_iter().zip(expired_now))
        .partition(|(_, (_, expired))| *expired);
    *snapshots = kept
        .into_iter()
        .map(|(mut s, (mark, _))| {
            match mark {
                StampTrust::Behind { by_ms } => {
                    s.stamped_behind_ms = s.stamped_behind_ms.max(by_ms);
                }
                StampTrust::Unknown => {
                    s.stamped_behind |= clock_is_plausible(s.created_unix_ms);
                }
                StampTrust::Trusted => {}
            }
            s
        })
        .collect();
    pruned.extend(expired.into_iter().map(|(snapshot, _)| Pruned {
        snapshot,
        reason: PruneReason::Expired,
    }));
    let max_count = usize::try_from(quota.snapshots).unwrap_or(usize::MAX);
    while snapshots.len() + 1 > max_count
        || unique_bytes(snapshots.iter().chain(std::iter::once(new))) > quota.bytes
    {
        if live == LiveCopies::Keep {
            return Err(NotKept::NoRoomLeft {
                copies: snapshots.len(),
            });
        }
        let later_copy = {
            let mut seen = std::collections::HashSet::new();
            snapshots
                .iter()
                .position(|s| !seen.insert(s.path.to_ascii_lowercase()))
        };
        let marker = || {
            (snapshots.len() + 1 > max_count)
                .then(|| snapshots.iter().position(|s| s.sha256.is_none()))
                .flatten()
        };
        let Some(i) = later_copy.or_else(marker) else {
            return Err(NotKept::VaultFull {
                copies: snapshots.len(),
            });
        };
        pruned.push(Pruned {
            snapshot: snapshots.remove(i),
            reason: PruneReason::Quota,
        });
    }
    Ok(pruned)
}

fn line_counts(now: Option<&[u8]>, old: Option<&[u8]>) -> (Option<usize>, Option<usize>) {
    let text = |b: Option<&[u8]>| -> Option<String> {
        match b {
            None => Some(String::new()),
            Some(bytes) => match decode(bytes) {
                Decoded::Text { text, .. } => Some(text),
                Decoded::Binary | Decoded::InvalidEncoding => None,
            },
        }
    };
    let (Some(now), Some(old)) = (text(now), text(old)) else {
        return (None, None);
    };
    let (now_lines, old_lines) = (split_lines(&now), split_lines(&old));
    let diff = crate::changes::diff_lines(&now_lines, &old_lines);
    let (mut removed, mut restored) = (0, 0);
    for change in diff.iter_all_changes() {
        match change.tag() {
            similar::ChangeTag::Delete => removed += 1,
            similar::ChangeTag::Insert => restored += 1,
            similar::ChangeTag::Equal => {}
        }
    }
    (Some(removed), Some(restored))
}

fn plan_id(
    wid: &str,
    snapshot: &FileSnapshot,
    current: &Current,
    now: Option<&[u8]>,
    stamp: &str,
) -> String {
    let state = match current {
        Current::Missing => "missing".to_owned(),
        Current::Kept { sha256, .. } => format!("kept:{sha256}"),
        Current::NotKept { why } => format!(
            "not-kept:{}:{}",
            why.tag(),
            now.map(sha256_hex)
                .unwrap_or_else(|| format!("stamp:{stamp}"))
        ),
    };
    sha256_hex_parts(&[
        b"agent-vault-restore",
        wid.as_bytes(),
        snapshot.id.as_bytes(),
        state.as_bytes(),
    ])[..ID_LEN]
        .to_owned()
}

fn swap_in(
    root: &WorkspaceRoot,
    path: &SafePath,
    bytes: &[u8],
    hash: &str,
) -> Result<(), SnapshotError> {
    check_parents(root, path, true).map_err(|detail| SnapshotError::Io { detail })?;
    let target = path.to_fs_path(root);
    if let Ok(meta) = fs::symlink_metadata(&target)
        && (special_entry(&meta).is_some() || !meta.is_file())
    {
        return Err(SnapshotError::Io {
            detail: format!("{} is not a regular file — not replaced", path.as_str()),
        });
    }
    let dir = target.parent().ok_or_else(|| SnapshotError::Io {
        detail: "the target has no folder".to_owned(),
    })?;
    let tmp = dir.join(format!(".arkguard-restore-{}", unique_suffix()));
    let result = (|| {
        let mut file = fs::File::create_new(&tmp).map_err(io)?;
        file.write_all(bytes).map_err(io)?;
        file.sync_all().map_err(io)?;
        drop(file);
        let written = fs::read(&tmp).map_err(io)?;
        if sha256_hex(&written) != hash {
            return Err(SnapshotError::Integrity {
                paths: vec![path.as_str().to_owned()],
            });
        }
        let real_tmp = fs::canonicalize(&tmp).map_err(io)?;
        let real_root = fs::canonicalize(root.path()).map_err(io)?;
        if !real_tmp.starts_with(&real_root) {
            return Err(SnapshotError::Io {
                detail: format!(
                    "{} now leads outside the workspace — not replaced",
                    path.as_str()
                ),
            });
        }
        fs::rename(&tmp, &target).map_err(io)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fsutil::TRUSTED_TIME_FLOOR_MS;

    #[test]
    fn tst_2_room_is_looked_for_in_one_pass_at_the_ceiling() {
        let top = crate::limits::LIMITS.snapshots;
        let snap = |n: u32| FileSnapshot {
            id: format!("{n:016}"),
            created_unix_ms: DAY_MS,
            path: format!("src/{n}.rs"),
            sha256: Some(format!("{n:064}")),
            size: 1,
            reason: FileReason::AgentWrite,
            tool: "Write".to_owned(),
            call: None,
            stamped_behind: false,
            stamped_behind_ms: 0,
        };
        let mut list: Vec<FileSnapshot> = (0..top).map(snap).collect();
        let quota = Quota::kept_for(top, 100, 365);
        let started = std::time::Instant::now();
        let result = make_room(&mut list, &snap(top), &quota, 2 * DAY_MS);
        assert!(matches!(result, Err(NotKept::VaultFull { .. })));
        assert!(
            started.elapsed() < std::time::Duration::from_secs(3),
            "{:?}",
            started.elapsed()
        );
    }
    use std::path::Path;

    const FAKE_TOKEN: &str = "ghp_ARKGUARDFAKE000000000000000000000000";

    struct Fixture {
        _home: tempfile::TempDir,
        ws: tempfile::TempDir,
        root: WorkspaceRoot,
        vault: AgentVault,
        rules: &'static SecretRules,
    }

    fn write(root: &Path, rel: &str, content: &str) {
        let path = root.join(rel);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, content).unwrap();
    }

    fn fixture() -> Fixture {
        let home = tempfile::tempdir().unwrap();
        let ws = tempfile::tempdir().unwrap();
        let dirs = AppDirs::under(home.path());
        let root = WorkspaceRoot::open(ws.path()).unwrap();
        let vault = AgentVault::open(&dirs, &root).unwrap();
        Fixture {
            _home: home,
            ws,
            root,
            vault,
            rules: SecretRules::builtin().unwrap(),
        }
    }

    fn p(s: &str) -> SafePath {
        SafePath::parse(s).unwrap()
    }

    fn take(f: &Fixture, rel: &str, quota: &Quota) -> Taken {
        f.vault
            .take(
                &f.root,
                f.rules,
                &p(rel),
                quota,
                FileReason::AgentWrite,
                "Write",
                Some("toolu_1"),
            )
            .unwrap()
    }

    fn kept(t: Taken) -> (FileSnapshot, Vec<Pruned>) {
        match t {
            Taken::Kept { snapshot, pruned } => (snapshot, pruned),
            Taken::NotKept { why } => panic!("not kept: {why}"),
        }
    }

    #[test]
    fn vlt_1_a_copy_with_its_sha256_is_kept_before_a_write() {
        let f = fixture();
        write(f.ws.path(), "src/a.rs", "fn a() {}\n");
        let (s, pruned) = kept(take(&f, "src/a.rs", &Quota::new(20, 10)));
        assert!(pruned.is_empty());
        assert_eq!(s.path, "src/a.rs");
        assert_eq!(
            s.sha256.as_deref(),
            Some(sha256_hex(b"fn a() {}\n").as_str())
        );
        assert_eq!(
            (s.size, s.reason, s.call.as_deref()),
            (10, FileReason::AgentWrite, Some("toolu_1"))
        );
        let (n, _) = kept(take(&f, "src/new.rs", &Quota::new(20, 10)));
        assert_eq!((n.sha256, n.size), (None, 0));
        assert_eq!(f.vault.list(None).unwrap().len(), 2);
        for entry in walk(&f.vault.dir) {
            let bytes = fs::read(entry).unwrap();
            assert!(!bytes.windows(9).any(|w| w == b"fn a() {}"));
        }
    }

    fn walk(dir: &Path) -> Vec<PathBuf> {
        let mut out = Vec::new();
        for e in fs::read_dir(dir).unwrap() {
            let path = e.unwrap().path();
            if path.is_dir() {
                out.extend(walk(&path));
            } else {
                out.push(path);
            }
        }
        out
    }

    #[test]
    fn vlt_2_secret_files_and_files_with_secrets_are_never_kept() {
        let f = fixture();
        for name in [
            ".env",
            ".env.local",
            "server.pem",
            "id_rsa",
            "tls.key",
            "credentials.json",
            "secrets.yaml",
            "client.p12",
            "client.pfx",
            ".npmrc",
            ".aws/credentials",
            ".kube/config",
            "passwords.kdbx",
            ".azure/accessTokens.json",
            "sub/.gnupg/pubring.kbx",
        ] {
            write(f.ws.path(), name, "x");
            assert!(
                matches!(
                    take(&f, name, &Quota::new(20, 10)),
                    Taken::NotKept {
                        why: NotKept::Sensitive { .. }
                    }
                ),
                "{name} must not be kept"
            );
        }
        write(
            f.ws.path(),
            "config.ts",
            &format!("const t = \"{FAKE_TOKEN}\";\n"),
        );
        assert!(matches!(
            take(&f, "config.ts", &Quota::new(20, 10)),
            Taken::NotKept {
                why: NotKept::ContainsSecret { .. }
            }
        ));
        assert!(f.vault.list(None).unwrap().is_empty());
        for name in ["ok.ts", "id_rsa.pub", "app/config"] {
            write(f.ws.path(), name, "const t = 1;\n");
            kept(take(&f, name, &Quota::new(20, 10)));
        }
    }

    #[test]
    fn vlt_3_when_full_the_oldest_goes_first_and_is_reported() {
        let f = fixture();
        let quota = Quota::new(3, 10);
        let mut ids = Vec::new();
        for i in 0..5 {
            write(f.ws.path(), "a.txt", &format!("v{i}"));
            let (s, pruned) = kept(take(&f, "a.txt", &quota));
            if i < 3 {
                assert!(pruned.is_empty());
            } else {
                assert_eq!(pruned.len(), 1);
                assert_eq!(pruned[0].snapshot.id, ids[i - 2]);
                assert_eq!(pruned[0].reason, PruneReason::Quota);
            }
            ids.push(s.id);
        }
        let left: Vec<String> = f
            .vault
            .list(None)
            .unwrap()
            .into_iter()
            .map(|s| s.id)
            .collect();
        assert_eq!(left, vec![ids[4].clone(), ids[3].clone(), ids[0].clone()]);
        assert_eq!(walk(&f.vault.dir.join("blobs")).len(), 3);
    }

    #[test]
    fn vlt_3_writing_other_files_never_pushes_out_an_original() {
        let f = fixture();
        let quota = Quota::new(3, 10);
        write(f.ws.path(), "important.rs", "fn keep() {}");
        let (original, _) = kept(take(&f, "important.rs", &quota));
        write(f.ws.path(), "important.rs", "broken");
        write(f.ws.path(), "scratch.txt", "0");
        for i in 0..5 {
            write(f.ws.path(), "scratch.txt", &i.to_string());
            kept(take(&f, "scratch.txt", &quota));
        }
        assert!(
            f.vault
                .list(Some("important"))
                .unwrap()
                .iter()
                .any(|s| s.id == original.id)
        );
        write(f.ws.path(), "other.txt", "x");
        kept(take(&f, "other.txt", &quota));
        write(f.ws.path(), "fourth.txt", "x");
        assert!(matches!(
            take(&f, "fourth.txt", &quota),
            Taken::NotKept {
                why: NotKept::VaultFull { copies: 3 }
            }
        ));
        assert!(
            f.vault
                .list(Some("important"))
                .unwrap()
                .iter()
                .any(|s| s.id == original.id)
        );
        assert_eq!(f.vault.list(None).unwrap().len(), 3);
    }

    #[test]
    fn vlt_3_markers_go_before_the_vault_is_full() {
        let f = fixture();
        let quota = Quota::new(3, 10);
        let (m1, _) = kept(take(&f, "new1.txt", &quota));
        let (m2, _) = kept(take(&f, "new2.txt", &quota));
        assert!(m1.sha256.is_none() && m2.sha256.is_none());
        write(f.ws.path(), "x.txt", "x");
        kept(take(&f, "x.txt", &quota));
        for (rel, gone) in [("y.txt", &m1), ("z.txt", &m2)] {
            write(f.ws.path(), rel, "y");
            let (_, pruned) = kept(take(&f, rel, &quota));
            assert_eq!(
                pruned
                    .iter()
                    .map(|p| (p.snapshot.id.as_str(), p.reason))
                    .collect::<Vec<_>>(),
                vec![(gone.id.as_str(), PruneReason::Quota)]
            );
        }
        write(f.ws.path(), "w.txt", "w");
        assert!(matches!(
            take(&f, "w.txt", &quota),
            Taken::NotKept {
                why: NotKept::VaultFull { copies: 3 }
            }
        ));
    }

    #[test]
    fn vlt_5_a_full_vault_is_said_in_the_preview_and_the_restore_goes_ahead() {
        let f = fixture();
        let quota = Quota::new(3, 10);
        let mut first = None;
        for rel in ["a.txt", "b.txt", "c.txt"] {
            write(f.ws.path(), rel, rel);
            let (s, _) = kept(take(&f, rel, &quota));
            first.get_or_insert(s);
        }
        let s = first.unwrap();
        write(f.ws.path(), "a.txt", "broken");
        let plan = f
            .vault
            .plan_restore(&f.root, f.rules, &quota, &s.id)
            .unwrap();
        assert!(matches!(
            plan.current,
            Current::NotKept {
                why: NotKept::VaultFull { copies: 3 }
            }
        ));
        let out = f
            .vault
            .execute_restore(&f.root, f.rules, &quota, &s.id, &plan.plan_id)
            .unwrap();
        assert!(out.before_restore.is_none());
        assert_eq!(
            fs::read_to_string(f.ws.path().join("a.txt")).unwrap(),
            "a.txt"
        );
        assert_eq!(f.vault.list(None).unwrap().len(), 3);
    }

    #[test]
    fn sbx_11_a_wrong_clock_expires_nothing_by_age() {
        let floor = crate::fsutil::TRUSTED_TIME_FLOOR_MS;
        let snap = |id: &str, at: u64, path: &str| FileSnapshot {
            id: id.repeat(16),
            created_unix_ms: at,
            path: path.to_owned(),
            sha256: Some(id.repeat(64)),
            size: 1,
            reason: FileReason::AgentWrite,
            tool: "Write".to_owned(),
            call: None,
            stamped_behind: false,
            stamped_behind_ms: 0,
        };
        let quota = Quota::kept_for(10, 100, 30);
        let now = floor + 400 * DAY_MS;
        let mut list = vec![
            snap("2", floor + DAY_MS, "b"),
            snap("1", 1_000_000_000_000, "a"),
            snap("3", now - DAY_MS, "c"),
        ];
        let pruned = make_room(&mut list, &snap("4", now, "d"), &quota, now).unwrap();
        let gone: Vec<_> = pruned.iter().map(|p| p.snapshot.id.clone()).collect();
        assert_eq!(gone, ["2".repeat(16)], "only the real old copy expires");
        let mut list = vec![
            snap("1", 1_000_000_000_000, "a"),
            snap("2", floor + DAY_MS, "b"),
            snap("3", now - DAY_MS, "c"),
        ];
        let pruned = make_room(&mut list, &snap("4", now, "d"), &quota, now).unwrap();
        let gone: Vec<_> = pruned.iter().map(|p| p.snapshot.path.as_str()).collect();
        assert_eq!(gone, ["a", "b"]);
        let mut list = vec![snap("1", floor + DAY_MS, "a")];
        let wrong_now = 1_000_000_000_000;
        assert!(
            make_room(&mut list, &snap("5", wrong_now, "e"), &quota, wrong_now)
                .unwrap()
                .is_empty()
        );
        let mut list = vec![
            snap("1", floor + DAY_MS, "a"),
            snap("6", now + 10 * DAY_MS, "f"),
        ];
        let pruned = make_room(&mut list, &snap("7", now, "g"), &quota, now).unwrap();
        let gone: Vec<_> = pruned.iter().map(|p| p.snapshot.path.as_str()).collect();
        assert_eq!(gone, ["a"]);
        assert!(clock_behind(&list, now));
        assert!(!clock_behind(&list, now + 10 * DAY_MS));
    }

    #[test]
    fn sbx_11_copies_from_a_fixed_stretch_wait_for_a_later_copy() {
        let floor = crate::fsutil::TRUSTED_TIME_FLOOR_MS;
        let snap = |id: &str, at: u64, path: &str, behind: bool| FileSnapshot {
            id: id.repeat(16),
            created_unix_ms: at,
            path: path.to_owned(),
            sha256: Some(id.repeat(64)),
            size: 1,
            reason: FileReason::AgentWrite,
            tool: "Write".to_owned(),
            call: None,
            stamped_behind: behind,
            stamped_behind_ms: 0,
        };
        let quota = Quota::kept_for(10, 100, 30);
        let now = floor + 400 * DAY_MS;
        let mut list = vec![
            snap("1", floor + 10 * DAY_MS, "a", false),
            snap("2", floor + 300 * DAY_MS, "b", false),
            snap("3", floor + 200 * DAY_MS, "c", false),
            snap("4", floor + 201 * DAY_MS, "d", true),
        ];
        let behind = StampTrust::Behind {
            by_ms: 100 * DAY_MS,
        };
        assert_eq!(
            trust(&list, floor + 205 * DAY_MS),
            [StampTrust::Trusted, StampTrust::Trusted, behind, behind],
        );
        assert_eq!(
            trust(&list, now),
            [
                StampTrust::Trusted,
                StampTrust::Trusted,
                StampTrust::Unknown,
                StampTrust::Unknown
            ],
        );
        let stretch =
            [300, 290, 293, 296, 299, 301, 303, 305, 315, 316].map(|d| (floor + d * DAY_MS, 0));
        let ten = StampTrust::Behind { by_ms: 10 * DAY_MS };
        let mut expected = vec![StampTrust::Trusted];
        expected.extend([StampTrust::Unknown; 7]);
        expected.extend([ten, ten]);
        assert_eq!(crate::fsutil::stamp_trust(stretch), expected);
        let pruned = make_room(&mut list, &snap("5", now, "e", false), &quota, now).unwrap();
        let gone: Vec<_> = pruned.iter().map(|p| p.snapshot.path.as_str()).collect();
        assert_eq!(gone, ["a", "b"]);
        assert_eq!(
            list.iter().map(|s| s.path.as_str()).collect::<Vec<_>>(),
            ["c", "d"]
        );
        assert!(list.iter().all(|s| s.stamped_behind));
        assert_eq!(trust(&list, now), [StampTrust::Unknown; 2]);
        let json = serde_json::to_string(&list).unwrap();
        assert_eq!(json.matches("stamped_behind").count(), 2);
        assert!(
            !serde_json::to_string(&snap("6", now, "f", false))
                .unwrap()
                .contains("stamped_behind")
        );
        let back: Vec<FileSnapshot> = serde_json::from_str(&json).unwrap();
        assert_eq!(back, list);
    }

    #[test]
    fn sbx_11_a_stretch_that_never_ends_expires_after_its_margin() {
        let floor = crate::fsutil::TRUSTED_TIME_FLOOR_MS;
        let day = |d: u64| floor + d * DAY_MS;
        let snap = |id: &str, at: u64, path: &str| FileSnapshot {
            id: id.repeat(16),
            created_unix_ms: at,
            path: path.to_owned(),
            sha256: Some(id.repeat(64)),
            size: 1,
            reason: FileReason::AgentWrite,
            tool: "Write".to_owned(),
            call: None,
            stamped_behind: false,
            stamped_behind_ms: 0,
        };
        let quota = Quota::kept_for(10, 100, 30);
        let list = vec![
            snap("1", day(10), "a"),
            snap("2", day(385), "ahead"),
            snap("3", day(21), "b"),
            snap("4", day(22), "c"),
        ];
        let paths = |l: &[FileSnapshot]| l.iter().map(|s| s.path.clone()).collect::<Vec<_>>();
        let mut at_100 = list.clone();
        let gone = make_room(&mut at_100, &snap("5", day(100), "e"), &quota, day(100)).unwrap();
        assert_eq!(gone.len(), 1);
        assert_eq!(paths(&at_100), ["ahead", "b", "c"]);
        assert!(
            at_100[1..]
                .iter()
                .all(|s| s.stamped_behind_ms == 364 * DAY_MS)
        );
        let mut at_380 = at_100.clone();
        assert!(
            make_room(&mut at_380, &snap("5", day(380), "e"), &quota, day(380))
                .unwrap()
                .is_empty()
        );
        let mut at_420 = at_100.clone();
        make_room(&mut at_420, &snap("5", day(420), "e"), &quota, day(420)).unwrap();
        assert_eq!(paths(&at_420), ["b", "c"]);
        at_420.push(snap("5", day(420), "e"));
        assert!(
            make_room(&mut at_420, &snap("6", day(451), "f"), &quota, day(451))
                .unwrap()
                .is_empty()
        );
        assert!(
            make_room(&mut at_420, &snap("6", day(816), "f"), &quota, day(816))
                .unwrap()
                .is_empty()
        );
        at_420.push(snap("6", day(816), "f"));
        make_room(&mut at_420, &snap("7", day(1212), "g"), &quota, day(1212)).unwrap();
        assert!(at_420.is_empty(), "{:?}", paths(&at_420));
        let mut no_evidence: Vec<_> = at_100[1..].to_vec();
        assert!(
            make_room(
                &mut no_evidence,
                &snap("5", day(380), "e"),
                &quota,
                day(380)
            )
            .unwrap()
            .is_empty()
        );
        let mut unmarked: Vec<_> = list[2..].to_vec();
        let gone = make_room(&mut unmarked, &snap("5", day(380), "e"), &quota, day(380)).unwrap();
        assert_eq!(gone.len(), 2);
        let mut fixed = vec![
            snap("1", day(300), "x"),
            snap("2", day(200), "y"),
            snap("3", day(301), "z"),
        ];
        assert_eq!(
            trust(&fixed, day(302)),
            [
                StampTrust::Trusted,
                StampTrust::Unknown,
                StampTrust::Behind {
                    by_ms: 100 * DAY_MS
                }
            ]
        );
        let gone = make_room(&mut fixed, &snap("5", day(340), "e"), &quota, day(340)).unwrap();
        let gone: Vec<_> = gone.iter().map(|p| p.snapshot.path.as_str()).collect();
        assert_eq!(gone, ["x"]);
        assert!(
            make_room(&mut fixed, &snap("5", day(433), "e"), &quota, day(433))
                .unwrap()
                .is_empty()
        );
        fixed.push(snap("5", day(433), "e"));
        let gone = make_room(&mut fixed, &snap("6", day(565), "f"), &quota, day(565)).unwrap();
        let gone: Vec<_> = gone.iter().map(|p| p.snapshot.path.as_str()).collect();
        assert_eq!(gone, ["y", "z", "e"]);
    }

    #[test]
    fn sbx_11_usage_says_the_clock_is_wrong_and_counts_untrusted_copies() {
        let f = fixture();
        write(f.ws.path(), "a.txt", "one");
        assert!(matches!(
            take(&f, "a.txt", &Quota::new(10, 1)),
            Taken::Kept { .. }
        ));
        let usage = f.vault.usage(&Quota::new(10, 1)).unwrap();
        assert!(!usage.clock_wrong);
        assert_eq!((usage.untrusted_times, usage.expired), (0, 0));
    }
    #[test]
    fn vlt_3_bytes_and_age_are_limits_too() {
        let snap = |id: &str, at: u64, hash: char, size: u64| FileSnapshot {
            id: id.repeat(16),
            created_unix_ms: at,
            path: "a".to_owned(),
            sha256: Some(hash.to_string().repeat(64)),
            size,
            reason: FileReason::AgentWrite,
            tool: "Write".to_owned(),
            call: None,
            stamped_behind: false,
            stamped_behind_ms: 0,
        };
        let quota = Quota {
            snapshots: 10,
            bytes: 100,
            retention_days: 30,
        };
        let now = TRUSTED_TIME_FLOOR_MS + 40 * DAY_MS;
        let mut list = vec![
            snap("1", TRUSTED_TIME_FLOOR_MS, 'a', 10),
            snap("2", now - 2, 'b', 30),
            snap("3", now - 1, 'c', 60),
        ];
        let pruned = make_room(&mut list, &snap("4", now, 'd', 20), &quota, now).unwrap();
        assert_eq!(
            pruned
                .iter()
                .map(|p| (p.snapshot.id.as_str(), p.reason))
                .collect::<Vec<_>>(),
            vec![
                ("1".repeat(16).as_str(), PruneReason::Expired),
                ("3".repeat(16).as_str(), PruneReason::Quota)
            ]
        );
        let mut same = vec![snap("5", now, 'a', 90)];
        assert!(
            make_room(&mut same, &snap("6", now, 'a', 90), &quota, now)
                .unwrap()
                .is_empty()
        );
        let f = fixture();
        write(f.ws.path(), "big.bin", &"x".repeat(200));
        let tiny = Quota {
            snapshots: 5,
            bytes: 100,
            retention_days: 30,
        };
        assert!(matches!(
            take(&f, "big.bin", &tiny),
            Taken::NotKept {
                why: NotKept::OverQuota {
                    size: 200,
                    max: 100
                }
            }
        ));
    }

    #[test]
    fn vlt_4_search_by_name_and_usage() {
        let f = fixture();
        let q = Quota::new(20, 10);
        write(f.ws.path(), "src/Router.ts", "a");
        write(f.ws.path(), "src/user_store.ts", "bb");
        write(f.ws.path(), "copy.ts", "a");
        for rel in ["src/Router.ts", "src/user_store.ts", "copy.ts"] {
            kept(take(&f, rel, &q));
        }
        let names = |s: Option<&str>| -> Vec<String> {
            f.vault
                .list(s)
                .unwrap()
                .into_iter()
                .map(|x| x.path)
                .collect()
        };
        assert_eq!(names(Some("router")), vec!["src/Router.ts"]);
        assert_eq!(
            names(Some("SRC/")),
            vec!["src/user_store.ts", "src/Router.ts"]
        );
        assert!(names(Some("nothing")).is_empty());
        let u = f.vault.usage(&q).unwrap();
        assert_eq!((u.snapshots, u.bytes), (3, 3));
    }

    #[test]
    fn vlt_5_restore_previews_then_swaps_and_keeps_the_snapshot() {
        let f = fixture();
        let q = Quota::new(20, 10);
        write(f.ws.path(), "a.txt", "one\ntwo\n");
        let (s, _) = kept(take(&f, "a.txt", &q));
        write(f.ws.path(), "a.txt", "broken\n");
        let plan = f.vault.plan_restore(&f.root, f.rules, &q, &s.id).unwrap();
        assert_eq!(plan.snapshot.id, s.id);
        assert!(matches!(plan.current, Current::Kept { .. }));
        assert_eq!(
            (plan.lines_removed, plan.lines_restored),
            (Some(1), Some(2))
        );
        assert_eq!(
            fs::read_to_string(f.ws.path().join("a.txt")).unwrap(),
            "broken\n"
        );
        assert_eq!(
            f.vault
                .execute_restore(&f.root, f.rules, &q, &s.id, "0000000000000000")
                .unwrap_err(),
            SnapshotError::PlanChanged
        );
        let out = f
            .vault
            .execute_restore(&f.root, f.rules, &q, &s.id, &plan.plan_id)
            .unwrap();
        assert_eq!(
            fs::read_to_string(f.ws.path().join("a.txt")).unwrap(),
            "one\ntwo\n"
        );
        let before = out.before_restore.unwrap();
        assert_eq!(before.reason, FileReason::BeforeRestore);
        assert_eq!(
            before.sha256.as_deref(),
            Some(sha256_hex(b"broken\n").as_str())
        );
        assert!(f.vault.list(None).unwrap().iter().any(|x| x.id == s.id));
        assert_eq!(fs::read_dir(f.ws.path()).unwrap().count(), 1);
        let again = f.vault.plan_restore(&f.root, f.rules, &q, &s.id).unwrap();
        assert!(again.unchanged);
    }

    #[test]
    fn vlt_5_the_file_changing_after_the_preview_stops_the_restore() {
        let f = fixture();
        let q = Quota::new(20, 10);
        write(f.ws.path(), "a.txt", "one");
        let (s, _) = kept(take(&f, "a.txt", &q));
        write(f.ws.path(), "a.txt", "two");
        let plan = f.vault.plan_restore(&f.root, f.rules, &q, &s.id).unwrap();
        write(f.ws.path(), "a.txt", "three");
        assert_eq!(
            f.vault
                .execute_restore(&f.root, f.rules, &q, &s.id, &plan.plan_id)
                .unwrap_err(),
            SnapshotError::PlanChanged
        );
        assert_eq!(
            fs::read_to_string(f.ws.path().join("a.txt")).unwrap(),
            "three"
        );
    }

    #[test]
    fn vlt_5_damaged_content_stops_the_restore_and_the_file_is_untouched() {
        let f = fixture();
        let q = Quota::new(20, 10);
        write(f.ws.path(), "a.txt", "good");
        let (s, _) = kept(take(&f, "a.txt", &q));
        write(f.ws.path(), "a.txt", "now");
        let blob = f.vault.blob_path(s.sha256.as_deref().unwrap());
        let mut sealed = fs::read(&blob).unwrap();
        let last = sealed.len() - 1;
        sealed[last] ^= 1;
        fs::write(&blob, sealed).unwrap();
        assert!(matches!(
            f.vault
                .plan_restore(&f.root, f.rules, &q, &s.id)
                .unwrap_err(),
            SnapshotError::Integrity { .. }
        ));
        assert_eq!(
            fs::read_to_string(f.ws.path().join("a.txt")).unwrap(),
            "now"
        );
        let err = swap_in(&f.root, &p("a.txt"), b"other", &sha256_hex(b"good")).unwrap_err();
        assert!(matches!(err, SnapshotError::Integrity { .. }));
        assert_eq!(
            fs::read_to_string(f.ws.path().join("a.txt")).unwrap(),
            "now"
        );
        assert_eq!(fs::read_dir(f.ws.path()).unwrap().count(), 1);
    }

    #[test]
    fn vlt_5_a_file_that_did_not_exist_is_deleted_and_a_secret_file_is_said_to_be_lost() {
        let f = fixture();
        let q = Quota::new(20, 10);
        let (s, _) = kept(take(&f, "new.txt", &q));
        write(f.ws.path(), "new.txt", &format!("t={FAKE_TOKEN}"));
        let plan = f.vault.plan_restore(&f.root, f.rules, &q, &s.id).unwrap();
        assert!(matches!(
            plan.current,
            Current::NotKept {
                why: NotKept::ContainsSecret { .. }
            }
        ));
        let out = f
            .vault
            .execute_restore(&f.root, f.rules, &q, &s.id, &plan.plan_id)
            .unwrap();
        assert!(out.deleted && out.before_restore.is_none());
        assert!(!f.ws.path().join("new.txt").exists());
    }

    #[test]
    fn vlt_1_a_damaged_or_foreign_index_is_refused() {
        let f = fixture();
        let q = Quota::new(20, 10);
        write(f.ws.path(), "a.txt", "x");
        kept(take(&f, "a.txt", &q));
        let index = f.vault.index_path();
        let mut sealed = fs::read(&index).unwrap();
        let last = sealed.len() - 1;
        sealed[last] ^= 1;
        fs::write(&index, &sealed).unwrap();
        assert!(matches!(
            f.vault.list(None).unwrap_err(),
            SnapshotError::Corrupt { .. }
        ));
        let row = FileSnapshot {
            id: "a".repeat(16),
            created_unix_ms: 0,
            path: "../x".to_owned(),
            sha256: None,
            size: 0,
            reason: FileReason::AgentWrite,
            tool: "Write".to_owned(),
            call: None,
            stamped_behind: false,
            stamped_behind_ms: 0,
        };
        f.vault.save_index(&[row]).unwrap();
        assert!(matches!(
            f.vault.list(None).unwrap_err(),
            SnapshotError::Corrupt { .. }
        ));
    }

    #[test]
    fn vlt_2_a_path_through_a_junction_is_not_kept_or_restored() {
        let f = fixture();
        let q = Quota::new(20, 10);
        let outside = tempfile::tempdir().unwrap();
        write(outside.path(), "x.txt", "outside");
        let status = std::process::Command::new("cmd")
            .args(["/c", "mklink", "/J"])
            .arg(f.ws.path().join("escape"))
            .arg(outside.path())
            .output()
            .unwrap();
        assert!(status.status.success(), "mklink /J failed");
        assert!(matches!(
            take(&f, "escape/x.txt", &q),
            Taken::NotKept {
                why: NotKept::NotRegular { .. }
            }
        ));
        let err = swap_in(&f.root, &p("escape/x.txt"), b"y", &sha256_hex(b"y")).unwrap_err();
        assert!(matches!(err, SnapshotError::Io { .. }));
        assert_eq!(
            fs::read_to_string(outside.path().join("x.txt")).unwrap(),
            "outside"
        );
    }
}
