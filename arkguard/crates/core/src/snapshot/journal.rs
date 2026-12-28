use super::{OpLock, SnapshotError, SnapshotStore, corrupt, io, is_valid_id, workspace_dir};
use crate::appdirs::AppDirs;
use crate::fsutil::now_unix_ms;
use crate::paths::{SafePath, WorkspaceRoot};
use crate::vault::Purpose;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fmt;
use std::fs;
use std::path::PathBuf;

const JOURNAL_FILE: &str = "journal.dpapi";
const JOURNAL_FORMAT: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum JournalOp {
    Apply,
    Rollback,
}

impl fmt::Display for JournalOp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            JournalOp::Apply => "apply",
            JournalOp::Rollback => "rollback",
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum FileAction {
    Write,
    Delete,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum FileState {
    Pending,
    Done,
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JournalFile {
    pub path: String,
    pub action: FileAction,
    pub state: FileState,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Journal {
    pub op: JournalOp,
    pub op_id: String,
    pub restore_point: String,
    pub target: Option<String>,
    pub started_unix_ms: u64,
    pub files: Vec<JournalFile>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct JournalDisk {
    format: u32,
    op: JournalOp,
    op_id: String,
    restore_point: String,
    target: Option<String>,
    started_unix_ms: u64,
    files: Vec<JournalFile>,
}

impl Journal {
    pub(crate) fn new<'a>(
        op: JournalOp,
        op_id: &str,
        restore_point: &str,
        target: Option<&str>,
        files: impl IntoIterator<Item = (&'a SafePath, FileAction)>,
    ) -> Self {
        Journal {
            op,
            op_id: op_id.to_owned(),
            restore_point: restore_point.to_owned(),
            target: target.map(str::to_owned),
            started_unix_ms: now_unix_ms(),
            files: files
                .into_iter()
                .map(|(path, action)| JournalFile {
                    path: path.as_str().to_owned(),
                    action,
                    state: FileState::Pending,
                })
                .collect(),
        }
    }

    pub(crate) fn mark(&mut self, path: &SafePath, state: FileState) {
        if let Some(file) = self.files.iter_mut().find(|f| f.path == path.as_str()) {
            file.state = state;
        }
    }

    pub fn allows_rollback_to(&self, target: &str) -> bool {
        target == self.restore_point || self.target.as_deref() == Some(target)
    }

    pub(crate) fn interrupted(&self) -> SnapshotError {
        SnapshotError::Interrupted {
            op: self.op,
            op_id: self.op_id.clone(),
            restore_point: self.restore_point.clone(),
        }
    }
}

pub fn journal_exists(dirs: &AppDirs, root: &WorkspaceRoot) -> bool {
    workspace_dir(dirs, root).join(JOURNAL_FILE).is_file()
}

impl SnapshotStore {
    pub(super) fn journal_path(&self) -> PathBuf {
        self.dir.join(JOURNAL_FILE)
    }

    pub fn journal(&self) -> Result<Option<Journal>, SnapshotError> {
        self.read_journal().map_err(|err| match err {
            SnapshotError::Corrupt { detail } => corrupt(format!(
                "{detail} — check the workspace yourself, then clear the record with arkguard snapshot recover"
            )),
            other => other,
        })
    }

    pub(super) fn read_journal(&self) -> Result<Option<Journal>, SnapshotError> {
        let Some(bytes) = self.read_sealed(&self.journal_path(), Purpose::Journal, "journal")?
        else {
            return Ok(None);
        };
        let disk: JournalDisk =
            serde_json::from_slice(&bytes).map_err(|e| corrupt(format!("journal: {e}")))?;
        if disk.format != JOURNAL_FORMAT {
            return Err(corrupt(format!(
                "journal: unknown format version {}",
                disk.format
            )));
        }
        let ids_ok = is_valid_id(&disk.op_id)
            && is_valid_id(&disk.restore_point)
            && disk.target.as_deref().is_none_or(is_valid_id)
            && (disk.op == JournalOp::Rollback) == disk.target.is_some();
        if !ids_ok {
            return Err(corrupt("journal: invalid id"));
        }
        let mut seen = HashSet::new();
        for file in &disk.files {
            let path = SafePath::parse(&file.path)
                .map_err(|e| corrupt(format!("journal: path {:?} rejected ({e})", file.path)))?;
            if !seen.insert(path.key()) {
                return Err(corrupt(format!("journal: duplicate path {path}")));
            }
        }
        Ok(Some(Journal {
            op: disk.op,
            op_id: disk.op_id,
            restore_point: disk.restore_point,
            target: disk.target,
            started_unix_ms: disk.started_unix_ms,
            files: disk.files,
        }))
    }

    fn write_journal(&self, journal: &Journal) -> Result<(), SnapshotError> {
        let disk = JournalDisk {
            format: JOURNAL_FORMAT,
            op: journal.op,
            op_id: journal.op_id.clone(),
            restore_point: journal.restore_point.clone(),
            target: journal.target.clone(),
            started_unix_ms: journal.started_unix_ms,
            files: journal.files.clone(),
        };
        let json = serde_json::to_vec_pretty(&disk).map_err(|e| corrupt(e.to_string()))?;
        self.write_sealed(&self.journal_path(), Purpose::Journal, &json)
    }

    pub(crate) fn ensure_not_interrupted(
        &self,
        _op: &OpLock,
        rollback_target: Option<&str>,
    ) -> Result<(), SnapshotError> {
        match self.journal()? {
            Some(j) if !rollback_target.is_some_and(|t| j.allows_rollback_to(t)) => {
                Err(j.interrupted())
            }
            _ => Ok(()),
        }
    }

    pub(crate) fn begin_journal(
        &self,
        op: &OpLock,
        journal: &Journal,
    ) -> Result<(), SnapshotError> {
        let target = match journal.op {
            JournalOp::Apply => None,
            JournalOp::Rollback => journal.target.as_deref(),
        };
        self.ensure_not_interrupted(op, target)?;
        self.write_journal(journal)
    }

    pub(crate) fn update_journal(
        &self,
        _op: &OpLock,
        journal: &Journal,
    ) -> Result<(), SnapshotError> {
        self.write_journal(journal)
    }

    pub(crate) fn finish_journal(&self, _op: &OpLock) -> Result<(), SnapshotError> {
        match fs::remove_file(self.journal_path()) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(io(err)),
        }
    }
}
