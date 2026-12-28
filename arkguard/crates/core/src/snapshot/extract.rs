use super::{Confirmation, Entry, Excluded, HistoryItem, ID_LEN, SnapshotError, SnapshotStore};
use crate::PRODUCT_NAME;
use crate::appdirs::{AppDirs, display_path};
use crate::digest::{sha256_hex, sha256_hex_parts};
use crate::fsutil::write_new;
use crate::paths::{WorkspaceRoot, special_entry, strip_verbatim};
use crate::vault::Purpose;
use serde::Serialize;
use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

const FILES_DIR: &str = "files";
const SUMMARY_FILE: &str = "export-summary.json";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum BlobProblem {
    Missing,
    Unreadable,
    Mismatch,
}

impl fmt::Display for BlobProblem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            BlobProblem::Missing => "no content in the vault (deleted)",
            BlobProblem::Unreadable => "cannot be decrypted (tampered or another account's)",
            BlobProblem::Mismatch => "content does not match its hash (replaced)",
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FileProblem {
    pub path: String,
    pub problem: BlobProblem,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SnapshotCheck {
    pub id: String,
    pub created_unix_ms: u64,
    pub label: String,
    pub manifest_error: Option<String>,
    pub files: usize,
    pub ok: usize,
    pub problems: Vec<FileProblem>,
    pub not_included: usize,
}

impl SnapshotCheck {
    pub fn is_ok(&self) -> bool {
        self.manifest_error.is_none() && self.problems.is_empty()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct VerifyReport {
    pub checked: Vec<SnapshotCheck>,
}

impl VerifyReport {
    pub fn all_ok(&self) -> bool {
        self.checked.iter().all(SnapshotCheck::is_ok)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ExportPlan {
    pub id: String,
    pub snapshot_id: String,
    pub out: String,
    pub files: usize,
    pub bytes: u64,
    pub not_included: Vec<Excluded>,
    pub truncated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ExportFailure {
    pub path: String,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ExportOutcome {
    pub out: String,
    pub written: usize,
    pub summary: Option<String>,
    pub failure: Option<ExportFailure>,
}

pub struct ExportReady {
    plan: ExportPlan,
    dir: PathBuf,
    entries: Vec<Entry>,
    item: HistoryItem,
    not_included: Vec<Excluded>,
}

impl ExportReady {
    pub fn plan(&self) -> &ExportPlan {
        &self.plan
    }
}

#[derive(Serialize)]
struct ExportSummary<'a> {
    product: &'a str,
    snapshot_id: &'a str,
    created_unix_ms: u64,
    label: &'a str,
    files: usize,
    files_folder: &'a str,
    not_included: &'a [Excluded],
    note: &'a str,
}

fn destination(detail: impl Into<String>) -> SnapshotError {
    SnapshotError::Destination {
        detail: detail.into(),
    }
}

fn resolve(path: &Path) -> Result<PathBuf, SnapshotError> {
    let abs = std::path::absolute(path).map_err(|e| destination(e.to_string()))?;
    let mut existing = abs.as_path();
    let mut tail = Vec::new();
    while fs::symlink_metadata(existing).is_err() {
        let (Some(name), Some(parent)) = (existing.file_name(), existing.parent()) else {
            return Err(destination("cannot find the destination drive"));
        };
        tail.push(name.to_owned());
        existing = parent;
    }
    let mut real = fs::canonicalize(existing).map_err(|e| destination(e.to_string()))?;
    real.extend(tail.iter().rev());
    Ok(real)
}

fn starts_with_ignoring_case(path: &Path, base: &Path) -> bool {
    let lower = |p: &Path| -> Vec<String> {
        p.components()
            .map(|c| c.as_os_str().to_string_lossy().to_lowercase())
            .collect()
    };
    let (path, base) = (lower(path), lower(base));
    path.len() >= base.len() && path[..base.len()] == base[..]
}

fn check_destination(
    out: &Path,
    root: &WorkspaceRoot,
    dirs: &AppDirs,
) -> Result<PathBuf, SnapshotError> {
    let dir = resolve(out)?;
    for (inside, what) in [
        (root.path(), "workspace"),
        (dirs.vault.as_path(), "ArkadianVault"),
        (dirs.config.as_path(), "ArkadianGuard's settings folder"),
        (dirs.logs.as_path(), "ArkadianGuard's log folder"),
        (dirs.state.as_path(), "ArkadianGuard's state folder"),
        (dirs.cache.as_path(), "ArkadianGuard's cache folder"),
        (dirs.temp.as_path(), "ArkadianGuard's temp folder"),
    ] {
        let real = resolve(inside).map_err(|e| {
            destination(format!(
                "cannot tell whether the destination is inside {what} ({e}) — not exporting"
            ))
        })?;
        if starts_with_ignoring_case(&dir, &real) {
            return Err(destination(format!(
                "the destination is inside {what} — choose a folder outside {what} (exported files are unencrypted and would mix with other data)"
            )));
        }
    }
    match fs::symlink_metadata(&dir) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(dir),
        Err(err) => Err(destination(err.to_string())),
        Ok(meta) if special_entry(&meta).is_some() || !meta.is_dir() => Err(destination(
            "the destination exists and is not a real folder — choose a new folder",
        )),
        Ok(_) => {
            let empty = fs::read_dir(&dir)
                .map_err(|e| destination(e.to_string()))?
                .next()
                .is_none();
            if empty {
                Ok(dir)
            } else {
                Err(destination(
                    "the destination already has files — choose a new folder (nothing is overwritten)",
                ))
            }
        }
    }
}

fn shown(path: &Path) -> String {
    display_path(Path::new(&strip_verbatim(path)))
}

fn real_dir(path: &Path, create: bool) -> Result<(), String> {
    match fs::symlink_metadata(path) {
        Ok(meta) if special_entry(&meta).is_none() && meta.is_dir() => Ok(()),
        Ok(_) => Err(format!(
            "{} is not a real folder (may be a link) — writing stopped",
            shown(path)
        )),
        Err(err) if create && err.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir(path).map_err(|e| e.to_string())
        }
        Err(err) => Err(err.to_string()),
    }
}

fn export_target(dir: &Path, path: &str) -> Result<PathBuf, String> {
    let mut current = dir.join(FILES_DIR);
    real_dir(&current, true)?;
    let parts: Vec<&str> = path.split('/').collect();
    for part in &parts[..parts.len().saturating_sub(1)] {
        current.push(part);
        real_dir(&current, true)?;
    }
    current.extend(parts.last());
    Ok(current)
}

impl SnapshotStore {
    pub(crate) fn read_blob_checked(&self, hash: &str) -> Result<Vec<u8>, BlobProblem> {
        let sealed = fs::read(self.blob_path(hash)).map_err(|err| {
            if err.kind() == std::io::ErrorKind::NotFound {
                BlobProblem::Missing
            } else {
                BlobProblem::Unreadable
            }
        })?;
        let bytes = self
            .key
            .open(Purpose::Blob, &sealed)
            .map_err(|_| BlobProblem::Unreadable)?;
        if sha256_hex(&bytes) == hash {
            Ok(bytes)
        } else {
            Err(BlobProblem::Mismatch)
        }
    }

    pub fn verify(&self, id: Option<&str>) -> Result<VerifyReport, SnapshotError> {
        let history = self.history()?;
        let items: Vec<&HistoryItem> = match id {
            Some(id) => vec![
                history
                    .iter()
                    .find(|h| h.id == id)
                    .ok_or_else(|| SnapshotError::NotFound { id: id.to_owned() })?,
            ],
            None => history.iter().collect(),
        };
        let mut seen: BTreeMap<String, Option<BlobProblem>> = BTreeMap::new();
        let mut checked = Vec::with_capacity(items.len());
        for item in items {
            let mut check = SnapshotCheck {
                id: item.id.clone(),
                created_unix_ms: item.created_unix_ms,
                label: item.label.clone(),
                manifest_error: None,
                files: item.files,
                ok: 0,
                problems: Vec::new(),
                not_included: item.excluded,
            };
            match self.load(&item.id) {
                Err(err) => check.manifest_error = Some(err.to_string()),
                Ok(manifest) => {
                    check.files = manifest.entries.len();
                    check.not_included = manifest.excluded.len();
                    for entry in &manifest.entries {
                        let problem = *seen
                            .entry(entry.hash.clone())
                            .or_insert_with(|| self.read_blob_checked(&entry.hash).err());
                        match problem {
                            None => check.ok += 1,
                            Some(problem) => check.problems.push(FileProblem {
                                path: entry.path.as_str().to_owned(),
                                problem,
                            }),
                        }
                    }
                }
            }
            checked.push(check);
        }
        Ok(VerifyReport { checked })
    }

    fn export_parts(
        &self,
        root: &WorkspaceRoot,
        dirs: &AppDirs,
        id: &str,
        out: &Path,
    ) -> Result<ExportReady, SnapshotError> {
        let item = self
            .history()?
            .into_iter()
            .find(|h| h.id == id)
            .ok_or_else(|| SnapshotError::NotFound { id: id.to_owned() })?;
        let manifest = self.load(id)?;
        let dir = check_destination(out, root, dirs)?;
        let mut parts = vec![
            "export-v1".to_owned(),
            id.to_owned(),
            format!("out:{}", dir.display().to_string().to_lowercase()),
        ];
        parts.extend(
            manifest
                .entries
                .iter()
                .map(|e| format!("{}:{}", e.path, e.hash)),
        );
        let refs: Vec<&[u8]> = parts.iter().map(|p| p.as_bytes()).collect();
        let plan = ExportPlan {
            id: sha256_hex_parts(&refs)[..ID_LEN].to_owned(),
            snapshot_id: id.to_owned(),
            out: shown(&dir),
            files: manifest.entries.len(),
            bytes: manifest
                .entries
                .iter()
                .fold(0u64, |sum, e| sum.saturating_add(e.size)),
            not_included: manifest.excluded.clone(),
            truncated: manifest.truncated,
        };
        Ok(ExportReady {
            plan,
            dir,
            entries: manifest.entries,
            item,
            not_included: manifest.excluded,
        })
    }

    pub fn plan_export(
        &self,
        root: &WorkspaceRoot,
        dirs: &AppDirs,
        id: &str,
        out: &Path,
    ) -> Result<ExportPlan, SnapshotError> {
        Ok(self.export_parts(root, dirs, id, out)?.plan)
    }

    pub fn prepare_export(
        &self,
        root: &WorkspaceRoot,
        dirs: &AppDirs,
        id: &str,
        out: &Path,
        confirmation: &Confirmation,
    ) -> Result<ExportReady, SnapshotError> {
        let ready = self.export_parts(root, dirs, id, out)?;
        if ready.plan.id != confirmation.plan_id {
            return Err(SnapshotError::PlanChanged);
        }
        let mut seen = std::collections::HashSet::new();
        let damaged: Vec<String> = ready
            .entries
            .iter()
            .filter(|e| seen.insert(e.hash.clone()) && self.read_blob_checked(&e.hash).is_err())
            .map(|e| e.path.as_str().to_owned())
            .collect();
        if !damaged.is_empty() {
            return Err(SnapshotError::Integrity { paths: damaged });
        }
        Ok(ready)
    }

    pub fn write_export(&self, ready: ExportReady) -> ExportOutcome {
        let ExportReady {
            plan,
            dir,
            entries,
            item,
            not_included,
        } = ready;
        let mut outcome = ExportOutcome {
            out: plan.out.clone(),
            written: 0,
            summary: None,
            failure: None,
        };
        if let Err(detail) = fs::create_dir_all(&dir)
            .map_err(|e| e.to_string())
            .and_then(|()| real_dir(&dir, false))
        {
            outcome.failure = Some(ExportFailure {
                path: plan.out.clone(),
                detail,
            });
            return outcome;
        }
        for entry in &entries {
            let result = self
                .read_blob_checked(&entry.hash)
                .map_err(|p| p.to_string())
                .and_then(|bytes| {
                    let target = export_target(&dir, entry.path.as_str())?;
                    write_new(&target, &bytes).map_err(|e| e.to_string())?;
                    let back = fs::read(&target).map_err(|e| e.to_string())?;
                    if sha256_hex(&back) == entry.hash {
                        Ok(())
                    } else {
                        Err("hash mismatch after writing".to_owned())
                    }
                });
            match result {
                Ok(()) => outcome.written += 1,
                Err(detail) => {
                    outcome.failure = Some(ExportFailure {
                        path: entry.path.as_str().to_owned(),
                        detail,
                    });
                    return outcome;
                }
            }
        }
        let summary = ExportSummary {
            product: PRODUCT_NAME,
            snapshot_id: &item.id,
            created_unix_ms: item.created_unix_ms,
            label: &item.label,
            files: outcome.written,
            files_folder: FILES_DIR,
            not_included: &not_included,
            note: "files in the files folder are unencrypted copies from the snapshot — keep them somewhere safe · files listed in not_included were not in the snapshot, so they could not be exported",
        };
        let path = dir.join(SUMMARY_FILE);
        let written = real_dir(&dir, false).and_then(|()| {
            serde_json::to_vec_pretty(&summary)
                .map_err(|e| e.to_string())
                .and_then(|json| write_new(&path, &json).map_err(|e| e.to_string()))
        });
        match written {
            Ok(()) => outcome.summary = Some(shown(&path)),
            Err(detail) => {
                outcome.failure = Some(ExportFailure {
                    path: SUMMARY_FILE.to_owned(),
                    detail,
                });
            }
        }
        outcome
    }
}
