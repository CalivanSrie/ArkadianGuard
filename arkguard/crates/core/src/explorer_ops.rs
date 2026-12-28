use crate::agent_vault::{AgentVault, FileReason, NotKept, Quota, Taken, keep_refusal};
use crate::digest::sha256_hex;
use crate::explorer::{is_private, parse, short_name, walk_parents};
use crate::local_history::{Point, Reason, checkpoint};
use crate::logs::AuditRecord;
use crate::ops::{Env, ErrorKind, OpError};
use crate::paths::{SafePath, SpecialEntry, WorkspaceRoot, special_entry};
use crate::secrets::SecretRules;
use crate::text::is_hidden_char;
use crate::workspace::read_file_bounded;
use serde::Serialize;
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

pub const MAX_NAME_CHARS: usize = 255;
pub const MAX_DELETE_FILES: usize = 2_000;
pub const MAX_DELETE_BYTES: u64 = 200 * 1024 * 1024;
const FORBIDDEN: &[char] = &['/', '\\', ':', '*', '?', '"', '<', '>', '|'];
const RESERVED: &[&str] = &["CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"];
const NUMBERED: &[&str] = &["COM", "LPT"];
const PORT_DIGITS: &[char] = &[
    '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', '\u{b9}', '\u{b2}', '\u{b3}',
];
const RESTORE_HINT: &str = "restore it on the Agent page, Vault tab";
const OWN_MANAGER: &str = "use your own file manager";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Kind {
    File,
    Folder,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Created {
    pub path: String,
    pub kind: Kind,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Renamed {
    pub from: String,
    pub path: String,
    pub kind: Kind,
    pub point: Option<Point>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Removed {
    pub path: String,
    pub kind: Kind,
    pub files: usize,
    pub folders: usize,
    pub snapshots: Vec<String>,
    pub point: Option<Point>,
    pub message: String,
    pub warnings: Vec<String>,
}

fn err(kind: ErrorKind, message: impl Into<String>) -> OpError {
    OpError::new(kind, message.into())
}

fn bad_name(name: &str, why: &str) -> OpError {
    err(
        ErrorKind::Input,
        format!("\"{name}\" cannot be used: {why}"),
    )
}

fn reserved(name: &str) -> bool {
    let stem = name.split('.').next().unwrap_or_default().trim_end();
    let upper = stem.to_uppercase();
    if RESERVED.contains(&upper.as_str()) {
        return true;
    }
    NUMBERED.iter().any(|prefix| {
        upper.strip_prefix(prefix).is_some_and(|rest| {
            let mut chars = rest.chars();
            chars.next().is_some_and(|c| PORT_DIGITS.contains(&c)) && chars.next().is_none()
        })
    })
}

pub fn check_name(rules: &SecretRules, name: &str) -> Result<(), OpError> {
    if name.is_empty() {
        return Err(err(ErrorKind::Input, "a name is needed"));
    }
    let chars = name.chars().count();
    if chars > MAX_NAME_CHARS {
        return Err(bad_name(
            name,
            &format!("it is {chars} characters long (at most {MAX_NAME_CHARS})"),
        ));
    }
    if let Some(c) = name
        .chars()
        .find(|c| FORBIDDEN.contains(c) || c.is_control())
    {
        return Err(bad_name(
            name,
            &format!(
                "it holds the character U+{:04X} — names cannot hold / \\ : * ? \" < > | or control characters",
                u32::from(c)
            ),
        ));
    }
    if let Some(c) = name.chars().find(|c| is_hidden_char(*c)) {
        return Err(bad_name(
            name,
            &format!(
                "it holds the hidden or direction-changing character U+{:04X}",
                u32::from(c)
            ),
        ));
    }
    if name == "." || name == ".." {
        return Err(bad_name(name, "it is not a name"));
    }
    if name.ends_with('.') || name.ends_with(' ') {
        return Err(bad_name(
            name,
            "Windows does not allow a name ending with a dot or space",
        ));
    }
    if reserved(name) {
        return Err(bad_name(name, "it is a device name reserved by Windows"));
    }
    if short_name(name) {
        return Err(bad_name(
            name,
            "a \"~\" followed by a digit looks like a Windows short (8.3) name",
        ));
    }
    if is_private(rules, name) {
        return Err(err(
            ErrorKind::Refused,
            format!(
                "\"{name}\" is a folder name ArkadianGuard keeps private (for example Git or SSH settings), so it is not made or used here"
            ),
        ));
    }
    SafePath::parse(name).map_err(|e| bad_name(name, &e.to_string()))?;
    Ok(())
}

fn private_refusal() -> OpError {
    err(
        ErrorKind::Refused,
        "this place holds private data (for example Git or SSH settings), so nothing is changed in it",
    )
}

fn folder_of(
    root: &WorkspaceRoot,
    rules: &SecretRules,
    dir: &str,
) -> Result<(String, PathBuf), OpError> {
    if dir.is_empty() {
        return Ok((String::new(), root.path().to_path_buf()));
    }
    let safe = parse(dir)?;
    let parts: Vec<&str> = safe.as_str().split('/').collect();
    if parts.iter().any(|p| is_private(rules, p)) {
        return Err(private_refusal());
    }
    let path = walk_parents(root, &parts)?;
    Ok((format!("{}/", safe.as_str()), path))
}

fn already(rel: &str) -> OpError {
    err(
        ErrorKind::Input,
        format!("{rel} already exists — nothing was replaced; choose another name"),
    )
}

fn storage(rel: &str, e: &std::io::Error) -> OpError {
    err(ErrorKind::Storage, format!("{rel}: {e}"))
}

fn audit_failed(env: &Env, action: &str, target: &str, mut error: OpError) -> OpError {
    let mut unreported = Vec::new();
    env.audit(
        AuditRecord {
            action: action.to_owned(),
            target: Some(target.to_owned()),
            result: "failed".to_owned(),
            detail: Some(error.message.clone()),
            ..AuditRecord::default()
        },
        &mut unreported,
    );
    for why in unreported {
        error.message = format!("{} — {why}", error.message);
    }
    error
}

fn create(
    env: &Env,
    root: &WorkspaceRoot,
    rules: &SecretRules,
    dir: &str,
    name: &str,
    kind: Kind,
) -> Result<Created, OpError> {
    check_name(rules, name)?;
    let (prefix, folder) = folder_of(root, rules, dir)?;
    let rel = parse(&format!("{prefix}{name}"))?.as_str().to_owned();
    let target = folder.join(name);
    let action = match kind {
        Kind::File => "file-create",
        Kind::Folder => "folder-create",
    };
    crate::logs::audit(
        &env.dirs,
        env.channel,
        &AuditRecord {
            action: action.to_owned(),
            target: Some(rel.clone()),
            result: "started".to_owned(),
            ..AuditRecord::default()
        },
    )
    .map_err(crate::ops::audit_before_write)?;
    let made = match kind {
        Kind::File => fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&target)
            .map(drop),
        Kind::Folder => fs::create_dir(&target),
    };
    match made {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            return Err(audit_failed(env, action, &rel, already(&rel)));
        }
        Err(e) => return Err(audit_failed(env, action, &rel, storage(&rel, &e))),
    }
    let mut warnings = Vec::new();
    env.audit(
        AuditRecord {
            action: action.to_owned(),
            target: Some(rel.clone()),
            result: "created".to_owned(),
            ..AuditRecord::default()
        },
        &mut warnings,
    );
    Ok(Created {
        path: rel,
        kind,
        warnings,
    })
}

pub fn create_file(
    env: &Env,
    root: &WorkspaceRoot,
    rules: &SecretRules,
    dir: &str,
    name: &str,
) -> Result<Created, OpError> {
    create(env, root, rules, dir, name, Kind::File)
}

pub fn create_folder(
    env: &Env,
    root: &WorkspaceRoot,
    rules: &SecretRules,
    dir: &str,
    name: &str,
) -> Result<Created, OpError> {
    create(env, root, rules, dir, name, Kind::Folder)
}

struct Item {
    safe: SafePath,
    name: String,
    full: PathBuf,
    kind: Kind,
}

fn item(root: &WorkspaceRoot, rules: &SecretRules, path: &str) -> Result<Item, OpError> {
    let safe = parse(path)?;
    let parts: Vec<&str> = safe.as_str().split('/').collect();
    if parts.iter().any(|p| is_private(rules, p)) {
        return Err(private_refusal());
    }
    walk_parents(root, &parts[..parts.len().saturating_sub(1)])?;
    let full = safe.to_fs_path(root);
    let meta = fs::symlink_metadata(&full)
        .map_err(|e| err(ErrorKind::NotFound, format!("{}: {e}", safe.as_str())))?;
    let kind = match special_entry(&meta) {
        Some(_) => {
            return Err(err(
                ErrorKind::Refused,
                format!(
                    "{} is a link, junction or cloud placeholder — it is never changed here; {OWN_MANAGER}",
                    safe.as_str()
                ),
            ));
        }
        None if meta.is_dir() => Kind::Folder,
        None if meta.is_file() => Kind::File,
        None => {
            return Err(err(
                ErrorKind::Refused,
                format!("{} is not a plain file or folder", safe.as_str()),
            ));
        }
    };
    let name = safe.file_name().to_owned();
    Ok(Item {
        safe,
        name,
        full,
        kind,
    })
}

fn name_taken(folder: &Path, name: &str, case_only: bool) -> Result<bool, std::io::Error> {
    if !case_only && fs::symlink_metadata(folder.join(name)).is_ok() {
        return Ok(true);
    }
    let lower = name.to_lowercase();
    for entry in fs::read_dir(folder)? {
        let entry = entry?;
        let Some(found) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        if found == name || (!case_only && found.to_lowercase() == lower) {
            return Ok(true);
        }
    }
    Ok(false)
}

fn move_no_replace(from: &Path, to: &Path, rel: &str, new_rel: &str) -> Result<(), OpError> {
    match arkguard_winsec::rename_no_replace(from, to) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Err(already(new_rel)),
        Err(e) => Err(storage(rel, &e)),
    }
}

pub fn rename(
    env: &Env,
    root: &WorkspaceRoot,
    rules: &SecretRules,
    path: &str,
    new_name: &str,
) -> Result<Renamed, OpError> {
    let source = item(root, rules, path)?;
    check_name(rules, new_name)?;
    if source.kind == Kind::File && rules.classify_name(&source.name).is_some() {
        return Err(err(
            ErrorKind::Refused,
            format!(
                "{} is a sensitive file (it may hold keys or passwords), so it is not renamed here; {OWN_MANAGER}",
                source.safe.as_str()
            ),
        ));
    }
    if source.name == new_name {
        return Err(err(
            ErrorKind::Input,
            "the new name is the same as the old one",
        ));
    }
    let case_only = source.name.to_lowercase() == new_name.to_lowercase();
    let folder = source
        .full
        .parent()
        .map(Path::to_path_buf)
        .ok_or_else(|| err(ErrorKind::Input, "the item has no folder"))?;
    let parent_rel = source
        .safe
        .as_str()
        .rsplit_once('/')
        .map_or(String::new(), |(p, _)| format!("{p}/"));
    let new_rel = parse(&format!("{parent_rel}{new_name}"))?
        .as_str()
        .to_owned();
    let taken = |rel: &str| name_taken(&folder, new_name, case_only).map_err(|e| storage(rel, &e));
    if taken(&new_rel)? {
        return Err(already(&new_rel));
    }
    let point = checkpoint(
        env,
        root,
        &Reason::BeforeFileChange {
            what: format!("renaming {} to {new_name}", source.safe.as_str()),
        },
    )?;
    let again = item(root, rules, source.safe.as_str())?;
    if again.kind != source.kind {
        return Err(err(
            ErrorKind::Changed,
            format!(
                "{} changed while renaming — nothing was renamed",
                source.safe.as_str()
            ),
        ));
    }
    if taken(&new_rel)? {
        return Err(already(&new_rel));
    }
    crate::logs::audit(
        &env.dirs,
        env.channel,
        &AuditRecord {
            action: "file-rename".to_owned(),
            target: Some(source.safe.as_str().to_owned()),
            result: "started".to_owned(),
            detail: Some(format!("to={new_rel}")),
            ..AuditRecord::default()
        },
    )
    .map_err(crate::ops::audit_before_write)?;
    move_no_replace(
        &source.full,
        &folder.join(new_name),
        source.safe.as_str(),
        &new_rel,
    )
    .map_err(|e| audit_failed(env, "file-rename", source.safe.as_str(), e))?;
    let mut warnings = Vec::new();
    env.audit(
        AuditRecord {
            action: "file-rename".to_owned(),
            target: Some(source.safe.as_str().to_owned()),
            result: "renamed".to_owned(),
            detail: Some(format!("to={new_rel}")),
            ..AuditRecord::default()
        },
        &mut warnings,
    );
    Ok(Renamed {
        from: source.safe.as_str().to_owned(),
        path: new_rel,
        kind: source.kind,
        point,
        warnings,
    })
}

struct Contents {
    files: Vec<(SafePath, u64)>,
    folders: Vec<(PathBuf, String)>,
    bytes: u64,
}

fn too_many(rel: &str) -> OpError {
    err(
        ErrorKind::Refused,
        format!(
            "{rel} holds more than {MAX_DELETE_FILES} files or more than {} MB, which is too much to keep in ArkadianVault — {OWN_MANAGER}",
            MAX_DELETE_BYTES / 1024 / 1024
        ),
    )
}

fn collect(rules: &SecretRules, top: &Item) -> Result<Contents, OpError> {
    let mut out = Contents {
        files: Vec::new(),
        folders: Vec::new(),
        bytes: 0,
    };
    if top.kind == Kind::File {
        let size = fs::symlink_metadata(&top.full)
            .map_err(|e| storage(top.safe.as_str(), &e))?
            .len();
        out.files.push((top.safe.clone(), size));
        out.bytes = size;
        return Ok(out);
    }
    let mut pending = vec![(top.full.clone(), top.safe.as_str().to_owned())];
    while let Some((dir, rel)) = pending.pop() {
        out.folders.push((dir.clone(), rel.clone()));
        for entry in fs::read_dir(&dir).map_err(|e| storage(&rel, &e))? {
            let entry = entry.map_err(|e| storage(&rel, &e))?;
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                return Err(err(
                    ErrorKind::Refused,
                    format!("{rel} holds a name that is not valid text — {OWN_MANAGER}"),
                ));
            };
            let child_rel = format!("{rel}/{name}");
            let meta = fs::symlink_metadata(entry.path()).map_err(|e| storage(&child_rel, &e))?;
            if let Some(special) = special_entry(&meta) {
                let what = match special {
                    SpecialEntry::CloudPlaceholder => "a cloud placeholder",
                    _ => "a link or junction",
                };
                return Err(err(
                    ErrorKind::Refused,
                    format!(
                        "{child_rel} is {what}, which is never followed or deleted here — nothing was deleted; {OWN_MANAGER}"
                    ),
                ));
            }
            if meta.is_dir() && is_private(rules, &name) {
                return Err(err(
                    ErrorKind::Refused,
                    format!(
                        "{child_rel} is a private folder (for example Git or SSH settings) — nothing was deleted; {OWN_MANAGER}"
                    ),
                ));
            }
            let safe = parse(&child_rel)?;
            if meta.is_dir() {
                pending.push((entry.path(), safe.as_str().to_owned()));
            } else if meta.is_file() {
                out.bytes = out.bytes.saturating_add(meta.len());
                out.files.push((safe, meta.len()));
            } else {
                return Err(err(
                    ErrorKind::Refused,
                    format!("{child_rel} is not a plain file — nothing was deleted; {OWN_MANAGER}"),
                ));
            }
            if out.files.len() > MAX_DELETE_FILES || out.bytes > MAX_DELETE_BYTES {
                return Err(too_many(top.safe.as_str()));
            }
        }
    }
    out.folders.reverse();
    Ok(out)
}

fn vault_for(env: &Env, root: &WorkspaceRoot) -> Result<(AgentVault, Quota), OpError> {
    let setup = crate::agent_adapter::setup(env, root).map_err(|e| {
        if e.kind == ErrorKind::NotFound {
            err(
                ErrorKind::Refused,
                format!("Delete keeps a copy in ArkadianVault first, and ArkadianVault is not set up for this project yet — set it up (arkguard init), or {OWN_MANAGER}"),
            )
        } else {
            e
        }
    })?;
    Ok((AgentVault::open(&env.dirs, root)?, setup.quota()))
}

fn not_deleted(path: &str, why: impl std::fmt::Display) -> OpError {
    err(
        ErrorKind::Refused,
        format!(
            "{path} cannot be kept in ArkadianVault ({why}), so nothing was deleted — sensitive files and files with secrets are never deleted here; {OWN_MANAGER}"
        ),
    )
}

pub fn remove(
    env: &Env,
    root: &WorkspaceRoot,
    rules: &SecretRules,
    path: &str,
) -> Result<Removed, OpError> {
    crate::ws_link::refuse_if_shared(env, root)?;
    let top = item(root, rules, path)?;
    let contents = collect(rules, &top)?;
    let (vault, quota) = vault_for(env, root)?;
    let count = contents.files.len();
    if u64::try_from(count).unwrap_or(u64::MAX) > u64::from(quota.snapshots) {
        return Err(err(
            ErrorKind::Refused,
            format!(
                "{} holds {count} files but ArkadianVault keeps at most {} copies for this project — nothing was deleted; {OWN_MANAGER}",
                top.safe.as_str(),
                quota.snapshots
            ),
        ));
    }
    if contents.bytes > quota.bytes {
        return Err(err(
            ErrorKind::Refused,
            format!(
                "{} is larger than the ArkadianVault quota for this project — nothing was deleted; {OWN_MANAGER}",
                top.safe.as_str()
            ),
        ));
    }
    for (safe, _) in &contents.files {
        if let Some(why) = keep_refusal(root, rules, safe, &quota)? {
            return Err(not_deleted(safe.as_str(), why));
        }
    }
    let room = vault.room_for(&quota, count, contents.bytes)?;
    if !room.fits {
        return Err(err(
            ErrorKind::Refused,
            format!(
                "ArkadianVault already holds {} copies ({} MB) for this project, and keeping these {count} files ({} MB) would go over its quota of {} copies or {} MB — older copies would have to be removed to make room, so nothing was deleted and no copy was removed; remove old copies on the Agent page, Vault tab, raise the quota, or {OWN_MANAGER}",
                room.live_copies,
                room.live_bytes.div_ceil(1024 * 1024),
                contents.bytes.div_ceil(1024 * 1024),
                quota.snapshots,
                quota.bytes / 1024 / 1024
            ),
        ));
    }
    let point = checkpoint(
        env,
        root,
        &Reason::BeforeFileChange {
            what: format!("deleting {}", top.safe.as_str()),
        },
    )?;
    let mut pruned_other = 0usize;
    let kept = keep_all(root, rules, &vault, &quota, &contents, &mut pruned_other)
        .map_err(|e| with_pruned(e, pruned_other))?;
    delete_kept(env, root, &top, &kept, pruned_other)?;
    let mut warnings = Vec::new();
    let mut folders = 0usize;
    for (dir, rel) in &contents.folders {
        match remove_folder(root, dir) {
            Ok(()) => folders += 1,
            Err(FolderLeft::InPlace(why)) => warnings.push(format!(
                "a folder was left in place because it is not empty or cannot be removed ({}): {why}",
                dir.display()
            )),
            Err(stop) => {
                return Err(audit_failed(
                    env,
                    "file-delete",
                    top.safe.as_str(),
                    with_pruned(folder_stopped(rel, &stop, count, folders), pruned_other),
                ));
            }
        }
    }
    if pruned_other > 0 {
        warnings.push(format!(
            "{pruned_other} older copies were removed from ArkadianVault because they had passed its retention or quota"
        ));
    }
    Ok(finish_remove(
        env, top, kept, count, folders, point, warnings,
    ))
}

fn keep_all(
    root: &WorkspaceRoot,
    rules: &SecretRules,
    vault: &AgentVault,
    quota: &Quota,
    contents: &Contents,
    pruned_other: &mut usize,
) -> Result<Vec<(SafePath, String, String)>, OpError> {
    let count = contents.files.len();
    let mut kept: Vec<(SafePath, String, String)> = Vec::new();
    let mut pruned_ids = BTreeSet::new();
    for (safe, _) in &contents.files {
        match vault.take_keeping_live(
            root,
            rules,
            safe,
            quota,
            FileReason::UserDelete,
            "explorer",
            None,
        )? {
            Taken::Kept { snapshot, pruned } => {
                let Some(hash) = snapshot.sha256.clone() else {
                    return Err(err(
                        ErrorKind::Changed,
                        format!(
                            "{} disappeared while it was being kept — nothing was deleted",
                            safe.as_str()
                        ),
                    ));
                };
                *pruned_other += pruned.len();
                pruned_ids.extend(pruned.into_iter().map(|p| p.snapshot.id));
                kept.push((safe.clone(), snapshot.id, hash));
            }
            Taken::NotKept {
                why: NotKept::NoRoomLeft { copies },
            } => {
                return Err(err(
                    ErrorKind::Refused,
                    format!(
                        "ArkadianVault filled up while these {count} files were being kept ({copies} copies now) — nothing was deleted and no older copy was removed to make room; the {} copies already kept stay in ArkadianVault; remove old copies on the Agent page, Vault tab, raise the quota, or {OWN_MANAGER}",
                        kept.len()
                    ),
                ));
            }
            Taken::NotKept { why } => return Err(not_deleted(safe.as_str(), why)),
        }
    }
    if kept.iter().any(|(_, id, _)| pruned_ids.contains(id)) {
        return Err(err(
            ErrorKind::Refused,
            format!(
                "ArkadianVault has no room for all {count} copies at once — nothing was deleted; {OWN_MANAGER}"
            ),
        ));
    }
    for (safe, _, hash) in &kept {
        let now = read_file_bounded(root, safe, crate::agent_vault::PER_FILE_MAX)
            .map(|b| sha256_hex(&b))
            .unwrap_or_default();
        if &now != hash {
            return Err(err(
                ErrorKind::Changed,
                format!(
                    "{} changed while it was being kept — nothing was deleted; try again",
                    safe.as_str()
                ),
            ));
        }
    }
    Ok(kept)
}

fn with_pruned(mut e: OpError, pruned_other: usize) -> OpError {
    if pruned_other > 0 {
        e.message.push_str(&format!(
            " · while keeping copies, ArkadianVault removed {pruned_other} older copies that had passed its retention or quota"
        ));
    }
    e
}

fn delete_kept(
    env: &Env,
    root: &WorkspaceRoot,
    top: &Item,
    kept: &[(SafePath, String, String)],
    pruned_other: usize,
) -> Result<(), OpError> {
    let count = kept.len();
    crate::logs::audit(
        &env.dirs,
        env.channel,
        &AuditRecord {
            action: "file-delete".to_owned(),
            target: Some(top.safe.as_str().to_owned()),
            result: "started".to_owned(),
            detail: Some(format!("files={count} kept-in-vault={count}")),
            ..AuditRecord::default()
        },
    )
    .map_err(|e| with_pruned(crate::ops::audit_before_write(e), pruned_other))?;
    for (done, (safe, _, hash)) in kept.iter().enumerate() {
        if let Err(why) = delete_verified(root, safe, hash) {
            let error = match why {
                NotRemoved::Changed => err(
                    ErrorKind::Changed,
                    format!(
                        "{} changed after its copy was kept in ArkadianVault, so it was not deleted — {done} of {count} files were deleted (each deleted file is kept in ArkadianVault; {RESTORE_HINT}), the rest are untouched; try again",
                        safe.as_str()
                    ),
                ),
                NotRemoved::Failed(detail) => err(
                    ErrorKind::Storage,
                    format!(
                        "{}: {detail} — {done} of {count} files were deleted (all {count} are kept in ArkadianVault; {RESTORE_HINT}), the rest are untouched",
                        safe.as_str()
                    ),
                ),
                NotRemoved::DeletedButNotGone(detail) => err(
                    ErrorKind::Changed,
                    format!(
                        "{} was deleted (its checked copy is kept in ArkadianVault), but {detail} — {} of {count} files were deleted (each deleted file is kept in ArkadianVault; {RESTORE_HINT}), the rest are untouched; check it and try again",
                        safe.as_str(),
                        done + 1
                    ),
                ),
                NotRemoved::UnkeptStreams(streams) => err(
                    ErrorKind::Changed,
                    format!(
                        "{} has alternate data streams that the vault does not keep ({streams} besides its main content), so it was not deleted — {done} of {count} files were deleted (each deleted file is kept in ArkadianVault; {RESTORE_HINT}), the rest are untouched; {OWN_MANAGER} to remove it",
                        safe.as_str()
                    ),
                ),
            };
            return Err(audit_failed(
                env,
                "file-delete",
                top.safe.as_str(),
                with_pruned(error, pruned_other),
            ));
        }
    }
    Ok(())
}

#[derive(Debug, PartialEq, Eq)]
enum NotRemoved {
    Changed,
    Failed(String),
    DeletedButNotGone(String),
    UnkeptStreams(usize),
}

fn open_for_delete(root: &WorkspaceRoot, safe: &SafePath) -> Result<fs::File, String> {
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const GENERIC_READ: u32 = 0x8000_0000;
        const DELETE: u32 = 0x0001_0000;
        const FILE_SHARE_READ_DELETE: u32 = 0x1 | 0x4;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        options
            .access_mode(GENERIC_READ | DELETE)
            .share_mode(FILE_SHARE_READ_DELETE)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let file = options.open(safe.to_fs_path(root)).map_err(|e| {
        format!("{e} (it may be open for writing in another program) — not deleted")
    })?;
    let meta = file.metadata().map_err(|e| e.to_string())?;
    if special_entry(&meta).is_some() || !meta.is_file() {
        return Err("not a regular file — not deleted".to_owned());
    }
    crate::paths::opened_inside(root, &file)?;
    Ok(file)
}

fn hash_of_open(file: &fs::File) -> Option<String> {
    use std::io::Read;
    let max = crate::agent_vault::PER_FILE_MAX;
    let mut bytes = Vec::new();
    file.take(max.saturating_add(1))
        .read_to_end(&mut bytes)
        .ok()?;
    (u64::try_from(bytes.len()).unwrap_or(u64::MAX) <= max).then(|| sha256_hex(&bytes))
}

fn still_at(root: &WorkspaceRoot, safe: &SafePath, file: &fs::File) -> Result<(), NotRemoved> {
    if !cfg!(windows) {
        return Ok(());
    }
    let real = arkguard_winsec::final_path(file)
        .map_err(|e| NotRemoved::Failed(format!("cannot read where the opened file is: {e}")))?;
    let real = crate::paths::strip_verbatim(&real);
    let wanted = safe.to_fs_path(root).display().to_string();
    if real.to_lowercase() == wanted.to_lowercase() {
        Ok(())
    } else {
        Err(NotRemoved::Changed)
    }
}

struct CheckedForDelete {
    file: fs::File,
    parents: Vec<fs::File>,
}

fn check_for_delete(
    root: &WorkspaceRoot,
    safe: &SafePath,
    kept_hash: &str,
) -> Result<CheckedForDelete, NotRemoved> {
    let file = open_for_delete(root, safe).map_err(NotRemoved::Failed)?;
    if hash_of_open(&file).as_deref() != Some(kept_hash) {
        return Err(NotRemoved::Changed);
    }
    let parents = crate::snapshot::check_parents(root, safe, false).map_err(NotRemoved::Failed)?;
    still_at(root, safe, &file)?;
    Ok(CheckedForDelete { file, parents })
}

fn delete_checked(
    root: &WorkspaceRoot,
    safe: &SafePath,
    checked: CheckedForDelete,
) -> Result<(), NotRemoved> {
    let CheckedForDelete { file, parents } = checked;
    if cfg!(windows) {
        let streams = arkguard_winsec::alternate_streams(&file).map_err(|e| {
            NotRemoved::Failed(format!("cannot list its data streams: {e} — not deleted"))
        })?;
        if !streams.is_empty() {
            return Err(NotRemoved::UnkeptStreams(streams.len()));
        }
        arkguard_winsec::delete_open_file(&file)
            .map_err(|e| NotRemoved::Failed(format!("{e} — not deleted")))?;
    } else {
        crate::snapshot::delete_workspace_file(root, safe).map_err(NotRemoved::Failed)?;
    }
    drop(file);
    let after = fs::symlink_metadata(safe.to_fs_path(root));
    drop(parents);
    match after {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Ok(_) => Err(NotRemoved::DeletedButNotGone(
            "something is still at its path afterwards (a new file put there while it was being deleted, or another program still holding it) and was left untouched".to_owned(),
        )),
        Err(e) => Err(NotRemoved::DeletedButNotGone(format!(
            "its path could not be checked afterwards: {e}"
        ))),
    }
}

fn delete_verified(
    root: &WorkspaceRoot,
    safe: &SafePath,
    kept_hash: &str,
) -> Result<(), NotRemoved> {
    let checked = check_for_delete(root, safe, kept_hash)?;
    delete_checked(root, safe, checked)
}

#[derive(Debug)]
enum FolderLeft {
    InPlace(String),
    UnkeptStreams(usize),
    StreamsUnknown(String),
}

#[cfg(windows)]
fn remove_folder(root: &WorkspaceRoot, dir: &Path) -> Result<(), FolderLeft> {
    use std::os::windows::fs::OpenOptionsExt;
    const DELETE: u32 = 0x0001_0000;
    const FILE_READ_ATTRIBUTES: u32 = 0x0080;
    const FILE_SHARE_ALL: u32 = 0x1 | 0x2 | 0x4;
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    let folder = fs::OpenOptions::new()
        .access_mode(DELETE | FILE_READ_ATTRIBUTES)
        .share_mode(FILE_SHARE_ALL)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(dir)
        .map_err(|e| FolderLeft::InPlace(e.to_string()))?;
    let meta = folder
        .metadata()
        .map_err(|e| FolderLeft::InPlace(e.to_string()))?;
    if special_entry(&meta).is_some() || !meta.is_dir() {
        return Err(FolderLeft::InPlace(
            "it is no longer a plain folder".to_owned(),
        ));
    }
    crate::paths::opened_inside(root, &folder).map_err(FolderLeft::InPlace)?;
    let streams = arkguard_winsec::alternate_streams(&folder)
        .map_err(|e| FolderLeft::StreamsUnknown(e.to_string()))?;
    if !streams.is_empty() {
        return Err(FolderLeft::UnkeptStreams(streams.len()));
    }
    arkguard_winsec::delete_open_file(&folder).map_err(|e| FolderLeft::InPlace(e.to_string()))
}

#[cfg(not(windows))]
fn remove_folder(_root: &WorkspaceRoot, dir: &Path) -> Result<(), FolderLeft> {
    fs::remove_dir(dir).map_err(|e| FolderLeft::InPlace(e.to_string()))
}

fn folder_stopped(rel: &str, stop: &FolderLeft, count: usize, folders: usize) -> OpError {
    let done = format!(
        "all {count} files were deleted (each deleted file is kept in ArkadianVault; {RESTORE_HINT}) and {folders} emptied folders were removed, the rest are untouched"
    );
    match stop {
        FolderLeft::UnkeptStreams(streams) => err(
            ErrorKind::Changed,
            format!(
                "the folder {rel} has alternate data streams that the vault does not keep ({streams} on the folder itself), so the folder was not deleted — {done}; {OWN_MANAGER} to remove it"
            ),
        ),
        FolderLeft::StreamsUnknown(e) => err(
            ErrorKind::Storage,
            format!(
                "the folder {rel}: cannot list its data streams: {e} — the folder was not deleted; {done}"
            ),
        ),
        FolderLeft::InPlace(why) => err(ErrorKind::Storage, format!("the folder {rel}: {why}")),
    }
}

fn finish_remove(
    env: &Env,
    top: Item,
    kept: Vec<(SafePath, String, String)>,
    count: usize,
    folders: usize,
    point: Option<Point>,
    mut warnings: Vec<String>,
) -> Removed {
    env.audit(
        AuditRecord {
            action: "file-delete".to_owned(),
            target: Some(top.safe.as_str().to_owned()),
            result: "moved-to-vault".to_owned(),
            detail: Some(format!("files={count} folders={folders}")),
            ..AuditRecord::default()
        },
        &mut warnings,
    );
    let snapshots: Vec<String> = kept.into_iter().map(|(_, id, _)| id).collect();
    let message = format!(
        "Moved {count} file(s) from {} to ArkadianVault — {RESTORE_HINT}",
        top.safe.as_str()
    );
    Removed {
        path: top.safe.as_str().to_owned(),
        kind: top.kind,
        files: count,
        folders,
        snapshots,
        point,
        message,
        warnings,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent_vault::FileReason;
    use std::fs;

    fn rules() -> &'static SecretRules {
        SecretRules::builtin().unwrap()
    }

    fn with_vault(s: &crate::ops::tests::Setup, quota: &str) {
        crate::agent_adapter::init(
            &s.env,
            &s.root,
            ".",
            crate::agent_claude::AGENT,
            Some(quota),
        )
        .unwrap();
    }

    fn write(root: &Path, rel: &str, text: &str) {
        let path = root.join(rel);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    }

    #[test]
    fn ide_3_names_that_windows_or_arkadianguard_cannot_use_are_refused() {
        let long = "a".repeat(MAX_NAME_CHARS + 1);
        let bad = [
            "",
            "CON",
            "con.txt",
            "Prn",
            "aux.log",
            "NUL ",
            "nul.tar.gz",
            "COM1",
            "com9.txt",
            "LPT1",
            "lpt9.md",
            "COM\u{b9}",
            "a/b",
            "a\\b",
            "a:b",
            "x*",
            "q?",
            "say\"",
            "<a",
            "a>",
            "a|b",
            ".",
            "..",
            "x.",
            "x ",
            "tab\tname",
            "a\u{202e}b",
            "GIT~1",
            "ab~2.txt",
            &long,
        ];
        for name in bad {
            assert_eq!(
                check_name(rules(), name).unwrap_err().kind,
                ErrorKind::Input,
                "{name:?}"
            );
        }
        for name in [".git", ".GIT", ".ssh"] {
            assert_eq!(
                check_name(rules(), name).unwrap_err().kind,
                ErrorKind::Refused,
                "{name:?}"
            );
        }
        let longest = "a".repeat(MAX_NAME_CHARS);
        for name in [
            "main.rs",
            "COM10",
            "console.log",
            "CONFIG",
            "a~b",
            ".env",
            "con-x",
            "lpt",
            &longest,
        ] {
            assert!(check_name(rules(), name).is_ok(), "{name:?}");
        }
    }

    #[test]
    fn ide_3_new_files_and_folders_never_replace_anything() {
        let s = crate::ops::tests::setup();
        let r = s.root.path();
        let readme = fs::read(r.join("README.md")).unwrap();
        let made = create_file(&s.env, &s.root, rules(), "", "new.py").unwrap();
        assert_eq!(made.path, "new.py");
        assert_eq!(fs::read(r.join("new.py")).unwrap(), b"");
        fs::write(r.join("new.py"), "keep\n").unwrap();
        for name in ["new.py", "NEW.PY", "README.md"] {
            assert_eq!(
                create_file(&s.env, &s.root, rules(), "", name)
                    .unwrap_err()
                    .kind,
                ErrorKind::Input,
                "{name}"
            );
            assert_eq!(
                create_folder(&s.env, &s.root, rules(), "", name)
                    .unwrap_err()
                    .kind,
                ErrorKind::Input,
                "{name}"
            );
        }
        assert_eq!(fs::read_to_string(r.join("new.py")).unwrap(), "keep\n");
        assert_eq!(fs::read(r.join("README.md")).unwrap(), readme);
        let lib = create_folder(&s.env, &s.root, rules(), "", "lib").unwrap();
        assert_eq!((lib.path.as_str(), lib.kind), ("lib", Kind::Folder));
        assert_eq!(
            create_folder(&s.env, &s.root, rules(), "", "lib")
                .unwrap_err()
                .kind,
            ErrorKind::Input
        );
        let inner = create_file(&s.env, &s.root, rules(), "lib", "a.txt").unwrap();
        assert_eq!(inner.path, "lib/a.txt");
        assert!(r.join("lib").join("a.txt").is_file());
        assert_eq!(
            create_file(&s.env, &s.root, rules(), "missing", "a.txt")
                .unwrap_err()
                .kind,
            ErrorKind::NotFound
        );
        assert_eq!(
            create_file(&s.env, &s.root, rules(), "../x", "a.txt")
                .unwrap_err()
                .kind,
            ErrorKind::Input
        );
        assert_eq!(
            create_file(&s.env, &s.root, rules(), "lib", "a/b.txt")
                .unwrap_err()
                .kind,
            ErrorKind::Input
        );
        assert_eq!(
            create_file(&s.env, &s.root, rules(), "README.md", "a.txt")
                .unwrap_err()
                .kind,
            ErrorKind::Refused
        );
        assert!(!r.join("missing").exists());
    }

    #[test]
    fn ide_3_rename_stays_in_its_folder_and_never_overwrites() {
        let s = crate::ops::tests::setup();
        let r = s.root.path();
        write(r, "pkg/a.py", "a\n");
        write(r, "pkg/c.py", "c\n");
        write(r, "pkg/.env", "A=1\n");
        crate::local_history::set_enabled(&s.env, &s.root, true).unwrap();
        let done = rename(&s.env, &s.root, rules(), "pkg/a.py", "b.py").unwrap();
        assert_eq!(done.path, "pkg/b.py");
        assert_eq!(
            done.point.unwrap().subject,
            "Before renaming pkg/a.py to b.py"
        );
        assert!(!r.join("pkg").join("a.py").exists());
        assert_eq!(
            fs::read_to_string(r.join("pkg").join("b.py")).unwrap(),
            "a\n"
        );
        for name in ["c.py", "C.PY"] {
            assert_eq!(
                rename(&s.env, &s.root, rules(), "pkg/b.py", name)
                    .unwrap_err()
                    .kind,
                ErrorKind::Input,
                "{name}"
            );
        }
        assert_eq!(
            fs::read_to_string(r.join("pkg").join("c.py")).unwrap(),
            "c\n"
        );
        assert_eq!(
            fs::read_to_string(r.join("pkg").join("b.py")).unwrap(),
            "a\n"
        );
        for name in ["../b.py", "x/b.py", "..", "CON", "b.py"] {
            assert!(
                rename(&s.env, &s.root, rules(), "pkg/b.py", name).is_err(),
                "{name}"
            );
        }
        let case = rename(&s.env, &s.root, rules(), "pkg/b.py", "B.py").unwrap();
        assert_eq!(case.path, "pkg/B.py");
        let names: Vec<String> = fs::read_dir(r.join("pkg"))
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().to_string())
            .collect();
        assert!(names.contains(&"B.py".to_owned()), "{names:?}");
        assert_eq!(
            rename(&s.env, &s.root, rules(), "pkg/.env", "env.txt")
                .unwrap_err()
                .kind,
            ErrorKind::Refused
        );
        assert_eq!(
            rename(&s.env, &s.root, rules(), "pkg", ".git")
                .unwrap_err()
                .kind,
            ErrorKind::Refused
        );
        assert_eq!(
            fs::read_to_string(r.join("pkg").join(".env")).unwrap(),
            "A=1\n"
        );
        let folder = rename(&s.env, &s.root, rules(), "pkg", "lib2").unwrap();
        assert_eq!((folder.path.as_str(), folder.kind), ("lib2", Kind::Folder));
        assert_eq!(
            fs::read_to_string(r.join("lib2").join("c.py")).unwrap(),
            "c\n"
        );
        assert_eq!(
            rename(&s.env, &s.root, rules(), "missing.py", "x.py")
                .unwrap_err()
                .kind,
            ErrorKind::NotFound
        );
    }

    #[test]
    fn ide_3_delete_keeps_a_vault_copy_first_and_refuses_what_cannot_be_kept() {
        let s = crate::ops::tests::setup();
        let r = s.root.path();
        write(r, "plain.py", "x = 1\n");
        let unset = remove(&s.env, &s.root, rules(), "plain.py").unwrap_err();
        assert_eq!(unset.kind, ErrorKind::Refused);
        assert!(unset.message.contains("not set up"), "{}", unset.message);
        assert!(r.join("plain.py").is_file());
        with_vault(&s, "3-snapshots,1GB");
        write(r, "pkg/a.py", "a\n");
        write(r, "pkg/sub/b.py", "b\n");
        write(r, "pkg/.env", "A=1\n");
        write(
            r,
            "leak/c.py",
            "T = \"ghp_ARKGUARDFAKE000000000000000000000000\"\n",
        );
        for n in 1..=4 {
            write(r, &format!("big/{n}.txt"), "n\n");
        }
        for path in ["pkg", "pkg/.env", "leak", "leak/c.py", "big"] {
            assert_eq!(
                remove(&s.env, &s.root, rules(), path).unwrap_err().kind,
                ErrorKind::Refused,
                "{path}"
            );
        }
        for kept in [
            "pkg/a.py",
            "pkg/sub/b.py",
            "pkg/.env",
            "leak/c.py",
            "big/4.txt",
        ] {
            assert!(r.join(kept).is_file(), "{kept}");
        }
        let (vault, _) = vault_for(&s.env, &s.root).unwrap();
        assert!(vault.list(None).unwrap().is_empty());
        let gone = remove(&s.env, &s.root, rules(), "pkg/sub").unwrap();
        assert_eq!((gone.files, gone.folders, gone.kind), (1, 1, Kind::Folder));
        assert!(!r.join("pkg").join("sub").exists());
        assert!(gone.message.contains("Vault"), "{}", gone.message);
        let rows = vault.list(None).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].path, "pkg/sub/b.py");
        assert_eq!(rows[0].reason, FileReason::UserDelete);
        assert_eq!(rows[0].id, gone.snapshots[0]);
        assert_eq!(
            remove(&s.env, &s.root, rules(), "pkg/sub")
                .unwrap_err()
                .kind,
            ErrorKind::NotFound
        );
    }

    fn audit_text(s: &crate::ops::tests::Setup) -> String {
        fs::read_dir(&s.env.dirs.logs)
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| {
                p.file_name()
                    .is_some_and(|n| n.to_string_lossy().starts_with("audit-"))
            })
            .map(|p| fs::read_to_string(p).unwrap())
            .collect()
    }

    #[test]
    fn ide_3_create_and_rename_are_refused_when_the_audit_log_cannot_be_written() {
        let s = crate::ops::tests::setup();
        let r = s.root.path();
        write(r, "pkg/a.py", "a\n");
        let logs = s.env.dirs.logs.clone();
        if logs.exists() {
            fs::remove_dir_all(&logs).unwrap();
        }
        fs::write(&logs, "not a folder").unwrap();
        assert!(create_file(&s.env, &s.root, rules(), "pkg", "new.py").is_err());
        assert!(create_folder(&s.env, &s.root, rules(), "pkg", "lib").is_err());
        assert!(rename(&s.env, &s.root, rules(), "pkg/a.py", "b.py").is_err());
        assert!(!r.join("pkg").join("new.py").exists());
        assert!(!r.join("pkg").join("lib").exists());
        assert!(!r.join("pkg").join("b.py").exists());
        assert_eq!(
            fs::read_to_string(r.join("pkg").join("a.py")).unwrap(),
            "a\n"
        );
        fs::remove_file(&logs).unwrap();
        create_file(&s.env, &s.root, rules(), "pkg", "new.py").unwrap();
        create_folder(&s.env, &s.root, rules(), "pkg", "lib").unwrap();
        rename(&s.env, &s.root, rules(), "pkg/a.py", "b.py").unwrap();
        let audit = audit_text(&s);
        for (action, outcome) in [
            ("file-create", "created"),
            ("folder-create", "created"),
            ("file-rename", "renamed"),
        ] {
            let lines: Vec<&str> = audit.lines().filter(|l| l.contains(action)).collect();
            let started = lines.iter().position(|l| l.contains("\"started\""));
            let done = lines.iter().position(|l| l.contains(outcome));
            assert!(started.is_some() && started < done, "{action}: {lines:?}");
        }
    }

    fn outcomes(s: &crate::ops::tests::Setup, action: &str, target: &str) -> Vec<String> {
        audit_text(s)
            .lines()
            .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
            .map(|v| v["body"].clone())
            .filter(|v| v["action"] == action && v["target"] == target)
            .map(|v| {
                format!(
                    "{}|{}",
                    v["result"].as_str().unwrap_or_default(),
                    v["detail"].as_str().unwrap_or_default()
                )
            })
            .collect()
    }

    #[test]
    fn ide_3_a_create_that_fails_after_it_started_is_recorded_as_failed_with_the_reason() {
        let s = crate::ops::tests::setup();
        let r = s.root.path();
        write(r, "pkg/a.py", "a\n");
        fs::create_dir_all(r.join("pkg").join("lib")).unwrap();
        let file = create_file(&s.env, &s.root, rules(), "pkg", "a.py").unwrap_err();
        assert_eq!(file.kind, ErrorKind::Input);
        assert!(file.message.contains("already exists"), "{}", file.message);
        let folder = create_folder(&s.env, &s.root, rules(), "pkg", "lib").unwrap_err();
        assert_eq!(folder.kind, ErrorKind::Input);
        assert_eq!(
            fs::read_to_string(r.join("pkg").join("a.py")).unwrap(),
            "a\n"
        );
        assert_eq!(
            outcomes(&s, "file-create", "pkg/a.py"),
            vec!["started|".to_owned(), format!("failed|{}", file.message)]
        );
        assert_eq!(
            outcomes(&s, "folder-create", "pkg/lib"),
            vec!["started|".to_owned(), format!("failed|{}", folder.message)]
        );
        create_file(&s.env, &s.root, rules(), "pkg", "b.py").unwrap();
        assert_eq!(
            outcomes(&s, "file-create", "pkg/b.py"),
            vec!["started|".to_owned(), "created|".to_owned()]
        );
    }

    #[test]
    fn ide_3_a_failed_record_that_cannot_be_written_keeps_the_original_error() {
        let s = crate::ops::tests::setup();
        let logs = s.env.dirs.logs.clone();
        if logs.exists() {
            fs::remove_dir_all(&logs).unwrap();
        }
        fs::write(&logs, "not a folder").unwrap();
        let original = err(ErrorKind::Storage, "pkg/a.py: the disk is full");
        let returned = audit_failed(&s.env, "file-create", "pkg/a.py", original.clone());
        assert_eq!(returned.kind, original.kind);
        assert!(
            returned.message.starts_with(&original.message),
            "{}",
            returned.message
        );
        assert!(
            returned
                .message
                .contains("could not record the audit (file-create)"),
            "{}",
            returned.message
        );
        fs::remove_file(&logs).unwrap();
        let recorded = audit_failed(&s.env, "file-create", "pkg/a.py", original.clone());
        assert_eq!(recorded.message, original.message);
        assert_eq!(
            outcomes(&s, "file-create", "pkg/a.py"),
            vec![format!("failed|{}", original.message)]
        );
    }

    fn kept_for_delete(
        s: &crate::ops::tests::Setup,
        path: &str,
    ) -> (Item, AgentVault, Vec<(SafePath, String, String)>) {
        let top = item(&s.root, rules(), path).unwrap();
        let contents = collect(rules(), &top).unwrap();
        let (vault, quota) = vault_for(&s.env, &s.root).unwrap();
        let mut pruned = 0;
        let kept = keep_all(&s.root, rules(), &vault, &quota, &contents, &mut pruned).unwrap();
        assert_eq!(pruned, 0);
        (top, vault, kept)
    }

    #[test]
    fn ide_3_a_file_that_changed_after_it_was_kept_is_not_deleted_and_is_recorded_as_failed() {
        let s = crate::ops::tests::setup();
        let r = s.root.path();
        with_vault(&s, "10-snapshots,1GB");
        write(r, "pkg/a.py", "a\n");
        write(r, "pkg/b.py", "b\n");
        let (top, vault, kept) = kept_for_delete(&s, "pkg");
        assert_eq!(kept.len(), 2);
        for (safe, _, _) in &kept {
            fs::write(safe.to_fs_path(&s.root), "changed after keep\n").unwrap();
        }
        let refused = delete_kept(&s.env, &s.root, &top, &kept, 0).unwrap_err();
        assert_eq!(refused.kind, ErrorKind::Changed, "{}", refused.message);
        assert!(
            refused.message.contains("was not deleted"),
            "{}",
            refused.message
        );
        for name in ["a.py", "b.py"] {
            assert_eq!(
                fs::read_to_string(r.join("pkg").join(name)).unwrap(),
                "changed after keep\n"
            );
        }
        let (_, quota) = vault_for(&s.env, &s.root).unwrap();
        let rows = vault.list(None).unwrap();
        assert_eq!(rows.len(), 2);
        for row in &rows {
            assert!(
                vault
                    .plan_restore(&s.root, rules(), &quota, &row.id)
                    .is_ok()
            );
        }
        let mut hashes: Vec<String> = rows.iter().filter_map(|r| r.sha256.clone()).collect();
        hashes.sort();
        let mut wanted = vec![sha256_hex(b"a\n"), sha256_hex(b"b\n")];
        wanted.sort();
        assert_eq!(hashes, wanted);
        assert_eq!(
            outcomes(&s, "file-delete", "pkg"),
            vec![
                "started|files=2 kept-in-vault=2".to_owned(),
                format!("failed|{}", refused.message)
            ]
        );
        let gone = remove(&s.env, &s.root, rules(), "pkg").unwrap();
        assert_eq!(gone.files, 2);
        assert!(!r.join("pkg").exists());
        assert_eq!(
            outcomes(&s, "file-delete", "pkg").last().unwrap(),
            "moved-to-vault|files=2 folders=1"
        );
    }

    #[test]
    fn ide_3_delete_checks_the_content_again_right_before_it_removes_the_file() {
        let s = crate::ops::tests::setup();
        let r = s.root.path();
        write(r, "a.py", "a\n");
        let safe = parse("a.py").unwrap();
        assert_eq!(
            delete_verified(&s.root, &safe, &sha256_hex(b"other\n")),
            Err(NotRemoved::Changed)
        );
        assert_eq!(fs::read_to_string(r.join("a.py")).unwrap(), "a\n");
        assert_eq!(delete_verified(&s.root, &safe, &sha256_hex(b"a\n")), Ok(()));
        assert!(!r.join("a.py").exists());
        assert!(matches!(
            delete_verified(&s.root, &safe, &sha256_hex(b"a\n")),
            Err(NotRemoved::Failed(_))
        ));
    }

    #[cfg(windows)]
    #[test]
    fn ide_3_a_file_swapped_in_after_the_check_is_never_the_one_deleted() {
        let s = crate::ops::tests::setup();
        let r = s.root.path();
        with_vault(&s, "10-snapshots,1GB");
        write(r, "pkg/a.py", "a\n");
        let (_, vault, kept) = kept_for_delete(&s, "pkg/a.py");
        let (safe, _, hash) = &kept[0];
        let checked = check_for_delete(&s.root, safe, hash).unwrap();
        let path = r.join("pkg").join("a.py");
        let moved = r.join("pkg").join("moved.py");
        fs::rename(&path, &moved).unwrap();
        fs::write(&path, "new, not in the vault\n").unwrap();
        let result = delete_checked(&s.root, safe, checked);
        assert!(
            matches!(result, Err(NotRemoved::DeletedButNotGone(_))),
            "{result:?}"
        );
        assert_eq!(
            fs::read_to_string(&path).unwrap(),
            "new, not in the vault\n"
        );
        assert!(!moved.exists());
        let rows = vault.list(None).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].sha256.as_deref(), Some(sha256_hex(b"a\n").as_str()));
        let checked = check_for_delete(&s.root, safe, hash);
        assert!(matches!(checked, Err(NotRemoved::Changed)));
        assert_eq!(
            fs::read_to_string(&path).unwrap(),
            "new, not in the vault\n"
        );
    }

    #[cfg(windows)]
    #[test]
    fn ide_3_a_checked_file_that_cannot_be_deleted_through_its_handle_is_kept() {
        let s = crate::ops::tests::setup();
        let r = s.root.path();
        write(r, "a.py", "a\n");
        let safe = parse("a.py").unwrap();
        let checked = check_for_delete(&s.root, &safe, &sha256_hex(b"a\n")).unwrap();
        let path = r.join("a.py");
        let mut perms = fs::metadata(&path).unwrap().permissions();
        perms.set_readonly(true);
        fs::set_permissions(&path, perms.clone()).unwrap();
        let result = delete_checked(&s.root, &safe, checked);
        let left = fs::read_to_string(&path);
        #[allow(
            clippy::permissions_set_readonly_false,
            reason = "test cleanup on Windows"
        )]
        perms.set_readonly(false);
        fs::set_permissions(&path, perms).unwrap();
        assert!(matches!(result, Err(NotRemoved::Failed(_))), "{result:?}");
        assert_eq!(left.unwrap(), "a\n");
        assert_eq!(delete_verified(&s.root, &safe, &sha256_hex(b"a\n")), Ok(()));
        assert!(!path.exists());
    }

    #[cfg(windows)]
    #[test]
    fn ide_3_while_a_file_is_checked_for_delete_no_program_can_write_it() {
        let s = crate::ops::tests::setup();
        let r = s.root.path();
        write(r, "a.py", "a\n");
        let safe = parse("a.py").unwrap();
        let held = open_for_delete(&s.root, &safe).unwrap();
        assert!(
            fs::OpenOptions::new()
                .write(true)
                .open(r.join("a.py"))
                .is_err()
        );
        assert!(
            fs::OpenOptions::new()
                .read(true)
                .open(r.join("a.py"))
                .is_ok()
        );
        drop(held);
        let writer = fs::OpenOptions::new()
            .write(true)
            .open(r.join("a.py"))
            .unwrap();
        assert!(open_for_delete(&s.root, &safe).is_err());
        assert_eq!(
            delete_verified(&s.root, &safe, &sha256_hex(b"a\n"))
                .map_err(|e| matches!(e, NotRemoved::Failed(_))),
            Err(true)
        );
        drop(writer);
        assert_eq!(fs::read_to_string(r.join("a.py")).unwrap(), "a\n");
    }

    #[cfg(windows)]
    #[test]
    fn ide_3_delete_is_refused_while_another_program_has_the_file_open_for_writing() {
        let s = crate::ops::tests::setup();
        let r = s.root.path();
        with_vault(&s, "10-snapshots,1GB");
        write(r, "pkg/a.py", "a\n");
        let writer = fs::OpenOptions::new()
            .write(true)
            .open(r.join("pkg").join("a.py"))
            .unwrap();
        let refused = remove(&s.env, &s.root, rules(), "pkg/a.py").unwrap_err();
        drop(writer);
        assert_eq!(refused.kind, ErrorKind::Storage, "{}", refused.message);
        assert_eq!(
            fs::read_to_string(r.join("pkg").join("a.py")).unwrap(),
            "a\n"
        );
        assert_eq!(
            outcomes(&s, "file-delete", "pkg/a.py"),
            vec![
                "started|files=1 kept-in-vault=1".to_owned(),
                format!("failed|{}", refused.message)
            ]
        );
        remove(&s.env, &s.root, rules(), "pkg/a.py").unwrap();
        assert!(!r.join("pkg").join("a.py").exists());
    }

    #[cfg(windows)]
    #[test]
    fn ide_3_a_file_with_alternate_data_streams_is_not_deleted_and_is_recorded_as_failed() {
        let s = crate::ops::tests::setup();
        let r = s.root.path();
        with_vault(&s, "10-snapshots,1GB");
        write(r, "pkg/a.py", "a\n");
        write(r, "pkg/b.py", "b\n");
        let hidden = r.join("pkg").join("a.py:extra");
        fs::write(&hidden, "only in this stream\n").unwrap();
        let (top, _, mut kept) = kept_for_delete(&s, "pkg");
        kept.sort_by(|x, y| x.0.as_str().cmp(y.0.as_str()));
        assert_eq!(kept[0].0.as_str(), "pkg/a.py");
        let refused = delete_kept(&s.env, &s.root, &top, &kept, 0).unwrap_err();
        assert_eq!(refused.kind, ErrorKind::Changed, "{}", refused.message);
        for wanted in [
            "pkg/a.py has alternate data streams that the vault does not keep (1 besides its main content), so it was not deleted",
            "0 of 2 files were deleted",
        ] {
            assert!(refused.message.contains(wanted), "{}", refused.message);
        }
        assert_eq!(
            fs::read_to_string(r.join("pkg").join("a.py")).unwrap(),
            "a\n"
        );
        assert_eq!(
            fs::read_to_string(&hidden).unwrap(),
            "only in this stream\n"
        );
        assert_eq!(
            fs::read_to_string(r.join("pkg").join("b.py")).unwrap(),
            "b\n"
        );
        assert_eq!(
            outcomes(&s, "file-delete", "pkg"),
            vec![
                "started|files=2 kept-in-vault=2".to_owned(),
                format!("failed|{}", refused.message)
            ]
        );
        let single = remove(&s.env, &s.root, rules(), "pkg/a.py").unwrap_err();
        assert_eq!(single.kind, ErrorKind::Changed, "{}", single.message);
        assert_eq!(
            fs::read_to_string(&hidden).unwrap(),
            "only in this stream\n"
        );
        assert_eq!(
            outcomes(&s, "file-delete", "pkg/a.py").last().unwrap(),
            &format!("failed|{}", single.message)
        );
        let gone = remove(&s.env, &s.root, rules(), "pkg/b.py").unwrap();
        assert_eq!(gone.files, 1);
        assert!(!r.join("pkg").join("b.py").exists());
        assert!(
            outcomes(&s, "file-delete", "pkg/b.py")
                .last()
                .unwrap()
                .starts_with("moved-to-vault|")
        );
    }

    #[cfg(windows)]
    #[test]
    fn ide_3_a_folder_with_alternate_data_streams_is_not_deleted_and_is_recorded_as_failed() {
        let s = crate::ops::tests::setup();
        let r = s.root.path();
        with_vault(&s, "10-snapshots,1GB");
        write(r, "pkg/sub/a.py", "a\n");
        write(r, "pkg/b.py", "b\n");
        let inner = r.join("pkg").join("sub:hid");
        fs::write(&inner, "only in the folder stream\n").unwrap();
        let refused = remove(&s.env, &s.root, rules(), "pkg").unwrap_err();
        assert_eq!(refused.kind, ErrorKind::Changed, "{}", refused.message);
        for wanted in [
            "the folder pkg/sub has alternate data streams that the vault does not keep (1 on the folder itself), so the folder was not deleted",
            "all 2 files were deleted",
            "0 emptied folders were removed",
        ] {
            assert!(refused.message.contains(wanted), "{}", refused.message);
        }
        assert!(r.join("pkg").join("sub").is_dir());
        assert!(!r.join("pkg").join("sub").join("a.py").exists());
        assert!(!r.join("pkg").join("b.py").exists());
        assert_eq!(
            fs::read_to_string(&inner).unwrap(),
            "only in the folder stream\n"
        );
        assert_eq!(
            outcomes(&s, "file-delete", "pkg"),
            vec![
                "started|files=2 kept-in-vault=2".to_owned(),
                format!("failed|{}", refused.message)
            ]
        );
        fs::remove_file(&inner).unwrap();
        let outer = r.join("pkg:hid");
        fs::write(&outer, "on the top folder\n").unwrap();
        let top = remove(&s.env, &s.root, rules(), "pkg").unwrap_err();
        assert_eq!(top.kind, ErrorKind::Changed, "{}", top.message);
        for wanted in [
            "the folder pkg has alternate data streams",
            "1 emptied folders were removed",
        ] {
            assert!(top.message.contains(wanted), "{}", top.message);
        }
        assert!(!r.join("pkg").join("sub").exists());
        assert_eq!(fs::read_to_string(&outer).unwrap(), "on the top folder\n");
        assert_eq!(
            outcomes(&s, "file-delete", "pkg").last().unwrap(),
            &format!("failed|{}", top.message)
        );
        fs::remove_file(&outer).unwrap();
        let gone = remove(&s.env, &s.root, rules(), "pkg").unwrap();
        assert_eq!((gone.files, gone.folders), (0, 1));
        assert!(gone.warnings.is_empty(), "{:?}", gone.warnings);
        assert!(!r.join("pkg").exists());
        assert!(
            outcomes(&s, "file-delete", "pkg")
                .last()
                .unwrap()
                .starts_with("moved-to-vault|")
        );
    }

    #[cfg(windows)]
    #[test]
    fn ide_3_a_plain_folder_is_removed_through_its_checked_handle() {
        let s = crate::ops::tests::setup();
        let r = s.root.path();
        with_vault(&s, "10-snapshots,1GB");
        write(r, "plain/deep/a.py", "a\n");
        fs::create_dir_all(r.join("plain").join("empty")).unwrap();
        let gone = remove(&s.env, &s.root, rules(), "plain").unwrap();
        assert_eq!((gone.files, gone.folders), (1, 3));
        assert!(gone.warnings.is_empty(), "{:?}", gone.warnings);
        assert!(!r.join("plain").exists());
    }

    #[cfg(windows)]
    #[test]
    fn ide_3_a_rename_or_delete_that_fails_after_it_started_is_recorded_as_failed_with_the_reason()
    {
        use std::os::windows::fs::OpenOptionsExt;
        let s = crate::ops::tests::setup();
        let r = s.root.path();
        with_vault(&s, "10-snapshots,1GB");
        write(r, "pkg/a.py", "a\n");
        write(r, "pkg/d.py", "d\n");
        let lock = |rel: &str| {
            fs::OpenOptions::new()
                .read(true)
                .share_mode(1)
                .open(r.join(rel))
                .unwrap()
        };
        let held = lock("pkg/a.py");
        let renamed = rename(&s.env, &s.root, rules(), "pkg/a.py", "b.py").unwrap_err();
        assert_eq!(renamed.kind, ErrorKind::Storage, "{}", renamed.message);
        let held_delete = lock("pkg/d.py");
        let deleted = remove(&s.env, &s.root, rules(), "pkg/d.py").unwrap_err();
        assert_eq!(deleted.kind, ErrorKind::Storage, "{}", deleted.message);
        drop(held);
        drop(held_delete);
        assert!(r.join("pkg").join("a.py").is_file());
        assert!(!r.join("pkg").join("b.py").exists());
        assert!(r.join("pkg").join("d.py").is_file());
        assert_eq!(
            outcomes(&s, "file-rename", "pkg/a.py"),
            vec![
                "started|to=pkg/b.py".to_owned(),
                format!("failed|{}", renamed.message)
            ]
        );
        assert_eq!(
            outcomes(&s, "file-delete", "pkg/d.py"),
            vec![
                "started|files=1 kept-in-vault=1".to_owned(),
                format!("failed|{}", deleted.message)
            ]
        );
        rename(&s.env, &s.root, rules(), "pkg/a.py", "b.py").unwrap();
        remove(&s.env, &s.root, rules(), "pkg/d.py").unwrap();
        assert_eq!(
            outcomes(&s, "file-rename", "pkg/a.py"),
            vec![
                "started|to=pkg/b.py".to_owned(),
                format!("failed|{}", renamed.message),
                "started|to=pkg/b.py".to_owned(),
                "renamed|to=pkg/b.py".to_owned()
            ]
        );
        assert_eq!(
            outcomes(&s, "file-delete", "pkg/d.py").last().unwrap(),
            "moved-to-vault|files=1 folders=0"
        );
    }

    #[test]
    fn ide_3_the_low_level_rename_never_overwrites_an_existing_target() {
        let s = crate::ops::tests::setup();
        let r = s.root.path();
        write(r, "pkg/a.py", "a\n");
        write(r, "pkg/b.py", "b\n");
        let pkg = r.join("pkg");
        let refused = move_no_replace(&pkg.join("a.py"), &pkg.join("b.py"), "pkg/a.py", "pkg/b.py")
            .unwrap_err();
        assert_eq!(refused.kind, ErrorKind::Input, "{}", refused.message);
        assert!(refused.message.contains("nothing was replaced"));
        assert_eq!(fs::read_to_string(pkg.join("a.py")).unwrap(), "a\n");
        assert_eq!(fs::read_to_string(pkg.join("b.py")).unwrap(), "b\n");
        move_no_replace(&pkg.join("a.py"), &pkg.join("c.py"), "pkg/a.py", "pkg/c.py").unwrap();
        assert!(!pkg.join("a.py").exists());
        assert_eq!(fs::read_to_string(pkg.join("c.py")).unwrap(), "a\n");
    }

    #[test]
    fn ide_3_delete_is_refused_before_anything_is_touched_when_older_vault_copies_would_go() {
        let s = crate::ops::tests::setup();
        let r = s.root.path();
        with_vault(&s, "3-snapshots,1GB");
        write(r, "one.py", "1\n");
        write(r, "two.py", "2\n");
        write(r, "pair/x.py", "x\n");
        write(r, "pair/y.py", "y\n");
        write(r, "last.py", "l\n");
        remove(&s.env, &s.root, rules(), "one.py").unwrap();
        remove(&s.env, &s.root, rules(), "two.py").unwrap();
        let (vault, _) = vault_for(&s.env, &s.root).unwrap();
        let before: Vec<String> = vault
            .list(None)
            .unwrap()
            .into_iter()
            .map(|v| v.id)
            .collect();
        assert_eq!(before.len(), 2);
        let refused = remove(&s.env, &s.root, rules(), "pair").unwrap_err();
        assert_eq!(refused.kind, ErrorKind::Refused);
        assert!(
            refused.message.contains("no copy was removed"),
            "{}",
            refused.message
        );
        let after: Vec<String> = vault
            .list(None)
            .unwrap()
            .into_iter()
            .map(|v| v.id)
            .collect();
        assert_eq!(after, before);
        assert!(r.join("pair").join("x.py").is_file());
        assert!(r.join("pair").join("y.py").is_file());
        let fits = remove(&s.env, &s.root, rules(), "last.py").unwrap();
        assert!(
            fits.warnings.iter().all(|w| !w.contains("older copies")),
            "{:?}",
            fits.warnings
        );
        assert_eq!(vault.list(None).unwrap().len(), 3);
        assert!(!r.join("last.py").exists());
    }

    #[test]
    fn ide_3_delete_never_removes_an_older_copy_when_the_vault_fills_after_the_check() {
        let s = crate::ops::tests::setup();
        let r = s.root.path();
        with_vault(&s, "3-snapshots,1GB");
        write(r, "a.py", "a1\n");
        write(r, "b.py", "b\n");
        write(r, "c.py", "c\n");
        let (vault, quota) = vault_for(&s.env, &s.root).unwrap();
        let take = |rel: &str| {
            vault
                .take(
                    &s.root,
                    rules(),
                    &SafePath::parse(rel).unwrap(),
                    &quota,
                    FileReason::UserDelete,
                    "test",
                    None,
                )
                .unwrap()
        };
        take("a.py");
        write(r, "a.py", "a2\n");
        take("a.py");
        take("b.py");
        let ids = |v: &AgentVault| -> Vec<String> {
            v.list(None).unwrap().into_iter().map(|x| x.id).collect()
        };
        let before = ids(&vault);
        assert_eq!(before.len(), 3);
        assert!(!vault.room_for(&quota, 1, 2).unwrap().fits);
        let top = item(&s.root, rules(), "c.py").unwrap();
        let contents = collect(rules(), &top).unwrap();
        let mut pruned_other = 0;
        let refused = keep_all(
            &s.root,
            rules(),
            &vault,
            &quota,
            &contents,
            &mut pruned_other,
        )
        .unwrap_err();
        assert_eq!(refused.kind, ErrorKind::Refused);
        assert!(
            refused.message.contains("nothing was deleted")
                && refused.message.contains("no older copy was removed")
                && refused.message.contains("the 0 copies already kept"),
            "{}",
            refused.message
        );
        assert_eq!(pruned_other, 0);
        assert_eq!(ids(&vault), before);
        assert!(r.join("c.py").is_file());
        let Taken::Kept { pruned, .. } = take("c.py") else {
            panic!("the ordinary take makes room");
        };
        assert_eq!(
            pruned.len(),
            1,
            "the ordinary take would remove the older a.py copy"
        );
    }

    #[test]
    fn ide_3_a_deleted_folder_comes_back_from_arkadianvault() {
        let s = crate::ops::tests::setup();
        let r = s.root.path();
        with_vault(&s, "20-snapshots,1GB");
        write(r, "keep/deep/x.py", "print(1)\r\n");
        write(r, "keep/y.md", "# y\n");
        let gone = remove(&s.env, &s.root, rules(), "keep").unwrap();
        assert_eq!((gone.files, gone.folders), (2, 2));
        assert!(!r.join("keep").exists());
        for id in &gone.snapshots {
            let plan = crate::agent_adapter::vault_restore_plan(&s.env, &s.root, id).unwrap();
            crate::agent_adapter::vault_restore(&s.env, &s.root, id, &plan.plan_id).unwrap();
        }
        assert_eq!(
            fs::read_to_string(r.join("keep").join("deep").join("x.py")).unwrap(),
            "print(1)\r\n"
        );
        assert_eq!(
            fs::read_to_string(r.join("keep").join("y.md")).unwrap(),
            "# y\n"
        );
    }

    #[test]
    fn ide_3_links_and_private_folders_are_never_touched() {
        let s = crate::ops::tests::setup();
        let r = s.root.path();
        with_vault(&s, "20-snapshots,1GB");
        write(r, ".git/config", "x\n");
        write(r, "inner/.git/config", "y\n");
        write(r, "inner/a.py", "a\n");
        for path in [".git", ".GIT/config", "inner"] {
            assert_eq!(
                remove(&s.env, &s.root, rules(), path).unwrap_err().kind,
                ErrorKind::Refused,
                "{path}"
            );
        }
        assert_eq!(
            rename(&s.env, &s.root, rules(), ".git", "git")
                .unwrap_err()
                .kind,
            ErrorKind::Refused
        );
        assert_eq!(
            create_file(&s.env, &s.root, rules(), ".git", "hook")
                .unwrap_err()
                .kind,
            ErrorKind::Refused
        );
        assert_eq!(
            create_folder(&s.env, &s.root, rules(), "inner/.git", "x")
                .unwrap_err()
                .kind,
            ErrorKind::Refused
        );
        assert_eq!(
            create_folder(&s.env, &s.root, rules(), "inner", ".ssh")
                .unwrap_err()
                .kind,
            ErrorKind::Refused
        );
        assert!(r.join("inner").join("a.py").is_file());
        assert!(r.join("inner").join(".git").join("config").is_file());
        assert_eq!(
            fs::read_to_string(r.join(".git").join("config")).unwrap(),
            "x\n"
        );
        let outside = tempfile::tempdir().unwrap();
        fs::write(outside.path().join("o.txt"), "outside\n").unwrap();
        fs::create_dir_all(r.join("box")).unwrap();
        if !make_link(&r.join("box").join("jump"), outside.path()) {
            return;
        }
        for path in ["box", "box/jump", "box/jump/o.txt"] {
            assert_eq!(
                remove(&s.env, &s.root, rules(), path).unwrap_err().kind,
                ErrorKind::Refused,
                "{path}"
            );
        }
        assert_eq!(
            rename(&s.env, &s.root, rules(), "box/jump", "j2")
                .unwrap_err()
                .kind,
            ErrorKind::Refused
        );
        assert_eq!(
            create_file(&s.env, &s.root, rules(), "box/jump", "new.txt")
                .unwrap_err()
                .kind,
            ErrorKind::Refused
        );
        assert_eq!(
            fs::read_to_string(outside.path().join("o.txt")).unwrap(),
            "outside\n"
        );
        assert!(!outside.path().join("new.txt").exists());
        assert!(fs::symlink_metadata(r.join("box").join("jump")).is_ok());
    }

    #[cfg(windows)]
    fn make_link(link: &Path, target: &Path) -> bool {
        std::os::windows::fs::symlink_dir(target, link).is_ok()
            || std::process::Command::new("cmd")
                .args(["/c", "mklink", "/J"])
                .arg(link)
                .arg(target)
                .output()
                .is_ok_and(|o| o.status.success())
    }

    #[cfg(not(windows))]
    fn make_link(link: &Path, target: &Path) -> bool {
        std::os::unix::fs::symlink(target, link).is_ok()
    }
}
