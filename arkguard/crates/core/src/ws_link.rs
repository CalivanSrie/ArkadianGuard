use crate::agent_adapter::{has_setup, ids_in, setup_ids, setup_root_of};
use crate::agent_ops::{has_rules, rules_ids};
use crate::agent_vault::AgentVault;
use crate::appdirs::display_path;
use crate::digest::sha256_hex_parts;
use crate::fsutil::{now_unix_ms, write_atomic, write_new};
use crate::logs::AuditRecord;
use crate::ops::{Env, ErrorKind, OpError};
use crate::paths::{SafePath, WorkspaceRoot, path_id_of};
use crate::snapshot::{SnapshotStore, is_valid_id};
use crate::vault::LAYOUT_DIR;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::io::Read;
use std::path::{Path, PathBuf};

const LINK_DIR: &str = "workspace-links";
const ORIGIN_DIR: &str = "workspace-origins";
const LINK_FORMAT: u32 = 1;
const ORIGIN_FORMAT: u32 = 1;
const MAX_FILE_BYTES: u64 = 16 * 1024;
const MAX_CHECKED: usize = 2000;
const MAX_CANDIDATES: usize = 200;
const PLAN_ID_LEN: usize = 16;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct LinkFile {
    format: u32,
    path_id: String,
    path: String,
    id: String,
    linked_unix_ms: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    old_paths: Vec<String>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct OriginFile {
    format: u32,
    id: String,
    path: String,
    seen_unix_ms: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    earlier: Vec<String>,
}

const MAX_EARLIER: usize = 16;

fn link_file(env: &Env, path_id: &str) -> PathBuf {
    env.dirs
        .config
        .join(LINK_DIR)
        .join(format!("{path_id}.json"))
}

fn origin_file(env: &Env, id: &str) -> PathBuf {
    env.dirs.state.join(ORIGIN_DIR).join(format!("{id}.json"))
}

fn storage(path: &Path, e: &std::io::Error) -> OpError {
    OpError::new(
        ErrorKind::Storage,
        format!("cannot read/write {}: {e}", display_path(path)),
    )
}

fn read_small(path: &Path) -> Result<Option<Vec<u8>>, std::io::Error> {
    let file = match std::fs::File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    let mut bytes = Vec::new();
    file.take(MAX_FILE_BYTES + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_FILE_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("larger than {MAX_FILE_BYTES} bytes"),
        ));
    }
    Ok(Some(bytes))
}

fn read_link(env: &Env, path_id: &str) -> Result<Option<LinkFile>, String> {
    let path = link_file(env, path_id);
    let Some(bytes) = read_small(&path).map_err(|e| e.to_string())? else {
        return Ok(None);
    };
    let link: LinkFile = serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
    if link.format != LINK_FORMAT {
        return Err(format!(
            "format {} (this program reads {LINK_FORMAT})",
            link.format
        ));
    }
    if link.path_id != path_id || path_id_of(&link.path) != path_id {
        return Err("it was made for another folder".to_owned());
    }
    if !is_valid_id(&link.id) || link.id == path_id {
        return Err("the identity it names is not valid".to_owned());
    }
    Ok(Some(link))
}

pub(crate) fn resolve(env: &Env, root: WorkspaceRoot) -> Result<WorkspaceRoot, OpError> {
    let path_id = root.path_id();
    match read_link(env, &path_id) {
        Ok(None) => Ok(root),
        Ok(Some(link)) => Ok(root.linked_to(&link.id)),
        Err(why) => Err(OpError::new(
            ErrorKind::Storage,
            format!(
                "the link of this folder to its old location ({}) cannot be used: {why} — nothing is guessed · to use the folder as new, move that file away (the old history stays in the vault and can be linked again: arkguard workspace history)",
                display_path(&link_file(env, &path_id))
            ),
        )),
    }
}

fn same_folder_text(a: &str, b: &str) -> bool {
    if cfg!(windows) {
        a.eq_ignore_ascii_case(b)
    } else {
        a == b
    }
}

pub fn remember_origin(env: &Env, root: &WorkspaceRoot) -> Vec<String> {
    let path = origin_file(env, root.id());
    let shown = root.display();
    let old = read_small(&path)
        .ok()
        .flatten()
        .and_then(|bytes| serde_json::from_slice::<OriginFile>(&bytes).ok())
        .filter(|o| o.id == root.id());
    if old
        .as_ref()
        .is_some_and(|o| same_folder_text(&o.path, &shown))
    {
        return Vec::new();
    }
    let mut earlier: Vec<String> = Vec::new();
    for p in old
        .into_iter()
        .flat_map(|o| std::iter::once(o.path).chain(o.earlier))
    {
        if !same_folder_text(&p, &shown) && !earlier.iter().any(|e| same_folder_text(e, &p)) {
            earlier.push(p);
        }
    }
    earlier.truncate(MAX_EARLIER);
    let record = OriginFile {
        format: ORIGIN_FORMAT,
        id: root.id().to_owned(),
        path: shown,
        seen_unix_ms: now_unix_ms(),
        earlier,
    };
    let written = serde_json::to_vec_pretty(&record)
        .map_err(|e| std::io::Error::other(e.to_string()))
        .and_then(|json| {
            if let Some(dir) = path.parent() {
                std::fs::create_dir_all(dir)?;
            }
            write_atomic(&path, &json)
        });
    match written {
        Ok(()) => Vec::new(),
        Err(e) => vec![format!(
            "could not remember where this workspace is ({}): {e} — only finding it after a move is affected",
            display_path(&path)
        )],
    }
}

fn origin_paths(env: &Env, id: &str) -> Vec<String> {
    read_small(&origin_file(env, id))
        .ok()
        .flatten()
        .and_then(|bytes| serde_json::from_slice::<OriginFile>(&bytes).ok())
        .filter(|o| o.id == id)
        .map(|o| std::iter::once(o.path).chain(o.earlier).collect())
        .unwrap_or_default()
}

fn vault_dir(env: &Env) -> PathBuf {
    env.dirs.vault.join(LAYOUT_DIR)
}

fn has_snapshots(env: &Env, id: &str) -> bool {
    vault_dir(env)
        .join("workspaces")
        .join(id)
        .join("history.dpapi")
        .is_file()
}

fn has_agent_copies(env: &Env, id: &str) -> bool {
    vault_dir(env)
        .join("agent")
        .join(id)
        .join("index.dpapi")
        .is_file()
}

fn has_data(env: &Env, id: &str) -> bool {
    has_snapshots(env, id) || has_agent_copies(env, id) || has_setup(env, id) || has_rules(env, id)
}

#[derive(Debug, Clone, Serialize)]
pub struct Candidate {
    pub id: String,
    pub old_paths: Vec<String>,
    pub snapshots: usize,
    pub agent_copies: usize,
    pub has_rules: bool,
    pub has_setup: bool,
    pub checked: usize,
    pub found: usize,
    pub old_location_unknown: bool,
    pub newest_snapshot: Option<String>,
    pub plan_id: String,
    #[serde(skip)]
    known: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct NotOffered {
    pub id: String,
    pub why: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct HistorySearch {
    pub folder: String,
    pub path_id: String,
    pub id: String,
    pub linked: bool,
    pub own_data: bool,
    pub candidates: Vec<Candidate>,
    pub not_offered: Vec<NotOffered>,
    pub warnings: Vec<String>,
}

fn folder_name(path: &str) -> String {
    Path::new(path)
        .file_name()
        .map(|n| n.to_string_lossy().to_lowercase())
        .unwrap_or_default()
}

fn linked_elsewhere(env: &Env, id: &str, this_path_id: &str) -> Option<String> {
    ids_in(&env.dirs.config.join(LINK_DIR), ".json")
        .into_iter()
        .filter(|p| p != this_path_id)
        .filter_map(|p| read_link(env, &p).ok().flatten())
        .find(|l| l.id == id && Path::new(&l.path).is_dir())
        .map(|l| l.path)
}

pub fn refuse_if_shared(env: &Env, root: &WorkspaceRoot) -> Result<(), OpError> {
    match shared_with(env, root) {
        None => Ok(()),
        Some(other) => Err(OpError::new(
            ErrorKind::Refused,
            shared_message(root, &other),
        )),
    }
}

pub fn shared_warning(env: &Env, root: &WorkspaceRoot) -> Option<String> {
    shared_with(env, root).map(|other| shared_message(root, &other))
}

fn shared_message(root: &WorkspaceRoot, other: &str) -> String {
    let fix = if root.id() == root.path_id() {
        format!(
            "run arkguard workspace unlink in {} if that one should start fresh, or move one of the folders away",
            display_path(Path::new(other))
        )
    } else {
        "run arkguard workspace unlink in this folder if it should start fresh, or move one of the folders away".to_owned()
    };
    format!(
        "{} uses the same history and exists too — nothing is written to the vault or the folder until only one of them does, so the two never mix · {fix}",
        display_path(Path::new(other))
    )
}

fn shared_with(env: &Env, root: &WorkspaceRoot) -> Option<String> {
    let here = root.display();
    if root.id() != root.path_id() {
        let recent = crate::recent::resolve(&env.dirs, root.id())
            .ok()
            .map(|p| p.display().to_string());
        let recorded = read_link(env, &root.path_id())
            .ok()
            .flatten()
            .map(|l| l.old_paths)
            .unwrap_or_default();
        let old = [setup_root_of(env, root.id()), recent]
            .into_iter()
            .flatten()
            .chain(origin_paths(env, root.id()))
            .chain(recorded)
            .find(|p| {
                path_id_of(p) == root.id() && !same_folder_text(p, &here) && Path::new(p).is_dir()
            });
        if old.is_some() {
            return old;
        }
    }
    linked_elsewhere(env, root.id(), &root.path_id())
}

fn plan_id(path_id: &str, c: &Candidate) -> String {
    let numbers = format!(
        "{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}",
        c.snapshots,
        c.agent_copies,
        c.checked,
        c.found,
        c.has_rules,
        c.has_setup,
        c.newest_snapshot.as_deref().unwrap_or("-"),
        c.old_paths.join("\n")
    );
    sha256_hex_parts(&[
        b"workspace-link",
        path_id.as_bytes(),
        c.id.as_bytes(),
        numbers.as_bytes(),
    ])[..PLAN_ID_LEN]
        .to_owned()
}

struct Evidence {
    snapshots: usize,
    copies: usize,
    checked: usize,
    found: usize,
    newest: Option<String>,
}

fn evidence(env: &Env, root: &WorkspaceRoot, id: &str) -> Result<Evidence, String> {
    let as_old = root.clone().linked_to(id);
    let mut paths: BTreeSet<String> = BTreeSet::new();
    let mut snapshots = 0;
    let mut newest_id = None;
    if has_snapshots(env, id) {
        let store = SnapshotStore::open(&env.dirs, &as_old).map_err(|e| e.to_string())?;
        let history = store.history().map_err(|e| e.to_string())?;
        snapshots = history.len();
        newest_id = history.last().map(|h| h.id.clone());
        if let Some(newest) = history.iter().rev().find(|h| h.files > 0) {
            let manifest = store.load(&newest.id).map_err(|e| e.to_string())?;
            paths.extend(manifest.entries.iter().map(|e| e.path.as_str().to_owned()));
        }
    }
    let mut copies = 0;
    if has_agent_copies(env, id) {
        let vault = AgentVault::open(&env.dirs, &as_old).map_err(|e| e.to_string())?;
        let list = vault.list(None).map_err(|e| e.to_string())?;
        copies = list.len();
        paths.extend(list.into_iter().map(|s| s.path));
    }
    let mut seen = BTreeSet::new();
    let (mut checked, mut found) = (0, 0);
    for p in &paths {
        if checked >= MAX_CHECKED {
            break;
        }
        let Ok(safe) = SafePath::parse(p) else {
            continue;
        };
        if !seen.insert(safe.key()) {
            continue;
        }
        checked += 1;
        if safe.to_fs_path(root).exists() {
            found += 1;
        }
    }
    Ok(Evidence {
        snapshots,
        copies,
        checked,
        found,
        newest: newest_id,
    })
}

pub fn search(env: &Env, root: &WorkspaceRoot) -> HistorySearch {
    let path_id = root.path_id();
    let linked = root.id() != path_id;
    let mut out = HistorySearch {
        folder: display_path(root.path()),
        path_id: path_id.clone(),
        id: root.id().to_owned(),
        linked,
        own_data: has_data(env, root.id()),
        candidates: Vec::new(),
        not_offered: Vec::new(),
        warnings: Vec::new(),
    };
    if let Some(warning) = shared_warning(env, root) {
        out.warnings.push(warning);
    }
    if linked || out.own_data {
        return out;
    }
    let vault = vault_dir(env);
    let ids: BTreeSet<String> = ids_in(&vault.join("workspaces"), "")
        .into_iter()
        .chain(ids_in(&vault.join("agent"), ""))
        .chain(setup_ids(env))
        .chain(rules_ids(env))
        .filter(|id| *id != path_id && has_data(env, id))
        .collect();
    if ids.len() > MAX_CANDIDATES {
        out.warnings.push(format!(
            "the vault holds {} workspaces — only the first {MAX_CANDIDATES} were looked at",
            ids.len()
        ));
    }
    let here = root.display();
    for id in ids.into_iter().take(MAX_CANDIDATES) {
        let known: Vec<String> = [
            setup_root_of(env, &id),
            crate::recent::resolve(&env.dirs, &id)
                .ok()
                .map(|p| p.display().to_string()),
        ]
        .into_iter()
        .flatten()
        .chain(origin_paths(env, &id))
        .filter(|p| !same_folder_text(p, &here))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
        let refuse = |why: String| NotOffered {
            id: id.clone(),
            why,
        };
        if let Some(alive) = known.iter().find(|p| Path::new(p).is_dir()) {
            out.not_offered.push(refuse(format!(
                "its folder still exists: {}",
                display_path(Path::new(alive))
            )));
            continue;
        }
        if let Some(other) = linked_elsewhere(env, &id, &path_id) {
            out.not_offered.push(refuse(format!(
                "already linked to {}, which still exists",
                display_path(Path::new(&other))
            )));
            continue;
        }
        let ev = match evidence(env, root, &id) {
            Ok(e) => e,
            Err(e) => {
                out.not_offered
                    .push(refuse(format!("its history cannot be read: {e}")));
                continue;
            }
        };
        let (checked, found) = (ev.checked, ev.found);
        let matches = if checked > 0 {
            found > 0 && found * 2 >= checked
        } else {
            known.iter().any(|p| folder_name(p) == folder_name(&here))
        };
        if !matches {
            out.not_offered.push(refuse(if checked > 0 {
                format!("only {found} of its {checked} files are in this folder")
            } else {
                "no file list and no old folder with this name".to_owned()
            }));
            continue;
        }
        let mut c = Candidate {
            old_paths: known.iter().map(|p| display_path(Path::new(p))).collect(),
            snapshots: ev.snapshots,
            agent_copies: ev.copies,
            has_rules: has_rules(env, &id),
            has_setup: has_setup(env, &id),
            checked,
            found,
            old_location_unknown: known.is_empty(),
            known,
            newest_snapshot: ev.newest,
            plan_id: String::new(),
            id,
        };
        c.plan_id = plan_id(&path_id, &c);
        out.candidates.push(c);
    }
    out.candidates.sort_by(|a, b| {
        (b.found * 1000 / b.checked.max(1)).cmp(&(a.found * 1000 / a.checked.max(1)))
    });
    out
}

#[derive(Debug, Clone, Serialize)]
pub struct Linked {
    pub folder: String,
    pub path_id: String,
    pub id: String,
    pub file: String,
    pub warnings: Vec<String>,
}

pub fn link(
    env: &Env,
    root: &WorkspaceRoot,
    id: &str,
    confirm: &str,
    old_folder_gone: bool,
) -> Result<Linked, OpError> {
    let found = search(env, root);
    if found.linked {
        return Err(OpError::new(
            ErrorKind::Refused,
            "this folder is linked already — unlink it first (arkguard workspace unlink)",
        ));
    }
    if found.own_data {
        return Err(OpError::new(
            ErrorKind::Refused,
            "this folder has history of its own — linking would hide it, so it is not done (nothing changed)",
        ));
    }
    let Some(c) = found.candidates.iter().find(|c| c.id == id) else {
        return Err(OpError::new(
            ErrorKind::NotFound,
            "that history is not offered for this folder — run arkguard workspace history and use an id it lists",
        ));
    };
    if c.old_location_unknown && !old_folder_gone {
        return Err(OpError::new(
            ErrorKind::Refused,
            "where this history was is not recorded, so a copy of a folder that still exists cannot be told from a move — check that the old folder exists nowhere (another drive, a backup), then confirm that too: arkguard workspace link <id> --confirm <plan id> --old-folder-gone (nothing changed)",
        ));
    }
    if c.plan_id != confirm {
        return Err(OpError::new(
            ErrorKind::Changed,
            "the confirmation does not match what the search shows now — run arkguard workspace history again and use the id it shows",
        ));
    }
    let path = link_file(env, &found.path_id);
    let record = LinkFile {
        format: LINK_FORMAT,
        path_id: found.path_id.clone(),
        path: root.display(),
        id: id.to_owned(),
        linked_unix_ms: now_unix_ms(),
        old_paths: c.known.clone(),
    };
    let json = serde_json::to_vec_pretty(&record)
        .map_err(|e| OpError::new(ErrorKind::Internal, e.to_string()))?;
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(|e| storage(dir, &e))?;
    }
    write_new(&path, &json).map_err(|e| {
        if e.kind() == std::io::ErrorKind::AlreadyExists {
            OpError::new(
                ErrorKind::Changed,
                "another window linked this folder at the same time — open it again",
            )
        } else {
            storage(&path, &e)
        }
    })?;
    let mut warnings = Vec::new();
    env.audit(
        AuditRecord {
            action: "workspace-link".to_owned(),
            target: Some(found.path_id.clone()),
            input_hash: None,
            policy_hash: None,
            rules: Vec::new(),
            result: "linked".to_owned(),
            detail: Some(format!(
                "uses the history of {id} · {} of {} files found here",
                c.found, c.checked
            )),
        },
        &mut warnings,
    );
    let linked = root.clone().linked_to(id);
    warnings.extend(remember_origin(env, &linked));
    Ok(Linked {
        folder: found.folder,
        path_id: found.path_id,
        id: id.to_owned(),
        file: display_path(&path),
        warnings,
    })
}

#[derive(Debug, Clone, Serialize)]
pub struct UnlinkPlan {
    pub plan_id: String,
    pub folder: String,
    pub path_id: String,
    pub id: String,
    pub file: String,
}

pub fn unlink_plan(env: &Env, root: &WorkspaceRoot) -> Result<UnlinkPlan, OpError> {
    let path_id = root.path_id();
    if root.id() == path_id {
        return Err(OpError::new(
            ErrorKind::NotFound,
            "this folder is not linked to an old location",
        ));
    }
    Ok(UnlinkPlan {
        plan_id: sha256_hex_parts(&[
            b"workspace-unlink",
            path_id.as_bytes(),
            root.id().as_bytes(),
        ])[..PLAN_ID_LEN]
            .to_owned(),
        folder: display_path(root.path()),
        file: display_path(&link_file(env, &path_id)),
        id: root.id().to_owned(),
        path_id,
    })
}

#[derive(Debug, Clone, Serialize)]
pub struct Unlinked {
    pub folder: String,
    pub path_id: String,
    pub previous_id: String,
    pub warnings: Vec<String>,
}

pub fn unlink(env: &Env, root: &WorkspaceRoot, confirm: &str) -> Result<Unlinked, OpError> {
    let plan = unlink_plan(env, root)?;
    if plan.plan_id != confirm {
        return Err(OpError::new(
            ErrorKind::Changed,
            "the confirmation does not match — run arkguard workspace unlink again and use the id it shows",
        ));
    }
    let path = link_file(env, &plan.path_id);
    match read_link(env, &plan.path_id) {
        Ok(Some(link)) if link.id == plan.id => {}
        _ => {
            return Err(OpError::new(
                ErrorKind::Changed,
                "the link changed after the preview — run arkguard workspace unlink again (nothing changed)",
            ));
        }
    }
    std::fs::remove_file(&path).map_err(|e| storage(&path, &e))?;
    let mut warnings = Vec::new();
    env.audit(
        AuditRecord {
            action: "workspace-unlink".to_owned(),
            target: Some(plan.path_id.clone()),
            input_hash: None,
            policy_hash: None,
            rules: Vec::new(),
            result: "unlinked".to_owned(),
            detail: Some(format!("no longer uses the history of {}", plan.id)),
        },
        &mut warnings,
    );
    Ok(Unlinked {
        folder: plan.folder,
        path_id: plan.path_id,
        previous_id: plan.id,
        warnings,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::appdirs::AppDirs;
    use crate::deps::CacheDirs;
    use crate::logs::Channel;
    use crate::ops::tests::{copy_dir, fixtures};
    use crate::ops::{open_workspace, snapshot_create, snapshot_list, snapshot_plan};
    use std::collections::BTreeMap;
    use std::fs;

    struct Moved {
        _home: tempfile::TempDir,
        parent: tempfile::TempDir,
        env: Env,
    }

    fn env_and_folder() -> Moved {
        let home = tempfile::tempdir().unwrap();
        let parent = tempfile::tempdir().unwrap();
        fs::create_dir(parent.path().join("app")).unwrap();
        copy_dir(&fixtures().join("basic-repo"), &parent.path().join("app"));
        let env = Env {
            dirs: AppDirs::under(home.path()),
            channel: Channel::Cli,
            caches: CacheDirs::default(),
        };
        Moved {
            _home: home,
            parent,
            env,
        }
    }

    fn snapshot(env: &Env, root: &WorkspaceRoot) {
        let plan = snapshot_plan(env, root, "before move").unwrap();
        snapshot_create(env, root, "before move", &plan.plan.id).unwrap();
    }

    fn vault_files(env: &Env) -> BTreeMap<PathBuf, Vec<u8>> {
        fn walk(dir: &Path, out: &mut BTreeMap<PathBuf, Vec<u8>>) {
            for e in fs::read_dir(dir).unwrap().map(Result::unwrap) {
                if e.path().is_dir() {
                    walk(&e.path(), out);
                } else {
                    out.insert(e.path(), fs::read(e.path()).unwrap());
                }
            }
        }
        let mut out = BTreeMap::new();
        walk(&env.dirs.vault, &mut out);
        out
    }

    #[test]
    fn sbx_10_a_moved_folder_finds_and_links_its_history_without_changing_it() {
        let m = env_and_folder();
        let (old, new) = (
            m.parent.path().join("app"),
            m.parent.path().join("app-moved"),
        );
        let before = open_workspace(&m.env, &old).unwrap();
        snapshot(&m.env, &before);
        fs::rename(&old, &new).unwrap();
        let moved = open_workspace(&m.env, &new).unwrap();
        assert_ne!(moved.id(), before.id());
        assert!(snapshot_list(&m.env, &moved).unwrap().snapshots.is_empty());
        let vault_before = vault_files(&m.env);
        let found = search(&m.env, &moved);
        assert!(!found.own_data && !found.linked, "{found:?}");
        let c = found
            .candidates
            .iter()
            .find(|c| c.id == before.id())
            .unwrap();
        assert_eq!((c.snapshots, c.found), (1, c.checked));
        assert!(c.checked > 0);
        assert!(c.old_paths.iter().any(|p| p.ends_with("app")), "{c:?}");
        assert_eq!(vault_files(&m.env), vault_before);
        let linked = link(&m.env, &moved, &c.id, &c.plan_id, false).unwrap();
        assert_eq!(linked.id, before.id());
        let again = open_workspace(&m.env, &new).unwrap();
        assert_eq!(again.id(), before.id());
        assert_eq!(snapshot_list(&m.env, &again).unwrap().snapshots.len(), 1);
        let after = vault_files(&m.env);
        assert!(vault_before.iter().all(|(p, b)| after.get(p) == Some(b)));
    }

    #[test]
    fn sbx_10_a_copy_is_not_offered_while_the_old_folder_exists() {
        let m = env_and_folder();
        let old = m.parent.path().join("app");
        let first = open_workspace(&m.env, &old).unwrap();
        snapshot(&m.env, &first);
        let copy = m.parent.path().join("app-copy");
        fs::create_dir(&copy).unwrap();
        copy_dir(&old, &copy);
        let found = search(&m.env, &open_workspace(&m.env, &copy).unwrap());
        assert!(found.candidates.is_empty(), "{found:?}");
        assert!(
            found
                .not_offered
                .iter()
                .any(|n| n.id == first.id() && n.why.contains("still exists")),
            "{found:?}"
        );
    }

    #[test]
    fn sbx_10_an_unrelated_folder_is_not_offered() {
        let m = env_and_folder();
        let old = m.parent.path().join("app");
        let first = open_workspace(&m.env, &old).unwrap();
        snapshot(&m.env, &first);
        fs::rename(&old, m.parent.path().join("gone")).unwrap();
        fs::rename(m.parent.path().join("gone"), m.parent.path().join("gone2")).unwrap();
        let other = m.parent.path().join("other");
        fs::create_dir(&other).unwrap();
        fs::write(other.join("notes.txt"), "x").unwrap();
        fs::remove_dir_all(m.parent.path().join("gone2")).unwrap();
        let found = search(&m.env, &open_workspace(&m.env, &other).unwrap());
        assert!(found.candidates.is_empty(), "{found:?}");
        assert!(
            found
                .not_offered
                .iter()
                .any(|n| n.why.contains("are in this folder"))
        );
    }

    #[test]
    fn sbx_10_a_wrong_confirmation_or_a_folder_with_its_own_history_is_refused() {
        let m = env_and_folder();
        let (old, new) = (m.parent.path().join("app"), m.parent.path().join("app2"));
        let first = open_workspace(&m.env, &old).unwrap();
        snapshot(&m.env, &first);
        fs::rename(&old, &new).unwrap();
        let moved = open_workspace(&m.env, &new).unwrap();
        let c = search(&m.env, &moved).candidates.remove(0);
        assert_eq!(
            link(&m.env, &moved, &c.id, "0000000000000000", false)
                .unwrap_err()
                .kind,
            ErrorKind::Changed
        );
        assert_eq!(
            link(&m.env, &moved, "0123456789abcdef", &c.plan_id, false)
                .unwrap_err()
                .kind,
            ErrorKind::NotFound
        );
        snapshot(&m.env, &moved);
        let found = search(&m.env, &moved);
        assert!(found.own_data && found.candidates.is_empty());
        assert_eq!(
            link(&m.env, &moved, &c.id, &c.plan_id, false)
                .unwrap_err()
                .kind,
            ErrorKind::Refused
        );
        assert!(!link_file(&m.env, &moved.path_id()).exists());
    }

    #[test]
    fn sbx_10_a_damaged_link_is_refused_not_skipped() {
        let m = env_and_folder();
        let folder = m.parent.path().join("app");
        let root = open_workspace(&m.env, &folder).unwrap();
        let file = link_file(&m.env, &root.path_id());
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        for bad in [
            "{broken".to_owned(),
            format!(
                r#"{{"format":1,"path_id":"{}","path":"C:\\elsewhere","id":"0123456789abcdef","linked_unix_ms":1}}"#,
                root.path_id()
            ),
            serde_json::to_string(&LinkFile {
                format: 1,
                path_id: root.path_id(),
                path: root.display(),
                id: root.path_id(),
                linked_unix_ms: 1,
                old_paths: Vec::new(),
            })
            .unwrap(),
        ] {
            fs::write(&file, bad).unwrap();
            let err = open_workspace(&m.env, &folder).unwrap_err();
            assert_eq!(err.kind, ErrorKind::Storage, "{}", err.message);
            assert!(err.message.contains("cannot be used"), "{}", err.message);
        }
        fs::remove_file(&file).unwrap();
        assert!(open_workspace(&m.env, &folder).is_ok());
    }

    #[test]
    fn sbx_10_unlink_removes_only_the_link_and_the_history_can_be_found_again() {
        let m = env_and_folder();
        let (old, new) = (m.parent.path().join("app"), m.parent.path().join("app3"));
        let first = open_workspace(&m.env, &old).unwrap();
        snapshot(&m.env, &first);
        fs::rename(&old, &new).unwrap();
        let moved = open_workspace(&m.env, &new).unwrap();
        assert_eq!(
            unlink_plan(&m.env, &moved).unwrap_err().kind,
            ErrorKind::NotFound
        );
        let c = search(&m.env, &moved).candidates.remove(0);
        link(&m.env, &moved, &c.id, &c.plan_id, false).unwrap();
        let linked = open_workspace(&m.env, &new).unwrap();
        let vault_before = vault_files(&m.env);
        let plan = unlink_plan(&m.env, &linked).unwrap();
        assert_eq!(
            unlink(&m.env, &linked, "0000000000000000")
                .unwrap_err()
                .kind,
            ErrorKind::Changed
        );
        unlink(&m.env, &linked, &plan.plan_id).unwrap();
        let back = open_workspace(&m.env, &new).unwrap();
        assert_eq!(back.id(), back.path_id());
        assert_eq!(vault_files(&m.env), vault_before);
        assert!(
            search(&m.env, &back)
                .candidates
                .iter()
                .any(|x| x.id == first.id())
        );
    }

    #[test]
    fn sbx_10_an_unknown_old_location_needs_the_old_folder_gone_confirmation() {
        let m = env_and_folder();
        let (old, new) = (m.parent.path().join("app"), m.parent.path().join("app5"));
        let first = open_workspace(&m.env, &old).unwrap();
        snapshot(&m.env, &first);
        let origin = origin_file(&m.env, first.id());
        fs::rename(&origin, origin.with_extension("aside")).unwrap();
        fs::rename(&old, &new).unwrap();
        let moved = open_workspace(&m.env, &new).unwrap();
        let c = search(&m.env, &moved)
            .candidates
            .into_iter()
            .find(|c| c.id == first.id())
            .unwrap();
        assert!(c.old_location_unknown, "{c:?}");
        let err = link(&m.env, &moved, &c.id, &c.plan_id, false).unwrap_err();
        assert_eq!(err.kind, ErrorKind::Refused, "{}", err.message);
        assert!(err.message.contains("--old-folder-gone"), "{}", err.message);
        assert!(!link_file(&m.env, &moved.path_id()).exists());
        let linked = link(&m.env, &moved, &c.id, &c.plan_id, true).unwrap();
        assert_eq!(linked.id, first.id());
        fs::create_dir(&old).unwrap();
        let old_root = open_workspace(&m.env, &old).unwrap();
        let again = open_workspace(&m.env, &new).unwrap();
        for root in [&again, &old_root] {
            let plan = snapshot_plan(&m.env, root, "x").unwrap();
            let err = snapshot_create(&m.env, root, "x", &plan.plan.id).unwrap_err();
            assert_eq!(err.kind, ErrorKind::Refused, "{}", err.message);
        }
    }

    #[test]
    fn sbx_10_unlink_after_the_link_changed_is_refused() {
        let m = env_and_folder();
        let (old, new) = (m.parent.path().join("app"), m.parent.path().join("app6"));
        let first = open_workspace(&m.env, &old).unwrap();
        snapshot(&m.env, &first);
        fs::rename(&old, &new).unwrap();
        let moved = open_workspace(&m.env, &new).unwrap();
        let c = search(&m.env, &moved).candidates.remove(0);
        link(&m.env, &moved, &c.id, &c.plan_id, false).unwrap();
        let linked = open_workspace(&m.env, &new).unwrap();
        let plan = unlink_plan(&m.env, &linked).unwrap();
        let file = link_file(&m.env, &linked.path_id());
        let other = serde_json::to_vec_pretty(&LinkFile {
            format: LINK_FORMAT,
            path_id: linked.path_id(),
            path: linked.display(),
            id: "0123456789abcdef".to_owned(),
            linked_unix_ms: 1,
            old_paths: Vec::new(),
        })
        .unwrap();
        fs::write(&file, &other).unwrap();
        let err = unlink(&m.env, &linked, &plan.plan_id).unwrap_err();
        assert_eq!(err.kind, ErrorKind::Changed, "{}", err.message);
        assert_eq!(fs::read(&file).unwrap(), other);
    }

    #[test]
    fn sbx_10_the_old_folder_back_again_is_warned_about() {
        let m = env_and_folder();
        let (old, new) = (m.parent.path().join("app"), m.parent.path().join("app4"));
        let first = open_workspace(&m.env, &old).unwrap();
        snapshot(&m.env, &first);
        crate::recent::add(&m.env.dirs, &first);
        fs::rename(&old, &new).unwrap();
        let moved = open_workspace(&m.env, &new).unwrap();
        let c = search(&m.env, &moved).candidates.remove(0);
        link(&m.env, &moved, &c.id, &c.plan_id, false).unwrap();
        fs::create_dir(&old).unwrap();
        let again = open_workspace(&m.env, &new).unwrap();
        let found = search(&m.env, &again);
        assert!(
            found
                .warnings
                .iter()
                .any(|w| w.contains("uses the same history")),
            "{found:?}"
        );
        let plan = snapshot_plan(&m.env, &again, "x").unwrap();
        let err = snapshot_create(&m.env, &again, "x", &plan.plan.id).unwrap_err();
        assert_eq!(err.kind, ErrorKind::Refused, "{}", err.message);
        let old_root = open_workspace(&m.env, &old).unwrap();
        let plan = snapshot_plan(&m.env, &old_root, "x").unwrap();
        let err_old = snapshot_create(&m.env, &old_root, "x", &plan.plan.id).unwrap_err();
        assert_eq!(err_old.kind, ErrorKind::Refused);
        assert!(
            err.message.contains("unlink in this folder"),
            "{}",
            err.message
        );
        assert!(
            err_old.message.contains("unlink in") && !err_old.message.contains("in this folder"),
            "{}",
            err_old.message
        );
        let un = unlink_plan(&m.env, &again).unwrap();
        unlink(&m.env, &again, &un.plan_id).unwrap();
        let fresh = open_workspace(&m.env, &new).unwrap();
        assert!(refuse_if_shared(&m.env, &fresh).is_ok());
    }
}
