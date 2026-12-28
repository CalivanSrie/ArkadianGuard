use crate::digest::sha256_hex;
use crate::fsutil::{now_unix_ms, write_atomic};
use crate::logs::AuditRecord;
use crate::ops::{Env, ErrorKind, OpError};
use crate::paths::{SafePath, WorkspaceRoot};
use crate::secrets::SecretRules;
use crate::snapshot::{self, SnapshotLimits, workspace_id};
use gitstore::Store;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::{Mutex, MutexGuard, PoisonError};

mod gitstore;

const MAX_POINTS: usize = 200;
const MAX_LISTED: usize = 50;
const MAX_PROMPT_CHARS: usize = 72;
const PLAN_ID_LEN: usize = 16;
const DAILY_FILE: &str = "arkguard-daily.txt";
const BUSY_FILE: &str = "arkguard-busy.lock";
const NOT_KEPT_PREFIX: &str = "Not-kept: ";

static BUSY: Mutex<()> = Mutex::new(());

fn busy() -> MutexGuard<'static, ()> {
    BUSY.lock().unwrap_or_else(PoisonError::into_inner)
}

struct Held {
    _file: std::fs::File,
}

fn hold(repo: &Store) -> Result<Held, OpError> {
    let path = repo.dir.join(BUSY_FILE);
    let file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(&path)
        .map_err(|e| err(ErrorKind::Storage, format!("{}: {e}", path.display())))?;
    file.lock()
        .map_err(|e| err(ErrorKind::Storage, format!("{}: {e}", path.display())))?;
    Ok(Held { _file: file })
}

pub struct RunGuard {
    _file: std::fs::File,
}

fn running_path(env: &Env, root: &WorkspaceRoot) -> PathBuf {
    env.dirs
        .state
        .join("history-running")
        .join(format!("{}.lock", workspace_id(root)))
}

fn open_running(env: &Env, root: &WorkspaceRoot) -> Result<std::fs::File, OpError> {
    let path = running_path(env, root);
    let storage = |e: std::io::Error| err(ErrorKind::Storage, format!("{}: {e}", path.display()));
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(storage)?;
    }
    std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(&path)
        .map_err(storage)
}

pub fn running(env: &Env, root: &WorkspaceRoot) -> Result<RunGuard, OpError> {
    let file = open_running(env, root)?;
    file.lock_shared().map_err(|e| {
        err(
            ErrorKind::Storage,
            format!("{}: {e}", running_path(env, root).display()),
        )
    })?;
    Ok(RunGuard { _file: file })
}

fn claim_runs(env: &Env, root: &WorkspaceRoot) -> Option<std::fs::File> {
    let file = open_running(env, root).ok()?;
    file.try_lock().ok()?;
    Some(file)
}

fn fold(path: &str) -> String {
    path.chars().flat_map(char::to_uppercase).collect()
}

fn keepable(rules: &SecretRules, path: &str) -> bool {
    let parts: Vec<&str> = path.split(['/', '\\']).collect();
    let names: Vec<String> = rules
        .secret_dirs()
        .iter()
        .chain(rules.dependency_dirs())
        .map(|d| d.to_ascii_lowercase())
        .collect();
    let short_name = |c: &str| {
        c.char_indices()
            .any(|(i, ch)| ch == '~' && c[i + 1..].starts_with(|n: char| n.is_ascii_digit()))
    };
    let odd_end = |c: &str| c.ends_with('.') || c.ends_with(' ');
    if parts
        .iter()
        .any(|c| names.contains(&c.to_ascii_lowercase()) || short_name(c) || odd_end(c))
    {
        return false;
    }
    parts
        .last()
        .is_some_and(|name| rules.classify_name(name).is_none())
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    pub enabled: bool,
    pub asked: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reason {
    Daily { date: String },
    BeforeChat { prompt: String },
    AfterChat,
    BeforeRun,
    AfterRun,
    BeforeRestore { point: String },
    Manual { message: String },
    BeforeEdit { path: String },
    BeforeFileChange { what: String },
    BeforeTerminal,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum FileState {
    Added,
    Modified,
    Deleted,
    NoLongerKept,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FileChange {
    pub path: String,
    pub state: FileState,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Changes {
    pub settings: Settings,
    pub point: Option<Point>,
    pub files: Vec<FileChange>,
    pub not_kept: usize,
    pub own_git: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Point {
    pub id: String,
    pub time_ms: u64,
    pub subject: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HistoryView {
    pub settings: Settings,
    pub problem: Option<String>,
    pub points: Vec<Point>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RestorePlan {
    pub plan_id: String,
    pub point: Point,
    pub write: Vec<String>,
    pub remove: Vec<String>,
    pub untouched: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RestoreDone {
    pub written: usize,
    pub removed: usize,
    pub failed: Vec<String>,
    pub before: Option<Point>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Last {
    files: BTreeMap<String, String>,
}

fn err(kind: ErrorKind, message: impl Into<String>) -> OpError {
    OpError::new(kind, message.into())
}

fn settings_path(env: &Env, wid: &str) -> PathBuf {
    env.dirs
        .config
        .join("local-history")
        .join(format!("{wid}.json"))
}

fn repo_dir(env: &Env, wid: &str) -> PathBuf {
    env.dirs.state.join("history").join(wid)
}

pub fn settings(env: &Env, root: &WorkspaceRoot) -> Settings {
    match std::fs::read(settings_path(env, &workspace_id(root))) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Settings::default(),
        Ok(bytes) => serde_json::from_slice(&bytes).unwrap_or(Settings {
            enabled: false,
            asked: true,
        }),
        Err(_) => Settings {
            enabled: false,
            asked: true,
        },
    }
}

pub fn set_enabled(env: &Env, root: &WorkspaceRoot, enabled: bool) -> Result<Settings, OpError> {
    let wid = workspace_id(root);
    let path = settings_path(env, &wid);
    let storage = |e: String| err(ErrorKind::Storage, format!("{}: {e}", path.display()));
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(|e| storage(e.to_string()))?;
    }
    let value = Settings {
        enabled,
        asked: true,
    };
    let bytes = serde_json::to_vec_pretty(&value).map_err(|e| storage(e.to_string()))?;
    write_atomic(&path, &bytes).map_err(|e| storage(e.to_string()))?;
    let mut warnings = Vec::new();
    env.audit(
        AuditRecord {
            action: "local-history".to_owned(),
            target: Some(wid),
            result: if enabled { "on" } else { "off" }.to_owned(),
            ..AuditRecord::default()
        },
        &mut warnings,
    );
    Ok(value)
}

fn open_store(env: &Env, root: &WorkspaceRoot) -> Result<Store, OpError> {
    let dir = repo_dir(env, &workspace_id(root));
    std::fs::create_dir_all(&dir)
        .map_err(|e| err(ErrorKind::Storage, format!("{}: {e}", dir.display())))?;
    arkguard_winsec::restrict_to_owner(&dir).map_err(|e| {
        err(
            ErrorKind::Storage,
            format!("the history folder could not be made private ({e})"),
        )
    })?;
    Store::open(dir)
}

fn redacted_prompt(rules: &SecretRules, prompt: &str) -> String {
    let one_line: String = prompt.split_whitespace().collect::<Vec<_>>().join(" ");
    let scan = rules.scan_prose(&one_line);
    let text = crate::redact::redact_scan(&one_line, &scan, &mut Default::default()).text;
    if text.chars().count() > MAX_PROMPT_CHARS {
        text.chars().take(MAX_PROMPT_CHARS).collect::<String>() + "…"
    } else {
        text
    }
}

fn subject(rules: &SecretRules, reason: &Reason, changed: usize) -> String {
    match reason {
        Reason::Daily { date } => format!("Daily: first open of {date}"),
        Reason::BeforeChat { prompt } => {
            format!("Before Claude Code: \"{}\"", redacted_prompt(rules, prompt))
        }
        Reason::AfterChat => format!("After Claude Code: {changed} file(s) changed"),
        Reason::BeforeRun => "Before a Claude Code session".to_owned(),
        Reason::AfterRun => format!("After a Claude Code session: {changed} file(s) changed"),
        Reason::BeforeRestore { point } => format!("Before restoring: {point}"),
        Reason::BeforeEdit { path } => format!("Before editing {path}"),
        Reason::BeforeFileChange { what } => format!("Before {what}"),
        Reason::BeforeTerminal => "Before a terminal command".to_owned(),
        Reason::Manual { message } => {
            format!("Saved by you: \"{}\"", redacted_prompt(rules, message))
        }
    }
}

fn listed(title: &str, paths: &[String]) -> String {
    if paths.is_empty() {
        return String::new();
    }
    let mut s = format!("{title} ({}):\n", paths.len());
    for p in paths.iter().take(MAX_LISTED) {
        s.push_str("  ");
        s.push_str(p);
        s.push('\n');
    }
    if paths.len() > MAX_LISTED {
        s.push_str(&format!("  … and {} more\n", paths.len() - MAX_LISTED));
    }
    s
}

fn last_path(repo: &Store) -> PathBuf {
    repo.dir.join("arkguard-last.json")
}

fn read_last(repo: &Store) -> Last {
    std::fs::read(last_path(repo))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

pub fn checkpoint(
    env: &Env,
    root: &WorkspaceRoot,
    reason: &Reason,
) -> Result<Option<Point>, OpError> {
    let _busy = busy();
    if !settings(env, root).enabled {
        return Ok(None);
    }
    let _held = hold(&open_store(env, root)?)?;
    save(env, root, reason)
}

pub fn daily(env: &Env, root: &WorkspaceRoot, date: &str) -> Result<Option<Point>, OpError> {
    if !crate::dates::is_date(date) {
        return Err(err(ErrorKind::Input, "not a date (YYYY-MM-DD)"));
    }
    let _busy = busy();
    if !settings(env, root).enabled {
        return Ok(None);
    }
    let repo = open_store(env, root)?;
    let _held = hold(&repo)?;
    let marker = repo.dir.join(DAILY_FILE);
    if std::fs::read_to_string(&marker).is_ok_and(|d| d.trim() == date) {
        return Ok(None);
    }
    let point = save(
        env,
        root,
        &Reason::Daily {
            date: date.to_owned(),
        },
    )?;
    write_atomic(&marker, date.as_bytes())
        .map_err(|e| err(ErrorKind::Storage, format!("{}: {e}", marker.display())))?;
    Ok(point)
}

fn save(env: &Env, root: &WorkspaceRoot, reason: &Reason) -> Result<Option<Point>, OpError> {
    if !settings(env, root).enabled {
        return Ok(None);
    }
    let rules = SecretRules::builtin().map_err(|e| err(ErrorKind::Internal, e.to_string()))?;
    let repo = open_store(env, root)?;
    let mut blobs: Vec<(String, String)> = Vec::new();
    let captured = snapshot::capture(root, rules, &SnapshotLimits::default(), |path, bytes, _| {
        let id = repo
            .put("blob", bytes)
            .map_err(|e| snapshot::SnapshotError::Io { detail: e.message })?;
        blobs.push((path.as_str().to_owned(), id));
        Ok(())
    })?;
    if captured.truncated {
        return Err(err(
            ErrorKind::Refused,
            "the project has more files than local history can read in one go, so no point was saved",
        ));
    }
    let now: BTreeMap<String, String> = captured
        .entries
        .iter()
        .map(|(p, (hash, _))| (p.as_str().to_owned(), hash.clone()))
        .collect();
    let last = read_last(&repo);
    let parent = repo.head()?;
    let added: Vec<String> = now
        .keys()
        .filter(|p| !last.files.contains_key(*p))
        .cloned()
        .collect();
    let modified: Vec<String> = now
        .iter()
        .filter(|(p, h)| last.files.get(*p).is_some_and(|old| old != *h))
        .map(|(p, _)| p.clone())
        .collect();
    let removed: Vec<String> = last
        .files
        .keys()
        .filter(|p| !now.contains_key(*p))
        .cloned()
        .collect();
    let changed = added.len() + modified.len() + removed.len();
    if parent.is_some() && changed == 0 {
        return Ok(None);
    }
    let title = subject(rules, reason, changed);
    let body = format!(
        "{title}\n\n{}{}{}Not kept: {} file(s) (secrets, sensitive names, unreadable or too large)\n\n{}",
        listed("Added", &added),
        listed("Changed", &modified),
        listed("Removed", &removed),
        captured.excluded.len(),
        captured
            .excluded
            .iter()
            .map(|x| format!("{NOT_KEPT_PREFIX}{}\n", x.path))
            .collect::<String>()
    );
    let tree = repo.write_tree(&blobs)?;
    let id = repo.commit(&tree, parent.as_deref(), now_unix_ms() / 1000, &body)?;
    repo.set_head(&id)?;
    let saved = serde_json::to_vec(&Last { files: now })
        .map_err(|e| err(ErrorKind::Internal, e.to_string()))?;
    write_atomic(&last_path(&repo), &saved).map_err(|e| {
        err(
            ErrorKind::Storage,
            format!("{}: {e}", last_path(&repo).display()),
        )
    })?;
    let point = points(&repo, 1)?.into_iter().next();
    let mut warnings = Vec::new();
    env.audit(
        AuditRecord {
            action: "local-history-save".to_owned(),
            target: Some(workspace_id(root)),
            input_hash: point.as_ref().map(|p| p.id.clone()),
            result: "saved".to_owned(),
            detail: point.as_ref().map(|p| p.subject.clone()),
            ..AuditRecord::default()
        },
        &mut warnings,
    );
    Ok(point)
}

pub const MAX_MESSAGE_CHARS: usize = 500;
const DIFF_BUDGET_BYTES: usize = 64 * 1024 * 1024;

pub fn save_point(
    env: &Env,
    root: &WorkspaceRoot,
    message: &str,
) -> Result<Option<Point>, OpError> {
    let message = message.trim();
    if message.is_empty() || message.chars().count() > MAX_MESSAGE_CHARS {
        return Err(err(
            ErrorKind::Input,
            format!("write a short message (1 to {MAX_MESSAGE_CHARS} characters) for the point"),
        ));
    }
    if !settings(env, root).enabled {
        return Err(err(
            ErrorKind::Refused,
            "local history is off for this project — turn it on first",
        ));
    }
    checkpoint(
        env,
        root,
        &Reason::Manual {
            message: message.to_owned(),
        },
    )
}

struct Compared {
    head: Option<gitstore::Commit>,
    then: BTreeMap<String, String>,
    files: Vec<FileChange>,
    not_kept: usize,
}

fn compare(root: &WorkspaceRoot, repo: &Store) -> Result<Compared, OpError> {
    let rules = SecretRules::builtin().map_err(|e| err(ErrorKind::Internal, e.to_string()))?;
    let head = match repo.head()? {
        Some(id) => Some(repo.read_commit(&id)?),
        None => None,
    };
    let then = match &head {
        Some(c) => repo.files(&c.tree)?,
        None => BTreeMap::new(),
    };
    let mut now: BTreeMap<String, String> = BTreeMap::new();
    let captured = snapshot::capture(root, rules, &SnapshotLimits::default(), |path, bytes, _| {
        now.insert(path.as_str().to_owned(), gitstore::blob_id(bytes));
        Ok(())
    })?;
    if captured.truncated {
        return Err(err(
            ErrorKind::Refused,
            "the project has more files than local history can read in one go",
        ));
    }
    let excluded: BTreeSet<&str> = captured.excluded.iter().map(|x| x.path.as_str()).collect();
    let mut files = Vec::new();
    for (path, id) in &now {
        match then.get(path) {
            None => files.push(FileChange {
                path: path.clone(),
                state: FileState::Added,
            }),
            Some(old) if old != id => files.push(FileChange {
                path: path.clone(),
                state: FileState::Modified,
            }),
            Some(_) => {}
        }
    }
    for path in then.keys().filter(|p| !now.contains_key(*p)) {
        files.push(FileChange {
            path: path.clone(),
            state: if excluded.contains(path.as_str()) {
                FileState::NoLongerKept
            } else {
                FileState::Deleted
            },
        });
    }
    files.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(Compared {
        head,
        then,
        files,
        not_kept: captured.excluded.len(),
    })
}

pub fn changes(env: &Env, root: &WorkspaceRoot) -> Result<Changes, OpError> {
    let settings = settings(env, root);
    let own_git = std::fs::symlink_metadata(root.path().join(".git")).is_ok();
    let mut out = Changes {
        settings,
        point: None,
        files: Vec::new(),
        not_kept: 0,
        own_git,
    };
    if !settings.enabled {
        return Ok(out);
    }
    let repo = open_store(env, root)?;
    let compared = compare(root, &repo)?;
    out.point = compared.head.map(as_point);
    out.files = compared.files;
    out.not_kept = compared.not_kept;
    Ok(out)
}

pub fn diff(
    env: &Env,
    root: &WorkspaceRoot,
    only: Option<&str>,
) -> Result<crate::view::DiffView, OpError> {
    use crate::changes::{ChangeKind, ChangeSource, Content, bytes_content};
    if !settings(env, root).enabled {
        return Err(err(
            ErrorKind::Refused,
            "local history is off for this project",
        ));
    }
    let rules = SecretRules::builtin().map_err(|e| err(ErrorKind::Internal, e.to_string()))?;
    let repo = open_store(env, root)?;
    let compared = compare(root, &repo)?;
    let mut items = Vec::new();
    let mut budget: usize = DIFF_BUDGET_BYTES;
    for change in &compared.files {
        if only.is_some_and(|p| p != change.path) {
            continue;
        }
        let Ok(safe) = SafePath::parse(&change.path) else {
            continue;
        };
        let old = match compared.then.get(&change.path) {
            Some(_) if !keepable(rules, &change.path) => Content::Withheld {
                reason: "this path is private or sensitive under today's rules, so its old content is not shown".to_owned(),
            },
            Some(_) if budget == 0 => Content::Unavailable {
                reason: "over the display budget for one view — open this file alone".to_owned(),
            },
            Some(id) => {
                let bytes = repo.get(id, "blob")?;
                budget = budget.saturating_sub(bytes.len());
                bytes_content(bytes)
            }
            None => Content::Absent,
        };
        let mut current = || {
            if budget == 0 {
                return Content::Unavailable {
                    reason: "over the display budget for one view — open this file alone"
                        .to_owned(),
                };
            }
            match crate::workspace::read_file_bounded(
                root,
                &safe,
                SnapshotLimits::default().per_file_max,
            ) {
                Ok(bytes) => {
                    budget = budget.saturating_sub(bytes.len());
                    bytes_content(bytes)
                }
                Err(e) => Content::Unavailable {
                    reason: format!("unreadable now: {e:?}"),
                },
            }
        };
        let (kind, new) = match change.state {
            FileState::Added => (ChangeKind::Added, current()),
            FileState::Modified => (ChangeKind::Modified, current()),
            FileState::Deleted => (ChangeKind::Deleted, Content::Absent),
            FileState::NoLongerKept => (
                ChangeKind::Modified,
                Content::Withheld {
                    reason: "this file is not kept now (for example it holds a secret), so its content is not shown".to_owned(),
                },
            ),
        };
        items.push((safe, kind, old, new));
    }
    let point = compared.head.map(|c| c.id).unwrap_or_default();
    Ok(crate::view::plain_diff(
        ChangeSource::LocalHistory { point },
        items,
        rules,
    ))
}

fn as_point(c: gitstore::Commit) -> Point {
    Point {
        subject: c.message.lines().next().unwrap_or_default().to_owned(),
        id: c.id,
        time_ms: c.secs * 1000,
    }
}

fn points(repo: &Store, max: usize) -> Result<Vec<Point>, OpError> {
    Ok(repo.commits(max)?.into_iter().map(as_point).collect())
}

pub fn view(env: &Env, root: &WorkspaceRoot) -> HistoryView {
    let mut view = HistoryView {
        settings: settings(env, root),
        problem: None,
        points: Vec::new(),
    };
    if repo_dir(env, &workspace_id(root)).join("HEAD").is_file() {
        match open_store(env, root).and_then(|r| points(&r, MAX_POINTS)) {
            Ok(p) => view.points = p,
            Err(e) => view.problem = Some(e.message),
        }
    }
    view
}

fn check_id(id: &str) -> Result<(), OpError> {
    if gitstore::is_id(id) {
        Ok(())
    } else {
        Err(err(ErrorKind::Input, "not a history point"))
    }
}

struct Planned {
    plan: RestorePlan,
    files: Vec<(SafePath, Vec<u8>)>,
    remove: Vec<SafePath>,
}

fn plan(env: &Env, root: &WorkspaceRoot, id: &str, only: Option<&str>) -> Result<Planned, OpError> {
    check_id(id)?;
    if let Some(path) = only {
        SafePath::parse(path).map_err(|_| err(ErrorKind::Input, "not a path in the project"))?;
    }
    if !settings(env, root).enabled {
        return Err(err(
            ErrorKind::Refused,
            "local history is off for this project",
        ));
    }
    let rules = SecretRules::builtin().map_err(|e| err(ErrorKind::Internal, e.to_string()))?;
    let repo = open_store(env, root)?;
    let commit = repo
        .commits(MAX_POINTS)?
        .into_iter()
        .find(|c| c.id == id)
        .ok_or_else(|| err(ErrorKind::NotFound, "this history point was not found"))?;
    let target = repo.files(&commit.tree)?;
    let left_out: BTreeSet<String> = commit
        .message
        .lines()
        .filter_map(|l| l.strip_prefix(NOT_KEPT_PREFIX))
        .map(str::to_owned)
        .collect();
    let point = as_point(commit);
    let current = snapshot::read_current(root, rules, &SnapshotLimits::default())?;
    if current.truncated {
        return Err(err(
            ErrorKind::Refused,
            "the project has more files than local history can read in one go, so it cannot be restored safely",
        ));
    }
    let kept: BTreeMap<String, String> = current
        .entries
        .iter()
        .map(|(p, (h, _))| (p.as_str().to_owned(), h.clone()))
        .collect();
    let not_kept: BTreeSet<String> = current.excluded.iter().map(|e| e.path.clone()).collect();
    let mut folded: BTreeMap<String, usize> = BTreeMap::new();
    for p in target.keys() {
        *folded.entry(fold(p)).or_default() += 1;
    }
    let mut files = Vec::new();
    let mut untouched = Vec::new();
    for (path, oid) in &target {
        if only.is_some_and(|o| o != path) {
            continue;
        }
        let twins = folded.get(&fold(path)).copied().unwrap_or(0);
        let safe = SafePath::parse(path)
            .ok()
            .filter(|safe| twins == 1 && keepable(rules, path) && keepable(rules, safe.as_str()));
        let Some(safe) = safe else {
            untouched.push(path.clone());
            continue;
        };
        if not_kept.contains(path) {
            untouched.push(path.clone());
            continue;
        }
        let bytes = repo.get(oid, "blob")?;
        match kept.get(path) {
            Some(hash) if *hash == sha256_hex(&bytes) => continue,
            Some(_) => {}
            None if std::fs::symlink_metadata(safe.to_fs_path(root)).is_ok() => {
                untouched.push(path.clone());
                continue;
            }
            None => {}
        }
        files.push((safe, bytes));
    }
    let mut remove = Vec::new();
    for path in kept.keys() {
        if only.is_some_and(|o| o != path) {
            continue;
        }
        if target.contains_key(path) || left_out.contains(path) || folded.contains_key(&fold(path))
        {
            continue;
        }
        if let Ok(safe) = SafePath::parse(path) {
            remove.push(safe);
        }
    }
    let write: Vec<String> = files.iter().map(|(p, _)| p.as_str().to_owned()).collect();
    let removed: Vec<String> = remove.iter().map(|p| p.as_str().to_owned()).collect();
    let plan_id = sha256_hex(
        format!(
            "{}\n{only:?}\n{write:?}\n{removed:?}\n{untouched:?}",
            point.id
        )
        .as_bytes(),
    )[..PLAN_ID_LEN]
        .to_owned();
    Ok(Planned {
        plan: RestorePlan {
            plan_id,
            point,
            write,
            remove: removed,
            untouched,
        },
        files,
        remove,
    })
}

pub fn restore_plan(env: &Env, root: &WorkspaceRoot, id: &str) -> Result<RestorePlan, OpError> {
    Ok(plan(env, root, id, None)?.plan)
}

pub fn restore_plan_for(
    env: &Env,
    root: &WorkspaceRoot,
    id: &str,
    only: Option<&str>,
) -> Result<RestorePlan, OpError> {
    Ok(plan(env, root, id, only)?.plan)
}

pub fn restore(
    env: &Env,
    root: &WorkspaceRoot,
    id: &str,
    plan_id: &str,
) -> Result<RestoreDone, OpError> {
    restore_when(env, root, id, None, plan_id, || Ok(()))
}

pub fn restore_when(
    env: &Env,
    root: &WorkspaceRoot,
    id: &str,
    only: Option<&str>,
    plan_id: &str,
    ready: impl FnOnce() -> Result<(), OpError>,
) -> Result<RestoreDone, OpError> {
    check_id(id)?;
    let _busy = busy();
    if !settings(env, root).enabled {
        return Err(err(
            ErrorKind::Refused,
            "local history is off for this project",
        ));
    }
    let repo = open_store(env, root)?;
    let _held = hold(&repo)?;
    let Some(_runs) = claim_runs(env, root) else {
        return Err(err(
            ErrorKind::Refused,
            "Claude Code started with arkguard run claude is still working in this project — wait until it ends, then restore",
        ));
    };
    ready()?;
    let planned = plan(env, root, id, only)?;
    if planned.plan.plan_id != plan_id {
        return Err(err(
            ErrorKind::Changed,
            "the files changed after the preview — look at it again",
        ));
    }
    let before = save(
        env,
        root,
        &Reason::BeforeRestore {
            point: planned.plan.point.subject.clone(),
        },
    )?;
    let mut failed = Vec::new();
    let mut removed = 0;
    for path in &planned.remove {
        match snapshot::delete_workspace_file(root, path) {
            Ok(()) => removed += 1,
            Err(e) => failed.push(format!("{}: {e}", path.as_str())),
        }
    }
    let mut written = 0;
    for (path, bytes) in &planned.files {
        match snapshot::write_workspace_file(root, path, bytes)
            .and_then(|()| snapshot::verify_written(root, path, &sha256_hex(bytes)))
        {
            Ok(()) => written += 1,
            Err(e) => failed.push(format!("{}: {e}", path.as_str())),
        }
    }
    let mut warnings = Vec::new();
    env.audit(
        AuditRecord {
            action: "local-history-restore".to_owned(),
            target: Some(workspace_id(root)),
            input_hash: Some(planned.plan.point.id.clone()),
            result: if failed.is_empty() {
                "restored"
            } else {
                "incomplete"
            }
            .to_owned(),
            detail: Some(format!(
                "written={written} removed={removed} failed={}",
                failed.len()
            )),
            ..AuditRecord::default()
        },
        &mut warnings,
    );
    Ok(RestoreDone {
        written,
        removed,
        failed,
        before,
    })
}

#[cfg(test)]
mod tests {
    use super::gitstore::BRANCH;
    use super::*;
    use std::fs;

    fn setup() -> crate::ops::tests::Setup {
        crate::ops::tests::setup()
    }

    fn store(s: &crate::ops::tests::Setup) -> Store {
        open_store(&s.env, &s.root).unwrap()
    }

    fn read(s: &crate::ops::tests::Setup, rel: &str) -> String {
        fs::read_to_string(s.root.path().join(rel)).unwrap()
    }

    #[test]
    fn his_1_nothing_is_kept_until_the_user_turns_it_on() {
        let s = setup();
        assert_eq!(settings(&s.env, &s.root), Settings::default());
        assert_eq!(
            checkpoint(&s.env, &s.root, &Reason::BeforeRun).unwrap(),
            None
        );
        assert!(!repo_dir(&s.env, &workspace_id(&s.root)).exists());
        set_enabled(&s.env, &s.root, false).unwrap();
        let asked = settings(&s.env, &s.root);
        assert!(asked.asked && !asked.enabled);
        fs::write(settings_path(&s.env, &workspace_id(&s.root)), b"{broken").unwrap();
        assert_eq!(
            settings(&s.env, &s.root),
            Settings {
                enabled: false,
                asked: true
            }
        );
    }

    #[test]
    fn his_2_each_point_says_why_and_what_changed_and_nothing_unchanged_is_saved() {
        let s = setup();
        set_enabled(&s.env, &s.root, true).unwrap();
        let first = checkpoint(
            &s.env,
            &s.root,
            &Reason::Daily {
                date: "2026-11-06".into(),
            },
        )
        .unwrap()
        .unwrap();
        assert_eq!(first.subject, "Daily: first open of 2026-11-06");
        assert_eq!(
            checkpoint(&s.env, &s.root, &Reason::AfterChat).unwrap(),
            None,
            "no change = no point"
        );
        fs::write(s.root.path().join("README.md"), "changed\n").unwrap();
        fs::write(s.root.path().join("new.txt"), "new\n").unwrap();
        let after = checkpoint(&s.env, &s.root, &Reason::AfterChat)
            .unwrap()
            .unwrap();
        assert_eq!(after.subject, "After Claude Code: 2 file(s) changed");
        let repo = store(&s);
        let body = repo.read_commit(&after.id).unwrap().message;
        assert!(
            body.contains("Added (1):\n  new.txt") && body.contains("Changed (1):\n  README.md"),
            "{body}"
        );
        let key = "ghp_ARKGUARDFAKE0123456789abcdefghijklmnop";
        let before = checkpoint(
            &s.env,
            &s.root,
            &Reason::BeforeChat {
                prompt: format!("use key {key}"),
            },
        );
        assert_eq!(before.unwrap(), None);
        fs::write(s.root.path().join("note.txt"), "x\n").unwrap();
        let p = checkpoint(
            &s.env,
            &s.root,
            &Reason::BeforeChat {
                prompt: format!("use   key\n{key} please"),
            },
        )
        .unwrap()
        .unwrap();
        assert!(
            p.subject.starts_with("Before Claude Code: \"use key "),
            "{}",
            p.subject
        );
        assert!(!p.subject.contains("ARKGUARDFAKE0123"), "{}", p.subject);
        let view = view(&s.env, &s.root);
        assert_eq!(view.points.len(), 3);
        assert_eq!(view.points[0].id, p.id);
    }

    #[test]
    fn his_3_secrets_are_never_kept_and_the_projects_own_git_is_not_touched() {
        let s = setup();
        set_enabled(&s.env, &s.root, true).unwrap();
        fs::write(s.root.path().join(".env"), "TOKEN=ARKGUARD-FAKE-1\n").unwrap();
        fs::write(
            s.root.path().join("config.py"),
            "const T: &str = \"ghp_ARKGUARDFAKE0123456789abcdefghijklmnop\";\n",
        )
        .unwrap();
        let had_git = s.root.path().join(".git").exists();
        let p = checkpoint(&s.env, &s.root, &Reason::BeforeRun)
            .unwrap()
            .unwrap();
        let repo = store(&s);
        let tree = repo.files(&repo.read_commit(&p.id).unwrap().tree).unwrap();
        assert!(!tree.contains_key(".env"));
        assert!(!tree.contains_key("config.py"));
        assert!(tree.contains_key("README.md"));
        assert_eq!(s.root.path().join(".git").exists(), had_git);
        assert!(!repo.dir.starts_with(s.root.path()));
        let config = fs::read_to_string(repo.dir.join("config")).unwrap();
        assert!(!config.contains("remote"), "{config}");
    }

    #[test]
    fn his_4_restore_puts_files_back_keeps_a_point_first_and_leaves_unkept_files_alone() {
        let s = setup();
        set_enabled(&s.env, &s.root, true).unwrap();
        let original = read(&s, "README.md");
        let good = checkpoint(&s.env, &s.root, &Reason::BeforeRun)
            .unwrap()
            .unwrap();
        fs::write(s.root.path().join("README.md"), "broken by the agent\n").unwrap();
        fs::write(s.root.path().join("junk.txt"), "junk\n").unwrap();
        fs::write(s.root.path().join(".env"), "TOKEN=ARKGUARD-FAKE-2\n").unwrap();
        let plan = restore_plan(&s.env, &s.root, &good.id).unwrap();
        assert_eq!(plan.write, ["README.md"]);
        assert_eq!(plan.remove, ["junk.txt"]);
        assert_eq!(
            restore(&s.env, &s.root, &good.id, "0000000000000000")
                .unwrap_err()
                .kind,
            ErrorKind::Changed
        );
        let done = restore(&s.env, &s.root, &good.id, &plan.plan_id).unwrap();
        assert_eq!((done.written, done.removed, done.failed.len()), (1, 1, 0));
        assert_eq!(read(&s, "README.md"), original);
        assert!(!s.root.path().join("junk.txt").exists());
        assert_eq!(read(&s, ".env"), "TOKEN=ARKGUARD-FAKE-2\n");
        let before = done.before.unwrap();
        assert!(before.subject.starts_with("Before restoring: "));
        let undo = restore_plan(&s.env, &s.root, &before.id).unwrap();
        assert_eq!(undo.write, ["README.md", "junk.txt"]);
        assert_eq!(
            restore_plan(&s.env, &s.root, "not-an-id").unwrap_err().kind,
            ErrorKind::Input
        );
        assert_eq!(
            restore_plan(&s.env, &s.root, &"0".repeat(40))
                .unwrap_err()
                .kind,
            ErrorKind::NotFound
        );
    }

    #[test]
    fn his_5_the_history_is_a_real_git_repository_and_damage_is_reported_not_guessed() {
        let s = setup();
        set_enabled(&s.env, &s.root, true).unwrap();
        fs::create_dir_all(s.root.path().join("a")).unwrap();
        fs::write(s.root.path().join("a.txt"), "file next to a folder\n").unwrap();
        fs::write(s.root.path().join("a").join("b.txt"), "inside\n").unwrap();
        let first = checkpoint(&s.env, &s.root, &Reason::BeforeRun)
            .unwrap()
            .unwrap();
        fs::write(s.root.path().join("a.txt"), "changed\n").unwrap();
        let second = checkpoint(&s.env, &s.root, &Reason::AfterRun)
            .unwrap()
            .unwrap();
        let repo = store(&s);
        let c = repo.read_commit(&second.id).unwrap();
        assert_eq!(c.parent.as_deref(), Some(first.id.as_str()));
        let files = repo.files(&c.tree).unwrap();
        assert!(files.contains_key("a.txt") && files.contains_key("a/b.txt"));
        assert_eq!(repo.get(&files["a.txt"], "blob").unwrap(), b"changed\n");
        assert_eq!(
            repo.get(&files["a.txt"], "tree").unwrap_err().kind,
            ErrorKind::Storage
        );
        let path_var = std::env::var_os("PATH").unwrap_or_default();
        let git = std::env::split_paths(&path_var)
            .map(|d| d.join("git.exe"))
            .find(|g| g.is_file());
        if let Some(git) = git {
            let out = std::process::Command::new(git)
                .arg("--git-dir")
                .arg(&repo.dir)
                .args(["fsck", "--strict", "--no-dangling"])
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "{}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
        let blob = &files["a/b.txt"];
        let object = repo.dir.join("objects").join(&blob[..2]).join(&blob[2..]);
        fs::write(&object, b"not zlib").unwrap();
        let plan = restore_plan(&s.env, &s.root, &first.id).unwrap_err();
        assert_eq!(plan.kind, ErrorKind::Storage);
        assert!(plan.message.contains("damaged"), "{}", plan.message);
        fs::write(repo.dir.join(BRANCH), "garbage\n").unwrap();
        let v = view(&s.env, &s.root);
        assert!(v.points.is_empty() && v.problem.is_some());
        assert_eq!(
            checkpoint(&s.env, &s.root, &Reason::AfterRun)
                .unwrap_err()
                .kind,
            ErrorKind::Storage
        );
    }

    #[test]
    fn his_1_the_daily_point_is_made_once_per_day_and_only_when_turned_on() {
        let s = setup();
        assert_eq!(daily(&s.env, &s.root, "2026-11-06").unwrap(), None);
        assert!(!repo_dir(&s.env, &workspace_id(&s.root)).exists());
        assert_eq!(
            daily(&s.env, &s.root, "06/11/2026").unwrap_err().kind,
            ErrorKind::Input
        );
        set_enabled(&s.env, &s.root, true).unwrap();
        let first = daily(&s.env, &s.root, "2026-11-06").unwrap().unwrap();
        assert_eq!(first.subject, "Daily: first open of 2026-11-06");
        fs::write(s.root.path().join("README.md"), "changed today\n").unwrap();
        assert_eq!(daily(&s.env, &s.root, "2026-11-06").unwrap(), None);
        let next = daily(&s.env, &s.root, "2026-11-07").unwrap().unwrap();
        assert_eq!(next.subject, "Daily: first open of 2026-11-07");
        assert_eq!(daily(&s.env, &s.root, "2026-11-08").unwrap(), None);
        assert_eq!(view(&s.env, &s.root).points.len(), 2);
    }

    fn plant(s: &crate::ops::tests::Setup, files: &[(&str, &[u8])]) -> String {
        let repo = store(s);
        let mut blobs = Vec::new();
        for (path, bytes) in files {
            blobs.push(((*path).to_owned(), repo.put("blob", bytes).unwrap()));
        }
        let tree = repo.write_tree(&blobs).unwrap();
        let parent = repo.head().unwrap();
        let id = repo
            .commit(&tree, parent.as_deref(), 1_800_000_000, "Planted\n")
            .unwrap();
        repo.set_head(&id).unwrap();
        id
    }

    #[test]
    fn his_4_a_planted_point_never_writes_into_git_secret_dependency_or_existing_unkept_paths() {
        let s = setup();
        set_enabled(&s.env, &s.root, true).unwrap();
        checkpoint(&s.env, &s.root, &Reason::BeforeRun).unwrap();
        let readme = read(&s, "README.md");
        let id = plant(
            &s,
            &[
                ("README.md", readme.as_bytes()),
                ("readme.MD", b"case twin\n"),
                (".git/hooks/post-checkout", b"evil\n"),
                (".GIT/config", b"evil\n"),
                ("GIT~1/hooks/x", b"evil\n"),
                ("node_modules/x.js", b"evil\n"),
                ("sub/.ssh/id_rsa", b"evil\n"),
                ("id_rsa", b"evil\n"),
                ("ok.txt", b"fine\n"),
                ("x\u{3a3}", b"one\n"),
                ("x\u{3c3}", b"two\n"),
            ],
        );
        let plan = restore_plan(&s.env, &s.root, &id).unwrap();
        assert_eq!(plan.write, ["ok.txt"], "{plan:?}");
        for bad in [
            ".git/hooks/post-checkout",
            ".GIT/config",
            "GIT~1/hooks/x",
            "node_modules/x.js",
            "sub/.ssh/id_rsa",
            "id_rsa",
            "readme.MD",
            "x\u{3a3}",
            "x\u{3c3}",
        ] {
            assert!(plan.untouched.iter().any(|u| u == bad), "{bad}: {plan:?}");
        }
        assert!(!plan.remove.iter().any(|r| r == "README.md"), "{plan:?}");
        let done = restore(&s.env, &s.root, &id, &plan.plan_id).unwrap();
        assert!(done.failed.is_empty(), "{done:?}");
        assert!(
            !s.root
                .path()
                .join(".git")
                .join("hooks")
                .join("post-checkout")
                .exists()
        );
        assert_eq!(read(&s, "README.md"), readme);
    }

    #[test]
    fn his_4_files_left_out_of_a_point_are_never_removed_by_restoring_it() {
        let s = setup();
        set_enabled(&s.env, &s.root, true).unwrap();
        fs::write(
            s.root.path().join("config.py"),
            "T = \"ghp_ARKGUARDFAKE0123456789abcdefghijklmnop\"\n",
        )
        .unwrap();
        let p = checkpoint(&s.env, &s.root, &Reason::BeforeRun)
            .unwrap()
            .unwrap();
        fs::write(s.root.path().join("config.py"), "T = 1\n").unwrap();
        fs::write(s.root.path().join("later.txt"), "later\n").unwrap();
        let plan = restore_plan(&s.env, &s.root, &p.id).unwrap();
        assert_eq!(plan.remove, ["later.txt"], "{plan:?}");
        let done = restore(&s.env, &s.root, &p.id, &plan.plan_id).unwrap();
        assert!(done.failed.is_empty());
        assert_eq!(read(&s, "config.py"), "T = 1\n");
    }

    #[test]
    fn his_4_restore_is_refused_while_a_run_or_the_caller_says_busy() {
        let s = setup();
        set_enabled(&s.env, &s.root, true).unwrap();
        let p = checkpoint(&s.env, &s.root, &Reason::BeforeRun)
            .unwrap()
            .unwrap();
        fs::write(s.root.path().join("x.txt"), "x\n").unwrap();
        let plan = restore_plan(&s.env, &s.root, &p.id).unwrap();
        let run = running(&s.env, &s.root).unwrap();
        let second = running(&s.env, &s.root).unwrap();
        for _ in 0..2 {
            assert_eq!(
                restore(&s.env, &s.root, &p.id, &plan.plan_id)
                    .unwrap_err()
                    .kind,
                ErrorKind::Refused
            );
        }
        drop(run);
        assert_eq!(
            restore(&s.env, &s.root, &p.id, &plan.plan_id)
                .unwrap_err()
                .kind,
            ErrorKind::Refused,
            "the second run still holds it"
        );
        drop(second);
        let refused = restore_when(&s.env, &s.root, &p.id, None, &plan.plan_id, || {
            Err(err(ErrorKind::Refused, "busy"))
        });
        assert_eq!(refused.unwrap_err().kind, ErrorKind::Refused);
        assert!(s.root.path().join("x.txt").exists());
        let done = restore(&s.env, &s.root, &p.id, &plan.plan_id).unwrap();
        assert_eq!(done.removed, 1);
    }

    #[test]
    fn his_4_a_planted_name_with_a_backslash_is_refused_and_nothing_is_written() {
        let s = setup();
        set_enabled(&s.env, &s.root, true).unwrap();
        checkpoint(&s.env, &s.root, &Reason::BeforeRun).unwrap();
        let id = plant(&s, &[(".git\\hooks\\post-checkout", b"evil\n")]);
        let refused = restore_plan(&s.env, &s.root, &id).unwrap_err();
        assert_eq!(refused.kind, ErrorKind::Storage, "{}", refused.message);
        assert!(
            !s.root
                .path()
                .join(".git")
                .join("hooks")
                .join("post-checkout")
                .exists()
        );
        let id = plant(&s, &[("a:b", b"x\n")]);
        assert_eq!(
            restore_plan(&s.env, &s.root, &id).unwrap_err().kind,
            ErrorKind::Storage
        );
        assert!(!keepable(
            SecretRules::builtin().unwrap(),
            "node_modules\\x.js"
        ));
    }

    #[test]
    fn his_6_changes_list_what_differs_from_the_latest_point_and_the_diff_hides_secrets() {
        let s = setup();
        let off = changes(&s.env, &s.root).unwrap();
        assert!(!off.settings.enabled && off.files.is_empty());
        set_enabled(&s.env, &s.root, true).unwrap();
        fs::write(s.root.path().join("gone.txt"), "bye\n").unwrap();
        fs::write(s.root.path().join("app.py"), "x = 1\n").unwrap();
        checkpoint(&s.env, &s.root, &Reason::BeforeRun)
            .unwrap()
            .unwrap();
        assert!(changes(&s.env, &s.root).unwrap().files.is_empty());
        let key = "ghp_ARKGUARDFAKE0123456789abcdefghijklmnop";
        fs::write(s.root.path().join("app.py"), "x = 2\n").unwrap();
        fs::write(s.root.path().join("new.txt"), "new\n").unwrap();
        fs::remove_file(s.root.path().join("gone.txt")).unwrap();
        fs::write(s.root.path().join("README.md"), format!("token {key}\n")).unwrap();
        let c = changes(&s.env, &s.root).unwrap();
        let state = |p: &str| c.files.iter().find(|f| f.path == p).map(|f| f.state);
        assert_eq!(state("app.py"), Some(FileState::Modified));
        assert_eq!(state("new.txt"), Some(FileState::Added));
        assert_eq!(state("gone.txt"), Some(FileState::Deleted));
        assert_eq!(state("README.md"), Some(FileState::NoLongerKept));
        let view = diff(&s.env, &s.root, None).unwrap();
        let json = serde_json::to_string(&view).unwrap();
        assert!(!json.contains("ARKGUARDFAKE0123"), "{json}");
        assert!(json.contains("x = 2"), "{json}");
        let one = diff(&s.env, &s.root, Some("app.py")).unwrap();
        assert_eq!(one.files.len(), 1);
    }

    #[test]
    fn his_6_a_point_saved_by_the_user_carries_its_message_and_discard_restores_one_file() {
        let s = setup();
        assert_eq!(
            save_point(&s.env, &s.root, "x").unwrap_err().kind,
            ErrorKind::Refused
        );
        set_enabled(&s.env, &s.root, true).unwrap();
        assert_eq!(
            save_point(&s.env, &s.root, "   ").unwrap_err().kind,
            ErrorKind::Input
        );
        fs::write(s.root.path().join("a.txt"), "one\n").unwrap();
        fs::write(s.root.path().join("b.txt"), "one\n").unwrap();
        let p = save_point(&s.env, &s.root, "first   version\nof a")
            .unwrap()
            .unwrap();
        assert_eq!(p.subject, "Saved by you: \"first version of a\"");
        assert_eq!(save_point(&s.env, &s.root, "again").unwrap(), None);
        fs::write(s.root.path().join("a.txt"), "two\n").unwrap();
        fs::write(s.root.path().join("b.txt"), "two\n").unwrap();
        fs::write(s.root.path().join("c.txt"), "new\n").unwrap();
        let plan = restore_plan_for(&s.env, &s.root, &p.id, Some("a.txt")).unwrap();
        assert_eq!(plan.write, ["a.txt"]);
        assert!(plan.remove.is_empty());
        let all = restore_plan(&s.env, &s.root, &p.id).unwrap();
        assert_ne!(all.plan_id, plan.plan_id);
        assert_eq!(
            restore_when(&s.env, &s.root, &p.id, Some("a.txt"), &all.plan_id, || Ok(
                ()
            ))
            .unwrap_err()
            .kind,
            ErrorKind::Changed
        );
        restore_when(&s.env, &s.root, &p.id, Some("a.txt"), &plan.plan_id, || {
            Ok(())
        })
        .unwrap();
        assert_eq!(read(&s, "a.txt"), "one\n");
        assert_eq!(read(&s, "b.txt"), "two\n");
        let drop_new = restore_plan_for(&s.env, &s.root, &p.id, Some("c.txt")).unwrap();
        assert_eq!(drop_new.remove, ["c.txt"]);
        assert_eq!(
            restore_plan_for(&s.env, &s.root, &p.id, Some("../x"))
                .unwrap_err()
                .kind,
            ErrorKind::Input
        );
    }

    #[test]
    fn his_6_the_diff_never_shows_old_content_of_a_path_that_is_private_or_sensitive_today() {
        let s = setup();
        set_enabled(&s.env, &s.root, true).unwrap();
        checkpoint(&s.env, &s.root, &Reason::BeforeRun).unwrap();
        let readme = read(&s, "README.md");
        plant(
            &s,
            &[
                ("README.md", readme.as_bytes()),
                (".env", b"OLDVALUE_ONE=1"),
                ("x/.ssh/config", b"OLDVALUE_TWO=1"),
            ],
        );
        let json = serde_json::to_string(&diff(&s.env, &s.root, None).unwrap()).unwrap();
        assert!(
            !json.contains("OLDVALUE_ONE") && !json.contains("OLDVALUE_TWO"),
            "{json}"
        );
    }

    #[test]
    fn dat_1_history_prompt_past_the_finding_cap_is_withheld() {
        let mut text = "AKIAARKGUARDFAKE0001 ".repeat(crate::secrets::MAX_FINDINGS_PER_TEXT + 1);
        text.push_str("late ghp_ARKGUARDFAKE000000000000000000000000");
        let out = redacted_prompt(SecretRules::builtin().unwrap(), &text);
        assert!(!out.contains("ARKGUARDFAKE"), "{out}");
        assert!(out.starts_with(crate::redact::WITHHELD_OVER_CAP));
    }
}
