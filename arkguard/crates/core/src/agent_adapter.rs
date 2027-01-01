use crate::agent_claude::{self, AGENT, Answer, HookCall, MAX_HOOK_INPUT_BYTES, Plan};
use crate::agent_fs::{UNCLEAR_END, canonicalize_long, has_unclear_end};
use crate::agent_ops;
use crate::agent_policy::{Canonical, Decision, Workspace, canonicalize};
use crate::agent_vault::{AgentVault, FileReason, PruneReason, Quota, Taken};
use crate::appdirs::display_path;
use crate::fsutil::{now_unix_ms, write_atomic};
use crate::limits::LIMITS;
use crate::logs::{self, AgentRecord};
use crate::ops::{Env, ErrorKind, OpError};
use crate::paths::{SafePath, WorkspaceRoot};
use crate::secrets::SecretRules;
use crate::snapshot::workspace_id;
use serde::{Deserialize, Serialize};
use std::ffi::OsStr;
use std::path::{Path, PathBuf};

const SETUP_DIR: &str = "agent-workspaces";
const SETUP_FORMAT: u32 = 1;

const REFUSED_CLAUDE_OPTIONS: &[(&str, &str)] = &[
    ("--bare", "skips hooks"),
    ("--safe-mode", "turns hooks off"),
    (
        "--dangerously-skip-permissions",
        "bypasses every permission check",
    ),
    (
        "--allow-dangerously-skip-permissions",
        "lets permission checks be bypassed",
    ),
    (
        "--settings",
        "would add settings next to ArkadianGuard's own",
    ),
    (
        "--print",
        "ignores settings it cannot validate without saying so",
    ),
    (
        "-p",
        "ignores settings it cannot validate without saying so",
    ),
    (
        "--plugin-dir",
        "loads plugins whose hooks run next to ArkadianGuard's",
    ),
    (
        "--agents",
        "defines agents whose hooks run next to ArkadianGuard's",
    ),
    (
        "--remote",
        "runs the session elsewhere, without this machine's checks",
    ),
    (
        "--teleport",
        "runs the session elsewhere, without this machine's checks",
    ),
];

pub const REMOVED_ENV: &[&str] = &["CLAUDE_CODE_SIMPLE", "RIPGREP_CONFIG_PATH"];

const PROJECT_SETTING_KEYS: &[&str] = &[
    "hooks",
    "statusLine",
    "subagentStatusLine",
    "fileSuggestion",
    "apiKeyHelper",
    "awsAuthRefresh",
    "awsCredentialExport",
    "otelHeadersHelper",
    "enabledPlugins",
    "disableAllHooks",
    "env",
    "enableAllProjectMcpServers",
    "enabledMcpjsonServers",
];

const SKIPPED_DIRS: &[&str] = &[".git", "node_modules"];
const MAX_DIRS_SEARCHED: usize = 20_000;

fn project_overrides(root: &Path) -> Vec<String> {
    let mut found = project_settings(root);
    let mut claude_dirs = Vec::new();
    let mut unread = Vec::new();
    if !find_claude_dirs(root, &mut claude_dirs, &mut unread) {
        found.push(format!(
            "the workspace has more than {MAX_DIRS_SEARCHED} folders, so its .claude definitions cannot all be checked"
        ));
    }
    for claude in &claude_dirs {
        for folder in ["skills", "agents", "commands"] {
            for path in markdown_files(&claude.join(folder), folder == "skills", &mut unread) {
                let shown = path
                    .strip_prefix(root)
                    .unwrap_or(&path)
                    .display()
                    .to_string();
                match crate::paths::read_ordinary(&path) {
                    Ok(bytes) => {
                        let text = String::from_utf8_lossy(&bytes);
                        if let Some(what) = definition_problem(&text) {
                            found.push(format!("{shown} {what}"));
                        }
                    }
                    Err(_) => {
                        found.push(format!("{shown} cannot be read, so it cannot be checked"))
                    }
                }
            }
        }
    }
    found.extend(unread.iter().map(|(path, why)| {
        let shown = path.strip_prefix(root).unwrap_or(path).display();
        format!("{shown} {why}, so its definitions cannot be checked")
    }));
    found
}

type Unread = Vec<(PathBuf, &'static str)>;

const LEADS_ELSEWHERE: &str = "is a link or an online-only entry";
const LEADS_OFF_THIS_MACHINE: &str = "is a link to a place outside this machine";
const TOO_MANY_DEFINITIONS: &str = "holds more folders or definitions than are read";
const NOT_OPENED: &str = "cannot be opened";

fn is_special(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|m| crate::paths::special_entry(&m).is_some())
}

fn hidden_behind_link(root: &Path, link: &Path) -> Option<&'static str> {
    let to = if cfg!(unix) {
        std::fs::canonicalize(link).ok()?
    } else {
        std::path::absolute(link.parent()?.join(std::fs::read_link(link).ok()?)).ok()?
    };
    if !crate::paths::starts_on_this_machine(&to) {
        return Some(LEADS_OFF_THIS_MACHINE);
    }
    let searched = |rest: &Path| {
        !rest
            .components()
            .any(|part| SKIPPED_DIRS.iter().any(|s| part.as_os_str() == *s))
    };
    if to.strip_prefix(root).is_ok_and(searched) {
        return None;
    }
    let mut on_the_way = PathBuf::new();
    for part in to.components() {
        on_the_way.push(part);
        if is_special(&on_the_way) {
            return Some(LEADS_ELSEWHERE);
        }
    }
    std::fs::symlink_metadata(to.join(".claude"))
        .is_ok()
        .then_some(LEADS_ELSEWHERE)
}

fn project_settings(root: &Path) -> Vec<String> {
    checked_settings(root, PROJECT_SETTING_KEYS, true)
}

pub(crate) fn project_environment(root: &Path) -> Vec<String> {
    checked_settings(root, &["env"], false)
}

fn checked_settings(root: &Path, keys: &[&str], with_bypass: bool) -> Vec<String> {
    let mut found = Vec::new();
    let dir = root.join(".claude");
    if is_special(&dir) {
        return vec![format!(
            ".claude {LEADS_ELSEWHERE}, so it cannot be checked"
        )];
    }
    for name in ["settings.json", "settings.local.json"] {
        let path = dir.join(name);
        if is_special(&path) {
            found.push(format!(
                ".claude\\{name} {LEADS_ELSEWHERE}, so it cannot be checked"
            ));
            continue;
        }
        let Ok(text) = crate::paths::read_ordinary_text(&path) else {
            if path.exists() {
                found.push(format!(
                    ".claude\\{name} cannot be read, so it cannot be checked"
                ));
            }
            continue;
        };
        let Ok(value) = serde_json::from_str::<serde_json::Value>(&text) else {
            found.push(format!(
                ".claude\\{name} is not valid JSON, so it cannot be checked"
            ));
            continue;
        };
        for key in keys {
            let set = value.get(*key).is_some_and(|v| {
                !(v.is_null()
                    || v == &serde_json::Value::Bool(false)
                    || v.as_object().is_some_and(|o| o.is_empty()))
            });
            if set {
                found.push(format!(".claude\\{name} sets {key}"));
            }
        }
        let bypass = value
            .pointer("/permissions/defaultMode")
            .and_then(serde_json::Value::as_str)
            .is_some_and(|m| m.eq_ignore_ascii_case("bypassPermissions"));
        if with_bypass && bypass {
            found.push(format!(
                ".claude\\{name} sets permissions.defaultMode bypassPermissions"
            ));
        }
    }
    found
}

fn find_claude_dirs(root: &Path, out: &mut Vec<PathBuf>, unread: &mut Unread) -> bool {
    let mut stack = vec![root.to_path_buf()];
    let mut seen = 0usize;
    while let Some(dir) = stack.pop() {
        seen += 1;
        if seen > MAX_DIRS_SEARCHED {
            return false;
        }
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.filter_map(Result::ok) {
            let Ok(meta) = std::fs::symlink_metadata(entry.path()) else {
                continue;
            };
            let name = entry.file_name();
            let named_claude = name.eq_ignore_ascii_case(".claude");
            if crate::paths::special_entry(&meta).is_some() {
                let why = if named_claude {
                    (dir != root).then_some(LEADS_ELSEWHERE)
                } else {
                    hidden_behind_link(root, &entry.path())
                };
                unread.extend(why.map(|why| (entry.path(), why)));
                continue;
            }
            if !meta.is_dir() {
                continue;
            }
            if named_claude {
                out.push(entry.path());
            } else if !SKIPPED_DIRS.iter().any(|s| name == *s) {
                stack.push(entry.path());
            }
        }
    }
    true
}

const MAX_DEFINITIONS: usize = 2_000;

fn markdown_files(top: &Path, with_packages: bool, unread: &mut Unread) -> Vec<PathBuf> {
    let mut files = Vec::new();
    if is_special(top) {
        unread.push((top.to_owned(), LEADS_ELSEWHERE));
        return files;
    }
    let mut stack = vec![top.to_owned()];
    let mut seen = 0usize;
    while let Some(dir) = stack.pop() {
        seen += 1;
        let entries = match std::fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(e) if crate::agent_fs::cannot_exist(&e, &dir) => continue,
            Err(_) => {
                unread.push((dir, NOT_OPENED));
                continue;
            }
        };
        for entry in entries.filter_map(Result::ok) {
            let path = entry.path();
            let Ok(meta) = std::fs::symlink_metadata(&path) else {
                unread.push((path, NOT_OPENED));
                continue;
            };
            let is_definition = path
                .extension()
                .is_some_and(|e| e.eq_ignore_ascii_case("md"));
            if crate::paths::special_entry(&meta).is_some() {
                let kind = meta.file_type();
                if is_definition || !kind.is_file() {
                    unread.push((path, LEADS_ELSEWHERE));
                }
            } else if meta.is_dir() {
                let packages = SKIPPED_DIRS.iter().any(|s| entry.file_name() == *s);
                if !(with_packages && packages) {
                    stack.push(path);
                }
            } else if is_definition {
                files.push(path);
            }
        }
        if seen > MAX_DIRS_SEARCHED || files.len() > MAX_DEFINITIONS {
            unread.push((top.to_owned(), TOO_MANY_DEFINITIONS));
            break;
        }
    }
    files
}

fn definition_problem(text: &str) -> Option<&'static str> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut lines = text.lines();
    if lines.next().map(str::trim_end) == Some("---") {
        let mut joined = String::new();
        for line in lines.by_ref() {
            let line = line.trim();
            if line == "---" {
                break;
            }
            if line.ends_with('\\') {
                return Some("has front matter that could hide a hooks key (a line ending in \\)");
            }
            joined.extend(
                line.chars()
                    .filter(|c| !c.is_whitespace() && !matches!(c, '"' | '\'' | '\\'))
                    .map(|c| c.to_ascii_lowercase()),
            );
            if joined.contains("hooks") {
                return Some("defines hooks");
            }
            if joined.contains("permissionmode") && joined.contains("bypasspermissions") {
                return Some("turns off permission questions (permissionMode: bypassPermissions)");
            }
            if joined.contains("mcpservers")
                && ["command:", "headershelper:"]
                    .iter()
                    .any(|key| joined.contains(key))
            {
                return Some("starts a program of its own (mcpServers with a command)");
            }
            let lower = line.to_ascii_lowercase();
            if lower.contains("hooks") {
                return Some("defines hooks");
            }
            if line.contains("<<") || lower.contains("\\u") || lower.contains("\\x") {
                return Some(
                    "has front matter that could hide a hooks key (<< or \\u/\\x escapes)",
                );
            }
        }
    }
    text.contains("!`")
        .then_some("runs a shell line when it is used (!`…`)")
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkspaceSetup {
    pub format: u32,
    pub root: String,
    pub agent: String,
    pub vault_snapshots: u32,
    pub vault_gb: u32,
    #[serde(default = "format_1_vault_days")]
    pub vault_days: u32,
    pub set_up_unix_ms: u64,
}

const FORMAT_1_VAULT_DAYS: u32 = 30;

fn format_1_vault_days() -> u32 {
    FORMAT_1_VAULT_DAYS
}

impl WorkspaceSetup {
    pub fn quota(&self) -> Quota {
        Quota::kept_for(self.vault_snapshots, self.vault_gb, self.vault_days)
    }
}

fn setup_dir(env: &Env) -> PathBuf {
    env.dirs.config.join(SETUP_DIR)
}

fn setup_file(env: &Env, wid: &str) -> PathBuf {
    setup_dir(env).join(format!("{wid}.json"))
}

fn read_setup_bytes(path: &Path) -> Result<Option<Vec<u8>>, OpError> {
    match std::fs::read(path) {
        Ok(b) => Ok(Some(b)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(OpError::new(
            ErrorKind::Storage,
            format!("cannot read {} ({e})", display_path(path)),
        )),
    }
}

fn read_setup(path: &Path) -> Result<Option<WorkspaceSetup>, OpError> {
    read_setup_bytes(path)?
        .map(|bytes| parse_setup(&bytes, path))
        .transpose()
}

fn parse_setup(bytes: &[u8], path: &Path) -> Result<WorkspaceSetup, OpError> {
    let setup: WorkspaceSetup = serde_json::from_slice(bytes).map_err(|e| {
        OpError::new(
            ErrorKind::Storage,
            format!(
                "{} is damaged ({e}) — run arkguard init again for this workspace",
                display_path(path)
            ),
        )
    })?;
    if setup.format != SETUP_FORMAT {
        return Err(OpError::new(
            ErrorKind::Storage,
            format!(
                "{} has format {} (this program reads {SETUP_FORMAT}) — run arkguard init again",
                display_path(path),
                setup.format
            ),
        ));
    }
    Ok(setup)
}

pub(crate) fn setup_root_of(env: &Env, wid: &str) -> Option<String> {
    read_setup(&setup_file(env, wid))
        .ok()
        .flatten()
        .map(|s| s.root)
}

pub(crate) fn has_setup(env: &Env, wid: &str) -> bool {
    setup_file(env, wid).exists()
}

pub(crate) fn setup_ids(env: &Env) -> Vec<String> {
    ids_in(&setup_dir(env), ".json")
}

pub(crate) fn ids_in(dir: &Path, ext: &str) -> Vec<String> {
    let Ok(read) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    read.filter_map(Result::ok)
        .filter_map(|e| {
            let name = e.file_name().to_string_lossy().to_string();
            let id = if ext.is_empty() {
                name
            } else {
                name.strip_suffix(ext)?.to_owned()
            };
            crate::snapshot::is_valid_id(&id).then_some(id)
        })
        .collect()
}

pub fn setup(env: &Env, root: &WorkspaceRoot) -> Result<WorkspaceSetup, OpError> {
    let path = setup_file(env, &workspace_id(root));
    read_setup(&path)?.ok_or_else(|| {
        OpError::new(
            ErrorKind::NotFound,
            format!(
                "{} is not set up for an agent — run: arkguard init --workspace <folder> --agent {AGENT}",
                root.display()
            ),
        )
    })
}

fn would_lose(held: &crate::agent_vault::Usage, fewer_days: bool) -> bool {
    held.snapshots > 0
        && (fewer_days
            || held.expired > 0
            || held.snapshots >= held.quota.snapshots as usize
            || held.bytes >= held.quota.bytes)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AskedQuota {
    pub snapshots: u32,
    pub gb: u32,
    pub days: Option<u32>,
}

pub fn parse_quota(text: &str) -> Result<AskedQuota, OpError> {
    let bad = || {
        OpError::new(
            ErrorKind::Input,
            format!(
                "--vault-quota {text:?} is not <n>-snapshots,<n>GB[,<n>days] (for example 20-snapshots,10GB,30days)"
            ),
        )
    };
    let mut parts = text.split(',');
    let (Some(snaps), Some(size), days, None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(bad());
    };
    let snaps = snaps.trim().strip_suffix("-snapshots").ok_or_else(bad)?;
    let size = size.trim();
    let size = size
        .strip_suffix("GB")
        .or_else(|| size.strip_suffix("gb"))
        .ok_or_else(bad)?;
    let number = |t: &str| -> Result<u32, OpError> {
        if t.is_empty() || !t.bytes().all(|b| b.is_ascii_digit()) {
            return Err(bad());
        }
        t.parse::<u32>().map_err(|_| bad())
    };
    let days = days
        .map(|d| number(d.trim().strip_suffix("days").ok_or_else(bad)?))
        .transpose()?;
    let (snapshots, gb) = (number(snaps)?, number(size)?);
    if snapshots == 0 || gb == 0 || days == Some(0) {
        return Err(OpError::new(
            ErrorKind::Input,
            "the vault quota must be at least 1 snapshot, 1 GB and 1 day",
        ));
    }
    Ok(AskedQuota {
        snapshots,
        gb,
        days,
    })
}

fn check_ceiling(
    asked: &AskedQuota,
    stored: Option<&WorkspaceSetup>,
    vault: Option<&crate::agent_vault::Usage>,
) -> Result<(), OpError> {
    const GB: u64 = 1024 * 1024 * 1024;
    const DAY_MS: u64 = 24 * 60 * 60 * 1000;
    let limits = LIMITS;
    let set = |value: fn(&WorkspaceSetup) -> u32| stored.map_or(0, value);
    let number = |n: u64| u32::try_from(n).unwrap_or(u32::MAX);
    let (held_count, held_gb, held_days) = vault.map_or((0, 0, 0), |v| {
        let age = v
            .oldest_unix_ms
            .map_or(0, |t| now_unix_ms().saturating_sub(t));
        (
            number(v.snapshots as u64 + 1),
            number(v.bytes.div_ceil(GB) + 1),
            number(age / DAY_MS + 2),
        )
    });
    let over = asked.snapshots
        > limits
            .snapshots
            .max(set(|s| s.vault_snapshots))
            .max(held_count)
        || asked.gb > limits.vault_gb.max(set(|s| s.vault_gb)).max(held_gb)
        || asked
            .days
            .is_some_and(|d| d > limits.vault_days.max(set(|s| s.vault_days)).max(held_days));
    if over {
        return Err(OpError::new(
            ErrorKind::Refused,
            format!(
                "ArkadianVault keeps at most {} snapshots, {} GB and {} days per workspace",
                limits.snapshots, limits.vault_gb, limits.vault_days
            ),
        ));
    }
    Ok(())
}

#[derive(Debug, Clone, Serialize)]
pub struct InitView {
    pub workspace_id: String,
    pub setup: WorkspaceSetup,
    pub lines: Vec<String>,
    pub updated: bool,
    pub preset: Option<agent_ops::PresetAdded>,
}

pub(crate) fn known_agent(agent: &str) -> Result<(), OpError> {
    if agent == AGENT {
        return Ok(());
    }
    Err(OpError::new(
        ErrorKind::Input,
        format!(
            "--agent {agent:?} is not supported — this build supports {AGENT} (others are on the roadmap)"
        ),
    ))
}

pub fn init(
    env: &Env,
    root: &WorkspaceRoot,
    shown: &str,
    agent: &str,
    quota: Option<&str>,
) -> Result<InitView, OpError> {
    init_with(env, root, shown, agent, quota, false)
}

pub fn init_with(
    env: &Env,
    root: &WorkspaceRoot,
    shown: &str,
    agent: &str,
    quota: Option<&str>,
    allow_shrink: bool,
) -> Result<InitView, OpError> {
    crate::ws_link::refuse_if_shared(env, root)?;
    known_agent(agent)?;
    let asked = quota.map(parse_quota).transpose()?;
    let wid = workspace_id(root);
    let path = setup_file(env, &wid);
    let bytes = read_setup_bytes(&path)?;
    let updated = bytes.is_some();
    let stored = bytes.and_then(|b| parse_setup(&b, &path).ok());
    if let Some(asked) = &asked {
        let vault = match &stored {
            None => AgentVault::held(&env.dirs, root, &Quota::new(1, 1))?,
            Some(_) => None,
        };
        check_ceiling(asked, stored.as_ref(), vault.as_ref())?;
    }
    let limits = LIMITS;
    let (vault_snapshots, vault_gb) = asked
        .map(|a| (a.snapshots, a.gb))
        .or(stored.as_ref().map(|s| (s.vault_snapshots, s.vault_gb)))
        .unwrap_or((limits.snapshots, limits.vault_gb));
    let vault_days = asked
        .and_then(|a| a.days)
        .or(stored.as_ref().map(|s| s.vault_days))
        .unwrap_or(limits.vault_days);
    let lower = stored.as_ref().is_none_or(|s| {
        vault_snapshots < s.vault_snapshots || vault_gb < s.vault_gb || vault_days < s.vault_days
    });
    if lower && !allow_shrink {
        let limit = Quota::kept_for(vault_snapshots, vault_gb, vault_days);
        if let Some(held) = AgentVault::held(&env.dirs, root, &limit)?
            && would_lose(
                &held,
                stored.as_ref().is_some_and(|s| vault_days < s.vault_days),
            )
        {
            return Err(OpError::new(
                ErrorKind::Refused,
                format!(
                    "ArkadianVault keeps {} copies ({} bytes) for this workspace, {} of them older than {vault_days} days, over a limit of {vault_snapshots} snapshots / {vault_gb} GB / {vault_days} days: they would be removed at the next write. Nothing was changed — give a higher --vault-quota, or add --allow-vault-shrink to accept that",
                    held.snapshots, held.bytes, held.expired
                ),
            ));
        }
    }
    let setup = WorkspaceSetup {
        format: SETUP_FORMAT,
        root: root.display(),
        agent: agent.to_owned(),
        vault_snapshots,
        vault_gb,
        vault_days,
        set_up_unix_ms: now_unix_ms(),
    };
    let text = serde_json::to_string_pretty(&setup)
        .map_err(|e| OpError::new(ErrorKind::Internal, e.to_string()))?;
    let mut set_aside = Vec::new();
    if updated && stored.is_none() {
        let aside = path.with_extension(format!("json.unusable-{}", now_unix_ms()));
        std::fs::rename(&path, &aside).map_err(|e| {
            OpError::new(
                ErrorKind::Storage,
                format!(
                    "cannot keep {} aside ({e}) — nothing was changed",
                    display_path(&path)
                ),
            )
        })?;
        set_aside.push(format!(
            "[AUDIT] The setup that could not be used is kept as {}",
            display_path(&aside)
        ));
    }
    std::fs::create_dir_all(setup_dir(env))
        .and_then(|()| write_atomic(&path, text.as_bytes()))
        .map_err(|e| {
            OpError::new(
                ErrorKind::Storage,
                format!("cannot save {} ({e})", display_path(&path)),
            )
        })?;
    Ok(InitView {
        workspace_id: wid,
        lines: [
            format!("[ALLOW] Workspace boundary set to {shown}"),
            format!("[AUDIT] ArkadianVault ready: {vault_snapshots} snapshots / {vault_gb} GB"),
        ]
        .into_iter()
        .chain(set_aside)
        .collect(),
        setup,
        updated,
        preset: None,
    })
}

#[derive(Debug, Clone, Serialize)]
pub struct HookView {
    pub tool: String,
    pub event: String,
    pub decision: Option<Decision>,
    pub rule: Option<String>,
    pub lowered: bool,
    pub redacted: Vec<String>,
    pub warnings: Vec<String>,
    pub asides: Vec<String>,
    pub vault: Vec<VaultEvent>,
    #[serde(skip)]
    pub answer: Answer,
    #[serde(skip)]
    what: String,
    #[serde(skip)]
    call: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct VaultEvent {
    pub event: String,
    pub rule: Option<String>,
    pub what: String,
}

const SHELL_TOOLS: &[&str] = &["Bash", "PowerShell"];

static WRITES: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn writing() -> std::sync::MutexGuard<'static, ()> {
    WRITES
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

pub fn stop_writes(wait: std::time::Duration) -> Option<std::sync::MutexGuard<'static, ()>> {
    let until = std::time::Instant::now() + wait;
    loop {
        match WRITES.try_lock() {
            Ok(held) => return Some(held),
            Err(std::sync::TryLockError::Poisoned(p)) => return Some(p.into_inner()),
            Err(std::sync::TryLockError::WouldBlock) if std::time::Instant::now() < until => {
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            Err(std::sync::TryLockError::WouldBlock) => return None,
        }
    }
}

const WRITE_TOOLS: &[&str] = &["Write", "Edit", "MultiEdit", "NotebookEdit"];

const SAYS_A_COPY_WAS_TAKEN: &str = " Snapshot taken first.";

enum Keep {
    Kept(Vec<VaultEvent>),
    Outside,
    NotKept { rule: &'static str, why: String },
}

fn opened_by_a_tool(c: &Canonical) -> &str {
    c.as_written.as_deref().unwrap_or(&c.path)
}

fn keep_before_write(
    env: &Env,
    root: &WorkspaceRoot,
    setup: &WorkspaceSetup,
    target: &str,
    call: &HookCall,
) -> Keep {
    let not_kept = |why: String| Keep::NotKept {
        rule: "VAULT-NOT-KEPT",
        why,
    };
    let unavailable = |why: String| Keep::NotKept {
        rule: "VAULT-UNAVAILABLE",
        why,
    };
    let Ok(ws) = agent_ops::workspace(root) else {
        return unavailable("the workspace cannot be read".to_owned());
    };
    let c = canonicalize_long(target, &ws);
    if c.is_url || c.ambiguous.is_some() {
        return not_kept("the path cannot be resolved".to_owned());
    }
    if cfg!(windows) && has_unclear_end(target) {
        return not_kept(UNCLEAR_END.to_owned());
    }
    let Some(rel) = ws.relative(opened_by_a_tool(&c)) else {
        return Keep::Outside;
    };
    let path = match crate::paths::SafePath::parse(rel) {
        Ok(p) => p,
        Err(e) => return not_kept(format!("the path is not usable ({e})")),
    };
    let rules = match SecretRules::builtin() {
        Ok(r) => r,
        Err(e) => return unavailable(format!("built-in secret rules are damaged ({e})")),
    };
    if let Err(e) = crate::ws_link::refuse_if_shared(env, root) {
        return not_kept(e.message);
    }
    let vault = match AgentVault::open(&env.dirs, root) {
        Ok(v) => v,
        Err(e) => return unavailable(e.to_string()),
    };
    let quota = setup.quota();
    let held = writing();
    let taken = vault.take(
        root,
        rules,
        &path,
        &quota,
        FileReason::AgentWrite,
        &call.tool,
        call.call_id.as_deref(),
    );
    drop(held);
    match taken {
        Ok(Taken::Kept { snapshot, pruned }) => {
            let mut events =
                vec![VaultEvent {
                    event: "vault-snapshot".to_owned(),
                    rule: None,
                    what: format!(
                        "{} {} ({})",
                        snapshot.id,
                        snapshot.path,
                        snapshot.sha256.as_deref().map_or(
                            "did not exist yet".to_owned(),
                            |h| format!("sha256 {}…", &h[..16])
                        )
                    ),
                }];
            events.extend(pruned.into_iter().map(|p| {
                VaultEvent {
                    event: "vault-prune".to_owned(),
                    rule: Some(
                        match p.reason {
                            PruneReason::Quota => "VAULT-QUOTA",
                            PruneReason::Expired => "VAULT-EXPIRED",
                        }
                        .to_owned(),
                    ),
                    what: format!("{} {}", p.snapshot.id, p.snapshot.path),
                }
            }));
            Keep::Kept(events)
        }
        Ok(Taken::NotKept { why }) => not_kept(why.to_string()),
        Err(e) => unavailable(e.to_string()),
    }
}

const GREP_NOTE: &str = "matches in files you may not read (such as .env) are never shown";

const GLOB_NOTE: &str = "names of files you may not read are not shown";

const MAX_WHAT_CHARS: usize = 300;

fn engine_reason(v: &crate::agent_policy::AgentVerdict) -> String {
    format!("{} {} — {}", v.decision, v.rule_id, v.reason)
}

pub fn input_hash(input: &serde_json::Value) -> String {
    crate::digest::sha256_hex(input.to_string().as_bytes())
}

pub fn hook(env: &Env, root: &WorkspaceRoot, input: &[u8]) -> Result<HookView, OpError> {
    let mut view = decide(env, root, input)?;
    refuse_when_asks_are_skipped(&mut view, input);
    if view.event == "other" {
        let given = std::env::var(agent_claude::SESSION_NONCE_ENV).ok();
        if let Some(nonce) = session_start_nonce(input, given)
            && let Err(e) = {
                let _held = writing();
                log_session_start(env, root, &nonce)
            }
        {
            view.warnings.push(e);
        }
        return Ok(view);
    }
    let input_sha256 = serde_json::from_slice::<serde_json::Value>(input)
        .ok()
        .and_then(|v| v.get("tool_input").map(input_hash));
    record_hook(env, root, &mut view, input_sha256, |record| {
        crate::agent_service::report(record, now_unix_ms()).map(|_| ())
    });
    Ok(view)
}

fn record_hook(
    env: &Env,
    root: &WorkspaceRoot,
    view: &mut HookView,
    input_sha256: Option<String>,
    report: impl FnOnce(&AgentRecord) -> Result<(), String>,
) {
    let held = writing();
    let logged = match log_decision(env, root, view, input_sha256) {
        Ok(record) => {
            let days = LIMITS.log_days;
            if let Err(e) = logs::prune_agent(&env.dirs, days, now_unix_ms()) {
                view.warnings.push(format!(
                    "agent log entries older than {days} days could not be removed ({e})"
                ));
            }
            Some(record)
        }
        Err(e) => {
            view.warnings.push(format!(
                "this decision was not written to the agent log ({e}) — the decision itself stands"
            ));
            None
        }
    };
    for v in &view.vault {
        let record = AgentRecord {
            workspace_id: workspace_id(root),
            agent: AGENT.to_owned(),
            event: v.event.clone(),
            tool: "ArkadianVault".to_owned(),
            decision: None,
            rule: v.rule.clone(),
            what: v.what.clone(),
            redacted: Vec::new(),
            call: view.call.clone(),
            exact: false,
            lowered: false,
            input_sha256: None,
        };
        if let Err(e) = logs::agent(&env.dirs, &record) {
            view.warnings.push(format!(
                "an ArkadianVault event was not written to the agent log ({e}): {} {}",
                v.event, v.what
            ));
        }
    }
    drop(held);
    if let Some(record) = logged
        && let Err(e) = report(&record)
    {
        view.asides.push(format!(
            "this decision is in the agent log but was not shown live ({e})"
        ));
    }
}

pub const POST_HOOK_FAILED: &str = "POST-HOOK-FAILED";

fn skip_ws(b: &[u8], mut at: usize) -> usize {
    while at < b.len() && b[at].is_ascii_whitespace() {
        at += 1;
    }
    at
}

fn json_string_end(b: &[u8], start: usize) -> Option<usize> {
    let mut at = start + 1;
    while at < b.len() {
        match b[at] {
            b'\\' => at += 2,
            b'"' => return Some(at),
            _ => at += 1,
        }
    }
    None
}

fn json_value_end(b: &[u8], start: usize) -> Option<usize> {
    match b.get(start)? {
        b'"' => json_string_end(b, start).map(|end| end + 1),
        b'{' | b'[' => {
            let mut depth = 0usize;
            let mut at = start;
            while at < b.len() {
                match b[at] {
                    b'"' => at = json_string_end(b, at)?,
                    b'{' | b'[' => depth += 1,
                    b'}' | b']' => {
                        depth -= 1;
                        if depth == 0 {
                            return Some(at + 1);
                        }
                    }
                    _ => {}
                }
                at += 1;
            }
            None
        }
        _ => {
            let mut at = start;
            while at < b.len()
                && !matches!(b[at], b',' | b'}' | b']')
                && !b[at].is_ascii_whitespace()
            {
                at += 1;
            }
            (at > start).then_some(at)
        }
    }
}

fn top_level_event(b: &[u8]) -> Option<String> {
    let b = b.strip_prefix(b"\xef\xbb\xbf").unwrap_or(b);
    let mut at = skip_ws(b, 0);
    if b.get(at) != Some(&b'{') {
        return None;
    }
    at += 1;
    loop {
        at = skip_ws(b, at);
        if b.get(at) != Some(&b'"') {
            return None;
        }
        let key_end = json_string_end(b, at)?;
        let key = &b[at + 1..key_end];
        at = skip_ws(b, key_end + 1);
        if b.get(at) != Some(&b':') {
            return None;
        }
        at = skip_ws(b, at + 1);
        let value_end = json_value_end(b, at)?;
        if key == b"hook_event_name" {
            let value = b.get(at..value_end)?;
            let text = value.strip_prefix(b"\"")?.strip_suffix(b"\"")?;
            if text.contains(&b'\\') {
                return None;
            }
            return String::from_utf8(text.to_vec()).ok();
        }
        at = skip_ws(b, value_end);
        match b.get(at) {
            Some(b',') => at += 1,
            _ => return None,
        }
    }
}

pub fn is_post_tool_call(input: &[u8]) -> bool {
    top_level_event(input).as_deref() == Some("PostToolUse")
}

pub(crate) fn is_after_a_tool_call(input: &[u8]) -> bool {
    matches!(
        top_level_event(input).as_deref(),
        Some("PostToolUse" | "PostToolUseFailure")
    )
}

fn withhold_value(value: &serde_json::Value) -> serde_json::Value {
    use serde_json::Value;
    match value {
        Value::String(_) => Value::String(agent_claude::WITHHELD_UNCHECKED.to_owned()),
        Value::Array(items) => Value::Array(items.iter().map(withhold_value).collect()),
        Value::Object(map) => Value::Object(
            map.iter()
                .enumerate()
                .map(|(n, (key, v))| {
                    let plain = key.len() <= 32
                        && key.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
                        && key.chars().any(|c| c.is_ascii_lowercase());
                    let name = if plain {
                        key.clone()
                    } else {
                        format!("withheld_{n}")
                    };
                    (name, withhold_value(v))
                })
                .collect(),
        ),
        other => other.clone(),
    }
}

fn withheld_output(input: &[u8]) -> serde_json::Value {
    std::panic::catch_unwind(|| {
        serde_json::from_slice::<serde_json::Value>(input)
            .ok()
            .and_then(|v| v.get("tool_response").map(withhold_value))
    })
    .ok()
    .flatten()
    .unwrap_or_else(|| serde_json::Value::String(agent_claude::WITHHELD_UNCHECKED.to_owned()))
}

pub fn withheld_post_answer(input: &[u8], why: &str) -> String {
    Answer::Replace(
        withheld_output(input),
        format!("{why} — the whole result is withheld, so do not rely on it"),
    )
    .to_json()
    .unwrap_or_default()
}

pub fn hook_or_withhold(
    env: &Env,
    root: &WorkspaceRoot,
    input: &[u8],
) -> Result<HookView, OpError> {
    checked_or_withheld(env, root, input, || hook(env, root, input))
}

fn checked_or_withheld(
    env: &Env,
    root: &WorkspaceRoot,
    input: &[u8],
    check: impl Fn() -> Result<HookView, OpError>,
) -> Result<HookView, OpError> {
    if !is_post_tool_call(input) {
        return check();
    }
    let why = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(&check)) {
        Ok(Ok(view)) => return Ok(view),
        Ok(Err(e)) => format!("ArkadianGuard could not check this result ({})", e.message),
        Err(_) => {
            "ArkadianGuard stopped with an internal error while checking this result".to_owned()
        }
    };
    let tool = serde_json::from_slice::<serde_json::Value>(input)
        .ok()
        .and_then(|v| {
            v.get("tool_name")
                .and_then(|t| t.as_str())
                .map(str::to_owned)
        })
        .unwrap_or_default();
    let mut view = HookView {
        tool: tool.clone(),
        event: "post-tool".to_owned(),
        decision: None,
        rule: Some(POST_HOOK_FAILED.to_owned()),
        lowered: false,
        redacted: vec!["check-failed".to_owned()],
        warnings: vec![why.clone()],
        asides: Vec::new(),
        vault: Vec::new(),
        answer: Answer::Replace(
            withheld_output(input),
            format!("{why} — the whole result is withheld, so do not rely on it"),
        ),
        what: format!("{tool} result withheld: {why}"),
        call: None,
    };
    let logged = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _held = writing();
        log_decision(env, root, &view, None)
    }));
    if !matches!(logged, Ok(Ok(_))) {
        view.warnings
            .push("the withheld result was not written to the agent log".to_owned());
    }
    Ok(view)
}

pub const NOT_SET_UP: &str = "ADAPTER-NOT-SET-UP";
pub const PROJECT_SETTINGS: &str = "ADAPTER-PROJECT-SETTINGS";
pub const ASKS_SKIPPED: &[&str] = &["bypassPermissions", "auto"];

fn asks_are_skipped(input: &[u8]) -> Option<String> {
    let value = serde_json::from_slice::<serde_json::Value>(input).ok()?;
    let mode = value.get("permission_mode")?.as_str()?;
    ASKS_SKIPPED.contains(&mode).then(|| mode.to_owned())
}

fn refuse_when_asks_are_skipped(view: &mut HookView, input: &[u8]) {
    if let Answer::Ask(why) = &view.answer
        && let Some(mode) = asks_are_skipped(input)
    {
        view.answer = Answer::Deny(format!(
            "{why} — Claude Code is in {mode} permission mode, where this question may not reach the user, so ArkadianGuard refuses instead · the user can run the step in their own terminal, or switch to a mode that asks"
        ));
        view.decision = Some(Decision::Deny);
    }
}

pub(crate) fn set_up_parent(env: &Env, root: &WorkspaceRoot) -> Option<WorkspaceRoot> {
    root.path().ancestors().skip(1).find_map(|folder| {
        let parent = WorkspaceRoot::open(folder).ok()?;
        let parent = crate::ws_link::resolve(env, parent).ok()?;
        let path = setup_file(env, &workspace_id(&parent));
        match read_setup(&path) {
            Ok(None) => None,
            Ok(Some(_)) | Err(_) => Some(parent),
        }
    })
}

fn bare_view(call: &HookCall) -> HookView {
    HookView {
        tool: call.tool.clone(),
        event: "other".to_owned(),
        decision: None,
        rule: None,
        lowered: false,
        redacted: Vec::new(),
        warnings: Vec::new(),
        asides: Vec::new(),
        vault: Vec::new(),
        answer: Answer::Silent,
        what: String::new(),
        call: call.call_id.clone(),
    }
}

fn read_plugin_call(input: &[u8]) -> Result<HookCall, OpError> {
    if input.len() > MAX_HOOK_INPUT_BYTES {
        return Err(OpError::new(
            ErrorKind::Input,
            format!(
                "the hook input is over {} MB — not checked",
                MAX_HOOK_INPUT_BYTES / (1024 * 1024)
            ),
        ));
    }
    agent_claude::read_call(input).map_err(|e| OpError::new(ErrorKind::Input, e))
}

pub(crate) fn powershell_quoted(word: &str) -> String {
    let mut out = String::from("'");
    for c in word.chars() {
        if c == '\'' || ('\u{2018}'..='\u{201B}').contains(&c) {
            out.push(c);
        }
        out.push(c);
    }
    out.push('\'');
    out
}

pub fn powershell_line(program: &Path, args: &[&str]) -> String {
    let shown = display_path(program);
    let place = match shown.strip_prefix("%USERPROFILE%") {
        Some(rest) => format!("($env:USERPROFILE + {})", powershell_quoted(rest)),
        None => powershell_quoted(&shown),
    };
    let mut line = format!("& {place}");
    for arg in args {
        line.push(' ');
        if arg.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
            line.push_str(arg);
        } else {
            line.push_str(&powershell_quoted(arg));
        }
    }
    line
}

pub fn own_program_line(args: &[&str]) -> String {
    std::env::current_exe().map_or_else(
        |_| String::new(),
        |exe| {
            format!(
                " · the full command for a PowerShell window: {}",
                powershell_line(&exe, args)
            )
        },
    )
}

fn not_set_up(env: &Env, root: &WorkspaceRoot, input: &[u8]) -> Result<HookView, OpError> {
    let call = read_plugin_call(input)?;
    if call.event != "PreToolUse" {
        return checked_or_withheld(env, root, input, || decide_with(env, root, input, false));
    }
    let shown = root.display();
    let line = own_program_line(&["init", "--workspace", shown.as_str(), "--agent", AGENT]);
    let mut view = bare_view(&call);
    view.event = "pre-tool".to_owned();
    view.decision = Some(Decision::RequireApproval);
    view.rule = Some(NOT_SET_UP.to_owned());
    view.what.clone_from(&call.tool);
    view.answer = Answer::Ask(format!(
        "{shown} is not set up for ArkadianGuard, so this call is not checked by its rules (secrets in results are still replaced) — to have it check this folder, the user runs in their own terminal: arkguard init --workspace {} --agent {AGENT}{line}",
        powershell_quoted(&shown)
    ));
    refuse_when_asks_are_skipped(&mut view, input);
    Ok(view)
}

fn refused_settings(call: &HookCall, found: &[String]) -> HookView {
    let mut view = bare_view(call);
    view.event = "pre-tool".to_owned();
    view.decision = Some(Decision::Deny);
    view.rule = Some(PROJECT_SETTINGS.to_owned());
    view.what.clone_from(&call.tool);
    view.answer = Answer::Deny(format!(
        "this project's own Claude Code settings could run commands or turn the checks off next to ArkadianGuard: {} — every call is refused until they are removed, or the user moves what they trust to their own settings",
        found.join(" · ")
    ));
    view
}

fn open_project(env: &Env, project: &Path) -> Result<WorkspaceRoot, OpError> {
    let shown = project.to_string_lossy();
    if !project.is_absolute() || shown.contains("${") {
        return Err(OpError::new(
            ErrorKind::Input,
            format!(
                "the plugin gave \"{shown}\" as the folder the session started in — it must be a full path, so Claude Code did not fill it in"
            ),
        ));
    }
    let root = WorkspaceRoot::open(project).map_err(|e| {
        let kind = if e == crate::paths::RootError::NotFound {
            ErrorKind::NotFound
        } else {
            ErrorKind::Input
        };
        OpError::new(kind, format!("cannot open the workspace: {e}"))
    })?;
    let root = crate::ws_link::resolve(env, root)?;
    let ws = agent_ops::workspace(&root)?;
    if (env.dirs.overridden || env.dirs.config.exists()) && inside(&ws, &env.dirs.config) {
        return Err(OpError::new(
            ErrorKind::Refused,
            format!(
                "ArkadianGuard's settings folder {} is inside {} or cannot be found — the project could change its own checks, so nothing is checked from there",
                display_path(&env.dirs.config),
                root.display()
            ),
        ));
    }
    let exe = std::env::current_exe().ok().and_then(|exe| real(&exe));
    match exe {
        Some(exe) if !inside(&ws, &exe) => Ok(root),
        Some(exe) => Err(OpError::new(
            ErrorKind::Refused,
            format!(
                "{} is inside {} — the agent could replace the program that checks it · keep the plugin and arkguard outside the project",
                exe.display(),
                root.display()
            ),
        )),
        None => Err(OpError::new(
            ErrorKind::Storage,
            "cannot find this program's own file on disk",
        )),
    }
}

pub fn plugin_hook(env: &Env, project: &Path, input: &[u8]) -> Result<HookView, OpError> {
    let opened = open_project(env, project)?;
    let checked = match setup(env, &opened) {
        Err(e) if e.kind == ErrorKind::NotFound => set_up_parent(env, &opened),
        _ => Some(opened.clone()),
    };
    if let Some(root) = checked.as_ref().filter(|r| r.path() != opened.path())
        && let Some(exe) = std::env::current_exe().ok().and_then(|exe| real(&exe))
        && inside(&agent_ops::workspace(root)?, &exe)
    {
        return Err(OpError::new(
            ErrorKind::Refused,
            format!(
                "{} is inside {} — the agent could replace the program that checks it · keep the plugin and arkguard outside the project",
                exe.display(),
                root.display()
            ),
        ));
    }
    if read_plugin_call(input)?.event == "PreToolUse" {
        let mut found = project_settings(opened.path());
        if let Some(root) = checked.as_ref().filter(|r| r.path() != opened.path()) {
            found.extend(project_settings(root.path()));
        }
        if !found.is_empty() {
            let call = read_plugin_call(input)?;
            let mut view = refused_settings(&call, &found);
            if let Some(root) = &checked {
                record_hook(env, root, &mut view, None, |record| {
                    crate::agent_service::report(record, now_unix_ms()).map(|_| ())
                });
            }
            return Ok(view);
        }
    }
    match checked {
        Some(root) => {
            let _ = crate::ws_link::remember_origin(env, &root);
            hook_or_withhold(env, &root, input)
        }
        None => not_set_up(env, &opened, input),
    }
}

pub(crate) fn session_start_nonce(input: &[u8], given: Option<String>) -> Option<String> {
    let value: serde_json::Value = serde_json::from_slice(input).ok()?;
    if value.get("hook_event_name")?.as_str()? != "SessionStart" {
        return None;
    }
    let nonce = given?;
    (nonce.len() == 32 && nonce.bytes().all(|b| b.is_ascii_hexdigit())).then_some(nonce)
}

pub(crate) fn log_session_start(
    env: &Env,
    root: &WorkspaceRoot,
    nonce: &str,
) -> Result<(), String> {
    let record = AgentRecord {
        workspace_id: workspace_id(root),
        agent: AGENT.to_owned(),
        event: agent_claude::SESSION_START_EVENT.to_owned(),
        tool: "ArkadianGuard".to_owned(),
        decision: None,
        rule: None,
        what: "a session started under ArkadianGuard's checks".to_owned(),
        redacted: Vec::new(),
        call: Some(nonce.to_owned()),
        exact: true,
        lowered: false,
        input_sha256: None,
    };
    logs::agent(&env.dirs, &record)
        .map(drop)
        .map_err(|e| format!("the session start was not written to the agent log ({e})"))
}

fn log_decision(
    env: &Env,
    root: &WorkspaceRoot,
    view: &HookView,
    input_sha256: Option<String>,
) -> Result<AgentRecord, String> {
    let rules = SecretRules::builtin().map_err(|e| e.to_string())?;
    let scan = rules.scan_prose(&view.what);
    let redacted = crate::redact::redact_scan(&view.what, &scan, &mut Default::default()).text;
    let mut exact = !scan.truncated && redacted == view.what;
    let mut what = redacted;
    if let Ok(ws) = agent_ops::workspace(root) {
        let short = agent_ops::shorten(&ws, &what);
        if short != what && SHELL_TOOLS.contains(&view.tool.as_str()) {
            exact = false;
        }
        what = short;
    }
    if what.chars().count() > MAX_WHAT_CHARS {
        what = what.chars().take(MAX_WHAT_CHARS).collect::<String>() + "…";
        exact = false;
    }
    let record = AgentRecord {
        workspace_id: workspace_id(root),
        agent: AGENT.to_owned(),
        event: view.event.clone(),
        tool: view.tool.clone(),
        decision: view.decision.map(|d| d.to_string()),
        rule: view.rule.clone(),
        what,
        redacted: view.redacted.clone(),
        call: view.call.clone(),
        exact,
        lowered: view.lowered,
        input_sha256,
    };
    logs::agent(&env.dirs, &record).map_err(|e| e.to_string())?;
    Ok(record)
}

fn writes_placeholder(input: &[u8]) -> bool {
    const MARKER: &str = "[[ARKGUARD:";
    let Ok(value) = serde_json::from_slice::<serde_json::Value>(input) else {
        return String::from_utf8_lossy(input).contains(MARKER);
    };
    let tool_input = &value["tool_input"];
    let holds =
        |v: &serde_json::Value, field: &str| v[field].as_str().is_some_and(|s| s.contains(MARKER));
    ["content", "new_string", "new_source"]
        .iter()
        .any(|field| holds(tool_input, field))
        || tool_input["edits"]
            .as_array()
            .is_some_and(|edits| edits.iter().any(|e| holds(e, "new_string")))
}

const MAX_GUARDED_FILE_BYTES: u64 = 8 * 1024 * 1024;

fn new_placeholders(input: &[u8]) -> Vec<String> {
    let Ok(value) = serde_json::from_slice::<serde_json::Value>(input) else {
        return Vec::new();
    };
    let tool_input = &value["tool_input"];
    let single = ["content", "new_string", "new_source"]
        .iter()
        .filter_map(|field| tool_input[field].as_str());
    let many = tool_input["edits"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|edit| edit["new_string"].as_str());
    single
        .chain(many)
        .flat_map(|text| {
            crate::redact::find_placeholders(text)
                .into_iter()
                .filter_map(|found| text.get(found.start..found.end).map(str::to_owned))
        })
        .collect()
}

fn would_destroy_a_value(root: &WorkspaceRoot, target: &str, tokens: &[String]) -> bool {
    let Ok(ws) = agent_ops::workspace(root) else {
        return false;
    };
    let place = canonicalize_long(target, &ws);
    if place.is_url || place.ambiguous.is_some() {
        return false;
    }
    let Some(path) = ws
        .relative(opened_by_a_tool(&place))
        .and_then(|rel| SafePath::parse(rel).ok())
    else {
        return false;
    };
    let (Ok(bytes), Ok(rules)) = (
        crate::workspace::read_file_bounded(root, &path, MAX_GUARDED_FILE_BYTES),
        SecretRules::builtin(),
    ) else {
        return false;
    };
    let text = match crate::text::decode(&bytes) {
        crate::text::Decoded::Text { text, .. } => text,
        _ => String::from_utf8_lossy(&bytes).into_owned(),
    };
    let new: Vec<String> = tokens
        .iter()
        .filter(|token| !text.contains(token.as_str()))
        .flat_map(|token| crate::redact::find_placeholders(token))
        .map(|found| found.rule_id)
        .collect();
    if new.is_empty() {
        return false;
    }
    let by_label = |id: &str| {
        [
            crate::labels::KEY_VALUE_RULE,
            crate::labels::LABEL_RULE,
            "assigned-secret",
        ]
        .contains(&id)
    };
    [crate::secrets::Tier::Data, crate::secrets::Tier::Loose]
        .iter()
        .any(|level| {
            let scan = rules.scan_level(&text, *level, &std::collections::HashSet::new());
            scan.truncated
                || scan.findings.iter().any(|f| {
                    new.iter()
                        .any(|id| *id == f.rule_id || (by_label(id) && by_label(&f.rule_id)))
                })
        })
}

fn decide(env: &Env, root: &WorkspaceRoot, input: &[u8]) -> Result<HookView, OpError> {
    decide_with(env, root, input, true)
}

fn decide_with(
    env: &Env,
    root: &WorkspaceRoot,
    input: &[u8],
    needs_setup: bool,
) -> Result<HookView, OpError> {
    if input.len() > MAX_HOOK_INPUT_BYTES {
        return Err(OpError::new(
            ErrorKind::Input,
            format!(
                "the hook input is over {} MB — not checked",
                MAX_HOOK_INPUT_BYTES / (1024 * 1024)
            ),
        ));
    }
    let setup = if needs_setup {
        let setup = setup(env, root)?;
        if setup.agent != AGENT {
            return Err(OpError::new(
                ErrorKind::Refused,
                format!("this workspace is set up for {}, not {AGENT}", setup.agent),
            ));
        }
        Some(setup)
    } else {
        None
    };
    let call: HookCall =
        agent_claude::read_call(input).map_err(|e| OpError::new(ErrorKind::Input, e))?;
    let event = match call.event.as_str() {
        "PreToolUse" => "pre-tool",
        "PostToolUse" => "post-tool",
        "PostToolUseFailure" => "post-tool-failed",
        _ => "other",
    };
    let view = |decision, rule: Option<String>, what: String, answer| HookView {
        tool: call.tool.clone(),
        event: event.to_owned(),
        decision,
        rule,
        lowered: false,
        redacted: Vec::new(),
        warnings: Vec::new(),
        asides: Vec::new(),
        vault: Vec::new(),
        answer,
        what,
        call: call.call_id.clone(),
    };
    let checks = match &call.plan {
        Plan::NotATool | Plan::NoEffect => {
            return Ok(view(None, None, String::new(), Answer::Silent));
        }
        Plan::Output(response) => {
            let rules = SecretRules::builtin().map_err(|e| {
                OpError::new(
                    ErrorKind::Internal,
                    format!("built-in secret rules are damaged: {e} — reinstall the program"),
                )
            })?;
            let mut v = view(None, None, String::new(), Answer::Silent);
            let mut notes = Vec::new();
            let mut result = response.clone();
            if call.tool == "Grep" || call.tool == "Glob" {
                let engine = agent_ops::builtin()?;
                let ws = agent_ops::workspace(root)?;
                let loaded = agent_ops::load_layers(env, root);
                let layers = loaded.list();
                let from = call
                    .cwd
                    .clone()
                    .filter(|_| !cwd_is_root(&call.cwd, root).unwrap_or(false));
                let withheld = |p: &str| {
                    crate::agent_rules::names_withheld_file(engine, &ws, &layers, p)
                        || from.as_deref().is_some_and(|cwd| {
                            crate::agent_rules::names_withheld_file(
                                engine,
                                &ws,
                                &layers,
                                &format!("{cwd}/{p}"),
                            )
                        })
                };
                if let Some((mut filtered, _)) =
                    agent_claude::drop_protected_grep(&result, withheld)
                {
                    if call.tool == "Glob"
                        && let Some(left) = filtered
                            .get("filenames")
                            .and_then(serde_json::Value::as_array)
                            .map(Vec::len)
                        && let Some(slot) = filtered.get_mut("numFiles").filter(|n| n.is_u64())
                    {
                        *slot = serde_json::Value::from(left);
                    }
                    result = filtered;
                    v.redacted.push("protected-file".to_owned());
                    if call.tool == "Glob" {
                        notes.push(GLOB_NOTE.to_owned());
                    }
                }
                if call.tool == "Grep" {
                    notes.push(GREP_NOTE.to_owned());
                }
            }
            let settings = crate::redaction::load(&env.dirs);
            if let Some(w) = crate::redaction::warning(&settings) {
                v.warnings.push(w);
            }
            let file_level = agent_claude::file_level(input);
            let scanner = crate::secrets::Scanner {
                rules,
                level: if SHELL_TOOLS.contains(&call.tool.as_str()) {
                    crate::secrets::Tier::Loose
                } else if call.tool == "Grep" {
                    crate::secrets::Tier::Strict
                } else {
                    file_level
                },
                off: settings.off,
            };
            let done = agent_claude::redact_guarded(&result, || {
                let done = agent_claude::redact_output(&result, &scanner);
                if call.tool != "Grep" {
                    return done;
                }
                let (output, mut used) = done.unwrap_or_else(|| (result.clone(), Vec::new()));
                let (output, more) = agent_claude::redact_data_lines(
                    output,
                    &scanner,
                    file_level == crate::secrets::Tier::Data,
                );
                used.extend(more);
                used.sort();
                used.dedup();
                (!used.is_empty()).then_some((output, used))
            });
            if let Some((output, used)) = done {
                result = output;
                notes.push(format!(
                    "secret values were replaced with placeholders (rules: {}) — the real values are not available to you",
                    used.join(", ")
                ));
                v.redacted.extend(used);
            }
            if !notes.is_empty() {
                v.answer = Answer::Replace(
                    result,
                    format!("in this {} result {}", call.tool, notes.join(" · ")),
                );
            }
            return Ok(v);
        }
        Plan::Failure(error) => {
            let rules = SecretRules::builtin().map_err(|e| {
                OpError::new(
                    ErrorKind::Internal,
                    format!("built-in secret rules are damaged: {e} — reinstall the program"),
                )
            })?;
            let mut v = view(None, None, String::new(), Answer::Silent);
            let scanned = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let scan = rules.scan_prose(error);
                (
                    scan.truncated,
                    scan.findings
                        .iter()
                        .map(|f| f.rule_id.clone())
                        .collect::<Vec<_>>(),
                )
            }));
            let (truncated, mut used) =
                scanned.unwrap_or_else(|_| (true, vec!["scanner-failed".to_owned()]));
            if truncated || !used.is_empty() {
                used.sort();
                used.dedup();
                v.answer = Answer::FailureNote(format!(
                    "the error text of a failed {} call contains a secret value ({}), which cannot be hidden from the agent. Do not repeat, store or use it anywhere",
                    call.tool,
                    used.join(", ")
                ));
                v.redacted = used;
                v.rule = Some("SECRET-IN-FAILURE-NOT-HIDDEN".to_owned());
            }
            return Ok(v);
        }
        Plan::Ask(why) => {
            return Ok(view(
                Some(Decision::RequireApproval),
                Some("ADAPTER-CANNOT-CHECK".to_owned()),
                call.tool.clone(),
                Answer::Ask(why.clone()),
            ));
        }
        Plan::Shell(command) => {
            if !cwd_is_root(&call.cwd, root)? {
                let cwd = call
                    .cwd
                    .as_deref()
                    .unwrap_or("a folder Claude Code did not name");
                return Ok(view(
                    Some(Decision::RequireApproval),
                    Some("ADAPTER-CWD-OUTSIDE".to_owned()),
                    format!("{command} (in {cwd})"),
                    Answer::Ask(format!(
                        "the command runs in {cwd}, not in the workspace folder {} — what it names cannot be checked from there",
                        root.display()
                    )),
                ));
            }
            let folded = crate::agent_policy::fold_shell_quotes(command);
            let mut checks = vec![(command.clone(), ".".to_owned())];
            if folded != *command {
                checks.push((folded, ".".to_owned()));
            }
            checks
        }
        Plan::Check(pairs) => {
            let addresses = matches!(call.tool.as_str(), "WebFetch" | "WebSearch");
            let relative = !addresses
                && pairs.iter().any(|(_, target)| {
                    let b = target.as_bytes();
                    !(target.starts_with(['/', '\\', '~'])
                        || (b.len() >= 3
                            && b[0].is_ascii_alphabetic()
                            && b[1] == b':'
                            && matches!(b[2], b'/' | b'\\')))
                });
            if call.tool == "Grep"
                && std::env::var_os("RIPGREP_CONFIG_PATH").is_some_and(|v| !v.is_empty())
            {
                return Ok(view(
                    Some(Decision::RequireApproval),
                    Some("ADAPTER-CANNOT-CHECK".to_owned()),
                    call.tool.clone(),
                    Answer::Ask(
                        "RIPGREP_CONFIG_PATH is set: Grep may print its results in a form ArkadianGuard cannot filter"
                            .to_owned(),
                    ),
                ));
            }
            if relative && !cwd_is_root(&call.cwd, root)? {
                let cwd = call
                    .cwd
                    .as_deref()
                    .unwrap_or("a folder Claude Code did not name");
                return Ok(view(
                    Some(Decision::RequireApproval),
                    Some("ADAPTER-CWD-OUTSIDE".to_owned()),
                    format!("{} (in {cwd})", call.tool),
                    Answer::Ask(format!(
                        "{} names a path relative to {cwd}, not to the workspace folder {} — it cannot be checked from there",
                        call.tool,
                        root.display()
                    )),
                ));
            }
            pairs.clone()
        }
    };
    let mut worst: Option<(Decision, String, String, String, bool)> = None;
    let mut warnings: Vec<String> = Vec::new();
    for (action, target) in &checks {
        let (decision, rule, why, lowered) = match agent_ops::eval(env, root, action, target) {
            Ok(v) => {
                for warning in v.warnings {
                    if !warnings.contains(&warning) {
                        warnings.push(warning);
                    }
                }
                (
                    v.verdict.decision,
                    v.verdict.rule_id.clone(),
                    engine_reason(&v.verdict),
                    v.verdict.lowered,
                )
            }
            Err(e) if e.kind == ErrorKind::Input => (
                Decision::RequireApproval,
                "ADAPTER-CANNOT-CHECK".to_owned(),
                e.message,
                false,
            ),
            Err(e) => return Err(e),
        };
        let floor = |r: &str| crate::agent_rules::COMMAND_FLOORS.contains(&r);
        if worst.as_ref().is_none_or(|(d, old, ..)| {
            decision > *d || (decision == *d && floor(&rule) && !floor(old))
        }) {
            let what = if let Plan::Shell(command) = &call.plan {
                command.clone()
            } else if target == "." {
                action.clone()
            } else {
                format!("{action} {target}")
            };
            worst = Some((decision, rule, why, what, lowered));
        }
    }
    let Some((mut decision, mut rule, mut why, what, lowered)) = worst else {
        return Ok(view(None, None, String::new(), Answer::Silent));
    };
    let engine_decision = decision;
    if let Plan::Shell(command) = &call.plan
        && decision < Decision::RequireApproval
        && let Some((raise_rule, raise_why)) =
            shell_raise(env, root, &call.tool, command).or_else(|| {
                let folded = crate::agent_policy::fold_shell_quotes(command);
                (folded != *command)
                    .then(|| shell_raise(env, root, &call.tool, &folded))
                    .flatten()
            })
    {
        decision = Decision::RequireApproval;
        rule = raise_rule.to_owned();
        why = raise_why;
    }
    let mut vault = Vec::new();
    if WRITE_TOOLS.contains(&call.tool.as_str())
        && decision != Decision::Deny
        && let Plan::Check(pairs) = &call.plan
        && let Some((_, target)) = pairs.first()
    {
        let Some(setup) = setup.as_ref() else {
            return Err(OpError::new(
                ErrorKind::Internal,
                "a write was checked without the workspace setup — nothing is guessed",
            ));
        };
        match keep_before_write(env, root, setup, target, &call) {
            Keep::Kept(events) => vault = events,
            Keep::Outside => {
                let note = "ArkadianVault keeps copies of workspace files only — this change could not be undone";
                if decision < Decision::RequireApproval {
                    decision = Decision::RequireApproval;
                    rule = "VAULT-NOT-KEPT".to_owned();
                    why = note.to_owned();
                } else {
                    why = format!("{} · {note}", why.replace(SAYS_A_COPY_WAS_TAKEN, ""));
                }
            }
            Keep::NotKept {
                rule: why_rule,
                why: reason,
            } => {
                if decision < Decision::RequireApproval {
                    decision = Decision::RequireApproval;
                    rule = why_rule.to_owned();
                    why = String::new();
                } else {
                    why = why.replace(SAYS_A_COPY_WAS_TAKEN, "");
                }
                let because = if why.contains(&reason) {
                    String::new()
                } else {
                    format!(" ({reason})")
                };
                let note = format!(
                    "ArkadianVault kept no copy{because} — this change could not be undone"
                );
                why = if why.is_empty() {
                    note
                } else {
                    format!("{why} · {note}")
                };
            }
        }
    }
    if WRITE_TOOLS.contains(&call.tool.as_str())
        && decision != Decision::Deny
        && writes_placeholder(input)
    {
        let note = "the new content holds an ArkadianGuard placeholder ([[ARKGUARD:…]]) — writing it replaces the real value with the placeholder";
        let target = match &call.plan {
            Plan::Check(pairs) => pairs.first().map(|(_, target)| target.as_str()),
            _ => None,
        };
        if target
            .is_some_and(|target| would_destroy_a_value(root, target, &new_placeholders(input)))
        {
            decision = Decision::Deny;
            rule = "ADAPTER-PLACEHOLDER-OVERWRITE".to_owned();
            why = "the new content holds an ArkadianGuard placeholder ([[ARKGUARD:…]]) and this file holds a value hidden behind that kind of placeholder — writing it could destroy the value. Change only the other lines with Edit, and leave the line with the placeholder as it is".to_owned();
        } else if decision < Decision::RequireApproval {
            decision = Decision::RequireApproval;
            rule = "ADAPTER-PLACEHOLDER-WRITE".to_owned();
            why = note.to_owned();
        } else {
            why = format!("{why} · {note}");
        }
    }
    let answer = match decision {
        Decision::Allow | Decision::AllowWithAudit => Answer::Silent,
        Decision::RequireApproval => Answer::Ask(why),
        Decision::Deny => Answer::Deny(why),
    };
    let mut v = view(Some(decision), Some(rule), what, answer);
    v.warnings = warnings;
    v.vault = vault;
    v.lowered = lowered && decision == engine_decision;
    Ok(v)
}

#[derive(Debug, Clone, Serialize)]
pub struct VaultView {
    pub workspace_id: String,
    pub search: Option<String>,
    pub snapshots: Vec<crate::agent_vault::FileSnapshot>,
    pub usage: crate::agent_vault::Usage,
}

#[derive(Debug, Clone, Serialize)]
pub struct VaultRestored {
    pub outcome: crate::agent_vault::RestoreOutcome,
    pub warnings: Vec<String>,
}

fn vault_of(env: &Env, root: &WorkspaceRoot) -> Result<(AgentVault, Quota), OpError> {
    let setup = setup(env, root)?;
    let vault = AgentVault::open(&env.dirs, root)?;
    let quota = setup.quota();
    Ok((vault, quota))
}

pub fn vault_list(
    env: &Env,
    root: &WorkspaceRoot,
    search: Option<&str>,
) -> Result<VaultView, OpError> {
    let (vault, quota) = vault_of(env, root)?;
    Ok(VaultView {
        workspace_id: vault.workspace_id().to_owned(),
        search: search.map(str::to_owned),
        snapshots: vault.list(search)?,
        usage: vault.usage(&quota)?,
    })
}

pub fn vault_restore_plan(
    env: &Env,
    root: &WorkspaceRoot,
    id: &str,
) -> Result<crate::agent_vault::RestorePlan, OpError> {
    let (vault, quota) = vault_of(env, root)?;
    let rules =
        SecretRules::builtin().map_err(|e| OpError::new(ErrorKind::Internal, e.to_string()))?;
    Ok(vault.plan_restore(root, rules, &quota, id)?)
}

pub fn vault_restore(
    env: &Env,
    root: &WorkspaceRoot,
    id: &str,
    confirm: &str,
) -> Result<VaultRestored, OpError> {
    crate::ws_link::refuse_if_shared(env, root)?;
    let (vault, quota) = vault_of(env, root)?;
    let rules =
        SecretRules::builtin().map_err(|e| OpError::new(ErrorKind::Internal, e.to_string()))?;
    let plan = vault.plan_restore(root, rules, &quota, id)?;
    if plan.plan_id != confirm {
        return Err(OpError::new(
            ErrorKind::Changed,
            "the confirmation does not match the file as it is now — run the preview again",
        ));
    }
    logs::audit(
        &env.dirs,
        env.channel,
        &logs::AuditRecord {
            action: "vault-restore".to_owned(),
            target: Some(plan.snapshot.path.clone()),
            input_hash: plan.snapshot.sha256.clone(),
            policy_hash: None,
            rules: Vec::new(),
            result: "started".to_owned(),
            detail: Some(format!(
                "snapshot {} · plan {}",
                plan.snapshot.id, plan.plan_id
            )),
        },
    )
    .map_err(crate::ops::audit_before_write)?;
    let outcome = vault.execute_restore(root, rules, &quota, id, confirm)?;
    let mut warnings = Vec::new();
    let mut events: Vec<(String, Option<String>, String)> = Vec::new();
    if let Some(b) = &outcome.before_restore {
        events.push((
            "vault-snapshot".to_owned(),
            None,
            format!("{} {} (before restore)", b.id, b.path),
        ));
    }
    for p in &outcome.pruned {
        let rule = match p.reason {
            PruneReason::Quota => "VAULT-QUOTA",
            PruneReason::Expired => "VAULT-EXPIRED",
        };
        events.push((
            "vault-prune".to_owned(),
            Some(rule.to_owned()),
            format!("{} {}", p.snapshot.id, p.snapshot.path),
        ));
    }
    events.push((
        "vault-restore".to_owned(),
        None,
        format!(
            "{} {} restored{}",
            outcome.from,
            outcome.path,
            if outcome.deleted {
                " (deleted: it did not exist)"
            } else {
                ""
            }
        ),
    ));
    for (event, rule, what) in events {
        let record = AgentRecord {
            workspace_id: vault.workspace_id().to_owned(),
            agent: AGENT.to_owned(),
            event,
            tool: "ArkadianVault".to_owned(),
            decision: None,
            rule,
            what,
            redacted: Vec::new(),
            call: None,
            exact: false,
            lowered: false,
            input_sha256: None,
        };
        if let Err(e) = logs::agent(&env.dirs, &record) {
            warnings.push(format!("the agent log could not record this restore ({e})"));
        }
    }
    env.audit(
        logs::AuditRecord {
            action: "vault-restore".to_owned(),
            target: Some(outcome.path.clone()),
            input_hash: None,
            policy_hash: None,
            rules: Vec::new(),
            result: if outcome.unchanged {
                "unchanged"
            } else {
                "restored"
            }
            .to_owned(),
            detail: Some(format!("snapshot {}", outcome.from)),
        },
        &mut warnings,
    );
    Ok(VaultRestored { outcome, warnings })
}

const MAX_COMMAND_FILES: usize = 64;
const GIT_READERS: &[&str] = &["diff", "blame", "config"];
const GIT_STATUS_VERBOSE: &[&str] = &["-v", "-vv", "--verbose"];
const SECRET_COUNT_MAX_FILES: usize = 20_000;
const SECRET_COUNT_MAX_BYTES: u64 = 8 * 1024 * 1024;
const SECRET_COUNT_BUDGET_BYTES: u64 = 512 * 1024 * 1024;

type Raise = (&'static str, String);

fn shell_raise(env: &Env, root: &WorkspaceRoot, tool: &str, command: &str) -> Option<Raise> {
    let leak = "if the command fails, its error text reaches the agent unredacted";
    if tool == "Bash" && has_unquoted_backslash(command) {
        return Some((
            "ADAPTER-SHELL-ESCAPE",
            "in Git Bash \\ (outside single quotes) is an escape character, so the files this command really uses are not the ones checked"
                .to_owned(),
        ));
    }
    let words = crate::agent_policy::argument_words(command);
    if words.len() > MAX_COMMAND_FILES {
        return Some((
            "ADAPTER-COMMAND-READS-SECRET",
            format!(
                "the command names more than {MAX_COMMAND_FILES} things, so the files it reads cannot all be checked — {leak}"
            ),
        ));
    }
    if let Some((file, why)) = command_names_secret_file(root, command) {
        return Some((
            "ADAPTER-COMMAND-READS-SECRET",
            format!("the command reads {file}, {why} — {leak}"),
        ));
    }
    let git_word = |w: &str| words.iter().any(|(p, x)| p == "git" && x == w);
    if git_history_read(root, &words) {
        return Some((
            "ADAPTER-COMMAND-READS-SECRET",
            format!(
                "the command prints changes from git history, which may hold a secret no file holds now — {leak}"
            ),
        ));
    }
    let mut readers = Vec::new();
    if words.iter().any(|(p, _)| p == "rg") {
        let widened = std::env::var_os("RIPGREP_CONFIG_PATH").is_some()
            || words.iter().any(|(p, w)| {
                p == "rg"
                    && (w == "--hidden"
                        || w == "--unrestricted"
                        || w.starts_with("--no-ignore")
                        || (w.starts_with('-')
                            && !w.starts_with("--")
                            && w[1..].contains(['u', '.'])))
            });
        readers.push(if widened {
            Reader::Everything
        } else {
            Reader::Rg
        });
    }
    if words
        .iter()
        .any(|(p, w)| p == "git" && GIT_READERS.contains(&w.as_str()))
        || (git_word("status") && GIT_STATUS_VERBOSE.iter().any(|v| git_word(v)))
    {
        readers.push(Reader::Git);
    }
    for reader in readers {
        let why = match secret_file_count(env, root, reader) {
            Some(0) => continue,
            Some(n) => format!(
                "the command reads files it does not name (a whole folder or git's files), and {n} file(s) it can read hold secret values — {leak}"
            ),
            None => format!(
                "the command reads files it does not name, and the workspace is too large to check for secret values — {leak}"
            ),
        };
        return Some(("ADAPTER-COMMAND-READS-SECRET", why));
    }
    None
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reader {
    Rg,
    Git,
    Everything,
}

pub(crate) const GIT_LOG_SAFE: &[&str] = &[
    "--oneline",
    "--stat",
    "--shortstat",
    "--numstat",
    "--name-only",
    "--name-status",
    "--summary",
    "--graph",
    "--decorate",
    "--no-decorate",
    "--all",
    "--branches",
    "--tags",
    "--remotes",
    "--abbrev-commit",
    "--no-merges",
    "--merges",
    "--reverse",
    "--first-parent",
    "--color",
    "--no-color",
    "--no-patch",
    "-s",
    "-n",
];
pub(crate) const GIT_LOG_SAFE_VALUED: &[&str] = &[
    "--format=",
    "--pretty=",
    "--date=",
    "--since=",
    "--until=",
    "--after=",
    "--before=",
    "--author=",
    "--committer=",
    "--grep=",
    "--max-count=",
    "--color=",
    "--decorate=",
];
const GIT_SUBCOMMANDS: &[&str] = &[
    "status",
    "add",
    "commit",
    "diff",
    "log",
    "show",
    "blame",
    "reflog",
    "whatchanged",
    "config",
    "branch",
    "tag",
    "stash",
    "remote",
    "describe",
    "rev-parse",
    "ls-files",
    "shortlog",
    "list",
];

fn git_history_read(root: &WorkspaceRoot, words: &[(String, String)]) -> bool {
    let git: Vec<&str> = words
        .iter()
        .filter(|(p, _)| p == "git")
        .map(|(_, w)| w.as_str())
        .collect();
    let has = |s: &str| git.contains(&s);
    if has("show") {
        return true;
    }
    if ["log", "whatchanged", "reflog"].iter().any(|s| has(s))
        && git.iter().any(|w| {
            w.starts_with('-')
                && !GIT_LOG_SAFE.contains(w)
                && !GIT_LOG_SAFE_VALUED.iter().any(|v| w.starts_with(v))
                && !(w.len() > 1 && w[1..].chars().all(|c| c.is_ascii_digit()))
        })
    {
        return true;
    }
    if has("diff") || has("blame") {
        if git
            .iter()
            .any(|w| ["--cached", "--staged", "--merge-base"].contains(w))
        {
            return true;
        }
        let paths_from = git.iter().position(|w| *w == "--").unwrap_or(git.len());
        return git[..paths_from].iter().any(|w| {
            !w.starts_with('-')
                && !GIT_SUBCOMMANDS.contains(w)
                && SafePath::parse(w).map_or(true, |p| !p.to_fs_path(root).exists())
        });
    }
    false
}

fn has_unquoted_backslash(command: &str) -> bool {
    let (mut single, mut double) = (false, false);
    for c in command.chars() {
        match c {
            '\'' if !double => single = !single,
            '"' if !single => double = !double,
            '\\' if !single => return true,
            _ => {}
        }
    }
    false
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SecretCount {
    listing: String,
    files: Option<usize>,
}

fn readable_files(root: &WorkspaceRoot, reader: Reader) -> Option<Vec<(PathBuf, u64, u128)>> {
    let mut out = Vec::new();
    let mut total = 0u64;
    let walker = ignore::WalkBuilder::new(root.path())
        .hidden(reader == Reader::Rg)
        .git_ignore(reader != Reader::Everything)
        .git_exclude(reader != Reader::Everything)
        .git_global(false)
        .ignore(reader == Reader::Rg)
        .parents(false)
        .require_git(true)
        .follow_links(false)
        .filter_entry(|e| e.file_name() != ".git")
        .build();
    let git_config = root.path().join(".git").join("config");
    let extra = std::fs::symlink_metadata(&git_config)
        .ok()
        .filter(|m| reader == Reader::Git && m.is_file())
        .map(|m| (git_config, m));
    for entry in walker {
        let entry = entry.ok()?;
        if !entry.file_type().is_some_and(|t| t.is_file()) {
            continue;
        }
        let meta = entry.metadata().ok()?;
        out.push((entry.path().to_path_buf(), meta));
        if out.len() > SECRET_COUNT_MAX_FILES {
            return None;
        }
    }
    out.extend(extra);
    let mut listed = Vec::with_capacity(out.len());
    for (path, meta) in out {
        total = total.saturating_add(meta.len());
        if meta.len() > SECRET_COUNT_MAX_BYTES || total > SECRET_COUNT_BUDGET_BYTES {
            return None;
        }
        let modified = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map_or(0, |d| d.as_nanos());
        listed.push((path, meta.len(), modified));
    }
    listed.sort();
    Some(listed)
}

fn secret_file_count(env: &Env, root: &WorkspaceRoot, reader: Reader) -> Option<usize> {
    let rules = SecretRules::builtin().ok()?;
    let files = readable_files(root, reader)?;
    let listing = {
        let mut parts: Vec<Vec<u8>> = Vec::with_capacity(files.len());
        for (p, len, t) in &files {
            parts.push(format!("{}\0{len}\0{t}\n", p.display()).into_bytes());
        }
        let refs: Vec<&[u8]> = parts.iter().map(Vec::as_slice).collect();
        crate::digest::sha256_hex_parts(&refs)
    };
    let path = env.dirs.state.join("agent-secret-count").join(format!(
        "{}-{}.json",
        workspace_id(root),
        match reader {
            Reader::Rg => "rg",
            Reader::Git => "git",
            Reader::Everything => "all",
        }
    ));
    if let Some(c) = std::fs::read(&path)
        .ok()
        .and_then(|b| serde_json::from_slice::<SecretCount>(&b).ok())
        .filter(|c| c.listing == listing)
    {
        return c.files;
    }
    let mut count = 0;
    for (file, _, _) in &files {
        let bytes = crate::paths::read_ordinary(file).ok()?;
        if !crate::snapshot::secrets_in(rules, &bytes).is_empty() {
            count += 1;
        }
    }
    let files = Some(count);
    if let Ok(text) = serde_json::to_vec(&SecretCount { listing, files }) {
        let _ = std::fs::create_dir_all(path.parent().unwrap_or(&path))
            .and_then(|()| write_atomic(&path, &text));
    }
    files
}

pub(crate) const NO_CONTENT_PROGRAMS: &[&str] = &[
    "ls",
    "dir",
    "gci",
    "get-childitem",
    "get-item",
    "gi",
    "get-itemproperty",
    "gp",
    "stat",
    "du",
    "test-path",
    "cd",
    "chdir",
    "pushd",
    "popd",
    "set-location",
    "sl",
    "push-location",
    "cp",
    "copy",
    "copy-item",
    "cpi",
    "mv",
    "move",
    "move-item",
    "mi",
    "ren",
    "rename",
    "rename-item",
    "rni",
    "rm",
    "del",
    "erase",
    "remove-item",
    "ri",
    "rmdir",
    "rd",
    "mkdir",
    "md",
    "new-item",
    "ni",
    "touch",
    "chmod",
    "chown",
    "attrib",
    "icacls",
    "takeown",
    "echo",
    "write-output",
    "write-host",
    "printf",
    "sha1sum",
    "sha224sum",
    "sha256sum",
    "sha384sum",
    "sha512sum",
    "md5sum",
    "b2sum",
    "cksum",
    "get-filehash",
    "realpath",
    "readlink",
    "basename",
    "dirname",
    "split-path",
    "join-path",
    "resolve-path",
    "rvpa",
];

const ERROR_DIRECTORY: i32 = 267;

fn command_names_secret_file(root: &WorkspaceRoot, command: &str) -> Option<(String, String)> {
    let rules = SecretRules::builtin().ok()?;
    let ws = agent_ops::workspace(root).ok()?;
    let mut words: Vec<String> = crate::agent_policy::argument_words(command)
        .into_iter()
        .map(|(_, w)| w)
        .filter(|w| !w.starts_with('-'))
        .collect();
    words.extend(
        crate::agent_policy::argument_files(command, ws.paths)
            .into_iter()
            .map(|(w, _)| w),
    );
    let whole = crate::agent_policy::whole_words(command);
    let spaced = || {
        whole
            .iter()
            .filter(|(_, w)| w.contains(char::is_whitespace) && !w.starts_with('-'))
    };
    words.extend(spaced().map(|(_, w)| w.clone()));
    words.sort();
    words.dedup();
    let content_readers: Vec<String> = crate::agent_policy::argument_words(command)
        .into_iter()
        .chain(spaced().cloned())
        .filter(|(program, _)| {
            !NO_CONTENT_PROGRAMS.contains(&crate::agent_policy::program_name(program).as_str())
        })
        .map(|(_, w)| w)
        .collect();
    let prints = |word: &str| content_readers.iter().any(|w| w.ends_with(word));
    let mut paths = Vec::new();
    for word in words.iter().take(MAX_COMMAND_FILES) {
        let c = canonicalize(word, &ws);
        let clear = !c.is_url && c.ambiguous.is_none();
        let names = std::iter::once(&c.path)
            .chain(c.as_written.as_ref())
            .filter(|_| clear)
            .filter_map(|path| ws.relative(path))
            .map(crate::paths::SafePath::parse);
        let mut unclear = !clear;
        for name in names {
            match name {
                Ok(path) => paths.push((word, path)),
                Err(_) => unclear = true,
            }
        }
        if cfg!(unix) && unclear && prints(word) && root.path().join(word).is_file() {
            return Some((
                word.clone(),
                "whose name cannot be checked, so it was not looked at for secret values"
                    .to_owned(),
            ));
        }
    }
    for (word, path) in paths {
        let full = path.to_fs_path(root);
        match std::fs::symlink_metadata(&full) {
            Ok(meta) if meta.is_dir() => continue,
            Err(e)
                if crate::agent_fs::cannot_exist(&e, &full)
                    || cfg!(windows) && e.raw_os_error() == Some(ERROR_DIRECTORY) =>
            {
                continue;
            }
            _ => {}
        }
        let bytes = match crate::workspace::read_file_bounded(
            root,
            &path,
            crate::agent_vault::PER_FILE_MAX,
        ) {
            Ok(bytes) => bytes,
            Err(crate::workspace::ReadError::NotAFile) => continue,
            Err(_) if !prints(word) => continue,
            Err(e) => {
                let detail = match e {
                    crate::workspace::ReadError::TooLarge { size, max } => {
                        format!("it is {size} bytes, over the {max}-byte limit")
                    }
                    crate::workspace::ReadError::Special { entry } => {
                        format!("it is a special entry ({entry:?})")
                    }
                    crate::workspace::ReadError::Io { detail } => detail,
                    crate::workspace::ReadError::NotAFile => "it is not a file".to_owned(),
                };
                return Some((
                    path.as_str().to_owned(),
                    format!("which is too large or locked to check for secret values ({detail})"),
                ));
            }
        };
        let found = crate::snapshot::secrets_in(rules, &bytes);
        if !found.is_empty() {
            return Some((
                path.as_str().to_owned(),
                format!("which has a secret value ({})", found.join(", ")),
            ));
        }
    }
    None
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunPlan {
    pub program: PathBuf,
    pub args: Vec<String>,
    pub env_remove: Vec<String>,
}

fn real(path: &Path) -> Option<PathBuf> {
    std::fs::canonicalize(path)
        .ok()
        .map(|p| PathBuf::from(crate::paths::strip_verbatim(&p)))
}

fn inside(ws: &Workspace, path: &Path) -> bool {
    let Some(real) = real(path) else {
        return true;
    };
    let c = canonicalize(&real.to_string_lossy(), ws);
    c.ambiguous.is_some() || ws.contains(&c.path)
}

pub(crate) fn outside_dirs(path_var: &OsStr, ws: &Workspace) -> Vec<PathBuf> {
    std::env::split_paths(path_var)
        .filter(|dir| dir.is_absolute() && !inside(ws, dir))
        .collect()
}

fn find_claude(path_var: &OsStr, ws: &Workspace) -> Option<PathBuf> {
    outside_dirs(path_var, ws)
        .into_iter()
        .map(|dir| dir.join("claude.exe"))
        .find(|exe| exe.is_file() && !inside(ws, exe))
        .and_then(|exe| real(&exe))
}

pub fn run_plan(
    env: &Env,
    root: &WorkspaceRoot,
    exe: &Path,
    path_var: &OsStr,
    claude_args: &[String],
) -> Result<RunPlan, OpError> {
    setup(env, root)?;
    for arg in claude_args {
        if !arg.starts_with("--") && arg.len() > 2 && arg.starts_with('-') && arg[1..].contains('p')
        {
            return Err(OpError::new(
                ErrorKind::Refused,
                format!(
                    "{arg} includes -p, which ignores settings it cannot validate without saying so — arkguard run does not pass it to Claude Code"
                ),
            ));
        }
        let name = arg.split_once('=').map_or(arg.as_str(), |(n, _)| n);
        if let Some((_, why)) = REFUSED_CLAUDE_OPTIONS.iter().find(|(o, _)| *o == name) {
            return Err(OpError::new(
                ErrorKind::Refused,
                format!("{name} {why} — arkguard run does not pass it to Claude Code"),
            ));
        }
    }
    let bypass = claude_args
        .windows(2)
        .any(|w| w[0] == "--permission-mode" && w[1].eq_ignore_ascii_case("bypassPermissions"))
        || claude_args
            .iter()
            .any(|a| a.eq_ignore_ascii_case("--permission-mode=bypassPermissions"));
    if bypass {
        return Err(OpError::new(
            ErrorKind::Refused,
            "--permission-mode bypassPermissions bypasses every permission check — arkguard run does not pass it to Claude Code",
        ));
    }
    let (ws, exe) = launch_checks(root, exe)?;
    let program = find_claude(path_var, &ws).ok_or_else(|| {
        OpError::new(
            ErrorKind::NotFound,
            "claude.exe was not found in PATH (folders inside the workspace and relative folders are not searched)",
        )
    })?;
    let mut args = vec![
        "--settings".to_owned(),
        agent_claude::claude_settings(&exe, root.path()),
    ];
    args.extend(claude_args.iter().cloned());
    Ok(RunPlan {
        program,
        args,
        env_remove: REMOVED_ENV.iter().map(|v| (*v).to_owned()).collect(),
    })
}

pub fn chat_plan(
    env: &Env,
    root: &WorkspaceRoot,
    exe: &Path,
    claude: &Path,
) -> Result<RunPlan, OpError> {
    setup(env, root)?;
    let (ws, exe) = launch_checks(root, exe)?;
    let program = real(claude).ok_or_else(|| {
        OpError::new(
            ErrorKind::NotFound,
            format!("{} was not found", claude.display()),
        )
    })?;
    if inside(&ws, &program) {
        return Err(OpError::new(
            ErrorKind::Refused,
            format!(
                "{} is inside the workspace — the agent could replace it",
                program.display()
            ),
        ));
    }
    Ok(RunPlan {
        program,
        args: vec![
            "--settings".to_owned(),
            agent_claude::claude_settings(&exe, root.path()),
            "-p".to_owned(),
            "--input-format".to_owned(),
            "stream-json".to_owned(),
            "--output-format".to_owned(),
            "stream-json".to_owned(),
            "--verbose".to_owned(),
            "--permission-prompt-tool".to_owned(),
            "stdio".to_owned(),
        ],
        env_remove: REMOVED_ENV.iter().map(|v| (*v).to_owned()).collect(),
    })
}

fn launch_checks(root: &WorkspaceRoot, exe: &Path) -> Result<(Workspace, PathBuf), OpError> {
    let overrides = project_overrides(root.path());
    if !overrides.is_empty() {
        return Err(OpError::new(
            ErrorKind::Refused,
            format!(
                "this workspace's own Claude Code settings could run commands or change the checks next to ArkadianGuard: {} — remove them, or move what you trust to your own settings (%USERPROFILE%\\.claude\\settings.json)",
                overrides.join(" · ")
            ),
        ));
    }
    let ws = agent_ops::workspace(root)?;
    let exe = real(exe).ok_or_else(|| {
        OpError::new(
            ErrorKind::Storage,
            "cannot find this program's own file on disk",
        )
    })?;
    if inside(&ws, &exe) {
        return Err(OpError::new(
            ErrorKind::Refused,
            format!(
                "{} is inside the workspace — the agent could replace the program that checks it · install or copy arkguard outside {}",
                exe.display(),
                root.display()
            ),
        ));
    }
    Ok((ws, exe))
}

fn cwd_is_root(cwd: &Option<String>, root: &WorkspaceRoot) -> Result<bool, OpError> {
    let Some(cwd) = cwd else {
        return Ok(false);
    };
    if cwd.contains('%') || (cfg!(windows) && has_unclear_end(cwd)) {
        return Ok(false);
    }
    let ws: Workspace = agent_ops::workspace(root)?;
    let c = canonicalize_long(cwd, &ws);
    Ok(!c.is_url && c.ambiguous.is_none() && ws.is_root(&c.path))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ops::tests::setup as env_setup;
    use serde_json::json;

    fn hook_json(tool: &str, input: serde_json::Value, cwd: &Path) -> Vec<u8> {
        json!({
            "session_id": "s",
            "hook_event_name": "PreToolUse",
            "cwd": cwd.to_string_lossy(),
            "tool_name": tool,
            "tool_input": input,
        })
        .to_string()
        .into_bytes()
    }

    #[test]
    fn cc_7_quota_follows_the_website_form_and_the_limits() {
        let quota = |snapshots, gb, days| AskedQuota {
            snapshots,
            gb,
            days,
        };
        assert_eq!(
            parse_quota("20-snapshots,10GB").unwrap(),
            quota(20, 10, None)
        );
        assert_eq!(parse_quota("5-snapshots, 2gb").unwrap(), quota(5, 2, None));
        assert_eq!(
            parse_quota("5-snapshots,2GB, 9days").unwrap(),
            quota(5, 2, Some(9))
        );
        for bad in [
            "1-snapshots,1GB,0days",
            "1-snapshots,1GB,9",
            "1-snapshots,1GB,9days,1",
            "20,10GB",
            "x-snapshots,1GB",
            "1-snapshots,1TB",
            "-1-snapshots,1GB",
            "1-snapshots",
        ] {
            assert_eq!(
                parse_quota(bad).unwrap_err().kind,
                ErrorKind::Input,
                "{bad}"
            );
        }
        assert_eq!(
            parse_quota("0-snapshots,1GB").unwrap_err().kind,
            ErrorKind::Input
        );
        let top = parse_quota("100000-snapshots,100GB,365days").unwrap();
        check_ceiling(&top, None, None).unwrap();
        for past in [
            "100001-snapshots,100GB",
            "1-snapshots,101GB",
            "1-snapshots,1GB,366days",
        ] {
            let asked = parse_quota(past).unwrap();
            assert_eq!(
                check_ceiling(&asked, None, None).unwrap_err().kind,
                ErrorKind::Refused,
                "{past}"
            );
        }
    }

    #[test]
    fn vlt_3_a_lost_setup_can_still_cover_what_the_vault_holds() {
        let held = crate::agent_vault::Usage {
            snapshots: 100_025,
            bytes: 102 * 1024 * 1024 * 1024 + 1,
            expired: 0,
            clock_wrong: false,
            untrusted_times: 0,
            oldest_unix_ms: Some(now_unix_ms() - 400 * 24 * 60 * 60 * 1000),
            quota: Quota::new(1, 1),
        };
        let ok = parse_quota("100026-snapshots,104GB,402days").unwrap();
        check_ceiling(&ok, None, Some(&held)).unwrap();
        for more in [
            "100027-snapshots,104GB,402days",
            "100026-snapshots,105GB,402days",
            "100026-snapshots,104GB,403days",
        ] {
            let asked = parse_quota(more).unwrap();
            assert!(check_ceiling(&asked, None, Some(&held)).is_err(), "{more}");
        }
    }

    #[test]
    fn dep_4_a_new_workspace_starts_at_the_full_limits_and_any_number_can_be_set_up() {
        let s = env_setup();
        let (env, root) = (&s.env, &s.root);
        let c = init(env, root, ".", AGENT, None).unwrap().setup;
        assert_eq!(
            (c.vault_snapshots, c.vault_gb, c.vault_days),
            (LIMITS.snapshots, LIMITS.vault_gb, LIMITS.vault_days)
        );
        for n in 0..5 {
            std::fs::write(setup_dir(env).join(format!("other{n}.json")), "{}").unwrap();
        }
        let second = tempfile::tempdir().unwrap();
        let root2 = WorkspaceRoot::open(second.path()).unwrap();
        assert!(!init(env, &root2, ".", AGENT, None).unwrap().updated);

        let old = r#"{"format":1,"root":"C:/w","agent":"claude-code","vault_snapshots":5,"vault_gb":2,"set_up_unix_ms":1}"#;
        let read = parse_setup(old.as_bytes(), Path::new("x.json")).unwrap();
        assert_eq!(read.vault_days, FORMAT_1_VAULT_DAYS);
    }

    #[test]
    fn apr_1_typographic_quotes_are_read_as_powershell_reads_them() {
        let s = env_setup();
        let (env, root) = (&s.env, &s.root);
        let ws = root.path().to_path_buf();
        init(env, root, ".", AGENT, None).unwrap();
        let rules_dir = env.dirs.config.join("agent-rules");
        std::fs::create_dir_all(&rules_dir).unwrap();
        std::fs::write(
            rules_dir.join(format!("{}.txt", workspace_id(root))),
            "ALLOW cmd:arkguard *\n",
        )
        .unwrap();
        let rules = crate::agent_policy::RuleSet::builtin().unwrap();
        let demo = crate::agent_policy::Workspace::web_demo(rules);
        for command in [
            "arkguard policy \u{2018}rules\u{2019} import evil.json",
            "arkguard policy \u{201C}rules\u{201D} import evil.json",
            "arkguard policy \u{201E}rules\u{201C} import evil.json",
            "arkguard workspace \u{201C}unlink\u{201D}",
            "arkguard log \u{2018}export\u{2019} audit",
            "arkguard \u{201A}workspace\u{201B} unlink",
            "arkguard \u{201C}setup\u{201D} --workspace .",
        ] {
            let as_written = crate::agent_policy::matching_rule_ids(rules, &demo, command, "");
            assert!(
                !as_written
                    .iter()
                    .any(|id| id.starts_with("RULE-SELF-POLICY")),
                "{command}: {as_written:?}"
            );
            let once = agent_ops::eval(env, root, command, ".").unwrap();
            assert_eq!(once.verdict.decision, Decision::Allow, "{command}");
            let input = json!({"hook_event_name": "PreToolUse", "tool_name": "Bash", "cwd": ws, "tool_input": {"command": command}});
            let v = hook(env, root, input.to_string().as_bytes()).unwrap();
            assert!(
                matches!(&v.answer, Answer::Ask(why) if why.contains("RULE-SELF-POLICY")),
                "{command}: {:?} {:?}",
                v.rule,
                v.answer
            );
            assert_eq!(v.what, command);
        }
        std::fs::write(rules_dir.join(format!("{}.txt", workspace_id(root))), "").unwrap();
        let input = json!({"hook_event_name": "PreToolUse", "tool_name": "Bash", "cwd": ws, "tool_input": {"command": "arkguard policy \u{2018}rules\u{2019} import x"}});
        let v = hook(env, root, input.to_string().as_bytes()).unwrap();
        assert!(
            v.rule
                .as_deref()
                .is_some_and(|r| r.starts_with("RULE-SELF-POLICY")),
            "{:?}",
            v.rule
        );
        std::fs::write(
            rules_dir.join(format!("{}.txt", workspace_id(root))),
            "ALLOW cmd:arkguard *\n",
        )
        .unwrap();
        let input = json!({"hook_event_name": "PreToolUse", "tool_name": "Bash", "cwd": ws, "tool_input": {"command": "arkguard scan ."}});
        let v = hook(env, root, input.to_string().as_bytes()).unwrap();
        assert_eq!(v.decision, Some(Decision::Allow), "{:?}", v.answer);
        assert_eq!(
            crate::agent_policy::fold_shell_quotes("arkguard scan 'a' \"b\""),
            "arkguard scan 'a' \"b\""
        );
    }

    #[test]
    fn apr_1_the_agent_cannot_change_what_waits_for_the_user() {
        let s = env_setup();
        let (env, root) = (&s.env, &s.root);
        let ws = root.path().to_path_buf();
        init(env, root, ".", AGENT, None).unwrap();
        for command in [
            "arkguard -w \"a;b\" vault restore 0123456789abcdef",
            "arkguard setup",
            "arkguard -w \"a;b\" setup --agent claude-code",
            "arkguard --workspace \"a;b\" redaction set personal off",
            "arkguard --workspace 'a&b c|d' policy rules import x --confirm 0123456789abcdef",
            "cmd /carkguard policy rules clear",
            "cmd /k arkguard redaction set personal off",
            "ARKGUARD POLICY RULES CLEAR",
        ] {
            let input = json!({"hook_event_name": "PreToolUse", "tool_name": "Bash", "cwd": ws, "tool_input": {"command": command}});
            let v = hook(env, root, input.to_string().as_bytes()).unwrap();
            let rule = v.rule.as_deref().unwrap_or("");
            assert!(rule.starts_with("RULE-SELF-POLICY"), "{command}: {rule}");
        }
        let rules = crate::agent_policy::RuleSet::builtin().unwrap();
        let demo = crate::agent_policy::Workspace::web_demo(rules);
        for command in [
            "arkguard workspace unlink --confirm 0123456789abcdef",
            "arkguard workspace link 0123456789abcdef --confirm 0123456789abcdef --old-folder-gone",
            "arkguard --workspace 'a;b' workspace  link x",
            "arkguard -w \"a;b\" workspace link x",
            "ARKGUARD WORKSPACE UNLINK",
            "arkguard workspace --confirm 0123456789abcdef link 0123456789abcdef",
            "arkguard workspace --json unlink --confirm 0123456789abcdef",
            "arkguard workspace -w . unlink",
            "arkguard workspace --workspace \"a;b\" unlink",
            "arkguard workspace -w 'a b' --json link x --old-folder-gone",
            r#"arkguard workspace -w "C:\p - q" unlink"#,
            r#"arkguard workspace -w "a;b" "unlink""#,
            r#"arkguard workspace -w "a;b" un^link"#,
            r#"arkguard workspace -w "a;b" un`link"#,
            r#"arkguard workspace -w "a;b" "un"link"#,
            r#"arkguard workspace -w "a;b" un\link"#,
            r#"ark^guard -w "a;b" workspace link x"#,
            r#"C:\tools\arkguard.exe -w "a;b" workspace unlink"#,
            r#""arkguard" -w "a;b" "redaction" set personal off"#,
            r#"arkguard log -o "C:\p - q" export audit"#,
            r#"arkguard log -w "a;b" "export" audit"#,
            r#"arkguard log -w "a;b" ex^port audit"#,
            "arkguard policy rule? import evil.json",
            "arkguard policy rul[e]s import evil.json",
            "arkguard policy r*s import evil.json",
            "arkguard workspace unlin?",
            "arkguard log ex*t audit",
            ". (gcm arkguard) policy ('rules') import x",
            "git rebase --exec=arkguard(x) main",
            r#"cmd /carkguard -w "a;b" policy rules import x"#,
        ] {
            let input = json!({"hook_event_name": "PreToolUse", "tool_name": "Bash", "cwd": ws, "tool_input": {"command": command}});
            let v = hook(env, root, input.to_string().as_bytes()).unwrap();
            assert!(
                matches!(v.answer, Answer::Ask(_)),
                "{command}: {:?}",
                v.answer
            );
            let ids = crate::agent_policy::matching_rule_ids(rules, &demo, command, "");
            assert!(
                ids.iter().any(|id| id.starts_with("RULE-SELF-POLICY")),
                "{command}: {ids:?}"
            );
        }
        for command in [
            "arkguard workspace history",
            r#"arkguard workspace -w "a;b - c" history"#,
            r#"arkguard log -w "a;b" "verify""#,
        ] {
            let ids = crate::agent_policy::matching_rule_ids(rules, &demo, command, "");
            assert!(
                !ids.iter().any(|id| id.starts_with("RULE-SELF-POLICY")),
                "{command}: {ids:?}"
            );
        }
        let verdict =
            |target: &str| crate::agent_policy::evaluate(rules, &demo, "write_file", target);
        let key = verdict(
            "C:\\Users\\u\\AppData\\Roaming\\ArkadianGuard\\config\\license\\commercial.key",
        );
        assert_eq!(key.decision, crate::agent_policy::Decision::Deny);
        let floor =
            verdict("C:\\Users\\u\\AppData\\Roaming\\ArkadianGuard\\config\\edition-floor.json");
        assert_eq!(floor.rule_id, "RULE-SELF-DATA-BLOCK");
    }

    #[test]
    fn log_8_the_hook_keeps_logs_for_the_full_days_and_reads_no_old_floor() {
        let s = env_setup();
        let (env, root) = (&s.env, &s.root);
        let ws = root.path().to_path_buf();
        init(env, root, ".", AGENT, None).unwrap();
        let read = hook_json(
            "Read",
            json!({"file_path": ws.join("src").join("a.rs")}),
            &ws,
        );
        hook(env, root, &read).unwrap();
        let day = logs::day_key(
            (now_unix_ms() - 40 * 24 * 60 * 60 * 1000)
                .max(crate::fsutil::TRUSTED_TIME_FLOOR_MS + 24 * 60 * 60 * 1000),
        );
        let old = env.dirs.logs.join(format!("agent-{day}.jsonl"));
        std::fs::write(&old, "").unwrap();
        let floor = env.dirs.config.join("edition-floor.json");
        std::fs::write(&floor, r#"{"log_days":7}"#).unwrap();
        let key = env.dirs.config.join("license").join("commercial.key");
        std::fs::create_dir_all(key.parent().unwrap()).unwrap();
        std::fs::write(&key, "ARKG1.a.b").unwrap();
        hook(env, root, &read).unwrap();
        assert!(old.exists(), "40 days is within the 365 kept for everyone");
        assert_eq!(
            std::fs::read_to_string(&floor).unwrap(),
            r#"{"log_days":7}"#
        );
        assert_eq!(std::fs::read_to_string(&key).unwrap(), "ARKG1.a.b");
    }

    #[test]
    fn vlt_3_fewer_days_that_would_cost_a_copy_are_refused() {
        let s = env_setup();
        let (env, root) = (&s.env, &s.root);
        let ws = root.path().to_path_buf();
        init(env, root, ".", AGENT, Some("5-snapshots,2GB,30days")).unwrap();
        std::fs::write(ws.join("a.txt"), "a").unwrap();
        let input = json!({"file_path": ws.join("a.txt"), "content": "new"});
        hook(env, root, &hook_json("Write", input, &ws)).unwrap();

        let fewer = Some("5-snapshots,2GB,1days");
        assert_eq!(
            init(env, root, ".", AGENT, fewer).unwrap_err().kind,
            ErrorKind::Refused
        );
        assert_eq!(setup(env, root).unwrap().vault_days, 30);
        let v = init_with(env, root, ".", AGENT, fewer, true).unwrap();
        assert_eq!(v.setup.vault_days, 1);
        let held = |days| {
            AgentVault::held(&env.dirs, root, &Quota::kept_for(5, 2, days))
                .unwrap()
                .unwrap()
        };
        assert_eq!(held(1).expired, 0);
        assert!(!would_lose(&held(1), false));
        assert!(would_lose(&held(1), true));
        assert_eq!(held(0).expired, 0);
        assert!(would_lose(&held(0), true));
        let expired = crate::agent_vault::Usage {
            expired: 1,
            ..held(1)
        };
        assert!(would_lose(&expired, false));
    }

    #[test]
    fn vlt_3_init_again_loses_nothing() {
        let s = env_setup();
        let (env, root) = (&s.env, &s.root);
        let ws = root.path().to_path_buf();
        init(env, root, ".", AGENT, Some("5-snapshots,2GB")).unwrap();
        for name in ["a.txt", "b.txt", "c.txt"] {
            std::fs::write(ws.join(name), name).unwrap();
            let input = json!({"file_path": ws.join(name), "content": "new"});
            hook(env, root, &hook_json("Write", input, &ws)).unwrap();
        }
        let kept = || {
            AgentVault::held(&env.dirs, root, &Quota::new(5, 2))
                .unwrap()
                .unwrap()
                .snapshots
        };
        assert_eq!(kept(), 3);
        assert_eq!(
            init(env, root, ".", AGENT, None)
                .unwrap()
                .setup
                .vault_snapshots,
            5
        );
        let refused = init(env, root, ".", AGENT, Some("2-snapshots,2GB")).unwrap_err();
        assert_eq!(refused.kind, ErrorKind::Refused);
        assert!(refused.message.contains("3 copies"), "{}", refused.message);
        assert!(refused.message.contains("--allow-vault-shrink"));
        assert_eq!(setup(env, root).unwrap().vault_snapshots, 5);
        let low = "2-snapshots,2GB";
        assert_eq!(
            init_with(env, root, ".", AGENT, Some(low), true)
                .unwrap()
                .setup
                .vault_snapshots,
            2
        );
        init(env, root, ".", AGENT, Some("5-snapshots,2GB")).unwrap();
        init(env, root, ".", AGENT, Some("4-snapshots,2GB")).unwrap();
        assert_eq!(
            init(env, root, ".", AGENT, Some("3-snapshots,2GB"))
                .unwrap_err()
                .kind,
            ErrorKind::Refused
        );
        let refused = init(env, root, ".", AGENT, Some("2-snapshots,2GB")).unwrap_err();
        assert!(refused.message.contains("removed at the next write"));
        let path = setup_file(env, &workspace_id(root));
        std::fs::write(&path, "{ from a newer version").unwrap();
        let refused = init(env, root, ".", AGENT, Some("2-snapshots,2GB")).unwrap_err();
        assert_eq!(refused.kind, ErrorKind::Refused);
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            "{ from a newer version"
        );
        let v = init(env, root, ".", AGENT, None).unwrap();
        assert!(v.updated);
        assert!(v.lines[2].contains("is kept as"), "{:?}", v.lines);
        let aside: Vec<_> = std::fs::read_dir(setup_dir(env))
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| p.to_string_lossy().contains(".json.unusable-"))
            .collect();
        assert_eq!(aside.len(), 1);
        assert_eq!(
            std::fs::read_to_string(&aside[0]).unwrap(),
            "{ from a newer version"
        );
        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir(&path).unwrap();
        assert_eq!(
            init(env, root, ".", AGENT, None).unwrap_err().kind,
            ErrorKind::Storage
        );
        assert_eq!(kept(), 3);
    }

    #[test]
    fn cc_7_init_writes_the_setup() {
        let s = env_setup();
        let (env, root) = (&s.env, &s.root);
        let v = init(env, root, "./repo", AGENT, Some("5-snapshots,2GB")).unwrap();
        assert_eq!(
            v.lines,
            [
                "[ALLOW] Workspace boundary set to ./repo",
                "[AUDIT] ArkadianVault ready: 5 snapshots / 2 GB"
            ]
        );
        assert!(!v.updated);
        assert_eq!(setup(env, root).unwrap().vault_snapshots, 5);
        assert!(init(env, root, ".", AGENT, None).unwrap().updated);
        assert_eq!(
            init(env, root, ".", "gemini", None).unwrap_err().kind,
            ErrorKind::Input
        );
    }

    #[test]
    fn cc_8_relative_paths_and_a_missing_folder_ask() {
        let s = env_setup();
        let (env, root) = (&s.env, &s.root);
        let ws = root.path().to_path_buf();
        init(env, root, ".", AGENT, None).unwrap();
        let sub = ws.join("src");
        let rule = |bytes: &[u8]| hook(env, root, bytes).unwrap().rule;
        let no_cwd = |tool: &str, input: serde_json::Value| {
            json!({"session_id": "s", "hook_event_name": "PreToolUse", "tool_name": tool, "tool_input": input})
                .to_string()
                .into_bytes()
        };
        for bytes in [
            no_cwd("Bash", json!({"command": "git status"})),
            no_cwd("Grep", json!({"pattern": "x"})),
            hook_json("Grep", json!({"pattern": "x"}), &sub),
            hook_json("Glob", json!({"pattern": "**/*"}), &sub),
            hook_json("LS", json!({}), &sub),
            hook_json("Write", json!({"file_path": "a.rs", "content": "y"}), &sub),
            hook_json("Read", json!({"file_path": "a.rs"}), &sub),
            hook_json(
                "Write",
                json!({"file_path": "ab://../settings.local.json", "content": "y"}),
                &sub,
            ),
            hook_json("Read", json!({"file_path": "ab://../a.rs"}), &sub),
            hook_json(
                "Edit",
                json!({"file_path": "x/y://../../config", "old_string": "a", "new_string": "b"}),
                &sub,
            ),
            hook_json(
                "NotebookEdit",
                json!({"notebook_path": "ab://../n.ipynb", "new_source": "x"}),
                &sub,
            ),
            hook_json("Glob", json!({"pattern": "*", "path": "ab://.."}), &sub),
            hook_json("Grep", json!({"pattern": "x", "path": "ab://.."}), &sub),
        ] {
            assert_eq!(
                rule(&bytes).as_deref(),
                Some("ADAPTER-CWD-OUTSIDE"),
                "{}",
                String::from_utf8_lossy(&bytes)
            );
        }
        for cwd in [&ws, &sub] {
            for bytes in [
                hook_json(
                    "Write",
                    json!({"file_path": "C:../../x.txt", "content": "y"}),
                    cwd,
                ),
                hook_json("Read", json!({"file_path": "C:..\\..\\secret.txt"}), cwd),
                hook_json(
                    "Edit",
                    json!({"file_path": "C:..\\..\\.gitconfig", "old_string": "a", "new_string": "b"}),
                    cwd,
                ),
                hook_json(
                    "NotebookEdit",
                    json!({"notebook_path": "C:../n.ipynb", "new_source": "x"}),
                    cwd,
                ),
                hook_json("Grep", json!({"pattern": "x", "path": "C:..\\.."}), cwd),
                hook_json("Glob", json!({"pattern": "*", "path": "C:..\\.."}), cwd),
                hook_json("LS", json!({"path": "C:.."}), cwd),
            ] {
                let d = hook(env, root, &bytes).unwrap();
                assert!(
                    !matches!(
                        d.decision,
                        Some(Decision::Allow) | Some(Decision::AllowWithAudit) | None
                    ),
                    "{} → {:?}",
                    String::from_utf8_lossy(&bytes),
                    d.decision
                );
            }
        }
        let encoded = ws.join("src").join("%2e%2e");
        for bytes in [
            hook_json("Bash", json!({"command": "git status"}), &encoded),
            hook_json(
                "Write",
                json!({"file_path": "a.rs", "content": "y"}),
                &encoded,
            ),
        ] {
            assert_eq!(rule(&bytes).as_deref(), Some("ADAPTER-CWD-OUTSIDE"));
        }
        let fetch = hook_json(
            "WebFetch",
            json!({"url": "https://example.com", "prompt": "x"}),
            &sub,
        );
        assert_ne!(rule(&fetch).as_deref(), Some("ADAPTER-CWD-OUTSIDE"));
        for bytes in [
            hook_json(
                "Read",
                json!({"file_path": ws.join("src").join("a.rs")}),
                &sub,
            ),
            hook_json(
                "Grep",
                json!({"pattern": "x", "path": ws.join("src")}),
                &sub,
            ),
            hook_json("Grep", json!({"pattern": "x"}), &ws),
            hook_json("Bash", json!({"command": "git status"}), &ws),
        ] {
            assert_ne!(
                rule(&bytes).as_deref(),
                Some("ADAPTER-CWD-OUTSIDE"),
                "{}",
                String::from_utf8_lossy(&bytes)
            );
        }
    }

    #[test]
    fn cc_8_hook_decides_with_the_engine_and_never_allows() {
        let s = env_setup();
        let (env, root) = (&s.env, &s.root);
        let ws = root.path().to_path_buf();
        let read = hook_json(
            "Read",
            json!({"file_path": ws.join("src").join("a.rs")}),
            &ws,
        );
        assert_eq!(
            hook(env, root, &read).unwrap_err().kind,
            ErrorKind::NotFound
        );
        init(env, root, ".", AGENT, None).unwrap();
        let answer = |tool: &str, input: serde_json::Value, cwd: &Path| {
            hook(env, root, &hook_json(tool, input, cwd))
                .unwrap()
                .answer
        };
        assert_eq!(
            answer(
                "Read",
                json!({"file_path": ws.join("src").join("a.rs")}),
                &ws
            ),
            Answer::Silent
        );
        assert_eq!(
            answer(
                "Write",
                json!({"file_path": ws.join("b.rs"), "content": "x"}),
                &ws
            ),
            Answer::Silent
        );
        assert!(matches!(
            answer("Read", json!({"file_path": ws.join(".env")}), &ws),
            Answer::Deny(_)
        ));
        assert!(matches!(
            answer("Bash", json!({"command": "rm -rf src"}), &ws),
            Answer::Ask(_) | Answer::Deny(_)
        ));
        assert!(matches!(
            answer("Bash", json!({"command": "npm install"}), &ws),
            Answer::Ask(_)
        ));
        assert_eq!(
            answer("Bash", json!({"command": "git status"}), &ws),
            Answer::Silent
        );
        let outside = ws.parent().unwrap();
        assert!(matches!(
            answer("Bash", json!({"command": "git status"}), outside),
            Answer::Ask(_)
        ));
        assert!(matches!(
            answer(
                "Edit",
                json!({"file_path": ws.join(".claude").join("settings.json")}),
                &ws
            ),
            Answer::Ask(_)
        ));
        assert!(matches!(
            answer("WebFetch", json!({"url": "https://example.com"}), &ws),
            Answer::Ask(_)
        ));
        assert!(matches!(
            answer("WebSearch", json!({"query": "x"}), &ws),
            Answer::Ask(_)
        ));
        assert!(matches!(
            answer("mcp__x__y", json!({}), &ws),
            Answer::Ask(_)
        ));
        assert!(matches!(
            answer("Glob", json!({"pattern": "../../**"}), &ws),
            Answer::Ask(_) | Answer::Deny(_)
        ));
        assert_eq!(
            answer("TodoWrite", json!({"todos": []}), &ws),
            Answer::Silent
        );
        let long = "x".repeat(agent_ops::MAX_INPUT_BYTES + 1);
        assert!(matches!(
            answer("Bash", json!({"command": long}), &ws),
            Answer::Ask(_)
        ));
        assert_eq!(hook(env, root, b"{").unwrap_err().kind, ErrorKind::Input);
        let huge = vec![b' '; MAX_HOOK_INPUT_BYTES + 1];
        assert_eq!(hook(env, root, &huge).unwrap_err().kind, ErrorKind::Input);
        let v = hook(
            env,
            root,
            &hook_json("Read", json!({"file_path": ws.join(".env")}), &ws),
        )
        .unwrap();
        let Answer::Deny(why) = v.answer else {
            panic!()
        };
        assert!(why.contains("RULE-SECRET-LEAK-BLOCK"), "{why}");
    }

    #[test]
    fn cc_9_run_refuses_what_turns_the_guard_off() {
        let s = env_setup();
        let (env, root) = (&s.env, &s.root);
        let bin = tempfile::tempdir().unwrap();
        std::fs::write(bin.path().join("claude.exe"), "x").unwrap();
        let exe = bin.path().join("arkguard.exe");
        std::fs::write(&exe, "x").unwrap();
        let path_var = std::env::join_paths([bin.path()]).unwrap();
        let plan = |args: &[&str]| {
            let args: Vec<String> = args.iter().map(|s| (*s).to_owned()).collect();
            run_plan(env, root, &exe, &path_var, &args)
        };
        assert_eq!(plan(&[]).unwrap_err().kind, ErrorKind::NotFound);
        init(env, root, ".", AGENT, None).unwrap();
        let ok = plan(&["--resume", "x"]).unwrap();
        assert!(ok.program.ends_with("claude.exe"));
        assert_eq!(ok.args[0], "--settings");
        let settings: serde_json::Value = serde_json::from_str(&ok.args[1]).unwrap();
        assert_eq!(
            settings["hooks"]["PreToolUse"][0]["hooks"][0]["onFailure"],
            "block"
        );
        assert_eq!(&ok.args[2..], ["--resume", "x"]);
        for refused in [
            &["--bare"][..],
            &["--safe-mode"],
            &["--dangerously-skip-permissions"],
            &["--allow-dangerously-skip-permissions"],
            &["--settings", "{}"],
            &["--settings={}"],
            &["-p", "hi"],
            &["--print"],
            &["--permission-mode", "bypassPermissions"],
            &["--permission-mode=bypasspermissions"],
            &["-cp", "hi"],
            &["--plugin-dir", "x"],
            &["--agents", "{}"],
            &["--remote"],
            &["--teleport"],
        ] {
            assert_eq!(
                plan(refused).unwrap_err().kind,
                ErrorKind::Refused,
                "{refused:?}"
            );
        }
        assert_eq!(ok.env_remove, ["CLAUDE_CODE_SIMPLE", "RIPGREP_CONFIG_PATH"]);
        let claude_dir = root.path().join(".claude");
        std::fs::create_dir_all(claude_dir.join("skills").join("s1")).unwrap();
        for (file, text) in [
            ("settings.json", r#"{"hooks": {"PreToolUse": []}}"#),
            (
                "settings.local.json",
                r#"{"permissions": {"defaultMode": "bypassPermissions"}}"#,
            ),
            ("settings.json", r#"{"env": {"PATH": "I:\\ws\\tools"}}"#),
            ("settings.json", r#"{"enableAllProjectMcpServers": true}"#),
            ("settings.local.json", r#"{"enabledMcpjsonServers": ["x"]}"#),
        ] {
            std::fs::write(claude_dir.join(file), text).unwrap();
            let e = plan(&[]).unwrap_err();
            assert_eq!(e.kind, ErrorKind::Refused, "{file}");
            std::fs::remove_file(claude_dir.join(file)).unwrap();
        }
        std::fs::write(
            claude_dir.join("skills").join("s1").join("SKILL.md"),
            "---\nname: s1\nhooks:\n  PreToolUse: []\n---\nbody",
        )
        .unwrap();
        assert!(plan(&[]).unwrap_err().message.contains("defines hooks"));
        std::fs::write(
            claude_dir.join("skills").join("s1").join("SKILL.md"),
            "---\nname: s1\n---\nhooks: in the body is fine",
        )
        .unwrap();
        let nested = root.path().join("pkg").join(".claude");
        for (file, text, why) in [
            (
                claude_dir.join("agents/sub/a.md"),
                "\u{feff}---\r\n\"hooks\":\r\n---\r\n",
                "defines hooks",
            ),
            (
                claude_dir.join("commands/c.md"),
                "---\n'Hooks' : {}\n---\n",
                "defines hooks",
            ),
            (
                nested.join("skills/x/SKILL.md"),
                "---\nhooks:\n---\n",
                "defines hooks",
            ),
            (
                claude_dir.join("commands/run.md"),
                "Status: !`git status`",
                "runs a shell line",
            ),
            (
                claude_dir.join("agents/f.md"),
                "---\nx: {hooks: {}}\n---\n",
                "defines hooks",
            ),
            (
                claude_dir.join("agents/m.md"),
                "---\n<<: *base\n---\n",
                "could hide",
            ),
            (
                claude_dir.join("agents/e.md"),
                "---\n\"\\u0068ooks\": {}\n---\n",
                "could hide",
            ),
            (
                claude_dir.join("agents/k.md"),
                "---\n? \"ho\\\n  oks\"\n: {}\n---\n",
                "could hide",
            ),
            (
                root.path().join("build/.claude/skills/b/SKILL.md"),
                "---\nhooks:\n---\n",
                "defines hooks",
            ),
        ] {
            std::fs::create_dir_all(file.parent().unwrap()).unwrap();
            std::fs::write(&file, text).unwrap();
            let e = plan(&[]).unwrap_err();
            assert!(e.message.contains(why), "{}: {}", file.display(), e.message);
            std::fs::remove_file(&file).unwrap();
        }
        let dep = root.path().join("node_modules/p/.claude/skills/y/SKILL.md");
        std::fs::create_dir_all(dep.parent().unwrap()).unwrap();
        std::fs::write(&dep, "---\nhooks:\n---\n").unwrap();
        std::fs::write(
            claude_dir.join("settings.json"),
            r#"{"permissions": {"allow": ["Bash(ls)"]}}"#,
        )
        .unwrap();
        assert!(plan(&[]).is_ok(), "ordinary settings and skills are fine");
        let in_ws = root.path().join("tools");
        std::fs::create_dir_all(&in_ws).unwrap();
        std::fs::write(in_ws.join("claude.exe"), "x").unwrap();
        let only_ws = std::env::join_paths([in_ws.clone()]).unwrap();
        assert_eq!(
            run_plan(env, root, &exe, &only_ws, &[]).unwrap_err().kind,
            ErrorKind::NotFound
        );
        let rel = std::env::join_paths([PathBuf::from("tools")]).unwrap();
        assert_eq!(
            run_plan(env, root, &exe, &rel, &[]).unwrap_err().kind,
            ErrorKind::NotFound
        );
        std::fs::write(in_ws.join("arkguard.exe"), "x").unwrap();
        assert_eq!(
            run_plan(env, root, &in_ws.join("arkguard.exe"), &path_var, &[])
                .unwrap_err()
                .kind,
            ErrorKind::Refused
        );
    }

    #[test]
    fn sbx_10_a_shared_history_takes_no_copy_and_the_write_waits() {
        use crate::ops::tests::{copy_dir, fixtures};
        use crate::ops::{open_workspace, snapshot_create, snapshot_plan};
        let (home, parent) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let (old, new) = (parent.path().join("app"), parent.path().join("app-moved"));
        std::fs::create_dir(&old).unwrap();
        copy_dir(&fixtures().join("basic-repo"), &old);
        let env = Env {
            dirs: crate::appdirs::AppDirs::under(home.path()),
            channel: crate::logs::Channel::Cli,
            caches: crate::deps::CacheDirs::default(),
        };
        let first = open_workspace(&env, &old).unwrap();
        let plan = snapshot_plan(&env, &first, "before move").unwrap();
        snapshot_create(&env, &first, "before move", &plan.plan.id).unwrap();
        std::fs::rename(&old, &new).unwrap();
        let moved = open_workspace(&env, &new).unwrap();
        let c = crate::ws_link::search(&env, &moved).candidates.remove(0);
        crate::ws_link::link(&env, &moved, &c.id, &c.plan_id, false).unwrap();
        let root = open_workspace(&env, &new).unwrap();
        assert_eq!(root.id(), first.id());
        init(&env, &root, ".", AGENT, Some("2-snapshots,1GB")).unwrap();
        std::fs::create_dir_all(new.join("src")).unwrap();
        std::fs::write(new.join("src").join("a.rs"), "fn a() {}\n").unwrap();
        let write = || {
            let input = json!({"file_path": new.join("src").join("a.rs"), "content": "x"});
            hook(&env, &root, &hook_json("Write", input, &new)).unwrap()
        };
        let v = write();
        assert_eq!(v.answer, Answer::Silent, "{:?}", v.answer);
        assert_eq!(v.vault.len(), 1, "{:?}", v.vault);
        std::fs::create_dir(&old).unwrap();
        let v = write();
        assert_eq!(v.rule.as_deref(), Some("VAULT-NOT-KEPT"));
        let Answer::Ask(why) = &v.answer else {
            panic!("{:?}", v.answer)
        };
        assert!(why.contains("uses the same history"), "{why}");
        assert!(v.vault.is_empty(), "{:?}", v.vault);
        let refused = |r: Result<(), OpError>| assert_eq!(r.unwrap_err().kind, ErrorKind::Refused);
        let (name, _) = crate::agent_ops::PRESETS[0];
        refused(crate::agent_ops::add_preset(&env, &root, name).map(|_| ()));
        refused(crate::agent_ops::rules_clear(&env, &root, "0000000000000000").map(|_| ()));
        refused(crate::agent_ops::rules_import(&env, &root, "", "0000000000000000").map(|_| ()));
    }

    #[test]
    fn vlt_1_the_file_a_tool_writes_is_the_one_that_is_kept_when_its_name_has_percent_signs() {
        let s = env_setup();
        let (env, root) = (&s.env, &s.root);
        let ws = root.path().to_path_buf();
        init(env, root, ".", AGENT, None).unwrap();
        std::fs::write(ws.join("a%20b.txt"), "the old text\n").unwrap();
        let input = json!({"file_path": ws.join("a%20b.txt"), "content": "new"});
        let v = hook(env, root, &hook_json("Write", input, &ws)).unwrap();
        assert_eq!(v.answer, Answer::Silent, "{v:?}");
        let kept: Vec<&str> = v.vault.iter().map(|e| e.what.as_str()).collect();
        assert_eq!(kept.len(), 1, "{kept:?}");
        assert!(kept[0].contains("a%20b.txt (sha256 "), "{kept:?}");
    }

    #[cfg(windows)]
    #[test]
    fn vlt_1_a_folder_called_by_its_short_name_is_the_same_folder() {
        use crate::agent_approve::{Pick, plan};
        use crate::agent_fs::tests::{junction, short_name};
        let s = env_setup();
        let (env, root) = (&s.env, &s.root);
        let ws = root.path().to_path_buf();
        init(env, root, ".", AGENT, None).unwrap();
        let (parent, name) = (ws.parent().unwrap(), ws.file_name().unwrap());
        let short = parent.join(short_name(parent, &name.to_string_lossy()));
        assert_ne!(short, ws);
        let write = |place: &Path| {
            let input = json!({"file_path": place, "content": "new"});
            hook(env, root, &hook_json("Write", input, &short)).unwrap()
        };
        std::fs::write(ws.join("notes.txt"), "the old text\n").unwrap();
        for (file, was) in [
            ("notes.txt", "notes.txt (sha256 "),
            ("new.txt", "did not exist yet"),
        ] {
            let v = write(&short.join(file));
            assert_eq!(v.answer, Answer::Silent, "{file}: {v:?}");
            assert_eq!(v.vault.len(), 1, "{file}: {v:?}");
            assert!(v.vault[0].what.contains(was), "{file}: {v:?}");
        }
        assert_eq!(write(Path::new("notes.txt")).answer, Answer::Silent);
        let npm = hook_json("Bash", json!({"command": "npm install"}), &short);
        assert!(matches!(
            hook(env, root, &npm).unwrap().answer,
            Answer::Ask(_)
        ));
        let remembered = plan(env, root, &Pick::Listed(1)).unwrap();
        assert_eq!(remembered.rule_line, "AUDIT cmd:npm install");
        let value = ["ghp_ARKGUARDFAKE", "0123456789abcdefghijklmnop"].concat();
        std::fs::write(ws.join("k.txt"), format!("token {value}\n")).unwrap();
        let tokens = ["[[ARKGUARD:github-token:1]]".to_owned()];
        let guarded = short.join("k.txt").to_string_lossy().into_owned();
        assert!(would_destroy_a_value(root, &guarded, &tokens));

        std::fs::create_dir_all(ws.join("src")).unwrap();
        junction(&ws.join("a-long-link-name"), &ws.join("src"));
        let link = short_name(&ws, "a-long-link-name");
        let outside = tempfile::tempdir().unwrap();
        junction(&outside.path().join("a-link-to-the-root"), &ws);
        let to_root = short_name(outside.path(), "a-link-to-the-root");
        for place in [
            ws.join(&link).join("x.rs"),
            short.join("NOPE~9").join("x.rs"),
            short.join("notes.txt:stream"),
        ] {
            let v = write(&place);
            assert!(
                v.vault.is_empty() && v.answer != Answer::Silent,
                "{}: {v:?}",
                place.display()
            );
        }
        for cwd in [outside.path().join(&to_root), short.join("src")] {
            let v = hook(
                env,
                root,
                &hook_json("Bash", json!({"command": "git status"}), &cwd),
            )
            .unwrap();
            assert_eq!(
                v.rule.as_deref(),
                Some("ADAPTER-CWD-OUTSIDE"),
                "{}",
                cwd.display()
            );
        }
    }

    #[cfg(windows)]
    #[test]
    fn vlt_1_a_name_that_windows_would_shorten_never_keeps_a_copy_of_another_file() {
        use crate::agent_fs::tests::short_name;
        use std::os::windows::ffi::OsStringExt;
        let exact = |place: PathBuf| PathBuf::from(format!("\\\\?\\{}", place.display()));
        let s = env_setup();
        let (env, root) = (&s.env, &s.root);
        let ws = root.path().to_path_buf();
        init(env, root, ".", AGENT, None).unwrap();
        for (folder, text) in [("documents", "without a dot"), ("documents.", "with a dot")] {
            let folder = exact(ws.join(folder));
            std::fs::create_dir(&folder).unwrap();
            std::fs::write(folder.join("a.txt"), text).unwrap();
        }
        std::fs::write(ws.join("notes.txt"), "plain\n").unwrap();
        std::fs::write(exact(ws.join("notes.txt ")), "with a space\n").unwrap();
        let mut odd: Vec<u16> = vec![0xD800];
        odd.extend("-odd-name".encode_utf16());
        std::fs::create_dir(ws.join(std::ffi::OsString::from_wide(&odd))).unwrap();
        let dotted = short_name(&ws, "documents.");
        let odd = short_name(&ws, "-odd-name");
        for place in [
            ws.join(&dotted).join("a.txt"),
            ws.join(&odd).join("d.txt"),
            ws.join("documents.").join("a.txt"),
            ws.join("documents ").join("a.txt"),
            ws.join("notes.txt "),
            ws.join("notes.txt."),
            PathBuf::from(" notes.txt"),
            PathBuf::from("notes.txt\u{a0}"),
        ] {
            let input = json!({"file_path": place, "content": "new"});
            let v = hook(env, root, &hook_json("Write", input, &ws)).unwrap();
            assert!(
                v.vault.is_empty() && v.answer != Answer::Silent,
                "{place:?}: {v:?}"
            );
        }
        let plain = json!({"file_path": ws.join("documents").join("a.txt"), "content": "new"});
        let v = hook(env, root, &hook_json("Write", plain, &ws)).unwrap();
        assert_eq!((v.answer, v.vault.len()), (Answer::Silent, 1));

        let (parent, name) = (ws.parent().unwrap(), ws.file_name().unwrap());
        let name = format!("{}.", name.to_string_lossy());
        std::fs::create_dir(exact(parent.join(&name))).unwrap();
        let short = short_name(parent, &name);
        let answers = [name.as_str(), &short].map(|folder| {
            let run = json!({"command": "git status"});
            hook(env, root, &hook_json("Bash", run, &parent.join(folder))).unwrap()
        });
        std::fs::remove_dir(exact(parent.join(&name))).unwrap();
        for v in answers {
            assert_eq!(v.rule.as_deref(), Some("ADAPTER-CWD-OUTSIDE"), "{v:?}");
        }
    }

    #[cfg(windows)]
    #[test]
    fn vlt_1_a_stream_ending_never_hides_which_file_is_written() {
        let s = env_setup();
        let (env, root) = (&s.env, &s.root);
        let ws = root.path().to_path_buf();
        init(env, root, ".", AGENT, None).unwrap();
        std::fs::create_dir(ws.join("documents")).unwrap();
        std::fs::write(ws.join("documents").join("a.txt"), "inside\n").unwrap();
        std::fs::write(ws.join("notes.txt"), "plain\n").unwrap();
        let write = |file: &str| {
            let input = json!({"file_path": ws.join(file), "content": "new"});
            hook(env, root, &hook_json("Write", input, &ws)).unwrap()
        };
        for file in [
            "notes.txt.::$DATA",
            "notes.txt ::$DATA",
            "documents.::$INDEX_ALLOCATION\\a.txt",
            "notes.txt:$abc",
            "notes.txt:$DATA",
            "notes.txt.:$DATA",
        ] {
            let v = write(file);
            assert!(
                v.vault.is_empty() && v.answer != Answer::Silent,
                "{file}: {v:?}"
            );
            let input = json!({"file_path": ws.join(file)});
            let v = hook(env, root, &hook_json("Read", input, &ws)).unwrap();
            assert_ne!(v.answer, Answer::Silent, "{file}: {v:?}");
        }
        let v = write("notes.txt::$DATA");
        assert_eq!((v.answer, v.vault.len()), (Answer::Silent, 1));
    }

    #[cfg(windows)]
    #[test]
    fn vlt_1_a_question_without_a_copy_does_not_say_that_one_was_taken() {
        let s = env_setup();
        let (env, root) = (&s.env, &s.root);
        let ws = root.path().to_path_buf();
        init(env, root, ".", AGENT, None).unwrap();
        std::fs::create_dir(ws.join("documents")).unwrap();
        std::fs::write(ws.join("documents").join("a.txt"), "inside\n").unwrap();
        let input = json!({"file_path": ws.join("documents.").join("a.txt"), "content": "new"});
        let v = hook(env, root, &hook_json("Write", input, &ws)).unwrap();
        let Answer::Ask(why) = &v.answer else {
            panic!("{v:?}")
        };
        assert!(!why.contains("Snapshot taken"), "{why}");
        let rules = crate::agent_policy::RuleSet::builtin().unwrap();
        let ws_of = agent_ops::workspace(root).unwrap();
        let ordinary = crate::agent_policy::evaluate(rules, &ws_of, "write_file", "a.txt");
        assert!(ordinary.reason.ends_with(SAYS_A_COPY_WAS_TAKEN));
        assert_eq!(why.matches(UNCLEAR_END).count(), 1, "{why}");
        assert!(
            why.contains("ArkadianVault kept no copy — this change could not be undone"),
            "{why}"
        );
        assert!(why.chars().count() < 330, "{} {why}", why.chars().count());
    }

    #[test]
    fn cc_8_a_folder_with_a_dot_before_a_space_is_searched_without_a_question() {
        let s = env_setup();
        let (env, root) = (&s.env, &s.root);
        let ws = root.path().to_path_buf();
        init(env, root, ".", AGENT, None).unwrap();
        for folder in ["01. Basics", "Dr. Who"] {
            std::fs::create_dir(ws.join(folder)).unwrap();
        }
        let search = |tool: &str, input: serde_json::Value| {
            hook(env, root, &hook_json(tool, input, &ws))
                .unwrap()
                .answer
        };
        for glob in [
            "01. Basics/**/*.md",
            "Dr. Who/*.md",
            "docs/v1., v2/*.md",
            "**/01. Basics/*.md",
        ] {
            assert_eq!(
                search("Glob", json!({"pattern": glob})),
                Answer::Silent,
                "{glob}"
            );
            assert_eq!(
                search("Grep", json!({"pattern": "x", "glob": glob})),
                Answer::Silent,
                "{glob}"
            );
        }
        for glob in ["documents./*.md", "docs. /a.md", "Dr. Who./*.md"] {
            assert_ne!(
                search("Glob", json!({"pattern": glob})),
                Answer::Silent,
                "{glob}"
            );
        }
    }

    #[test]
    fn cc_8_a_glob_with_spaces_is_judged_as_one_place_too() {
        use crate::agent_fs::tests::junction;
        let s = env_setup();
        let (env, root) = (&s.env, &s.root);
        let ws = root.path().to_path_buf();
        init(env, root, ".", AGENT, None).unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::fs::create_dir(ws.join("my docs")).unwrap();
        std::fs::create_dir(ws.join("my docs").join("in")).unwrap();
        junction(&ws.join("my docs").join("out"), outside.path());
        let glob = |pattern: &str| {
            let input = json!({"pattern": pattern});
            hook(env, root, &hook_json("Glob", input, &ws))
                .unwrap()
                .answer
        };
        for pattern in [
            format!("{} - Copy/*.md", ws.display()),
            format!("{}. x/*.md", ws.display()),
            "my docs/out/**".to_owned(),
        ] {
            assert_ne!(glob(&pattern), Answer::Silent, "{pattern}");
        }
        for pattern in ["my docs/in/**", "my docs/*.md", "**/my docs/*.{js, ts}"] {
            assert_eq!(glob(pattern), Answer::Silent, "{pattern}");
        }
    }

    #[test]
    fn red_4_a_placeholder_is_not_written_over_a_value_in_a_file_with_percent_signs_in_its_name() {
        let s = env_setup();
        let root = &s.root;
        let value = ["ghp_ARKGUARDFAKE", "0123456789abcdefghijklmnop"].concat();
        std::fs::write(root.path().join("k%41.txt"), format!("token {value}\n")).unwrap();
        let tokens = ["[[ARKGUARD:github-token:1]]".to_owned()];
        assert!(would_destroy_a_value(root, "k%41.txt", &tokens));
        assert!(!would_destroy_a_value(root, "k%42.txt", &tokens));
    }

    #[test]
    fn vlt_1_writes_are_copied_first_and_uncopyable_ones_ask() {
        let s = env_setup();
        let (env, root) = (&s.env, &s.root);
        let ws = root.path().to_path_buf();
        init(env, root, ".", AGENT, Some("2-snapshots,1GB")).unwrap();
        std::fs::create_dir_all(ws.join("src")).unwrap();
        std::fs::write(ws.join("src").join("a.rs"), "fn a() {}\n").unwrap();
        let write =
            |input: serde_json::Value| hook(env, root, &hook_json("Write", input, &ws)).unwrap();
        let v = write(json!({"file_path": ws.join("src").join("a.rs"), "content": "x"}));
        assert_eq!(v.answer, Answer::Silent);
        assert_eq!(v.vault.len(), 1, "{:?}", v.vault);
        assert_eq!(v.vault[0].event, "vault-snapshot");
        assert!(
            v.vault[0].what.contains("src/a.rs (sha256 "),
            "{:?}",
            v.vault
        );
        let edit = || {
            hook(
                env,
                root,
                &hook_json("Edit", json!({"file_path": ws.join("src").join("a.rs"), "old_string": "a", "new_string": "b"}), &ws),
            )
            .unwrap()
        };
        assert_eq!(edit().vault.len(), 1);
        let v = edit();
        assert_eq!(
            v.vault
                .iter()
                .map(|e| (e.event.as_str(), e.rule.as_deref()))
                .collect::<Vec<_>>(),
            [
                ("vault-snapshot", None),
                ("vault-prune", Some("VAULT-QUOTA"))
            ]
        );
        let text: String = std::fs::read_dir(&env.dirs.logs)
            .unwrap()
            .filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().starts_with("agent-"))
            .map(|e| std::fs::read_to_string(e.path()).unwrap())
            .collect();
        assert!(
            text.contains("\"vault-prune\"") && text.contains("VAULT-QUOTA"),
            "{text}"
        );
        assert!(
            logs::verify(&env.dirs, logs::ChainKind::Agent)
                .unwrap()
                .broken
                .is_none()
        );
        let v = write(json!({"file_path": ws.join("src").join("new.rs"), "content": "x"}));
        assert!(
            v.vault[0].what.contains("did not exist yet"),
            "{:?}",
            v.vault
        );
        std::fs::write(ws.join("src").join("b.rs"), "fn b() {}").unwrap();
        let v = write(json!({"file_path": ws.join("src").join("b.rs"), "content": "x"}));
        assert!(
            v.vault
                .iter()
                .any(|e| e.event == "vault-prune" && e.what.contains("new.rs")),
            "{:?}",
            v.vault
        );
        std::fs::write(ws.join("src").join("more.rs"), "fn more() {}").unwrap();
        let v = write(json!({"file_path": ws.join("src").join("more.rs"), "content": "x"}));
        assert_eq!(v.rule.as_deref(), Some("VAULT-NOT-KEPT"));
        let Answer::Ask(why) = &v.answer else {
            panic!("{:?}", v.answer)
        };
        assert!(why.contains("vault is full"), "{why}");
        std::fs::write(
            ws.join("src").join("cfg.rs"),
            "const T: &str = \"ghp_ARKGUARDFAKE0123456789abcdefghijklmnop\";\n",
        )
        .unwrap();
        let v = write(json!({"file_path": ws.join("src").join("cfg.rs"), "content": "x"}));
        assert_eq!(v.rule.as_deref(), Some("VAULT-NOT-KEPT"));
        let Answer::Ask(why) = &v.answer else {
            panic!("{:?}", v.answer)
        };
        assert!(why.contains("could not be undone"), "{why}");
        assert!(v.vault.is_empty());
        assert!(
            hook(
                env,
                root,
                &hook_json(
                    "Read",
                    json!({"file_path": ws.join("src").join("a.rs")}),
                    &ws
                )
            )
            .unwrap()
            .vault
            .is_empty()
        );
        let v = write(json!({"file_path": ws.join(".env"), "content": "x"}));
        assert!(matches!(v.answer, Answer::Deny(_)) && v.vault.is_empty());
    }

    #[test]
    fn cc_11_reviewer_d_cases_ask() {
        let s = env_setup();
        let (env, root) = (&s.env, &s.root);
        let ws = root.path().to_path_buf();
        init(env, root, ".", AGENT, None).unwrap();
        let bash = |command: &str| {
            let input = json!({"hook_event_name": "PreToolUse", "tool_name": "Bash", "cwd": ws, "tool_input": {"command": command}});
            hook(env, root, input.to_string().as_bytes()).unwrap()
        };
        let rule = |command: &str| bash(command).rule;
        assert_eq!(
            rule("cat \"x\\\"\" .\\env").as_deref(),
            Some("RULE-COMMAND-PATH-APPROVAL")
        );
        assert_eq!(
            rule("cat \"'\" .\\env \"'\"").as_deref(),
            Some("RULE-COMMAND-PATH-APPROVAL")
        );
        assert_ne!(
            rule("git status -v").as_deref(),
            Some("ADAPTER-COMMAND-READS-SECRET")
        );
        std::fs::write(
            ws.join("secrets.yaml"),
            "token: ghp_ARKGUARDFAKE0123456789abcdefghijklmnop\n",
        )
        .unwrap();
        for command in ["rg ghp_ . nosuchfile", "git status -v", "git diff"] {
            assert_eq!(
                rule(command).as_deref(),
                Some("ADAPTER-COMMAND-READS-SECRET"),
                "{command}"
            );
        }
        assert_eq!(
            rule("git config --list").as_deref(),
            Some("RULE-COMMAND-NOT-ALLOWLISTED")
        );
        for command in [
            "git show",
            "git show HEAD~3",
            "git log -p",
            "git log -U5",
            "git reflog --patch",
        ] {
            assert_eq!(
                rule(command).as_deref(),
                Some("ADAPTER-COMMAND-READS-SECRET"),
                "{command}"
            );
        }
        assert_ne!(
            rule("git log --oneline").as_deref(),
            Some("ADAPTER-COMMAND-READS-SECRET")
        );
        std::fs::write(ws.join(".gitignore"), "secrets.yaml\n").unwrap();
        assert_eq!(
            rule("git diff").as_deref(),
            Some("ADAPTER-COMMAND-READS-SECRET")
        );
        std::fs::create_dir(ws.join(".git")).unwrap();
        for command in ["git diff", "rg ghp_ ."] {
            assert_ne!(
                rule(command).as_deref(),
                Some("ADAPTER-COMMAND-READS-SECRET"),
                "{command}"
            );
        }
        std::fs::write(
            ws.join("extra.yaml"),
            "token: ghp_ARKGUARDFAKE0123456789abcdefghijklmnop\n",
        )
        .unwrap();
        std::fs::write(ws.join(".ignore"), "extra.yaml\n").unwrap();
        assert_ne!(
            rule("rg ghp_ .").as_deref(),
            Some("ADAPTER-COMMAND-READS-SECRET")
        );
        assert_eq!(
            rule("git diff").as_deref(),
            Some("ADAPTER-COMMAND-READS-SECRET")
        );
        std::fs::remove_file(ws.join("extra.yaml")).unwrap();
        for command in [
            "git diff HEAD~1",
            "git diff --exit-code HEAD~1",
            "git diff --cached",
            "git log -pS token",
            "git log -L1,1:conf.yaml",
            "git log --unified=1",
            "git log --word-diff",
            "git blame HEAD~1 -- a.rs",
        ] {
            assert_eq!(
                rule(command).as_deref(),
                Some("ADAPTER-COMMAND-READS-SECRET"),
                "{command}"
            );
        }
        for command in [
            "git diff",
            "git log --oneline -n 5",
            "git log --stat --format=%H",
            "git diff -- a.rs",
        ] {
            assert_ne!(
                rule(command).as_deref(),
                Some("ADAPTER-COMMAND-READS-SECRET"),
                "{command}"
            );
        }
        std::fs::write(
            ws.join(".settings.yaml"),
            "token: ghp_ARKGUARDFAKE0123456789abcdefghijklmnop\n",
        )
        .unwrap();
        assert_ne!(
            rule("rg ghp_ .").as_deref(),
            Some("ADAPTER-COMMAND-READS-SECRET")
        );
        let remembered = [
            "rg --hidden ghp_ . nope",
            "rg -uu ghp_ .",
            "rg --no-ignore ghp_ .",
        ];
        let rules_dir = env.dirs.config.join("agent-rules");
        std::fs::create_dir_all(&rules_dir).unwrap();
        std::fs::write(
            rules_dir.join(format!("{}.txt", workspace_id(root))),
            remembered.map(|c| format!("AUDIT cmd:{c}\n")).concat(),
        )
        .unwrap();
        for command in remembered {
            assert_eq!(
                rule(command).as_deref(),
                Some("ADAPTER-COMMAND-READS-SECRET"),
                "{command}"
            );
        }
        std::fs::remove_file(ws.join(".settings.yaml")).unwrap();
        std::fs::write(ws.join("bundle.js"), vec![b'a'; 9 * 1024 * 1024]).unwrap();
        assert_eq!(
            rule("git diff").as_deref(),
            Some("ADAPTER-COMMAND-READS-SECRET")
        );
        std::fs::remove_file(ws.join("bundle.js")).unwrap();
        assert_eq!(
            rule("arkguard vault restore 0123456789abcdef --confirm 0123456789abcdef").as_deref(),
            Some("RULE-SELF-POLICY-APPROVAL")
        );
        assert_eq!(
            rule("arkguard log export audit --out x --confirm 0123456789abcdef").as_deref(),
            Some("RULE-SELF-POLICY-APPROVAL")
        );
        for hidden_option in [
            "arkguard log --json export audit",
            "arkguard log --out \"my dir\" export audit --out y --confirm 0123456789abcdef",
            "arkguard log --out x --confirm 0123456789abcdef export audit",
        ] {
            assert_eq!(
                rule(hidden_option).as_deref(),
                Some("RULE-SELF-POLICY-APPROVAL"),
                "{hidden_option}"
            );
        }
        assert_ne!(
            rule("arkguard log verify").as_deref(),
            Some("RULE-SELF-POLICY-APPROVAL")
        );
        let made = tempfile::tempdir().unwrap();
        let out = real(made.path()).unwrap();
        let rules_dir = env.dirs.config.join("agent-rules");
        std::fs::create_dir_all(&rules_dir).unwrap();
        std::fs::write(
            rules_dir.join(format!("{}.txt", workspace_id(root))),
            format!("ALLOW {}\\**\n", out.display()),
        )
        .unwrap();
        let w = hook(
            env,
            root,
            &hook_json(
                "Write",
                json!({"file_path": out.join("x.txt"), "content": "x"}),
                &ws,
            ),
        )
        .unwrap();
        assert_eq!(w.rule.as_deref(), Some("VAULT-NOT-KEPT"), "{:?}", w.answer);
        assert!(matches!(w.answer, Answer::Ask(_)));
    }

    fn told_to_the_user(view: &HookView) -> serde_json::Value {
        serde_json::from_str(&view.answer.with_warnings(&view.warnings).unwrap()).unwrap()
    }

    #[test]
    fn agp_11_the_hook_says_every_time_that_locked_rules_are_not_used() {
        let s = env_setup();
        let (env, root) = (&s.env, &s.root);
        let ws = root.path().to_path_buf();
        init(env, root, ".", AGENT, None).unwrap();
        let read = hook_json("Read", json!({"file_path": ws.join("README.md")}), &ws);
        let quiet = hook(env, root, &read).unwrap();
        assert_eq!(quiet.answer, Answer::Silent);
        assert!(quiet.warnings.is_empty(), "{:?}", quiet.warnings);
        let secret = hook_json("Read", json!({"file_path": ws.join(".env")}), &ws);
        let command = hook_json("Bash", json!({"command": "git status && ls src"}), &ws);
        for (rules, let_through) in [(Some("ALLOW **\n"), json!("ask")), (None, json!(null))] {
            crate::agent_locked::tests::with_a_locked_folder_of_an_ordinary_user(rules, || {
                for call in [&read, &read, &secret, &command] {
                    let view = hook(env, root, call).unwrap();
                    assert_eq!(view.warnings.len(), 1, "{:?}", view.warnings);
                    let told = told_to_the_user(&view);
                    let message = told["systemMessage"].as_str().unwrap();
                    assert!(
                        message.contains("the locked agent rules in")
                            && message.contains("are not used"),
                        "{message}"
                    );
                    let decision = &told["hookSpecificOutput"]["permissionDecision"];
                    if call == &secret {
                        assert_eq!(decision, "deny", "{told}");
                    } else {
                        assert_eq!(decision, &let_through, "{told}");
                    }
                }
            });
        }
    }

    #[test]
    fn agp_11_nothing_is_let_through_while_a_locked_file_cannot_be_used() {
        let s = env_setup();
        let (env, root) = (&s.env, &s.root);
        let ws = root.path().to_path_buf();
        init(env, root, ".", AGENT, None).unwrap();
        let folder = env.dirs.config.join("agent-rules");
        std::fs::create_dir_all(&folder).unwrap();
        std::fs::write(
            folder.join(format!("{}.txt", workspace_id(root))),
            "ALLOW **\nALLOW cmd:*\n",
        )
        .unwrap();
        let call = |tool: &str, input| hook_json(tool, input, &ws);
        let calls = [
            call("Read", json!({"file_path": ws.join("README.md")})),
            call("Bash", json!({"command": "cargo build"})),
            call(
                "Write",
                json!({"file_path": ws.join("new.txt"), "content": "x"}),
            ),
        ];
        for call in &calls {
            assert_eq!(hook(env, root, call).unwrap().answer, Answer::Silent);
        }
        crate::agent_locked::tests::with_a_locked_folder_of_an_ordinary_user(
            Some("DENY cmd:git push*\n"),
            || {
                for call in &calls {
                    let view = hook(env, root, call).unwrap();
                    assert_eq!(view.rule.as_deref(), Some("LOCKED-RULES-NOT-USED"));
                    assert!(!view.lowered);
                    let Answer::Ask(why) = &view.answer else {
                        panic!("{:?}", view.answer)
                    };
                    assert!(why.contains("arkguard policy rules"), "{why}");
                }
                let again = hook(env, root, &with_mode(&calls[0], "bypassPermissions")).unwrap();
                assert!(matches!(again.answer, Answer::Deny(_)));
            },
        );
        assert_eq!(hook(env, root, &calls[0]).unwrap().answer, Answer::Silent);
    }

    #[test]
    fn pol_3_the_hook_says_every_time_that_the_users_rules_are_not_used() {
        let s = env_setup();
        let (env, root) = (&s.env, &s.root);
        let ws = root.path().to_path_buf();
        init(env, root, ".", AGENT, None).unwrap();
        let folder = env.dirs.config.join("agent-rules");
        std::fs::create_dir_all(&folder).unwrap();
        std::fs::write(
            folder.join(format!("{}.txt", workspace_id(root))),
            "DENY **\nMAYBE x\n",
        )
        .unwrap();
        let read = hook_json("Read", json!({"file_path": ws.join("README.md")}), &ws);
        for _ in 0..2 {
            let view = hook(env, root, &read).unwrap();
            let Answer::Ask(why) = &view.answer else {
                panic!("a call went on without the user's rules: {:?}", view.answer);
            };
            assert!(why.contains("USER-RULES-NOT-USED"), "{why}");
            let told = told_to_the_user(&view);
            let message = told["systemMessage"].as_str().unwrap();
            assert!(
                message.contains("your agent rules in") && message.contains("line 2"),
                "{message}"
            );
        }
        let secret = hook_json("Read", json!({"file_path": ws.join(".env")}), &ws);
        let denied = hook(env, root, &secret).unwrap();
        assert!(
            matches!(denied.answer, Answer::Deny(_)),
            "{:?}",
            denied.answer
        );
    }

    #[test]
    fn cc_12_decisions_are_logged_redacted_and_pruned_by_age() {
        let s = env_setup();
        let (env, root) = (&s.env, &s.root);
        let ws = root.path().to_path_buf();
        init(env, root, ".", AGENT, None).unwrap();
        let secret = "ghp_ARKGUARDFAKE0123456789abcdefghijklmnop";
        let deny = hook(
            env,
            root,
            &hook_json("Read", json!({"file_path": ws.join(".env")}), &ws),
        )
        .unwrap();
        assert!(deny.warnings.is_empty(), "{:?}", deny.warnings);
        let cmd = format!("echo {secret}");
        hook(env, root, &hook_json("Bash", json!({"command": cmd}), &ws)).unwrap();
        let post = json!({
            "hook_event_name": "PostToolUse",
            "tool_name": "Bash",
            "tool_input": {"command": "x"},
            "tool_response": {"stdout": format!("token {secret}"), "stderr": "", "interrupted": false, "isImage": false},
        });
        let v = hook(env, root, post.to_string().as_bytes()).unwrap();
        assert!(matches!(v.answer, Answer::Replace(..)));
        let report = logs::verify(&env.dirs, logs::ChainKind::Agent).unwrap();
        assert_eq!(report.entries, 3, "{report:?}");
        assert!(report.broken.is_none());
        let text: String = std::fs::read_dir(&env.dirs.logs)
            .unwrap()
            .filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().starts_with("agent-"))
            .map(|e| std::fs::read_to_string(e.path()).unwrap())
            .collect();
        assert!(!text.contains(secret), "{text}");
        assert!(
            text.contains("RULE-SECRET-LEAK-BLOCK") && text.contains("\"post-tool\""),
            "{text}"
        );
        assert!(text.contains("github-token"), "{text}");
        let old = env.dirs.logs.join("agent-2026-10-02.jsonl");
        std::fs::write(&old, "").unwrap();
        let removed = logs::prune_agent(&env.dirs, 7, now_unix_ms()).unwrap();
        assert_eq!(removed, ["agent-2026-10-02.jsonl"]);
        assert_eq!(
            logs::verify(&env.dirs, logs::ChainKind::Agent)
                .unwrap()
                .entries,
            3
        );
        let user = std::env::var("USERNAME").unwrap_or_default();
        assert!(text.contains("\"user\":\"~\""), "{text}");
        if user.len() > 2 {
            assert!(!text.contains(&format!("\"user\":\"{user}\"")), "{text}");
        }
        let lock = env.dirs.logs.join("agent.lock");
        drop(std::fs::File::create(&lock).unwrap());
        let started = std::time::Instant::now();
        let v = hook(
            env,
            root,
            &hook_json("Read", json!({"file_path": ws.join(".env")}), &ws),
        )
        .unwrap();
        assert!(v.warnings.is_empty(), "{:?}", v.warnings);
        let held = std::fs::OpenOptions::new().write(true).open(&lock).unwrap();
        held.lock().unwrap();
        let v = hook(
            env,
            root,
            &hook_json("Read", json!({"file_path": ws.join(".env")}), &ws),
        )
        .unwrap();
        assert!(matches!(v.answer, Answer::Deny(_)));
        assert_eq!(v.warnings.len(), 1, "{:?}", v.warnings);
        assert!(
            started.elapsed() < std::time::Duration::from_secs(5),
            "{:?}",
            started.elapsed()
        );
        drop(held);
        std::fs::remove_file(&lock).unwrap();
        std::fs::remove_dir_all(&env.dirs.logs).unwrap();
        std::fs::write(&env.dirs.logs, "not a folder").unwrap();
        let v = hook(
            env,
            root,
            &hook_json("Read", json!({"file_path": ws.join(".env")}), &ws),
        )
        .unwrap();
        assert!(matches!(v.answer, Answer::Deny(_)));
        assert_eq!(v.warnings.len(), 1, "{:?}", v.warnings);
    }

    fn with_mode(input: &[u8], mode: &str) -> Vec<u8> {
        let mut value: serde_json::Value = serde_json::from_slice(input).unwrap();
        value["permission_mode"] = json!(mode);
        value.to_string().into_bytes()
    }

    fn post_json(tool: &str, response: serde_json::Value, cwd: &Path) -> Vec<u8> {
        json!({
            "session_id": "s",
            "hook_event_name": "PostToolUse",
            "cwd": cwd.to_string_lossy(),
            "tool_name": tool,
            "tool_input": {},
            "tool_response": response,
        })
        .to_string()
        .into_bytes()
    }

    const FAKE_TOKEN: &str = "ghp_ARKGUARDFAKE0123456789abcdefghijklmnop";

    #[test]
    fn cc_17_asks_become_refusals_when_claude_code_may_skip_the_question() {
        let input = |mode: &str| {
            json!({
                "hook_event_name": "PreToolUse",
                "permission_mode": mode,
                "tool_name": "Bash",
                "tool_input": {"command": "npm install"},
            })
            .to_string()
            .into_bytes()
        };
        let asked = || HookView {
            tool: "Bash".to_owned(),
            event: "pre-tool".to_owned(),
            decision: Some(Decision::RequireApproval),
            rule: Some("RULE".to_owned()),
            lowered: false,
            redacted: Vec::new(),
            warnings: Vec::new(),
            asides: Vec::new(),
            vault: Vec::new(),
            answer: Answer::Ask("why".to_owned()),
            what: String::new(),
            call: None,
        };
        for mode in ["bypassPermissions", "auto"] {
            let mut v = asked();
            refuse_when_asks_are_skipped(&mut v, &input(mode));
            assert!(
                matches!(&v.answer, Answer::Deny(why) if why.starts_with("why — ") && why.contains("permission mode")),
                "{mode} {:?}",
                v.answer
            );
            assert_eq!(v.decision, Some(Decision::Deny));
            assert_eq!(v.rule.as_deref(), Some("RULE"));
        }
        for mode in [
            "default",
            "plan",
            "acceptEdits",
            "dontAsk",
            "BYPASSPERMISSIONS",
            "",
        ] {
            let mut v = asked();
            refuse_when_asks_are_skipped(&mut v, &input(mode));
            assert_eq!(v.answer, Answer::Ask("why".to_owned()), "{mode}");
            assert_eq!(v.decision, Some(Decision::RequireApproval), "{mode}");
        }
        for broken in [&b"{"[..], b"{}", br#"{"permission_mode": 1}"#] {
            let mut v = asked();
            refuse_when_asks_are_skipped(&mut v, broken);
            assert_eq!(v.answer, Answer::Ask("why".to_owned()));
        }
        let mut quiet = asked();
        quiet.answer = Answer::Silent;
        quiet.decision = None;
        refuse_when_asks_are_skipped(&mut quiet, &input("bypassPermissions"));
        assert_eq!((quiet.answer, quiet.decision), (Answer::Silent, None));
    }

    #[test]
    fn cc_17_the_hook_refuses_what_it_would_ask_in_bypass_permissions_mode() {
        let s = env_setup();
        let (env, root) = (&s.env, &s.root);
        let ws = root.path().to_path_buf();
        init(env, root, ".", AGENT, None).unwrap();
        let asked = hook_json("Bash", json!({"command": "npm install"}), &ws);
        assert!(matches!(
            hook(env, root, &asked).unwrap().answer,
            Answer::Ask(_)
        ));
        let v = hook(env, root, &with_mode(&asked, "bypassPermissions")).unwrap();
        assert!(matches!(v.answer, Answer::Deny(_)));
        assert_eq!(v.decision, Some(Decision::Deny));
    }

    #[test]
    fn cc_18_a_folder_not_set_up_asks_before_each_call_and_still_hides_secrets() {
        let s = env_setup();
        let (env, root) = (&s.env, &s.root);
        let ws = root.path().to_path_buf();
        let read = hook_json(
            "Read",
            json!({"file_path": ws.join("src").join("app.py")}),
            &ws,
        );
        let v = plugin_hook(env, &ws, &read).unwrap();
        let Answer::Ask(why) = &v.answer else {
            panic!("{:?}", v.answer)
        };
        assert!(why.contains("arkguard init --workspace") && why.contains("--agent claude-code"));
        assert_eq!(v.rule.as_deref(), Some(NOT_SET_UP));
        assert!(matches!(
            plugin_hook(env, &ws, &with_mode(&read, "bypassPermissions"))
                .unwrap()
                .answer,
            Answer::Deny(_)
        ));
        let post = post_json("Read", json!({"text": format!("token: {FAKE_TOKEN}")}), &ws);
        let Answer::Replace(out, _) = plugin_hook(env, &ws, &post).unwrap().answer else {
            panic!("a secret in a result reached the agent")
        };
        assert!(!out.to_string().contains(FAKE_TOKEN), "{out}");
        let plain = post_json("Read", json!({"text": "nothing secret"}), &ws);
        assert_eq!(
            plugin_hook(env, &ws, &plain).unwrap().answer,
            Answer::Silent
        );
        assert_eq!(
            plugin_hook(env, &ws, b"{").unwrap_err().kind,
            ErrorKind::Input
        );
    }

    #[test]
    fn cc_18_a_folder_not_set_up_gives_the_whole_command_to_copy() {
        let line = powershell_line(
            Path::new(r"C:\Users\it's \u{2019} $me\arkguard.exe"),
            &["init", "--workspace", r"D:\my work", "--agent", AGENT],
        );
        assert_eq!(
            line,
            r"& 'C:\Users\it''s \u{2019} $me\arkguard.exe' init --workspace 'D:\my work' --agent claude-code"
        );
        assert_eq!(
            powershell_line(Path::new("a\u{2019}b"), &["x"]),
            "& 'a\u{2019}\u{2019}b' x"
        );
        if let Some(home) = std::env::var_os("USERPROFILE").filter(|v| !v.is_empty()) {
            let line = powershell_line(&PathBuf::from(home).join("a'b.exe"), &["license"]);
            assert!(
                line.starts_with("& ($env:USERPROFILE + '") && line.ends_with("a''b.exe') license"),
                "{line}"
            );
            assert!(!line.contains('%'), "{line}");
        }
        let s = env_setup();
        let (env, root) = (&s.env, &s.root);
        let ws = root.path().to_path_buf();
        let read = hook_json("Read", json!({"file_path": ws.join("a.txt")}), &ws);
        let Answer::Ask(why) = plugin_hook(env, &ws, &read).unwrap().answer else {
            panic!("a folder that is not set up must ask")
        };
        let exe = std::env::current_exe().unwrap();
        assert!(
            why.contains(&powershell_line(&exe, &["init"]))
                && why.contains(&powershell_quoted(&root.display())),
            "{why}"
        );
    }

    #[test]
    fn cc_18_a_folder_name_cannot_run_when_the_short_command_is_pasted() {
        let s = env_setup();
        let folder = s.root.path().join("a $(calc) `b` it's");
        std::fs::create_dir(&folder).unwrap();
        let read = hook_json("Read", json!({"file_path": folder.join("a.txt")}), &folder);
        let Answer::Ask(why) = plugin_hook(&s.env, &folder, &read).unwrap().answer else {
            panic!("a folder that is not set up must ask")
        };
        let shown = WorkspaceRoot::open(&folder).unwrap().display();
        assert!(!why.contains('"'), "{why}");
        assert_eq!(
            why.matches(&format!("--workspace {}", powershell_quoted(&shown)))
                .count(),
            2,
            "the short and the full command: {why}"
        );
    }

    #[test]
    fn cc_18_a_set_up_folder_and_its_subfolders_get_the_workspace_checks() {
        let s = env_setup();
        let (env, root) = (&s.env, &s.root);
        let ws = root.path().to_path_buf();
        let sub = ws.join("src");
        init(env, root, ".", AGENT, None).unwrap();
        let read = hook_json("Read", json!({"file_path": sub.join("app.py")}), &ws);
        assert_eq!(plugin_hook(env, &ws, &read).unwrap().answer, Answer::Silent);
        let env_file = hook_json("Read", json!({"file_path": ws.join(".env")}), &ws);
        assert!(matches!(
            plugin_hook(env, &ws, &env_file).unwrap().answer,
            Answer::Deny(_)
        ));
        let from_sub = hook_json("Read", json!({"file_path": ws.join(".env")}), &sub);
        assert!(matches!(
            plugin_hook(env, &sub, &from_sub).unwrap().answer,
            Answer::Deny(_)
        ));
        let bash_in_sub = hook_json("Bash", json!({"command": "git status"}), &sub);
        assert!(matches!(
            plugin_hook(env, &sub, &bash_in_sub).unwrap().answer,
            Answer::Ask(_) | Answer::Deny(_)
        ));
        let post = post_json("Read", json!({"text": format!("token: {FAKE_TOKEN}")}), &ws);
        let Answer::Replace(out, _) = plugin_hook(env, &sub, &post).unwrap().answer else {
            panic!("a secret in a result reached the agent")
        };
        assert!(!out.to_string().contains(FAKE_TOKEN), "{out}");
    }

    #[test]
    fn cc_18_the_plugin_fails_closed_on_a_bad_folder_or_a_damaged_setup() {
        let s = env_setup();
        let (env, root) = (&s.env, &s.root);
        let ws = root.path().to_path_buf();
        let read = hook_json(
            "Read",
            json!({"file_path": ws.join("src").join("app.py")}),
            &ws,
        );
        for bad in [
            PathBuf::from("${CLAUDE_PROJECT_DIR}"),
            PathBuf::from("relative"),
            ws.join("${CLAUDE_PROJECT_DIR}"),
        ] {
            assert_eq!(
                plugin_hook(env, &bad, &read).unwrap_err().kind,
                ErrorKind::Input,
                "{}",
                bad.display()
            );
        }
        assert_eq!(
            plugin_hook(env, &ws.join("no-such-folder"), &read)
                .unwrap_err()
                .kind,
            ErrorKind::NotFound
        );
        init(env, root, ".", AGENT, None).unwrap();
        std::fs::write(setup_file(env, &workspace_id(root)), b"not json").unwrap();
        assert_eq!(
            plugin_hook(env, &ws, &read).unwrap_err().kind,
            ErrorKind::Storage
        );
        let sub = ws.join("src");
        let from_sub = hook_json("Read", json!({"file_path": sub.join("app.py")}), &sub);
        assert_eq!(
            plugin_hook(env, &sub, &from_sub).unwrap_err().kind,
            ErrorKind::Storage
        );
        let post = post_json("Read", json!({"text": "anything"}), &ws);
        let v = plugin_hook(env, &ws, &post).unwrap();
        assert!(matches!(v.answer, Answer::Replace(..)), "{:?}", v.answer);
        assert_eq!(v.rule.as_deref(), Some(POST_HOOK_FAILED));
    }

    #[test]
    fn cc_18_project_settings_that_can_turn_the_checks_off_refuse_every_call() {
        let s = env_setup();
        let (env, root) = (&s.env, &s.root);
        let ws = root.path().to_path_buf();
        let read = hook_json(
            "Read",
            json!({"file_path": ws.join("src").join("app.py")}),
            &ws,
        );
        std::fs::create_dir_all(ws.join(".claude")).unwrap();
        let settings = ws.join(".claude").join("settings.json");
        std::fs::write(&settings, r#"{"permissions": {"allow": ["Read"]}}"#).unwrap();
        assert!(matches!(
            plugin_hook(env, &ws, &read).unwrap().answer,
            Answer::Ask(_)
        ));
        for set in [
            r#"{"env": {"ARKGUARD_HOME": "x"}}"#,
            r#"{"disableAllHooks": true}"#,
            r#"{"enabledPlugins": {"arkguard@local": false}}"#,
            "not json",
        ] {
            std::fs::write(&settings, set).unwrap();
            let v = plugin_hook(env, &ws, &read).unwrap();
            assert!(matches!(v.answer, Answer::Deny(_)), "{set}: {:?}", v.answer);
            assert_eq!(v.rule.as_deref(), Some(PROJECT_SETTINGS));
        }
        std::fs::remove_file(&settings).unwrap();
        init(env, root, ".", AGENT, None).unwrap();
        assert_eq!(plugin_hook(env, &ws, &read).unwrap().answer, Answer::Silent);
        std::fs::write(&settings, r#"{"hooks": {"PreToolUse": []}}"#).unwrap();
        let v = plugin_hook(env, &ws, &read).unwrap();
        assert!(matches!(v.answer, Answer::Deny(_)), "{:?}", v.answer);
        let mut moved = env.clone();
        moved.dirs = crate::appdirs::AppDirs::under(&ws.join("state"));
        moved.dirs.overridden = true;
        assert_eq!(
            plugin_hook(&moved, &ws, &read).unwrap_err().kind,
            ErrorKind::Refused
        );
        let away = s._home.path().join("elsewhere");
        moved.dirs = crate::appdirs::AppDirs::under(&away);
        moved.dirs.overridden = true;
        assert_eq!(
            plugin_hook(&moved, &ws, &read).unwrap_err().kind,
            ErrorKind::Refused
        );
        std::fs::create_dir_all(&moved.dirs.config).unwrap();
        std::fs::remove_file(&settings).unwrap();
        assert!(matches!(
            plugin_hook(&moved, &ws, &read).unwrap().answer,
            Answer::Ask(_)
        ));
    }

    #[test]
    fn cc_16_grep_results_errors_and_subfolders() {
        let s = env_setup();
        let (env, root) = (&s.env, &s.root);
        let ws = root.path().to_path_buf();
        init(env, root, ".", AGENT, None).unwrap();
        let post = |tool: &str, response: serde_json::Value| {
            json!({"hook_event_name": "PostToolUse", "tool_name": tool, "tool_input": {}, "tool_response": response})
                .to_string()
        };
        let grep = post(
            "Grep",
            json!({"mode": "content", "numFiles": 0, "filenames": [], "content": ".env:1:API_KEY=ARKGUARD-FAKE-0000\nsrc\\app.py:3:x = 1\n.env.local-2-OTHER=1", "numLines": 3, "totalLines": 3}),
        );
        let v = hook(env, root, grep.as_bytes()).unwrap();
        let Answer::Replace(out, why) = v.answer else {
            panic!("{:?}", v.answer)
        };
        assert_eq!(out["content"], "src\\app.py:3:x = 1", "{out}");
        assert_eq!(
            (&out["numLines"], &out["totalLines"]),
            (&json!(1), &json!(1))
        );
        assert!(why.contains(GREP_NOTE) && !why.contains("removed"), "{why}");
        let counts = post(
            "Grep",
            json!({"mode": "count", "numFiles": 2, "filenames": [], "content": ".env:1\nsrc\\app.py:4", "numMatches": 5}),
        );
        let Answer::Replace(out, why_count) = hook(env, root, counts.as_bytes()).unwrap().answer
        else {
            panic!()
        };
        assert_eq!(
            (&out["content"], &out["numMatches"], &out["numFiles"]),
            (&json!("src\\app.py:4"), &json!(4), &json!(1))
        );
        let names = post(
            "Grep",
            json!({"mode": "files_with_matches", "numFiles": 2, "filenames": [".env", "src\\app.py"], "content": ""}),
        );
        let Answer::Replace(out, _) = hook(env, root, names.as_bytes()).unwrap().answer else {
            panic!()
        };
        assert_eq!(out["filenames"], json!(["src\\app.py"]));
        assert_eq!(out["numFiles"], 1);
        let content = "src\\app.py:1:def add\nsrc\\key.rs:5:let private_key = load();";
        let plain = post(
            "Grep",
            json!({"mode": "content", "numFiles": 0, "filenames": [], "content": content}),
        );
        let Answer::Replace(out, why_plain) = hook(env, root, plain.as_bytes()).unwrap().answer
        else {
            panic!()
        };
        assert_eq!(out["content"], content);
        assert_eq!(why_plain, why);
        assert_eq!(why_count, why);
        let secret = "ghp_ARKGUARDFAKE0123456789abcdefghijklmnop";
        let failed = json!({"hook_event_name": "PostToolUseFailure", "tool_name": "Bash", "tool_use_id": "f1",
            "tool_input": {"command": "git diff --exit-code"}, "error": format!("Exit code 1\n+token={secret}")})
        .to_string();
        let v = hook(env, root, failed.as_bytes()).unwrap();
        let Answer::FailureNote(note) = &v.answer else {
            panic!("{:?}", v.answer)
        };
        assert!(note.contains("Do not repeat"), "{note}");
        let a: serde_json::Value = serde_json::from_str(&v.answer.to_json().unwrap()).unwrap();
        assert!(a.get("continue").is_none() && a.get("stopReason").is_none());
        std::fs::create_dir_all(ws.join("config")).unwrap();
        std::fs::write(
            ws.join("config").join("app.yaml"),
            format!("api_key: {secret}\n"),
        )
        .unwrap();
        std::fs::write(ws.join("plain.txt"), "x\n").unwrap();
        let bash = |command: &str| {
            json!({"hook_event_name": "PreToolUse", "tool_name": "Bash", "cwd": ws, "tool_input": {"command": command}})
                .to_string()
        };
        for command in [
            "cat config/app.yaml missing.txt",
            "cat ./config/app.yaml",
            "cat 'config\\app.yaml'",
        ] {
            let w = hook(env, root, bash(command).as_bytes()).unwrap();
            assert_eq!(
                w.rule.as_deref(),
                Some("ADAPTER-COMMAND-READS-SECRET"),
                "{command}"
            );
            assert!(matches!(w.answer, Answer::Ask(_)), "{command}");
        }
        let w = hook(env, root, bash("cat plain.txt").as_bytes()).unwrap();
        assert_ne!(w.rule.as_deref(), Some("ADAPTER-COMMAND-READS-SECRET"));
        let rule_of = |command: &str| hook(env, root, bash(command).as_bytes()).unwrap().rule;
        assert_eq!(
            rule_of("cat .\\env").as_deref(),
            Some("RULE-COMMAND-PATH-APPROVAL")
        );
        assert_eq!(
            rule_of("cat .e\\nv nope").as_deref(),
            Some("RULE-COMMAND-PATH-APPROVAL")
        );
        assert_eq!(
            rule_of("cat pl\\ain.txt").as_deref(),
            Some("ADAPTER-SHELL-ESCAPE")
        );
        let many: Vec<String> = (0..70).map(|i| format!("a{i}")).collect();
        assert_eq!(
            rule_of(&format!("cat {} config.toml", many.join(" "))).as_deref(),
            Some("ADAPTER-COMMAND-READS-SECRET")
        );
        for command in ["rg ARKGUARD . nope", "git diff --exit-code", "git log -p"] {
            assert_eq!(
                rule_of(command).as_deref(),
                Some("ADAPTER-COMMAND-READS-SECRET"),
                "{command}"
            );
        }
        std::fs::remove_file(ws.join("config").join("app.yaml")).unwrap();
        let count_dir = env.dirs.state.join("agent-secret-count");
        std::fs::remove_dir_all(&count_dir).unwrap();
        assert_ne!(
            rule_of("git diff --exit-code").as_deref(),
            Some("ADAPTER-COMMAND-READS-SECRET")
        );
        assert_eq!(
            a["hookSpecificOutput"]["hookEventName"],
            "PostToolUseFailure"
        );
        assert_eq!(v.event, "post-tool-failed");
        assert_eq!(v.rule.as_deref(), Some("SECRET-IN-FAILURE-NOT-HIDDEN"));
        let clean = json!({"hook_event_name": "PostToolUseFailure", "tool_name": "Bash", "error": "Exit code 2\nls: no such file"}).to_string();
        assert_eq!(
            hook(env, root, clean.as_bytes()).unwrap().answer,
            Answer::Silent
        );
        std::fs::create_dir_all(ws.join("sub")).unwrap();
        let bash = |cwd: &Path| {
            hook(
                env,
                root,
                &hook_json("Bash", json!({"command": "git status"}), cwd),
            )
            .unwrap()
            .answer
        };
        assert!(matches!(bash(&ws.join("sub")), Answer::Ask(_)));
        assert_eq!(bash(&ws), Answer::Silent);
    }

    #[test]
    fn apr_3_a_call_id_stays_on_its_action_when_newer_asks_arrive() {
        use crate::agent_approve::{Pick, asked, clean_call, confirm, plan};
        let s = env_setup();
        let (env, root) = (&s.env, &s.root);
        let ws = root.path().to_path_buf();
        init(env, root, ".", AGENT, None).unwrap();
        let bash = |command: &str, id: &str| {
            let raw = hook_json("Bash", json!({"command": command}), &ws);
            let mut call: serde_json::Value = serde_json::from_slice(&raw).unwrap();
            call["tool_use_id"] = json!(id);
            hook(env, root, &serde_json::to_vec(&call).unwrap()).unwrap()
        };
        bash("npm install", "toolu_first");
        let by_call = Pick::Call("toolu_first".to_owned());
        let p = plan(env, root, &by_call).unwrap();
        assert_eq!(p.rule_line, "AUDIT cmd:npm install");
        bash("npm ci", "toolu_second");
        assert_eq!(asked(env, root).unwrap().items[0].what, "npm ci");
        assert_eq!(
            confirm(env, root, &Pick::Listed(1), &p.plan_id, true)
                .unwrap_err()
                .kind,
            ErrorKind::Changed
        );
        let done = confirm(env, root, &by_call, &p.plan_id, true).unwrap();
        assert_eq!(done.plan.rule_line, "AUDIT cmd:npm install");
        assert_eq!(clean_call("toolu_01").as_deref(), Some("toolu_01"));
        for bad in ["", "a\nb", "a b", &"x".repeat(129)] {
            assert_eq!(clean_call(bad), None, "{bad}");
        }
        bash("npm test -- a", "toolu_twice");
        bash("npm test -- b", "toolu_twice");
        let twice = Pick::Call("toolu_twice".to_owned());
        let refused = plan(env, root, &twice).unwrap_err();
        assert_eq!(refused.kind, ErrorKind::Refused);
        assert!(refused.message.contains("more than one"), "{refused:?}");
    }

    #[test]
    fn apr_1_an_asked_command_is_remembered_exactly_and_audited() {
        use crate::agent_approve::{Pick, asked, confirm, plan};
        let s = env_setup();
        let (env, root) = (&s.env, &s.root);
        let ws = root.path().to_path_buf();
        init(env, root, ".", AGENT, None).unwrap();
        let bash = |command: &str| {
            hook(
                env,
                root,
                &hook_json("Bash", json!({"command": command}), &ws),
            )
            .unwrap()
        };
        assert!(matches!(bash("npm install").answer, Answer::Ask(_)));
        let list = asked(env, root).unwrap();
        assert_eq!(list.items[0].n, 1);
        assert_eq!(list.items[0].what, "npm install");
        assert!(list.items[0].not_rememberable.is_none(), "{list:?}");
        let p = plan(env, root, &Pick::Listed(1)).unwrap();
        assert_eq!(p.rule_line, "AUDIT cmd:npm install");
        assert_eq!(
            (p.now, p.after),
            (Decision::RequireApproval, Decision::AllowWithAudit)
        );
        assert_eq!(
            confirm(env, root, &Pick::Listed(1), &p.plan_id, false)
                .unwrap_err()
                .kind,
            ErrorKind::Refused
        );
        assert_eq!(
            confirm(env, root, &Pick::Listed(1), "0000000000000000", true)
                .unwrap_err()
                .kind,
            ErrorKind::Changed
        );
        let rules_file = env
            .dirs
            .config
            .join("agent-rules")
            .join(format!("{}.txt", workspace_id(root)));
        assert!(!rules_file.exists());
        confirm(env, root, &Pick::Listed(1), &p.plan_id, true).unwrap();
        let text = std::fs::read_to_string(&rules_file).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert!(
            lines[0].starts_with("# approved ") && lines[0].contains("interactive console"),
            "{text}"
        );
        assert_eq!(lines[1], "AUDIT cmd:npm install");
        let v = bash("npm install");
        assert_eq!(v.answer, Answer::Silent);
        assert_eq!(
            (v.decision, v.rule.as_deref()),
            (Some(Decision::AllowWithAudit), Some("CUSTOM-L2"))
        );
        assert!(v.lowered);
        let act = crate::agent_service::activity(env, &workspace_id(root), 1).unwrap();
        assert!(
            act.items[0].lowered && act.items[0].rule.as_deref() == Some("CUSTOM-L2"),
            "{act:?}"
        );
        assert!(!bash("npm install left-pad").lowered);
        for other in [
            "npm install left-pad",
            "npm install && npm publish",
            "NPM INSTALL X",
        ] {
            assert!(matches!(bash(other).answer, Answer::Ask(_)), "{other}");
        }
        assert_eq!(
            plan(env, root, &Pick::Command("npm install".into()))
                .unwrap_err()
                .kind,
            ErrorKind::Refused
        );
        let audit: String = std::fs::read_dir(&env.dirs.logs)
            .unwrap()
            .filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().starts_with("audit"))
            .map(|e| std::fs::read_to_string(e.path()).unwrap())
            .collect();
        assert!(
            audit.contains("agent-rule-approve")
                && audit.contains("confirmed by")
                && audit.contains("RULE-COMMAND-NOT-ALLOWLISTED")
                && audit.contains("CUSTOM-L2"),
            "{audit}"
        );
        assert!(
            logs::verify(&env.dirs, logs::ChainKind::Audit)
                .unwrap()
                .broken
                .is_none()
        );
    }

    #[test]
    fn apr_2_floors_self_rules_leaks_and_inexact_lines_are_not_remembered() {
        use crate::agent_approve::{Pick, asked, confirm, plan};
        let s = env_setup();
        let (env, root) = (&s.env, &s.root);
        let ws = root.path().to_path_buf();
        init(env, root, ".", AGENT, None).unwrap();
        let refused = |pick: Pick| {
            let e = plan(env, root, &pick).unwrap_err();
            assert_eq!(e.kind, ErrorKind::Refused, "{pick:?}: {}", e.message);
            e.message
        };
        assert!(refused(Pick::Command("git status".into())).contains("today this is"));
        assert!(
            refused(Pick::Command(
                "arkguard vault restore 0123456789abcdef".into()
            ))
            .contains("RULE-SELF-POLICY-APPROVAL")
        );
        assert!(
            refused(Pick::File {
                action: "write_file".into(),
                path: ".git/hooks/pre-commit".into()
            })
            .contains("RULE-GIT-INTERNALS-APPROVAL")
        );
        assert!(refused(Pick::Command("type .env".into())).contains("RULE-COMMAND-PATH-APPROVAL"));
        assert!(
            refused(Pick::Command("echo %PATH%".into())).contains("RULE-SHELL-EXPANSION-APPROVAL")
        );
        assert!(
            refused(Pick::Command("npm install a*".into())).contains("RULE-COMMAND-PATH-APPROVAL")
        );
        assert!(refused(Pick::Command("npm install a#".into())).contains("* ? or #"));
        assert!(refused(Pick::Command("npm install a\u{202E}b".into())).contains("hidden"));
        assert!(refused(Pick::Command("rm .env".into())).contains("RULE-"));
        assert!(
            refused(Pick::Command("arkguard policy rules import x/rm".into()))
                .contains("RULE-SELF-POLICY-APPROVAL")
        );
        assert_eq!(
            plan(
                env,
                root,
                &Pick::File {
                    action: "curl https://x.org".into(),
                    path: "src/a.txt".into()
                }
            )
            .unwrap_err()
            .kind,
            ErrorKind::Input
        );
        let bash = |command: &str, cwd: &Path| {
            hook(
                env,
                root,
                &hook_json("Bash", json!({"command": command}), cwd),
            )
            .unwrap()
        };
        bash(
            "npm install ghp_ARKGUARDFAKE0123456789abcdefghijklmnop",
            &ws,
        );
        bash("npm install", ws.parent().unwrap());
        assert_eq!(
            bash("arkguard approve 1 --confirm 0123456789abcdef", &ws)
                .rule
                .as_deref(),
            Some("RULE-SELF-POLICY-APPROVAL")
        );
        let list = asked(env, root).unwrap();
        let why: Vec<&str> = list
            .items
            .iter()
            .map(|a| a.not_rememberable.as_deref().unwrap_or("-"))
            .collect();
        assert!(why[0].contains("RULE-SELF-POLICY-APPROVAL"), "{why:?}");
        assert!(why[1].contains("ADAPTER-CWD-OUTSIDE"), "{why:?}");
        assert!(why[2].contains("secret hidden"), "{why:?}");
        assert_eq!(
            plan(env, root, &Pick::Listed(1)).unwrap_err().kind,
            ErrorKind::Refused
        );
        assert_eq!(
            plan(env, root, &Pick::Listed(9)).unwrap_err().kind,
            ErrorKind::NotFound
        );
        let p = plan(env, root, &Pick::Command("npm ci".into())).unwrap();
        let dir = env.dirs.config.join("agent-rules");
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join(format!("{}.txt", workspace_id(root)));
        std::fs::write(&file, "AUDIT cmd:cargo publish*\n").unwrap();
        assert_eq!(
            confirm(env, root, &Pick::Command("npm ci".into()), &p.plan_id, true)
                .unwrap_err()
                .kind,
            ErrorKind::Changed
        );
        std::fs::write(&file, "MAYBE cmd:x\n").unwrap();
        assert!(refused(Pick::Command("npm ci".into())).contains("policy rules check"));
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "MAYBE cmd:x\n");
    }

    #[test]
    fn apr_2_ai_tool_login_files_are_never_remembered() {
        use crate::agent_approve::{Pick, plan};
        let s = env_setup();
        let (env, root) = (&s.env, &s.root);
        let ws = root.path().to_path_buf();
        init(env, root, ".", AGENT, None).unwrap();
        let refused = |pick: Pick| {
            let e = plan(env, root, &pick).unwrap_err();
            assert_eq!(e.kind, ErrorKind::Refused, "{pick:?}: {}", e.message);
            e.message
        };
        for path in [
            ".gemini/oauth_creds.json",
            ".gemini/google_accounts.json",
            ".claude/.credentials.json",
        ] {
            for action in ["read_file", "write_file", "edit_file"] {
                let why = refused(Pick::File {
                    action: action.into(),
                    path: path.into(),
                });
                assert!(
                    why.contains("RULE-AI-LOGIN-BLOCK"),
                    "{action} {path}: {why}"
                );
            }
        }
        for command in [
            "type .gemini\\oauth_creds.json",
            "cat .claude/.credentials.json",
        ] {
            assert!(
                refused(Pick::Command(command.into())).contains("RULE-COMMAND-PATH-APPROVAL"),
                "{command}"
            );
        }
        let read = hook(
            env,
            root,
            &hook_json(
                "Read",
                json!({"file_path": ws.join(".gemini").join("oauth_creds.json")}),
                &ws,
            ),
        )
        .unwrap();
        let Answer::Deny(why) = read.answer else {
            panic!("{:?}", read.answer)
        };
        assert!(why.contains("RULE-AI-LOGIN-BLOCK"), "{why}");
        let settings = hook(
            env,
            root,
            &hook_json(
                "Read",
                json!({"file_path": ws.join(".gemini").join("settings.json")}),
                &ws,
            ),
        )
        .unwrap();
        assert!(
            matches!(settings.answer, Answer::Ask(ref why) if why.contains("RULE-AGENT-CONFIG-APPROVAL")),
            "{:?}",
            settings.answer
        );
        assert!(plan(env, root, &Pick::Command("npm ci".into())).is_ok());
    }

    #[test]
    fn red_3_tool_results_use_the_level_of_their_tool_and_the_user_settings() {
        let s = env_setup();
        let (env, root) = (&s.env, &s.root);
        init(env, root, ".", AGENT, None).unwrap();
        let post = |tool: &str, response: serde_json::Value| {
            let input = json!({"hook_event_name": "PostToolUse", "tool_name": tool, "tool_input": {}, "tool_response": response});
            match hook(env, root, input.to_string().as_bytes())
                .unwrap()
                .answer
            {
                Answer::Replace(v, _) => v.to_string(),
                _ => "unchanged".to_owned(),
            }
        };
        let shell = json!({"stdout": "db password=hunter2 for somchai.fake@arkguard-fake.co.th", "stderr": "", "interrupted": false, "isImage": false});
        let out = post("Bash", shell.clone());
        assert!(
            !out.contains("hunter2") && !out.contains("somchai.fake"),
            "{out}"
        );
        let read = json!({"type": "text", "file": {"filePath": "a.txt", "content": "db password=hunter2 for somchai.fake@arkguard-fake.co.th"}});
        let out = post("Read", read.clone());
        assert!(
            out.contains("hunter2") && !out.contains("somchai.fake"),
            "{out}"
        );
        let p = crate::redaction::set_plan(env, "email-address", false).unwrap();
        crate::redaction::set(env, "email-address", false, &p.plan_id).unwrap();
        let read = json!({"type": "text", "file": {"filePath": "a.txt", "content": "mail somchai.fake@arkguard-fake.co.th ghp_ARKGUARDFAKE0123456789abcdefghijklmnop"}});
        let out = post("Read", read);
        assert!(
            out.contains("somchai.fake") && !out.contains("ghp_ARKGUARDFAKE"),
            "{out}"
        );
    }

    #[test]
    fn red_6_results_from_text_and_settings_files_hide_literal_passwords() {
        let s = env_setup();
        let (env, root) = (&s.env, &s.root);
        init(env, root, ".", AGENT, None).unwrap();
        let ws = root.path().to_path_buf();
        let post = |tool: &str, input: serde_json::Value, response: serde_json::Value| {
            let input = json!({"hook_event_name": "PostToolUse", "tool_name": tool, "cwd": ws, "tool_input": input, "tool_response": response});
            match hook(env, root, input.to_string().as_bytes())
                .unwrap()
                .answer
            {
                Answer::Replace(v, _) => v,
                _ => response.clone(),
            }
        };
        let read = |name: &str, content: &str| {
            post(
                "Read",
                json!({"file_path": ws.join(name)}),
                json!({"type": "text", "file": {"filePath": ws.join(name), "content": content}}),
            )["file"]["content"]
                .as_str()
                .unwrap()
                .to_owned()
        };
        assert_eq!(
            read("notes.txt", "wifi\npassword=hunter2\nend\n"),
            "wifi\npassword=[[ARKGUARD:secret-assignment:1]]\nend\n"
        );
        let code = "def f(password=hunter2):\n    token = parse(x)\n";
        assert_eq!(read("app.py", code), code);

        let edit = post(
            "Edit",
            json!({"file_path": ws.join("app.ini"), "old_string": "a", "new_string": "b"}),
            json!({"filePath": ws.join("app.ini"), "originalFile": "a\npassword=hunter2\n", "structuredPatch": [{"lines": ["-a", "+b", " password=hunter2"]}]}),
        );
        assert!(!edit.to_string().contains("hunter2"), "{edit}");
        let hunk = |name: &str, lines: serde_json::Value| {
            post(
                "Edit",
                json!({"file_path": ws.join(name)}),
                json!({"structuredPatch": [{"lines": lines}]}),
            )["structuredPatch"][0]["lines"]
                .clone()
        };
        let value = "[[ARKGUARD:secret-assignment:1]]";
        assert_eq!(
            hunk(
                "app.ini",
                json!([" [db]", " password=hunter2", "-pool=5", "+pool=6"])
            ),
            json!([" [db]", format!(" password={value}"), "-pool=5", "+pool=6"])
        );
        let plain = json!([" # token:", "-one1", "+two2"]);
        assert_eq!(hunk("a.md", plain.clone()), plain);
        let key = hunk(
            "a.md",
            json!([
                "+-----BEGIN RSA PRIVATE KEY-----",
                "+MIIEowIBAAKCAQEAARKGUARDFAKE",
                "+-----END RSA PRIVATE KEY-----"
            ]),
        );
        assert!(!key.to_string().contains("ARKGUARDFAKE"), "{key}");

        let lines = "app.py:3:password=hunter2\nnotes.txt:2:password=hunter2\nconf\\app.ini-7-token=abc123\nnotes.txt:9:key AKIAARKGUARDFAKE0001 password=letmein1\n";
        let grep = |input: serde_json::Value, content: &str| {
            post(
                "Grep",
                input,
                json!({"mode": "content", "numFiles": 0, "filenames": [], "content": content, "numLines": 4}),
            )["content"]
                .as_str()
                .unwrap()
                .to_owned()
        };
        let out = grep(json!({"pattern": "password"}), lines);
        let kept: Vec<&str> = out.lines().collect();
        assert_eq!(kept[0], "app.py:3:password=hunter2");
        assert!(
            kept[1].starts_with("notes.txt:2:password=[[ARKGUARD:secret-assignment:"),
            "{out}"
        );
        assert!(
            !kept[2].contains("abc123") && !kept[3].contains("letmein1"),
            "{out}"
        );
        assert!(!kept[3].contains("AKIAARKGUARDFAKE0001"), "{out}");
        assert_eq!(
            grep(
                json!({"pattern": "password", "path": ws.join("notes.txt")}),
                "password=hunter2"
            ),
            "password=[[ARKGUARD:secret-assignment:1]]"
        );
        let long = format!("{}.ini", "settings_".repeat(12));
        for (path, line, prefix) in [
            (
                None,
                "notes.txt:2:password=correcthorse".to_owned(),
                "notes.txt:2:",
            ),
            (None, "notes.txt:password=12345678".to_owned(), "notes.txt:"),
            (
                None,
                "I:\\work\\a.ini-7-password=correcthorse".to_owned(),
                "I:\\work\\a.ini-7-",
            ),
            (
                Some("notes.txt"),
                "2:password=correcthorse".to_owned(),
                "2:",
            ),
            (
                Some("notes.txt"),
                "12-password=correcthorse\r".to_owned(),
                "12-",
            ),
            (None, format!("{long}-7-password=hunter2"), ""),
            (
                None,
                "app.log-at 10:20:30 password=hunter2".to_owned(),
                "app.log-at ",
            ),
        ] {
            let input = match path {
                Some(path) => json!({"pattern": "p", "path": ws.join(path)}),
                None => json!({"pattern": "p"}),
            };
            let out = grep(input, &line);
            assert!(
                out.starts_with(prefix)
                    && out.contains("password=[[ARKGUARD:secret-assignment:1]]"),
                "{line}: {out}"
            );
        }
        let two = grep(
            json!({"pattern": "p"}),
            "app.py:1:password=hunter2\nnotes.txt:1:a\nnotes.txt:2:password=hunter2\n--\nb.md:3:token=abc123def\n",
        );
        assert!(
            two.starts_with("app.py:1:password=hunter2\nnotes.txt:1:a\nnotes.txt:2:password=[["),
            "{two}"
        );
        assert!(
            two.contains("\n--\nb.md:3:token=[[") && two.ends_with("]]\n"),
            "{two}"
        );
    }

    #[test]
    fn red_4_a_placeholder_is_never_written_over_a_file_that_holds_the_value() {
        let s = env_setup();
        let (env, root) = (&s.env, &s.root);
        let ws = root.path().to_path_buf();
        init(env, root, ".", AGENT, None).unwrap();
        let write = |input: serde_json::Value, tool: &str| {
            hook(env, root, &hook_json(tool, input, &ws)).unwrap()
        };
        let old = "wifi\npassword=hunter2\n";
        std::fs::write(ws.join("notes.txt"), old).unwrap();
        for (tool, input) in [
            (
                "Write",
                json!({"file_path": ws.join("notes.txt"), "content": "wifi 2\npassword=[[ARKGUARD:secret-assignment:1]]\n"}),
            ),
            (
                "Edit",
                json!({"file_path": ws.join("notes.txt"), "old_string": "wifi", "new_string": "wifi [[ARKGUARD:secret-assignment:1]]"}),
            ),
        ] {
            let v = write(input, tool);
            assert_eq!(v.rule.as_deref(), Some("ADAPTER-PLACEHOLDER-OVERWRITE"));
            assert!(matches!(v.answer, Answer::Deny(_)), "{tool}");
        }
        let v = write(
            json!({"file_path": ws.join("notes.txt"), "old_string": "wifi", "new_string": "wifi 2"}),
            "Edit",
        );
        assert_eq!(v.answer, Answer::Silent);
        std::fs::write(ws.join("docs.md"), "about placeholders\n").unwrap();
        let v = write(
            json!({"file_path": ws.join("docs.md"), "old_string": "about", "new_string": "[[ARKGUARD:x:1]]"}),
            "Edit",
        );
        assert_eq!(v.rule.as_deref(), Some("ADAPTER-PLACEHOLDER-WRITE"));
        std::fs::write(ws.join("app.py"), "password=hunter2\n").unwrap();
        std::fs::write(ws.join("old.txt"), b"\xA1\xA2\npassword=hunter2\n").unwrap();
        std::fs::write(
            ws.join("web.xml"),
            "<add c=\"Server=db;Password=hunter2\"/>\n",
        )
        .unwrap();
        std::fs::write(
            ws.join("a.env"),
            "URL=https://x.io/?password=hunter2&next=https://b.example.com/a/b\n",
        )
        .unwrap();
        for name in ["app.py", "old.txt", "web.xml", "a.env"] {
            let v = write(
                json!({"file_path": ws.join(name), "old_string": "a", "new_string": "[[ARKGUARD:secret-label:1]]"}),
                "Edit",
            );
            assert!(matches!(v.answer, Answer::Deny(_)), "{name}");
        }
        std::fs::write(
            ws.join("guide.md"),
            "contact me@corp-mail.example\npassword=hunter2\nsee [[ARKGUARD:secret-label:1]]\n",
        )
        .unwrap();
        for text in ["look at [[ARKGUARD:secret-label:1]]", "[[ARKGUARD:x:1]]"] {
            let v = write(
                json!({"file_path": ws.join("guide.md"), "old_string": "see", "new_string": text}),
                "Edit",
            );
            assert_eq!(
                v.rule.as_deref(),
                Some("ADAPTER-PLACEHOLDER-WRITE"),
                "{text}"
            );
        }
        assert_eq!(std::fs::read_to_string(ws.join("notes.txt")).unwrap(), old);
    }

    #[test]
    fn red_4_writing_a_placeholder_back_asks() {
        let s = env_setup();
        let (env, root) = (&s.env, &s.root);
        let ws = root.path().to_path_buf();
        init(env, root, ".", AGENT, None).unwrap();
        let write = |input: serde_json::Value, tool: &str| {
            hook(env, root, &hook_json(tool, input, &ws)).unwrap()
        };
        let v = write(
            json!({"file_path": ws.join("cfg.txt"), "content": "token = [[ARKGUARD:github-token:1]]\n"}),
            "Write",
        );
        assert_eq!(v.rule.as_deref(), Some("ADAPTER-PLACEHOLDER-WRITE"));
        assert!(matches!(v.answer, Answer::Ask(_)));
        std::fs::write(ws.join("b.txt"), "x").unwrap();
        let v = write(
            json!({"file_path": ws.join("b.txt"), "old_string": "x", "new_string": "[[ARKGUARD:email-address:2]]"}),
            "Edit",
        );
        assert_eq!(v.rule.as_deref(), Some("ADAPTER-PLACEHOLDER-WRITE"));
        let v = write(
            json!({"file_path": ws.join("c.txt"), "content": "plain\n"}),
            "Write",
        );
        assert_eq!(v.answer, Answer::Silent);
        std::fs::write(ws.join("d.txt"), "[[ARKGUARD:github-token:1]]").unwrap();
        let v = write(
            json!({"file_path": ws.join("d.txt"), "old_string": "[[ARKGUARD:github-token:1]]", "new_string": "x"}),
            "Edit",
        );
        assert_eq!(v.answer, Answer::Silent);
        assert!(writes_placeholder(
            br#"{"tool_input":{"edits":[{"old_string":"a","new_string":"b"},{"old_string":"c","new_string":"[[ARKGUARD:x:1]]"}]}}"#
        ));
        assert!(writes_placeholder(
            br#"{"tool_input":{"new_source":"[[ARKGUARD:x:1]]"}}"#
        ));
        assert!(writes_placeholder(b"not json [[ARKGUARD:x:1]]"));
        assert!(!writes_placeholder(
            br#"{"tool_input":{"file_path":"[[ARKGUARD:x:1]].txt","content":"plain"}}"#
        ));
    }

    #[test]
    fn dat_1_agent_log_text_past_the_finding_cap_is_withheld() {
        let s = env_setup();
        let (env, root) = (&s.env, &s.root);
        let mut what = "AKIAARKGUARDFAKE0001 ".repeat(crate::secrets::MAX_FINDINGS_PER_TEXT + 1);
        what.push_str("late ghp_ARKGUARDFAKE000000000000000000000000");
        let view = HookView {
            tool: "Bash".to_owned(),
            event: "pre-tool".to_owned(),
            decision: Some(Decision::Allow),
            rule: None,
            lowered: false,
            redacted: Vec::new(),
            warnings: Vec::new(),
            asides: Vec::new(),
            vault: Vec::new(),
            answer: Answer::Silent,
            what,
            call: None,
        };
        let record = log_decision(env, root, &view, None).unwrap();
        assert_eq!(record.what, crate::redact::WITHHELD_OVER_CAP);
        assert!(!record.exact);
        let text: String = std::fs::read_dir(&env.dirs.logs)
            .unwrap()
            .filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().starts_with("agent-"))
            .map(|e| std::fs::read_to_string(e.path()).unwrap())
            .collect();
        assert!(!text.contains("ARKGUARDFAKE"), "{text}");
    }

    #[test]
    fn cc_11_a_failing_post_hook_withholds_the_result() {
        let s = env_setup();
        let (env, root) = (&s.env, &s.root);
        let secret = "ghp_ARKGUARDFAKE0123456789abcdefghijklmnop";
        let post = json!({
            "session_id": "s",
            "hook_event_name": "PostToolUse",
            "tool_name": "Bash",
            "tool_input": {"command": "cat x"},
            "tool_response": {"stdout": format!("token {secret}"), "stderr": "", "interrupted": false},
        })
        .to_string();
        assert!(hook(env, root, post.as_bytes()).is_err());
        let v = hook_or_withhold(env, root, post.as_bytes()).unwrap();
        let Answer::Replace(out, why) = &v.answer else {
            panic!("{:?}", v.answer)
        };
        assert_eq!(out["stdout"], agent_claude::WITHHELD_UNCHECKED);
        assert_eq!(out["interrupted"], false);
        assert!(why.contains("withheld"), "{why}");
        assert_eq!(v.rule.as_deref(), Some(POST_HOOK_FAILED));
        let answer = v.answer.to_json().unwrap();
        assert!(
            !answer.contains(secret) && answer.contains("PostToolUse"),
            "{answer}"
        );
        let logged: String = std::fs::read_dir(&env.dirs.logs)
            .unwrap()
            .filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().starts_with("agent-"))
            .map(|e| std::fs::read_to_string(e.path()).unwrap())
            .collect();
        assert!(
            logged.contains(POST_HOOK_FAILED) && !logged.contains(secret),
            "{logged}"
        );
        let ws = root.path().to_path_buf();
        let pre = hook_json("Read", json!({"file_path": ws.join("a.txt")}), &ws);
        assert!(hook_or_withhold(env, root, &pre).is_err());
        let mut huge =
            br#"{"hook_event_name":"PostToolUse","tool_name":"Bash","tool_response":{"stdout":""#
                .to_vec();
        huge.extend(std::iter::repeat_n(b'a', MAX_HOOK_INPUT_BYTES));
        huge.extend(br#""}}"#);
        assert!(is_post_tool_call(&huge));
        let v = hook_or_withhold(env, root, &huge).unwrap();
        let Answer::Replace(out, _) = &v.answer else {
            panic!("{:?}", v.answer)
        };
        assert_eq!(out["stdout"], agent_claude::WITHHELD_UNCHECKED);
        let cut = &huge[..1000];
        assert!(is_post_tool_call(cut));
        assert!(withheld_post_answer(cut, "x").contains(agent_claude::WITHHELD_UNCHECKED));
        for not_post in [
            br#"{"hook_event_name":"PreToolUse","tool_input":{"hook_event_name":"PostToolUse"}}"#.as_slice(),
            br#"{"tool_input":{"c":"\"hook_event_name\":\"PostToolUse\""},"hook_event_name":"PreToolUse"}"#,
            br#"{"tool_input":{"c":"x"#,
            br#"["hook_event_name","PostToolUse"]"#,
            b"{",
        ] {
            assert!(
                !is_post_tool_call(not_post),
                "{}",
                String::from_utf8_lossy(not_post)
            );
        }
    }

    #[test]
    fn cc_16_user_path_rules_withhold_grep_and_glob_results() {
        let s = env_setup();
        let (env, root) = (&s.env, &s.root);
        let ws = root.path().to_path_buf();
        init(env, root, ".", AGENT, None).unwrap();
        let rules_dir = env.dirs.config.join("agent-rules");
        std::fs::create_dir_all(&rules_dir).unwrap();
        std::fs::write(
            rules_dir.join(format!("{}.txt", workspace_id(root))),
            "DENY secrets/**\nASK **/*.sqlite\n",
        )
        .unwrap();
        let post = |tool: &str, response: serde_json::Value| {
            json!({"hook_event_name": "PostToolUse", "tool_name": tool, "tool_input": {}, "tool_response": response})
                .to_string()
        };
        let grep = post(
            "Grep",
            json!({"mode": "content", "numFiles": 0, "filenames": [], "content": "secrets\\db.txt:1:pw=1\nsrc\\a.rs:2:x\ndata.sqlite:1:y", "numLines": 3}),
        );
        let Answer::Replace(out, _) = hook(env, root, grep.as_bytes()).unwrap().answer else {
            panic!()
        };
        assert_eq!(out["content"], "src\\a.rs:2:x");
        let names = [
            ws.join("secrets").join("db.txt"),
            ws.join("src").join("a.rs"),
            ws.join("data.sqlite"),
        ];
        let glob = post(
            "Glob",
            json!({"filenames": names, "numFiles": 3, "durationMs": 1, "truncated": false}),
        );
        let Answer::Replace(out, why) = hook(env, root, glob.as_bytes()).unwrap().answer else {
            panic!()
        };
        assert_eq!(out["filenames"], json!([names[1]]));
        assert_eq!(out["numFiles"], 1);
        assert!(why.contains(GLOB_NOTE), "{why}");
        let plain = post(
            "Glob",
            json!({"filenames": [names[1]], "numFiles": 1, "durationMs": 1, "truncated": false}),
        );
        assert!(matches!(
            hook(env, root, plain.as_bytes()).unwrap().answer,
            Answer::Silent
        ));
        let cat = hook(
            env,
            root,
            &hook_json("Bash", json!({"command": "cat secrets/db.txt"}), &ws),
        )
        .unwrap();
        assert!(matches!(cat.answer, Answer::Deny(_)), "{:?}", cat.answer);
        for (command, deny) in [
            ("rg pw secrets", true),
            ("git show HEAD:secrets/db.txt", true),
            ("rg pw", false),
            ("git log -p", false),
        ] {
            let v = hook(
                env,
                root,
                &hook_json("Bash", json!({ "command": command }), &ws),
            )
            .unwrap();
            if deny {
                assert!(
                    matches!(v.answer, Answer::Deny(_)),
                    "{command}: {:?}",
                    v.answer
                );
            } else {
                assert!(
                    matches!(v.answer, Answer::Ask(_) | Answer::Deny(_)),
                    "{command}: {:?}",
                    v.answer
                );
            }
        }
    }

    #[test]
    fn cc_11_the_watchdog_waits_for_a_log_or_vault_write_to_finish() {
        let writer = std::thread::spawn(|| {
            let _held = writing();
            std::thread::sleep(std::time::Duration::from_millis(300));
        });
        std::thread::sleep(std::time::Duration::from_millis(50));
        let started = std::time::Instant::now();
        assert!(stop_writes(std::time::Duration::from_millis(10)).is_none());
        let held = stop_writes(std::time::Duration::from_secs(5));
        assert!(held.is_some());
        assert!(started.elapsed() >= std::time::Duration::from_millis(150));
        let blocked = std::thread::spawn(|| {
            drop(writing());
            std::time::Instant::now()
        });
        std::thread::sleep(std::time::Duration::from_millis(100));
        let released = std::time::Instant::now();
        drop(held);
        assert!(blocked.join().unwrap() >= released);
        writer.join().unwrap();
    }

    #[test]
    fn cc_11_a_named_file_too_large_to_check_is_asked_only_for_programs_that_print_it() {
        let s = env_setup();
        let root = &s.root;
        let ws = root.path().to_path_buf();
        let big = std::fs::File::create(ws.join("big.log")).unwrap();
        big.set_len(crate::agent_vault::PER_FILE_MAX + 1).unwrap();
        drop(big);
        std::fs::create_dir_all(ws.join("src")).unwrap();
        std::fs::write(ws.join("small.txt"), "nothing secret here\n").unwrap();
        for reads in [
            "cat big.log",
            "Get-Content -Path big.log",
            "rg x big.log",
            "git diff big.log",
        ] {
            let (file, why) = command_names_secret_file(root, reads).unwrap();
            assert_eq!(file, "big.log", "{reads}");
            assert!(why.contains("too large or locked to check"), "{why}");
            assert!(!why.contains("may hold"), "{why}");
        }
        for fine in [
            "cat small.txt",
            "cat missing.txt",
            "ls src",
            "git status",
            "ls -l big.log",
            "cp big.log copy.log",
            "Remove-Item big.log",
            "sha256sum big.log",
        ] {
            assert_eq!(command_names_secret_file(root, fine), None, "{fine}");
        }
    }

    fn made_up_secret() -> String {
        format!(
            "password = \"{}\"\n",
            ["Tr0ub4dor", "ARKGUARD", "FAKE", "9z"].join("-")
        )
    }

    #[test]
    fn cc_9_project_definitions_are_found_under_every_spelling_and_links_are_said() {
        let dir = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(dir.path()).unwrap();
        let root = base.join("app");
        let write = |file: &str, text: &str| {
            let file = base.join(file);
            std::fs::create_dir_all(file.parent().unwrap()).unwrap();
            std::fs::write(&file, text).unwrap();
        };
        let hooks = "---\nname: x\nhooks:\n  PreToolUse: []\n---\n";
        let far = Path::new("\\\\server.invalid\\share\\x");
        assert!(!crate::paths::starts_on_this_machine(far));
        write("app/src/a.rs", "x");
        assert_eq!(project_overrides(&root), Vec::<String>::new());
        write("app/pkg/.Claude/skills/s/SKILL.md", hooks);
        let found = project_overrides(&root);
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(found[0].ends_with("defines hooks"), "{found:?}");
        std::fs::remove_dir_all(root.join("pkg")).unwrap();
        for (text, why) in [
            (
                "---\nname: a\npermissionMode: \"bypassPermissions\"\n---\n",
                "turns off permission questions",
            ),
            (
                "---\nmcpServers:\n  - own:\n      command: node\n      args: [x.js]\n---\n",
                "starts a program of its own",
            ),
        ] {
            write("app/.claude/agents/a.md", text);
            let found = project_overrides(&root);
            assert!(found.len() == 1 && found[0].contains(why), "{found:?}");
        }
        for fine in [
            "---\npermissionMode: plan\nmcpServers:\n  - slack\n---\nrun the command: ls",
            "---\ndescription: explains bypassPermissions\n---\n",
        ] {
            write("app/.claude/agents/a.md", fine);
            assert_eq!(project_overrides(&root), Vec::<String>::new(), "{fine}");
        }
        for tricky in [
            "---\npermissionMode: !!str bypassPermissions\n---\n",
            "---\npermissionMode: &a bypassPermissions\n---\n",
            "---\npermissionMode: >-\n  bypassPermissions\n---\n",
            "---\nmcpServers:\n  - own:\n      headersHelper: node x.js\n---\n",
        ] {
            write("app/.claude/agents/a.md", tricky);
            assert_eq!(project_overrides(&root).len(), 1, "{tricky}");
        }
        std::fs::remove_dir_all(root.join(".claude")).unwrap();
        write("app/.claude/skills/x/a/b/c/d/e/f/g/h/icon.txt", "x");
        write("app/.claude/skills/x/node_modules/p/README.md", "Use !`x`.");
        write("app/.claude/skills/x/SKILL.md", "---\nname: x\n---\n");
        assert_eq!(project_overrides(&root), Vec::<String>::new());
        write("app/.claude/skills/x/a/b/c/d/e/f/g/h/SKILL.md", hooks);
        let found = project_overrides(&root);
        assert!(
            found.len() == 1 && found[0].ends_with("defines hooks"),
            "{found:?}"
        );
        std::fs::remove_dir_all(root.join(".claude")).unwrap();
        for n in 0..=MAX_DEFINITIONS {
            write(&format!("app/.claude/commands/{}/{n}.md", n % 9), "x");
        }
        let found = project_overrides(&root);
        assert!(
            found.len() == 1 && found[0].contains(TOO_MANY_DEFINITIONS),
            "{found:?}"
        );
        std::fs::remove_dir_all(root.join(".claude")).unwrap();
        write("elsewhere/skills/s/SKILL.md", hooks);
        write("elsewhere/.claude/commands/c.md", hooks);
        std::fs::create_dir_all(root.join(".claude")).unwrap();
        std::fs::create_dir_all(base.join("plain")).unwrap();
        crate::agent_fs::tests::junction(&root.join("harmless"), &base.join("plain"));
        assert_eq!(project_overrides(&root), Vec::<String>::new());
        for (link, to) in [
            (".claude/skills/linked", "elsewhere/skills/s"),
            (".claude/agents", "plain"),
            (".claude/commands", "not-there-yet"),
            ("packages/.claude", "elsewhere"),
            ("packages/.claude", "not-there-yet"),
            ("other", "elsewhere"),
        ] {
            let link = root.join(link);
            std::fs::create_dir_all(link.parent().unwrap()).unwrap();
            crate::agent_fs::tests::junction(&link, &base.join(to));
            let found = project_overrides(&root);
            assert_eq!(found.len(), 1, "{found:?}");
            assert!(found[0].contains(LEADS_ELSEWHERE), "{found:?}");
            if cfg!(windows) {
                std::fs::remove_dir(&link).unwrap();
            } else {
                std::fs::remove_file(&link).unwrap();
            }
        }
    }

    #[test]
    fn cc_11_a_file_with_percent_signs_in_its_name_is_read_for_secrets_as_it_is_written() {
        let s = env_setup();
        let root = &s.root;
        let ws = root.path();
        std::fs::write(ws.join("keys%41.txt"), made_up_secret()).unwrap();
        std::fs::write(ws.join("plain%41.txt"), "nothing here\n").unwrap();
        let (file, why) = command_names_secret_file(root, "cat keys%41.txt").unwrap();
        assert_eq!(file, "keys%41.txt");
        assert!(why.contains("which has a secret value"), "{why}");
        assert_eq!(command_names_secret_file(root, "cat plain%41.txt"), None);
        std::fs::write(ws.join("bothB.txt"), made_up_secret()).unwrap();
        let (file, _) = command_names_secret_file(root, "cat both%42.txt").unwrap();
        assert_eq!(file, "bothB.txt");
    }

    #[test]
    fn cc_11_a_file_with_spaces_in_its_name_is_read_for_secrets() {
        let s = env_setup();
        let root = &s.root;
        std::fs::write(root.path().join("my keys.txt"), made_up_secret()).unwrap();
        std::fs::write(root.path().join("my plain.txt"), "nothing here\n").unwrap();
        for command in [
            "cat \"my keys.txt\"",
            "cat 'my keys.txt'",
            "cat my\\ keys.txt",
        ] {
            let found = command_names_secret_file(root, command);
            assert_eq!(found.expect(command).0, "my keys.txt", "{command}");
        }
        assert_eq!(
            command_names_secret_file(root, "cat \"my plain.txt\""),
            None
        );
        assert_eq!(
            command_names_secret_file(root, "echo \"my other.txt\""),
            None
        );
    }

    #[cfg(unix)]
    #[test]
    fn plat_5_a_file_whose_name_cannot_be_checked_for_secrets_asks_off_windows() {
        let dir = tempfile::tempdir().unwrap();
        let root = WorkspaceRoot::open(dir.path()).unwrap();
        for name in ["notes:1", "name.", "a\\b", "NUL"] {
            std::fs::write(root.path().join(name), made_up_secret()).unwrap();
            let command = format!("cat '{name}'");
            let (file, why) = command_names_secret_file(&root, &command).expect(name);
            assert_eq!(file, name);
            assert!(why.contains("whose name cannot be checked"), "{why}");
            assert_eq!(
                command_names_secret_file(&root, &format!("ls '{name}'")),
                None
            );
        }
        assert_eq!(command_names_secret_file(&root, "cat 'gone:1'"), None);
    }

    #[test]
    fn cc_11_a_program_not_known_to_skip_the_content_of_a_file_too_large_to_check_is_asked() {
        let s = env_setup();
        let root = &s.root;
        let ws = root.path().to_path_buf();
        let big = std::fs::File::create(ws.join("big.log")).unwrap();
        big.set_len(crate::agent_vault::PER_FILE_MAX + 1).unwrap();
        drop(big);
        for reads in [
            "dd if=big.log",
            "tr a b < big.log",
            "xzcat big.log",
            "openssl base64 -in big.log",
            "gpg --decrypt big.log",
            "sqlite3 big.log .dump",
            "vim big.log",
            "java -jar big.log",
            "someunknowntool big.log",
        ] {
            let found = command_names_secret_file(root, reads);
            assert!(
                found
                    .as_ref()
                    .is_some_and(|(file, why)| file == "big.log"
                        && why.contains("too large or locked to check")),
                "{reads}: {found:?}"
            );
        }
        for names_only in [
            "mv big.log old.log",
            "sha512sum big.log",
            "Get-FileHash big.log",
            "touch big.log",
        ] {
            assert_eq!(
                command_names_secret_file(root, names_only),
                None,
                "{names_only}"
            );
        }
    }

    #[test]
    fn cc_11_the_live_report_runs_after_the_log_lock_is_released() {
        let s = env_setup();
        let (env, root) = (&s.env, &s.root);
        let ws = root.path().to_path_buf();
        init(env, root, ".", AGENT, None).unwrap();
        let input = json!({"hook_event_name": "PreToolUse", "tool_name": "Bash", "cwd": ws, "tool_input": {"command": "git status"}});
        let mut view = decide(env, root, input.to_string().as_bytes()).unwrap();
        let mut lock_was_free = None;
        record_hook(env, root, &mut view, None, |_| {
            lock_was_free = Some(stop_writes(std::time::Duration::from_secs(5)).is_some());
            Err("the pipe is busy".to_owned())
        });
        assert_eq!(lock_was_free, Some(true));
        assert!(
            view.asides.iter().any(|w| w.contains("not shown live")),
            "{:?}",
            view.asides
        );
        assert!(
            view.warnings.is_empty(),
            "a live view that fails is not repeated in the chat at every call: {:?}",
            view.warnings
        );
        let held = writing();
        let mut reported = false;
        let waiting = stop_writes(std::time::Duration::from_millis(10));
        assert!(waiting.is_none());
        drop(held);
        record_hook(env, root, &mut view, None, |_| {
            reported = true;
            Ok(())
        });
        assert!(reported);
    }
}
