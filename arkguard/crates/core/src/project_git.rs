use crate::ops::{ErrorKind, OpError};
use crate::paths::{SafePath, WorkspaceRoot};
use crate::secrets::SecretRules;
use serde::Serialize;
use std::path::{Path, PathBuf};

pub const MAX_LOG: usize = 50;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitDirs {
    pub git_dir: PathBuf,
    pub common_dir: PathBuf,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Area {
    Staged,
    Changed,
    Untracked,
    Conflict,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GitFile {
    pub path: String,
    pub from: Option<String>,
    pub area: Area,
    pub code: char,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct GitStatus {
    pub branch: Option<String>,
    pub head: Option<String>,
    pub upstream: Option<String>,
    pub ahead: u32,
    pub behind: u32,
    pub files: Vec<GitFile>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Commit {
    pub id: String,
    pub author: String,
    pub time_ms: u64,
    pub subject: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Branch {
    pub name: String,
    pub current: bool,
}

fn err(kind: ErrorKind, message: impl Into<String>) -> OpError {
    OpError::new(kind, message.into())
}

pub fn locate(root: &WorkspaceRoot) -> Result<Option<GitDirs>, OpError> {
    let dot = root.path().join(".git");
    let meta = match std::fs::symlink_metadata(&dot) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(err(ErrorKind::Storage, format!("{}: {e}", dot.display()))),
    };
    if crate::paths::special_entry(&meta).is_some() {
        return Err(err(
            ErrorKind::Refused,
            ".git is a link, so ArkadianGuard does not use it — use your own Git tool",
        ));
    }
    let project = canonical(root.path())?;
    let git_dir = if meta.is_dir() {
        inside(&project, &dot)?
    } else {
        let text = crate::paths::read_ordinary_text(&dot)
            .map_err(|e| err(ErrorKind::Storage, format!("{}: {e}", dot.display())))?;
        let target = text
            .trim()
            .strip_prefix("gitdir:")
            .map(str::trim)
            .filter(|t| !t.is_empty())
            .ok_or_else(|| {
                err(
                    ErrorKind::Refused,
                    ".git is a file that does not name a Git folder",
                )
            })?;
        inside(&project, &joined(root.path(), target)?)?
    };
    let common_dir = match crate::paths::read_ordinary_text(&git_dir.join("commondir")) {
        Ok(text) => inside(&project, &joined(&git_dir, text.trim())?)?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => git_dir.clone(),
        Err(e) => return Err(err(ErrorKind::Storage, format!("commondir: {e}"))),
    };
    let dirs = GitDirs {
        git_dir,
        common_dir,
    };
    check_alternates(&dirs)?;
    Ok(Some(dirs))
}

fn plain(path: &Path) -> PathBuf {
    let text = path.to_string_lossy();
    if let Some(rest) = text.strip_prefix(r"\\?\UNC\") {
        PathBuf::from(format!(r"\\{rest}"))
    } else if let Some(rest) = text.strip_prefix(r"\\?\") {
        PathBuf::from(rest)
    } else {
        path.to_path_buf()
    }
}

fn canonical(path: &Path) -> Result<PathBuf, OpError> {
    std::fs::canonicalize(path)
        .map(|p| plain(&p))
        .map_err(|e| err(ErrorKind::Storage, format!("{}: {e}", path.display())))
}

fn joined(base: &Path, target: &str) -> Result<PathBuf, OpError> {
    if target.starts_with(r"\\") || target.starts_with("//") {
        return Err(err(
            ErrorKind::Refused,
            "this project's Git folder is on another computer, so ArkadianGuard does not use it — use your own Git tool",
        ));
    }
    let path = Path::new(target);
    Ok(if path.is_absolute() {
        path.to_path_buf()
    } else {
        base.join(path)
    })
}

fn inside(project: &Path, path: &Path) -> Result<PathBuf, OpError> {
    let real = std::fs::canonicalize(path)
        .map(|p| plain(&p))
        .map_err(|e| {
            err(
                ErrorKind::Refused,
                format!("the Git folder named by .git cannot be opened ({e})"),
            )
        })?;
    if real.starts_with(project) {
        Ok(real)
    } else {
        Err(err(
            ErrorKind::Refused,
            "this project's Git folder is outside the project, so ArkadianGuard does not use it — use your own Git tool",
        ))
    }
}

fn check_alternates(dirs: &GitDirs) -> Result<(), OpError> {
    let file = dirs
        .common_dir
        .join("objects")
        .join("info")
        .join("alternates");
    match crate::paths::read_ordinary(&file) {
        Ok(bytes) if bytes.iter().all(u8::is_ascii_whitespace) => Ok(()),
        Ok(_) => Err(err(
            ErrorKind::Refused,
            "this repository borrows objects from another folder (objects/info/alternates), so ArkadianGuard does not run Git here — use your own Git tool",
        )),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(err(ErrorKind::Storage, format!("{}: {e}", file.display()))),
    }
}

const RUNS_PROGRAMS: &[&str] = &[
    "core.fsmonitor",
    "core.hookspath",
    "core.sshcommand",
    "core.gitproxy",
    "core.editor",
    "core.pager",
    "core.askpass",
    "core.alternaterefscommand",
    "core.worktree",
    "sequence.editor",
    "uploadpack.packobjectshook",
    "credential.helper",
    "diff.external",
    "gc.recentobjectshook",
    "core.excludesfile",
    "core.attributesfile",
    "web.browser",
    "interactive.difffilter",
    "imap.tunnel",
];

const WHOLE_SECTIONS: &[&str] = &[
    "include",
    "includeif",
    "pager",
    "hook",
    "trace2",
    "protocol",
];

const RUNS_PROGRAMS_IN_SECTION: &[(&str, &[&str])] = &[
    ("filter", &["clean", "smudge", "process"]),
    ("merge", &["driver"]),
    ("difftool", &["cmd", "path"]),
    ("mergetool", &["cmd", "path"]),
    ("credential", &["helper"]),
    ("remote", &["uploadpack", "receivepack", "vcs"]),
    ("trailer", &["command", "cmd"]),
    ("browser", &["cmd", "path"]),
    ("man", &["cmd", "path"]),
    ("tar", &["command"]),
    ("guitool", &["cmd"]),
];

const MAX_CONFIG_BYTES: u64 = 1024 * 1024;
const MAX_GIT_FOLDERS: usize = 50_000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigKey {
    pub section: String,
    pub sub: bool,
    pub key: String,
    pub elsewhere: bool,
    pub value: Option<String>,
}

impl ConfigKey {
    fn name(&self) -> String {
        if self.key.is_empty() {
            self.section.clone()
        } else {
            format!("{}.{}", self.section, self.key)
        }
    }
}

fn parse_header(body: &str) -> Option<(String, bool, &str)> {
    let name_end = body
        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '-' || c == '.'))
        .unwrap_or(body.len());
    let name = &body[..name_end];
    let (section, dotted) = match name.split_once('.') {
        Some((s, _)) => (s, true),
        None => (name, false),
    };
    if section.is_empty() {
        return None;
    }
    let mut rest = &body[name_end..];
    let mut sub = dotted;
    if !rest.starts_with(']') {
        if dotted {
            return None;
        }
        let spaced = rest.trim_start_matches([' ', '\t']);
        if spaced.len() == rest.len() {
            return None;
        }
        let quoted = spaced.strip_prefix('"')?;
        let mut chars = quoted.char_indices();
        let close = loop {
            let (i, c) = chars.next()?;
            match c {
                '\\' => {
                    chars.next()?;
                }
                '"' => break i,
                _ => {}
            }
        };
        rest = &quoted[close + 1..];
        if !rest.starts_with(']') {
            return None;
        }
        sub = true;
    }
    Some((section.to_ascii_lowercase(), sub, rest[1..].trim()))
}

fn decoded_value(raw: &str) -> String {
    let mut out = String::new();
    let mut quoted = false;
    let mut chars = raw.chars();
    while let Some(c) = chars.next() {
        match c {
            '"' => quoted = !quoted,
            '#' | ';' if !quoted => break,
            '\\' => match chars.next() {
                Some('n') => out.push('\n'),
                Some('t') => out.push('\t'),
                Some('b') => out.push('\u{8}'),
                Some(e) => out.push(e),
                None => break,
            },
            c => out.push(c),
        }
    }
    out.trim().to_owned()
}

fn names_another_computer(raw: &str) -> bool {
    let value = decoded_value(raw);
    let mut rest = value.as_str();
    while let Some(after) = rest.strip_prefix(":(optional)") {
        rest = after;
    }
    if rest.starts_with(":(") || rest.starts_with("%(") {
        return true;
    }
    let mut start = rest
        .chars()
        .take(2)
        .map(|c| if c == '/' { '\\' } else { c });
    start.next() == Some('\\') && matches!(start.next(), Some('\\' | '?'))
}

fn parse_key(rest: &str) -> Option<(String, bool, Option<String>)> {
    let end = rest
        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '-'))
        .unwrap_or(rest.len());
    let key = &rest[..end];
    if !key.starts_with(|c: char| c.is_ascii_alphabetic()) {
        return None;
    }
    let after = rest[end..].trim_start_matches([' ', '\t']);
    let elsewhere = after.strip_prefix('=').is_some_and(names_another_computer);
    let value = after.strip_prefix('=').map(decoded_value);
    (after.is_empty() || after.starts_with(['=', '#', ';']))
        .then(|| (key.to_ascii_lowercase(), elsewhere, value))
}

pub fn config_keys(config: &str) -> Result<Vec<ConfigKey>, String> {
    read_config(config, false)
}

pub(crate) fn config_keys_joined(config: &str) -> Result<Vec<ConfigKey>, String> {
    read_config(config, true)
}

fn value_continues(line: &str) -> bool {
    let mut in_header = line.starts_with('[');
    let mut in_value = false;
    let mut quoted = false;
    let mut chars = line.chars();
    while let Some(c) = chars.next() {
        if in_header {
            match c {
                '"' => quoted = !quoted,
                '\\' if quoted => {
                    chars.next();
                }
                ']' if !quoted => in_header = false,
                _ => {}
            }
            continue;
        }
        if !in_value {
            match c {
                '=' => {
                    in_value = true;
                    quoted = false;
                }
                '#' | ';' => return false,
                _ => {}
            }
            continue;
        }
        match c {
            '\\' => {
                if chars.next().is_none() {
                    return true;
                }
            }
            '"' => quoted = !quoted,
            '#' | ';' if !quoted => return false,
            _ => {}
        }
    }
    false
}

fn read_config(config: &str, join: bool) -> Result<Vec<ConfigKey>, String> {
    let config = config.strip_prefix('\u{feff}').unwrap_or(config);
    let mut keys = Vec::new();
    let mut section: Option<(String, bool)> = None;
    let mut pending: Option<(String, usize)> = None;
    for (n, raw) in config.split('\n').enumerate() {
        let raw = raw.strip_suffix('\r').unwrap_or(raw);
        if raw.chars().any(|c| c.is_control() && c != '\t') {
            return Err(format!("line {} holds a control character", n + 1));
        }
        let (text, line_no) = match pending.take() {
            Some((mut start, first)) => {
                start.push_str(raw);
                (start, first)
            }
            None => (raw.to_owned(), n + 1),
        };
        let line = text.trim();
        if line.is_empty() || line.starts_with(['#', ';']) {
            continue;
        }
        let start = text.trim_start();
        if join && value_continues(start) {
            pending = Some((start[..start.len() - 1].to_owned(), line_no));
            continue;
        }
        let trailing = line.chars().rev().take_while(|c| *c == '\\').count();
        if trailing % 2 == 1 {
            return Err(format!("line {line_no} continues onto the next line"));
        }
        let mut rest = line;
        if let Some(body) = line.strip_prefix('[') {
            let (name, sub, after) =
                parse_header(body).ok_or_else(|| format!("line {line_no} cannot be read"))?;
            keys.push(ConfigKey {
                section: name.clone(),
                sub,
                key: String::new(),
                elsewhere: false,
                value: None,
            });
            section = Some((name, sub));
            if after.is_empty() || after.starts_with(['#', ';']) {
                continue;
            }
            rest = after;
        }
        let Some((name, sub)) = section.as_ref() else {
            return Err(format!("line {line_no} is outside any [section]"));
        };
        let (key, elsewhere, value) =
            parse_key(rest).ok_or_else(|| format!("line {line_no} cannot be read"))?;
        keys.push(ConfigKey {
            section: name.clone(),
            sub: *sub,
            key,
            elsewhere,
            value,
        });
    }
    if let Some((_, line_no)) = pending {
        return Err(format!("line {line_no} continues past the end of the file"));
    }
    Ok(keys)
}

pub(crate) fn runs_programs(k: &ConfigKey) -> bool {
    let s = k.section.as_str();
    if WHOLE_SECTIONS.contains(&s) {
        return true;
    }
    if k.key.is_empty() {
        return false;
    }
    let key = k.key.as_str();
    RUNS_PROGRAMS.contains(&k.name().as_str())
        || (s == "gpg" && (key.ends_with("program") || key.ends_with("command")))
        || (s == "diff" && k.sub && matches!(key, "command" | "textconv"))
        || (s == "lfs" && (k.sub || matches!(key, "storage" | "standalonetransferagent")))
        || (s == "sendemail" && key.ends_with("cmd"))
        || (s == "submodule"
            && k.sub
            && key == "update"
            && k.value
                .as_deref()
                .is_some_and(|v| v.trim_start().starts_with('!')))
        || RUNS_PROGRAMS_IN_SECTION
            .iter()
            .any(|(sec, keys)| *sec == s && keys.contains(&key))
}

pub fn dangerous_keys(config: &str) -> Vec<String> {
    let keys = match config_keys(config) {
        Ok(keys) => keys,
        Err(problem) => return vec![format!("unreadable settings: {problem}")],
    };
    let mut found: Vec<String> = keys
        .iter()
        .filter(|k| runs_programs(k))
        .map(ConfigKey::name)
        .chain(
            keys.iter()
                .filter(|k| k.elsewhere)
                .map(|k| format!("{} (a path on another computer)", k.name())),
        )
        .collect();
    found.sort();
    found.dedup();
    found
}

#[derive(Debug)]
pub struct ConfigLock {
    held: Vec<std::fs::File>,
    index: Vec<u8>,
    index_modified: Option<std::time::SystemTime>,
    names: Vec<Vec<u8>>,
}

impl ConfigLock {
    pub fn files(&self) -> usize {
        self.held.len()
    }

    pub fn index_bytes(&self) -> &[u8] {
        &self.index
    }

    pub fn index_modified(&self) -> Option<std::time::SystemTime> {
        self.index_modified
    }

    pub fn check_git_listing(&self, out: &[u8]) -> Result<(), OpError> {
        let mut listed = Vec::new();
        for record in out.split(|b| *b == 0).filter(|r| !r.is_empty()) {
            let tab = record.iter().position(|b| *b == b'\t').ok_or_else(|| {
                err(
                    ErrorKind::Refused,
                    "Git listed the index in a form ArkadianGuard does not read, so it does not run Git here",
                )
            })?;
            listed.push(&record[tab + 1..]);
        }
        let ours: Vec<&[u8]> = self.names.iter().map(Vec::as_slice).collect();
        if listed == ours {
            Ok(())
        } else {
            Err(err(
                ErrorKind::Refused,
                "Git reads this repository's index differently from ArkadianGuard, so ArkadianGuard does not run Git here — use your own Git tool",
            ))
        }
    }
}

fn still_plain(held: &[std::fs::File]) -> Result<(), OpError> {
    let plain = held.iter().all(|f| {
        f.metadata()
            .is_ok_and(|meta| crate::paths::special_entry(&meta).is_none())
    });
    if plain {
        Ok(())
    } else {
        Err(err(
            ErrorKind::Changed,
            "a folder or file ArkadianGuard holds while Git runs was turned into a link, so Git's answer is not shown — press Refresh",
        ))
    }
}

impl ConfigLock {
    pub fn still_plain(&self) -> Result<(), OpError> {
        still_plain(&self.held)
    }
}

#[derive(Debug)]
pub struct PrivateFolder {
    held: Vec<std::fs::File>,
}

impl PrivateFolder {
    pub fn still_plain(&self) -> Result<(), OpError> {
        still_plain(&self.held)
    }
}

pub const PRIVATE_FOLDER_KEEP: &str = ".keep";

pub fn hold_private_folder(dir: &Path) -> Result<PrivateFolder, OpError> {
    let mut held = hold_folder_chain(dir)?;
    let keep = dir.join(PRIVATE_FOLDER_KEEP);
    match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&keep)
    {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(err(ErrorKind::Storage, format!("{}: {e}", keep.display()))),
    }
    let (file, _) = read_held_bytes(&keep, false, 4096)?.ok_or_else(|| {
        err(
            ErrorKind::Changed,
            format!("{} disappeared — press Refresh", keep.display()),
        )
    })?;
    held.push(file);
    still_plain(&held)?;
    Ok(PrivateFolder { held })
}

#[derive(Debug)]
pub struct PrivateIndex {
    path: PathBuf,
    file: Option<std::fs::File>,
    folder: PrivateFolder,
}

impl PrivateIndex {
    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn still_plain(&self) -> Result<(), OpError> {
        self.folder.still_plain()?;
        still_plain(self.file.as_slice())
    }
}

impl Drop for PrivateIndex {
    fn drop(&mut self) {
        drop(self.file.take());
        let _ = std::fs::remove_file(&self.path);
    }
}

pub fn hold_folder_chain(dir: &Path) -> Result<Vec<std::fs::File>, OpError> {
    let mut chain: Vec<&Path> = dir.ancestors().collect();
    chain.reverse();
    chain.into_iter().map(hold_folder).collect()
}

pub fn hold_private_index(
    dir: &Path,
    name: &str,
    bytes: &[u8],
    modified: Option<std::time::SystemTime>,
) -> Result<PrivateIndex, OpError> {
    let folder = hold_private_folder(dir)?;
    let path = dir.join(name);
    let storage = |e: std::io::Error| err(ErrorKind::Storage, format!("{}: {e}", path.display()));
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&path)
        .map_err(storage)?;
    let mut copy = PrivateIndex {
        path: path.clone(),
        file: None,
        folder,
    };
    std::io::Write::write_all(&mut file, bytes).map_err(storage)?;
    if let Some(time) = modified {
        file.set_modified(time).map_err(storage)?;
    }
    file.sync_all().map_err(storage)?;
    drop(file);
    let (held, again) = read_held_bytes(&path, false, MAX_INDEX_BYTES)?.ok_or_else(|| {
        err(
            ErrorKind::Changed,
            "ArkadianGuard's copy of the index disappeared — press Refresh",
        )
    })?;
    copy.file = Some(held);
    if again == bytes {
        Ok(copy)
    } else {
        Err(err(
            ErrorKind::Changed,
            "ArkadianGuard's copy of the index changed while it was written — press Refresh",
        ))
    }
}

pub fn filter_overrides(names: &[u8]) -> Result<Vec<String>, OpError> {
    let mut subs: Vec<String> = Vec::new();
    for raw in names.split(|b| *b == 0).filter(|r| !r.is_empty()) {
        let name = std::str::from_utf8(raw).map_err(|_| {
            err(
                ErrorKind::Refused,
                "a Git setting name is not readable text, so its filter cannot be switched off safely and ArkadianGuard does not run Git here — use your own Git tool",
            )
        })?;
        let Some(rest) = name
            .get(..7)
            .filter(|p| p.eq_ignore_ascii_case("filter."))
            .and_then(|_| name.get(7..))
        else {
            continue;
        };
        let Some((sub, _)) = rest.rsplit_once('.') else {
            continue;
        };
        if sub.is_empty() || sub.contains('=') || sub.chars().any(char::is_control) {
            return Err(err(
                ErrorKind::Refused,
                format!(
                    "a Git filter named {sub:?} cannot be switched off safely, so ArkadianGuard does not run Git here — use your own Git tool"
                ),
            ));
        }
        if !subs.iter().any(|s| s == sub) {
            subs.push(sub.to_owned());
        }
    }
    Ok(subs
        .iter()
        .flat_map(|sub| {
            ["clean=", "smudge=", "process=", "required=false"]
                .map(|setting| format!("filter.{sub}.{setting}"))
        })
        .collect())
}

pub fn parse_batch_blob(out: &[u8], spec: &str) -> Result<Option<Vec<u8>>, OpError> {
    let unreadable = || {
        err(
            ErrorKind::Refused,
            "Git answered in a form ArkadianGuard does not read — press Refresh",
        )
    };
    let end = out
        .iter()
        .position(|b| *b == b'\n')
        .ok_or_else(unreadable)?;
    let header = std::str::from_utf8(&out[..end]).map_err(|_| unreadable())?;
    if header == format!("{spec} missing") {
        return Ok(None);
    }
    let parts: Vec<&str> = header.split(' ').collect();
    let [oid, kind, size] = parts.as_slice() else {
        return Err(unreadable());
    };
    if oid.is_empty() || !oid.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(unreadable());
    }
    let size: usize = size.parse().map_err(|_| unreadable())?;
    let body = end + 1;
    if out.len() != body.checked_add(size).ok_or_else(unreadable)? + 1 || out.last() != Some(&b'\n')
    {
        return Err(unreadable());
    }
    Ok((*kind == "blob").then(|| out[body..body + size].to_vec()))
}

pub fn private_copy_name(pid: u32, nanos: u128, n: u64) -> String {
    format!("index-{pid}-{nanos}-{n}")
}

fn private_copy_pid(name: &str) -> Option<u32> {
    let parts: Vec<&str> = name.strip_prefix("index-")?.split('-').collect();
    let [pid, nanos, n] = parts.as_slice() else {
        return None;
    };
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    (digits(nanos) && digits(n))
        .then(|| pid.parse().ok())
        .flatten()
}

pub fn clear_private_copies(dir: &Path, own_pid: u32) -> Result<(), OpError> {
    let _held = hold_private_folder(dir)?;
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Ok(());
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let stale = private_copy_pid(&name).is_some_and(|pid| pid != own_pid)
            && entry.file_type().is_ok_and(|t| t.is_file());
        if stale {
            let _ = std::fs::remove_file(entry.path());
        }
    }
    Ok(())
}

fn open_held(path: &Path) -> std::io::Result<std::fs::File> {
    if cfg!(unix) {
        return arkguard_winsec::open_without_following(path);
    }
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_SHARE_READ: u32 = 0x1;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        options
            .share_mode(FILE_SHARE_READ)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    options.open(path)
}

fn read_held(path: &Path, required: bool) -> Result<Option<(std::fs::File, String)>, OpError> {
    Ok(read_held_bytes(path, required, MAX_CONFIG_BYTES)?
        .map(|(file, bytes)| (file, String::from_utf8_lossy(&bytes).into_owned())))
}

fn read_held_bytes(
    path: &Path,
    required: bool,
    max: u64,
) -> Result<Option<(std::fs::File, Vec<u8>)>, OpError> {
    use std::io::Read;
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let file = match open_held(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound && !required => return Ok(None),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(err(
                ErrorKind::Refused,
                format!(
                    "this repository has no {name} file, so ArkadianGuard does not run Git here — use your own Git tool"
                ),
            ));
        }
        Err(e) if e.raw_os_error() == Some(32) => {
            return Err(err(
                ErrorKind::Changed,
                format!("another program is changing .git/{name} right now — try again"),
            ));
        }
        Err(e) => return Err(err(ErrorKind::Storage, format!("{}: {e}", path.display()))),
    };
    let meta = file
        .metadata()
        .map_err(|e| err(ErrorKind::Storage, format!("{}: {e}", path.display())))?;
    if crate::paths::special_entry(&meta).is_some() || !meta.is_file() {
        return Err(err(
            ErrorKind::Refused,
            format!(
                ".git/{name} is not a plain file (it may be a link), so ArkadianGuard does not run Git here"
            ),
        ));
    }
    let mut bytes = Vec::new();
    (&file)
        .take(max + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| err(ErrorKind::Storage, format!("{}: {e}", path.display())))?;
    if bytes.len() as u64 > max {
        return Err(err(
            ErrorKind::Refused,
            format!(
                ".git/{name} is larger than {max} bytes, so ArkadianGuard does not run Git here"
            ),
        ));
    }
    Ok(Some((file, bytes)))
}

const MAX_INDEX_BYTES: u64 = 256 * 1024 * 1024;
const MAX_INDEX_NAME: usize = 32_767;
const MAX_INDEX_NAME_BYTES: usize = 32 * 1024 * 1024;

fn bad_index_name(name: &[u8]) -> bool {
    if name.is_empty() || name.first() == Some(&b'/') || name.last() == Some(&b'/') {
        return true;
    }
    name.split(|b| *b == b'/').any(|part| {
        part.is_empty()
            || part == b"."
            || part == b".."
            || part.last().is_some_and(|b| *b == b'.' || *b == b' ')
            || part
                .iter()
                .any(|b| *b == b'\\' || *b == b':' || b.is_ascii_control())
            || {
                let lower: Vec<u8> = part.iter().map(u8::to_ascii_lowercase).collect();
                lower == b".git" || lower.starts_with(b"git~")
            }
    })
}

fn index_names(bytes: &[u8], hash_len: usize) -> Result<Vec<Vec<u8>>, String> {
    if bytes.len() < 12 || &bytes[..4] != b"DIRC" {
        return Err("the index does not start with DIRC".to_owned());
    }
    let version = u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
    if !(2..=4).contains(&version) {
        return Err(format!(
            "the index is version {version}, which is not read here"
        ));
    }
    let count = u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]) as usize;
    if count > (bytes.len() - 12) / (40 + hash_len + 3) {
        return Err("the index says it holds more entries than fit in it".to_owned());
    }
    let mut off = 12;
    let mut names = Vec::new();
    let mut prev: Vec<u8> = Vec::new();
    let mut starts: Vec<usize> = Vec::new();
    let mut total_name_bytes: usize = 0;
    for _ in 0..count {
        let start = off;
        starts.push(start);
        let fixed = 40 + hash_len + 2;
        if off + fixed > bytes.len() {
            return Err("the index ends in the middle of an entry".to_owned());
        }
        let flags = u16::from_be_bytes([bytes[off + 40 + hash_len], bytes[off + 41 + hash_len]]);
        off += fixed;
        if flags & 0x4000 != 0 {
            if version < 3 {
                return Err("a version 2 index entry has extended flags".to_owned());
            }
            if off + 2 > bytes.len() {
                return Err("the index ends in the middle of an entry".to_owned());
            }
            let extended = u16::from_be_bytes([bytes[off], bytes[off + 1]]);
            if extended & !0x6000 != 0 {
                return Err("an index entry has unknown extended flags".to_owned());
            }
            off += 2;
        }
        let stated = usize::from(flags & 0x0fff);
        let name = if version == 4 {
            let (strip, used) = varint(bytes, off)?;
            off += used;
            let end = bytes[off..]
                .iter()
                .position(|b| *b == 0)
                .ok_or_else(|| "an index name is not terminated".to_owned())?;
            let suffix = &bytes[off..off + end];
            off += end + 1;
            let keep = prev
                .len()
                .checked_sub(strip)
                .ok_or_else(|| "an index name strips too much".to_owned())?;
            if keep + suffix.len() > MAX_INDEX_NAME {
                return Err("an index name is too long".to_owned());
            }
            let mut name = prev[..keep].to_vec();
            name.extend_from_slice(suffix);
            if (stated < 0x0fff && stated != name.len())
                || (stated == 0x0fff && name.len() < 0x0fff)
            {
                return Err("an index name does not match its stated length".to_owned());
            }
            name
        } else {
            let end = bytes[off..]
                .iter()
                .position(|b| *b == 0)
                .ok_or_else(|| "an index name is not terminated".to_owned())?;
            if (stated < 0x0fff && stated != end) || (stated == 0x0fff && end < 0x0fff) {
                return Err("an index name does not match its stated length".to_owned());
            }
            let name = bytes[off..off + end].to_vec();
            off += end + 1;
            let span = off - start;
            off += (8 - span % 8) % 8;
            name
        };
        if name.len() > MAX_INDEX_NAME {
            return Err("an index name is too long".to_owned());
        }
        total_name_bytes += name.len();
        if total_name_bytes > MAX_INDEX_NAME_BYTES {
            return Err("the names in the index are too large in total".to_owned());
        }
        if bad_index_name(&name) {
            return Err(format!(
                "the index holds a name ArkadianGuard does not accept ({}) — names outside the project, sparse-index folders and split indexes are not read",
                String::from_utf8_lossy(&name)
            ));
        }
        prev = name.clone();
        names.push(name);
    }
    let entries_end = off;
    while bytes.len().saturating_sub(off) > hash_len {
        if off + 8 > bytes.len() {
            return Err("the index ends in the middle of an extension".to_owned());
        }
        let signature = &bytes[off..off + 4];
        let size = u32::from_be_bytes([
            bytes[off + 4],
            bytes[off + 5],
            bytes[off + 6],
            bytes[off + 7],
        ]) as usize;
        if signature == b"link" {
            return Err("the index is split across files (split index)".to_owned());
        }
        let data_end = off
            .checked_add(8 + size)
            .filter(|end| *end <= bytes.len())
            .ok_or_else(|| "an index extension runs past the end".to_owned())?;
        let data = &bytes[off + 8..data_end];
        let word = |i: usize| -> Option<usize> {
            data.get(i..i + 4)
                .map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]) as usize)
        };
        if signature == b"EOIE" && word(0) != Some(entries_end) {
            return Err("the index end-of-entries marker does not match".to_owned());
        }
        if signature == b"IEOT" && version == 4 {
            return Err("a version 4 index with an entry offset table is not read here".to_owned());
        }
        if signature == b"IEOT" {
            if word(0) != Some(1) || !(data.len() - 4).is_multiple_of(8) {
                return Err("the index entry offset table cannot be read".to_owned());
            }
            let mut seen = 0usize;
            for block in (4..data.len()).step_by(8) {
                let (Some(at), Some(n)) = (word(block), word(block + 4)) else {
                    return Err("the index entry offset table cannot be read".to_owned());
                };
                if starts.get(seen) != Some(&at) {
                    return Err(
                        "the index entry offset table does not match the entries".to_owned()
                    );
                }
                seen = seen.saturating_add(n);
            }
            if seen != count {
                return Err("the index entry offset table does not match the entries".to_owned());
            }
        }
        off = data_end;
    }
    if off > bytes.len() || bytes.len() - off != hash_len {
        return Err("the index does not end where it should".to_owned());
    }
    Ok(names)
}

fn varint(bytes: &[u8], mut off: usize) -> Result<(usize, usize), String> {
    let mut value: usize = 0;
    let used0 = off;
    let too_big = || "a number in the index is too large".to_owned();
    loop {
        if off - used0 >= 9 {
            return Err(too_big());
        }
        let b = *bytes
            .get(off)
            .ok_or_else(|| "the index ends in a number".to_owned())?;
        value = value
            .checked_mul(128)
            .and_then(|v| v.checked_add(usize::from(b & 0x7f)))
            .ok_or_else(too_big)?;
        off += 1;
        if b & 0x80 == 0 {
            break;
        }
        value = value.checked_add(1).ok_or_else(too_big)?;
    }
    Ok((value, off - used0))
}

fn index_hash_len(main: &str) -> Result<usize, String> {
    let keys = config_keys(main)?;
    let formats: Vec<&ConfigKey> = keys
        .iter()
        .filter(|k| k.section == "extensions" && k.key == "objectformat")
        .collect();
    match formats.as_slice() {
        [] => Ok(20),
        [one] if !one.sub => match one.value.as_deref() {
            Some("sha1") => Ok(20),
            Some("sha256") => Ok(32),
            _ => Err("extensions.objectformat has a value ArkadianGuard does not read".to_owned()),
        },
        _ => Err("extensions.objectformat is set more than once or under a subsection".to_owned()),
    }
}

fn empty_index(hash_len: usize) -> Vec<u8> {
    let mut out = b"DIRC".to_vec();
    out.extend_from_slice(&2u32.to_be_bytes());
    out.extend_from_slice(&0u32.to_be_bytes());
    out.resize(12 + hash_len, 0);
    out
}

type HeldIndex = (Vec<u8>, Option<std::time::SystemTime>, Vec<Vec<u8>>);

fn hold_index(
    root: &WorkspaceRoot,
    dirs: &GitDirs,
    main: &str,
    held: &mut Vec<std::fs::File>,
) -> Result<HeldIndex, OpError> {
    let refused = |m: String| {
        err(
            ErrorKind::Refused,
            format!(
                "ArkadianGuard cannot safely read this repository's index ({m}), so it does not run Git here — use your own Git tool"
            ),
        )
    };
    let hash_len = index_hash_len(main).map_err(refused)?;
    let Some((file, bytes)) = read_held_bytes(&dirs.git_dir.join("index"), false, MAX_INDEX_BYTES)?
    else {
        return Ok((empty_index(hash_len), None, Vec::new()));
    };
    let names = index_names(&bytes, hash_len).map_err(refused)?;
    let mut checked_folders: std::collections::HashSet<PathBuf> = std::collections::HashSet::new();
    for name in &names {
        let text = String::from_utf8_lossy(name);
        let safe = crate::paths::SafePath::parse(&text).map_err(|_| {
            err(
                ErrorKind::Refused,
                format!("the index names a file outside the project ({text}), so ArkadianGuard does not run Git here"),
            )
        })?;
        let parts: Vec<&str> = safe.as_str().split('/').collect();
        if let Some(parents) = parts.get(..parts.len().saturating_sub(1)) {
            let mut current = root.path().to_path_buf();
            for part in parents {
                current.push(part);
                if !checked_folders.insert(current.clone()) {
                    continue;
                }
                match std::fs::symlink_metadata(&current) {
                    Ok(meta) if crate::paths::special_entry(&meta).is_some() => {
                        return Err(err(
                            ErrorKind::Refused,
                            format!(
                                "the tracked file {text} goes through a link, so ArkadianGuard does not run Git here"
                            ),
                        ));
                    }
                    _ => {}
                }
            }
        }
    }
    let modified = file.metadata().and_then(|m| m.modified()).map_err(|e| {
        err(
            ErrorKind::Storage,
            format!("cannot read the time of the project's Git index ({e})"),
        )
    })?;
    held.push(file);
    Ok((bytes, Some(modified), names))
}

fn hold_alternates(dirs: &GitDirs, held: &mut Vec<std::fs::File>) -> Result<(), OpError> {
    let objects = dirs.common_dir.join("objects");
    let info = objects.join("info");
    let file = info.join("alternates");
    let storage = |e: std::io::Error| err(ErrorKind::Storage, format!("{}: {e}", file.display()));
    held.push(hold_folder(&objects)?);
    match std::fs::create_dir(&info) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(storage(e)),
    }
    held.push(hold_folder(&info)?);
    match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&file)
    {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(storage(e)),
    }
    let Some((alternates, text)) = read_held(&file, true)? else {
        return Err(err(
            ErrorKind::Refused,
            "objects/info/alternates is missing",
        ));
    };
    held.push(alternates);
    if text.trim().is_empty() {
        Ok(())
    } else {
        Err(err(
            ErrorKind::Refused,
            "this repository borrows objects from another folder (objects/info/alternates), so ArkadianGuard does not run Git here — use your own Git tool",
        ))
    }
}

pub fn hold_folder(path: &Path) -> Result<std::fs::File, OpError> {
    let mut options = std::fs::OpenOptions::new();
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
    let refused = || {
        err(
            ErrorKind::Refused,
            format!(
                "{} is not a plain folder (it may be a link) or is being changed, so ArkadianGuard does not run Git here",
                path.display()
            ),
        )
    };
    let opened = if cfg!(unix) {
        arkguard_winsec::open_without_following(path)
    } else {
        options.open(path)
    };
    let folder = opened.map_err(|_| refused())?;
    let meta = folder.metadata().map_err(|_| refused())?;
    if crate::paths::special_entry(&meta).is_some() || !meta.is_dir() {
        return Err(refused());
    }
    Ok(folder)
}

fn hold_folders(
    root: &WorkspaceRoot,
    dirs: &GitDirs,
    held: &mut Vec<std::fs::File>,
) -> Result<(), OpError> {
    let project = canonical(root.path())?;
    let mut done: Vec<PathBuf> = Vec::new();
    for target in [&dirs.git_dir, &dirs.common_dir] {
        let inner = target.strip_prefix(&project).map_err(|_| {
            err(
                ErrorKind::Refused,
                "this project's Git folder is outside the project, so ArkadianGuard does not use it",
            )
        })?;
        let mut current = project.clone();
        for part in inner.components() {
            current.push(part);
            if !done.contains(&current) {
                held.push(hold_folder(&current)?);
                done.push(current.clone());
            }
        }
    }
    let mut seen: std::collections::HashSet<PathBuf> = done.into_iter().collect();
    let mut pending: Vec<PathBuf> = vec![dirs.git_dir.clone(), dirs.common_dir.clone()];
    while let Some(folder) = pending.pop() {
        let entries = std::fs::read_dir(&folder)
            .map_err(|e| err(ErrorKind::Storage, format!("{}: {e}", folder.display())))?;
        for entry in entries {
            let entry =
                entry.map_err(|e| err(ErrorKind::Storage, format!("{}: {e}", folder.display())))?;
            let kind = entry
                .file_type()
                .map_err(|e| err(ErrorKind::Storage, format!("{}: {e}", folder.display())))?;
            if !(kind.is_dir() || kind.is_symlink()) {
                continue;
            }
            let path = entry.path();
            if kind.is_symlink() {
                return Err(err(
                    ErrorKind::Refused,
                    format!(
                        "{} is a link inside the Git folder, so ArkadianGuard does not run Git here",
                        path.display()
                    ),
                ));
            }
            if seen.insert(path.clone()) {
                if seen.len() > MAX_GIT_FOLDERS {
                    return Err(err(
                        ErrorKind::Refused,
                        format!(
                            "this repository has more than {MAX_GIT_FOLDERS} folders inside its Git folder, so ArkadianGuard does not run Git here — use your own Git tool"
                        ),
                    ));
                }
                held.push(hold_folder(&path)?);
                pending.push(path);
            }
        }
    }
    Ok(())
}

pub fn lock_config(root: &WorkspaceRoot, dirs: &GitDirs) -> Result<ConfigLock, OpError> {
    let mut held = Vec::new();
    let mut found = Vec::new();
    hold_folders(root, dirs, &mut held)?;
    let Some((file, main)) = read_held(&dirs.common_dir.join("config"), true)? else {
        return Err(err(
            ErrorKind::Refused,
            "this repository has no config file",
        ));
    };
    held.push(file);
    found.extend(dangerous_keys(&main));
    let per_worktree = config_keys(&main)
        .unwrap_or_default()
        .iter()
        .any(|k| k.section == "extensions" && k.key == "worktreeconfig");
    match read_held(&dirs.git_dir.join("config.worktree"), false)? {
        Some((file, text)) => {
            held.push(file);
            found.extend(dangerous_keys(&text));
        }
        None if per_worktree => {
            found.push("extensions.worktreeconfig (without a config.worktree file)".to_owned());
        }
        None => {}
    }
    if dirs.git_dir != dirs.common_dir
        && let Some((file, _)) = read_held(&dirs.git_dir.join("commondir"), false)?
    {
        held.push(file);
    }
    hold_alternates(dirs, &mut held)?;
    let (index, index_modified, names) = hold_index(root, dirs, &main, &mut held)?;
    if found.is_empty() {
        Ok(ConfigLock {
            held,
            index,
            index_modified,
            names,
        })
    } else {
        found.sort();
        found.dedup();
        Err(err(
            ErrorKind::Refused,
            format!(
                "this repository's own settings can start other programs ({}), so ArkadianGuard does not run Git here — check .git/config, or use your own Git tool",
                found.join(", ")
            ),
        ))
    }
}

pub fn check_config(root: &WorkspaceRoot, dirs: &GitDirs) -> Result<(), OpError> {
    lock_config(root, dirs).map(drop)
}

fn hidden(rules: &SecretRules, text: &str) -> String {
    let scan = rules.scan_prose(text);
    if scan.findings.is_empty() && !scan.truncated {
        text.to_owned()
    } else {
        crate::redact::redact_scan(text, &scan, &mut Default::default()).text
    }
}

pub fn parse_status(out: &[u8], rules: &SecretRules) -> GitStatus {
    let text = String::from_utf8_lossy(out);
    let mut status = GitStatus::default();
    let mut records = text.split('\0').peekable();
    while let Some(rec) = records.next() {
        if rec.is_empty() {
            continue;
        }
        if let Some(h) = rec.strip_prefix("# ") {
            if let Some(v) = h.strip_prefix("branch.head ") {
                status.branch = (v != "(detached)").then(|| hidden(rules, v));
            } else if let Some(v) = h.strip_prefix("branch.oid ") {
                status.head = (v != "(initial)").then(|| v.to_owned());
            } else if let Some(v) = h.strip_prefix("branch.upstream ") {
                status.upstream = Some(hidden(rules, v));
            } else if let Some(v) = h.strip_prefix("branch.ab ") {
                let mut it = v.split(' ');
                status.ahead = it
                    .next()
                    .and_then(|a| a.trim_start_matches('+').parse().ok())
                    .unwrap_or(0);
                status.behind = it
                    .next()
                    .and_then(|b| b.trim_start_matches('-').parse().ok())
                    .unwrap_or(0);
            }
            continue;
        }
        let kind = rec.as_bytes()[0];
        match kind {
            b'1' | b'2' => {
                let fields: Vec<&str> =
                    rec.splitn(if kind == b'1' { 9 } else { 10 }, ' ').collect();
                let Some(xy) = fields.get(1) else { continue };
                let Some(path) = fields.last() else { continue };
                let from = if kind == b'2' {
                    records.next().map(str::to_owned)
                } else {
                    None
                };
                let mut chars = xy.chars();
                let (x, y) = (chars.next().unwrap_or('.'), chars.next().unwrap_or('.'));
                if x != '.' {
                    status.files.push(GitFile {
                        path: (*path).to_owned(),
                        from: from.clone(),
                        area: Area::Staged,
                        code: x,
                    });
                }
                if y != '.' {
                    status.files.push(GitFile {
                        path: (*path).to_owned(),
                        from,
                        area: Area::Changed,
                        code: y,
                    });
                }
            }
            b'u' => {
                if let Some(path) = rec.splitn(11, ' ').nth(10) {
                    status.files.push(GitFile {
                        path: path.to_owned(),
                        from: None,
                        area: Area::Conflict,
                        code: 'U',
                    });
                }
            }
            b'?' => {
                if let Some(path) = rec.get(2..) {
                    status.files.push(GitFile {
                        path: path.to_owned(),
                        from: None,
                        area: Area::Untracked,
                        code: '?',
                    });
                }
            }
            _ => {}
        }
    }
    status
}

pub const LOG_FORMAT: &str = "--format=%H%x1f%an%x1f%at%x1f%s%x1e";

pub fn parse_log(out: &[u8], rules: &SecretRules) -> Vec<Commit> {
    String::from_utf8_lossy(out)
        .split('\u{1e}')
        .filter_map(|rec| {
            let mut f = rec.trim_start_matches('\n').splitn(4, '\u{1f}');
            let id = f.next()?.to_owned();
            let author = hidden(rules, f.next()?);
            let secs: u64 = f.next()?.parse().ok()?;
            let subject = hidden(rules, f.next()?);
            (id.len() >= 40).then_some(Commit {
                id,
                author,
                time_ms: secs * 1000,
                subject,
            })
        })
        .collect()
}

pub const BRANCH_FORMAT: &str = "--format=%(HEAD)%(refname:short)";

pub fn parse_branches(out: &[u8], rules: &SecretRules) -> Vec<Branch> {
    String::from_utf8_lossy(out)
        .lines()
        .filter_map(|l| {
            let current = l.starts_with('*');
            let name = l.get(1..)?.trim();
            (!name.is_empty()).then(|| Branch {
                name: hidden(rules, name),
                current,
            })
        })
        .collect()
}

pub fn check_paths(paths: &[String]) -> Result<Vec<String>, OpError> {
    if paths.is_empty() || paths.len() > 1_000 {
        return Err(err(ErrorKind::Input, "pick between 1 and 1,000 files"));
    }
    paths
        .iter()
        .map(|p| {
            SafePath::parse(p)
                .map(|s| s.as_str().to_owned())
                .map_err(|e| err(ErrorKind::Input, format!("not a path in the project ({e})")))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn git_1_settings_that_start_programs_are_found_in_any_spelling() {
        let safe = "[core]\n\trepositoryformatversion = 0\n\tbare = false\n[remote \"origin\"]\n\turl = https://example.invalid/x.git\n[branch \"main\"]\n\tremote = origin\n[user]\n\tname = A\n[diff]\n\talgorithm = histogram\n[lfs]\n\trepositoryformatversion = 0\n";
        assert!(
            dangerous_keys(safe).is_empty(),
            "{:?}",
            dangerous_keys(safe)
        );
        for (text, key) in [
            ("[core]\n\tfsmonitor = evil.exe\n", "core.fsmonitor"),
            ("[CORE]\n  HooksPath=x\n", "core.hookspath"),
            ("[core] sshCommand = evil\n", "core.sshcommand"),
            ("[filter \"lfs\"]\n\tclean = evil %f\n", "filter.clean"),
            ("[filter.x]\n\tsmudge = evil\n", "filter.smudge"),
            ("[diff \"x\"]\n\ttextconv = evil\n", "diff.textconv"),
            ("[diff]\n\texternal = evil\n", "diff.external"),
            ("[merge \"m\"]\n\tdriver = evil\n", "merge.driver"),
            ("[gpg]\n\tprogram = evil\n", "gpg.program"),
            ("[gpg \"ssh\"]\n\tprogram = evil\n", "gpg.program"),
            ("[credential]\n\thelper = evil\n", "credential.helper"),
            ("[include]\n\tpath = other\n", "include.path"),
            ("[includeIf \"gitdir:x\"]\n\tpath = y\n", "includeif.path"),
            ("[pager]\n\tlog = evil\n", "pager.log"),
            (
                "[hook \"x\"]\n\tcommand = evil\n\tevent = pre-commit\n",
                "hook",
            ),
            (
                "[gpg \"ssh\"]\n\tdefaultKeyCommand = evil\n",
                "gpg.defaultkeycommand",
            ),
            ("[gc]\n\trecentObjectsHook = evil\n", "gc.recentobjectshook"),
            ("[protocol \"file\"]\n\tallow = always\n", "protocol"),
            ("[lfs \"extension.x\"]\n\tclean = evil\n", "lfs.clean"),
            ("[lfs]\n\tstorage = C:/elsewhere\n", "lfs.storage"),
            ("[lfs \"customtransfer.x\"]\n\tpath = evil\n", "lfs.path"),
            (
                "[core]\n\texcludesFile = //host/share/x\n",
                "core.excludesfile",
            ),
            (
                "[mailmap]\n\tfile = \"\\\\\\\\host\\\\s\"\n",
                "mailmap.file",
            ),
            (
                "[core]\n\tattributesFile = \\\\/host/x\n",
                "core.attributesfile",
            ),
            (
                "[core]\n\texcludesFile = :(optional)//host/s/x\n",
                "core.excludesfile",
            ),
            (
                "[core]\n\texcludesFile = \"\":(optional)//h/s\n",
                "core.excludesfile",
            ),
            (
                "[core]\n\texcludesFile = \\\\??\\\\UNC\\\\host\\\\s\n",
                "core.excludesfile",
            ),
            (
                "[core]\n\texcludesFile = /??/UNC/host/s\n",
                "core.excludesfile",
            ),
            ("[core]\n\texcludesFile = :(other)x\n", "core.excludesfile"),
            (
                "[core]\n\texcludesFile = %(prefix)///host/s/x\n",
                "core.excludesfile",
            ),
            (
                "[core]\n\texcludesFile = :(optional)%(prefix)///h/s\n",
                "core.excludesfile",
            ),
            ("[trace2]\n\teventTarget = C:/x\n", "trace2"),
            (
                "[filter \"x\"]\n\tfoo = a \\\n[user]\n\tclean = evil\n",
                "unreadable",
            ),
            ("\u{feff}[filter \"y\"]\n\tclean = evil\n", "filter.clean"),
            ("[filter \"a]b\"]\n\tclean = evil\n", "filter.clean"),
            ("[core]\n\tbare = false\r\r\n", "unreadable"),
            ("clean = evil\n", "unreadable"),
            ("[core]\n\t!x = 1\n", "unreadable"),
        ] {
            assert!(
                dangerous_keys(text).iter().any(|k| k.starts_with(key)),
                "{text:?} -> {:?}",
                dangerous_keys(text)
            );
        }
    }

    #[test]
    fn git_1_the_repository_is_found_and_its_settings_are_checked_before_use() {
        let s = crate::ops::tests::setup();
        assert_eq!(locate(&s.root).unwrap(), None);
        let git = s.root.path().join(".git");
        fs::create_dir_all(git.join("objects")).unwrap();
        fs::write(git.join("config"), "[core]\n\tbare = false\n").unwrap();
        let dirs = locate(&s.root).unwrap().unwrap();
        assert!(check_config(&s.root, &dirs).is_ok());
        fs::write(git.join("config"), "[core]\n\tfsmonitor = evil.exe\n").unwrap();
        let refused = check_config(&s.root, &dirs).unwrap_err();
        assert_eq!(refused.kind, ErrorKind::Refused);
        assert!(
            refused.message.contains("core.fsmonitor"),
            "{}",
            refused.message
        );
        fs::write(git.join("config"), "[core]\n").unwrap();
        fs::write(git.join("config.worktree"), "[core]\n\thooksPath = x\n").unwrap();
        assert_eq!(
            check_config(&s.root, &dirs).unwrap_err().kind,
            ErrorKind::Refused
        );
    }

    fn index_v2(names: &[&str]) -> Vec<u8> {
        let mut out = b"DIRC".to_vec();
        out.extend_from_slice(&2u32.to_be_bytes());
        out.extend_from_slice(&u32::try_from(names.len()).unwrap().to_be_bytes());
        for name in names {
            let start = out.len();
            out.extend_from_slice(&[0u8; 40]);
            out.extend_from_slice(&[0u8; 20]);
            let len = u16::try_from(name.len().min(0xfff)).unwrap();
            out.extend_from_slice(&len.to_be_bytes());
            out.extend_from_slice(name.as_bytes());
            out.push(0);
            while !(out.len() - start).is_multiple_of(8) {
                out.push(0);
            }
        }
        out.extend_from_slice(&[0u8; 20]);
        out
    }

    #[test]
    fn git_1_index_names_must_stay_inside_the_project() {
        let good = index_v2(&["a.txt", "src/main.rs", "dir/sub/x y.md"]);
        let names = index_names(&good, 20).unwrap();
        assert_eq!(names.len(), 3);
        assert_eq!(names[1], b"src/main.rs");
        for bad in [
            "../outside/secret.txt",
            "C:/outside/secret.txt",
            "//host/share/x",
            "/abs",
            "a/../b",
            "a\\b",
            ".git/config",
            "sub/.GIT/x",
            "git~1/x",
            "dir./x",
            "a/b ",
            "",
        ] {
            assert!(index_names(&index_v2(&[bad]), 20).is_err(), "{bad:?}");
        }
        assert!(index_names(b"NOPE", 20).is_err());
        let mut split = good.clone();
        let tail = split.len() - 20;
        split.splice(
            tail..tail,
            b"link\x00\x00\x00\x14".iter().copied().chain([0u8; 20]),
        );
        assert!(index_names(&split, 20).is_err(), "split index is refused");
        let mut other = good.clone();
        let tail = other.len() - 20;
        other.splice(tail..tail, b"TREE\x00\x00\x00\x02ab".iter().copied());
        assert_eq!(index_names(&other, 20).unwrap().len(), 3);
        let mut lying = good.clone();
        lying[12 + 60] = 0;
        lying[12 + 61] = 2;
        assert!(index_names(&lying, 20).is_err(), "stated length must match");
        let mut short = good.clone();
        short.truncate(30);
        assert!(index_names(&short, 20).is_err());
        let mut v2_extended = good.clone();
        v2_extended[12 + 60] |= 0x40;
        assert!(
            index_names(&v2_extended, 20).is_err(),
            "v2 has no extended flags"
        );
        let entries_end = u32::try_from(good.len() - 20).unwrap();
        let with_ext = |ext: Vec<u8>| {
            let mut out = good.clone();
            let tail = out.len() - 20;
            out.splice(tail..tail, ext);
            out
        };
        let eoie = |at: u32| {
            let mut e = b"EOIE\x00\x00\x00\x18".to_vec();
            e.extend_from_slice(&at.to_be_bytes());
            e.extend_from_slice(&[0u8; 20]);
            e
        };
        assert_eq!(
            index_names(&with_ext(eoie(entries_end)), 20).unwrap().len(),
            3
        );
        assert!(index_names(&with_ext(eoie(entries_end + 8)), 20).is_err());
        let ieot = |at: u32, n: u32| {
            let mut e = b"IEOT\x00\x00\x00\x0c".to_vec();
            e.extend_from_slice(&1u32.to_be_bytes());
            e.extend_from_slice(&at.to_be_bytes());
            e.extend_from_slice(&n.to_be_bytes());
            e
        };
        assert_eq!(index_names(&with_ext(ieot(12, 3)), 20).unwrap().len(), 3);
        assert!(index_names(&with_ext(ieot(16, 3)), 20).is_err());
        assert!(index_names(&with_ext(ieot(12, 2)), 20).is_err());
        let mut huge = b"DIRC\x00\x00\x00\x02\xff\xff\xff\xff".to_vec();
        huge.extend_from_slice(&[0u8; 20]);
        assert!(
            index_names(&huge, 20).is_err(),
            "count larger than the file"
        );
        let mut v4 = b"DIRC\x00\x00\x00\x04\x00\x00\x00\x01".to_vec();
        v4.extend_from_slice(&[0u8; 60]);
        v4.extend_from_slice(&[0, 1, 0, b'a', 0]);
        assert_eq!(
            index_names(&[v4.clone(), vec![0u8; 20]].concat(), 20).unwrap(),
            vec![b"a".to_vec()]
        );
        let mut v4_ieot = v4.clone();
        v4_ieot.extend_from_slice(
            b"IEOT\x00\x00\x00\x0c\x00\x00\x00\x01\x00\x00\x00\x0c\x00\x00\x00\x01",
        );
        v4_ieot.extend_from_slice(&[0u8; 20]);
        assert!(
            index_names(&v4_ieot, 20).is_err(),
            "v4 with IEOT is refused"
        );
    }

    #[test]
    fn git_1_the_index_hash_size_follows_the_one_stated_object_format_only() {
        assert_eq!(index_hash_len("[core]\n\tbare = false\n"), Ok(20));
        assert_eq!(
            index_hash_len("[extensions]\n\tobjectFormat = sha256\n"),
            Ok(32)
        );
        assert_eq!(
            index_hash_len("[extensions]\n\tobjectformat = sha1\n[user]\n\tname = sha256\n"),
            Ok(20)
        );
        assert_eq!(index_hash_len("[user]\n\tname = sha256\n"), Ok(20));
        for refused in [
            "[extensions \"x\"]\n\tobjectformat = sha256\n",
            "[extensions]\n\tobjectformat = sha256\n\tobjectformat = sha1\n",
            "[extensions]\n\tobjectformat = SHA256\n",
            "[extensions]\n\tobjectformat\n",
            "[extensions]\n\tobjectformat = md5\n",
        ] {
            assert!(index_hash_len(refused).is_err(), "{refused:?}");
        }
    }

    #[test]
    fn git_1_git_must_list_exactly_the_index_names_arkadianguard_checked() {
        let lock = ConfigLock {
            held: Vec::new(),
            index: Vec::new(),
            index_modified: None,
            names: vec![b"a.txt".to_vec(), b"src/x y.rs".to_vec()],
        };
        let listing = b"100644 0000 0\ta.txt\x00100644 0000 0\tsrc/x y.rs\x00";
        assert!(lock.check_git_listing(listing).is_ok());
        for other in [
            &b"100644 0000 0\ta.txt\x00"[..],
            b"100644 0000 0\ta.txt\x00100644 0000 0\t../outside\x00",
            b"100644 0000 0\ta.txt\x00100644 0000 0\tsrc/x y.rs\x00100644 0000 0\tz\x00",
            b"a.txt\x00src/x y.rs\x00",
        ] {
            assert_eq!(
                lock.check_git_listing(other).unwrap_err().kind,
                ErrorKind::Refused
            );
        }
    }

    #[test]
    fn git_1_the_private_index_copy_keeps_the_time_of_the_real_index() {
        let base = tempfile::tempdir().unwrap();
        let dir = base.path().join("git-index");
        fs::create_dir(&dir).unwrap();
        let then =
            std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000);
        let held = hold_private_index(&dir, "index-1", b"DIRC-bytes", Some(then)).unwrap();
        assert_eq!(fs::metadata(held.path()).unwrap().modified().unwrap(), then);
        let fresh = hold_private_index(&dir, "index-2", b"DIRC-bytes", None).unwrap();
        assert_ne!(
            fs::metadata(fresh.path()).unwrap().modified().unwrap(),
            then
        );
    }

    #[test]
    fn git_1_the_private_index_copy_holds_exactly_the_checked_bytes() {
        let base = tempfile::tempdir().unwrap();
        let dir = base.path().join("git-index");
        fs::create_dir(&dir).unwrap();
        let held = hold_private_index(&dir, "index-1", b"DIRC-bytes", None).unwrap();
        let path = held.path().to_path_buf();
        assert_eq!(path, dir.join("index-1"));
        assert_eq!(fs::read(&path).unwrap(), b"DIRC-bytes");
        #[cfg(windows)]
        {
            assert!(
                fs::write(&path, b"other").is_err(),
                "held copy cannot be rewritten"
            );
            assert!(
                fs::rename(&dir, base.path().join("moved")).is_err(),
                "the folder holding the copy cannot be moved and replaced by a link"
            );
            assert!(
                fs::remove_file(dir.join(PRIVATE_FOLDER_KEEP)).is_err(),
                "the held .keep file keeps the folder non-empty, so it cannot be turned into a link where it stands"
            );
            fs::write(base.path().join("save.tmp"), b"n").unwrap();
            fs::rename(base.path().join("save.tmp"), base.path().join("save.txt")).unwrap();
            fs::write(dir.join("new.tmp"), b"n").unwrap();
            fs::rename(dir.join("new.tmp"), dir.join("new.txt")).unwrap();
            fs::remove_file(dir.join("new.txt")).unwrap();
        }
        assert!(held.still_plain().is_ok());
        drop(held);
        assert!(!path.exists(), "the copy is removed when it is let go");
        let other_run = private_copy_name(4_000_000_001, 5, 0);
        fs::write(dir.join(&other_run), b"someone else's").unwrap();
        assert!(
            hold_private_index(&dir, &other_run, b"x", None).is_err(),
            "never reuses an existing file"
        );
        assert_eq!(fs::read(dir.join(&other_run)).unwrap(), b"someone else's");
        let own = private_copy_name(7, 5, 0);
        for keep in [
            "keep.txt",
            "index-old.html",
            "index-1-2",
            "index-x-1-2",
            own.as_str(),
        ] {
            fs::write(dir.join(keep), b"k").unwrap();
        }
        clear_private_copies(&dir, 7).unwrap();
        assert!(
            !dir.join(&other_run).exists(),
            "stale copies of other runs are cleared"
        );
        for keep in [
            "keep.txt",
            "index-old.html",
            "index-1-2",
            "index-x-1-2",
            own.as_str(),
        ] {
            assert!(
                dir.join(keep).exists(),
                "only stale copies are cleared: {keep}"
            );
        }
    }

    #[test]
    fn git_4_a_missing_file_is_told_apart_from_a_failed_read() {
        assert_eq!(
            parse_batch_blob(b"HEAD:a.txt missing\n", "HEAD:a.txt").unwrap(),
            None
        );
        assert_eq!(
            parse_batch_blob(b"45b983be blob 3\nhi\n\n", "HEAD:a.txt").unwrap(),
            Some(b"hi\n".to_vec())
        );
        assert_eq!(
            parse_batch_blob(b"0d8a474f tree 0\n\n", "HEAD:").unwrap(),
            None
        );
        for broken in [
            &b""[..],
            b"HEAD:b.txt missing\n",
            b"45b983be blob 9\nhi\n\n",
            b"45b983be blob 3\nhi\n",
            b"zz blob 3\nhi\n\n",
            b"fatal: bad\n",
        ] {
            assert_eq!(
                parse_batch_blob(broken, "HEAD:a.txt").unwrap_err().kind,
                ErrorKind::Refused,
                "{broken:?}"
            );
        }
    }

    #[test]
    fn git_2_every_filter_from_any_config_is_switched_off_by_name() {
        let listing =
            b"core.bare\0filter.lfs.clean\0filter.lfs.process\0FILTER.My.X.clean\0user.name\0";
        let overrides = filter_overrides(listing).unwrap();
        for expected in [
            "filter.lfs.clean=",
            "filter.lfs.smudge=",
            "filter.lfs.process=",
            "filter.lfs.required=false",
            "filter.My.X.clean=",
            "filter.My.X.process=",
        ] {
            assert!(
                overrides.iter().any(|o| o == expected),
                "{expected}: {overrides:?}"
            );
        }
        assert_eq!(overrides.len(), 8, "{overrides:?}");
        assert!(filter_overrides(b"core.bare\0").unwrap().is_empty());
        for refused in [
            &b"filter.a=b.clean\0"[..],
            b"filter..clean\0",
            b"filter.a\x01.clean\0",
            b"filter.\xff.clean\0",
        ] {
            assert_eq!(
                filter_overrides(refused).unwrap_err().kind,
                ErrorKind::Refused
            );
        }
    }

    #[test]
    fn git_1_a_value_ending_in_an_escaped_backslash_is_still_read() {
        let text =
            "[core]\n\tbare = false\n[user]\n\tname = C:\\\\\n\temail = \\\\x\n# a comment \\\n";
        assert!(
            dangerous_keys(text).is_empty(),
            "{:?}",
            dangerous_keys(text)
        );
    }

    #[test]
    fn git_1_the_git_folder_must_stay_inside_the_project_and_not_borrow_objects() {
        let s = crate::ops::tests::setup();
        let outside = s._home.path().join("elsewhere");
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("config"), "[core]\n").unwrap();
        fs::write(
            s.root.path().join(".git"),
            format!("gitdir: {}\n", outside.display()),
        )
        .unwrap();
        assert_eq!(locate(&s.root).unwrap_err().kind, ErrorKind::Refused);
        fs::write(s.root.path().join(".git"), "gitdir: //host/share/repo\n").unwrap();
        assert_eq!(locate(&s.root).unwrap_err().kind, ErrorKind::Refused);
        let inner = s.root.path().join("repo-data");
        fs::create_dir_all(inner.join("objects").join("info")).unwrap();
        fs::write(inner.join("config"), "[core]\n").unwrap();
        fs::write(s.root.path().join(".git"), "gitdir: repo-data\n").unwrap();
        let dirs = locate(&s.root).unwrap().unwrap();
        assert!(dirs.git_dir.ends_with("repo-data"));
        fs::write(inner.join("commondir"), outside.display().to_string()).unwrap();
        assert_eq!(locate(&s.root).unwrap_err().kind, ErrorKind::Refused);
        fs::remove_file(inner.join("commondir")).unwrap();
        fs::write(
            inner.join("objects").join("info").join("alternates"),
            "//host/share/objects\n",
        )
        .unwrap();
        assert_eq!(locate(&s.root).unwrap_err().kind, ErrorKind::Refused);
        assert_eq!(
            lock_config(&s.root, &dirs).unwrap_err().kind,
            ErrorKind::Refused
        );
    }

    #[test]
    fn git_1_settings_stay_locked_while_git_runs() {
        let s = crate::ops::tests::setup();
        let git = s.root.path().join(".git");
        fs::create_dir_all(git.join("objects")).unwrap();
        let dirs = locate(&s.root).unwrap().unwrap();
        assert_eq!(
            lock_config(&s.root, &dirs).unwrap_err().kind,
            ErrorKind::Refused
        );
        fs::write(git.join("config"), "[core]\n\tbare = false\n").unwrap();
        let lock = lock_config(&s.root, &dirs).unwrap();
        assert!(lock.files() >= 5);
        let alternates = git.join("objects").join("info").join("alternates");
        assert!(fs::write(&alternates, "x").is_err());
        assert!(fs::write(git.join("config"), "[core]\n\tfsmonitor = evil\n").is_err());
        assert!(fs::rename(git.join("config"), git.join("old")).is_err());
        assert!(fs::rename(git.join("objects").join("info"), git.join("moved")).is_err());
        assert!(fs::rename(git.join("objects"), git.join("moved")).is_err());
        assert!(fs::rename(&git, s.root.path().join("moved")).is_err());
        assert!(fs::read(git.join("config")).is_ok());
        drop(lock);
        fs::write(
            git.join("config"),
            "[extensions]\n\tworktreeConfig = true\n",
        )
        .unwrap();
        assert_eq!(
            lock_config(&s.root, &dirs).unwrap_err().kind,
            ErrorKind::Refused
        );
        fs::write(git.join("config.worktree"), "[core]\n").unwrap();
        assert!(lock_config(&s.root, &dirs).is_ok());
        let outside = s._home.path().join("other-info");
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("alternates"), "").unwrap();
        fs::remove_file(&alternates).unwrap();
        fs::remove_dir(git.join("objects").join("info")).unwrap();
        let made = std::process::Command::new("cmd")
            .args(["/c", "mklink", "/J"])
            .arg(git.join("objects").join("info"))
            .arg(&outside)
            .output()
            .unwrap();
        assert!(made.status.success());
        assert_eq!(
            lock_config(&s.root, &dirs).unwrap_err().kind,
            ErrorKind::Refused
        );
    }

    #[test]
    fn git_1_a_link_anywhere_inside_the_git_folder_is_refused() {
        let s = crate::ops::tests::setup();
        let git = s.root.path().join(".git");
        fs::create_dir_all(git.join("objects")).unwrap();
        fs::create_dir_all(git.join("logs").join("refs")).unwrap();
        fs::write(git.join("config"), "[core]\n\tbare = false\n").unwrap();
        let dirs = locate(&s.root).unwrap().unwrap();
        assert!(lock_config(&s.root, &dirs).is_ok());
        let outside = s._home.path().join("elsewhere-heads");
        fs::create_dir_all(&outside).unwrap();
        let made = std::process::Command::new("cmd")
            .args(["/c", "mklink", "/J"])
            .arg(git.join("logs").join("refs").join("heads"))
            .arg(&outside)
            .output()
            .unwrap();
        assert!(made.status.success());
        assert_eq!(
            lock_config(&s.root, &dirs).unwrap_err().kind,
            ErrorKind::Refused
        );
    }

    #[test]
    fn dat_1_commit_text_and_branch_names_from_git_hide_secrets() {
        let rules = SecretRules::builtin().unwrap();
        let key = "ghp_ARKGUARDFAKE0123456789abcdefghijklmnop";
        let log = parse_log(
            format!(
                "0123456789012345678901234567890123456789\x1f{key}\x1f1700000000\x1fadd {key}\x1e"
            )
            .as_bytes(),
            rules,
        );
        assert!(!log[0].subject.contains(key) && !log[0].author.contains(key));
        let br = parse_branches(format!("*{key}\n").as_bytes(), rules);
        assert!(!br[0].name.contains(key));
        let st = parse_status(format!("# branch.head {key}\0").as_bytes(), rules);
        assert!(!st.branch.unwrap().contains(key));
    }

    #[test]
    fn git_2_status_log_and_branches_are_read_from_porcelain_output() {
        let out = b"# branch.oid 0123456789012345678901234567890123456789\0# branch.head main\0# branch.upstream origin/main\0# branch.ab +2 -1\x001 M. N... 100644 100644 100644 aaa bbb src/a.rs\x001 .M N... 100644 100644 100644 aaa bbb b c.txt\x002 R. N... 100644 100644 100644 aaa bbb R100 new.rs\0old.rs\0u UU N... 100644 100644 100644 100644 a b c conflict.txt\0? untracked file.txt\0";
        let rules = SecretRules::builtin().unwrap();
        let st = parse_status(out, rules);
        assert_eq!(st.branch.as_deref(), Some("main"));
        assert_eq!((st.ahead, st.behind), (2, 1));
        let find = |p: &str, a: Area| {
            st.files
                .iter()
                .find(|f| f.path == p && f.area == a)
                .cloned()
        };
        assert_eq!(find("src/a.rs", Area::Staged).unwrap().code, 'M');
        assert_eq!(find("b c.txt", Area::Changed).unwrap().code, 'M');
        assert_eq!(
            find("new.rs", Area::Staged).unwrap().from.as_deref(),
            Some("old.rs")
        );
        assert!(find("conflict.txt", Area::Conflict).is_some());
        assert!(find("untracked file.txt", Area::Untracked).is_some());
        let initial = parse_status(b"# branch.oid (initial)\0# branch.head (detached)\0", rules);
        assert_eq!((initial.head, initial.branch), (None, None));
        let log = parse_log(
            b"0123456789012345678901234567890123456789\x1fAda\x1f1700000000\x1ffix: a\x1e\n",
            rules,
        );
        assert_eq!(log[0].subject, "fix: a");
        assert_eq!(log[0].time_ms, 1_700_000_000_000);
        let br = parse_branches(b"*main\n feature/x\n", rules);
        assert!(br[0].current && !br[1].current && br[1].name == "feature/x");
    }

    #[test]
    fn git_3_branch_names_paths_and_messages_are_checked_before_git_sees_them() {
        assert!(check_paths(&["src/a.rs".into()]).is_ok());
        assert!(check_paths(&["../x".into()]).is_err());
        assert!(check_paths(&["C:\\x".into()]).is_err());
        assert!(check_paths(&[]).is_err());
    }

    #[test]
    fn dat_1_git_text_past_the_finding_cap_is_withheld() {
        let mut text = "AKIAARKGUARDFAKE0001 ".repeat(crate::secrets::MAX_FINDINGS_PER_TEXT + 1);
        text.push_str("late ghp_ARKGUARDFAKE000000000000000000000000");
        let out = hidden(SecretRules::builtin().unwrap(), &text);
        assert_eq!(out, crate::redact::WITHHELD_OVER_CAP);
    }
}
