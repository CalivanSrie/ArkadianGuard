use crate::digest::sha256_hex;
use crate::languages::{self, Language};
use crate::logs::AuditRecord;
use crate::ops::{Env, ErrorKind, OpError};
use crate::paths::{SafePath, SpecialEntry, WorkspaceRoot, special_entry};
use crate::secrets::SecretRules;
use crate::text::{Decoded, Encoding, decode, encode, is_hidden_char};
use crate::view::{TextLines, ViewLimits, file_lines};
use crate::workspace::{ReadError, read_file_bounded};
use serde::Serialize;
use std::path::PathBuf;

pub const MAX_ENTRIES: usize = 5_000;
pub const MAX_OPEN_BYTES: u64 = 5 * 1024 * 1024;
const MAX_READ: usize = 50_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum EntryKind {
    Folder,
    File,
    Link,
    Placeholder,
    Other,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Mark {
    Plain,
    Private,
    Dependency,
    Sensitive,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Entry {
    pub name: String,
    pub path: String,
    pub kind: EntryKind,
    pub mark: Mark,
    pub size: Option<u64>,
    pub modified_ms: Option<u64>,
    pub language: Option<Language>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Listing {
    pub path: String,
    pub entries: Vec<Entry>,
    pub total: usize,
    pub truncated: bool,
    pub unreadable: usize,
}

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum Body {
    Text {
        encoding: Encoding,
        lines: TextLines,
    },
    Binary,
    InvalidEncoding,
    TooLarge {
        max: u64,
    },
    Sensitive,
    Private,
    Link,
}

#[derive(Debug, Clone, Serialize)]
pub struct Opened {
    pub path: String,
    pub name: String,
    pub size: Option<u64>,
    pub modified_ms: Option<u64>,
    pub language: Option<Language>,
    pub sha256: Option<String>,
    pub raw: Option<String>,
    pub not_editable: Option<String>,
    pub body: Body,
}

#[derive(Debug, Clone, Serialize)]
pub struct Saved {
    pub path: String,
    pub sha256: String,
    pub bytes: usize,
    pub changed: bool,
    pub point: Option<crate::local_history::Point>,
    pub warnings: Vec<String>,
}

fn err(kind: ErrorKind, message: impl Into<String>) -> OpError {
    OpError::new(kind, message.into())
}

fn lower_set(names: &[String]) -> Vec<String> {
    names.iter().map(|n| n.to_ascii_lowercase()).collect()
}

pub(crate) fn is_private(rules: &SecretRules, name: &str) -> bool {
    lower_set(rules.secret_dirs()).contains(&name.to_ascii_lowercase())
}

pub(crate) fn is_dependency(rules: &SecretRules, name: &str) -> bool {
    lower_set(rules.dependency_dirs()).contains(&name.to_ascii_lowercase())
}

fn modified_ms(meta: &std::fs::Metadata) -> Option<u64> {
    let t = meta.modified().ok()?;
    let ms = t.duration_since(std::time::UNIX_EPOCH).ok()?.as_millis();
    u64::try_from(ms).ok()
}

pub(crate) fn walk_parents(root: &WorkspaceRoot, parts: &[&str]) -> Result<PathBuf, OpError> {
    let mut current = root.path().to_path_buf();
    for part in parts {
        current.push(part);
        let meta = std::fs::symlink_metadata(&current).map_err(|e| {
            err(
                ErrorKind::NotFound,
                format!("{part} cannot be opened ({e})"),
            )
        })?;
        if special_entry(&meta).is_some() || !meta.is_dir() {
            return Err(err(
                ErrorKind::Refused,
                format!("{part} is not a real folder (it may be a link), so it is not opened"),
            ));
        }
    }
    Ok(current)
}

pub(crate) fn short_name(part: &str) -> bool {
    part.char_indices()
        .any(|(i, ch)| ch == '~' && part[i + 1..].starts_with(|n: char| n.is_ascii_digit()))
}

pub(crate) fn parse(path: &str) -> Result<SafePath, OpError> {
    let safe = SafePath::parse(path)
        .map_err(|e| err(ErrorKind::Input, format!("not a path in the project ({e})")))?;
    if safe.as_str().split('/').any(short_name) {
        return Err(err(
            ErrorKind::Refused,
            "a short (8.3) name is not opened — use the full name shown in the Explorer",
        ));
    }
    Ok(safe)
}

pub fn content_withheld(rules: &SecretRules, path: &SafePath) -> bool {
    let parts: Vec<&str> = path.as_str().split('/').collect();
    parts.iter().any(|p| short_name(p) || is_private(rules, p))
        || rules
            .classify_name(parts.last().copied().unwrap_or_default())
            .is_some()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WorktreeFile {
    Bytes(Vec<u8>),
    Absent,
    Link,
}

pub fn read_worktree(
    root: &WorkspaceRoot,
    path: &SafePath,
    max_bytes: u64,
) -> Result<WorktreeFile, OpError> {
    let parts: Vec<&str> = path.as_str().split('/').collect();
    match walk_parents(root, &parts[..parts.len().saturating_sub(1)]) {
        Ok(_) => {}
        Err(e) if e.kind == ErrorKind::NotFound => return Ok(WorktreeFile::Absent),
        Err(_) => return Ok(WorktreeFile::Link),
    }
    match std::fs::symlink_metadata(path.to_fs_path(root)) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(WorktreeFile::Absent),
        Err(e) => {
            return Err(err(ErrorKind::Storage, format!("{}: {e}", path.as_str())));
        }
        Ok(meta) if special_entry(&meta).is_some() => return Ok(WorktreeFile::Link),
        Ok(_) => {}
    }
    match read_file_bounded(root, path, max_bytes) {
        Ok(bytes) => Ok(WorktreeFile::Bytes(bytes)),
        Err(ReadError::Special { .. }) => Ok(WorktreeFile::Link),
        Err(ReadError::NotAFile) => Ok(WorktreeFile::Absent),
        Err(ReadError::TooLarge { max, .. }) => Err(err(
            ErrorKind::Input,
            format!("{} is larger than {max} bytes", path.as_str()),
        )),
        Err(ReadError::Io { detail }) => Err(err(
            ErrorKind::Storage,
            format!("{}: {detail}", path.as_str()),
        )),
    }
}

pub fn list(root: &WorkspaceRoot, rules: &SecretRules, dir: &str) -> Result<Listing, OpError> {
    let (prefix, parts) = if dir.is_empty() {
        (String::new(), Vec::new())
    } else {
        let safe = parse(dir)?;
        let parts: Vec<String> = safe.as_str().split('/').map(str::to_owned).collect();
        (format!("{}/", safe.as_str()), parts)
    };
    if parts.iter().any(|p| is_private(rules, p)) {
        return Err(err(
            ErrorKind::Refused,
            "this folder holds private data (for example Git or SSH settings), so its content is not shown",
        ));
    }
    let refs: Vec<&str> = parts.iter().map(String::as_str).collect();
    let folder = walk_parents(root, &refs)?;
    let reader = std::fs::read_dir(&folder)
        .map_err(|e| err(ErrorKind::Storage, format!("{}: {e}", folder.display())))?;
    let mut entries = Vec::new();
    let mut unreadable = 0;
    let mut cut = false;
    for item in reader {
        if entries.len() + unreadable >= MAX_READ {
            cut = true;
            break;
        }
        let Ok(item) = item else {
            unreadable += 1;
            continue;
        };
        let Some(name) = item.file_name().to_str().map(str::to_owned) else {
            unreadable += 1;
            continue;
        };
        let Ok(meta) = std::fs::symlink_metadata(item.path()) else {
            unreadable += 1;
            continue;
        };
        let kind = match special_entry(&meta) {
            Some(SpecialEntry::CloudPlaceholder) => EntryKind::Placeholder,
            Some(_) => EntryKind::Link,
            None if meta.is_dir() => EntryKind::Folder,
            None if meta.is_file() => EntryKind::File,
            None => EntryKind::Other,
        };
        let mark = match kind {
            EntryKind::Folder if is_private(rules, &name) => Mark::Private,
            EntryKind::Folder if is_dependency(rules, &name) => Mark::Dependency,
            EntryKind::File if rules.classify_name(&name).is_some() => Mark::Sensitive,
            _ => Mark::Plain,
        };
        let language = (kind == EntryKind::File)
            .then(|| languages::of(&name))
            .flatten();
        entries.push(Entry {
            path: format!("{prefix}{name}"),
            name,
            kind,
            mark,
            size: (kind == EntryKind::File).then_some(meta.len()),
            modified_ms: modified_ms(&meta),
            language,
        });
    }
    entries.sort_by(|a, b| {
        (a.kind != EntryKind::Folder)
            .cmp(&(b.kind != EntryKind::Folder))
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
            .then_with(|| a.name.cmp(&b.name))
    });
    let total = entries.len();
    let truncated = cut || total > MAX_ENTRIES;
    entries.truncate(MAX_ENTRIES);
    Ok(Listing {
        path: dir.to_owned(),
        entries,
        total,
        truncated,
        unreadable,
    })
}

pub fn open(root: &WorkspaceRoot, rules: &SecretRules, path: &str) -> Result<Opened, OpError> {
    let safe = parse(path)?;
    let parts: Vec<&str> = safe.as_str().split('/').collect();
    let name = parts.last().copied().unwrap_or_default().to_owned();
    let opened = |size, modified_ms, body| Opened {
        path: safe.as_str().to_owned(),
        name: name.clone(),
        size,
        modified_ms,
        language: languages::of(&name),
        sha256: None,
        raw: None,
        not_editable: Some("this file cannot be edited here".to_owned()),
        body,
    };
    if parts.iter().any(|p| is_private(rules, p)) {
        return Ok(opened(None, None, Body::Private));
    }
    walk_parents(root, &parts[..parts.len().saturating_sub(1)])?;
    let full = safe.to_fs_path(root);
    let meta = std::fs::symlink_metadata(&full)
        .map_err(|e| err(ErrorKind::NotFound, format!("{}: {e}", safe.as_str())))?;
    let (size, modified) = (Some(meta.len()), modified_ms(&meta));
    if special_entry(&meta).is_some() {
        return Ok(opened(None, modified, Body::Link));
    }
    if !meta.is_file() {
        return Err(err(
            ErrorKind::Input,
            format!("{} is not a file", safe.as_str()),
        ));
    }
    if rules.classify_name(&name).is_some() {
        return Ok(opened(size, modified, Body::Sensitive));
    }
    let bytes = match read_file_bounded(root, &safe, MAX_OPEN_BYTES) {
        Ok(b) => b,
        Err(ReadError::TooLarge { .. }) => {
            return Ok(opened(
                size,
                modified,
                Body::TooLarge {
                    max: MAX_OPEN_BYTES,
                },
            ));
        }
        Err(ReadError::Special { .. }) => return Ok(opened(None, modified, Body::Link)),
        Err(ReadError::NotAFile) => {
            return Err(err(
                ErrorKind::Input,
                format!("{} is not a file", safe.as_str()),
            ));
        }
        Err(ReadError::Io { detail }) => {
            return Err(err(
                ErrorKind::Storage,
                format!("{}: {detail}", safe.as_str()),
            ));
        }
    };
    let sha256 = sha256_hex(&bytes);
    let (body, raw, not_editable) = match decode(&bytes) {
        Decoded::Text { text, encoding } => {
            let lines = file_lines(&text, rules, ViewLimits::default());
            let why = edit_block(&text, &lines);
            let raw = why.is_none().then_some(text);
            (Body::Text { encoding, lines }, raw, why)
        }
        Decoded::Binary => (Body::Binary, None, Some("binary file".to_owned())),
        Decoded::InvalidEncoding => (
            Body::InvalidEncoding,
            None,
            Some("unknown text encoding".to_owned()),
        ),
    };
    let mut out = opened(Some(bytes.len() as u64), modified, body);
    out.sha256 = Some(sha256);
    out.raw = raw;
    out.not_editable = not_editable;
    Ok(out)
}

fn has_hidden_chars(text: &str) -> bool {
    text.chars()
        .any(|c| is_hidden_char(c) || (c.is_control() && !matches!(c, '\t' | '\r' | '\n')))
}

fn mixed_line_ends(text: &str) -> bool {
    let crlf = text.matches("\r\n").count();
    crlf > 0 && (text.matches('\n').count() != crlf || text.matches('\r').count() != crlf)
}

fn edit_block(text: &str, lines: &TextLines) -> Option<String> {
    if lines.withheld || lines.secrets > 0 {
        return Some("this file holds secret values, which are hidden on screen — edit it in your own editor".to_owned());
    }
    if lines.truncated || lines.lines.iter().any(|l| l.truncated) {
        return Some("this file is too long to edit here".to_owned());
    }
    if has_hidden_chars(text) {
        return Some(
            "this file holds hidden or direction-changing characters — edit it in your own editor"
                .to_owned(),
        );
    }
    if mixed_line_ends(text) {
        return Some(
            "this file mixes Windows and Unix line ends, which saving here would change — edit it in your own editor"
                .to_owned(),
        );
    }
    None
}

pub fn save(
    env: &Env,
    root: &WorkspaceRoot,
    rules: &SecretRules,
    path: &str,
    base_sha256: &str,
    text: &str,
) -> Result<Saved, OpError> {
    let current = open(root, rules, path)?;
    let Some(base) = current.sha256.as_deref() else {
        return Err(err(
            ErrorKind::Refused,
            current.not_editable.unwrap_or_default(),
        ));
    };
    let (Some(old), Body::Text { encoding, .. }) = (current.raw.as_deref(), &current.body) else {
        return Err(err(
            ErrorKind::Refused,
            current.not_editable.unwrap_or_default(),
        ));
    };
    if base != base_sha256 {
        return Err(err(
            ErrorKind::Changed,
            "the file changed on disk after you opened it — open it again before saving",
        ));
    }
    if has_hidden_chars(text) {
        return Err(err(
            ErrorKind::Input,
            "the new text holds hidden or direction-changing characters — nothing was written",
        ));
    }
    let crlf = old.matches("\r\n").count() * 2 > old.matches('\n').count();
    let plain = text.replace("\r\n", "\n");
    let wanted = if crlf {
        plain.replace('\n', "\r\n")
    } else {
        plain
    };
    let bytes = encode(&wanted, *encoding);
    if bytes.len() as u64 > MAX_OPEN_BYTES {
        return Err(err(
            ErrorKind::Input,
            format!("the new text is larger than {MAX_OPEN_BYTES} bytes"),
        ));
    }
    let sha256 = sha256_hex(&bytes);
    if sha256 == base {
        return Ok(Saved {
            path: current.path,
            sha256,
            bytes: bytes.len(),
            changed: false,
            point: None,
            warnings: Vec::new(),
        });
    }
    let safe = parse(path)?;
    let point = crate::local_history::checkpoint(
        env,
        root,
        &crate::local_history::Reason::BeforeEdit {
            path: safe.as_str().to_owned(),
        },
    )?;
    let still = read_file_bounded(root, &safe, MAX_OPEN_BYTES)
        .map(|b| sha256_hex(&b))
        .unwrap_or_default();
    if still != base {
        return Err(err(
            ErrorKind::Changed,
            "the file changed on disk while saving — nothing was written; open it again",
        ));
    }
    crate::snapshot::write_workspace_file(root, &safe, &bytes)
        .and_then(|()| crate::snapshot::verify_written(root, &safe, &sha256))
        .map_err(|e| err(ErrorKind::Storage, format!("{}: {e}", safe.as_str())))?;
    let mut warnings = Vec::new();
    if !rules.scan_text(&wanted).findings.is_empty() {
        warnings.push("the saved text holds a value that looks like a secret — the file is now shown with that value hidden and cannot be edited here".to_owned());
    }
    env.audit(
        AuditRecord {
            action: "file-edit".to_owned(),
            target: Some(safe.as_str().to_owned()),
            input_hash: Some(sha256.clone()),
            result: "saved".to_owned(),
            detail: Some(format!("before={base}")),
            ..AuditRecord::default()
        },
        &mut warnings,
    );
    Ok(Saved {
        path: safe.as_str().to_owned(),
        sha256,
        bytes: bytes.len(),
        changed: true,
        point,
        warnings,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn rules() -> &'static SecretRules {
        SecretRules::builtin().unwrap()
    }

    fn text(o: &Opened) -> String {
        let Body::Text { lines, .. } = &o.body else {
            panic!("not text: {o:?}");
        };
        lines
            .lines
            .iter()
            .map(|l| {
                l.segments
                    .iter()
                    .map(|s| match s {
                        crate::view::Segment::Text { text } => text.clone(),
                        crate::view::Segment::Secret { prefix, chars, .. } => {
                            format!("[{prefix}*{chars}]")
                        }
                        crate::view::Segment::Hidden { code } => format!("<{code}>"),
                    })
                    .collect::<String>()
            })
            .collect::<Vec<_>>()
            .join("\n")
    }

    #[test]
    fn exp_1_the_tree_lists_one_folder_with_details_and_marks_private_dependency_and_sensitive() {
        let s = crate::ops::tests::setup();
        let r = s.root.path();
        fs::create_dir_all(r.join(".git")).unwrap();
        fs::create_dir_all(r.join("node_modules").join("x")).unwrap();
        fs::create_dir_all(r.join("src")).unwrap();
        fs::write(r.join(".env"), "A=1\n").unwrap();
        fs::write(r.join("src").join("a.rs"), "fn a() {}\n").unwrap();
        let top = list(&s.root, rules(), "").unwrap();
        let find = |l: &Listing, n: &str| l.entries.iter().find(|e| e.name == n).cloned().unwrap();
        assert_eq!(find(&top, ".git").mark, Mark::Private);
        assert_eq!(find(&top, "node_modules").mark, Mark::Dependency);
        assert_eq!(find(&top, ".env").mark, Mark::Sensitive);
        assert_eq!(find(&top, ".env").size, Some(4));
        assert!(find(&top, "src").modified_ms.is_some());
        let first_file = top
            .entries
            .iter()
            .position(|e| e.kind != EntryKind::Folder)
            .unwrap();
        assert!(
            top.entries[first_file..]
                .iter()
                .all(|e| e.kind != EntryKind::Folder)
        );
        let src = list(&s.root, rules(), "src").unwrap();
        assert_eq!(src.entries[0].path, "src/a.rs");
        assert_eq!(
            list(&s.root, rules(), ".git").unwrap_err().kind,
            ErrorKind::Refused
        );
        assert_eq!(
            list(&s.root, rules(), ".GIT/hooks").unwrap_err().kind,
            ErrorKind::Refused
        );
        assert_eq!(
            list(&s.root, rules(), "../x").unwrap_err().kind,
            ErrorKind::Input
        );
        assert_eq!(
            list(&s.root, rules(), "C:\\Windows").unwrap_err().kind,
            ErrorKind::Input
        );
        for short in ["GIT~1", "GIT~1/hooks", "src/NODE_M~1"] {
            assert_eq!(
                list(&s.root, rules(), short).unwrap_err().kind,
                ErrorKind::Refused,
                "{short}"
            );
        }
    }

    #[test]
    fn exp_2_a_file_opens_read_only_with_secrets_hidden_and_sensitive_or_private_files_are_not_shown()
     {
        let s = crate::ops::tests::setup();
        let r = s.root.path();
        let key = "ghp_ARKGUARDFAKE0123456789abcdefghijklmnop";
        fs::write(
            r.join("config.py"),
            format!("TOKEN = \"{key}\"\nx = 1\u{202e}\n"),
        )
        .unwrap();
        let before = fs::read(r.join("config.py")).unwrap();
        let o = open(&s.root, rules(), "config.py").unwrap();
        let shown = text(&o);
        assert!(!shown.contains("ARKGUARDFAKE0123"), "{shown}");
        assert!(shown.contains("<U+202E>"), "{shown}");
        assert_eq!(fs::read(r.join("config.py")).unwrap(), before);
        fs::write(r.join(".env"), format!("T={key}\n")).unwrap();
        assert!(matches!(
            open(&s.root, rules(), ".env").unwrap().body,
            Body::Sensitive
        ));
        fs::create_dir_all(r.join(".git")).unwrap();
        fs::write(r.join(".git").join("config"), "x").unwrap();
        assert!(matches!(
            open(&s.root, rules(), ".git/config").unwrap().body,
            Body::Private
        ));
        fs::write(r.join("bin.dat"), [0u8, 1, 2, 0, 255]).unwrap();
        assert!(matches!(
            open(&s.root, rules(), "bin.dat").unwrap().body,
            Body::Binary
        ));
        assert_eq!(
            open(&s.root, rules(), "missing.txt").unwrap_err().kind,
            ErrorKind::NotFound
        );
        for short in ["ENV~1.PRO", "GIT~1/config", "src/APP~1.PY"] {
            assert_eq!(
                open(&s.root, rules(), short).unwrap_err().kind,
                ErrorKind::Refused,
                "{short}"
            );
        }
        assert_eq!(
            open(&s.root, rules(), "..\\x").unwrap_err().kind,
            ErrorKind::Input
        );
        let big = vec![b'a'; (MAX_OPEN_BYTES + 1) as usize];
        fs::write(r.join("big.txt"), big).unwrap();
        assert!(matches!(
            open(&s.root, rules(), "big.txt").unwrap().body,
            Body::TooLarge { .. }
        ));
    }

    #[cfg(windows)]
    #[test]
    fn exp_3_links_and_junctions_are_shown_but_never_followed() {
        let s = crate::ops::tests::setup();
        let r = s.root.path();
        let outside = tempfile::tempdir().unwrap();
        fs::write(outside.path().join("secret.txt"), "outside\n").unwrap();
        let link = r.join("jump");
        let made = std::process::Command::new("cmd")
            .args(["/c", "mklink", "/J"])
            .arg(&link)
            .arg(outside.path())
            .output()
            .unwrap();
        assert!(
            made.status.success(),
            "{}",
            String::from_utf8_lossy(&made.stderr)
        );
        let top = list(&s.root, rules(), "").unwrap();
        let jump = top.entries.iter().find(|e| e.name == "jump").unwrap();
        assert_eq!(jump.kind, EntryKind::Link);
        assert_eq!(
            list(&s.root, rules(), "jump").unwrap_err().kind,
            ErrorKind::Refused
        );
        assert_eq!(
            open(&s.root, rules(), "jump/secret.txt").unwrap_err().kind,
            ErrorKind::Refused
        );
        assert!(matches!(
            open(&s.root, rules(), "jump").unwrap().body,
            Body::Link
        ));
    }

    #[test]
    fn exp_4_a_file_without_secrets_is_saved_only_from_the_version_that_was_opened() {
        let s = crate::ops::tests::setup();
        let r = s.root.path();
        fs::write(r.join("app.py"), "a = 1\r\nb = 2\r\n").unwrap();
        let o = open(&s.root, rules(), "app.py").unwrap();
        assert_eq!(o.language.unwrap().name, "Python");
        assert_eq!(o.raw.as_deref(), Some("a = 1\r\nb = 2\r\n"));
        let base = o.sha256.clone().unwrap();
        let same = save(&s.env, &s.root, rules(), "app.py", &base, "a = 1\nb = 2\n").unwrap();
        assert!(!same.changed);
        assert_eq!(
            save(&s.env, &s.root, rules(), "app.py", &"0".repeat(64), "x\n")
                .unwrap_err()
                .kind,
            ErrorKind::Changed
        );
        crate::local_history::set_enabled(&s.env, &s.root, true).unwrap();
        let saved = save(&s.env, &s.root, rules(), "app.py", &base, "a = 10\nb = 2\n").unwrap();
        assert!(saved.changed);
        assert_eq!(
            fs::read_to_string(r.join("app.py")).unwrap(),
            "a = 10\r\nb = 2\r\n"
        );
        assert_eq!(saved.point.unwrap().subject, "Before editing app.py");
        assert_eq!(
            save(&s.env, &s.root, rules(), "app.py", &base, "again\n")
                .unwrap_err()
                .kind,
            ErrorKind::Changed,
            "the old base no longer matches"
        );
        let key = "ghp_ARKGUARDFAKE0123456789abcdefghijklmnop";
        let warned = save(
            &s.env,
            &s.root,
            rules(),
            "app.py",
            &saved.sha256,
            &format!("T = \"{key}\"\n"),
        )
        .unwrap();
        assert!(!warned.warnings.is_empty());
        let locked = open(&s.root, rules(), "app.py").unwrap();
        assert!(locked.raw.is_none() && locked.not_editable.is_some());
        assert_eq!(
            save(&s.env, &s.root, rules(), "app.py", &warned.sha256, "x\n")
                .unwrap_err()
                .kind,
            ErrorKind::Refused
        );
    }

    #[test]
    fn exp_4_sensitive_private_hidden_character_and_short_name_files_are_never_saved() {
        let s = crate::ops::tests::setup();
        let r = s.root.path();
        fs::write(r.join(".env"), "A=1\n").unwrap();
        fs::create_dir_all(r.join(".git")).unwrap();
        fs::write(r.join(".git").join("config"), "x\n").unwrap();
        fs::write(r.join("bidi.js"), "let a = 1;\u{202e}\n").unwrap();
        let any = "0".repeat(64);
        for path in [".env", ".git/config", "bidi.js"] {
            assert_eq!(
                save(&s.env, &s.root, rules(), path, &any, "x\n")
                    .unwrap_err()
                    .kind,
                ErrorKind::Refused,
                "{path}"
            );
        }
        let bidi = open(&s.root, rules(), "bidi.js").unwrap();
        assert_eq!(
            save(
                &s.env,
                &s.root,
                rules(),
                "bidi.js",
                &bidi.sha256.unwrap(),
                "x\n"
            )
            .unwrap_err()
            .kind,
            ErrorKind::Refused
        );
        assert_eq!(
            save(&s.env, &s.root, rules(), "APP~1.PY", &any, "x\n")
                .unwrap_err()
                .kind,
            ErrorKind::Refused
        );
        assert_eq!(fs::read_to_string(r.join(".env")).unwrap(), "A=1\n");
    }

    #[test]
    fn exp_4_mixed_line_end_files_are_read_only() {
        let s = crate::ops::tests::setup();
        let r = s.root.path();
        fs::write(r.join("mixed.txt"), "a\r\nb\nc\r\n").unwrap();
        let o = open(&s.root, rules(), "mixed.txt").unwrap();
        assert!(o.raw.is_none());
        assert!(o.not_editable.unwrap().contains("line ends"));
        let base = o.sha256.unwrap();
        assert_eq!(
            save(&s.env, &s.root, rules(), "mixed.txt", &base, "a\nb\nc\n")
                .unwrap_err()
                .kind,
            ErrorKind::Refused
        );
        assert_eq!(fs::read(r.join("mixed.txt")).unwrap(), b"a\r\nb\nc\r\n");
        fs::write(r.join("unix.txt"), "a\nb\n").unwrap();
        assert!(open(&s.root, rules(), "unix.txt").unwrap().raw.is_some());
    }

    #[test]
    fn exp_4_save_refuses_hidden_characters_in_the_new_text() {
        let s = crate::ops::tests::setup();
        let r = s.root.path();
        fs::write(r.join("plain.py"), "a = 1\n").unwrap();
        let base = open(&s.root, rules(), "plain.py").unwrap().sha256.unwrap();
        for bad in ["a = 1\u{202E}2\n", "a = \u{200B}1\n", "a = 1\u{7}\n"] {
            assert_eq!(
                save(&s.env, &s.root, rules(), "plain.py", &base, bad)
                    .unwrap_err()
                    .kind,
                ErrorKind::Input,
                "{bad:?}"
            );
        }
        assert_eq!(fs::read_to_string(r.join("plain.py")).unwrap(), "a = 1\n");
        assert!(
            save(&s.env, &s.root, rules(), "plain.py", &base, "a = 2\n")
                .unwrap()
                .changed
        );
    }
}
