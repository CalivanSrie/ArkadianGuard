use crate::digest::{sha256_hex, sha256_hex_parts};
use crate::paths::SafePath;
#[cfg(feature = "disk")]
use crate::paths::WorkspaceRoot;
#[cfg(feature = "disk")]
use crate::secrets::SecretRules;
#[cfg(feature = "disk")]
use crate::snapshot::{ExcludeReason, SnapshotError, SnapshotLimits, SnapshotStore, read_current};
use crate::text::{Decoded, decode, line_body, split_lines};
#[cfg(feature = "disk")]
use crate::workspace::{ReadError, read_file_bounded};
use serde::Serialize;
use similar::{ChangeTag, TextDiff};
#[cfg(feature = "disk")]
use std::collections::BTreeMap;
use std::collections::HashSet;

pub(crate) const TRUNCATED_MARK: &str = "patch was cut off";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct PatchLimits {
    pub max_patch_bytes: usize,
    pub max_files: usize,
    pub max_file_bytes: u64,
}

impl Default for PatchLimits {
    fn default() -> Self {
        PatchLimits {
            max_patch_bytes: 10 * 1024 * 1024,
            max_files: 500,
            max_file_bytes: 2 * 1024 * 1024,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum ChangeKind {
    Added,
    Modified,
    Deleted,
    Renamed { from: SafePath },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Content {
    Absent,
    Text(String),
    Binary { size: u64 },
    Unavailable { reason: String },
    Withheld { reason: String },
}

impl Content {
    pub fn text(&self) -> Option<&str> {
        match self {
            Content::Text(text) => Some(text),
            _ => None,
        }
    }

    fn fingerprint(&self) -> String {
        match self {
            Content::Absent => "absent".to_owned(),
            Content::Text(text) => sha256_hex(text.as_bytes()),
            Content::Binary { size } => format!("binary:{size}"),
            Content::Unavailable { .. } => "unavailable".to_owned(),
            Content::Withheld { .. } => "withheld".to_owned(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "status", rename_all = "kebab-case")]
pub enum ItemStatus {
    Extracted,
    PartiallyParsed { reasons: Vec<String> },
    Invalid { reasons: Vec<String> },
    Blocked { reasons: Vec<String> },
    SafeToReview,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Line {
    pub number: usize,
    pub text: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ChangeItem {
    pub path: SafePath,
    pub change: ChangeKind,
    pub status: ItemStatus,
    pub lines_added: usize,
    pub lines_removed: usize,
    #[serde(skip)]
    pub old: Content,
    #[serde(skip)]
    pub new: Content,
    #[serde(skip)]
    pub added: Vec<Line>,
    #[serde(skip)]
    pub removed: Vec<Line>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum ChangeSource {
    WorkspaceSinceSnapshot { snapshot_id: String },
    Patch { sha256: String },
    LocalHistory { point: String },
    Git { against: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct InvalidSection {
    pub line: usize,
    pub reason: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum NoteKind {
    Truncated,
    SensitiveNotTracked,
    NewSensitiveFile,
    Unchecked,
    NoDiff,
    OldContentWithheld,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Note {
    pub kind: NoteKind,
    pub path: Option<SafePath>,
    pub text: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ChangeSet {
    pub id: String,
    pub source: ChangeSource,
    pub items: Vec<ChangeItem>,
    pub invalid_sections: Vec<InvalidSection>,
    pub notes: Vec<Note>,
    pub incomplete: bool,
}

#[cfg(feature = "disk")]
#[derive(Clone, Copy)]
enum Seen<'a> {
    Sha(&'a str),
    Fingerprint(&'a str),
}

#[cfg(feature = "disk")]
impl Seen<'_> {
    fn key(self, store: &SnapshotStore) -> String {
        match self {
            Seen::Sha(hash) => store.fingerprint(hash),
            Seen::Fingerprint(fingerprint) => fingerprint.to_owned(),
        }
    }

    fn same(self, other: Seen<'_>, store: &SnapshotStore) -> bool {
        match (self, other) {
            (Seen::Sha(a), Seen::Sha(b)) | (Seen::Fingerprint(a), Seen::Fingerprint(b)) => a == b,
            _ => self.key(store) == other.key(store),
        }
    }

    fn old_content(self, store: &SnapshotStore) -> Content {
        match self {
            Seen::Sha(hash) => blob_content(store, hash),
            Seen::Fingerprint(_) => Content::Withheld {
                reason: "this file had secrets when the snapshot was taken, so its old content was not kept".to_owned(),
            },
        }
    }
}

#[cfg(feature = "disk")]
pub fn from_snapshot(
    store: &SnapshotStore,
    root: &WorkspaceRoot,
    rules: &SecretRules,
    snapshot_id: &str,
    limits: &SnapshotLimits,
) -> Result<ChangeSet, SnapshotError> {
    let manifest = store.load(snapshot_id)?;
    let current = read_current(root, rules, limits)?;
    let mut notes = Vec::new();
    let incomplete = manifest.truncated || current.truncated;
    if incomplete {
        notes.push(Note {
            kind: NoteKind::Truncated,
            path: None,
            text: "the workspace or snapshot walk was incomplete (over the limit) — some changes may not be visible".to_owned(),
        });
    }
    let known_then: HashSet<&str> = manifest
        .entries
        .iter()
        .map(|e| e.path.as_str())
        .chain(manifest.excluded.iter().map(|x| x.path.as_str()))
        .collect();
    let mut untracked_now: HashSet<&str> = HashSet::new();
    for x in &current.excluded {
        let (kind, why) = match x.reason {
            ExcludeReason::ContainsSecret { .. } => continue,
            ExcludeReason::Sensitive { .. } if !known_then.contains(x.path.as_str()) => (
                NoteKind::NewSensitiveFile,
                "sensitive-named file created after the snapshot — content not kept (DAT-1), so not checked, and rollback will not delete it",
            ),
            ExcludeReason::Sensitive { .. } => (
                NoteKind::SensitiveNotTracked,
                "sensitive file — content not kept, so we cannot tell whether it changed",
            ),
            _ => (
                NoteKind::Unchecked,
                "could not read/keep (too large or unreadable) — not checked",
            ),
        };
        untracked_now.insert(x.path.as_str());
        notes.push(Note {
            kind,
            path: SafePath::parse(&x.path).ok(),
            text: format!("{}: {why}", x.path),
        });
    }
    let untracked_then: BTreeMap<&str, &ExcludeReason> = manifest
        .excluded
        .iter()
        .filter(|x| !matches!(x.reason, ExcludeReason::ContainsSecret { .. }))
        .map(|x| (x.path.as_str(), &x.reason))
        .collect();
    let mut then: BTreeMap<&SafePath, Seen<'_>> = manifest
        .entries
        .iter()
        .map(|e| (&e.path, Seen::Sha(e.hash.as_str())))
        .collect();
    then.extend(
        manifest
            .withheld
            .iter()
            .map(|(path, fp)| (path, Seen::Fingerprint(fp.as_str()))),
    );
    let mut now: BTreeMap<&SafePath, Seen<'_>> = current
        .entries
        .iter()
        .map(|(path, (hash, _))| (path, Seen::Sha(hash.as_str())))
        .collect();
    now.extend(
        current
            .withheld
            .iter()
            .map(|(path, hash)| (path, Seen::Sha(hash.as_str()))),
    );

    let mut items = Vec::new();
    let mut deleted_by_key: BTreeMap<String, usize> = BTreeMap::new();
    for (&path, &was) in &then {
        match now.get(path) {
            Some(&is) if was.same(is, store) => {}
            Some(_) => {
                let new = disk_content(root, path, limits.per_file_max);
                items.push(build_item(
                    path.clone(),
                    ChangeKind::Modified,
                    was.old_content(store),
                    new,
                    Vec::new(),
                ));
            }
            None if untracked_now.contains(path.as_str()) => {}
            None => {
                deleted_by_key.insert(was.key(store), items.len());
                items.push(build_item(
                    path.clone(),
                    ChangeKind::Deleted,
                    was.old_content(store),
                    Content::Absent,
                    Vec::new(),
                ));
            }
        }
    }
    let mut renamed_from: HashSet<usize> = HashSet::new();
    for (&path, &is) in &now {
        if then.contains_key(path) {
            continue;
        }
        if let Some(reason) = untracked_then.get(path.as_str()) {
            notes.push(Note {
                kind: NoteKind::Unchecked,
                path: Some(path.clone()),
                text: format!(
                    "{path}: not kept when the snapshot was taken ({reason}) — unknown whether it changed · not checked"
                ),
            });
            continue;
        }
        let new = disk_content(root, path, limits.per_file_max);
        if let Some(&index) = deleted_by_key.get(&is.key(store))
            && renamed_from.insert(index)
        {
            let from = items[index].path.clone();
            let old = items[index].old.clone();
            items.push(build_item(
                path.clone(),
                ChangeKind::Renamed { from },
                old,
                new,
                Vec::new(),
            ));
            continue;
        }
        items.push(build_item(
            path.clone(),
            ChangeKind::Added,
            Content::Absent,
            new,
            Vec::new(),
        ));
    }
    let items: Vec<ChangeItem> = items
        .into_iter()
        .enumerate()
        .filter(|(i, _)| !renamed_from.contains(i))
        .map(|(_, item)| item)
        .collect();
    for item in &items {
        if !matches!(item.old, Content::Withheld { .. }) {
            continue;
        }
        let text = if item.change == ChangeKind::Deleted {
            format!(
                "{}: a file with secrets was deleted — the snapshot did not keep its content, so rollback cannot restore it",
                item.path
            )
        } else {
            format!(
                "{}: this file had secrets when the snapshot was taken, so its old content was not kept — no line-by-line comparison; the whole current content is checked instead (removed lines are not visible) · cannot be rolled back",
                item.path
            )
        };
        notes.push(Note {
            kind: NoteKind::OldContentWithheld,
            path: Some(item.path.clone()),
            text,
        });
    }
    Ok(finalize(
        ChangeSource::WorkspaceSinceSnapshot {
            snapshot_id: manifest.id,
        },
        items,
        Vec::new(),
        notes,
        incomplete,
    ))
}

pub fn bytes_content(bytes: Vec<u8>) -> Content {
    content_of(bytes)
}

pub fn from_contents(
    source: ChangeSource,
    items: Vec<(SafePath, ChangeKind, Content, Content)>,
    incomplete: bool,
) -> ChangeSet {
    let items = items
        .into_iter()
        .map(|(path, change, old, new)| build_item(path, change, old, new, Vec::new()))
        .collect();
    finalize(source, items, Vec::new(), Vec::new(), incomplete)
}

#[cfg(feature = "disk")]
fn blob_content(store: &SnapshotStore, hash: &str) -> Content {
    match store.read_verified_blob(hash) {
        Some(bytes) => content_of(bytes),
        None => Content::Unavailable {
            reason: "snapshot content does not match its hash (may have been tampered with)"
                .to_owned(),
        },
    }
}

#[cfg(feature = "disk")]
fn disk_content(root: &WorkspaceRoot, path: &SafePath, max: u64) -> Content {
    match read_file_bounded(root, path, max) {
        Ok(bytes) => content_of(bytes),
        Err(ReadError::TooLarge { size, max }) => Content::Unavailable {
            reason: format!("{size} bytes (over {max})"),
        },
        Err(err) => Content::Unavailable {
            reason: format!("unreadable: {err:?}"),
        },
    }
}

fn content_of(bytes: Vec<u8>) -> Content {
    match decode(&bytes) {
        Decoded::Text { text, .. } => Content::Text(text),
        Decoded::Binary => Content::Binary {
            size: u64::try_from(bytes.len()).unwrap_or(u64::MAX),
        },
        Decoded::InvalidEncoding => Content::Unavailable {
            reason: "encoding is not UTF-8/UTF-16 (never guessed)".to_owned(),
        },
    }
}

fn build_item(
    path: SafePath,
    change: ChangeKind,
    old: Content,
    new: Content,
    mut problems: Vec<String>,
) -> ChangeItem {
    for (side, content) in [("before the change", &old), ("after the change", &new)] {
        if let Content::Unavailable { reason } = content {
            problems.push(format!("content {side}: {reason}"));
        }
    }
    let (added, removed) = match (&old, &new) {
        (Content::Text(a), Content::Text(b)) => line_changes(a, b),
        (Content::Text(a), Content::Absent) => (Vec::new(), numbered(a)),
        (_, Content::Text(b)) => (numbered(b), Vec::new()),
        _ => (Vec::new(), Vec::new()),
    };
    let status = if problems.is_empty() {
        ItemStatus::Extracted
    } else {
        ItemStatus::PartiallyParsed { reasons: problems }
    };
    ChangeItem {
        path,
        change,
        status,
        lines_added: added.len(),
        lines_removed: removed.len(),
        old,
        new,
        added,
        removed,
    }
}

fn numbered(text: &str) -> Vec<Line> {
    split_lines(text)
        .into_iter()
        .enumerate()
        .map(|(i, l)| Line {
            number: i + 1,
            text: line_body(l).to_owned(),
        })
        .collect()
}

pub(crate) fn diff_lines<'a>(old: &[&'a str], new: &[&'a str]) -> TextDiff<'a, 'a, str> {
    TextDiff::configure().diff_slices(old, new)
}

fn line_changes(old: &str, new: &str) -> (Vec<Line>, Vec<Line>) {
    let (old_lines, new_lines) = (split_lines(old), split_lines(new));
    let diff = diff_lines(&old_lines, &new_lines);
    let mut added = Vec::new();
    let mut removed = Vec::new();
    for change in diff.iter_all_changes() {
        let text = line_body(change.value()).to_owned();
        match change.tag() {
            ChangeTag::Insert => {
                if let Some(i) = change.new_index() {
                    added.push(Line {
                        number: i + 1,
                        text,
                    });
                }
            }
            ChangeTag::Delete => {
                if let Some(i) = change.old_index() {
                    removed.push(Line {
                        number: i + 1,
                        text,
                    });
                }
            }
            ChangeTag::Equal => {}
        }
    }
    (added, removed)
}

fn finalize(
    source: ChangeSource,
    mut items: Vec<ChangeItem>,
    invalid_sections: Vec<InvalidSection>,
    notes: Vec<Note>,
    incomplete: bool,
) -> ChangeSet {
    items.sort_by(|a, b| a.path.cmp(&b.path));
    let mut seen = HashSet::new();
    for item in &mut items {
        if !seen.insert(item.path.key()) {
            item.status = ItemStatus::Invalid {
                reasons: vec!["the same file appears twice in the change set".to_owned()],
            };
        }
    }
    let source_tag = match &source {
        ChangeSource::WorkspaceSinceSnapshot { snapshot_id } => format!("ws:{snapshot_id}"),
        ChangeSource::Patch { sha256 } => format!("patch:{sha256}"),
        ChangeSource::LocalHistory { point } => format!("history:{point}"),
        ChangeSource::Git { against } => format!("git:{against}"),
    };
    let mut parts: Vec<String> = vec![source_tag];
    for item in &items {
        parts.push(format!(
            "{}|{:?}|{}",
            item.path,
            item.change,
            item.new.fingerprint()
        ));
    }
    let refs: Vec<&[u8]> = parts.iter().map(|p| p.as_bytes()).collect();
    ChangeSet {
        id: sha256_hex_parts(&refs)[..16].to_owned(),
        source,
        items,
        invalid_sections,
        notes,
        incomplete,
    }
}

#[cfg(feature = "disk")]
#[derive(Debug, Clone, PartialEq, Eq)]
enum HunkLine {
    Context(String),
    Remove(String),
    Add(String),
}

#[cfg(feature = "disk")]
#[derive(Debug, Clone, PartialEq, Eq)]
struct Hunk {
    old_start: usize,
    old_len: usize,
    lines: Vec<HunkLine>,
}

#[cfg(feature = "disk")]
#[derive(Debug, Clone, Default)]
struct FilePatch {
    line: usize,
    old_path: Option<String>,
    new_path: Option<String>,
    hunks: Vec<Hunk>,
    binary: bool,
    old_no_eol: bool,
    new_no_eol: bool,
    parse_error: Option<String>,
}

#[cfg(feature = "disk")]
#[derive(Debug, Default)]
struct GitHeader {
    line: usize,
    paths: Option<(String, String)>,
    rename_from: Option<String>,
    rename_to: Option<String>,
    new_file: bool,
    deleted: bool,
    binary: bool,
}

#[cfg(feature = "disk")]
pub fn from_patch(root: &WorkspaceRoot, patch: &str, limits: &PatchLimits) -> ChangeSet {
    let source = ChangeSource::Patch {
        sha256: sha256_hex(patch.as_bytes()),
    };
    if patch.len() > limits.max_patch_bytes {
        let reason = format!(
            "patch is {} bytes, over the limit of {}",
            patch.len(),
            limits.max_patch_bytes
        );
        return finalize(
            source,
            Vec::new(),
            vec![InvalidSection { line: 0, reason }],
            Vec::new(),
            true,
        );
    }
    let (mut files, mut invalid) = parse_patch(patch);
    let mut incomplete = false;
    if files.len() > limits.max_files {
        invalid.push(InvalidSection {
            line: files[limits.max_files].line,
            reason: format!(
                "{} files, over the limit of {} — files beyond it were not checked",
                files.len(),
                limits.max_files
            ),
        });
        files.truncate(limits.max_files);
        incomplete = true;
    }
    let mut notes = Vec::new();
    if files.is_empty() && invalid.is_empty() {
        notes.push(Note {
            kind: NoteKind::NoDiff,
            path: None,
            text: "no unified diff in the given text".to_owned(),
        });
    }
    let items = files
        .into_iter()
        .map(|fp| item_from_file_patch(root, fp, limits.max_file_bytes))
        .collect();
    finalize(source, items, invalid, notes, incomplete)
}

#[cfg(feature = "disk")]
fn item_from_file_patch(root: &WorkspaceRoot, fp: FilePatch, max_bytes: u64) -> ChangeItem {
    let mut invalid = Vec::new();
    let parse = |p: &Option<String>, invalid: &mut Vec<String>| -> Option<SafePath> {
        p.as_ref().and_then(|raw| match SafePath::parse(raw) {
            Ok(path) => Some(path),
            Err(err) => {
                invalid.push(format!("path {raw:?} rejected: {err}"));
                None
            }
        })
    };
    let old_path = parse(&fp.old_path, &mut invalid);
    let new_path = parse(&fp.new_path, &mut invalid);
    let kind = match (&old_path, &new_path) {
        (None, Some(new)) if fp.old_path.is_none() => Some((new.clone(), ChangeKind::Added)),
        (Some(old), None) if fp.new_path.is_none() => Some((old.clone(), ChangeKind::Deleted)),
        (Some(old), Some(new)) if old.key() != new.key() => {
            Some((new.clone(), ChangeKind::Renamed { from: old.clone() }))
        }
        (Some(_), Some(new)) => Some((new.clone(), ChangeKind::Modified)),
        _ => None,
    };
    let Some((path, change)) = kind else {
        if invalid.is_empty() {
            invalid.push("no file path".to_owned());
        }
        return invalid_item(new_path.or(old_path), invalid);
    };
    if let Some(err) = &fp.parse_error {
        invalid.push(err.clone());
    }
    if fp.binary {
        invalid.push("binary patches are not supported yet".to_owned());
    }
    if !invalid.is_empty() {
        return invalid_item(Some(path), invalid);
    }

    let mut problems = Vec::new();
    let base_path = match &change {
        ChangeKind::Renamed { from } => Some(from.clone()),
        ChangeKind::Added => None,
        _ => Some(path.clone()),
    };
    let old = match &base_path {
        None => {
            if std::fs::symlink_metadata(path.to_fs_path(root)).is_ok() {
                problems.push(
                    "the patch says this is a new file, but the file already exists".to_owned(),
                );
            }
            Content::Absent
        }
        Some(base) => {
            if std::fs::symlink_metadata(base.to_fs_path(root)).is_err() {
                problems.push(format!("original file {base} not found"));
                Content::Absent
            } else {
                disk_content(root, base, max_bytes)
            }
        }
    };
    let new = match (&old, &change) {
        (Content::Binary { .. }, _) => {
            return invalid_item(Some(path), vec!["the original file is binary".to_owned()]);
        }
        (Content::Unavailable { .. }, _) => Content::Unavailable {
            reason: "cannot read the original file".to_owned(),
        },
        (_, ChangeKind::Deleted) => {
            if !fp.hunks.is_empty() {
                match apply_hunks(
                    old.text().unwrap_or(""),
                    &fp.hunks,
                    fp.old_no_eol,
                    fp.new_no_eol,
                ) {
                    Ok(rest) if rest.is_empty() => {}
                    Ok(_) => problems.push(
                        "the patch deletes the file but the hunks do not cover the whole file"
                            .to_owned(),
                    ),
                    Err(mut reasons) => problems.append(&mut reasons),
                }
            }
            Content::Absent
        }
        _ if problems.is_empty() => {
            match apply_hunks(
                old.text().unwrap_or(""),
                &fp.hunks,
                fp.old_no_eol,
                fp.new_no_eol,
            ) {
                Ok(text) => Content::Text(text),
                Err(mut reasons) => {
                    problems.append(&mut reasons);
                    Content::Unavailable {
                        reason: "cannot apply the hunk".to_owned(),
                    }
                }
            }
        }
        _ => Content::Unavailable {
            reason: "not applied because the original does not match".to_owned(),
        },
    };
    let mut item = build_item(path, change, old, new, Vec::new());
    if !problems.is_empty() {
        item.status = ItemStatus::PartiallyParsed { reasons: problems };
    }
    item
}

#[cfg(feature = "disk")]
fn invalid_item(path: Option<SafePath>, reasons: Vec<String>) -> ChangeItem {
    let path = path.unwrap_or_else(SafePath::unknown);
    ChangeItem {
        path,
        change: ChangeKind::Modified,
        status: ItemStatus::Invalid { reasons },
        lines_added: 0,
        lines_removed: 0,
        old: Content::Absent,
        new: Content::Absent,
        added: Vec::new(),
        removed: Vec::new(),
    }
}

#[cfg(feature = "disk")]
fn parse_patch(text: &str) -> (Vec<FilePatch>, Vec<InvalidSection>) {
    let lines: Vec<&str> = text
        .split('\n')
        .map(|l| l.strip_suffix('\r').unwrap_or(l))
        .collect();
    let mut files = Vec::new();
    let mut invalid = Vec::new();
    let mut git: Option<GitHeader> = None;
    let mut i = 0;
    while i < lines.len() {
        let line = lines[i];
        if let Some(rest) = line.strip_prefix("diff --git ") {
            flush_git(git.take(), &mut files, &mut invalid);
            git = Some(GitHeader {
                line: i + 1,
                paths: split_git_paths(rest),
                ..GitHeader::default()
            });
            i += 1;
            continue;
        }
        if let Some(g) = git.as_mut() {
            if let Some(p) = line.strip_prefix("rename from ") {
                g.rename_from = Some(unquote(p));
                i += 1;
                continue;
            }
            if let Some(p) = line.strip_prefix("rename to ") {
                g.rename_to = Some(unquote(p));
                i += 1;
                continue;
            }
            if line.starts_with("new file mode") {
                g.new_file = true;
                i += 1;
                continue;
            }
            if line.starts_with("deleted file mode") {
                g.deleted = true;
                i += 1;
                continue;
            }
            if line.starts_with("Binary files ") || line == "GIT binary patch" {
                g.binary = true;
                i += 1;
                continue;
            }
            if [
                "index ",
                "similarity index",
                "dissimilarity index",
                "old mode",
                "new mode",
                "copy from",
                "copy to",
            ]
            .iter()
            .any(|p| line.starts_with(p))
            {
                i += 1;
                continue;
            }
        }
        if line.starts_with("--- ") && lines.get(i + 1).is_some_and(|n| n.starts_with("+++ ")) {
            let header = git.take();
            let (old, new) = strip_ab(header_path(&line[4..]), header_path(&lines[i + 1][4..]));
            let mut fp = FilePatch {
                line: i + 1,
                old_path: old,
                new_path: new,
                binary: header.as_ref().is_some_and(|g| g.binary),
                ..FilePatch::default()
            };
            i += 2;
            while i < lines.len() && lines[i].starts_with("@@") {
                match parse_hunk(&lines, &mut i, &mut fp) {
                    Ok(hunk) => fp.hunks.push(hunk),
                    Err(reason) => {
                        fp.parse_error = Some(reason);
                        break;
                    }
                }
            }
            if fp.parse_error.is_some() {
                while i < lines.len()
                    && !lines[i].starts_with("diff --git ")
                    && !(lines[i].starts_with("--- ")
                        && lines.get(i + 1).is_some_and(|n| n.starts_with("+++ ")))
                {
                    i += 1;
                }
            }
            files.push(fp);
            continue;
        }
        i += 1;
    }
    flush_git(git.take(), &mut files, &mut invalid);
    (files, invalid)
}

#[cfg(feature = "disk")]
fn flush_git(
    git: Option<GitHeader>,
    files: &mut Vec<FilePatch>,
    invalid: &mut Vec<InvalidSection>,
) {
    let Some(g) = git else { return };
    let (a, b) = match (&g.rename_from, &g.rename_to, &g.paths) {
        (Some(from), Some(to), _) => (Some(from.clone()), Some(to.clone())),
        (_, _, Some((a, b))) => (Some(a.clone()), Some(b.clone())),
        _ => {
            invalid.push(InvalidSection {
                line: g.line,
                reason: "cannot read the path of the diff --git header".to_owned(),
            });
            return;
        }
    };
    let old_path = if g.new_file { None } else { a };
    let new_path = if g.deleted { None } else { b };
    files.push(FilePatch {
        line: g.line,
        old_path,
        new_path,
        binary: g.binary,
        ..FilePatch::default()
    });
}

#[cfg(feature = "disk")]
fn split_git_paths(rest: &str) -> Option<(String, String)> {
    let rest = rest.trim_end();
    let n = rest.len();
    if n < 7 || !rest.starts_with("a/") || !(n - 5).is_multiple_of(2) {
        return None;
    }
    let half = (n - 5) / 2;
    let a = rest.get(2..2 + half)?;
    let b = rest.get(2 + half..)?.strip_prefix(" b/")?;
    (a == b).then(|| (a.to_owned(), b.to_owned()))
}

#[cfg(feature = "disk")]
fn header_path(raw: &str) -> Option<String> {
    let raw = raw.split('\t').next().unwrap_or(raw);
    let path = unquote(raw);
    (path != "/dev/null").then_some(path)
}

#[cfg(feature = "disk")]
fn strip_ab(old: Option<String>, new: Option<String>) -> (Option<String>, Option<String>) {
    let ok_old = old.as_deref().is_none_or(|p| p.starts_with("a/"));
    let ok_new = new.as_deref().is_none_or(|p| p.starts_with("b/"));
    if ok_old && ok_new && (old.is_some() || new.is_some()) {
        (
            old.map(|p| p[2..].to_owned()),
            new.map(|p| p[2..].to_owned()),
        )
    } else {
        (old, new)
    }
}

#[cfg(feature = "disk")]
fn unquote(raw: &str) -> String {
    let Some(inner) = raw.strip_prefix('"').and_then(|r| r.strip_suffix('"')) else {
        return raw.to_owned();
    };
    let mut bytes = Vec::with_capacity(inner.len());
    let mut chars = inner.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '\\' {
            let mut buf = [0u8; 4];
            bytes.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
            continue;
        }
        match chars.next() {
            Some('n') => bytes.push(b'\n'),
            Some('t') => bytes.push(b'\t'),
            Some('r') => bytes.push(b'\r'),
            Some('"') => bytes.push(b'"'),
            Some('\\') => bytes.push(b'\\'),
            Some(d @ '0'..='7') => {
                let mut value = d.to_digit(8).unwrap_or(0);
                for _ in 0..2 {
                    match chars.peek().and_then(|c| c.to_digit(8)) {
                        Some(next) => {
                            value = value * 8 + next;
                            chars.next();
                        }
                        None => break,
                    }
                }
                bytes.push(u8::try_from(value).unwrap_or(b'?'));
            }
            _ => return raw.to_owned(),
        }
    }
    String::from_utf8(bytes).unwrap_or_else(|_| raw.to_owned())
}

#[cfg(feature = "disk")]
fn parse_hunk_header(header: &str) -> Option<(usize, usize, usize, usize)> {
    let rest = header.strip_prefix("@@ -")?;
    let end = rest.find(" @@")?;
    let (old, new) = rest[..end].split_once(" +")?;
    let range = |s: &str| -> Option<(usize, usize)> {
        match s.split_once(',') {
            Some((start, len)) => Some((start.parse().ok()?, len.parse().ok()?)),
            None => Some((s.parse().ok()?, 1)),
        }
    };
    let (old_start, old_len) = range(old)?;
    let (new_start, new_len) = range(new)?;
    Some((old_start, old_len, new_start, new_len))
}

#[cfg(feature = "disk")]
fn parse_hunk(lines: &[&str], i: &mut usize, fp: &mut FilePatch) -> Result<Hunk, String> {
    let header_at = *i + 1;
    let (old_start, old_len, _new_start, new_len) = parse_hunk_header(lines[*i])
        .ok_or_else(|| format!("line {header_at}: malformed hunk header"))?;
    *i += 1;
    let mut hunk = Hunk {
        old_start,
        old_len,
        lines: Vec::new(),
    };
    let (mut old_seen, mut new_seen) = (0usize, 0usize);
    while old_seen < old_len || new_seen < new_len {
        let Some(&line) = lines.get(*i) else {
            return Err(format!(
                "the hunk at line {header_at} ends early — {TRUNCATED_MARK}"
            ));
        };
        match line.as_bytes().first() {
            Some(b' ') | None => {
                hunk.lines
                    .push(HunkLine::Context(line.get(1..).unwrap_or("").to_owned()));
                old_seen += 1;
                new_seen += 1;
            }
            Some(b'-') => {
                hunk.lines.push(HunkLine::Remove(line[1..].to_owned()));
                old_seen += 1;
            }
            Some(b'+') => {
                hunk.lines.push(HunkLine::Add(line[1..].to_owned()));
                new_seen += 1;
            }
            Some(b'\\') => mark_no_eol(&hunk, fp),
            Some(_) => {
                return Err(format!(
                    "line {} in the hunk does not start with ' ', '-', '+' — the patch is incomplete or edited",
                    *i + 1
                ));
            }
        }
        *i += 1;
        if old_seen > old_len || new_seen > new_len {
            return Err(format!(
                "hunk at line {header_at}: line count does not match the hunk header"
            ));
        }
    }
    if lines.get(*i).is_some_and(|l| l.starts_with('\\')) {
        mark_no_eol(&hunk, fp);
        *i += 1;
    }
    Ok(hunk)
}

#[cfg(feature = "disk")]
fn mark_no_eol(hunk: &Hunk, fp: &mut FilePatch) {
    match hunk.lines.last() {
        Some(HunkLine::Remove(_)) => fp.old_no_eol = true,
        Some(HunkLine::Add(_)) => fp.new_no_eol = true,
        Some(HunkLine::Context(_)) => {
            fp.old_no_eol = true;
            fp.new_no_eol = true;
        }
        None => {}
    }
}

#[cfg(feature = "disk")]
fn apply_hunks(
    base: &str,
    hunks: &[Hunk],
    old_no_eol: bool,
    new_no_eol: bool,
) -> Result<String, Vec<String>> {
    let eol = if base.contains("\r\n") { "\r\n" } else { "\n" };
    let had_trailing = base.is_empty() || base.ends_with('\n');
    let mut base_lines: Vec<&str> = base
        .split('\n')
        .map(|l| l.strip_suffix('\r').unwrap_or(l))
        .collect();
    if base.ends_with('\n') || base.is_empty() {
        base_lines.pop();
    }
    let mut out: Vec<String> = Vec::with_capacity(base_lines.len());
    let mut cursor = 0usize;
    let mut reasons = Vec::new();
    for (n, hunk) in hunks.iter().enumerate() {
        let old_block: Vec<&str> = hunk
            .lines
            .iter()
            .filter_map(|l| match l {
                HunkLine::Context(t) | HunkLine::Remove(t) => Some(t.as_str()),
                HunkLine::Add(_) => None,
            })
            .collect();
        let expected = if hunk.old_len == 0 {
            hunk.old_start
        } else {
            hunk.old_start.saturating_sub(1)
        };
        let at = if expected >= cursor && block_at(&base_lines, expected, &old_block) {
            Some(expected)
        } else {
            find_unique(&base_lines, cursor, &old_block)
        };
        let Some(pos) = at else {
            reasons.push(format!(
                "hunk at {} (@@ -{},{}) does not match the current file",
                n + 1,
                hunk.old_start,
                hunk.old_len
            ));
            continue;
        };
        out.extend(base_lines[cursor..pos].iter().map(|s| (*s).to_owned()));
        for line in &hunk.lines {
            match line {
                HunkLine::Context(t) | HunkLine::Add(t) => out.push(t.clone()),
                HunkLine::Remove(_) => {}
            }
        }
        cursor = pos + old_block.len();
    }
    if !reasons.is_empty() {
        return Err(reasons);
    }
    out.extend(base_lines[cursor..].iter().map(|s| (*s).to_owned()));
    let trailing = if new_no_eol {
        false
    } else if old_no_eol {
        true
    } else {
        had_trailing
    };
    let mut text = out.join(eol);
    if trailing && !out.is_empty() {
        text.push_str(eol);
    }
    Ok(text)
}

#[cfg(feature = "disk")]
fn block_at(base: &[&str], pos: usize, block: &[&str]) -> bool {
    pos.checked_add(block.len())
        .is_some_and(|end| end <= base.len() && base[pos..end] == *block)
}

#[cfg(feature = "disk")]
fn find_unique(base: &[&str], from: usize, block: &[&str]) -> Option<usize> {
    if block.is_empty() || from > base.len() {
        return None;
    }
    let mut found = None;
    for pos in from..=base.len().saturating_sub(block.len()) {
        if block_at(base, pos, block) {
            if found.is_some() {
                return None;
            }
            found = Some(pos);
        }
    }
    found
}

#[cfg(feature = "disk")]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::appdirs::AppDirs;
    use crate::snapshot::SnapshotReason;
    use std::fs;
    use std::path::Path;

    fn write(root: &Path, rel: &str, content: &str) {
        let path = root.join(rel);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, content).unwrap();
    }

    fn ws(files: &[(&str, &str)]) -> (tempfile::TempDir, WorkspaceRoot) {
        let dir = tempfile::tempdir().unwrap();
        for (rel, content) in files {
            write(dir.path(), rel, content);
        }
        let root = WorkspaceRoot::open(dir.path()).unwrap();
        (dir, root)
    }

    fn patch(root: &WorkspaceRoot, text: &str) -> ChangeSet {
        from_patch(root, text, &PatchLimits::default())
    }

    const MODIFY: &str = "diff --git a/src/app.py b/src/app.py\nindex 1..2 100644\n--- a/src/app.py\n+++ b/src/app.py\n@@ -1,3 +1,4 @@\n import os\n-print('old')\n+print('new')\n+print('more')\n x = 1\n";

    #[test]
    fn io_4_modify_patch_is_extracted_with_line_changes() {
        let (_d, root) = ws(&[("src/app.py", "import os\nprint('old')\nx = 1\n")]);
        let cs = patch(&root, MODIFY);
        assert_eq!(cs.items.len(), 1);
        let item = &cs.items[0];
        assert_eq!(item.path.as_str(), "src/app.py");
        assert_eq!(item.change, ChangeKind::Modified);
        assert_eq!(item.status, ItemStatus::Extracted);
        assert_eq!(
            item.new.text(),
            Some("import os\nprint('new')\nprint('more')\nx = 1\n")
        );
        assert_eq!((item.lines_added, item.lines_removed), (2, 1));
        assert_eq!(item.added[0].number, 2);
    }

    #[test]
    fn add_delete_and_rename_patches() {
        let (_d, root) = ws(&[("old.txt", "a\nb\n"), ("gone.txt", "x\n")]);
        let text = "--- /dev/null\n+++ b/new.txt\n@@ -0,0 +1,2 @@\n+hello\n+world\n\
                    --- a/gone.txt\n+++ /dev/null\n@@ -1 +0,0 @@\n-x\n\
                    diff --git a/old.txt b/renamed.txt\nsimilarity index 100%\nrename from old.txt\nrename to renamed.txt\n";
        let cs = patch(&root, text);
        let kinds: Vec<(&str, &ChangeKind, &ItemStatus)> = cs
            .items
            .iter()
            .map(|i| (i.path.as_str(), &i.change, &i.status))
            .collect();
        assert_eq!(kinds.len(), 3, "{kinds:?}");
        assert!(kinds.contains(&("new.txt", &ChangeKind::Added, &ItemStatus::Extracted)));
        assert!(kinds.contains(&("gone.txt", &ChangeKind::Deleted, &ItemStatus::Extracted)));
        let renamed = cs
            .items
            .iter()
            .find(|i| i.path.as_str() == "renamed.txt")
            .unwrap();
        assert!(
            matches!(&renamed.change, ChangeKind::Renamed { from } if from.as_str() == "old.txt")
        );
        assert_eq!(renamed.new.text(), Some("a\nb\n"));
    }

    #[test]
    fn hunk_with_wrong_line_numbers_applies_when_context_is_unique() {
        let (_d, root) = ws(&[("f.txt", "one\ntwo\nthree\nfour\n")]);
        let cs = patch(
            &root,
            "--- a/f.txt\n+++ b/f.txt\n@@ -40,2 +40,2 @@\n three\n-four\n+FOUR\n",
        );
        assert_eq!(cs.items[0].status, ItemStatus::Extracted);
        assert_eq!(cs.items[0].new.text(), Some("one\ntwo\nthree\nFOUR\n"));
    }

    #[test]
    fn io_4_mismatched_or_ambiguous_hunk_is_partially_parsed() {
        let (_d, root) = ws(&[("f.txt", "a\nx\na\nx\n")]);
        let cs = patch(
            &root,
            "--- a/f.txt\n+++ b/f.txt\n@@ -9,1 +9,1 @@\n-nope\n+yes\n",
        );
        assert!(matches!(
            cs.items[0].status,
            ItemStatus::PartiallyParsed { .. }
        ));
        let ambiguous = patch(&root, "--- a/f.txt\n+++ b/f.txt\n@@ -9,1 +9,1 @@\n-x\n+y\n");
        assert!(matches!(
            ambiguous.items[0].status,
            ItemStatus::PartiallyParsed { .. }
        ));
    }

    #[test]
    fn io_2_truncated_or_malformed_patch_is_invalid() {
        let (_d, root) = ws(&[("f.txt", "a\nb\nc\n")]);
        let truncated = patch(&root, "--- a/f.txt\n+++ b/f.txt\n@@ -1,3 +1,3 @@\n a\n-b\n");
        assert!(
            matches!(&truncated.items[0].status, ItemStatus::Invalid { reasons } if reasons[0].contains("cut off"))
        );
        let bad_line = patch(&root, "--- a/f.txt\n+++ b/f.txt\n@@ -1,2 +1,2 @@\n a\n*b\n");
        assert!(matches!(
            bad_line.items[0].status,
            ItemStatus::Invalid { .. }
        ));
        let bad_header = patch(&root, "--- a/f.txt\n+++ b/f.txt\n@@ -x +y @@\n a\n");
        assert!(matches!(
            bad_header.items[0].status,
            ItemStatus::Invalid { .. }
        ));
    }

    #[test]
    fn io_2_patch_paths_outside_workspace_are_invalid() {
        let (_d, root) = ws(&[("f.txt", "a\n")]);
        for text in [
            "--- a/../../etc/passwd\n+++ b/../../etc/passwd\n@@ -1 +1 @@\n-a\n+b\n",
            "--- /dev/null\n+++ C:\\Windows\\evil.dll\n@@ -0,0 +1 @@\n+x\n",
            "--- /dev/null\n+++ b/CON\n@@ -0,0 +1 @@\n+x\n",
        ] {
            let cs = patch(&root, text);
            assert!(
                cs.items
                    .iter()
                    .all(|i| matches!(i.status, ItemStatus::Invalid { .. })),
                "{text:?} -> {:?}",
                cs.items
            );
        }
    }

    #[test]
    fn crlf_and_no_newline_markers_are_respected() {
        let (_d, root) = ws(&[("w.txt", "a\r\nb\r\n")]);
        let cs = patch(
            &root,
            "--- a/w.txt\n+++ b/w.txt\n@@ -1,2 +1,2 @@\n a\n-b\n+c\n\\ No newline at end of file\n",
        );
        assert_eq!(cs.items[0].new.text(), Some("a\r\nc"));
    }

    #[test]
    fn quoted_git_paths_with_thai_are_decoded() {
        let (_d, root) = ws(&[("\u{0E01}.txt", "x\n")]);
        let cs = patch(
            &root,
            "--- \"a/\\340\\270\\201.txt\"\n+++ \"b/\\340\\270\\201.txt\"\n@@ -1 +1 @@\n-x\n+y\n",
        );
        assert_eq!(cs.items[0].path.as_str(), "\u{0E01}.txt");
        assert_eq!(cs.items[0].status, ItemStatus::Extracted);
    }

    #[test]
    fn tst_2_garbage_and_oversized_input_do_not_panic() {
        let (_d, root) = ws(&[("f.txt", "a\n")]);
        for text in [
            "",
            "hello, here is the code you asked for",
            "@@ -1 +1 @@\n-a\n+b\n",
            "--- \n+++ \n@@",
            "diff --git weird\n--- a/f.txt\n+++ b/f.txt\n@@ -999999999999999999999,1 +1 @@\n-a\n",
            "--- a/f.txt\n+++ b/f.txt\n@@ -1,0 +1,0 @@\n",
            "\u{FEFF}\0\u{202E}--- a/f.txt",
        ] {
            let _ = patch(&root, text);
        }
        let limits = PatchLimits {
            max_patch_bytes: 10,
            ..PatchLimits::default()
        };
        let cs = from_patch(&root, MODIFY, &limits);
        assert!(cs.items.is_empty() && !cs.invalid_sections.is_empty() && cs.incomplete);
    }

    #[test]
    fn arc_4_patch_import_does_not_touch_workspace() {
        let (d, root) = ws(&[("src/app.py", "import os\nprint('old')\nx = 1\n")]);
        let _ = patch(&root, MODIFY);
        assert_eq!(
            fs::read_to_string(d.path().join("src/app.py")).unwrap(),
            "import os\nprint('old')\nx = 1\n"
        );
    }

    #[test]
    fn dat_1_change_set_json_has_no_file_contents() {
        let (_d, root) = ws(&[("src/app.py", "import os\nprint('old')\nx = 1\n")]);
        let cs = patch(
            &root,
            &MODIFY.replace("print('more')", "KEY = 'AKIAARKGUARDFAKE0001'"),
        );
        let json = serde_json::to_string(&cs).unwrap();
        assert!(
            !json.contains("ARKGUARDFAKE") && !json.contains("print("),
            "{json}"
        );
    }

    #[test]
    fn workspace_changes_since_snapshot() {
        let home = tempfile::tempdir().unwrap();
        let (d, root) = ws(&[
            ("a.txt", "one\n"),
            ("b.txt", "two\n"),
            ("move.txt", "same\n"),
            (".env", "X=1\n"),
        ]);
        let dirs = AppDirs::under(home.path());
        let rules = SecretRules::builtin().unwrap();
        let store = SnapshotStore::open(&dirs, &root).unwrap();
        let limits = SnapshotLimits::default();
        let snap = store
            .create(&root, rules, SnapshotReason::Baseline, "base", &limits)
            .unwrap();
        write(d.path(), "a.txt", "one\nadded\n");
        fs::remove_file(d.path().join("b.txt")).unwrap();
        fs::rename(d.path().join("move.txt"), d.path().join("moved.txt")).unwrap();
        write(d.path(), "c.txt", "new\n");
        let cs = from_snapshot(&store, &root, rules, &snap.id, &limits).unwrap();
        let got: Vec<(&str, &ChangeKind)> = cs
            .items
            .iter()
            .map(|i| (i.path.as_str(), &i.change))
            .collect();
        assert_eq!(got.len(), 4, "{got:?}");
        assert!(got.contains(&("a.txt", &ChangeKind::Modified)));
        assert!(got.contains(&("b.txt", &ChangeKind::Deleted)));
        assert!(got.contains(&("c.txt", &ChangeKind::Added)));
        assert!(cs.items.iter().any(|i| i.path.as_str() == "moved.txt"
            && matches!(&i.change, ChangeKind::Renamed { from } if from.as_str() == "move.txt")));
        let a = cs
            .items
            .iter()
            .find(|i| i.path.as_str() == "a.txt")
            .unwrap();
        assert_eq!(
            a.added.iter().map(|l| l.text.as_str()).collect::<Vec<_>>(),
            ["added"]
        );
        assert!(
            cs.notes
                .iter()
                .any(|n| n.kind == NoteKind::SensitiveNotTracked
                    && n.path.as_ref().is_some_and(|p| p.as_str() == ".env")),
            "a sensitive file must have a note: {:?}",
            cs.notes
        );
    }

    #[test]
    fn sbx_7_new_sensitive_file_after_snapshot_is_not_just_a_note() {
        let home = tempfile::tempdir().unwrap();
        let (d, root) = ws(&[("a.txt", "one\n"), (".env", "X=1\n")]);
        let dirs = AppDirs::under(home.path());
        let rules = SecretRules::builtin().unwrap();
        let store = SnapshotStore::open(&dirs, &root).unwrap();
        let limits = SnapshotLimits::default();
        let snap = store
            .create(&root, rules, SnapshotReason::Baseline, "base", &limits)
            .unwrap();
        write(d.path(), ".env.local", "Y=2\n");
        let cs = from_snapshot(&store, &root, rules, &snap.id, &limits).unwrap();
        let kind = |p: &str| {
            cs.notes
                .iter()
                .find(|n| n.path.as_ref().is_some_and(|x| x.as_str() == p))
                .map(|n| n.kind)
        };
        assert_eq!(kind(".env.local"), Some(NoteKind::NewSensitiveFile));
        assert_eq!(kind(".env"), Some(NoteKind::SensitiveNotTracked));
    }

    #[test]
    fn sbx_7_files_with_secrets_are_tracked_by_fingerprint() {
        const KEEP: &str = "T = 'ghp_ARKGUARDFAKE111111111111111111111111'\n";
        const CFG: &str = "KEY = 'ghp_ARKGUARDFAKE000000000000000000000000'\n";
        let home = tempfile::tempdir().unwrap();
        let (d, root) = ws(&[
            ("a.txt", "one\n"),
            ("cfg.py", CFG),
            ("keep.py", KEEP),
            ("mv.py", "X = 'AKIAARKGUARDFAKE0001'\n"),
        ]);
        let dirs = AppDirs::under(home.path());
        let rules = SecretRules::builtin().unwrap();
        let store = SnapshotStore::open(&dirs, &root).unwrap();
        let limits = SnapshotLimits::default();
        let snap = store
            .create(&root, rules, SnapshotReason::Baseline, "base", &limits)
            .unwrap();
        write(d.path(), "cfg.py", &format!("{CFG}DEBUG = True\n"));
        fs::rename(d.path().join("mv.py"), d.path().join("moved.py")).unwrap();
        write(d.path(), "a.txt", "one\nkey = AKIAARKGUARDFAKE0002\n");
        let cs = from_snapshot(&store, &root, rules, &snap.id, &limits).unwrap();
        let got: Vec<(&str, &ChangeKind)> = cs
            .items
            .iter()
            .map(|i| (i.path.as_str(), &i.change))
            .collect();
        assert_eq!(
            got.len(),
            3,
            "keep.py did not change, so it must not be listed: {got:?}"
        );
        let item = |p: &str| cs.items.iter().find(|i| i.path.as_str() == p).unwrap();

        let cfg = item("cfg.py");
        assert_eq!(cfg.change, ChangeKind::Modified);
        assert!(matches!(cfg.old, Content::Withheld { .. }));
        assert_eq!(cfg.status, ItemStatus::Extracted);
        assert_eq!(cfg.lines_added, 2);
        assert!(
            matches!(&item("moved.py").change, ChangeKind::Renamed { from } if from.as_str() == "mv.py")
        );
        let a = item("a.txt");
        assert_eq!(a.old, Content::Text("one\n".into()));
        assert_eq!(
            a.added.iter().map(|l| l.text.as_str()).collect::<Vec<_>>(),
            ["key = AKIAARKGUARDFAKE0002"]
        );
        let withheld: Vec<&str> = cs
            .notes
            .iter()
            .filter(|n| n.kind == NoteKind::OldContentWithheld)
            .filter_map(|n| n.path.as_ref().map(SafePath::as_str))
            .collect();
        assert_eq!(withheld, ["cfg.py", "moved.py"]);
        assert!(
            cs.notes.iter().all(|n| n.kind != NoteKind::Unchecked),
            "a file with secrets must not be reported as unchecked: {:?}",
            cs.notes
        );

        write(d.path(), "cfg.py", "KEY = os.environ['KEY']\n");
        let cs = from_snapshot(&store, &root, rules, &snap.id, &limits).unwrap();
        let cfg = cs
            .items
            .iter()
            .find(|i| i.path.as_str() == "cfg.py")
            .unwrap();
        assert_eq!(
            (&cfg.change, &cfg.status),
            (&ChangeKind::Modified, &ItemStatus::Extracted)
        );
        assert!(matches!(cfg.old, Content::Withheld { .. }));
    }

    #[test]
    fn arc_2_change_set_id_is_stable() {
        let (_d, root) = ws(&[("src/app.py", "import os\nprint('old')\nx = 1\n")]);
        assert_eq!(patch(&root, MODIFY).id, patch(&root, MODIFY).id);
        assert_ne!(
            patch(&root, MODIFY).id,
            patch(&root, &MODIFY.replace("more", "less")).id
        );
    }
}
