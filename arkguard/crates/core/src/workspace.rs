use crate::paths::{PathError, SafePath, SpecialEntry, WorkspaceRoot, special_entry};
use serde::Serialize;
use std::collections::HashSet;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct WalkLimits {
    pub max_entries: usize,
    pub max_depth: usize,
}

impl Default for WalkLimits {
    fn default() -> Self {
        WalkLimits {
            max_entries: 200_000,
            max_depth: 64,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct DirRules<'a> {
    pub secret_dirs: &'a [String],
    pub dependency_dirs: &'a [String],
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct IndexedFile {
    pub path: SafePath,
    pub size: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum SkipReason {
    Special { entry: SpecialEntry },
    SecretDir,
    DependencyDir,
    GitIgnoredDir,
    InvalidName { error: PathError },
    Unreadable { detail: String },
    DepthLimit,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SkippedEntry {
    pub path: String,
    pub reason: SkipReason,
}

#[derive(Debug, Clone, Serialize)]
pub struct WorkspaceIndex {
    pub files: Vec<IndexedFile>,
    pub ignored_files: Vec<IndexedFile>,
    pub skipped: Vec<SkippedEntry>,
    pub truncated: bool,
    pub limits: WalkLimits,
}

pub fn index_workspace(
    root: &WorkspaceRoot,
    rules: DirRules<'_>,
    limits: WalkLimits,
) -> WorkspaceIndex {
    let root_path = root.path().to_path_buf();
    let secret_dirs = rules.secret_dirs.to_vec();
    let dependency_dirs = rules.dependency_dirs.to_vec();
    let pruned: Arc<Mutex<Vec<SkippedEntry>>> = Arc::new(Mutex::new(Vec::new()));

    let mut builder = ignore::WalkBuilder::new(&root_path);
    builder
        .hidden(false)
        .ignore(false)
        .parents(false)
        .git_global(false)
        .git_ignore(true)
        .git_exclude(true)
        .require_git(false)
        .follow_links(false)
        .max_depth(Some(limits.max_depth));
    {
        let pruned = Arc::clone(&pruned);
        let root_path = root_path.clone();
        let secret_dirs = secret_dirs.clone();
        let dependency_dirs = dependency_dirs.clone();
        builder.filter_entry(move |entry| {
            if entry.depth() == 0 {
                return true;
            }
            match prune_reason(entry, &secret_dirs, &dependency_dirs) {
                None => true,
                Some(reason) => {
                    let path = rel_display(&root_path, entry.path());
                    pruned
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .push(SkippedEntry { path, reason });
                    false
                }
            }
        });
    }

    let mut files = Vec::new();
    let mut skipped = Vec::new();
    let mut accounted: HashSet<String> = HashSet::new();
    let mut walked_dirs: Vec<(PathBuf, String)> = vec![(root_path.clone(), String::new())];
    let mut count = 0usize;
    let mut truncated = false;

    for result in builder.build() {
        let entry = match result {
            Ok(entry) => entry,
            Err(err) => {
                skipped.push(SkippedEntry {
                    path: error_path(&err, &root_path),
                    reason: SkipReason::Unreadable {
                        detail: err.to_string(),
                    },
                });
                continue;
            }
        };
        if entry.depth() == 0 {
            continue;
        }
        count += 1;
        if count > limits.max_entries {
            truncated = true;
            break;
        }
        let display = rel_display(&root_path, entry.path());
        let rel = entry
            .path()
            .strip_prefix(&root_path)
            .unwrap_or(entry.path());
        let safe = match SafePath::from_fs_relative(rel) {
            Ok(path) => path,
            Err(error) => {
                skipped.push(SkippedEntry {
                    path: display,
                    reason: SkipReason::InvalidName { error },
                });
                continue;
            }
        };
        accounted.insert(safe.as_str().to_owned());
        if entry.file_type().is_some_and(|t| t.is_dir()) {
            if entry.depth() >= limits.max_depth {
                skipped.push(SkippedEntry {
                    path: display,
                    reason: SkipReason::DepthLimit,
                });
            } else {
                walked_dirs.push((entry.path().to_path_buf(), safe.as_str().to_owned()));
            }
            continue;
        }
        match entry.metadata() {
            Ok(meta) => files.push(IndexedFile {
                path: safe,
                size: meta.len(),
            }),
            Err(err) => skipped.push(SkippedEntry {
                path: display,
                reason: SkipReason::Unreadable {
                    detail: err.to_string(),
                },
            }),
        }
    }

    let pruned = std::mem::take(&mut *pruned.lock().unwrap_or_else(PoisonError::into_inner));
    accounted.extend(pruned.iter().map(|s| s.path.clone()));
    accounted.extend(skipped.iter().map(|s| s.path.clone()));
    skipped.extend(pruned);

    let mut ignored_files = Vec::new();
    if !truncated {
        'dirs: for (dir, rel_dir) in &walked_dirs {
            let entries = match std::fs::read_dir(dir) {
                Ok(entries) => entries,
                Err(err) => {
                    skipped.push(SkippedEntry {
                        path: rel_dir.clone(),
                        reason: SkipReason::Unreadable {
                            detail: err.to_string(),
                        },
                    });
                    continue;
                }
            };
            for child in entries {
                let child = match child {
                    Ok(child) => child,
                    Err(err) => {
                        skipped.push(SkippedEntry {
                            path: rel_dir.clone(),
                            reason: SkipReason::Unreadable {
                                detail: err.to_string(),
                            },
                        });
                        continue;
                    }
                };
                let name = child.file_name();
                let name_display = name.to_string_lossy();
                let rel = if rel_dir.is_empty() {
                    name_display.to_string()
                } else {
                    format!("{rel_dir}/{name_display}")
                };
                if !accounted.insert(rel.clone()) {
                    continue;
                }
                count += 1;
                if count > limits.max_entries {
                    truncated = true;
                    break 'dirs;
                }
                let meta = match child.metadata() {
                    Ok(meta) => meta,
                    Err(err) => {
                        skipped.push(SkippedEntry {
                            path: rel,
                            reason: SkipReason::Unreadable {
                                detail: err.to_string(),
                            },
                        });
                        continue;
                    }
                };
                if let Some(entry) = special_entry(&meta) {
                    skipped.push(SkippedEntry {
                        path: rel,
                        reason: SkipReason::Special { entry },
                    });
                    continue;
                }
                let Some(name) = name.to_str() else {
                    skipped.push(SkippedEntry {
                        path: rel,
                        reason: SkipReason::InvalidName {
                            error: PathError::NotUnicode,
                        },
                    });
                    continue;
                };
                if meta.is_dir() {
                    let reason = classify_dir(name, &secret_dirs, &dependency_dirs)
                        .unwrap_or(SkipReason::GitIgnoredDir);
                    skipped.push(SkippedEntry { path: rel, reason });
                    continue;
                }
                match SafePath::parse(&rel) {
                    Ok(path) => ignored_files.push(IndexedFile {
                        path,
                        size: meta.len(),
                    }),
                    Err(error) => skipped.push(SkippedEntry {
                        path: rel,
                        reason: SkipReason::InvalidName { error },
                    }),
                }
            }
        }
    }

    files.sort_by(|a, b| a.path.cmp(&b.path));
    ignored_files.sort_by(|a, b| a.path.cmp(&b.path));
    skipped.sort_by(|a, b| a.path.cmp(&b.path));
    skipped.dedup();
    WorkspaceIndex {
        files,
        ignored_files,
        skipped,
        truncated,
        limits,
    }
}

fn classify_dir(
    name: &str,
    secret_dirs: &[String],
    dependency_dirs: &[String],
) -> Option<SkipReason> {
    let lower = name.to_lowercase();
    if secret_dirs.contains(&lower) {
        Some(SkipReason::SecretDir)
    } else if dependency_dirs.contains(&lower) {
        Some(SkipReason::DependencyDir)
    } else {
        None
    }
}

fn prune_reason(
    entry: &ignore::DirEntry,
    secret_dirs: &[String],
    dependency_dirs: &[String],
) -> Option<SkipReason> {
    let meta = match entry.metadata() {
        Ok(meta) => meta,
        Err(err) => {
            return Some(SkipReason::Unreadable {
                detail: err.to_string(),
            });
        }
    };
    if let Some(special) = special_entry(&meta) {
        return Some(SkipReason::Special { entry: special });
    }
    let Some(name) = entry.file_name().to_str() else {
        return Some(SkipReason::InvalidName {
            error: PathError::NotUnicode,
        });
    };
    if let Err(error) = SafePath::parse(name) {
        return Some(SkipReason::InvalidName { error });
    }
    if meta.is_dir() {
        return classify_dir(name, secret_dirs, dependency_dirs);
    }
    None
}

fn rel_display(root: &Path, path: &Path) -> String {
    let rel = path.strip_prefix(root).unwrap_or(path);
    rel.components()
        .map(|c| c.as_os_str().to_string_lossy())
        .collect::<Vec<_>>()
        .join("/")
}

fn error_path(err: &ignore::Error, root: &Path) -> String {
    match err {
        ignore::Error::WithPath { path, .. } => rel_display(root, path),
        ignore::Error::WithDepth { err, .. } | ignore::Error::WithLineNumber { err, .. } => {
            error_path(err, root)
        }
        _ => String::new(),
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum ReadError {
    Special { entry: SpecialEntry },
    NotAFile,
    TooLarge { size: u64, max: u64 },
    Io { detail: String },
}

pub fn read_file_bounded(
    root: &WorkspaceRoot,
    path: &SafePath,
    max_bytes: u64,
) -> Result<Vec<u8>, ReadError> {
    let io = |err: std::io::Error| ReadError::Io {
        detail: err.to_string(),
    };
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let file = options.open(path.to_fs_path(root)).map_err(io)?;
    let meta = file.metadata().map_err(io)?;
    if let Some(entry) = special_entry(&meta) {
        return Err(ReadError::Special { entry });
    }
    if !meta.is_file() {
        return Err(ReadError::NotAFile);
    }
    crate::paths::opened_inside(root, &file).map_err(|detail| ReadError::Io { detail })?;
    if meta.len() > max_bytes {
        return Err(ReadError::TooLarge {
            size: meta.len(),
            max: max_bytes,
        });
    }
    let mut buf = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(io)?;
    let read = u64::try_from(buf.len()).unwrap_or(u64::MAX);
    if read > max_bytes {
        return Err(ReadError::TooLarge {
            size: read,
            max: max_bytes,
        });
    }
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn lists() -> (Vec<String>, Vec<String>) {
        (
            vec![".git".into(), ".ssh".into()],
            vec!["node_modules".into(), "vendor".into()],
        )
    }

    fn write(root: &Path, rel: &str, content: &str) {
        let path = root.join(rel);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, content).unwrap();
    }

    fn index(root: &Path, limits: WalkLimits) -> WorkspaceIndex {
        let (secret_dirs, dependency_dirs) = lists();
        let root = WorkspaceRoot::open(root).unwrap();
        index_workspace(
            &root,
            DirRules {
                secret_dirs: &secret_dirs,
                dependency_dirs: &dependency_dirs,
            },
            limits,
        )
    }

    fn reason<'a>(idx: &'a WorkspaceIndex, path: &str) -> Option<&'a SkipReason> {
        idx.skipped
            .iter()
            .find(|s| s.path == path)
            .map(|s| &s.reason)
    }

    #[test]
    fn dev_2_index_follows_gitignore_and_reports_every_skip() {
        let dir = tempfile::tempdir().unwrap();
        let r = dir.path();
        write(r, ".gitignore", ".env\ndist/\n*.log\n");
        write(r, ".env", "SECRET=1");
        write(r, "src/main.rs", "fn main() {}");
        write(r, "src/app.log", "log");
        write(r, "dist/bundle.js", "x");
        write(r, "node_modules/pkg/index.js", "x");
        write(r, ".git/config", "[core]");
        write(r, "docs/readme.md", "# hi");
        let idx = index(r, WalkLimits::default());
        let files: Vec<&str> = idx.files.iter().map(|f| f.path.as_str()).collect();
        assert_eq!(files, [".gitignore", "docs/readme.md", "src/main.rs"]);
        let ignored: Vec<&str> = idx.ignored_files.iter().map(|f| f.path.as_str()).collect();
        assert_eq!(ignored, [".env", "src/app.log"]);
        assert_eq!(reason(&idx, "dist"), Some(&SkipReason::GitIgnoredDir));
        assert_eq!(
            reason(&idx, "node_modules"),
            Some(&SkipReason::DependencyDir)
        );
        assert_eq!(reason(&idx, ".git"), Some(&SkipReason::SecretDir));
        assert!(!idx.truncated);
        assert!(
            idx.files
                .iter()
                .all(|f| !f.path.as_str().starts_with("dist/"))
        );
    }

    #[test]
    fn dev_2_limits_are_reported_not_silent() {
        let dir = tempfile::tempdir().unwrap();
        for i in 0..30 {
            write(dir.path(), &format!("f{i:02}.txt"), "x");
        }
        let idx = index(
            dir.path(),
            WalkLimits {
                max_entries: 10,
                max_depth: 64,
            },
        );
        assert!(idx.truncated);

        let deep = tempfile::tempdir().unwrap();
        write(deep.path(), "a/x.txt", "x");
        write(deep.path(), "a/b/c/d.txt", "x");
        let idx = index(
            deep.path(),
            WalkLimits {
                max_entries: 1000,
                max_depth: 2,
            },
        );
        assert_eq!(reason(&idx, "a/b"), Some(&SkipReason::DepthLimit));
        let files: Vec<&str> = idx.files.iter().map(|f| f.path.as_str()).collect();
        assert_eq!(files, ["a/x.txt"]);
    }

    #[cfg(windows)]
    fn junction(link: &Path, target: &Path) {
        let ok = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(link)
            .arg(target)
            .stdout(std::process::Stdio::null())
            .status()
            .unwrap()
            .success();
        assert!(ok, "mklink /J failed");
    }

    #[cfg(windows)]
    #[test]
    fn io_2_index_does_not_follow_junctions() {
        let dir = tempfile::tempdir().unwrap();
        let ws = dir.path().join("ws");
        let outside = dir.path().join("outside");
        write(&outside, "secret.txt", "outside");
        write(&ws, "a.txt", "a");
        junction(&ws.join("link"), &outside);
        let idx = index(&ws, WalkLimits::default());
        let files: Vec<&str> = idx.files.iter().map(|f| f.path.as_str()).collect();
        assert_eq!(files, ["a.txt"]);
        assert_eq!(
            reason(&idx, "link"),
            Some(&SkipReason::Special {
                entry: SpecialEntry::Link
            })
        );
    }

    #[test]
    fn read_file_bounded_enforces_size_and_type() {
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), "small.txt", "hello");
        write(dir.path(), "big.txt", &"x".repeat(100));
        fs::create_dir(dir.path().join("folder")).unwrap();
        let root = WorkspaceRoot::open(dir.path()).unwrap();
        let p = |s: &str| SafePath::parse(s).unwrap();
        assert_eq!(
            read_file_bounded(&root, &p("small.txt"), 10).unwrap(),
            b"hello"
        );
        assert_eq!(
            read_file_bounded(&root, &p("big.txt"), 10),
            Err(ReadError::TooLarge { size: 100, max: 10 })
        );
        assert!(read_file_bounded(&root, &p("missing.txt"), 10).is_err());
        assert!(read_file_bounded(&root, &p("folder"), 10).is_err());
    }

    #[cfg(windows)]
    #[test]
    fn io_2_read_refuses_junction_swapped_in() {
        let dir = tempfile::tempdir().unwrap();
        let ws = dir.path().join("ws");
        let outside = dir.path().join("outside");
        write(&outside, "x.txt", "outside");
        fs::create_dir(&ws).unwrap();
        let root = WorkspaceRoot::open(&ws).unwrap();
        junction(&ws.join("swap"), &outside);
        let err = read_file_bounded(&root, &SafePath::parse("swap").unwrap(), 1000).unwrap_err();
        assert!(
            matches!(err, ReadError::Special { .. } | ReadError::Io { .. }),
            "{err:?}"
        );
    }

    #[cfg(windows)]
    #[test]
    fn io_2_read_refuses_file_behind_a_swapped_parent_folder() {
        let dir = tempfile::tempdir().unwrap();
        let ws = dir.path().join("ws");
        let outside = dir.path().join("outside");
        write(&outside, "x.txt", "outside secret");
        write(&ws, "sub/x.txt", "inside");
        let root = WorkspaceRoot::open(&ws).unwrap();
        let path = SafePath::parse("sub/x.txt").unwrap();
        assert_eq!(read_file_bounded(&root, &path, 1000).unwrap(), b"inside");
        fs::rename(ws.join("sub"), ws.join("sub-old")).unwrap();
        junction(&ws.join("sub"), &outside);
        let err = read_file_bounded(&root, &path, 1000).unwrap_err();
        assert!(
            matches!(&err, ReadError::Io { detail } if detail.contains("outside the workspace")),
            "{err:?}"
        );
    }
}
