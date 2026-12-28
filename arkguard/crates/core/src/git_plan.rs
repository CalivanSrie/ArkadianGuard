use crate::ops::{ErrorKind, OpError};
use crate::paths::WorkspaceRoot;
use crate::process_plan::{ProcessOutcome, ProcessPlan, StdinPlan, first_lines};
use crate::project_git::{self as pg, GitDirs};
use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};
use std::time::Duration;

pub const MAX_OUTPUT: u64 = 64 * 1024 * 1024;
pub const MAX_ERROR_OUTPUT: u64 = 64 * 1024;
pub const MAX_DIFF_FILE: u64 = 50 * 1024 * 1024;
pub const TIMEOUT: Duration = Duration::from_secs(120);

pub const FIXED_SETTINGS: &[&str] = &[
    "core.fsmonitor=false",
    "core.untrackedCache=false",
    "core.quotePath=false",
    "credential.helper=",
    "protocol.allow=never",
    "gc.auto=0",
    "maintenance.auto=false",
    "submodule.recurse=false",
    "diff.ignoreSubmodules=all",
    "status.submoduleSummary=false",
    "fetch.recurseSubmodules=false",
    "log.showSignature=false",
    "log.mailmap=false",
    "branch.autoSetupMerge=false",
    "core.logAllRefUpdates=false",
    "filter.lfs.process=",
    "filter.lfs.clean=",
    "filter.lfs.smudge=",
    "filter.lfs.required=false",
    "index.threads=1",
];

fn err(kind: ErrorKind, message: impl Into<String>) -> OpError {
    OpError::new(kind, message.into())
}

pub fn find_git(root: &WorkspaceRoot, path_var: &OsStr) -> Result<PathBuf, OpError> {
    let workspace =
        std::fs::canonicalize(root.path()).unwrap_or_else(|_| root.path().to_path_buf());
    for dir in std::env::split_paths(path_var) {
        if !dir.is_absolute() {
            continue;
        }
        let Ok(exe) = std::fs::canonicalize(dir.join("git.exe")) else {
            continue;
        };
        if !exe.is_file() {
            continue;
        }
        if exe.starts_with(&workspace) {
            return Err(err(
                ErrorKind::Refused,
                format!(
                    "{} is inside the project, so it is not run — install Git for Windows in its usual place",
                    exe.display()
                ),
            ));
        }
        return Ok(exe);
    }
    Err(err(
        ErrorKind::NotFound,
        "Git is not installed — install Git for Windows (git-scm.com), then press Refresh",
    ))
}

pub struct GitCall<'a> {
    pub exe: &'a Path,
    pub root: &'a WorkspaceRoot,
    pub hooks: &'a Path,
    pub dirs: Option<&'a GitDirs>,
    pub index_file: Option<&'a Path>,
    pub extra_settings: &'a [String],
    pub args: &'a [&'a str],
    pub input: Option<&'a [u8]>,
}

pub fn plan(call: &GitCall<'_>, inherited: impl IntoIterator<Item = OsString>) -> ProcessPlan {
    let mut args: Vec<OsString> = vec!["--no-pager".into(), "--literal-pathspecs".into()];
    if let Some(dirs) = call.dirs {
        args.push(format!("--git-dir={}", dirs.git_dir.display()).into());
        args.push(format!("--work-tree={}", call.root.path().display()).into());
    }
    args.push("-c".into());
    args.push(format!("core.hooksPath={}", call.hooks.display()).into());
    for setting in FIXED_SETTINGS {
        args.push("-c".into());
        args.push((*setting).into());
    }
    for setting in call.extra_settings {
        args.push("-c".into());
        args.push(setting.into());
    }
    args.extend(call.args.iter().map(OsString::from));
    let env_remove = inherited
        .into_iter()
        .filter(|name| {
            name.to_string_lossy()
                .to_ascii_uppercase()
                .starts_with("GIT_")
        })
        .collect();
    let mut env: Vec<(OsString, OsString)> = [
        ("GIT_TERMINAL_PROMPT", "0"),
        ("GIT_OPTIONAL_LOCKS", "0"),
        ("GIT_LFS_SKIP_SMUDGE", "1"),
        ("GIT_NO_LAZY_FETCH", "1"),
    ]
    .into_iter()
    .map(|(name, value)| (name.into(), value.into()))
    .collect();
    if let Some(dirs) = call.dirs {
        env.push(("GIT_COMMON_DIR".into(), dirs.common_dir.clone().into()));
    }
    if let Some(index_file) = call.index_file {
        env.push(("GIT_INDEX_FILE".into(), index_file.into()));
    }
    if let Some(parent) = call.root.path().parent() {
        env.push(("GIT_CEILING_DIRECTORIES".into(), parent.into()));
    }
    ProcessPlan {
        program: call.exe.to_path_buf(),
        args,
        cwd: call.root.path().to_path_buf(),
        env_remove,
        env,
        stdin: match call.input {
            Some(bytes) => StdinPlan::Bytes(bytes.to_vec()),
            None => StdinPlan::Null,
        },
    }
}

pub fn private_index_name() -> String {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or_default();
    pg::private_copy_name(
        std::process::id(),
        nanos,
        NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
    )
}

pub fn timed_out(what: &str) -> OpError {
    err(
        ErrorKind::Storage,
        format!(
            "git {what} did not finish within {} seconds and was stopped",
            TIMEOUT.as_secs()
        ),
    )
}

pub fn not_finished(reason: &dyn std::fmt::Display) -> OpError {
    err(ErrorKind::Storage, format!("Git did not finish ({reason})"))
}

pub fn output_held() -> OpError {
    err(
        ErrorKind::Storage,
        "Git finished but a program it started is still holding its output — check for a stuck git or filter program",
    )
}

pub fn result(
    what: &str,
    outcome: ProcessOutcome,
    over: bool,
    fed: Result<(), Option<String>>,
) -> Result<Vec<u8>, OpError> {
    if over {
        return Err(err(
            ErrorKind::Storage,
            "Git gave back more than ArkadianGuard reads",
        ));
    }
    if !outcome.success {
        return Err(err(
            ErrorKind::Refused,
            format!("git {what}: {}", first_lines(&outcome.stderr, 6)),
        ));
    }
    match fed {
        Err(Some(e)) => Err(err(
            ErrorKind::Storage,
            format!("Git did not take its input ({e})"),
        )),
        Err(None) => Err(err(ErrorKind::Storage, "Git did not take its input")),
        Ok(()) => Ok(outcome.stdout),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn outcome(success: bool, stdout: &[u8], stderr: &[u8]) -> ProcessOutcome {
        ProcessOutcome {
            success,
            stdout: stdout.to_vec(),
            stderr: stderr.to_vec(),
        }
    }

    #[test]
    fn arc_1_the_git_command_line_is_built_in_core_with_every_fixed_setting() {
        let ws = tempfile::tempdir().unwrap();
        let root = WorkspaceRoot::open(ws.path()).unwrap();
        let dirs = GitDirs {
            git_dir: ws.path().join(".git"),
            common_dir: ws.path().join(".git"),
        };
        let extra = vec!["filter.x.clean=".to_owned()];
        let call = GitCall {
            exe: Path::new("C:\\Git\\cmd\\git.exe"),
            root: &root,
            hooks: Path::new("C:\\state\\git-no-hooks"),
            dirs: Some(&dirs),
            index_file: Some(Path::new("C:\\state\\git-index\\index-1")),
            extra_settings: &extra,
            args: &["status", "-z"],
            input: Some(b"HEAD:a\n"),
        };
        let inherited =
            ["GIT_DIR", "git_work_tree", "PATH", "Git_Config_Count"].map(OsString::from);
        let p = plan(&call, inherited);
        let args: Vec<String> = p
            .args
            .iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert_eq!(&args[..2], ["--no-pager", "--literal-pathspecs"]);
        assert_eq!(args[2], format!("--git-dir={}", dirs.git_dir.display()));
        assert_eq!(args[3], format!("--work-tree={}", root.path().display()));
        assert_eq!(
            &args[4..6],
            ["-c", "core.hooksPath=C:\\state\\git-no-hooks"]
        );
        for setting in FIXED_SETTINGS {
            let at = args.iter().position(|a| a == setting).unwrap();
            assert_eq!(args[at - 1], "-c", "{setting}");
        }
        assert_eq!(
            &args[args.len() - 4..],
            ["-c", "filter.x.clean=", "status", "-z"]
        );
        assert_eq!(
            p.env_remove,
            ["GIT_DIR", "git_work_tree", "Git_Config_Count"].map(OsString::from)
        );
        let env = |name: &str| {
            p.env
                .iter()
                .find(|(n, _)| n == name)
                .map(|(_, v)| v.clone())
        };
        assert_eq!(env("GIT_TERMINAL_PROMPT"), Some("0".into()));
        assert_eq!(env("GIT_OPTIONAL_LOCKS"), Some("0".into()));
        assert_eq!(env("GIT_LFS_SKIP_SMUDGE"), Some("1".into()));
        assert_eq!(env("GIT_NO_LAZY_FETCH"), Some("1".into()));
        assert_eq!(env("GIT_COMMON_DIR"), Some(dirs.common_dir.clone().into()));
        assert_eq!(
            env("GIT_INDEX_FILE"),
            Some("C:\\state\\git-index\\index-1".into())
        );
        assert_eq!(
            env("GIT_CEILING_DIRECTORIES"),
            Some(root.path().parent().unwrap().as_os_str().to_owned())
        );
        assert_eq!(p.cwd, root.path());
        assert_eq!(p.stdin, StdinPlan::Bytes(b"HEAD:a\n".to_vec()));

        let bare = GitCall {
            dirs: None,
            index_file: None,
            input: None,
            extra_settings: &[],
            ..call
        };
        let p = plan(&bare, Vec::new());
        assert!(
            !p.args
                .iter()
                .any(|a| a.to_string_lossy().starts_with("--git-dir="))
        );
        assert!(
            p.env
                .iter()
                .all(|(n, _)| n != "GIT_COMMON_DIR" && n != "GIT_INDEX_FILE")
        );
        assert!(p.env_remove.is_empty());
        assert_eq!(p.stdin, StdinPlan::Null);
        assert_ne!(private_index_name(), private_index_name());
        assert!(private_index_name().starts_with("index-"));
    }

    #[test]
    fn arc_1_git_results_are_read_in_core_and_failures_say_why() {
        assert_eq!(
            result("status", outcome(true, b"out", b""), false, Ok(())).unwrap(),
            b"out"
        );
        let over = result("status", outcome(true, b"out", b""), true, Ok(())).unwrap_err();
        assert_eq!(over.message, "Git gave back more than ArkadianGuard reads");
        let failed = result(
            "log",
            outcome(false, b"", b"  fatal: a\nb\nc\nd\ne\nf\ng\n"),
            false,
            Ok(()),
        )
        .unwrap_err();
        assert_eq!(failed.kind, ErrorKind::Refused);
        assert_eq!(failed.message, "git log: fatal: a · b · c · d · e · f");
        let fed = result(
            "cat-file",
            outcome(true, b"", b""),
            false,
            Err(Some("pipe closed".to_owned())),
        )
        .unwrap_err();
        assert_eq!(fed.message, "Git did not take its input (pipe closed)");
        let panicked = result("cat-file", outcome(true, b"", b""), false, Err(None)).unwrap_err();
        assert_eq!(panicked.message, "Git did not take its input");
        assert_eq!(
            timed_out("status").message,
            "git status did not finish within 120 seconds and was stopped"
        );
        assert_eq!(not_finished(&"x").message, "Git did not finish (x)");
        assert_eq!(output_held().kind, ErrorKind::Storage);
    }

    #[test]
    fn arc_1_git_is_found_on_path_but_never_inside_the_project() {
        let ws = tempfile::tempdir().unwrap();
        let root = WorkspaceRoot::open(ws.path()).unwrap();
        let outside = tempfile::tempdir().unwrap();
        let none = find_git(&root, OsStr::new("")).unwrap_err();
        assert_eq!(none.kind, ErrorKind::NotFound);
        std::fs::write(outside.path().join("git.exe"), b"x").unwrap();
        let path = std::env::join_paths([Path::new("relative"), outside.path()]).unwrap();
        let found = find_git(&root, &path).unwrap();
        assert_eq!(
            found,
            std::fs::canonicalize(outside.path().join("git.exe")).unwrap()
        );
        let inside = ws.path().join("bin");
        std::fs::create_dir(&inside).unwrap();
        std::fs::write(inside.join("git.exe"), b"x").unwrap();
        let path = std::env::join_paths([inside.as_path(), outside.path()]).unwrap();
        let refused = find_git(&root, &path).unwrap_err();
        assert_eq!(refused.kind, ErrorKind::Refused);
        assert!(refused.message.contains("is inside the project"));
    }
}
