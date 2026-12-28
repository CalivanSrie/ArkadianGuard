#![cfg(unix)]

use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::Command;

fn shown(text: &str) -> String {
    text.chars()
        .map(|c| c.escape_unicode().to_string())
        .collect::<Vec<_>>()
        .join(" ")
}

fn last_name(path: &Path) -> String {
    path.file_name()
        .and_then(|n| n.to_str())
        .map_or_else(|| "(not text)".to_owned(), str::to_owned)
}

fn ran(program: &str, args: &[&str]) -> String {
    match Command::new(program).args(args).output() {
        Ok(out) => format!(
            "{} {} {}",
            out.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&out.stdout)
                .trim()
                .replace('\n', " | "),
            String::from_utf8_lossy(&out.stderr)
                .trim()
                .replace('\n', " | ")
        ),
        Err(e) => format!("did not start: {e}"),
    }
}

fn one_name(base: &Path, number: usize, made: &str, asked: &str, report: &mut String) {
    let dir = base.join(format!("pair{number}"));
    std::fs::create_dir(&dir).unwrap();
    if let Err(e) = std::fs::write(dir.join(made), "text") {
        writeln!(report, "{} cannot be made: {e}", shown(made)).unwrap();
        return;
    }
    let found = std::fs::symlink_metadata(dir.join(asked)).is_ok();
    let real = std::fs::canonicalize(dir.join(asked))
        .map_or_else(|e| e.to_string(), |p| shown(&last_name(&p)));
    let listed: Vec<String> = std::fs::read_dir(&dir)
        .unwrap()
        .flatten()
        .map(|e| shown(&last_name(&e.path())))
        .collect();
    writeln!(
        report,
        "made [{}] asked [{}] found {found} real [{real}] listed {listed:?}",
        shown(made),
        shown(asked)
    )
    .unwrap();
}

#[test]
fn measure_how_names_are_compared() {
    let mut report = String::new();
    let base: PathBuf = std::env::temp_dir().join(format!("measure-{}", std::process::id()));
    std::fs::create_dir_all(&base).unwrap();
    let pairs = [
        ("\u{e9}", "e\u{301}"),
        ("e\u{301}", "\u{e9}"),
        ("secrets", "SECRETS"),
        ("st", "\u{fb06}"),
        ("st", "\u{17f}t"),
        ("k", "\u{212a}"),
        ("\u{e5}", "\u{212b}"),
        ("ss", "\u{df}"),
        ("\u{df}", "\u{1e9e}"),
        ("\u{3c3}", "\u{3c2}"),
        ("i", "\u{130}"),
        ("i\u{307}", "\u{130}"),
        ("i", "\u{131}"),
        ("fi", "\u{fb01}"),
        ("a", "\u{ff21}"),
        ("viii", "\u{2167}"),
        ("ab", "a\u{200d}b"),
        ("ab", "a\u{feff}b"),
        ("ab", "a\u{ad}b"),
        ("ab", "a\u{200b}b"),
        ("a b", "a\u{a0}b"),
        (".env", "\u{2024}env"),
        ("a.b", "a\u{fe52}b"),
        ("\u{e33}", "\u{e4d}\u{e32}"),
        ("\u{390}", "\u{1fd3}"),
        ("\u{1c6}", "\u{1c5}"),
        ("\u{1e10}", "\u{1e11}"),
        ("name", "name."),
        ("name", "name "),
    ];
    for (i, (made, asked)) in pairs.iter().enumerate() {
        one_name(&base, i, made, asked, &mut report);
    }
    std::fs::write(base.join("plain"), "hello").unwrap();
    for tail in [
        "plain/..namedfork/data",
        "plain/..namedfork/rsrc",
        "plain/..NAMEDFORK/data",
        "plain/",
        "plain/.",
        "plain/..",
        "plain/../plain",
        "nowhere/../plain",
    ] {
        let read = std::fs::read(base.join(tail))
            .map(|b| String::from_utf8_lossy(&b).into_owned())
            .map_err(|e| format!("{:?} {e}", e.kind()));
        writeln!(report, "read {tail}: {read:?}").unwrap();
        let through_shell = format!("cat '{}/{tail}'", base.display());
        writeln!(report, "cat {tail}: {}", ran("sh", &["-c", &through_shell])).unwrap();
    }
    std::fs::create_dir(base.join("Folder")).unwrap();
    std::fs::write(base.join("Folder/Inner"), "text").unwrap();
    for asked in ["folder/inner", "FOLDER", "Folder/inner"] {
        writeln!(
            report,
            "real of {asked}: {:?}",
            std::fs::canonicalize(base.join(asked))
                .map(|p| p.strip_prefix(&base).map(Path::to_path_buf).unwrap_or(p))
        )
        .unwrap();
    }
    writeln!(
        report,
        "real base {:?} for {:?}",
        std::fs::canonicalize(&base),
        base
    )
    .unwrap();
    for (program, args) in [
        ("git", &["--version"][..]),
        ("git", &["var", "GIT_CONFIG_SYSTEM"]),
        ("git", &["var", "GIT_CONFIG_GLOBAL"]),
        (
            "git",
            &[
                "config",
                "--list",
                "--show-origin",
                "--show-scope",
                "--name-only",
            ],
        ),
        ("/usr/bin/git", &["--version"]),
        ("/usr/bin/git", &["var", "GIT_CONFIG_SYSTEM"]),
        (
            "/usr/bin/git",
            &[
                "config",
                "--list",
                "--show-origin",
                "--show-scope",
                "--name-only",
            ],
        ),
        (
            "sh",
            &[
                "-c",
                "command -v git zsh bash dash; ls -la /etc/gitconfig /opt/homebrew/etc/gitconfig /usr/local/etc/gitconfig; readlink /tmp /etc /var",
            ],
        ),
        ("zsh", &["-c", "echo =ls"]),
        ("zsh", &["-c", "echo a=ls -o=ls b"]),
    ] {
        writeln!(report, "{program} {args:?}: {}", ran(program, args)).unwrap();
    }
    std::fs::remove_dir_all(&base).unwrap();
    panic!("MEASURED\n{report}");
}
