#![cfg(windows)]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use arkguard_winsec::hidden::{HiddenRun, HiddenStart, Isolated, serial};
use serde_json::{Value, json};
use std::path::Path;

const OPENING_VARIABLES: [&str; 3] = ["ARKGUARD_HOME", "ARKGUARD_NO_WINDOW", "CI"];
const SECRET: &str = "ghp_ARKGUARDFAKE0123456789abcdefghijklmnop";

struct Person {
    home: tempfile::TempDir,
    project: tempfile::TempDir,
    files: tempfile::TempDir,
}

impl Person {
    fn new() -> Person {
        Person {
            home: tempfile::tempdir().unwrap(),
            project: tempfile::tempdir().unwrap(),
            files: tempfile::tempdir().unwrap(),
        }
    }

    fn project(&self) -> &str {
        self.project.path().to_str().unwrap()
    }

    fn run(
        &self,
        isolated: &Isolated,
        args: &[&str],
        input: &str,
        extra: &[(&str, &str)],
    ) -> HiddenRun {
        let home = self.home.path().to_str().unwrap();
        let mut set = vec![
            ("APPDATA", home),
            ("LOCALAPPDATA", home),
            ("USERPROFILE", home),
        ];
        set.extend(extra);
        let run = isolated.run(&HiddenStart {
            program: Path::new(env!("CARGO_BIN_EXE_arkguard")),
            args,
            set: &set,
            unset: &OPENING_VARIABLES,
            folder: self.project.path(),
            files: self.files.path(),
            input: input.as_bytes(),
            count_processes: true,
        });
        assert_eq!(run.processes, Some(1), "{args:?} started another program");
        run
    }

    fn nothing_was_written(&self) {
        let left: Vec<_> = std::fs::read_dir(self.home.path())
            .unwrap()
            .map(|e| e.unwrap().path())
            .collect();
        assert!(left.is_empty(), "{left:?}");
    }
}

fn body(run: &HiddenRun) -> Value {
    serde_json::from_str(&run.out).unwrap_or_else(|e| panic!("{e}: {} {}", run.out, run.err))
}

fn call(event: &str, project: &str) -> String {
    json!({
        "hook_event_name": event,
        "session_id": "0b1f6a1e-1111-4222-8333-444455556666",
        "cwd": project,
        "tool_name": "Bash",
        "tool_input": {"command": "git status"},
        "tool_response": {"stdout": format!("token {SECRET}"), "stderr": "", "interrupted": false},
    })
    .to_string()
}

#[test]
fn cc_10_a_blocked_hook_starts_no_window_where_nobody_can_see_one() {
    let _serial = serial();
    let isolated = Isolated::enter();
    let someone = Person::new();
    let project = someone.project();
    let elsewhere = tempfile::tempdir().unwrap();
    let moved = [("ARKGUARD_HOME", elsewhere.path().to_str().unwrap())];
    for (extra, reason) in [
        (&[][..], "there is no visible desktop here"),
        (&moved, "ARKGUARD_HOME is set"),
        (&[("ARKGUARD_NO_WINDOW", "1")], "ARKGUARD_NO_WINDOW is set"),
        (&[("CI", "true")], "CI is set"),
    ] {
        for how in ["--project", "--workspace"] {
            let hook = ["hook", "claude-code", how, project];
            let pre = someone.run(&isolated, &hook, &call("PreToolUse", project), extra);
            assert_eq!((pre.code, pre.out.as_str()), (2, ""), "{}", pre.err);
            for part in [
                "Terms of Use: not accepted yet",
                "it starts only after the user agrees to its terms",
                "only the user can accept them",
                "full command for a PowerShell window: & '",
                "' license",
            ] {
                assert!(pre.err.contains(part), "{part}: {}", pre.err);
            }
            assert!(!pre.err.contains("has just opened"), "{}", pre.err);
            assert!(pre.err.contains(reason), "{reason}: {}", pre.err);
            let post = someone.run(&isolated, &hook, &call("PostToolUse", project), extra);
            assert_eq!(post.code, 0, "{}", post.err);
            assert!(!post.out.contains(SECRET), "{}", post.out);
            assert_eq!(
                body(&post)["hookSpecificOutput"]["updatedToolOutput"]["stdout"],
                arkguard_core::agent_claude::WITHHELD_UNCHECKED
            );
        }
        let broken = someone.run(
            &isolated,
            &["hook", "claude-code", "--project", project],
            "{",
            extra,
        );
        assert_eq!(broken.code, 2, "{}", broken.err);
    }
    someone.nothing_was_written();
    assert_eq!(std::fs::read_dir(elsewhere.path()).unwrap().count(), 0);
}

#[test]
fn cc_10_a_withheld_result_says_why_and_how_to_accept_the_terms() {
    let _serial = serial();
    let isolated = Isolated::enter();
    let someone = Person::new();
    let project = someone.project();
    let post = someone.run(
        &isolated,
        &["hook", "claude-code", "--project", project],
        &call("PostToolUse", project),
        &[],
    );
    assert_eq!(post.code, 0, "{}", post.err);
    assert!(!post.out.contains(SECRET), "{}", post.out);
    let answer = body(&post);
    let told = answer["hookSpecificOutput"]["additionalContext"]
        .as_str()
        .unwrap();
    for part in [
        "Terms of Use: not accepted yet",
        "this tool call has already run",
        "the full command for a PowerShell window: & '",
        "' license",
        "the whole result is withheld",
    ] {
        assert!(told.contains(part), "{part}: {told}");
    }
    for part in ["(exit 77)", "this tool call is blocked"] {
        assert!(!told.contains(part), "{part}: {told}");
    }
    let failed = someone.run(
        &isolated,
        &["hook", "claude-code", "--project", project],
        &call("PostToolUseFailure", project),
        &[],
    );
    assert_eq!((failed.code, failed.out.as_str()), (2, ""));
    assert!(failed.err.contains("this tool call has already run"));
    assert!(!failed.err.contains("this tool call is blocked"));
    someone.nothing_was_written();
}

#[test]
fn rel_7_setup_names_the_variable_that_keeps_the_window_closed() {
    let _serial = serial();
    let isolated = Isolated::enter();
    let someone = Person::new();
    let nobody = "there is no visible desktop here";
    for (name, value, reason) in [
        ("ARKGUARD_NO_WINDOW", "1", "ARKGUARD_NO_WINDOW is set"),
        ("ARKGUARD_NO_WINDOW", "0", nobody),
        ("ARKGUARD_NO_WINDOW", "false", nobody),
        ("CI", "true", "CI is set"),
        ("CI", "0", nobody),
        ("CI", "false", nobody),
    ] {
        let r = someone.run(&isolated, &["setup"], "", &[(name, value)]);
        assert_eq!(r.code, 77, "{}", r.err);
        assert!(
            r.err.contains(&format!("({reason})")),
            "{name}={value}: {}",
            r.err
        );
    }
    someone.nothing_was_written();
}

#[test]
fn rel_7_setup_without_a_visible_desktop_gives_the_terminal_way() {
    let _serial = serial();
    let isolated = Isolated::enter();
    let someone = Person::new();
    let project = someone.project();
    let run = |args: &[&str]| someone.run(&isolated, args, "", &[]);
    for args in [
        &["setup"][..],
        &["setup", "--workspace", project],
        &["setup", "--workspace", project, "--agent", "claude-code"],
    ] {
        let r = run(args);
        assert_eq!((r.code, r.out.as_str()), (77, ""), "{}", r.err);
        assert!(r.err.contains("there is no visible desktop here"));
        assert!(r.err.contains("in a terminal: arkguard license"));
        assert!(r.err.contains("' license"), "{}", r.err);
        let r = run(&[&["--json"], args].concat());
        assert_eq!(r.code, 77);
        assert_eq!(body(&r)["error"]["kind"], "terms");
    }
    assert_eq!(
        run(&["setup", "--workspace", "C:\\no\\such\\folder"]).code,
        66
    );
    assert_eq!(run(&["setup", "--agent", "gemini"]).code, 65);
    assert_eq!(run(&["setup", "--confirm", "x"]).code, 64);
    someone.nothing_was_written();

    let code = arkguard_core::license::info().accept_code;
    assert_eq!(run(&["license", "--accept", &code]).code, 0);
    let r = run(&["setup"]);
    assert_eq!(r.code, 0, "{}", r.err);
    assert!(r.out.contains("Everything is done already"), "{}", r.out);
    let r = run(&["setup", "--workspace", project]);
    assert_eq!(r.code, 77, "{}", r.out);
    assert!(
        r.err.contains("arkguard init --workspace") && r.err.contains("is not set up"),
        "{}",
        r.err
    );
    let init = ["init", "--workspace", project, "--agent", "claude-code"];
    assert_eq!(run(&init).code, 0);
    let r = run(&["--json", "setup", "--workspace", project]);
    assert_eq!(r.code, 0, "{}", r.err);
    let done = body(&r);
    assert_eq!(done["terms"], "done-before");
    assert_eq!(done["project"]["state"], "done-before");
}
