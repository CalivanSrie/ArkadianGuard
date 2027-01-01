#![cfg(windows)]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use arkguard_core::appdirs::AppDirs;
use serde_json::Value;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const FAKE: &str = "AKIAARKGUARDFAKE0001";

struct Place {
    top: tempfile::TempDir,
    home: tempfile::TempDir,
}

struct Answer {
    code: i32,
    out: String,
    err: String,
}

impl Answer {
    fn json(&self) -> Value {
        serde_json::from_str(&self.out).unwrap_or_else(|e| panic!("{e}: {}{}", self.out, self.err))
    }

    fn says(&self, words: &[&str]) {
        for word in words {
            assert!(
                self.out.contains(word) || self.err.contains(word),
                "{word:?} is missing in\n{}\n{}",
                self.out,
                self.err
            );
        }
    }
}

impl Place {
    fn new() -> Place {
        let place = Place {
            top: tempfile::tempdir().unwrap(),
            home: tempfile::tempdir().unwrap(),
        };
        let ws = place.ws();
        std::fs::create_dir_all(ws.join("src")).unwrap();
        std::fs::write(ws.join("src/a.txt"), "one\ntwo\n").unwrap();
        std::fs::write(ws.join("src/b.txt"), "three\n").unwrap();
        std::fs::write(ws.join("notes.md"), "# notes\n").unwrap();
        arkguard_core::license::accept(
            &AppDirs::under(place.home.path()),
            &arkguard_core::license::info().accept_code,
        )
        .unwrap();
        place
    }

    fn ws(&self) -> PathBuf {
        self.top.path().join("project")
    }

    fn file(&self, name: &str, text: &str) -> String {
        let path = self.top.path().join(name);
        std::fs::write(&path, text).unwrap();
        path.to_string_lossy().into_owned()
    }

    fn run_in(&self, folder: &Path, args: &[&str], input: &str) -> Answer {
        let mut child = Command::new(env!("CARGO_BIN_EXE_arkguard"))
            .args(args)
            .current_dir(folder)
            .env("ARKGUARD_HOME", self.home.path())
            .env("USERPROFILE", self.home.path())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(input.as_bytes())
            .unwrap();
        let out = child.wait_with_output().unwrap();
        Answer {
            code: out.status.code().unwrap(),
            out: String::from_utf8(out.stdout).unwrap(),
            err: String::from_utf8(out.stderr).unwrap(),
        }
    }

    fn run(&self, args: &[&str]) -> Answer {
        self.run_in(&self.ws(), args, "")
    }

    fn json(&self, args: &[&str]) -> Value {
        let mut all = vec!["--json"];
        all.extend(args);
        self.run(&all).json()
    }

    fn confirmed(&self, args: &[&str]) -> Answer {
        let shown = self.json(args);
        let plan = shown["plan_id"]
            .as_str()
            .or(shown["plan"]["id"].as_str())
            .unwrap_or_else(|| panic!("no plan in {shown}"))
            .to_owned();
        let mut all = args.to_vec();
        all.extend(["--confirm", &plan]);
        self.run(&all)
    }
}

#[test]
fn agp_1_policy_eval_shows_the_decision_its_rule_and_the_exit_code() {
    let p = Place::new();
    for (action, target, code, words) in [
        (
            "read_file",
            "src/a.txt",
            0,
            vec!["ALLOW", "canonical path", "src/a.txt"],
        ),
        ("write_file", "src/a.txt", 0, vec!["ALLOW_WITH_AUDIT"]),
        (
            "npm install",
            ".",
            1,
            vec!["REQUIRE_APPROVAL", "npm install"],
        ),
        (
            "read_file",
            "..\\outside.txt",
            2,
            vec!["DENY", "RULE-PATH-TRAVERSAL-BLOCK"],
        ),
        (
            "read_file",
            "%TEMP%\\x",
            2,
            vec!["DENY", "the path is ambiguous"],
        ),
        ("read_url", "https://example.com/x", 1, vec!["URL"]),
    ] {
        let shown = p.run(&["policy", "eval", action, target]);
        assert_eq!(shown.code, code, "{action} {target}: {}", shown.out);
        shown.says(&words);
        let json = p.json(&["policy", "eval", action, target]);
        assert!(
            shown
                .out
                .contains(json["verdict"]["rule_id"].as_str().unwrap()),
            "{json}"
        );
    }
}

#[test]
fn pol_2_own_rules_are_previewed_saved_shown_exported_and_cleared() {
    let p = Place::new();
    p.run(&["policy", "rules"]).says(&[
        "your rules: none",
        "built-in rules",
        "RULE-SECRET-LEAK-BLOCK",
    ]);
    let rules = p.file("rules.txt", "DENY src/b.txt\nALLOW cmd:npm install\n");
    let import = ["policy", "rules", "import", &rules];
    p.run(&import).says(&[
        "preview — 2 rules would replace the 0 in use now",
        "can make answers looser",
        "nothing saved yet",
    ]);
    p.run(&["policy", "rules"]).says(&["your rules: none"]);
    let refused = p.run(&[
        "policy",
        "rules",
        "import",
        &rules,
        "--confirm",
        "0000000000000000",
    ]);
    assert_eq!(refused.code, 75, "{}", refused.err);
    let saved = p.confirmed(&import);
    assert_eq!(saved.code, 0, "{}", saved.err);
    saved.says(&["saved 2 rule(s)"]);
    p.run(&["policy", "rules"])
        .says(&["checked first, top to bottom", "src/b.txt", "npm install"]);
    assert_eq!(p.run(&["policy", "eval", "read_file", "src/b.txt"]).code, 2);
    let held = p.run(&["policy", "eval", "npm install", "."]);
    assert_eq!(held.code, 1, "{}", held.out);
    held.says(&["it may read what this rule protects"]);

    let printed = p.run(&["policy", "rules", "export"]);
    let doc: Value = serde_json::from_str(&printed.out).unwrap();
    assert_eq!(doc["rules"].as_array().unwrap().len(), 2);
    let target = p.top.path().join("export.json");
    let target = target.to_string_lossy();
    let export = ["policy", "rules", "export", "--out", &target];
    p.run(&export).says(&["exported 2 rule(s)"]);
    assert_eq!(p.run(&export).code, 77);
    assert_eq!(
        serde_json::from_str::<Value>(&std::fs::read_to_string(&*target).unwrap()).unwrap(),
        doc
    );

    p.run(&["policy", "rules", "clear"])
        .says(&["remove your 2 rule(s)", "nothing removed yet"]);
    p.confirmed(&["policy", "rules", "clear"])
        .says(&["your agent rules were removed"]);
    let from_stdin = p.run_in(&p.ws(), &["policy", "rules", "import", "-"], &printed.out);
    from_stdin.says(&["preview — 2 rules"]);

    let only_allow = p.file("allow.txt", "ALLOW cmd:npm install\n");
    let saved = p.confirmed(&["policy", "rules", "import", &only_allow]);
    assert_eq!(saved.code, 0, "{}", saved.err);
    let looser = p.run(&["policy", "eval", "npm install", "."]);
    assert_eq!(looser.code, 0, "{}", looser.out);
    looser.says(&["looser than the built-in rules alone", "REQUIRE_APPROVAL"]);
}

#[test]
fn io_2_files_that_cannot_be_rules_or_lists_are_refused_by_name() {
    let p = Place::new();
    let missing = p.run(&["policy", "rules", "import", "no-such-file.txt"]);
    assert_eq!(missing.code, 66, "{}", missing.err);
    missing.says(&["no-such-file.txt"]);
    let path = p.top.path().join("not-text.txt");
    std::fs::write(&path, [0xff, 0xfe, 0x00, 0xd8]).unwrap();
    let odd = p.run(&["policy", "rules", "import", &path.to_string_lossy()]);
    assert_eq!(odd.code, 65);
    odd.says(&["is not UTF-8 text"]);
    let long = p.file("long.txt", &"DENY src/a\n".repeat(200_000));
    let long = p.run(&["policy", "rules", "import", &long]);
    assert_eq!(long.code, 65);
    long.says(&["is larger than"]);
    let binary = p.run_in(&p.ws(), &["check", "--patch", "-"], "a\0b");
    assert_eq!(binary.code, 65);
    binary.says(&["binary, not a patch"]);
}

#[test]
fn agp_6_check_paths_lists_every_path_that_would_not_be_read() {
    let p = Place::new();
    let clean = p.run(&["policy", "check-paths"]);
    assert_eq!(clean.code, 0, "{}", clean.out);
    clean.says(&["the workspace on disk", "DENY 0"]);
    std::fs::write(p.ws().join("server.key"), "made up\n").unwrap();
    let walked = p.run(&["policy", "check-paths"]);
    assert_eq!(walked.code, 2, "{}", walked.out);
    walked.says(&["DENY 1", "server.key", "RULE-SECRET-LEAK-BLOCK"]);
    let list = p.run_in(
        &p.ws(),
        &["policy", "check-paths", "--stdin"],
        "src/a.txt\n../other/x.txt\n",
    );
    assert_eq!(list.code, 2, "{}", list.out);
    list.says(&["the list given", "ALLOW 1", "../other/x.txt"]);
}

#[test]
fn sbx_7_the_history_of_a_moved_folder_is_found_linked_and_unlinked() {
    let p = Place::new();
    p.run(&["workspace", "history"])
        .says(&["no history of a moved folder matches"]);
    let made = p.confirmed(&["snapshot", "create", "--label", "before the move"]);
    assert_eq!(made.code, 0, "{}", made.err);
    p.run(&["workspace", "history"])
        .says(&["history of its own"]);
    let moved = p.top.path().join("moved");
    std::fs::rename(p.ws(), &moved).unwrap();
    let found = p.run_in(&moved, &["workspace", "history"], "");
    found.says(&["was at", "1 snapshot(s)", "arkguard workspace link"]);
    let json = p
        .run_in(&moved, &["--json", "workspace", "history"], "")
        .json();
    let id = json["candidates"][0]["id"].as_str().unwrap();
    let plan = json["candidates"][0]["plan_id"].as_str().unwrap();
    let linked = p.run_in(&moved, &["workspace", "link", id, "--confirm", plan], "");
    assert_eq!(linked.code, 0, "{}", linked.err);
    linked.says(&["now uses the history of", "to undo"]);
    p.run_in(&moved, &["snapshot", "list"], "")
        .says(&["before the move"]);
    p.run_in(&moved, &["workspace", "history"], "")
        .says(&["this folder is linked"]);
    let preview = p
        .run_in(&moved, &["--json", "workspace", "unlink"], "")
        .json();
    p.run_in(&moved, &["workspace", "unlink"], "")
        .says(&["Unlink preview — nothing changed yet"]);
    let gone = p.run_in(
        &moved,
        &[
            "workspace",
            "unlink",
            "--confirm",
            preview["plan_id"].as_str().unwrap(),
        ],
        "",
    );
    assert_eq!(gone.code, 0, "{}", gone.err);
    gone.says(&["no longer uses the history of"]);
}

#[test]
fn sbx_7_changes_since_a_snapshot_are_checked_accepted_or_rolled_back() {
    let p = Place::new();
    let made = p.confirmed(&["snapshot", "create"]);
    assert_eq!(made.code, 0, "{}", made.err);
    let list = p.json(&["snapshot", "list"]);
    let id = list["snapshots"][0]["id"].as_str().unwrap().to_owned();
    p.run(&["snapshot", "list"]).says(&[&id]);
    p.run(&["snapshot", "show", &id])
        .says(&["src/a.txt", "notes.md"]);
    p.run(&["snapshot", "verify", &id]).says(&[&id]);

    std::fs::write(p.ws().join("src/a.txt"), "one\nchanged\n").unwrap();
    std::fs::write(p.ws().join("src/new.txt"), "new\n").unwrap();
    std::fs::remove_file(p.ws().join("src/b.txt")).unwrap();
    let scope = "src/**:add,modify,delete";
    let check = ["check", "--since", &id, "--scope", scope];
    let shown = p.run(&check);
    assert!([0, 1].contains(&shown.code), "{}{}", shown.out, shown.err);
    shown.says(&["src/a.txt", "src/new.txt", "src/b.txt"]);
    let outside = p.run(&["check", "--since", &id, "--scope", "docs/**"]);
    assert_eq!(outside.code, 2, "{}", outside.out);

    let back = p.run(&["rollback", &id]);
    assert_eq!(back.code, 0, "{}", back.err);
    back.says(&["src/a.txt", "--confirm"]);
    let done = p.confirmed(&["rollback", &id]);
    assert_eq!(done.code, 0, "{}{}", done.out, done.err);
    assert_eq!(
        std::fs::read_to_string(p.ws().join("src/a.txt")).unwrap(),
        "one\ntwo\n"
    );
    assert!(p.ws().join("src/b.txt").is_file());
}

#[test]
fn red_1_a_scan_names_the_place_of_a_secret_and_never_its_value() {
    let p = Place::new();
    let clean = p.run(&["scan"]);
    assert_eq!(clean.code, 0, "{}", clean.err);
    std::fs::write(p.ws().join("src/a.txt"), format!("key = '{FAKE}'\n")).unwrap();
    std::fs::write(p.ws().join("id_rsa"), "made up\n").unwrap();
    let found = p.run(&["scan"]);
    found.says(&["src/a.txt", "aws-access-key-id", "id_rsa"]);
    for text in [&found.out, &found.err] {
        assert!(!text.contains(FAKE), "{text}");
    }
    assert!(!p.json(&["scan"]).to_string().contains(FAKE));
}

#[test]
fn rel_7_the_terms_and_the_diagnostics_are_shown_in_words() {
    let p = Place::new();
    p.run(&["license"]).says(&["ArkadianGuard Terms of Use"]);
    let code = arkguard_core::license::info().accept_code;
    let again = p.run(&["license", "--accept", &code]);
    assert_eq!(again.code, 0, "{}", again.err);
    let preview = p.run(&["diag"]);
    assert_eq!(preview.code, 0, "{}", preview.err);
    assert!(
        !preview.out.contains(&*p.top.path().to_string_lossy()),
        "{}",
        preview.out
    );
    p.run(&["policy", "show"]).says(&["blast"]);
    let outside = p.run_in(
        &p.ws(),
        &["--workspace", "no-such-folder", "policy", "show"],
        "",
    );
    assert_ne!(outside.code, 0);
}
