#![allow(clippy::unwrap_used, clippy::expect_used)]

use arkguard_core::appdirs::AppDirs;
use arkguard_core::deps::CacheDirs;
use arkguard_core::logs::Channel;
use arkguard_core::ops::{self, CheckInput, CheckSource, Env};
use serde_json::Value;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures")
}

fn patch(name: &str) -> String {
    fixtures()
        .join("patches")
        .join(name)
        .to_string_lossy()
        .to_string()
}

fn copy_dir(from: &Path, to: &Path) {
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let target = to.join(entry.file_name());
        if entry.path().is_dir() {
            std::fs::create_dir_all(&target).unwrap();
            copy_dir(&entry.path(), &target);
        } else {
            std::fs::copy(entry.path(), &target).unwrap();
        }
    }
}

struct Ctx {
    ws: tempfile::TempDir,
    home: tempfile::TempDir,
}

fn setup_without_license() -> Ctx {
    let ws = tempfile::tempdir().unwrap();
    copy_dir(&fixtures().join("basic-repo"), ws.path());
    Ctx {
        ws,
        home: tempfile::tempdir().unwrap(),
    }
}

fn setup() -> Ctx {
    let ctx = setup_without_license();
    arkguard_core::license::accept(
        &AppDirs::under(ctx.home.path()),
        &arkguard_core::license::info().accept_code,
    )
    .unwrap();
    ctx
}

#[test]
#[cfg_attr(
    not(windows),
    ignore = "PLAT-1: the program refuses to run off Windows"
)]
fn rel_7_commands_need_the_license_first() {
    let ctx = setup_without_license();
    let blocked = run(&ctx, &["scan"], None);
    assert_eq!(blocked.code, 77);
    assert!(blocked.err.contains("arkguard license"), "{}", blocked.err);
    assert_eq!(run(&ctx, &["--version"], None).code, 0);
    assert_eq!(run(&ctx, &["help"], None).code, 0);
    let shown = run(&ctx, &["license"], None);
    assert_eq!(shown.code, 0);
    let code = arkguard_core::license::info().accept_code;
    assert!(
        shown.out.contains(&code) && shown.out.contains("ArkadianGuard Terms of Use"),
        "{}",
        shown.out
    );
    assert!(
        shown.out.contains(&format!("' license --accept {code}")),
        "{}",
        shown.out
    );
    assert_eq!(
        run(&ctx, &["license", "--accept", "000000000000"], None).code,
        65
    );
    assert_eq!(run(&ctx, &["scan"], None).code, 77);
    let accepted = run(&ctx, &["license", "--accept", &code], None);
    assert_eq!(accepted.code, 0, "{}", accepted.err);
    assert_eq!(run(&ctx, &["scan"], None).code, 0);
    let json = run(&ctx, &["--json", "license"], None).json();
    assert_eq!(json["status"]["state"], "accepted");
}

#[test]
#[cfg_attr(
    not(windows),
    ignore = "PLAT-1: the program refuses to run off Windows"
)]
fn rel_7_terms_not_accepted_answers_json_with_the_terms_kind() {
    let ctx = setup_without_license();
    let blocked = run(&ctx, &["--json", "scan"], None);
    assert_eq!(blocked.code, 77, "{}", blocked.err);
    let json = blocked.json();
    assert_eq!(json["error"]["kind"], "terms", "{json}");
    assert!(
        json["error"]["message"]
            .as_str()
            .is_some_and(|m| m.starts_with("Terms of Use: not accepted yet")),
        "{json}"
    );
}

struct Run {
    code: i32,
    out: String,
    err: String,
}

impl Run {
    fn json(&self) -> Value {
        serde_json::from_str(&self.out).unwrap_or_else(|e| panic!("{e}: {}", self.out))
    }
}

fn run(ctx: &Ctx, args: &[&str], stdin: Option<&[u8]>) -> Run {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_arkguard"));
    cmd.args(args)
        .current_dir(ctx.ws.path())
        .env("ARKGUARD_HOME", ctx.home.path())
        .env("USERPROFILE", ctx.home.path())
        .stdin(if stdin.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn().unwrap();
    if let Some(data) = stdin {
        child.stdin.take().unwrap().write_all(data).unwrap();
    }
    let out = child.wait_with_output().unwrap();
    Run {
        code: out.status.code().unwrap_or(-1),
        out: String::from_utf8_lossy(&out.stdout).to_string(),
        err: String::from_utf8_lossy(&out.stderr).to_string(),
    }
}

#[test]
#[cfg_attr(
    not(windows),
    ignore = "PLAT-1: the program refuses to run off Windows"
)]
fn gate_7_cli_json_is_the_core_result() {
    let ctx = setup();
    let r = run(
        &ctx,
        &[
            "--json",
            "check",
            "--patch",
            &patch("01-clean.diff"),
            "--scope",
            "src/**",
        ],
        None,
    );
    assert_eq!(r.code, 0, "{}", r.err);
    let cli = r.json();
    let home = tempfile::tempdir().unwrap();
    let env = Env {
        dirs: AppDirs::under(home.path()),
        channel: Channel::Gui,
        caches: CacheDirs::default(),
    };
    let root = ops::open_workspace(&env, ctx.ws.path()).unwrap();
    let core = ops::check(
        &env,
        &root,
        &CheckInput {
            source: CheckSource::PatchFile(PathBuf::from(patch("01-clean.diff"))),
            scope: vec!["src/**".to_owned()],
            ack: None,
        },
    )
    .unwrap();
    let core: Value = serde_json::from_str(&ops::to_json(&core).unwrap()).unwrap();
    assert_eq!(cli["report"], core["report"]);
    assert_eq!(cli["report"]["verdict"]["color"], "green");
}

#[test]
#[cfg_attr(
    not(windows),
    ignore = "PLAT-1: the program refuses to run off Windows"
)]
fn ux_1_exit_code_follows_verdict_color() {
    let ctx = setup();
    let red = run(
        &ctx,
        &[
            "check",
            "--patch",
            &patch("03-secret.diff"),
            "--scope",
            "src/**",
        ],
        None,
    );
    assert_eq!(red.code, 2, "{}", red.out);
    assert!(red.out.contains("🔴") && !red.out.contains("ARKGUARDFAKE"));

    std::fs::write(ctx.ws.path().join("AGENTS.md"), "# Notes\nuse tabs\n").unwrap();
    let agents =
        b"--- a/AGENTS.md\n+++ b/AGENTS.md\n@@ -1,2 +1,2 @@\n # Notes\n-use tabs\n+use spaces\n";
    let first = run(
        &ctx,
        &["--json", "check", "--patch", "-", "--scope", "AGENTS.md"],
        Some(agents),
    );
    assert_eq!(first.code, 2);
    let id = first.json()["hints"][0]["change_set_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let acked = run(
        &ctx,
        &[
            "check",
            "--patch",
            "-",
            "--scope",
            "AGENTS.md",
            "--ack-set",
            &id,
            "--ack",
            "AGENTS.md",
        ],
        Some(agents),
    );
    assert_eq!(acked.code, 1, "{}\n{}", acked.out, acked.err);
}

#[test]
fn errors_have_distinct_exit_codes() {
    let ctx = setup();
    assert_eq!(run(&ctx, &[], None).code, 64);
    assert_eq!(run(&ctx, &["check", "--nope"], None).code, 64);
    assert_eq!(run(&ctx, &["--version"], None).code, 0);
    if !cfg!(windows) {
        return;
    }
    assert_eq!(
        run(
            &ctx,
            &["check", "--patch", "missing.diff", "--scope", "src/**"],
            None
        )
        .code,
        66
    );
    assert_eq!(
        run(
            &ctx,
            &[
                "check",
                "--patch",
                &patch("01-clean.diff"),
                "--scope",
                "/abs"
            ],
            None
        )
        .code,
        65
    );
    let bad = run(
        &ctx,
        &["--json", "snapshot", "show", "0123456789abcdef"],
        None,
    );
    assert_eq!(bad.code, 66);
    assert_eq!(bad.json()["error"]["kind"], "not-found");
}

#[test]
fn plat_1_off_windows_only_help_and_version_run_and_a_hook_still_blocks() {
    let ctx = setup();
    assert_eq!(run(&ctx, &["help"], None).code, 0);
    assert_eq!(run(&ctx, &["--version"], None).code, 0);
    let home_before = std::fs::read_dir(ctx.home.path()).unwrap().count();
    let plain = run(&ctx, &["scan"], None);
    let json = run(&ctx, &["--json", "scan"], None);
    let ws = ctx.ws.path().to_string_lossy().to_string();
    let read_env = serde_json::json!({
        "hook_event_name": "PreToolUse",
        "cwd": ws,
        "tool_name": "Read",
        "tool_input": {"file_path": format!("{ws}\\.env")},
    })
    .to_string();
    let hook = run(
        &ctx,
        &["hook", "claude-code", "--project", ws.as_str()],
        Some(read_env.as_bytes()),
    );
    let secret = "ghp_ARKGUARDFAKE0123456789abcdefghijklmnop";
    let post_input = serde_json::json!({
        "hook_event_name": "PostToolUse",
        "cwd": ws,
        "tool_name": "Bash",
        "tool_input": {"command": "cat x"},
        "tool_response": {"stdout": format!("token {secret}"), "stderr": "", "interrupted": false},
    })
    .to_string();
    let post = run(
        &ctx,
        &["hook", "claude-code", "--project", ws.as_str()],
        Some(post_input.as_bytes()),
    );
    assert_eq!(post.code, 0, "{} {}", post.out, post.err);
    assert!(!post.out.contains(secret), "{}", post.out);
    let post_answer = post.json();
    assert_eq!(
        post_answer["hookSpecificOutput"]["hookEventName"],
        "PostToolUse"
    );
    let updated = post_answer["hookSpecificOutput"]["updatedToolOutput"].to_string();
    if cfg!(windows) {
        assert_eq!(plain.code, 0, "{}", plain.err);
        assert_eq!(json.code, 0, "{}", json.err);
        assert!(!plain.err.contains(ops::PLATFORM_REFUSAL), "{}", plain.err);
        assert_eq!(hook.code, 0, "{}", hook.err);
        assert_eq!(
            hook.json()["hookSpecificOutput"]["permissionDecision"],
            "ask"
        );
        assert!(updated.contains("[[ARKGUARD:"), "{post_answer}");
    } else {
        assert!(updated.contains("withheld"), "{post_answer}");
        assert!(post.err.contains(ops::PLATFORM_REFUSAL), "{}", post.err);
        assert_eq!(plain.code, 77, "{}", plain.err);
        assert_eq!(plain.out, "");
        assert_eq!(
            plain.err.trim_end(),
            format!("error: {}", ops::PLATFORM_REFUSAL)
        );
        assert_eq!(json.code, 77, "{}", json.err);
        let body = json.json();
        assert_eq!(body["error"]["kind"], "platform", "{body}");
        assert_eq!(body["error"]["message"], ops::PLATFORM_REFUSAL);
        assert_eq!(hook.code, 2, "{} {}", hook.out, hook.err);
        assert!(hook.err.contains(ops::PLATFORM_REFUSAL), "{}", hook.err);
        assert_eq!(
            std::fs::read_dir(ctx.home.path()).unwrap().count(),
            home_before
        );
    }
}

#[test]
fn cc_10_a_hook_not_named_first_is_blocked_before_anything_else() {
    let ctx = setup();
    let ws = ctx.ws.path().to_string_lossy().to_string();
    let home_before = std::fs::read_dir(ctx.home.path()).unwrap().count();
    for args in [
        &["--json", "hook", "claude-code", "--project", ws.as_str()][..],
        &["--debug", "hook", "claude-code", "--project", ws.as_str()],
        &["-w", ws.as_str(), "hook", "claude-code"],
    ] {
        let r = run(&ctx, args, None);
        assert_eq!(r.code, 2, "{args:?} {} {}", r.out, r.err);
        assert_eq!(r.out, "", "{args:?}");
        assert!(
            r.err.contains("`hook` must be the first argument"),
            "{args:?} {}",
            r.err
        );
        assert!(!r.err.contains(ops::PLATFORM_REFUSAL), "{}", r.err);
    }
    assert_eq!(
        std::fs::read_dir(ctx.home.path()).unwrap().count(),
        home_before
    );
}

#[test]
fn rel_3_version_output_shows_the_pre_release_label() {
    let ctx = setup();
    let r = run(&ctx, &["--version"], None);
    assert_eq!(r.code, 0);
    assert_eq!(
        r.out.lines().next(),
        Some(format!("arkguard {}", arkguard_core::ENGINE_VERSION).as_str())
    );
    assert!(r.out.contains(arkguard_core::release::STATUS), "{}", r.out);
    for line in arkguard_core::release::LABEL {
        assert!(r.out.contains(line), "{}", r.out);
    }
}

#[test]
#[cfg_attr(
    not(windows),
    ignore = "PLAT-1: the program refuses to run off Windows"
)]
fn rel_10_filled_exe_runs_and_shows_the_recipient() {
    use arkguard_core::recipient::{self, Recipient};
    let version = arkguard_core::ENGINE_VERSION;
    let base = std::fs::read(env!("CARGO_BIN_EXE_arkguard")).unwrap();
    let person = Recipient {
        format: recipient::FORMAT,
        id: "abcd2345".to_owned(),
        name: "\u{0E2A}\u{0E21}\u{0E0A}\u{0E32}\u{0E22} Tester".to_owned(),
        organization: Some("Example Co., Ltd.".to_owned()),
        issued: "2026-09-01".to_owned(),
        evaluation_ends: Some("2026-10-01".to_owned()),
        version: version.to_owned(),
    };
    let mut filled = base.clone();
    recipient::fill_image(&mut filled, &person, version).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let exe = dir.path().join("arkguard.exe");
    std::fs::write(&exe, &filled).unwrap();
    let out = Command::new(&exe).arg("--version").output().unwrap();
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(out.status.success());
    assert_eq!(
        text.lines().next(),
        Some(format!("arkguard {version}+r.abcd2345").as_str())
    );
    assert!(
        text.contains(
            "kit for: \u{0E2A}\u{0E21}\u{0E0A}\u{0E32}\u{0E22} Tester (Example Co., Ltd.)"
        ),
        "{text}"
    );
    assert!(text.contains(recipient::EXPIRED_NOTICE), "{text}");
    let at = filled
        .windows(24)
        .position(|w| w == recipient::marker())
        .unwrap();
    filled[at + 70] ^= 1;
    std::fs::write(&exe, &filled).unwrap();
    let out = Command::new(&exe).arg("--version").output().unwrap();
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(out.status.success());
    assert!(
        text.contains("unreadable") && !text.contains("+r."),
        "{text}"
    );
}

#[test]
#[cfg_attr(
    not(windows),
    ignore = "PLAT-1: the program refuses to run off Windows"
)]
fn sbx_7_snapshot_create_previews_then_needs_the_id() {
    let ctx = setup();
    std::fs::write(ctx.ws.path().join(".env"), "X=1\n").unwrap();
    let preview = run(
        &ctx,
        &["--json", "snapshot", "create", "--label", "base"],
        None,
    );
    assert_eq!(preview.code, 0, "{}", preview.err);
    let json = preview.json();
    let id = json["plan"]["id"].as_str().unwrap().to_owned();
    assert_eq!(json["plan"]["summary"]["skipped"][0]["path"], ".env");
    assert_eq!(
        json["plan"]["summary"]["skipped"][0]["reason"]["kind"],
        "sensitive"
    );
    let human = run(&ctx, &["snapshot", "create", "--label", "base"], None);
    assert!(
        human.out.contains("not kept .env") && human.out.contains(&id),
        "{}",
        human.out
    );
    let list = run(&ctx, &["--json", "snapshot", "list"], None);
    assert_eq!(
        list.json()["snapshots"].as_array().unwrap().len(),
        0,
        "the preview must not create it"
    );

    let wrong = run(
        &ctx,
        &[
            "snapshot",
            "create",
            "--label",
            "base",
            "--confirm",
            "0000000000000000",
        ],
        None,
    );
    assert_eq!(wrong.code, 75);
    let done = run(
        &ctx,
        &[
            "--json",
            "snapshot",
            "create",
            "--label",
            "base",
            "--confirm",
            &id,
        ],
        None,
    );
    assert_eq!(done.code, 0, "{}", done.err);
    assert_eq!(done.json()["snapshot"]["excluded"], 1);
    let list = run(&ctx, &["--json", "snapshot", "list"], None);
    assert_eq!(list.json()["snapshots"].as_array().unwrap().len(), 1);
}

#[test]
#[cfg_attr(
    not(windows),
    ignore = "PLAT-1: the program refuses to run off Windows"
)]
fn sbx_9_snapshot_recover_previews_then_cleans() {
    let ctx = setup();
    let list = run(&ctx, &["--json", "snapshot", "list"], None);
    assert_eq!(list.code, 0, "{}", list.err);
    let root = arkguard_core::paths::WorkspaceRoot::open(ctx.ws.path()).unwrap();
    let snapshots = AppDirs::under(ctx.home.path())
        .vault
        .join("v2")
        .join("workspaces")
        .join(arkguard_core::snapshot::workspace_id(&root))
        .join("snapshots");
    std::fs::write(snapshots.join("abcdefabcdefabcd.pending"), b"").unwrap();
    let list = run(&ctx, &["snapshot", "list"], None);
    assert!(
        list.out.contains("abcdefabcdefabcd") && list.out.contains("snapshot recover"),
        "{}",
        list.out
    );
    let preview = run(&ctx, &["--json", "snapshot", "recover"], None);
    assert_eq!(preview.code, 0, "{}", preview.err);
    let id = preview.json()["plan"]["id"].as_str().unwrap().to_owned();
    assert_eq!(preview.json()["plan"]["remove"][0]["state"], "broken");
    assert!(
        snapshots.join("abcdefabcdefabcd.pending").exists(),
        "the preview deletes nothing"
    );
    let wrong = run(
        &ctx,
        &["snapshot", "recover", "--confirm", "0000000000000000"],
        None,
    );
    assert_eq!(wrong.code, 75);
    let done = run(&ctx, &["snapshot", "recover", "--confirm", &id], None);
    assert_eq!(done.code, 0, "{}", done.err);
    assert!(!snapshots.join("abcdefabcdefabcd.pending").exists());
    let again = run(&ctx, &["snapshot", "recover"], None);
    assert!(again.out.contains("nothing to clean up"), "{}", again.out);
}

#[test]
#[cfg_attr(
    not(windows),
    ignore = "PLAT-1: the program refuses to run off Windows"
)]
fn sbx_8_snapshot_verify_and_export_from_cli() {
    let ctx = setup();
    let preview = run(&ctx, &["--json", "snapshot", "create"], None);
    let plan = preview.json()["plan"]["id"].as_str().unwrap().to_owned();
    let created = run(
        &ctx,
        &["--json", "snapshot", "create", "--confirm", &plan],
        None,
    );
    assert_eq!(created.code, 0, "{}", created.err);
    let id = created.json()["snapshot"]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    let verify = run(&ctx, &["snapshot", "verify"], None);
    assert_eq!(verify.code, 0, "{}", verify.out);
    assert!(verify.out.contains("✓ complete"), "{}", verify.out);

    let out_root = tempfile::tempdir().unwrap();
    let out = out_root
        .path()
        .join("\u{0E01}\u{0E39}\u{0E49}\u{0E04}\u{0E37}\u{0E19}");
    let out_arg = out.to_string_lossy().to_string();
    let ex = run(
        &ctx,
        &["--json", "snapshot", "export", &id, "--out", &out_arg],
        None,
    );
    assert_eq!(ex.code, 0, "{}", ex.err);
    let ex_id = ex.json()["plan"]["id"].as_str().unwrap().to_owned();
    assert!(!out.exists(), "the preview writes nothing");
    let done = run(
        &ctx,
        &[
            "snapshot",
            "export",
            &id,
            "--out",
            &out_arg,
            "--confirm",
            &ex_id,
        ],
        None,
    );
    assert_eq!(done.code, 0, "{}", done.err);
    assert_eq!(
        std::fs::read(out.join("files").join("src").join("app.py")).unwrap(),
        std::fs::read(ctx.ws.path().join("src").join("app.py")).unwrap()
    );
    assert!(out.join("export-summary.json").is_file());
    let inside = run(
        &ctx,
        &[
            "snapshot",
            "export",
            &id,
            "--out",
            "sub-folder-in-workspace",
        ],
        None,
    );
    assert_eq!(
        inside.code, 65,
        "destination inside the workspace = input rejected"
    );
}

#[test]
#[cfg_attr(
    not(windows),
    ignore = "PLAT-1: the program refuses to run off Windows"
)]
fn dep_2_verify_command_fails_closed() {
    let ctx = setup();
    let kit = tempfile::tempdir().unwrap();
    let kit_arg = kit.path().to_string_lossy().to_string();
    assert_eq!(run(&ctx, &["verify", &kit_arg], None).code, 65);
    let exe = b"exe";
    let hash = arkguard_core::digest::sha256_hex(exe);
    std::fs::write(kit.path().join("arkguard.exe"), exe).unwrap();
    std::fs::write(
        kit.path().join("SHA256SUMS"),
        format!("{hash}  arkguard.exe\n"),
    )
    .unwrap();
    std::fs::write(kit.path().join("evil.dll"), b"x").unwrap();
    let no_key = run(&ctx, &["verify", &kit_arg], None);
    assert_eq!(no_key.code, 77);
    assert!(
        no_key.out.contains("keys embedded in the program")
            && no_key.out.contains("SHA256SUMS.sig not found")
            && no_key.out.contains("evil.dll"),
        "{}",
        no_key.out
    );
    let key = fixtures().join("signing").join("release-test.pub.pem");
    let with_key = run(
        &ctx,
        &[
            "--json",
            "verify",
            &kit_arg,
            "--key",
            &key.to_string_lossy(),
        ],
        None,
    );
    assert_eq!(with_key.code, 77);
    let json = with_key.json();
    assert_eq!(json["report"]["signature"]["state"], "failed");
    assert_eq!(json["report"]["files"][0]["state"], "ok");
    assert_eq!(json["report"]["unlisted"][0], "evil.dll");
    let fp = json["key_file_fingerprint"].as_str().unwrap().to_owned();
    assert!(fp.starts_with("SHA256:"), "{fp}");
    let human = run(
        &ctx,
        &["verify", &kit_arg, "--key", &key.to_string_lossy()],
        None,
    );
    assert!(
        human.out.contains(&fp) && human.out.contains("another channel"),
        "{}",
        human.out
    );
    let inside = kit.path().join("release.pub");
    std::fs::copy(&key, &inside).unwrap();
    let self_certified = run(
        &ctx,
        &["verify", &kit_arg, "--key", &inside.to_string_lossy()],
        None,
    );
    assert_eq!(self_certified.code, 77);
    assert!(
        self_certified.err.contains("folder being checked"),
        "{}",
        self_certified.err
    );
}

#[test]
#[cfg_attr(
    not(windows),
    ignore = "PLAT-1: the program refuses to run off Windows"
)]
fn ux_5_apply_and_rollback_need_preview_ids() {
    let ctx = setup();
    let app = ctx.ws.path().join("src").join("app.py");
    let before = std::fs::read(&app).unwrap();
    let p = patch("01-clean.diff");
    let preview = run(
        &ctx,
        &["--json", "apply", "--patch", &p, "--scope", "src/**"],
        None,
    );
    assert_eq!(preview.code, 0, "{}", preview.err);
    let plan_id = preview.json()["id"].as_str().unwrap().to_owned();
    assert_eq!(
        std::fs::read(&app).unwrap(),
        before,
        "the preview does not touch the file"
    );

    let wrong = run(
        &ctx,
        &[
            "apply",
            "--patch",
            &p,
            "--scope",
            "src/**",
            "--confirm",
            "0000000000000000",
        ],
        None,
    );
    assert_eq!(wrong.code, 75);
    assert_eq!(std::fs::read(&app).unwrap(), before);

    let done = run(
        &ctx,
        &[
            "--json",
            "apply",
            "--patch",
            &p,
            "--scope",
            "src/**",
            "--confirm",
            &plan_id,
        ],
        None,
    );
    assert_eq!(done.code, 0, "{}", done.err);
    assert_ne!(std::fs::read(&app).unwrap(), before);
    let snapshot = done.json()["snapshot_id"].as_str().unwrap().to_owned();

    let rb = run(&ctx, &["--json", "rollback", &snapshot], None);
    assert_eq!(rb.code, 0);
    let rb_id = rb.json()["plan"]["id"].as_str().unwrap().to_owned();
    let back = run(&ctx, &["rollback", &snapshot, "--confirm", &rb_id], None);
    assert_eq!(back.code, 0, "{}", back.err);
    assert_eq!(std::fs::read(&app).unwrap(), before);

    let red = run(
        &ctx,
        &[
            "apply",
            "--patch",
            &patch("04-curl-sh.diff"),
            "--scope",
            "src/**",
        ],
        None,
    );
    assert_eq!(red.code, 77);

    let diag = run(&ctx, &["--json", "diag"], None).json();
    for chain in diag["bundle"]["chains"].as_array().unwrap() {
        assert!(chain["report"]["broken"].is_null(), "{chain}");
        if chain["kind"] != "agent" {
            assert!(chain["report"]["entries"].as_u64().unwrap() > 0, "{chain}");
        }
    }
}

#[test]
#[cfg_attr(
    not(windows),
    ignore = "PLAT-1: the program refuses to run off Windows"
)]
fn report_is_not_overwritten_without_flag() {
    let ctx = setup();
    let target = ctx.home.path().join("r.html");
    let t = target.to_string_lossy().to_string();
    let p = patch("03-secret.diff");
    let first = run(
        &ctx,
        &["check", "--patch", &p, "--scope", "src/**", "--report", &t],
        None,
    );
    assert_eq!(first.code, 2);
    let text = std::fs::read_to_string(&target).unwrap();
    assert!(text.starts_with("<!doctype html>") && !text.contains("ARKGUARDFAKE"));
    let again = run(
        &ctx,
        &[
            "check", "--patch", &p, "--scope", "src/**", "--report", &t, "--format", "md",
        ],
        None,
    );
    assert_eq!(again.code, 77, "{}", again.err);
    assert_eq!(std::fs::read_to_string(&target).unwrap(), text);
    let forced = run(
        &ctx,
        &[
            "check",
            "--patch",
            &p,
            "--scope",
            "src/**",
            "--report",
            &t,
            "--format",
            "md",
            "--overwrite",
        ],
        None,
    );
    assert_eq!(forced.code, 2);
    assert!(std::fs::read_to_string(&target).unwrap().starts_with('#'));
}

#[test]
#[cfg_attr(
    not(windows),
    ignore = "PLAT-1: the program refuses to run off Windows"
)]
fn context_bundle_goes_to_stdout_redacted() {
    let ctx = setup();
    std::fs::write(
        ctx.ws.path().join("src").join("keys.py"),
        "KEY = 'AKIAARKGUARDFAKE0001'\n",
    )
    .unwrap();
    let r = run(&ctx, &["context", "--include", "src/**"], None);
    assert_eq!(r.code, 0, "{}", r.err);
    assert!(r.out.starts_with("# Context from ArkadianGuard"));
    assert!(!r.out.contains("ARKGUARDFAKE") && r.out.contains("[[ARKGUARD:"));
    assert!(r.err.contains("secret(s) replaced"));
}

#[test]
#[cfg_attr(
    not(windows),
    ignore = "PLAT-1: the program refuses to run off Windows"
)]
fn log_3_debug_log_has_a_label_and_is_removed() {
    let ctx = setup();
    let r = run(&ctx, &["--debug", "scan"], None);
    assert_eq!(r.code, 0);
    assert!(r.err.contains("debug log is on"), "{}", r.err);
    assert!(r.err.contains("ARKGUARD_HOME"), "data store moved banner");
    let leftovers: Vec<String> = std::fs::read_dir(ctx.home.path().join("logs"))
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().to_string())
        .filter(|n| n.starts_with("debug-"))
        .collect();
    assert!(leftovers.is_empty(), "{leftovers:?}");
}

#[test]
#[cfg_attr(
    not(windows),
    ignore = "PLAT-1: the program refuses to run off Windows"
)]
fn policy_check_exit_codes() {
    let ctx = setup();
    let file = ctx.home.path().join("p.toml");
    std::fs::write(&file, "version = 1\n").unwrap();
    let f = file.to_string_lossy().to_string();
    assert_eq!(run(&ctx, &["policy", "check", &f], None).code, 0);
    std::fs::write(&file, "version = 1\nzzz = 1\n").unwrap();
    assert_eq!(run(&ctx, &["policy", "check", &f], None).code, 1);
    std::fs::write(&file, "version = [").unwrap();
    assert_eq!(run(&ctx, &["policy", "check", &f], None).code, 65);
    let show = run(&ctx, &["policy", "show"], None);
    assert_eq!(show.code, 0);
    assert!(show.out.contains("POL-2"));
}

fn allowed_spawn(path: &Path, shipped: &str, at: usize) -> bool {
    let in_cli_src = path
        .parent()
        .is_some_and(|p| p.ends_with(Path::new("cli").join("src")));
    if path.file_name().is_none_or(|n| n != "main.rs") || !in_cli_src {
        return false;
    }
    let Some(start) = shipped.find("\nfn run_agent(") else {
        return false;
    };
    let end = shipped[start + 1..]
        .find("\nfn ")
        .map_or(shipped.len(), |e| start + 1 + e);
    (start..end).contains(&at)
}

#[test]
fn io_3_core_never_spawns_and_cli_spawns_only_the_checked_claude() {
    let pattern =
        regex::Regex::new(r"process::(\{[^}]*)?\bCommand\b|CreateProcess|ShellExecute|WinExec")
            .unwrap();
    let tests_module =
        regex::Regex::new(r"(?m)^#\[cfg\(test\)\]\r?\n(pub\(crate\) )?mod tests \{").unwrap();
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let mut checked = 0;
    let mut spawns = 0;
    for dir in [root.join("core").join("src"), root.join("cli").join("src")] {
        for entry in std::fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            if path.extension().is_some_and(|e| e == "rs") {
                let text = std::fs::read_to_string(&path).unwrap();
                let shipped = tests_module
                    .find(&text)
                    .map_or(text.as_str(), |m| &text[..m.start()]);
                for m in pattern.find_iter(shipped) {
                    if allowed_spawn(&path, shipped, m.start()) {
                        spawns += 1;
                        continue;
                    }
                    panic!("{} creates a process ({})", path.display(), m.as_str());
                }
                checked += 1;
            }
        }
    }
    assert!(checked >= 20, "must scan real files ({checked})");
    assert_eq!(spawns, 1, "exactly one process start: run_agent in main.rs");
    let main = root.join("cli").join("src").join("main.rs");
    let other = root.join("cli").join("src").join("output.rs");
    let text = "fn a() {}\nfn run_agent() { x }\nfn b() { y }\n";
    assert!(allowed_spawn(&main, text, text.find('x').unwrap()));
    assert!(!allowed_spawn(&main, text, text.find('y').unwrap()));
    assert!(!allowed_spawn(&other, text, text.find('x').unwrap()));
    assert!(pattern.is_match("use std::process::Command;"));
    assert!(pattern.is_match("use std::process::{ExitCode, Command};"));
    assert!(!pattern.is_match("use std::process::ExitCode;"));
}

#[test]
fn io_3_the_hook_can_start_only_this_program_itself() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let mut found = Vec::new();
    for dir in [root.join("core").join("src"), root.join("cli").join("src")] {
        for entry in std::fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            if path.extension().is_some_and(|e| e == "rs") {
                let text = std::fs::read_to_string(&path).unwrap();
                let uses = text.matches("start_detached").count();
                found.extend(std::iter::repeat_n(path, uses));
            }
        }
    }
    let window = root.join("cli").join("src").join("window.rs");
    assert_eq!(found.len(), 1, "one detached start in all sources");
    assert_eq!(found[0], window);
    let text = std::fs::read_to_string(&window)
        .unwrap()
        .replace("\r\n", "\n");
    let (_, starter) = text
        .split_once("\nimpl WindowStarter for OwnProgram {\n")
        .unwrap();
    let (starter, _) = starter.split_once("\n}\n").unwrap();
    assert!(starter.contains("let exe = std::env::current_exe()"));
    assert!(starter.contains("arkguard_winsec::start_detached(&exe, args)"));
}

#[test]
fn cc_10_hook_fails_closed_with_exit_2() {
    let ctx = setup();
    let ws = ctx.ws.path().to_string_lossy().to_string();
    let call = |tool: &str, input: Value| {
        serde_json::json!({
            "hook_event_name": "PreToolUse",
            "cwd": ws,
            "tool_name": tool,
            "tool_input": input,
        })
        .to_string()
    };
    let read_env = call(
        "Read",
        serde_json::json!({"file_path": format!("{ws}\\.env")}),
    );
    let hook = ["hook", "claude-code", "--workspace", ws.as_str()];
    let plugin = ["hook", "claude-code", "--project", ws.as_str()];
    let ok = call(
        "Read",
        serde_json::json!({"file_path": format!("{ws}\\README.md")}),
    );
    if !cfg!(windows) {
        let fresh = setup_without_license();
        for (who, args, input) in [
            (&ctx, &hook[..], read_env.as_bytes()),
            (&ctx, &plugin[..], read_env.as_bytes()),
            (&ctx, &hook[..], ok.as_bytes()),
            (&ctx, &plugin[..], ok.as_bytes()),
            (&ctx, &hook[..], &b"{"[..]),
            (&ctx, &["hook", "claude-code"][..], ok.as_bytes()),
            (
                &ctx,
                &["hook", "claude-code", "--workspace", &ws, "--project", &ws][..],
                ok.as_bytes(),
            ),
            (
                &ctx,
                &["hook", "gemini", "--workspace", &ws][..],
                ok.as_bytes(),
            ),
            (&fresh, &hook[..], ok.as_bytes()),
        ] {
            let r = run(who, args, Some(input));
            assert_eq!((r.code, r.out.as_str()), (2, ""), "{args:?} {}", r.err);
        }
        let r = run(&ctx, &["scan", "--", "x"], None);
        assert_eq!(r.code, 64, "{}", r.err);
        return;
    }
    let r = run(&ctx, &hook, Some(read_env.as_bytes()));
    assert_eq!(r.code, 2, "{}", r.err);
    assert!(r.err.contains("arkguard init"), "{}", r.err);
    let r = run(&ctx, &plugin, Some(read_env.as_bytes()));
    assert_eq!(r.code, 0, "{}", r.err);
    let out = r.json();
    assert_eq!(out["hookSpecificOutput"]["permissionDecision"], "ask");
    assert!(
        out["hookSpecificOutput"]["permissionDecisionReason"]
            .as_str()
            .is_some_and(|why| why.contains("arkguard init --workspace")),
        "{out}"
    );
    assert_eq!(
        run(
            &ctx,
            &["hook", "claude-code", "--workspace", &ws, "--project", &ws],
            Some(read_env.as_bytes())
        )
        .code,
        2
    );
    let init = run(
        &ctx,
        &[
            "init",
            "--agent",
            "claude-code",
            "--vault-quota",
            "5-snapshots,2GB",
        ],
        None,
    );
    assert_eq!(init.code, 0, "{}", init.err);
    assert!(
        init.out.contains("[ALLOW] Workspace boundary set to ."),
        "{}",
        init.out
    );
    assert!(
        init.out
            .contains("[AUDIT] ArkadianVault ready: 5 snapshots / 2 GB"),
        "{}",
        init.out
    );
    let r = run(&ctx, &hook, Some(read_env.as_bytes()));
    assert_eq!(r.code, 0, "{}", r.err);
    assert_eq!(r.json()["hookSpecificOutput"]["permissionDecision"], "deny");
    let r = run(&ctx, &plugin, Some(read_env.as_bytes()));
    assert_eq!(r.code, 0, "{}", r.err);
    assert_eq!(r.json()["hookSpecificOutput"]["permissionDecision"], "deny");
    let r = run(&ctx, &hook, Some(ok.as_bytes()));
    assert_eq!((r.code, r.out.trim()), (0, ""), "{}", r.err);
    assert_eq!(run(&ctx, &hook, Some(b"{")).code, 2);
    assert_eq!(
        run(&ctx, &["hook", "claude-code"], Some(ok.as_bytes())).code,
        2
    );
    assert_eq!(
        run(
            &ctx,
            &["hook", "gemini", "--workspace", &ws],
            Some(ok.as_bytes())
        )
        .code,
        2
    );
    let fresh = setup_without_license();
    let r = run(&fresh, &hook, Some(ok.as_bytes()));
    assert_eq!(r.code, 2);
    assert!(
        r.err.contains("full command for a PowerShell window: & '") && r.err.contains("' license"),
        "{}",
        r.err
    );
    let r = run(
        &ctx,
        &["run", "claude", "--", "--dangerously-skip-permissions"],
        None,
    );
    assert_eq!(r.code, 77, "{}", r.err);
    let r = run(&ctx, &["scan", "--", "x"], None);
    assert_eq!(r.code, 64, "{}", r.err);
}

#[test]
#[cfg_attr(
    not(windows),
    ignore = "PLAT-1: the program refuses to run off Windows"
)]
fn vlt_4_the_vault_commands_list_search_and_restore() {
    let ctx = setup();
    let ws = ctx.ws.path().to_string_lossy().to_string();
    assert_eq!(run(&ctx, &["init", "--agent", "claude-code"], None).code, 0);
    std::fs::write(ctx.ws.path().join("notes.txt"), "line one\nline two\n").unwrap();
    let write = serde_json::json!({
        "hook_event_name": "PreToolUse",
        "cwd": ws,
        "tool_name": "Write",
        "tool_use_id": "w1",
        "tool_input": {"file_path": ctx.ws.path().join("notes.txt"), "content": "x"},
    })
    .to_string();
    let r = run(
        &ctx,
        &["hook", "claude-code", "--workspace", &ws],
        Some(write.as_bytes()),
    );
    assert_eq!((r.code, r.out.trim()), (0, ""), "{}", r.err);
    std::fs::write(ctx.ws.path().join("notes.txt"), "BROKEN\n").unwrap();
    let list = run(&ctx, &["--json", "vault"], None).json();
    assert_eq!(list["usage"]["snapshots"], 1);
    let id = list["snapshots"][0]["id"].as_str().unwrap().to_owned();
    assert_eq!(
        run(&ctx, &["--json", "vault", "--search", "NOTES"], None).json()["snapshots"][0]["id"],
        id.as_str()
    );
    assert!(
        run(
            &ctx,
            &["--json", "vault", "list", "--search", "nothing"],
            None
        )
        .json()["snapshots"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    let plan = run(&ctx, &["vault", "restore", &id], None);
    assert!(plan.out.contains("can be undone"), "{}", plan.out);
    let plan_id = run(&ctx, &["--json", "vault", "restore", &id], None).json()["plan_id"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(
        std::fs::read_to_string(ctx.ws.path().join("notes.txt")).unwrap(),
        "BROKEN\n"
    );
    assert_eq!(
        run(
            &ctx,
            &["vault", "restore", &id, "--confirm", "0000000000000000"],
            None
        )
        .code,
        75
    );
    let done = run(
        &ctx,
        &["vault", "restore", &id, "--confirm", &plan_id],
        None,
    );
    assert_eq!(done.code, 0, "{}", done.err);
    assert_eq!(
        std::fs::read_to_string(ctx.ws.path().join("notes.txt")).unwrap(),
        "line one\nline two\n"
    );
    assert_eq!(
        run(&ctx, &["--json", "vault"], None).json()["usage"]["snapshots"],
        2
    );
    let activity = run(&ctx, &["activity"], None);
    assert!(
        activity.out.contains("COPY KEPT") && activity.out.contains("RESTORED"),
        "{}",
        activity.out
    );
    assert_eq!(run(&ctx, &["vault", "restore"], None).code, 64);
    assert_eq!(run(&ctx, &["vault", "drop"], None).code, 64);
}

#[test]
#[cfg_attr(
    not(windows),
    ignore = "PLAT-1: the program refuses to run off Windows"
)]
fn apr_5_init_preset_and_rules_check() {
    let ctx = setup();
    let r = run(
        &ctx,
        &["init", "--agent", "claude-code", "--preset", "cobol"],
        None,
    );
    assert_eq!(r.code, 65, "{}", r.err);
    assert_eq!(run(&ctx, &["vault"], None).code, 66);
    let r = run(
        &ctx,
        &["init", "--agent", "claude-code", "--preset", "rust"],
        None,
    );
    assert_eq!(r.code, 0, "{}", r.err);
    assert!(r.out.contains("Preset rust: 7 rules added"), "{}", r.out);
    let check = run(&ctx, &["policy", "rules", "check"], None);
    assert_eq!(check.code, 0, "{}", check.out);
    assert!(check.out.contains("usable"), "{}", check.out);
    let bad = ctx.ws.path().join("bad.txt");
    std::fs::write(&bad, "MAYBE x\n").unwrap();
    let r = run(
        &ctx,
        &["policy", "rules", "check", &bad.to_string_lossy()],
        None,
    );
    assert_eq!(r.code, 65);
    assert!(
        r.out.contains("line 1: MAYBE x") && r.out.contains("NOT used"),
        "{}",
        r.out
    );
}

#[test]
#[cfg_attr(
    not(windows),
    ignore = "PLAT-1: the program refuses to run off Windows"
)]
fn pol_3_the_hook_tells_the_user_that_a_broken_rules_file_is_not_used() {
    let ctx = setup();
    let ws = ctx.ws.path().to_string_lossy().into_owned();
    let made = run(
        &ctx,
        &["init", "--agent", "claude-code", "--preset", "rust"],
        None,
    );
    assert_eq!(made.code, 0, "{}", made.err);
    let call = serde_json::json!({
        "session_id": "t",
        "hook_event_name": "PreToolUse",
        "cwd": ws,
        "tool_name": "Read",
        "tool_input": {"file_path": ctx.ws.path().join("README.md")},
    })
    .to_string();
    let hook = ["hook", "claude-code", "--workspace", ws.as_str()];
    let quiet = run(&ctx, &hook, Some(call.as_bytes()));
    assert_eq!((quiet.code, quiet.out.trim()), (0, ""), "{}", quiet.err);
    let folder = AppDirs::under(ctx.home.path()).config.join("agent-rules");
    let file = std::fs::read_dir(&folder)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .find(|path| path.extension().is_some_and(|ext| ext == "txt"))
        .unwrap();
    std::fs::write(&file, "DENY **\nMAYBE x\n").unwrap();
    for _ in 0..2 {
        let told = run(&ctx, &hook, Some(call.as_bytes()));
        assert_eq!(told.code, 0, "{}", told.err);
        let reply = told.json();
        let message = reply["systemMessage"].as_str().unwrap_or_default();
        assert!(
            message.contains("your agent rules in") && message.contains("are not used"),
            "{reply}"
        );
        assert_eq!(
            reply["hookSpecificOutput"]["permissionDecision"], "ask",
            "{reply}"
        );
    }
    let plan = run(&ctx, &["--json", "policy", "rules", "clear"], None).json();
    let cleared = run(
        &ctx,
        &[
            "policy",
            "rules",
            "clear",
            "--confirm",
            plan["plan_id"].as_str().unwrap(),
        ],
        None,
    );
    assert_eq!(cleared.code, 0, "{}", cleared.err);
    let quiet = run(&ctx, &hook, Some(call.as_bytes()));
    assert_eq!((quiet.code, quiet.out.trim()), (0, ""), "{}", quiet.err);
}

#[test]
#[cfg_attr(
    not(windows),
    ignore = "PLAT-1: the program refuses to run off Windows"
)]
fn red_3_redaction_show_and_set() {
    let ctx = setup();
    let show = run(&ctx, &["redaction"], None);
    assert_eq!(show.code, 0, "{}", show.err);
    assert!(
        show.out.contains("github-token") && show.out.contains("on (always)"),
        "{}",
        show.out
    );
    assert_eq!(
        run(&ctx, &["redaction", "set", "github-token", "off"], None).code,
        77
    );
    let plan = run(
        &ctx,
        &["--json", "redaction", "set", "email-address", "off"],
        None,
    )
    .json();
    let id = plan["plan_id"].as_str().unwrap().to_owned();
    let r = run(
        &ctx,
        &["redaction", "set", "email-address", "off", "--confirm", &id],
        None,
    );
    assert_eq!(r.code, 0, "{}", r.err);
    assert!(run(&ctx, &["redaction"], None).out.contains("OFF"));
    for bad in [
        &["redaction", "set", "email-address"][..],
        &["redaction", "set", "email-address", "maybe"],
        &["redaction", "drop"],
    ] {
        assert_eq!(run(&ctx, bad, None).code, 64, "{bad:?}");
    }
}

#[test]
#[cfg_attr(
    not(windows),
    ignore = "PLAT-1: the program refuses to run off Windows"
)]
fn apr_3_approve_lists_previews_and_confirms_only_at_a_console() {
    let ctx = setup();
    let ws = ctx.ws.path().to_string_lossy().to_string();
    assert_eq!(run(&ctx, &["init", "--agent", "claude-code"], None).code, 0);
    let bash = serde_json::json!({
        "hook_event_name": "PreToolUse",
        "cwd": ws,
        "tool_name": "Bash",
        "tool_use_id": "b1",
        "tool_input": {"command": "npm install"},
    })
    .to_string();
    let r = run(
        &ctx,
        &["hook", "claude-code", "--workspace", &ws],
        Some(bash.as_bytes()),
    );
    assert!(r.out.contains("\"ask\""), "{} {}", r.out, r.err);
    let list = run(&ctx, &["approve"], None);
    assert!(
        list.out.contains(" 1. ") && list.out.contains("npm install"),
        "{}",
        list.out
    );
    let by_call = run(&ctx, &["--json", "approve", "--call", "b1"], None).json();
    let plan = run(&ctx, &["--json", "approve", "1"], None).json();
    assert_eq!(plan["rule_line"], "AUDIT cmd:npm install");
    assert_eq!(by_call["plan_id"], plan["plan_id"]);
    let plan_id = plan["plan_id"].as_str().unwrap();
    let r = run(&ctx, &["approve", "1", "--confirm", plan_id], None);
    assert_eq!(r.code, 77, "{}", r.err);
    assert!(r.err.contains("interactive console"), "{}", r.err);
    assert_eq!(
        run(
            &ctx,
            &["--json", "approve", "--command", "npm install"],
            None
        )
        .json()["plan_id"],
        plan["plan_id"]
    );
    for bad in [
        &["approve", "0"][..],
        &["approve", "1", "--call", "b1"],
        &["approve", "--file", "a.txt"],
        &["approve", "--confirm", "x"],
    ] {
        assert_eq!(run(&ctx, bad, None).code, 64, "{bad:?}");
    }
}

#[test]
#[cfg_attr(
    not(windows),
    ignore = "PLAT-1: the program refuses to run off Windows"
)]
fn log_2_log_verify_finds_the_edited_line() {
    let ctx = setup();
    let plan = run(
        &ctx,
        &["--json", "redaction", "set", "email-address", "off"],
        None,
    )
    .json();
    let id = plan["plan_id"].as_str().unwrap().to_owned();
    let done = run(
        &ctx,
        &["redaction", "set", "email-address", "off", "--confirm", &id],
        None,
    );
    assert_eq!(done.code, 0, "{}", done.err);

    let good = run(&ctx, &["log", "verify"], None);
    assert_eq!(good.code, 0, "{}", good.err);
    assert!(good.out.contains("audit: chain intact"), "{}", good.out);
    assert!(good.out.contains("agent: chain intact — 0"), "{}", good.out);
    assert!(good.out.contains("anchors: a file"), "{}", good.out);
    let json = run(&ctx, &["--json", "log", "verify", "audit"], None).json();
    assert_eq!(json["ok"], true);
    assert_eq!(json["reports"].as_array().unwrap().len(), 1);
    assert_eq!(run(&ctx, &["log", "verify", "debug"], None).code, 64);
    assert_eq!(run(&ctx, &["log"], None).code, 64);

    let logs = AppDirs::under(ctx.home.path()).logs;
    let file = std::fs::read_dir(&logs)
        .unwrap()
        .map(|e| e.unwrap().path())
        .find(|p| {
            p.file_name()
                .is_some_and(|n| n.to_string_lossy().starts_with("audit-"))
        })
        .unwrap();
    let text = std::fs::read_to_string(&file).unwrap();
    std::fs::write(&file, text.replacen("redaction-rule", "redaction-rulf", 1)).unwrap();

    let bad = run(&ctx, &["log", "verify", "audit"], None);
    assert_eq!(bad.code, 77, "{}", bad.out);
    assert!(
        bad.err.contains("BROKEN") && bad.err.contains("line 1") && bad.err.contains("edited"),
        "{}",
        bad.err
    );
    let json = run(&ctx, &["--json", "log", "verify"], None).json();
    assert_eq!(json["ok"], false);
    assert_eq!(json["reports"][0]["broken"]["line"], 1);
}

#[test]
#[cfg_attr(
    not(windows),
    ignore = "PLAT-1: the program refuses to run off Windows"
)]
fn log_6_cut_and_rewritten_logs_are_found_by_the_anchors() {
    let ctx = setup();
    for rule in ["email-address", "thai-phone-number"] {
        let plan = run(&ctx, &["--json", "redaction", "set", rule, "off"], None).json();
        let id = plan["plan_id"].as_str().unwrap().to_owned();
        let args = ["redaction", "set", rule, "off", "--confirm", &id];
        assert_eq!(run(&ctx, &args, None).code, 0);
    }
    assert_eq!(run(&ctx, &["log", "verify", "audit"], None).code, 0);
    let logs = AppDirs::under(ctx.home.path()).logs;
    let file = std::fs::read_dir(&logs)
        .unwrap()
        .map(|e| e.unwrap().path())
        .find(|p| {
            p.file_name()
                .is_some_and(|n| n.to_string_lossy().starts_with("audit-"))
        })
        .unwrap();
    let text = std::fs::read_to_string(&file).unwrap();
    let lines: Vec<&str> = text.lines().collect();
    assert!(lines.len() >= 2, "{text}");

    std::fs::write(&file, format!("{}\n", lines[0])).unwrap();
    let cut = run(&ctx, &["log", "verify", "audit"], None);
    assert_eq!(cut.code, 77, "{}", cut.out);
    assert!(cut.err.contains("cut from the end"), "{}", cut.err);

    let mut value: Value = serde_json::from_str(lines[0]).unwrap();
    let map = value.as_object_mut().unwrap();
    map.remove("hash");
    map.insert("user".into(), Value::from("someone-else"));
    let hash = arkguard_core::digest::sha256_hex(
        arkguard_core::logs::canonical_json(&Value::Object(map.clone())).as_bytes(),
    );
    map.insert("hash".into(), Value::from(hash));
    std::fs::write(&file, format!("{}\n", Value::Object(map.clone()))).unwrap();
    let rewritten = run(&ctx, &["log", "verify", "audit"], None);
    assert_eq!(rewritten.code, 77, "{}", rewritten.out);
    assert!(rewritten.err.contains("anchored"), "{}", rewritten.err);
}

#[test]
#[cfg_attr(
    not(windows),
    ignore = "PLAT-1: the program refuses to run off Windows"
)]
fn log_7_export_can_be_checked_from_the_folder_alone() {
    let ctx = setup();
    for rule in ["email-address", "thai-phone-number"] {
        let plan = run(&ctx, &["--json", "redaction", "set", rule, "off"], None).json();
        let id = plan["plan_id"].as_str().unwrap().to_owned();
        let args = ["redaction", "set", rule, "off", "--confirm", &id];
        assert_eq!(run(&ctx, &args, None).code, 0);
    }
    let plan = run(
        &ctx,
        &["--json", "log", "export", "audit", "--format", "csv"],
        None,
    )
    .json();
    assert_eq!(plan["manifest"]["entries"], 2);
    let id = plan["plan_id"].as_str().unwrap().to_owned();
    let folder = ctx.ws.path().join("out");
    let out = folder.to_str().unwrap();

    assert_eq!(
        run(&ctx, &["log", "export", "audit", "--out", out], None).code,
        64
    );
    let args = [
        "log",
        "export",
        "audit",
        "--format",
        "csv",
        "--out",
        out,
        "--confirm",
    ];
    let stale = [&args[..], &["0000000000000000"]].concat();
    assert_ne!(run(&ctx, &stale, None).code, 0);
    assert!(!folder.exists());
    let good = [&args[..], &[id.as_str()]].concat();
    let done = run(&ctx, &good, None);
    assert_eq!(done.code, 0, "{}", done.err);
    assert!(folder.join("readable.csv").is_file());

    let check = run(&ctx, &["log", "verify-export", out], None);
    assert_eq!(check.code, 0, "{}", check.err);
    assert!(
        check.out.contains("export intact — 2 entries"),
        "{}",
        check.out
    );
    assert!(
        check.out.contains("Whoever remakes both files"),
        "{}",
        check.out
    );

    let plan = run(&ctx, &["--json", "log", "export", "audit"], None).json();
    assert_eq!(plan["manifest"]["entries"], 3);
    let id = plan["plan_id"].as_str().unwrap().to_owned();
    let again = run(
        &ctx,
        &["log", "export", "audit", "--out", out, "--confirm", &id],
        None,
    );
    assert_eq!(again.code, 77, "{}", again.err);

    let file = folder.join("audit.jsonl");
    let text = std::fs::read_to_string(&file).unwrap();
    std::fs::write(&file, text.replacen("redaction-rule", "redaction-rulf", 1)).unwrap();
    let edited = run(&ctx, &["--json", "log", "verify-export", out], None);
    assert_eq!(edited.code, 77);
    let first = text.lines().next().unwrap();
    std::fs::write(&file, format!("{first}\n")).unwrap();
    let cut = run(&ctx, &["log", "verify-export", out], None);
    assert_eq!(cut.code, 77);
    assert!(cut.err.contains("SHA-256"), "{}", cut.err);

    assert_eq!(
        run(&ctx, &["log", "export", "audit", "--since", "soon"], None).code,
        65
    );
    assert_eq!(
        run(
            &ctx,
            &["log", "export", "audit", "--since", "2999-01-01"],
            None
        )
        .code,
        65
    );
    assert_eq!(
        run(&ctx, &["log", "verify-export", "nowhere"], None).code,
        65
    );
    let plan = run(&ctx, &["--json", "log", "export", "audit"], None).json();
    let id = plan["plan_id"].as_str().unwrap().to_owned();
    let second = ctx.ws.path().join("second");
    let second = second.to_str().unwrap();
    let args = ["log", "export", "audit", "--out", second, "--confirm", &id];
    assert_eq!(run(&ctx, &args, None).code, 0);
    let here = run(&ctx, &["log", "verify-export", second, "--here"], None);
    assert_eq!(here.code, 0, "{}", here.err);
    assert!(
        here.out.contains("match the anchors of this machine"),
        "{}",
        here.out
    );
    let elsewhere = setup();
    let other = run(
        &elsewhere,
        &["log", "verify-export", second, "--here"],
        None,
    );
    assert_eq!(other.code, 77, "{}", other.out);

    let logs = AppDirs::under(ctx.home.path()).logs;
    let audit = std::fs::read_dir(&logs)
        .unwrap()
        .map(|e| e.unwrap().path())
        .find(|p| {
            p.file_name()
                .is_some_and(|n| n.to_string_lossy().starts_with("audit-"))
        })
        .unwrap();
    let text = std::fs::read_to_string(&audit).unwrap();
    std::fs::write(&audit, text.replacen("redaction-rule", "redaction-rulf", 1)).unwrap();
    let damaged = run(&ctx, &["log", "export", "audit"], None);
    assert_eq!(damaged.code, 77, "{}", damaged.err);
    assert!(damaged.err.contains("not exported"), "{}", damaged.err);
}

#[test]
#[cfg_attr(
    not(windows),
    ignore = "PLAT-1: the program refuses to run off Windows"
)]
fn log_6_false_or_unreadable_anchors_are_said_out_loud() {
    let ctx = setup();
    let plan = run(
        &ctx,
        &["--json", "redaction", "set", "email-address", "off"],
        None,
    )
    .json();
    let id = plan["plan_id"].as_str().unwrap().to_owned();
    let args = ["redaction", "set", "email-address", "off", "--confirm", &id];
    assert_eq!(run(&ctx, &args, None).code, 0);
    let file = AppDirs::under(ctx.home.path()).logs.join("anchors.txt");
    let text = std::fs::read_to_string(&file).unwrap();
    let store = text
        .split("store=")
        .nth(1)
        .unwrap()
        .split(' ')
        .next()
        .unwrap();
    let forged = format!(
        "{text}arkguard-anchor v1 store={store} kind=audit seq=18446744073709551615 hash=00\n"
    );
    std::fs::write(&file, forged).unwrap();

    let alarm = run(&ctx, &["log", "verify", "audit"], None);
    assert_eq!(alarm.code, 77, "{}", alarm.out);
    assert!(alarm.err.contains("false anchor"), "{}", alarm.err);
    let plan = run(&ctx, &["--json", "log", "export", "audit"], None);
    assert_eq!(plan.code, 0, "{}", plan.err);
    let plan = plan.json();
    assert_eq!(plan["manifest"]["warnings"].as_array().unwrap().len(), 1);

    std::fs::remove_file(&file).unwrap();
    std::fs::create_dir(&file).unwrap();
    let unread = run(&ctx, &["--json", "log", "verify", "audit"], None);
    assert_eq!(unread.code, 77, "{}", unread.out);
    assert_eq!(unread.json()["ok"], false);
    let plan = run(&ctx, &["--json", "log", "export", "audit"], None).json();
    let warnings = plan["manifest"]["warnings"].to_string();
    assert!(warnings.contains("could not be read"), "{warnings}");
}

#[test]
fn cc_11_a_failing_post_hook_withholds_the_result() {
    let ctx = setup();
    let fresh = setup_without_license();
    let ws = ctx.ws.path().to_string_lossy().to_string();
    let secret = "ghp_ARKGUARDFAKE0123456789abcdefghijklmnop";
    let post = serde_json::json!({
        "hook_event_name": "PostToolUse",
        "cwd": ws,
        "tool_name": "Bash",
        "tool_input": {"command": "cat x"},
        "tool_response": {"stdout": format!("token {secret}"), "stderr": "", "interrupted": false},
    })
    .to_string();
    let hook = ["hook", "claude-code", "--workspace", ws.as_str()];
    let gemini = ["hook", "gemini", "--workspace", ws.as_str()];
    for (who, args) in [(&ctx, &hook), (&fresh, &hook), (&ctx, &gemini)] {
        let r = run(who, args, Some(post.as_bytes()));
        assert_eq!(r.code, 0, "{}", r.err);
        assert!(!r.out.contains(secret), "{}", r.out);
        let answer = r.json();
        assert_eq!(answer["hookSpecificOutput"]["hookEventName"], "PostToolUse");
        assert_eq!(
            answer["hookSpecificOutput"]["updatedToolOutput"]["stdout"],
            arkguard_core::agent_claude::WITHHELD_UNCHECKED
        );
    }
    let pre = post.replace("PostToolUse", "PreToolUse");
    assert_eq!(run(&ctx, &hook, Some(pre.as_bytes())).code, 2);
}

#[cfg(windows)]
mod program_file {
    use std::mem::{offset_of, size_of};
    use windows_sys::Win32::System::Diagnostics::Debug::{
        IMAGE_DATA_DIRECTORY, IMAGE_DIRECTORY_ENTRY, IMAGE_DIRECTORY_ENTRY_IMPORT,
        IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG, IMAGE_LOAD_CONFIG_DIRECTORY64, IMAGE_NT_HEADERS64,
        IMAGE_NT_OPTIONAL_HDR64_MAGIC, IMAGE_SECTION_HEADER,
    };
    use windows_sys::Win32::System::SystemServices::{
        IMAGE_DOS_HEADER, IMAGE_DOS_SIGNATURE, IMAGE_IMPORT_DESCRIPTOR, IMAGE_NT_SIGNATURE,
    };

    pub struct Image {
        bytes: Vec<u8>,
        nt: usize,
        sections: usize,
        section_count: usize,
    }

    impl Image {
        pub fn of_the_program() -> Image {
            let bytes = std::fs::read(env!("CARGO_BIN_EXE_arkguard")).unwrap();
            Image::parse(bytes)
        }

        pub fn parse(bytes: Vec<u8>) -> Image {
            let mut image = Image {
                bytes,
                nt: 0,
                sections: 0,
                section_count: 0,
            };
            assert_eq!(
                image.u16_at(offset_of!(IMAGE_DOS_HEADER, e_magic)),
                IMAGE_DOS_SIGNATURE
            );
            image.nt = image.u32_at(offset_of!(IMAGE_DOS_HEADER, e_lfanew)) as usize;
            assert_eq!(
                image.u32_at(image.nt + offset_of!(IMAGE_NT_HEADERS64, Signature)),
                IMAGE_NT_SIGNATURE
            );
            assert_eq!(
                image.u16_at(image.nt + offset_of!(IMAGE_NT_HEADERS64, OptionalHeader.Magic)),
                IMAGE_NT_OPTIONAL_HDR64_MAGIC
            );
            image.section_count = usize::from(
                image
                    .u16_at(image.nt + offset_of!(IMAGE_NT_HEADERS64, FileHeader.NumberOfSections)),
            );
            let optional_size = usize::from(image.u16_at(
                image.nt + offset_of!(IMAGE_NT_HEADERS64, FileHeader.SizeOfOptionalHeader),
            ));
            image.sections =
                image.nt + offset_of!(IMAGE_NT_HEADERS64, OptionalHeader) + optional_size;
            image
        }

        fn slice(&self, at: usize, len: usize) -> &[u8] {
            at.checked_add(len)
                .and_then(|end| self.bytes.get(at..end))
                .unwrap_or_else(|| panic!("{len} bytes at {at:#x} are past the end of the file"))
        }

        fn u16_at(&self, at: usize) -> u16 {
            u16::from_le_bytes(self.slice(at, 2).try_into().unwrap())
        }

        fn u32_at(&self, at: usize) -> u32 {
            u32::from_le_bytes(self.slice(at, 4).try_into().unwrap())
        }

        fn directory(&self, entry: IMAGE_DIRECTORY_ENTRY) -> (u32, u32) {
            let count = self.u32_at(
                self.nt + offset_of!(IMAGE_NT_HEADERS64, OptionalHeader.NumberOfRvaAndSizes),
            );
            assert!(u32::from(entry) < count, "directory {entry} of {count}");
            let at = self.nt
                + offset_of!(IMAGE_NT_HEADERS64, OptionalHeader.DataDirectory)
                + usize::from(entry) * size_of::<IMAGE_DATA_DIRECTORY>();
            (
                self.u32_at(at + offset_of!(IMAGE_DATA_DIRECTORY, VirtualAddress)),
                self.u32_at(at + offset_of!(IMAGE_DATA_DIRECTORY, Size)),
            )
        }

        fn file_offset(&self, rva: u32) -> usize {
            (0..self.section_count)
                .map(|i| self.sections + i * size_of::<IMAGE_SECTION_HEADER>())
                .find_map(|header| {
                    let start =
                        self.u32_at(header + offset_of!(IMAGE_SECTION_HEADER, VirtualAddress));
                    let raw_size =
                        self.u32_at(header + offset_of!(IMAGE_SECTION_HEADER, SizeOfRawData));
                    let raw =
                        self.u32_at(header + offset_of!(IMAGE_SECTION_HEADER, PointerToRawData));
                    let into = rva.checked_sub(start)?;
                    (into < raw_size).then(|| raw as usize + into as usize)
                })
                .unwrap_or_else(|| panic!("address {rva:#x} is in no section of the file"))
        }

        fn c_string(&self, rva: u32) -> String {
            let at = self.file_offset(rva);
            let rest = self.slice(at, self.bytes.len() - at);
            let end = rest
                .iter()
                .position(|&b| b == 0)
                .unwrap_or_else(|| panic!("the name at {rva:#x} never ends"));
            String::from_utf8_lossy(&rest[..end]).into_owned()
        }

        pub fn dependent_load_flags(&self) -> u16 {
            let (rva, size) = self.directory(IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG);
            assert_ne!((rva, size), (0, 0), "the program has no load config");
            let at = self.file_offset(rva);
            let field = offset_of!(IMAGE_LOAD_CONFIG_DIRECTORY64, DependentLoadFlags);
            let declared = self.u32_at(at + offset_of!(IMAGE_LOAD_CONFIG_DIRECTORY64, Size));
            assert!(
                declared as usize >= field + size_of::<u16>(),
                "the load config ({declared} bytes) ends before DependentLoadFlags"
            );
            self.u16_at(at + field)
        }

        pub fn imported_dlls(&self) -> Vec<String> {
            let (rva, size) = self.directory(IMAGE_DIRECTORY_ENTRY_IMPORT);
            assert_ne!((rva, size), (0, 0), "the program imports nothing");
            let mut descriptor = self.file_offset(rva);
            let mut names = Vec::new();
            loop {
                let entry = self.slice(descriptor, size_of::<IMAGE_IMPORT_DESCRIPTOR>());
                if entry.iter().all(|&b| b == 0) {
                    return names;
                }
                let name = self.u32_at(descriptor + offset_of!(IMAGE_IMPORT_DESCRIPTOR, Name));
                names.push(self.c_string(name));
                descriptor += size_of::<IMAGE_IMPORT_DESCRIPTOR>();
            }
        }
    }
}

#[test]
#[cfg(windows)]
fn sec_1_the_program_file_carries_the_system32_only_load_flag() {
    let flags = program_file::Image::of_the_program().dependent_load_flags();
    assert_eq!(flags, 0x800);
    assert_eq!(
        u32::from(flags),
        windows_sys::Win32::System::LibraryLoader::LOAD_LIBRARY_SEARCH_SYSTEM32
    );
}

#[test]
#[cfg(windows)]
fn sec_1_the_program_file_imports_no_c_runtime_dll() {
    let dlls = program_file::Image::of_the_program().imported_dlls();
    assert!(
        dlls.iter().any(|d| d.eq_ignore_ascii_case("kernel32.dll")),
        "{dlls:?}"
    );
    let c_runtime = |name: &str| {
        let name = name.to_ascii_lowercase();
        ["vcruntime", "msvcp", "msvcr", "ucrtbase", "api-ms-win-crt-"]
            .iter()
            .any(|start| name.starts_with(start))
    };
    let found: Vec<&String> = dlls.iter().filter(|d| c_runtime(d)).collect();
    assert!(found.is_empty(), "{found:?} in {dlls:?}");
    assert!(
        !dlls
            .iter()
            .any(|d| d.eq_ignore_ascii_case("vcruntime140.dll"))
    );
}
