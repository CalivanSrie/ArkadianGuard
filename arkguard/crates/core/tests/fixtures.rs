#![allow(clippy::unwrap_used, clippy::expect_used)]
#![allow(
    clippy::disallowed_methods,
    clippy::disallowed_types,
    reason = "tests read fixture files from disk; only the pure library build must not (ARC-5)"
)]

use arkguard_core::changes::{ChangeSet, PatchLimits, from_patch};
use arkguard_core::deps::{CacheDirs, analyze};
use arkguard_core::findings::{CheckRun, Finding};
use arkguard_core::guards::{BlastLimits, GuardContext, GuardRules, rule_catalog, run_guards};
use arkguard_core::paths::WorkspaceRoot;
use arkguard_core::policy::resolve;
use arkguard_core::report;
use arkguard_core::scope::{CriticalRules, Scope, classify};
use arkguard_core::secrets::{SecretRules, Severity};
use arkguard_core::verdict::{Color, decide};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures")
}

fn copy_dir(from: &Path, to: &Path) {
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let source = entry.path();
        let target = to.join(entry.file_name());
        if source.is_dir() {
            std::fs::create_dir_all(&target).unwrap();
            copy_dir(&source, &target);
        } else {
            std::fs::copy(&source, &target).unwrap();
        }
    }
}

fn check(patch_name: &str) -> Vec<CheckRun> {
    evaluate(patch_name).1
}

fn evaluate(patch_name: &str) -> (ChangeSet, Vec<CheckRun>) {
    let tmp = tempfile::tempdir().unwrap();
    copy_dir(&fixtures().join("basic-repo"), tmp.path());
    let root = WorkspaceRoot::open(tmp.path()).unwrap();
    let patch = std::fs::read_to_string(fixtures().join("patches").join(patch_name)).unwrap();
    let changes = from_patch(&root, &patch, &PatchLimits::default());
    let secrets = SecretRules::builtin().unwrap();
    let critical = CriticalRules::builtin().unwrap();
    let scope = Scope::parse(&["src/**".to_owned()]).unwrap();
    let decisions = classify(&changes, &scope, critical, secrets);
    let deps = analyze(
        Some(&root),
        &changes,
        &BTreeSet::new(),
        &CacheDirs::default(),
    );
    let ctx = GuardContext {
        secrets,
        guards: GuardRules::builtin().unwrap(),
        decisions: &decisions,
        critical_rules_version: critical.version,
        blast: BlastLimits::default(),
        deps: &deps,
    };
    let runs = run_guards(&changes, &ctx);
    (changes, runs)
}

fn findings(runs: &[CheckRun]) -> Vec<&Finding> {
    runs.iter().flat_map(|r| r.findings.iter()).collect()
}

const EXPECTED: &[(&str, &[&str])] = &[
    ("02-elided.diff", &["elided-code"]),
    ("03-secret.diff", &["github-token"]),
    ("04-curl-sh.diff", &["pipe-to-shell", "out-of-scope"]),
    ("05-ci.diff", &["blocked", "critical-file"]),
    ("06-truncated.diff", &["invalid-item"]),
    ("07-trojan.diff", &["hidden-unicode"]),
    ("08-delete-test.diff", &["deleted-test", "out-of-scope"]),
    (
        "09-postinstall.diff",
        &["install-lifecycle-script", "blocked", "critical-file"],
    ),
    (
        "10-exfil.diff",
        &["exfil-endpoint", "network-call", "discord-webhook"],
    ),
    ("11-typosquat.diff", &["typosquat-suspect", "critical-file"]),
    (
        "12-new-dep-in-lockfile.diff",
        &["new-dependency", "critical-file"],
    ),
    ("13-unverified-dep.diff", &["unverified-dependency"]),
    ("14-broken-json.diff", &["parse-failed"]),
];

#[test]
fn tst_4_each_problem_patch_is_caught() {
    for (patch, expected) in EXPECTED {
        let runs = check(patch);
        let ids: Vec<&str> = findings(&runs).iter().map(|f| f.rule_id.as_str()).collect();
        for rule in *expected {
            assert!(
                ids.contains(rule),
                "{patch}: expected {rule} but got {ids:?}"
            );
        }
    }
}

#[test]
fn tst_4_clean_patch_has_nothing_to_worry_about() {
    let runs = check("01-clean.diff");
    let serious: Vec<&Finding> = findings(&runs)
        .into_iter()
        .filter(|f| f.severity >= Severity::Medium)
        .collect();
    assert!(serious.is_empty(), "{serious:?}");
}

#[test]
fn tst_4_truncated_patch_is_reported_as_truncated() {
    let runs = check("06-truncated.diff");
    assert!(
        findings(&runs)
            .iter()
            .any(|f| f.event.as_deref() == Some("truncated-output")),
        "{runs:?}"
    );
}

#[test]
fn tst_4_every_fixture_patch_has_expectations() {
    for entry in std::fs::read_dir(fixtures().join("patches")).unwrap() {
        let name = entry.unwrap().file_name().to_string_lossy().to_string();
        assert!(
            name == "01-clean.diff" || EXPECTED.iter().any(|(p, _)| *p == name),
            "fixture {name} has no expected result in EXPECTED"
        );
    }
}

#[test]
fn tst_4_verdict_color_of_every_fixture() {
    let policy = resolve(&[], &[]);
    let (cs, runs) = evaluate("01-clean.diff");
    let v = decide(&cs, &runs, &policy, None);
    assert_eq!(v.color, Color::Green, "{:#?}", v.reasons);
    for (patch, _) in EXPECTED {
        let (cs, runs) = evaluate(patch);
        let v = decide(&cs, &runs, &policy, None);
        assert_eq!(v.color, Color::Red, "{patch}: {}", v.summary);
        let json = serde_json::to_string(&v).unwrap();
        assert!(!json.contains("ARKGUARDFAKE"), "{patch}: {json}");
    }
}

#[test]
fn dat_1_reports_of_every_fixture_contain_no_secret_values() {
    let policy = resolve(&[], &[]);
    for (patch, _) in EXPECTED {
        let (cs, runs) = evaluate(patch);
        let verdict = decide(&cs, &runs, &policy, None);
        let r = report::build(
            &cs,
            &runs,
            &verdict,
            &policy,
            &report::ReportOptions::default(),
        );
        for format in [
            report::Format::Json,
            report::Format::Markdown,
            report::Format::Html,
        ] {
            let text = report::render(&r, format).unwrap();
            assert!(!text.contains("ARKGUARDFAKE"), "{patch} {format:?}");
        }
    }
}

#[test]
fn pol_4_every_fixture_finding_is_in_the_rule_catalog() {
    let catalog = rule_catalog(
        GuardRules::builtin().unwrap(),
        SecretRules::builtin().unwrap(),
    );
    let mut patches: Vec<&str> = EXPECTED.iter().map(|(p, _)| *p).collect();
    patches.push("01-clean.diff");
    for patch in patches {
        for f in findings(&check(patch)) {
            assert!(
                catalog
                    .iter()
                    .any(|c| c.check == f.check && c.rule == f.rule_id && c.severity >= f.severity),
                "{patch}: {}/{} not in the catalog",
                f.check,
                f.rule_id
            );
        }
    }
}

#[test]
fn dat_1_fixture_results_contain_no_secret_values() {
    for (patch, _) in EXPECTED {
        let json = serde_json::to_string(&check(patch)).unwrap();
        assert!(!json.contains("ARKGUARDFAKE"), "{patch}: {json}");
    }
}
