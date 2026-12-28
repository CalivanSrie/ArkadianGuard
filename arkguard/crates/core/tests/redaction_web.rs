#![allow(clippy::unwrap_used, clippy::expect_used)]
#![allow(
    clippy::disallowed_methods,
    clippy::disallowed_types,
    reason = "tests read fixture files from disk; only the pure library build must not (ARC-5)"
)]

use arkguard_core::redact::{Numbering, redact};
use arkguard_core::secrets::SecretRules;
use std::path::Path;

const KNOWN_GAPS: &[&str] = &[];

fn cases() -> Vec<(String, String)> {
    let path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/redaction/web_cases.json");
    let text = std::fs::read_to_string(path).unwrap();
    serde_json::from_str(&text).unwrap()
}

fn hidden_parts(input: &str, expected: &str) -> Vec<String> {
    let diff = similar::TextDiff::from_chars(input, expected);
    let mut parts = Vec::new();
    let mut run = String::new();
    for change in diff.iter_all_changes() {
        if change.tag() == similar::ChangeTag::Delete {
            run.push_str(change.value());
        } else if !run.is_empty() {
            parts.push(std::mem::take(&mut run));
        }
    }
    if !run.is_empty() {
        parts.push(run);
    }
    parts
        .into_iter()
        .map(|p| {
            p.trim_matches(|c: char| c == '"' || c == '\'' || c.is_whitespace())
                .to_owned()
        })
        .filter(|p| p.chars().count() >= 3)
        .collect()
}

fn ours(rules: &SecretRules, input: &str) -> String {
    let scan = rules.scan_report(input);
    redact(input, &scan.findings, &mut Numbering::default()).text
}

fn miss(rules: &SecretRules, input: &str, expected: &str) -> Option<String> {
    let out = ours(rules, input);
    if input == expected {
        return (out != input).then(|| format!("changed text the website leaves alone: {out:?}"));
    }
    let left: Vec<String> = hidden_parts(input, expected)
        .into_iter()
        .filter(|p| out.contains(p.as_str()))
        .collect();
    (!left.is_empty()).then(|| format!("still shows {left:?} in {out:?}"))
}

#[test]
fn red_1_website_cases_are_met_except_known_gaps() {
    let rules = SecretRules::builtin().unwrap();
    let cases = cases();
    assert!(cases.len() >= 45, "only {} cases", cases.len());
    let mut unexpected = Vec::new();
    for (input, expected) in &cases {
        let gap = KNOWN_GAPS.contains(&input.as_str());
        match (miss(rules, input, expected), gap) {
            (Some(why), false) => unexpected.push(format!("{input:?}: {why}")),
            (None, true) => {
                unexpected.push(format!("{input:?}: met now — remove it from KNOWN_GAPS"))
            }
            _ => {}
        }
    }
    assert!(
        unexpected.is_empty(),
        "{} case(s):\n{}",
        unexpected.len(),
        unexpected.join("\n")
    );
}

#[test]
fn red_1_hidden_parts_follow_the_website_output() {
    assert_eq!(
        hidden_parts("password=hunter2", "password=[REDACTED_SECRET]"),
        ["hunter2"]
    );
    assert_eq!(
        hidden_parts("a b", "a b"),
        Vec::<String>::new(),
        "unchanged = nothing hidden"
    );
}
