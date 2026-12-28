use crate::changes::{ChangeKind, ChangeSet, Content, ItemStatus};
use crate::findings::{CheckRun, Finding};
use crate::secrets::Severity;
use crate::text::LineIndex;
use std::collections::BTreeSet;

fn is_jsonc(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    let name = lower.rsplit('/').next().unwrap_or(&lower);
    name.ends_with(".jsonc")
        || ((name.starts_with("tsconfig") || name.starts_with("jsconfig"))
            && name.ends_with(".json"))
        || lower.starts_with(".vscode/")
        || lower.contains("/.vscode/")
        || lower.starts_with(".devcontainer/")
        || lower.contains("/.devcontainer/")
}

fn extension(path: &str) -> String {
    let name = path.rsplit('/').next().unwrap_or(path);
    match name.rsplit_once('.') {
        Some((stem, ext)) if !stem.is_empty() => format!(".{}", ext.to_ascii_lowercase()),
        _ => "(no extension)".to_owned(),
    }
}

pub fn check(changes: &ChangeSet) -> CheckRun {
    let mut findings = Vec::new();
    let mut not_checked: BTreeSet<String> = BTreeSet::new();
    for item in &changes.items {
        if matches!(item.status, ItemStatus::Invalid { .. }) || item.change == ChangeKind::Deleted {
            continue;
        }
        let Content::Text(text) = &item.new else {
            continue;
        };
        let path = item.path.as_str();
        let ext = extension(path);
        let error = match ext.as_str() {
            ".json" if is_jsonc(path) => {
                not_checked.insert(".json (JSONC)".to_owned());
                None
            }
            ".json" => serde_json::from_str::<serde_json::Value>(text)
                .err()
                .map(|e| (e.line().max(1), format!("invalid JSON: {e}"))),
            ".jsonc" => {
                not_checked.insert(".jsonc".to_owned());
                None
            }
            ".toml" => toml::from_str::<toml::Table>(text).err().map(|e| {
                let line = e
                    .span()
                    .map_or(1, |span| LineIndex::new(text).locate(text, span.start).0);
                (line, format!("invalid TOML: {}", e.message().trim()))
            }),
            other => {
                not_checked.insert(other.to_owned());
                None
            }
        };
        if let Some((line, detail)) = error {
            findings.push(Finding {
                check: "syntax".to_owned(),
                rule_id: "parse-failed".to_owned(),
                severity: Severity::High,
                path: Some(item.path.clone()),
                line: Some(line),
                message: format!("{detail} — this file is unusable; it may be cut off or half-edited. Get a correct file before applying"),
                evidence: None,
                event: Some("parse-failed".to_owned()),
            });
        }
    }
    if !not_checked.is_empty() {
        let list: Vec<&str> = not_checked.iter().map(String::as_str).collect();
        findings.push(Finding {
            check: "syntax".to_owned(),
            rule_id: "syntax-not-checked".to_owned(),
            severity: Severity::Low,
            path: None,
            line: None,
            message: format!(
                "syntax of {} was not checked (this version checks only JSON and TOML) — let the project's build/tests check it",
                list.join(", ")
            ),
            evidence: None,
            event: None,
        });
    }
    CheckRun::completed("syntax", None, findings)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::changes::{ChangeItem, ChangeSource};
    use crate::paths::SafePath;

    fn item(path: &str, text: &str) -> ChangeItem {
        ChangeItem {
            path: SafePath::parse(path).unwrap(),
            change: ChangeKind::Added,
            status: ItemStatus::Extracted,
            lines_added: 1,
            lines_removed: 0,
            old: Content::Absent,
            new: Content::Text(text.to_owned()),
            added: Vec::new(),
            removed: Vec::new(),
        }
    }

    fn run(items: Vec<ChangeItem>) -> Vec<(String, Option<usize>)> {
        let cs = ChangeSet {
            id: "s".into(),
            source: ChangeSource::Patch {
                sha256: String::new(),
            },
            items,
            invalid_sections: Vec::new(),
            notes: Vec::new(),
            incomplete: false,
        };
        check(&cs)
            .findings
            .into_iter()
            .map(|f| (f.rule_id, f.line))
            .collect()
    }

    #[test]
    fn io_2_broken_json_and_toml_are_caught_with_line() {
        let got = run(vec![
            item("a.json", "{\n  \"x\": 1,\n}\n"),
            item("b.toml", "[a]\nx = 1\ny = \n"),
            item("ok.json", "{\"x\": [1, 2]}"),
            item("ok.toml", "[a]\nx = 1\n"),
        ]);
        assert_eq!(
            got,
            [
                ("parse-failed".to_owned(), Some(3)),
                ("parse-failed".to_owned(), Some(3))
            ]
        );
    }

    #[test]
    fn log_5_unchecked_languages_and_jsonc_are_named_not_hidden() {
        let got = run(vec![
            item("src/app.py", "def f(:\n"),
            item("tsconfig.json", "{ // comment\n}"),
            item(".vscode/settings.json", "{ /* c */ }"),
        ]);
        assert_eq!(got, [("syntax-not-checked".to_owned(), None)]);
        let cs = ChangeSet {
            id: "s".into(),
            source: ChangeSource::Patch {
                sha256: String::new(),
            },
            items: vec![item("src/app.py", "x")],
            invalid_sections: Vec::new(),
            notes: Vec::new(),
            incomplete: false,
        };
        let message = &check(&cs).findings[0].message;
        assert!(message.contains(".py"), "{message}");
    }

    #[test]
    fn dat_1_parse_errors_do_not_echo_content() {
        let cs = ChangeSet {
            id: "s".into(),
            source: ChangeSource::Patch {
                sha256: String::new(),
            },
            items: vec![
                item("a.toml", "token = ARKGUARDFAKE_VALUE\n"),
                item("b.json", "{\"token\": ARKGUARDFAKE_VALUE}"),
            ],
            invalid_sections: Vec::new(),
            notes: Vec::new(),
            incomplete: false,
        };
        let json = serde_json::to_string(&check(&cs)).unwrap();
        assert!(json.contains("parse-failed"));
        assert!(!json.contains("ARKGUARDFAKE"), "{json}");
    }
}
