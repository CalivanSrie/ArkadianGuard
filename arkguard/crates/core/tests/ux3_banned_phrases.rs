#![allow(clippy::unwrap_used, clippy::expect_used)]
#![allow(
    clippy::disallowed_methods,
    clippy::disallowed_types,
    reason = "tests read fixture files from disk; only the pure library build must not (ARC-5)"
)]

use std::path::Path;

const BANNED: &[&str] = &[
    "guaranteed to be safe",
    "everything has been checked",
    "risk-free",
    "100% safe",
    "guaranteed safe",
    "completely safe",
    "fully secure",
    "no risk",
];

fn scan(dir: &Path, hits: &mut Vec<String>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries {
        let path = entry.unwrap().path();
        if path.is_dir() {
            scan(&path, hits);
            continue;
        }
        let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");
        if !["rs", "toml", "html", "js", "css", "json"].contains(&ext) {
            continue;
        }
        let text = std::fs::read_to_string(&path)
            .unwrap_or_default()
            .to_lowercase();
        for phrase in BANNED {
            if text.contains(&phrase.to_lowercase()) {
                hits.push(format!(
                    "{} contains banned phrase {phrase:?}",
                    path.display()
                ));
            }
        }
    }
}

#[test]
fn ux_3_scanner_catches_a_banned_phrase() {
    let dir = tempfile::tempdir().unwrap();
    let message = format!("let m = \"{}\";", BANNED[0]);
    std::fs::write(dir.path().join("x.rs"), message).unwrap();
    let mut hits = Vec::new();
    scan(dir.path(), &mut hits);
    assert_eq!(hits.len(), 1);
}

#[test]
fn ux_3_no_overclaiming_phrases_anywhere_users_can_see() {
    let core = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut hits = Vec::new();
    for dir in ["src", "rules", "../cli/src", "../gui/src", "../../ui"] {
        scan(&core.join(dir), &mut hits);
    }
    assert!(hits.is_empty(), "{hits:#?}");
}
