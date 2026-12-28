#![allow(clippy::unwrap_used, clippy::expect_used)]
#![allow(
    clippy::disallowed_methods,
    clippy::disallowed_types,
    reason = "tests read fixture files from disk; only the pure library build must not (ARC-5)"
)]

use std::path::Path;

const SKIPPED_DIRS: &[&str] = &[".git", "target"];

fn is_thai(c: char) -> bool {
    ('\u{0E00}'..='\u{0E7F}').contains(&c)
}

fn as_text(bytes: &[u8]) -> Option<String> {
    if let Some(rest) = bytes.strip_prefix(&[0xFF, 0xFE]) {
        let units: Vec<u16> = rest
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .collect();
        return Some(String::from_utf16_lossy(&units));
    }
    if bytes.contains(&0) {
        return None;
    }
    Some(String::from_utf8_lossy(bytes).into_owned())
}

fn scan(root: &Path, dir: &Path, hits: &mut Vec<String>, files: &mut usize) {
    let entries =
        std::fs::read_dir(dir).unwrap_or_else(|e| panic!("cannot read {}: {e}", dir.display()));
    for entry in entries {
        let path = entry.unwrap().path();
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if path.is_dir() {
            if !SKIPPED_DIRS.contains(&name) {
                scan(root, &path, hits, files);
            }
            continue;
        }
        let rel = path
            .strip_prefix(root)
            .unwrap()
            .to_string_lossy()
            .replace('\\', "/");
        *files += 1;
        let bytes = std::fs::read(&path).unwrap_or_else(|e| panic!("cannot read {rel}: {e}"));
        let Some(text) = as_text(&bytes) else {
            continue;
        };
        if let Some((i, _)) = text
            .lines()
            .enumerate()
            .find(|(_, l)| l.chars().any(is_thai))
        {
            hits.push(format!("{rel}:{}", i + 1));
        }
    }
}

#[test]
fn lang_1_no_thai_script_anywhere_in_the_repo() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let root = root.canonicalize().unwrap();
    let (mut hits, mut files) = (Vec::new(), 0);
    scan(&root, &root, &mut hits, &mut files);
    assert!(files > 150, "only {files} files scanned");
    assert!(
        hits.is_empty(),
        "Thai script found — write it in English (or as an escape in test data): {hits:#?}"
    );
}

#[test]
fn lang_1_scanner_catches_thai_and_ignores_escapes() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("ok.rs"),
        "let s = \"\\u{0E44}\"; // escape only\n",
    )
    .unwrap();
    std::fs::write(
        dir.path().join("bad.md"),
        "line one\nline \u{0E44}\u{0E17}\u{0E22}\n",
    )
    .unwrap();
    std::fs::create_dir_all(dir.path().join("target")).unwrap();
    std::fs::write(dir.path().join("target/x.txt"), "\u{0E44}").unwrap();
    let mut wide = vec![0xFF, 0xFE];
    wide.extend("ok \u{0E44}".encode_utf16().flat_map(u16::to_le_bytes));
    std::fs::write(dir.path().join("wide.txt"), wide).unwrap();
    std::fs::write(dir.path().join("img.png"), [0x89, 0x00, 0xE0, 0xB9, 0x84]).unwrap();
    let (mut hits, mut files) = (Vec::new(), 0);
    scan(dir.path(), dir.path(), &mut hits, &mut files);
    hits.sort();
    assert_eq!(hits, ["bad.md:2", "wide.txt:1"]);
    assert_eq!(files, 4, "target\\ is not counted");
}
