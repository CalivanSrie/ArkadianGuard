use crate::paths::{SafePath, WorkspaceRoot};
use crate::secrets::{ContentFinding, SecretRules, Severity};
use crate::text::{Decoded, Encoding, decode};
use crate::workspace::{
    DirRules, IndexedFile, ReadError, SkippedEntry, WalkLimits, index_workspace, read_file_bounded,
};
use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct ScanOptions {
    pub limits: WalkLimits,
    pub max_file_bytes: u64,
}

impl Default for ScanOptions {
    fn default() -> Self {
        ScanOptions {
            limits: WalkLimits::default(),
            max_file_bytes: 2 * 1024 * 1024,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SensitiveFile {
    pub path: SafePath,
    pub rule_id: String,
    pub severity: Severity,
    pub git_ignored: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FileFindings {
    pub path: SafePath,
    pub encoding: Encoding,
    pub findings: Vec<ContentFinding>,
    pub truncated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum ContentSkip {
    Read { error: ReadError },
    Binary,
    InvalidEncoding,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SkippedContent {
    pub path: SafePath,
    pub reason: ContentSkip,
}

#[derive(Debug, Clone, Serialize)]
pub struct ScanReport {
    pub engine_version: String,
    pub rules_version: u32,
    pub options: ScanOptions,
    pub files_indexed: usize,
    pub files_ignored: usize,
    pub files_content_scanned: usize,
    pub sensitive_files: Vec<SensitiveFile>,
    pub findings: Vec<FileFindings>,
    pub content_skipped: Vec<SkippedContent>,
    pub walk_skipped: Vec<SkippedEntry>,
    pub truncated: bool,
}

pub fn scan_workspace(
    root: &WorkspaceRoot,
    rules: &SecretRules,
    options: &ScanOptions,
) -> ScanReport {
    let index = index_workspace(
        root,
        DirRules {
            secret_dirs: rules.secret_dirs(),
            dependency_dirs: rules.dependency_dirs(),
        },
        options.limits,
    );

    let tagged = index
        .files
        .iter()
        .map(|f| (f, false))
        .chain(index.ignored_files.iter().map(|f| (f, true)));
    let mut sensitive_files: Vec<SensitiveFile> = tagged
        .filter_map(|(file, git_ignored)| {
            rules
                .classify_name(file.path.file_name())
                .map(|rule| SensitiveFile {
                    path: file.path.clone(),
                    rule_id: rule.id.clone(),
                    severity: rule.severity,
                    git_ignored,
                })
        })
        .collect();
    sensitive_files.sort_by(|a, b| a.path.cmp(&b.path));

    let mut findings = Vec::new();
    let mut content_skipped = Vec::new();
    let mut scanned = 0usize;
    for file in &index.files {
        match scan_file(root, rules, file, options.max_file_bytes) {
            Ok(Some(found)) => {
                scanned += 1;
                findings.push(found);
            }
            Ok(None) => scanned += 1,
            Err(reason) => content_skipped.push(SkippedContent {
                path: file.path.clone(),
                reason,
            }),
        }
    }

    let truncated = index.truncated || findings.iter().any(|f: &FileFindings| f.truncated);
    ScanReport {
        engine_version: crate::ENGINE_VERSION.to_owned(),
        rules_version: rules.version,
        options: *options,
        files_indexed: index.files.len(),
        files_ignored: index.ignored_files.len(),
        files_content_scanned: scanned,
        sensitive_files,
        findings,
        content_skipped,
        walk_skipped: index.skipped,
        truncated,
    }
}

fn scan_file(
    root: &WorkspaceRoot,
    rules: &SecretRules,
    file: &IndexedFile,
    max_bytes: u64,
) -> Result<Option<FileFindings>, ContentSkip> {
    if file.size > max_bytes {
        return Err(ContentSkip::Read {
            error: ReadError::TooLarge {
                size: file.size,
                max: max_bytes,
            },
        });
    }
    let bytes = read_file_bounded(root, &file.path, max_bytes)
        .map_err(|error| ContentSkip::Read { error })?;
    match decode(&bytes) {
        Decoded::Text { text, encoding } => {
            let scan = rules.scan_text(&text);
            if scan.findings.is_empty() && !scan.truncated {
                Ok(None)
            } else {
                Ok(Some(FileFindings {
                    path: file.path.clone(),
                    encoding,
                    findings: scan.findings,
                    truncated: scan.truncated,
                }))
            }
        }
        Decoded::Binary => Err(ContentSkip::Binary),
        Decoded::InvalidEncoding => Err(ContentSkip::InvalidEncoding),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::hash_map::DefaultHasher;
    use std::fs;
    use std::hash::{Hash, Hasher};
    use std::path::Path;

    fn write(root: &Path, rel: &str, content: &[u8]) {
        let path = root.join(rel);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, content).unwrap();
    }

    fn tree_hash(root: &Path) -> u64 {
        let mut entries = Vec::new();
        let mut stack = vec![root.to_path_buf()];
        while let Some(dir) = stack.pop() {
            for e in fs::read_dir(&dir).unwrap() {
                let p = e.unwrap().path();
                if p.is_dir() {
                    stack.push(p);
                } else {
                    entries.push((p.clone(), fs::read(&p).unwrap()));
                }
            }
        }
        entries.sort();
        let mut h = DefaultHasher::new();
        entries.hash(&mut h);
        h.finish()
    }

    fn fixture() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        let r = dir.path();
        write(r, ".gitignore", b".env\n");
        write(r, ".env", b"AWS=AKIAARKGUARDFAKE0001\n");
        write(r, "app/config.py", b"TOKEN = 'ghp_ARKGUARDFAKE000000000000000000000000'\nOWNER = 'somchai.fake@arkguard-fake.co.th'\n");
        write(r, "app/main.py", b"print('hello')\n");
        write(r, "img/logo.png", b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR");
        write(r, "legacy/thai.txt", &[0xE4, 0xB7, 0xC2]);
        write(r, "big/data.txt", &[b'a'; 300]);
        write(
            r,
            "keys/server.pem",
            b"-----BEGIN PRIVATE KEY-----\nARKGUARDFAKE\n-----END PRIVATE KEY-----\n",
        );
        dir
    }

    fn run(dir: &Path) -> ScanReport {
        let root = WorkspaceRoot::open(dir).unwrap();
        let rules = SecretRules::builtin().unwrap();
        let options = ScanOptions {
            max_file_bytes: 256,
            ..ScanOptions::default()
        };
        scan_workspace(&root, rules, &options)
    }

    #[test]
    fn scan_reports_findings_sensitive_files_and_skips() {
        let dir = fixture();
        let report = run(dir.path());

        let sensitive: Vec<(&str, &str, bool)> = report
            .sensitive_files
            .iter()
            .map(|s| (s.path.as_str(), s.rule_id.as_str(), s.git_ignored))
            .collect();
        assert_eq!(
            sensitive,
            [
                (".env", "env-file", true),
                ("keys/server.pem", "key-or-certificate", false)
            ]
        );

        let found: Vec<(&str, Vec<&str>)> = report
            .findings
            .iter()
            .map(|f| {
                (
                    f.path.as_str(),
                    f.findings.iter().map(|x| x.rule_id.as_str()).collect(),
                )
            })
            .collect();
        assert_eq!(
            found,
            [
                ("app/config.py", vec!["github-token", "email-address"]),
                ("keys/server.pem", vec!["private-key-block"]),
            ]
        );

        let skipped: Vec<(&str, &ContentSkip)> = report
            .content_skipped
            .iter()
            .map(|s| (s.path.as_str(), &s.reason))
            .collect();
        assert_eq!(
            skipped,
            [
                (
                    "big/data.txt",
                    &ContentSkip::Read {
                        error: ReadError::TooLarge {
                            size: 300,
                            max: 256
                        }
                    }
                ),
                ("img/logo.png", &ContentSkip::Binary),
                ("legacy/thai.txt", &ContentSkip::InvalidEncoding),
            ]
        );
        assert!(report.findings.iter().all(|f| f.path.as_str() != ".env"));
        assert_eq!(report.files_ignored, 1);
        assert!(!report.truncated);
    }

    #[test]
    fn arc_4_scan_does_not_modify_workspace() {
        let dir = fixture();
        let before = tree_hash(dir.path());
        let _ = run(dir.path());
        assert_eq!(before, tree_hash(dir.path()));
    }

    #[test]
    fn dat_1_scan_report_has_no_secret_values() {
        let dir = fixture();
        let json = serde_json::to_string(&run(dir.path())).unwrap();
        for leaked in ["ARKGUARDFAKE", "somchai.fake"] {
            assert!(!json.contains(leaked), "report contains secret {leaked}");
        }
    }

    #[test]
    fn arc_2_same_input_same_report() {
        let dir = fixture();
        let a = serde_json::to_string(&run(dir.path())).unwrap();
        let b = serde_json::to_string(&run(dir.path())).unwrap();
        assert_eq!(a, b);
    }
}
