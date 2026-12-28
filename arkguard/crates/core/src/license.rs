use crate::appdirs::AppDirs;
use crate::digest::sha256_hex;
use crate::fsutil::{now_unix_ms, write_atomic};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::fs;
use std::path::PathBuf;

const TEXT: &str = include_str!("../../../legal/TERMS-OF-USE.md");
const LICENSE_ID: &str = "terms-of-use";
const RECORD_FILE: &str = "license-acceptance.json";
const CODE_LEN: usize = 12;
#[cfg(test)]
const TEXT_OF_VERSION: &[(&str, &str, &str)] = &[
    (
        "prerelease-evaluation",
        "Version 5",
        "a00f4e5b5dab0af62350d7d5b6b5faa02cd752c02553608ec59dc3da4b6c9a3d",
    ),
    (
        "terms-of-use",
        "Version 1",
        "e63eafe93b5896e75abecd706af0eaf627fb87872e482659e0321f1c46e44770",
    ),
    (
        "terms-of-use",
        "Version 2",
        "104e9f8886d82ecc54474ee3eabf145743440c703d65713d7a66ef1d610c57b0",
    ),
    (
        "terms-of-use",
        "Version 3",
        "605336c453a35b1c1ac31f5b080f8a2e0079ccdd1d4c7466665181a8125f6d95",
    ),
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LicenseInfo {
    pub id: &'static str,
    pub version: String,
    pub sha256: String,
    pub accept_code: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "state", rename_all = "kebab-case")]
pub enum LicenseStatus {
    Accepted { accepted_unix_ms: u64 },
    NotAccepted,
    Changed { previous_version: String },
    Unreadable { detail: String },
}

impl LicenseStatus {
    pub fn accepted(&self) -> bool {
        matches!(self, LicenseStatus::Accepted { .. })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Acceptance {
    pub license: String,
    pub version: String,
    pub sha256: String,
    pub accepted_unix_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LicenseError {
    WrongCode,
    Io { detail: String },
}

impl fmt::Display for LicenseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LicenseError::WrongCode => write!(
                f,
                "accept code does not match this version of the terms — the correct code is at the end of: arkguard license"
            ),
            LicenseError::Io { detail } => write!(f, "could not record the acceptance: {detail}"),
        }
    }
}

impl std::error::Error for LicenseError {}

pub fn text() -> &'static str {
    TEXT
}

pub fn info() -> LicenseInfo {
    let sha256 = sha256_hex(TEXT.as_bytes());
    let version = TEXT
        .lines()
        .find_map(|l| l.strip_prefix("Version "))
        .map(|rest| {
            format!(
                "Version {}",
                rest.split(" · ").next().unwrap_or(rest).trim()
            )
        })
        .unwrap_or_else(|| "unknown version".to_owned());
    LicenseInfo {
        id: LICENSE_ID,
        version,
        accept_code: sha256[..CODE_LEN].to_owned(),
        sha256,
    }
}

fn record_path(dirs: &AppDirs) -> PathBuf {
    dirs.config.join(RECORD_FILE)
}

pub fn status(dirs: &AppDirs) -> LicenseStatus {
    let bytes = match fs::read(record_path(dirs)) {
        Ok(bytes) => bytes,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return LicenseStatus::NotAccepted;
        }
        Err(err) => {
            return LicenseStatus::Unreadable {
                detail: err.to_string(),
            };
        }
    };
    let record: Acceptance = match serde_json::from_slice(&bytes) {
        Ok(record) => record,
        Err(err) => {
            return LicenseStatus::Unreadable {
                detail: format!("invalid format ({})", err.classify_name()),
            };
        }
    };
    let current = info();
    if record.license == LICENSE_ID && record.version == current.version {
        LicenseStatus::Accepted {
            accepted_unix_ms: record.accepted_unix_ms,
        }
    } else {
        LicenseStatus::Changed {
            previous_version: record.version,
        }
    }
}

pub fn accept(dirs: &AppDirs, code: &str) -> Result<Acceptance, LicenseError> {
    let current = info();
    if !code.trim().eq_ignore_ascii_case(&current.accept_code) {
        return Err(LicenseError::WrongCode);
    }
    let record = Acceptance {
        license: LICENSE_ID.to_owned(),
        version: current.version,
        sha256: current.sha256,
        accepted_unix_ms: now_unix_ms(),
    };
    let io = |e: std::io::Error| LicenseError::Io {
        detail: e.to_string(),
    };
    fs::create_dir_all(&dirs.config).map_err(io)?;
    let json = serde_json::to_vec_pretty(&record).map_err(|e| LicenseError::Io {
        detail: e.to_string(),
    })?;
    write_atomic(&record_path(dirs), &json).map_err(io)?;
    Ok(record)
}

trait Classify {
    fn classify_name(&self) -> &'static str;
}

impl Classify for serde_json::Error {
    fn classify_name(&self) -> &'static str {
        match self.classify() {
            serde_json::error::Category::Io => "io",
            serde_json::error::Category::Syntax => "syntax",
            serde_json::error::Category::Data => "data",
            serde_json::error::Category::Eof => "eof",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dirs() -> (tempfile::TempDir, AppDirs) {
        let home = tempfile::tempdir().unwrap();
        let dirs = AppDirs::under(home.path());
        (home, dirs)
    }

    #[test]
    fn rel_7_embedded_text_is_the_repo_terms_of_use_with_a_version() {
        let on_disk = fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../legal/TERMS-OF-USE.md"),
        )
        .unwrap();
        assert_eq!(text(), on_disk);
        let i = info();
        assert!(
            i.version.starts_with("Version ") && i.version != "unknown version",
            "{i:?}"
        );
        assert!(!i.version.contains('·'));
        assert_eq!(i.accept_code, i.sha256[..CODE_LEN]);
        assert!(text().starts_with("# ArkadianGuard Terms of Use"));
        assert!(text().contains("Apache License"));
        assert!(text().contains("It is a pre-release."));
    }

    #[test]
    fn rel_7_acceptance_needs_the_code_of_this_text() {
        let (_home, dirs) = dirs();
        assert_eq!(status(&dirs), LicenseStatus::NotAccepted);
        assert_eq!(accept(&dirs, "000000000000"), Err(LicenseError::WrongCode));
        assert!(
            !record_path(&dirs).exists(),
            "wrong code = nothing recorded"
        );
        let record = accept(&dirs, &info().accept_code.to_uppercase()).unwrap();
        assert_eq!(record.sha256, info().sha256);
        assert!(status(&dirs).accepted());
        let saved = fs::read_to_string(record_path(&dirs)).unwrap();
        assert!(saved.contains(&info().sha256) && saved.contains(&info().version));
    }

    #[test]
    fn rel_7_changed_text_or_broken_record_asks_again() {
        let (_home, dirs) = dirs();
        fs::create_dir_all(&dirs.config).unwrap();
        let old = Acceptance {
            license: LICENSE_ID.to_owned(),
            version: "Version 0".to_owned(),
            sha256: "0".repeat(64),
            accepted_unix_ms: 1,
        };
        fs::write(record_path(&dirs), serde_json::to_vec(&old).unwrap()).unwrap();
        assert_eq!(
            status(&dirs),
            LicenseStatus::Changed {
                previous_version: "Version 0".to_owned()
            }
        );
        fs::write(record_path(&dirs), b"{ not json").unwrap();
        let broken = status(&dirs);
        assert!(matches!(broken, LicenseStatus::Unreadable { .. }) && !broken.accepted());
        fs::write(
            record_path(&dirs),
            br#"{"license":"terms-of-use","version":"x","sha256":"y","accepted_unix_ms":1,"extra":true}"#,
        )
        .unwrap();
        assert!(!status(&dirs).accepted(), "unknown field = not trusted");
    }

    #[test]
    fn rel_7_acceptance_lasts_for_the_whole_version_and_each_version_has_one_text() {
        let current = info();
        assert!(
            TEXT_OF_VERSION.contains(&(
                LICENSE_ID,
                current.version.as_str(),
                current.sha256.as_str()
            )),
            "the terms changed: give them a new version number and add it to TEXT_OF_VERSION ({} {})",
            current.version,
            current.sha256
        );
        let mut versions: Vec<(&str, &str)> =
            TEXT_OF_VERSION.iter().map(|(id, v, _)| (*id, *v)).collect();
        versions.sort_unstable();
        versions.dedup();
        assert_eq!(
            versions.len(),
            TEXT_OF_VERSION.len(),
            "one text per version"
        );
        let (_home, dirs) = dirs();
        fs::create_dir_all(&dirs.config).unwrap();
        let same_version = Acceptance {
            license: LICENSE_ID.to_owned(),
            version: current.version.clone(),
            sha256: "0".repeat(64),
            accepted_unix_ms: 7,
        };
        fs::write(
            record_path(&dirs),
            serde_json::to_vec(&same_version).unwrap(),
        )
        .unwrap();
        assert_eq!(
            status(&dirs),
            LicenseStatus::Accepted {
                accepted_unix_ms: 7
            }
        );
        let other_license = Acceptance {
            license: "something-else".to_owned(),
            ..same_version
        };
        fs::write(
            record_path(&dirs),
            serde_json::to_vec(&other_license).unwrap(),
        )
        .unwrap();
        assert!(!status(&dirs).accepted());
    }

    #[test]
    fn rel_7_an_acceptance_of_the_old_evaluation_license_does_not_carry_over() {
        let (_home, dirs) = dirs();
        fs::create_dir_all(&dirs.config).unwrap();
        let (id, version, sha) = TEXT_OF_VERSION[0];
        let old = Acceptance {
            license: id.to_owned(),
            version: version.to_owned(),
            sha256: sha.to_owned(),
            accepted_unix_ms: 3,
        };
        fs::write(record_path(&dirs), serde_json::to_vec(&old).unwrap()).unwrap();
        assert_ne!(id, LICENSE_ID);
        assert!(!status(&dirs).accepted());
        accept(&dirs, &info().accept_code).unwrap();
        assert!(status(&dirs).accepted());
    }
}
