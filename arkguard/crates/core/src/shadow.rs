use crate::appdirs::AppDirs;
use crate::fsutil::unique_suffix;
use crate::paths::special_entry;
use serde::Serialize;
use std::fs;
use std::path::{Path, PathBuf};

const MARKER_FILE: &str = ".arkguard-temp";
const MARKER_PREFIX: &str = "arkguard-temp-v1:";

#[derive(Debug)]
pub struct TempArea {
    root: PathBuf,
    path: PathBuf,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum CleanupRefusal {
    NoMarker,
    OutsideTempRoot,
    IsLink,
    Io { detail: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CleanupResult {
    pub path: String,
    pub refused: Option<CleanupRefusal>,
}

impl TempArea {
    pub fn create(dirs: &AppDirs, purpose: &str) -> std::io::Result<Self> {
        let purpose: String = purpose
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
            .take(32)
            .collect();
        fs::create_dir_all(&dirs.temp)?;
        let name = format!("{purpose}-{}", unique_suffix());
        let path = dirs.temp.join(&name);
        fs::create_dir(&path)?;
        fs::write(path.join(MARKER_FILE), format!("{MARKER_PREFIX}{name}"))?;
        Ok(TempArea {
            root: dirs.temp.clone(),
            path,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn cleanup(self) -> Result<(), CleanupRefusal> {
        remove_if_ours(&self.root, &self.path)
    }
}

pub fn cleanup_stale(dirs: &AppDirs) -> Vec<CleanupResult> {
    let Ok(entries) = fs::read_dir(&dirs.temp) else {
        return Vec::new();
    };
    let mut results: Vec<CleanupResult> = entries
        .filter_map(Result::ok)
        .map(|e| {
            let path = e.path();
            CleanupResult {
                path: path.display().to_string(),
                refused: remove_if_ours(&dirs.temp, &path).err(),
            }
        })
        .collect();
    results.sort_by(|a, b| a.path.cmp(&b.path));
    results
}

fn remove_if_ours(temp_root: &Path, dir: &Path) -> Result<(), CleanupRefusal> {
    let io = |e: std::io::Error| CleanupRefusal::Io {
        detail: e.to_string(),
    };
    let meta = fs::symlink_metadata(dir).map_err(io)?;
    if special_entry(&meta).is_some() {
        return Err(CleanupRefusal::IsLink);
    }
    if !meta.is_dir() {
        return Err(CleanupRefusal::NoMarker);
    }
    let canonical_root = fs::canonicalize(temp_root).map_err(io)?;
    let canonical_dir = fs::canonicalize(dir).map_err(io)?;
    if canonical_dir.parent() != Some(canonical_root.as_path()) {
        return Err(CleanupRefusal::OutsideTempRoot);
    }
    let name = dir.file_name().and_then(|n| n.to_str()).unwrap_or_default();
    let marker = fs::read_to_string(dir.join(MARKER_FILE)).unwrap_or_default();
    if name.is_empty() || marker != format!("{MARKER_PREFIX}{name}") {
        return Err(CleanupRefusal::NoMarker);
    }
    fs::remove_dir_all(dir).map_err(io)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sbx_5_create_and_cleanup() {
        let home = tempfile::tempdir().unwrap();
        let dirs = AppDirs::under(home.path());
        let area = TempArea::create(&dirs, "shadow/../x").unwrap();
        let path = area.path().to_path_buf();
        assert!(path.starts_with(&dirs.temp));
        assert!(
            path.file_name()
                .unwrap()
                .to_str()
                .unwrap()
                .starts_with("shadowx-")
        );
        fs::write(path.join("work.txt"), "x").unwrap();
        area.cleanup().unwrap();
        assert!(!path.exists());
    }

    #[test]
    fn sbx_5_stale_cleanup_only_removes_our_folders() {
        let home = tempfile::tempdir().unwrap();
        let dirs = AppDirs::under(home.path());
        let ours = TempArea::create(&dirs, "old").unwrap().path().to_path_buf();
        let foreign = dirs.temp.join("someone-else");
        fs::create_dir_all(&foreign).unwrap();
        fs::write(foreign.join("keep.txt"), "x").unwrap();
        let fake = dirs.temp.join("fake");
        fs::create_dir_all(&fake).unwrap();
        fs::write(fake.join(MARKER_FILE), format!("{MARKER_PREFIX}other-name")).unwrap();
        let results = cleanup_stale(&dirs);
        assert!(!ours.exists());
        assert!(foreign.join("keep.txt").exists());
        assert!(
            fake.exists(),
            "a marker with a different name must not be removed"
        );
        assert_eq!(results.iter().filter(|r| r.refused.is_none()).count(), 1);
    }

    #[test]
    fn sbx_5_refuses_folders_outside_temp_root() {
        let home = tempfile::tempdir().unwrap();
        let dirs = AppDirs::under(home.path());
        fs::create_dir_all(&dirs.temp).unwrap();
        let elsewhere = home.path().join("data-x");
        fs::create_dir_all(&elsewhere).unwrap();
        fs::write(
            elsewhere.join(MARKER_FILE),
            format!("{MARKER_PREFIX}data-x"),
        )
        .unwrap();
        assert_eq!(
            remove_if_ours(&dirs.temp, &elsewhere),
            Err(CleanupRefusal::OutsideTempRoot)
        );
        assert!(elsewhere.exists());
    }

    #[cfg(windows)]
    #[test]
    fn sbx_5_cleanup_does_not_follow_junctions_inside() {
        let home = tempfile::tempdir().unwrap();
        let dirs = AppDirs::under(home.path());
        let outside = tempfile::tempdir().unwrap();
        fs::write(outside.path().join("original.txt"), "keep me").unwrap();
        let area = TempArea::create(&dirs, "j").unwrap();
        let ok = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(area.path().join("link"))
            .arg(outside.path())
            .stdout(std::process::Stdio::null())
            .status()
            .unwrap()
            .success();
        assert!(ok);
        let path = area.path().to_path_buf();
        area.cleanup().unwrap();
        assert!(!path.exists());
        assert_eq!(
            fs::read_to_string(outside.path().join("original.txt")).unwrap(),
            "keep me"
        );
    }
}
