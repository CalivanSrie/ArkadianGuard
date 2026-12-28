use crate::appdirs::{AppDirs, display_path};
use crate::distribution::read_bounded;
use crate::fsutil::write_atomic;
use crate::paths::WorkspaceRoot;
use crate::snapshot::{is_valid_id, workspace_id_of};
use serde::{Deserialize, Serialize};
use std::io;
use std::path::{Path, PathBuf};

pub const MAX_RECENT: usize = 10;
const FILE_NAME: &str = "recent.json";
const FORMAT: u32 = 1;
const MAX_FILE_BYTES: u64 = 64 * 1024;
const MAX_PATH_CHARS: usize = 1024;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Stored {
    format: u32,
    workspaces: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RecentItem {
    pub id: String,
    pub display: String,
    pub exists: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RecentList {
    pub items: Vec<RecentItem>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecentError {
    InvalidId,
    NotListed,
}

fn file(dirs: &AppDirs) -> PathBuf {
    dirs.state.join(FILE_NAME)
}

fn broken(why: &str) -> String {
    format!(
        "recent folder list is unreadable ({why}) — shown as empty · opening a folder starts a new list, or press Clear list"
    )
}

fn valid_path(path: &str) -> bool {
    !path.is_empty()
        && path.chars().count() <= MAX_PATH_CHARS
        && !path.chars().any(char::is_control)
        && Path::new(path).is_absolute()
}

fn read(dirs: &AppDirs, warnings: &mut Vec<String>) -> Vec<String> {
    let path = file(dirs);
    match std::fs::symlink_metadata(&path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Vec::new(),
        _ => {}
    }
    let bytes = match read_bounded(&path, MAX_FILE_BYTES) {
        Ok(bytes) => bytes,
        Err(why) => {
            warnings.push(broken(&why));
            return Vec::new();
        }
    };
    match serde_json::from_slice::<Stored>(&bytes) {
        Ok(stored)
            if stored.format == FORMAT
                && stored.workspaces.len() <= MAX_RECENT
                && stored.workspaces.iter().all(|p| valid_path(p)) =>
        {
            stored.workspaces
        }
        Ok(_) => {
            warnings.push(broken(
                "format does not match this version or an entry is malformed",
            ));
            Vec::new()
        }
        Err(e) => {
            warnings.push(broken(&format!(
                "invalid JSON at line {} column {}",
                e.line(),
                e.column()
            )));
            Vec::new()
        }
    }
}

fn write(dirs: &AppDirs, workspaces: Vec<String>) -> io::Result<()> {
    std::fs::create_dir_all(&dirs.state)?;
    let stored = Stored {
        format: FORMAT,
        workspaces,
    };
    let json = serde_json::to_vec_pretty(&stored).map_err(io::Error::other)?;
    write_atomic(&file(dirs), &json)
}

pub fn list(dirs: &AppDirs) -> RecentList {
    let mut warnings = Vec::new();
    let items = read(dirs, &mut warnings)
        .into_iter()
        .map(|path| RecentItem {
            id: workspace_id_of(&path),
            display: display_path(Path::new(&path)),
            exists: Path::new(&path).is_dir(),
        })
        .collect();
    RecentList { items, warnings }
}

pub fn add(dirs: &AppDirs, root: &WorkspaceRoot) -> Vec<String> {
    let mut warnings = Vec::new();
    let path = root.display();
    if !valid_path(&path) {
        warnings.push(format!(
            "this folder is not added to the recent list (path longer than {MAX_PATH_CHARS} characters or contains control characters)"
        ));
        return warnings;
    }
    let id = workspace_id_of(&path);
    let mut workspaces = read(dirs, &mut warnings);
    workspaces.retain(|p| workspace_id_of(p) != id);
    workspaces.insert(0, path);
    workspaces.truncate(MAX_RECENT);
    if let Err(e) = write(dirs, workspaces) {
        warnings.push(format!("could not save the recent folder list: {e}"));
    }
    warnings
}

pub fn resolve(dirs: &AppDirs, id: &str) -> Result<PathBuf, RecentError> {
    if !is_valid_id(id) {
        return Err(RecentError::InvalidId);
    }
    read(dirs, &mut Vec::new())
        .into_iter()
        .find(|p| workspace_id_of(p) == id)
        .map(PathBuf::from)
        .ok_or(RecentError::NotListed)
}

pub fn clear(dirs: &AppDirs) -> io::Result<bool> {
    match std::fs::remove_file(file(dirs)) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn workspace(parent: &Path, name: &str) -> WorkspaceRoot {
        let dir = parent.join(name);
        fs::create_dir_all(&dir).unwrap();
        WorkspaceRoot::open(&dir).unwrap()
    }

    #[test]
    fn dat_3_recent_is_bounded_newest_first_and_clearable() {
        let home = tempfile::tempdir().unwrap();
        let dirs = AppDirs::under(home.path());
        let ws = tempfile::tempdir().unwrap();
        let roots: Vec<WorkspaceRoot> = (0..12)
            .map(|n| workspace(ws.path(), &format!("w{n}")))
            .collect();
        for root in &roots {
            assert!(add(&dirs, root).is_empty());
        }
        assert!(add(&dirs, &roots[5]).is_empty());
        let listed = list(&dirs);
        assert!(listed.warnings.is_empty(), "{:?}", listed.warnings);
        assert_eq!(listed.items.len(), MAX_RECENT);
        assert_eq!(listed.items[0].id, crate::snapshot::workspace_id(&roots[5]));
        assert_eq!(
            listed.items[1].id,
            crate::snapshot::workspace_id(&roots[11])
        );
        assert!(
            !listed
                .items
                .iter()
                .any(|i| i.id == crate::snapshot::workspace_id(&roots[0])),
            "the oldest entry must be dropped"
        );
        assert!(listed.items.iter().all(|i| i.exists));
        assert_eq!(
            resolve(&dirs, &listed.items[0].id).unwrap(),
            roots[5].path()
        );
        assert_eq!(
            resolve(&dirs, "0123456789abcdef"),
            Err(RecentError::NotListed)
        );
        assert_eq!(resolve(&dirs, "../x"), Err(RecentError::InvalidId));
        assert!(clear(&dirs).unwrap());
        assert!(!clear(&dirs).unwrap());
        assert!(list(&dirs).items.is_empty());
    }

    #[test]
    fn dat_1_recent_shows_missing_folders_and_hides_the_user_folder() {
        let home = tempfile::tempdir().unwrap();
        let dirs = AppDirs::under(home.path());
        let ws = tempfile::tempdir().unwrap();
        let root = workspace(ws.path(), "gone");
        add(&dirs, &root);
        fs::remove_dir(root.path()).unwrap();
        let listed = list(&dirs);
        assert_eq!(listed.items.len(), 1);
        assert!(!listed.items[0].exists);
        assert_eq!(listed.items[0].display, display_path(root.path()));
        if let Some(user) = std::env::var_os("USERPROFILE").filter(|v| !v.is_empty())
            && root.path().starts_with(&user)
        {
            assert!(listed.items[0].display.starts_with("%USERPROFILE%"));
        }
    }

    #[test]
    fn io_2_broken_recent_file_is_an_empty_list_with_a_warning() {
        let home = tempfile::tempdir().unwrap();
        let dirs = AppDirs::under(home.path());
        fs::create_dir_all(&dirs.state).unwrap();
        let ws = tempfile::tempdir().unwrap();
        let root = workspace(ws.path(), "w");
        let cases: Vec<Vec<u8>> = vec![
            b"{ not json SECRET-ish".to_vec(),
            br#"{"format": 1, "workspaces": ["relative\\path"]}"#.to_vec(),
            br#"{"format": 2, "workspaces": []}"#.to_vec(),
            br#"{"format": 1, "workspaces": [], "extra": true}"#.to_vec(),
            vec![b' '; usize::try_from(MAX_FILE_BYTES).unwrap() + 1],
        ];
        for bytes in cases {
            fs::write(file(&dirs), &bytes).unwrap();
            let listed = list(&dirs);
            assert!(listed.items.is_empty());
            assert_eq!(listed.warnings.len(), 1, "{:?}", listed.warnings);
            assert!(!listed.warnings[0].contains("SECRET"));
        }
        assert_eq!(
            add(&dirs, &root).len(),
            1,
            "warns that the old list was damaged"
        );
        let listed = list(&dirs);
        assert!(listed.warnings.is_empty());
        assert_eq!(listed.items.len(), 1);
    }
}
