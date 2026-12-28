use crate::agent_policy::PathStyle;
use std::fmt;
use std::path::{Path, PathBuf};

pub const HOME_ENV: &str = "ARKGUARD_HOME";
const APP_DIR: &str = crate::PRODUCT_NAME;
const VAULT_DIR: &str = "vault";

pub const WEBVIEW_IDENTIFIER: &str = "com.arkadianhaus.arkadianguard";
pub const LEGACY_WEBVIEW_IDENTIFIERS: [&str; 1] = ["com.arkadianhaus.arkguard"];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebviewDir {
    pub identifier: &'static str,
    pub path: PathBuf,
    pub legacy: bool,
}

pub fn webview_dirs() -> Vec<WebviewDir> {
    let Some(local) = std::env::var_os("LOCALAPPDATA").filter(|v| !v.is_empty()) else {
        return Vec::new();
    };
    let local = PathBuf::from(local);
    std::iter::once((WEBVIEW_IDENTIFIER, false))
        .chain(LEGACY_WEBVIEW_IDENTIFIERS.iter().map(|id| (*id, true)))
        .map(|(identifier, legacy)| WebviewDir {
            identifier,
            path: local.join(identifier),
            legacy,
        })
        .collect()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppDirs {
    pub config: PathBuf,
    pub vault: PathBuf,
    pub state: PathBuf,
    pub cache: PathBuf,
    pub temp: PathBuf,
    pub logs: PathBuf,
    pub overridden: bool,
    pub os_anchors: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AppDirsError {
    MissingEnv { name: &'static str },
    NoUserFolder { detail: String },
    NotPrivate { folder: String, detail: String },
}

impl fmt::Display for AppDirsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AppDirsError::MissingEnv { name } => {
                write!(
                    f,
                    "environment variable {name} not found — set the data location with {HOME_ENV}"
                )
            }
            AppDirsError::NoUserFolder { detail } => {
                write!(
                    f,
                    "cannot find your user folder ({detail}) — set the data location with {HOME_ENV}"
                )
            }
            AppDirsError::NotPrivate { folder, detail } => {
                write!(
                    f,
                    "the data folder {folder} cannot be closed to other users ({detail}) — nothing is stored in it until it can"
                )
            }
        }
    }
}

impl std::error::Error for AppDirsError {}

fn same_folder(a: &Path, b: &Path) -> bool {
    let real = |p: &Path| {
        std::fs::canonicalize(p)
            .unwrap_or_else(|_| p.to_path_buf())
            .to_string_lossy()
            .replace('/', "\\")
            .trim_end_matches('\\')
            .to_lowercase()
    };
    real(a) == real(b)
}

impl AppDirs {
    pub fn from_env() -> Result<Self, AppDirsError> {
        if let Some(home) = std::env::var_os(HOME_ENV).filter(|v| !v.is_empty()) {
            let mut dirs = AppDirs::under(Path::new(&home));
            dirs.overridden = true;
            dirs.os_anchors = std::env::var_os("LOCALAPPDATA")
                .filter(|v| !v.is_empty())
                .is_some_and(|local| {
                    same_folder(Path::new(&home), &Path::new(&local).join(APP_DIR))
                });
            return Ok(dirs);
        }
        if cfg!(unix) {
            let home =
                arkguard_winsec::profile_folder().map_err(|e| AppDirsError::NoUserFolder {
                    detail: e.to_string(),
                })?;
            return Ok(AppDirs::under(&data_folder(
                &home,
                PathStyle::of_this_system(),
            )));
        }
        let roaming = std::env::var_os("APPDATA")
            .filter(|v| !v.is_empty())
            .ok_or(AppDirsError::MissingEnv { name: "APPDATA" })?;
        let local = std::env::var_os("LOCALAPPDATA")
            .filter(|v| !v.is_empty())
            .ok_or(AppDirsError::MissingEnv {
                name: "LOCALAPPDATA",
            })?;
        let local = Path::new(&local).join(APP_DIR);
        Ok(AppDirs {
            config: Path::new(&roaming).join(APP_DIR).join("config"),
            vault: local.join(VAULT_DIR),
            state: local.join("state"),
            cache: local.join("cache"),
            temp: local.join("temp"),
            logs: local.join("logs"),
            overridden: false,
            os_anchors: true,
        })
    }

    pub fn close_to_others(&self) -> Result<(), AppDirsError> {
        let Some(base) = self.vault.parent() else {
            return Ok(());
        };
        if !cfg!(unix) || self.overridden {
            return Ok(());
        }
        std::fs::create_dir_all(base)
            .map_err(|e| e.to_string())
            .and_then(|()| arkguard_winsec::restrict_to_owner(base).map_err(|e| e.to_string()))
            .map_err(|detail| AppDirsError::NotPrivate {
                folder: display_path(base),
                detail,
            })
    }

    pub fn under(home: &Path) -> Self {
        AppDirs {
            config: home.join("config"),
            vault: home.join(VAULT_DIR),
            state: home.join("state"),
            cache: home.join("cache"),
            temp: home.join("temp"),
            logs: home.join("logs"),
            overridden: false,
            os_anchors: false,
        }
    }
}

fn data_folder(home: &Path, paths: PathStyle) -> PathBuf {
    let shared: &[&str] = match paths {
        PathStyle::MacOs => &["Library", "Application Support"],
        PathStyle::Linux | PathStyle::Windows | PathStyle::WebDemo => &[".local", "share"],
    };
    let mut folder = home.to_path_buf();
    folder.extend(shared);
    folder.join(APP_DIR)
}

pub fn display_path(path: &Path) -> String {
    let text = path.display().to_string();
    if cfg!(unix) {
        let home = arkguard_winsec::profile_folder().unwrap_or_default();
        return under_tilde(path, &home).unwrap_or(text);
    }
    match std::env::var_os("USERPROFILE").filter(|v| !v.is_empty()) {
        Some(home) => replace_home(&text, &home.to_string_lossy()),
        None => text,
    }
}

fn under_tilde(path: &Path, home: &Path) -> Option<String> {
    home.parent()?;
    let rest = path.strip_prefix(home).ok()?;
    Some(if rest.as_os_str().is_empty() {
        "~".to_owned()
    } else {
        format!("~/{}", rest.display())
    })
}

fn replace_home(text: &str, home: &str) -> String {
    let home = home.trim_end_matches(['\\', '/']);
    if home.is_empty() {
        return text.to_owned();
    }
    match text.get(..home.len()) {
        Some(head) if head.eq_ignore_ascii_case(home) => {
            let rest = &text[home.len()..];
            if rest.is_empty() || rest.starts_with(['\\', '/']) {
                format!("%USERPROFILE%{rest}")
            } else {
                text.to_owned()
            }
        }
        _ => text.to_owned(),
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn log_6_same_folder_under_two_spellings() {
        let home = tempfile::tempdir().unwrap();
        let base = home.path().to_str().unwrap();
        let store = home.path().join("Store");
        std::fs::create_dir(&store).unwrap();
        for other in [
            format!("{base}\\Store"),
            format!("{base}/Store"),
            format!("{base}\\STORE\\"),
            format!("{base}\\x\\..\\Store"),
        ] {
            assert!(same_folder(&store, Path::new(&other)), "{other}");
        }
        assert!(!same_folder(&store, &home.path().join("Other")));
    }

    use super::*;

    #[test]
    fn dat_1_display_path_hides_user_folder() {
        let home = "C:\\Users\\\u{0E2A}\u{0E21}\u{0E0A}\u{0E32}\u{0E22}";
        assert_eq!(
            replace_home(
                "C:\\Users\\\u{0E2A}\u{0E21}\u{0E0A}\u{0E32}\u{0E22}\\AppData\\x",
                home
            ),
            r"%USERPROFILE%\AppData\x"
        );
        assert_eq!(
            replace_home("c:\\users\\\u{0E2A}\u{0E21}\u{0E0A}\u{0E32}\u{0E22}", home),
            "%USERPROFILE%"
        );
        assert_eq!(
            replace_home(
                "C:\\Users\\\u{0E2A}\u{0E21}\u{0E0A}\u{0E32}\u{0E22}2\\x",
                home
            ),
            "C:\\Users\\\u{0E2A}\u{0E21}\u{0E0A}\u{0E32}\u{0E22}2\\x"
        );
        assert_eq!(replace_home(r"D:\work", home), r"D:\work");
        assert_eq!(replace_home(r"C:\U", home), r"C:\U");
        assert_eq!(replace_home(r"C:\x", ""), r"C:\x");
    }

    #[test]
    fn plat_4_the_agent_may_not_touch_the_data_folder_of_any_system() {
        use crate::agent_policy::{Decision, RuleSet, Workspace, evaluate};
        let rules = RuleSet::builtin().unwrap();
        for (home, ws) in [
            ("/home/dev", Workspace::linux("/home/dev/app", "/home/dev")),
            (
                "/Users/dev",
                Workspace::macos("/Users/dev/app", "/Users/dev"),
            ),
        ] {
            let ws = ws.unwrap();
            let base = data_folder(Path::new(home), ws.paths);
            let dirs = AppDirs::under(&base);
            for folder in [
                &dirs.config,
                &dirs.vault,
                &dirs.state,
                &dirs.cache,
                &dirs.temp,
                &dirs.logs,
            ] {
                let target = format!("{}/x", folder.display()).replace('\\', "/");
                assert!(target.starts_with(&format!("{home}/")), "{target}");
                for action in ["read_file", "write_file"] {
                    let v = evaluate(rules, &ws, action, &target);
                    assert_eq!(
                        (v.decision, v.rule_id.as_str()),
                        (Decision::Deny, "RULE-SELF-DATA-BLOCK"),
                        "{target}"
                    );
                }
            }
        }
    }

    #[test]
    fn plat_4_the_user_folder_is_shown_as_a_tilde_off_windows() {
        let shown = |path: &str, home: &str| {
            under_tilde(Path::new(path), Path::new(home)).map(|t| t.replace('\\', "/"))
        };
        assert_eq!(shown("/home/dev/a/b", "/home/dev").unwrap(), "~/a/b");
        assert_eq!(shown("/home/dev", "/home/dev").unwrap(), "~");
        assert_eq!(shown("/home/device/a", "/home/dev"), None);
        assert_eq!(shown("/srv/a", "/"), None);
        assert_eq!(shown("/srv/a", ""), None);
    }

    #[cfg(unix)]
    #[test]
    fn plat_5_the_data_folder_is_closed_to_other_users() {
        use std::os::unix::fs::PermissionsExt;
        let home = tempfile::tempdir().unwrap();
        let base = data_folder(home.path(), PathStyle::of_this_system());
        let mut dirs = AppDirs::under(&base);
        dirs.close_to_others().unwrap();
        let mode = |folder: &Path| std::fs::metadata(folder).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&base), 0o700);
        std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o755)).unwrap();
        dirs.close_to_others().unwrap();
        assert_eq!(mode(&base), 0o700);
        std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o755)).unwrap();
        dirs.overridden = true;
        dirs.close_to_others().unwrap();
        assert_eq!(mode(&base), 0o755);
    }

    #[test]
    fn names_follow_design_3_4() {
        assert_eq!(APP_DIR, "ArkadianGuard");
        assert_eq!(HOME_ENV, "ARKGUARD_HOME");
        let d = AppDirs::under(Path::new(r"C:\x"));
        assert_eq!(d.vault, Path::new(r"C:\x\vault"));
    }

    #[test]
    fn dat_5_webview_identifier_matches_tauri_config() {
        let conf = include_str!("../../gui/tauri.conf.json");
        assert!(
            conf.contains(&format!("\"identifier\": \"{WEBVIEW_IDENTIFIER}\"")),
            "identifier in tauri.conf.json must match WEBVIEW_IDENTIFIER"
        );
        assert!(!LEGACY_WEBVIEW_IDENTIFIERS.contains(&WEBVIEW_IDENTIFIER));
    }

    #[test]
    fn dat_5_kinds_are_separate_folders() {
        let d = AppDirs::under(Path::new(r"C:\x"));
        let all = [&d.config, &d.vault, &d.state, &d.cache, &d.temp, &d.logs];
        for (i, a) in all.iter().enumerate() {
            for b in &all[i + 1..] {
                assert_ne!(a, b);
                assert!(!a.starts_with(b) && !b.starts_with(a), "{a:?} / {b:?}");
            }
        }
    }
}
