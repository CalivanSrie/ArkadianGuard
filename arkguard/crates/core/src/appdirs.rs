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

pub fn display_path(path: &Path) -> String {
    let text = path.display().to_string();
    match std::env::var_os("USERPROFILE").filter(|v| !v.is_empty()) {
        Some(home) => replace_home(&text, &home.to_string_lossy()),
        None => text,
    }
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
