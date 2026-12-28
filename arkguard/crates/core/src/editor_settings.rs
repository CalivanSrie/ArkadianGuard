use crate::appdirs::AppDirs;
use crate::distribution::read_bounded;
use crate::fsutil::write_atomic;
use crate::ops::{Env, ErrorKind, OpError};
use serde::{Deserialize, Serialize};
use std::io;
use std::path::PathBuf;

const FILE_NAME: &str = "editor.json";
const FORMAT: u32 = 1;
const MAX_FILE_BYTES: u64 = 4 * 1024;

pub const FONT_MIN: u8 = 10;
pub const FONT_MAX: u8 = 24;
pub const TAB_SIZES: [u8; 3] = [2, 4, 8];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EditorSettings {
    pub font_size: u8,
    pub tab_size: u8,
    pub wrap: bool,
}

impl Default for EditorSettings {
    fn default() -> Self {
        EditorSettings {
            font_size: 13,
            tab_size: 4,
            wrap: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EditorSettingsView {
    pub settings: EditorSettings,
    pub warnings: Vec<String>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Stored {
    format: u32,
    font_size: u8,
    tab_size: u8,
    wrap: bool,
}

fn whole(value: f64) -> Option<u8> {
    (value.is_finite() && value.fract() == 0.0 && (0.0..=255.0).contains(&value))
        .then_some(value as u8)
}

fn font_size(value: f64) -> Result<u8, String> {
    whole(value)
        .filter(|n| (FONT_MIN..=FONT_MAX).contains(n))
        .ok_or_else(|| {
            format!("font size must be a whole number from {FONT_MIN} to {FONT_MAX} (got {value})")
        })
}

fn tab_size(value: f64) -> Result<u8, String> {
    whole(value)
        .filter(|n| TAB_SIZES.contains(n))
        .ok_or_else(|| format!("tab size must be 2, 4 or 8 spaces (got {value})"))
}

pub fn checked(font: f64, tab: f64, wrap: bool) -> Result<EditorSettings, String> {
    Ok(EditorSettings {
        font_size: font_size(font)?,
        tab_size: tab_size(tab)?,
        wrap,
    })
}

fn file(dirs: &AppDirs) -> PathBuf {
    dirs.config.join(FILE_NAME)
}

fn broken(why: &str) -> String {
    format!(
        "saved editor settings are unreadable ({why}) — the defaults are used · save them again in Settings, Editor to fix it"
    )
}

pub fn load(dirs: &AppDirs) -> (EditorSettings, Vec<String>) {
    let path = file(dirs);
    if matches!(std::fs::symlink_metadata(&path), Err(e) if e.kind() == io::ErrorKind::NotFound) {
        return (EditorSettings::default(), Vec::new());
    }
    let bytes = match read_bounded(&path, MAX_FILE_BYTES) {
        Ok(bytes) => bytes,
        Err(why) => return (EditorSettings::default(), vec![broken(&why)]),
    };
    let stored = match serde_json::from_slice::<Stored>(&bytes) {
        Ok(stored) if stored.format == FORMAT => stored,
        Ok(_) => {
            return (
                EditorSettings::default(),
                vec![broken("format does not match this version")],
            );
        }
        Err(e) => {
            let why = format!("invalid JSON at line {} column {}", e.line(), e.column());
            return (EditorSettings::default(), vec![broken(&why)]);
        }
    };
    match checked(
        f64::from(stored.font_size),
        f64::from(stored.tab_size),
        stored.wrap,
    ) {
        Ok(settings) => (settings, Vec::new()),
        Err(_) => (
            EditorSettings::default(),
            vec![broken("a value is out of range")],
        ),
    }
}

const MAX_ASIDE_TRIES: u32 = 100;

fn utc_stamp(ms: u64) -> String {
    let secs = (ms / 1000) % 86_400;
    format!(
        "{}T{:02}{:02}{:02}Z",
        crate::logs::day_key(ms),
        secs / 3600,
        secs / 60 % 60,
        secs % 60
    )
}

fn keep_damaged_aside(dirs: &AppDirs, now_ms: u64) -> io::Result<Option<PathBuf>> {
    let path = file(dirs);
    if matches!(std::fs::symlink_metadata(&path), Err(e) if e.kind() == io::ErrorKind::NotFound) {
        return Ok(None);
    }
    if load(dirs).1.is_empty() {
        return Ok(None);
    }
    let base = format!("{FILE_NAME}.damaged-{}", utc_stamp(now_ms));
    for n in 0..MAX_ASIDE_TRIES {
        let name = if n == 0 {
            base.clone()
        } else {
            format!("{base}-{n}")
        };
        let aside = dirs.config.join(&name);
        match arkguard_winsec::rename_no_replace(&path, &aside) {
            Ok(()) => return Ok(Some(aside)),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => {
                return Err(io::Error::new(
                    e.kind(),
                    format!(
                        "the damaged {FILE_NAME} could not be kept aside as {name} ({e}) — nothing was saved and the damaged file is untouched"
                    ),
                ));
            }
        }
    }
    Err(io::Error::other(format!(
        "the damaged {FILE_NAME} could not be kept aside: {MAX_ASIDE_TRIES} copies named {base} already exist — nothing was saved and the damaged file is untouched"
    )))
}

pub fn save(dirs: &AppDirs, settings: EditorSettings) -> io::Result<Option<PathBuf>> {
    save_at(dirs, settings, crate::fsutil::now_unix_ms())
}

fn save_at(dirs: &AppDirs, settings: EditorSettings, now_ms: u64) -> io::Result<Option<PathBuf>> {
    std::fs::create_dir_all(&dirs.config)?;
    let stored = Stored {
        format: FORMAT,
        font_size: settings.font_size,
        tab_size: settings.tab_size,
        wrap: settings.wrap,
    };
    let json = serde_json::to_vec_pretty(&stored).map_err(io::Error::other)?;
    let aside = keep_damaged_aside(dirs, now_ms)?;
    write_atomic(&file(dirs), &json)?;
    Ok(aside)
}

pub fn view(env: &Env) -> EditorSettingsView {
    let (settings, warnings) = load(&env.dirs);
    EditorSettingsView { settings, warnings }
}

pub fn set(env: &Env, font: f64, tab: f64, wrap: bool) -> Result<EditorSettingsView, OpError> {
    let settings = checked(font, tab, wrap).map_err(|e| OpError::new(ErrorKind::Input, e))?;
    let aside = save(&env.dirs, settings).map_err(|e| {
        OpError::new(
            ErrorKind::Storage,
            format!("could not save the editor settings: {e}"),
        )
    })?;
    let warnings = aside
        .iter()
        .map(|p| {
            format!(
                "the damaged editor settings file was kept as {} — the new settings were saved",
                p.display()
            )
        })
        .collect();
    Ok(EditorSettingsView { settings, warnings })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ide_4_editor_settings_accept_only_whole_values_in_range() {
        assert_eq!(
            checked(10.0, 2.0, true),
            Ok(EditorSettings {
                font_size: 10,
                tab_size: 2,
                wrap: true
            })
        );
        assert_eq!(checked(24.0, 8.0, false).unwrap().font_size, 24);
        for (font, tab) in [
            (9.0, 4.0),
            (25.0, 4.0),
            (13.5, 4.0),
            (-13.0, 4.0),
            (f64::NAN, 4.0),
            (f64::INFINITY, 4.0),
            (300.0, 4.0),
            (13.0, 3.0),
            (13.0, 0.0),
            (13.0, 4.5),
            (13.0, 16.0),
        ] {
            assert!(checked(font, tab, false).is_err(), "{font} {tab}");
        }
        assert!(checked(25.0, 4.0, false).unwrap_err().contains("10 to 24"));
    }

    #[test]
    fn ide_4_editor_settings_round_trip_and_out_of_range_is_refused_not_clamped() {
        let s = crate::ops::tests::setup();
        assert_eq!(view(&s.env).settings, EditorSettings::default());
        assert!(view(&s.env).warnings.is_empty());
        let saved = set(&s.env, 18.0, 2.0, true).unwrap();
        assert_eq!(
            saved.settings,
            EditorSettings {
                font_size: 18,
                tab_size: 2,
                wrap: true
            }
        );
        assert_eq!(view(&s.env).settings, saved.settings);
        let err = set(&s.env, 30.0, 2.0, true).unwrap_err();
        assert_eq!(err.kind, ErrorKind::Input);
        assert_eq!(
            view(&s.env).settings.font_size,
            18,
            "a refused value never changes what is saved"
        );
    }

    #[test]
    fn ide_4_damaged_editor_settings_fall_back_to_defaults_with_a_warning() {
        let home = tempfile::tempdir().unwrap();
        let dirs = AppDirs::under(home.path());
        std::fs::create_dir_all(&dirs.config).unwrap();
        for damaged in [
            "{",
            r#"{"format":2,"font_size":13,"tab_size":4,"wrap":false}"#,
            r#"{"format":1,"font_size":99,"tab_size":4,"wrap":false}"#,
            r#"{"format":1,"font_size":13,"tab_size":3,"wrap":false}"#,
            r#"{"format":1,"font_size":13,"tab_size":4,"wrap":"yes"}"#,
            r#"{"format":1,"font_size":13,"tab_size":4,"wrap":false,"extra":1}"#,
        ] {
            std::fs::write(file(&dirs), damaged).unwrap();
            let (settings, warnings) = load(&dirs);
            assert_eq!(settings, EditorSettings::default(), "{damaged}");
            assert_eq!(warnings.len(), 1, "{damaged}");
            assert!(!warnings[0].contains("99"), "never quotes the file");
        }
        std::fs::write(file(&dirs), vec![b' '; 5 * 1024]).unwrap();
        assert_eq!(load(&dirs).1.len(), 1);
    }

    const NOW: u64 = 1_793_000_000_000;

    fn asides(dirs: &AppDirs) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(&dirs.config)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().to_string())
            .filter(|n| n.starts_with("editor.json.damaged-"))
            .collect();
        names.sort();
        names
    }

    #[test]
    fn ide_4_saving_over_damaged_editor_settings_keeps_the_damaged_file_aside() {
        let home = tempfile::tempdir().unwrap();
        let dirs = AppDirs::under(home.path());
        std::fs::create_dir_all(&dirs.config).unwrap();
        let good = EditorSettings {
            font_size: 16,
            tab_size: 2,
            wrap: true,
        };
        save_at(&dirs, good, NOW).unwrap();
        assert!(save_at(&dirs, good, NOW).unwrap().is_none());
        assert!(asides(&dirs).is_empty(), "a good file is simply replaced");
        let stamp = utc_stamp(NOW);
        assert_eq!(stamp, "2026-10-26T073320Z");
        let first = format!("editor.json.damaged-{stamp}");
        std::fs::write(dirs.config.join(&first), "older aside").unwrap();
        let damaged = r#"{"format":1,"font_size":99,"tab_size":4,"wrap":false}"#;
        std::fs::write(file(&dirs), damaged).unwrap();
        let kept = save_at(&dirs, good, NOW).unwrap().unwrap();
        assert_eq!(kept, dirs.config.join(format!("{first}-1")));
        assert_eq!(std::fs::read_to_string(&kept).unwrap(), damaged);
        assert_eq!(
            std::fs::read_to_string(dirs.config.join(&first)).unwrap(),
            "older aside"
        );
        assert_eq!(load(&dirs), (good, Vec::new()));
        assert_eq!(asides(&dirs).len(), 2);
    }

    #[test]
    fn ide_4_editor_settings_save_is_refused_when_the_damaged_file_cannot_be_kept_aside() {
        let home = tempfile::tempdir().unwrap();
        let dirs = AppDirs::under(home.path());
        std::fs::create_dir_all(&dirs.config).unwrap();
        let base = format!("editor.json.damaged-{}", utc_stamp(NOW));
        for n in 0..MAX_ASIDE_TRIES {
            let name = if n == 0 {
                base.clone()
            } else {
                format!("{base}-{n}")
            };
            std::fs::write(dirs.config.join(name), "taken").unwrap();
        }
        std::fs::write(file(&dirs), "{").unwrap();
        let refused = save_at(&dirs, EditorSettings::default(), NOW).unwrap_err();
        assert!(
            refused.to_string().contains("nothing was saved"),
            "{refused}"
        );
        assert_eq!(std::fs::read_to_string(file(&dirs)).unwrap(), "{");
        assert_eq!(
            asides(&dirs).len(),
            usize::try_from(MAX_ASIDE_TRIES).unwrap()
        );
    }
}
