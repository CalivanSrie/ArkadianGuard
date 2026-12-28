use crate::appdirs::AppDirs;
use crate::distribution::read_bounded;
use crate::fsutil::write_atomic;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io;
use std::path::PathBuf;

const FILE_NAME: &str = "appearance.json";
const FORMAT: u32 = 1;
const MAX_FILE_BYTES: u64 = 4 * 1024;

pub const MIN_TEXT: f64 = 4.5;
pub const MIN_CONTROL: f64 = 3.0;
const ADJUST_STEPS: u32 = 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rgb(pub u8, pub u8, pub u8);

impl Rgb {
    pub fn hex(self) -> String {
        format!("#{:02x}{:02x}{:02x}", self.0, self.1, self.2)
    }

    pub fn parse(text: &str) -> Result<Rgb, String> {
        let text = text.trim();
        if text.chars().count() > 32 {
            return Err("colour text is too long — write #rrggbb or r, g, b".to_owned());
        }
        if text.contains(',') {
            let parts: Vec<&str> = text.split(',').map(str::trim).collect();
            let [r, g, b] = parts.as_slice() else {
                return Err(format!(
                    "\"{text}\" needs exactly 3 numbers: red, green, blue"
                ));
            };
            let channel = |name: &str, v: &str| {
                v.parse::<u8>().map_err(|_| {
                    format!("{name} must be a whole number from 0 to 255 (got \"{v}\")")
                })
            };
            return Ok(Rgb(
                channel("red", r)?,
                channel("green", g)?,
                channel("blue", b)?,
            ));
        }
        let hex = text.strip_prefix('#').unwrap_or(text);
        if hex.len() != 6 || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(format!(
                "\"{text}\" is not a colour — write #rrggbb (e.g. #f59e0b) or r, g, b (e.g. 245, 158, 11)"
            ));
        }
        let byte = |at: usize| u8::from_str_radix(&hex[at..at + 2], 16).unwrap_or(0);
        Ok(Rgb(byte(0), byte(2), byte(4)))
    }

    pub fn luminance(self) -> f64 {
        fn linear(c: u8) -> f64 {
            let s = f64::from(c) / 255.0;
            if s <= 0.040_45 {
                s / 12.92
            } else {
                ((s + 0.055) / 1.055).powf(2.4)
            }
        }
        0.2126 * linear(self.0) + 0.7152 * linear(self.1) + 0.0722 * linear(self.2)
    }

    pub fn mix(self, other: Rgb, t: f64) -> Rgb {
        let step = |a: u8, b: u8| {
            (f64::from(a) + (f64::from(b) - f64::from(a)) * t)
                .round()
                .clamp(0.0, 255.0) as u8
        };
        Rgb(
            step(self.0, other.0),
            step(self.1, other.1),
            step(self.2, other.2),
        )
    }

    fn is_dark(self) -> bool {
        self.luminance() < 0.179
    }
}

pub fn contrast(a: Rgb, b: Rgb) -> f64 {
    let (x, y) = (a.luminance(), b.luminance());
    (x.max(y) + 0.05) / (x.min(y) + 0.05)
}

const WHITE: Rgb = Rgb(255, 255, 255);
const BLACK: Rgb = Rgb(0, 0, 0);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    System,
    Brand,
    Custom,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Choice {
    System,
    Brand,
    Custom { accent: Rgb, background: Rgb },
}

impl Choice {
    pub fn mode(self) -> Mode {
        match self {
            Choice::System => Mode::System,
            Choice::Brand => Mode::Brand,
            Choice::Custom { .. } => Mode::Custom,
        }
    }
}

const STATUS_LIGHT: [(&str, Rgb); 14] = [
    ("--green", Rgb(0x1e, 0x7a, 0x3c)),
    ("--green-bg", Rgb(0xe3, 0xf4, 0xe8)),
    ("--yellow", Rgb(0x8a, 0x5a, 0x00)),
    ("--yellow-bg", Rgb(0xfd, 0xf1, 0xd6)),
    ("--red", Rgb(0xb4, 0x23, 0x18)),
    ("--red-bg", Rgb(0xfd, 0xe4, 0xe1)),
    ("--banner-bg", Rgb(0xff, 0xf4, 0xce)),
    ("--banner-fg", Rgb(0x5c, 0x3d, 0x00)),
    ("--secret-bg", Rgb(0x3b, 0x2a, 0x5c)),
    ("--secret-fg", Rgb(0xf3, 0xec, 0xff)),
    ("--hidden-bg", Rgb(0xff, 0xe0, 0x8a)),
    ("--hidden-fg", Rgb(0x4a, 0x35, 0x00)),
    ("--add-bg", Rgb(0xe6, 0xf6, 0xea)),
    ("--del-bg", Rgb(0xfb, 0xe9, 0xe7)),
];
const STATUS_DARK: [(&str, Rgb); 14] = [
    ("--green", Rgb(0x6f, 0xd0, 0x8f)),
    ("--green-bg", Rgb(0x12, 0x30, 0x1d)),
    ("--yellow", Rgb(0xf2, 0xc3, 0x5b)),
    ("--yellow-bg", Rgb(0x3a, 0x2c, 0x0a)),
    ("--red", Rgb(0xff, 0x8a, 0x80)),
    ("--red-bg", Rgb(0x3d, 0x15, 0x12)),
    ("--banner-bg", Rgb(0x3a, 0x2f, 0x0b)),
    ("--banner-fg", Rgb(0xff, 0xe7, 0xa3)),
    ("--secret-bg", Rgb(0x5b, 0x47, 0x90)),
    ("--secret-fg", Rgb(0xff, 0xff, 0xff)),
    ("--hidden-bg", Rgb(0x80, 0x60, 0x00)),
    ("--hidden-fg", Rgb(0xff, 0xf3, 0xc4)),
    ("--add-bg", Rgb(0x12, 0x30, 0x1d)),
    ("--del-bg", Rgb(0x3d, 0x15, 0x12)),
];
const STATUS_WORDS: [&str; 3] = ["--green", "--yellow", "--red"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Base {
    bg: Rgb,
    surface: Rgb,
    surface_2: Rgb,
    fg: Rgb,
    muted: Rgb,
    line: Rgb,
    accent: Rgb,
    focus: Rgb,
}

const SYSTEM_LIGHT: Base = Base {
    bg: Rgb(0xf3, 0xf3, 0xf3),
    surface: Rgb(0xff, 0xff, 0xff),
    surface_2: Rgb(0xeb, 0xeb, 0xeb),
    fg: Rgb(0x1b, 0x1b, 0x1b),
    muted: Rgb(0x5d, 0x5d, 0x5d),
    line: Rgb(0xd1, 0xd1, 0xd1),
    accent: Rgb(0x00, 0x5f, 0xb8),
    focus: Rgb(0x00, 0x5f, 0xb8),
};
const SYSTEM_DARK: Base = Base {
    bg: Rgb(0x20, 0x20, 0x20),
    surface: Rgb(0x2b, 0x2b, 0x2b),
    surface_2: Rgb(0x32, 0x32, 0x32),
    fg: Rgb(0xff, 0xff, 0xff),
    muted: Rgb(0xc5, 0xc5, 0xc5),
    line: Rgb(0x3d, 0x3d, 0x3d),
    accent: Rgb(0x60, 0xcd, 0xff),
    focus: Rgb(0x60, 0xcd, 0xff),
};
const BRAND_DARK: Base = Base {
    bg: Rgb(0x09, 0x0a, 0x0f),
    surface: Rgb(0x11, 0x14, 0x1d),
    surface_2: Rgb(0x16, 0x1a, 0x26),
    fg: Rgb(0xf8, 0xfa, 0xfc),
    muted: Rgb(0x94, 0xa3, 0xb8),
    line: Rgb(0x22, 0x27, 0x38),
    accent: Rgb(0xf5, 0x9e, 0x0b),
    focus: Rgb(0x0e, 0xa5, 0xe9),
};
const BRAND_LIGHT: Base = Base {
    bg: Rgb(0xf8, 0xfa, 0xfc),
    surface: Rgb(0xff, 0xff, 0xff),
    surface_2: Rgb(0xf1, 0xf5, 0xf9),
    fg: Rgb(0x0f, 0x17, 0x2a),
    muted: Rgb(0x47, 0x55, 0x69),
    line: Rgb(0xcb, 0xd5, 0xe1),
    accent: Rgb(0xb4, 0x53, 0x09),
    focus: Rgb(0x03, 0x69, 0xa1),
};

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Palette {
    pub scheme: &'static str,
    pub vars: BTreeMap<&'static str, String>,
    pub notes: Vec<String>,
}

fn text_on(bg: Rgb) -> Rgb {
    if contrast(WHITE, bg) >= contrast(BLACK, bg) {
        WHITE
    } else {
        BLACK
    }
}

fn readable(colour: Rgb, bgs: &[Rgb; 3], min: f64) -> Option<Rgb> {
    let target = if bgs[0].is_dark() { WHITE } else { BLACK };
    (0..=ADJUST_STEPS)
        .map(|i| colour.mix(target, f64::from(i) / f64::from(ADJUST_STEPS)))
        .find(|c| bgs.iter().all(|bg| contrast(*c, *bg) >= min))
}

fn problems(base: &Base, status: &[(&'static str, Rgb); 14]) -> Vec<String> {
    let mut out = Vec::new();
    let backgrounds = [
        ("background", base.bg),
        ("panel", base.surface),
        ("table row", base.surface_2),
    ];
    let mut need = |what: &str, colour: Rgb, on: &str, bg: Rgb, min: f64| {
        let ratio = contrast(colour, bg);
        if ratio < min {
            out.push(format!(
                "{what} {} on the {on} {} has contrast {ratio:.2}:1 — needs at least {min}:1",
                colour.hex(),
                bg.hex()
            ));
        }
    };
    for (on, bg) in backgrounds {
        need("text", base.fg, on, bg, MIN_TEXT);
        need("secondary text", base.muted, on, bg, MIN_TEXT);
        let accent_min = if on == "table row" { 3.0 } else { MIN_TEXT };
        need("accent", base.accent, on, bg, accent_min);
        need("focus ring", base.focus, on, bg, 3.0);
        for (name, colour) in status.iter().filter(|(n, _)| STATUS_WORDS.contains(n)) {
            need(
                &format!("status colour {}", name.trim_start_matches("--")),
                *colour,
                on,
                bg,
                MIN_TEXT,
            );
        }
    }
    out
}

fn control_line(base: &Base) -> Rgb {
    readable(
        base.line,
        &[base.bg, base.surface, base.surface_2],
        MIN_CONTROL,
    )
    .unwrap_or(base.muted)
}

fn build(base: Base, notes: Vec<String>) -> Result<Palette, Vec<String>> {
    let dark = base.bg.is_dark();
    let status = if dark { &STATUS_DARK } else { &STATUS_LIGHT };
    let found = problems(&base, status);
    if !found.is_empty() {
        return Err(found);
    }
    let mut vars: BTreeMap<&'static str, String> = BTreeMap::new();
    for (name, colour) in [
        ("--bg", base.bg),
        ("--surface", base.surface),
        ("--surface-2", base.surface_2),
        ("--fg", base.fg),
        ("--muted", base.muted),
        ("--line", base.line),
        ("--control-line", control_line(&base)),
        ("--accent", base.accent),
        ("--accent-fg", text_on(base.accent)),
        ("--focus", base.focus),
    ] {
        vars.insert(name, colour.hex());
    }
    for (name, colour) in status {
        vars.insert(name, colour.hex());
    }
    Ok(Palette {
        scheme: if dark { "dark" } else { "light" },
        vars,
        notes,
    })
}

fn custom_base(accent: Rgb, background: Rgb) -> Base {
    let fg = text_on(background);
    let (surface, surface_2) = (background.mix(fg, 0.03), background.mix(fg, 0.05));
    let muted = readable(
        background.mix(fg, 0.6),
        &[background, surface, surface_2],
        MIN_TEXT,
    )
    .unwrap_or(fg);
    Base {
        bg: background,
        surface,
        surface_2,
        fg,
        muted,
        line: background.mix(fg, 0.2),
        accent,
        focus: accent,
    }
}

pub fn palette(
    choice: Choice,
    dark: bool,
    system_accent: Result<Rgb, String>,
) -> Result<Palette, Vec<String>> {
    match choice {
        Choice::Brand => build(if dark { BRAND_DARK } else { BRAND_LIGHT }, Vec::new()),
        Choice::Custom { accent, background } => build(custom_base(accent, background), Vec::new()),
        Choice::System => {
            let mut base = if dark { SYSTEM_DARK } else { SYSTEM_LIGHT };
            let mut notes = Vec::new();
            match system_accent {
                Ok(accent) => match readable(accent, &[base.bg, base.surface, base.surface_2], MIN_TEXT) {
                    Some(shown) => {
                        if shown != accent {
                            notes.push(format!(
                                "the Windows accent colour {} is too close to the background — shown as {} so text and buttons stay readable",
                                accent.hex(),
                                shown.hex()
                            ));
                        }
                        base.accent = shown;
                        base.focus = shown;
                    }
                    None => notes.push(format!(
                        "the Windows accent colour {} cannot be made readable on this background — the default accent is used",
                        accent.hex()
                    )),
                },
                Err(why) => notes.push(format!(
                    "the Windows accent colour could not be read ({why}) — the default accent is used"
                )),
            }
            build(base, notes)
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Stored {
    format: u32,
    mode: Mode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    accent: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    background: Option<String>,
}

fn file(dirs: &AppDirs) -> PathBuf {
    dirs.config.join(FILE_NAME)
}

fn broken(why: &str) -> String {
    format!(
        "saved program colours are unreadable ({why}) — following Windows instead · choose the colours again in Settings to fix it"
    )
}

pub fn load(dirs: &AppDirs) -> (Choice, Vec<String>) {
    let path = file(dirs);
    if matches!(std::fs::symlink_metadata(&path), Err(e) if e.kind() == io::ErrorKind::NotFound) {
        return (Choice::System, Vec::new());
    }
    let bytes = match read_bounded(&path, MAX_FILE_BYTES) {
        Ok(bytes) => bytes,
        Err(why) => return (Choice::System, vec![broken(&why)]),
    };
    let stored = match serde_json::from_slice::<Stored>(&bytes) {
        Ok(stored) if stored.format == FORMAT => stored,
        Ok(_) => {
            return (
                Choice::System,
                vec![broken("format does not match this version")],
            );
        }
        Err(e) => {
            let why = format!("invalid JSON at line {} column {}", e.line(), e.column());
            return (Choice::System, vec![broken(&why)]);
        }
    };
    match choice_of(
        stored.mode,
        stored.accent.as_deref(),
        stored.background.as_deref(),
    ) {
        Ok(Choice::Custom { accent, background })
            if palette(
                Choice::Custom { accent, background },
                false,
                Err(String::new()),
            )
            .is_err() =>
        {
            (
                Choice::System,
                vec![broken("the saved colours are no longer readable")],
            )
        }
        Ok(choice) => (choice, Vec::new()),
        Err(_) => (Choice::System, vec![broken("a colour value is malformed")]),
    }
}

pub fn choice_of(
    mode: Mode,
    accent: Option<&str>,
    background: Option<&str>,
) -> Result<Choice, String> {
    match (mode, accent, background) {
        (Mode::System, None, None) => Ok(Choice::System),
        (Mode::Brand, None, None) => Ok(Choice::Brand),
        (Mode::Custom, Some(accent), Some(background)) => Ok(Choice::Custom {
            accent: Rgb::parse(accent).map_err(|e| format!("accent colour: {e}"))?,
            background: Rgb::parse(background).map_err(|e| format!("background colour: {e}"))?,
        }),
        (Mode::Custom, _, _) => {
            Err("custom colours need both an accent and a background colour".to_owned())
        }
        _ => Err("accent and background colours are only used with custom colours".to_owned()),
    }
}

pub fn save(dirs: &AppDirs, choice: Choice) -> io::Result<()> {
    std::fs::create_dir_all(&dirs.config)?;
    let (accent, background) = match choice {
        Choice::Custom { accent, background } => (Some(accent.hex()), Some(background.hex())),
        _ => (None, None),
    };
    let stored = Stored {
        format: FORMAT,
        mode: choice.mode(),
        accent,
        background,
    };
    let json = serde_json::to_vec_pretty(&stored).map_err(io::Error::other)?;
    write_atomic(&file(dirs), &json)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn no_accent() -> Result<Rgb, String> {
        Err("test".to_owned())
    }

    #[test]
    fn ux_8_colours_parse_as_hex_or_rgb_and_refuse_anything_else() {
        assert_eq!(Rgb::parse("#f59e0b"), Ok(Rgb(245, 158, 11)));
        assert_eq!(Rgb::parse("F59E0B"), Ok(Rgb(245, 158, 11)));
        assert_eq!(Rgb::parse(" 245, 158 ,11 "), Ok(Rgb(245, 158, 11)));
        for bad in [
            "",
            "#f59e0",
            "#f59e0bb",
            "#gg9e0b",
            "256,0,0",
            "-1,0,0",
            "1,2",
            "1,2,3,4",
            "red",
            "1.5,0,0",
            "1".repeat(33).as_str(),
        ] {
            assert!(Rgb::parse(bad).is_err(), "{bad} must be refused");
        }
    }

    #[test]
    fn ux_8_contrast_matches_wcag_reference_values() {
        assert!((contrast(BLACK, WHITE) - 21.0).abs() < 1e-9);
        assert!((contrast(WHITE, WHITE) - 1.0).abs() < 1e-9);
        assert!((contrast(Rgb(0x76, 0x76, 0x76), WHITE) - 4.54).abs() < 0.01);
    }

    #[test]
    fn ux_8_built_in_sets_are_readable_in_light_and_dark() {
        for dark in [false, true] {
            for choice in [Choice::System, Choice::Brand] {
                let p = palette(choice, dark, no_accent()).unwrap();
                assert_eq!(p.scheme, if dark { "dark" } else { "light" });
                assert_eq!(p.vars.len(), 10 + 14);
            }
        }
    }

    #[test]
    fn ux_8_control_edges_reach_3_to_1_on_every_surface() {
        let mut sets = Vec::new();
        for dark in [false, true] {
            for choice in [Choice::System, Choice::Brand] {
                sets.push(palette(choice, dark, no_accent()).unwrap());
            }
        }
        for (accent, background) in [
            ("#1d4ed8", "#ffffff"),
            ("#f59e0b", "#101018"),
            ("#7c3aed", "#ffffff"),
        ] {
            let custom = Choice::Custom {
                accent: Rgb::parse(accent).unwrap(),
                background: Rgb::parse(background).unwrap(),
            };
            sets.push(palette(custom, false, no_accent()).unwrap());
        }
        for p in sets {
            let edge = Rgb::parse(&p.vars["--control-line"]).unwrap();
            for on in ["--bg", "--surface", "--surface-2"] {
                let ratio = contrast(edge, Rgb::parse(&p.vars[on]).unwrap());
                assert!(ratio >= MIN_CONTROL, "{} on {on} = {ratio:.2}", edge.hex());
            }
        }
        let brand = palette(Choice::Brand, false, no_accent()).unwrap();
        assert!(contrast(BRAND_LIGHT.line, BRAND_LIGHT.bg) < MIN_CONTROL);
        assert_ne!(brand.vars["--control-line"], brand.vars["--line"]);
    }

    #[test]
    fn ux_8_near_black_windows_accent_is_lightened_and_said() {
        let p = palette(Choice::System, true, Ok(Rgb(3, 3, 3))).unwrap();
        let shown = Rgb::parse(&p.vars["--accent"]).unwrap();
        assert_ne!(shown, Rgb(3, 3, 3));
        assert!(contrast(shown, SYSTEM_DARK.bg) >= MIN_TEXT);
        assert!(
            p.notes[0].contains("#030303") && p.notes[0].contains(&shown.hex()),
            "{:?}",
            p.notes
        );
        let blue = Rgb(0x00, 0x5f, 0xb8);
        let p = palette(Choice::System, false, Ok(blue)).unwrap();
        assert_eq!(p.vars["--accent"], blue.hex());
        assert!(p.notes.is_empty());
        let p = palette(Choice::System, false, Err("Os error".to_owned())).unwrap();
        assert_eq!(p.vars["--accent"], SYSTEM_LIGHT.accent.hex());
        assert!(p.notes[0].contains("Os error"));
    }

    #[test]
    fn ux_8_custom_colours_are_checked_and_status_colours_stay_locked() {
        let ok = palette(
            Choice::Custom {
                accent: Rgb(0xf5, 0x9e, 0x0b),
                background: Rgb(0x10, 0x10, 0x18),
            },
            false,
            no_accent(),
        )
        .unwrap();
        assert_eq!(ok.scheme, "dark");
        assert_eq!(
            ok.vars["--red"], "#ff8a80",
            "status colours come from the locked dark set"
        );
        assert_eq!(ok.vars["--accent-fg"], "#000000");
        let err = palette(
            Choice::Custom {
                accent: Rgb(0x30, 0x30, 0x30),
                background: Rgb(0x20, 0x20, 0x20),
            },
            false,
            no_accent(),
        )
        .unwrap_err();
        assert!(
            err.iter().any(|e| e.starts_with("accent #303030")),
            "{err:?}"
        );
        let err = palette(
            Choice::Custom {
                accent: Rgb(0, 0, 0),
                background: Rgb(0x77, 0x77, 0x77),
            },
            false,
            no_accent(),
        )
        .unwrap_err();
        assert!(
            err.iter().any(|e| e.starts_with("status colour")),
            "{err:?}"
        );
    }

    #[test]
    fn ux_8_choice_needs_both_colours_only_for_custom() {
        assert_eq!(choice_of(Mode::System, None, None), Ok(Choice::System));
        assert!(choice_of(Mode::Custom, Some("#ffffff"), None).is_err());
        assert!(choice_of(Mode::Brand, Some("#ffffff"), None).is_err());
        assert!(
            choice_of(Mode::Custom, Some("#ffffff"), Some("nope"))
                .unwrap_err()
                .starts_with("background colour")
        );
    }

    #[test]
    fn ux_8_saved_choice_round_trips_and_damage_falls_back_to_windows() {
        let home = tempfile::tempdir().unwrap();
        let dirs = AppDirs::under(home.path());
        assert_eq!(load(&dirs), (Choice::System, Vec::new()));
        let custom = Choice::Custom {
            accent: Rgb(0xb4, 0x53, 0x09),
            background: Rgb(0xff, 0xff, 0xff),
        };
        save(&dirs, custom).unwrap();
        assert_eq!(load(&dirs), (custom, Vec::new()));
        for damaged in [
            "{".to_owned(),
            r#"{"format":2,"mode":"system"}"#.to_owned(),
            r##"{"format":1,"mode":"custom","accent":"#zzzzzz","background":"#ffffff"}"##
                .to_owned(),
            r##"{"format":1,"mode":"custom","accent":"#303030","background":"#202020"}"##
                .to_owned(),
            r#"{"format":1,"mode":"system","extra":1}"#.to_owned(),
        ] {
            std::fs::write(file(&dirs), &damaged).unwrap();
            let (choice, warnings) = load(&dirs);
            assert_eq!(choice, Choice::System, "{damaged}");
            assert_eq!(warnings.len(), 1, "{damaged}");
            assert!(!warnings[0].contains("zzzzzz"), "never quotes the file");
        }
    }
}
