use crate::text::is_hidden_char;
use serde::Serialize;
use std::fmt;
use std::path::{Component, Path};
#[cfg(feature = "disk")]
use std::path::{PathBuf, Prefix};

pub const MAX_PATH_CHARS: usize = 4096;
pub const MAX_COMPONENT_CHARS: usize = 255;

const RESERVED_NAMES: &[&str] = &[
    "CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$", "COM0", "COM1", "COM2", "COM3", "COM4",
    "COM5", "COM6", "COM7", "COM8", "COM9", "COM¹", "COM²", "COM³", "LPT0", "LPT1", "LPT2", "LPT3",
    "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9", "LPT¹", "LPT²", "LPT³",
];

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct SafePath(String);

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum PathError {
    Empty,
    TooLong { chars: usize, max: usize },
    Absolute,
    EmptyComponent,
    DotComponent,
    ParentComponent,
    ComponentTooLong { component: String, max: usize },
    ForbiddenChar { component: String, code_point: u32 },
    HiddenChar { component: String, code_point: u32 },
    ReservedName { component: String },
    TrailingDotOrSpace { component: String },
    NotUnicode,
}

impl fmt::Display for PathError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PathError::Empty => write!(f, "empty path"),
            PathError::TooLong { chars, max } => {
                write!(f, "path is {chars} characters long (over {max})")
            }
            PathError::Absolute => write!(
                f,
                "must be a relative path inside the workspace, not a full/drive/network path"
            ),
            PathError::EmptyComponent => {
                write!(f, "path has an empty component (// or a trailing /)")
            }
            PathError::DotComponent => write!(f, "path has a \".\" component"),
            PathError::ParentComponent => write!(f, "path has \"..\" (could leave the workspace)"),
            PathError::ComponentTooLong { component, max } => {
                write!(f, "name \"{component}\" is longer than {max} characters")
            }
            PathError::ForbiddenChar {
                component,
                code_point,
            } => {
                write!(
                    f,
                    "name \"{component}\" contains forbidden character U+{code_point:04X}"
                )
            }
            PathError::HiddenChar {
                component,
                code_point,
            } => {
                write!(
                    f,
                    "name \"{component}\" contains hidden/direction character U+{code_point:04X}"
                )
            }
            PathError::ReservedName { component } => {
                write!(f, "\"{component}\" is a device name reserved by Windows")
            }
            PathError::TrailingDotOrSpace { component } => {
                write!(f, "name \"{component}\" ends with a dot or space")
            }
            PathError::NotUnicode => write!(f, "file name is not valid Unicode"),
        }
    }
}

impl std::error::Error for PathError {}

impl SafePath {
    pub fn parse(input: &str) -> Result<Self, PathError> {
        if input.is_empty() {
            return Err(PathError::Empty);
        }
        let chars = input.chars().count();
        if chars > MAX_PATH_CHARS {
            return Err(PathError::TooLong {
                chars,
                max: MAX_PATH_CHARS,
            });
        }
        let bytes = input.as_bytes();
        let drive = bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':';
        if input.starts_with(['/', '\\']) || drive {
            return Err(PathError::Absolute);
        }
        let mut parts = Vec::new();
        for component in input.split(['/', '\\']) {
            validate_component(component)?;
            parts.push(component);
        }
        Ok(SafePath(parts.join("/")))
    }

    pub fn from_fs_relative(rel: &Path) -> Result<Self, PathError> {
        let mut parts = Vec::new();
        for component in rel.components() {
            match component {
                Component::Normal(name) => {
                    let name = name.to_str().ok_or(PathError::NotUnicode)?;
                    validate_component(name)?;
                    parts.push(name);
                }
                Component::CurDir => return Err(PathError::DotComponent),
                Component::ParentDir => return Err(PathError::ParentComponent),
                Component::Prefix(_) | Component::RootDir => return Err(PathError::Absolute),
            }
        }
        if parts.is_empty() {
            return Err(PathError::Empty);
        }
        Ok(SafePath(parts.join("/")))
    }

    #[cfg(feature = "disk")]
    pub(crate) fn unknown() -> Self {
        SafePath("(unknown)".to_owned())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn file_name(&self) -> &str {
        self.0.rsplit('/').next().unwrap_or(&self.0)
    }

    #[cfg(feature = "disk")]
    pub fn to_fs_path(&self, root: &WorkspaceRoot) -> PathBuf {
        let mut path = root.path.clone();
        path.extend(self.0.split('/'));
        path
    }

    pub fn key(&self) -> String {
        self.0.to_lowercase()
    }
}

impl fmt::Display for SafePath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

fn validate_component(component: &str) -> Result<(), PathError> {
    match component {
        "" => return Err(PathError::EmptyComponent),
        "." => return Err(PathError::DotComponent),
        ".." => return Err(PathError::ParentComponent),
        _ => {}
    }
    if component.chars().count() > MAX_COMPONENT_CHARS {
        return Err(PathError::ComponentTooLong {
            component: component.to_owned(),
            max: MAX_COMPONENT_CHARS,
        });
    }
    for ch in component.chars() {
        if ch < ' ' || ch == '\u{7F}' || "<>:\"|?*".contains(ch) {
            return Err(PathError::ForbiddenChar {
                component: component.to_owned(),
                code_point: ch as u32,
            });
        }
        if is_hidden_char(ch) {
            return Err(PathError::HiddenChar {
                component: component.to_owned(),
                code_point: ch as u32,
            });
        }
    }
    if component.ends_with(['.', ' ']) {
        return Err(PathError::TrailingDotOrSpace {
            component: component.to_owned(),
        });
    }
    let stem = component.split('.').next().unwrap_or(component).trim_end();
    if RESERVED_NAMES.iter().any(|r| r.eq_ignore_ascii_case(stem)) {
        return Err(PathError::ReservedName {
            component: component.to_owned(),
        });
    }
    Ok(())
}

#[cfg(feature = "disk")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum SpecialEntry {
    Link,
    CloudPlaceholder,
    OtherReparse,
}

#[cfg(feature = "disk")]
pub fn special_entry(meta: &std::fs::Metadata) -> Option<SpecialEntry> {
    if meta.file_type().is_symlink() {
        return Some(SpecialEntry::Link);
    }
    special_entry_attributes(meta)
}

#[cfg(feature = "disk")]
#[cfg(windows)]
fn special_entry_attributes(meta: &std::fs::Metadata) -> Option<SpecialEntry> {
    use std::os::windows::fs::MetadataExt;
    const REPARSE_POINT: u32 = 0x400;
    const OFFLINE: u32 = 0x1000;
    const RECALL_ON_OPEN: u32 = 0x4_0000;
    const RECALL_ON_DATA_ACCESS: u32 = 0x40_0000;
    let attrs = meta.file_attributes();
    if attrs & (OFFLINE | RECALL_ON_OPEN | RECALL_ON_DATA_ACCESS) != 0 {
        Some(SpecialEntry::CloudPlaceholder)
    } else if attrs & REPARSE_POINT != 0 {
        Some(SpecialEntry::OtherReparse)
    } else {
        None
    }
}

#[cfg(feature = "disk")]
#[cfg(not(windows))]
fn special_entry_attributes(_meta: &std::fs::Metadata) -> Option<SpecialEntry> {
    None
}

#[cfg(feature = "disk")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkspaceRoot {
    path: PathBuf,
    id: String,
}

#[cfg(feature = "disk")]
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum RootError {
    Invalid { detail: String },
    NotLocalDrive,
    NotFound,
    NotADirectory,
    ThroughSpecialEntry { at: String, entry: SpecialEntry },
    Redirected { given: String, actual: String },
    Io { detail: String },
}

#[cfg(feature = "disk")]
impl fmt::Display for RootError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RootError::Invalid { detail } => write!(f, "invalid path: {detail}"),
            RootError::NotLocalDrive => {
                write!(
                    f,
                    "must be a folder on a drive of this machine, not a network folder"
                )
            }
            RootError::NotFound => write!(f, "folder not found"),
            RootError::NotADirectory => write!(f, "this path is not a folder"),
            RootError::ThroughSpecialEntry { at, entry } => match entry {
                SpecialEntry::CloudPlaceholder => write!(
                    f,
                    "{at} is in the cloud (not downloaded yet) — choose a folder that is really on this machine"
                ),
                _ => write!(
                    f,
                    "{at} is a link (junction / symlink) — choose the real folder instead"
                ),
            },
            RootError::Redirected { given, actual } => write!(
                f,
                "{given} points to {actual} (subst or mapped drive) — choose the real path"
            ),
            RootError::Io { detail } => write!(f, "cannot read the folder: {detail}"),
        }
    }
}

#[cfg(feature = "disk")]
impl std::error::Error for RootError {}

#[cfg(feature = "disk")]
impl WorkspaceRoot {
    pub fn open(input: &Path) -> Result<Self, RootError> {
        let abs = std::path::absolute(input).map_err(|e| RootError::Invalid {
            detail: e.to_string(),
        })?;
        if !starts_on_this_machine(&abs) {
            return Err(RootError::NotLocalDrive);
        }
        let mut current = PathBuf::new();
        for component in abs.components() {
            current.push(component);
            if matches!(component, Component::Prefix(_) | Component::RootDir) {
                continue;
            }
            let meta = std::fs::symlink_metadata(&current).map_err(io_error)?;
            if let Some(entry) = special_entry(&meta) {
                return Err(RootError::ThroughSpecialEntry {
                    at: current.display().to_string(),
                    entry,
                });
            }
        }
        if !std::fs::metadata(&abs).map_err(io_error)?.is_dir() {
            return Err(RootError::NotADirectory);
        }
        let canonical = std::fs::canonicalize(&abs).map_err(io_error)?;
        if abs.to_str().is_none() || canonical.to_str().is_none() {
            return Err(RootError::Invalid {
                detail: "a folder name on the way is not valid text".to_owned(),
            });
        }
        let given = abs.display().to_string();
        let actual = strip_verbatim(&canonical);
        if !same_location(Names::HERE, &given, &actual) {
            return Err(RootError::Redirected { given, actual });
        }
        let id = path_id_of(&actual);
        Ok(WorkspaceRoot {
            path: PathBuf::from(actual),
            id,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn id(&self) -> &str {
        &self.id
    }

    pub fn path_id(&self) -> String {
        path_id_of(&self.display())
    }

    pub(crate) fn linked_to(mut self, id: &str) -> Self {
        id.clone_into(&mut self.id);
        self
    }

    pub fn display(&self) -> String {
        self.path.display().to_string()
    }
}

#[cfg(feature = "disk")]
pub(crate) fn read_ordinary(path: &Path) -> std::io::Result<Vec<u8>> {
    use std::io::Read;
    let mut bytes = Vec::new();
    arkguard_winsec::open_ordinary(path)?.read_to_end(&mut bytes)?;
    Ok(bytes)
}

#[cfg(feature = "disk")]
pub(crate) fn read_ordinary_text(path: &Path) -> std::io::Result<String> {
    String::from_utf8(read_ordinary(path)?)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
}

#[cfg(feature = "disk")]
pub(crate) fn opened_inside(root: &WorkspaceRoot, file: &std::fs::File) -> Result<(), String> {
    if cfg!(any(target_os = "linux", target_os = "macos")) {
        opened_below(root, file)
    } else {
        opened_inside_on(cfg!(windows), root, file)
    }
}

#[cfg(feature = "disk")]
fn opened_below(root: &WorkspaceRoot, file: &std::fs::File) -> Result<(), String> {
    let real = arkguard_winsec::final_path(file)
        .map_err(|e| format!("cannot read where the opened file really is: {e}"))?;
    if real.starts_with(root.path()) {
        Ok(())
    } else {
        Err(outside_text(&real.display().to_string()))
    }
}

#[cfg(feature = "disk")]
fn outside_text(real: &str) -> String {
    format!(
        "the opened file is really at {real} — outside the workspace (a folder on the way may have been swapped for a link) — refused"
    )
}

#[cfg(feature = "disk")]
fn opened_inside_on(
    is_windows: bool,
    root: &WorkspaceRoot,
    file: &std::fs::File,
) -> Result<(), String> {
    if !is_windows {
        return Err(
            "cannot check where the opened file really is: only Windows can tell — refused"
                .to_owned(),
        );
    }
    let real = arkguard_winsec::final_path(file)
        .map_err(|e| format!("cannot read where the opened file really is: {e}"))?;
    let real = strip_verbatim(&real);
    let base = root.display().trim_end_matches('\\').to_lowercase();
    let inside = real
        .to_lowercase()
        .strip_prefix(&base)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('\\'));
    if inside {
        Ok(())
    } else {
        Err(outside_text(&real))
    }
}

#[cfg(feature = "disk")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Names {
    Windows,
    MacOs,
    Unix,
}

#[cfg(feature = "disk")]
impl Names {
    const HERE: Names = if cfg!(windows) {
        Names::Windows
    } else if cfg!(target_os = "macos") {
        Names::MacOs
    } else {
        Names::Unix
    };
}

#[cfg(feature = "disk")]
pub(crate) fn starts_on_this_machine(abs: &Path) -> bool {
    match abs.components().next() {
        Some(Component::Prefix(p)) => {
            matches!(p.kind(), Prefix::Disk(_) | Prefix::VerbatimDisk(_))
        }
        Some(Component::RootDir) => Names::HERE != Names::Windows,
        _ => false,
    }
}

#[cfg(feature = "disk")]
pub(crate) fn path_id_of(display: &str) -> String {
    path_id_on(Names::HERE, display)
}

#[cfg(feature = "disk")]
fn path_id_on(names: Names, display: &str) -> String {
    let text = match names {
        Names::Windows => display.to_lowercase(),
        Names::MacOs | Names::Unix => display.to_owned(),
    };
    crate::digest::sha256_hex(text.as_bytes())[..16].to_owned()
}

#[cfg(feature = "disk")]
fn io_error(err: std::io::Error) -> RootError {
    if err.kind() == std::io::ErrorKind::NotFound {
        RootError::NotFound
    } else {
        RootError::Io {
            detail: err.to_string(),
        }
    }
}

#[cfg(feature = "disk")]
pub(crate) fn strip_verbatim(path: &Path) -> String {
    let s = path.display().to_string();
    match s.strip_prefix(r"\\?\") {
        Some(rest) if rest.as_bytes().get(1) == Some(&b':') => rest.to_owned(),
        _ => s,
    }
}

#[cfg(feature = "disk")]
fn same_location(names: Names, given: &str, actual: &str) -> bool {
    if names != Names::Windows {
        let (given, actual) = (given.trim_end_matches('/'), actual.trim_end_matches('/'));
        return given == actual
            || (names == Names::MacOs && given.to_lowercase() == actual.to_lowercase());
    }
    let norm = |s: &str| s.trim_end_matches('\\').to_lowercase();
    let (given, actual) = (norm(given), norm(actual));
    if given == actual {
        return true;
    }
    let given_parts: Vec<&str> = given.split('\\').collect();
    let actual_parts: Vec<&str> = actual.split('\\').collect();
    given_parts.len() == actual_parts.len()
        && given_parts.first() == actual_parts.first()
        && given_parts
            .iter()
            .zip(&actual_parts)
            .all(|(g, a)| g == a || g.contains('~'))
}

#[cfg(feature = "disk")]
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn io_2_accepts_normal_relative_paths() {
        for (input, expected) in [
            ("src/main.rs", "src/main.rs"),
            (r"src\lib\mod.rs", "src/lib/mod.rs"),
            (
                "\u{0E40}\u{0E2D}\u{0E01}\u{0E2A}\u{0E32}\u{0E23}/\u{0E23}\u{0E32}\u{0E22}\u{0E07}\u{0E32}\u{0E19} \u{0E09}\u{0E1A}\u{0E31}\u{0E1A}\u{0E17}\u{0E35}\u{0E48} 1.md",
                "\u{0E40}\u{0E2D}\u{0E01}\u{0E2A}\u{0E32}\u{0E23}/\u{0E23}\u{0E32}\u{0E22}\u{0E07}\u{0E32}\u{0E19} \u{0E09}\u{0E1A}\u{0E31}\u{0E1A}\u{0E17}\u{0E35}\u{0E48} 1.md",
            ),
            (".env.example", ".env.example"),
            ("a/.hidden/b", "a/.hidden/b"),
            ("console.log", "console.log"),
            ("CONTRIBUTING.md", "CONTRIBUTING.md"),
        ] {
            assert_eq!(
                SafePath::parse(input).unwrap().as_str(),
                expected,
                "{input}"
            );
        }
    }

    type ErrorCheck = fn(&PathError) -> bool;

    #[test]
    fn io_2_rejects_traversal_absolute_and_odd_paths() {
        let cases: &[(&str, ErrorCheck)] = &[
            ("", |e| matches!(e, PathError::Empty)),
            ("../secret", |e| matches!(e, PathError::ParentComponent)),
            (r"a\..\..\b", |e| matches!(e, PathError::ParentComponent)),
            ("./a", |e| matches!(e, PathError::DotComponent)),
            ("/etc/passwd", |e| matches!(e, PathError::Absolute)),
            (r"C:\Windows", |e| matches!(e, PathError::Absolute)),
            ("c:relative", |e| matches!(e, PathError::Absolute)),
            (r"\\server\share\x", |e| matches!(e, PathError::Absolute)),
            ("a//b", |e| matches!(e, PathError::EmptyComponent)),
            ("dir/", |e| matches!(e, PathError::EmptyComponent)),
            ("file.txt:stream", |e| {
                matches!(
                    e,
                    PathError::ForbiddenChar {
                        code_point: 0x3A,
                        ..
                    }
                )
            }),
            ("a?b", |e| matches!(e, PathError::ForbiddenChar { .. })),
            ("tab\there", |e| {
                matches!(e, PathError::ForbiddenChar { code_point: 9, .. })
            }),
            ("evil\u{202E}txt.exe", |e| {
                matches!(
                    e,
                    PathError::HiddenChar {
                        code_point: 0x202E,
                        ..
                    }
                )
            }),
            ("zero\u{200B}width", |e| {
                matches!(e, PathError::HiddenChar { .. })
            }),
            ("CON", |e| matches!(e, PathError::ReservedName { .. })),
            ("src/nul.txt", |e| {
                matches!(e, PathError::ReservedName { .. })
            }),
            ("com1.log", |e| matches!(e, PathError::ReservedName { .. })),
            ("LPT¹", |e| matches!(e, PathError::ReservedName { .. })),
            ("aux .md", |e| matches!(e, PathError::ReservedName { .. })),
            ("name.", |e| {
                matches!(e, PathError::TrailingDotOrSpace { .. })
            }),
            ("name ", |e| {
                matches!(e, PathError::TrailingDotOrSpace { .. })
            }),
        ];
        for (input, check) in cases {
            let err = SafePath::parse(input).unwrap_err();
            assert!(check(&err), "{input:?} -> {err:?}");
        }
        let long = "a".repeat(MAX_COMPONENT_CHARS + 1);
        assert!(matches!(
            SafePath::parse(&long),
            Err(PathError::ComponentTooLong { .. })
        ));
        let too_long = vec!["ab"; MAX_PATH_CHARS].join("/");
        assert!(matches!(
            SafePath::parse(&too_long),
            Err(PathError::TooLong { .. })
        ));
    }

    #[test]
    fn io_2_fs_relative_uses_same_rules() {
        assert_eq!(
            SafePath::from_fs_relative(Path::new(r"src\main.rs"))
                .unwrap()
                .as_str(),
            "src/main.rs"
        );
        assert!(SafePath::from_fs_relative(Path::new(r"..\x")).is_err());
        assert!(SafePath::from_fs_relative(Path::new("")).is_err());
    }

    #[test]
    fn helpers_work() {
        let p = SafePath::parse("Src/Main.RS").unwrap();
        assert_eq!(p.file_name(), "Main.RS");
        assert_eq!(p.key(), "src/main.rs");
    }

    #[test]
    fn dev_2_off_windows_an_opened_file_is_refused_not_trusted() {
        let dir = tempfile::tempdir().unwrap();
        let file_path = dir.path().join("a.txt");
        std::fs::write(&file_path, "x").unwrap();
        let file = std::fs::File::open(&file_path).unwrap();
        let root = WorkspaceRoot {
            path: dir.path().to_owned(),
            id: "test".to_owned(),
        };
        let refused = opened_inside_on(false, &root, &file).unwrap_err();
        assert!(refused.contains("only Windows can tell"), "{refused}");
        assert!(refused.ends_with("refused"), "{refused}");
        if cfg!(windows) {
            let opened = WorkspaceRoot::open(dir.path()).unwrap();
            assert_eq!(opened_inside_on(true, &opened, &file), Ok(()));
        }
    }

    #[cfg(unix)]
    #[test]
    fn plat_5_an_opened_file_is_trusted_only_inside_the_workspace_off_windows() {
        let dir = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(dir.path()).unwrap();
        for name in ["app/src", "app-other", "outside"] {
            std::fs::create_dir_all(base.join(name)).unwrap();
        }
        for name in ["app/src/a.rs", "app-other/a.rs", "outside/a.rs"] {
            std::fs::write(base.join(name), "x").unwrap();
        }
        std::os::unix::fs::symlink("../outside", base.join("app/link")).unwrap();
        let root = WorkspaceRoot::open(&base.join("app")).unwrap();
        for (name, want) in [
            ("app/src/a.rs", true),
            ("app/src", true),
            ("app/link/a.rs", false),
            ("app-other/a.rs", false),
            ("outside/a.rs", false),
        ] {
            let file = std::fs::File::open(base.join(name)).unwrap();
            let told = opened_inside(&root, &file);
            assert_eq!(told.is_ok(), want, "{name}: {told:?}");
        }
    }

    #[test]
    fn io_2_root_opens_real_folder_and_rejects_others() {
        let dir = tempfile::tempdir().unwrap();
        let root = WorkspaceRoot::open(dir.path()).unwrap();
        assert!(root.path().is_dir());
        assert!(!root.display().starts_with(r"\\?\"));

        let missing = dir.path().join("missing");
        assert_eq!(
            WorkspaceRoot::open(&missing).unwrap_err(),
            RootError::NotFound
        );

        let file = dir.path().join("f.txt");
        std::fs::write(&file, "x").unwrap();
        assert_eq!(
            WorkspaceRoot::open(&file).unwrap_err(),
            RootError::NotADirectory
        );

        if cfg!(windows) {
            assert_eq!(
                WorkspaceRoot::open(Path::new(r"\\server\share\project")).unwrap_err(),
                RootError::NotLocalDrive
            );
        }
    }

    #[test]
    fn plat_3_folders_that_differ_only_in_case_are_two_folders_outside_windows() {
        for names in [Names::MacOs, Names::Unix] {
            assert_ne!(
                path_id_on(names, "/work/App"),
                path_id_on(names, "/work/app"),
                "{names:?}"
            );
        }
        assert_eq!(
            path_id_on(Names::Windows, r"C:\Work\App"),
            path_id_on(Names::Windows, r"c:\work\app")
        );
        assert!(!same_location(Names::Unix, "/work/App", "/work/app"));
        assert!(same_location(Names::MacOs, "/work/App", "/work/app"));
    }

    #[test]
    fn plat_3_outside_windows_a_folder_is_only_itself() {
        for names in [Names::MacOs, Names::Unix] {
            assert!(same_location(names, "/work/app/", "/work/app"));
            assert!(same_location(names, "/", "/"));
            for (given, actual) in [
                ("/work/link/app", "/work/real/app"),
                ("/work/PROGRA~1/app", "/work/program files/app"),
                (r"/work\app", "/work/app"),
                ("/work/app", "/work/app/deeper"),
            ] {
                assert!(
                    !same_location(names, given, actual),
                    "{names:?} {given} {actual}"
                );
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn plat_3_a_folder_reached_through_a_link_is_refused_on_unix() {
        let dir = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(dir.path()).unwrap();
        let real = base.join("real");
        std::fs::create_dir_all(real.join("sub")).unwrap();
        let link = base.join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        for through in [link.clone(), link.join("sub")] {
            assert!(
                matches!(
                    WorkspaceRoot::open(&through),
                    Err(RootError::ThroughSpecialEntry {
                        entry: SpecialEntry::Link,
                        ..
                    })
                ),
                "{}",
                through.display()
            );
        }
        let opened = WorkspaceRoot::open(&real).unwrap();
        assert_eq!(opened.path(), real);
        assert_ne!(
            opened.id(),
            WorkspaceRoot::open(&real.join("sub")).unwrap().id()
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn plat_3_a_folder_name_that_is_not_text_is_refused() {
        use std::os::unix::ffi::OsStrExt;
        let dir = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(dir.path()).unwrap();
        let odd = base.join(std::ffi::OsStr::from_bytes(b"app-\xff"));
        std::fs::create_dir(&odd).unwrap();
        assert!(matches!(
            WorkspaceRoot::open(&odd),
            Err(RootError::Invalid { .. })
        ));
    }

    #[cfg(windows)]
    #[test]
    fn io_2_root_rejects_path_through_junction() {
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().join("real");
        std::fs::create_dir(&real).unwrap();
        let junction = dir.path().join("link");
        let status = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(&junction)
            .arg(&real)
            .stdout(std::process::Stdio::null())
            .status()
            .unwrap();
        assert!(status.success(), "mklink /J failed");
        let err = WorkspaceRoot::open(&junction).unwrap_err();
        assert!(
            matches!(
                err,
                RootError::ThroughSpecialEntry {
                    entry: SpecialEntry::Link,
                    ..
                }
            ),
            "{err:?}"
        );
        let inner = junction.join("sub");
        std::fs::create_dir(real.join("sub")).unwrap();
        assert!(matches!(
            WorkspaceRoot::open(&inner),
            Err(RootError::ThroughSpecialEntry { .. })
        ));
        assert!(WorkspaceRoot::open(&real).is_ok());
    }

    #[test]
    fn io_2_short_names_relax_only_their_own_component() {
        let same_location =
            |given: &str, actual: &str| super::same_location(Names::Windows, given, actual);
        assert!(same_location(r"C:\PROGRA~1\App", r"C:\Program Files\App"));
        assert!(same_location(
            r"C:\Users\DEVUSE~1\ws",
            r"C:\Users\devuser\ws"
        ));
        assert!(!same_location(r"C:\PROGRA~1\App", r"C:\Other\Elsewhere"));
        assert!(!same_location(
            r"C:\Users\DEVUSE~1\ws",
            r"C:\Users\devuser\other"
        ));
        assert!(!same_location(r"C:\A~1\ws", r"D:\A\ws"));
        assert!(!same_location(r"C:\A~1\ws", r"C:\A\ws\deeper"));
    }
}
