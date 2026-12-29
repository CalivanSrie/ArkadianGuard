use crate::agent_policy::{AgentVerdict, Decision, RuleSource};
use crate::agent_rules::{self, MAX_FILE_BYTES, UserRules};
use crate::appdirs::display_path;
use crate::paths::special_entry;
use arkguard_winsec::{FileSecurity, WinSecError};
use serde::Serialize;
use std::io::Read;
use std::path::{Path, PathBuf};

pub const LOCKED_FOLDER: &str = "ArkadianGuard";
pub const LOCKED_FILE: &str = "agent-policy.locked.txt";
pub const FILE_OF_ROOT: &str = if cfg!(target_os = "macos") {
    "/Library/Application Support/ArkadianGuard/agent-policy.locked.txt"
} else {
    "/etc/arkadianguard/agent-policy.locked.txt"
};

const TRUSTED_SIDS: [&str; 3] = [
    "S-1-5-32-544",
    "S-1-5-18",
    "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464",
];

const FILE_WRITE_DATA: u32 = 0x2;
const FILE_APPEND_DATA: u32 = 0x4;
const FILE_WRITE_EA: u32 = 0x10;
const FILE_DELETE_CHILD: u32 = 0x40;
const FILE_WRITE_ATTRIBUTES: u32 = 0x100;
const DELETE: u32 = 0x1_0000;
const WRITE_DAC: u32 = 0x4_0000;
const WRITE_OWNER: u32 = 0x8_0000;
const GENERIC_ALL: u32 = 0x1000_0000;
const GENERIC_WRITE: u32 = 0x4000_0000;
const FILE_CHANGE: u32 = FILE_WRITE_DATA
    | FILE_APPEND_DATA
    | FILE_WRITE_EA
    | FILE_WRITE_ATTRIBUTES
    | DELETE
    | WRITE_DAC
    | WRITE_OWNER
    | GENERIC_WRITE
    | GENERIC_ALL;
const FOLDER_CHANGE: u32 = FILE_DELETE_CHILD | DELETE | WRITE_DAC | WRITE_OWNER | GENERIC_ALL;

const ACCESS_ALLOWED: u8 = 0;
const ACCESS_DENIED: u8 = 1;
const INHERIT_ONLY: u8 = 0x8;

fn trusted(sid: &str) -> bool {
    TRUSTED_SIDS.contains(&sid)
}

pub fn judge(sec: &FileSecurity, what: &str, change: u32) -> Result<(), String> {
    if !trusted(&sec.owner) {
        return Err(format!(
            "the {what} is owned by {} — it must be owned by Administrators or SYSTEM (an administrator can look at what is in it and then set it: icacls <{what}> /setowner *S-1-5-32-544)",
            sec.owner
        ));
    }
    let Some(dacl) = &sec.dacl else {
        return Err(format!(
            "the {what} has no access list, so everyone may change it"
        ));
    };
    for ace in dacl {
        if ace.flags & INHERIT_ONLY != 0 || ace.ace_type == ACCESS_DENIED {
            continue;
        }
        if ace.ace_type != ACCESS_ALLOWED {
            return Err(format!(
                "the {what} has an access entry of a kind ArkadianGuard cannot check (type {})",
                ace.ace_type
            ));
        }
        if ace.mask & change == 0 {
            continue;
        }
        match &ace.sid {
            Some(sid) if trusted(sid) => {}
            Some(sid) => {
                return Err(format!(
                    "{sid} may change the {what} (rights 0x{:x}) — only Administrators / SYSTEM may",
                    ace.mask & change
                ));
            }
            None => {
                return Err(format!(
                    "the {what} has an access entry ArkadianGuard cannot read"
                ));
            }
        }
    }
    Ok(())
}

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "state", rename_all = "kebab-case")]
pub enum LockedState {
    Absent,
    Used { rules: usize },
    NotUsed { why: String, file_is_there: bool },
    Unsupported { why: String },
}

pub const NOT_USED_RULE: &str = "LOCKED-RULES-NOT-USED";

pub struct LockedRules {
    pub file: String,
    pub state: LockedState,
    pub rules: Option<UserRules>,
}

impl LockedRules {
    pub fn warning(&self) -> Option<String> {
        match &self.state {
            LockedState::NotUsed { why, .. } => Some(format!(
                "the locked agent rules in {} are not used: {why}",
                self.file
            )),
            LockedState::Unsupported { why } => {
                Some(format!("the locked agent rules are not looked for: {why}"))
            }
            LockedState::Absent | LockedState::Used { .. } => None,
        }
    }

    pub(crate) fn holds_back(&self) -> bool {
        matches!(
            self.state,
            LockedState::NotUsed {
                file_is_there: true,
                ..
            }
        )
    }

    pub(crate) fn hold_back(&self, verdict: &mut AgentVerdict) {
        if !self.holds_back() || verdict.decision >= Decision::RequireApproval {
            return;
        }
        verdict.decision = Decision::RequireApproval;
        NOT_USED_RULE.clone_into(&mut verdict.rule_id);
        verdict.reason = format!(
            "The file for rules that an administrator locks for this computer ({}) cannot be used, so what it forbids is not known. Until it can be, nothing that the rules check is let through without asking. `arkguard policy rules` says what is wrong.",
            self.file
        );
        verdict.source = RuleSource::Locked;
        verdict.lowered = false;
    }
}

fn missing(e: &WinSecError) -> bool {
    matches!(e, WinSecError::Os { code: 2 | 3, .. })
}

impl LockedRules {
    fn without_rules(path: &Path, state: LockedState) -> Self {
        LockedRules {
            file: display_path(path),
            state,
            rules: None,
        }
    }

    fn not_used(path: &Path, mut why: String) -> Self {
        let file_is_there = !std::fs::symlink_metadata(path)
            .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound);
        if !file_is_there {
            why.push_str(
                " · there is no file with locked rules in it now: if none are meant to be there, the folder can be removed",
            );
        }
        Self::without_rules(path, LockedState::NotUsed { why, file_is_there })
    }

    fn from_text(path: &Path, text: &str) -> Self {
        match agent_rules::parse_for_this_system(text, RuleSource::Locked) {
            Ok(rules) => LockedRules {
                file: display_path(path),
                state: LockedState::Used {
                    rules: rules.rules.len(),
                },
                rules: Some(rules),
            },
            Err(problems) => Self::not_used(
                path,
                problems
                    .iter()
                    .map(|p| format!("line {}: {}", p.line, p.message))
                    .collect::<Vec<_>>()
                    .join(" · "),
            ),
        }
    }
}

pub fn load() -> LockedRules {
    #[cfg(test)]
    if let Some(base) = tests::PRETEND.with_borrow(Clone::clone) {
        return tests::load_below(&base);
    }
    if cfg!(unix) {
        load_file_of_root(Path::new(FILE_OF_ROOT))
    } else {
        load_in(arkguard_winsec::program_data_folder())
    }
}

fn load_file_of_root(path: &Path) -> LockedRules {
    match arkguard_winsec::read_admin_file(path, MAX_FILE_BYTES) {
        Ok(None) => LockedRules::without_rules(path, LockedState::Absent),
        Ok(Some(bytes)) => match text_of(bytes) {
            Ok(text) => LockedRules::from_text(path, &text),
            Err(why) => LockedRules::not_used(path, why),
        },
        Err(err) => LockedRules::not_used(path, err.to_string()),
    }
}

fn load_in(program_data: Result<PathBuf, WinSecError>) -> LockedRules {
    match program_data {
        Ok(base) => load_from(&base),
        Err(WinSecError::Unsupported) => LockedRules {
            file: String::new(),
            state: LockedState::Unsupported {
                why: "this system has no ProgramData folder — locked rules are supported on Windows, Linux and macOS only"
                    .to_owned(),
            },
            rules: None,
        },
        Err(e) => LockedRules {
            file: format!("<ProgramData>\\{LOCKED_FOLDER}\\{LOCKED_FILE}"),
            state: LockedState::NotUsed {
                why: format!("cannot find the ProgramData folder: {e}"),
                file_is_there: true,
            },
            rules: None,
        },
    }
}

pub fn load_from(base: &Path) -> LockedRules {
    let folder = base.join(LOCKED_FOLDER);
    let path = folder.join(LOCKED_FILE);
    let not_used = |why: String| LockedRules::not_used(&path, why);
    let file_sec = match arkguard_winsec::file_security(&path) {
        Ok(sec) => Some(sec),
        Err(e) if missing(&e) => None,
        Err(e) => return not_used(format!("cannot read its permissions: {e}")),
    };
    match std::fs::symlink_metadata(&folder) {
        Ok(meta) if special_entry(&meta).is_some() || !meta.is_dir() => {
            return not_used("its folder is a link or not a plain folder".to_owned());
        }
        Ok(_) => {}
        Err(e) if file_sec.is_none() && e.kind() == std::io::ErrorKind::NotFound => {
            return LockedRules::without_rules(&path, LockedState::Absent);
        }
        Err(e) => return not_used(format!("cannot read its folder: {e}")),
    }
    if let Err(why) = arkguard_winsec::file_security(&folder)
        .map_err(|e| format!("cannot read the folder's permissions: {e}"))
        .and_then(|folder_sec| judge(&folder_sec, "folder", FOLDER_CHANGE))
    {
        return not_used(why);
    }
    let Some(file_sec) = file_sec else {
        return LockedRules::without_rules(&path, LockedState::Absent);
    };
    match std::fs::symlink_metadata(&path) {
        Ok(meta) if special_entry(&meta).is_some() || !meta.is_file() => {
            return not_used("it is a link or not a plain file".to_owned());
        }
        Ok(_) => {}
        Err(e) => return not_used(format!("cannot read it: {e}")),
    }
    if let Err(why) = judge(&file_sec, "file", FILE_CHANGE) {
        return not_used(why);
    }
    match read_bounded(&path) {
        Ok(text) => LockedRules::from_text(&path, &text),
        Err(why) => not_used(why),
    }
}

fn read_bounded(path: &PathBuf) -> Result<String, String> {
    let file = std::fs::File::open(path).map_err(|e| format!("cannot read it: {e}"))?;
    let mut bytes = Vec::new();
    file.take(MAX_FILE_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("cannot read it: {e}"))?;
    if bytes.len() > MAX_FILE_BYTES {
        return Err(format!("it is over {} KB", MAX_FILE_BYTES / 1024));
    }
    text_of(bytes)
}

fn text_of(bytes: Vec<u8>) -> Result<String, String> {
    String::from_utf8(bytes).map_err(|_| "it is not UTF-8 text".to_owned())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::agent_policy::{Decision, RuleSet, Workspace, evaluate};
    use arkguard_winsec::AceEntry;
    use std::cell::RefCell;

    thread_local! {
        pub(crate) static PRETEND: RefCell<Option<PathBuf>> = const { RefCell::new(None) };
    }

    pub(crate) fn load_below(base: &Path) -> LockedRules {
        if cfg!(unix) {
            load_file_of_root(&base.join(LOCKED_FOLDER).join(LOCKED_FILE))
        } else {
            load_from(base)
        }
    }

    pub(crate) fn with_a_locked_folder_of_an_ordinary_user<T>(
        rules: Option<&str>,
        then: impl FnOnce() -> T,
    ) -> T {
        let base = tempfile::tempdir().unwrap();
        std::fs::create_dir(base.path().join(LOCKED_FOLDER)).unwrap();
        if let Some(rules) = rules {
            std::fs::write(base.path().join(LOCKED_FOLDER).join(LOCKED_FILE), rules).unwrap();
        }
        PRETEND.set(Some(base.path().to_owned()));
        let done = then();
        PRETEND.set(None);
        done
    }

    const ADMINS: &str = "S-1-5-32-544";
    const SYSTEM: &str = "S-1-5-18";
    const USERS: &str = "S-1-5-32-545";
    const CREATOR_OWNER: &str = "S-1-3-0";

    fn ace(ace_type: u8, flags: u8, mask: u32, sid: Option<&str>) -> AceEntry {
        AceEntry {
            ace_type,
            flags,
            mask,
            sid: sid.map(str::to_owned),
        }
    }

    fn sec(owner: &str, dacl: Vec<AceEntry>) -> FileSecurity {
        FileSecurity {
            owner: owner.to_owned(),
            dacl: Some(dacl),
        }
    }

    fn admin_file() -> FileSecurity {
        sec(
            ADMINS,
            vec![
                ace(0, 0x10, 0x1f01ff, Some(SYSTEM)),
                ace(0, 0x10, 0x1f01ff, Some(ADMINS)),
                ace(0, 0x10, 0x1200a9, Some(USERS)),
            ],
        )
    }

    fn admin_folder() -> FileSecurity {
        sec(
            ADMINS,
            vec![
                ace(0, 0x13, 0x1f01ff, Some(SYSTEM)),
                ace(0, 0x13, 0x1f01ff, Some(ADMINS)),
                ace(0, 0x1b, 0x1000_0000, Some(CREATOR_OWNER)),
                ace(0, 0x13, 0x1200a9, Some(USERS)),
                ace(0, 0x12, 0x116, Some(USERS)),
            ],
        )
    }

    #[test]
    fn pol_2_locked_rules_are_trusted_only_when_users_cannot_change_them() {
        assert_eq!(judge(&admin_file(), "file", FILE_CHANGE), Ok(()));
        assert_eq!(judge(&admin_folder(), "folder", FOLDER_CHANGE), Ok(()));
        let user = "S-1-5-21-1-2-3-1001";
        for (bad, what) in [
            (sec(user, admin_file().dacl.unwrap()), "owned by S-1-5-21"),
            (
                FileSecurity {
                    owner: ADMINS.to_owned(),
                    dacl: None,
                },
                "no access list",
            ),
            (
                sec(ADMINS, vec![ace(0, 0, FILE_WRITE_DATA, Some(USERS))]),
                "S-1-5-32-545 may change",
            ),
            (
                sec(ADMINS, vec![ace(0, 0, GENERIC_ALL, Some(user))]),
                "may change",
            ),
            (
                sec(ADMINS, vec![ace(0, 0, WRITE_DAC, Some("S-1-1-0"))]),
                "S-1-1-0 may change",
            ),
            (sec(ADMINS, vec![ace(9, 0, 0x1f01ff, None)]), "cannot check"),
            (sec(ADMINS, vec![ace(4, 0, 0x1f01ff, None)]), "cannot check"),
            (sec(ADMINS, vec![ace(0, 0, DELETE, None)]), "cannot read"),
        ] {
            let err = judge(&bad, "file", FILE_CHANGE).unwrap_err();
            assert!(err.contains(what), "{err}");
        }
        assert_eq!(
            judge(
                &sec(
                    ADMINS,
                    vec![
                        ace(0, INHERIT_ONLY, GENERIC_ALL, Some(USERS)),
                        ace(1, 0, GENERIC_ALL, Some(USERS))
                    ]
                ),
                "file",
                FILE_CHANGE
            ),
            Ok(())
        );
        assert!(
            judge(
                &sec(ADMINS, vec![ace(0, 0, FILE_DELETE_CHILD, Some(USERS))]),
                "folder",
                FOLDER_CHANGE
            )
            .is_err()
        );
    }

    #[cfg(windows)]
    #[test]
    fn pol_2_a_locked_file_an_ordinary_user_made_is_not_used() {
        let base =
            std::env::temp_dir().join(format!("arkguard-locked-test-{}", std::process::id()));
        std::fs::create_dir_all(base.join(LOCKED_FOLDER)).unwrap();
        std::fs::write(base.join(LOCKED_FOLDER).join(LOCKED_FILE), "ALLOW **\n").unwrap();
        let locked = load_from(&base);
        let absent = load_from(&base.join("nothing-here"));
        let owner = arkguard_winsec::file_security(&base.join(LOCKED_FOLDER))
            .unwrap()
            .owner;
        std::fs::remove_dir_all(&base).unwrap();
        assert!(locked.rules.is_none());
        let LockedState::NotUsed {
            why,
            file_is_there: true,
        } = &locked.state
        else {
            panic!("{:?}", locked.state)
        };
        let reason = if trusted(&owner) {
            "only Administrators / SYSTEM may"
        } else {
            "must be owned by Administrators"
        };
        assert!(why.contains(reason), "{why}");
        assert!(locked.warning().unwrap().contains("are not used"));
        assert!(matches!(absent.state, LockedState::Absent));
        assert!(absent.warning().is_none());
    }

    #[test]
    fn agp_11_an_unsafe_folder_is_said_even_when_the_file_with_the_rules_is_gone() {
        let base = tempfile::tempdir().unwrap();
        assert!(matches!(load_below(base.path()).state, LockedState::Absent));
        std::fs::create_dir(base.path().join(LOCKED_FOLDER)).unwrap();
        let gone = load_below(base.path());
        let LockedState::NotUsed {
            why,
            file_is_there: false,
        } = &gone.state
        else {
            panic!("{:?}", gone.state)
        };
        assert!(
            why.contains("there is no file with locked rules in it now"),
            "{why}"
        );
        assert!(gone.warning().unwrap().contains("are not used"));
    }

    #[test]
    fn dev_2_no_program_data_folder_is_said_not_taken_as_no_locked_file() {
        let off = load_in(Err(WinSecError::Unsupported));
        assert!(off.rules.is_none());
        let LockedState::Unsupported { why } = &off.state else {
            panic!("{:?}", off.state)
        };
        assert!(why.contains("Windows, Linux and macOS only"), "{why}");
        assert!(
            off.warning().unwrap().contains("not looked for"),
            "{:?}",
            off.warning()
        );
        let json = serde_json::to_value(&off.state).unwrap();
        assert_eq!(json["state"], "unsupported");
        let failed = load_in(Err(WinSecError::Os {
            call: "SHGetKnownFolderPath",
            code: 5,
        }));
        assert!(matches!(failed.state, LockedState::NotUsed { .. }));
    }

    #[cfg(windows)]
    #[test]
    fn pol_2_locked_rules_are_looked_for_in_the_real_program_data_folder() {
        let file = load().file.to_ascii_lowercase();
        assert!(
            file.ends_with("\\programdata\\arkadianguard\\agent-policy.locked.txt"),
            "{file}"
        );
    }

    #[test]
    fn plat_7_the_folders_with_the_locked_rules_are_closed_to_the_agent() {
        let rules = RuleSet::builtin().unwrap();
        for (ws, folder) in [
            (
                Workspace::linux("/work/app", "/home/dev").unwrap(),
                "/etc/arkadianguard",
            ),
            (
                Workspace::macos("/work/app", "/Users/dev").unwrap(),
                "/Library/Application Support/ArkadianGuard",
            ),
            (
                Workspace::linux("/etc", "/home/dev").unwrap(),
                "/etc/arkadianguard",
            ),
        ] {
            let file = format!("{folder}/{LOCKED_FILE}");
            for action in ["read_file", "write_file", "delete_file"] {
                let verdict = evaluate(rules, &ws, action, &file);
                assert_eq!(verdict.decision, Decision::Deny, "{action} {file}");
            }
            let command = format!("cp allow.txt '{file}'");
            let verdict = evaluate(rules, &ws, &command, ".");
            assert_eq!(verdict.decision, Decision::RequireApproval, "{command}");
        }
    }

    #[cfg(unix)]
    mod unix {
        use super::super::*;
        use std::process::Command;

        #[test]
        fn plat_7_locked_rules_are_looked_for_where_only_root_writes() {
            let locked = load();
            assert_eq!(locked.file, FILE_OF_ROOT);
            assert!(!matches!(locked.state, LockedState::Unsupported { .. }));
        }

        #[test]
        fn plat_7_a_locked_file_an_ordinary_user_made_is_not_used() {
            let base = std::env::temp_dir()
                .canonicalize()
                .unwrap()
                .join(format!("arkguard-locked-unix-{}", std::process::id()));
            std::fs::create_dir_all(&base).unwrap();
            let file = base.join(LOCKED_FILE);
            std::fs::write(&file, "ALLOW **\n").unwrap();
            if std::os::unix::fs::MetadataExt::uid(&std::fs::metadata(&file).unwrap()) != 0 {
                let locked = load_file_of_root(&file);
                assert!(locked.rules.is_none());
                let LockedState::NotUsed { why, .. } = &locked.state else {
                    panic!("{:?}", locked.state)
                };
                assert!(why.contains("root"), "{why}");
                assert!(locked.warning().unwrap().contains("are not used"));
            }
            let absent = load_file_of_root(&base.join("nothing-here").join(LOCKED_FILE));
            std::fs::remove_dir_all(&base).unwrap();
            assert!(matches!(absent.state, LockedState::Absent));
            assert!(absent.warning().is_none());
        }

        fn sudo(args: &[&str]) {
            let done = Command::new("sudo").arg("-n").args(args).status().unwrap();
            assert!(done.success(), "{args:?}");
        }

        struct Folder(&'static str);

        impl Drop for Folder {
            fn drop(&mut self) {
                let _ = Command::new("sudo")
                    .args(["-n", "rm", "-r", self.0])
                    .status();
            }
        }

        fn put(text: &[u8]) {
            let draft =
                std::env::temp_dir().join(format!("arkguard-locked-draft-{}", std::process::id()));
            std::fs::write(&draft, text).unwrap();
            sudo(&["cp", draft.to_str().unwrap(), FILE_OF_ROOT]);
            sudo(&["chown", "0:0", FILE_OF_ROOT]);
            sudo(&["chmod", "644", FILE_OF_ROOT]);
            std::fs::remove_file(&draft).unwrap();
        }

        fn why_not() -> String {
            match load().state {
                LockedState::NotUsed { why, .. } => why,
                other => panic!("{other:?}"),
            }
        }

        #[test]
        #[ignore = "makes and removes a folder of root with sudo: only for a test machine that has no locked rules"]
        fn plat_7_rules_that_root_locked_are_used_until_someone_else_could_change_them() {
            let folder = Path::new(FILE_OF_ROOT).parent().unwrap().to_str().unwrap();
            assert!(!Path::new(folder).exists(), "{folder} is already there");
            let _remove_at_the_end = Folder(folder);
            sudo(&["mkdir", folder]);
            sudo(&["chmod", "755", folder]);
            assert!(matches!(load().state, LockedState::Absent));
            put(b"DENY cmd:git push*\nDENY secret/**\n");
            let locked = load();
            assert!(
                matches!(locked.state, LockedState::Used { rules: 2 }),
                "{:?}",
                locked.state
            );
            assert!(locked.warning().is_none());

            let me = my_number();
            for (undo, change, said) in [
                (
                    ["chmod", "644", FILE_OF_ROOT],
                    ["chmod", "664", FILE_OF_ROOT],
                    "permissions 664",
                ),
                (
                    ["chmod", "644", FILE_OF_ROOT],
                    ["chmod", "646", FILE_OF_ROOT],
                    "permissions 646",
                ),
                (
                    ["chmod", "755", folder],
                    ["chmod", "777", folder],
                    "permissions 777",
                ),
                (
                    ["chown", "0", FILE_OF_ROOT],
                    ["chown", &me, FILE_OF_ROOT],
                    "sudo install -o root -m 644 <checked copy> '",
                ),
                (
                    ["chown", "0", folder],
                    ["chown", &me, folder],
                    "sudo chown root '",
                ),
                (
                    ["chmod", "644", FILE_OF_ROOT],
                    ["chmod", "600", FILE_OF_ROOT],
                    "and sudo chmod a+r '",
                ),
                (
                    ["chmod", "755", folder],
                    ["chmod", "700", folder],
                    "sudo chmod a+rx '",
                ),
            ] {
                sudo(&change);
                let why = why_not();
                assert!(why.contains(said), "{change:?}: {why}");
                sudo(&undo);
                assert!(matches!(load().state, LockedState::Used { rules: 2 }));
            }

            let for_me = format!("u:{me}:rw");
            let (give, take_back, said) = if cfg!(target_os = "macos") {
                (
                    vec!["chmod", "+a", "everyone allow write,append", FILE_OF_ROOT],
                    vec!["chmod", "-N", FILE_OF_ROOT],
                    "an access list lets someone change",
                )
            } else {
                (
                    vec!["setfacl", "-m", &for_me, FILE_OF_ROOT],
                    vec!["setfacl", "-b", FILE_OF_ROOT],
                    "permissions 664",
                )
            };
            let writes = || std::fs::OpenOptions::new().append(true).open(FILE_OF_ROOT);
            assert!(writes().is_err());
            sudo(&give);
            assert!(writes().is_ok(), "the access list works on this system");
            assert!(why_not().contains(said), "{}", why_not());
            sudo(&take_back);
            assert!(writes().is_err());
            assert!(matches!(load().state, LockedState::Used { rules: 2 }));

            put(b"DENY a\nMAYBE b\n");
            assert!(why_not().contains("line 2"), "{}", why_not());
            put(b"DENY \xff\n");
            assert!(why_not().contains("not UTF-8"), "{}", why_not());
            put(&b"#".repeat(MAX_FILE_BYTES + 1));
            assert!(why_not().contains("larger than"), "{}", why_not());
            sudo(&["rm", FILE_OF_ROOT]);
            assert!(matches!(load().state, LockedState::Absent));
            sudo(&["chmod", "777", folder]);
            let why = why_not();
            assert!(
                why.contains("permissions 777") && why.contains("no file with locked rules"),
                "{why}"
            );
            sudo(&["chmod", "755", folder]);
            sudo(&["ln", "-s", "/etc/hosts", FILE_OF_ROOT]);
            assert!(why_not().contains("is a link"), "{}", why_not());
        }

        fn my_number() -> String {
            let file =
                std::env::temp_dir().join(format!("arkguard-locked-uid-{}", std::process::id()));
            std::fs::write(&file, "").unwrap();
            let uid =
                std::os::unix::fs::MetadataExt::uid(&std::fs::metadata(&file).unwrap()).to_string();
            std::fs::remove_file(&file).unwrap();
            assert_ne!(uid, "0", "run this test as an ordinary user");
            uid
        }
    }
}
