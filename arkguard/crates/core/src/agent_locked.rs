use crate::agent_policy::RuleSource;
use crate::agent_rules::{self, MAX_FILE_BYTES, UserRules};
use crate::appdirs::display_path;
use crate::paths::special_entry;
use arkguard_winsec::{FileSecurity, WinSecError};
use serde::Serialize;
use std::io::Read;
use std::path::{Path, PathBuf};

pub const LOCKED_FOLDER: &str = "ArkadianGuard";
pub const LOCKED_FILE: &str = "agent-policy.locked.txt";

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
            "the {what} is owned by {} — it must be owned by Administrators or SYSTEM (an administrator can set it: icacls <{what}> /setowner *S-1-5-32-544)",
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
    NotUsed { why: String },
    Unsupported { why: String },
}

pub struct LockedRules {
    pub file: String,
    pub state: LockedState,
    pub rules: Option<UserRules>,
}

impl LockedRules {
    pub fn warning(&self) -> Option<String> {
        match &self.state {
            LockedState::NotUsed { why } => Some(format!(
                "the locked agent rules in {} are not used: {why}",
                self.file
            )),
            LockedState::Unsupported { why } => {
                Some(format!("the locked agent rules are not looked for: {why}"))
            }
            LockedState::Absent | LockedState::Used { .. } => None,
        }
    }
}

fn missing(e: &WinSecError) -> bool {
    matches!(e, WinSecError::Os { code: 2 | 3, .. })
}

pub fn load() -> LockedRules {
    load_in(arkguard_winsec::program_data_folder())
}

fn load_in(program_data: Result<PathBuf, WinSecError>) -> LockedRules {
    match program_data {
        Ok(base) => load_from(&base),
        Err(WinSecError::Unsupported) => LockedRules {
            file: String::new(),
            state: LockedState::Unsupported {
                why: "this system has no ProgramData folder — locked rules are supported on Windows only"
                    .to_owned(),
            },
            rules: None,
        },
        Err(e) => LockedRules {
            file: format!("<ProgramData>\\{LOCKED_FOLDER}\\{LOCKED_FILE}"),
            state: LockedState::NotUsed {
                why: format!("cannot find the ProgramData folder: {e}"),
            },
            rules: None,
        },
    }
}

pub fn load_from(base: &Path) -> LockedRules {
    let folder = base.join(LOCKED_FOLDER);
    let path = folder.join(LOCKED_FILE);
    let not_used = |why: String| LockedRules {
        file: display_path(&path),
        state: LockedState::NotUsed { why },
        rules: None,
    };
    let file_sec = match arkguard_winsec::file_security(&path) {
        Ok(sec) => sec,
        Err(e) if missing(&e) => {
            return LockedRules {
                file: display_path(&path),
                state: LockedState::Absent,
                rules: None,
            };
        }
        Err(e) => return not_used(format!("cannot read its permissions: {e}")),
    };
    match std::fs::symlink_metadata(&path) {
        Ok(meta) if special_entry(&meta).is_some() || !meta.is_file() => {
            return not_used("it is a link or not a plain file".to_owned());
        }
        Ok(_) => {}
        Err(e) => return not_used(format!("cannot read it: {e}")),
    }
    match std::fs::symlink_metadata(&folder) {
        Ok(meta) if special_entry(&meta).is_some() || !meta.is_dir() => {
            return not_used("its folder is a link or not a plain folder".to_owned());
        }
        Ok(_) => {}
        Err(e) => return not_used(format!("cannot read its folder: {e}")),
    }
    let checks = arkguard_winsec::file_security(&folder)
        .map_err(|e| format!("cannot read the folder's permissions: {e}"))
        .and_then(|folder_sec| judge(&folder_sec, "folder", FOLDER_CHANGE))
        .and_then(|()| judge(&file_sec, "file", FILE_CHANGE));
    if let Err(why) = checks {
        return not_used(why);
    }
    let text = match read_bounded(&path) {
        Ok(text) => text,
        Err(why) => return not_used(why),
    };
    match agent_rules::parse_for_this_system(&text, RuleSource::Locked) {
        Ok(rules) => LockedRules {
            file: display_path(&path),
            state: LockedState::Used {
                rules: rules.rules.len(),
            },
            rules: Some(rules),
        },
        Err(problems) => not_used(
            problems
                .iter()
                .map(|p| format!("line {}: {}", p.line, p.message))
                .collect::<Vec<_>>()
                .join(" · "),
        ),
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
    String::from_utf8(bytes).map_err(|_| "it is not UTF-8 text".to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use arkguard_winsec::AceEntry;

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

    #[test]
    fn pol_2_a_locked_file_an_ordinary_user_made_is_not_used() {
        let base =
            std::env::temp_dir().join(format!("arkguard-locked-test-{}", std::process::id()));
        std::fs::create_dir_all(base.join(LOCKED_FOLDER)).unwrap();
        std::fs::write(base.join(LOCKED_FOLDER).join(LOCKED_FILE), "ALLOW **\n").unwrap();
        let locked = load_from(&base);
        let absent = load_from(&base.join("nothing-here"));
        std::fs::remove_dir_all(&base).unwrap();
        assert!(locked.rules.is_none());
        let LockedState::NotUsed { why } = &locked.state else {
            panic!("{:?}", locked.state)
        };
        assert!(why.contains("must be owned by Administrators"), "{why}");
        assert!(locked.warning().unwrap().contains("are not used"));
        assert!(matches!(absent.state, LockedState::Absent));
        assert!(absent.warning().is_none());
    }

    #[test]
    fn dev_2_no_program_data_folder_is_said_not_taken_as_no_locked_file() {
        let off = load_in(Err(WinSecError::Unsupported));
        assert!(off.rules.is_none());
        let LockedState::Unsupported { why } = &off.state else {
            panic!("{:?}", off.state)
        };
        assert!(why.contains("Windows only"), "{why}");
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

    #[test]
    fn pol_2_locked_rules_are_looked_for_in_the_real_program_data_folder() {
        let file = load().file.to_ascii_lowercase();
        assert!(
            file.ends_with("\\programdata\\arkadianguard\\agent-policy.locked.txt"),
            "{file}"
        );
    }
}
