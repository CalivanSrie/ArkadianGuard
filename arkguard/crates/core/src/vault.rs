use crate::digest::hmac_sha256_hex;
use arkguard_winsec::{Refusal, WinSecError};
use std::fmt;
use std::fs;
use std::io;
use std::path::Path;
use zeroize::Zeroizing;

#[cfg(any(unix, test))]
mod file_key;

pub const LAYOUT_DIR: &str = "v2";
pub const LEGACY_PLAIN_DIR: &str = "workspaces";
const STORES: [&str; 2] = ["workspaces", "agent"];
const KEY_FILE: &str = "vault.key";
#[cfg(unix)]
const ID_FILE: &str = "vault.keyid";
const FILE_KEY_HEAD: &[u8] = b"AGVKEY1\n";
const KEY_LEN: usize = 32;
const KEY_READ_TRIES: u32 = 40;
const KEY_READ_WAIT: std::time::Duration = std::time::Duration::from_millis(50);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Purpose {
    Blob,
    Manifest,
    History,
    Journal,
}

impl Purpose {
    fn entropy(self) -> &'static [u8] {
        match self {
            Purpose::Blob => b"ArkadianGuard/vault/blob/v2",
            Purpose::Manifest => b"ArkadianGuard/vault/manifest/v2",
            Purpose::History => b"ArkadianGuard/vault/history/v2",
            Purpose::Journal => b"ArkadianGuard/vault/journal/v2",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VaultError {
    Unsupported,
    KeyMissing,
    KeyUnreadable { detail: String },
    KeyEmpty,
    Crypto { detail: String },
    Io { detail: String },
    NotPrivate { detail: String },
}

impl fmt::Display for VaultError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            VaultError::Unsupported => {
                write!(
                    f,
                    "the encrypted vault works only on Windows, macOS and Linux"
                )
            }
            VaultError::KeyMissing if !cfg!(windows) => write!(
                f,
                "the vault key file (vault/v2/vault.key) is missing but old snapshots exist — no new key is created over them · put the file back from a backup, or move the vault/v2 folder away to start a new vault (the old snapshots can no longer be opened)"
            ),
            VaultError::KeyUnreadable { detail } if !cfg!(windows) => write!(
                f,
                "cannot use the vault key (vault/v2/vault.key): {detail} · nothing was changed"
            ),
            VaultError::NotPrivate { detail } if !cfg!(windows) => write!(
                f,
                "the vault cannot be limited to your user: {detail} · nothing is stored in it until it can"
            ),
            VaultError::KeyMissing => write!(
                f,
                "the vault key file is missing but old snapshots exist — no new key is created over them · move the vault\\v2 folder away to start a new vault (the old snapshots can no longer be opened)"
            ),
            VaultError::KeyUnreadable { detail } => write!(
                f,
                "cannot open the vault key ({detail}) — this vault may belong to another Windows account, or the account password was reset"
            ),
            VaultError::KeyEmpty => write!(
                f,
                "the vault key file (vault\\v2\\vault.key) is empty — a previous vault creation stopped halfway, or another program is creating it now · no new key is written over it (two programs would get different keys) · close every ArkadianGuard window and try again · if it stays empty, move this file away (a key that was never written is used by no snapshot, so nothing is lost)"
            ),
            VaultError::Crypto { detail } => {
                write!(f, "cannot encrypt/decrypt vault data: {detail}")
            }
            VaultError::Io { detail } => write!(f, "cannot read/write the vault: {detail}"),
            VaultError::NotPrivate { detail } => write!(
                f,
                "the vault folder cannot be limited to your Windows account ({detail}) — nothing is stored in it until it can (a drive without access lists, such as FAT/exFAT or some network shares, cannot hold the vault)"
            ),
        }
    }
}

impl std::error::Error for VaultError {}

fn io_error(err: io::Error) -> VaultError {
    VaultError::Io {
        detail: err.to_string(),
    }
}

#[cfg(windows)]
mod keeper {
    use super::{FILE_KEY_HEAD, KEY_FILE, KEY_LEN, Key, Purpose, VaultError, io_error};
    use arkguard_winsec::WinSecError;
    use std::io;
    use std::path::Path;
    use zeroize::Zeroizing;

    const KEY_ENTROPY: &[u8] = b"ArkadianGuard/vault/key/v2";

    fn crypto_error(err: WinSecError) -> VaultError {
        match err {
            WinSecError::Unsupported => VaultError::Unsupported,
            other => VaultError::Crypto {
                detail: other.to_string(),
            },
        }
    }

    pub(super) fn read(root: &Path) -> Result<Option<Vec<u8>>, VaultError> {
        match std::fs::read(root.join(KEY_FILE)) {
            Ok(kept) => Ok(Some(kept)),
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(err) => Err(io_error(err)),
        }
    }

    pub(super) fn write_new(root: &Path, key: &[u8; KEY_LEN]) -> Result<bool, VaultError> {
        let wrapped = arkguard_winsec::protect(key, KEY_ENTROPY).map_err(crypto_error)?;
        match crate::fsutil::write_new(&root.join(KEY_FILE), &wrapped) {
            Ok(()) => Ok(true),
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => Ok(false),
            Err(err) => Err(io_error(err)),
        }
    }

    pub(super) fn from_file(wrapped: &[u8]) -> Result<Key, VaultError> {
        if wrapped.starts_with(FILE_KEY_HEAD) {
            return Err(VaultError::KeyUnreadable {
                detail: "it was made on Linux or macOS and opens only there".to_owned(),
            });
        }
        let bytes = arkguard_winsec::unprotect(wrapped, KEY_ENTROPY).map_err(|e| match e {
            WinSecError::Unsupported => VaultError::Unsupported,
            other => VaultError::KeyUnreadable {
                detail: other.to_string(),
            },
        })?;
        let bytes = Zeroizing::new(bytes);
        bytes
            .as_slice()
            .try_into()
            .map(Zeroizing::new)
            .map_err(|_| VaultError::KeyUnreadable {
                detail: format!("key is {} bytes (must be {KEY_LEN})", bytes.len()),
            })
    }

    pub(super) fn confirm(_root: &Path, _key: &[u8; KEY_LEN]) -> Result<(), VaultError> {
        Ok(())
    }

    pub(super) fn seal(
        _key: &[u8; KEY_LEN],
        purpose: Purpose,
        data: &[u8],
    ) -> Result<Vec<u8>, VaultError> {
        arkguard_winsec::protect(data, purpose.entropy()).map_err(crypto_error)
    }

    pub(super) fn open(
        _key: &[u8; KEY_LEN],
        purpose: Purpose,
        blob: &[u8],
    ) -> Result<Vec<u8>, VaultError> {
        arkguard_winsec::unprotect(blob, purpose.entropy()).map_err(crypto_error)
    }
}

#[cfg(unix)]
mod keeper {
    pub(super) use super::file_key::{from_file, open, seal};
    use super::file_key::{id_of, opens_data, to_file};
    use super::{ID_FILE, KEY_FILE, KEY_LEN, KEY_READ_WAIT, VaultError, io_error};
    use arkguard_winsec::{
        HALF_MADE_FILE, PrivateError, Refusal, read_private_file, write_new_private_file,
    };
    use std::io;
    use std::path::Path;

    const MOST: usize = 4096;
    const CONFIRM_TRIES: u32 = 10;

    fn unreadable(why: Refusal) -> VaultError {
        let advice = match why {
            Refusal::OpenToOthers { .. } | Refusal::AccessList => {
                "someone else may already have read it · to use it anyway, close it to others with `chmod 600` (on macOS also `chmod -N`)"
            }
            Refusal::OtherOwner => {
                "it must be yours · a vault made with sudo belongs to the administrator"
            }
            Refusal::OwnersIgnored | Refusal::ParentOpenToAll => {
                "keep the ArkadianGuard folder where only you can change it"
            }
            _ => "put the real file back in its place",
        };
        VaultError::KeyUnreadable {
            detail: format!("{why} · {advice}"),
        }
    }

    fn read_named(root: &Path, name: &str) -> Result<Option<Vec<u8>>, VaultError> {
        read_private_file(root, name.as_ref(), MOST).map_err(|e| match e {
            PrivateError::Refused(why) => unreadable(why),
            PrivateError::Io(err) => io_error(err),
        })
    }

    fn write_named(root: &Path, name: &str, bytes: &[u8]) -> Result<bool, VaultError> {
        let mut chance = [0u8; 12];
        getrandom::fill(&mut chance).map_err(|e| VaultError::Crypto {
            detail: format!("cannot generate a random number: {e}"),
        })?;
        let temporary = chance.iter().fold(String::from(HALF_MADE_FILE), |name, b| {
            format!("{name}{b:02x}")
        });
        write_new_private_file(root, name.as_ref(), temporary.as_ref(), bytes).map_err(
            |e| match e {
                PrivateError::Refused(why) => super::not_private(why),
                PrivateError::Io(err) => io_error(err),
            },
        )
    }

    pub(super) fn read(root: &Path) -> Result<Option<Vec<u8>>, VaultError> {
        read_named(root, KEY_FILE)
    }

    pub(super) fn write_new(root: &Path, key: &[u8; KEY_LEN]) -> Result<bool, VaultError> {
        match std::fs::remove_file(root.join(ID_FILE)) {
            Err(err) if err.kind() != io::ErrorKind::NotFound => return Err(io_error(err)),
            _ => {}
        }
        write_named(root, KEY_FILE, &to_file(key)?)
    }

    pub(super) fn confirm(root: &Path, key: &[u8; KEY_LEN]) -> Result<(), VaultError> {
        let wanted = id_of(key)?;
        let unusable = |why: &str| {
            Err(VaultError::KeyUnreadable {
                detail: why.to_owned(),
            })
        };
        for _ in 0..CONFIRM_TRIES {
            match read_named(root, ID_FILE)? {
                Some(found) if found == wanted => return Ok(()),
                Some(_) => std::thread::sleep(KEY_READ_WAIT),
                None if opens_data(root, key).map_err(io_error)? == Some(false) => {
                    return unusable(
                        "it is the key of another vault (none of the snapshots tried here opens with it) · put back the key that belongs to this vault, and delete no key file until the old snapshots open again · if you are sure that it is the right key, the snapshots themselves may be damaged: move the vault/v2 folder to a safe place to start a new vault",
                    );
                }
                None => {
                    write_named(root, ID_FILE, &wanted)?;
                }
            }
        }
        if opens_data(root, key).map_err(io_error)? == Some(true) {
            return unusable(
                "snapshots here open with it, but vault/v2/vault.keyid names another key · that file is probably from another vault: move it away and try again, and delete no key file until all your snapshots open",
            );
        }
        unusable(
            "it is the key of another vault (vault/v2/vault.keyid does not fit it) · put back the key that belongs to this vault, and delete no key file until the old snapshots open again",
        )
    }
}

#[cfg(not(any(windows, unix)))]
mod keeper {
    use super::{KEY_LEN, Key, Purpose, VaultError};
    use std::path::Path;

    pub(super) fn read(_: &Path) -> Result<Option<Vec<u8>>, VaultError> {
        Err(VaultError::Unsupported)
    }

    pub(super) fn write_new(_: &Path, _: &[u8; KEY_LEN]) -> Result<bool, VaultError> {
        Err(VaultError::Unsupported)
    }

    pub(super) fn from_file(_: &[u8]) -> Result<Key, VaultError> {
        Err(VaultError::Unsupported)
    }

    pub(super) fn confirm(_: &Path, _: &[u8; KEY_LEN]) -> Result<(), VaultError> {
        Err(VaultError::Unsupported)
    }

    pub(super) fn seal(_: &[u8; KEY_LEN], _: Purpose, _: &[u8]) -> Result<Vec<u8>, VaultError> {
        Err(VaultError::Unsupported)
    }

    pub(super) fn open(_: &[u8; KEY_LEN], _: Purpose, _: &[u8]) -> Result<Vec<u8>, VaultError> {
        Err(VaultError::Unsupported)
    }
}

fn not_private(why: Refusal) -> VaultError {
    let advice = match why {
        Refusal::OpenToOthers { .. } => {
            " · a drive that does not keep file permissions, such as FAT/exFAT or some network shares, cannot hold the vault"
        }
        Refusal::OtherOwner => " · a vault made with sudo belongs to the administrator",
        Refusal::OwnersIgnored | Refusal::ParentOpenToAll => {
            " · keep the ArkadianGuard folder where only you can change it"
        }
        _ => "",
    };
    VaultError::NotPrivate {
        detail: format!("{why}{advice}"),
    }
}

type Key = Zeroizing<[u8; KEY_LEN]>;

#[derive(Clone)]
pub struct VaultKey {
    key: Key,
}

impl fmt::Debug for VaultKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("VaultKey(hidden)")
    }
}

impl VaultKey {
    pub fn open_or_create(root: &Path) -> Result<Self, VaultError> {
        make_private(root.parent().unwrap_or(root))?;
        let found = match keeper::read(root)? {
            Some(kept) if kept.is_empty() => Self::read_existing(root)?,
            Some(kept) => Self::from_kept(kept)?,
            None => {
                if has_data(root)? {
                    return Err(VaultError::KeyMissing);
                }
                fs::create_dir_all(root).map_err(io_error)?;
                let mut key = Key::default();
                getrandom::fill(key.as_mut_slice()).map_err(|e| VaultError::Crypto {
                    detail: format!("cannot generate a random key: {e}"),
                })?;
                if keeper::write_new(root, &key)? {
                    VaultKey { key }
                } else {
                    Self::read_existing(root)?
                }
            }
        };
        keeper::confirm(root, &found.key)?;
        Ok(found)
    }

    fn read_existing(root: &Path) -> Result<Self, VaultError> {
        for _ in 0..KEY_READ_TRIES {
            let kept = keeper::read(root)?
                .ok_or_else(|| io_error(io::Error::from(io::ErrorKind::NotFound)))?;
            if !kept.is_empty() || cfg!(unix) {
                return Self::from_kept(kept);
            }
            std::thread::sleep(KEY_READ_WAIT);
        }
        Err(VaultError::KeyEmpty)
    }

    fn from_kept(kept: Vec<u8>) -> Result<Self, VaultError> {
        keeper::from_file(&Zeroizing::new(kept)).map(|key| VaultKey { key })
    }

    pub fn seal(&self, purpose: Purpose, data: &[u8]) -> Result<Vec<u8>, VaultError> {
        keeper::seal(&self.key, purpose, data)
    }

    pub fn open(&self, purpose: Purpose, blob: &[u8]) -> Result<Vec<u8>, VaultError> {
        keeper::open(&self.key, purpose, blob)
    }

    pub fn keyed_id(&self, domain: &str, data: &[u8]) -> String {
        hmac_sha256_hex(self.key.as_slice(), &[domain.as_bytes(), data])
    }
}

fn make_private(folder: &Path) -> Result<(), VaultError> {
    fs::create_dir_all(folder).map_err(io_error)?;
    let not_private = |e: WinSecError| match e {
        WinSecError::NotOnlyMine { why } => not_private(why),
        other => VaultError::NotPrivate {
            detail: other.to_string(),
        },
    };
    let me = arkguard_winsec::user_sid().map_err(|e| match e {
        WinSecError::Unsupported => VaultError::Unsupported,
        other => not_private(other),
    })?;
    let only_me = arkguard_winsec::file_security(folder)
        .ok()
        .and_then(|s| s.dacl)
        .is_some_and(|entries| {
            let applying: Vec<_> = entries
                .iter()
                .filter(|a| a.flags & 8 == 0 && a.ace_type != 1)
                .collect();
            !applying.is_empty()
                && applying
                    .iter()
                    .all(|a| a.ace_type == 0 && a.sid.as_deref() == Some(me.as_str()))
        });
    if only_me {
        return Ok(());
    }
    arkguard_winsec::restrict_to_owner(folder).map_err(not_private)
}

fn has_data(root: &Path) -> Result<bool, VaultError> {
    for store in STORES {
        match fs::read_dir(root.join(store)) {
            Ok(mut entries) => {
                if entries.next().is_some() {
                    return Ok(true);
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => return Err(io_error(err)),
        }
    }
    Ok(false)
}

#[cfg(any(windows, unix))]
#[cfg(test)]
mod tests {
    use super::*;

    fn put_key_file(path: &Path, bytes: &[u8]) {
        #[cfg(windows)]
        crate::fsutil::write_atomic(path, bytes).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let beside = path.with_extension("new");
            fs::write(&beside, bytes).unwrap();
            fs::set_permissions(&beside, fs::Permissions::from_mode(0o600)).unwrap();
            fs::rename(&beside, path).unwrap();
        }
    }

    #[cfg(unix)]
    #[test]
    fn plat_6_the_vault_and_its_key_are_open_to_one_user_only() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let home = tempfile::tempdir().unwrap();
        let vault = home.path().join("vault");
        fs::create_dir(&vault).unwrap();
        fs::set_permissions(&vault, fs::Permissions::from_mode(0o755)).unwrap();
        let root = vault.join(LAYOUT_DIR);
        let key = VaultKey::open_or_create(&root).unwrap();
        let path = root.join(KEY_FILE);
        let mode = |of: &Path| fs::metadata(of).unwrap().permissions().mode() & 0o7777;
        assert_eq!([mode(&vault), mode(&root)], [0o700, 0o700]);
        assert_eq!([mode(&path), mode(&root.join(ID_FILE))], [0o600, 0o600]);
        let mut names: Vec<_> = fs::read_dir(&root)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        names.sort();
        assert_eq!(names, [KEY_FILE, ID_FILE], "nothing half-made is left");

        for open in [0o644, 0o640, 0o660] {
            fs::set_permissions(&path, fs::Permissions::from_mode(open)).unwrap();
            let refused = VaultKey::open_or_create(&root).unwrap_err();
            assert!(
                matches!(&refused, VaultError::KeyUnreadable { .. }),
                "{refused:?}"
            );
            assert!(refused.to_string().contains("chmod 600"), "{refused}");
            assert_eq!(mode(&path), open, "the permissions are not changed quietly");
        }
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let again = VaultKey::open_or_create(&root).unwrap();
        assert_eq!(again.keyed_id("t", b"x"), key.keyed_id("t", b"x"));

        fs::rename(&path, home.path().join("elsewhere")).unwrap();
        symlink(home.path().join("elsewhere"), &path).unwrap();
        assert!(matches!(
            VaultKey::open_or_create(&root),
            Err(VaultError::KeyUnreadable { .. })
        ));
    }

    #[cfg(unix)]
    #[test]
    fn plat_6_the_key_of_another_vault_or_a_lost_key_is_refused_with_the_right_advice() {
        let home = tempfile::tempdir().unwrap();
        let root = home.path().join("one").join(LAYOUT_DIR);
        let other = home.path().join("two").join(LAYOUT_DIR);
        let key = VaultKey::open_or_create(&root).unwrap();
        VaultKey::open_or_create(&other).unwrap();
        let own = fs::read(root.join(KEY_FILE)).unwrap();
        let refused = |bytes: &[u8]| {
            put_key_file(&root.join(KEY_FILE), bytes);
            let refused = VaultKey::open_or_create(&root).unwrap_err();
            assert!(
                matches!(&refused, VaultError::KeyUnreadable { .. }),
                "{refused:?}"
            );
            assert_eq!(
                fs::read(root.join(KEY_FILE)).unwrap(),
                bytes,
                "nothing is written over it"
            );
            refused.to_string()
        };
        let foreign = refused(&fs::read(other.join(KEY_FILE)).unwrap());
        assert!(foreign.contains("another vault"), "{foreign}");
        let lost = refused(b"");
        assert!(lost.contains("do not delete it"), "{lost}");
        assert!(!lost.contains("nothing is lost"), "{lost}");
        let windows = refused(&[1, 0, 0, 0, 208, 140, 157, 223].repeat(40));
        assert!(windows.contains("made on Windows"), "{windows}");

        put_key_file(&root.join(KEY_FILE), &own);
        fs::remove_file(root.join(ID_FILE)).unwrap();
        let again = VaultKey::open_or_create(&root).unwrap();
        assert_eq!(again.keyed_id("t", b"x"), key.keyed_id("t", b"x"));
        assert!(root.join(ID_FILE).exists());

        fs::remove_file(root.join(KEY_FILE)).unwrap();
        let fresh = VaultKey::open_or_create(&root).unwrap();
        assert_ne!(
            fresh.keyed_id("t", b"x"),
            key.keyed_id("t", b"x"),
            "an empty vault may get a new key, and its mark follows"
        );
    }

    #[cfg(unix)]
    #[test]
    fn plat_6_a_key_without_a_mark_must_open_the_old_data_before_it_is_marked() {
        let home = tempfile::tempdir().unwrap();
        let root = home.path().join("one").join(LAYOUT_DIR);
        let other = home.path().join("two").join(LAYOUT_DIR);
        let key = VaultKey::open_or_create(&root).unwrap();
        VaultKey::open_or_create(&other).unwrap();
        let store = root.join("workspaces").join("0123456789abcdef");
        fs::create_dir_all(&store).unwrap();
        let sealed = key.seal(Purpose::History, b"old").unwrap();
        fs::write(store.join("history"), &sealed).unwrap();
        let own = fs::read(root.join(KEY_FILE)).unwrap();
        let mark = fs::read(root.join(ID_FILE)).unwrap();
        let foreign = fs::read(other.join(KEY_FILE)).unwrap();

        fs::remove_file(root.join(ID_FILE)).unwrap();
        put_key_file(&root.join(KEY_FILE), &foreign);
        let refused = VaultKey::open_or_create(&root).unwrap_err().to_string();
        assert!(
            refused.contains("none of the snapshots tried here opens with it")
                && refused.contains("may be damaged"),
            "{refused}"
        );
        assert!(!root.join(ID_FILE).exists(), "a wrong key gets no mark");
        assert_eq!(fs::read(root.join(KEY_FILE)).unwrap(), foreign);

        put_key_file(&root.join(KEY_FILE), &own);
        put_key_file(&root.join(ID_FILE), &fs::read(other.join(ID_FILE)).unwrap());
        let wrong_mark = VaultKey::open_or_create(&root).unwrap_err().to_string();
        assert!(
            wrong_mark.contains("snapshots here open with it")
                && wrong_mark.contains("move it away"),
            "{wrong_mark}"
        );
        fs::remove_file(root.join(ID_FILE)).unwrap();
        let again = VaultKey::open_or_create(&root).unwrap();
        assert_eq!(again.open(Purpose::History, &sealed).unwrap(), b"old");
        assert_eq!(fs::read(root.join(ID_FILE)).unwrap(), mark);
    }

    #[test]
    fn plat_6_a_missing_key_is_never_replaced_while_copies_of_files_exist() {
        for store in ["workspaces", "agent"] {
            let home = tempfile::tempdir().unwrap();
            let root = home.path().join(LAYOUT_DIR);
            VaultKey::open_or_create(&root).unwrap();
            fs::create_dir_all(root.join(store).join("0123456789abcdef")).unwrap();
            fs::remove_file(root.join(KEY_FILE)).unwrap();
            assert_eq!(
                VaultKey::open_or_create(&root).unwrap_err(),
                VaultError::KeyMissing,
                "{store}"
            );
            assert!(!root.join(KEY_FILE).exists(), "{store}");
        }
    }

    #[cfg(windows)]
    #[test]
    fn plat_6_a_key_from_linux_or_macos_is_named_as_such_on_windows() {
        let home = tempfile::tempdir().unwrap();
        let root = home.path().join(LAYOUT_DIR);
        fs::create_dir_all(&root).unwrap();
        put_key_file(
            &root.join(KEY_FILE),
            &file_key::to_file(&[7; KEY_LEN]).unwrap(),
        );
        let refused = VaultKey::open_or_create(&root).unwrap_err().to_string();
        assert!(refused.contains("made on Linux or macOS"), "{refused}");
    }

    #[test]
    fn plat_6_programs_that_start_together_get_the_same_key() {
        for _ in 0..8 {
            let home = tempfile::tempdir().unwrap();
            let root = home.path().join(LAYOUT_DIR);
            let ids: Vec<String> = std::thread::scope(|scope| {
                let started: Vec<_> = (0..6)
                    .map(|_| {
                        scope.spawn(|| VaultKey::open_or_create(&root).unwrap().keyed_id("t", b"x"))
                    })
                    .collect();
                started.into_iter().map(|t| t.join().unwrap()).collect()
            });
            assert!(ids.iter().all(|id| *id == ids[0]), "{ids:?}");
        }
    }

    #[test]
    fn sbx_8_key_is_created_once_and_reused() {
        let home = tempfile::tempdir().unwrap();
        let root = home.path().join(LAYOUT_DIR);
        let a = VaultKey::open_or_create(&root).unwrap();
        let b = VaultKey::open_or_create(&root).unwrap();
        assert_eq!(a.keyed_id("t", b"x"), b.keyed_id("t", b"x"));
        let raw = fs::read(root.join(KEY_FILE)).unwrap();
        assert_eq!(
            raw.windows(KEY_LEN).any(|w| w == a.key.as_slice()),
            cfg!(unix),
            "the key on disk must be wrapped with DPAPI on Windows"
        );
        assert_ne!(a.keyed_id("t", b"x"), a.keyed_id("u", b"x"));
        assert!(!format!("{a:?}").contains(&format!("{:?}", a.key)));
    }

    #[cfg(windows)]
    #[test]
    fn vlt_5_opening_the_vault_makes_its_folder_owner_only() {
        let home = tempfile::tempdir().unwrap();
        let vault_dir = home.path().join("vault");
        VaultKey::open_or_create(&vault_dir.join(LAYOUT_DIR)).unwrap();
        let me = arkguard_winsec::user_sid().unwrap();
        for path in [vault_dir.clone(), vault_dir.join(LAYOUT_DIR).join(KEY_FILE)] {
            let dacl = arkguard_winsec::file_security(&path).unwrap().dacl.unwrap();
            let allowed: Vec<_> = dacl
                .iter()
                .filter(|a| a.ace_type == 0 && a.flags & 8 == 0)
                .filter_map(|a| a.sid.clone())
                .collect();
            assert_eq!(
                allowed,
                std::slice::from_ref(&me),
                "{}: {dacl:?}",
                path.display()
            );
        }
        VaultKey::open_or_create(&vault_dir.join(LAYOUT_DIR)).unwrap();
    }

    #[test]
    fn sbx_8_missing_or_broken_key_fails_closed() {
        let home = tempfile::tempdir().unwrap();
        let root = home.path().join(LAYOUT_DIR);
        VaultKey::open_or_create(&root).unwrap();
        fs::create_dir_all(root.join("workspaces").join("0123456789abcdef")).unwrap();
        fs::write(root.join(KEY_FILE), b"not a dpapi blob").unwrap();
        assert!(matches!(
            VaultKey::open_or_create(&root),
            Err(VaultError::KeyUnreadable { .. })
        ));
        fs::remove_file(root.join(KEY_FILE)).unwrap();
        assert_eq!(
            VaultKey::open_or_create(&root).unwrap_err(),
            VaultError::KeyMissing
        );
        assert!(
            !root.join(KEY_FILE).exists(),
            "never create a new key over existing data"
        );
    }

    #[cfg(windows)]
    #[test]
    fn sbx_8_empty_key_file_is_waited_for_never_replaced() {
        let other = tempfile::tempdir().unwrap();
        let other_root = other.path().join(LAYOUT_DIR);
        let expected = VaultKey::open_or_create(&other_root).unwrap();
        let wrapped = fs::read(other_root.join(KEY_FILE)).unwrap();

        let home = tempfile::tempdir().unwrap();
        let root = home.path().join(LAYOUT_DIR);
        fs::create_dir_all(&root).unwrap();
        put_key_file(&root.join(KEY_FILE), b"");
        assert_eq!(
            VaultKey::open_or_create(&root).unwrap_err(),
            VaultError::KeyEmpty
        );
        assert!(
            fs::read(root.join(KEY_FILE)).unwrap().is_empty(),
            "never overwrite"
        );
        assert!(
            VaultError::KeyEmpty
                .to_string()
                .contains("move this file away")
        );

        let path = root.join(KEY_FILE);
        let writer = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(200));
            put_key_file(&path, &wrapped);
        });
        let got = VaultKey::open_or_create(&root).unwrap();
        writer.join().unwrap();
        assert_eq!(got.keyed_id("t", b"x"), expected.keyed_id("t", b"x"));
    }

    #[test]
    fn sbx_8_purposes_do_not_mix() {
        let home = tempfile::tempdir().unwrap();
        let key = VaultKey::open_or_create(&home.path().join(LAYOUT_DIR)).unwrap();
        let sealed = key.seal(Purpose::Manifest, b"{}").unwrap();
        assert_eq!(key.open(Purpose::Manifest, &sealed).unwrap(), b"{}");
        assert!(key.open(Purpose::Blob, &sealed).is_err());
    }
}
