use crate::digest::hmac_sha256_hex;
use crate::fsutil::write_new;
use arkguard_winsec::WinSecError;
use std::fmt;
use std::fs;
use std::io;
use std::path::Path;

pub const LAYOUT_DIR: &str = "v2";
pub const LEGACY_PLAIN_DIR: &str = "workspaces";
const KEY_FILE: &str = "vault.key";
const KEY_LEN: usize = 32;
const KEY_ENTROPY: &[u8] = b"ArkadianGuard/vault/key/v2";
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
                write!(f, "the encrypted vault works only on Windows (DPAPI)")
            }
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

fn crypto_error(err: WinSecError) -> VaultError {
    match err {
        WinSecError::Unsupported => VaultError::Unsupported,
        other => VaultError::Crypto {
            detail: other.to_string(),
        },
    }
}

#[derive(Clone)]
pub struct VaultKey {
    key: [u8; KEY_LEN],
}

impl fmt::Debug for VaultKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("VaultKey(hidden)")
    }
}

impl VaultKey {
    pub fn open_or_create(root: &Path) -> Result<Self, VaultError> {
        make_private(root.parent().unwrap_or(root))?;
        let path = root.join(KEY_FILE);
        match fs::read(&path) {
            Ok(wrapped) if wrapped.is_empty() => Self::read_existing(&path),
            Ok(wrapped) => Self::unwrap_key(&wrapped),
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                if has_data(root)? {
                    return Err(VaultError::KeyMissing);
                }
                fs::create_dir_all(root).map_err(io_error)?;
                let mut key = [0u8; KEY_LEN];
                getrandom::fill(&mut key).map_err(|e| VaultError::Crypto {
                    detail: format!("cannot generate a random key: {e}"),
                })?;
                let wrapped = arkguard_winsec::protect(&key, KEY_ENTROPY).map_err(crypto_error)?;
                match write_new(&path, &wrapped) {
                    Ok(()) => Ok(VaultKey { key }),
                    Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
                        Self::read_existing(&path)
                    }
                    Err(err) => Err(io_error(err)),
                }
            }
            Err(err) => Err(io_error(err)),
        }
    }

    fn read_existing(path: &Path) -> Result<Self, VaultError> {
        for _ in 0..KEY_READ_TRIES {
            let wrapped = fs::read(path).map_err(io_error)?;
            if !wrapped.is_empty() {
                return Self::unwrap_key(&wrapped);
            }
            std::thread::sleep(KEY_READ_WAIT);
        }
        Err(VaultError::KeyEmpty)
    }

    fn unwrap_key(wrapped: &[u8]) -> Result<Self, VaultError> {
        let bytes = arkguard_winsec::unprotect(wrapped, KEY_ENTROPY).map_err(|e| match e {
            WinSecError::Unsupported => VaultError::Unsupported,
            other => VaultError::KeyUnreadable {
                detail: other.to_string(),
            },
        })?;
        let key: [u8; KEY_LEN] =
            bytes
                .as_slice()
                .try_into()
                .map_err(|_| VaultError::KeyUnreadable {
                    detail: format!("key is {} bytes (must be {KEY_LEN})", bytes.len()),
                })?;
        Ok(VaultKey { key })
    }

    pub fn seal(&self, purpose: Purpose, data: &[u8]) -> Result<Vec<u8>, VaultError> {
        arkguard_winsec::protect(data, purpose.entropy()).map_err(crypto_error)
    }

    pub fn open(&self, purpose: Purpose, blob: &[u8]) -> Result<Vec<u8>, VaultError> {
        arkguard_winsec::unprotect(blob, purpose.entropy()).map_err(crypto_error)
    }

    pub fn keyed_id(&self, domain: &str, data: &[u8]) -> String {
        hmac_sha256_hex(&self.key, &[domain.as_bytes(), data])
    }
}

fn make_private(folder: &Path) -> Result<(), VaultError> {
    fs::create_dir_all(folder).map_err(io_error)?;
    let not_private = |e: WinSecError| VaultError::NotPrivate {
        detail: e.to_string(),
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
    for store in ["workspaces", "agent"] {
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

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    #[test]
    fn sbx_8_key_is_created_once_and_reused() {
        let home = tempfile::tempdir().unwrap();
        let root = home.path().join(LAYOUT_DIR);
        let a = VaultKey::open_or_create(&root).unwrap();
        let b = VaultKey::open_or_create(&root).unwrap();
        assert_eq!(a.keyed_id("t", b"x"), b.keyed_id("t", b"x"));
        let raw = fs::read(root.join(KEY_FILE)).unwrap();
        assert!(
            !raw.windows(KEY_LEN).any(|w| w == a.key),
            "the key on disk must be wrapped with DPAPI"
        );
        assert_ne!(a.keyed_id("t", b"x"), a.keyed_id("u", b"x"));
        assert!(!format!("{a:?}").contains(&format!("{:?}", a.key)));
    }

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

    #[test]
    fn sbx_8_empty_key_file_is_waited_for_never_replaced() {
        let other = tempfile::tempdir().unwrap();
        let other_root = other.path().join(LAYOUT_DIR);
        let expected = VaultKey::open_or_create(&other_root).unwrap();
        let wrapped = fs::read(other_root.join(KEY_FILE)).unwrap();

        let home = tempfile::tempdir().unwrap();
        let root = home.path().join(LAYOUT_DIR);
        fs::create_dir_all(&root).unwrap();
        fs::write(root.join(KEY_FILE), b"").unwrap();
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
            crate::fsutil::write_atomic(&path, &wrapped).unwrap();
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
