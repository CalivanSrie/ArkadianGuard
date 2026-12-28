use crate::digest::hmac_sha256_hex;
use arkguard_winsec::WinSecError;
use std::fmt;
use std::fs;
use std::io;
use std::path::Path;

#[cfg(any(unix, test))]
mod file_key;

pub const LAYOUT_DIR: &str = "v2";
pub const LEGACY_PLAIN_DIR: &str = "workspaces";
const KEY_FILE: &str = "vault.key";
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
                "cannot use the vault key (vault/v2/vault.key): {detail} — it must be an ordinary file of your own that nobody else may open (chmod 600) · nothing was changed"
            ),
            VaultError::KeyEmpty if !cfg!(windows) => write!(
                f,
                "the vault key file (vault/v2/vault.key) is empty · no new key is written over it · if no other ArkadianGuard program is running, move this file away (a key that was never written is used by no snapshot, so nothing is lost)"
            ),
            VaultError::NotPrivate { detail } if !cfg!(windows) => write!(
                f,
                "the vault folder cannot be limited to your user ({detail}) — nothing is stored in it until it can (a drive without file permissions, such as FAT/exFAT or some network shares, cannot hold the vault)"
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
    use super::{KEY_LEN, Purpose, VaultError};
    use arkguard_winsec::WinSecError;
    use std::io;
    use std::path::Path;

    const KEY_ENTROPY: &[u8] = b"ArkadianGuard/vault/key/v2";

    fn crypto_error(err: WinSecError) -> VaultError {
        match err {
            WinSecError::Unsupported => VaultError::Unsupported,
            other => VaultError::Crypto {
                detail: other.to_string(),
            },
        }
    }

    pub(super) fn read(path: &Path) -> io::Result<Vec<u8>> {
        std::fs::read(path)
    }

    pub(super) fn write_new(path: &Path, bytes: &[u8]) -> io::Result<()> {
        crate::fsutil::write_new(path, bytes)
    }

    pub(super) fn to_file(key: &[u8; KEY_LEN]) -> Result<Vec<u8>, VaultError> {
        arkguard_winsec::protect(key, KEY_ENTROPY).map_err(crypto_error)
    }

    pub(super) fn from_file(wrapped: &[u8]) -> Result<[u8; KEY_LEN], VaultError> {
        let bytes = arkguard_winsec::unprotect(wrapped, KEY_ENTROPY).map_err(|e| match e {
            WinSecError::Unsupported => VaultError::Unsupported,
            other => VaultError::KeyUnreadable {
                detail: other.to_string(),
            },
        })?;
        bytes
            .as_slice()
            .try_into()
            .map_err(|_| VaultError::KeyUnreadable {
                detail: format!("key is {} bytes (must be {KEY_LEN})", bytes.len()),
            })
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
    pub(super) use super::file_key::{from_file, open, seal, to_file};
    use std::io;
    use std::path::Path;

    pub(super) fn read(path: &Path) -> io::Result<Vec<u8>> {
        arkguard_winsec::read_private_file(path, super::file_key::FILE_LEN)
    }

    pub(super) fn write_new(path: &Path, bytes: &[u8]) -> io::Result<()> {
        let temporary = format!(".arkguard-tmp-{}", crate::fsutil::unique_suffix());
        arkguard_winsec::write_new_private_file(path, temporary.as_ref(), bytes)
    }
}

#[cfg(not(any(windows, unix)))]
mod keeper {
    use super::{KEY_LEN, Purpose, VaultError};
    use std::io;
    use std::path::Path;

    pub(super) fn read(path: &Path) -> io::Result<Vec<u8>> {
        std::fs::read(path)
    }

    pub(super) fn write_new(_: &Path, _: &[u8]) -> io::Result<()> {
        Err(io::ErrorKind::Unsupported.into())
    }

    pub(super) fn to_file(_: &[u8; KEY_LEN]) -> Result<Vec<u8>, VaultError> {
        Err(VaultError::Unsupported)
    }

    pub(super) fn from_file(_: &[u8]) -> Result<[u8; KEY_LEN], VaultError> {
        Err(VaultError::Unsupported)
    }

    pub(super) fn seal(_: &[u8; KEY_LEN], _: Purpose, _: &[u8]) -> Result<Vec<u8>, VaultError> {
        Err(VaultError::Unsupported)
    }

    pub(super) fn open(_: &[u8; KEY_LEN], _: Purpose, _: &[u8]) -> Result<Vec<u8>, VaultError> {
        Err(VaultError::Unsupported)
    }
}

fn read_error(err: io::Error) -> VaultError {
    let refused = matches!(
        err.kind(),
        io::ErrorKind::PermissionDenied | io::ErrorKind::InvalidData
    );
    if cfg!(unix) && refused {
        return VaultError::KeyUnreadable {
            detail: err.to_string(),
        };
    }
    io_error(err)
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
        match keeper::read(&path) {
            Ok(kept) if kept.is_empty() => Self::read_existing(&path),
            Ok(kept) => Self::from_kept(&kept),
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                if has_data(root)? {
                    return Err(VaultError::KeyMissing);
                }
                fs::create_dir_all(root).map_err(io_error)?;
                let mut key = [0u8; KEY_LEN];
                getrandom::fill(&mut key).map_err(|e| VaultError::Crypto {
                    detail: format!("cannot generate a random key: {e}"),
                })?;
                match keeper::write_new(&path, &keeper::to_file(&key)?) {
                    Ok(()) => Ok(VaultKey { key }),
                    Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
                        Self::read_existing(&path)
                    }
                    Err(err) => Err(io_error(err)),
                }
            }
            Err(err) => Err(read_error(err)),
        }
    }

    fn read_existing(path: &Path) -> Result<Self, VaultError> {
        for _ in 0..KEY_READ_TRIES {
            let kept = keeper::read(path).map_err(read_error)?;
            if !kept.is_empty() {
                return Self::from_kept(&kept);
            }
            std::thread::sleep(KEY_READ_WAIT);
        }
        Err(VaultError::KeyEmpty)
    }

    fn from_kept(kept: &[u8]) -> Result<Self, VaultError> {
        keeper::from_file(kept).map(|key| VaultKey { key })
    }

    pub fn seal(&self, purpose: Purpose, data: &[u8]) -> Result<Vec<u8>, VaultError> {
        keeper::seal(&self.key, purpose, data)
    }

    pub fn open(&self, purpose: Purpose, blob: &[u8]) -> Result<Vec<u8>, VaultError> {
        keeper::open(&self.key, purpose, blob)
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
        assert_eq!(mode(&vault), 0o700);
        assert_eq!(mode(&path), 0o600);
        let names: Vec<_> = fs::read_dir(&root)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(names, [KEY_FILE], "nothing half-written is left behind");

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
            raw.windows(KEY_LEN).any(|w| w == a.key),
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
