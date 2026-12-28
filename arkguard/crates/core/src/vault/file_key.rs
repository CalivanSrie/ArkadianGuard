use super::{FILE_KEY_HEAD, KEY_LEN, Key, Purpose, STORES, VaultError};
use crate::digest::hmac_sha256_bytes;
use crate::fsutil::HALF_MADE_NAME;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

const PURPOSES: [Purpose; 4] = [
    Purpose::History,
    Purpose::Manifest,
    Purpose::Blob,
    Purpose::Journal,
];
const MOST_FILES_TRIED: usize = 1000;
const MOST_BYTES_TRIED: u64 = 64 * 1024 * 1024;
const TAG_LEN: usize = 16;
const LEAST_SEALED: u64 = (SEAL_HEAD.len() + NONCE_LEN + TAG_LEN) as u64;

const CHECK_LEN: usize = 16;
const CHECK_DOMAIN: &[u8] = b"ArkadianGuard/vault/key-file/check/v1";
const ID_LEN: usize = 16;
const ID_DOMAIN: &[u8] = b"ArkadianGuard/vault/key-id/v1";
const SEAL_HEAD: &[u8] = b"AGVX1\n";
const SEAL_DOMAIN: &[u8] = b"ArkadianGuard/vault/seal/xchacha20poly1305/v1";
const NONCE_LEN: usize = 24;

fn crypto(detail: impl Into<String>) -> VaultError {
    VaultError::Crypto {
        detail: detail.into(),
    }
}

fn short_mac<const LEN: usize>(
    key: &[u8; KEY_LEN],
    domain: &[u8],
) -> Result<[u8; LEN], VaultError> {
    hmac_sha256_bytes(key, &[domain])
        .and_then(|mac| mac.first_chunk::<LEN>().copied())
        .ok_or_else(|| crypto("the check value of the key could not be made"))
}

pub(super) fn id_of(key: &[u8; KEY_LEN]) -> Result<Vec<u8>, VaultError> {
    let id: [u8; ID_LEN] = short_mac(key, ID_DOMAIN)?;
    let text: String = id.iter().map(|b| format!("{b:02x}")).collect();
    Ok((text + "\n").into_bytes())
}

pub(super) fn to_file(key: &[u8; KEY_LEN]) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    let check: [u8; CHECK_LEN] = short_mac(key, CHECK_DOMAIN)?;
    Ok(Zeroizing::new([FILE_KEY_HEAD, key, &check].concat()))
}

pub(super) fn from_file(bytes: &[u8]) -> Result<Key, VaultError> {
    const LOST: &str = "put it back from a backup · without it the old snapshots cannot be opened, so do not delete it";
    let unusable = |why: &str| VaultError::KeyUnreadable {
        detail: why.to_owned(),
    };
    if bytes.is_empty() {
        return Err(unusable(&format!(
            "the file is empty, its key is lost · {LOST}"
        )));
    }
    let damaged = || unusable(&format!("the file is damaged · {LOST}"));
    let Some(body) = bytes.strip_prefix(FILE_KEY_HEAD) else {
        return Err(if FILE_KEY_HEAD.starts_with(bytes) {
            damaged()
        } else {
            unusable(
                "it was not made on this system · a vault that was made on Windows opens only there",
            )
        });
    };
    let (key, check) = body.split_first_chunk::<KEY_LEN>().ok_or_else(damaged)?;
    let wanted: [u8; CHECK_LEN] = short_mac(key, CHECK_DOMAIN)?;
    if check != wanted {
        return Err(damaged());
    }
    Ok(Zeroizing::new(*key))
}

fn cipher(key: &[u8; KEY_LEN], purpose: Purpose) -> Result<XChaCha20Poly1305, VaultError> {
    let own = hmac_sha256_bytes(key, &[SEAL_DOMAIN, purpose.entropy()])
        .map(Zeroizing::new)
        .ok_or_else(|| crypto("the key for this data could not be made"))?;
    XChaCha20Poly1305::new_from_slice(own.as_slice())
        .map_err(|_| crypto("the key for this data was not accepted"))
}

fn bound_to(purpose: Purpose) -> Vec<u8> {
    [SEAL_HEAD, purpose.entropy()].concat()
}

pub(super) fn seal(
    key: &[u8; KEY_LEN],
    purpose: Purpose,
    data: &[u8],
) -> Result<Vec<u8>, VaultError> {
    let mut nonce = [0u8; NONCE_LEN];
    getrandom::fill(&mut nonce)
        .map_err(|e| crypto(format!("cannot generate a random number: {e}")))?;
    seal_with(key, purpose, nonce, data)
}

fn seal_with(
    key: &[u8; KEY_LEN],
    purpose: Purpose,
    nonce: [u8; NONCE_LEN],
    data: &[u8],
) -> Result<Vec<u8>, VaultError> {
    let payload = Payload {
        msg: data,
        aad: &bound_to(purpose),
    };
    let sealed = cipher(key, purpose)?
        .encrypt(&XNonce::from(nonce), payload)
        .map_err(|_| crypto("the data could not be encrypted"))?;
    Ok([SEAL_HEAD, &nonce, &sealed].concat())
}

pub(super) fn open(
    key: &[u8; KEY_LEN],
    purpose: Purpose,
    blob: &[u8],
) -> Result<Vec<u8>, VaultError> {
    let (nonce, sealed) = blob
        .strip_prefix(SEAL_HEAD)
        .and_then(|rest| rest.split_first_chunk::<NONCE_LEN>())
        .ok_or_else(|| crypto("this is not data that was encrypted on this system"))?;
    let payload = Payload {
        msg: sealed,
        aad: &bound_to(purpose),
    };
    cipher(key, purpose)?
        .decrypt(&XNonce::from(*nonce), payload)
        .map_err(|_| crypto("the data was changed, or it was encrypted with another key"))
}

pub(super) fn opens_data(root: &Path, key: &[u8; KEY_LEN]) -> io::Result<Option<bool>> {
    let mut tried = 0;
    let mut left = MOST_BYTES_TRIED;
    for (size, path) in whole_files_smallest_first(root)? {
        if tried == MOST_FILES_TRIED || (tried > 0 && size > left) {
            break;
        }
        let Some(bytes) = read_if_sealed(&path)? else {
            continue;
        };
        if PURPOSES.iter().any(|p| open(key, *p, &bytes).is_ok()) {
            return Ok(Some(true));
        }
        left = left.saturating_sub(size);
        tried += 1;
    }
    Ok((tried > 0).then_some(false))
}

fn read_if_sealed(path: &Path) -> io::Result<Option<Vec<u8>>> {
    let Some(mut file) = there(fs::File::open(path))? else {
        return Ok(None);
    };
    let mut bytes = Vec::new();
    file.by_ref()
        .take(SEAL_HEAD.len() as u64)
        .read_to_end(&mut bytes)?;
    if bytes != SEAL_HEAD {
        return Ok(None);
    }
    file.read_to_end(&mut bytes)?;
    Ok(Some(bytes))
}

fn whole_files_smallest_first(root: &Path) -> io::Result<Vec<(u64, PathBuf)>> {
    let mut folders: Vec<PathBuf> = STORES.map(|store| root.join(store)).into();
    let mut files = Vec::new();
    while let Some(folder) = folders.pop() {
        let Some(entries) = there(fs::read_dir(folder))? else {
            continue;
        };
        for entry in entries {
            let entry = entry?;
            let kind = entry.file_type()?;
            if kind.is_dir() {
                folders.push(entry.path());
            }
            let half_made = entry
                .file_name()
                .as_encoded_bytes()
                .starts_with(HALF_MADE_NAME.as_bytes());
            if !kind.is_file() || half_made {
                continue;
            }
            if let Some(meta) = there(entry.metadata())?
                && meta.len() >= LEAST_SEALED
            {
                files.push((meta.len(), entry.path()));
            }
        }
    }
    files.sort_unstable();
    Ok(files)
}

fn there<T>(result: io::Result<T>) -> io::Result<Option<T>> {
    match result {
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
        other => other.map(Some),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::digest::hmac_sha256_hex;

    #[test]
    fn plat_6_files_that_are_not_sealed_do_not_use_up_the_tries_of_a_key() {
        let home = tempfile::tempdir().unwrap();
        let store = home.path().join("workspaces").join("id");
        fs::create_dir_all(&store).unwrap();
        let sealed = seal(&KEY, Purpose::History, b"some longer text").unwrap();
        let plain = vec![b'x'; usize::try_from(LEAST_SEALED).unwrap()];
        assert!(plain.len() < sealed.len(), "the plain files come first");
        for at in 0..=MOST_FILES_TRIED {
            fs::write(store.join(format!("plain-{at}")), &plain).unwrap();
        }
        fs::write(store.join("history"), &sealed).unwrap();
        assert_eq!(opens_data(home.path(), &KEY).unwrap(), Some(true));
        assert_eq!(
            opens_data(home.path(), &[8; KEY_LEN]).unwrap(),
            Some(false),
            "a wrong key is not taken for the key of an empty vault"
        );
    }

    #[test]
    fn plat_6_whether_a_key_belongs_to_a_vault_is_seen_from_the_data_in_it() {
        let home = tempfile::tempdir().unwrap();
        let root = home.path();
        let other = [8; KEY_LEN];
        assert_eq!(opens_data(root, &KEY).unwrap(), None);
        let deep = root.join("workspaces").join("id").join("blobs");
        fs::create_dir_all(&deep).unwrap();
        fs::write(deep.join("plain.json"), "{}").unwrap();
        assert_eq!(opens_data(root, &KEY).unwrap(), None, "nothing is sealed");
        for (at, purpose) in PURPOSES.into_iter().enumerate() {
            let name = deep.join(format!("{at}"));
            fs::write(&name, seal(&KEY, purpose, b"text").unwrap()).unwrap();
            assert_eq!(opens_data(root, &KEY).unwrap(), Some(true), "{purpose:?}");
            assert_eq!(opens_data(root, &other).unwrap(), Some(false));
            fs::remove_file(&name).unwrap();
        }
        let agent = root.join("agent").join("id");
        fs::create_dir_all(&agent).unwrap();
        fs::write(deep.join("cut"), SEAL_HEAD).unwrap();
        let half_made = format!("{HALF_MADE_NAME}1");
        fs::write(deep.join(half_made), [SEAL_HEAD, &[0; 60]].concat()).unwrap();
        assert_eq!(
            opens_data(root, &KEY).unwrap(),
            None,
            "a file that was never finished says nothing about the key"
        );
        fs::write(deep.join("damaged"), [SEAL_HEAD, &[0; 60]].concat()).unwrap();
        assert_eq!(opens_data(root, &KEY).unwrap(), Some(false));
        fs::write(
            agent.join("kept"),
            seal(&KEY, Purpose::Blob, b"text").unwrap(),
        )
        .unwrap();
        assert_eq!(
            opens_data(root, &KEY).unwrap(),
            Some(true),
            "one damaged file does not make the right key a wrong one"
        );
    }

    const KEY: [u8; KEY_LEN] = [7; KEY_LEN];
    const EVERY: [(Purpose, &str); 4] = [
        (
            Purpose::Blob,
            "aca5f6b568378d5ab9d81f47973fc6135b44c62793aeb5f62821950f",
        ),
        (
            Purpose::Manifest,
            "853631640daf641e2b80c904fc5aac960bfc18211343fdb2bf75fee0",
        ),
        (
            Purpose::History,
            "8349d977b63160b4c37d8cac6ed5a5af63f8692b33a397d470bc079b",
        ),
        (
            Purpose::Journal,
            "b604079bde6abdd3c6e87ea8d7e4d78b36329ef70fb90f96e0d29947",
        ),
    ];

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    fn unreadable(bytes: &[u8]) -> String {
        match from_file(bytes) {
            Err(VaultError::KeyUnreadable { detail }) => detail,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn plat_6_sealed_data_hides_its_text_and_opens_again() {
        let text = b"ARKGUARD-FAKE text that must not appear in the sealed data";
        for (purpose, _) in EVERY {
            let first = seal(&KEY, purpose, text).unwrap();
            let second = seal(&KEY, purpose, text).unwrap();
            assert_ne!(first, second, "every seal has its own random number");
            assert!(!first.windows(13).any(|w| w == b"ARKGUARD-FAKE"));
            assert!(!first.windows(KEY_LEN).any(|w| w == KEY));
            assert_eq!(open(&KEY, purpose, &first).unwrap(), text);
            assert_eq!(open(&KEY, purpose, &second).unwrap(), text);
        }
        let nothing = seal(&KEY, Purpose::Blob, b"").unwrap();
        assert_eq!(open(&KEY, Purpose::Blob, &nothing).unwrap(), b"");
    }

    #[test]
    fn plat_6_sealed_data_that_was_changed_cut_or_moved_does_not_open() {
        let sealed = seal(&KEY, Purpose::Blob, b"some text").unwrap();
        for at in 0..sealed.len() {
            let mut changed = sealed.clone();
            changed[at] ^= 1;
            assert!(open(&KEY, Purpose::Blob, &changed).is_err(), "byte {at}");
            assert!(
                open(&KEY, Purpose::Blob, &sealed[..at]).is_err(),
                "cut at {at}"
            );
        }
        for (purpose, _) in EVERY.into_iter().filter(|(p, _)| *p != Purpose::Blob) {
            assert!(open(&KEY, purpose, &sealed).is_err(), "{purpose:?}");
        }
        assert!(open(&[8; KEY_LEN], Purpose::Blob, &sealed).is_err());
    }

    #[test]
    fn plat_6_the_key_file_is_read_back_and_a_damaged_one_is_refused() {
        let file = to_file(&KEY).unwrap();
        assert_eq!(*from_file(&file).unwrap(), KEY);
        for at in 0..file.len() {
            let mut changed = file.clone();
            changed[at] ^= 1;
            assert!(from_file(&changed).is_err(), "byte {at}");
            let cut = unreadable(&file[..at]);
            assert!(cut.contains("do not delete it"), "cut at {at}: {cut}");
        }
        let longer = [file.as_slice(), b"x"].concat();
        assert!(unreadable(&longer).contains("damaged"));
        assert!(unreadable(b"").contains("its key is lost"));
        let from_windows = [1, 0, 0, 0, 208, 140, 157, 223].repeat(40);
        assert!(unreadable(&from_windows).contains("made on Windows"));
    }

    #[test]
    fn plat_6_the_format_of_sealed_data_does_not_change_between_versions() {
        let nonce = std::array::from_fn(|at| u8::try_from(at).unwrap() + 1);
        for (purpose, wanted) in EVERY {
            let sealed = seal_with(&KEY, purpose, nonce, b"a fixed text").unwrap();
            assert_eq!(
                hex(&sealed),
                format!("41475658310a{}{wanted}", hex(&nonce)),
                "{purpose:?}"
            );
            assert_eq!(open(&KEY, purpose, &sealed).unwrap(), b"a fixed text");
        }
        assert_eq!(
            hex(&to_file(&KEY).unwrap()),
            "4147564b4559310a07070707070707070707070707070707070707070707070707070707070707074d1bf16a7c311f80ff05496f1f79e0a4"
        );
        assert_eq!(id_of(&KEY).unwrap(), b"618d1fdfe0c27dd1a3dd5d0e6b5cc3c2\n");
        assert_eq!(
            hmac_sha256_hex(&KEY, &[b"t", b"x"]),
            "1fa31c1ed4fbaa2533f7e77bd115489692e6a2dee6465eba75b03dda00ffe55e"
        );
    }
}
