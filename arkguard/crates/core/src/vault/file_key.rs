use super::{KEY_LEN, Purpose, VaultError};
use crate::digest::hmac_sha256_bytes;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};

const FILE_HEAD: &[u8] = b"AGVKEY1\n";
const CHECK_LEN: usize = 16;
pub(super) const FILE_LEN: usize = FILE_HEAD.len() + KEY_LEN + CHECK_LEN;
const CHECK_DOMAIN: &[u8] = b"ArkadianGuard/vault/key-file/check/v1";
const SEAL_HEAD: &[u8] = b"AGVX1\n";
const SEAL_DOMAIN: &[u8] = b"ArkadianGuard/vault/seal/xchacha20poly1305/v1";
const NONCE_LEN: usize = 24;

fn crypto(detail: impl Into<String>) -> VaultError {
    VaultError::Crypto {
        detail: detail.into(),
    }
}

fn check_of(key: &[u8; KEY_LEN]) -> Result<[u8; CHECK_LEN], VaultError> {
    hmac_sha256_bytes(key, &[CHECK_DOMAIN])
        .and_then(|mac| mac.first_chunk::<CHECK_LEN>().copied())
        .ok_or_else(|| crypto("the check value of the key could not be made"))
}

pub(super) fn to_file(key: &[u8; KEY_LEN]) -> Result<Vec<u8>, VaultError> {
    Ok([FILE_HEAD, key, &check_of(key)?].concat())
}

pub(super) fn from_file(bytes: &[u8]) -> Result<[u8; KEY_LEN], VaultError> {
    let broken = |detail: &str| VaultError::KeyUnreadable {
        detail: detail.to_owned(),
    };
    let body = bytes
        .strip_prefix(FILE_HEAD)
        .ok_or_else(|| broken("the file is not a key made on this system"))?;
    let (key, check) = body
        .split_first_chunk::<KEY_LEN>()
        .ok_or_else(|| broken("the file is cut short"))?;
    if check != check_of(key)? {
        return Err(broken("the file is damaged"));
    }
    Ok(*key)
}

fn cipher(key: &[u8; KEY_LEN], purpose: Purpose) -> Result<XChaCha20Poly1305, VaultError> {
    let own = hmac_sha256_bytes(key, &[SEAL_DOMAIN, purpose.entropy()])
        .ok_or_else(|| crypto("the key for this data could not be made"))?;
    XChaCha20Poly1305::new_from_slice(&own)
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

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: [u8; KEY_LEN] = [7; KEY_LEN];
    const EVERY: [Purpose; 4] = [
        Purpose::Blob,
        Purpose::Manifest,
        Purpose::History,
        Purpose::Journal,
    ];

    #[test]
    fn plat_6_sealed_data_hides_its_text_and_opens_again() {
        let text = b"ARKGUARD-FAKE text that must not appear in the sealed data";
        for purpose in EVERY {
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
        for purpose in EVERY.into_iter().filter(|p| *p != Purpose::Blob) {
            assert!(open(&KEY, purpose, &sealed).is_err(), "{purpose:?}");
        }
        assert!(open(&[8; KEY_LEN], Purpose::Blob, &sealed).is_err());
    }

    #[test]
    fn plat_6_the_key_file_is_read_back_and_a_damaged_one_is_refused() {
        let file = to_file(&KEY).unwrap();
        assert_eq!(file.len(), FILE_LEN);
        assert_eq!(from_file(&file).unwrap(), KEY);
        for at in 0..file.len() {
            let mut changed = file.clone();
            changed[at] ^= 1;
            assert!(from_file(&changed).is_err(), "byte {at}");
            assert!(from_file(&file[..at]).is_err(), "cut at {at}");
        }
        let longer = [file.as_slice(), b"x"].concat();
        assert!(from_file(&longer).is_err());
        assert!(matches!(
            from_file(&[1; FILE_LEN]),
            Err(VaultError::KeyUnreadable { .. })
        ));
    }

    #[test]
    fn plat_6_the_format_of_sealed_data_does_not_change_between_versions() {
        let nonce = std::array::from_fn(|at| u8::try_from(at).unwrap() + 1);
        let sealed = seal_with(&KEY, Purpose::Blob, nonce, b"a fixed text").unwrap();
        assert_eq!(
            hex(&sealed),
            "41475658310a0102030405060708090a0b0c0d0e0f101112131415161718aca5f6b568378d5ab9d81f47973fc6135b44c62793aeb5f62821950f"
        );
        assert_eq!(open(&KEY, Purpose::Blob, &sealed).unwrap(), b"a fixed text");
        assert_eq!(
            hex(&to_file(&KEY).unwrap()),
            "4147564b4559310a07070707070707070707070707070707070707070707070707070707070707074d1bf16a7c311f80ff05496f1f79e0a4"
        );
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }
}
