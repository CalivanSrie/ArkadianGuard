mod accent;
#[cfg(unix)]
mod access;
mod acl;
mod admin_file;
mod authenticode;
mod clipboard;
mod desktop;
mod detached;
mod dllsearch;
mod eventlog;
mod folder;
mod fsmove;
#[cfg(all(windows, any(test, feature = "hidden-desktop")))]
pub mod hidden;
pub mod job;
mod open;
mod pipe;
mod private;
mod reader;

pub use accent::{argb_to_rgb, system_accent};
pub use acl::{
    AceEntry, FileSecurity, account_name, file_security, link_count, profile_folder,
    program_data_folder, restrict_to_owner, system_folder,
};
pub use admin_file::{AdminFileError, AdminFileProblem, read_admin_file};
pub use authenticode::signer_of;
pub use clipboard::{MAX_CLIPBOARD_TEXT_BYTES, PRIVATE_CLIPBOARD_FORMATS, copy_text_private};
pub use desktop::{OnlyOne, claim_only_one, desktop_is_visible, is_claimed};
pub use detached::{Detached, start_detached};
pub use dllsearch::limit_dll_search_to_system32;
pub use eventlog::{event_read, event_write};
pub use folder::{make_folder_in, remove_in_folder, rename_in_folder, write_in_folder};
pub use fsmove::{alternate_streams, delete_open_file, final_path, rename_no_replace};
pub use open::{open_ordinary, open_without_following};
pub use pipe::{
    PipeServer, bytes_waiting as pipe_bytes_waiting, connect as pipe_connect, pipe_name, user_sid,
};
pub use private::{
    HALF_MADE_FILE, PrivateError, Refusal, make_folder_private, read_private_file,
    write_new_private_file,
};
pub use reader::{ReaderAnswer, ReaderPage, show_reader};

use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WinSecError {
    Unsupported,
    TooLarge {
        len: usize,
    },
    Os {
        call: &'static str,
        code: i32,
    },
    NotOnlyMine {
        why: Refusal,
    },
    ClipboardUnsupported,
    ClipboardText {
        reason: String,
    },
    ClipboardBusy,
    ClipboardIncomplete {
        call: &'static str,
        code: i32,
        cleared: bool,
    },
}

impl fmt::Display for WinSecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            WinSecError::Unsupported => {
                write!(
                    f,
                    "this machine has no Windows DPAPI — this part works only on Windows"
                )
            }
            WinSecError::TooLarge { len } => {
                write!(f, "data is {len} bytes, more than DPAPI accepts")
            }
            WinSecError::Os { call, code } => {
                let whose = if cfg!(windows) { "Windows" } else { "system" };
                write!(f, "{call} failed ({whose} code {code})")
            }
            WinSecError::NotOnlyMine { why } => why.fmt(f),
            WinSecError::ClipboardUnsupported => {
                write!(
                    f,
                    "this machine has no Windows clipboard — save to a file instead"
                )
            }
            WinSecError::ClipboardText { reason } => {
                write!(f, "cannot copy: {reason} — save to a file instead")
            }
            WinSecError::ClipboardBusy => write!(
                f,
                "another program is using the clipboard — the clipboard still holds what it had · try copying again"
            ),
            WinSecError::ClipboardIncomplete {
                call,
                code,
                cleared,
            } => {
                let state = if *cleared {
                    "the clipboard was cleared"
                } else {
                    "could not clear the clipboard — copy some other text over it before pasting anywhere"
                };
                write!(
                    f,
                    "copying without history failed: {call} failed (Windows code {code}) · {state} · no plain copy was made instead — try again, or save to a file"
                )
            }
        }
    }
}

impl std::error::Error for WinSecError {}

pub fn protect(data: &[u8], entropy: &[u8]) -> Result<Vec<u8>, WinSecError> {
    imp::protect(data, entropy)
}

pub fn unprotect(blob: &[u8], entropy: &[u8]) -> Result<Vec<u8>, WinSecError> {
    imp::unprotect(blob, entropy)
}

#[cfg(windows)]
mod imp {
    use super::WinSecError;
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData, CryptUnprotectData,
    };

    fn blob_of(data: &[u8]) -> Result<CRYPT_INTEGER_BLOB, WinSecError> {
        let len =
            u32::try_from(data.len()).map_err(|_| WinSecError::TooLarge { len: data.len() })?;
        Ok(CRYPT_INTEGER_BLOB {
            cbData: len,
            pbData: data.as_ptr().cast_mut(),
        })
    }

    fn empty() -> CRYPT_INTEGER_BLOB {
        CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: std::ptr::null_mut(),
        }
    }

    fn last_error(call: &'static str) -> WinSecError {
        WinSecError::Os {
            call,
            code: std::io::Error::last_os_error().raw_os_error().unwrap_or(0),
        }
    }

    #[allow(unsafe_code)]
    fn take(out: CRYPT_INTEGER_BLOB) -> Vec<u8> {
        if out.pbData.is_null() {
            return Vec::new();
        }
        let len = usize::try_from(out.cbData).unwrap_or(0);
        let bytes = unsafe { std::slice::from_raw_parts(out.pbData, len) }.to_vec();
        unsafe {
            std::ptr::write_bytes(out.pbData, 0, len);
            LocalFree(out.pbData.cast());
        }
        bytes
    }

    #[allow(unsafe_code)]
    pub(super) fn protect(data: &[u8], entropy: &[u8]) -> Result<Vec<u8>, WinSecError> {
        let input = blob_of(data)?;
        let extra = blob_of(entropy)?;
        let mut out = empty();
        let ok = unsafe {
            CryptProtectData(
                &input,
                std::ptr::null(),
                &extra,
                std::ptr::null(),
                std::ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out,
            )
        };
        if ok == 0 {
            return Err(last_error("CryptProtectData"));
        }
        Ok(take(out))
    }

    #[allow(unsafe_code)]
    pub(super) fn unprotect(blob: &[u8], entropy: &[u8]) -> Result<Vec<u8>, WinSecError> {
        let input = blob_of(blob)?;
        let extra = blob_of(entropy)?;
        let mut out = empty();
        let ok = unsafe {
            CryptUnprotectData(
                &input,
                std::ptr::null_mut(),
                &extra,
                std::ptr::null(),
                std::ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out,
            )
        };
        if ok == 0 {
            return Err(last_error("CryptUnprotectData"));
        }
        Ok(take(out))
    }
}

#[cfg(not(windows))]
mod imp {
    use super::WinSecError;

    pub(super) fn protect(_data: &[u8], _entropy: &[u8]) -> Result<Vec<u8>, WinSecError> {
        Err(WinSecError::Unsupported)
    }

    pub(super) fn unprotect(_blob: &[u8], _entropy: &[u8]) -> Result<Vec<u8>, WinSecError> {
        Err(WinSecError::Unsupported)
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::{WinSecError, protect, unprotect};

    const ENTROPY: &[u8] = b"ArkadianGuard/test/v1";

    #[test]
    fn sbx_8_roundtrip_hides_plaintext_and_uses_fresh_salt() {
        let data = b"ARKGUARD-FAKE plain text that must not appear in the protected blob";
        let a = protect(data, ENTROPY).unwrap();
        let b = protect(data, ENTROPY).unwrap();
        assert_ne!(
            a, b,
            "DPAPI adds a random salt — encrypting twice must give different results"
        );
        assert!(!a.windows(13).any(|w| w == b"ARKGUARD-FAKE"));
        assert_eq!(unprotect(&a, ENTROPY).unwrap(), data);
        assert_eq!(unprotect(&b, ENTROPY).unwrap(), data);
        assert_eq!(
            unprotect(&protect(b"", ENTROPY).unwrap(), ENTROPY).unwrap(),
            b""
        );
    }

    #[test]
    fn sbx_8_wrong_entropy_or_tampered_blob_fails_closed() {
        let blob = protect(b"secret-ish", ENTROPY).unwrap();
        assert!(matches!(
            unprotect(&blob, b"other purpose"),
            Err(WinSecError::Os { .. })
        ));
        let mut tampered = blob.clone();
        let middle = tampered.len() / 2;
        tampered[middle] ^= 0x01;
        assert!(matches!(
            unprotect(&tampered, ENTROPY),
            Err(WinSecError::Os { .. })
        ));
        assert!(unprotect(b"not a dpapi blob", ENTROPY).is_err());
    }
}
