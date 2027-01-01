use crate::WinSecError;
use std::path::Path;

pub fn signer_of(path: &Path) -> Result<String, WinSecError> {
    imp::signer_of(path)
}

#[cfg(windows)]
mod imp {
    use crate::WinSecError;
    use std::os::windows::ffi::OsStrExt;
    use std::path::Path;
    use windows_sys::Win32::Security::Cryptography::{
        CERT_NAME_SIMPLE_DISPLAY_TYPE, CertGetNameStringW,
    };
    use windows_sys::Win32::Security::WinTrust::{
        WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_DATA, WINTRUST_DATA_0, WINTRUST_FILE_INFO,
        WTD_CHOICE_FILE, WTD_REVOKE_WHOLECHAIN, WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY,
        WTD_UI_NONE, WTHelperGetProvSignerFromChain, WTHelperProvDataFromStateData, WinVerifyTrust,
    };

    #[allow(unsafe_code)]
    pub fn signer_of(path: &Path) -> Result<String, WinSecError> {
        let mut wide: Vec<u16> = path.as_os_str().encode_wide().collect();
        if wide.contains(&0) {
            return Err(WinSecError::Os {
                call: "WinVerifyTrust",
                code: 123,
            });
        }
        wide.push(0);
        let mut file = WINTRUST_FILE_INFO {
            cbStruct: u32::try_from(std::mem::size_of::<WINTRUST_FILE_INFO>()).unwrap_or(0),
            pcwszFilePath: wide.as_ptr(),
            hFile: std::ptr::null_mut(),
            pgKnownSubject: std::ptr::null_mut(),
        };
        let mut data = WINTRUST_DATA {
            cbStruct: u32::try_from(std::mem::size_of::<WINTRUST_DATA>()).unwrap_or(0),
            pPolicyCallbackData: std::ptr::null_mut(),
            pSIPClientData: std::ptr::null_mut(),
            dwUIChoice: WTD_UI_NONE,
            fdwRevocationChecks: WTD_REVOKE_WHOLECHAIN,
            dwUnionChoice: WTD_CHOICE_FILE,
            Anonymous: WINTRUST_DATA_0 { pFile: &mut file },
            dwStateAction: WTD_STATEACTION_VERIFY,
            hWVTStateData: std::ptr::null_mut(),
            pwszURLReference: std::ptr::null_mut(),
            dwProvFlags: 0,
            dwUIContext: 0,
            pSignatureSettings: std::ptr::null_mut(),
        };
        let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
        let status =
            unsafe { WinVerifyTrust(std::ptr::null_mut(), &mut action, (&raw mut data).cast()) };
        let name = if status == 0 {
            name_from_state(data.hWVTStateData)
        } else {
            Err(WinSecError::Os {
                call: "WinVerifyTrust",
                code: status,
            })
        };
        data.dwStateAction = WTD_STATEACTION_CLOSE;
        unsafe { WinVerifyTrust(std::ptr::null_mut(), &mut action, (&raw mut data).cast()) };
        name
    }

    #[allow(unsafe_code)]
    fn name_from_state(
        state: windows_sys::Win32::Foundation::HANDLE,
    ) -> Result<String, WinSecError> {
        let missing = |call| WinSecError::Os { call, code: 0 };
        let provider = unsafe { WTHelperProvDataFromStateData(state) };
        if provider.is_null() {
            return Err(missing("WTHelperProvDataFromStateData"));
        }
        let signer = unsafe { WTHelperGetProvSignerFromChain(provider, 0, 0, 0) };
        if signer.is_null() {
            return Err(missing("WTHelperGetProvSignerFromChain"));
        }
        let signer = unsafe { &*signer };
        if signer.csCertChain == 0 || signer.pasCertChain.is_null() {
            return Err(missing("CRYPT_PROVIDER_SGNR"));
        }
        let cert = unsafe { (*signer.pasCertChain).pCert };
        if cert.is_null() {
            return Err(missing("CRYPT_PROVIDER_CERT"));
        }
        let mut buffer = [0u16; 512];
        let len = unsafe {
            CertGetNameStringW(
                cert,
                CERT_NAME_SIMPLE_DISPLAY_TYPE,
                0,
                std::ptr::null(),
                buffer.as_mut_ptr(),
                u32::try_from(buffer.len()).unwrap_or(0),
            )
        };
        let end = usize::try_from(len)
            .unwrap_or(0)
            .saturating_sub(1)
            .min(buffer.len());
        if end == 0 {
            return Err(missing("CertGetNameStringW"));
        }
        Ok(String::from_utf16_lossy(&buffer[..end]))
    }
}

#[cfg(not(windows))]
mod imp {
    use crate::WinSecError;
    use std::path::Path;

    pub fn signer_of(_path: &Path) -> Result<String, WinSecError> {
        Err(WinSecError::Unsupported)
    }
}

#[cfg(all(test, windows))]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn ext_2_a_signed_file_names_its_signer_and_an_unsigned_one_does_not_pass() {
        let edge = Path::new(r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe");
        assert!(
            edge.is_file(),
            "this test needs a file signed by its vendor: {}",
            edge.display()
        );
        assert_eq!(signer_of(edge).unwrap(), "Microsoft Corporation");
        assert!(signer_of(&std::env::current_exe().unwrap()).is_err());
        let changed = std::env::temp_dir().join(format!("ag-sig-{}.exe", std::process::id()));
        let mut bytes = std::fs::read(edge).unwrap();
        let middle = bytes.len() / 2;
        bytes[middle] ^= 0xff;
        std::fs::write(&changed, bytes).unwrap();
        assert!(signer_of(&changed).is_err());
        assert!(signer_of(Path::new(r"C:\no\such\file.exe")).is_err());
    }

    #[test]
    fn ext_2_a_name_cut_short_by_a_zero_has_no_signer() {
        let cut = "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe\0.exe";
        assert!(signer_of(Path::new(cut)).is_err());
    }
}
