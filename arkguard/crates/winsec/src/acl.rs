use crate::WinSecError;
use std::path::Path;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AceEntry {
    pub ace_type: u8,
    pub flags: u8,
    pub mask: u32,
    pub sid: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileSecurity {
    pub owner: String,
    pub dacl: Option<Vec<AceEntry>>,
}

pub fn file_security(path: &Path) -> Result<FileSecurity, WinSecError> {
    imp::file_security(path)
}

pub fn program_data_folder() -> Result<std::path::PathBuf, WinSecError> {
    imp::program_data_folder()
}

#[cfg(windows)]
fn program_data_from(stored: &str, windows_folder: &str) -> Option<std::path::PathBuf> {
    const SYSTEM_DRIVE: &str = "%SystemDrive%";
    let on_a_drive = |text: &str| {
        let mut chars = text.chars();
        chars.next().is_some_and(|c| c.is_ascii_alphabetic())
            && chars.next() == Some(':')
            && chars.next() == Some('\\')
    };
    if !on_a_drive(windows_folder) {
        return None;
    }
    let folder = match stored.get(..SYSTEM_DRIVE.len()) {
        Some(start) if start.eq_ignore_ascii_case(SYSTEM_DRIVE) => format!(
            "{}{}",
            windows_folder.get(..2)?,
            stored.get(SYSTEM_DRIVE.len()..)?
        ),
        _ => stored.to_owned(),
    };
    let plain = on_a_drive(&folder)
        && !folder.contains(['%', '/'])
        && !folder.split('\\').any(|part| part == "..");
    plain.then(|| folder.into())
}

pub fn profile_folder() -> Result<std::path::PathBuf, WinSecError> {
    imp::profile_folder()
}

#[cfg(not(windows))]
pub fn account_name() -> Result<String, WinSecError> {
    imp::account_name()
}

#[cfg(windows)]
pub fn account_name() -> Result<String, WinSecError> {
    Err(WinSecError::Unsupported)
}

pub fn system_folder() -> Result<std::path::PathBuf, WinSecError> {
    imp::system_folder()
}

pub fn link_count(path: &Path) -> Result<u32, WinSecError> {
    imp::link_count(path)
}

pub fn restrict_to_owner(folder: &Path) -> Result<(), WinSecError> {
    imp::restrict_to_owner(folder, &crate::pipe::user_sid()?)
}

#[cfg(windows)]
mod imp {
    use super::{AceEntry, FileSecurity};
    use crate::WinSecError;
    use std::os::windows::ffi::OsStrExt;
    use std::path::Path;
    use windows_sys::Win32::Foundation::{HLOCAL, LocalFree};
    use windows_sys::Win32::Security::Authorization::{
        ConvertSidToStringSidW, GetNamedSecurityInfoW, SE_FILE_OBJECT,
    };
    use windows_sys::Win32::Security::{
        ACE_HEADER, ACL, ACL_SIZE_INFORMATION, AclSizeInformation, DACL_SECURITY_INFORMATION,
        GetAce, GetAclInformation, GetLengthSid, IsValidSid, OWNER_SECURITY_INFORMATION,
        PSECURITY_DESCRIPTOR, PSID,
    };

    const PLAIN_SID_TYPES: [u8; 2] = [0, 1];
    const SID_OFFSET: usize = 8;
    const MIN_SID_BYTES: usize = 8;

    struct LocalBox(HLOCAL);

    impl Drop for LocalBox {
        #[allow(unsafe_code)]
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe { LocalFree(self.0) };
            }
        }
    }

    fn os(call: &'static str, code: u32) -> WinSecError {
        WinSecError::Os {
            call,
            code: code as i32,
        }
    }

    fn last_error(call: &'static str) -> WinSecError {
        let code = std::io::Error::last_os_error().raw_os_error().unwrap_or(-1);
        WinSecError::Os { call, code }
    }

    #[allow(unsafe_code)]
    unsafe fn sid_text(sid: PSID) -> Result<String, WinSecError> {
        let mut text: *mut u16 = std::ptr::null_mut();
        if unsafe { ConvertSidToStringSidW(sid, &mut text) } == 0 {
            return Err(last_error("ConvertSidToStringSidW"));
        }
        let owned = LocalBox(text.cast());
        let mut len = 0;
        while unsafe { *text.add(len) } != 0 {
            len += 1;
        }
        let units = unsafe { std::slice::from_raw_parts(text, len) };
        let out = String::from_utf16_lossy(units);
        drop(owned);
        Ok(out)
    }

    #[allow(unsafe_code)]
    pub fn restrict_to_owner(folder: &Path, sid: &str) -> Result<(), WinSecError> {
        use windows_sys::Win32::Security::Authorization::{
            ConvertStringSecurityDescriptorToSecurityDescriptorW, ProgressInvokeNever,
            SDDL_REVISION_1, TREE_SEC_INFO_RESET, TreeSetNamedSecurityInfoW,
        };
        use windows_sys::Win32::Security::{
            GetSecurityDescriptorDacl, PROTECTED_DACL_SECURITY_INFORMATION,
        };
        if !sid.starts_with("S-1-")
            || !sid
                .bytes()
                .all(|b| b == b'S' || b == b'-' || b.is_ascii_digit())
        {
            return Err(os("user SID", 0));
        }
        let sddl: Vec<u16> = format!("D:P(A;OICI;FA;;;{sid})")
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        if unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                std::ptr::null_mut(),
            )
        } == 0
        {
            return Err(last_error(
                "ConvertStringSecurityDescriptorToSecurityDescriptorW",
            ));
        }
        let _sd = LocalBox(sd);
        let (mut present, mut defaulted) = (0, 0);
        let mut dacl: *mut ACL = std::ptr::null_mut();
        if unsafe { GetSecurityDescriptorDacl(sd, &mut present, &mut dacl, &mut defaulted) } == 0 {
            return Err(last_error("GetSecurityDescriptorDacl"));
        }
        if present == 0 || dacl.is_null() {
            return Err(os("GetSecurityDescriptorDacl", 0));
        }
        let mut path: Vec<u16> = folder.as_os_str().encode_wide().collect();
        if path.contains(&0) {
            return Err(os("TreeSetNamedSecurityInfoW", 123));
        }
        path.push(0);
        let code = unsafe {
            TreeSetNamedSecurityInfoW(
                path.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                dacl,
                std::ptr::null(),
                TREE_SEC_INFO_RESET,
                None,
                ProgressInvokeNever,
                std::ptr::null(),
            )
        };
        if code != 0 {
            return Err(os("TreeSetNamedSecurityInfoW", code));
        }
        Ok(())
    }

    pub fn program_data_folder() -> Result<std::path::PathBuf, WinSecError> {
        use windows_sys::Win32::Foundation::ERROR_INVALID_DATA;
        super::program_data_from(&stored_program_data()?, &windows_folder()?)
            .ok_or_else(|| os("reading ProgramData from the registry", ERROR_INVALID_DATA))
    }

    #[allow(unsafe_code)]
    fn stored_program_data() -> Result<String, WinSecError> {
        use windows_sys::Win32::System::Registry::{
            HKEY_LOCAL_MACHINE, RRF_NOEXPAND, RRF_RT_REG_EXPAND_SZ, RRF_RT_REG_SZ, RegGetValueW,
        };
        use windows_sys::w;
        let mut text = vec![0u16; 1024];
        let mut bytes = u32::try_from(text.len() * 2).unwrap_or(0);
        let status = unsafe {
            RegGetValueW(
                HKEY_LOCAL_MACHINE,
                w!("SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList"),
                w!("ProgramData"),
                RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ | RRF_NOEXPAND,
                std::ptr::null_mut(),
                text.as_mut_ptr().cast(),
                &mut bytes,
            )
        };
        if status != 0 {
            return Err(os("RegGetValueW", status));
        }
        Ok(until_zero(&text))
    }

    #[allow(unsafe_code)]
    fn windows_folder() -> Result<String, WinSecError> {
        use windows_sys::Win32::System::SystemInformation::GetSystemWindowsDirectoryW;
        let mut text = vec![0u16; 1024];
        let room = u32::try_from(text.len()).unwrap_or(0);
        let length = unsafe { GetSystemWindowsDirectoryW(text.as_mut_ptr(), room) };
        if length == 0 || length >= room {
            return Err(last_error("GetSystemWindowsDirectoryW"));
        }
        Ok(until_zero(&text))
    }

    fn until_zero(text: &[u16]) -> String {
        let end = text.iter().position(|c| *c == 0).unwrap_or(text.len());
        String::from_utf16_lossy(text.get(..end).unwrap_or_default())
    }

    pub fn profile_folder() -> Result<std::path::PathBuf, WinSecError> {
        known_folder(&windows_sys::Win32::UI::Shell::FOLDERID_Profile)
    }

    pub fn system_folder() -> Result<std::path::PathBuf, WinSecError> {
        known_folder(&windows_sys::Win32::UI::Shell::FOLDERID_System)
    }

    #[allow(unsafe_code)]
    pub fn link_count(path: &Path) -> Result<u32, WinSecError> {
        use std::os::windows::fs::OpenOptionsExt;
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Storage::FileSystem::{
            BY_HANDLE_FILE_INFORMATION, GetFileInformationByHandle,
        };
        let file = std::fs::OpenOptions::new()
            .access_mode(0)
            .share_mode(0x7)
            .open(path)
            .map_err(|e| WinSecError::Os {
                call: "CreateFileW",
                code: e.raw_os_error().unwrap_or(-1),
            })?;
        let mut info = BY_HANDLE_FILE_INFORMATION::default();
        if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0 {
            return Err(last_error("GetFileInformationByHandle"));
        }
        Ok(info.nNumberOfLinks)
    }

    #[allow(unsafe_code)]
    fn known_folder(id: &windows_sys::core::GUID) -> Result<std::path::PathBuf, WinSecError> {
        use std::os::windows::ffi::OsStringExt;
        use windows_sys::Win32::System::Com::CoTaskMemFree;
        use windows_sys::Win32::UI::Shell::SHGetKnownFolderPath;
        let mut text: *mut u16 = std::ptr::null_mut();
        let hr = unsafe { SHGetKnownFolderPath(id, 0, std::ptr::null_mut(), &mut text) };
        struct TaskMem(*mut u16);
        impl Drop for TaskMem {
            #[allow(unsafe_code)]
            fn drop(&mut self) {
                unsafe { CoTaskMemFree(self.0.cast()) };
            }
        }
        let owned = TaskMem(text);
        if hr < 0 || text.is_null() {
            return Err(WinSecError::Os {
                call: "SHGetKnownFolderPath",
                code: hr,
            });
        }
        let mut len = 0;
        while unsafe { *text.add(len) } != 0 {
            len += 1;
        }
        let path = std::ffi::OsString::from_wide(unsafe { std::slice::from_raw_parts(text, len) });
        drop(owned);
        Ok(path.into())
    }

    #[allow(unsafe_code)]
    pub fn file_security(path: &Path) -> Result<FileSecurity, WinSecError> {
        let mut wide: Vec<u16> = path.as_os_str().encode_wide().collect();
        if wide.contains(&0) {
            return Err(os("GetNamedSecurityInfoW", 123));
        }
        wide.push(0);
        let mut owner: PSID = std::ptr::null_mut();
        let mut dacl: *mut ACL = std::ptr::null_mut();
        let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        let status = unsafe {
            GetNamedSecurityInfoW(
                wide.as_ptr(),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                &mut owner,
                std::ptr::null_mut(),
                &mut dacl,
                std::ptr::null_mut(),
                &mut sd,
            )
        };
        if status != 0 {
            return Err(os("GetNamedSecurityInfoW", status));
        }
        let _sd = LocalBox(sd);
        if owner.is_null() || unsafe { IsValidSid(owner) } == 0 {
            return Err(os("GetNamedSecurityInfoW", 1337));
        }
        let owner = unsafe { sid_text(owner)? };
        if dacl.is_null() {
            return Ok(FileSecurity { owner, dacl: None });
        }
        let mut info = ACL_SIZE_INFORMATION::default();
        let ok = unsafe {
            GetAclInformation(
                dacl,
                (&mut info as *mut ACL_SIZE_INFORMATION).cast(),
                std::mem::size_of::<ACL_SIZE_INFORMATION>() as u32,
                AclSizeInformation,
            )
        };
        if ok == 0 {
            return Err(last_error("GetAclInformation"));
        }
        let mut entries = Vec::with_capacity(info.AceCount as usize);
        for index in 0..info.AceCount {
            let mut ace: *mut core::ffi::c_void = std::ptr::null_mut();
            if unsafe { GetAce(dacl, index, &mut ace) } == 0 || ace.is_null() {
                return Err(last_error("GetAce"));
            }
            let header: ACE_HEADER = unsafe { std::ptr::read_unaligned(ace.cast::<ACE_HEADER>()) };
            let size = usize::from(header.AceSize);
            let offset = (ace as usize).wrapping_sub(dacl as usize);
            if offset
                .checked_add(size)
                .is_none_or(|end| end > info.AclBytesInUse as usize)
            {
                return Err(os("GetAce", 1338));
            }
            let mut entry = AceEntry {
                ace_type: header.AceType,
                flags: header.AceFlags,
                mask: 0,
                sid: None,
            };
            let plain = PLAIN_SID_TYPES.contains(&header.AceType);
            if plain && size < SID_OFFSET + MIN_SID_BYTES {
                return Err(os("GetAce", 1338));
            }
            if size >= SID_OFFSET {
                entry.mask =
                    unsafe { std::ptr::read_unaligned(ace.cast::<u8>().add(4).cast::<u32>()) };
            }
            if plain {
                let sid_bytes = unsafe { ace.cast::<u8>().add(SID_OFFSET) };
                let sub_authorities = usize::from(unsafe { *sid_bytes.add(1) });
                if MIN_SID_BYTES + 4 * sub_authorities > size - SID_OFFSET {
                    return Err(os("GetAce", 1338));
                }
                let sid: PSID = sid_bytes.cast();
                let valid = unsafe { IsValidSid(sid) } != 0
                    && (unsafe { GetLengthSid(sid) } as usize) <= size - SID_OFFSET;
                if !valid {
                    return Err(os("GetAce", 1337));
                }
                entry.sid = Some(unsafe { sid_text(sid)? });
            }
            entries.push(entry);
        }
        Ok(FileSecurity {
            owner,
            dacl: Some(entries),
        })
    }
}

#[cfg(not(windows))]
mod imp {
    use super::FileSecurity;
    use crate::WinSecError;
    use std::path::Path;

    pub fn file_security(_path: &Path) -> Result<FileSecurity, WinSecError> {
        Err(WinSecError::Unsupported)
    }

    pub fn program_data_folder() -> Result<std::path::PathBuf, WinSecError> {
        Err(WinSecError::Unsupported)
    }

    #[cfg(not(unix))]
    pub fn profile_folder() -> Result<std::path::PathBuf, WinSecError> {
        Err(WinSecError::Unsupported)
    }

    #[cfg(not(unix))]
    pub fn account_name() -> Result<String, WinSecError> {
        Err(WinSecError::Unsupported)
    }

    #[cfg(unix)]
    struct Account {
        name: Vec<u8>,
        folder: Vec<u8>,
    }

    #[cfg(unix)]
    fn failed(code: i32) -> WinSecError {
        WinSecError::Os {
            call: "getpwuid_r",
            code,
        }
    }

    #[cfg(unix)]
    pub fn profile_folder() -> Result<std::path::PathBuf, WinSecError> {
        use std::os::unix::ffi::OsStringExt;
        let folder = std::ffi::OsString::from_vec(account()?.folder);
        let folder = std::path::PathBuf::from(folder);
        if folder.is_absolute() {
            Ok(folder)
        } else {
            Err(failed(libc::ENOENT))
        }
    }

    #[cfg(unix)]
    pub fn account_name() -> Result<String, WinSecError> {
        let name = String::from_utf8_lossy(&account()?.name).into_owned();
        if name.is_empty() {
            Err(failed(libc::ENOENT))
        } else {
            Ok(name)
        }
    }

    #[cfg(unix)]
    #[allow(
        unsafe_code,
        reason = "getpwuid_r fills a struct and a buffer that both live for the call, and its texts are copied out before they go"
    )]
    fn account() -> Result<Account, WinSecError> {
        const MOST_ROOM: usize = 1 << 20;
        let user = unsafe { libc::geteuid() };
        let mut room = vec![0 as libc::c_char; 4096];
        loop {
            let mut entry = std::mem::MaybeUninit::<libc::passwd>::uninit();
            let mut found: *mut libc::passwd = std::ptr::null_mut();
            let code = unsafe {
                libc::getpwuid_r(
                    user,
                    entry.as_mut_ptr(),
                    room.as_mut_ptr(),
                    room.len(),
                    &raw mut found,
                )
            };
            if code == libc::ERANGE && room.len() < MOST_ROOM {
                room.resize(room.len() * 4, 0);
                continue;
            }
            if code != 0 {
                return Err(failed(code));
            }
            if found.is_null() {
                return Err(failed(libc::ENOENT));
            }
            let copied = |text: *const libc::c_char| {
                if text.is_null() {
                    Vec::new()
                } else {
                    unsafe { std::ffi::CStr::from_ptr(text) }
                        .to_bytes()
                        .to_vec()
                }
            };
            return Ok(Account {
                name: copied(unsafe { (*found).pw_name }),
                folder: copied(unsafe { (*found).pw_dir }),
            });
        }
    }

    pub fn system_folder() -> Result<std::path::PathBuf, WinSecError> {
        Err(WinSecError::Unsupported)
    }

    #[cfg(unix)]
    pub fn link_count(path: &Path) -> Result<u32, WinSecError> {
        use std::os::unix::fs::MetadataExt;
        std::fs::metadata(path)
            .map(|meta| u32::try_from(meta.nlink()).unwrap_or(u32::MAX))
            .map_err(|e| WinSecError::Os {
                call: "stat",
                code: e.raw_os_error().unwrap_or(-1),
            })
    }

    #[cfg(not(unix))]
    pub fn link_count(_path: &Path) -> Result<u32, WinSecError> {
        Err(WinSecError::Unsupported)
    }

    #[cfg(unix)]
    pub fn restrict_to_owner(folder: &Path, _user: &str) -> Result<(), WinSecError> {
        crate::make_folder_private(folder).map_err(|e| match e {
            crate::PrivateError::Refused(why) => WinSecError::NotOnlyMine { why },
            crate::PrivateError::Io(e) => WinSecError::Os {
                call: "making the folder private",
                code: e.raw_os_error().unwrap_or(-1),
            },
        })
    }

    #[cfg(not(unix))]
    pub fn restrict_to_owner(_folder: &Path, _sid: &str) -> Result<(), WinSecError> {
        Err(WinSecError::Unsupported)
    }
}

#[cfg(all(test, unix))]
mod unix_tests {
    #[test]
    fn plat_5_the_user_folder_comes_from_the_system_and_not_from_the_environment() {
        let folder = super::profile_folder().unwrap();
        assert!(folder.is_absolute() && folder.is_dir(), "{folder:?}");
        assert_eq!(std::env::var_os("HOME").unwrap(), folder.as_os_str());
        let exe = std::env::current_exe().unwrap();
        let moved = std::process::Command::new(exe)
            .args(["--exact", "acl::unix_tests::helper_prints_the_user_folder"])
            .args(["--nocapture", "--include-ignored"])
            .env("HOME", "/tmp/another-home")
            .output()
            .unwrap();
        let said = String::from_utf8_lossy(&moved.stdout);
        assert!(
            said.contains(&format!("folder={}\n", folder.display())),
            "{said}"
        );
    }

    #[test]
    fn plat_5_a_private_folder_is_closed_to_everyone_else_off_windows() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let base = std::env::temp_dir().join(format!("arkguard-private-{}", std::process::id()));
        let folder = base.join("mine");
        std::fs::create_dir_all(&folder).unwrap();
        std::fs::set_permissions(&folder, std::fs::Permissions::from_mode(0o777)).unwrap();
        super::restrict_to_owner(&folder).unwrap();
        let mode = std::fs::metadata(&folder).unwrap().permissions().mode();
        assert_eq!(mode & 0o7777, 0o700);
        symlink("mine", base.join("link")).unwrap();
        std::fs::write(base.join("file"), "x").unwrap();
        for not_a_folder in ["link", "file", "missing"] {
            assert!(
                super::restrict_to_owner(&base.join(not_a_folder)).is_err(),
                "{not_a_folder}"
            );
        }
        assert!(super::restrict_to_owner(std::path::Path::new("/usr")).is_err());
        std::fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    #[ignore = "started by the test above with another HOME"]
    fn helper_prints_the_user_folder() {
        println!("folder={}", super::profile_folder().unwrap().display());
    }

    #[test]
    fn plat_1_the_account_name_comes_from_the_system_off_windows() {
        let asked = std::process::Command::new("id")
            .arg("-un")
            .output()
            .unwrap();
        assert!(asked.status.success());
        assert_eq!(
            super::account_name().unwrap(),
            String::from_utf8(asked.stdout).unwrap().trim_end()
        );
    }

    #[test]
    fn plat_5_the_names_of_a_file_are_counted_off_windows() {
        let dir = std::env::temp_dir().join(format!("arkguard-links-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("one"), "x").unwrap();
        let before = super::link_count(&dir.join("one"));
        std::fs::hard_link(dir.join("one"), dir.join("two")).unwrap();
        let after = super::link_count(&dir.join("two"));
        let missing = super::link_count(&dir.join("not-there"));
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!((before, after), (Ok(1), Ok(2)));
        assert!(missing.is_err());
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    #[cfg(windows)]
    #[test]
    fn vlt_5_a_folder_name_cut_short_by_a_zero_changes_no_permissions() {
        let dir = std::env::temp_dir().join(format!("arkguard-acl-zero-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let before = file_security(&dir).unwrap();
        let cut = std::path::PathBuf::from(format!("{}\0more", dir.display()));
        assert!(restrict_to_owner(&cut).is_err());
        assert_eq!(file_security(&dir).unwrap(), before);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn vlt_5_the_vault_folder_is_for_its_owner_only() {
        let dir = std::env::temp_dir().join(format!("arkguard-acl-owner-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("old")).unwrap();
        std::fs::write(dir.join("old").join("f.txt"), "x").unwrap();
        let granted = std::process::Command::new("icacls")
            .arg(dir.join("old"))
            .args(["/grant", "*S-1-1-0:(OI)(CI)(R)"])
            .output()
            .unwrap();
        assert!(granted.status.success(), "icacls failed");
        let before = file_security(&dir).unwrap().dacl.unwrap();
        assert!(
            before.iter().any(|a| a.sid.as_deref() == Some("S-1-5-18")),
            "{before:?}"
        );
        restrict_to_owner(&dir).unwrap();
        std::fs::write(dir.join("new.txt"), "x").unwrap();
        let me = crate::pipe::user_sid().unwrap();
        for path in [
            dir.clone(),
            dir.join("old"),
            dir.join("old").join("f.txt"),
            dir.join("new.txt"),
        ] {
            let dacl = file_security(&path).unwrap().dacl.unwrap();
            let allowed: Vec<_> = dacl
                .iter()
                .filter(|a| a.ace_type == 0 && a.flags & 8 == 0)
                .map(|a| a.sid.clone().unwrap())
                .collect();
            assert_eq!(
                allowed,
                std::slice::from_ref(&me),
                "{}: {dacl:?}",
                path.display()
            );
        }
        std::fs::remove_dir_all(&dir).unwrap();
        assert!(imp::restrict_to_owner(&std::env::temp_dir(), "S-1-5-21)(A;;FA;;;WD").is_err());
    }

    #[cfg(windows)]
    #[test]
    fn agp_11_a_new_file_in_the_temp_folder_is_owned_by_the_current_user() {
        let file =
            std::env::temp_dir().join(format!("arkguard-acl-test-{}.txt", std::process::id()));
        std::fs::write(&file, "x").unwrap();
        let sec = file_security(&file);
        std::fs::remove_file(&file).unwrap();
        let sec = sec.unwrap();
        assert!(sec.owner.starts_with("S-1-5-"), "{sec:?}");
        let dacl = sec.dacl.unwrap();
        assert!(!dacl.is_empty());
        assert!(
            dacl.iter()
                .any(|a| a.ace_type == 0 && a.mask != 0 && a.sid.is_some()),
            "{dacl:?}"
        );
    }

    #[cfg(windows)]
    #[test]
    fn agp_11_a_system_file_is_owned_by_trusted_installer_or_administrators() {
        let sec = file_security(Path::new("C:\\Windows\\System32\\kernel32.dll")).unwrap();
        assert!(
            sec.owner == "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"
                || sec.owner == "S-1-5-32-544",
            "{}",
            sec.owner
        );
    }

    #[cfg(windows)]
    #[test]
    fn agp_11_program_data_comes_from_windows_not_from_the_variable() {
        let folder = program_data_folder().unwrap();
        assert!(
            folder.is_absolute() && folder.is_dir(),
            "{}",
            folder.display()
        );
        assert!(
            folder
                .to_string_lossy()
                .eq_ignore_ascii_case("C:\\ProgramData"),
            "{}",
            folder.display()
        );
    }

    #[cfg(windows)]
    #[test]
    fn agp_11_no_variable_of_the_program_moves_the_program_data_folder() {
        let base = std::env::temp_dir().join(format!("arkguard-drive-{}", std::process::id()));
        std::fs::create_dir_all(base.join("ProgramData")).unwrap();
        let real = format!("folder={}", program_data_folder().unwrap().display());
        let elsewhere = base.display().to_string();
        for drive in [Some(elsewhere.as_str()), Some("Q:"), None] {
            let mut child = std::process::Command::new(std::env::current_exe().unwrap());
            child.args([
                "--exact",
                "--ignored",
                "--nocapture",
                "acl::tests::helper_prints_the_program_data_folder",
            ]);
            for name in ["ProgramData", "ALLUSERSPROFILE", "windir", "SystemRoot"] {
                child.env(name, &elsewhere);
            }
            match drive {
                Some(drive) => child.env("SystemDrive", drive),
                None => child.env_remove("SystemDrive"),
            };
            let out = child.output().unwrap();
            let said = String::from_utf8_lossy(&out.stdout).into_owned();
            let whole = said.lines().any(|line| line.trim_end().ends_with(&real));
            assert!(whole, "{drive:?}: {said}");
        }
        std::fs::remove_dir_all(&base).unwrap();
    }

    #[cfg(windows)]
    #[test]
    #[ignore = "started by the test above with other variables"]
    fn helper_prints_the_program_data_folder() {
        match program_data_folder() {
            Ok(folder) => println!("folder={}", folder.display()),
            Err(e) => println!("failed: {e}"),
        }
    }

    #[test]
    fn agp_11_only_the_drive_of_windows_stands_in_for_the_variable() {
        let read = |stored: &str| super::program_data_from(stored, "E:\\Windows");
        for (stored, folder) in [
            ("%SystemDrive%\\ProgramData", "E:\\ProgramData"),
            ("%SYSTEMDRIVE%\\Shared\\Data", "E:\\Shared\\Data"),
            ("D:\\ProgramData", "D:\\ProgramData"),
        ] {
            assert_eq!(read(stored), Some(folder.into()), "{stored}");
        }
        for stored in [
            "",
            "ProgramData",
            "%SystemDrive%",
            "%SystemDrive%ProgramData",
            "%SystemDrive%\\..\\x",
            "%OTHER%\\ProgramData",
            "%SystemDrive%\\%OTHER%",
            "\\\\server\\share",
            "D:/ProgramData",
        ] {
            assert_eq!(read(stored), None, "{stored}");
        }
        assert_eq!(
            super::program_data_from("%SystemDrive%\\ProgramData", "\\\\server\\Windows"),
            None
        );
    }

    #[cfg(windows)]
    #[test]
    fn agp_10_hard_links_are_counted() {
        let dir = std::env::temp_dir().join(format!("arkguard-links-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let first = dir.join("a.txt");
        std::fs::write(&first, "x").unwrap();
        let one = link_count(&first);
        std::fs::hard_link(&first, dir.join("b.txt")).unwrap();
        let two = link_count(&first);
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!((one.unwrap(), two.unwrap()), (1, 2));
    }

    #[cfg(windows)]
    #[test]
    fn agp_11_the_profile_folder_comes_from_windows() {
        let folder = profile_folder().unwrap();
        assert!(
            folder.is_absolute() && folder.is_dir(),
            "{}",
            folder.display()
        );
        let env = std::env::var_os("USERPROFILE").unwrap();
        assert!(
            folder.as_os_str().eq_ignore_ascii_case(&env),
            "{} vs {:?}",
            folder.display(),
            env
        );
    }

    #[cfg(windows)]
    #[test]
    fn agp_11_a_missing_file_is_an_error_with_the_windows_code() {
        let err = file_security(Path::new("C:\\no\\such\\file.txt")).unwrap_err();
        assert!(
            matches!(
                err,
                WinSecError::Os {
                    call: "GetNamedSecurityInfoW",
                    code: 2 | 3
                }
            ),
            "{err:?}"
        );
    }
}
