use crate::WinSecError;

pub fn limit_dll_search_to_system32() -> Result<(), WinSecError> {
    imp::limit_dll_search_to_system32()
}

#[cfg(windows)]
mod imp {
    use crate::WinSecError;
    use windows_sys::Win32::System::LibraryLoader::{
        LOAD_LIBRARY_SEARCH_SYSTEM32, SetDefaultDllDirectories,
    };

    #[allow(
        unsafe_code,
        reason = "SetDefaultDllDirectories takes a flag value only and changes the loader search of this process"
    )]
    pub fn limit_dll_search_to_system32() -> Result<(), WinSecError> {
        let ok = unsafe { SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32) };
        if ok == 0 {
            return Err(WinSecError::Os {
                call: "SetDefaultDllDirectories",
                code: std::io::Error::last_os_error().raw_os_error().unwrap_or(0),
            });
        }
        Ok(())
    }
}

#[cfg(not(windows))]
mod imp {
    use crate::WinSecError;

    pub fn limit_dll_search_to_system32() -> Result<(), WinSecError> {
        Err(WinSecError::Unsupported)
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::limit_dll_search_to_system32;
    use windows_sys::Win32::Foundation::FreeLibrary;
    use windows_sys::Win32::System::LibraryLoader::{
        LOAD_LIBRARY_SEARCH_APPLICATION_DIR, LoadLibraryExW,
    };

    const ERROR_MOD_NOT_FOUND: i32 = 126;

    fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().chain(std::iter::once(0)).collect()
    }

    struct Planted(std::path::PathBuf);

    impl Drop for Planted {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    #[allow(
        unsafe_code,
        reason = "LoadLibraryExW and FreeLibrary on a test copy of a system DLL"
    )]
    fn load(name: &str, flags: u32) -> Result<(), i32> {
        let name = wide(name);
        let module = unsafe { LoadLibraryExW(name.as_ptr(), std::ptr::null_mut(), flags) };
        if module.is_null() {
            return Err(std::io::Error::last_os_error().raw_os_error().unwrap_or(0));
        }
        unsafe { FreeLibrary(module) };
        Ok(())
    }

    #[test]
    fn sec_1_a_dll_next_to_the_program_is_not_found_by_bare_name() {
        limit_dll_search_to_system32().unwrap();
        limit_dll_search_to_system32().unwrap();
        let name = format!("arkguard-sec-1-probe-{}.dll", std::process::id());
        let app_dir = std::env::current_exe().unwrap();
        let app_dir = app_dir.parent().unwrap();
        let planted = Planted(app_dir.join(&name));
        std::fs::copy(
            crate::system_folder().unwrap().join("version.dll"),
            &planted.0,
        )
        .unwrap();
        assert_eq!(load(&name, 0), Err(ERROR_MOD_NOT_FOUND));
        assert_eq!(load(&name, LOAD_LIBRARY_SEARCH_APPLICATION_DIR), Ok(()));
        drop(planted);
    }
}
