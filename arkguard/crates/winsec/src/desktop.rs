use crate::WinSecError;

pub struct OnlyOne {
    _held: imp::Held,
}

pub fn desktop_is_visible() -> bool {
    imp::desktop_is_visible()
}

pub fn claim_only_one(name: &str) -> Result<Option<OnlyOne>, WinSecError> {
    Ok(imp::claim(name)?.map(|held| OnlyOne { _held: held }))
}

pub fn is_claimed(name: &str) -> bool {
    imp::is_claimed(name)
}

#[cfg(windows)]
mod imp {
    use crate::WinSecError;
    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS, ERROR_FILE_NOT_FOUND, HANDLE,
    };
    use windows_sys::Win32::System::StationsAndDesktops::{
        GetProcessWindowStation, GetThreadDesktop, GetUserObjectInformationW, UOI_FLAGS, UOI_IO,
        USER_OBJECT_INFORMATION_INDEX, USEROBJECTFLAGS,
    };
    use windows_sys::Win32::System::Threading::{
        CreateMutexW, GetCurrentThreadId, OpenMutexW, SYNCHRONIZATION_SYNCHRONIZE,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::WSF_VISIBLE;

    pub(super) struct Held(HANDLE);

    impl Drop for Held {
        #[allow(unsafe_code, reason = "closes the handle this type owns, once")]
        fn drop(&mut self) {
            unsafe { CloseHandle(self.0) };
        }
    }

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(Some(0)).collect()
    }

    fn last_code() -> i32 {
        std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
    }

    fn is(code: i32, expected: u32) -> bool {
        u32::try_from(code) == Ok(expected)
    }

    #[allow(
        unsafe_code,
        reason = "GetUserObjectInformationW fills a plain value of the size given; a null handle returns an error"
    )]
    fn information<T>(object: HANDLE, index: USER_OBJECT_INFORMATION_INDEX) -> Option<T> {
        let mut value: T = unsafe { std::mem::zeroed() };
        let size = u32::try_from(std::mem::size_of::<T>()).ok()?;
        let mut needed = 0u32;
        let ok = unsafe {
            GetUserObjectInformationW(
                object,
                index,
                (&raw mut value).cast(),
                size,
                &raw mut needed,
            )
        };
        (ok != 0).then_some(value)
    }

    #[allow(
        unsafe_code,
        reason = "both calls only return handles that this process already has open"
    )]
    pub(super) fn desktop_is_visible() -> bool {
        let (station, desktop) = unsafe {
            (
                GetProcessWindowStation(),
                GetThreadDesktop(GetCurrentThreadId()),
            )
        };
        if station.is_null() || desktop.is_null() {
            return false;
        }
        let shown = information::<USEROBJECTFLAGS>(station, UOI_FLAGS)
            .is_some_and(|flags| i32::try_from(flags.dwFlags).is_ok_and(|f| f & WSF_VISIBLE != 0));
        shown && information::<i32>(desktop, UOI_IO).is_some_and(|input| input != 0)
    }

    #[allow(
        unsafe_code,
        reason = "CreateMutexW reads a NUL-terminated name that lives for the call"
    )]
    pub(super) fn claim(name: &str) -> Result<Option<Held>, WinSecError> {
        let name = wide(name);
        let raw = unsafe { CreateMutexW(std::ptr::null(), 0, name.as_ptr()) };
        let code = last_code();
        if raw.is_null() {
            if is(code, ERROR_ACCESS_DENIED) {
                return Ok(None);
            }
            return Err(WinSecError::Os {
                call: "CreateMutexW",
                code,
            });
        }
        let held = Held(raw);
        Ok((!is(code, ERROR_ALREADY_EXISTS)).then_some(held))
    }

    #[allow(
        unsafe_code,
        reason = "OpenMutexW reads a NUL-terminated name that lives for the call"
    )]
    pub(super) fn is_claimed(name: &str) -> bool {
        let name = wide(name);
        let raw = unsafe { OpenMutexW(SYNCHRONIZATION_SYNCHRONIZE, 0, name.as_ptr()) };
        if raw.is_null() {
            return !is(last_code(), ERROR_FILE_NOT_FOUND);
        }
        drop(Held(raw));
        true
    }
}

#[cfg(not(windows))]
mod imp {
    use crate::WinSecError;

    pub(super) struct Held;

    pub(super) fn desktop_is_visible() -> bool {
        false
    }

    pub(super) fn claim(_name: &str) -> Result<Option<Held>, WinSecError> {
        Err(WinSecError::Unsupported)
    }

    pub(super) fn is_claimed(_name: &str) -> bool {
        false
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::{claim_only_one, desktop_is_visible, is_claimed};
    use crate::hidden::{Isolated, serial};

    #[test]
    fn cc_10_a_hidden_window_station_is_not_a_visible_desktop() {
        let _serial = serial();
        let _isolated = Isolated::enter();
        assert!(!desktop_is_visible());
    }

    #[test]
    fn cc_10_a_name_is_held_by_one_window_at_a_time() {
        let name = format!("Local\\arkguard-test-only-one-{}", std::process::id());
        assert!(!is_claimed(&name));
        let first = claim_only_one(&name).unwrap();
        assert!(first.is_some());
        assert!(is_claimed(&name));
        assert!(claim_only_one(&name).unwrap().is_none());
        assert!(is_claimed(&name));
        drop(first);
        assert!(!is_claimed(&name));
        assert!(claim_only_one(&name).unwrap().is_some());
    }
}
