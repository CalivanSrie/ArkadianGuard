use crate::WinSecError;

pub const MAX_CLIPBOARD_TEXT_BYTES: usize = 64 * 1024 * 1024;

pub const PRIVATE_CLIPBOARD_FORMATS: [&str; 4] = [
    "ExcludeClipboardContentFromMonitorProcessing",
    "CanIncludeInClipboardHistory",
    "CanUploadToCloudClipboard",
    "Clipboard Viewer Ignore",
];

pub fn copy_text_private(text: &str) -> Result<(), WinSecError> {
    let wide = clipboard_utf16(text)?;
    imp::copy(&wide)
}

fn clipboard_utf16(text: &str) -> Result<Vec<u16>, WinSecError> {
    if text.len() > MAX_CLIPBOARD_TEXT_BYTES {
        return Err(WinSecError::ClipboardText {
            reason: format!(
                "text is {} bytes, over the limit of {MAX_CLIPBOARD_TEXT_BYTES}",
                text.len()
            ),
        });
    }
    if text.contains('\0') {
        return Err(WinSecError::ClipboardText {
            reason:
                "the text contains a NUL character (the pasting program would cut the text there)"
                    .to_owned(),
        });
    }
    let mut wide: Vec<u16> = text.encode_utf16().collect();
    wide.push(0);
    Ok(wide)
}

#[cfg(windows)]
mod imp {
    use super::PRIVATE_CLIPBOARD_FORMATS;
    use crate::WinSecError;
    use std::time::Duration;
    use windows_sys::Win32::Foundation::{GlobalFree, HGLOBAL, HWND};
    use windows_sys::Win32::System::DataExchange::{
        CloseClipboard, EmptyClipboard, OpenClipboard, RegisterClipboardFormatW, SetClipboardData,
    };
    use windows_sys::Win32::System::Memory::{
        GMEM_MOVEABLE, GlobalAlloc, GlobalLock, GlobalUnlock,
    };
    use windows_sys::Win32::System::Ole::CF_UNICODETEXT;
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        CreateWindowExW, DestroyWindow, HWND_MESSAGE,
    };

    const OPEN_ATTEMPTS: u32 = 10;
    const OPEN_WAIT: Duration = Duration::from_millis(20);

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(Some(0)).collect()
    }

    fn last_code() -> i32 {
        std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
    }

    fn os_error(call: &'static str) -> WinSecError {
        WinSecError::Os {
            call,
            code: last_code(),
        }
    }

    struct OwnerWindow(HWND);

    impl OwnerWindow {
        #[allow(unsafe_code)]
        fn create() -> Result<OwnerWindow, WinSecError> {
            let class = wide("STATIC");
            let hwnd = unsafe {
                CreateWindowExW(
                    0,
                    class.as_ptr(),
                    std::ptr::null(),
                    0,
                    0,
                    0,
                    0,
                    0,
                    HWND_MESSAGE,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null(),
                )
            };
            if hwnd.is_null() {
                return Err(os_error("CreateWindowExW"));
            }
            Ok(OwnerWindow(hwnd))
        }
    }

    impl Drop for OwnerWindow {
        #[allow(unsafe_code)]
        fn drop(&mut self) {
            unsafe { DestroyWindow(self.0) };
        }
    }

    struct OpenedClipboard {
        open: bool,
    }

    impl OpenedClipboard {
        #[allow(unsafe_code)]
        fn open(owner: &OwnerWindow) -> Result<OpenedClipboard, WinSecError> {
            for attempt in 0..OPEN_ATTEMPTS {
                if unsafe { OpenClipboard(owner.0) } != 0 {
                    return Ok(OpenedClipboard { open: true });
                }
                if attempt + 1 < OPEN_ATTEMPTS {
                    std::thread::sleep(OPEN_WAIT);
                }
            }
            Err(WinSecError::ClipboardBusy)
        }

        #[allow(unsafe_code)]
        fn close(mut self) -> Result<(), WinSecError> {
            self.open = false;
            if unsafe { CloseClipboard() } == 0 {
                return Err(os_error("CloseClipboard"));
            }
            Ok(())
        }
    }

    impl Drop for OpenedClipboard {
        #[allow(unsafe_code)]
        fn drop(&mut self) {
            if self.open {
                unsafe { CloseClipboard() };
            }
        }
    }

    #[allow(unsafe_code)]
    fn global_copy(bytes: &[u8]) -> Result<HGLOBAL, WinSecError> {
        let mem = unsafe { GlobalAlloc(GMEM_MOVEABLE, bytes.len()) };
        if mem.is_null() {
            return Err(os_error("GlobalAlloc"));
        }
        let target = unsafe { GlobalLock(mem) };
        if target.is_null() {
            let e = os_error("GlobalLock");
            unsafe { GlobalFree(mem) };
            return Err(e);
        }
        unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), target.cast::<u8>(), bytes.len()) };
        unsafe { GlobalUnlock(mem) };
        Ok(mem)
    }

    #[allow(unsafe_code)]
    fn put(format: u32, bytes: &[u8], call: &'static str) -> Result<(), WinSecError> {
        let mem = global_copy(bytes)?;
        let placed = unsafe { SetClipboardData(format, mem) };
        if placed.is_null() {
            let e = os_error(call);
            unsafe { GlobalFree(mem) };
            return Err(e);
        }
        Ok(())
    }

    #[allow(unsafe_code)]
    fn register(name: &str) -> Result<u32, WinSecError> {
        let name = wide(name);
        let id = unsafe { RegisterClipboardFormatW(name.as_ptr()) };
        if id == 0 {
            return Err(os_error("RegisterClipboardFormatW"));
        }
        Ok(id)
    }

    #[allow(unsafe_code)]
    pub(super) fn copy(text_utf16: &[u16]) -> Result<(), WinSecError> {
        let formats = PRIVATE_CLIPBOARD_FORMATS
            .iter()
            .map(|name| register(name))
            .collect::<Result<Vec<u32>, WinSecError>>()?;
        let text: Vec<u8> = text_utf16.iter().flat_map(|u| u.to_ne_bytes()).collect();
        let owner = OwnerWindow::create()?;
        let clipboard = OpenedClipboard::open(&owner)?;
        if unsafe { EmptyClipboard() } == 0 {
            return Err(os_error("EmptyClipboard"));
        }
        let zero = 0u32.to_ne_bytes();
        let filled = formats
            .iter()
            .try_for_each(|&format| put(format, &zero, "SetClipboardData (no-history format)"))
            .and_then(|()| put(u32::from(CF_UNICODETEXT), &text, "SetClipboardData (text)"));
        if let Err(e) = filled {
            let cleared = unsafe { EmptyClipboard() } != 0;
            let (call, code) = match e {
                WinSecError::Os { call, code } => (call, code),
                _ => ("SetClipboardData", 0),
            };
            let _ = clipboard.close();
            return Err(WinSecError::ClipboardIncomplete {
                call,
                code,
                cleared,
            });
        }
        clipboard.close()
    }
}

#[cfg(not(windows))]
mod imp {
    use crate::WinSecError;

    pub(super) fn copy(_text_utf16: &[u16]) -> Result<(), WinSecError> {
        Err(WinSecError::ClipboardUnsupported)
    }
}

#[cfg(test)]
mod tests {
    use super::{MAX_CLIPBOARD_TEXT_BYTES, clipboard_utf16};
    use crate::WinSecError;

    #[test]
    fn dat_3_clipboard_text_is_nul_terminated_and_refuses_nul_or_huge_text() {
        assert_eq!(
            clipboard_utf16("\u{0E01} a").unwrap(),
            [0x0E01, 0x20, 0x61, 0]
        );
        assert_eq!(clipboard_utf16("").unwrap(), [0]);
        assert!(matches!(
            clipboard_utf16("before\0after"),
            Err(WinSecError::ClipboardText { .. })
        ));
        let huge = "a".repeat(MAX_CLIPBOARD_TEXT_BYTES + 1);
        assert!(matches!(
            clipboard_utf16(&huge),
            Err(WinSecError::ClipboardText { .. })
        ));
    }
}

#[cfg(all(test, windows))]
mod live_tests {
    #![allow(unsafe_code, clippy::unwrap_used, clippy::expect_used)]
    use super::{PRIVATE_CLIPBOARD_FORMATS, copy_text_private};
    use crate::WinSecError;
    use std::sync::{Mutex, MutexGuard, mpsc};
    use windows_sys::Win32::Foundation::{GENERIC_ALL, HGLOBAL};
    use windows_sys::Win32::System::DataExchange::{
        CloseClipboard, GetClipboardData, GetClipboardSequenceNumber, OpenClipboard,
        RegisterClipboardFormatW,
    };
    use windows_sys::Win32::System::Memory::{GlobalLock, GlobalSize, GlobalUnlock};
    use windows_sys::Win32::System::Ole::CF_UNICODETEXT;
    use windows_sys::Win32::System::StationsAndDesktops::{
        CloseDesktop, CloseWindowStation, CreateDesktopW, CreateWindowStationW,
        GetProcessWindowStation, GetThreadDesktop, HDESK, HWINSTA, SetProcessWindowStation,
        SetThreadDesktop,
    };
    use windows_sys::Win32::System::Threading::GetCurrentThreadId;
    use windows_sys::Win32::UI::WindowsAndMessaging::WINSTA_ALL_ACCESS;

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(Some(0)).collect()
    }

    struct Isolated {
        old_station: HWINSTA,
        old_desktop: HDESK,
        station: HWINSTA,
        desktop: HDESK,
    }

    impl Isolated {
        fn enter() -> Isolated {
            let (old_station, old_desktop) = unsafe {
                (
                    GetProcessWindowStation(),
                    GetThreadDesktop(GetCurrentThreadId()),
                )
            };
            assert!(!old_station.is_null() && !old_desktop.is_null());
            let access = u32::try_from(WINSTA_ALL_ACCESS).unwrap();
            let station =
                unsafe { CreateWindowStationW(std::ptr::null(), 0, access, std::ptr::null()) };
            assert!(
                !station.is_null(),
                "cannot create the test window station: {}",
                std::io::Error::last_os_error()
            );
            let mut isolated = Isolated {
                old_station,
                old_desktop,
                station,
                desktop: std::ptr::null_mut(),
            };
            assert_ne!(unsafe { SetProcessWindowStation(station) }, 0);
            let desk_name = wide("arkguard-test");
            isolated.desktop = unsafe {
                CreateDesktopW(
                    desk_name.as_ptr(),
                    std::ptr::null(),
                    std::ptr::null(),
                    0,
                    GENERIC_ALL,
                    std::ptr::null(),
                )
            };
            assert!(
                !isolated.desktop.is_null(),
                "cannot create the test desktop"
            );
            assert_ne!(
                unsafe { SetThreadDesktop(isolated.desktop) },
                0,
                "cannot move the thread to the test desktop"
            );
            isolated
        }
    }

    impl Drop for Isolated {
        fn drop(&mut self) {
            unsafe {
                SetThreadDesktop(self.old_desktop);
                SetProcessWindowStation(self.old_station);
                if !self.desktop.is_null() {
                    CloseDesktop(self.desktop);
                }
                CloseWindowStation(self.station);
            }
        }
    }

    fn read_format(format: u32) -> Option<Vec<u8>> {
        let mem: HGLOBAL = unsafe { GetClipboardData(format) };
        if mem.is_null() {
            return None;
        }
        unsafe {
            let size = GlobalSize(mem);
            let ptr = GlobalLock(mem).cast::<u8>();
            assert!(!ptr.is_null());
            let bytes = std::slice::from_raw_parts(ptr, size).to_vec();
            GlobalUnlock(mem);
            Some(bytes)
        }
    }

    fn read_clipboard() -> (Option<String>, Vec<Option<u32>>) {
        assert_ne!(unsafe { OpenClipboard(std::ptr::null_mut()) }, 0);
        let text = read_format(u32::from(CF_UNICODETEXT)).map(|bytes| {
            let (pairs, _) = bytes.as_chunks::<2>();
            let units: Vec<u16> = pairs
                .iter()
                .map(|&pair| u16::from_ne_bytes(pair))
                .take_while(|&u| u != 0)
                .collect();
            String::from_utf16(&units).unwrap()
        });
        let values = PRIVATE_CLIPBOARD_FORMATS
            .iter()
            .map(|name| {
                let wide_name = wide(name);
                let id = unsafe { RegisterClipboardFormatW(wide_name.as_ptr()) };
                read_format(id).map(|v| {
                    assert!(v.len() >= 4, "{name} is shorter than a DWORD");
                    u32::from_ne_bytes([v[0], v[1], v[2], v[3]])
                })
            })
            .collect();
        assert_ne!(unsafe { CloseClipboard() }, 0);
        (text, values)
    }

    fn sequence() -> u32 {
        unsafe { GetClipboardSequenceNumber() }
    }

    fn serial() -> MutexGuard<'static, ()> {
        static LIVE: Mutex<()> = Mutex::new(());
        LIVE.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn assert_real_clipboard_untouched(before: u32) {
        assert_eq!(
            before,
            sequence(),
            "the real clipboard changed during the test — the isolation did not work, or another program copied at that moment (run again)"
        );
    }

    #[test]
    fn dat_3_private_copy_sets_text_and_no_history_formats_on_an_isolated_clipboard() {
        let _serial = serial();
        let real_before = sequence();
        let text = "ARKGUARD-FAKE context \u{0E44}\u{0E17}\u{0E22}\r\n\u{0E1A}\u{0E23}\u{0E23}\u{0E17}\u{0E31}\u{0E14} 2 😀";
        {
            let _isolated = Isolated::enter();
            copy_text_private(text).unwrap();
            let (got, values) = read_clipboard();
            assert_eq!(got.as_deref(), Some(text));
            assert_eq!(values, [Some(0); PRIVATE_CLIPBOARD_FORMATS.len()]);
        }
        assert_real_clipboard_untouched(real_before);
    }

    #[test]
    fn dat_3_busy_clipboard_is_reported_and_left_as_it_was() {
        let _serial = serial();
        let real_before = sequence();
        {
            let isolated = Isolated::enter();
            copy_text_private("ARKGUARD-FAKE first").unwrap();
            let desktop = isolated.desktop as usize;
            let (held_tx, held_rx) = mpsc::channel();
            let (release_tx, release_rx) = mpsc::channel::<()>();
            let holder = std::thread::spawn(move || {
                assert_ne!(unsafe { SetThreadDesktop(desktop as HDESK) }, 0);
                assert_ne!(unsafe { OpenClipboard(std::ptr::null_mut()) }, 0);
                held_tx.send(()).unwrap();
                release_rx.recv().unwrap();
                assert_ne!(unsafe { CloseClipboard() }, 0);
            });
            held_rx.recv().unwrap();
            let busy = copy_text_private("ARKGUARD-FAKE second");
            release_tx.send(()).unwrap();
            holder.join().unwrap();
            assert_eq!(busy, Err(WinSecError::ClipboardBusy));
            let (got, values) = read_clipboard();
            assert_eq!(
                got.as_deref(),
                Some("ARKGUARD-FAKE first"),
                "busy = the existing content must not be touched"
            );
            assert_eq!(values, [Some(0); PRIVATE_CLIPBOARD_FORMATS.len()]);
        }
        assert_real_clipboard_untouched(real_before);
    }
}
