#![allow(
    unsafe_code,
    reason = "Win32 window station, desktop and process calls for tests, checked at every step"
)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test support: a test fails loudly on any Windows error"
)]

use crate::detached::command_line;
use std::fs::File;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::AsRawHandle;
use std::path::Path;
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::{
    CloseHandle, GENERIC_ALL, HANDLE, HANDLE_FLAG_INHERIT, HWND, SetHandleInformation,
    WAIT_OBJECT_0,
};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JOBOBJECT_BASIC_ACCOUNTING_INFORMATION,
    JobObjectBasicAccountingInformation, QueryInformationJobObject,
};
use windows_sys::Win32::System::StationsAndDesktops::{
    CloseDesktop, CloseWindowStation, CreateDesktopW, CreateWindowStationW,
    GetProcessWindowStation, GetThreadDesktop, GetUserObjectInformationW, HDESK, HWINSTA,
    SetProcessWindowStation, SetThreadDesktop, UOI_NAME,
};
use windows_sys::Win32::System::Threading::{
    CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT, CreateProcessW, DETACHED_PROCESS,
    GetCurrentThreadId, GetExitCodeProcess, PROCESS_INFORMATION, ResumeThread,
    STARTF_USESHOWWINDOW, STARTF_USESTDHANDLES, STARTUPINFOW, TerminateProcess,
    WaitForSingleObject,
};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::IsWindowEnabled;
use windows_sys::Win32::UI::WindowsAndMessaging::{
    BM_CLICK, FindWindowExW, FindWindowW, GWL_STYLE, GetWindowLongPtrW, IsWindow, PostMessageW,
    SB_BOTTOM, SW_HIDE, SendMessageW, WINSTA_ALL_ACCESS, WM_CLOSE, WM_VSCROLL, WS_VISIBLE,
};

const RUN_LIMIT: Duration = Duration::from_secs(90);
const WINDOW_LIMIT: Duration = Duration::from_secs(20);
const DOUBLE_CLICK: Duration = Duration::from_millis(700);

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

pub fn serial() -> MutexGuard<'static, ()> {
    static LIVE: Mutex<()> = Mutex::new(());
    LIVE.lock().unwrap_or_else(|e| e.into_inner())
}

pub struct Isolated {
    old_station: HWINSTA,
    old_desktop: HDESK,
    station: HWINSTA,
    desktop: HDESK,
    name: String,
}

pub struct HiddenRun {
    pub code: u32,
    pub out: String,
    pub err: String,
    pub processes: Option<u32>,
}

pub struct HiddenStart<'a> {
    pub program: &'a Path,
    pub args: &'a [&'a str],
    pub set: &'a [(&'a str, &'a str)],
    pub unset: &'a [&'a str],
    pub folder: &'a Path,
    pub files: &'a Path,
    pub input: &'a [u8],
    pub count_processes: bool,
}

fn object_name(object: HANDLE) -> String {
    let mut name = [0u16; 256];
    let mut needed = 0u32;
    let ok = unsafe {
        GetUserObjectInformationW(
            object,
            UOI_NAME,
            name.as_mut_ptr().cast(),
            u32::try_from(std::mem::size_of_val(&name)).unwrap(),
            &raw mut needed,
        )
    };
    assert_ne!(ok, 0, "cannot read the name of a test window station");
    let end = name.iter().position(|&u| u == 0).unwrap_or(name.len());
    String::from_utf16(&name[..end]).unwrap()
}

impl Isolated {
    pub fn enter() -> Isolated {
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
            name: String::new(),
        };
        assert_ne!(unsafe { SetProcessWindowStation(station) }, 0);
        let desktop = format!("arkguard-test-{}", std::process::id());
        let desk_name = wide(&desktop);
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
        isolated.name = format!("{}\\{desktop}", object_name(station));
        assert!(
            !isolated.name.to_lowercase().starts_with("winsta0\\"),
            "{} is the visible window station",
            isolated.name
        );
        isolated
    }

    pub fn enter_drawn() -> Isolated {
        let (old_station, old_desktop) = unsafe {
            (
                GetProcessWindowStation(),
                GetThreadDesktop(GetCurrentThreadId()),
            )
        };
        assert!(!old_station.is_null() && !old_desktop.is_null());
        let name = format!("arkguard-test-drawn-{}", std::process::id());
        let desk_name = wide(&name);
        let desktop = unsafe {
            CreateDesktopW(
                desk_name.as_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                0,
                GENERIC_ALL,
                std::ptr::null(),
            )
        };
        assert!(!desktop.is_null(), "cannot create the test desktop");
        let isolated = Isolated {
            old_station,
            old_desktop,
            station: std::ptr::null_mut(),
            desktop,
            name: format!("{}\\{name}", object_name(old_station)),
        };
        assert_ne!(
            unsafe { SetThreadDesktop(desktop) },
            0,
            "cannot move the thread to the test desktop"
        );
        let now = object_name(unsafe { GetThreadDesktop(GetCurrentThreadId()) });
        assert_eq!(now, name, "the thread is not on the test desktop");
        assert!(
            !crate::desktop_is_visible(),
            "the test desktop is the one on the screen"
        );
        isolated
    }

    pub fn desktop(&self) -> usize {
        self.desktop as usize
    }

    pub fn join(desktop: usize) {
        assert_ne!(
            unsafe { SetThreadDesktop(desktop as HDESK) },
            0,
            "cannot move the thread to the test desktop"
        );
    }

    pub fn run(&self, start: &HiddenStart<'_>) -> HiddenRun {
        static RUNS: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let n = RUNS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let path = |kind: &str| start.files.join(format!("hidden-run-{n}-{kind}"));
        std::fs::write(path("in"), start.input).unwrap();
        let input = inheritable(File::open(path("in")).unwrap());
        let out = inheritable(File::create(path("out")).unwrap());
        let err = inheritable(File::create(path("err")).unwrap());
        let mut desktop = wide(&self.name);
        let mut line = command_line(start.program, start.args).unwrap();
        let program: Vec<u16> = start
            .program
            .as_os_str()
            .encode_wide()
            .chain(Some(0))
            .collect();
        let folder: Vec<u16> = start
            .folder
            .as_os_str()
            .encode_wide()
            .chain(Some(0))
            .collect();
        let environment = environment_block(start.set, start.unset);
        let mut info: STARTUPINFOW = unsafe { std::mem::zeroed() };
        info.cb = u32::try_from(std::mem::size_of::<STARTUPINFOW>()).unwrap();
        info.lpDesktop = desktop.as_mut_ptr();
        info.dwFlags = STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW;
        info.wShowWindow = u16::try_from(SW_HIDE).unwrap();
        info.hStdInput = input.as_raw_handle();
        info.hStdOutput = out.as_raw_handle();
        info.hStdError = err.as_raw_handle();
        let mut process: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
        let counter = start.count_processes.then(ProcessCounter::new);
        let suspended = if counter.is_some() {
            CREATE_SUSPENDED
        } else {
            0
        };
        let ok = unsafe {
            CreateProcessW(
                program.as_ptr(),
                line.as_mut_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                1,
                DETACHED_PROCESS | CREATE_UNICODE_ENVIRONMENT | suspended,
                environment.as_ptr().cast(),
                folder.as_ptr(),
                &raw const info,
                &raw mut process,
            )
        };
        assert_ne!(
            ok,
            0,
            "cannot start {}: {}",
            start.program.display(),
            std::io::Error::last_os_error()
        );
        drop((input, out, err));
        if let Some(counter) = &counter {
            counter.take(process.hProcess);
            assert_ne!(unsafe { ResumeThread(process.hThread) }, u32::MAX);
        }
        let limit = u32::try_from(RUN_LIMIT.as_millis()).unwrap();
        let waited = unsafe { WaitForSingleObject(process.hProcess, limit) };
        if waited != WAIT_OBJECT_0 {
            unsafe { TerminateProcess(process.hProcess, 1) };
        }
        let mut code = 0u32;
        let got = unsafe { GetExitCodeProcess(process.hProcess, &raw mut code) };
        unsafe {
            CloseHandle(process.hThread);
            CloseHandle(process.hProcess);
        }
        assert_eq!(waited, WAIT_OBJECT_0, "the program did not end in time");
        assert_ne!(got, 0);
        let text =
            |kind: &str| String::from_utf8_lossy(&std::fs::read(path(kind)).unwrap()).into_owned();
        HiddenRun {
            code,
            out: text("out"),
            err: text("err"),
            processes: counter.map(|c| c.count()),
        }
    }
}

struct ProcessCounter(HANDLE);

impl ProcessCounter {
    fn new() -> ProcessCounter {
        let job = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
        assert!(!job.is_null());
        ProcessCounter(job)
    }

    fn take(&self, process: HANDLE) {
        assert_ne!(unsafe { AssignProcessToJobObject(self.0, process) }, 0);
    }

    fn count(&self) -> u32 {
        let mut info: JOBOBJECT_BASIC_ACCOUNTING_INFORMATION = unsafe { std::mem::zeroed() };
        let ok = unsafe {
            QueryInformationJobObject(
                self.0,
                JobObjectBasicAccountingInformation,
                (&raw mut info).cast(),
                u32::try_from(std::mem::size_of_val(&info)).unwrap(),
                std::ptr::null_mut(),
            )
        };
        assert_ne!(ok, 0);
        info.TotalProcesses
    }
}

impl Drop for ProcessCounter {
    fn drop(&mut self) {
        unsafe { CloseHandle(self.0) };
    }
}

pub fn press_in_window(title: &str, button: &str) {
    let (title, button) = (wide(title), wide(button));
    let (edit, push) = (wide("EDIT"), wide("BUTTON"));
    let limit = Instant::now() + WINDOW_LIMIT;
    let wait_for = |window: HWND| {
        if Instant::now() >= limit {
            unsafe { PostMessageW(window, WM_CLOSE, 0, 0) };
            panic!("the window was not answered in time");
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let window = loop {
        let window = unsafe { FindWindowW(std::ptr::null(), title.as_ptr()) };
        let style = unsafe { GetWindowLongPtrW(window, GWL_STYLE) };
        if !window.is_null() && u32::try_from(style & 0xFFFF_FFFF).unwrap() & WS_VISIBLE != 0 {
            break window;
        }
        wait_for(window);
    };
    let part = |class: &[u16], name: *const u16| unsafe {
        FindWindowExW(window, std::ptr::null_mut(), class.as_ptr(), name)
    };
    let text = part(&edit, std::ptr::null());
    let target = part(&push, button.as_ptr());
    assert!(!text.is_null() && !target.is_null());
    let to_the_end = usize::try_from(SB_BOTTOM).unwrap();
    unsafe { PostMessageW(text, WM_VSCROLL, to_the_end, 0) };
    while unsafe { IsWindowEnabled(target) } == 0 {
        wait_for(window);
    }
    std::thread::sleep(DOUBLE_CLICK);
    unsafe { SendMessageW(target, BM_CLICK, 0, 0) };
    while unsafe { IsWindow(window) } != 0 {
        wait_for(window);
    }
}

fn inheritable(file: File) -> File {
    let ok = unsafe {
        SetHandleInformation(
            file.as_raw_handle(),
            HANDLE_FLAG_INHERIT,
            HANDLE_FLAG_INHERIT,
        )
    };
    assert_ne!(ok, 0);
    file
}

fn environment_block(set: &[(&str, &str)], unset: &[&str]) -> Vec<u16> {
    let gone = |name: &str| {
        unset.iter().any(|u| u.eq_ignore_ascii_case(name))
            || set.iter().any(|(s, _)| s.eq_ignore_ascii_case(name))
    };
    let mut all: Vec<(String, Vec<u16>)> = std::env::vars_os()
        .filter(|(name, _)| !gone(&name.to_string_lossy()))
        .map(|(name, value)| {
            let mut entry: Vec<u16> = name.encode_wide().collect();
            entry.push(u16::from(b'='));
            entry.extend(value.encode_wide());
            (name.to_string_lossy().to_uppercase(), entry)
        })
        .collect();
    all.extend(set.iter().map(|(name, value)| {
        (
            name.to_uppercase(),
            format!("{name}={value}").encode_utf16().collect(),
        )
    }));
    all.sort();
    let mut block = Vec::new();
    for (_, entry) in all {
        block.extend(entry);
        block.push(0);
    }
    block.push(0);
    block
}

impl Drop for Isolated {
    fn drop(&mut self) {
        unsafe {
            SetThreadDesktop(self.old_desktop);
            SetProcessWindowStation(self.old_station);
            if !self.desktop.is_null() {
                CloseDesktop(self.desktop);
            }
            if !self.station.is_null() {
                CloseWindowStation(self.station);
            }
        }
    }
}
