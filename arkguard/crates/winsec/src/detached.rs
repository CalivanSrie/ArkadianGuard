use crate::WinSecError;
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Detached {
    pub process: u32,
    pub on_its_own: bool,
}

pub fn start_detached(program: &Path, args: &[&str]) -> Result<Detached, WinSecError> {
    imp::start_detached(program, args)
}

#[cfg(windows)]
pub(crate) fn command_line(program: &Path, args: &[&str]) -> Result<Vec<u16>, WinSecError> {
    let refused = |code| WinSecError::Os {
        call: "command line",
        code,
    };
    let program = program
        .to_str()
        .filter(|p| !p.is_empty() && !p.contains('"'))
        .ok_or_else(|| refused(1))?;
    let mut line = format!("\"{program}\"");
    for arg in args {
        line.push(' ');
        push_quoted(&mut line, arg);
    }
    if line.contains('\0') {
        return Err(refused(2));
    }
    let mut units: Vec<u16> = line.encode_utf16().collect();
    units.push(0);
    if units.len() > MAX_COMMAND_LINE {
        return Err(WinSecError::TooLarge { len: units.len() });
    }
    Ok(units)
}

#[cfg(windows)]
const MAX_COMMAND_LINE: usize = 32_767;

#[cfg(windows)]
fn push_quoted(line: &mut String, arg: &str) {
    let plain = |c: char| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ':' | '=');
    if !arg.is_empty() && arg.chars().all(plain) {
        line.push_str(arg);
        return;
    }
    line.push('"');
    let mut slashes = 0usize;
    for c in arg.chars() {
        match c {
            '\\' => slashes += 1,
            '"' => {
                line.push_str(&"\\".repeat(slashes + 1));
                slashes = 0;
            }
            _ => slashes = 0,
        }
        line.push(c);
    }
    line.push_str(&"\\".repeat(slashes));
    line.push('"');
}

#[cfg(windows)]
mod imp {
    use super::{Detached, command_line};
    use crate::WinSecError;
    use std::os::windows::ffi::OsStrExt;
    use std::path::Path;
    use windows_sys::Win32::Foundation::{CloseHandle, ERROR_ACCESS_DENIED};
    use windows_sys::Win32::System::Threading::{
        CREATE_BREAKAWAY_FROM_JOB, CREATE_NEW_PROCESS_GROUP, CreateProcessW, DETACHED_PROCESS,
        PROCESS_INFORMATION, STARTUPINFOW,
    };

    fn wide(path: &Path) -> Vec<u16> {
        path.as_os_str().encode_wide().chain(Some(0)).collect()
    }

    pub(super) fn start_detached(program: &Path, args: &[&str]) -> Result<Detached, WinSecError> {
        let flags = DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP;
        let started = |process, on_its_own| Detached {
            process,
            on_its_own,
        };
        match create(program, args, flags | CREATE_BREAKAWAY_FROM_JOB) {
            Err(WinSecError::Os { code, .. }) if u32::try_from(code) == Ok(ERROR_ACCESS_DENIED) => {
                create(program, args, flags).map(|process| started(process, false))
            }
            other => other.map(|process| started(process, true)),
        }
    }

    #[allow(
        unsafe_code,
        reason = "CreateProcessW reads NUL-terminated buffers that live for the call, inherits no handle, and the two returned handles are closed once"
    )]
    fn create(program: &Path, args: &[&str], flags: u32) -> Result<u32, WinSecError> {
        let mut line = command_line(program, args)?;
        let name = wide(program);
        let folder = program.parent().map(wide);
        let mut info: STARTUPINFOW = unsafe { std::mem::zeroed() };
        info.cb = u32::try_from(std::mem::size_of::<STARTUPINFOW>()).map_err(|_| {
            WinSecError::TooLarge {
                len: std::mem::size_of::<STARTUPINFOW>(),
            }
        })?;
        let mut process: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
        let ok = unsafe {
            CreateProcessW(
                name.as_ptr(),
                line.as_mut_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                0,
                flags,
                std::ptr::null(),
                folder.as_ref().map_or(std::ptr::null(), |f| f.as_ptr()),
                &raw const info,
                &raw mut process,
            )
        };
        if ok == 0 {
            return Err(WinSecError::Os {
                call: "CreateProcessW",
                code: std::io::Error::last_os_error().raw_os_error().unwrap_or(0),
            });
        }
        unsafe {
            CloseHandle(process.hThread);
            CloseHandle(process.hProcess);
        }
        Ok(process.dwProcessId)
    }
}

#[cfg(not(windows))]
mod imp {
    use super::Detached;
    use crate::WinSecError;
    use std::path::Path;

    pub(super) fn start_detached(_program: &Path, _args: &[&str]) -> Result<Detached, WinSecError> {
        Err(WinSecError::Unsupported)
    }
}

#[cfg(all(test, windows))]
mod tests {
    #![allow(
        unsafe_code,
        reason = "job, handle and command line calls that play the part of Claude Code's hook process"
    )]
    #![allow(
        clippy::unwrap_used,
        reason = "a test fails loudly on any Windows error"
    )]
    use super::{MAX_COMMAND_LINE, command_line, start_detached};
    use crate::WinSecError;
    use crate::hidden::{HiddenStart, Isolated, serial};
    use std::fs::OpenOptions;
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::AsRawHandle;
    use std::path::{Path, PathBuf};
    use std::time::{Duration, Instant};
    use windows_sys::Win32::Foundation::{HANDLE_FLAG_INHERIT, LocalFree, SetHandleInformation};
    use windows_sys::Win32::System::Console::{STD_OUTPUT_HANDLE, SetStdHandle};
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_BREAKAWAY_OK,
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
        JobObjectExtendedLimitInformation, SetInformationJobObject,
    };
    use windows_sys::Win32::System::Threading::GetCurrentProcess;
    use windows_sys::Win32::UI::Shell::CommandLineToArgvW;

    const FOLDER: &str = "ARKGUARD_TEST_DETACHED_FOLDER";
    const JOB: &str = "ARKGUARD_TEST_DETACHED_JOB";
    const WAIT: Duration = Duration::from_secs(30);

    fn read_back(line: &[u16]) -> Vec<String> {
        let mut count = 0i32;
        let words = unsafe { CommandLineToArgvW(line.as_ptr(), &raw mut count) };
        assert!(!words.is_null());
        let count = usize::try_from(count).unwrap();
        let read = (0..count)
            .map(|i| unsafe {
                let word = *words.add(i);
                let len = (0..).take_while(|&n| *word.add(n) != 0).count();
                String::from_utf16(std::slice::from_raw_parts(word, len)).unwrap()
            })
            .collect();
        unsafe { LocalFree(words.cast()) };
        read
    }

    #[test]
    fn cc_10_every_argument_reaches_the_window_program_as_one_word() {
        let program = Path::new(r"C:\Program Files\a b\arkguard.exe");
        let args = [
            "setup",
            "--workspace",
            r"D:\my work\",
            r#"a "quoted" b"#,
            r#"end\\""#,
            r"back\\slash \\ x\",
            "",
            "tab\there",
            "&|<>^%PATH%;$(x)`",
            "\u{0E07}\u{0E32}\u{0E19}",
            "--agent",
            "claude-code",
        ];
        let line = command_line(program, &args).unwrap();
        let mut expected = vec![program.to_str().unwrap().to_owned()];
        expected.extend(args.iter().map(|a| (*a).to_owned()));
        assert_eq!(read_back(&line), expected);
        assert!(command_line(program, &["a\0b"]).is_err());
        assert!(command_line(Path::new("a\"b.exe"), &["x"]).is_err());
        assert!(command_line(Path::new(""), &["x"]).is_err());
        let long = "a".repeat(MAX_COMMAND_LINE);
        assert!(matches!(
            command_line(program, &[&long]),
            Err(WinSecError::TooLarge { .. })
        ));
    }

    #[test]
    fn cc_10_a_program_that_is_not_there_is_an_error() {
        let missing = std::env::temp_dir().join("arkguard-no-such-program-51c.exe");
        assert!(matches!(
            start_detached(&missing, &["setup"]),
            Err(WinSecError::Os {
                call: "CreateProcessW",
                ..
            })
        ));
    }

    fn folder_from_test() -> Option<PathBuf> {
        std::env::var_os(FOLDER).map(PathBuf::from)
    }

    fn wait_for(path: &Path) -> bool {
        let until = Instant::now() + WAIT;
        while Instant::now() < until {
            if path.exists() {
                return true;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        false
    }

    #[test]
    fn helper_plays_the_hook() {
        let Some(folder) = folder_from_test() else {
            return;
        };
        let held = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .share_mode(0)
            .open(folder.join("held"))
            .unwrap();
        unsafe {
            assert_ne!(
                SetHandleInformation(
                    held.as_raw_handle(),
                    HANDLE_FLAG_INHERIT,
                    HANDLE_FLAG_INHERIT
                ),
                0
            );
            assert_ne!(SetStdHandle(STD_OUTPUT_HANDLE, held.as_raw_handle()), 0);
            let job = CreateJobObjectW(std::ptr::null(), std::ptr::null());
            assert!(!job.is_null());
            let mut limits: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
            limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            if std::env::var(JOB).unwrap() == "breakaway" {
                limits.BasicLimitInformation.LimitFlags |= JOB_OBJECT_LIMIT_BREAKAWAY_OK;
            }
            assert_ne!(
                SetInformationJobObject(
                    job,
                    JobObjectExtendedLimitInformation,
                    (&raw const limits).cast(),
                    u32::try_from(std::mem::size_of_val(&limits)).unwrap(),
                ),
                0
            );
            assert_ne!(AssignProcessToJobObject(job, GetCurrentProcess()), 0);
        }
        let before = Instant::now();
        let started = start_detached(
            &std::env::current_exe().unwrap(),
            &[
                "--exact",
                "detached::tests::helper_plays_the_window",
                "--nocapture",
            ],
        )
        .unwrap();
        let took = before.elapsed().as_millis().to_string();
        assert_ne!(started.process, 0);
        std::fs::write(
            folder.join("on-its-own"),
            if started.on_its_own { "yes" } else { "no" },
        )
        .unwrap();
        std::fs::write(folder.join("took"), took).unwrap();
        if std::env::var(JOB).unwrap() != "breakaway" {
            assert!(wait_for(&folder.join("started")));
        }
    }

    #[test]
    fn helper_plays_the_window() {
        let Some(folder) = folder_from_test() else {
            return;
        };
        println!("nobody reads this");
        std::fs::write(folder.join("started"), b"").unwrap();
        if wait_for(&folder.join("stop")) {
            std::fs::write(folder.join("ended"), b"").unwrap();
        }
    }

    fn play(job: &str) -> PathBuf {
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let folder = std::env::temp_dir().join(format!(
            "arkguard-detached-{}-{stamp}-{job}",
            std::process::id()
        ));
        std::fs::create_dir_all(&folder).unwrap();
        let program = std::env::current_exe().unwrap();
        let _serial = serial();
        let isolated = Isolated::enter();
        let hook = isolated.run(&HiddenStart {
            program: &program,
            args: &[
                "--exact",
                "detached::tests::helper_plays_the_hook",
                "--nocapture",
            ],
            set: &[(FOLDER, folder.to_str().unwrap()), (JOB, job)],
            unset: &[],
            folder: &folder,
            files: &folder,
            input: b"",
            count_processes: job == "closed",
        });
        assert_eq!(hook.code, 0, "{} {}", hook.out, hook.err);
        assert_eq!(hook.processes, (job == "closed").then_some(2));
        assert!(wait_for(&folder.join("started")));
        let took: u64 = std::fs::read_to_string(folder.join("took"))
            .unwrap()
            .parse()
            .unwrap();
        assert_eq!(
            std::fs::read_to_string(folder.join("on-its-own")).unwrap(),
            if job == "closed" { "no" } else { "yes" },
            "a start inside the hook's job must be told apart ({job})"
        );
        println!("starting the window took {took} ms");
        assert!(took < 3_000, "the hook waited {took} ms for the window");
        folder
    }

    #[test]
    fn cc_10_the_window_outlives_the_hook_and_holds_none_of_its_handles() {
        let folder = play("breakaway");
        let reopened = OpenOptions::new()
            .write(true)
            .share_mode(0)
            .open(folder.join("held"));
        assert!(
            reopened.is_ok(),
            "the window still holds a handle of the hook: {reopened:?}"
        );
        assert!(!folder.join("ended").exists());
        std::thread::sleep(Duration::from_millis(300));
        std::fs::write(folder.join("stop"), b"").unwrap();
        assert!(
            wait_for(&folder.join("ended")),
            "the window ended together with the hook"
        );
        drop(reopened);
        std::thread::sleep(Duration::from_millis(200));
        let _ = std::fs::remove_dir_all(&folder);
    }

    #[test]
    fn cc_10_a_job_that_keeps_its_children_still_lets_the_window_start() {
        let folder = play("closed");
        std::fs::write(folder.join("stop"), b"").unwrap();
        std::thread::sleep(Duration::from_millis(300));
        let _ = std::fs::remove_dir_all(&folder);
    }
}
