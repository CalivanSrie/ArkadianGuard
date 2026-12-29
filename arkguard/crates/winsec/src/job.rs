use crate::WinSecError;
use std::fmt;
use std::process::{Child, Command};

pub struct KillOnCloseJob {
    handle: imp::Handle,
}

#[derive(Debug)]
pub enum JobSpawnError {
    Start(std::io::Error),
    Tie(WinSecError),
}

impl fmt::Display for JobSpawnError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            JobSpawnError::Start(e) => write!(f, "{e}"),
            JobSpawnError::Tie(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for JobSpawnError {}

impl KillOnCloseJob {
    pub fn new() -> Result<KillOnCloseJob, WinSecError> {
        Ok(KillOnCloseJob {
            handle: imp::create()?,
        })
    }

    pub fn spawn(&self, command: &mut Command, flags: u32) -> Result<Child, JobSpawnError> {
        let mut child = imp::spawn_suspended(command, flags).map_err(JobSpawnError::Start)?;
        let tied = imp::assign(&self.handle, &child).and_then(|()| imp::resume(child.id()));
        if let Err(e) = tied {
            let _ = child.kill();
            let _ = child.wait();
            return Err(JobSpawnError::Tie(e));
        }
        Ok(child)
    }

    pub fn terminate(&self) -> Result<(), WinSecError> {
        imp::terminate(&self.handle)
    }
}

#[cfg(windows)]
mod imp {
    use crate::WinSecError;
    use std::os::windows::io::AsRawHandle;
    use std::os::windows::process::CommandExt;
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, TH32CS_SNAPTHREAD, THREADENTRY32, Thread32First, Thread32Next,
    };
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
        SetInformationJobObject, TerminateJobObject,
    };
    use windows_sys::Win32::System::Threading::{
        CREATE_SUSPENDED, OpenThread, ResumeThread, THREAD_SUSPEND_RESUME,
    };

    pub(super) struct Handle(HANDLE);

    #[allow(
        unsafe_code,
        reason = "a job handle may be used and closed from any thread"
    )]
    unsafe impl Send for Handle {}
    #[allow(unsafe_code, reason = "the job calls used here are thread safe")]
    unsafe impl Sync for Handle {}

    impl Drop for Handle {
        #[allow(unsafe_code, reason = "closes the handle this type owns, once")]
        fn drop(&mut self) {
            unsafe { CloseHandle(self.0) };
        }
    }

    fn last_error(call: &'static str) -> WinSecError {
        WinSecError::Os {
            call,
            code: std::io::Error::last_os_error().raw_os_error().unwrap_or(0),
        }
    }

    #[allow(unsafe_code, reason = "Win32 job object calls")]
    pub(super) fn create() -> Result<Handle, WinSecError> {
        let raw = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
        if raw.is_null() {
            return Err(last_error("CreateJobObjectW"));
        }
        let job = Handle(raw);
        let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        let size = u32::try_from(std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>())
            .map_err(|_| WinSecError::TooLarge {
                len: std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>(),
            })?;
        let ok = unsafe {
            SetInformationJobObject(
                job.0,
                JobObjectExtendedLimitInformation,
                std::ptr::from_ref(&info).cast(),
                size,
            )
        };
        if ok == 0 {
            return Err(last_error("SetInformationJobObject"));
        }
        Ok(job)
    }

    pub(super) fn spawn_suspended(
        command: &mut std::process::Command,
        flags: u32,
    ) -> std::io::Result<std::process::Child> {
        command.creation_flags(suspended(flags)).spawn()
    }

    pub(super) fn suspended(flags: u32) -> u32 {
        flags | CREATE_SUSPENDED
    }

    #[allow(unsafe_code, reason = "Win32 job object call on a live child handle")]
    pub(super) fn assign(job: &Handle, child: &std::process::Child) -> Result<(), WinSecError> {
        let ok = unsafe { AssignProcessToJobObject(job.0, child.as_raw_handle()) };
        if ok == 0 {
            return Err(last_error("AssignProcessToJobObject"));
        }
        Ok(())
    }

    #[allow(
        unsafe_code,
        reason = "Win32 thread list and resume calls for a child this process started suspended"
    )]
    pub(super) fn resume(pid: u32) -> Result<(), WinSecError> {
        let raw = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0) };
        if raw == INVALID_HANDLE_VALUE || raw.is_null() {
            return Err(last_error("CreateToolhelp32Snapshot"));
        }
        let snapshot = Handle(raw);
        let mut entry: THREADENTRY32 = unsafe { std::mem::zeroed() };
        entry.dwSize = u32::try_from(std::mem::size_of::<THREADENTRY32>()).map_err(|_| {
            WinSecError::TooLarge {
                len: std::mem::size_of::<THREADENTRY32>(),
            }
        })?;
        let mut resumed = 0usize;
        let mut more = unsafe { Thread32First(snapshot.0, &raw mut entry) };
        while more != 0 {
            if entry.th32OwnerProcessID == pid {
                let thread = unsafe { OpenThread(THREAD_SUSPEND_RESUME, 0, entry.th32ThreadID) };
                if thread.is_null() {
                    return Err(last_error("OpenThread"));
                }
                let thread = Handle(thread);
                if unsafe { ResumeThread(thread.0) } == u32::MAX {
                    return Err(last_error("ResumeThread"));
                }
                resumed += 1;
            }
            more = unsafe { Thread32Next(snapshot.0, &raw mut entry) };
        }
        if resumed == 0 {
            return Err(WinSecError::Os {
                call: "ResumeThread",
                code: 0,
            });
        }
        Ok(())
    }

    #[allow(
        unsafe_code,
        reason = "Win32 job object call on the handle this type owns"
    )]
    pub(super) fn terminate(job: &Handle) -> Result<(), WinSecError> {
        let ok = unsafe { TerminateJobObject(job.0, 1) };
        if ok == 0 {
            return Err(last_error("TerminateJobObject"));
        }
        Ok(())
    }
}

#[cfg(not(windows))]
mod imp {
    use crate::WinSecError;

    pub(super) struct Handle;

    pub(super) fn create() -> Result<Handle, WinSecError> {
        Err(WinSecError::Unsupported)
    }

    pub(super) fn spawn_suspended(
        _command: &mut std::process::Command,
        _flags: u32,
    ) -> std::io::Result<std::process::Child> {
        Err(std::io::Error::from(std::io::ErrorKind::Unsupported))
    }

    pub(super) fn assign(_job: &Handle, _child: &std::process::Child) -> Result<(), WinSecError> {
        Err(WinSecError::Unsupported)
    }

    pub(super) fn resume(_pid: u32) -> Result<(), WinSecError> {
        Err(WinSecError::Unsupported)
    }

    pub(super) fn terminate(_job: &Handle) -> Result<(), WinSecError> {
        Err(WinSecError::Unsupported)
    }
}

#[cfg(all(test, windows))]
#[allow(
    clippy::unwrap_used,
    reason = "a test fails loudly on any Windows error"
)]
mod tests {
    use super::KillOnCloseJob;
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    const NO_WINDOW: u32 = 0x0800_0000;

    fn powershell() -> std::path::PathBuf {
        crate::system_folder()
            .unwrap()
            .join("WindowsPowerShell\\v1.0\\powershell.exe")
    }

    fn command(script: &str) -> Command {
        let mut c = Command::new(powershell());
        c.args(["-NoProfile", "-NonInteractive", "-Command", script])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        c
    }

    fn sleeper() -> std::process::Child {
        use std::os::windows::process::CommandExt;
        command("Start-Sleep -Seconds 60")
            .creation_flags(NO_WINDOW)
            .spawn()
            .unwrap()
    }

    fn ended_within(child: &mut std::process::Child, limit: Duration) -> bool {
        let deadline = Instant::now() + limit;
        while Instant::now() < deadline {
            if child.try_wait().unwrap().is_some() {
                return true;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        false
    }

    fn pid_alive(pid: u32) -> bool {
        use std::os::windows::process::CommandExt;
        let out = command(&format!(
            "if (Get-Process -Id {pid} -ErrorAction SilentlyContinue) {{ 'yes' }} else {{ 'no' }}"
        ))
        .stdout(Stdio::piped())
        .creation_flags(NO_WINDOW)
        .output()
        .unwrap();
        String::from_utf8_lossy(&out.stdout).trim() == "yes"
    }

    fn grandchild(job: &KillOnCloseJob, pid_file: &std::path::Path) -> (std::process::Child, u32) {
        let script = format!(
            "$p = Start-Process -FilePath '{}' -ArgumentList '-NoProfile','-NonInteractive','-Command','Start-Sleep -Seconds 60' -WindowStyle Hidden -PassThru; Set-Content -LiteralPath '{}' -Value $p.Id; Start-Sleep -Seconds 60",
            powershell().display(),
            pid_file.display()
        );
        let mut child = job.spawn(&mut command(&script), NO_WINDOW).unwrap();
        let deadline = Instant::now() + Duration::from_secs(20);
        while Instant::now() < deadline {
            if let Ok(text) = std::fs::read_to_string(pid_file)
                && let Ok(pid) = text.trim().parse::<u32>()
            {
                return (child, pid);
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        let _ = child.kill();
        let _ = child.wait();
        panic!("the grandchild did not start");
    }

    #[test]
    fn ide_6_a_child_in_the_job_ends_when_the_job_is_closed() {
        let job = KillOnCloseJob::new().unwrap();
        let mut child = job
            .spawn(&mut command("Start-Sleep -Seconds 60"), NO_WINDOW)
            .unwrap();
        assert!(!ended_within(&mut child, Duration::from_millis(300)));
        drop(job);
        assert!(ended_within(&mut child, Duration::from_secs(10)));
    }

    #[test]
    fn ide_6_a_child_outside_the_job_is_not_touched_when_the_job_is_closed() {
        let job = KillOnCloseJob::new().unwrap();
        let mut child = sleeper();
        drop(job);
        let ended = ended_within(&mut child, Duration::from_millis(800));
        let _ = child.kill();
        let _ = child.wait();
        assert!(!ended);
    }

    #[test]
    fn ide_6_a_child_started_in_the_job_runs_after_it_is_tied() {
        let job = KillOnCloseJob::new().unwrap();
        let mut child = job.spawn(&mut command("exit 7"), NO_WINDOW).unwrap();
        assert!(ended_within(&mut child, Duration::from_secs(20)));
        assert_eq!(child.wait().unwrap().code(), Some(7));
    }

    #[test]
    fn ide_6_terminating_the_job_ends_the_grandchildren_too() {
        let dir = tempfile_dir();
        let job = KillOnCloseJob::new().unwrap();
        let (mut child, pid) = grandchild(&job, &dir.join("pid.txt"));
        assert!(pid_alive(pid));
        job.terminate().unwrap();
        assert!(ended_within(&mut child, Duration::from_secs(10)));
        let deadline = Instant::now() + Duration::from_secs(10);
        while pid_alive(pid) {
            assert!(Instant::now() < deadline, "the grandchild outlived the job");
            std::thread::sleep(Duration::from_millis(200));
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    const ABOVE_NORMAL: u32 = 0x0000_8000;

    fn priority_exit(job: &KillOnCloseJob, flags: u32) -> Option<i32> {
        let mut child = job
            .spawn(
                &mut command(
                    "exit ([int]((Get-Process -Id $PID).PriorityClass -eq 'AboveNormal') + 10)",
                ),
                flags,
            )
            .unwrap();
        assert!(ended_within(&mut child, Duration::from_secs(20)));
        child.wait().unwrap().code()
    }

    #[test]
    fn ide_6_the_callers_creation_flags_are_kept_with_the_suspended_start() {
        let job = KillOnCloseJob::new().unwrap();
        assert_eq!(priority_exit(&job, NO_WINDOW | ABOVE_NORMAL), Some(11));
        assert_eq!(priority_exit(&job, NO_WINDOW), Some(10));
        let flags = super::imp::suspended(NO_WINDOW | ABOVE_NORMAL);
        assert_eq!(flags & (NO_WINDOW | ABOVE_NORMAL), NO_WINDOW | ABOVE_NORMAL);
        assert_eq!(flags & 0x0000_0004, 0x0000_0004);
    }

    #[test]
    fn ide_6_a_program_that_cannot_start_returns_the_start_error() {
        let job = KillOnCloseJob::new().unwrap();
        let missing = std::env::temp_dir().join("arkguard-no-such-program-7f3a.exe");
        let result = job.spawn(&mut Command::new(missing), NO_WINDOW);
        assert!(matches!(result, Err(super::JobSpawnError::Start(_))));
    }

    fn tempfile_dir() -> std::path::PathBuf {
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir =
            std::env::temp_dir().join(format!("arkguard-job-test-{}-{stamp}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }
}
