use crate::WinSecError;
use std::fs::File;

pub fn user_sid() -> Result<String, WinSecError> {
    imp::user_sid()
}

pub fn pipe_name() -> Result<String, WinSecError> {
    Ok(format!(r"\\.\pipe\arkadianguard-{}", user_sid()?))
}

pub struct PipeServer {
    name: String,
    next: Option<imp::Instance>,
}

impl PipeServer {
    pub fn bind(name: &str) -> Result<PipeServer, WinSecError> {
        Ok(PipeServer {
            name: name.to_owned(),
            next: Some(imp::Instance::create(name, true)?),
        })
    }

    pub fn accept(&mut self) -> Result<Option<File>, WinSecError> {
        let current = match self.next.take() {
            Some(i) => i,
            None => imp::Instance::create(&self.name, false)?,
        };
        let waited = current.wait_for_client();
        self.next = Some(imp::Instance::create(&self.name, false)?);
        match waited {
            Ok(()) => current.into_verified_file(),
            Err(e) if imp::client_gone(&e) => Ok(None),
            Err(e) => Err(e),
        }
    }
}

pub fn bytes_waiting(file: &File) -> Result<u32, WinSecError> {
    imp::bytes_waiting(file)
}

pub fn connect(name: &str, tries: u32) -> Result<Option<File>, WinSecError> {
    imp::connect(name, tries)
}

#[cfg(windows)]
mod imp {
    use crate::WinSecError;
    use std::fs::File;
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_BROKEN_PIPE, ERROR_NO_DATA, ERROR_PIPE_BUSY, ERROR_PIPE_CONNECTED,
        GetLastError, HANDLE, INVALID_HANDLE_VALUE, LocalFree,
    };
    use windows_sys::Win32::Security::Authorization::{
        ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
        SDDL_REVISION_1,
    };
    use windows_sys::Win32::Security::{
        GetTokenInformation, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES, TOKEN_QUERY, TOKEN_USER,
        TokenUser,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_ACCESS_DUPLEX,
    };
    use windows_sys::Win32::System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, GetNamedPipeClientProcessId,
        GetNamedPipeServerProcessId, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS,
        PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT, PeekNamedPipe,
    };
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcess, OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION,
    };

    const SECURITY_IDENTIFICATION: u32 = 1 << 16;
    const BUFFER: u32 = 64 * 1024;

    #[allow(unsafe_code)]
    fn last_error(call: &'static str) -> WinSecError {
        let code = unsafe { GetLastError() };
        WinSecError::Os {
            call,
            code: code as i32,
        }
    }

    fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().chain(std::iter::once(0)).collect()
    }

    struct Handle(HANDLE);

    impl Drop for Handle {
        #[allow(unsafe_code)]
        fn drop(&mut self) {
            unsafe { CloseHandle(self.0) };
        }
    }

    #[allow(unsafe_code)]
    fn process_user(pid: Option<u32>) -> Result<String, WinSecError> {
        let process = match pid {
            None => None,
            Some(pid) => {
                let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
                if h.is_null() {
                    return Err(last_error("OpenProcess"));
                }
                Some(Handle(h))
            }
        };
        let target = process
            .as_ref()
            .map_or(unsafe { GetCurrentProcess() }, |h| h.0);
        let mut token: HANDLE = std::ptr::null_mut();
        if unsafe { OpenProcessToken(target, TOKEN_QUERY, &mut token) } == 0 {
            return Err(last_error("OpenProcessToken"));
        }
        let token = Handle(token);
        let mut needed = 0u32;
        unsafe { GetTokenInformation(token.0, TokenUser, std::ptr::null_mut(), 0, &mut needed) };
        if needed < std::mem::size_of::<TOKEN_USER>() as u32 || needed > 4096 {
            return Err(WinSecError::Os {
                call: "GetTokenInformation size",
                code: needed as i32,
            });
        }
        let mut buffer = vec![0u64; (needed as usize).div_ceil(8)];
        let ok = unsafe {
            GetTokenInformation(
                token.0,
                TokenUser,
                buffer.as_mut_ptr().cast(),
                needed,
                &mut needed,
            )
        };
        if ok == 0 {
            return Err(last_error("GetTokenInformation"));
        }
        let sid = unsafe { (*buffer.as_ptr().cast::<TOKEN_USER>()).User.Sid };
        let mut text: windows_sys::core::PWSTR = std::ptr::null_mut();
        if unsafe { ConvertSidToStringSidW(sid, &mut text) } == 0 {
            return Err(last_error("ConvertSidToStringSidW"));
        }
        let out = unsafe {
            let len = (0..).take_while(|&i| *text.add(i) != 0).count();
            let s = String::from_utf16_lossy(std::slice::from_raw_parts(text, len));
            LocalFree(text.cast());
            s
        };
        Ok(out)
    }

    pub fn user_sid() -> Result<String, WinSecError> {
        process_user(None)
    }

    fn same_user(pid: u32) -> Result<bool, WinSecError> {
        Ok(process_user(Some(pid))? == process_user(None)?)
    }

    pub struct Instance(Option<OwnedHandle>);

    impl Instance {
        #[allow(unsafe_code)]
        pub fn create(name: &str, first: bool) -> Result<Instance, WinSecError> {
            let me = process_user(None)?;
            let sddl = wide(&format!("D:P(A;;GA;;;{me})"));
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
            let attributes = SECURITY_ATTRIBUTES {
                nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: sd,
                bInheritHandle: 0,
            };
            let first_flag = if first {
                FILE_FLAG_FIRST_PIPE_INSTANCE
            } else {
                0
            };
            let wname = wide(name);
            let handle = unsafe {
                CreateNamedPipeW(
                    wname.as_ptr(),
                    PIPE_ACCESS_DUPLEX | first_flag,
                    PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                    PIPE_UNLIMITED_INSTANCES,
                    BUFFER,
                    BUFFER,
                    0,
                    &attributes,
                )
            };
            let error = last_error("CreateNamedPipeW");
            unsafe { LocalFree(sd) };
            if handle == INVALID_HANDLE_VALUE {
                return Err(error);
            }
            Ok(Instance(Some(unsafe {
                OwnedHandle::from_raw_handle(handle)
            })))
        }

        #[allow(unsafe_code)]
        pub fn wait_for_client(&self) -> Result<(), WinSecError> {
            let h = self.raw();
            if unsafe { ConnectNamedPipe(h, std::ptr::null_mut()) } == 0 {
                let e = last_error("ConnectNamedPipe");
                if !matches!(e, WinSecError::Os { code, .. } if code == ERROR_PIPE_CONNECTED as i32)
                {
                    return Err(e);
                }
            }
            Ok(())
        }

        fn raw(&self) -> HANDLE {
            self.0
                .as_ref()
                .map_or(std::ptr::null_mut(), |h| h.as_raw_handle())
        }

        #[allow(unsafe_code)]
        pub fn into_verified_file(mut self) -> Result<Option<File>, WinSecError> {
            let mut pid = 0u32;
            if unsafe { GetNamedPipeClientProcessId(self.raw(), &mut pid) } == 0 {
                return Ok(None);
            }
            if !same_user(pid).unwrap_or(false) {
                return Ok(None);
            }
            Ok(self.0.take().map(File::from))
        }
    }

    pub fn client_gone(e: &WinSecError) -> bool {
        matches!(e, WinSecError::Os { code, .. } if *code == ERROR_NO_DATA as i32 || *code == ERROR_BROKEN_PIPE as i32)
    }

    #[allow(unsafe_code)]
    pub fn bytes_waiting(file: &File) -> Result<u32, WinSecError> {
        let mut available = 0u32;
        let ok = unsafe {
            PeekNamedPipe(
                file.as_raw_handle(),
                std::ptr::null_mut(),
                0,
                std::ptr::null_mut(),
                &mut available,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 {
            return Err(last_error("PeekNamedPipe"));
        }
        Ok(available)
    }

    #[allow(unsafe_code)]
    pub fn connect(name: &str, tries: u32) -> Result<Option<File>, WinSecError> {
        for _ in 0..tries.max(1) {
            let opened = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .security_qos_flags(SECURITY_IDENTIFICATION)
                .open(name);
            match opened {
                Ok(file) => {
                    let mut pid = 0u32;
                    if unsafe { GetNamedPipeServerProcessId(file.as_raw_handle(), &mut pid) } == 0 {
                        return Err(last_error("GetNamedPipeServerProcessId"));
                    }
                    if !same_user(pid)? {
                        return Err(WinSecError::Os {
                            call: "server user",
                            code: 0,
                        });
                    }
                    return Ok(Some(file));
                }
                Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY as i32) => {
                    std::thread::sleep(std::time::Duration::from_millis(20));
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
                Err(e) => {
                    return Err(WinSecError::Os {
                        call: "open pipe",
                        code: e.raw_os_error().unwrap_or(-1),
                    });
                }
            }
        }
        Ok(None)
    }
}

#[cfg(not(windows))]
mod imp {
    use crate::WinSecError;
    use std::fs::File;

    #[cfg(unix)]
    pub fn user_sid() -> Result<String, WinSecError> {
        Ok(format!("uid-{}", rustix::process::geteuid().as_raw()))
    }

    #[cfg(not(unix))]
    pub fn user_sid() -> Result<String, WinSecError> {
        Err(WinSecError::Unsupported)
    }

    pub struct Instance;

    impl Instance {
        pub fn create(_name: &str, _first: bool) -> Result<Instance, WinSecError> {
            Err(WinSecError::Unsupported)
        }
        pub fn wait_for_client(&self) -> Result<(), WinSecError> {
            Err(WinSecError::Unsupported)
        }
        pub fn into_verified_file(self) -> Result<Option<File>, WinSecError> {
            Err(WinSecError::Unsupported)
        }
    }

    pub fn connect(_name: &str, _tries: u32) -> Result<Option<File>, WinSecError> {
        Err(WinSecError::Unsupported)
    }

    pub fn client_gone(_e: &WinSecError) -> bool {
        false
    }

    pub fn bytes_waiting(_file: &File) -> Result<u32, WinSecError> {
        Err(WinSecError::Unsupported)
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader, Write};

    fn test_name(tag: &str) -> String {
        format!(r"\\.\pipe\arkadianguard-test-{}-{tag}", std::process::id())
    }

    #[test]
    fn cc_13_the_user_sid_comes_from_the_token() {
        let sid = user_sid().unwrap();
        assert!(sid.starts_with("S-1-"), "{sid}");
        assert!(pipe_name().unwrap().ends_with(&sid));
    }

    #[test]
    fn cc_13_a_second_server_with_the_same_name_is_refused() {
        let name = test_name("first");
        let _one = PipeServer::bind(&name).unwrap();
        assert!(PipeServer::bind(&name).is_err());
    }

    #[test]
    fn cc_13_client_and_server_of_the_same_user_talk() {
        let name = test_name("talk");
        let mut server = PipeServer::bind(&name).unwrap();
        let t = std::thread::spawn(move || {
            let file = server.accept().unwrap().expect("same user");
            let mut line = String::new();
            BufReader::new(&file).read_line(&mut line).unwrap();
            (&file).write_all(b"pong\n").unwrap();
            line
        });
        let client = connect(&name, 50).unwrap().expect("server is up");
        (&client).write_all(b"ping\n").unwrap();
        let mut answer = String::new();
        BufReader::new(&client).read_line(&mut answer).unwrap();
        assert_eq!(t.join().unwrap(), "ping\n");
        assert_eq!(answer, "pong\n");
    }

    #[test]
    fn cc_13_clients_that_leave_at_once_do_not_stop_the_server() {
        let name = test_name("leave");
        let mut server = PipeServer::bind(&name).unwrap();
        let n = name.clone();
        let t = std::thread::spawn(move || {
            for _ in 0..30 {
                drop(connect(&n, 50).unwrap());
            }
            let last = connect(&n, 50).unwrap().expect("still served");
            (&last).write_all(b"ok\n").unwrap();
            last.sync_all().unwrap();
        });
        let mut got = None;
        for _ in 0..40 {
            if let Some(file) = server.accept().unwrap() {
                let mut line = String::new();
                if BufReader::new(&file).read_line(&mut line).is_ok() && line == "ok\n" {
                    got = Some(line);
                    break;
                }
            }
        }
        t.join().unwrap();
        assert_eq!(got.as_deref(), Some("ok\n"));
    }

    #[test]
    fn cc_13_no_server_is_none_not_an_error() {
        assert!(connect(&test_name("nobody"), 1).unwrap().is_none());
    }
}
