use std::path::Path;

pub fn rename_no_replace(from: &Path, to: &Path) -> std::io::Result<()> {
    imp::rename_no_replace(from, to)
}

pub fn final_path(file: &std::fs::File) -> std::io::Result<std::path::PathBuf> {
    imp::final_path(file)
}

pub fn delete_open_file(file: &std::fs::File) -> std::io::Result<()> {
    imp::delete_open_file(file)
}

pub fn alternate_streams(file: &std::fs::File) -> std::io::Result<Vec<String>> {
    imp::alternate_streams(file)
}

#[cfg(windows)]
mod imp {
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::ffi::OsStringExt;
    use std::os::windows::io::AsRawHandle;
    use std::path::Path;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_DISPOSITION_FLAG_DELETE, FILE_DISPOSITION_FLAG_POSIX_SEMANTICS, FILE_DISPOSITION_INFO,
        FILE_DISPOSITION_INFO_EX, FileDispositionInfo, FileDispositionInfoEx, FileStreamInfo,
        GetFileInformationByHandleEx, GetFinalPathNameByHandleW, GetVolumeInformationByHandleW,
        MoveFileExW, SetFileInformationByHandle,
    };

    const ERROR_INVALID_FUNCTION: i32 = 1;
    const ERROR_HANDLE_EOF: i32 = 38;
    const ERROR_NOT_SUPPORTED: i32 = 50;
    const ERROR_INVALID_PARAMETER: i32 = 87;
    const ERROR_INSUFFICIENT_BUFFER: i32 = 122;
    const ERROR_INVALID_NAME: i32 = 123;
    const ERROR_MORE_DATA: i32 = 234;
    const FILE_NAMED_STREAMS: u32 = 0x0004_0000;
    const DEFAULT_STREAM: &str = "::$DATA";
    const STREAM_ENTRY_HEADER_BYTES: usize = 24;
    const FIRST_STREAM_BUFFER_WORDS: usize = 512;
    const MAX_STREAM_BUFFER_WORDS: usize = 2 * 1024 * 1024;

    fn wide(path: &Path) -> std::io::Result<Vec<u16>> {
        let mut text: Vec<u16> = path.as_os_str().encode_wide().collect();
        if text.contains(&0) {
            return Err(std::io::Error::from_raw_os_error(ERROR_INVALID_NAME));
        }
        text.push(0);
        Ok(text)
    }

    #[allow(unsafe_code)]
    pub(super) fn rename_no_replace(from: &Path, to: &Path) -> std::io::Result<()> {
        let source = wide(from)?;
        let target = wide(to)?;
        let ok = unsafe { MoveFileExW(source.as_ptr(), target.as_ptr(), 0) };
        if ok == 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }

    #[allow(unsafe_code)]
    pub(super) fn final_path(file: &std::fs::File) -> std::io::Result<std::path::PathBuf> {
        let handle = file.as_raw_handle();
        let mut buf: Vec<u16> = vec![0; 512];
        loop {
            let capacity = u32::try_from(buf.len()).unwrap_or(u32::MAX);
            let len = unsafe { GetFinalPathNameByHandleW(handle, buf.as_mut_ptr(), capacity, 0) };
            if len == 0 {
                return Err(std::io::Error::last_os_error());
            }
            let len = usize::try_from(len).unwrap_or(usize::MAX);
            if len < buf.len() {
                buf.truncate(len);
                return Ok(std::path::PathBuf::from(std::ffi::OsString::from_wide(
                    &buf,
                )));
            }
            if len > 32_768 {
                return Err(std::io::Error::other("final path is too long"));
            }
            buf.resize(len + 1, 0);
        }
    }

    #[allow(unsafe_code)]
    fn set_disposition<T>(file: &std::fs::File, class: i32, info: &T) -> std::io::Result<()> {
        let size = u32::try_from(std::mem::size_of::<T>()).unwrap_or(u32::MAX);
        let ok = unsafe {
            SetFileInformationByHandle(
                file.as_raw_handle(),
                class,
                std::ptr::from_ref(info).cast(),
                size,
            )
        };
        if ok == 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }

    pub(super) fn delete_open_file(file: &std::fs::File) -> std::io::Result<()> {
        let posix = FILE_DISPOSITION_INFO_EX {
            Flags: FILE_DISPOSITION_FLAG_DELETE | FILE_DISPOSITION_FLAG_POSIX_SEMANTICS,
        };
        match set_disposition(file, FileDispositionInfoEx, &posix) {
            Err(e)
                if matches!(
                    e.raw_os_error(),
                    Some(ERROR_INVALID_FUNCTION | ERROR_NOT_SUPPORTED | ERROR_INVALID_PARAMETER)
                ) =>
            {
                set_disposition(
                    file,
                    FileDispositionInfo,
                    &FILE_DISPOSITION_INFO { DeleteFile: true },
                )
            }
            other => other,
        }
    }

    #[allow(unsafe_code)]
    fn volume_has_named_streams(file: &std::fs::File) -> std::io::Result<bool> {
        let mut flags: u32 = 0;
        let ok = unsafe {
            GetVolumeInformationByHandleW(
                file.as_raw_handle(),
                std::ptr::null_mut(),
                0,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &raw mut flags,
                std::ptr::null_mut(),
                0,
            )
        };
        if ok == 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(flags & FILE_NAMED_STREAMS != 0)
    }

    fn malformed_stream_list() -> std::io::Error {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "the list of data streams returned by Windows is malformed",
        )
    }

    pub(super) fn parse_stream_names(bytes: &[u8]) -> std::io::Result<Vec<String>> {
        let mut names = Vec::new();
        let mut at = 0usize;
        loop {
            let header_end = at
                .checked_add(STREAM_ENTRY_HEADER_BYTES)
                .ok_or_else(malformed_stream_list)?;
            let header = bytes
                .get(at..header_end)
                .ok_or_else(malformed_stream_list)?;
            let next = u32::from_ne_bytes([header[0], header[1], header[2], header[3]]);
            let name_bytes = u32::from_ne_bytes([header[4], header[5], header[6], header[7]]);
            let name_bytes = usize::try_from(name_bytes).map_err(|_| malformed_stream_list())?;
            if name_bytes % 2 != 0 {
                return Err(malformed_stream_list());
            }
            let name_end = header_end
                .checked_add(name_bytes)
                .ok_or_else(malformed_stream_list)?;
            let raw = bytes
                .get(header_end..name_end)
                .ok_or_else(malformed_stream_list)?;
            let units: Vec<u16> = raw
                .as_chunks::<2>()
                .0
                .iter()
                .map(|pair| u16::from_ne_bytes(*pair))
                .collect();
            names.push(String::from_utf16_lossy(&units));
            if next == 0 {
                return Ok(names);
            }
            let next = usize::try_from(next).map_err(|_| malformed_stream_list())?;
            at = at.checked_add(next).ok_or_else(malformed_stream_list)?;
        }
    }

    #[allow(unsafe_code)]
    fn stream_names(file: &std::fs::File) -> std::io::Result<Vec<String>> {
        let mut words: Vec<u64> = vec![0; FIRST_STREAM_BUFFER_WORDS];
        loop {
            let size = u32::try_from(words.len() * std::mem::size_of::<u64>())
                .map_err(|_| std::io::Error::other("the list of data streams is too large"))?;
            let ok = unsafe {
                GetFileInformationByHandleEx(
                    file.as_raw_handle(),
                    FileStreamInfo,
                    words.as_mut_ptr().cast(),
                    size,
                )
            };
            if ok != 0 {
                let bytes: Vec<u8> = words.iter().flat_map(|word| word.to_ne_bytes()).collect();
                return parse_stream_names(&bytes);
            }
            let error = std::io::Error::last_os_error();
            match error.raw_os_error() {
                Some(ERROR_HANDLE_EOF) => return Ok(Vec::new()),
                Some(ERROR_MORE_DATA | ERROR_INSUFFICIENT_BUFFER)
                    if words.len() < MAX_STREAM_BUFFER_WORDS =>
                {
                    words.resize(words.len() * 2, 0);
                }
                _ => return Err(error),
            }
        }
    }

    pub(super) fn alternate_streams(file: &std::fs::File) -> std::io::Result<Vec<String>> {
        if !volume_has_named_streams(file)? {
            return Ok(Vec::new());
        }
        Ok(stream_names(file)?
            .into_iter()
            .filter(|name| !name.eq_ignore_ascii_case(DEFAULT_STREAM))
            .collect())
    }
}

#[cfg(not(windows))]
mod imp {
    use std::path::Path;

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    pub(super) fn rename_no_replace(from: &Path, to: &Path) -> std::io::Result<()> {
        use rustix::fs::{CWD, RenameFlags, renameat_with};
        Ok(renameat_with(CWD, from, CWD, to, RenameFlags::NOREPLACE)?)
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    pub(super) fn rename_no_replace(_from: &Path, _to: &Path) -> std::io::Result<()> {
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "renaming without replacing works only on Windows, macOS and Linux",
        ))
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    pub(super) fn final_path(file: &std::fs::File) -> std::io::Result<std::path::PathBuf> {
        use std::os::unix::fs::MetadataExt;
        if file.metadata()?.nlink() == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "the opened file has been deleted",
            ));
        }
        place_of(file)
    }

    #[cfg(target_os = "linux")]
    fn place_of(file: &std::fs::File) -> std::io::Result<std::path::PathBuf> {
        use std::os::fd::AsRawFd;
        std::fs::read_link(format!("/proc/self/fd/{}", file.as_raw_fd()))
    }

    #[cfg(target_os = "macos")]
    fn place_of(file: &std::fs::File) -> std::io::Result<std::path::PathBuf> {
        use std::os::unix::ffi::OsStringExt;
        let place = rustix::fs::getpath(file)?.into_bytes();
        Ok(std::ffi::OsString::from_vec(place).into())
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    pub(super) fn final_path(_file: &std::fs::File) -> std::io::Result<std::path::PathBuf> {
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "the real location of an open file can be read only on Windows",
        ))
    }

    pub(super) fn delete_open_file(_file: &std::fs::File) -> std::io::Result<()> {
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "deleting an open file through its handle works only on Windows",
        ))
    }

    pub(super) fn alternate_streams(_file: &std::fs::File) -> std::io::Result<Vec<String>> {
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "the data streams of an open file can be listed only on Windows",
        ))
    }
}

#[cfg(all(test, unix))]
mod unix_tests {
    use super::{final_path, rename_no_replace};

    #[test]
    fn plat_5_an_open_file_tells_where_it_really_is_off_windows() {
        let base = std::env::temp_dir().join(format!("arkguard-place-{}", std::process::id()));
        std::fs::create_dir_all(base.join("Real")).unwrap();
        let base = std::fs::canonicalize(&base).unwrap();
        std::fs::write(base.join("Real/File.txt"), "x").unwrap();
        std::os::unix::fs::symlink("Real", base.join("link")).unwrap();
        let file = std::fs::File::open(base.join("link/File.txt")).unwrap();
        assert_eq!(final_path(&file).unwrap(), base.join("Real/File.txt"));
        let folder = std::fs::File::open(base.join("link")).unwrap();
        assert_eq!(final_path(&folder).unwrap(), base.join("Real"));
        std::fs::rename(base.join("Real"), base.join("Moved")).unwrap();
        assert_eq!(final_path(&file).unwrap(), base.join("Moved/File.txt"));
        std::fs::remove_file(base.join("Moved/File.txt")).unwrap();
        assert!(final_path(&file).is_err());
        std::fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn plat_5_renaming_never_replaces_a_file_off_windows() {
        let base = std::env::temp_dir().join(format!("arkguard-rename-{}", std::process::id()));
        std::fs::create_dir_all(&base).unwrap();
        std::fs::write(base.join("one"), "1").unwrap();
        std::fs::write(base.join("two"), "2").unwrap();
        let why = rename_no_replace(&base.join("one"), &base.join("two")).unwrap_err();
        assert_eq!(why.kind(), std::io::ErrorKind::AlreadyExists);
        assert_eq!(std::fs::read(base.join("two")).unwrap(), b"2");
        rename_no_replace(&base.join("one"), &base.join("three")).unwrap();
        assert_eq!(std::fs::read(base.join("three")).unwrap(), b"1");
        std::fs::remove_dir_all(&base).unwrap();
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::imp::parse_stream_names;
    use super::{alternate_streams, delete_open_file, rename_no_replace};
    use std::os::windows::fs::OpenOptionsExt;

    const GENERIC_READ: u32 = 0x8000_0000;
    const DELETE: u32 = 0x0001_0000;
    const SHARE_READ_DELETE: u32 = 0x1 | 0x4;

    #[test]
    fn tst_2_damaged_stream_lists_end_with_names_or_an_error() {
        let entry = |name: &str, last: bool| {
            let name: Vec<u8> = name.encode_utf16().flat_map(u16::to_ne_bytes).collect();
            let size = u32::try_from(24 + name.len()).unwrap();
            let mut bytes = if last { 0 } else { size }.to_ne_bytes().to_vec();
            bytes.extend(u32::try_from(name.len()).unwrap().to_ne_bytes());
            bytes.extend([0u8; 16]);
            bytes.extend(name);
            bytes
        };
        let good = [entry("::$DATA", false), entry(":hidden:$DATA", true)].concat();
        assert_eq!(
            parse_stream_names(&good).unwrap(),
            ["::$DATA", ":hidden:$DATA"]
        );
        let mut state = 0xD1B5_4A32_D192_ED03_u64;
        let mut next = |below: usize| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            usize::try_from(state % u64::try_from(below).unwrap()).unwrap()
        };
        for _ in 0..20_000 {
            let mut bytes = good.clone();
            for _ in 0..=next(6) {
                let at = next(bytes.len());
                bytes[at] = u8::try_from(next(256)).unwrap();
            }
            bytes.truncate(next(good.len() + 1));
            if let Ok(names) = parse_stream_names(&bytes) {
                assert!(names.iter().map(String::len).sum::<usize>() <= bytes.len() * bytes.len());
            }
        }
    }

    fn open_with(path: &std::path::Path, access: u32) -> std::io::Result<std::fs::File> {
        std::fs::OpenOptions::new()
            .access_mode(access)
            .share_mode(SHARE_READ_DELETE)
            .open(path)
    }

    #[test]
    fn ide_3_delete_open_file_removes_the_opened_file_even_after_it_was_renamed() {
        let base =
            std::env::temp_dir().join(format!("arkguard-handle-delete-{}", std::process::id()));
        std::fs::create_dir_all(&base).unwrap();
        let first = base.join("first.txt");
        let moved = base.join("moved.txt");
        std::fs::write(&first, "checked").unwrap();
        let held = open_with(&first, GENERIC_READ | DELETE).unwrap();
        std::fs::rename(&first, &moved).unwrap();
        std::fs::write(&first, "new").unwrap();
        delete_open_file(&held).unwrap();
        let rename_after_delete = std::fs::rename(&moved, base.join("again.txt"));
        drop(held);
        let mut names: Vec<String> = std::fs::read_dir(&base)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().to_string())
            .collect();
        names.sort();
        let left = std::fs::read_to_string(&first);
        std::fs::remove_dir_all(&base).unwrap();
        assert!(rename_after_delete.is_err());
        assert_eq!(names, vec!["first.txt".to_owned()]);
        assert_eq!(left.unwrap(), "new");
    }

    #[test]
    fn ide_3_delete_open_file_refuses_a_handle_without_delete_access_or_a_read_only_file() {
        let base =
            std::env::temp_dir().join(format!("arkguard-handle-keep-{}", std::process::id()));
        std::fs::create_dir_all(&base).unwrap();
        let path = base.join("keep.txt");
        std::fs::write(&path, "keep").unwrap();
        let reader = open_with(&path, GENERIC_READ).unwrap();
        let no_access = delete_open_file(&reader);
        drop(reader);
        let mut perms = std::fs::metadata(&path).unwrap().permissions();
        perms.set_readonly(true);
        std::fs::set_permissions(&path, perms.clone()).unwrap();
        let held = open_with(&path, GENERIC_READ | DELETE).unwrap();
        let read_only = delete_open_file(&held);
        drop(held);
        let left = std::fs::read_to_string(&path);
        #[allow(
            clippy::permissions_set_readonly_false,
            reason = "test cleanup on Windows"
        )]
        perms.set_readonly(false);
        std::fs::set_permissions(&path, perms).unwrap();
        std::fs::remove_dir_all(&base).unwrap();
        assert!(no_access.is_err());
        assert!(read_only.is_err());
        assert_eq!(left.unwrap(), "keep");
    }

    #[test]
    fn ide_3_alternate_streams_lists_every_stream_besides_the_main_content() {
        let base =
            std::env::temp_dir().join(format!("arkguard-stream-list-{}", std::process::id()));
        std::fs::create_dir_all(&base).unwrap();
        let plain = base.join("plain.txt");
        let with = base.join("with.txt");
        let many = base.join("many.txt");
        std::fs::write(&plain, "plain").unwrap();
        std::fs::write(&with, "main").unwrap();
        std::fs::write(base.join("with.txt:extra"), "hidden").unwrap();
        std::fs::write(base.join("with.txt:second"), "").unwrap();
        std::fs::write(&many, "main").unwrap();
        let long = "s".repeat(90);
        for n in 0..200 {
            std::fs::write(base.join(format!("many.txt:{long}{n:03}")), "x").unwrap();
        }
        let empty = base.join("empty.txt");
        std::fs::write(&empty, "").unwrap();
        let listed = |path: &std::path::Path| {
            let file = open_with(path, GENERIC_READ | DELETE).unwrap();
            let mut names = alternate_streams(&file).unwrap();
            names.sort();
            names
        };
        let plain_names = listed(&plain);
        let with_names = listed(&with);
        let many_names = listed(&many);
        let empty_names = listed(&empty);
        let hidden = std::fs::read_to_string(base.join("with.txt:extra"));
        std::fs::remove_dir_all(&base).unwrap();
        assert_eq!(plain_names, Vec::<String>::new());
        assert_eq!(empty_names, Vec::<String>::new());
        assert_eq!(
            with_names,
            vec![":extra:$DATA".to_owned(), ":second:$DATA".to_owned()]
        );
        assert_eq!(many_names.len(), 200);
        assert_eq!(many_names[0], format!(":{long}000:$DATA"));
        assert_eq!(many_names[199], format!(":{long}199:$DATA"));
        assert_eq!(hidden.unwrap(), "hidden");
    }

    fn stream_entry(next: u32, name: &str, name_bytes: Option<u32>) -> Vec<u8> {
        let units: Vec<u16> = name.encode_utf16().collect();
        let length =
            name_bytes.unwrap_or_else(|| u32::try_from(units.len() * 2).unwrap_or(u32::MAX));
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&next.to_ne_bytes());
        bytes.extend_from_slice(&length.to_ne_bytes());
        bytes.extend_from_slice(&[0; 16]);
        for unit in units {
            bytes.extend_from_slice(&unit.to_ne_bytes());
        }
        while bytes.len() % 8 != 0 {
            bytes.push(0);
        }
        bytes
    }

    #[test]
    fn ide_3_a_malformed_stream_list_is_an_error_not_a_guess() {
        let first = stream_entry(0, "::$DATA", None);
        let next = u32::try_from(first.len()).unwrap();
        let mut two = stream_entry(next, "::$DATA", None);
        two.extend(stream_entry(0, ":x:$DATA", None));
        assert_eq!(
            parse_stream_names(&two).unwrap(),
            vec!["::$DATA".to_owned(), ":x:$DATA".to_owned()]
        );
        let mut beyond = stream_entry(4096, "::$DATA", None);
        beyond.extend(stream_entry(0, ":x:$DATA", None));
        for broken in [
            first[..10].to_vec(),
            stream_entry(0, "::$DATA", Some(7)),
            stream_entry(0, "::$DATA", Some(4096)),
            beyond,
            Vec::new(),
        ] {
            assert_eq!(
                parse_stream_names(&broken).unwrap_err().kind(),
                std::io::ErrorKind::InvalidData
            );
        }
    }

    #[test]
    fn ide_3_rename_no_replace_never_overwrites_an_existing_target() {
        let base = std::env::temp_dir().join(format!("arkguard-move-test-{}", std::process::id()));
        std::fs::create_dir_all(&base).unwrap();
        let dir = &base;
        let a = dir.join("a.txt");
        let b = dir.join("b.txt");
        std::fs::write(&a, "a\n").unwrap();
        std::fs::write(&b, "b\n").unwrap();
        let refused = rename_no_replace(&a, &b).unwrap_err();
        assert_eq!(
            refused.kind(),
            std::io::ErrorKind::AlreadyExists,
            "{refused}"
        );
        assert_eq!(std::fs::read_to_string(&a).unwrap(), "a\n");
        assert_eq!(std::fs::read_to_string(&b).unwrap(), "b\n");
        let folder = dir.join("dir");
        std::fs::create_dir(&folder).unwrap();
        assert!(rename_no_replace(&a, &folder).is_err());
        assert!(rename_no_replace(&folder, &b).is_err());
        assert_eq!(std::fs::read_to_string(&b).unwrap(), "b\n");
        let c = dir.join("c.txt");
        rename_no_replace(&a, &c).unwrap();
        assert!(!a.exists());
        assert_eq!(std::fs::read_to_string(&c).unwrap(), "a\n");
        rename_no_replace(&c, &dir.join("C.TXT")).unwrap();
        let names: Vec<String> = std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().to_string())
            .collect();
        std::fs::remove_dir_all(&base).unwrap();
        assert!(names.contains(&"C.TXT".to_owned()), "{names:?}");
    }
}
