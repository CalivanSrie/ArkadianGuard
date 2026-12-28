use std::fs::{File, OpenOptions};
use std::io;
use std::path::Path;

#[cfg(windows)]
fn limit(options: &mut OpenOptions, follow: bool) {
    use std::os::windows::fs::OpenOptionsExt;
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    if !follow {
        options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
}

#[cfg(unix)]
fn limit(options: &mut OpenOptions, follow: bool) {
    use std::os::unix::fs::OpenOptionsExt;
    let link = if follow { 0 } else { libc::O_NOFOLLOW };
    options.custom_flags(libc::O_NONBLOCK | link);
}

fn open(path: &Path, follow: bool) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true);
    limit(&mut options, follow);
    let file = options.open(path)?;
    let meta = file.metadata()?;
    if cfg!(unix) && !meta.is_file() && !meta.is_dir() {
        return Err(io::Error::other(
            "not an ordinary file (a pipe, a socket or a device)",
        ));
    }
    Ok(file)
}

pub fn open_ordinary(path: &Path) -> io::Result<File> {
    open(path, true)
}

pub fn open_without_following(path: &Path) -> io::Result<File> {
    open(path, false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;

    #[test]
    fn io_2_an_ordinary_file_is_read_and_a_missing_one_is_not_found() {
        let dir = std::env::temp_dir().join(format!("arkguard-open-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("a.txt"), "text").unwrap();
        for open in [open_ordinary, open_without_following] {
            let mut text = String::new();
            open(&dir.join("a.txt"))
                .unwrap()
                .read_to_string(&mut text)
                .unwrap();
            assert_eq!(text, "text");
            let missing = open(&dir.join("b.txt")).unwrap_err();
            assert_eq!(missing.kind(), io::ErrorKind::NotFound);
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn plat_5_a_pipe_or_a_device_is_refused_without_waiting_for_the_other_side() {
        use std::os::unix::ffi::OsStrExt;
        let dir = std::env::temp_dir().join(format!("arkguard-pipe-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let pipe = dir.join("pipe");
        let name = std::ffi::CString::new(pipe.as_os_str().as_bytes()).unwrap();
        #[allow(unsafe_code, reason = "mkfifo has no safe form in std")]
        let made = unsafe { libc::mkfifo(name.as_ptr(), 0o600) };
        assert_eq!(made, 0);
        std::os::unix::fs::symlink("/dev/zero", dir.join("zeros")).unwrap();
        std::os::unix::fs::symlink("pipe", dir.join("link")).unwrap();
        for name in ["pipe", "zeros", "link"] {
            let why = open_ordinary(&dir.join(name)).unwrap_err().to_string();
            assert!(why.contains("not an ordinary file"), "{name}: {why}");
        }
        for name in ["zeros", "link"] {
            assert!(open_without_following(&dir.join(name)).is_err(), "{name}");
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
