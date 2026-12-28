use std::io;
use std::path::Path;

pub fn read_private_file(path: &Path, most: usize) -> io::Result<Vec<u8>> {
    imp::read(path, most)
}

pub fn write_new_private_file(
    path: &Path,
    temporary: &std::ffi::OsStr,
    bytes: &[u8],
) -> io::Result<()> {
    imp::write_new(path, temporary, bytes)
}

#[cfg(unix)]
mod imp {
    use std::ffi::OsStr;
    use std::fs::{File, OpenOptions};
    use std::io::{self, Read, Write};
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
    use std::path::Path;

    const ONLY_ME: u32 = 0o600;
    const OTHERS: u32 = 0o077;

    fn refused(why: String) -> io::Error {
        io::Error::new(io::ErrorKind::PermissionDenied, why)
    }

    fn mine_alone(file: &File) -> io::Result<()> {
        let meta = file.metadata()?;
        if !meta.is_file() {
            return Err(refused("it is not an ordinary file".to_owned()));
        }
        if meta.uid() != rustix::process::geteuid().as_raw() {
            return Err(refused("it belongs to another user".to_owned()));
        }
        let mode = meta.mode() & 0o7777;
        if mode & OTHERS != 0 {
            return Err(refused(format!(
                "other users may open it (permissions {mode:03o}), so it may already have been read"
            )));
        }
        if meta.nlink() != 1 {
            return Err(refused("it has more than one name (hard links)".to_owned()));
        }
        Ok(())
    }

    pub(super) fn read(path: &Path, most: usize) -> io::Result<Vec<u8>> {
        if std::fs::symlink_metadata(path)?.is_symlink() {
            return Err(refused("it is a link".to_owned()));
        }
        let file = crate::open_without_following(path)?;
        mine_alone(&file)?;
        let mut bytes = Vec::new();
        let limit = u64::try_from(most).unwrap_or(u64::MAX).saturating_add(1);
        file.take(limit).read_to_end(&mut bytes)?;
        if bytes.len() > most {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("it is larger than {most} bytes"),
            ));
        }
        Ok(bytes)
    }

    pub(super) fn write_new(path: &Path, temporary: &OsStr, bytes: &[u8]) -> io::Result<()> {
        let folder = path.parent().ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "the file has no parent folder")
        })?;
        let beside = folder.join(temporary);
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(ONLY_ME)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&beside)?;
        let written = (|| {
            file.set_permissions(std::fs::Permissions::from_mode(ONLY_ME))?;
            file.write_all(bytes)?;
            file.sync_all()?;
            crate::rename_no_replace(&beside, path)?;
            File::open(folder)?.sync_all()
        })();
        if written.is_err() {
            let _ = std::fs::remove_file(&beside);
        }
        written
    }
}

#[cfg(not(unix))]
mod imp {
    use std::ffi::OsStr;
    use std::io;
    use std::path::Path;

    fn unsupported() -> io::Error {
        io::Error::new(
            io::ErrorKind::Unsupported,
            "a file with permissions for one user works only on Linux and macOS",
        )
    }

    pub(super) fn read(_: &Path, _: usize) -> io::Result<Vec<u8>> {
        Err(unsupported())
    }

    pub(super) fn write_new(_: &Path, _: &OsStr, _: &[u8]) -> io::Result<()> {
        Err(unsupported())
    }
}

#[cfg(unix)]
#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsStr;
    use std::os::unix::fs::{PermissionsExt, symlink};

    fn folder(name: &str) -> std::path::PathBuf {
        let folder = std::env::temp_dir().join(format!(
            "arkguard-private-file-{name}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&folder);
        std::fs::create_dir_all(&folder).unwrap();
        folder
    }

    #[test]
    fn plat_6_a_private_file_is_made_for_one_user_and_never_over_another_file() {
        let folder = folder("new");
        let path = folder.join("key");
        write_new_private_file(&path, OsStr::new(".tmp"), b"secret").unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o7777, 0o600);
        assert_eq!(read_private_file(&path, 6).unwrap(), b"secret");
        let again = write_new_private_file(&path, OsStr::new(".tmp"), b"other").unwrap_err();
        assert_eq!(again.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(std::fs::read(&path).unwrap(), b"secret");
        assert!(!folder.join(".tmp").exists());
        std::fs::remove_dir_all(&folder).unwrap();
    }

    #[test]
    fn plat_6_a_private_file_that_others_can_reach_is_not_read() {
        let folder = folder("read");
        let path = folder.join("key");
        write_new_private_file(&path, OsStr::new(".tmp"), b"secret").unwrap();
        for mode in [0o640, 0o604, 0o620, 0o601, 0o666] {
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
            let why = read_private_file(&path, 64).unwrap_err();
            assert_eq!(why.kind(), io::ErrorKind::PermissionDenied, "{mode:o}");
            assert!(why.to_string().contains(&format!("{mode:o}")), "{why}");
        }
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        symlink("key", folder.join("link")).unwrap();
        assert!(read_private_file(&folder.join("link"), 64).is_err());
        assert!(read_private_file(&folder, 64).is_err());
        assert_eq!(
            read_private_file(&folder.join("missing"), 64)
                .unwrap_err()
                .kind(),
            io::ErrorKind::NotFound
        );
        assert_eq!(
            read_private_file(&path, 5).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        std::fs::hard_link(&path, folder.join("second")).unwrap();
        assert!(read_private_file(&path, 64).is_err());
        std::fs::remove_dir_all(&folder).unwrap();
    }
}
