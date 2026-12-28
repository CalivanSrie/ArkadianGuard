use std::ffi::OsStr;
use std::fs::File;
use std::io;

pub fn write_in_folder(
    folder: &File,
    name: &OsStr,
    temporary: &OsStr,
    bytes: &[u8],
) -> io::Result<()> {
    for part in [name, temporary] {
        one_name(part)?;
    }
    imp::write(folder, name, temporary, bytes)
}

pub fn remove_in_folder(folder: &File, name: &OsStr) -> io::Result<()> {
    one_name(name)?;
    imp::remove(folder, name)
}

pub fn rename_in_folder(folder: &File, from: &OsStr, to: &OsStr) -> io::Result<()> {
    for part in [from, to] {
        one_name(part)?;
    }
    imp::rename(folder, from, to)
}

pub fn make_folder_in(folder: &File, name: &OsStr) -> io::Result<()> {
    one_name(name)?;
    imp::make_folder(folder, name)
}

fn one_name(name: &OsStr) -> io::Result<()> {
    let bytes = name.as_encoded_bytes();
    if bytes.is_empty()
        || bytes == b"."
        || bytes == b".."
        || bytes.iter().any(|b| matches!(b, b'/' | 0))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "not the name of one file in a folder",
        ));
    }
    Ok(())
}

#[cfg(unix)]
mod imp {
    use rustix::fs::{
        AtFlags, FileType, Mode, OFlags, fchmod, mkdirat, openat, renameat, statat, unlinkat,
    };
    use std::ffi::OsStr;
    use std::fs::File;
    use std::io::{self, Write};

    const NEW_FILE: Mode = Mode::from_raw_mode(0o666);
    const PERMISSIONS: Mode = Mode::from_raw_mode(0o777);

    pub(super) fn write(
        folder: &File,
        name: &OsStr,
        temporary: &OsStr,
        bytes: &[u8],
    ) -> io::Result<()> {
        let kept = statat(folder, name, AtFlags::SYMLINK_NOFOLLOW)
            .ok()
            .filter(|old| FileType::from_raw_mode(old.st_mode).is_file())
            .map(|old| Mode::from_raw_mode(old.st_mode) & PERMISSIONS);
        let flags =
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let mut file = File::from(openat(folder, temporary, flags, kept.unwrap_or(NEW_FILE))?);
        let written = (|| {
            if let Some(mode) = kept {
                fchmod(&file, mode)?;
            }
            file.write_all(bytes)?;
            file.sync_all()?;
            renameat(folder, temporary, folder, name)?;
            Ok(())
        })();
        if written.is_err() {
            let _ = unlinkat(folder, temporary, AtFlags::empty());
        }
        written
    }

    pub(super) fn remove(folder: &File, name: &OsStr) -> io::Result<()> {
        Ok(unlinkat(folder, name, AtFlags::empty())?)
    }

    pub(super) fn rename(folder: &File, from: &OsStr, to: &OsStr) -> io::Result<()> {
        Ok(renameat(folder, from, folder, to)?)
    }

    pub(super) fn make_folder(folder: &File, name: &OsStr) -> io::Result<()> {
        Ok(mkdirat(folder, name, PERMISSIONS)?)
    }
}

#[cfg(not(unix))]
mod imp {
    use std::ffi::OsStr;
    use std::fs::File;
    use std::io;

    fn unsupported() -> io::Error {
        io::Error::new(
            io::ErrorKind::Unsupported,
            "changing a file through its open folder works only on Linux and macOS",
        )
    }

    pub(super) fn write(_: &File, _: &OsStr, _: &OsStr, _: &[u8]) -> io::Result<()> {
        Err(unsupported())
    }

    pub(super) fn remove(_: &File, _: &OsStr) -> io::Result<()> {
        Err(unsupported())
    }

    pub(super) fn rename(_: &File, _: &OsStr, _: &OsStr) -> io::Result<()> {
        Err(unsupported())
    }

    pub(super) fn make_folder(_: &File, _: &OsStr) -> io::Result<()> {
        Err(unsupported())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn io_2_only_the_name_of_one_file_is_taken() {
        for name in ["", ".", "..", "a/b", "../x", "/x", "a\0b"] {
            assert!(one_name(OsStr::new(name)).is_err(), "{name:?}");
        }
        for name in ["a", "..a", "a.", "a b", ".env"] {
            assert!(one_name(OsStr::new(name)).is_ok(), "{name:?}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn plat_5_a_file_is_written_in_the_folder_that_was_checked_even_when_it_is_swapped() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let base = std::env::temp_dir().join(format!("arkguard-folder-{}", std::process::id()));
        for name in ["inside", "outside"] {
            std::fs::create_dir_all(base.join(name)).unwrap();
        }
        let script = base.join("inside/run.sh");
        std::fs::write(&script, "old").unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o750)).unwrap();
        std::fs::write(base.join("outside/run.sh"), "untouched").unwrap();
        symlink(base.join("outside/run.sh"), base.join("inside/link")).unwrap();
        let held = crate::open_without_following(&base.join("inside")).unwrap();
        std::fs::rename(base.join("inside"), base.join("moved")).unwrap();
        symlink(base.join("outside"), base.join("inside")).unwrap();
        let temporary = OsStr::new(".tmp");
        for name in ["run.sh", "new.txt", "link"] {
            write_in_folder(&held, OsStr::new(name), temporary, b"new").unwrap();
            let there = base.join("moved").join(name);
            assert_eq!(std::fs::read(&there).unwrap(), b"new", "{name}");
            let meta = std::fs::symlink_metadata(&there).unwrap();
            assert!(!meta.is_symlink(), "{name}");
            assert_eq!(meta.permissions().mode() & 0o022, 0, "{name}");
        }
        make_folder_in(&held, OsStr::new("sub")).unwrap();
        assert!(base.join("moved/sub").is_dir());
        std::fs::remove_dir(base.join("moved/sub")).unwrap();
        let mode = std::fs::metadata(base.join("moved/run.sh"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o750);
        rename_in_folder(&held, OsStr::new("new.txt"), OsStr::new("New.txt")).unwrap();
        remove_in_folder(&held, OsStr::new("link")).unwrap();
        let names = |folder: &str| {
            let mut names: Vec<_> = std::fs::read_dir(base.join(folder))
                .unwrap()
                .map(|e| e.unwrap().file_name().into_string().unwrap())
                .collect();
            names.sort();
            names
        };
        assert_eq!(names("moved"), ["New.txt", "run.sh"]);
        assert_eq!(names("outside"), ["run.sh"]);
        assert_eq!(
            std::fs::read(base.join("outside/run.sh")).unwrap(),
            b"untouched"
        );
        std::fs::remove_dir_all(&base).unwrap();
    }
}
