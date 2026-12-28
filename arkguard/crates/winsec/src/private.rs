use std::ffi::OsStr;
use std::fmt;
use std::io;
use std::path::Path;

pub const HALF_MADE_FILE: &str = ".arkguard-tmp-private-";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    Link,
    NotAFile,
    NotAFolder,
    OtherOwner,
    OpenToOthers { mode: u32 },
    AccessList,
    SecondName,
    OwnersIgnored,
    ParentOpenToAll,
    TooLarge { most: usize },
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Refusal::Link => f.write_str("it is a link"),
            Refusal::NotAFile => f.write_str("it is not an ordinary file"),
            Refusal::NotAFolder => f.write_str("it is not a folder"),
            Refusal::OtherOwner => f.write_str("it belongs to another user"),
            Refusal::OpenToOthers { mode } => {
                write!(f, "other users may open it (permissions {mode:03o})")
            }
            Refusal::AccessList => {
                f.write_str("an access list lets other users open it (see `ls -le`)")
            }
            Refusal::SecondName => f.write_str("it has a second name (a hard link)"),
            Refusal::OwnersIgnored => f.write_str(
                "this drive ignores who owns a file (\"Ignore ownership on this volume\"), so every user may open it",
            ),
            Refusal::ParentOpenToAll => f.write_str(
                "other users may rename or replace what is in the folder around it (that folder must belong to you or to root, and `chmod go-w` closes it to others, on macOS also `chmod -N`)",
            ),
            Refusal::TooLarge { most } => write!(f, "it is larger than {most} bytes"),
        }
    }
}

#[derive(Debug)]
pub enum PrivateError {
    Refused(Refusal),
    Io(io::Error),
}

impl From<io::Error> for PrivateError {
    fn from(err: io::Error) -> Self {
        PrivateError::Io(err)
    }
}

pub fn make_folder_private(folder: &Path) -> Result<(), PrivateError> {
    imp::make_folder_private(folder)
}

pub fn read_private_file(
    folder: &Path,
    name: &OsStr,
    most: usize,
) -> Result<Option<Vec<u8>>, PrivateError> {
    imp::read(folder, name, most)
}

pub fn write_new_private_file(
    folder: &Path,
    name: &OsStr,
    temporary: &OsStr,
    bytes: &[u8],
) -> Result<bool, PrivateError> {
    imp::write_new(folder, name, temporary, bytes)
}

#[cfg(unix)]
mod imp {
    use super::{HALF_MADE_FILE, PrivateError, Refusal};
    use crate::access;
    use rustix::fs::{
        AtFlags, Mode, OFlags, RenameFlags, fchmod, linkat, openat, renameat_with, unlinkat,
    };
    use rustix::io::Errno;
    use std::ffi::OsStr;
    use std::fs::File;
    use std::io::{self, Read, Write};
    use std::os::unix::fs::MetadataExt;
    use std::path::Path;

    const FILE_MODE: u32 = 0o600;
    const NEW_FILE: Mode = Mode::RUSR.union(Mode::WUSR);
    const FOLDER_MODE: u32 = 0o700;
    const EVERY_BIT: u32 = 0o7777;
    const WRITTEN_BY_ALL: u32 = 0o002;
    const WRITTEN_BY_GROUP: u32 = 0o020;
    const ONLY_OWN_NAMES: u32 = 0o1000;
    const ROOT: u32 = 0;
    const TRIES: u32 = 10;
    const PAUSE: std::time::Duration = std::time::Duration::from_millis(20);

    fn refused<T>(why: Refusal) -> Result<T, PrivateError> {
        Err(PrivateError::Refused(why))
    }

    fn failed(err: Errno) -> PrivateError {
        PrivateError::Io(err.into())
    }

    fn me() -> u32 {
        rustix::process::geteuid().as_raw()
    }

    fn mine_alone(file: &File, wanted: u32) -> Result<(), PrivateError> {
        let meta = file.metadata()?;
        if meta.uid() != me() {
            return refused(Refusal::OtherOwner);
        }
        let mode = meta.mode() & EVERY_BIT;
        if mode & !wanted != 0 {
            return refused(Refusal::OpenToOthers { mode });
        }
        if access::owners_are_ignored(file)? {
            return refused(Refusal::OwnersIgnored);
        }
        if access::has_list(file)? {
            return refused(Refusal::AccessList);
        }
        Ok(())
    }

    pub(super) fn one_file_of_mine(file: &File) -> Result<(), PrivateError> {
        let meta = file.metadata()?;
        if !meta.is_file() {
            return refused(Refusal::NotAFile);
        }
        mine_alone(file, FILE_MODE)?;
        if meta.nlink() != 1 {
            return refused(Refusal::SecondName);
        }
        Ok(())
    }

    fn no_one_else_can_swap(folder: &Path) -> Result<(), PrivateError> {
        let around = folder
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let meta = std::fs::metadata(around)?;
        let others = if group_of_mine_alone(meta.gid()) {
            WRITTEN_BY_ALL
        } else {
            WRITTEN_BY_ALL | WRITTEN_BY_GROUP
        };
        let anyone = meta.mode() & others != 0 && meta.mode() & ONLY_OWN_NAMES == 0;
        if anyone || ![me(), ROOT].contains(&meta.uid()) {
            return refused(Refusal::ParentOpenToAll);
        }
        if cfg!(target_os = "macos") && access::lets_someone_change(&crate::open_ordinary(around)?)?
        {
            return refused(Refusal::ParentOpenToAll);
        }
        Ok(())
    }

    pub(super) fn group_of_mine_alone(group: u32) -> bool {
        cfg!(not(target_os = "macos")) && group == me()
    }

    fn private_folder(path: &Path) -> Result<File, PrivateError> {
        if std::fs::symlink_metadata(path)?.is_symlink() {
            return refused(Refusal::Link);
        }
        let folder = crate::open_without_following(path)?;
        let meta = folder.metadata()?;
        if !meta.is_dir() {
            return refused(Refusal::NotAFolder);
        }
        if meta.uid() != me() {
            return refused(Refusal::OtherOwner);
        }
        no_one_else_can_swap(path)?;
        if meta.mode() & EVERY_BIT != FOLDER_MODE {
            fchmod(&folder, Mode::RWXU).map_err(failed)?;
        }
        access::clear_list(&folder)?;
        mine_alone(&folder, FOLDER_MODE)?;
        Ok(folder)
    }

    pub(super) fn make_folder_private(path: &Path) -> Result<(), PrivateError> {
        private_folder(path).map(|_| ())
    }

    pub(super) fn read(
        path: &Path,
        name: &OsStr,
        most: usize,
    ) -> Result<Option<Vec<u8>>, PrivateError> {
        let folder = match private_folder(path) {
            Err(PrivateError::Io(e)) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            other => other?,
        };
        let mut tries = 0;
        let file = loop {
            tries += 1;
            let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK;
            let file = match openat(&folder, name, flags, Mode::empty()) {
                Ok(file) => File::from(file),
                Err(Errno::NOENT) => return Ok(None),
                Err(Errno::LOOP) => return refused(Refusal::Link),
                Err(other) => return Err(failed(other)),
            };
            match one_file_of_mine(&file) {
                Err(PrivateError::Refused(Refusal::SecondName)) if tries < TRIES => {
                    drop_half_made_name(&folder, path, &file)?;
                    std::thread::sleep(PAUSE);
                }
                other => {
                    other?;
                    break file;
                }
            }
        };
        read_in_one_place(file, most).map(Some)
    }

    fn read_in_one_place(mut file: File, most: usize) -> Result<Vec<u8>, PrivateError> {
        let mut bytes = vec![0; most.saturating_add(1)];
        let mut got = 0;
        while let Some(rest) = bytes.get_mut(got..).filter(|rest| !rest.is_empty()) {
            match file.read(rest) {
                Ok(0) => break,
                Ok(more) => got += more,
                Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
                Err(err) => return Err(err.into()),
            }
        }
        if got > most {
            return refused(Refusal::TooLarge { most });
        }
        bytes.truncate(got);
        Ok(bytes)
    }

    fn drop_half_made_name(folder: &File, path: &Path, file: &File) -> Result<(), PrivateError> {
        let same = file.metadata()?;
        for entry in std::fs::read_dir(path)? {
            let name = entry?.file_name();
            if !name
                .as_encoded_bytes()
                .starts_with(HALF_MADE_FILE.as_bytes())
            {
                continue;
            }
            let meta = std::fs::symlink_metadata(path.join(&name));
            if meta.is_ok_and(|m| (m.dev(), m.ino()) == (same.dev(), same.ino())) {
                let _ = unlinkat(folder, &name, AtFlags::empty());
            }
        }
        Ok(())
    }

    pub(super) fn write_new(
        path: &Path,
        name: &OsStr,
        temporary: &OsStr,
        bytes: &[u8],
    ) -> Result<bool, PrivateError> {
        let folder = private_folder(path)?;
        let flags =
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let mut file = File::from(openat(&folder, temporary, flags, NEW_FILE).map_err(|e| {
            PrivateError::Io(io::Error::other(format!(
                "a new file could not be made: {}",
                io::Error::from(e)
            )))
        })?);
        let placed = (|| {
            access::clear_list(&file)?;
            one_file_of_mine(&file)?;
            file.write_all(bytes)?;
            file.sync_all()?;
            rename_as_new(&folder, temporary, name)
        })();
        if !matches!(placed, Ok(true)) {
            let _ = unlinkat(&folder, temporary, AtFlags::empty());
        }
        if placed? {
            keep_name(&folder)?;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    fn rename_as_new(folder: &File, from: &OsStr, to: &OsStr) -> Result<bool, PrivateError> {
        match renameat_with(folder, from, folder, to, RenameFlags::NOREPLACE) {
            Ok(()) => Ok(true),
            Err(Errno::EXIST) => Ok(false),
            Err(e) if cannot(e) => link_as_new(folder, from, to),
            Err(other) => Err(failed(other)),
        }
    }

    pub(super) fn link_as_new(
        folder: &File,
        from: &OsStr,
        to: &OsStr,
    ) -> Result<bool, PrivateError> {
        match linkat(folder, from, folder, to, AtFlags::empty()) {
            Ok(()) => {
                let _ = unlinkat(folder, from, AtFlags::empty());
                Ok(true)
            }
            Err(Errno::EXIST) => Ok(false),
            Err(other) => Err(failed(other)),
        }
    }

    fn cannot(err: Errno) -> bool {
        [Errno::INVAL, Errno::NOSYS, Errno::NOTSUP, Errno::OPNOTSUPP].contains(&err)
    }

    fn keep_name(folder: &File) -> Result<(), PrivateError> {
        match rustix::fs::fsync(folder) {
            Err(e) if !cannot(e) => Err(failed(e)),
            _ => Ok(()),
        }
    }
}

#[cfg(not(unix))]
mod imp {
    use super::PrivateError;
    use std::ffi::OsStr;
    use std::io;
    use std::path::Path;

    fn unsupported<T>() -> Result<T, PrivateError> {
        Err(PrivateError::Io(io::Error::new(
            io::ErrorKind::Unsupported,
            "a file with permissions for one user works only on Linux and macOS",
        )))
    }

    pub(super) fn make_folder_private(_: &Path) -> Result<(), PrivateError> {
        unsupported()
    }

    pub(super) fn read(_: &Path, _: &OsStr, _: usize) -> Result<Option<Vec<u8>>, PrivateError> {
        unsupported()
    }

    pub(super) fn write_new(
        _: &Path,
        _: &OsStr,
        _: &OsStr,
        _: &[u8],
    ) -> Result<bool, PrivateError> {
        unsupported()
    }
}

#[cfg(unix)]
#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
    use std::path::PathBuf;

    const KEY: &str = "key";

    fn folder(name: &str) -> PathBuf {
        let folder = std::env::temp_dir().join(format!(
            "arkguard-private-file-{name}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&folder);
        std::fs::create_dir_all(folder.join("mine")).unwrap();
        folder.join("mine")
    }

    fn write(folder: &Path, bytes: &[u8]) -> Result<bool, PrivateError> {
        let temporary = format!("{HALF_MADE_FILE}test");
        write_new_private_file(folder, KEY.as_ref(), temporary.as_ref(), bytes)
    }

    fn read(folder: &Path, name: &str) -> Result<Option<Vec<u8>>, PrivateError> {
        read_private_file(folder, name.as_ref(), 64)
    }

    fn why<T: fmt::Debug>(result: Result<T, PrivateError>) -> Refusal {
        match result.unwrap_err() {
            PrivateError::Refused(why) => why,
            PrivateError::Io(other) => panic!("{other}"),
        }
    }

    fn allow(path: &Path, mode: u32) {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    fn names(folder: &Path) -> Vec<String> {
        let mut names: Vec<_> = std::fs::read_dir(folder)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }

    #[test]
    fn plat_6_a_private_file_is_made_for_one_user_and_never_over_another_file() {
        let folder = folder("new");
        allow(&folder, 0o755);
        assert_eq!(read(&folder, KEY).unwrap(), None);
        assert!(write(&folder, b"secret").unwrap());
        let mode = |path: &Path| std::fs::metadata(path).unwrap().mode() & 0o7777;
        assert_eq!(mode(&folder), 0o700);
        assert_eq!(mode(&folder.join(KEY)), 0o600);
        assert_eq!(read(&folder, KEY).unwrap().unwrap(), b"secret");
        assert!(
            !write(&folder, b"other").unwrap(),
            "never over another file"
        );
        assert_eq!(read(&folder, KEY).unwrap().unwrap(), b"secret");
        assert_eq!(names(&folder), [KEY], "nothing half-made is left");
        std::fs::remove_dir_all(folder.parent().unwrap()).unwrap();
    }

    #[test]
    fn plat_6_a_private_file_that_others_can_reach_is_not_read() {
        let folder = folder("read");
        assert!(write(&folder, b"secret").unwrap());
        let path = folder.join(KEY);
        for mode in [0o640, 0o604, 0o620, 0o601, 0o666, 0o4600] {
            allow(&path, mode);
            assert_eq!(why(read(&folder, KEY)), Refusal::OpenToOthers { mode });
        }
        allow(&path, 0o600);
        symlink(KEY, folder.join("link")).unwrap();
        assert_eq!(why(read(&folder, "link")), Refusal::Link);
        std::fs::create_dir(folder.join("folder")).unwrap();
        assert_eq!(why(read(&folder, "folder")), Refusal::NotAFile);
        assert_eq!(
            why(read_private_file(&folder, KEY.as_ref(), 5)),
            Refusal::TooLarge { most: 5 }
        );
        std::fs::hard_link(&path, folder.join("second")).unwrap();
        assert_eq!(why(read(&folder, KEY)), Refusal::SecondName);
        std::fs::remove_dir_all(folder.parent().unwrap()).unwrap();
    }

    #[test]
    fn plat_6_a_folder_or_file_of_another_user_is_refused() {
        if rustix::process::geteuid().is_root() {
            return;
        }
        assert_eq!(
            why(make_folder_private(Path::new("/usr"))),
            Refusal::OtherOwner
        );
        let theirs = std::fs::File::open("/etc/passwd").unwrap();
        assert_ne!(
            theirs.metadata().unwrap().uid(),
            rustix::process::geteuid().as_raw()
        );
        assert_eq!(why(imp::one_file_of_mine(&theirs)), Refusal::OtherOwner);
    }

    #[test]
    fn plat_6_a_folder_that_anyone_could_swap_is_refused() {
        let folder = folder("swap");
        let around = folder.parent().unwrap();
        allow(around, 0o777);
        assert_eq!(why(make_folder_private(&folder)), Refusal::ParentOpenToAll);
        allow(around, 0o1777);
        make_folder_private(&folder).unwrap();
        allow(around, 0o775);
        let made = make_folder_private(&folder);
        if imp::group_of_mine_alone(std::fs::metadata(around).unwrap().gid()) {
            made.unwrap();
        } else {
            assert_eq!(why(made), Refusal::ParentOpenToAll);
        }
        allow(around, 0o755);
        make_folder_private(&folder).unwrap();
        symlink("mine", around.join("link")).unwrap();
        assert_eq!(
            why(make_folder_private(&around.join("link"))),
            Refusal::Link
        );
        std::fs::write(around.join("file"), "x").unwrap();
        assert_eq!(
            why(make_folder_private(&around.join("file"))),
            Refusal::NotAFolder
        );
        std::fs::remove_dir_all(around).unwrap();
    }

    #[test]
    fn plat_6_without_a_rename_that_never_replaces_a_second_name_is_used_for_a_moment() {
        let folder = folder("link");
        let held = crate::open_without_following(&folder).unwrap();
        let half = format!("{HALF_MADE_FILE}test");
        std::fs::write(folder.join(&half), b"first").unwrap();
        allow(&folder.join(&half), 0o600);
        assert!(imp::link_as_new(&held, half.as_ref(), KEY.as_ref()).unwrap());
        assert_eq!(names(&folder), [KEY]);
        std::fs::write(folder.join(&half), b"second").unwrap();
        assert!(!imp::link_as_new(&held, half.as_ref(), KEY.as_ref()).unwrap());
        std::fs::remove_file(folder.join(&half)).unwrap();
        assert_eq!(read(&folder, KEY).unwrap().unwrap(), b"first");

        std::fs::hard_link(folder.join(KEY), folder.join(&half)).unwrap();
        assert_eq!(read(&folder, KEY).unwrap().unwrap(), b"first");
        assert_eq!(
            names(&folder),
            [KEY],
            "a stopped program left the other name"
        );
        std::fs::remove_dir_all(folder.parent().unwrap()).unwrap();
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn plat_6_an_access_list_of_macos_does_not_open_a_private_file() {
        let folder = folder("list");
        let around = folder.parent().unwrap().to_owned();
        let grant = |rule: &str, path: &Path| {
            let done = std::process::Command::new("/bin/chmod")
                .args(["+a", rule])
                .arg(path)
                .status()
                .unwrap();
            assert!(done.success());
        };
        let list = |path: &Path| {
            let shown = std::process::Command::new("/bin/ls")
                .arg("-lde")
                .arg(path)
                .output()
                .unwrap();
            String::from_utf8(shown.stdout).unwrap()
        };
        grant(
            "everyone allow read,search,list,file_inherit,directory_inherit",
            &around,
        );
        grant(
            "everyone allow read,search,list,file_inherit,directory_inherit",
            &folder,
        );
        std::fs::write(folder.join("ordinary"), "x").unwrap();
        assert!(list(&folder.join("ordinary")).contains("everyone"));
        assert!(write(&folder, b"secret").unwrap());
        assert!(!list(&folder).contains("everyone"), "{}", list(&folder));
        let shown = list(&folder.join(KEY));
        assert!(!shown.contains("everyone"), "{shown}");
        assert_eq!(read(&folder, KEY).unwrap().unwrap(), b"secret");
        grant("everyone allow read", &folder.join(KEY));
        assert_eq!(why(read(&folder, KEY)), Refusal::AccessList);
        grant("everyone allow delete_child", &around);
        assert_eq!(why(make_folder_private(&folder)), Refusal::ParentOpenToAll);
        std::fs::remove_dir_all(&around).unwrap();
    }

    #[cfg(target_os = "macos")]
    #[test]
    #[ignore = "makes a disk image and mounts it twice: only for a test machine"]
    fn plat_6_a_drive_that_ignores_owners_holds_no_key() {
        struct Mounted(PathBuf);
        impl Drop for Mounted {
            fn drop(&mut self) {
                let _ = std::process::Command::new("/usr/bin/hdiutil")
                    .args(["detach", "-force"])
                    .arg(&self.0)
                    .status();
            }
        }
        let hdiutil = |args: &[&str]| {
            let done = std::process::Command::new("/usr/bin/hdiutil")
                .args(args)
                .status()
                .unwrap();
            assert!(done.success(), "{args:?}");
        };
        let folder = folder("drive");
        let image = folder.join("drive.dmg");
        let image = image.to_str().unwrap();
        hdiutil(&[
            "create",
            "-size",
            "10m",
            "-fs",
            "HFS+",
            "-volname",
            "arkguard-test",
            image,
        ]);
        for (owners, kept) in [("off", false), ("on", true)] {
            let drive = folder.join(owners);
            std::fs::create_dir(&drive).unwrap();
            hdiutil(&[
                "attach",
                "-nobrowse",
                "-owners",
                owners,
                "-mountpoint",
                drive.to_str().unwrap(),
                image,
            ]);
            let _drive = Mounted(drive.clone());
            let held = std::fs::File::open(&drive).unwrap();
            assert_eq!(crate::access::owners_are_ignored(&held).unwrap(), !kept);
            drop(held);
            let mine = drive.join(owners);
            std::fs::create_dir(&mine).unwrap();
            if kept {
                assert!(write(&mine, b"secret").unwrap());
                assert_eq!(read(&mine, KEY).unwrap().unwrap(), b"secret");
            } else {
                assert_eq!(why(write(&mine, b"secret")), Refusal::OwnersIgnored);
                assert!(names(&mine).is_empty(), "nothing is stored there");
            }
        }
        std::fs::remove_dir_all(folder.parent().unwrap()).unwrap();
    }
}
