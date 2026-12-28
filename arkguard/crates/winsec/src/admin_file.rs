use std::fmt;
use std::io;
use std::path::{Path, PathBuf};

#[derive(Debug)]
pub enum AdminFileProblem {
    NotAFullPath,
    Link,
    NotAFile,
    NotAFolder,
    OtherOwner { owner: u32 },
    OthersMayChange { mode: u32 },
    AccessList,
    OwnersIgnored,
    TooLarge { most: usize },
    NotReadable,
    Io(io::Error),
}

#[derive(Debug)]
pub struct AdminFileError {
    pub place: PathBuf,
    pub is_folder: bool,
    pub why: AdminFileProblem,
}

impl fmt::Display for AdminFileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let place = self.place.display();
        let put_right = |folder_command: &str| {
            if self.is_folder {
                format!(
                    "an administrator can look at what is in it and then set it: sudo {folder_command} '{place}'"
                )
            } else {
                format!(
                    "an administrator can read what it says now and then put a checked copy in its place: sudo install -o root -m 644 <checked copy> '{place}'"
                )
            }
        };
        match &self.why {
            AdminFileProblem::NotAFullPath => write!(f, "{place} is not a plain full path"),
            AdminFileProblem::Link => {
                write!(f, "{place} is a link — the real one must be there itself")
            }
            AdminFileProblem::NotAFile => write!(f, "{place} is not an ordinary file"),
            AdminFileProblem::NotAFolder => write!(f, "{place} is not a folder"),
            AdminFileProblem::OtherOwner { owner } => write!(
                f,
                "{place} is owned by the user with number {owner} — it must be owned by root ({})",
                put_right("chown root")
            ),
            AdminFileProblem::OthersMayChange { mode } => write!(
                f,
                "users other than root may change {place} (permissions {mode:03o}) — only root may ({})",
                put_right("chmod go-w")
            ),
            AdminFileProblem::AccessList => write!(
                f,
                "an access list lets someone change {place} — only root may ({})",
                put_right("chmod -N")
            ),
            AdminFileProblem::NotReadable if self.is_folder => write!(
                f,
                "cannot read {place}: this user may not open it (an administrator can allow it: sudo chmod a+rx '{place}')"
            ),
            AdminFileProblem::NotReadable => write!(
                f,
                "cannot read {place}: this user may not open it (an administrator can allow it: sudo chmod a+rx '{}' and sudo chmod a+r '{place}')",
                self.place.parent().unwrap_or(&self.place).display()
            ),
            AdminFileProblem::OwnersIgnored => write!(
                f,
                "the drive that holds {place} ignores who owns a file, so every user may change it"
            ),
            AdminFileProblem::TooLarge { most } => {
                write!(f, "{place} is larger than {most} bytes")
            }
            AdminFileProblem::Io(err) => write!(f, "cannot read {place}: {err}"),
        }
    }
}

impl std::error::Error for AdminFileError {}

pub fn read_admin_file(path: &Path, most: usize) -> Result<Option<Vec<u8>>, AdminFileError> {
    imp::read(path, most)
}

#[cfg(unix)]
mod imp {
    use super::{AdminFileError, AdminFileProblem};
    use crate::access;
    use rustix::fs::{Mode, OFlags, openat};
    use rustix::io::Errno;
    use std::ffi::OsStr;
    use std::fs::File;
    use std::io::{self, Read};
    use std::os::unix::fs::MetadataExt;
    use std::path::{Component, Path};

    const ROOT: u32 = 0;
    const EVERY_BIT: u32 = 0o7777;
    const WRITTEN_BY_OTHERS: u32 = 0o022;

    impl From<io::Error> for AdminFileProblem {
        fn from(err: io::Error) -> Self {
            AdminFileProblem::Io(err)
        }
    }

    pub(super) fn read(path: &Path, most: usize) -> Result<Option<Vec<u8>>, AdminFileError> {
        read_below(Path::new("/"), path, most, ROOT)
    }

    pub(super) fn read_below(
        top: &Path,
        path: &Path,
        most: usize,
        owner: u32,
    ) -> Result<Option<Vec<u8>>, AdminFileError> {
        match walk(top, path, most, owner) {
            Err(err)
                if !matches!(err.why, AdminFileProblem::NotAFullPath)
                    && path.parent().is_some_and(nothing_at) =>
            {
                Ok(None)
            }
            other => other,
        }
    }

    fn nothing_at(path: &Path) -> bool {
        std::fs::symlink_metadata(path).is_err_and(|e| e.kind() == io::ErrorKind::NotFound)
    }

    pub(super) fn walk(
        top: &Path,
        path: &Path,
        most: usize,
        owner: u32,
    ) -> Result<Option<Vec<u8>>, AdminFileError> {
        let names = plain_names(top, path)
            .ok_or_else(|| at(path, false)(AdminFileProblem::NotAFullPath))?;
        let mut place = top.to_owned();
        let mut held = crate::open_without_following(top)
            .map_err(AdminFileProblem::from)
            .and_then(|file| checked_folder(file, owner))
            .map_err(at(&place, true))?;
        let Some((name, folders)) = names.split_last() else {
            return Err(at(&place, true)(AdminFileProblem::NotAFile));
        };
        for folder in folders {
            place.push(folder);
            let Some(next) = open_in(&held, folder).map_err(at(&place, true))? else {
                return Ok(None);
            };
            held = checked_folder(next, owner).map_err(at(&place, true))?;
        }
        place.push(name);
        open_in(&held, name)
            .and_then(|file| {
                file.map(|file| checked_bytes(file, most, owner))
                    .transpose()
            })
            .map_err(at(&place, false))
    }

    fn plain_names<'a>(top: &Path, path: &'a Path) -> Option<Vec<&'a OsStr>> {
        path.strip_prefix(top)
            .ok()?
            .components()
            .map(|part| match part {
                Component::Normal(name) => Some(name),
                _ => None,
            })
            .collect()
    }

    fn at(place: &Path, is_folder: bool) -> impl Fn(AdminFileProblem) -> AdminFileError {
        let place = place.to_owned();
        move |why| AdminFileError {
            place: place.clone(),
            is_folder,
            why,
        }
    }

    fn open_in(folder: &File, name: &OsStr) -> Result<Option<File>, AdminFileProblem> {
        let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK;
        match openat(folder, name, flags, Mode::empty()) {
            Ok(file) => Ok(Some(File::from(file))),
            Err(Errno::NOENT) => Ok(None),
            Err(Errno::LOOP) => Err(AdminFileProblem::Link),
            Err(Errno::ACCESS) => Err(AdminFileProblem::NotReadable),
            Err(other) => Err(AdminFileProblem::Io(other.into())),
        }
    }

    fn checked_folder(folder: File, owner: u32) -> Result<File, AdminFileProblem> {
        if !folder.metadata()?.is_dir() {
            return Err(AdminFileProblem::NotAFolder);
        }
        changed_only_by(&folder, owner)?;
        Ok(folder)
    }

    fn checked_bytes(file: File, most: usize, owner: u32) -> Result<Vec<u8>, AdminFileProblem> {
        if !file.metadata()?.is_file() {
            return Err(AdminFileProblem::NotAFile);
        }
        changed_only_by(&file, owner)?;
        let mut bytes = Vec::new();
        let limit = u64::try_from(most).unwrap_or(u64::MAX).saturating_add(1);
        file.take(limit).read_to_end(&mut bytes)?;
        if bytes.len() > most {
            return Err(AdminFileProblem::TooLarge { most });
        }
        Ok(bytes)
    }

    fn changed_only_by(file: &File, owner: u32) -> Result<(), AdminFileProblem> {
        let meta = file.metadata()?;
        if meta.uid() != owner {
            return Err(AdminFileProblem::OtherOwner { owner: meta.uid() });
        }
        let mode = meta.mode() & EVERY_BIT;
        if mode & WRITTEN_BY_OTHERS != 0 {
            return Err(AdminFileProblem::OthersMayChange { mode });
        }
        if access::owners_are_ignored(file)? {
            return Err(AdminFileProblem::OwnersIgnored);
        }
        if access::lets_someone_change(file)? {
            return Err(AdminFileProblem::AccessList);
        }
        Ok(())
    }
}

#[cfg(not(unix))]
mod imp {
    use super::{AdminFileError, AdminFileProblem};
    use std::io;
    use std::path::Path;

    pub(super) fn read(path: &Path, _: usize) -> Result<Option<Vec<u8>>, AdminFileError> {
        Err(AdminFileError {
            place: path.to_owned(),
            is_folder: false,
            why: AdminFileProblem::Io(io::Error::new(
                io::ErrorKind::Unsupported,
                "a file that only root may change exists only on Linux and macOS",
            )),
        })
    }
}

#[cfg(unix)]
#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};

    const FILE: &str = "rules.txt";
    const HOSTS: &str = if cfg!(target_os = "macos") {
        "/private/etc/hosts"
    } else {
        "/etc/hosts"
    };

    fn me() -> u32 {
        rustix::process::geteuid().as_raw()
    }

    fn top(name: &str) -> PathBuf {
        let top =
            std::env::temp_dir().join(format!("arkguard-admin-file-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&top);
        std::fs::create_dir_all(top.join("folder")).unwrap();
        std::fs::write(top.join("folder").join(FILE), "rules").unwrap();
        for part in [top.clone(), top.join("folder")] {
            allow(&part, 0o755);
        }
        allow(&top.join("folder").join(FILE), 0o644);
        top
    }

    fn allow(path: &Path, mode: u32) {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    fn mine(top: &Path, path: &str) -> Result<Option<Vec<u8>>, AdminFileError> {
        imp::read_below(top, &top.join(path), 64, me())
    }

    fn refused(result: Result<Option<Vec<u8>>, AdminFileError>, place: &Path, what: &str) {
        let err = result.unwrap_err();
        assert_eq!(err.place, place, "{err}");
        assert!(err.to_string().contains(what), "{err}");
    }

    #[test]
    fn plat_7_a_file_of_root_that_only_root_may_change_is_read() {
        let meta = std::fs::metadata(HOSTS).unwrap();
        assert_eq!((meta.uid(), meta.mode() & 0o022), (0, 0), "{HOSTS}");
        assert_eq!(
            read_admin_file(Path::new(HOSTS), 1 << 20).unwrap().unwrap(),
            std::fs::read(HOSTS).unwrap()
        );
        refused(
            read_admin_file(Path::new(HOSTS), 1),
            Path::new(HOSTS),
            "larger than 1 bytes",
        );
    }

    #[test]
    fn plat_7_a_file_that_is_not_there_is_none_when_its_folder_is_safe_or_missing_too() {
        let top = top("none");
        for missing in ["folder/other.txt", "nothing/rules.txt", "nothing/a/b"] {
            assert!(mine(&top, missing).unwrap().is_none(), "{missing}");
        }
        allow(&top, 0o777);
        for missing in ["nothing/rules.txt", "nothing/a/b"] {
            assert!(mine(&top, missing).unwrap().is_none(), "{missing}");
            assert!(
                read_admin_file(&top.join(missing), 64).unwrap().is_none(),
                "{missing}"
            );
        }
        std::fs::remove_dir_all(&top).unwrap();
    }

    #[test]
    fn plat_7_an_unsafe_folder_of_the_locked_rules_is_said_even_when_the_file_is_gone() {
        let top = top("gone");
        let folder = top.join("folder");
        std::fs::remove_file(folder.join(FILE)).unwrap();
        let path = format!("folder/{FILE}");
        assert!(mine(&top, &path).unwrap().is_none());
        for mode in [0o775, 0o777] {
            allow(&folder, mode);
            refused(mine(&top, &path), &folder, "may change");
        }
        allow(&folder, 0o755);
        allow(&top, 0o777);
        refused(mine(&top, &path), &top, "may change");
        allow(&top, 0o755);
        if me() != 0 {
            refused(
                imp::read_below(&top, &top.join(&path), 64, 0),
                &top,
                "must be owned by root",
            );
        }
        std::fs::remove_dir(&folder).unwrap();
        symlink("a-drive-that-is-not-there", &folder).unwrap();
        refused(mine(&top, &path), &folder, "is a link");
        std::fs::remove_dir_all(&top).unwrap();
    }

    #[test]
    fn plat_7_the_folders_of_this_system_above_the_locked_rules_belong_to_root_alone() {
        let above = if cfg!(target_os = "macos") {
            "/Library/Application Support"
        } else {
            "/etc"
        };
        let nothing = Path::new(above).join("arkguard-there-is-no-such-file");
        assert!(
            imp::walk(Path::new("/"), &nothing, 64, 0)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn plat_7_what_puts_it_right_comes_after_looking_at_it() {
        let say = |is_folder, why| {
            let place = PathBuf::from("/a b/c");
            AdminFileError {
                place,
                is_folder,
                why,
            }
            .to_string()
        };
        for command in ["chown root", "chmod go-w", "chmod -N"] {
            let problem = || match command {
                "chown root" => AdminFileProblem::OtherOwner { owner: 5 },
                "chmod go-w" => AdminFileProblem::OthersMayChange { mode: 0o664 },
                _ => AdminFileProblem::AccessList,
            };
            let file = say(false, problem());
            assert!(
                file.contains("read what it says now and then put a checked copy in its place: sudo install -o root -m 644 <checked copy> '/a b/c'"),
                "{file}"
            );
            assert!(
                !file.contains(command),
                "whoever holds the old file open could still write to it: {file}"
            );
            let folder = say(true, problem());
            assert!(
                folder.contains(&format!(
                    "look at what is in it and then set it: sudo {command} '/a b/c'"
                )),
                "{folder}"
            );
        }
        let closed = say(false, AdminFileProblem::NotReadable);
        assert!(
            closed.contains("sudo chmod a+rx '/a b' and sudo chmod a+r '/a b/c'"),
            "{closed}"
        );
    }

    #[test]
    fn plat_7_a_file_or_a_folder_of_another_user_is_refused() {
        if me() == 0 {
            return;
        }
        let top = top("owner");
        let path = format!("folder/{FILE}");
        assert_eq!(mine(&top, &path).unwrap().unwrap(), b"rules");
        assert!(read_admin_file(&top.join(&path), 64).is_err());
        refused(
            imp::read_below(&top, &top.join(&path), 64, 0),
            &top,
            "must be owned by root",
        );
        refused(
            imp::read_below(Path::new("/"), Path::new(HOSTS), 64, me()),
            Path::new("/"),
            "is owned by the user with number 0",
        );
        std::fs::remove_dir_all(&top).unwrap();
    }

    #[test]
    fn plat_7_whatever_others_may_change_on_the_way_is_refused() {
        let top = top("mode");
        let path = format!("folder/{FILE}");
        for (place, plain) in [
            (top.clone(), 0o755),
            (top.join("folder"), 0o755),
            (top.join(&path), 0o644),
        ] {
            for extra in [0o020, 0o002, 0o022] {
                allow(&place, plain | extra);
                refused(mine(&top, &path), &place, "may change");
            }
            allow(&place, plain);
            assert_eq!(mine(&top, &path).unwrap().unwrap(), b"rules");
        }
        allow(&top, 0o1777);
        refused(mine(&top, &path), &top, "permissions 1777");
        allow(&top, 0o755);
        if me() != 0 {
            allow(&top.join(&path), 0o200);
            refused(mine(&top, &path), &top.join(&path), "sudo chmod a+r '");
            allow(&top.join("folder"), 0o000);
            refused(mine(&top, &path), &top.join("folder"), "sudo chmod a+rx '");
            allow(&top.join("folder"), 0o755);
        }
        std::fs::remove_dir_all(&top).unwrap();
    }

    #[test]
    fn plat_7_links_and_other_kinds_of_files_are_refused() {
        let top = top("kind");
        let folder = top.join("folder");
        symlink(FILE, folder.join("link.txt")).unwrap();
        symlink("nowhere", folder.join("lost.txt")).unwrap();
        symlink("folder", top.join("way")).unwrap();
        for name in ["link.txt", "lost.txt"] {
            refused(
                mine(&top, &format!("folder/{name}")),
                &folder.join(name),
                "is a link",
            );
        }
        refused(
            mine(&top, &format!("way/{FILE}")),
            &top.join("way"),
            "is a link",
        );
        refused(mine(&top, "way/nothing.txt"), &top.join("way"), "is a link");
        refused(mine(&top, "folder"), &folder, "not an ordinary file");
        refused(
            mine(&top, &format!("folder/{FILE}/deeper")),
            &folder.join(FILE),
            "not a folder",
        );
        let around = format!("folder/../folder/{FILE}");
        refused(mine(&top, &around), &top.join(&around), "plain full path");
        refused(
            read_admin_file(Path::new("etc/hosts"), 64),
            Path::new("etc/hosts"),
            "plain full path",
        );
        std::fs::remove_dir_all(&top).unwrap();
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn plat_7_an_access_list_that_lets_someone_change_a_part_is_refused() {
        let top = top("list");
        let path = format!("folder/{FILE}");
        let chmod = |args: &[&str], place: &Path| {
            let done = std::process::Command::new("/bin/chmod")
                .args(args)
                .arg(place)
                .status()
                .unwrap();
            assert!(done.success());
        };
        for (place, right) in [
            (top.clone(), "delete_child"),
            (top.join("folder"), "add_file"),
            (top.join(&path), "append"),
        ] {
            chmod(&["+a", "everyone deny delete"], &place);
            chmod(&["+a", "everyone allow readattr"], &place);
            assert_eq!(mine(&top, &path).unwrap().unwrap(), b"rules");
            chmod(&["+a", &format!("everyone allow {right}")], &place);
            refused(mine(&top, &path), &place, "an access list lets someone");
            chmod(&["-N"], &place);
        }
        std::fs::remove_dir_all(&top).unwrap();
    }
}
