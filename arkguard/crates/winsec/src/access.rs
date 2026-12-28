pub(crate) use imp::{clear_list, has_list, lets_someone_change, owners_are_ignored};

#[cfg(not(target_os = "macos"))]
mod imp {
    use std::fs::File;
    use std::io;

    pub(crate) fn has_list(_: &File) -> io::Result<bool> {
        Ok(false)
    }

    pub(crate) fn lets_someone_change(_: &File) -> io::Result<bool> {
        Ok(false)
    }

    pub(crate) fn clear_list(_: &File) -> io::Result<()> {
        Ok(())
    }

    pub(crate) fn owners_are_ignored(_: &File) -> io::Result<bool> {
        Ok(false)
    }
}

#[cfg(target_os = "macos")]
#[allow(
    unsafe_code,
    reason = "the access list calls of macOS take an open file that lives for the call and give a pointer that is freed once"
)]
mod imp {
    use std::ffi::{c_int, c_void};
    use std::fs::File;
    use std::io;
    use std::os::fd::AsRawFd;

    const EXTENDED: c_int = 0x0000_0100;
    const FIRST_ENTRY: c_int = 0;
    const NEXT_ENTRY: c_int = -1;
    const DENIES: c_int = 2;

    const READ: u64 = 1 << 1;
    const EXECUTE: u64 = 1 << 3;
    const READ_ATTRIBUTES: u64 = 1 << 7;
    const READ_EXTENDED: u64 = 1 << 9;
    const READ_SECURITY: u64 = 1 << 11;
    const SYNCHRONIZE: u64 = 1 << 20;
    const CHANGES_NOTHING: u64 =
        READ | EXECUTE | READ_ATTRIBUTES | READ_EXTENDED | READ_SECURITY | SYNCHRONIZE;

    unsafe extern "C" {
        fn acl_get_fd_np(file: c_int, kind: c_int) -> *mut c_void;
        fn acl_set_fd_np(file: c_int, list: *mut c_void, kind: c_int) -> c_int;
        fn acl_get_entry(list: *mut c_void, which: c_int, entry: *mut *mut c_void) -> c_int;
        fn acl_get_tag_type(entry: *mut c_void, tag: *mut c_int) -> c_int;
        fn acl_get_permset_mask_np(entry: *mut c_void, mask: *mut u64) -> c_int;
        fn acl_init(count: c_int) -> *mut c_void;
        fn acl_free(what: *mut c_void) -> c_int;
    }

    struct List(*mut c_void);

    impl Drop for List {
        fn drop(&mut self) {
            unsafe { acl_free(self.0) };
        }
    }

    impl List {
        fn entry(&self, which: c_int) -> Option<*mut c_void> {
            let mut entry = std::ptr::null_mut();
            (unsafe { acl_get_entry(self.0, which, &raw mut entry) } == 0).then_some(entry)
        }
    }

    fn none_there(err: &io::Error) -> bool {
        matches!(
            err.raw_os_error(),
            Some(libc::ENOENT | libc::ENOTSUP | libc::EOPNOTSUPP)
        )
    }

    fn list_of(file: &File) -> io::Result<Option<List>> {
        let list = unsafe { acl_get_fd_np(file.as_raw_fd(), EXTENDED) };
        if !list.is_null() {
            return Ok(Some(List(list)));
        }
        let err = io::Error::last_os_error();
        if none_there(&err) { Ok(None) } else { Err(err) }
    }

    pub(crate) fn has_list(file: &File) -> io::Result<bool> {
        Ok(list_of(file)?.is_some_and(|list| list.entry(FIRST_ENTRY).is_some()))
    }

    pub(crate) fn lets_someone_change(file: &File) -> io::Result<bool> {
        let Some(list) = list_of(file)? else {
            return Ok(false);
        };
        let mut next = list.entry(FIRST_ENTRY);
        while let Some(entry) = next {
            let (mut tag, mut mask) = (0, 0);
            if unsafe { acl_get_tag_type(entry, &raw mut tag) } != 0
                || unsafe { acl_get_permset_mask_np(entry, &raw mut mask) } != 0
            {
                return Err(io::Error::last_os_error());
            }
            if tag != DENIES && mask & !CHANGES_NOTHING != 0 {
                return Ok(true);
            }
            next = list.entry(NEXT_ENTRY);
        }
        Ok(false)
    }

    pub(crate) fn clear_list(file: &File) -> io::Result<()> {
        if !has_list(file)? {
            return Ok(());
        }
        let empty = unsafe { acl_init(1) };
        if empty.is_null() {
            return Err(io::Error::last_os_error());
        }
        let empty = List(empty);
        if unsafe { acl_set_fd_np(file.as_raw_fd(), empty.0, EXTENDED) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    pub(crate) fn owners_are_ignored(file: &File) -> io::Result<bool> {
        let flags = rustix::fs::fstatfs(file)?.f_flags;
        Ok(flags & libc::MNT_IGNORE_OWNERSHIP.cast_unsigned() != 0)
    }
}

#[cfg(target_os = "macos")]
#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::File;

    #[test]
    fn plat_7_an_access_list_of_macos_is_read_entry_by_entry() {
        let folder =
            std::env::temp_dir().join(format!("arkguard-access-list-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&folder);
        std::fs::create_dir_all(&folder).unwrap();
        let changes = |rules: &[&str]| {
            let clean = std::process::Command::new("/bin/chmod")
                .arg("-N")
                .arg(&folder)
                .status()
                .unwrap();
            assert!(clean.success());
            for rule in rules {
                let done = std::process::Command::new("/bin/chmod")
                    .args(["+a", rule])
                    .arg(&folder)
                    .status()
                    .unwrap();
                assert!(done.success(), "{rule}");
            }
            let held = File::open(&folder).unwrap();
            assert_eq!(has_list(&held).unwrap(), !rules.is_empty(), "{rules:?}");
            lets_someone_change(&held).unwrap()
        };
        for harmless in [
            &[][..],
            &["everyone deny delete"],
            &["everyone deny add_file,delete_child,chown"],
            &["everyone allow list,search,readattr,readextattr,readsecurity"],
        ] {
            assert!(!changes(harmless), "{harmless:?}");
        }
        for right in [
            "add_file",
            "add_subdirectory",
            "delete",
            "delete_child",
            "writeattr",
            "writeextattr",
            "writesecurity",
            "chown",
        ] {
            assert!(changes(&[&format!("everyone allow {right}")]), "{right}");
        }
        assert!(changes(&[
            "everyone deny delete",
            "everyone allow list",
            "everyone allow add_file"
        ]));
        assert!(!changes(&[]));
        std::fs::remove_dir_all(&folder).unwrap();
    }
}
