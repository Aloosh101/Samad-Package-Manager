//! Directory creation without following package-controlled symlinks.
use crate::error::{SpmError, SpmResult};
use std::{
    ffi::CString,
    fs::File,
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::ffi::OsStrExt,
    },
    path::{Component, Path},
};

pub(crate) fn open_dir(root: &Path, path: &Path, create: bool) -> SpmResult<File> {
    let c =
        CString::new(root.as_os_str().as_bytes()).map_err(|_| SpmError::other("invalid root"))?;
    let fd = unsafe {
        libc::open(
            c.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    let mut dir = unsafe { File::from_raw_fd(fd) };
    for part in path.components() {
        use std::os::unix::fs::MetadataExt;
        let m = dir.metadata()?;
        if m.uid() != unsafe { libc::geteuid() } || m.mode() & 0o022 != 0 {
            return Err(SpmError::other("untrusted directory ancestor"));
        }
        let part = match part {
            Component::RootDir => continue,
            Component::Normal(p) => p,
            _ => return Err(SpmError::other("unsafe directory path")),
        };
        let c = CString::new(part.as_bytes()).map_err(|_| SpmError::other("invalid path"))?;
        let mut fd = unsafe {
            libc::openat(
                dir.as_raw_fd(),
                c.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd < 0
            && create
            && std::io::Error::last_os_error().kind() == std::io::ErrorKind::NotFound
        {
            if unsafe { libc::mkdirat(dir.as_raw_fd(), c.as_ptr(), 0o755) } < 0 {
                return Err(std::io::Error::last_os_error().into());
            }
            dir.sync_all()?;
            fd = unsafe {
                libc::openat(
                    dir.as_raw_fd(),
                    c.as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            };
        }
        if fd < 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        dir = unsafe { File::from_raw_fd(fd) };
    }
    Ok(dir)
}

pub fn ensure_directory_at(
    root: &Path,
    path: &Path,
    mode: u32,
    uid: u32,
    gid: u32,
) -> SpmResult<()> {
    use std::os::unix::fs::MetadataExt;
    if mode & !0o777 != 0 || !path.is_absolute() || path.file_name().is_none() {
        return Err(SpmError::other("invalid directory declaration"));
    }
    let parent = open_dir(root, path.parent().unwrap(), false)?;
    let metadata = parent.metadata()?;
    if metadata.uid() != unsafe { libc::geteuid() } || metadata.mode() & 0o022 != 0 {
        return Err(SpmError::other("untrusted directory parent"));
    }
    let name = CString::new(path.file_name().unwrap().as_bytes())
        .map_err(|_| SpmError::other("invalid directory"))?;
    // Configure an unpublished sibling first. Crashes can leave a private stage,
    // but never a visible target with partially applied ownership or mode.
    let staging = tempfile::Builder::new()
        .prefix(".spm-directory-")
        .tempdir_in(format!("/proc/self/fd/{}", parent.as_raw_fd()))?
        .keep();
    let stage_name = CString::new(staging.file_name().unwrap().as_bytes())
        .map_err(|_| SpmError::other("invalid staging directory"))?;
    let fd = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            stage_name.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    let staged = unsafe { File::from_raw_fd(fd) };
    if unsafe { libc::fchown(fd, uid, gid) } < 0 || unsafe { libc::fchmod(fd, mode) } < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    staged.sync_all()?;
    if unsafe {
        libc::renameat2(
            parent.as_raw_fd(),
            stage_name.as_ptr(),
            parent.as_raw_fd(),
            name.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    } == 0
    {
        parent.sync_all()?;
        return Ok(());
    }
    let error = std::io::Error::last_os_error();
    if error.kind() != std::io::ErrorKind::AlreadyExists {
        return Err(error.into());
    }
    // Only discard the stage created by this call; never remove an existing
    // destination, even when its metadata differs or it is a symlink.
    if unsafe { libc::unlinkat(parent.as_raw_fd(), stage_name.as_ptr(), libc::AT_REMOVEDIR) } < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    parent.sync_all()?;
    let fd = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            name.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    let file = unsafe { File::from_raw_fd(fd) };
    let m = file.metadata()?;
    if m.uid() != uid || m.gid() != gid || m.mode() & 0o7777 != mode {
        return Err(SpmError::other(
            "existing directory metadata differs from declaration",
        ));
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn creates_leaf_and_retries() {
        let t = tempfile::tempdir().unwrap();
        for _ in 0..2 {
            ensure_directory_at(
                t.path(),
                Path::new("/service"),
                0o700,
                unsafe { libc::geteuid() },
                unsafe { libc::getegid() },
            )
            .unwrap();
        }
        assert!(t.path().join("service").is_dir());
        assert_eq!(std::fs::read_dir(t.path()).unwrap().count(), 1);
    }
    #[test]
    fn published_mode_ignores_restrictive_umask() {
        if std::env::var_os("SPM_TEST_DIRECTORY_UMASK_CHILD").is_none() {
            assert!(std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "integration::directories::tests::published_mode_ignores_restrictive_umask"
                ])
                .env("SPM_TEST_DIRECTORY_UMASK_CHILD", "1")
                .status()
                .unwrap()
                .success());
            return;
        }
        // This branch runs in its own test process, avoiding global umask races.
        unsafe {
            libc::umask(0o077);
        }
        let t = tempfile::tempdir().unwrap();
        ensure_directory_at(
            t.path(),
            Path::new("/service"),
            0o755,
            unsafe { libc::geteuid() },
            unsafe { libc::getegid() },
        )
        .unwrap();
        use std::os::unix::fs::MetadataExt;
        assert_eq!(
            std::fs::metadata(t.path().join("service")).unwrap().mode() & 0o777,
            0o755
        );
    }
    #[test]
    fn rejects_symlink_and_foreign_mode() {
        let t = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink("/tmp", t.path().join("escape")).unwrap();
        assert!(ensure_directory_at(
            t.path(),
            Path::new("/escape/x"),
            0o755,
            unsafe { libc::geteuid() },
            unsafe { libc::getegid() }
        )
        .is_err());
        std::fs::create_dir(t.path().join("existing")).unwrap();
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        std::fs::set_permissions(
            t.path().join("existing"),
            std::fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        let original = std::fs::metadata(t.path().join("existing")).unwrap();
        assert!(ensure_directory_at(
            t.path(),
            Path::new("/existing"),
            0o700,
            unsafe { libc::geteuid() },
            unsafe { libc::getegid() }
        )
        .is_err());
        let after = std::fs::metadata(t.path().join("existing")).unwrap();
        assert_eq!(
            (
                original.ino(),
                original.mode(),
                original.uid(),
                original.gid()
            ),
            (after.ino(), after.mode(), after.uid(), after.gid())
        );
    }
}
