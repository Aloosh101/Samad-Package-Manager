// SPDX-License-Identifier: GPL-3.0-or-later
//! Home mutations must never run with daemon authority, even with safe dirfds.
use crate::error::{SpmError, SpmResult};
use std::ffi::{CString, OsStr};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request { pub uid: u32, pub home: PathBuf, pub package: PathBuf, pub remove: bool }
fn bad(reason: &str) -> SpmError { SpmError::other(reason) }
fn c(value: &OsStr) -> SpmResult<CString> { CString::new(value.as_bytes()).map_err(|_| bad("NUL in user link path")) }
fn owned(fd: i32) -> SpmResult<OwnedFd> {
    if fd < 0 { return Err(std::io::Error::last_os_error().into()); }
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}
fn open_dir(parent: &OwnedFd, name: &OsStr, create: bool) -> SpmResult<OwnedFd> {
    let name = c(name)?;
    if create && unsafe { libc::mkdirat(parent.as_raw_fd(), name.as_ptr(), 0o755) } != 0 {
        let error = std::io::Error::last_os_error();
        if error.kind() != std::io::ErrorKind::AlreadyExists { return Err(error.into()); }
    }
    owned(unsafe { libc::openat(parent.as_raw_fd(), name.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC) })
}
fn home_bin(home: &Path, create: bool) -> SpmResult<OwnedFd> {
    if !home.is_absolute() || home == Path::new("/") { return Err(bad("Invalid user home")); }
    let mut directory = owned(unsafe { libc::open(c"/".as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC) })?;
    for part in home.components() {
        match part {
            Component::RootDir => {},
            Component::Normal(name) => { directory = open_dir(&directory, name, false)?; },
            _ => return Err(bad("Unsafe user home component")),
        }
    }
    for name in [".local", "bin"] { directory = open_dir(&directory, OsStr::new(name), create)?; }
    Ok(directory)
}
fn read_link(directory: &OwnedFd, name: &CString) -> SpmResult<Option<PathBuf>> {
    let mut buffer = vec![0u8; 65536];
    let count = unsafe { libc::readlinkat(directory.as_raw_fd(), name.as_ptr(), buffer.as_mut_ptr().cast(), buffer.len()) };
    if count < 0 {
        let error = std::io::Error::last_os_error();
        if matches!(error.raw_os_error(), Some(libc::ENOENT | libc::EINVAL)) { return Ok(None); }
        return Err(error.into());
    }
    if count as usize == buffer.len() { return Err(bad("Oversized user launcher target")); }
    buffer.truncate(count as usize);
    Ok(Some(PathBuf::from(OsStr::from_bytes(&buffer))))
}

pub fn execute(request: &Request) -> SpmResult<Vec<String>> {
    let uid = unsafe { libc::getuid() };
    if uid == 0 || unsafe { libc::geteuid() } != uid || request.uid != uid { return Err(bad("User home worker requires the authenticated ordinary-user identity")); }
    if !request.package.is_absolute() || request.package.canonicalize()? != request.package { return Err(bad("Package path must be canonical")); }
    let directory = match home_bin(&request.home, !request.remove) {
        Ok(directory) => directory,
        Err(SpmError::Io(error)) if request.remove && error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error),
    };
    let mut targets = std::collections::BTreeMap::new();
    for subdirectory in ["usr/bin", "usr/local/bin", "bin"] {
        let source = request.package.join(subdirectory);
        if !source.is_dir() { continue; }
        for entry in std::fs::read_dir(source)? {
            let entry = entry?;
            let kind = entry.file_type()?;
            if !kind.is_file() && !kind.is_symlink() { continue; }
            let name = entry.file_name();
            if name.to_str().is_none() { return Err(bad("Non-UTF8 user command name")); }
            if targets.len() >= 10000 { return Err(bad("Too many user commands")); }
            targets.entry(name).or_insert(entry.path());
        }
    }
    // Preflight collisions before creating any links. Never replace an unrelated
    // regular file or symlink, including when the client supplied --replace.
    for (name, source) in &targets {
        let name = c(name)?;
        let existing = read_link(&directory, &name)?;
        if request.remove { continue; }
        let mut status = std::mem::MaybeUninit::<libc::stat>::uninit();
        if unsafe { libc::fstatat(directory.as_raw_fd(), name.as_ptr(), status.as_mut_ptr(), libc::AT_SYMLINK_NOFOLLOW) } == 0 {
            if existing.as_ref() != Some(source) { return Err(bad("User launcher collision; existing files are preserved")); }
        } else if std::io::Error::last_os_error().kind() != std::io::ErrorKind::NotFound {
            return Err(std::io::Error::last_os_error().into());
        }
    }
    let mut names = Vec::new();
    for (name, source) in targets {
        let component = c(&name)?;
        if request.remove {
            if read_link(&directory, &component)?.as_ref() == Some(&source)
                && unsafe { libc::unlinkat(directory.as_raw_fd(), component.as_ptr(), 0) } != 0 {
                return Err(std::io::Error::last_os_error().into());
            }
        } else if read_link(&directory, &component)?.as_ref() != Some(&source) {
            let source = c(source.as_os_str())?;
            if unsafe { libc::symlinkat(source.as_ptr(), directory.as_raw_fd(), component.as_ptr()) } != 0 { return Err(std::io::Error::last_os_error().into()); }
        }
        names.push(name.into_string().map_err(|_| bad("Invalid user command"))?);
    }
    Ok(names)
}

pub fn dispatch(request: Request) -> SpmResult<Vec<String>> {
    if unsafe { libc::geteuid() } != 0 { return execute(&request); }
    if request.uid == 0 { return Err(bad("User installation cannot target root")); }
    let account = nix::unistd::User::from_uid(nix::unistd::Uid::from_raw(request.uid)).map_err(|error| bad(&error.to_string()))?
        .ok_or_else(|| bad("Authenticated user no longer exists"))?;
    if account.dir != request.home { return Err(bad("User home differs from authenticated account")); }
    let helper = std::env::current_exe()?.with_file_name("spm-sandbox-worker");
    for path in helper.ancestors() {
        let metadata = std::fs::symlink_metadata(path)?;
        if metadata.uid() != 0 || metadata.mode() & 0o022 != 0 || (path == helper && !metadata.is_file()) || (path != helper && !metadata.is_dir()) { return Err(bad("Untrusted user filesystem worker")); }
    }
    let mut command = std::process::Command::new(helper);
    command.current_dir("/").env_clear().arg("--user-links").arg(serde_json::to_string(&request)?);
    let uid = request.uid;
    let gid = account.gid.as_raw();
    use std::os::unix::process::CommandExt;
    unsafe { command.pre_exec(move || {
        if libc::syscall(libc::SYS_close_range, 3u32, u32::MAX, libc::CLOSE_RANGE_CLOEXEC) != 0 { return Err(std::io::Error::last_os_error()); }
        if libc::setgroups(0, std::ptr::null()) != 0 || libc::setgid(gid) != 0 || libc::setuid(uid) != 0 || libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 { return Err(std::io::Error::last_os_error()); }
        Ok(())
    }); }
    let result = command.output()?;
    if !result.status.success() { return Err(bad(&format!("Unprivileged user filesystem operation failed: {}", String::from_utf8_lossy(&result.stderr)))); }
    Ok(serde_json::from_slice(&result.stdout)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn fixture() -> (tempfile::TempDir, Request) {
        let root = tempfile::tempdir().unwrap();
        let package = root.path().join("package");
        std::fs::create_dir_all(package.join("usr/bin")).unwrap();
        std::fs::write(package.join("usr/bin/program"), b"fixture").unwrap();
        let home = root.path().join("home");
        std::fs::create_dir_all(home.join(".local/bin")).unwrap();
        let request = Request { uid: unsafe { libc::getuid() }, home, package, remove: false };
        (root, request)
    }
    #[test]
    fn symlinked_user_directories_cannot_reach_a_victim() {
        if unsafe { libc::getuid() } == 0 { return; }
        for component in [".local/bin", ".local"] {
            let (root, request) = fixture();
            let victim = root.path().join("victim");
            std::fs::create_dir(&victim).unwrap();
            std::fs::write(victim.join("program"), b"protected").unwrap();
            std::fs::remove_dir_all(request.home.join(component)).unwrap();
            std::os::unix::fs::symlink(&victim, request.home.join(component)).unwrap();
            assert!(execute(&request).is_err());
            let mut removal = request;
            removal.remove = true;
            assert!(execute(&removal).is_err());
            assert_eq!(std::fs::read(victim.join("program")).unwrap(), b"protected");
        }
    }
    #[test]
    fn foreign_files_and_replaced_launchers_are_preserved() {
        if unsafe { libc::getuid() } == 0 { return; }
        let (_root, mut request) = fixture();
        let destination = request.home.join(".local/bin/program");
        std::fs::write(&destination, b"unowned").unwrap();
        assert!(execute(&request).is_err());
        request.remove = true;
        execute(&request).unwrap();
        assert_eq!(std::fs::read(&destination).unwrap(), b"unowned");
        std::fs::remove_file(&destination).unwrap();
        request.remove = false;
        execute(&request).unwrap();
        assert_eq!(std::fs::read_link(&destination).unwrap(), request.package.join("usr/bin/program"));
        request.remove = true;
        execute(&request).unwrap();
        assert!(!destination.is_symlink());
        request.remove = false;
        execute(&request).unwrap();
        std::fs::remove_file(&destination).unwrap();
        std::os::unix::fs::symlink("/some/external/file", &destination).unwrap();
        request.remove = true;
        execute(&request).unwrap();
        assert_eq!(std::fs::read_link(destination).unwrap(), Path::new("/some/external/file"));
    }
    #[test]
    fn pinned_directory_fd_resists_parent_replacement() {
        if unsafe { libc::getuid() } == 0 { return; }
        let (root, request) = fixture();
        let directory = home_bin(&request.home, false).unwrap();
        let bin = request.home.join(".local/bin");
        let previous = request.home.join(".local/previous");
        std::fs::rename(&bin, &previous).unwrap();
        let victim = root.path().join("victim");
        std::fs::create_dir(&victim).unwrap();
        std::os::unix::fs::symlink(&victim, bin).unwrap();
        assert_eq!(unsafe { libc::symlinkat(c"target".as_ptr(), directory.as_raw_fd(), c"program".as_ptr()) }, 0);
        assert!(previous.join("program").is_symlink());
        assert!(!victim.join("program").exists());
    }
    #[test]
    fn identity_mismatch_is_rejected_before_home_access() {
        let (_root, mut request) = fixture();
        request.uid = 0;
        assert!(execute(&request).is_err());
    }
}

#[cfg(test)]
mod privileged_fixture {
    use super::*;
    #[test]
    #[ignore = "root only inside the dedicated disposable chroot fixture, never on host paths"]
    fn daemon_dispatch_drops_identity_and_cannot_delete_root_victim() {
        assert_eq!(std::fs::read("/.spm-security-fixture").unwrap(), b"disposable-spm-user-links-fixture");
        assert_eq!(unsafe { libc::getuid() }, 0);
        let mut request = Request { uid: 1000, home: "/home/fixture".into(), package: "/package".into(), remove: false };
        dispatch(Request { uid: request.uid, home: request.home.clone(), package: request.package.clone(), remove: false }).unwrap();
        let destination = request.home.join(".local/bin/program");
        assert_eq!(std::fs::symlink_metadata(&destination).unwrap().uid(), 1000, "launcher must be created by the ordinary user");
        request.remove = true;
        dispatch(Request { uid: request.uid, home: request.home.clone(), package: request.package.clone(), remove: true }).unwrap();
        assert!(!destination.is_symlink());
        std::fs::remove_dir(request.home.join(".local/bin")).unwrap();
        std::os::unix::fs::symlink("/victim", request.home.join(".local/bin")).unwrap();
        assert!(dispatch(Request { uid: request.uid, home: request.home.clone(), package: request.package.clone(), remove: false }).is_err());
        assert!(dispatch(request).is_err());
        assert_eq!(std::fs::read("/victim/program").unwrap(), b"root-only-victim");
        assert!(!std::fs::symlink_metadata("/victim/program").unwrap().is_symlink());
    }
}
