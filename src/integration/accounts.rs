//! Locked local system-account updates. An interrupted transaction fails closed.
use crate::error::{SpmError, SpmResult};
use std::{
    fs::{File, OpenOptions},
    io::{Read, Write},
    os::{
        fd::AsRawFd,
        unix::fs::{MetadataExt, OpenOptionsExt},
    },
    path::{Path, PathBuf},
};

unsafe extern "C" {
    fn lckpwdf() -> libc::c_int;
    fn ulckpwdf() -> libc::c_int;
}

fn bad(s: &str) -> SpmError {
    SpmError::other(s)
}
fn valid_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 32
        && s.bytes().enumerate().all(|(i, b)| {
            b.is_ascii_lowercase() || b == b'_' || (i > 0 && (b.is_ascii_digit() || b == b'-'))
        })
}
fn field(s: &str) -> bool {
    !s.is_empty() && !s.bytes().any(|b| b == b':' || b.is_ascii_control())
}
struct Lock {
    file: File,
    live: bool,
}
impl Drop for Lock {
    fn drop(&mut self) {
        unsafe {
            libc::flock(self.file.as_raw_fd(), libc::LOCK_UN);
            if self.live {
                ulckpwdf();
            }
        }
    }
}
struct Db {
    dir: File,
    base: PathBuf,
    _lock: Lock,
    texts: Vec<String>,
    files: Vec<File>,
}
const NAMES: [&str; 4] = ["passwd", "group", "shadow", "gshadow"];
impl Db {
    fn load(root: &Path) -> SpmResult<Self> {
        let dir = super::directories::open_dir(root, Path::new("etc"), false)?;
        let dm = dir.metadata()?;
        if dm.mode() & 0o022 != 0 || dm.uid() != unsafe { libc::geteuid() } {
            return Err(bad("untrusted account directory"));
        }
        let base = PathBuf::from(format!("/proc/self/fd/{}", dir.as_raw_fd()));
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(base.join(".spm-accounts.lock"))?;
        let m = file.metadata()?;
        if !m.is_file() || m.nlink() != 1 || m.uid() != dm.uid() || m.mode() & 0o077 != 0 {
            return Err(bad("untrusted account lock"));
        }
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) } < 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        let live = root == Path::new("/");
        let mut lock = Lock { file, live: false };
        if live && unsafe { lckpwdf() } != 0 {
            return Err(bad("cannot lock system account database"));
        }
        lock.live = live;
        if base
            .join(".spm-accounts.pending")
            .symlink_metadata()
            .is_ok()
        {
            return Err(bad(
                "interrupted account transaction requires reconciliation; refusing further writes",
            ));
        }
        let mut texts = Vec::new();
        let mut files = Vec::new();
        for (i, name) in NAMES.iter().enumerate() {
            let mut f = OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(base.join(name))?;
            let m = f.metadata()?;
            if !m.is_file()
                || m.nlink() != 1
                || m.uid() != dm.uid()
                || m.mode() & 0o022 != 0
                || (i >= 2 && m.mode() & 0o007 != 0)
            {
                return Err(bad("untrusted account file metadata"));
            }
            let mut s = String::new();
            f.read_to_string(&mut s)?;
            let count = [7, 4, 9, 4][i];
            let mut seen = std::collections::HashSet::new();
            let mut ids = std::collections::HashSet::new();
            for line in s.lines() {
                let p: Vec<_> = line.split(':').collect();
                if p.len() != count
                    || !valid_name(p[0])
                    || !seen.insert(p[0].to_owned())
                    || line.bytes().any(|b| b.is_ascii_control())
                {
                    return Err(bad("malformed account database"));
                }
                if i < 2
                    && (p[2].parse::<u32>().is_err()
                        || !ids.insert(p[2].parse::<u32>().unwrap_or(u32::MAX)))
                {
                    return Err(bad("malformed account identifier"));
                }
                if (i == 0 && p[3].parse::<u32>().is_err())
                    || (i == 2
                        && p[2..]
                            .iter()
                            .any(|f| !f.is_empty() && f.parse::<i64>().is_err()))
                {
                    return Err(bad("malformed account fields"));
                }
            }
            texts.push(s);
            files.push(f);
        }
        Ok(Self {
            dir,
            base,
            _lock: lock,
            texts,
            files,
        })
    }
    fn append(&mut self, i: usize, line: String) {
        if !self.texts[i].is_empty() && !self.texts[i].ends_with('\n') {
            self.texts[i].push('\n');
        }
        self.texts[i].push_str(&line);
        self.texts[i].push('\n');
    }
    fn commit(self) -> SpmResult<()> {
        // Stage and sync every file before recording durable intent. Never guess at
        // recovery after a crash: retain the intent and staged files for inspection.
        for (i, name) in NAMES.iter().enumerate() {
            let mut f = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW)
                .open(self.base.join(format!(".spm-{name}.new")))?;
            let m = self.files[i].metadata()?;
            if unsafe { libc::fchown(f.as_raw_fd(), m.uid(), m.gid()) } < 0
                || unsafe { libc::fchmod(f.as_raw_fd(), m.mode() & 0o7777) } < 0
            {
                return Err(std::io::Error::last_os_error().into());
            }
            copy_xattrs(&self.files[i], &f)?;
            f.write_all(self.texts[i].as_bytes())?;
            f.sync_all()?;
        }
        let mut intent = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(self.base.join(".spm-accounts.pending"))?;
        intent.write_all(b"SPM account transaction v1: staged passwd group shadow gshadow; reconcile before further writes\n")?;
        intent.sync_all()?;
        self.dir.sync_all()?;
        for name in NAMES {
            std::fs::rename(
                self.base.join(format!(".spm-{name}.new")),
                self.base.join(name),
            )?;
            self.dir.sync_all()?;
        }
        std::fs::remove_file(self.base.join(".spm-accounts.pending"))?;
        self.dir.sync_all()?;
        Ok(())
    }
}
fn copy_xattrs(from: &File, to: &File) -> SpmResult<()> {
    let n = unsafe { libc::flistxattr(from.as_raw_fd(), std::ptr::null_mut(), 0) };
    if n < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    let mut names = vec![0u8; n as usize];
    if unsafe { libc::flistxattr(from.as_raw_fd(), names.as_mut_ptr().cast(), names.len()) } != n {
        return Err(bad("account xattrs changed"));
    }
    for name in names.split_inclusive(|b| *b == 0) {
        let n = unsafe {
            libc::fgetxattr(
                from.as_raw_fd(),
                name.as_ptr().cast(),
                std::ptr::null_mut(),
                0,
            )
        };
        if n < 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        let mut value = vec![0u8; n as usize];
        if unsafe {
            libc::fgetxattr(
                from.as_raw_fd(),
                name.as_ptr().cast(),
                value.as_mut_ptr().cast(),
                value.len(),
            )
        } != n
            || unsafe {
                libc::fsetxattr(
                    to.as_raw_fd(),
                    name.as_ptr().cast(),
                    value.as_ptr().cast(),
                    value.len(),
                    0,
                )
            } < 0
        {
            return Err(bad("cannot preserve account xattrs"));
        }
    }
    Ok(())
}
fn rows(s: &str) -> impl Iterator<Item = Vec<&str>> {
    s.lines().map(|l| l.split(':').collect())
}
fn id(s: &str, requested: Option<u32>) -> SpmResult<u32> {
    let used: Vec<u32> = rows(s).filter_map(|p| p[2].parse().ok()).collect();
    let n = requested
        .or_else(|| (100..=999).find(|n| !used.contains(n)))
        .ok_or_else(|| bad("system identifier range exhausted"))?;
    if n == 0 || used.contains(&n) {
        return Err(bad("account identifier collision"));
    }
    Ok(n)
}
pub fn ensure_group_at(root: &Path, name: &str, gid: Option<u32>) -> SpmResult<()> {
    if !valid_name(name) {
        return Err(bad("invalid group name"));
    }
    let mut d = Db::load(root)?;
    if let Some(p) = rows(&d.texts[1]).find(|p| p[0] == name) {
        if gid.is_some_and(|g| p[2].parse::<u32>().ok() != Some(g))
            || !rows(&d.texts[3]).any(|p| p[0] == name)
        {
            return Err(bad("existing group differs"));
        }
        return Ok(());
    }
    if rows(&d.texts[3]).any(|p| p[0] == name) {
        return Err(bad("orphan gshadow entry"));
    }
    let g = id(&d.texts[1], gid)?;
    d.append(1, format!("{name}:x:{g}:"));
    d.append(3, format!("{name}:!::"));
    d.commit()
}
pub fn ensure_user_at(
    root: &Path,
    name: &str,
    uid: Option<u32>,
    group: &str,
    home: &str,
    shell: &str,
) -> SpmResult<()> {
    ensure_user_with_description_at(root, name, uid, group, home, shell, "")
}
/// Create a locked account with a validated GECOS description.
#[allow(clippy::too_many_arguments)]
pub fn ensure_user_with_description_at(
    root: &Path,
    name: &str,
    uid: Option<u32>,
    group: &str,
    home: &str,
    shell: &str,
    description: &str,
) -> SpmResult<()> {
    if description
        .bytes()
        .any(|b| b == b':' || b.is_ascii_control())
    {
        return Err(bad("invalid account description"));
    }
    if !valid_name(name)
        || !valid_name(group)
        || !field(home)
        || !field(shell)
        || !home.starts_with('/')
        || !shell.starts_with('/')
    {
        return Err(bad("invalid user declaration"));
    }
    let mut d = Db::load(root)?;
    let g = rows(&d.texts[1])
        .find(|p| p[0] == group)
        .ok_or_else(|| bad("primary group missing"))?[2]
        .to_owned();
    if let Some(p) = rows(&d.texts[0]).find(|p| p[0] == name) {
        if uid.is_some_and(|u| p[2].parse::<u32>().ok() != Some(u))
            || p[3] != g
            || p[4] != description
            || p[5] != home
            || p[6] != shell
            || !rows(&d.texts[2]).any(|p| p[0] == name)
        {
            return Err(bad("existing user differs"));
        }
        return Ok(());
    }
    if rows(&d.texts[2]).any(|p| p[0] == name) {
        return Err(bad("orphan shadow entry"));
    }
    let u = id(&d.texts[0], uid)?;
    d.append(0, format!("{name}:x:{u}:{g}:{description}:{home}:{shell}"));
    d.append(2, format!("{name}:!:0:0:99999:7:::"));
    d.commit()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    fn fixture() -> tempfile::TempDir {
        let t = tempfile::tempdir().unwrap();
        std::fs::create_dir(t.path().join("etc")).unwrap();
        for (i, name) in NAMES.iter().enumerate() {
            std::fs::write(
                t.path().join("etc").join(name),
                [
                    "root:x:0:0::/root:/bin/sh",
                    "root:x:0:",
                    "root:!:0:0:99999:7:::",
                    "root:!::",
                ][i],
            )
            .unwrap();
            std::fs::set_permissions(
                t.path().join("etc").join(name),
                std::fs::Permissions::from_mode(if i < 2 { 0o644 } else { 0o600 }),
            )
            .unwrap();
        }
        t
    }
    #[test]
    fn creates_locked_accounts_idempotently() {
        let t = fixture();
        ensure_group_at(t.path(), "daemonx", Some(200)).unwrap();
        ensure_user_at(
            t.path(),
            "daemonx",
            Some(201),
            "daemonx",
            "/var/empty",
            "/bin/false",
        )
        .unwrap();
        ensure_group_at(t.path(), "daemonx", Some(200)).unwrap();
        ensure_user_at(
            t.path(),
            "daemonx",
            Some(201),
            "daemonx",
            "/var/empty",
            "/bin/false",
        )
        .unwrap();
        let s = std::fs::read_to_string(t.path().join("etc/passwd")).unwrap();
        assert_eq!(s.matches("daemonx:").count(), 1);
        assert!(s.contains("\ndaemonx:x:201:200::/var/empty:/bin/false\n"));
        assert!(ensure_group_at(t.path(), "collision", Some(200)).is_err());
        assert!(ensure_user_at(t.path(), "bad:name", None, "daemonx", "/x", "/bin/false").is_err());
    }
    #[test]
    fn descriptions_are_preserved_and_injection_rejected() {
        let t = fixture();
        ensure_group_at(t.path(), "service", None).unwrap();
        ensure_user_with_description_at(
            t.path(),
            "service",
            None,
            "service",
            "/",
            "/bin/false",
            "Service account",
        )
        .unwrap();
        assert!(std::fs::read_to_string(t.path().join("etc/passwd"))
            .unwrap()
            .contains(":Service account:/:/bin/false"));
        assert!(ensure_user_with_description_at(
            t.path(),
            "other",
            None,
            "service",
            "/",
            "/bin/false",
            "bad:field"
        )
        .is_err());
    }
    #[test]
    fn refuses_pending_or_symlink() {
        let t = fixture();
        std::fs::write(t.path().join("etc/.spm-accounts.pending"), "intent").unwrap();
        assert!(ensure_group_at(t.path(), "new", None).is_err());
        std::fs::remove_file(t.path().join("etc/.spm-accounts.pending")).unwrap();
        std::fs::remove_file(t.path().join("etc/group")).unwrap();
        std::os::unix::fs::symlink("/etc/group", t.path().join("etc/group")).unwrap();
        assert!(ensure_group_at(t.path(), "new", None).is_err());
    }
}
