// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 astech team
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn attachment_never_accepts_shared_or_untrusted_boundary() {
        assert!(
            AttachedTransaction::attach(std::process::id(), Path::new("/sys/fs/cgroup")).is_err()
        );
        let temp = tempfile::tempdir().unwrap();
        assert!(AttachedTransaction::attach(std::process::id(), temp.path()).is_err());
        assert!(AttachedTransaction::attach(1, Path::new("/sys/fs/cgroup/x")).is_err());
    }
}

use super::{ProcessIdentity, TrackedProcess};
use crate::error::{SpmError, SpmResult};
use std::{
    fs,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum ExternalOutcome {
    Unknown,
    Success,
    Failed,
}
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct AttachmentIdentity {
    pub cgroup: PathBuf,
    pub members: Vec<ProcessIdentity>,
    pub directory_identity: (u64, u64),
}
pub struct AttachedTransaction {
    pub process: TrackedProcess,
    cgroup: PathBuf,
    members: Vec<ProcessIdentity>,
    directory_identity: (u64, u64),
    directory: fs::File,
}
impl AttachedTransaction {
    pub fn attach(pid: u32, cgroup: &Path) -> SpmResult<Self> {
        if unsafe { libc::geteuid() } != 0 {
            return Err(SpmError::permission_denied("Guardian attach requires root"));
        }
        let root = Path::new("/sys/fs/cgroup");
        let canonical = fs::canonicalize(cgroup)?;
        if canonical != cgroup || canonical == root || !canonical.starts_with(root) {
            return Err(SpmError::permission_denied(
                "Guardian requires a dedicated canonical cgroup v2 path",
            ));
        }
        for parent in canonical.ancestors() {
            let meta = fs::symlink_metadata(parent)?;
            if !meta.is_dir() || meta.uid() != 0 || meta.mode() & 0o022 != 0 {
                return Err(SpmError::permission_denied(
                    "Untrusted guardian cgroup ancestry",
                ));
            }
            if parent.starts_with(root) {
                for control in ["cgroup.freeze", "cgroup.procs", "cgroup.threads"] {
                    let control = parent.join(control);
                    if control.exists() {
                        validate_control_file(&control)?;
                    }
                }
            }
        }
        // The hierarchy root must be a real cgroup2 mount, not a fixture directory.
        let file = fs::File::open(root)?;
        use std::os::fd::AsRawFd;
        let mut stat = std::mem::MaybeUninit::<libc::statfs>::uninit();
        if unsafe { libc::fstatfs(file.as_raw_fd(), stat.as_mut_ptr()) } != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        if unsafe { stat.assume_init() }.f_type != libc::CGROUP2_SUPER_MAGIC {
            return Err(SpmError::other("Guardian requires cgroup v2"));
        }
        if fs::read_to_string(canonical.join("cgroup.type"))?.trim() != "domain" {
            return Err(SpmError::other("Guardian requires a domain cgroup"));
        }
        if fs::read_dir(&canonical)?.any(|e| {
            e.map(|e| e.file_type().is_ok_and(|t| t.is_dir()))
                .unwrap_or(true)
        }) {
            return Err(SpmError::other(
                "Guardian does not support nested transaction cgroups",
            ));
        }
        let directory = fs::File::open(&canonical)?;
        let metadata = directory.metadata()?;
        let process = TrackedProcess::capture(pid)?;
        let members = Self::read_members(&canonical)?;
        if !members.contains(&process.identity) {
            return Err(SpmError::other(
                "Requested process is not in the transaction cgroup",
            ));
        }
        let result = Self {
            process,
            cgroup: canonical,
            members,
            directory_identity: (metadata.dev(), metadata.ino()),
            directory,
        };
        result.verify_frozen()?;
        Ok(result)
    }
    pub fn identity(&self) -> AttachmentIdentity {
        AttachmentIdentity {
            cgroup: self.cgroup.clone(),
            members: self.members.clone(),
            directory_identity: self.directory_identity,
        }
    }
    fn read_members(cgroup: &Path) -> SpmResult<Vec<ProcessIdentity>> {
        let text = fs::read_to_string(cgroup.join("cgroup.procs"))?;
        if text.len() > 65536 {
            return Err(SpmError::other("Guardian cgroup is too large"));
        }
        let mut members = Vec::new();
        for line in text.lines() {
            let pid = line
                .parse()
                .map_err(|_| SpmError::other("Invalid cgroup process ID"))?;
            members.push(ProcessIdentity::capture(pid)?);
        }
        members.sort_by_key(|p| p.pid);
        if members.is_empty() {
            return Err(SpmError::other("Guardian transaction cgroup is empty"));
        }
        Ok(members)
    }
    pub fn verify_frozen(&self) -> SpmResult<()> {
        self.process.validate()?;
        for control in ["cgroup.freeze", "cgroup.procs", "cgroup.threads"] {
            validate_control_file(&self.cgroup.join(control))?;
        }
        let meta = fs::symlink_metadata(&self.cgroup)?;
        if !meta.is_dir()
            || meta.uid() != 0
            || meta.mode() & 0o022 != 0
            || (meta.dev(), meta.ino()) != self.directory_identity
        {
            return Err(SpmError::other("Guardian cgroup identity changed"));
        }
        if fs::read_to_string(self.cgroup.join("cgroup.freeze"))?.trim() != "1"
            || !fs::read_to_string(self.cgroup.join("cgroup.events"))?
                .lines()
                .any(|line| line == "frozen 1")
            || Self::read_members(&self.cgroup)? != self.members
        {
            return Err(SpmError::other(
                "Guardian requires all original transaction participants frozen",
            ));
        }
        Ok(())
    }
    pub fn resume(&self) -> SpmResult<()> {
        self.verify_frozen()?;
        fs::write(self.cgroup.join("cgroup.freeze"), "0")?;
        Ok(())
    }
    /// An unlinked pinned cgroup directory proves kernel removal of the
    /// original cgroup, which requires it and its descendants to be empty.
    /// Path absence alone (including a rename) is never completion evidence.
    pub fn wait_boundary(&self) -> SpmResult<CompletionBoundary> {
        loop {
            match fs::symlink_metadata(&self.cgroup) {
                Ok(meta) => {
                    if !meta.is_dir() || (meta.dev(), meta.ino()) != self.directory_identity {
                        return Err(SpmError::other("Guardian cgroup identity changed"));
                    }
                    if self.identity().verify_finished().is_ok() {
                        return Ok(CompletionBoundary { pruned: false });
                    }
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    if self.directory.metadata()?.nlink() != 0 {
                        return Err(SpmError::other("Guardian cgroup moved rather than removed"));
                    }
                    self.identity().verify_pruned()?;
                    return Ok(CompletionBoundary { pruned: true });
                }
                Err(error) => return Err(error.into()),
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
    }
    /// Empty or removed cgroups never provide an executable exit status.
    pub fn wait(&self) -> SpmResult<ExternalOutcome> {
        self.wait_boundary()?;
        Ok(ExternalOutcome::Unknown)
    }
}
/// Constructed only after checking the original cgroup or its pinned inode.
pub struct CompletionBoundary {
    pruned: bool,
}
impl CompletionBoundary {
    pub fn is_pruned(&self) -> bool {
        self.pruned
    }
}
impl AttachmentIdentity {
    pub fn verify_pruned(&self) -> SpmResult<()> {
        match fs::symlink_metadata(&self.cgroup) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            _ => {
                return Err(SpmError::other(
                    "Pruned Guardian cgroup path reappeared or cannot be verified",
                ))
            }
        }
        for member in &self.members {
            match ProcessIdentity::capture(member.pid) {
                Ok(current) if current == *member => {
                    return Err(SpmError::other(
                        "Original Guardian participant is still alive",
                    ))
                }
                Ok(_) => {}
                Err(SpmError::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod recovery_tests {
    use super::*;
    #[test]
    fn populated_cgroup_blocks_acknowledgement_even_after_leader_exit() {
        let temp = tempfile::tempdir().unwrap();
        let meta = fs::metadata(temp.path()).unwrap();
        let identity = AttachmentIdentity {
            cgroup: temp.path().into(),
            members: vec![],
            directory_identity: (meta.dev(), meta.ino()),
        };
        fs::write(temp.path().join("cgroup.events"), "populated 1\nfrozen 0\n").unwrap();
        fs::write(temp.path().join("cgroup.procs"), "123\n").unwrap();
        assert!(identity.verify_finished().is_err());
        fs::write(temp.path().join("cgroup.events"), "populated 0\nfrozen 0\n").unwrap();
        fs::write(temp.path().join("cgroup.procs"), "").unwrap();
        assert!(identity.verify_finished().is_ok());
        fs::write(temp.path().join("cgroup.events"), "populated 1\n").unwrap();
        assert!(identity.verify_finished().is_err());
    }
    #[test]
    fn delegated_control_files_are_rejected() {
        use std::os::unix::fs::PermissionsExt;
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("cgroup.freeze");
        fs::write(&path, "1").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o666)).unwrap();
        assert!(validate_control_file(&path).is_err());
    }
}

impl AttachmentIdentity {
    pub fn verify_finished(&self) -> SpmResult<()> {
        let meta = fs::symlink_metadata(&self.cgroup)?;
        if !meta.is_dir() || (meta.dev(), meta.ino()) != self.directory_identity {
            return Err(SpmError::other(
                "Guardian completion cgroup changed; manual reconciliation required",
            ));
        }
        if !fs::read_to_string(self.cgroup.join("cgroup.procs"))?
            .trim()
            .is_empty()
            || !fs::read_to_string(self.cgroup.join("cgroup.events"))?
                .lines()
                .any(|l| l == "populated 0")
        {
            return Err(SpmError::other(
                "Guardian transaction cgroup is still populated",
            ));
        }
        Ok(())
    }
}
fn validate_control_file(path: &Path) -> SpmResult<()> {
    use std::os::unix::ffi::OsStrExt;
    let meta = fs::symlink_metadata(path)?;
    if !meta.is_file() || meta.uid() != 0 || meta.mode() & 0o022 != 0 {
        return Err(SpmError::permission_denied(
            "Guardian cgroup control file is delegated or writable",
        ));
    }
    let name = std::ffi::CString::new(path.as_os_str().as_bytes())
        .map_err(|_| SpmError::other("Invalid cgroup path"))?;
    let acl = unsafe {
        libc::lgetxattr(
            name.as_ptr(),
            c"system.posix_acl_access".as_ptr(),
            std::ptr::null_mut(),
            0,
        )
    };
    if acl >= 0 {
        return Err(SpmError::permission_denied(
            "Guardian cgroup ACL delegation is unsupported",
        ));
    }
    let error = std::io::Error::last_os_error();
    if !matches!(error.raw_os_error(), Some(libc::ENODATA | libc::ENOTSUP)) {
        return Err(error.into());
    }
    Ok(())
}

#[cfg(test)]
mod privileged_tests {
    use super::*;
    struct Fixture {
        child: std::process::Child,
        cgroup: PathBuf,
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::write(self.cgroup.join("cgroup.freeze"), "0");
            let _ = self.child.kill();
            let _ = self.child.wait();
            let _ = fs::remove_dir(&self.cgroup);
        }
    }
    #[test]
    #[ignore = "requires root and writable cgroup v2; freezes only a disposable sleep child"]
    fn externally_started_frozen_cgroup_attaches_without_spawning() {
        use std::os::unix::process::CommandExt;
        assert_eq!(unsafe { libc::geteuid() }, 0);
        let cgroup = Path::new("/sys/fs/cgroup")
            .join(format!("spm-guardian-test-{:016x}", rand::random::<u64>()));
        fs::create_dir(&cgroup).unwrap();
        let child = std::process::Command::new("/bin/sleep")
            .arg("30")
            .process_group(0)
            .spawn()
            .unwrap();
        let mut fixture = Fixture { child, cgroup };
        fs::write(
            fixture.cgroup.join("cgroup.procs"),
            fixture.child.id().to_string(),
        )
        .unwrap();
        fs::write(fixture.cgroup.join("cgroup.freeze"), "1").unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
        while !fs::read_to_string(fixture.cgroup.join("cgroup.events"))
            .unwrap()
            .lines()
            .any(|line| line == "frozen 1")
        {
            assert!(std::time::Instant::now() < deadline);
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        let attached = AttachedTransaction::attach(fixture.child.id(), &fixture.cgroup).unwrap();
        assert_eq!(attached.identity().members.len(), 1);
        assert!(attached.identity().verify_finished().is_err());
        attached.verify_frozen().unwrap();
        attached.resume().unwrap();
        fixture.child.kill().unwrap();
        fixture.child.wait().unwrap();
        assert_eq!(attached.wait().unwrap(), ExternalOutcome::Unknown);
        attached.identity().verify_finished().unwrap();
    }
}
