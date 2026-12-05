// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 astech team

//! Cooperative native-manager handoff. A trusted daemon approves an explicit
//! SPM-owned file plan before a gated native manager can mutate the filesystem.
//! Interrupted or failed native operations retain backups and require repair;
//! this module never claims to roll back arbitrary external manager side effects.
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::Write;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
#[cfg(test)]
use std::os::unix::fs::MetadataExt;
use std::os::unix::fs::PermissionsExt;
#[cfg(test)]
use std::os::unix::process::CommandExt;
use std::path::{Component, Path, PathBuf};
#[cfg(test)]
use std::process::{Child, Command, ExitStatus};
#[cfg(test)]
use std::time::Duration;

pub mod completion;
pub mod process;

use crate::error::{SpmError, SpmResult};
use crate::package::journal::{self, FsJournal};
use crate::types::{FileAction, InstallOrigin};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessIdentity {
    pub pid: u32,
    pub process_group: u32,
    pub start_ticks: u64,
    pub boot_id: String,
}
impl ProcessIdentity {
    pub fn capture(pid: u32) -> SpmResult<Self> {
        if pid <= 1 || pid > i32::MAX as u32 {
            return Err(SpmError::other("Invalid guardian process ID"));
        }
        let stat = fs::read_to_string(format!("/proc/{pid}/stat"))?;
        let fields: Vec<_> = stat
            .rsplit_once(')')
            .ok_or_else(|| SpmError::other("Invalid process stat"))?
            .1
            .split_whitespace()
            .collect();
        let parse = |index: usize| -> SpmResult<u64> {
            fields
                .get(index)
                .ok_or_else(|| SpmError::other("Truncated process stat"))?
                .parse()
                .map_err(|_| SpmError::other("Invalid process identity"))
        };
        Ok(Self {
            pid,
            process_group: u32::try_from(parse(2)?)
                .map_err(|_| SpmError::other("Invalid process group"))?,
            start_ticks: parse(19)?,
            boot_id: fs::read_to_string("/proc/sys/kernel/random/boot_id")?
                .trim()
                .into(),
        })
    }
    fn open_pidfd(&self) -> SpmResult<OwnedFd> {
        if Self::capture(self.pid)? != *self {
            return Err(SpmError::other(
                "Process identity changed; refusing to signal reused PID",
            ));
        }
        // SAFETY: pidfd_open takes scalar arguments and returns a new owned fd.
        let raw = unsafe { libc::syscall(libc::SYS_pidfd_open, self.pid, 0) };
        if raw < 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        // SAFETY: successful pidfd_open returned a distinct valid descriptor.
        let fd = unsafe { OwnedFd::from_raw_fd(raw as i32) };
        if Self::capture(self.pid)? != *self {
            return Err(SpmError::other("Process changed while acquiring pidfd"));
        }
        Ok(fd)
    }
}

pub struct TrackedProcess {
    pub identity: ProcessIdentity,
    pidfd: OwnedFd,
}
impl TrackedProcess {
    fn capture(pid: u32) -> SpmResult<Self> {
        let identity = ProcessIdentity::capture(pid)?;
        let pidfd = identity.open_pidfd()?;
        Ok(Self { identity, pidfd })
    }
    fn validate(&self) -> SpmResult<()> {
        if ProcessIdentity::capture(self.identity.pid)? != self.identity {
            return Err(SpmError::other(
                "Guardian process identity no longer matches",
            ));
        }
        Ok(())
    }
    pub fn is_stopped(&self) -> SpmResult<bool> {
        self.validate()?;
        let stat = fs::read_to_string(format!("/proc/{}/stat", self.identity.pid))?;
        let state = stat
            .rsplit_once(')')
            .and_then(|(_, rest)| rest.split_whitespace().next());
        Ok(matches!(state, Some("T" | "t")))
    }
    fn signal(&self, signal: i32) -> SpmResult<()> {
        self.validate()?;
        // SAFETY: descriptor is an owned pidfd; null siginfo requests a normal
        // signal and no numeric PID or process group can be reused by this call.
        let result = unsafe {
            libc::syscall(
                libc::SYS_pidfd_send_signal,
                self.pidfd.as_raw_fd(),
                signal,
                std::ptr::null::<libc::siginfo_t>(),
                0,
            )
        };
        if result != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        Ok(())
    }
}

/// The shell exists only as an execution gate. It stops itself before exec,
/// so cancellation can reap this owned gate without ever running the manager.
#[cfg(test)]
pub struct GatedChild {
    pub process: TrackedProcess,
    child: Child,
    resumed: bool,
}
#[cfg(test)]
impl GatedChild {
    pub fn wait(&mut self) -> SpmResult<ExitStatus> {
        if !self.resumed {
            return Err(SpmError::other(
                "Cannot wait for native manager before resume",
            ));
        }
        Ok(self.child.wait()?)
    }
    pub fn cancel_gate(&mut self) -> SpmResult<()> {
        if self.resumed
            || !self.process.is_stopped()?
            || !is_gate_command(self.process.identity.pid)?
        {
            return Err(SpmError::other(
                "Only an owned stopped pre-exec gate can be cancelled",
            ));
        }
        // This is the owned shell gate before native exec, never the manager.
        // SIGKILL cannot be deferred by a shell trap into an unintended exec.
        self.process.signal(libc::SIGKILL)?;
        self.child.wait()?;
        Ok(())
    }
}

#[cfg(test)]
impl Drop for GatedChild {
    fn drop(&mut self) {
        if !self.resumed && self.child.try_wait().ok().flatten().is_none() {
            let _ = self.cancel_gate();
        }
    }
}

#[cfg(test)]
fn is_gate_command(pid: u32) -> SpmResult<bool> {
    let command = fs::read(format!("/proc/{pid}/cmdline"))?;
    let args: Vec<_> = command.split(|byte| *byte == 0).collect();
    Ok(args.get(1) == Some(&b"-c".as_slice())
        && args.get(2) == Some(&b"kill -STOP $$; exec \"$@\"".as_slice())
        && args.get(3) == Some(&b"spm-guardian-gate".as_slice()))
}

#[cfg(test)]
fn validate_manager(program: &Path) -> SpmResult<()> {
    const MANAGERS: &[&str] = &[
        "/usr/bin/apt-get",
        "/usr/bin/dnf",
        "/usr/bin/rpm",
        "/usr/bin/dpkg",
        "/bin/apt-get",
        "/bin/dnf",
        "/bin/rpm",
        "/bin/dpkg",
    ];
    if !MANAGERS
        .iter()
        .any(|candidate| Path::new(candidate) == program)
    {
        return Err(SpmError::permission_denied(
            "Guardian requires a supported absolute system package-tool executable path",
        ));
    }
    let metadata = fs::metadata(program)?;
    if !metadata.is_file()
        || metadata.uid() != 0
        || metadata.mode() & 0o022 != 0
        || metadata.mode() & 0o111 == 0
    {
        return Err(SpmError::permission_denied(
            "Native manager must be a root-owned executable without group/world write access",
        ));
    }
    let resolved = fs::canonicalize(program)?;
    for parent in resolved.ancestors().skip(1) {
        let metadata = fs::metadata(parent)?;
        if metadata.uid() != 0 || metadata.mode() & 0o022 != 0 {
            return Err(SpmError::permission_denied(
                "Native executable ancestors must be root-owned and not writable by other users",
            ));
        }
    }
    Ok(())
}
#[cfg(test)]
fn spawn_gated_unchecked(program: &Path, args: &[String]) -> SpmResult<GatedChild> {
    let child = Command::new("/bin/sh")
        .args(["-c", "kill -STOP $$; exec \"$@\"", "spm-guardian-gate"])
        .arg(program)
        .args(args)
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .process_group(0)
        .spawn()?;
    let process = TrackedProcess::capture(child.id())?;
    let mut gated = GatedChild {
        process,
        child,
        resumed: false,
    };
    for _ in 0..100 {
        if gated.process.is_stopped()? {
            if gated.process.identity.process_group != gated.process.identity.pid {
                return Err(SpmError::other("Guardian requires its own process group"));
            }
            return Ok(gated);
        }
        if gated.child.try_wait()?.is_some() {
            return Err(SpmError::other(
                "Native execution gate exited before approval",
            ));
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    Err(SpmError::other("Native execution gate did not stop"))
}

/// Inspect group membership without broadcasting signals to unknown members.
pub fn process_group_members(group: u32) -> SpmResult<Vec<ProcessIdentity>> {
    let mut members = Vec::new();
    for entry in fs::read_dir("/proc")? {
        let entry = entry?;
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|name| name.parse::<u32>().ok())
        else {
            continue;
        };
        match ProcessIdentity::capture(pid) {
            Ok(identity) if identity.process_group == group => members.push(identity),
            Ok(_) => {}
            Err(SpmError::Io(error))
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::PermissionDenied
                ) => {}
            Err(_) if pid <= 1 => {}
            Err(error) => return Err(error),
        }
    }
    Ok(members)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
enum ExpectedFile {
    Regular {
        hash: String,
    },
    Symlink {
        target: PathBuf,
        #[serde(default)]
        content: Option<PathBuf>,
        hash: String,
    },
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PlannedFile {
    pub path: PathBuf,
    pub package: String,
    expected: ExpectedFile,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApprovedPlan {
    packages: Vec<String>,
    files: Vec<PlannedFile>,
}
impl ApprovedPlan {
    pub fn packages(&self) -> &[String] {
        &self.packages
    }
    pub fn files(&self) -> &[PlannedFile] {
        &self.files
    }
    /// Build only from trusted installed ownership records, never from caller-
    /// supplied hashes or arbitrary paths. The caller separately obtains approval.
    pub fn from_database(
        conn: &rusqlite::Connection,
        packages: &[String],
        requested: &[PathBuf],
    ) -> SpmResult<Self> {
        if packages.is_empty() || requested.is_empty() {
            return Err(SpmError::other(
                "Guardian requires an explicit package and file plan",
            ));
        }
        let requested_set: HashSet<_> = requested.iter().collect();
        if requested_set.len() != requested.len() {
            return Err(SpmError::other("Duplicate guardian path"));
        }
        let mut owned = HashMap::new();
        for name in packages {
            if name.is_empty() || name.contains('/') || name.contains("..") {
                return Err(SpmError::other("Invalid guardian package name"));
            }
            let installed: Vec<_> = crate::db::list_installed_packages(conn)?
                .into_iter()
                .filter(|pkg| pkg.name == *name)
                .collect();
            if installed.len() != 1 || !matches!(installed[0].origin, InstallOrigin::Spm) {
                return Err(SpmError::other(
                    "Guardian requires one unambiguous SPM-owned installed package",
                ));
            }
            let package = &installed[0];
            let mut latest: HashMap<String, crate::types::FileRecord> = HashMap::new();
            for file in crate::db::get_files_by_package_id(
                conn,
                &crate::types::PackageId::new(name, package.format.clone()),
            )? {
                if latest
                    .get(&file.filepath)
                    .is_none_or(|old| old.id < file.id)
                {
                    latest.insert(file.filepath.clone(), file);
                }
            }
            for file in latest
                .into_values()
                .filter(|file| file.action != FileAction::Deleted)
            {
                let path = PathBuf::from(&file.filepath);
                if !requested_set.contains(&path) {
                    continue;
                }
                validate_plan_path(&path)?;
                if file.hash.is_empty() {
                    return Err(SpmError::other(
                        "Recorded guardian file has no integrity hash",
                    ));
                }
                let metadata = fs::symlink_metadata(&path)?;
                let expected = if metadata.is_symlink() {
                    let hash = package.store_hash.as_deref().ok_or_else(|| {
                        SpmError::other("SPM symlink owner has no store identity")
                    })?;
                    let target = crate::package::store::store_package_dir_for_origin(
                        hash,
                        crate::package::store::origin_from_format(&package.format),
                    )
                    .join(
                        path.strip_prefix("/")
                            .map_err(|_| SpmError::other("Invalid guardian path"))?,
                    );
                    let actual = fs::read_link(&path)?;
                    let content = if actual == target {
                        None
                    } else {
                        if crate::package::runtime::managed_wrapper_target(&actual)?.as_ref()
                            != Some(&target)
                        {
                            return Err(SpmError::other("Guardian symlink is not the recorded store object or its verified runtime wrapper"));
                        }
                        Some(target)
                    };
                    ExpectedFile::Symlink {
                        target: actual,
                        content,
                        hash: file.hash,
                    }
                } else if metadata.is_file() {
                    ExpectedFile::Regular { hash: file.hash }
                } else {
                    return Err(SpmError::other(
                        "Guardian handoff accepts regular files and SPM store links only",
                    ));
                };
                check_expected(&path, &expected)?;
                if owned
                    .insert(
                        path.clone(),
                        PlannedFile {
                            path,
                            package: name.clone(),
                            expected,
                        },
                    )
                    .is_some()
                {
                    return Err(SpmError::other("Guardian file has multiple package owners"));
                }
            }
        }
        let mut files = Vec::new();
        for path in requested {
            files.push(owned.remove(path).ok_or_else(|| {
                SpmError::other(format!(
                    "Path {} is not in the approved SPM ownership records",
                    path.display()
                ))
            })?);
        }
        Ok(Self {
            packages: packages.into(),
            files,
        })
    }
}
fn validate_plan_path(path: &Path) -> SpmResult<()> {
    if !path.is_absolute()
        || path == Path::new("/")
        || path
            .components()
            .any(|component| !matches!(component, Component::RootDir | Component::Normal(_)))
    {
        return Err(SpmError::other(
            "Guardian file paths must be normalized absolute paths",
        ));
    }
    for parent in path.ancestors().skip(1) {
        let metadata = fs::symlink_metadata(parent)?;
        if !metadata.is_dir() || metadata.is_symlink() {
            return Err(SpmError::other(
                "Guardian refuses paths through symlinked or non-directory parents",
            ));
        }
    }
    Ok(())
}
fn object_hash(path: &Path) -> SpmResult<String> {
    let metadata = fs::symlink_metadata(path)?;
    if metadata.is_symlink() {
        Ok(crate::util::hash::hash_bytes(
            fs::read_link(path)?.to_string_lossy().as_bytes(),
        ))
    } else if metadata.is_file() {
        Ok(crate::util::hash::hash_file(&path.to_string_lossy())?)
    } else {
        Err(SpmError::other("Unsupported guardian file object"))
    }
}
fn check_expected(path: &Path, expected: &ExpectedFile) -> SpmResult<()> {
    let valid = match expected {
        ExpectedFile::Regular { hash } => {
            fs::symlink_metadata(path)?.is_file() && object_hash(path)? == *hash
        }
        ExpectedFile::Symlink {
            target,
            content,
            hash,
        } => {
            let wrapper_valid = match content {
                Some(original) => {
                    crate::package::runtime::managed_wrapper_target(target)?.as_ref()
                        == Some(original)
                }
                None => true,
            };
            fs::read_link(path)? == *target
                && wrapper_valid
                && object_hash(content.as_deref().unwrap_or(target))? == *hash
        }
    };
    if !valid {
        return Err(SpmError::other(format!(
            "Guardian file integrity/target changed at {}",
            path.display()
        )));
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Phase {
    Prepare,
    Capture,
    Clean,
    Resume,
    Finalize,
    Repair,
    Cancelled,
    Resolved,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GuardianRecord {
    pub id: String,
    pub phase: Phase,
    pub process: ProcessIdentity,
    pub plan: ApprovedPlan,
    pub approved: bool,
    pub journal_id: Option<String>,
    pub journal_base: PathBuf,
    pub reason: Option<String>,
    #[serde(default)]
    pub attachment: Option<process::AttachmentIdentity>,
    #[serde(default)]
    pub service_binding: Option<completion::ServiceBinding>,
    #[serde(default)]
    pub ownership: Option<OwnershipSnapshot>,
    #[serde(default)]
    pub external_outcome: Option<process::ExternalOutcome>,
    #[serde(default)]
    pub cgroup_pruned: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnershipSnapshot {
    rows: Vec<(i64, String, String, String, String, String)>,
}
impl OwnershipSnapshot {
    pub fn capture(conn: &rusqlite::Connection, plan: &ApprovedPlan) -> SpmResult<Self> {
        let mut rows = Vec::new();
        for file in &plan.files {
            let installed: Vec<_> = crate::db::list_installed_packages(conn)?
                .into_iter()
                .filter(|p| p.name == file.package && matches!(p.origin, InstallOrigin::Spm))
                .collect();
            if installed.len() != 1 {
                return Err(SpmError::other("Guardian package identity changed"));
            }
            let format = serde_json::to_string(&installed[0].format)?;
            let mut statement = conn.prepare("SELECT id,package,format,filepath,hash,action FROM files WHERE package=?1 AND filepath=?2 AND format=?3 ORDER BY id")?;
            for row in statement.query_map(
                rusqlite::params![file.package, file.path.to_string_lossy(), format],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                    ))
                },
            )? {
                rows.push(row?);
            }
        }
        rows.sort();
        rows.dedup();
        if rows.is_empty() {
            return Err(SpmError::other("Guardian ownership snapshot is empty"));
        }
        Ok(Self { rows })
    }
    pub fn release(&self, conn: &rusqlite::Connection) -> SpmResult<()> {
        for (id, package, format, path, hash, action) in &self.rows {
            let count = conn.execute("DELETE FROM files WHERE id=?1 AND package=?2 AND format=?3 AND filepath=?4 AND hash=?5 AND action=?6", rusqlite::params![id,package,format,path,hash,action])?;
            if count != 1 {
                return Err(SpmError::other("Guardian approved ownership changed"));
            }
        }
        Ok(())
    }
}

pub struct Guardian {
    base: PathBuf,
    pub record: GuardianRecord,
}
fn new_uuid() -> String {
    let mut bytes: [u8; 16] = rand::random();
    bytes[6] = (bytes[6] & 15) | 64;
    bytes[8] = (bytes[8] & 63) | 128;
    let hex: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
    format!(
        "{}-{}-{}-{}-{}",
        &hex[..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..]
    )
}
fn validate_uuid(id: &str) -> SpmResult<()> {
    if id.len() != 36
        || !id.bytes().enumerate().all(|(index, byte)| {
            if [8, 13, 18, 23].contains(&index) {
                byte == b'-'
            } else {
                byte.is_ascii_hexdigit()
            }
        })
    {
        return Err(SpmError::other("Invalid guardian transaction UUID"));
    }
    Ok(())
}
impl Guardian {
    #[cfg(test)]
    pub fn prepare(
        base: &Path,
        journal_base: &Path,
        plan: ApprovedPlan,
        process: &TrackedProcess,
    ) -> SpmResult<Self> {
        if !process.is_stopped()? || process.identity.pid != process.identity.process_group {
            return Err(SpmError::other(
                "Guardian requires an owned stopped process-group leader",
            ));
        }
        Self::prepare_record(base, journal_base, plan, process)
    }
    fn prepare_record(
        base: &Path,
        journal_base: &Path,
        plan: ApprovedPlan,
        process: &TrackedProcess,
    ) -> SpmResult<Self> {
        if journal_base.join("repair-required").exists() {
            return Err(SpmError::other(
                "Guardian repair is required before another handoff",
            ));
        }
        for file in &plan.files {
            validate_plan_path(&file.path)?;
            check_expected(&file.path, &file.expected)?;
        }
        fs::create_dir_all(base)?;
        fs::set_permissions(base, fs::Permissions::from_mode(0o700))?;
        let guardian = Self {
            base: base.into(),
            record: GuardianRecord {
                id: new_uuid(),
                phase: Phase::Prepare,
                process: process.identity.clone(),
                plan,
                approved: false,
                journal_id: None,
                journal_base: journal_base.into(),
                reason: None,
                attachment: None,
                service_binding: None,
                ownership: None,
                external_outcome: None,
                cgroup_pruned: false,
            },
        };
        guardian.persist()?;
        Ok(guardian)
    }
    pub fn prepare_attached(
        base: &Path,
        journal_base: &Path,
        plan: ApprovedPlan,
        attached: &process::AttachedTransaction,
    ) -> SpmResult<Self> {
        attached.verify_frozen()?;
        let mut guardian = Self::prepare_record(base, journal_base, plan, &attached.process)?;
        guardian.record.attachment = Some(attached.identity());
        guardian.persist()?;
        Ok(guardian)
    }
    fn verify_boundary(&self, tracked: &TrackedProcess) -> SpmResult<()> {
        if let Some(identity) = &self.record.attachment {
            let current =
                process::AttachedTransaction::attach(tracked.identity.pid, &identity.cgroup)?;
            if current.identity() != *identity {
                return Err(SpmError::other("Guardian transaction participants changed"));
            }
            current.verify_frozen()
        } else {
            #[cfg(test)]
            if tracked.is_stopped()? {
                return Ok(());
            }
            Err(SpmError::other(
                "Legacy guardian sessions require reconciliation; cannot resume or clean",
            ))
        }
    }
    pub fn resume_attached(&mut self, attached: &process::AttachedTransaction) -> SpmResult<()> {
        if self.record.phase != Phase::Clean
            || self.record.attachment.as_ref() != Some(&attached.identity())
        {
            return Err(SpmError::other(
                "Guardian attached transaction is not approved and clean",
            ));
        }
        self.verify_boundary(&attached.process)?;
        self.record.phase = Phase::Resume;
        self.persist()?;
        if let Err(e) = attached.resume() {
            self.require_repair(&e.to_string())?;
            return Err(e);
        }
        Ok(())
    }
    pub fn cancel_attached(&mut self) -> SpmResult<()> {
        if self.record.phase != Phase::Prepare {
            return Err(SpmError::other(
                "Cannot cancel after guardian cleanup; reconciliation required",
            ));
        }
        self.record.phase = Phase::Cancelled;
        self.persist()
    }
    pub fn persist(&self) -> SpmResult<()> {
        let mut file = tempfile::NamedTempFile::new_in(&self.base)?;
        file.write_all(&serde_json::to_vec(&self.record)?)?;
        file.as_file().sync_all()?;
        file.persist(self.base.join(format!("{}.json", self.record.id)))
            .map_err(|e| SpmError::other(e.to_string()))?;
        fs::File::open(&self.base)?.sync_all()?;
        Ok(())
    }
    pub fn read(base: &Path, id: &str) -> SpmResult<GuardianRecord> {
        validate_uuid(id)?;
        let record: GuardianRecord =
            serde_json::from_slice(&fs::read(base.join(format!("{id}.json")))?)?;
        if record.id != id {
            return Err(SpmError::other("Guardian record identity mismatch"));
        }
        Ok(record)
    }
    pub fn approve(&mut self) -> SpmResult<()> {
        if self.record.phase != Phase::Prepare || self.record.approved {
            return Err(SpmError::other(
                "Guardian approval is single-use and applies only before capture",
            ));
        }
        self.record.approved = true;
        self.persist()
    }
    pub fn capture_and_clean(&mut self) -> SpmResult<()> {
        if !self.record.approved || self.record.phase != Phase::Prepare {
            return Err(SpmError::other("Guardian requires approval before capture"));
        }
        let process = TrackedProcess {
            identity: self.record.process.clone(),
            pidfd: self.record.process.open_pidfd()?,
        };
        self.verify_boundary(&process)?;
        self.record.phase = Phase::Capture;
        self.persist()?;
        let mut journal = FsJournal::begin(&self.record.journal_base)?;
        self.record.journal_id = Some(journal.id().into());
        if let Err(error) = self.persist() {
            journal.detach();
            return Err(error);
        }
        let capture = (|| -> SpmResult<()> {
            for file in &self.record.plan.files {
                self.verify_boundary(&process)?;
                validate_plan_path(&file.path)?;
                check_expected(&file.path, &file.expected)?;
                journal.capture_path(&file.path)?;
                let captured = journal
                    .captured_path(&file.path)
                    .ok_or_else(|| SpmError::other("Guardian expected an existing SPM file"))?;
                check_expected(captured, &file.expected)?;
            }
            Ok(())
        })();
        journal.detach();
        if let Err(error) = capture {
            self.require_repair(&error.to_string())?;
            return Err(error);
        }
        self.record.phase = Phase::Clean;
        self.persist()
    }
    #[cfg(test)]
    pub fn resume(&mut self, child: &mut GatedChild) -> SpmResult<()> {
        if self.record.phase != Phase::Clean
            || child.process.identity != self.record.process
            || !child.process.is_stopped()?
        {
            return Err(SpmError::other(
                "Guardian cannot resume an unapproved or changed native manager",
            ));
        }
        self.record.phase = Phase::Resume;
        self.persist()?;
        if let Err(error) = child.process.signal(libc::SIGCONT) {
            self.require_repair(&error.to_string())?;
            return Err(error);
        }
        child.resumed = true;
        Ok(())
    }
    #[cfg(test)]
    pub fn cancel(&mut self, child: &mut GatedChild) -> SpmResult<()> {
        if self.record.phase != Phase::Prepare || self.record.process != child.process.identity {
            return Err(SpmError::other(
                "Only a pre-capture guardian session may be cancelled",
            ));
        }
        child.cancel_gate()?;
        self.record.phase = Phase::Cancelled;
        self.persist()
    }
    pub fn require_repair(&mut self, reason: &str) -> SpmResult<()> {
        self.record.phase = Phase::Repair;
        self.record.reason = Some(reason.into());
        self.persist()?;
        journal::mark_repair_required(&self.record.journal_base, &format!("Guardian {}: {reason}; preserve native partial changes and inspect captured backups", self.record.id))
    }
    pub fn finalize<F>(
        &mut self,
        conn: &rusqlite::Connection,
        success: bool,
        cleanup: F,
    ) -> SpmResult<()>
    where
        F: FnOnce(&rusqlite::Transaction<'_>, &ApprovedPlan) -> SpmResult<()>,
    {
        if self.record.phase != Phase::Resume {
            return Err(SpmError::other(
                "Guardian may finalize only after native resume",
            ));
        }
        if !success {
            return self.require_repair(
                "Native manager failed; external side effects are not reversible by SPM",
            );
        }
        if let Some(attachment) = &self.record.attachment {
            let finished = if self.record.cgroup_pruned
                && self.record.service_binding.is_some()
                && self.record.external_outcome == Some(process::ExternalOutcome::Success)
            {
                attachment.verify_pruned()
            } else {
                attachment.verify_finished()
            };
            if let Err(error) = finished {
                self.require_repair(&error.to_string())?;
                return Err(error);
            }
        } else if !process_group_members(self.record.process.process_group)?.is_empty() {
            self.require_repair("Native process group still has live members; finalization requires a completed manager")?;
            return Err(SpmError::other("Native process group is not finished"));
        }
        let id = self
            .record
            .journal_id
            .as_deref()
            .ok_or_else(|| SpmError::other("Guardian journal is missing"))?;
        let journal = journal::load(&self.record.journal_base, id)?;
        let result = (|| -> SpmResult<()> {
            let transaction = conn.unchecked_transaction()?;
            cleanup(&transaction, &self.record.plan)?;
            journal::mark_committed(&transaction, &[id.into()])?;
            transaction.commit()?;
            Ok(())
        })();
        if let Err(error) = result {
            journal.detach();
            self.require_repair(&error.to_string())?;
            return Err(error);
        }
        // SQL commit is the durable decision; any cleanup failure retains repair
        // evidence and must never attempt to roll back native manager changes.
        journal.detach();
        if let Err(error) = archive_reconciled_journal(&self.record.journal_base, id, "Verified service success; SQL ownership release committed; originals preserved for audit") {
            self.require_repair(&error.to_string())?;
            return Err(error);
        }
        self.record.phase = Phase::Finalize;
        self.persist()
    }
    /// Operator acknowledgement retires recovery work only after external/manual
    /// reconciliation. It preserves captured originals and a durable audit note.
    pub fn acknowledge_repair(base: &Path, id: &str, note: &str) -> SpmResult<GuardianRecord> {
        require_reconciliation_note(note)?;
        let record = Self::read(base, id)?;
        if !matches!(record.phase, Phase::Repair | Phase::Resolved) {
            return Err(SpmError::other(
                "Only a repair-required or already reconciled guardian session may be acknowledged",
            ));
        }
        if let Some(attachment) = &record.attachment {
            if record.cgroup_pruned && record.service_binding.is_some() {
                attachment.verify_pruned()?;
            } else {
                attachment.verify_finished()?;
            }
        } else if !process_group_members(record.process.process_group)?.is_empty() {
            return Err(SpmError::other(
                "Native process group must be finished before reconciliation acknowledgement",
            ));
        }
        if let Some(journal_id) = &record.journal_id {
            archive_reconciled_journal(&record.journal_base, journal_id, note)?;
        }
        let records = guardian_records(base)?;
        let known: HashSet<_> = records
            .iter()
            .filter_map(|record| record.journal_id.as_deref())
            .collect();
        if record.journal_base.exists() {
            for entry in fs::read_dir(&record.journal_base)? {
                let path = entry?.path();
                if path
                    .extension()
                    .is_some_and(|extension| extension == "json")
                {
                    let id = path
                        .file_stem()
                        .and_then(|name| name.to_str())
                        .ok_or_else(|| SpmError::other("Invalid guardian journal filename"))?;
                    if !known.contains(id) {
                        return Err(SpmError::other(format!("Orphan guardian journal {id} requires explicit --guardian-journal reconciliation before this session can be resolved")));
                    }
                }
            }
        }
        let mut guardian = Self {
            base: base.into(),
            record,
        };
        guardian.record.phase = Phase::Resolved;
        guardian.record.reason = Some(format!("Operator acknowledged reconciliation: {note}; original backups remain in place and archived journals retain their locations"));
        guardian.persist()?;
        let unresolved = fs::read_dir(base)?
            .collect::<Result<Vec<_>, _>>()?
            .into_iter()
            .filter(|entry| entry.path().extension().is_some_and(|ext| ext == "json"))
            .try_fold(false, |pending, entry| -> SpmResult<bool> {
                let state: GuardianRecord = serde_json::from_slice(&fs::read(entry.path())?)?;
                Ok(pending
                    || !matches!(
                        state.phase,
                        Phase::Finalize | Phase::Cancelled | Phase::Resolved
                    ))
            })?;
        if !unresolved {
            acknowledge_namespace_marker(&guardian.record.journal_base, note)?;
        }
        Ok(guardian.record)
    }
    /// Finish only a release whose SQL decision is already durable. Never
    /// re-evaluate or replay external changes across this crash boundary.
    pub fn recover_committed(base: &Path, conn: &rusqlite::Connection) -> SpmResult<()> {
        let mut completed_bases = HashSet::new();
        for record in guardian_records(base)? {
            if !matches!(record.phase, Phase::Resume | Phase::Repair) {
                continue;
            }
            let Some(id) = record.journal_id.as_deref() else {
                continue;
            };
            let committed: bool = conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM fs_journal_commits WHERE id=?1)",
                [id],
                |r| r.get(0),
            )?;
            if !committed {
                continue;
            }
            archive_reconciled_journal(
                &record.journal_base,
                id,
                "Resume committed Guardian ownership release; preserve audit originals",
            )?;
            let mut guardian = Self {
                base: base.into(),
                record,
            };
            guardian.record.phase = Phase::Finalize;
            guardian.record.reason =
                Some("Verified ownership release committed; cleanup resumed".into());
            guardian.persist()?;
            completed_bases.insert(guardian.record.journal_base.clone());
        }
        if guardian_records(base)?.iter().all(|r| {
            matches!(
                r.phase,
                Phase::Finalize | Phase::Resolved | Phase::Cancelled
            )
        }) {
            for journal_base in completed_bases {
                acknowledge_namespace_marker(
                    &journal_base,
                    "Committed Guardian cleanup resumed and all sessions finished",
                )?;
            }
        }
        Ok(())
    }
    pub fn recover(base: &Path) -> SpmResult<()> {
        if !base.exists() {
            return Ok(());
        }
        for entry in fs::read_dir(base)? {
            let entry = entry?;
            if entry
                .path()
                .extension()
                .is_none_or(|extension| extension != "json")
            {
                continue;
            }
            let id = entry
                .path()
                .file_stem()
                .and_then(|name| name.to_str())
                .ok_or_else(|| SpmError::other("Invalid guardian filename"))?
                .to_string();
            let record = Self::read(base, &id)?;
            if matches!(
                record.phase,
                Phase::Finalize | Phase::Cancelled | Phase::Repair | Phase::Resolved
            ) {
                continue;
            }
            let mut guardian = Self {
                base: base.into(),
                record,
            };
            guardian.require_repair(
                "Interrupted cooperative handoff; do not restore or signal processes automatically",
            )?;
        }
        Ok(())
    }
}

fn guardian_records(base: &Path) -> SpmResult<Vec<GuardianRecord>> {
    let mut records = Vec::new();
    if base.exists() {
        for entry in fs::read_dir(base)? {
            let path = entry?.path();
            if path
                .extension()
                .is_some_and(|extension| extension == "json")
            {
                let id = path
                    .file_stem()
                    .and_then(|name| name.to_str())
                    .ok_or_else(|| SpmError::other("Invalid guardian state filename"))?;
                records.push(Guardian::read(base, id)?);
            }
        }
    }
    Ok(records)
}
/// Explicit reconciliation for an orphan/unassociated guardian FsJournal. This
/// never infers which session owns it and never clears a live session's gate.
pub fn acknowledge_guardian_journal(
    state_base: &Path,
    journal_base: &Path,
    id: Option<&str>,
    note: &str,
) -> SpmResult<()> {
    require_reconciliation_note(note)?;
    Guardian::recover(state_base)?;
    let records = guardian_records(state_base)?;
    let unresolved: Vec<_> = records
        .iter()
        .filter(|record| {
            !matches!(
                record.phase,
                Phase::Finalize | Phase::Cancelled | Phase::Resolved
            )
        })
        .collect();
    for record in &unresolved {
        if let Some(attachment) = &record.attachment {
            if record.cgroup_pruned && record.service_binding.is_some() {
                attachment.verify_pruned()?;
            } else {
                attachment.verify_finished()?;
            }
        } else if !process_group_members(record.process.process_group)?.is_empty() {
            return Err(SpmError::other(
                "Guardian process group must be finished before journal reconciliation",
            ));
        }
    }
    if id.is_none() && !unresolved.is_empty() {
        return Err(SpmError::other("Guardian sessions remain unresolved; supply an explicit orphan journal ID or reconcile the session UUID first"));
    }
    if let Some(id) = id {
        archive_reconciled_journal(journal_base, id, note)?;
    }
    if unresolved.is_empty() {
        acknowledge_namespace_marker(journal_base, note)?;
    }
    // Sessions still require their own explicit acknowledgement. Keep the repair
    // marker until both their state and every orphan journal are reconciled.
    Ok(())
}

fn require_reconciliation_note(note: &str) -> SpmResult<()> {
    if note.trim().len() < 12 {
        return Err(SpmError::other("Provide a specific reconciliation note of at least 12 characters after inspecting filesystem and database state"));
    }
    Ok(())
}
fn archive_reconciled_journal(base: &Path, id: &str, note: &str) -> SpmResult<()> {
    require_reconciliation_note(note)?;
    if id.len() != 64 || !id.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(SpmError::other("Invalid filesystem journal identity"));
    }
    let source = base.join(format!("{id}.json"));
    if !source.exists() {
        return Ok(());
    }
    let original: serde_json::Value = serde_json::from_slice(&fs::read(&source)?)?;
    if original.get("id").and_then(serde_json::Value::as_str) != Some(id) {
        return Err(SpmError::other("Filesystem journal identity mismatch"));
    }
    let archive = base.join("resolved");
    fs::create_dir_all(&archive)?;
    let resolution = new_uuid();
    let mut audit = tempfile::NamedTempFile::new_in(&archive)?;
    audit.write_all(&serde_json::to_vec(&serde_json::json!({ "journal_id": id, "resolution": resolution, "operator_note": note, "original_record": original, "policy": "accept manually reconciled state; preserve original backups; do not restore or erase external changes" }))?)?;
    audit.as_file().sync_all()?;
    audit
        .persist(archive.join(format!("{id}-{resolution}.json")))
        .map_err(|e| SpmError::other(e.to_string()))?;
    fs::File::open(&archive)?.sync_all()?;
    // Retire only the active recovery record; the complete original and backup
    // references are now durably archived, without deleting captured contents.
    fs::remove_file(source)?;
    fs::File::open(base)?.sync_all()?;
    Ok(())
}
fn acknowledge_namespace_marker(base: &Path, note: &str) -> SpmResult<()> {
    require_reconciliation_note(note)?;
    if !base.exists() {
        return Ok(());
    }
    if fs::read_dir(base)?
        .collect::<Result<Vec<_>, _>>()?
        .iter()
        .any(|entry| entry.path().extension().is_some_and(|ext| ext == "json"))
    {
        return Err(SpmError::other(
            "Other filesystem journals remain unresolved; repair marker retained",
        ));
    }
    let marker = base.join("repair-required");
    if marker.exists() {
        let archive = base.join("resolved");
        fs::create_dir_all(&archive)?;
        let id = new_uuid();
        let mut audit = tempfile::NamedTempFile::new_in(&archive)?;
        audit.write_all(note.as_bytes())?;
        audit.as_file().sync_all()?;
        audit
            .persist(archive.join(format!("acknowledgement-{id}.note")))
            .map_err(|e| SpmError::other(e.to_string()))?;
        fs::rename(marker, archive.join(format!("repair-required-{id}.log")))?;
        fs::File::open(&archive)?.sync_all()?;
        fs::File::open(base)?.sync_all()?;
    }
    Ok(())
}
/// Explicit root/operator reconciliation for ordinary FsJournal repairs. This
/// archives the pending record and backups; it performs no restore or cleanup.
pub fn acknowledge_filesystem_repair(base: &Path, id: Option<&str>, note: &str) -> SpmResult<()> {
    if let Some(id) = id {
        archive_reconciled_journal(base, id, note)?;
    }
    acknowledge_namespace_marker(base, note)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn gate_prevents_execution_until_approval_and_cancel_never_executes_native_command() {
        let temp = tempfile::tempdir().unwrap();
        let marker = temp.path().join("must-not-exist");
        let args = vec![
            "-c".into(),
            format!("printf native > '{}'", marker.display()),
        ];
        let mut child = spawn_gated_unchecked(std::path::Path::new("/bin/sh"), &args).unwrap();
        assert!(!marker.exists());
        assert!(child.process.is_stopped().unwrap());
        child.cancel_gate().unwrap();
        assert!(!marker.exists());
    }
    #[test]
    fn process_identity_rejects_reused_or_unrelated_identity() {
        let mut child = spawn_gated_unchecked(std::path::Path::new("/bin/true"), &[]).unwrap();
        let mut wrong = child.process.identity.clone();
        wrong.start_ticks += 1;
        assert!(wrong.open_pidfd().is_err());
        child.cancel_gate().unwrap();
    }
    #[test]
    fn approvals_are_single_use_and_native_partial_writes_are_preserved() {
        let temp = tempfile::tempdir().unwrap();
        let file = temp.path().join("owned");
        fs::write(&file, b"SPM original").unwrap();
        let plan = test_plan(&file);
        let mut child = spawn_gated_unchecked(std::path::Path::new("/bin/true"), &[]).unwrap();
        let mut guardian = Guardian::prepare(
            &temp.path().join("sessions"),
            &temp.path().join("guardian-journal"),
            plan,
            &child.process,
        )
        .unwrap();
        assert!(guardian.capture_and_clean().is_err());
        guardian.approve().unwrap();
        assert!(guardian.approve().is_err());
        guardian.capture_and_clean().unwrap();
        assert!(!file.exists());
        guardian.resume(&mut child).unwrap();
        child.child.wait().unwrap();
        fs::write(&file, b"external partial mutation").unwrap();
        guardian
            .require_repair("native manager failed after mutation")
            .unwrap();
        assert_eq!(fs::read(&file).unwrap(), b"external partial mutation");
        let record = Guardian::read(&temp.path().join("sessions"), &guardian.record.id).unwrap();
        assert_eq!(record.phase, Phase::Repair);
        assert!(record.journal_id.is_some());
    }
    #[test]
    fn recovery_marks_interrupted_handoff_repair_without_restoring_or_signaling() {
        let temp = tempfile::tempdir().unwrap();
        let file = temp.path().join("owned");
        fs::write(&file, b"old").unwrap();
        let mut child = spawn_gated_unchecked(std::path::Path::new("/bin/true"), &[]).unwrap();
        let mut guardian = Guardian::prepare(
            &temp.path().join("sessions"),
            &temp.path().join("guardian-journal"),
            test_plan(&file),
            &child.process,
        )
        .unwrap();
        guardian.approve().unwrap();
        guardian.capture_and_clean().unwrap();
        child.cancel_gate().unwrap();
        fs::write(&file, b"native partial").unwrap();
        Guardian::recover(&temp.path().join("sessions")).unwrap();
        assert_eq!(fs::read(&file).unwrap(), b"native partial");
        assert_eq!(
            Guardian::read(&temp.path().join("sessions"), &guardian.record.id)
                .unwrap()
                .phase,
            Phase::Repair
        );
    }
    #[test]
    fn successful_finalize_commits_ownership_and_journal_marker_together() {
        let temp = tempfile::tempdir().unwrap();
        let file = temp.path().join("owned");
        fs::write(&file, b"old SPM content").unwrap();
        let conn = rusqlite::Connection::open_in_memory().unwrap();
        conn.execute_batch("CREATE TABLE fs_journal_commits(id TEXT PRIMARY KEY); CREATE TABLE ownership(name TEXT); INSERT INTO ownership VALUES('example');").unwrap();
        let mut child = spawn_gated_unchecked(Path::new("/bin/true"), &[]).unwrap();
        let mut guardian = Guardian::prepare(
            &temp.path().join("sessions"),
            &temp.path().join("guardian-journal"),
            test_plan(&file),
            &child.process,
        )
        .unwrap();
        guardian.approve().unwrap();
        guardian.capture_and_clean().unwrap();
        let id = guardian.record.journal_id.clone().unwrap();
        guardian.resume(&mut child).unwrap();
        assert!(child.wait().unwrap().success());
        fs::write(&file, b"native replacement").unwrap();
        guardian
            .finalize(&conn, true, |tx, plan| {
                assert_eq!(plan.packages(), ["example"]);
                tx.execute("DELETE FROM ownership", [])?;
                Ok(())
            })
            .unwrap();
        assert_eq!(guardian.record.phase, Phase::Finalize);
        assert_eq!(fs::read(&file).unwrap(), b"native replacement");
        assert!(!temp
            .path()
            .join("guardian-journal")
            .join(format!("{id}.json"))
            .exists());
        assert_eq!(
            conn.query_row(
                "SELECT COUNT(*) FROM fs_journal_commits WHERE id=?1",
                [&id],
                |row| row.get::<_, i64>(0)
            )
            .unwrap(),
            1
        );
        assert_eq!(
            conn.query_row("SELECT COUNT(*) FROM ownership", [], |row| row
                .get::<_, i64>(0))
                .unwrap(),
            0
        );
    }
    #[test]
    fn committed_cleanup_recovery_preserves_external_files_and_original_audit() {
        let temp = tempfile::tempdir().unwrap();
        let file = temp.path().join("owned");
        fs::write(&file, b"original").unwrap();
        let conn = rusqlite::Connection::open_in_memory().unwrap();
        conn.execute_batch("CREATE TABLE fs_journal_commits(id TEXT PRIMARY KEY)")
            .unwrap();
        let mut child = spawn_gated_unchecked(Path::new("/bin/true"), &[]).unwrap();
        let state = temp.path().join("sessions");
        let journals = temp.path().join("journals");
        let mut guardian =
            Guardian::prepare(&state, &journals, test_plan(&file), &child.process).unwrap();
        guardian.approve().unwrap();
        guardian.capture_and_clean().unwrap();
        let id = guardian.record.journal_id.clone().unwrap();
        let journal = journal::load(&journals, &id).unwrap();
        let backup = journal.captured_path(&file).unwrap().to_path_buf();
        journal.detach();
        guardian.resume(&mut child).unwrap();
        child.wait().unwrap();
        fs::write(&file, b"foreign replacement").unwrap();
        journal::mark_committed(&conn, std::slice::from_ref(&id)).unwrap();
        guardian
            .require_repair("Simulated crash after SQL commit before archive")
            .unwrap();
        Guardian::recover_committed(&state, &conn).unwrap();
        assert_eq!(
            Guardian::read(&state, &guardian.record.id).unwrap().phase,
            Phase::Finalize
        );
        assert_eq!(fs::read(&file).unwrap(), b"foreign replacement");
        assert_eq!(fs::read(backup).unwrap(), b"original");
        assert!(!journals.join(format!("{id}.json")).exists());
        assert!(!journals.join("repair-required").exists());
        Guardian::recover_committed(&state, &conn).unwrap();
    }
    #[test]
    fn unsafe_manager_and_traversal_plans_are_rejected() {
        assert!(validate_manager(Path::new("/bin/sh")).is_err());
        assert!(validate_manager(Path::new("apt-get")).is_err());
        assert!(validate_plan_path(Path::new("/tmp/../etc/passwd")).is_err());
        assert!(validate_plan_path(Path::new("relative")).is_err());
    }
    #[test]
    fn reconciliation_acknowledgement_preserves_backups_and_partial_external_changes() {
        let temp = tempfile::tempdir().unwrap();
        let file = temp.path().join("owned");
        fs::write(&file, b"original").unwrap();
        let state = temp.path().join("sessions");
        let journals = temp.path().join("guardian-journal");
        let mut child = spawn_gated_unchecked(Path::new("/bin/true"), &[]).unwrap();
        let mut guardian =
            Guardian::prepare(&state, &journals, test_plan(&file), &child.process).unwrap();
        guardian.approve().unwrap();
        guardian.capture_and_clean().unwrap();
        child.cancel_gate().unwrap();
        fs::write(&file, b"partial native state retained").unwrap();
        guardian
            .require_repair("Native state requires manual reconciliation")
            .unwrap();
        assert!(Guardian::acknowledge_repair(&state, &guardian.record.id, "too short").is_err());
        let id = guardian.record.journal_id.clone().unwrap();
        let journal = journal::load(&journals, &id).unwrap();
        let backup = journal.captured_path(&file).unwrap().to_path_buf();
        journal.detach();
        let record = Guardian::acknowledge_repair(
            &state,
            &guardian.record.id,
            "Operator reconciled package database and verified filesystem ownership",
        )
        .unwrap();
        assert_eq!(record.phase, Phase::Resolved);
        assert_eq!(fs::read(&file).unwrap(), b"partial native state retained");
        assert_eq!(fs::read(backup).unwrap(), b"original");
        assert!(!journals.join("repair-required").exists());
        assert!(!journals.join(format!("{id}.json")).exists());
        assert!(journals.join("resolved").exists());
    }
    #[test]
    fn ordinary_journal_acknowledgement_never_restores_partial_native_files() {
        let temp = tempfile::tempdir().unwrap();
        let base = temp.path().join("journal");
        let file = temp.path().join("file");
        fs::write(&file, b"old").unwrap();
        let mut journal = FsJournal::begin(&base).unwrap();
        journal.capture_path(&file).unwrap();
        let backup = journal.captured_path(&file).unwrap().to_path_buf();
        let id = journal.detach();
        fs::write(&file, b"external changed").unwrap();
        journal::mark_repair_required(&base, "External side effects observed").unwrap();
        assert!(acknowledge_filesystem_repair(
            &base,
            None,
            "Operator reconciled package ownership and native state"
        )
        .is_err());
        acknowledge_filesystem_repair(
            &base,
            Some(&id),
            "Operator reconciled package ownership and native state",
        )
        .unwrap();
        assert_eq!(fs::read(&file).unwrap(), b"external changed");
        assert_eq!(fs::read(backup).unwrap(), b"old");
        assert!(!base.join("repair-required").exists());
    }
    #[test]
    fn orphan_journal_reconciliation_is_explicit_and_session_acknowledgement_is_retry_safe() {
        let temp = tempfile::tempdir().unwrap();
        let state = temp.path().join("sessions");
        let base = temp.path().join("guardian-journal");
        let file = temp.path().join("owned");
        fs::write(&file, b"original").unwrap();
        let mut child = spawn_gated_unchecked(Path::new("/bin/true"), &[]).unwrap();
        let mut guardian =
            Guardian::prepare(&state, &base, test_plan(&file), &child.process).unwrap();
        guardian.approve().unwrap();
        guardian.record.phase = Phase::Capture;
        guardian.persist().unwrap();
        // Crash boundary: FsJournal is durable, but its ID was not yet persisted
        // into the guardian session. No file has been moved yet.
        let orphan = FsJournal::begin(&base).unwrap().detach();
        child.cancel_gate().unwrap();
        Guardian::recover(&state).unwrap();
        let note =
            "Operator verified no native execution and reconciled package and filesystem state";
        assert!(Guardian::acknowledge_repair(&state, &guardian.record.id, note).is_err());
        assert_eq!(
            Guardian::read(&state, &guardian.record.id).unwrap().phase,
            Phase::Repair
        );
        acknowledge_guardian_journal(&state, &base, Some(&orphan), note).unwrap();
        assert!(base.join("repair-required").exists());
        assert_eq!(
            Guardian::acknowledge_repair(&state, &guardian.record.id, note)
                .unwrap()
                .phase,
            Phase::Resolved
        );
        assert!(!base.join("repair-required").exists());
        // Repeating after a crash around marker archival is harmless.
        assert_eq!(
            Guardian::acknowledge_repair(&state, &guardian.record.id, note)
                .unwrap()
                .phase,
            Phase::Resolved
        );
        assert_eq!(fs::read(file).unwrap(), b"original");
    }
    fn test_plan(file: &std::path::Path) -> ApprovedPlan {
        ApprovedPlan {
            packages: vec!["example".into()],
            files: vec![PlannedFile {
                path: file.into(),
                package: "example".into(),
                expected: ExpectedFile::Regular {
                    hash: crate::util::hash::hash_file(file.to_str().unwrap()).unwrap(),
                },
            }],
        }
    }
}

#[cfg(test)]
mod completion_ownership_tests {
    use super::*;
    #[test]
    fn release_preserves_unapproved_paths_and_formats() {
        let conn = rusqlite::Connection::open_in_memory().unwrap();
        conn.execute_batch("CREATE TABLE files(id INTEGER PRIMARY KEY, transaction_id INTEGER,package TEXT,format TEXT,filepath TEXT,hash TEXT,action TEXT); INSERT INTO files VALUES(1,1,'p','Deb','/a','h','Created'),(2,1,'p','Deb','/b','h','Created'),(3,1,'p','Rpm','/a','h','Created');").unwrap();
        let snapshot = OwnershipSnapshot {
            rows: vec![(
                1,
                "p".into(),
                "Deb".into(),
                "/a".into(),
                "h".into(),
                "Created".into(),
            )],
        };
        snapshot.release(&conn).unwrap();
        assert_eq!(
            conn.query_row("SELECT COUNT(*) FROM files", [], |r| r.get::<_, i64>(0))
                .unwrap(),
            2
        );
    }
}
