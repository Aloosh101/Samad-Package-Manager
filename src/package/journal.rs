// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 astech team

//! Durable filesystem compensation. SQL commit markers decide recovery after a crash.
//! Conflicting external changes are preserved and require explicit repair.
use crate::error::{SpmError, SpmResult};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs::{self, File};
use std::io::Write;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
struct Identity {
    device: u64,
    inode: u64,
    digest: Option<String>,
}
fn identity(path: &Path) -> SpmResult<Identity> {
    let metadata = fs::symlink_metadata(path)?;
    let digest = if metadata.file_type().is_file() {
        Some(crate::util::hash::hash_file(&path.to_string_lossy())?)
    } else if metadata.file_type().is_symlink() {
        Some(fs::read_link(path)?.to_string_lossy().into_owned())
    } else if metadata.is_dir() {
        Some(crate::util::hash::hash_dir(path)?)
    } else {
        return Err(SpmError::other(
            "Unsupported special file in filesystem transaction",
        ));
    };
    Ok(Identity {
        device: metadata.dev(),
        inode: metadata.ino(),
        digest,
    })
}
#[derive(Clone, Serialize, Deserialize)]
struct Entry {
    path: PathBuf,
    backup: Option<PathBuf>,
    before: Option<Identity>,
    created: Option<Identity>,
    expected_link: Option<PathBuf>,
    #[serde(default)]
    expected_file: Option<(String, u32)>,
}
#[derive(Serialize, Deserialize)]
struct Record {
    id: String,
    entries: Vec<Entry>,
}
pub struct FsJournal {
    base: PathBuf,
    record: Record,
    armed: bool,
}

fn sync_parent(path: &Path) -> SpmResult<()> {
    if let Some(parent) = path.parent() {
        File::open(parent)?.sync_all()?;
    }
    Ok(())
}
fn fresh_name(parent: &Path) -> SpmResult<PathBuf> {
    let file = tempfile::Builder::new()
        .prefix(".spm-recovery-")
        .tempfile_in(parent)?;
    let path = file.path().to_path_buf();
    file.close()?;
    Ok(path)
}
fn rename_exclusive(source: &Path, destination: &Path) -> SpmResult<()> {
    let source = std::ffi::CString::new(source.as_os_str().as_bytes())
        .map_err(|_| SpmError::other("Invalid path"))?;
    let destination = std::ffi::CString::new(destination.as_os_str().as_bytes())
        .map_err(|_| SpmError::other("Invalid path"))?;
    let result = unsafe {
        libc::renameat2(
            libc::AT_FDCWD,
            source.as_ptr(),
            libc::AT_FDCWD,
            destination.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    };
    if result != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(())
}
fn erase(path: &Path) -> SpmResult<()> {
    let metadata = fs::symlink_metadata(path)?;
    if metadata.is_dir() {
        fs::remove_dir_all(path)?;
    } else {
        fs::remove_file(path)?;
    }
    sync_parent(path)
}
impl FsJournal {
    pub fn begin(base: &Path) -> SpmResult<Self> {
        fs::create_dir_all(base)?;
        fs::set_permissions(base, fs::Permissions::from_mode(0o700))?;
        let random: [u8; 32] = rand::random();
        let id = crate::util::hash::hash_bytes(&random);
        let journal = Self {
            base: base.into(),
            record: Record {
                id,
                entries: Vec::new(),
            },
            armed: true,
        };
        journal.persist()?;
        Ok(journal)
    }
    pub fn id(&self) -> &str {
        &self.record.id
    }
    fn file(&self) -> PathBuf {
        self.base.join(format!("{}.json", self.id()))
    }
    fn persist(&self) -> SpmResult<()> {
        let mut file = tempfile::NamedTempFile::new_in(&self.base)?;
        file.write_all(&serde_json::to_vec(&self.record)?)?;
        file.as_file().sync_all()?;
        file.persist(self.file())
            .map_err(|error| SpmError::other(error.to_string()))?;
        File::open(&self.base)?.sync_all()?;
        Ok(())
    }
    pub fn capture_path(&mut self, path: &Path) -> SpmResult<()> {
        if self.record.entries.iter().any(|entry| entry.path == path) {
            return Err(SpmError::other("Path already captured by transaction"));
        }
        let before = match fs::symlink_metadata(path) {
            Ok(_) => Some(identity(path)?),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(error) => return Err(error.into()),
        };
        let backup = if before.is_some() {
            Some(fresh_name(path.parent().ok_or_else(|| {
                SpmError::other("Cannot capture filesystem root")
            })?)?)
        } else {
            None
        };
        self.record.entries.push(Entry {
            path: path.into(),
            backup: backup.clone(),
            before: before.clone(),
            created: None,
            expected_link: None,
            expected_file: None,
        });
        self.persist()?;
        if let Some(backup) = backup {
            rename_exclusive(path, &backup)?;
            sync_parent(path)?;
            if Some(identity(&backup)?) != before {
                return Err(SpmError::other(
                    "Object changed during capture; retained for rollback",
                ));
            }
        }
        Ok(())
    }
    pub fn captured_path(&self, path: &Path) -> Option<&Path> {
        self.record
            .entries
            .iter()
            .find(|entry| entry.path == path)
            .and_then(|entry| entry.backup.as_deref())
    }
    pub fn prepare_link(&mut self, path: &Path, target: &Path) -> SpmResult<()> {
        self.capture_path(path)?;
        self.record
            .entries
            .last_mut()
            .expect("captured entry")
            .expected_link = Some(target.into());
        self.persist()
    }
    /// Durable expected bytes cover the crash window after file publication and
    /// before record_created. Recovery still preserves nonmatching replacements.
    pub fn prepare_file(&mut self, path: &Path, digest: &str, mode: u32) -> SpmResult<()> {
        self.capture_path(path)?;
        self.record.entries.last_mut().expect("captured entry").expected_file = Some((digest.to_owned(), mode));
        self.persist()
    }
    pub fn record_created(&mut self, path: &Path) -> SpmResult<()> {
        let metadata = fs::symlink_metadata(path)?;
        if metadata.is_dir() {
            for entry in walkdir::WalkDir::new(path).contents_first(true) {
                let entry = entry?;
                if !entry.file_type().is_symlink() {
                    File::open(entry.path())?.sync_all()?;
                }
            }
        } else if !metadata.file_type().is_symlink() {
            File::open(path)?.sync_all()?;
        }
        sync_parent(path)?;
        let created = identity(path)?;
        let entry = self
            .record
            .entries
            .iter_mut()
            .find(|entry| entry.path == path)
            .ok_or_else(|| SpmError::other("Uncaptured creation"))?;
        entry.created = Some(created);
        self.persist()
    }
    /// Keep a pending durable record after returning filesystem publication records.
    pub fn detach(mut self) -> String {
        self.armed = false;
        self.id().to_string()
    }
    pub fn rollback(&mut self) -> SpmResult<()> {
        for entry in self.record.entries.iter().rev() {
            let current = match fs::symlink_metadata(&entry.path) {
                Ok(_) => Some(identity(&entry.path)?),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
                Err(error) => return Err(error.into()),
            };
            let backup_exists = entry
                .backup
                .as_ref()
                .is_some_and(|path| fs::symlink_metadata(path).is_ok());
            if backup_exists && Some(identity(entry.backup.as_ref().unwrap())?) != entry.before {
                return Err(SpmError::other(
                    "Captured rollback backup changed; preserve all objects for repair",
                ));
            }
            if current.is_some() {
                let ours = current == entry.created
                    || entry.expected_file.as_ref().is_some_and(|(digest, mode)| {
                        fs::symlink_metadata(&entry.path).is_ok_and(|m| m.is_file() && m.mode() & 0o7777 == *mode)
                            && crate::util::hash::hash_file(&entry.path.to_string_lossy()).ok().as_ref() == Some(digest)
                    })
                    || entry.expected_link.as_ref().is_some_and(|target| {
                        fs::read_link(&entry.path).ok().as_ref() == Some(target)
                    });
                if ours {
                    let quarantined = fresh_name(
                        entry
                            .path
                            .parent()
                            .ok_or_else(|| SpmError::other("Invalid target"))?,
                    )?;
                    rename_exclusive(&entry.path, &quarantined)?;
                    if Some(identity(&quarantined)?) != current {
                        let _ = rename_exclusive(&quarantined, &entry.path);
                        return Err(SpmError::other(format!(
                            "Concurrent change retained at {}",
                            quarantined.display()
                        )));
                    }
                    erase(&quarantined)?;
                } else if !backup_exists && current == entry.before {
                    continue;
                } else {
                    return Err(SpmError::other(format!(
                        "External change preserved at {}; recovery requires repair",
                        entry.path.display()
                    )));
                }
            }
            if backup_exists {
                rename_exclusive(entry.backup.as_ref().unwrap(), &entry.path)?;
                sync_parent(&entry.path)?;
            }
        }
        self.finish()
    }
    pub fn commit(&mut self) -> SpmResult<()> {
        // Once SQL is committed, cleanup failure must never trigger compensation.
        self.armed = false;
        for entry in &self.record.entries {
            if let Some(backup) = &entry.backup {
                if fs::symlink_metadata(backup).is_ok() {
                    if Some(identity(backup)?) != entry.before {
                        return Err(SpmError::other("Captured backup changed; refusing cleanup"));
                    }
                    erase(backup)?;
                }
            }
        }
        self.finish()
    }
    fn finish(&mut self) -> SpmResult<()> {
        if self.file().exists() {
            fs::remove_file(self.file())?;
        }
        File::open(&self.base)?.sync_all()?;
        self.armed = false;
        Ok(())
    }
}
impl Drop for FsJournal {
    fn drop(&mut self) {
        if self.armed {
            if let Err(error) = self.rollback() {
                let _ = mark_repair_required(&self.base, &error.to_string());
            }
        }
    }
}
pub fn load(base: &Path, id: &str) -> SpmResult<FsJournal> {
    if id.is_empty() || !id.bytes().all(|c| c.is_ascii_hexdigit()) {
        return Err(SpmError::other("Invalid journal identity"));
    }
    let record: Record = serde_json::from_slice(&fs::read(base.join(format!("{id}.json")))?)?;
    if record.id != id {
        return Err(SpmError::other("Journal identity mismatch"));
    }
    Ok(FsJournal {
        base: base.into(),
        record,
        armed: true,
    })
}
pub fn mark_committed(conn: &rusqlite::Connection, ids: &[String]) -> SpmResult<()> {
    for id in ids {
        conn.execute(
            "INSERT OR IGNORE INTO fs_journal_commits(id) VALUES(?1)",
            [id],
        )?;
    }
    Ok(())
}
pub fn mark_repair_required(base: &Path, message: &str) -> SpmResult<()> {
    fs::create_dir_all(base)?;
    let path = base.join("repair-required");
    let mut file = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)?;
    writeln!(file, "{message}")?;
    file.sync_all()?;
    sync_parent(&path)
}
pub fn recover(base: &Path, conn: &rusqlite::Connection) -> SpmResult<()> {
    if !base.exists() {
        return Ok(());
    }
    let mut ids = HashSet::new();
    for entry in fs::read_dir(base)? {
        let entry = entry?;
        if entry.file_type()?.is_file()
            && entry
                .path()
                .extension()
                .is_some_and(|extension| extension == "json")
        {
            if let Some(id) = entry.path().file_stem().and_then(|name| name.to_str()) {
                ids.insert(id.to_string());
            }
        }
    }
    if base.join("repair-required").exists() {
        return Err(SpmError::other(
            "Filesystem repair required; inspect spm guard-status before further mutations",
        ));
    }
    // Shared parents may be owned by an earlier package journal. Retry deferred
    // compensation after sibling journals have removed their own children.
    let mut pending: Vec<_> = ids.into_iter().collect();
    while !pending.is_empty() {
        let previous = pending.len();
        let mut deferred = Vec::new();
        let mut failure = None;
        for id in pending {
            let committed = conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM fs_journal_commits WHERE id=?1)",
                [&id],
                |row| row.get::<_, bool>(0),
            )?;
            let mut journal = load(base, &id)?;
            let result = if committed {
                journal.commit()
            } else {
                journal.rollback()
            };
            if let Err(error) = result {
                journal.detach();
                deferred.push(id);
                failure = Some(error);
            }
        }
        if deferred.len() == previous {
            let error =
                failure.unwrap_or_else(|| SpmError::other("Filesystem recovery made no progress"));
            mark_repair_required(base, &error.to_string())?;
            return Err(error);
        }
        pending = deferred;
    }
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn crash_recovery_handles_shared_created_parent_across_package_journals() {
        let temp = tempfile::tempdir().unwrap();
        let base = temp.path().join("journals");
        let parent = temp.path().join("shared");
        let mut first = FsJournal::begin(&base).unwrap();
        first.capture_path(&parent).unwrap();
        fs::create_dir(&parent).unwrap();
        first.record_created(&parent).unwrap();
        let a = parent.join("a");
        first.capture_path(&a).unwrap();
        fs::write(&a, b"a").unwrap();
        first.record_created(&a).unwrap();
        first.detach();
        let mut second = FsJournal::begin(&base).unwrap();
        let b = parent.join("b");
        second.capture_path(&b).unwrap();
        fs::write(&b, b"b").unwrap();
        second.record_created(&b).unwrap();
        second.detach();
        let conn = rusqlite::Connection::open_in_memory().unwrap();
        crate::db::init_schema(&conn).unwrap();
        recover(&base, &conn).unwrap();
        assert!(!parent.exists());
        assert!(!base.join("repair-required").exists());
    }

    #[test]
    fn changed_backup_is_never_restored_over_publication() {
        let temp = tempfile::tempdir().unwrap();
        let file = temp.path().join("file");
        fs::write(&file, b"original").unwrap();
        let mut journal = FsJournal::begin(&temp.path().join("journal")).unwrap();
        journal.capture_path(&file).unwrap();
        let backup = journal.captured_path(&file).unwrap().to_path_buf();
        fs::write(&file, b"published").unwrap();
        journal.record_created(&file).unwrap();
        fs::write(&backup, b"changed backup").unwrap();
        assert!(journal.rollback().is_err());
        assert_eq!(fs::read(&file).unwrap(), b"published");
        assert_eq!(fs::read(&backup).unwrap(), b"changed backup");
        journal.detach();
    }

    #[test]
    fn crash_recovery_restores_uncommitted_files_and_keeps_committed_files() {
        let root = tempfile::tempdir().unwrap();
        let base = root.path().join("journal");
        let target = root.path().join("file");
        fs::write(&target, b"old").unwrap();
        let mut journal = FsJournal::begin(&base).unwrap();
        journal.capture_path(&target).unwrap();
        fs::write(&target, b"new").unwrap();
        journal.record_created(&target).unwrap();
        let id = journal.detach();
        let conn = rusqlite::Connection::open_in_memory().unwrap();
        crate::db::init_schema(&conn).unwrap();
        recover(&base, &conn).unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"old");
        let mut journal = FsJournal::begin(&base).unwrap();
        journal.capture_path(&target).unwrap();
        fs::write(&target, b"committed").unwrap();
        journal.record_created(&target).unwrap();
        let committed_id = journal.detach();
        mark_committed(&conn, &[committed_id]).unwrap();
        recover(&base, &conn).unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"committed");
        assert!(!base.join(format!("{id}.json")).exists());
    }
    #[test]
    fn rollback_preserves_external_changes() {
        let root = tempfile::tempdir().unwrap();
        let target = root.path().join("file");
        fs::write(&target, b"old").unwrap();
        let mut journal = FsJournal::begin(&root.path().join("journal")).unwrap();
        journal.capture_path(&target).unwrap();
        fs::write(&target, b"new").unwrap();
        journal.record_created(&target).unwrap();
        fs::write(&target, b"external").unwrap();
        assert!(journal.rollback().is_err());
        assert_eq!(fs::read(&target).unwrap(), b"external");
        assert_eq!(
            fs::read(journal.captured_path(&target).unwrap()).unwrap(),
            b"old"
        );
    }
}
