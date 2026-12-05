// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 astech team

use std::os::unix::io::AsRawFd;
use std::path::Path;

use crate::error::{SpmError, SpmResult};

pub fn is_btrfs_subvolume(path: &Path) -> SpmResult<bool> {
    use std::os::unix::fs::MetadataExt;
    let file = std::fs::File::open(path)?;
    let mut stats = std::mem::MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: fd is live and stats points to writable storage of the required type.
    if unsafe { libc::fstatfs(file.as_raw_fd(), stats.as_mut_ptr()) } != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    // SAFETY: fstatfs succeeded and initialized stats.
    let stats = unsafe { stats.assume_init() };
    Ok(stats.f_type == 0x9123683e && file.metadata()?.ino() == 256)
}

fn validate_snapshot_name(name: &str) -> SpmResult<()> {
    if name.is_empty()
        || name.len() > 255
        || name.contains('/')
        || name.contains('\0')
        || name == "."
        || name == ".."
    {
        return Err(SpmError::other(
            "Snapshot name must be a single nonempty component of at most 255 bytes",
        ));
    }
    Ok(())
}

pub fn create_btrfs_snapshot(source: &Path, dest_dir: &Path, name: &str) -> SpmResult<()> {
    validate_snapshot_name(name)?;
    if !is_btrfs_subvolume(source)? {
        return Err(SpmError::other(
            "Snapshot source is not a Btrfs subvolume root",
        ));
    }
    let src_fd = std::fs::File::open(source).map_err(|e| {
        SpmError::other(format!(
            "Cannot open source subvolume {}: {e}",
            source.display()
        ))
    })?;
    let dest_fd = std::fs::File::open(dest_dir).map_err(|e| {
        SpmError::other(format!("Cannot open dest dir {}: {e}", dest_dir.display()))
    })?;

    #[repr(C)]
    struct BtrfsVolArgs {
        fd: i64,
        name: [u8; 4088],
    }

    let mut args = BtrfsVolArgs {
        fd: src_fd.as_raw_fd() as i64,
        name: [0u8; 4088],
    };

    let name_bytes = name.as_bytes();
    let len = name_bytes.len().min(4087);
    args.name[..len].copy_from_slice(&name_bytes[..len]);

    // BTRFS_IOC_SNAP_CREATE = _IOWR(0x94, 1, struct btrfs_ioctl_vol_args)
    const NR: libc::c_ulong = 0x50009401;
    let rc = unsafe { libc::ioctl(dest_fd.as_raw_fd(), NR, &args as *const BtrfsVolArgs) };
    if rc < 0 {
        return Err(SpmError::other(format!(
            "Failed to create btrfs snapshot: {}",
            std::io::Error::last_os_error()
        )));
    }
    Ok(())
}

/// Stage a writable recovery subvolume. This never changes the mounted root,
/// bootloader or default subvolume. An administrator must activate it offline.
pub fn rollback_btrfs_snapshot(snapshot_path: &Path, dest_dir: &Path) -> SpmResult<()> {
    let canonical_dest = dest_dir.canonicalize()?;
    if canonical_dest == Path::new("/") {
        return Err(SpmError::other(
            "Refusing recovery staging in live root; choose a dedicated recovery directory",
        ));
    }
    create_btrfs_snapshot(snapshot_path, &canonical_dest, "spm-recovery-root")
}

/// List direct child subvolume roots in the supplied snapshot directory.
pub fn list_btrfs_snapshots(subvol_path: &Path) -> SpmResult<Vec<String>> {
    let mut snapshots = Vec::new();
    for entry in std::fs::read_dir(subvol_path)? {
        let entry = entry?;
        if entry.file_type()?.is_dir() && is_btrfs_subvolume(&entry.path())? {
            snapshots.push(entry.file_name().to_string_lossy().into_owned());
        }
    }
    snapshots.sort();
    Ok(snapshots)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn snapshot_names_cannot_escape_destination_or_truncate() {
        for invalid in ["", ".", "..", "../root", "a/b", "a\0b"] {
            assert!(validate_snapshot_name(invalid).is_err());
        }
        assert!(validate_snapshot_name(&"a".repeat(256)).is_err());
        assert!(validate_snapshot_name("snapshot-42").is_ok());
    }
    #[test]
    fn nonexistent_paths_are_not_silently_classified() {
        assert!(is_btrfs_subvolume(Path::new("/nonexistent/spm-subvolume-test")).is_err());
    }
    #[test]
    fn live_root_recovery_is_rejected_before_ioctl() {
        assert!(rollback_btrfs_snapshot(Path::new("/unused"), Path::new("/")).is_err());
    }
}
