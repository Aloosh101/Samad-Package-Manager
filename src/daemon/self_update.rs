// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 astech team

use crate::error::{SpmError, SpmResult};
use std::{
    fs,
    io::Write,
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::Path,
};
pub(super) fn release_api_url(version: Option<&str>) -> SpmResult<String> {
    const BASE: &str = "https://api.github.com/repos/Aloosh101/Samad-Package-Manager/releases";
    match version {
        None => Ok(format!("{BASE}/latest")),
        Some(version) => {
            let version = version.strip_prefix('v').unwrap_or(version);
            if !version.starts_with(|c: char| c.is_ascii_digit()) || !version.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'-')) {
                return Err(SpmError::other("Invalid release version"));
            }
            Ok(format!("{BASE}/tags/v{version}"))
        }
    }
}
pub(super) const BINARIES: [&str; 5] = [
    "spm",
    "spmd",
    "spm-sandbox-worker",
    "spm-runtime-worker",
    "spm-script-worker",
];
pub(super) fn install_bundle_at(
    conn: &rusqlite::Connection,
    directory: &Path,
    files: &[(String, Vec<u8>)],
    journal_base: &Path,
) -> SpmResult<()> {
    let names: std::collections::HashSet<_> = files.iter().map(|(name, _)| name.as_str()).collect();
    if files.len() != BINARIES.len()
        || names.len() != BINARIES.len()
        || !BINARIES.iter().all(|name| names.contains(name))
    {
        return Err(SpmError::other(
            "Self-update requires a complete CLI/daemon/sandbox/runtime/script-worker bundle",
        ));
    }
    let meta = fs::symlink_metadata(directory)?;
    if !meta.is_dir() || meta.uid() != unsafe { libc::geteuid() } || meta.mode() & 0o022 != 0 {
        return Err(SpmError::permission_denied("Unsafe self-update directory"));
    }
    let mut staged = Vec::new();
    for (name, bytes) in files {
        let path = directory.join(name);
        match fs::symlink_metadata(&path) {
            Ok(meta)
                if !meta.is_file()
                    || meta.uid() != unsafe { libc::geteuid() }
                    || meta.mode() & 0o022 != 0 =>
            {
                return Err(SpmError::permission_denied(
                    "Unsafe existing self-update target",
                ))
            }
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e.into()),
            _ => {}
        }
        let mut file = tempfile::NamedTempFile::new_in(directory)?;
        file.write_all(bytes)?;
        file.as_file()
            .set_permissions(fs::Permissions::from_mode(0o755))?;
        file.as_file().sync_all()?;
        staged.push((path, file));
    }
    crate::package::journal::recover(journal_base, conn)?;
    let mut journal = crate::package::journal::FsJournal::begin(journal_base)?;
    for (path, file) in staged {
        journal.capture_path(&path)?;
        file.persist(&path)
            .map_err(|e| SpmError::other(e.to_string()))?;
        journal.record_created(&path)?;
        fs::File::open(directory)?.sync_all()?;
    }
    let transaction = conn.unchecked_transaction()?;
    crate::package::journal::mark_committed(&transaction, &[journal.id().into()])?;
    transaction.commit()?;
    // A cleanup error after SQL commit must never restore old binaries.
    journal.commit()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn release_urls_use_the_published_repository_and_exact_tag() {
        assert_eq!(release_api_url(None).unwrap(), "https://api.github.com/repos/Aloosh101/Samad-Package-Manager/releases/latest");
        for version in ["0.4.0-beta.1", "v0.4.0-beta.1"] {
            assert_eq!(release_api_url(Some(version)).unwrap(), "https://api.github.com/repos/Aloosh101/Samad-Package-Manager/releases/tags/v0.4.0-beta.1");
        }
        for version in ["", "../latest", "0.4.0?x=y", "0.4.0/other", "vv0.4.0"] {
            assert!(release_api_url(Some(version)).is_err());
        }
    }
    #[test]
    fn incomplete_bundle_never_replaces_existing_binaries() {
        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join("spm"), b"old").unwrap();
        let conn = rusqlite::Connection::open_in_memory().unwrap();
        crate::db::init_schema(&conn).unwrap();
        assert!(install_bundle_at(
            &conn,
            root.path(),
            &[("spm".into(), b"new".to_vec())],
            &root.path().join("journal")
        )
        .is_err());
        assert_eq!(std::fs::read(root.path().join("spm")).unwrap(), b"old");
    }
    #[test]
    fn complete_bundle_publishes_all_workers_with_journal_commit() {
        let root = tempfile::tempdir().unwrap();
        let conn = rusqlite::Connection::open_in_memory().unwrap();
        crate::db::init_schema(&conn).unwrap();
        let files: Vec<_> = BINARIES
            .iter()
            .map(|name| (name.to_string(), b"fixture".to_vec()))
            .collect();
        install_bundle_at(&conn, root.path(), &files, &root.path().join("journal")).unwrap();
        for name in BINARIES {
            assert_eq!(std::fs::read(root.path().join(name)).unwrap(), b"fixture");
        }
        crate::package::journal::recover(&root.path().join("journal"), &conn).unwrap();
    }
}
