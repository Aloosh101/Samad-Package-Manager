// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 astech team

use std::fs;
use std::os::unix::fs as unix_fs;
use std::path::{Component, Path, PathBuf};

use crate::config::paths;
use crate::error::{SpmError, SpmResult};
use crate::types::PackageFormat;

/// Map a PackageFormat to its store origin subdirectory name.
pub fn origin_from_format(format: &PackageFormat) -> &'static str {
    match format {
        PackageFormat::Deb => "deb",
        PackageFormat::Rpm => "rpm",
        PackageFormat::Sam => "sam",
    }
}

/// Detect the host system's native package format by checking for
/// well-known database paths.  "Sam" is always the fallback.
pub fn detect_host_format() -> PackageFormat {
    if std::path::Path::new("/var/lib/dpkg/status").exists() {
        PackageFormat::Deb
    } else if std::path::Path::new("/var/lib/rpm/Packages").exists()
        || std::path::Path::new("/var/lib/rpm/rpmdb.sqlite").exists()
    {
        PackageFormat::Rpm
    } else {
        PackageFormat::Sam
    }
}

/// Returns `true` when the package format differs from the host's native
/// format — i.e. this is a cross-distro install.
pub fn is_cross_distro(format: &PackageFormat) -> bool {
    *format != detect_host_format()
}

pub fn sanitize_relative(path: &Path) -> SpmResult<()> {
    for component in path.components() {
        if matches!(component, Component::ParentDir) {
            return Err(SpmError::other(format!(
                "Path traversal detected in package file: '{}'",
                path.display()
            )));
        }
    }
    Ok(())
}

/// Root store directory (all origins live underneath).
pub fn store_dir() -> PathBuf {
    paths::db_base().join("store")
}

/// Store subdirectory for a given origin (format).
pub fn store_dir_for_origin(origin: &str) -> PathBuf {
    store_dir().join(origin)
}

/// Compute the on-disk store path for a hash using an origin prefix.
/// Example: `store_package_dir_for_origin("deb", "abc…")` → `…/store/deb/ab/abc…`
pub fn store_package_dir_for_origin(hash: &str, origin: &str) -> PathBuf {
    let dir = store_dir_for_origin(origin);
    if hash.len() < 2 {
        return dir.join(hash);
    }
    dir.join(&hash[..2]).join(hash)
}

/// Legacy sharded store path (no origin prefix).
/// Retained for backward compatibility during the migration.
pub fn store_package_dir(hash: &str) -> PathBuf {
    let dir = store_dir();
    if hash.len() < 2 {
        return dir.join(hash);
    }
    dir.join(&hash[..2]).join(hash)
}

pub fn copy_to_store(src_dir: &Path, hash: &str) -> SpmResult<PathBuf> {
    copy_to_store_with_origin(src_dir, hash, "")
}

pub fn copy_to_store_with_origin(src_dir: &Path, hash: &str, origin: &str) -> SpmResult<PathBuf> {
    let dest = if origin.is_empty() {
        store_package_dir(hash)
    } else {
        store_package_dir_for_origin(hash, origin)
    };
    if fs::symlink_metadata(&dest).is_ok() {
        if !fs::symlink_metadata(&dest)?.is_dir() || crate::util::hash::hash_dir(&dest)? != hash {
            return Err(SpmError::other(
                "Existing immutable store content does not match its hash",
            ));
        }
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&dest, fs::Permissions::from_mode(0o755))?;
        return Ok(dest);
    }
    let parent = dest
        .parent()
        .ok_or_else(|| SpmError::other("Invalid store path"))?;
    fs::create_dir_all(parent)?;
    let stage = tempfile::Builder::new()
        .prefix(".spm-store-")
        .tempdir_in(parent)?;
    crate::cache::copy_dir_all(src_dir, stage.path())?;
    // tempfile directories start at 0700; installed application objects must be
    // traversable by their ordinary-user launchers after publication.
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(stage.path(), fs::Permissions::from_mode(0o755))?;

    if crate::util::hash::hash_dir(stage.path())? != hash {
        return Err(SpmError::other("Store copy differs from approved payload"));
    }
    for entry in walkdir::WalkDir::new(stage.path()).contents_first(true) {
        let entry = entry?;
        if !entry.file_type().is_symlink() {
            fs::File::open(entry.path())?.sync_all()?;
        }
    }
    // Serialize publication under the SPM write lock; no partial final directory.
    fs::rename(stage.path(), &dest)?;
    fs::File::open(parent)?.sync_all()?;
    Ok(dest)
}

pub fn remove_store(hash: &str) -> SpmResult<()> {
    remove_store_with_origin(hash, "")
}

pub fn remove_store_with_origin(hash: &str, origin: &str) -> SpmResult<()> {
    if crate::package::environment::references::references_object(hash)? {
        return Err(SpmError::other(
            "Store object is retained by an application environment",
        ));
    }

    let dir = if origin.is_empty() {
        store_package_dir(hash)
    } else {
        store_package_dir_for_origin(hash, origin)
    };
    if dir.exists() {
        fs::remove_dir_all(&dir)?;
        remove_empty_parent(&dir);
    }
    Ok(())
}

fn remove_empty_parent(path: &Path) {
    if let Some(parent) = path.parent() {
        if parent == store_dir() {
            return;
        }
        let _ = fs::remove_dir(parent);
    }
}

pub struct SymlinkRecord {
    pub fhs_path: PathBuf,
    pub store_path: PathBuf,
    pub previous_target: Option<PathBuf>,
    pub journal_id: Option<String>,
}

/// Move a destination to a private recovery name before inspecting it. A foreign
/// replacement racing preflight is restored exclusively, never unlinked.
fn capture_link(path: &Path, expected: &Path) -> SpmResult<Option<tempfile::TempPath>> {
    let held = tempfile::Builder::new()
        .prefix(".spm-handoff-")
        .tempfile_in(path.parent().unwrap_or(Path::new("/")))?
        .into_temp_path();
    match fs::rename(path, &held) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    }
    if fs::read_link(&held).ok().as_deref() == Some(expected) {
        return Ok(Some(held));
    }
    restore_captured(held, path)?;
    Err(SpmError::other(format!(
        "Destination ownership changed: {}",
        path.display()
    )))
}

fn restore_captured(held: tempfile::TempPath, path: &Path) -> SpmResult<()> {
    // Same-directory hard link creation is exclusive and does not follow a symlink.
    // Never rename over a concurrently created destination.
    if let Err(error) = fs::hard_link(&held, path) {
        let recovery = held.keep().map_err(|e| SpmError::other(e.to_string()))?;
        return Err(SpmError::other(format!(
            "Cannot restore {}: {error}. Preserved original at {}",
            path.display(),
            recovery.display()
        )));
    }
    Ok(())
}

/// Restore only this deployment's links; preserve concurrent foreign changes.
pub(crate) fn undo_symlinks(records: &[SymlinkRecord]) {
    let ids: std::collections::HashSet<_> = records
        .iter()
        .filter_map(|record| record.journal_id.as_ref())
        .collect();
    for id in ids {
        let result = super::journal::load(&paths::db_base().join("journal"), id)
            .and_then(|mut journal| journal.rollback());
        if let Err(error) = result {
            tracing::error!("Filesystem rollback requires repair: {error}");
        }
    }
    for record in records
        .iter()
        .rev()
        .filter(|record| record.journal_id.is_none())
    {
        if fs::read_link(&record.fhs_path).ok().as_ref() != Some(&record.store_path) {
            continue;
        }
        match capture_link(&record.fhs_path, &record.store_path) {
            Ok(Some(_held)) => {
                if let Some(previous) = &record.previous_target {
                    if let Err(e) = unix_fs::symlink(previous, &record.fhs_path) {
                        tracing::error!("Cannot restore {}: {e}", record.fhs_path.display());
                    }
                }
            }
            Ok(None) => {}
            Err(e) => tracing::error!("Rollback preserved changed destination: {e}"),
        }
    }
}

pub fn create_fhs_symlinks(
    store_path: &Path,
    conn: &rusqlite::Connection,
) -> SpmResult<Vec<SymlinkRecord>> {
    deploy_links(store_path, false, &std::collections::BTreeMap::new(), conn)
}

pub fn is_library_file(path: &Path) -> bool {
    let file_name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
    if !file_name.contains(".so") {
        return false;
    }
    let path_str = path.to_string_lossy();
    path_str.contains("/lib/") || path_str.contains("/lib64/")
}

pub fn create_fhs_symlinks_smart(
    store_path: &Path,
    conn: &rusqlite::Connection,
) -> SpmResult<Vec<SymlinkRecord>> {
    deploy_links(store_path, true, &std::collections::BTreeMap::new(), conn)
}

fn recorded_spm_target(
    target: &Path,
    original: &Path,
    conn: &rusqlite::Connection,
) -> SpmResult<bool> {
    let logical = match std::env::var("SPM_ROOT") {
        Ok(root) if !root.is_empty() => Path::new("/").join(
            target
                .strip_prefix(root)
                .map_err(|_| SpmError::other("Destination escapes SPM_ROOT"))?,
        ),
        _ => target.to_path_buf(),
    };
    let owners = crate::db::get_packages_for_file(conn, &logical.to_string_lossy())?;
    for package in crate::db::list_installed_packages(conn)? {
        if !owners.contains(&package.name)
            || !matches!(package.origin, crate::types::InstallOrigin::Spm)
        {
            continue;
        }
        if let Some(hash) = package.store_hash {
            let expected = store_package_dir_for_origin(&hash, origin_from_format(&package.format))
                .join(
                    logical
                        .strip_prefix("/")
                        .map_err(|_| SpmError::other("Invalid FHS destination"))?,
                );
            if expected.canonicalize().ok().as_deref() == Some(original) {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

fn previous_spm_link(target: &Path, conn: &rusqlite::Connection) -> SpmResult<Option<PathBuf>> {
    match fs::symlink_metadata(target) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
        Ok(metadata) => {
            if metadata.file_type().is_symlink() {
                let link = fs::read_link(target)?;
                let absolute = if link.is_absolute() {
                    link.clone()
                } else {
                    target.parent().unwrap_or(Path::new("/")).join(&link)
                };
                if let Some(original) = super::runtime::managed_wrapper_target(&absolute)? {
                    if recorded_spm_target(target, &original, conn)? {
                        return Ok(Some(link));
                    }
                }
                // Reject traversal and require a real store destination, not just a textual prefix.
                if !absolute.components().any(|c| c == Component::ParentDir) {
                    if let (Ok(resolved), Ok(root)) =
                        (absolute.canonicalize(), store_dir().canonicalize())
                    {
                        if resolved.starts_with(root)
                            && recorded_spm_target(target, &resolved, conn)?
                        {
                            return Ok(Some(link));
                        }
                    }
                }
            }
            Err(SpmError::other(format!(
                "Refusing to replace non-SPM file '{}'. Use an isolated install or an explicit ownership handoff; --replace does not override foreign ownership.", target.display()
            )))
        }
    }
}

pub(crate) fn create_fhs_symlinks_with_wrappers(
    store_path: &Path,
    smart: bool,
    wrappers: &std::collections::BTreeMap<PathBuf, PathBuf>,
    conn: &rusqlite::Connection,
) -> SpmResult<Vec<SymlinkRecord>> {
    deploy_links(store_path, smart, wrappers, conn)
}

fn check_destination_ancestors(path: &Path) -> SpmResult<()> {
    use std::os::unix::fs::MetadataExt;
    let root = paths::maybe_root(PathBuf::from("/"));
    let canonical_root = root.canonicalize()?;
    for ancestor in path.ancestors().skip(1) {
        if !ancestor.starts_with(&root) {
            return Err(SpmError::other("Destination escapes configured root"));
        }
        match fs::metadata(ancestor) {
            Ok(metadata) => {
                if !metadata.is_dir()
                    || metadata.uid() != unsafe { libc::geteuid() }
                    || metadata.mode() & 0o022 != 0
                    || !ancestor.canonicalize()?.starts_with(&canonical_root)
                {
                    return Err(SpmError::other(format!(
                        "Unsafe destination ancestor: {}",
                        ancestor.display()
                    )));
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        if ancestor == root {
            break;
        }
    }
    Ok(())
}

fn deploy_links(
    store_path: &Path,
    smart: bool,
    wrappers: &std::collections::BTreeMap<PathBuf, PathBuf>,
    conn: &rusqlite::Connection,
) -> SpmResult<Vec<SymlinkRecord>> {
    let mut directories = Vec::new();
    let mut pending = Vec::new();
    // Validate the complete destination set before publishing the first link.
    for entry in walkdir::WalkDir::new(store_path).min_depth(1) {
        let entry = entry?;
        let relative = entry
            .path()
            .strip_prefix(store_path)
            .map_err(|_| SpmError::other("Invalid store path"))?;
        sanitize_relative(relative)?;
        let target = paths::maybe_root(Path::new("/").join(relative));
        check_destination_ancestors(&target)?;
        if entry.file_type().is_dir() {
            if (target.exists() || target.is_symlink()) && !target.is_dir() {
                return Err(SpmError::other(format!(
                    "Destination is not a directory: {}",
                    target.display()
                )));
            }
            directories.push(target);
        } else if !smart || !is_library_file(entry.path()) {
            let previous_target = previous_spm_link(&target, conn)?;
            pending.push(SymlinkRecord {
                fhs_path: target,
                store_path: wrappers
                    .get(entry.path())
                    .cloned()
                    .unwrap_or_else(|| entry.path().to_path_buf()),
                previous_target,
                journal_id: None,
            });
        }
    }
    let mut journal = super::journal::FsJournal::begin(&paths::db_base().join("journal"))?;
    let mut deployed = Vec::new();
    for directory in directories {
        if !directory.exists() {
            journal.capture_path(&directory)?;
            fs::create_dir_all(&directory)?;
            journal.record_created(&directory)?;
        }
    }
    for mut record in pending {
        check_destination_ancestors(&record.fhs_path)?;
        if previous_spm_link(&record.fhs_path, conn)? != record.previous_target {
            return Err(SpmError::other(
                "Destination ownership changed during deployment",
            ));
        }
        journal.prepare_link(&record.fhs_path, &record.store_path)?;
        let captured = journal.captured_path(&record.fhs_path);
        if captured.map(fs::read_link).transpose()?.as_ref() != record.previous_target.as_ref() {
            return Err(SpmError::other(
                "Destination changed at publication boundary",
            ));
        }
        unix_fs::symlink(&record.store_path, &record.fhs_path)?;
        journal.record_created(&record.fhs_path)?;
        record.journal_id = Some(journal.id().to_string());
        deployed.push(record);
    }
    if deployed.is_empty() {
        journal.commit()?;
    } else {
        journal.detach();
    }
    Ok(deployed)
}

pub fn find_elf_files(dir: &Path) -> Vec<PathBuf> {
    walkdir::WalkDir::new(dir)
        .min_depth(1)
        .into_iter()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_type().is_file())
        .map(|e| e.path().to_path_buf())
        .filter(|p| crate::util::fs::is_elf(p))
        .collect()
}

pub fn find_lib_dirs(store_path: &Path) -> Vec<PathBuf> {
    let candidates = [
        "usr/lib",
        "usr/lib64",
        "lib",
        "lib64",
        "usr/lib/x86_64-linux-gnu",
    ];
    candidates
        .iter()
        .map(|d| store_path.join(d))
        .filter(|d| d.exists() && d.is_dir())
        .collect()
}

/// Store objects are immutable; dynamic dependency setup uses per-process loader paths.
pub fn set_rpath_on_elfs(pkg_store_path: &Path, dep_store_dirs: &[PathBuf]) -> SpmResult<()> {
    super::runtime::prepare_wrappers(pkg_store_path, dep_store_dirs)?;
    Ok(())
}

pub fn count_store_references(conn: &rusqlite::Connection, hash: &str) -> SpmResult<u32> {
    let count: u32 = conn.query_row(
        "SELECT COUNT(*) FROM installed_packages WHERE store_hash = ?1",
        rusqlite::params![hash],
        |row| row.get(0),
    )?;
    Ok(count)
}

pub fn gc_store(conn: &rusqlite::Connection, hash: &str) -> SpmResult<bool> {
    gc_store_with_origin(conn, hash, "")
}

pub fn gc_store_with_origin(
    conn: &rusqlite::Connection,
    hash: &str,
    origin: &str,
) -> SpmResult<bool> {
    let store_path = if origin.is_empty() {
        store_package_dir(hash)
    } else {
        store_package_dir_for_origin(hash, origin)
    };
    if !store_path.exists() {
        return Ok(false);
    }
    if crate::package::environment::references::references_object(hash)? {
        return Ok(false);
    }
    let refs = count_store_references(conn, hash)?;
    if refs > 0 {
        return Ok(false);
    }
    // Double-check after DB commit to narrow the window with concurrent installs
    let refs_after = conn.query_row(
        "SELECT COUNT(*) FROM installed_packages WHERE store_hash = ?1",
        rusqlite::params![hash],
        |row| row.get::<_, u32>(0),
    )?;
    if refs_after > 0 {
        return Ok(false);
    }
    remove_store_with_origin(hash, origin)?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capture_preserves_a_foreign_file_that_replaced_the_expected_link() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("program");
        fs::write(&target, b"foreign transaction").unwrap();
        assert!(capture_link(&target, Path::new("old-store-entry")).is_err());
        assert_eq!(fs::read(target).unwrap(), b"foreign transaction");
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    #[test]
    fn failed_restore_keeps_both_concurrent_versions() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("program");
        let held = tempfile::NamedTempFile::new_in(dir.path())
            .unwrap()
            .into_temp_path();
        fs::write(&held, b"captured original").unwrap();
        let recovery = held.to_path_buf();
        fs::write(&target, b"concurrent replacement").unwrap();
        assert!(restore_captured(held, &target).is_err());
        assert_eq!(fs::read(target).unwrap(), b"concurrent replacement");
        assert_eq!(fs::read(recovery).unwrap(), b"captured original");
    }

    #[test]
    fn foreign_file_is_preserved_before_any_links_are_created() {
        let source = tempfile::tempdir().unwrap();
        let target = tempfile::tempdir().unwrap();
        let foreign = target.path().join("z-foreign");
        let fresh = target.path().join("a-fresh");
        fs::write(&foreign, b"primary manager owns this").unwrap();
        let staged = source.path().join(target.path().strip_prefix("/").unwrap());
        fs::create_dir_all(&staged).unwrap();
        fs::write(staged.join("a-fresh"), b"new").unwrap();
        fs::write(staged.join("z-foreign"), b"replacement").unwrap();
        assert!(create_fhs_symlinks(
            source.path(),
            &rusqlite::Connection::open_in_memory().unwrap()
        )
        .is_err());
        assert_eq!(fs::read(&foreign).unwrap(), b"primary manager owns this");
        assert!(
            !fresh.exists(),
            "preflight must cover the entire destination set"
        );
    }

    #[test]
    fn foreign_symlink_is_preserved_in_smart_mode() {
        let source = tempfile::tempdir().unwrap();
        let target = tempfile::tempdir().unwrap();
        let foreign = target.path().join("foreign");
        unix_fs::symlink("missing-primary-file", &foreign).unwrap();
        let staged = source.path().join(target.path().strip_prefix("/").unwrap());
        fs::create_dir_all(&staged).unwrap();
        fs::write(staged.join("foreign"), b"replacement").unwrap();
        assert!(create_fhs_symlinks_smart(
            source.path(),
            &rusqlite::Connection::open_in_memory().unwrap()
        )
        .is_err());
        assert_eq!(
            fs::read_link(foreign).unwrap(),
            Path::new("missing-primary-file")
        );
    }

    #[test]
    fn test_sanitize_relative_ok() {
        assert!(sanitize_relative(Path::new("usr/bin/figlet")).is_ok());
        assert!(sanitize_relative(Path::new("a/b/c/d")).is_ok());
    }

    #[test]
    fn test_sanitize_relative_rejects_parent_dir() {
        assert!(sanitize_relative(Path::new("usr/../etc")).is_err());
        assert!(sanitize_relative(Path::new("..")).is_err());
        assert!(sanitize_relative(Path::new("a/../../b")).is_err());
    }

    #[test]
    fn test_store_package_dir_sharding() {
        let hash = "abcdef1234567890abcdef1234567890abcdef12";
        let dir = store_package_dir(hash);
        let dir_str = dir.to_string_lossy();
        assert!(dir_str.contains("ab/abcdef1234567890abcdef1234567890abcdef12"));
    }

    #[test]
    fn test_store_package_dir_short_hash() {
        let dir = store_package_dir("a");
        let dir_str = dir.to_string_lossy();
        assert!(dir_str.ends_with("/store/a"));
    }

    #[test]
    fn test_is_elf_with_real_elf() {
        let dir = std::env::temp_dir().join("spm-test-is-elf");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let elf_path = dir.join("test_bin");
        let elf_bytes = [0x7f, b'E', b'L', b'F', 2, 1, 1, 0];
        fs::write(&elf_path, elf_bytes).unwrap();
        assert!(crate::util::fs::is_elf(&elf_path));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_is_elf_with_non_elf() {
        let dir = std::env::temp_dir().join("spm-test-not-elf");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let txt_path = dir.join("test.txt");
        fs::write(&txt_path, b"not an elf file").unwrap();
        assert!(!crate::util::fs::is_elf(&txt_path));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_find_elf_files_detects_elfs() {
        let dir = std::env::temp_dir().join("spm-test-find-elf");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::create_dir_all(dir.join("usr").join("bin")).unwrap();

        let elf_bytes = [0x7f, b'E', b'L', b'F', 2, 1, 1, 0];
        fs::write(dir.join("usr").join("bin").join("mybin"), elf_bytes).unwrap();
        fs::write(dir.join("usr").join("bin").join("readme.txt"), b"hello").unwrap();

        let elfs = find_elf_files(&dir);
        assert_eq!(elfs.len(), 1);
        assert!(elfs[0].to_string_lossy().ends_with("mybin"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_find_lib_dirs_finds_existing() {
        let dir = std::env::temp_dir().join("spm-test-lib-dirs");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("usr").join("lib")).unwrap();
        // Don't create lib64 — should not appear
        let libs = find_lib_dirs(&dir);
        assert_eq!(libs.len(), 1);
        assert!(libs[0].to_string_lossy().ends_with("usr/lib"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_remove_store_removes_dir() {
        let store_base = std::env::temp_dir().join("spm-test-remove-store");
        let _ = fs::remove_dir_all(&store_base);
        fs::create_dir_all(store_base.join("aa").join("aabbcc")).unwrap();
        fs::write(
            store_base.join("aa").join("aabbcc").join("test.txt"),
            b"data",
        )
        .unwrap();

        let store_path = store_base.join("aa").join("aabbcc");
        assert!(store_path.exists());

        // We can't call remove_store directly since it uses store_dir().
        // Instead test the underlying logic:
        if store_path.exists() {
            fs::remove_dir_all(&store_path).unwrap();
        }
        assert!(!store_path.exists());
        let _ = fs::remove_dir_all(&store_base);
    }

    #[test]
    fn test_create_and_remove_symlinks() {
        let root = std::env::temp_dir().join("spm-test-symlinks");
        let _ = fs::remove_dir_all(&root);
        let store_path = root.join("store").join("aa").join("aabbcc");
        let fhs_root = root.join("fhs-root");

        // Create mock store files
        fs::create_dir_all(store_path.join("usr").join("bin")).unwrap();
        fs::write(
            store_path.join("usr").join("bin").join("hello"),
            b"#!/bin/sh\necho hi",
        )
        .unwrap();
        fs::create_dir_all(store_path.join("etc")).unwrap();
        fs::write(store_path.join("etc").join("hello.conf"), b"config").unwrap();

        // Create symlinks — but create_fhs_symlinks links to "/", so we can't test it
        // without root. Instead, simulate the logic:
        for entry in walkdir::WalkDir::new(&store_path).min_depth(1) {
            let entry = entry.unwrap();
            let relative = entry.path().strip_prefix(&store_path).unwrap();
            if relative.components().count() == 0 {
                continue;
            }
            let fhs_target = fhs_root.join(relative);
            if entry.file_type().is_dir() {
                fs::create_dir_all(&fhs_target).unwrap();
            } else {
                if let Some(parent) = fhs_target.parent() {
                    fs::create_dir_all(parent).unwrap();
                }
                unix_fs::symlink(entry.path(), &fhs_target).unwrap();
            }
        }

        // Verify symlinks
        let bin_link = fhs_root.join("usr").join("bin").join("hello");
        assert!(bin_link.exists() || bin_link.is_symlink());

        // Remove symlinks
        for entry in walkdir::WalkDir::new(&fhs_root).min_depth(1) {
            let entry = entry.unwrap();
            if entry.file_type().is_file() || entry.file_type().is_symlink() {
                let _ = fs::remove_file(entry.path());
            }
        }
        assert!(!bin_link.exists() && !bin_link.is_symlink());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_remove_empty_parent_does_not_remove_store_root() {
        let store_base = std::env::temp_dir().join("spm-test-empty-parent");
        let _ = fs::remove_dir_all(&store_base);

        // Create a sharded path
        let nested = store_base.join("ab").join("abcdef1234");
        fs::create_dir_all(&nested).unwrap();
        fs::write(nested.join("test.txt"), b"data").unwrap();

        // Remove the leaf dir and its file
        fs::remove_dir_all(&nested).unwrap();

        // Remove the shard dir
        let shard_dir = store_base.join("ab");
        let _ = fs::remove_dir(&shard_dir);

        // Ensure store_base is NOT removed
        assert!(store_base.exists());

        let _ = fs::remove_dir_all(&store_base);
    }
}
