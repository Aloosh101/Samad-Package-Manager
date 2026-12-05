// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 astech team
//! Discover host-facing commands from the root payload only. Discovery does not publish them.
use super::EnvironmentDescriptor;
use crate::error::{SpmError, SpmResult};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::PathBuf;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EntrypointSpec {
    pub name: String,
    /// Absolute path within the packaged filesystem, passed as data to the launcher.
    pub executable: PathBuf,
}

/// Discover executable files and in-payload symlinks from supported bin directories.
/// A command appearing in more than one directory is rejected as ambiguous.
pub fn discover(descriptor: &EnvironmentDescriptor) -> SpmResult<Vec<EntrypointSpec>> {
    descriptor.validate()?;
    let root = &descriptor.objects[0].root;
    let tree = super::virtual_root::build(descriptor)?;
    let directories = ["usr/bin", "bin", "usr/local/bin", "usr/sbin", "sbin"];
    let directories = directories.iter().map(|directory| tree.resolve(std::path::Path::new(directory)).map(|resolved| (*directory, resolved))).collect::<SpmResult<Vec<_>>>()?;
    let mut commands = BTreeMap::<String, PathBuf>::new();
    // Walk only root-owned entries. Resolving a bin directory must not export all
    // tools from a dependency that happens to share that virtual directory.
    for entry in walkdir::WalkDir::new(root).follow_links(false).min_depth(1) {
        let entry = entry?;
        if !entry.file_type().is_file() && !entry.file_type().is_symlink() { continue; }
        let relative = entry.path().strip_prefix(root).map_err(|_| SpmError::other("Invalid command source"))?;
        let parent = tree.resolve(relative.parent().unwrap_or(std::path::Path::new("")))?;
        let Some((directory, _)) = directories.iter().find(|(_, dir)| &parent == dir) else { continue; };
        let Some((_, mode)) = tree.file(relative)? else { continue; };
        if mode & 0o111 == 0 { continue; }
        if mode & 0o005 != 0o005 { return Err(SpmError::other("Root-owned application command is not readable/executable by ordinary users")); }
        let name = relative.file_name().and_then(|n| n.to_str()).ok_or_else(|| SpmError::other("Non-UTF-8 executable name"))?.to_owned();
        if name.is_empty() || name.starts_with('-') || matches!(name.as_str(), "." | "..") || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b"._+-".contains(&b)) {
            return Err(SpmError::other(format!("Unsafe executable name: {name:?}")));
        }
        let executable = PathBuf::from(format!("/{directory}/{name}"));
        if let Some(previous) = commands.insert(name.clone(), executable.clone()) {
            if tree.resolve(&previous)? != tree.resolve(&executable)? { return Err(SpmError::other(format!("Ambiguous root-package command {name}"))); }
        }
    }
    Ok(commands.into_iter().map(|(name, executable)| EntrypointSpec { name, executable }).collect())
}

/// Root-controlled ownership record. A missing or modified target is never
/// silently treated as ours merely because its name matches.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EntrypointRecord {
    pub name: String,
    pub digest: String,
}

fn system_bin() -> PathBuf {
    crate::config::paths::maybe_root(PathBuf::from("/usr/local/bin"))
}

fn record_path(app: &super::scope::ScopedApplication) -> SpmResult<PathBuf> {
    Ok(super::scope::application_root_at(&super::environments_dir(), app)?.join("entrypoints.json"))
}

pub(crate) fn wrapper(app: &super::scope::ScopedApplication, spec: &EntrypointSpec) -> SpmResult<Vec<u8>> {
    if !matches!(app.scope, super::scope::InstallScope::System) {
        return Err(SpmError::other("User launcher publication is not available yet"));
    }
    if app.application.starts_with('-') || spec.name.starts_with('-') {
        return Err(SpmError::other("Command or application name cannot begin with a dash"));
    }
    let executable = spec.executable.to_str().ok_or_else(|| SpmError::other("Non-UTF-8 executable path"))?;
    if !executable.bytes().all(|b| b.is_ascii_alphanumeric() || b"/._+-".contains(&b)) {
        return Err(SpmError::other("Unsafe executable path"));
    }
    Ok(format!("#!/bin/sh\nexec /usr/local/bin/spm sandbox run --scope system {} -- {} \"$@\"\n", app.application, spec.name).into_bytes())
}

fn checked_directory(path: &std::path::Path) -> SpmResult<()> {
    use std::os::unix::fs::MetadataExt;
    let mut current = Some(path);
    while let Some(dir) = current {
        let metadata = std::fs::symlink_metadata(dir)?;
        if !metadata.is_dir() || metadata.uid() != 0 || metadata.mode() & 0o022 != 0 {
            return Err(SpmError::other(format!("Unsafe launcher directory ancestry: {}", dir.display())));
        }
        current = dir.parent();
    }
    Ok(())
}

fn verify_trusted_spm(bin: &std::path::Path) -> SpmResult<()> {
    use std::os::unix::fs::MetadataExt;
    let path = bin.join("spm");
    let metadata = std::fs::symlink_metadata(&path)?;
    if !metadata.is_file() || metadata.uid() != 0 || metadata.mode() & 0o022 != 0 || metadata.mode() & 0o111 == 0 {
        return Err(SpmError::other(format!("Untrusted SPM launcher: {}", path.display())));
    }
    Ok(())
}

pub fn read_records(app: &super::scope::ScopedApplication) -> SpmResult<Vec<EntrypointRecord>> {
    match std::fs::read(record_path(app)?) {
        Ok(bytes) => {
            let records: Vec<EntrypointRecord> = serde_json::from_slice(&bytes)?;
            for record in &records {
                if record.name.is_empty() || record.name == "." || record.name == ".." || !record.name.bytes().all(|b| b.is_ascii_alphanumeric() || b"._+-".contains(&b)) || record.digest.len() != 64 || !record.digest.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err(SpmError::other("Invalid entrypoint ownership record"));
                }
            }
            Ok(records)
        },
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(error) => Err(error.into()),
    }
}

fn matches_digest(path: &std::path::Path, digest: &str) -> SpmResult<bool> {
    use std::os::unix::fs::MetadataExt;
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.is_file() && meta.uid() == 0 && meta.mode() & 0o7777 == 0o755 => Ok(crate::util::hash::hash_bytes(&std::fs::read(path)?) == digest),
        Ok(_) => Ok(false),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error.into()),
    }
}

/// Check every collision before any visible publication. `pending` permits exact
/// bytes already published by an interrupted attempt to be resumed safely.
pub fn preflight_system(app: &super::scope::ScopedApplication, specs: &[EntrypointSpec], pending: &[EntrypointRecord]) -> SpmResult<Vec<EntrypointRecord>> {
    let bin = system_bin();
    checked_directory(&bin)?;
    verify_trusted_spm(&bin)?;
    let old = read_records(app)?;
    let mut wanted = Vec::new();
    for spec in specs {
        let payload = wrapper(app, spec)?;
        let digest = crate::util::hash::hash_bytes(&payload);
        let path = bin.join(&spec.name);
        match std::fs::symlink_metadata(&path) {
            Ok(_) => {
                let owned = old.iter().chain(pending).filter(|item| item.name == spec.name);
                let mut matches = false;
                for item in owned { if matches_digest(&path, &item.digest)? { matches = true; break; } }
                if !matches || !matches_digest(&path, &digest)? {
                    return Err(SpmError::other(format!("Command {} already exists at {}; use spm sandbox run --scope system {} -- {}", spec.name, path.display(), app.application, spec.executable.display())));
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {},
            Err(error) => return Err(error.into()),
        }
        wanted.push(EntrypointRecord { name: spec.name.clone(), digest });
    }
    Ok(wanted)
}

/// Publish after the complete desired record has been journaled. Directory
/// ancestry is root-owned and not writable by other users, preventing replacement races.
pub fn publish_system(app: &super::scope::ScopedApplication, specs: &[EntrypointSpec], desired: &[EntrypointRecord]) -> SpmResult<()> {
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;
    let bin = system_bin();
    let old = read_records(app)?;
    let verified = preflight_system(app, specs, desired)?;
    if verified != desired { return Err(SpmError::other("Entrypoint intent changed")); }
    for spec in specs {
        let payload = wrapper(app, spec)?;
        let destination = bin.join(&spec.name);
        if matches_digest(&destination, &crate::util::hash::hash_bytes(&payload))? { continue; }
        let mut staged = tempfile::NamedTempFile::new_in(&bin)?;
        staged.write_all(&payload)?;
        staged.as_file().set_permissions(std::fs::Permissions::from_mode(0o755))?;
        staged.as_file().sync_all()?;
        staged.persist_noclobber(destination).map_err(|e| SpmError::other(e.to_string()))?;
    }
    for item in old.iter().filter(|old| !desired.iter().any(|new| new.name == old.name)) {
        let path = bin.join(&item.name);
        if matches_digest(&path, &item.digest)? { std::fs::remove_file(path)?; }
    }
    std::fs::File::open(&bin)?.sync_all()?;
    let path = record_path(app)?;
    let parent = path.parent().ok_or_else(|| SpmError::other("Invalid entrypoint record path"))?;
    std::fs::create_dir_all(parent)?;
    let mut staged = tempfile::NamedTempFile::new_in(parent)?;
    staged.write_all(&serde_json::to_vec_pretty(desired)?)?;
    staged.as_file().sync_all()?;
    staged.persist(&path).map_err(|e| SpmError::other(e.to_string()))?;
    std::fs::File::open(parent)?.sync_all()?;
    Ok(())
}

/// Remove only bytes recorded as ours; modified and unrelated commands survive.
pub fn remove_system(app: &super::scope::ScopedApplication) -> SpmResult<()> {
    if !matches!(app.scope, super::scope::InstallScope::System) {
        return Err(SpmError::other("Wrong scope for system launcher removal"));
    }
    let bin = system_bin();
    checked_directory(&bin)?;
    for record in read_records(app)? {
        let path = bin.join(&record.name);
        if matches_digest(&path, &record.digest)? {
            std::fs::remove_file(path)?;
        } else if std::fs::symlink_metadata(&path).is_ok() {
            crate::output::step_warn(format!("Preserving modified command {}", path.display()));
        }
    }
    std::fs::File::open(&bin)?.sync_all()?;
    match std::fs::remove_file(record_path(app)?) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
}
