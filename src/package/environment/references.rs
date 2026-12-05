// SPDX-License-Identifier: GPL-3.0-or-later
//! Immutable generations retained for rollback and safe sharing. GC is conservative.
use super::*;
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

pub fn descriptor_path(application: &str) -> SpmResult<PathBuf> {
    super::scope::descriptor_path(&super::scope::ScopedApplication::new(
        super::scope::InstallScope::System,
        application,
    )?)
}

/// Retain generations before switching the active descriptor. A failed switch leaves
/// only an unused retained generation, never a dangling reference.
pub fn publish_environment(descriptor: &EnvironmentDescriptor) -> SpmResult<PathBuf> {
    publish_at(&environments_dir(), descriptor)
}
/// Publish a generation under its scope-specific, daemon-controlled root.
pub fn publish_scoped(app: &super::scope::ScopedApplication, descriptor: &EnvironmentDescriptor) -> SpmResult<PathBuf> {
    if app.application != descriptor.application {
        return Err(SpmError::other("Environment belongs to another application"));
    }
    let root = super::scope::application_root_at(&environments_dir(), app)?;
    let base = root.parent().ok_or_else(|| SpmError::other("Invalid application root"))?;
    publish_at(base, descriptor)
}
pub fn publish_at(base: &Path, descriptor: &EnvironmentDescriptor) -> SpmResult<PathBuf> {
    descriptor.validate()?;
    if descriptor.runtime.foreign_runtime { super::foreign::validate(descriptor)?; }
    let root = base.join(&descriptor.application);
    std::fs::create_dir_all(&root)?;
    std::fs::set_permissions(base, std::fs::Permissions::from_mode(0o755))?;
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o755))?;
    let bytes = serde_json::to_vec_pretty(descriptor)?;
    let id = crate::util::hash::hash_bytes(&bytes);
    let generation = root.join(&id);
    if !generation.exists() {
        let staging = tempfile::Builder::new()
            .prefix(".prepare-")
            .tempdir_in(&root)?;
        std::fs::create_dir(staging.path().join("libraries"))?;
        std::fs::set_permissions(
            staging.path().join("libraries"),
            std::fs::Permissions::from_mode(0o755),
        )?;
        for provider in &descriptor.providers {
            std::os::unix::fs::symlink(
                &provider.path,
                staging.path().join("libraries").join(&provider.soname),
            )?;
        }
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o444)
            .open(staging.path().join("environment.json"))?;
        file.write_all(&bytes)?;
        file.sync_all()?;
        std::fs::File::open(staging.path().join("libraries"))?.sync_all()?;
        std::fs::File::open(staging.path())?.sync_all()?;
        std::fs::set_permissions(staging.path(), std::fs::Permissions::from_mode(0o755))?;
        std::fs::rename(staging.path(), &generation)?;
    }
    let mut pointer = tempfile::NamedTempFile::new_in(&root)?;
    pointer.write_all(&bytes)?;
    pointer
        .as_file()
        .set_permissions(std::fs::Permissions::from_mode(0o444))?;
    pointer.as_file().sync_all()?;
    pointer
        .persist(root.join("current.json"))
        .map_err(|e| SpmError::other(e.to_string()))?;
    std::fs::File::open(&root)?.sync_all()?;
    Ok(root.join("current.json"))
}
pub fn library_view(descriptor: &EnvironmentDescriptor) -> SpmResult<PathBuf> {
    let bytes = serde_json::to_vec_pretty(descriptor)?;
    Ok(environments_dir()
        .join(&descriptor.application)
        .join(crate::util::hash::hash_bytes(&bytes))
        .join("libraries"))
}

/// Fail closed on unreadable retained metadata. Generations remain pinned even after
/// uninstall until explicit generation retirement is implemented.
pub fn references_object(hash: &str) -> SpmResult<bool> {
    references_object_at(&environments_dir(), hash)
}
pub fn references_object_at(base: &Path, hash: &str) -> SpmResult<bool> {
    if !base.exists() {
        return Ok(false);
    }
    for entry in walkdir::WalkDir::new(base).follow_links(false) {
        let entry = entry.map_err(|e| SpmError::other(e.to_string()))?;
        if entry.file_name() == "environment.json" || entry.file_name() == "current.json" {
            let descriptor = load_descriptor(entry.path())?;
            if descriptor.objects.iter().any(|object| object.hash == hash) {
                return Ok(true);
            }
        }
    }
    Ok(false)
}
