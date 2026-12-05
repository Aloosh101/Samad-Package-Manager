// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 astech team
//! Owned system integration, published through the existing filesystem journal.
//! SQL's commit marker decides recovery; no marker string in an external file
//! establishes ownership. All conflicts are checked before visible activation.
use super::*;
use super::scope::{InstallScope, ScopedApplication};
use serde::{Serialize, Deserialize};
use std::{collections::BTreeMap, io::Write, os::unix::fs::{MetadataExt, PermissionsExt}};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct OwnedFile { pub path: PathBuf, pub digest: String, pub mode: u32 }
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Publication { pub file: OwnedFile, pub bytes: Vec<u8>, pub previous: Option<OwnedFile> }
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SystemPlan { pub publish: Vec<Publication>, pub retire: Vec<OwnedFile> }
fn mapped(path: &str) -> PathBuf { crate::config::paths::maybe_root(PathBuf::from(path)) }
fn manifest(app: &ScopedApplication) -> SpmResult<PathBuf> { Ok(scope::application_root_at(&environments_dir(), app)?.join("activation-files.json")) }
fn mime_manifest() -> PathBuf { environments_dir().join(".integrations/mime-files.json") }
fn shared_desktop_manifest() -> PathBuf { environments_dir().join(".integrations/desktop-cache.json") }

fn controlled_directory(path: &Path, create: bool) -> SpmResult<()> {
    for ancestor in path.ancestors() {
        match std::fs::symlink_metadata(ancestor) {
            Ok(metadata) if metadata.is_dir() && metadata.uid() == 0 && metadata.mode() & 0o022 == 0 => {},
            Ok(_) => return Err(SpmError::other(format!("Untrusted integration directory {}", ancestor.display()))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {},
            Err(e) => return Err(e.into()),
        }
    }
    if create { std::fs::create_dir_all(path)?; }
    Ok(())
}
fn allowed(path: &Path) -> bool {
    path.is_absolute() && !path.components().any(|c| matches!(c, std::path::Component::ParentDir))
        && [mapped("/usr/local/bin"), mapped("/usr/share/applications"), mapped("/usr/local/share/mime"), environments_dir()].iter().any(|base| path.starts_with(base) && path != base)
}
fn snapshot(path: &Path) -> SpmResult<Option<OwnedFile>> {
    match std::fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_file() && metadata.uid() == 0 && metadata.mode() & 0o022 == 0 => Ok(Some(OwnedFile { path: path.into(), digest: crate::util::hash::hash_file(&path.to_string_lossy())?, mode: metadata.mode() & 0o7777 })),
        Ok(_) => Err(SpmError::other(format!("Integration path is not a trusted regular file: {}", path.display()))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}
fn load(path: &Path) -> SpmResult<Vec<OwnedFile>> {
    if snapshot(path)?.is_none() { return Ok(Vec::new()); }
    let files: Vec<OwnedFile> = serde_json::from_slice(&crate::package::extract::read_bounded(std::fs::File::open(path)?, 8*1024*1024)?)?;
    if files.iter().any(|f| !allowed(&f.path) || f.digest.len() != 64 || !f.digest.bytes().all(|b| b.is_ascii_hexdigit()) || !matches!(f.mode, 0o644 | 0o755)) {
        return Err(SpmError::other("Invalid integration ownership manifest"));
    }
    Ok(files)
}
fn bytes_at(path: PathBuf, bytes: Vec<u8>, mode: u32) -> (OwnedFile, Vec<u8>) {
    (OwnedFile { digest: crate::util::hash::hash_bytes(&bytes), path, mode }, bytes)
}
fn check_collision(file: &OwnedFile, old: &[OwnedFile], pending: &SystemPlan) -> SpmResult<Option<OwnedFile>> {
    controlled_directory(file.path.parent().ok_or_else(|| SpmError::other("Integration target has no parent"))?, false)?;
    let existing = snapshot(&file.path)?;
    if let Some(current) = &existing {
        let owned = old.iter().chain(pending.publish.iter().map(|p| &p.file));
        if !owned.into_iter().any(|f| f == current) {
            return Err(SpmError::other(format!("Integration collision at {}: external or modified file preserved; use explicit scoped application invocation", file.path.display())));
        }
    }
    Ok(existing)
}
fn copy_xmls(base: &Path, target: &Path, old: &[OwnedFile], desired: &[(OwnedFile, Vec<u8>)]) -> SpmResult<()> {
    std::fs::create_dir_all(target)?;
    if base.is_dir() {
        for entry in std::fs::read_dir(base)? {
            let entry = entry?;
            if entry.path().extension().and_then(|s| s.to_str()) != Some("xml") { continue; }
            let existing = snapshot(&entry.path())?.ok_or_else(|| SpmError::other("MIME source disappeared"))?;
            if old.iter().any(|f| f == &existing) { continue; }
            std::fs::write(target.join(entry.file_name()), crate::package::extract::read_bounded(std::fs::File::open(entry.path())?, 8*1024*1024)?)?;
        }
    }
    for (file, bytes) in desired { std::fs::write(target.join(file.path.file_name().ok_or_else(|| SpmError::other("MIME source has no basename"))?), bytes)?; }
    Ok(())
}

pub fn owned_files(app: &ScopedApplication) -> SpmResult<Vec<OwnedFile>> {
    let mut files = load(&manifest(app)?)?;
    if files.is_empty() {
        files.extend(entrypoints::read_records(app)?.into_iter().map(|f| OwnedFile { path: mapped("/usr/local/bin").join(f.name), digest:f.digest, mode:0o755 }));
    }
    Ok(files)
}

pub fn prepare_system(app: &ScopedApplication, descriptor: Option<&EnvironmentDescriptor>, pending: &SystemPlan) -> SpmResult<SystemPlan> {
    if app.scope != InstallScope::System { return Err(SpmError::other("System publication requires explicit system scope")); }
    let app_manifest = manifest(app)?;
    let mut old = load(&app_manifest)?;
    // Migrate only independently recorded command ownership from the earlier
    // implementation, never a filename or an X-SPM marker in a desktop file.
    if old.is_empty() {
        old.extend(entrypoints::read_records(app)?.into_iter().map(|f| OwnedFile { path: mapped("/usr/local/bin").join(f.name), digest: f.digest, mode: 0o755 }));
    }
    let mut desired = Vec::<(OwnedFile, Vec<u8>)>::new();
    if let Some(descriptor) = descriptor {
        if descriptor.application != app.application { return Err(SpmError::other("Integration application identity mismatch")); }
        let commands = entrypoints::discover(descriptor)?;
        // Reuse trusted launcher/ancestry validation, including the installed SPM.
        entrypoints::preflight_system(app, &commands, &old.iter().chain(pending.publish.iter().map(|p| &p.file)).filter(|file| file.path.parent() == Some(mapped("/usr/local/bin").as_path())).map(|file| {
            entrypoints::EntrypointRecord {
                name: file.path.file_name().unwrap().to_string_lossy().into_owned(), digest: file.digest.clone(),
            }
        }).collect::<Vec<_>>())?;
        for command in commands { desired.push(bytes_at(mapped("/usr/local/bin").join(&command.name), entrypoints::wrapper(app, &command)?, 0o755)); }
        for (name, bytes) in crate::sandbox::desktop::environment_entries(descriptor)? {
            desired.push(bytes_at(mapped("/usr/share/applications").join(name), bytes, 0o644));
        }
    }
    let mime_root = mapped("/usr/local/share/mime");
    let mut mime_sources = Vec::new();
    if let Some(descriptor) = descriptor {
        let tree = virtual_root::build(descriptor)?;
        let root = &descriptor.objects[0].root;
        let source_dir = tree.resolve(Path::new("usr/share/mime/packages"))?;
        for entry in walkdir::WalkDir::new(root).follow_links(false).min_depth(1) {
            let entry = entry?;
            if (!entry.file_type().is_file() && !entry.file_type().is_symlink()) || entry.path().extension().and_then(|s| s.to_str()) != Some("xml") { continue; }
            let relative = entry.path().strip_prefix(root).map_err(|_| SpmError::other("Invalid MIME source"))?;
            if tree.resolve(relative.parent().unwrap_or(Path::new("")))? != source_dir { continue; }
            let (source, _) = tree.file(relative)?.ok_or_else(|| SpmError::other("MIME registration is not a managed regular file"))?;
            let bytes = crate::package::extract::read_bounded(std::fs::File::open(source)?, 8*1024*1024)?;
            let identity = crate::util::hash::hash_bytes(relative.as_os_str().as_encoded_bytes());
            mime_sources.push(bytes_at(mime_root.join("packages").join(format!("spm-{}-{}.xml", app.application, &identity[..16])), bytes, 0o644));
        }
    }
    desired.extend(mime_sources.clone());
    let app_files: Vec<_> = desired.iter().map(|(f,_)| f.clone()).collect();
    let old_mime_sources: Vec<_> = old.iter().filter(|f| f.path.starts_with(mime_root.join("packages"))).cloned().collect();
    let mut all_old = old.clone();
    let mut retire: Vec<_> = old.iter().filter(|f| !app_files.iter().any(|new| new.path == f.path)).cloned().collect();
    if !mime_sources.is_empty() || !old_mime_sources.is_empty() {
        controlled_directory(&mime_root, false)?;
        if std::fs::symlink_metadata(mime_root.join("mime.cache")).is_ok() {
            return Err(SpmError::other("Existing binary MIME cache needs a complete compiler/migration adapter; no host cache modified"));
        }
        let temporary = tempfile::tempdir()?;
        copy_xmls(&mime_root.join("packages"), &temporary.path().join("packages"), &old_mime_sources, &mime_sources)?;
        crate::package::compatibility::mime::compile_private(temporary.path())?;
        let mut generated = Vec::new();
        for entry in walkdir::WalkDir::new(temporary.path()).follow_links(false).min_depth(1) {
            let entry = entry?;
            if !entry.file_type().is_file() { continue; }
            let relative = entry.path().strip_prefix(temporary.path()).map_err(|_| SpmError::other("Invalid MIME output"))?;
            if relative.starts_with("packages") { continue; }
            generated.push(bytes_at(mime_root.join(relative), std::fs::read(entry.path())?, 0o644));
        }
        let previous = load(&mime_manifest())?;
        let records: Vec<_> = generated.iter().map(|(f,_)| f.clone()).collect();
        retire.extend(previous.iter().filter(|f| !records.iter().any(|new| new.path == f.path)).cloned());
        all_old.extend(previous);
        desired.extend(generated);
        desired.push(bytes_at(mime_manifest(), serde_json::to_vec_pretty(&records)?, 0o600));
    }
    let desktop_base = mapped("/usr/share/applications");
    if desired.iter().any(|(f,_)| f.path.parent() == Some(desktop_base.as_path())) || old.iter().any(|f| f.path.parent() == Some(desktop_base.as_path())) {
        controlled_directory(&desktop_base, false)?;
        let temporary = tempfile::tempdir()?;
        if desktop_base.is_dir() {
            for entry in std::fs::read_dir(&desktop_base)? {
                let entry = entry?;
                if entry.path().extension().and_then(|s| s.to_str()) != Some("desktop") { continue; }
                let current = snapshot(&entry.path())?.ok_or_else(|| SpmError::other("Desktop source disappeared"))?;
                if old.iter().any(|f| f == &current) { continue; }
                std::fs::write(temporary.path().join(entry.file_name()), crate::package::extract::read_bounded(std::fs::File::open(entry.path())?, 1024*1024)?)?;
            }
        }
        for (file, bytes) in desired.iter().filter(|(f,_)| f.path.parent() == Some(desktop_base.as_path())) { std::fs::write(temporary.path().join(file.path.file_name().unwrap()), bytes)?; }
        let cache = bytes_at(desktop_base.join("mimeinfo.cache"), crate::integration::desktop::desktop_database(temporary.path())?, 0o644);
        let previous = load(&shared_desktop_manifest())?;
        if previous.is_empty() {
            // mimeinfo.cache is derived from the complete source set inspected
            // above. Capture the foreign generated cache for compensation; do
            // not infer ownership of any source desktop entry from this cache.
            if let Some(existing) = snapshot(&desktop_base.join("mimeinfo.cache"))? { all_old.push(existing); }
        }
        all_old.extend(previous);
        let records = vec![cache.0.clone()];
        desired.push(cache);
        desired.push(bytes_at(shared_desktop_manifest(), serde_json::to_vec_pretty(&records)?, 0o600));
    }
    desired.push(bytes_at(app_manifest.clone(), serde_json::to_vec_pretty(&app_files)?, 0o600));
    // Metadata manifests are authority owned by SPM; include their current exact
    // identity in the expected state, separately from published external files.
    for path in [&app_manifest, &mime_manifest(), &shared_desktop_manifest()] {
        if let Some(record) = snapshot(path)? { all_old.push(record); }
    }
    let legacy = scope::application_root_at(&environments_dir(), app)?.join("entrypoints.json");
    if let Some(record) = snapshot(&legacy)? { retire.push(record); }
    let mut plan = SystemPlan { publish: Vec::new(), retire };
    let mut unique = BTreeMap::new();
    for (file, bytes) in desired {
        if unique.insert(file.path.clone(), file.digest.clone()).is_some() { return Err(SpmError::other("Duplicate integration publication target")); }
        let previous = check_collision(&file, &all_old, pending)?;
        plan.publish.push(Publication { file, bytes, previous });
    }
    plan.retire.retain(|file| !plan.publish.iter().any(|p| p.file.path == file.path));
    Ok(plan)
}

/// The caller writes the pending activation BEFORE invoking this function, and
/// commits journal IDs in the same SQL transaction as installation ownership.
pub fn publish(plan: &SystemPlan) -> SpmResult<crate::package::journal::FsJournal> {
    let mut journal = crate::package::journal::FsJournal::begin(&crate::config::paths::db_base().join("journal"))?;
    for item in &plan.publish {
        if !allowed(&item.file.path) || crate::util::hash::hash_bytes(&item.bytes) != item.file.digest { return Err(SpmError::other("Invalid recorded integration intent")); }
        let parent = item.file.path.parent().ok_or_else(|| SpmError::other("Integration target has no parent"))?;
        controlled_directory(parent, true)?;
        let current = snapshot(&item.file.path)?;
        if current.as_ref() == Some(&item.file) { continue; }
        if current != item.previous { return Err(SpmError::other(format!("Integration changed since preflight: {}", item.file.path.display()))); }
        journal.prepare_file(&item.file.path, &item.file.digest, item.file.mode)?;
        let captured = journal.captured_path(&item.file.path).map(snapshot).transpose()?.flatten();
        if captured.as_ref().map(|f| (&f.digest, f.mode)) != item.previous.as_ref().map(|f| (&f.digest, f.mode)) { return Err(SpmError::other("Integration ownership changed during capture; preserved for rollback")); }
        let mut staged = tempfile::NamedTempFile::new_in(parent)?;
        staged.write_all(&item.bytes)?;
        staged.as_file().set_permissions(std::fs::Permissions::from_mode(item.file.mode))?;
        staged.as_file().sync_all()?;
        staged.persist_noclobber(&item.file.path).map_err(|e| e.error)?;
        journal.record_created(&item.file.path)?;
    }
    for file in &plan.retire {
        if !allowed(&file.path) { return Err(SpmError::other("Invalid integration retirement path")); }
        let current = match snapshot(&file.path) {
            Ok(current) => current,
            Err(error) => {
                // An external replacement is never evidence of SPM ownership.
                // Preserve it, including symlinks and files with changed modes.
                if std::fs::symlink_metadata(&file.path).is_ok() {
                    crate::output::step_warn(format!("Preserving replaced integration file {}", file.path.display()));
                    continue;
                }
                return Err(error);
            }
        };
        if current.as_ref() != Some(file) {
            if std::fs::symlink_metadata(&file.path).is_ok() { crate::output::step_warn(format!("Preserving replaced integration file {}", file.path.display())); }
            continue;
        }
        journal.capture_path(&file.path)?;
        if let Some(captured) = journal.captured_path(&file.path) {
            if snapshot(captured)?.as_ref().map(|f| (&f.digest, f.mode)) != Some((&file.digest, file.mode)) { return Err(SpmError::other("Retirement ownership changed during capture")); }
        }
    }
    Ok(journal)
}
