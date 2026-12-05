// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 astech team
//! Execute bounded setup effects on a private, not-yet-published payload. Native
//! intents and resulting immutable bytes are retained in the reviewed descriptor.
use super::{NativeAction, Scripts};
use crate::error::{SpmError, SpmResult};
use std::path::{Path, PathBuf};
use std::os::unix::fs::PermissionsExt;

#[derive(Default)]
pub struct EnvironmentRecipe {
    pub actions: Vec<NativeAction>,
    pub user_namespaces: bool,
    pub records: Vec<crate::package::environment::requirements::InitializationRecord>,
}

fn allowed(actions: &[NativeAction]) -> bool { actions.iter().all(|action| action.managed_effect() && !matches!(action.unwrapped(), NativeAction::DeferredUserNamespace { .. })) }

fn contained_file(root: &Path, path: &str) -> SpmResult<PathBuf> {
    let path = super::staging::inside(root, Path::new(path))?;
    if !std::fs::symlink_metadata(&path)?.is_file() { return Err(SpmError::other("Native initialization source must be a package-owned regular file")); }
    Ok(path)
}
fn destination(root: &Path, path: &Path) -> SpmResult<PathBuf> {
    let relative = path.strip_prefix("/").unwrap_or(path);
    if relative.components().any(|c| !matches!(c, std::path::Component::Normal(_))) { return Err(SpmError::other("Unsafe native initialization destination")); }
    crate::package::extract::rpm::safe_path(root, relative)
}

/// The actual syscall result is deferred until runtime. Both branch effects stay
/// inspectable, and a denied probe never runs privileged fallback instructions.
pub fn prepare(package: &str, scripts: &Scripts, root: &Path) -> SpmResult<EnvironmentRecipe> {
    let mut recipe = EnvironmentRecipe::default();
    for (phase, argument, text) in [("preinst", "install", &scripts.preinst), ("postinst", "configure", &scripts.postinst)] {
        let Some(text) = text else { continue; };
        let script = super::compile_text(package, phase, text)?;
        let first = recipe.actions.len();
        for action in script.actions(argument, root) {
            if let NativeAction::DeferredUserNamespace { available, unavailable } = action.unwrapped() {
                if !allowed(available) { return Err(SpmError::other("Runtime user-namespace success branch includes unsupported/host initialization")); }
                let mut fallback = Vec::new();
                for effect in unavailable {
                    match effect.unwrapped() {
                        NativeAction::RequireSetid { path, .. } if Path::new(path).file_name().is_some_and(|n| n == "chrome-sandbox") => {
                            crate::integration::elf::inspect_elf(&contained_file(root, path)?)?;
                        }
                        NativeAction::RequireHostIntegration { .. } => {},
                        _ => fallback.push(effect.clone()),
                    }
                }
                if serde_json::to_vec(available)? != serde_json::to_vec(&fallback)? {
                    return Err(SpmError::other("Runtime-dependent initialization effects differ; a deferred initialization adapter is required before activation"));
                }
                recipe.user_namespaces = true;
                // Preserve the complete conditional record, including unsupported
                // fallback intent. Only common nonprivileged effects are prepared.
                recipe.actions.push(action.clone());
                for effect in available { apply(effect, root)?; }
            } else {
                apply(&action, root)?;
                recipe.actions.push(action);
            }
        }
        recipe.records.push(crate::package::environment::requirements::InitializationRecord {
            package: package.into(), phase: phase.into(), script_digest: script.digest,
            actions: recipe.actions[first..].to_vec(), result: "prepared-private-payload".into(),
        });
    }
    Ok(recipe)
}

fn copy_registration(root: &Path, source: &str, directory: &str, extension: &str) -> SpmResult<()> {
    let source_path = contained_file(root, source)?;
    if source_path.extension().and_then(|s| s.to_str()) != Some(extension) { return Err(SpmError::other("Native registration has the wrong file type")); }
    let basename = source_path.file_name().ok_or_else(|| SpmError::other("Registration has no basename"))?;
    let target = destination(root, &Path::new(directory).join(basename))?;
    if target == source_path { return Ok(()); }
    if let Some(parent) = target.parent() { std::fs::create_dir_all(parent)?; }
    if let Ok(meta) = std::fs::symlink_metadata(&target) {
        if !meta.is_file() || std::fs::read(&target)? != std::fs::read(&source_path)? { return Err(SpmError::other("Native registration collides with an existing payload file")); }
        return Ok(());
    }
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut output = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o644).custom_flags(libc::O_NOFOLLOW).open(target)?;
    output.write_all(&std::fs::read(source_path)?)?;
    output.sync_all()?;
    Ok(())
}

fn apply(action: &NativeAction, root: &Path) -> SpmResult<()> {
    match action.unwrapped() {
        NativeAction::LinkerCache => Ok(()), // actual SPM provider view replaces this cache
        NativeAction::FileMode { path, mode } => {
            let path = contained_file(root, path)?;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(*mode))?;
            Ok(())
        }
        NativeAction::ApplicationLink { source, target } => {
            let relative = Path::new(target).strip_prefix("/").map_err(|_| SpmError::other("Application link destination must be absolute"))?;
            crate::package::extract::virtual_link_target(relative, Path::new(source))?;
            let target = destination(root, Path::new(target))?;
            if let Some(parent) = target.parent() { std::fs::create_dir_all(parent)?; }
            match std::fs::symlink_metadata(&target) {
                Ok(meta) if meta.is_symlink() && std::fs::read_link(&target)? == Path::new(source) => Ok(()),
                Ok(_) => Err(SpmError::other("Application link collides with a payload entry")),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => { std::os::unix::fs::symlink(source, target)?; Ok(()) },
                Err(error) => Err(error.into()),
            }
        }
        NativeAction::DesktopRegistration { source } => copy_registration(root, source, "/usr/share/applications", "desktop"),
        NativeAction::DesktopDatabase { directory } => {
            let target = destination(root, Path::new(directory))?;
            crate::integration::desktop::update_desktop_database(&target)
        }
        NativeAction::MimeRegistration { source } => {
            copy_registration(root, source, "/usr/share/mime/packages", "xml")?;
            super::mime::compile_private(&destination(root, Path::new("/usr/share/mime"))?)
        }
        NativeAction::MimeDatabase { directory } => super::mime::compile_private(&destination(root, Path::new(directory))?),
        NativeAction::RequireSetid { path, mode } => Err(SpmError::other(format!("Script requests set-ID mode {mode:o} for {path}; environment approval does not authorize that host privilege"))),
        NativeAction::RequireHostIntegration { description } => Err(SpmError::other(description.clone())),
        _ => Err(SpmError::other("Native action requires explicit host integration and cannot be forwarded from an application environment")),
    }
}
