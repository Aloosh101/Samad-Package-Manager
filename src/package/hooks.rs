// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 astech team

use std::path::Path;
use std::process::Command;

use crate::integration;
use crate::types::Manifest;

#[derive(Debug, PartialEq, Eq)]
enum IntegrationHook {
    Libraries,
    Services,
    Desktop,
    Manuals,
}
fn install_hooks(files: &[String]) -> Vec<IntegrationHook> {
    let mut hooks = Vec::new();
    if files
        .iter()
        .any(|f| crate::package::store::is_library_file(Path::new(f)))
    {
        hooks.push(IntegrationHook::Libraries);
    }
    if files
        .iter()
        .any(|f| f.contains("/usr/lib/systemd/system/") || f.contains("/etc/systemd/system/"))
    {
        hooks.push(IntegrationHook::Services);
    }
    if files
        .iter()
        .any(|f| f.ends_with(".desktop") && f.contains("/usr/share/applications/"))
    {
        hooks.push(IntegrationHook::Desktop);
    }
    if files.iter().any(|f| f.contains("/usr/share/man/")) {
        hooks.push(IntegrationHook::Manuals);
    }
    hooks
}
/// Run the selected host integration operations after successful publication.
pub fn run_install_hooks(installed_files: &[String]) {
    for hook in install_hooks(installed_files) {
        match hook {
            IntegrationHook::Libraries => run_ldconfig(),
            IntegrationHook::Services => run_systemctl_daemon_reload(),
            IntegrationHook::Desktop => run_update_desktop_database(),
            IntegrationHook::Manuals => run_mandb(),
        }
    }
}

/// Run kernel-related hooks after package installation.
/// Detects if any installed package is kernel-related and runs DKMS rebuild,
/// initramfs regeneration, and bootloader update.
pub fn run_kernel_hooks(installed_packages: &[String]) {
    let has_kernel = installed_packages
        .iter()
        .any(|p| crate::kernel::is_kernel_package(p));
    if !has_kernel {
        return;
    }

    // Call handle_kernel_install for each kernel package
    for pkg in installed_packages {
        if crate::kernel::is_kernel_package(pkg) {
            crate::kernel::handle_kernel_install(pkg);
        }
    }
}

/// Run kernel hooks after package removal
pub fn run_kernel_remove_hooks(removed_packages: &[String]) {
    for pkg in removed_packages {
        if crate::kernel::is_kernel_package(pkg) {
            crate::kernel::handle_kernel_remove(pkg);
        }
    }
}

fn run_ldconfig() {
    match Command::new("/sbin/ldconfig").arg("-X").status() {
        Ok(s) if s.success() => tracing::debug!("ldconfig completed"),
        _ => tracing::warn!("ldconfig failed or not available"),
    }
}

fn run_systemctl_daemon_reload() {
    if let Err(error) = integration::system::daemon_reload() {
        crate::output::step_warn(error.to_string());
    }
}

fn run_update_desktop_database() {
    let _ = integration::desktop::update_desktop_database(Path::new("/usr/share/applications"));
}

fn run_mandb() {
    let _ = integration::man::update_man_db(Path::new("/usr/share/man"));
}

/// Validate every declaration before performing any host action.
pub fn validate_manifest_hooks(manifest: &Manifest) -> crate::error::SpmResult<()> {
    use crate::{error::SpmError, types::SysuserType};
    let invalid = || {
        SpmError::invalid_format(format!(
            "{}: unsupported native SAM hook declaration",
            manifest.name
        ))
    };
    for unit in &manifest.systemd_units {
        integration::system::validate_unit(unit)?;
    }
    let mut names = std::collections::HashSet::new();
    for user in &manifest.sysusers {
        if !account_name(&user.name)
            || !names.insert((&user.name, matches!(user.entry_type, SysuserType::Group)))
        {
            return Err(invalid());
        }
        optional_id(user.id.as_deref())?;
        if user
            .description
            .as_deref()
            .is_some_and(|s| s.bytes().any(|b| b == b':' || b.is_ascii_control()))
        {
            return Err(invalid());
        }
        match user.entry_type {
            SysuserType::Uuid => return Err(invalid()),
            SysuserType::Group => {
                if user
                    .description
                    .as_deref()
                    .is_some_and(|s| !s.is_empty() && s != "-")
                {
                    return Err(invalid());
                }
                if user.home.as_deref().is_some_and(|s| s != "-")
                    || user.shell.as_deref().is_some_and(|s| s != "-")
                {
                    return Err(invalid());
                }
            }
            SysuserType::User => {
                safe_absolute(default_field(user.home.as_deref(), "/"))?;
                safe_absolute(default_field(user.shell.as_deref(), "/usr/sbin/nologin"))?;
            }
        }
    }
    for directory in &manifest.tmpfiles {
        safe_absolute(&directory.path)?;
        if Path::new(&directory.path).file_name().is_none() {
            return Err(invalid());
        }
        directory_mode(&directory.mode)?;
        numeric_owner(&directory.uid)?;
        numeric_owner(&directory.gid)?;
        if directory.age.as_deref().is_some_and(|s| s != "-")
            || directory.argument.as_deref().is_some_and(|s| s != "-")
        {
            return Err(invalid());
        }
    }
    Ok(())
}
fn account_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 32
        && name.bytes().enumerate().all(|(i, b)| {
            b.is_ascii_lowercase() || b == b'_' || (i > 0 && (b.is_ascii_digit() || b == b'-'))
        })
}
fn optional_id(id: Option<&str>) -> crate::error::SpmResult<Option<u32>> {
    match id {
        None | Some("-") => Ok(None),
        Some(s) => {
            let value = numeric_owner(s)?;
            if value == 0 {
                return Err(crate::error::SpmError::invalid_format(
                    "system account ID cannot be zero",
                ));
            }
            Ok(Some(value))
        }
    }
}
fn numeric_owner(value: &str) -> crate::error::SpmResult<u32> {
    if value == "-" {
        return Ok(0);
    }
    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
        return Err(crate::error::SpmError::invalid_format(
            "native directory ownership requires numeric UID/GID",
        ));
    }
    value
        .parse()
        .map_err(|_| crate::error::SpmError::invalid_format("invalid numeric UID/GID"))
}
fn directory_mode(value: &str) -> crate::error::SpmResult<u32> {
    if value.is_empty() || value.len() > 4 || !value.bytes().all(|b| (b'0'..=b'7').contains(&b)) {
        return Err(crate::error::SpmError::invalid_format(
            "invalid directory mode",
        ));
    }
    let mode = u32::from_str_radix(value, 8)
        .map_err(|_| crate::error::SpmError::invalid_format("invalid directory mode"))?;
    if mode & !0o777 != 0 {
        return Err(crate::error::SpmError::invalid_format(
            "special directory mode unsupported",
        ));
    }
    Ok(mode)
}
fn default_field<'a>(value: Option<&'a str>, default: &'a str) -> &'a str {
    match value {
        None | Some("-") => default,
        Some(s) => s,
    }
}
fn safe_absolute(value: &str) -> crate::error::SpmResult<()> {
    if !value.starts_with('/')
        || value
            .bytes()
            .any(|b| b.is_ascii_control() || b == b':' || b == b'%')
        || value.split('/').any(|c| c == ".." || c == ".")
    {
        return Err(crate::error::SpmError::invalid_format(
            "unsafe native hook path",
        ));
    }
    Ok(())
}
/// Apply reviewed declarations; failures remain pending at the transaction layer.
pub fn apply_manifest_hooks(manifest: &Manifest) -> crate::error::SpmResult<()> {
    validate_manifest_hooks(manifest)?;
    let root = crate::config::paths::maybe_root("/".into());
    if manifest.systemd_units.is_empty()
        && manifest.sysusers.is_empty()
        && manifest.tmpfiles.is_empty()
    {
        return Ok(());
    }
    let digest = blake3::hash(&serde_json::to_vec(manifest)?)
        .to_hex()
        .to_string();
    crate::package::compatibility::recorded_hook(
        &format!("SAM install {} {}", manifest.name, manifest.version),
        &digest,
        || apply_manifest_hooks_at(manifest, &root),
    )
}
fn apply_manifest_hooks_at(manifest: &Manifest, root: &Path) -> crate::error::SpmResult<()> {
    use crate::types::SysuserType;
    validate_manifest_hooks(manifest)?;
    if !manifest.systemd_units.is_empty() && root != Path::new("/") {
        return Err(crate::error::SpmError::invalid_format(
            "systemd actions unavailable in redirected roots",
        ));
    }
    for group in manifest
        .sysusers
        .iter()
        .filter(|e| matches!(e.entry_type, SysuserType::Group))
    {
        integration::accounts::ensure_group_at(
            root,
            &group.name,
            optional_id(group.id.as_deref())?,
        )?;
    }
    for user in manifest
        .sysusers
        .iter()
        .filter(|e| matches!(e.entry_type, SysuserType::User))
    {
        integration::accounts::ensure_group_at(root, &user.name, None)?;
        integration::accounts::ensure_user_with_description_at(
            root,
            &user.name,
            optional_id(user.id.as_deref())?,
            &user.name,
            default_field(user.home.as_deref(), "/"),
            default_field(user.shell.as_deref(), "/usr/sbin/nologin"),
            default_field(user.description.as_deref(), ""),
        )?;
    }
    for directory in &manifest.tmpfiles {
        integration::directories::ensure_directory_at(
            root,
            Path::new(&directory.path),
            directory_mode(&directory.mode)?,
            numeric_owner(&directory.uid)?,
            numeric_owner(&directory.gid)?,
        )?;
    }
    if !manifest.systemd_units.is_empty() {
        integration::system::daemon_reload()?;
        for unit in &manifest.systemd_units {
            integration::system::service_operation(
                integration::system::ServiceOperation::Enable,
                unit,
            )?;
            integration::system::service_operation(
                integration::system::ServiceOperation::Start,
                unit,
            )?;
        }
    }
    Ok(())
}
pub fn run_sam_v2_hooks(manifests: &[&Manifest]) -> crate::error::SpmResult<()> {
    for manifest in manifests {
        validate_manifest_hooks(manifest)?;
        if !manifest.systemd_units.is_empty()
            && crate::config::paths::maybe_root("/".into()) != Path::new("/")
        {
            return Err(crate::error::SpmError::invalid_format(
                "systemd actions unavailable in redirected roots",
            ));
        }
    }
    for manifest in manifests {
        apply_manifest_hooks(manifest)?;
    }
    Ok(())
}
/// Account and directory removal is deliberately absent: both may be shared.
/// Legacy generated configs lack an ownership proof and are retained.
pub fn remove_sam_v2_hooks(manifest: &Manifest) -> crate::error::SpmResult<()> {
    validate_manifest_hooks(manifest)?;
    if !manifest.systemd_units.is_empty()
        && crate::config::paths::maybe_root("/".into()) != Path::new("/")
    {
        return Err(crate::error::SpmError::invalid_format(
            "systemd actions unavailable in redirected roots",
        ));
    }
    if manifest.systemd_units.is_empty() {
        return Ok(());
    }
    let digest = blake3::hash(&serde_json::to_vec(manifest)?)
        .to_hex()
        .to_string();
    crate::package::compatibility::recorded_hook(
        &format!("SAM remove {} {}", manifest.name, manifest.version),
        &digest,
        || {
            for unit in &manifest.systemd_units {
                integration::system::service_operation(
                    integration::system::ServiceOperation::Stop,
                    unit,
                )?;
                integration::system::service_operation(
                    integration::system::ServiceOperation::Disable,
                    unit,
                )?;
            }
            Ok(())
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn hooks_are_selected_once_without_executing_host_commands() {
        assert!(install_hooks(&[]).is_empty());
        assert_eq!(
            install_hooks(&["/usr/lib/a.so".into(), "/usr/lib/b.so".into()]),
            vec![IntegrationHook::Libraries]
        );
        assert_eq!(
            install_hooks(&[
                "/usr/lib/systemd/system/a.service".into(),
                "/usr/share/applications/a.desktop".into(),
                "/usr/share/man/man1/a.1".into()
            ]),
            vec![
                IntegrationHook::Services,
                IntegrationHook::Desktop,
                IntegrationHook::Manuals
            ]
        );
        assert!(install_hooks(&["/tmp/a.desktop".into(), "/usr/share/doc/a".into()]).is_empty());
    }
    #[test]
    fn unsupported_declarations_fail_before_mutation() {
        let mut manifest = Manifest::default();
        manifest.sysusers.push(crate::types::SysuserEntry {
            name: "service".into(),
            entry_type: crate::types::SysuserType::Uuid,
            ..Default::default()
        });
        assert!(validate_manifest_hooks(&manifest).is_err());
        manifest.sysusers.clear();
        manifest.tmpfiles.push(crate::types::TmpfileEntry {
            path: "/var/lib/service".into(),
            mode: "0755".into(),
            uid: "0".into(),
            gid: "0".into(),
            age: Some("1d".into()),
            ..Default::default()
        });
        assert!(validate_manifest_hooks(&manifest).is_err());
        manifest.tmpfiles[0].age = None;
        assert!(validate_manifest_hooks(&manifest).is_ok());
        manifest.tmpfiles[0].path = "/var/../etc".into();
        assert!(validate_manifest_hooks(&manifest).is_err());
    }
    #[test]
    fn native_manifest_directories_use_only_isolated_root() {
        let root = tempfile::tempdir().unwrap();
        let mut manifest = Manifest::default();
        manifest.tmpfiles.push(crate::types::TmpfileEntry {
            path: "/service".into(),
            mode: "0700".into(),
            uid: unsafe { libc::geteuid() }.to_string(),
            gid: unsafe { libc::getegid() }.to_string(),
            ..Default::default()
        });
        apply_manifest_hooks_at(&manifest, root.path()).unwrap();
        apply_manifest_hooks_at(&manifest, root.path()).unwrap();
        assert!(root.path().join("service").is_dir());
        manifest.tmpfiles.push(crate::types::TmpfileEntry {
            path: "/never-created".into(),
            mode: "4755".into(),
            uid: "0".into(),
            gid: "0".into(),
            ..Default::default()
        });
        assert!(apply_manifest_hooks_at(&manifest, root.path()).is_err());
        assert!(!root.path().join("never-created").exists());
    }
    #[test]
    fn redirected_service_actions_reject_before_directory_creation() {
        let root = tempfile::tempdir().unwrap();
        let mut manifest = Manifest::default();
        manifest.systemd_units.push("service.service".into());
        manifest.tmpfiles.push(crate::types::TmpfileEntry {
            path: "/never-created".into(),
            mode: "0755".into(),
            uid: "0".into(),
            gid: "0".into(),
            ..Default::default()
        });
        assert!(apply_manifest_hooks_at(&manifest, root.path()).is_err());
        assert!(!root.path().join("never-created").exists());
    }
    #[test]
    fn empty_cleanup_has_no_host_effects() {
        remove_sam_v2_hooks(&Manifest::default()).unwrap();
    }
}
