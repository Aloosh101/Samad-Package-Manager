// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 astech team

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use crate::config::paths;
use crate::db;
use crate::error::{SpmError, SpmResult};

pub fn init_system(root: Option<&str>, from_system: bool, fix_backend: bool) -> SpmResult<()> {
    if fix_backend {
        return Err(SpmError::other("Bundled backend repair is not implemented; repository downloads use authenticated native metadata"));
    }
    if root.is_some() && from_system {
        return Err(SpmError::other(
            "Discovering host applications into another root is unsupported",
        ));
    }
    let target = root.map(Path::new).unwrap_or_else(|| Path::new("/"));

    crate::output::section("🚀 Initializing spm system");

    if !target.exists() {
        return Err(SpmError::other(format!(
            "Target directory does not exist: {}",
            target.display()
        )));
    }

    // Phase 1: Create directory structure
    let dirs = if root.is_some() {
        let base = target.join("var").join("lib").join("spm");
        let cache = target.join("var").join("cache").join("spm");
        let etc = target.join("etc").join("spm");
        vec![
            base.join("packages"),
            base.join("sandboxes"),
            base.join("scripts"),
            base.join("store").join("backend"),
            cache.join("archives"),
            cache.join("repos"),
            etc.join("repos.d"),
            etc.join("trusted-keys"),
        ]
    } else {
        vec![
            paths::packages_dir(),
            paths::sandboxes_dir(),
            paths::scripts_dir(),
            paths::archives_dir(),
            paths::repos_cache_dir(),
            paths::repos_config_dir(),
            paths::trusted_keys_dir(),
        ]
    };

    for d in &dirs {
        std::fs::create_dir_all(d)
            .map_err(|e| SpmError::other(format!("Failed to create {}: {}", d.display(), e)))?;
    }

    crate::output::step_info(format!("Created {} directories", dirs.len()));

    // Phase 2: Initialize database
    if root.is_none() {
        let conn = db::open_db()?;
        let _ = conn;
        crate::output::step_info("Database initialized");
    } else {
        let db_path = target
            .join("var")
            .join("lib")
            .join("spm")
            .join("metadata.db");
        if let Some(parent) = db_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let connection = rusqlite::Connection::open(&db_path)?;
        connection.execute_batch(
            "PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA foreign_keys=ON;",
        )?;
        db::init_schema(&connection)?;
        crate::output::step_info(format!("Database initialized: {}", db_path.display()));
    }

    // Phase 3: Optionally import all system packages
    if from_system {
        crate::output::step_info(crate::sync::discover_applications(&[], false, false)?);
    }

    crate::output::result_message("spm initialized successfully");
    Ok(())
}

pub fn install_daemon_service() -> SpmResult<()> {
    let service_path = Path::new("/etc/systemd/system/spmd.service");

    // Only write if not already present (don't overwrite user modifications)
    // or if the unit lacks the filesystem access required to deploy packages.
    let needs_write = if service_path.exists() {
        let existing = fs::read_to_string(service_path).unwrap_or_default();
        !existing.contains("ProtectSystem=false") || existing.contains("ProtectHome=yes")
    } else {
        true
    };

    if needs_write {
        let unit = include_str!("../data/spmd.service");

        fs::write(service_path, unit)
            .map_err(|e| SpmError::other(format!("Cannot write {service_path:?}: {e}")))?;

        // 0644 — world-readable, root-writable (standard for systemd units)
        fs::set_permissions(service_path, fs::Permissions::from_mode(0o644)).map_err(|e| {
            SpmError::other(format!("Cannot set permissions on {service_path:?}: {e}"))
        })?;

        crate::output::step_success(format!("Wrote systemd unit: {service_path:?}"));
    } else {
        crate::output::step_info("spmd.service already installed");
    }

    install_script_delegation()?;

    // Reload systemd, enable, start
    use crate::integration::system::{service_operation, ServiceOperation};
    for operation in [
        ServiceOperation::Reload,
        ServiceOperation::Enable,
        ServiceOperation::Restart,
    ] {
        service_operation(operation, "spmd.service")?;
    }

    crate::output::result_message("spmd daemon service installed and started");
    Ok(())
}

/// Upgrade the required delegation without overwriting local service settings.
pub(crate) fn install_script_delegation() -> SpmResult<()> {
    let directory = Path::new("/etc/systemd/system/spmd.service.d");
    fs::create_dir_all(directory)?;
    let mut file = tempfile::NamedTempFile::new_in(directory)?;
    use std::io::Write;
    file.write_all(b"[Service]\nDelegate=cpu memory pids\nDelegateSubgroup=daemon\n")?;
    file.as_file()
        .set_permissions(fs::Permissions::from_mode(0o644))?;
    file.as_file().sync_all()?;
    file.persist(directory.join("50-script-compatibility.conf"))
        .map_err(|error| SpmError::other(error.to_string()))?;
    fs::File::open(directory)?.sync_all()?;
    Ok(())
}
