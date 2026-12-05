// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 astech team

use std::path::Path;

use crate::error::{SpmError, SpmResult};
use crate::integration::elf;
use crate::package::store;

/// Verify that all ELF NEEDED libraries for a package are resolvable.
/// Checks each ELF file's DT_NEEDED against the package's own store dir
/// and available library paths on the system.
pub fn verify_elf_deps(package_name: &str) -> SpmResult<Vec<String>> {
    let conn = crate::db::get_connection()?;
    let pkg = crate::db::get_installed_package(&conn, package_name)?.ok_or_else(|| {
        SpmError::package_not_found(format!("Package '{package_name}' is not installed"))
    })?;

    let store_hash = match pkg.store_hash {
        Some(ref h) => h.clone(),
        None => {
            return Err(SpmError::other(format!(
                "Package '{package_name}' has no store hash"
            )))
        }
    };

    let origin = store::origin_from_format(&pkg.format);
    let store_path = store::store_package_dir_for_origin(&store_hash, origin);

    if !store_path.exists() {
        return Err(SpmError::other(format!(
            "Store path for '{package_name}' not found at {}",
            store_path.display(),
        )));
    }

    verify_elf_tree(&store_path, &[])
}

pub(crate) const HOST_LIBRARY_DIRS: &[&str] = &[
    "/lib64",
    "/usr/lib64",
    "/lib/x86_64-linux-gnu",
    "/usr/lib/x86_64-linux-gnu",
    "/lib/aarch64-linux-gnu",
    "/usr/lib/aarch64-linux-gnu",
    "/lib",
    "/usr/lib",
];
fn compatible_host_core(consumer: &elf::ElfMetadata, soname: &str) -> SpmResult<bool> {
    if !crate::package::policy::is_core_soname(soname) {
        return Ok(false);
    }
    for directory in HOST_LIBRARY_DIRS {
        let candidate = Path::new(directory).join(soname);
        if candidate.is_file()
            && elf::validate_compatibility(consumer, soname, &elf::inspect_elf(&candidate)?).is_ok()
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Verify all consumers in a package against explicit package/dependency roots.
/// No host filename-prefix fallback is performed.
pub fn verify_elf_tree(
    root: &Path,
    dependency_roots: &[std::path::PathBuf],
) -> SpmResult<Vec<String>> {
    let consumers = crate::package::fetch::elf_scan::scan_elf_metadata(root)?;
    let mut providers = consumers.clone();
    for dependency in dependency_roots {
        providers.extend(crate::package::fetch::elf_scan::scan_elf_metadata(
            dependency,
        )?);
    }
    let mut unresolved = Vec::new();
    for (path, consumer) in &consumers {
        for soname in &consumer.needed {
            if !providers.iter().any(|(_, provider)| {
                elf::validate_compatibility(consumer, soname, provider).is_ok()
            }) && !compatible_host_core(consumer, soname)?
            {
                unresolved.push(format!(
                    "{}: no compatible provider for '{}' (SONAME, architecture, symbol versions)",
                    path.display(),
                    soname
                ));
            }
        }
    }
    Ok(unresolved)
}

pub fn verify_elf_file(path: &Path) -> SpmResult<Vec<String>> {
    let consumer = elf::inspect_elf(path)?;
    let directories = [
        "/usr/lib",
        "/usr/lib64",
        "/lib",
        "/lib64",
        "/usr/lib/x86_64-linux-gnu",
        "/usr/lib/aarch64-linux-gnu",
    ];
    let mut unresolved = Vec::new();
    for soname in &consumer.needed {
        if Path::new(soname).components().count() != 1 || soname == "." || soname == ".." {
            return Err(SpmError::invalid_format("Unsafe ELF NEEDED name"));
        }
        let mut found = false;
        for directory in directories {
            let candidate = Path::new(directory).join(soname);
            match std::fs::metadata(&candidate) {
                Ok(_) => {
                    let provider = elf::inspect_elf(&candidate)?;
                    if elf::validate_compatibility(&consumer, soname, &provider).is_ok() {
                        found = true;
                        break;
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e.into()),
            }
        }
        if !found {
            unresolved.push(format!("No compatible ELF provider for '{soname}'"));
        }
    }
    Ok(unresolved)
}

/// Run verification on all installed packages and report unresolved libs.
pub fn verify_all_packages() -> SpmResult<Vec<(String, Vec<String>)>> {
    let conn = crate::db::get_connection()?;
    let packages = crate::db::list_installed_packages(&conn)?;

    let mut results = Vec::new();
    for pkg in &packages {
        if pkg.store_hash.is_none() {
            continue;
        }
        match verify_elf_deps(&pkg.name) {
            Ok(unresolved) => {
                if !unresolved.is_empty() {
                    results.push((pkg.name.clone(), unresolved));
                }
            }
            Err(e) => {
                results.push((pkg.name.clone(), vec![format!("Error: {}", e)]));
            }
        }
    }

    Ok(results)
}
