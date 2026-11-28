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
    let pkg = crate::db::get_installed_package(&conn, package_name)?
        .ok_or_else(|| SpmError::package_not_found(format!("Package '{package_name}' is not installed")))?;

    let store_hash = match pkg.store_hash {
        Some(ref h) => h.clone(),
        None => return Err(SpmError::other(format!("Package '{package_name}' has no store hash"))),
    };

    let origin = store::origin_from_format(&pkg.format);
    let store_path = store::store_package_dir_for_origin(&store_hash, origin);

    if !store_path.exists() {
        return Err(SpmError::other(format!(
            "Store path for '{package_name}' not found at {}",
            store_path.display(),
        )));
    }

    let elfs = store::find_elf_files(&store_path);
    if elfs.is_empty() {
        return Ok(vec!["No ELF files found in package".to_string()]);
    }

    let lib_dirs = store::find_lib_dirs(&store_path);
    let mut unresolved: Vec<String> = Vec::new();

    for elf_path in &elfs {
        let needed = match elf::get_dynamic_dependencies(elf_path) {
            Ok(n) => n,
            Err(e) => {
                unresolved.push(format!("{}: failed to parse: {}", elf_path.display(), e));
                continue;
            }
        };

        for soname in &needed {
            if resolve_library(soname, &lib_dirs) {
                continue;
            }
            unresolved.push(format!(
                "{}: NEEDED '{}' not found",
                elf_path.display(),
                soname,
            ));
        }
    }

    Ok(unresolved)
}

/// Verify a specific ELF file's dependencies.
pub fn verify_elf_file(path: &Path) -> SpmResult<Vec<String>> {
    if !crate::util::fs::is_elf(path) {
        return Err(SpmError::other(format!("Not an ELF file: {}", path.display())));
    }

    let needed = elf::get_dynamic_dependencies(path)?;
    let lib_dirs: Vec<std::path::PathBuf> = vec![
        Path::new("/usr/lib").to_path_buf(),
        Path::new("/usr/lib64").to_path_buf(),
        Path::new("/lib").to_path_buf(),
        Path::new("/lib64").to_path_buf(),
        Path::new("/usr/lib/x86_64-linux-gnu").to_path_buf(),
    ];

    let mut unresolved: Vec<String> = Vec::new();
    for soname in &needed {
        if resolve_library(soname, &lib_dirs) {
            continue;
        }
        unresolved.push(format!("NEEDED '{}' not found", soname));
    }

    Ok(unresolved)
}

/// Try to find a library by SONAME in a list of library directories.
fn resolve_library(soname: &str, lib_dirs: &[std::path::PathBuf]) -> bool {
    for dir in lib_dirs {
        let candidate = dir.join(soname);
        if candidate.exists() {
            return true;
        }
        // Also try with lib prefix if the soname doesn't start with "lib"
        if !soname.starts_with("lib") && !soname.starts_with("ld-") {
            let with_prefix = dir.join(format!("lib{}", soname));
            if with_prefix.exists() {
                return true;
            }
        }
    }
    false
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_resolve_library_found() {
        let dirs = vec![Path::new("/usr/lib").to_path_buf()];
        // This test depends on system having libc.so.6 in /usr/lib
        let has_libc = resolve_library("libc.so.6", &dirs);
        // On any Linux system, libc.so.6 should always be there
        assert!(has_libc, "libc.so.6 should always be resolvable on Linux");
    }

    #[test]
    fn test_resolve_library_not_found() {
        let dirs = vec![std::env::temp_dir()];
        assert!(!resolve_library("libnonexistent.so.99", &dirs));
    }
}
