// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 astech team

use std::collections::HashSet;
use std::path::Path;

use crate::integration::elf;

pub fn scan_elf_needed(extracted_dir: &str) -> Vec<String> {
    let base = Path::new(extracted_dir);
    if !base.exists() {
        return Vec::new();
    }

    let mut all_needed: HashSet<String> = HashSet::new();

    for entry in walkdir::WalkDir::new(base).min_depth(1) {
        let entry = match entry {
            Ok(e) => e,
            Err(_) => continue,
        };
        if !entry.file_type().is_file() {
            continue;
        }
        if !crate::util::fs::is_elf(entry.path()) {
            continue;
        }

        if let Ok(needed) = elf::get_dynamic_dependencies(entry.path()) {
            for lib in needed {
                all_needed.insert(lib);
            }
        }
    }

    let mut result: Vec<String> = all_needed.into_iter().collect();
    result.sort();
    result
}

/// Check if a NEEDED library is provided by files inside the package itself.
pub fn package_provides_elf(extracted_dir: &str, soname: &str) -> bool {
    let base = Path::new(extracted_dir);
    if !base.exists() {
        return false;
    }

    for entry in walkdir::WalkDir::new(base).min_depth(1) {
        let entry = match entry {
            Ok(e) => e,
            Err(_) => continue,
        };
        if !entry.file_type().is_file() {
            continue;
        }
        let fname = entry.file_name().to_string_lossy();
        if fname == soname || fname.starts_with(soname) {
            return true;
        }
    }
    false
}

/// Filter a list of NEEDED sonames to only those NOT provided by the package itself.
pub fn missing_elf_needed(extracted_dir: &str, needed: &[String]) -> Vec<String> {
    needed
        .iter()
        .filter(|soname| !package_provides_elf(extracted_dir, soname))
        .cloned()
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_package_provides_elf_found() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("libfoo.so.6"), b"dummy content").unwrap();
        assert!(package_provides_elf(dir.path().to_str().unwrap(), "libfoo.so.6"));
    }

    #[test]
    fn test_package_provides_elf_not_found() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("libfoo.so.6"), b"dummy content").unwrap();
        assert!(!package_provides_elf(dir.path().to_str().unwrap(), "libbar.so.6"));
    }

    #[test]
    fn test_missing_elf_needed_filters_provided() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("libfoo.so.6"), b"dummy").unwrap();
        let needed = vec!["libfoo.so.6".to_string(), "libbar.so.6".to_string()];
        let missing = missing_elf_needed(dir.path().to_str().unwrap(), &needed);
        assert_eq!(missing, vec!["libbar.so.6"]);
    }

    #[test]
    fn test_scan_elf_needed_empty_dir() {
        let dir = tempfile::tempdir().unwrap();
        let result = scan_elf_needed(dir.path().to_str().unwrap());
        assert!(result.is_empty());
    }
}
