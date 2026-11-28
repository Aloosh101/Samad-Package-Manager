// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 astech team

use std::collections::HashSet;

/// Core system libraries that must NEVER be replaced by cross-distro packages.
/// These are the absolute minimum set that every Linux system provides.
const CORE_SYSTEM_SONAMES: &[&str] = &[
    "libc.so.6",
    "ld-linux-x86-64.so.2",
    "ld-linux.so.2",
    "ld-linux-aarch64.so.1",
    "libm.so.6",
    "libpthread.so.0",
    "libdl.so.2",
    "librt.so.1",
    "libutil.so.1",
    "libresolv.so.2",
    "libcrypt.so.1",
    "libnss_files.so.2",
    "libnss_dns.so.2",
    "libBrokenLocale.so.1",
    "libanl.so.1",
    "libcidn.so.1",
    "libnsl.so.1",
    "libnss_compat.so.2",
    "libnss_db.so.2",
    "libnss_hesiod.so.2",
    "libnss_nis.so.2",
    "libnss_nisplus.so.2",
    "libthread_db.so.1",
    "libgcc_s.so.1",
    "ld64.so.2",
    "ld-linux-armhf.so.3",
    "ld-linux-riscv64.so.1",
];

/// Known system packages that provide core libraries.
const CORE_SYSTEM_PACKAGES: &[&str] = &[
    "libc6",
    "libc6-i686",
    "glibc",
    "glibc-common",
    "glibc-all-langpacks",
    "libgcc",
    "libgcc-s1",
    "libgcc1",
];

/// Check if a SONAME is a core system library.
pub fn is_core_soname(soname: &str) -> bool {
    CORE_SYSTEM_SONAMES.contains(&soname)
}

/// Check if a package name is a core system package.
pub fn is_core_package(pkg_name: &str) -> bool {
    CORE_SYSTEM_PACKAGES.contains(&pkg_name)
}

/// Check if a file path is a core system library path.
pub fn is_core_library_path(path: &str) -> bool {
    let path_lower = path.to_lowercase();
    CORE_SYSTEM_SONAMES.iter().any(|soname| {
        path_lower.ends_with(soname)
    })
}

/// Filter packages: remove core system packages from a list.
/// Returns (filtered, blocked) where blocked are the ones we removed.
pub fn filter_core_packages(packages: Vec<crate::types::PackageId>) -> (Vec<crate::types::PackageId>, Vec<crate::types::PackageId>) {
    let mut filtered = Vec::new();
    let mut blocked = Vec::new();
    for pkg in packages {
        if is_core_package(&pkg.name) {
            blocked.push(pkg);
        } else {
            filtered.push(pkg);
        }
    }
    (filtered, blocked)
}

/// Build a set of ALL sonames that exist on the system in /usr/lib, /usr/lib64, etc.
pub fn system_available_sonames() -> HashSet<String> {
    let mut sonames = HashSet::new();
    let lib_dirs = ["/usr/lib", "/usr/lib64", "/lib", "/lib64", "/usr/lib/x86_64-linux-gnu", "/usr/lib/aarch64-linux-gnu"];

    for dir in &lib_dirs {
        let path = std::path::Path::new(dir);
        if !path.exists() {
            continue;
        }
        if let Ok(entries) = std::fs::read_dir(path) {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().to_string();
                if name.contains(".so") {
                    sonames.insert(name);
                }
            }
        }
    }

    sonames
}

/// Filter ELF NEEDED list: remove any soname that already exists on the system.
pub fn filter_system_libraries(needed: &[String]) -> Vec<String> {
    let system_sonames = system_available_sonames();
    needed
        .iter()
        .filter(|soname| !system_sonames.contains(soname.as_str()))
        .cloned()
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_is_core_soname() {
        assert!(is_core_soname("libc.so.6"));
        assert!(is_core_soname("ld-linux-x86-64.so.2"));
        assert!(!is_core_soname("libncursesw.so.6"));
    }

    #[test]
    fn test_is_core_package() {
        assert!(is_core_package("libc6"));
        assert!(!is_core_package("ncurses"));
    }

    #[test]
    fn test_filter_core_packages() {
        let pkgs = vec![
            crate::types::PackageId::new("libc6", crate::types::PackageFormat::Deb),
            crate::types::PackageId::new("ncurses", crate::types::PackageFormat::Deb),
        ];
        let (filtered, blocked) = filter_core_packages(pkgs);
        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0].name, "ncurses");
        assert_eq!(blocked.len(), 1);
        assert_eq!(blocked[0].name, "libc6");
    }

    #[test]
    fn test_filter_system_libraries() {
        let needed = vec!["libncursesw.so.6".to_string(), "libc.so.6".to_string()];
        let filtered = filter_system_libraries(&needed);
        // libc.so.6 should be filtered out (exists on system)
        // libncursesw.so.6 may be present depending on system
        assert!(!filtered.contains(&"libc.so.6".to_string()));
    }

    #[test]
    fn test_is_core_library_path() {
        assert!(is_core_library_path("/usr/lib64/libc.so.6"));
        assert!(!is_core_library_path("/usr/lib64/libncursesw.so.6"));
    }
}
