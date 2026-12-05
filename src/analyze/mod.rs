// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 astech team

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;

use crate::db;
use crate::error::{SpmError, SpmResult};
use crate::integration;
use crate::types::*;

pub fn full_analysis() -> SpmResult<()> {
    println!("=== Full System Analysis ===\n");

    println!("--- Orphan Packages ---");
    find_orphans_internal()?;

    println!("\n--- File Conflicts ---");
    find_conflicts_internal()?;

    println!("\n--- Dependency Cycles ---");
    find_dependency_cycles_internal()?;

    Ok(())
}

pub fn find_orphans() -> SpmResult<()> {
    println!("=== Orphan Packages ===\n");
    find_orphans_internal()
}

fn find_orphans_internal() -> SpmResult<()> {
    let conn = db::get_connection()?;
    let installed = db::list_installed_packages(&conn)?;

    if installed.is_empty() {
        println!("No packages installed.");
        return Ok(());
    }

    let mut graph = HashMap::new();
    let mut automatic = HashSet::new();
    let mut roots = Vec::new();
    for pkg in &installed {
        let id = PackageId {
            candidate: None,
            source_repo: None,
            name: pkg.name.clone(),
            format: pkg.format.clone(),
            version: pkg.version.clone(),
        };
        if db::get_install_reason(&conn, &id)? == Some(true) {
            automatic.insert(pkg.name.clone());
        } else {
            roots.push(pkg.name.clone());
        }
        if let Some(json) = &pkg.manifest {
            let manifest: Manifest = match serde_json::from_str(json) {
                Ok(value) => value,
                Err(error) => {
                    return Err(SpmError::other(format!(
                        "Cannot determine orphans: invalid manifest for {}: {error}",
                        pkg.name
                    )));
                }
            };
            graph.insert(
                pkg.name.clone(),
                manifest
                    .dependencies
                    .iter()
                    .map(|d| d.name.clone())
                    .collect::<Vec<_>>(),
            );
        } else {
            // Missing dependency metadata can hide a reference to any automatic package.
            println!(
                "  Cannot determine orphans: {} has no dependency manifest.",
                pkg.name
            );
            return Ok(());
        }
    }
    let orphans = unreachable_automatic(&graph, &automatic, roots);
    for name in &orphans {
        println!("  {name} - automatic package unreachable from manual or unknown roots");
    }
    if orphans.is_empty() {
        println!("  No orphan packages found.");
    }
    Ok(())
}

fn unreachable_automatic(
    graph: &HashMap<String, Vec<String>>,
    automatic: &HashSet<String>,
    mut pending: Vec<String>,
) -> Vec<String> {
    let mut reached = HashSet::new();
    while let Some(name) = pending.pop() {
        if reached.insert(name.clone()) {
            if let Some(deps) = graph.get(&name) {
                pending.extend(deps.iter().cloned());
            }
        }
    }
    let mut result: Vec<_> = automatic.difference(&reached).cloned().collect();
    result.sort();
    result
}

pub fn find_conflicts() -> SpmResult<()> {
    println!("=== File Conflicts ===\n");
    find_conflicts_internal()
}

fn find_conflicts_internal() -> SpmResult<()> {
    let owners = read_file_owners(Path::new("/var/lib/dpkg/info"))?;
    let mut found = false;
    for (path, packages) in owners {
        if packages.len() > 1 {
            println!(
                "  File conflict: {path} owned by {}",
                packages.into_iter().collect::<Vec<_>>().join(", ")
            );
            found = true;
        }
    }
    // Different ABI versions and loader search directories may legitimately share
    // library names. Only identical owned paths constitute a file conflict.
    if !found {
        println!("  No file conflicts detected.");
    }
    Ok(())
}

fn read_file_owners(
    info_dir: &Path,
) -> SpmResult<HashMap<String, std::collections::BTreeSet<String>>> {
    let mut owners: HashMap<String, std::collections::BTreeSet<String>> = HashMap::new();
    let entries = match fs::read_dir(info_dir) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(owners),
        Err(error) => return Err(error.into()),
    };
    for entry in entries {
        let path = entry?.path();
        if path.extension().and_then(|s| s.to_str()) != Some("list") {
            continue;
        }
        let package = path
            .file_stem()
            .ok_or_else(|| SpmError::other("Invalid dpkg list filename"))?
            .to_string_lossy()
            .into_owned();
        for line in fs::read_to_string(&path)?.lines() {
            if line.starts_with("/usr/bin/") || line.contains(".so") {
                owners
                    .entry(line.to_owned())
                    .or_default()
                    .insert(package.clone());
            }
        }
    }
    Ok(owners)
}

fn find_dependency_cycles_internal() -> SpmResult<()> {
    let conn = db::get_connection()?;
    let installed = db::list_installed_packages(&conn)?;

    let all_names: HashSet<String> = installed.iter().map(|p| p.name.clone()).collect();
    let mut deps_map: HashMap<String, Vec<String>> = HashMap::new();

    for pkg in &installed {
        if let Some(ref manifest_json) = pkg.manifest {
            if let Ok(manifest) = serde_json::from_str::<Manifest>(manifest_json) {
                let deps: Vec<String> = manifest
                    .dependencies
                    .iter()
                    .filter(|d| all_names.contains(&d.name))
                    .map(|d| d.name.clone())
                    .collect();
                deps_map.insert(pkg.name.clone(), deps);
            }
        }
    }

    let mut visited = HashSet::new();
    let mut cycles_found = false;

    for pkg in &installed {
        if !visited.contains(&pkg.name)
            && has_cycle(&pkg.name, &deps_map, &mut visited, &mut vec![])
        {
            println!("  Cycle detected involving: {}", pkg.name);
            cycles_found = true;
        }
    }

    if !cycles_found {
        println!("  No dependency cycles found.");
    }

    Ok(())
}

fn has_cycle(
    node: &str,
    graph: &HashMap<String, Vec<String>>,
    visited: &mut HashSet<String>,
    stack: &mut Vec<String>,
) -> bool {
    if stack.contains(&node.to_string()) {
        return true;
    }
    if visited.contains(node) {
        return false;
    }

    visited.insert(node.to_string());
    stack.push(node.to_string());

    if let Some(deps) = graph.get(node) {
        for dep in deps {
            if has_cycle(dep, graph, visited, stack) {
                return true;
            }
        }
    }

    stack.pop();
    false
}

pub fn trace_binary(path: &str) -> SpmResult<()> {
    let binary_path = Path::new(path);
    if !binary_path.exists() {
        return Err(SpmError::other(format!("Binary not found: {path}")));
    }

    println!("Tracing: {}\n", path);

    let deps = integration::elf::get_dynamic_dependencies(binary_path)?;

    if deps.is_empty() {
        println!("  No DT_NEEDED entries (this alone does not establish static linking)");
        return Ok(());
    }

    println!(
        "  Needed libraries (candidate paths only; loader RPATH/RUNPATH, cache and environment are not simulated):"
    );
    let mut missing = false;
    for lib in &deps {
        let resolved = resolve_library_path(lib);
        match resolved {
            Some(full_path) => println!("    {} -> {}", lib, full_path),
            None => {
                missing = true;
                println!("    {lib} -> no candidate in standard directories");
            }
        }
    }

    if missing {
        return Err(SpmError::other(
            "Some dependencies have no standard-directory candidate; use the platform loader to verify resolution.",
        ));
    }
    Ok(())
}

fn resolve_library_path(lib: &str) -> Option<String> {
    let lib_paths = [
        "/usr/lib",
        "/usr/lib64",
        "/lib",
        "/lib64",
        "/usr/lib/x86_64-linux-gnu",
        "/usr/lib/aarch64-linux-gnu",
    ];
    for dir in &lib_paths {
        let candidate = Path::new(dir).join(lib);
        if candidate.exists() {
            return candidate.to_str().map(|s| s.to_string());
        }
    }
    None
}

#[cfg(test)]
fn suggest_package_for_lib(lib: &str) -> String {
    let lib_lower = lib.to_lowercase();
    let name = lib_lower
        .trim_end_matches(".so")
        .trim_end_matches(|c: char| c.is_ascii_digit() || c == '.')
        .trim_end_matches('-');

    let known = [
        ("libssl", "libssl3"),
        ("libcrypto", "libssl3"),
        ("libpcre", "libpcre3"),
        ("libz", "zlib1g"),
        ("libbz2", "libbz2-1.0"),
        ("liblzma", "liblzma5"),
        ("libcurl", "libcurl4"),
        ("libxml2", "libxml2"),
        ("libsqlite3", "libsqlite3-0"),
        ("libreadline", "libreadline8"),
        ("libncurses", "libncurses6"),
        ("libpcap", "libpcap0.8"),
        ("libevent", "libevent-2.1-7"),
    ];

    for (prefix, pkg) in &known {
        if name.starts_with(prefix) {
            return pkg.to_string();
        }
    }

    name.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trace_rejects_non_elf_instead_of_claiming_static_linkage() {
        let file = tempfile::NamedTempFile::new().unwrap();
        fs::write(file.path(), b"#!/bin/sh\necho hello\n").unwrap();
        assert!(trace_binary(file.path().to_str().unwrap()).is_err());
    }

    #[test]
    fn orphan_detection_preserves_root_dependencies_and_finds_detached_cycles() {
        let graph = HashMap::from([
            ("manual".into(), vec!["needed".into()]),
            ("needed".into(), vec![]),
            ("a".into(), vec!["b".into()]),
            ("b".into(), vec!["a".into()]),
        ]);
        let automatic = HashSet::from(["needed".into(), "a".into(), "b".into()]);
        assert_eq!(
            unreachable_automatic(&graph, &automatic, vec!["manual".into()]),
            vec!["a", "b"]
        );
    }

    #[test]
    fn file_owners_deduplicate_packages_and_preserve_abi_paths() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("one.list"),
            "/usr/lib/libx.so.1\n/usr/lib/libx.so.1\n",
        )
        .unwrap();
        fs::write(dir.path().join("two.list"), "/usr/lib/libx.so.2\n").unwrap();
        let owners = read_file_owners(dir.path()).unwrap();
        assert_eq!(owners["/usr/lib/libx.so.1"].len(), 1);
        assert_eq!(owners["/usr/lib/libx.so.2"].len(), 1);
        fs::write(dir.path().join("three.list"), "/usr/lib/libx.so.1\n").unwrap();
        assert_eq!(
            read_file_owners(dir.path()).unwrap()["/usr/lib/libx.so.1"].len(),
            2
        );
    }

    #[test]
    fn test_has_cycle_no_cycle() {
        let mut graph: HashMap<String, Vec<String>> = HashMap::new();
        graph.insert("a".into(), vec!["b".into()]);
        graph.insert("b".into(), vec!["c".into()]);
        graph.insert("c".into(), vec![]);

        assert!(!has_cycle("a", &graph, &mut HashSet::new(), &mut vec![]));
    }

    #[test]
    fn test_has_cycle_direct() {
        let mut graph: HashMap<String, Vec<String>> = HashMap::new();
        graph.insert("a".into(), vec!["a".into()]);

        assert!(has_cycle("a", &graph, &mut HashSet::new(), &mut vec![]));
    }

    #[test]
    fn test_has_cycle_indirect() {
        let mut graph: HashMap<String, Vec<String>> = HashMap::new();
        graph.insert("a".into(), vec!["b".into()]);
        graph.insert("b".into(), vec!["c".into()]);
        graph.insert("c".into(), vec!["a".into()]);

        assert!(has_cycle("a", &graph, &mut HashSet::new(), &mut vec![]));
    }

    #[test]
    fn test_has_cycle_no_cycle_complex() {
        let mut graph: HashMap<String, Vec<String>> = HashMap::new();
        graph.insert("a".into(), vec!["b".into(), "c".into()]);
        graph.insert("b".into(), vec!["d".into()]);
        graph.insert("c".into(), vec!["d".into()]);
        graph.insert("d".into(), vec![]);

        assert!(!has_cycle("a", &graph, &mut HashSet::new(), &mut vec![]));
    }

    #[test]
    fn test_has_cycle_disconnected() {
        let mut graph: HashMap<String, Vec<String>> = HashMap::new();
        graph.insert("a".into(), vec!["b".into()]);
        graph.insert("b".into(), vec![]);
        graph.insert("c".into(), vec!["c".into()]); // self-loop on c

        assert!(!has_cycle("a", &graph, &mut HashSet::new(), &mut vec![]));
        // c still has a cycle internally
        assert!(has_cycle("c", &graph, &mut HashSet::new(), &mut vec![]));
    }

    #[test]
    fn test_suggest_package_for_lib_known() {
        assert_eq!(suggest_package_for_lib("libssl.so.3"), "libssl3");
        assert_eq!(suggest_package_for_lib("libpcre.so.3"), "libpcre3");
        assert_eq!(suggest_package_for_lib("libcurl.so.4"), "libcurl4");
        assert_eq!(suggest_package_for_lib("libsqlite3.so.0"), "libsqlite3-0");
    }

    #[test]
    fn test_suggest_package_for_lib_unknown() {
        let result = suggest_package_for_lib("libfoo.so.1");
        assert_eq!(result, "libfoo.so");
    }

    #[test]
    fn test_suggest_package_for_lib_without_so() {
        assert_eq!(suggest_package_for_lib("libssl"), "libssl3");
    }

    #[test]
    fn test_suggest_package_for_lib_case_insensitive() {
        assert_eq!(suggest_package_for_lib("LIBSSL.SO.3"), "libssl3");
    }
}
