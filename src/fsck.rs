// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 astech team

use crate::db;
use crate::error::{SpmError, SpmResult};
use crate::types::*;

#[derive(Debug, Default)]
struct FsckReport {
    integrity_ok: bool,
    #[allow(dead_code)]
    orphan_files: Vec<String>,
    #[allow(dead_code)]
    missing_files: Vec<(String, String)>,
    #[allow(dead_code)]
    dangling_refs: Vec<String>,
    total_issues: usize,
    fixed: usize,
}

pub fn check_integrity(fix: bool, check_files: bool) -> SpmResult<()> {
    let mut report = FsckReport::default();

    crate::output::section("🔍 Database integrity check");
    db::with_write_lock(|conn| {
        // Phase 1: SQLite integrity check
        let integrity: String = conn
            .query_row("PRAGMA integrity_check", [], |row| row.get(0))
            .unwrap_or_else(|_| "error".to_string());
        report.integrity_ok = integrity == "ok";
        if !report.integrity_ok {
            report.total_issues += 1;
            crate::output::step_warn(format!("Database corruption detected: {}", integrity));
            if fix {
                // SQLite's own recovery is limited; we can attempt a VACUUM
                conn.execute("VACUUM", [])?;
                let retry: String = conn
                    .query_row("PRAGMA integrity_check", [], |row| row.get(0))
                    .unwrap_or_else(|_| "error".to_string());
                if retry == "ok" {
                    report.fixed += 1;
                    crate::output::step_info("Database repaired via VACUUM");
                } else {
                    return Err(SpmError::other(
                        "Database corruption cannot be auto-repaired. Restore from backup.",
                    ));
                }
            }
        } else {
            crate::output::step_info("Database integrity: OK");
        }

        let all_pkgs = db::list_installed_packages(conn)?;
        let all_files = db::get_all_files(conn)?;
        // Empty manifests and metapackages can legitimately own no files.
        // Phase 3: Check for orphan files (files belonging to removed packages)
        let installed_names: std::collections::HashSet<String> =
            all_pkgs.iter().map(|p| p.name.clone()).collect();
        let mut file_packages: std::collections::HashSet<String> = std::collections::HashSet::new();
        for f in &all_files {
            file_packages.insert(f.package.clone());
        }
        for pkg_name in &file_packages {
            if !installed_names.contains(pkg_name) {
                report.orphan_files.push(pkg_name.clone());
                report.total_issues += 1;
            }
        }
        if !report.orphan_files.is_empty() {
            crate::output::step_warn(format!(
                "{} orphan file groups (files for removed packages)",
                report.orphan_files.len()
            ));
            if fix {
                for pkg_name in &report.orphan_files {
                    if remove_orphan_group(conn, pkg_name)? {
                        report.fixed += 1;
                    }
                }
                crate::output::step_info(format!(
                    "Removed {} orphan groups",
                    report.orphan_files.len()
                ));
            }
        }

        // Phase 4: Verify file existence on disk
        if check_files {
            crate::output::step_info("Checking file existence on disk...");
            let mut missing = 0;
            for f in &all_files {
                let resolved =
                    crate::config::paths::maybe_root(std::path::PathBuf::from(&f.filepath));
                let path = resolved.as_path();
                if f.action == FileAction::Deleted {
                    continue;
                }
                let metadata = match std::fs::symlink_metadata(path) {
                    Ok(metadata) => Some(metadata),
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
                    Err(error) => return Err(error.into()),
                };
                if metadata.is_none() {
                    report
                        .missing_files
                        .push((f.package.clone(), f.filepath.clone()));
                    missing += 1;
                    report.total_issues += 1;
                } else if !f.hash.is_empty() {
                    let mut content = path.to_path_buf();
                    if metadata
                        .as_ref()
                        .is_some_and(|metadata| metadata.is_symlink())
                    {
                        let package = all_pkgs.iter().find(|package| {
                            package.name == f.package && package.format == f.format
                        });
                        if let Some(package) =
                            package.filter(|package| package.store_hash.is_some())
                        {
                            let target = std::fs::read_link(path)?;
                            let original =
                                crate::package::runtime::managed_wrapper_target(&target)?
                                    .unwrap_or(target);
                            let expected = crate::package::store::store_package_dir_for_origin(
                                package.store_hash.as_ref().unwrap(),
                                crate::package::store::origin_from_format(&package.format),
                            )
                            .join(
                                std::path::Path::new(&f.filepath)
                                    .strip_prefix("/")
                                    .map_err(|error| SpmError::other(error.to_string()))?,
                            );
                            if original != expected {
                                report.total_issues += 1;
                                crate::output::step_warn(format!(
                                    "SPM link ownership mismatch: {}",
                                    f.filepath
                                ));
                                continue;
                            }
                            content = original;
                        }
                    }
                    let content_metadata = std::fs::symlink_metadata(&content)?;
                    let actual = if content_metadata.is_symlink() {
                        crate::util::hash::hash_bytes(
                            std::fs::read_link(&content)?.as_os_str().as_encoded_bytes(),
                        )
                    } else if content_metadata.is_file() {
                        crate::util::hash::hash_file(&content.to_string_lossy())?
                    } else {
                        String::new()
                    };
                    if actual != f.hash {
                        report.total_issues += 1;
                        crate::output::step_warn(format!(
                            "Content hash mismatch: {} owned by {}",
                            f.filepath, f.package
                        ));
                    }
                }
            }
            if missing > 0 {
                crate::output::step_warn(format!("{} recorded files missing from disk", missing));
                if fix {
                    for (pkg_name, fp) in &report.missing_files {
                        println!("  Missing: {} owned by {}", fp, pkg_name);
                    }
                    crate::output::step_info(
                        "Run `spm install --replace <pkg>` to restore missing files",
                    );
                }
            } else {
                crate::output::step_info(
                    "All recorded files present on disk; available regular-file hashes checked",
                );
            }
        }

        Ok(())
    })?;

    // Summary
    println!();
    if report.total_issues == 0 {
        crate::output::result_message("No issues found. Database is clean.");
    } else {
        crate::output::step_warn(format!(
            "Found {} issue(s), {} fixed",
            report.total_issues, report.fixed
        ));
    }

    finish_report(&report)
}

fn remove_orphan_group(conn: &rusqlite::Connection, package: &str) -> SpmResult<bool> {
    conn.execute("DELETE FROM files WHERE package = ?1 AND NOT EXISTS (SELECT 1 FROM installed_packages WHERE name = ?1)", [package])?;
    let remaining: i64 = conn.query_row(
        "SELECT COUNT(*) FROM files WHERE package = ?1",
        [package],
        |row| row.get(0),
    )?;
    Ok(remaining == 0)
}

fn finish_report(report: &FsckReport) -> SpmResult<()> {
    let unresolved = report.total_issues.saturating_sub(report.fixed);
    if unresolved > 0 {
        return Err(SpmError::other(format!(
            "Integrity check found {unresolved} unresolved issue(s)"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn orphan_repair_removes_and_verifies_only_unowned_groups() {
        let conn = rusqlite::Connection::open_in_memory().unwrap();
        conn.execute_batch("CREATE TABLE files(package TEXT); CREATE TABLE installed_packages(name TEXT); INSERT INTO files VALUES ('gone'), ('kept'); INSERT INTO installed_packages VALUES ('kept');").unwrap();
        assert!(remove_orphan_group(&conn, "gone").unwrap());
        assert!(!remove_orphan_group(&conn, "kept").unwrap());
        let count: i64 = conn
            .query_row("SELECT COUNT(*) FROM files", [], |r| r.get(0))
            .unwrap();
        assert_eq!(count, 1);
    }

    #[test]
    fn unresolved_integrity_issues_fail() {
        let mut report = FsckReport {
            total_issues: 2,
            fixed: 1,
            ..Default::default()
        };
        assert!(finish_report(&report).is_err());
        report.fixed = 2;
        assert!(finish_report(&report).is_ok());
    }
}
