// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 astech team

use std::path::Path;

use crate::db;
use crate::error::{SpmError, SpmResult};
use crate::package::fetch;
use crate::package::transaction::TransactionEngine;
use crate::types::*;
use crate::util::hash;

pub fn install_local_package(path: &str, replace: bool, yes: bool) -> SpmResult<()> {
    install_local_package_with_consent(path, replace, yes, None)
}

pub fn install_local_package_with_consent(
    path: &str,
    replace: bool,
    yes: bool,
    unsigned_sha256: Option<&str>,
) -> SpmResult<()> {
    install_local_package_with_consents(path, replace, yes, unsigned_sha256, None)
}

pub fn install_local_package_with_consents(
    path: &str,
    replace: bool,
    yes: bool,
    unsigned_sha256: Option<&str>,
    host_consent: Option<crate::package::compatibility::host::HostScriptConsent>,
) -> SpmResult<()> {
    let tmp_dir_obj = tempfile::tempdir()
        .map_err(|e| SpmError::other(format!("Failed to create temp directory: {e}")))?;
    let tmp_dir = tmp_dir_obj.path().to_string_lossy().to_string();

    let mut fetched = fetch::fetch_local_to_temp(path, &tmp_dir, unsigned_sha256, host_consent)?;
    fetch::validate_package_name(&fetched.pkg.name)?;
    let name = fetched.pkg.name.clone();
    if let Some(digest) = unsigned_sha256 {
        record_local_consent(path, digest, &fetched.pkg)?;
    }

    crate::output::section(format!("📦 Installing {} v{}", name, fetched.pkg.version));

    let original = fetched.manifest.clone();
    let mut scanned_manifest = fetch::build_manifest(&fetched.pkg, Some(&fetched.extracted_dir))?;
    // Preserve dependency declarations and all behavioral metadata from the archive;
    // filesystem scanning supplies only missing fields rather than erasing them.
    if !original.dependencies.is_empty() {
        scanned_manifest.dependencies = original.dependencies.clone();
    }
    scanned_manifest.systemd_units = original.systemd_units;
    scanned_manifest.sysusers = original.sysusers;
    scanned_manifest.tmpfiles = original.tmpfiles;
    scanned_manifest.triggers = original.triggers;
    scanned_manifest.obsoletes = original.obsoletes;
    scanned_manifest.conffiles = original.conffiles;
    scanned_manifest.format_version = scanned_manifest.format_version.max(original.format_version);
    scanned_manifest.source = original.source.or(scanned_manifest.source);
    scanned_manifest.signature = original.signature.or(scanned_manifest.signature);
    fetched.manifest = scanned_manifest;
    fetched.pkg.manifest = Some(serde_json::to_string(&fetched.manifest)?);
    // Scan extracted directory for files (no DB conflict check needed here)
    let files = scan_dir_for_records(&fetched.extracted_dir, &name, &fetched.pkg.format)?;
    let filepaths: Vec<String> = files.iter().map(|f| f.filepath.clone()).collect();
    fetched.files = files;

    let mut resolver = crate::package::resolver::Resolver::new()?;
    resolver.config.enable_cache = false;
    let root = add_local_provider(&mut resolver.index, &mut fetched)?;
    let resolved = resolver.resolve(&root)?;
    if !resolved.unresolved.is_empty()
        || !resolved.unresolved_deps.is_empty()
        || !resolved.metadata_conflicts.is_empty()
    {
        return Err(SpmError::resolution_failed(
            "Local archive has unresolved dependencies or conflicts",
        ));
    }
    for dependency in &fetched.manifest.dependencies {
        if let Some(format) = &dependency.format {
            if !resolved
                .topological_order
                .iter()
                .any(|package| package.name == dependency.name && &package.format == format)
            {
                return Err(SpmError::resolution_failed(format!(
                    "Dependency {} requires an unavailable package format",
                    dependency.name
                )));
            }
        }
    }
    let (mut plan, state) = db::with_read_lock(|conn| {
        if db::is_installed(conn, &name) && !replace {
            return Err(SpmError::package_already_installed(&name));
        }
        if fetched.host_scripts.is_some() && (replace || db::is_installed(conn, &name)) {
            return Err(SpmError::other(
                "Host script exception currently supports fresh installation only",
            ));
        }
        let engine = TransactionEngine::new(conn);
        let mut plan = engine.plan_install(&name, &resolved)?;
        let local_plan = engine.plan_install_local(&name, replace, &filepaths)?;
        for removed in local_plan.to_remove {
            if !plan.to_remove.contains(&removed) {
                plan.to_remove.push(removed);
            }
        }
        if !local_plan.file_conflicts.is_empty() {
            if !replace {
                return Err(SpmError::other(
                    "Local package overlaps tracked files; explicit --replace is required",
                ));
            }
            for owner in local_plan.file_conflicts.keys() {
                let package = db::get_installed_package(conn, owner)?
                    .ok_or_else(|| SpmError::other("Conflicting owner disappeared"))?;
                if matches!(package.origin, InstallOrigin::Foreign) {
                    return Err(SpmError::other(
                        "Cannot replace foreign system package files",
                    ));
                }
                if !plan.to_remove.contains(owner) {
                    plan.to_remove.push(owner.clone());
                }
            }
            plan.file_conflicts.extend(local_plan.file_conflicts);
        }
        let state = engine.fetch_local_plan(&plan, fetched, replace)?;
        Ok((plan, state))
    })?;
    // Phase 1: Display + Approve
    super::complete_plan(&mut plan, &state);
    TransactionEngine::display_plan(&plan);
    if !TransactionEngine::approve_plan(&plan, yes)? {
        return Err(SpmError::other(format!(
            "Installation of '{}' cancelled.",
            name
        )));
    }

    // Phase 2: Execute
    db::with_write_lock(|conn| {
        let consent = state
            .fetched_list
            .iter()
            .find_map(|package| package.host_scripts.clone());
        if let Some(consent) = &consent {
            if db::is_installed(conn, &name) {
                return Err(SpmError::other(
                    "Installation state changed; host script consent requires fresh planning",
                ));
            }
            consent.bind_plan(&serde_json::json!({"packages":plan.all_packages,"removals":plan.to_remove,"conflicts":plan.file_conflicts}))?;
        }
        let engine = TransactionEngine::new(conn);
        engine.deploy_and_commit(plan, state, false)?;
        if let Some(consent) = consent {
            consent.finish()?;
        }
        Ok(())
    })
}

fn record_local_consent(path: &str, digest: &str, package: &InstalledPackage) -> SpmResult<()> {
    use std::io::Write;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    db::with_write_lock(|_| {
        let base = crate::config::paths::db_base();
        let directory = base.join("local-archive-consents");
        std::fs::create_dir_all(&directory)?;
        for ancestor in directory.ancestors() {
            let metadata = std::fs::symlink_metadata(ancestor)?;
            if !metadata.is_dir()
                || metadata.uid() != unsafe { libc::geteuid() }
                || metadata.mode() & 0o022 != 0
            {
                return Err(SpmError::other("Untrusted local consent journal directory"));
            }
            if ancestor == base {
                break;
            }
        }
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700))?;
        let mut record = tempfile::Builder::new()
            .prefix("consent-")
            .suffix(".json")
            .tempfile_in(&directory)?;
        record.write_all(&serde_json::to_vec_pretty(&serde_json::json!({
            "schema":1, "scope":"missing-local-signature-only", "archive":path,
            "sha256":digest, "package":package.name, "version":package.version,
            "format":package.format, "operator_uid":unsafe {libc::geteuid()},
            "time":chrono::Utc::now().to_rfc3339(), "unsupported_scripts_authorized":false
        }))?)?;
        record.as_file().sync_all()?;
        let (_file, _path) = record.keep().map_err(|error| error.error)?;
        std::fs::File::open(&directory)?.sync_all()?;
        Ok(())
    })
}

fn add_local_provider(
    index: &mut crate::index::SonameIndex,
    fetched: &mut fetch::FetchedPackage,
) -> SpmResult<PackageId> {
    let name = &fetched.pkg.name;
    let local_repo = "local:archive";
    let source = match fetched.pkg.format {
        PackageFormat::Deb => RepoSource::Deb,
        PackageFormat::Rpm => RepoSource::Rpm,
        PackageFormat::Sam => RepoSource::Native,
    };
    index.entries.remove(name);
    index.insert_provider(
        name,
        crate::index::SonameProvider {
            source,
            repo: local_repo.into(),
            pkg: name.clone(),
            version: fetched.pkg.version.clone(),
            priority: 0,
        },
    );
    let mut requirements = Vec::new();
    for dependency in &fetched.manifest.dependencies {
        if matches!(dependency.source, DependencySource::Sandbox) {
            return Err(SpmError::resolution_failed(
                "A host local install cannot satisfy sandbox-scoped dependencies",
            ));
        }
        let version = dependency.version.trim();
        requirements.push(if version.is_empty() || version == "*" {
            dependency.name.clone()
        } else if version.starts_with(['<', '>', '=']) {
            format!("{} ({version})", dependency.name)
        } else {
            format!("{} (= {version})", dependency.name)
        });
    }
    index.set_requires(name, requirements);
    let mut root = PackageId::new_v(name, fetched.pkg.format.clone(), &fetched.pkg.version);
    root.source_repo = Some(local_repo.into());
    fetched.pkg.source_repo = Some(local_repo.into());
    Ok(root)
}

/// Scans an extracted directory and creates FileRecords (without DB conflict detection)
fn scan_dir_for_records(
    extracted_dir: &str,
    pkg_name: &str,
    pkg_format: &PackageFormat,
) -> SpmResult<Vec<FileRecord>> {
    let base = Path::new(extracted_dir);
    if !base.exists() {
        return Ok(Vec::new());
    }

    let entries: Vec<_> = walkdir::WalkDir::new(base)
        .min_depth(1)
        .into_iter()
        .collect::<Result<Vec<_>, _>>()?
        .into_iter()
        .filter(|e| !e.file_type().is_dir())
        .collect();

    let mut records = Vec::with_capacity(entries.len());

    for entry in &entries {
        let relative = match entry.path().strip_prefix(base) {
            Ok(r) => r,
            Err(_) => continue,
        };
        let target_str = format!("/{}", relative.display());

        let file_hash =
            if entry.file_type().is_symlink() {
                hash::hash_bytes(
                    std::fs::read_link(entry.path())?
                        .as_os_str()
                        .as_encoded_bytes(),
                )
            } else {
                hash::hash_file(entry.path().to_str().ok_or_else(|| {
                    SpmError::other("Non-UTF8 package filepath cannot be recorded")
                })?)?
            };

        records.push(FileRecord {
            id: None,
            transaction_id: 0,
            package: pkg_name.to_string(),
            format: pkg_format.clone(),
            filepath: target_str,
            hash: file_hash,
            action: FileAction::Created,
        });
    }

    Ok(records)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn local_archive_is_pinned_and_missing_dependencies_fail_resolution() {
        let mut package = fetch::FetchedPackage {
            pkg: InstalledPackage {
                name: "local-fixture".into(),
                version: "7".into(),
                format: PackageFormat::Deb,
                install_type: InstallType::Native,
                manifest: None,
                install_date: String::new(),
                source_repo: None,
                store_hash: None,
                origin: InstallOrigin::Spm,
            },
            extracted_dir: String::new(),
            files: Vec::new(),
            manifest: Manifest::default(),
            conflicting_packages: Vec::new(),
            scripts: crate::package::scripts::Scripts::default(),
            elf_needed: Vec::new(),
            host_scripts: None,
            _tmp_dir: None,
        };
        package.manifest.dependencies.push(Dependency {
            name: "missing".into(),
            version: ">= 2".into(),
            source: DependencySource::Spm,
            format: None,
        });
        let mut index = crate::index::SonameIndex::new();
        let root = add_local_provider(&mut index, &mut package).unwrap();
        assert_eq!(root.format, PackageFormat::Deb);
        assert_eq!(root.version, "7");
        assert_eq!(
            index.get_requires("local-fixture").unwrap(),
            &["missing (>= 2)"]
        );
        assert!(crate::package::solver::resolve_with_index(
            &root.name,
            root.format.clone(),
            VersionStrategy::default(),
            None,
            index.clone(),
            Some(&root.version)
        )
        .is_err());
        index.insert_provider(
            "missing",
            crate::index::SonameProvider {
                source: RepoSource::Deb,
                repo: "test".into(),
                pkg: "missing".into(),
                version: "2".into(),
                priority: 100,
            },
        );
        index.set_requires("missing", vec![]);
        let result = crate::package::solver::resolve_with_index(
            &root.name,
            root.format.clone(),
            VersionStrategy::default(),
            None,
            index,
            Some(&root.version),
        )
        .unwrap();
        assert!(result
            .iter()
            .any(|package| package.name == "missing" && package.version == "2"));
        assert!(result.iter().any(|package| package.name == root.name
            && package.version == "7"
            && package.format == PackageFormat::Deb));
    }

    #[test]
    fn test_scan_dir_for_records_empty_dir() {
        let dir = tempfile::tempdir().unwrap();
        let records = scan_dir_for_records(
            dir.path().to_str().unwrap(),
            "test-pkg",
            &PackageFormat::Sam,
        )
        .unwrap();
        assert!(records.is_empty());
    }

    #[test]
    fn test_scan_dir_for_records_with_files() {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir_all(dir.path().join("usr/bin")).unwrap();
        fs::create_dir_all(dir.path().join("etc")).unwrap();
        fs::write(dir.path().join("usr/bin/hello"), b"binary").unwrap();
        fs::write(dir.path().join("etc/hi.conf"), b"config").unwrap();

        let records = scan_dir_for_records(
            dir.path().to_str().unwrap(),
            "test-pkg",
            &PackageFormat::Sam,
        )
        .unwrap();
        assert_eq!(records.len(), 2);

        let mut paths: Vec<_> = records.iter().map(|r| r.filepath.clone()).collect();
        paths.sort();
        assert_eq!(paths[0], "/etc/hi.conf");
        assert_eq!(paths[1], "/usr/bin/hello");

        for r in &records {
            assert_eq!(r.package, "test-pkg");
            assert_eq!(r.format, PackageFormat::Sam);
            assert_eq!(r.action, FileAction::Created);
        }
    }

    #[test]
    fn test_scan_dir_for_records_skips_dirs() {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir_all(dir.path().join("usr/share")).unwrap();
        // Create a subdirectory (should be skipped) and a file inside it
        let inner_dir = dir.path().join("usr/share/emptydir");
        fs::create_dir_all(&inner_dir).unwrap();
        fs::write(dir.path().join("usr/share/file.txt"), b"data").unwrap();

        let records =
            scan_dir_for_records(dir.path().to_str().unwrap(), "pkg", &PackageFormat::Deb).unwrap();
        // Only the file is returned, not the directory
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].filepath, "/usr/share/file.txt");
    }

    #[test]
    fn test_scan_dir_for_records_hash_present() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("data.bin"), b"hello world").unwrap();
        let records =
            scan_dir_for_records(dir.path().to_str().unwrap(), "pkg", &PackageFormat::Rpm).unwrap();
        assert_eq!(records.len(), 1);
        assert!(!records[0].hash.is_empty());
    }

    #[test]
    fn test_scan_dir_for_records_nonexistent_dir() {
        let records =
            scan_dir_for_records("/nonexistent-path-xyz", "pkg", &PackageFormat::Sam).unwrap();
        assert!(records.is_empty());
    }

    #[test]
    fn test_scan_dir_for_records_symlink() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("usr/bin/real");
        let link = dir.path().join("usr/bin/link");
        fs::create_dir_all(dir.path().join("usr/bin")).unwrap();
        fs::write(&target, b"real").unwrap();
        std::os::unix::fs::symlink(&target, &link).unwrap();

        let records =
            scan_dir_for_records(dir.path().to_str().unwrap(), "pkg", &PackageFormat::Sam).unwrap();
        assert_eq!(records.len(), 2);

        let link_record = records
            .iter()
            .find(|r| r.filepath == "/usr/bin/link")
            .unwrap();
        assert!(!link_record.hash.is_empty());
    }
}
