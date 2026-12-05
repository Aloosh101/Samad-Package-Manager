// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 astech team

use std::fs;
use std::path::Path;

use chrono::Utc;

use crate::config::paths;
use crate::db;
use crate::error::{SpmError, SpmResult};
use crate::package::hooks;
use crate::types::*;

fn create_remove_transaction(pid: &PackageId) -> Transaction {
    Transaction {
        id: None,
        action: TransactionAction::Remove,
        timestamp: Utc::now().to_rfc3339(),
        user: crate::util::fs::whoami(),
        status: TransactionStatus::Completed,
        packages: vec![pid.to_string()],
        snapshot_id: None,
    }
}

/// Check if a filepath is a conffile — either explicitly listed or under /etc/
fn is_conffile(path: &str, conffiles: &[String]) -> bool {
    if conffiles.iter().any(|c| c == path) {
        return true;
    }
    // Traditional convention: any file under /etc/ is a conffile
    path.starts_with("/etc/")
}

fn ensure_managed(pkg: &InstalledPackage) -> SpmResult<()> {
    if matches!(pkg.origin, InstallOrigin::Foreign) {
        return Err(SpmError::other(
            "Foreign system packages must be removed with their native package manager",
        ));
    }
    Ok(())
}

fn removable_record(record: &FileRecord, pkg: &InstalledPackage) -> SpmResult<bool> {
    if record.action == FileAction::Deleted {
        return Ok(false);
    }
    let resolved = paths::maybe_root(std::path::PathBuf::from(&record.filepath));
    let path = resolved.as_path();
    if !path.is_absolute()
        || path
            .components()
            .any(|component| matches!(component, std::path::Component::ParentDir))
    {
        return Err(SpmError::other("Refusing invalid recorded removal path"));
    }
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(error.into()),
    };
    if metadata.is_symlink() {
        let Some(hash) = &pkg.store_hash else {
            return Ok(false);
        };
        let origin = crate::package::store::origin_from_format(&pkg.format);
        let expected = crate::package::store::store_package_dir_for_origin(hash, origin).join(
            Path::new(&record.filepath)
                .strip_prefix("/")
                .map_err(|_| SpmError::other("Invalid removal path"))?,
        );
        let target = fs::read_link(path)?;
        let original = crate::package::runtime::managed_wrapper_target(&target)?.unwrap_or(target);
        return Ok(original == expected && recorded_hash_matches(&expected, &record.hash)?);
    }
    if !metadata.is_file() || record.hash.is_empty() {
        return Ok(false);
    }
    Ok(crate::util::hash::hash_file(&path.to_string_lossy())? == record.hash)
}

fn recorded_hash_matches(path: &Path, expected: &str) -> SpmResult<bool> {
    if expected.is_empty() {
        return Ok(false);
    }
    let metadata = fs::symlink_metadata(path)?;
    let actual = if metadata.is_symlink() {
        crate::util::hash::hash_bytes(fs::read_link(path)?.as_os_str().as_encoded_bytes())
    } else if metadata.is_file() {
        crate::util::hash::hash_file(
            path.to_str()
                .ok_or_else(|| SpmError::other("Non-UTF8 recorded path"))?,
        )?
    } else {
        return Ok(false);
    };
    Ok(actual == expected)
}

pub fn remove_package(name: &str) -> SpmResult<()> {
    remove_or_purge(name, false, None)
}
pub fn purge_package(name: &str) -> SpmResult<()> {
    remove_or_purge(name, true, None)
}

pub fn remove_reviewed(name: &str, purge: bool, expected: &str) -> SpmResult<()> {
    remove_or_purge(name, purge, Some(expected))
}

pub fn removal_preview(name: &str, uid: u32, purge: bool) -> SpmResult<serde_json::Value> {
    crate::package::fetch::validate_package_name(name)?;
    db::with_read_lock(|conn| removal_preview_at(conn, name, uid, purge))
}

pub(super) fn removal_preview_at(conn: &rusqlite::Connection, name: &str, uid: u32, purge: bool) -> SpmResult<serde_json::Value> {
    let mut plan = if uid == 0 {
        let package = db::get_installed_package(conn, name)?.ok_or_else(|| SpmError::package_not_found(name))?;
        ensure_managed(&package)?;
        let files = db::get_files_by_package_id(conn, &PackageId::new(name, package.format.clone()))?;
        let descriptor = crate::package::environment::references::descriptor_path(name)?;
        let environment = matches!(package.install_type, InstallType::Sandbox) && descriptor.is_file();
        let mut paths = Vec::new();
        let mut retained = Vec::new();
        let mut integration_identity = serde_json::Value::Null;
        let descriptor_digest = if environment {
            let identity = crate::package::environment::scope::ScopedApplication::new(crate::package::environment::scope::InstallScope::System, name)?;
            let owned = crate::package::environment::activation::owned_files(&identity)?;
            paths.extend(owned.iter().map(|file| file.path.to_string_lossy().into_owned()));
            paths.push(descriptor.to_string_lossy().into_owned());
            integration_identity = serde_json::to_value(&owned)?;
            retained.push("Shared immutable generations, dependency objects and user data".to_owned());
            Some(crate::util::hash::hash_file(&descriptor.to_string_lossy())?)
        } else {
            let manifest: Option<Manifest> = package.manifest.as_deref().map(serde_json::from_str).transpose()?;
            let conffiles = manifest.as_ref().map(|m| m.conffiles.as_slice()).unwrap_or_default();
            for file in &files {
                if !purge && is_conffile(&file.filepath, conffiles) { retained.push(file.filepath.clone()); }
                else { paths.push(file.filepath.clone()); }
            }
            None
        };
        paths.sort(); paths.dedup(); retained.sort();
        serde_json::json!({"package":name,"scope":"system","purge":purge,"version":package.version,"format":package.format,"paths":paths,"retained":retained,"files_identity":files,"descriptor_digest":descriptor_digest,"integration_identity":integration_identity,"note":"Only verified owned files are removed. Modified/shared files are preserved; supported lifecycle actions may also run. No other package is selected for removal."})
    } else {
        let install = db::list_user_installs(conn, uid)?.into_iter().find(|p| p.package_name == name).ok_or_else(|| SpmError::package_not_found(name))?;
        let user = nix::unistd::User::from_uid(nix::unistd::Uid::from_raw(uid)).map_err(|e| SpmError::other(e.to_string()))?.ok_or_else(|| SpmError::other("Authenticated user has no home"))?;
        let shared = crate::cache::shared_package_dir(&install.package_hash);
        let mut paths: Vec<_> = super::user::collect_symlink_targets(&shared).into_iter().map(|name| crate::cache::user_bin_dir(&user.dir.to_string_lossy()).join(name).to_string_lossy().into_owned()).collect();
        paths.sort(); paths.dedup();
        let shared_cache = (db::count_users_for_package_hash(conn, &install.package_hash)? <= 1).then(|| shared.to_string_lossy().into_owned());
        serde_json::json!({"package":name,"scope":format!("user:{uid}"),"purge":purge,"version":install.package_hash,"paths":paths,"retained":["User data and configuration outside SPM-owned launchers"],"shared_cache":shared_cache,"note":"Remove this user's recorded launchers; shared package cache is reclaimed only if no other user needs it."})
    };
    let token = crate::util::hash::hash_bytes(&serde_json::to_vec(&plan)?);
    plan["token"] = token.into();
    Ok(plan)
}

fn remove_or_purge(name: &str, purge: bool, expected: Option<&str>) -> SpmResult<()> {
    crate::package::store::sanitize_relative(Path::new(name))?;
    if Path::new(name).components().count() != 1 {
        return Err(SpmError::other("Invalid package name"));
    }
    crate::package::compatibility::preflight_saved_triggers()?;
    crate::output::section(format!("Removing {name}"));
    db::with_write_lock(|conn| {
        if let Some(expected) = expected {
            let current = removal_preview_at(conn, name, 0, purge)?;
            if current["token"].as_str() != Some(expected) {
                return Err(SpmError::other("Removal plan changed; inspect and approve a new plan"));
            }
        }
        let pkg = db::get_installed_package(conn, name)?
            .ok_or_else(|| SpmError::package_not_found(name))?;
        ensure_managed(&pkg)?;
        let environment = crate::package::environment::references::descriptor_path(name)?;
        if matches!(pkg.install_type, InstallType::Sandbox) && environment.is_file() {
            let pending = environment.with_file_name("activation.json");
            if pending.exists() {
                return Err(SpmError::other(
                    "Repair the pending activation before removing this environment",
                ));
            }
            let identity = crate::package::environment::scope::ScopedApplication::new(
                crate::package::environment::scope::InstallScope::System, name,
            )?;
            let plan = crate::package::environment::activation::prepare_system(
                &identity, None, &Default::default(),
            )?;
            let mut journal = crate::package::environment::activation::publish(&plan)?;
            // Descriptor retirement and integration ownership share SQL's durable
            // commit decision. A crash restores both or retains both removals.
            journal.capture_path(&environment)?;
            let transaction = conn.unchecked_transaction()?;
            db::remove_installed_package_by_id(&transaction, &PackageId::new(name, pkg.format.clone()))?;
            crate::package::journal::mark_committed(&transaction, &[journal.id().to_owned()])?;
            transaction.commit()?;
            journal.commit()?;
            crate::output::step_info("Removed environment activation; retained shared generations and user data for safety");
            return Ok(());
        }

        let records = db::get_files_by_package_id(conn, &PackageId::new(name, pkg.format.clone()))?;
        let scripts = crate::package::scripts::load_scripts(name)?;
        crate::package::compatibility::preflight_record(name, &scripts)?;
        let manifest: Option<Manifest> = pkg
            .manifest
            .as_deref()
            .map(serde_json::from_str)
            .transpose()?;
        if let Some(manifest) = &manifest {
            crate::package::compatibility::preflight_manifest(name, manifest)?;
        }
        remove_records_transaction(
            conn,
            &pkg,
            &records,
            &scripts,
            manifest.as_ref(),
            purge,
            &paths::db_base().join("journal"),
            crate::package::scripts::run_script,
        )?;
        // Only individually verified recorded leaf paths were removed. Unknown
        // sandbox/config/data contents and scripts are retained for recovery.
        if let Some(manifest) = &manifest {
            hooks::remove_sam_v2_hooks(manifest)?;
        }
        crate::package::triggers::remove_triggers(name);
        crate::package::triggers::run_triggers("remove", &[name.to_owned()])?;
        Ok(())
    })?;
    crate::output::remove_message(name, std::time::Duration::from_secs(0));
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn remove_records_transaction(
    conn: &rusqlite::Connection,
    pkg: &InstalledPackage,
    records: &[FileRecord],
    scripts: &crate::package::scripts::Scripts,
    manifest: Option<&Manifest>,
    purge: bool,
    base: &Path,
    runner: fn(&str, &str) -> SpmResult<()>,
) -> SpmResult<()> {
    ensure_managed(pkg)?;
    let name = &pkg.name;
    let conffiles = manifest
        .map(|value| value.conffiles.as_slice())
        .unwrap_or_default();
    let mut journal = crate::package::journal::FsJournal::begin(base)?;
    let transaction = conn.unchecked_transaction()?;
    let mut script_started = false;
    let result = (|| -> SpmResult<()> {
        if let Some(script) = &scripts.prerm {
            script_started = true;
            runner(script, "remove")?;
        }
        for record in records {
            if !purge && is_conffile(&record.filepath, conffiles) {
                continue;
            }
            if db::get_packages_for_file(conn, &record.filepath)?
                .iter()
                .any(|owner| owner != name)
            {
                continue;
            }
            if !removable_record(record, pkg)? {
                crate::output::step_info(format!(
                    "Preserving unverified or changed path: {}",
                    record.filepath
                ));
                continue;
            }
            let resolved = paths::maybe_root(std::path::PathBuf::from(&record.filepath));
            let path = resolved.as_path();
            use std::os::unix::fs::MetadataExt;
            let before = fs::symlink_metadata(path)?;
            journal.capture_path(path)?;
            let captured = journal
                .captured_path(path)
                .ok_or_else(|| SpmError::other("Removal capture disappeared"))?;
            let after = fs::symlink_metadata(captured)?;
            if before.dev() != after.dev()
                || before.ino() != after.ino()
                || before.mtime() != after.mtime()
                || before.mtime_nsec() != after.mtime_nsec()
            {
                return Err(SpmError::other(
                    "Path changed during removal; preserving captured replacement",
                ));
            }
            // Recheck bytes/target after capture, since writers can modify an inode.
            let mut captured_record = record.clone();
            captured_record.filepath = captured.to_string_lossy().into_owned();
            if after.is_file()
                && crate::util::hash::hash_file(&captured_record.filepath)? != record.hash
            {
                return Err(SpmError::other("File contents changed during removal"));
            }
        }
        if let Some(script) = &scripts.postrm {
            script_started = true;
            runner(script, if purge { "purge" } else { "remove" })?;
        }
        let pid = PackageId::new(name, pkg.format.clone());
        let mut removal = create_remove_transaction(&pid);
        if purge {
            removal.action = TransactionAction::Purge;
        }
        db::record_transaction(conn, &removal)?;
        db::remove_installed_package_by_id(conn, &pid)?;
        conn.execute(
            "DELETE FROM install_reasons WHERE name=?1 AND format=?2",
            rusqlite::params![pid.name, serde_json::to_string(&pid.format)?],
        )?;
        crate::package::journal::mark_committed(conn, &[journal.id().to_owned()])?;
        Ok(())
    })();
    if let Err(error) = result {
        if script_started {
            let _ = crate::package::journal::mark_repair_required(
                base,
                &format!(
                    "Removal failed for {name}: {error}; maintainer script side effects may require repair"
                ),
            );
        }
        transaction.rollback()?;
        journal.rollback()?;
        return Err(error);
    }
    transaction.commit()?;
    journal.commit()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(path: &Path) -> (InstalledPackage, FileRecord) {
        let pkg = InstalledPackage {
            name: "fixture".into(),
            version: "1".into(),
            format: PackageFormat::Sam,
            install_type: InstallType::Native,
            manifest: None,
            install_date: String::new(),
            source_repo: None,
            store_hash: None,
            origin: InstallOrigin::Spm,
        };
        let record = FileRecord {
            id: None,
            transaction_id: 0,
            package: pkg.name.clone(),
            format: PackageFormat::Sam,
            filepath: path.to_string_lossy().into_owned(),
            hash: crate::util::hash::hash_file(path.to_str().unwrap()).unwrap(),
            action: FileAction::Created,
        };
        (pkg, record)
    }
    #[test]
    fn preview_is_read_only_and_token_changes_with_purge_or_package_identity() {
        let root=tempfile::tempdir().unwrap();
        let path=root.path().join("program"); fs::write(&path,b"owned").unwrap();
        let (mut pkg, _)=fixture(&path);
        let conn=rusqlite::Connection::open_in_memory().unwrap(); db::init_schema(&conn).unwrap();
        db::add_installed_package(&conn,&pkg).unwrap();
        let plan=removal_preview_at(&conn,&pkg.name,0,false).unwrap();
        assert_eq!(plan["package"],pkg.name);
        assert_eq!(plan["scope"],"system");
        assert_ne!(plan["token"],removal_preview_at(&conn,&pkg.name,0,true).unwrap()["token"]);
        pkg.version="2".into(); db::add_installed_package(&conn,&pkg).unwrap();
        assert_ne!(plan["token"],removal_preview_at(&conn,&pkg.name,0,false).unwrap()["token"]);
        assert_eq!(fs::read(path).unwrap(),b"owned");
        assert!(db::is_installed(&conn,&pkg.name));
    }

    fn fail_script(_: &str, _: &str) -> SpmResult<()> {
        Err(SpmError::other("injected failure"))
    }
    fn no_script(_: &str, _: &str) -> SpmResult<()> {
        panic!("test must not execute scripts")
    }

    #[test]
    fn foreign_packages_and_changed_files_are_preserved() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("program");
        fs::write(&path, b"owned").unwrap();
        let (mut pkg, record) = fixture(&path);
        assert!(removable_record(&record, &pkg).unwrap());
        fs::write(&path, b"external").unwrap();
        assert!(!removable_record(&record, &pkg).unwrap());
        pkg.origin = InstallOrigin::Foreign;
        assert!(ensure_managed(&pkg).is_err());
        assert_eq!(fs::read(path).unwrap(), b"external");
    }

    #[test]
    fn failed_postrm_restores_captured_file_and_database() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("program");
        fs::write(&path, b"owned").unwrap();
        let (pkg, record) = fixture(&path);
        let conn = rusqlite::Connection::open_in_memory().unwrap();
        db::init_schema(&conn).unwrap();
        db::add_installed_package(&conn, &pkg).unwrap();
        let scripts = crate::package::scripts::Scripts {
            postrm: Some("fail".into()),
            ..Default::default()
        };
        assert!(remove_records_transaction(
            &conn,
            &pkg,
            &[record],
            &scripts,
            None,
            true,
            &root.path().join("journal"),
            fail_script
        )
        .is_err());
        assert_eq!(fs::read(path).unwrap(), b"owned");
        assert!(db::is_installed(&conn, &pkg.name));
        assert!(conn.is_autocommit());
        assert!(root.path().join("journal/repair-required").exists());
    }

    #[test]
    fn sql_failure_restores_files_and_success_preserves_untracked_directory_data() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("program");
        let other = root.path().join("user-data");
        fs::write(&path, b"owned").unwrap();
        fs::write(&other, b"untracked").unwrap();
        let (pkg, record) = fixture(&path);
        let conn = rusqlite::Connection::open_in_memory().unwrap();
        db::init_schema(&conn).unwrap();
        db::add_installed_package(&conn, &pkg).unwrap();
        conn.execute_batch("CREATE TRIGGER fail_remove BEFORE DELETE ON installed_packages BEGIN SELECT RAISE(ABORT, 'injected DB failure'); END;").unwrap();
        let scripts = crate::package::scripts::Scripts::default();
        assert!(remove_records_transaction(
            &conn,
            &pkg,
            std::slice::from_ref(&record),
            &scripts,
            None,
            true,
            &root.path().join("journal"),
            no_script
        )
        .is_err());
        assert_eq!(fs::read(&path).unwrap(), b"owned");
        assert!(db::is_installed(&conn, &pkg.name));
        conn.execute_batch("DROP TRIGGER fail_remove").unwrap();
        remove_records_transaction(
            &conn,
            &pkg,
            &[record],
            &scripts,
            None,
            true,
            &root.path().join("journal"),
            no_script,
        )
        .unwrap();
        assert!(!path.exists());
        assert_eq!(fs::read(other).unwrap(), b"untracked");
        assert!(!db::is_installed(&conn, &pkg.name));
    }

    #[test]
    fn test_create_remove_transaction_fields() {
        let pid = PackageId::new("test-pkg", PackageFormat::Deb);
        let tx = create_remove_transaction(&pid);

        assert!(matches!(tx.action, TransactionAction::Remove));
        assert!(tx.packages.contains(&"test-pkg:deb".to_string()));
        assert!(matches!(tx.status, TransactionStatus::Completed));
        assert!(tx.snapshot_id.is_none());
    }

    #[test]
    fn test_create_remove_transaction_sam_package() {
        let pid = PackageId::new("myapp", PackageFormat::Sam);
        let tx = create_remove_transaction(&pid);

        assert_eq!(tx.packages, vec!["myapp:sam"]);
    }

    // ── is_conffile tests ──

    #[test]
    fn test_is_conffile_explicit_list() {
        let conffiles = vec!["/etc/myapp/custom.conf".to_string()];
        assert!(is_conffile("/etc/myapp/custom.conf", &conffiles));
    }

    #[test]
    fn test_is_conffile_etc_prefix() {
        let conffiles: Vec<String> = vec![];
        assert!(is_conffile("/etc/myapp/nginx.conf", &conffiles));
    }

    #[test]
    fn test_is_conffile_not_under_etc() {
        let conffiles: Vec<String> = vec![];
        assert!(!is_conffile("/usr/bin/myapp", &conffiles));
    }

    #[test]
    fn test_is_conffile_explicit_overrides_empty_list() {
        let conffiles = vec!["/opt/myapp/config.yml".to_string()];
        assert!(is_conffile("/opt/myapp/config.yml", &conffiles));
        assert!(!is_conffile("/opt/myapp/other.yml", &conffiles));
    }

    #[test]
    fn test_is_conffile_slash_etc_only() {
        let conffiles: Vec<String> = vec![];
        assert!(!is_conffile("/etcetc/test", &conffiles));
        assert!(!is_conffile("/usr/etc/test", &conffiles));
    }
}
