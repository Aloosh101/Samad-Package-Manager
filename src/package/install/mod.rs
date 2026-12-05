// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 astech team

#[cfg(test)]
mod tests {
    #[test]
    fn test_source_to_format() {
        assert_eq!(
            super::source_to_format(&super::RepoSource::Deb),
            super::PackageFormat::Deb
        );
        assert_eq!(
            super::source_to_format(&super::RepoSource::Rpm),
            super::PackageFormat::Rpm
        );
        assert_eq!(
            super::source_to_format(&super::RepoSource::Native),
            super::PackageFormat::Sam
        );
    }
}

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::IsTerminal;

use crate::config::{paths, repos};
use crate::db;
use crate::error::{SpmError, SpmResult};
use crate::package::{resolver, transaction::TransactionEngine};
use crate::types::*;
use crate::verify;

mod conflict;
mod local;
mod remove;
mod sandbox;
mod upgrade;
mod user;

pub use self::conflict::{
    ConflictMediator, PackageManagerDetector, ProcessFreezer, Resolution, StoreManager,
};
pub use self::local::install_local_package;
pub use self::local::install_local_package_with_consent;
pub use self::local::install_local_package_with_consents;
pub use remove::{purge_package, remove_package, remove_reviewed, removal_preview};
pub use upgrade::{dist_upgrade_packages, upgrade_package};
pub use user::{install_for_user, remove_for_user};

pub(crate) fn complete_plan(
    plan: &mut crate::package::transaction::TransactionPlan,
    state: &crate::package::transaction::InstallState,
) {
    plan.to_remove = state.removed.clone();
    plan.file_conflicts = state.all_file_conflicts.clone();
    plan.classified = crate::db::conflict::classify_conflicts(&plan.file_conflicts);
    for (name, fetched) in &state.library_fetches {
        if !plan
            .all_packages
            .iter()
            .any(|package| package.name == *name)
        {
            let mut package =
                PackageId::new_v(name, fetched.pkg.format.clone(), &fetched.pkg.version);
            package.source_repo = fetched.pkg.source_repo.clone();
            plan.all_packages.push(package);
        }
    }
}

fn ensure_dirs() -> SpmResult<()> {
    let dirs = [
        paths::packages_dir(),
        paths::sandboxes_dir(),
        paths::archives_dir(),
        paths::repos_cache_dir(),
        paths::repos_config_dir(),
    ];
    for d in &dirs {
        fs::create_dir_all(d)?;
    }
    Ok(())
}

pub fn install_package(
    name: &str,
    sandbox: Option<&str>,
    replace: bool,
    yes: bool,
    smart: bool,
    strategy: VersionStrategy,
) -> SpmResult<()> {
    install_package_smart(name, sandbox, replace, yes, smart, strategy, None)
}

pub fn install_package_smart(
    name: &str,
    sandbox: Option<&str>,
    replace: bool,
    yes: bool,
    smart: bool,
    strategy: VersionStrategy,
    preferred_format: Option<RepoSource>,
) -> SpmResult<()> {
    if sandbox.is_none()
        && crate::package::environment::references::descriptor_path(name)?.is_file()
    {
        return Err(SpmError::other("This application is managed by a saved environment; use the environment installation plan to update it. Host installation requires explicit migration"));
    }
    crate::output::section(format!("📦 Installing {}", name));
    ensure_dirs()?;

    if let Some(mode) = sandbox {
        return db::with_write_lock(|conn| {
            if paths::sandbox_dir(name).exists() && !replace {
                return Err(SpmError::other(format!(
                    "Sandbox '{}' already exists. Use --replace to recreate.",
                    name
                )));
            }
            sandbox::install_sandboxed(name, mode, conn, yes)
        });
    }

    let repos_list = repos::load_repos()?;
    let candidates: Vec<&(String, RepoConfig)> = repos_list
        .iter()
        .filter(|(rn, rc)| repo_has_package(name, rn, rc))
        .collect();

    if candidates.is_empty() {
        return Err(SpmError::package_not_found(format!(
            "Package '{name}' not found in any repository. Check the repository list with 'spm repo list'."
        )));
    }

    let mut last_err = None;
    for (repo_name, repo_config) in &candidates {
        let target_format = source_to_format(&repo_config.source);
        // Auto-enable smart mode for cross-distro installs
        let effective_smart = smart || crate::package::store::is_cross_distro(&target_format);
        match try_install_from_repo(
            name,
            target_format,
            repo_name,
            sandbox,
            replace,
            yes,
            effective_smart,
            strategy,
            preferred_format.clone(),
        ) {
            Ok(()) => return Ok(()),
            Err(e) => {
                let is_fetch_err = matches!(
                    &e,
                    SpmError::Network(_) | SpmError::Io(_) | SpmError::Compression(_)
                );
                if is_fetch_err && candidates.len() > 1 {
                    tracing::warn!(
                        "Failed to fetch '{}' from repo '{}': {e}. Trying next repo...",
                        name,
                        repo_name
                    );
                    crate::output::step_warn(format!(
                        "Failed to fetch from repo '{}'. Trying next available repo...",
                        repo_name
                    ));
                    last_err = Some(e);
                } else {
                    return Err(e);
                }
            }
        }
    }

    Err(last_err.unwrap_or_else(|| {
        SpmError::package_not_found(format!("Package '{name}' not found in any repository."))
    }))
}

#[allow(clippy::too_many_arguments)]
fn try_install_from_repo(
    name: &str,
    target_format: PackageFormat,
    _repo_name: &str,
    sandbox: Option<&str>,
    replace: bool,
    yes: bool,
    smart: bool,
    strategy: VersionStrategy,
    preferred_format: Option<RepoSource>,
) -> SpmResult<()> {
    let pid = PackageId::new(name, target_format);
    let resolved = resolver::resolve_dependencies_preferred(&pid, strategy, preferred_format)?;

    if !resolved.cycles.is_empty() {
        crate::output::step_warn(format!("Dependency cycles detected: {:?}", resolved.cycles));
    }
    if !resolved.unresolved.is_empty() {
        let names: Vec<&str> = resolved
            .unresolved
            .iter()
            .map(|p| p.name.as_str())
            .collect();
        crate::output::step_warn(format!(
            "Some dependencies could not be resolved: {}",
            names.join(", ")
        ));
    }

    // Handle metadata conflicts with sandbox suggestion (zypper-style)
    if !resolved.metadata_conflicts.is_empty() {
        for mc in &resolved.metadata_conflicts {
            crate::output::step_warn(format!(
                "{} conflicts with {}. This package may not work correctly.",
                mc.package, mc.conflicts_with,
            ));
        }
        if sandbox.is_none() && std::io::stdin().is_terminal() && !yes {
            use std::io::Write;
            eprint!(
                "  {} Install in sandbox instead? {} ",
                crate::output::cyan("?"),
                crate::output::dim("(yes-f/sd/st, no-n)"),
            );
            let _ = std::io::stdout().flush();
            let mut buf = String::new();
            if std::io::stdin().read_line(&mut buf).is_ok() {
                match buf.trim().to_lowercase().as_str() {
                    "f" | "full" => {
                        return install_package(name, Some("full"), replace, yes, smart, strategy)
                    }
                    "sd" | "standard" => {
                        return install_package(
                            name,
                            Some("standard"),
                            replace,
                            yes,
                            smart,
                            strategy,
                        )
                    }
                    "st" | "strict" => {
                        return install_package(name, Some("strict"), replace, yes, smart, strategy)
                    }
                    "y" | "yes" => {
                        return install_package(
                            name,
                            Some("standard"),
                            replace,
                            yes,
                            smart,
                            strategy,
                        )
                    }
                    _ => {}
                }
            }
        }
    }

    let all_names: Vec<&str> = resolved
        .topological_order
        .iter()
        .map(|p| p.name.as_str())
        .collect();
    if !verify::prompt_before_install(&[name], &all_names, yes)? {
        return Err(SpmError::other(format!(
            "Installation of '{name}' cancelled."
        )));
    }

    // Phase 0: Build plan (read lock)
    let mut plan = db::with_read_lock(|conn| {
        let engine = TransactionEngine::new(conn);
        engine.plan_install(name, &resolved)
    })?;

    // Phase 1: Display + Approve
    let has_conflicts = !plan.to_remove.is_empty() || !plan.file_conflicts.is_empty() || {
        let (c, s, m) = &plan.classified;
        !c.is_empty() || !s.is_empty() || !m.is_empty()
    };

    TransactionEngine::display_plan_smart(&plan, smart);

    // Prompt for sandbox when file conflicts detected (interactive, exceptional)
    if has_conflicts && sandbox.is_none() && std::io::stdin().is_terminal() && !yes {
        use std::io::Write;
        eprint!(
            "  {} File conflicts detected. Use sandbox? {} ",
            crate::output::cyan("?"),
            crate::output::dim("(full-f, standard-sd, strict-st, N)"),
        );
        let _ = std::io::stdout().flush();
        let mut buf = String::new();
        if std::io::stdin().read_line(&mut buf).is_ok() {
            match buf.trim().to_lowercase().as_str() {
                "f" | "full" => {
                    return install_package(name, Some("full"), replace, yes, smart, strategy)
                }
                "sd" | "standard" => {
                    return install_package(name, Some("standard"), replace, yes, smart, strategy)
                }
                "st" | "strict" => {
                    return install_package(name, Some("strict"), replace, yes, smart, strategy)
                }
                _ => {}
            }
        }
    }

    // Phase 1b: Fetch all packages + resolve ELF library deps (read lock)
    // This happens BEFORE final approval so the user sees the complete picture.
    let state = db::with_read_lock(|conn| {
        let engine = TransactionEngine::new(conn);
        engine.fetch_and_resolve_libs(&plan, replace, smart)
    })?;

    // Show ELF library dependencies with sizes
    if !state.library_fetches.is_empty() {
        eprintln!(
            "\n    {} ELF Library Dependencies:",
            crate::output::bold("📚")
        );
        for (lib_name, lib_fetched) in &state.library_fetches {
            let size = crate::package::fetch::scan::dir_size(std::path::Path::new(
                &lib_fetched.extracted_dir,
            ));
            let size_str = crate::output::fmt_size(size as f64);
            eprintln!(
                "      {} {} ({:?}) [{}]",
                crate::output::green("+"),
                crate::output::bold(lib_name),
                lib_fetched.pkg.format,
                size_str,
            );
        }
        eprintln!(
            "    {} Total library packages: {}",
            crate::output::cyan("≈"),
            state.library_fetches.len()
        );
    }

    // Final approval (includes library packages now)
    complete_plan(&mut plan, &state);
    TransactionEngine::display_plan_smart(&plan, smart);
    if !TransactionEngine::approve_plan(&plan, yes)? {
        return Err(SpmError::other(format!(
            "Installation of '{name}' cancelled."
        )));
    }

    // Phase 2: Deploy & Commit (write lock)
    db::with_write_lock(|conn| {
        if db::get_installed_package(conn, name)?.is_some() && !replace {
            return Err(SpmError::package_already_installed(name));
        }
        let engine = TransactionEngine::new(conn);
        engine.deploy_and_commit(plan, state, smart)
    })
}

pub fn install_package_from_repo(
    name: &str,
    source: RepoSource,
    replace: bool,
    yes: bool,
    smart: bool,
    strategy: VersionStrategy,
    preferred_format: Option<RepoSource>,
) -> SpmResult<()> {
    crate::output::section(format!("📦 Installing {} from {}", name, source));
    ensure_dirs()?;

    let repos_list = repos::load_repos()?;
    let (repo_name, repo_cfg) = repos_list
        .iter()
        .find(|(_, rc)| rc.source == source)
        .ok_or_else(|| SpmError::config(format!("No {} repository configured", source)))?;

    if !repo_has_package(name, repo_name, repo_cfg) {
        return Err(SpmError::package_not_found(format!(
            "Package '{name}' not found in {} repository",
            source,
        )));
    }

    let target_format = source_to_format(&source);
    // Auto-enable smart mode for cross-distro installs
    let smart = smart || crate::package::store::is_cross_distro(&target_format);

    let pid = PackageId::new(name, target_format);
    let resolved = resolver::resolve_dependencies_preferred(&pid, strategy, preferred_format)?;

    if !resolved.cycles.is_empty() {
        crate::output::step_warn(format!("Dependency cycles detected: {:?}", resolved.cycles));
    }
    if !resolved.unresolved.is_empty() {
        let names: Vec<&str> = resolved
            .unresolved
            .iter()
            .map(|p| p.name.as_str())
            .collect();
        crate::output::step_warn(format!(
            "Some dependencies could not be resolved: {}",
            names.join(", ")
        ));
    }

    let all_names: Vec<&str> = resolved
        .topological_order
        .iter()
        .map(|p| p.name.as_str())
        .collect();
    if !verify::prompt_before_install(&[name], &all_names, yes)? {
        return Err(SpmError::other(format!(
            "Installation of '{name}' cancelled."
        )));
    }

    let mut plan = db::with_read_lock(|conn| {
        let engine = TransactionEngine::new(conn);
        engine.plan_install(name, &resolved)
    })?;

    TransactionEngine::display_plan_smart(&plan, smart);

    // Fetch all packages + resolve ELF library deps (read lock)
    let state = db::with_read_lock(|conn| {
        let engine = TransactionEngine::new(conn);
        engine.fetch_and_resolve_libs(&plan, replace, smart)
    })?;

    // Show ELF library dependencies with sizes
    if !state.library_fetches.is_empty() {
        eprintln!(
            "\n    {} ELF Library Dependencies:",
            crate::output::bold("📚")
        );
        for (lib_name, lib_fetched) in &state.library_fetches {
            let size = crate::package::fetch::scan::dir_size(std::path::Path::new(
                &lib_fetched.extracted_dir,
            ));
            let size_str = crate::output::fmt_size(size as f64);
            eprintln!(
                "      {} {} ({:?}) [{}]",
                crate::output::green("+"),
                crate::output::bold(lib_name),
                lib_fetched.pkg.format,
                size_str,
            );
        }
        eprintln!(
            "    {} Total library packages: {}",
            crate::output::cyan("≈"),
            state.library_fetches.len()
        );
    }

    complete_plan(&mut plan, &state);
    TransactionEngine::display_plan_smart(&plan, smart);
    if !TransactionEngine::approve_plan(&plan, yes)? {
        return Err(SpmError::other(format!(
            "Installation of '{name}' cancelled."
        )));
    }

    db::with_write_lock(|conn| {
        if db::get_installed_package(conn, name)?.is_some() && !replace {
            return Err(SpmError::package_already_installed(name));
        }
        let engine = TransactionEngine::new(conn);
        engine.deploy_and_commit(plan, state, smart)
    })
}

pub(crate) fn repo_has_package(name: &str, repo_name: &str, repo_config: &RepoConfig) -> bool {
    match repo_config.source {
        RepoSource::Deb => {
            // Check cached Packages files (from spm update)
            let deb_cache = crate::config::paths::repos_cache_dir()
                .join("deb")
                .join(repo_name);
            if deb_cache.exists() {
                if let Ok(entries) = fs::read_dir(&deb_cache) {
                    for entry in entries.flatten() {
                        let pkg_path = entry.path();
                        if let Some(name_str) = pkg_path.file_name().and_then(|s| s.to_str()) {
                            if name_str.starts_with("Packages-") {
                                if let Ok(text) = fs::read_to_string(&pkg_path) {
                                    for line in text.lines() {
                                        if let Some(pkg_name) = line.strip_prefix("Package: ") {
                                            if pkg_name.eq_ignore_ascii_case(name) {
                                                return true;
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            false
        }
        RepoSource::Rpm => {
            // Check SONAME index for the package (from spm update)
            if let Ok(index) = crate::index::SonameIndex::load() {
                if let Some(providers) = index.get_providers(name) {
                    return providers.iter().any(|p| p.source == RepoSource::Rpm);
                }
            }
            // Also check cached repo-index.json
            let cache_dir = crate::config::paths::repos_cache_dir()
                .join("rpm")
                .join(repo_name);
            let index_path = cache_dir.join("repo-index.json");
            if let Ok(content) = fs::read_to_string(&index_path) {
                if let Ok(index) = serde_json::from_str::<crate::types::RepoIndex>(&content) {
                    return index.packages.iter().any(|p| p.name == name);
                }
            }
            false
        }
        RepoSource::Native => {
            let cache_dir = crate::config::paths::repos_cache_dir()
                .join("native")
                .join(repo_name);
            let index_path = cache_dir.join("repo-index.json");
            if let Ok(content) = fs::read_to_string(&index_path) {
                if let Ok(index) = serde_json::from_str::<crate::types::RepoIndex>(&content) {
                    return index.packages.iter().any(|p| p.name == name);
                }
            }
            false
        }
    }
}

/// Check common filesystem paths for pre-existing files matching the package name.
/// This is a heuristic check before downloading to warn about potential conflicts
/// with other package managers.
pub fn check_pre_install_paths(name: &str, uid: u32) -> Vec<String> {
    let mut found = Vec::new();
    let system_paths = [
        "/usr/bin",
        "/usr/local/bin",
        "/bin",
        "/usr/sbin",
        "/usr/local/sbin",
        "/sbin",
        "/opt",
        "/usr/games",
    ];

    for base in &system_paths {
        let candidate = std::path::Path::new(base).join(name);
        if candidate.exists() {
            found.push(candidate.to_string_lossy().to_string());
        }
    }

    if uid != 0 {
        use nix::unistd::{Uid, User};
        if let Ok(Some(user)) = User::from_uid(Uid::from_raw(uid)) {
            let home = user.dir.to_string_lossy();
            let user_paths = [format!("{}/.local/bin", home), format!("{}/bin", home)];
            for base in &user_paths {
                let candidate = std::path::Path::new(base).join(name);
                if candidate.exists() {
                    found.push(candidate.to_string_lossy().to_string());
                }
            }
        }
    }

    found
}

fn source_to_format(source: &RepoSource) -> PackageFormat {
    match source {
        RepoSource::Deb => PackageFormat::Deb,
        RepoSource::Rpm => PackageFormat::Rpm,
        RepoSource::Native => PackageFormat::Sam,
    }
}

/// Resolve dependencies, build plan, fetch packages, and resolve ELF library deps.
/// Returns a JSON value describing the full plan (packages, sizes, removals, conflicts).
/// Used by the daemon's "plan" IPC command so the CLI can display the plan and collect user approval.
pub(crate) fn generate_plan_json(
    name: &str,
    replace: bool,
    smart: bool,
    strategy: VersionStrategy,
) -> SpmResult<serde_json::Value> {
    let repos_list = repos::load_repos()?;
    let candidates: Vec<&(String, RepoConfig)> = repos_list
        .iter()
        .filter(|(rn, rc)| repo_has_package(name, rn, rc))
        .collect();

    if candidates.is_empty() {
        return Err(SpmError::package_not_found(format!(
            "Package '{name}' not found in any repository. Check the repository list with 'spm repo list'."
        )));
    }

    let mut last_err = None;
    for (repo_name, repo_config) in &candidates {
        let target_format = source_to_format(&repo_config.source);
        let effective_smart = smart || crate::package::store::is_cross_distro(&target_format);

        let pid = PackageId::new(name, target_format.clone());
        let resolved = match resolver::resolve_dependencies_preferred(&pid, strategy, None) {
            Ok(r) => r,
            Err(e) => {
                last_err = Some(e);
                continue;
            }
        };

        let plan = match db::with_read_lock(|conn| {
            let engine = TransactionEngine::new(conn);
            engine.plan_install(name, &resolved)
        }) {
            Ok(p) => p,
            Err(e) => {
                last_err = Some(e);
                continue;
            }
        };

        let state = match db::with_read_lock(|conn| {
            let engine = TransactionEngine::new(conn);
            engine.fetch_and_resolve_libs(&plan, replace, effective_smart)
        }) {
            Ok(s) => s,
            Err(e) => {
                last_err = Some(e);
                continue;
            }
        };

        let mut deps = Vec::new();
        for p in &plan.all_packages {
            deps.push(serde_json::json!({
                "name": p.name,
                "format": format!("{:?}", p.format),
            }));
        }

        let mut lib_deps = Vec::new();
        for (lib_name, lib_fetched) in &state.library_fetches {
            let size = crate::package::fetch::scan::dir_size(std::path::Path::new(
                &lib_fetched.extracted_dir,
            ));
            lib_deps.push(serde_json::json!({
                "name": lib_name,
                "format": format!("{:?}", lib_fetched.pkg.format),
                "size": size,
                "provider": lib_fetched.pkg.name,
            }));
        }

        return Ok(serde_json::json!({
            "package": name,
            "target_format": format!("{:?}", target_format.clone()),
            "dependencies": deps,
            "library_dependencies": lib_deps,
            "remove": plan.to_remove,
            "has_conflicts": !plan.to_remove.is_empty() || !plan.file_conflicts.is_empty(),
            "repo": repo_name,
        }));
    }

    Err(last_err.unwrap_or_else(|| {
        SpmError::package_not_found(format!("Package '{name}' not found in any repository."))
    }))
}

pub fn autoremove_packages(yes: bool) -> SpmResult<()> {
    let conn = db::get_connection()?;
    let installed = db::list_installed_packages(&conn)?;

    if installed.is_empty() {
        crate::output::step_info("No packages installed.");
        return Ok(());
    }

    let all_names: HashSet<String> = installed.iter().map(|p| p.name.clone()).collect();
    let mut dependents: HashMap<String, Vec<String>> = HashMap::new();

    for pkg in &installed {
        if let Some(ref manifest_json) = pkg.manifest {
            if let Ok(manifest) = serde_json::from_str::<Manifest>(manifest_json) {
                for dep in &manifest.dependencies {
                    if all_names.contains(&dep.name) {
                        dependents
                            .entry(dep.name.clone())
                            .or_default()
                            .push(pkg.name.clone());
                    }
                }
            }
        }
    }

    let orphans: Vec<String> = installed
        .iter()
        .filter(|p| {
            let deps = dependents.get(&p.name);
            deps.map(|v| v.is_empty()).unwrap_or(true) && p.name != "spm"
        })
        .map(|p| p.name.clone())
        .collect();

    if orphans.is_empty() {
        crate::output::step_info("No orphaned packages found.");
        return Ok(());
    }

    crate::output::section("🧹 Removing orphaned packages");
    for name in &orphans {
        println!("  {}", name);
    }

    if !yes {
        use std::io::Write;
        eprint!(
            "  {} Remove these {} packages? [y/N]: ",
            crate::output::cyan("?"),
            orphans.len(),
        );
        let _ = std::io::stdout().flush();
        let mut buf = String::new();
        if std::io::stdin().read_line(&mut buf).is_ok() {
            let input = buf.trim().to_lowercase();
            if input != "y" && input != "yes" {
                crate::output::step_info("Cancelled.");
                return Ok(());
            }
        } else {
            crate::output::step_info("Cancelled.");
            return Ok(());
        }
    }

    for name in &orphans {
        if let Err(e) = remove_package(name) {
            crate::output::step_warn(format!("Failed to remove '{}': {e}", name));
        }
    }

    crate::output::step_info(format!("Removed {} orphaned packages.", orphans.len()));
    Ok(())
}
