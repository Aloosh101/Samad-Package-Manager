// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 astech team

use chrono::Utc;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{IsTerminal, Write};
use std::path::{Path, PathBuf};

use crate::config::repos;
use crate::db;
use crate::db::conflict;
use crate::error::{SpmError, SpmResult};
use crate::index::SonameIndex;
use crate::package::{fetch, scripts, store};
use crate::types::*;
use crate::util::hash;

/// Intermediate state after fetching and analyzing packages,
/// before final deployment. Shared between fetch_and_resolve_libs
/// and deploy_and_commit.
pub(crate) struct InstallState {
    pub(crate) fetched_list: Vec<fetch::FetchedPackage>,
    pub(crate) library_fetches: Vec<(String, fetch::FetchedPackage)>,
    pub(crate) dep_hashes: Vec<String>,
    pub(crate) removed: Vec<String>,
    pub(crate) all_file_conflicts: HashMap<String, Vec<String>>,
}

pub(crate) struct TransactionPlan {
    pub(crate) name: String,
    pub(crate) all_packages: Vec<PackageId>,
    pub(crate) to_remove: Vec<String>,
    pub(crate) file_conflicts: HashMap<String, Vec<String>>,
    pub(crate) classified: (
        Vec<ConflictSummary>,
        Vec<ConflictSummary>,
        Vec<ConflictSummary>,
    ),
}

type SavedRemovalScripts =
    std::cell::RefCell<HashMap<String, (scripts::Scripts, Option<PackageFormat>)>>;

pub(crate) struct TransactionEngine<'a> {
    conn: &'a rusqlite::Connection,
    removed_scripts: SavedRemovalScripts,
    script_runner: fn(&str, &str) -> SpmResult<()>,
    repair_base: PathBuf,
    preserve_root_reason: bool,
}

impl<'a> TransactionEngine<'a> {
    pub(crate) fn new(conn: &'a rusqlite::Connection) -> Self {
        Self {
            conn,
            removed_scripts: Default::default(),
            script_runner: scripts::run_script,
            repair_base: crate::config::paths::db_base().join("journal"),
            preserve_root_reason: false,
        }
    }

    pub(crate) fn for_upgrade(conn: &'a rusqlite::Connection) -> Self {
        Self {
            preserve_root_reason: true,
            ..Self::new(conn)
        }
    }

    // ═══════════════════════════════════════════
    // Phase 0: Plan
    // ═══════════════════════════════════════════

    pub(crate) fn plan_install_local(
        &self,
        name: &str,
        replace: bool,
        new_files: &[String],
    ) -> SpmResult<TransactionPlan> {
        if crate::package::environment::references::descriptor_path(name)?.is_file() {
            return Err(SpmError::other("A local host transaction cannot replace an application environment without explicit migration"));
        }
        let mut to_remove: Vec<String> = Vec::new();
        if replace && db::is_installed(self.conn, name) {
            to_remove.push(name.to_string());
        }

        let file_set: HashSet<String> = new_files.iter().cloned().collect();
        let file_conflicts = if !file_set.is_empty() {
            conflict::detect_file_conflicts(self.conn, &file_set, &to_remove)?
        } else {
            HashMap::new()
        };
        let classified = conflict::classify_conflicts(&file_conflicts);

        Ok(TransactionPlan {
            name: name.to_string(),
            all_packages: vec![PackageId::new(name, PackageFormat::Sam)],
            to_remove,
            file_conflicts,
            classified,
        })
    }

    pub(crate) fn plan_install(
        &self,
        name: &str,
        resolved: &crate::package::resolver::ResolvedGraph,
    ) -> SpmResult<TransactionPlan> {
        for package in &resolved.topological_order {
            if crate::package::environment::references::descriptor_path(&package.name)?.is_file() {
                return Err(SpmError::other(format!("{} belongs to an application environment; a host transaction cannot replace it without explicit migration", package.name)));
            }
        }
        let mut to_remove: Vec<String> = Vec::new();

        let installed_names = db::get_all_installed_package_names(self.conn)?;
        for installed in &installed_names {
            if installed == name {
                to_remove.push(installed.clone());
            }
        }

        for package in &resolved.topological_order {
            if let Some(installed) = db::get_installed_package_by_id(self.conn, package)? {
                if installed.name == name || installed.version != package.version {
                    if matches!(installed.origin, InstallOrigin::Foreign) {
                        return Err(SpmError::other(
                            "Cannot replace a foreign system package through SPM",
                        ));
                    }
                    if !to_remove.contains(&installed.name) {
                        to_remove.push(installed.name);
                    }
                }
            }
        }

        // Detect file conflicts for packages being replaced:
        // files owned by to_remove packages may overlap with other installed packages' files.
        let file_conflicts = if !to_remove.is_empty() {
            let old_files: Vec<String> = db::get_files_by_packages_batch(self.conn, &to_remove)?
                .into_iter()
                .map(|f| f.filepath)
                .collect();
            let file_set: std::collections::HashSet<String> = old_files.into_iter().collect();
            if !file_set.is_empty() {
                conflict::detect_file_conflicts(self.conn, &file_set, &to_remove)?
            } else {
                HashMap::new()
            }
        } else {
            HashMap::new()
        };
        let classified = conflict::classify_conflicts(&file_conflicts);

        let all_packages: Vec<PackageId> = resolved.topological_order.clone();

        Ok(TransactionPlan {
            name: name.to_string(),
            all_packages,
            to_remove,
            file_conflicts,
            classified,
        })
    }

    // ═══════════════════════════════════════════
    // Phase 1: Display + Approve
    // ═══════════════════════════════════════════

    pub(crate) fn display_plan(plan: &TransactionPlan) {
        Self::display_plan_smart(plan, false)
    }

    pub(crate) fn display_plan_smart(plan: &TransactionPlan, smart: bool) {
        use crate::output;

        eprint!("\n  {} ", output::bold("📋 Transaction Plan:"));
        eprintln!(
            "{}",
            output::dim(format!("({} total packages)", plan.all_packages.len()))
        );

        if !plan.to_remove.is_empty() {
            let (critical, shared, minor) = &plan.classified;
            if !critical.is_empty() || !shared.is_empty() || !minor.is_empty() {
                eprintln!("\n    {} Will be REMOVED:", output::red("✖"));

                if !critical.is_empty() {
                    eprintln!(
                        "      {} {} packages (bin/lib conflicts):",
                        output::red("▸"),
                        critical.len()
                    );
                    for c in critical.iter().take(10) {
                        eprintln!(
                            "        {} {} — {}",
                            output::bold("−"),
                            output::bold(&c.package),
                            output::yellow(&c.reason),
                        );
                    }
                    if critical.len() > 10 {
                        eprintln!(
                            "        {} ... and {} more",
                            output::dim("└"),
                            critical.len() - 10
                        );
                    }
                }

                if !shared.is_empty() {
                    eprintln!(
                        "      {} {} packages (shared files):",
                        output::yellow("▸"),
                        shared.len()
                    );
                    for c in shared.iter().take(5) {
                        eprintln!(
                            "        {} {} — {}",
                            output::dim("−"),
                            output::bold(&c.package),
                            c.reason,
                        );
                    }
                    if shared.len() > 5 {
                        eprintln!(
                            "        {} ... and {} more",
                            output::dim("└"),
                            shared.len() - 5
                        );
                    }
                }

                if !minor.is_empty() {
                    eprintln!(
                        "      {} {} packages (minor, auto-resolvable)",
                        output::green("▸"),
                        minor.len()
                    );
                }
            } else {
                for pkg in &plan.to_remove {
                    eprintln!("      {} {}", output::red("−"), output::bold(pkg));
                }
            }
        }

        eprintln!("\n    {} Will be INSTALLED:", output::green("✔"));
        for pkg in &plan.all_packages {
            eprintln!(
                "      {} {} ({:?})",
                output::green("+"),
                output::bold(&pkg.name),
                pkg.format
            );
        }

        let net = plan.all_packages.len() as isize - plan.to_remove.len() as isize;
        eprintln!(
            "\n    {} Net change: {} packages",
            output::cyan("≈"),
            if net >= 0 {
                format!("+{}", net)
            } else {
                format!("{}", net)
            },
        );

        let total_overlaps: usize = plan.file_conflicts.values().map(|v| v.len()).sum();
        if total_overlaps > 0 {
            eprintln!(
                "    {} Total conflicting files: {}",
                output::cyan("≈"),
                total_overlaps
            );
        }

        if smart {
            eprintln!(
                "    {} Library isolation active — .so files kept in store, RPATH auto-configured",
                output::green("🧠")
            );
        }
    }

    pub(crate) fn approve_plan(_plan: &TransactionPlan, yes: bool) -> SpmResult<bool> {
        if yes || !std::io::stdout().is_terminal() {
            return Ok(true);
        }
        print!("  {} Approve this plan? [Y/n]: ", crate::output::green("?"));
        let _ = std::io::stdout().flush();

        let mut input = String::new();
        let _ = std::io::stdin().read_line(&mut input);
        let input = input.trim().to_lowercase();
        Ok(input.is_empty() || input == "y" || input == "yes")
    }

    // ═══════════════════════════════════════════
    // Phase 2: Execute (4-phase atomic)
    // ═══════════════════════════════════════════

    #[cfg(test)]
    pub(crate) fn install_local(
        &self,
        fetched: &mut fetch::FetchedPackage,
        replace: bool,
    ) -> SpmResult<()> {
        let name = fetched.pkg.name.clone();

        if db::is_installed(self.conn, &name) && !replace {
            return Err(SpmError::package_already_installed(&name));
        }

        let mut removed: Vec<String> = Vec::new();
        if replace && db::is_installed(self.conn, &name) {
            removed.push(name.clone());
        }

        let destinations: HashSet<String> =
            fetched.files.iter().map(|f| f.filepath.clone()).collect();
        let overlaps = conflict::detect_file_conflicts(self.conn, &destinations, &removed)?;
        if !overlaps.is_empty() {
            if !replace {
                return Err(SpmError::other(
                    "Local package overlaps installed packages; explicit --replace is required",
                ));
            }
            for owner in overlaps.keys() {
                if !removed.contains(owner) {
                    removed.push(owner.clone());
                }
            }
        }

        // Process obsoletes from SAM v2 manifest
        for obsolete_pkg in &fetched.manifest.obsoletes {
            if db::is_installed(self.conn, obsolete_pkg) && !removed.contains(obsolete_pkg) {
                crate::output::step_info(format!(
                    "Package '{}' obsoletes '{}' — will be removed",
                    name, obsolete_pkg
                ));
                removed.push(obsolete_pkg.clone());
            }
        }

        let dep_hashes: Vec<String> = Vec::new();
        self.preflight_removed_scripts(&removed)?;
        let remove_infos = self.capture_remove_infos(&removed)?;
        self.run_removed_phase(&removed, std::slice::from_ref(fetched), true)?;
        let mut guard = self.fs_deploy_one(fetched, &dep_hashes, false)?;

        // Phase C: Atomic DB commit
        let transaction = self.conn.unchecked_transaction()?;

        let result = (|| -> SpmResult<()> {
            for name in &removed {
                if let Some(pkg) = db::get_installed_package(self.conn, name)? {
                    let pid = PackageId::new(name, pkg.format);
                    db::remove_installed_package_by_id(self.conn, &pid)?;
                }
            }

            let tx_id = db::record_transaction(
                self.conn,
                &Transaction {
                    id: None,
                    action: TransactionAction::Install,
                    timestamp: Utc::now().to_rfc3339(),
                    user: crate::util::fs::whoami(),
                    status: TransactionStatus::Completed,
                    packages: vec![name.clone()],
                    snapshot_id: None,
                },
            )?;

            let files_with_tx: Vec<FileRecord> = fetched
                .files
                .iter()
                .map(|f| {
                    let mut f2 = f.clone();
                    f2.transaction_id = tx_id;
                    f2
                })
                .collect();

            if !files_with_tx.is_empty() {
                db::record_files(self.conn, &files_with_tx)?;
            }
            db::add_installed_package(self.conn, &fetched.pkg)?;
            db::set_install_reason(
                self.conn,
                &PackageId::new(&fetched.pkg.name, fetched.pkg.format.clone()),
                false,
            )?;
            self.run_configuration(&removed, std::slice::from_ref(fetched))?;

            Ok(())
        })();

        match result {
            Ok(()) => {
                crate::package::journal::mark_committed(self.conn, &guard.journal_ids())?;
                transaction.commit()?;
                guard.disarm()?;

                for (name, files, store_hash, install_type, manifest, pkg_format) in &remove_infos {
                    self.cleanup_removed(
                        name,
                        files,
                        store_hash.as_deref(),
                        install_type,
                        manifest.as_ref(),
                        pkg_format,
                    )?;
                }

                let installed_names = vec![fetched.pkg.name.clone()];
                crate::package::hooks::run_kernel_hooks(&installed_names);

                let manifests = vec![&fetched.manifest];
                crate::package::hooks::run_sam_v2_hooks(&manifests)?;

                crate::package::triggers::run_triggers("install", &installed_names)?;
                if !removed.is_empty() {
                    crate::package::triggers::run_triggers("remove", &removed)?;
                }

                crate::output::step_info("Installation complete");
                Ok(())
            }
            Err(e) => {
                transaction.rollback()?;
                if !fetched.scripts.is_empty() {
                    Err(self.script_failure(
                        &fetched.pkg.name,
                        "transaction after maintainer script",
                        e,
                    ))
                } else {
                    Err(e)
                }
            }
        }
    }

    /// Fetch all PubGrub-resolved packages and resolve ELF library deps.
    /// Returns the intermediate state for display and approval before deployment.
    pub(crate) fn fetch_and_resolve_libs(
        &self,
        plan: &TransactionPlan,
        replace: bool,
        smart: bool,
    ) -> SpmResult<InstallState> {
        let repos_list = repos::load_repos()?;
        let mut removed: Vec<String> = plan.to_remove.clone();
        let mut all_file_conflicts: HashMap<String, Vec<String>> = HashMap::new();

        // Collect store hashes of currently installed dependencies (before any removals)
        let dep_hashes: Vec<String> = plan
            .all_packages
            .iter()
            .filter(|p| p.name != plan.name)
            .map(|p| db::get_store_hash(self.conn, &p.name, &p.format))
            .collect::<SpmResult<Vec<_>>>()?
            .into_iter()
            .flatten()
            .collect();

        // ═══════════════════════════════════════
        // Phase A: Fetch & Detect
        // ═══════════════════════════════════════

        let mut fetched_list: Vec<fetch::FetchedPackage> = Vec::new();
        let planned_names: HashSet<String> =
            plan.all_packages.iter().map(|p| p.name.clone()).collect();

        for pid in plan.all_packages.iter() {
            let name = &pid.name;
            let is_main = name == &plan.name;

            if !is_main {
                if let Some(installed) = db::get_installed_package_by_id(self.conn, pid)? {
                    if Self::validate_planned_package(pid, &installed).is_ok() {
                        crate::output::step_info(format!(
                            "Skipping '{}' (planned version already installed)",
                            name
                        ));
                        continue;
                    }
                }
            }

            crate::output::step_info(format!(
                "{} '{}' ({:?})...",
                if is_main {
                    "Fetching"
                } else {
                    "Fetching dependency"
                },
                name,
                pid.format,
            ));

            let matching_source = match pid.format {
                PackageFormat::Deb => RepoSource::Deb,
                PackageFormat::Rpm => RepoSource::Rpm,
                PackageFormat::Sam => RepoSource::Native,
            };

            let fetched = self.fetch_single(pid, &matching_source, &repos_list, replace)?;

            // Process obsoletes from SAM v2 manifest
            for obsolete_pkg in &fetched.manifest.obsoletes {
                if db::is_installed(self.conn, obsolete_pkg) && !removed.contains(obsolete_pkg) {
                    crate::output::step_info(format!(
                        "Package '{}' obsoletes '{}' — will be removed",
                        name, obsolete_pkg
                    ));
                    removed.push(obsolete_pkg.clone());
                }
            }

            // Detect file-level conflicts after extraction
            let new_files: HashSet<String> = fetched
                .files
                .iter()
                .filter(|f| matches!(f.action, FileAction::Created))
                .map(|f| f.filepath.clone())
                .collect();

            let file_conflicts = if !new_files.is_empty() {
                conflict::detect_file_conflicts(self.conn, &new_files, &removed)?
            } else {
                HashMap::new()
            };

            if !file_conflicts.is_empty() {
                if replace {
                    for (pkg, files) in &file_conflicts {
                        if !removed.contains(pkg) {
                            crate::output::step_info(format!(
                                "Auto-removing conflicting '{}' ({} overlapping files)",
                                pkg,
                                files.len(),
                            ));
                            removed.push(pkg.clone());
                            all_file_conflicts
                                .entry(pkg.clone())
                                .or_default()
                                .extend(files.clone());
                        }
                    }
                } else {
                    let names: Vec<&str> = file_conflicts.keys().map(|s| s.as_str()).collect();
                    return Err(SpmError::other(format!(
                        "File conflicts detected with: {}. Use --replace to force install.",
                        names.join(", "),
                    )));
                }
            }

            fetched_list.push(fetched);
        }

        // ═══════════════════════════════════════
        // Phase A2: Resolve ELF library dependencies
        // ═══════════════════════════════════════

        let library_fetches = self.resolve_elf_library_deps(
            &fetched_list,
            &planned_names,
            &repos_list,
            replace,
            smart,
        )?;

        let mut state = InstallState {
            fetched_list,
            library_fetches,
            dep_hashes,
            removed,
            all_file_conflicts,
        };
        self.validate_state_ownership(&mut state, replace)?;
        Ok(state)
    }

    pub(crate) fn fetch_local_plan(
        &self,
        plan: &TransactionPlan,
        local: fetch::FetchedPackage,
        replace: bool,
    ) -> SpmResult<InstallState> {
        let dependency_plan = TransactionPlan {
            name: plan.name.clone(),
            all_packages: plan
                .all_packages
                .iter()
                .filter(|package| package.name != plan.name)
                .cloned()
                .collect(),
            to_remove: plan.to_remove.clone(),
            file_conflicts: plan.file_conflicts.clone(),
            classified: conflict::classify_conflicts(&plan.file_conflicts),
        };
        let mut state = self.fetch_and_resolve_libs(&dependency_plan, replace, false)?;
        let planned: HashSet<String> = plan
            .all_packages
            .iter()
            .map(|package| package.name.clone())
            .chain(state.library_fetches.iter().map(|(name, _)| name.clone()))
            .collect();
        let libraries = self.resolve_elf_library_deps(
            std::slice::from_ref(&local),
            &planned,
            &repos::load_repos()?,
            replace,
            false,
        )?;
        state.library_fetches.extend(libraries);
        state.fetched_list.push(local);
        self.validate_state_ownership(&mut state, replace)?;
        Ok(state)
    }

    fn validate_state_ownership(&self, state: &mut InstallState, replace: bool) -> SpmResult<()> {
        for package in state
            .fetched_list
            .iter()
            .chain(state.library_fetches.iter().map(|(_, package)| package))
        {
            if let Some(previous) = db::get_installed_package_by_id(
                self.conn,
                &PackageId::new(&package.pkg.name, package.pkg.format.clone()),
            )? {
                if matches!(previous.origin, InstallOrigin::Foreign) {
                    return Err(SpmError::other(
                        "Cannot replace an imported foreign package",
                    ));
                }
                if !state.removed.contains(&previous.name) {
                    state.removed.push(previous.name);
                }
            }
        }
        let paths: HashSet<String> = state
            .fetched_list
            .iter()
            .chain(state.library_fetches.iter().map(|(_, package)| package))
            .flat_map(|package| package.files.iter().map(|record| record.filepath.clone()))
            .collect();
        let conflicts = conflict::detect_file_conflicts(self.conn, &paths, &state.removed)?;
        if !conflicts.is_empty() && !replace {
            return Err(SpmError::other(
                "Complete dependency batch overlaps other installed packages; explicit --replace is required",
            ));
        }
        for (owner, files) in conflicts {
            if let Some(package) = db::get_installed_package(self.conn, &owner)? {
                if matches!(package.origin, InstallOrigin::Foreign) {
                    return Err(SpmError::other(
                        "Dependency batch cannot replace foreign system files",
                    ));
                }
            }
            if !state.removed.contains(&owner) {
                state.removed.push(owner.clone());
            }
            state
                .all_file_conflicts
                .entry(owner)
                .or_default()
                .extend(files);
        }
        Ok(())
    }

    /// Deploy fetched packages and commit to DB atomically.
    /// Called inside a write lock, after user approval.
    pub(crate) fn deploy_and_commit(
        &self,
        plan: TransactionPlan,
        mut state: InstallState,
        smart: bool,
    ) -> SpmResult<()> {
        // Revalidate after approval and before any filesystem mutation.
        for fetched in &state.fetched_list {
            let expected = plan
                .all_packages
                .iter()
                .find(|package| {
                    package.name == fetched.pkg.name && package.format == fetched.pkg.format
                })
                .ok_or_else(|| {
                    SpmError::resolution_failed("Fetched package is absent from approved plan")
                })?;
            Self::validate_planned_package(expected, &fetched.pkg)?;
        }

        self.preflight_batch(&plan, &state)?;
        self.preflight_removed_scripts(&state.removed)?;

        // Stage the complete immutable closure before publishing any FHS link.
        // An unused verified store object is safe to retain for later GC.
        let mut all_dep_hashes = state.dep_hashes;
        for fetched in state
            .fetched_list
            .iter_mut()
            .chain(state.library_fetches.iter_mut().map(|(_, fetched)| fetched))
        {
            let data = Path::new(&fetched.extracted_dir);
            if data.is_dir() {
                let hash = hash::hash_dir(data)?;
                store::copy_to_store_with_origin(
                    data,
                    &hash,
                    store::origin_from_format(&fetched.pkg.format),
                )?;
                fetched.pkg.store_hash = Some(hash.clone());
                all_dep_hashes.push(hash);
            }
        }
        all_dep_hashes.sort();
        all_dep_hashes.dedup();

        // ═══════════════════════════════════════
        // Phase B: FS Deploy (with RollbackGuard)
        // ═══════════════════════════════════════

        for package in state
            .fetched_list
            .iter()
            .chain(state.library_fetches.iter().map(|(_, package)| package))
        {
            crate::package::compatibility::host::preflight(package)?;
        }
        let remove_infos = self.capture_remove_infos(&state.removed)?;
        self.run_removed_phase(&state.removed, &state.fetched_list, true)?;
        for package in state
            .fetched_list
            .iter()
            .chain(state.library_fetches.iter().map(|(_, package)| package))
        {
            self.run_preinst(package)?;
        }
        let mut guards: Vec<RollbackGuard> = Vec::new();
        let mut retired = RollbackGuard::new();
        let mut retired_journal = crate::package::journal::FsJournal::begin(&self.repair_base)?;
        let replacement_paths: HashSet<String> = state
            .fetched_list
            .iter()
            .chain(state.library_fetches.iter().map(|(_, package)| package))
            .flat_map(|package| package.files.iter().map(|record| record.filepath.clone()))
            .collect();
        for (_, records, old_hash, _, _, old_format) in &remove_infos {
            let Some(old_hash) = old_hash else {
                continue;
            };
            let old_root = store::store_package_dir_for_origin(
                old_hash,
                store::origin_from_format(old_format),
            );
            for record in records {
                if record.action == FileAction::Deleted
                    || replacement_paths.contains(&record.filepath)
                {
                    continue;
                }
                let path = Path::new(&record.filepath);
                let relative = path
                    .strip_prefix("/")
                    .map_err(|_| SpmError::other("Invalid old package filepath"))?;
                store::sanitize_relative(relative)?;
                capture_retired_link(
                    &mut retired_journal,
                    path,
                    &old_root.join(relative),
                    &record.hash,
                )?;
            }
        }
        retired.extra_journals.push(retired_journal);
        guards.push(retired);
        for fetched in &mut state.fetched_list {
            guards.push(self.deploy_after_preinst(fetched, &all_dep_hashes, smart)?);
        }
        for (_lib_name, lib_fetched) in &mut state.library_fetches {
            guards.push(self.deploy_after_preinst(lib_fetched, &all_dep_hashes, smart)?);
        }

        // Add library packages to the plan and fetched_list for atomic commit
        let mut extended_fetched_list = state.fetched_list;
        let mut extended_all_packages = plan.all_packages.clone();
        for (lib_name, lib_fetched) in &state.library_fetches {
            let mut lib_pid = PackageId::new_v(
                lib_name,
                lib_fetched.pkg.format.clone(),
                &lib_fetched.pkg.version,
            );
            lib_pid.source_repo = lib_fetched.pkg.source_repo.clone();
            if !extended_all_packages.iter().any(|p| p.name == lib_pid.name) {
                extended_all_packages.push(lib_pid);
            }
            extended_fetched_list.push(lib_fetched.clone());
        }

        let extended_plan = TransactionPlan {
            all_packages: extended_all_packages,
            ..plan
        };

        // ═══════════════════════════════════════
        // Phase C: DB Atomic Commit
        // ═══════════════════════════════════════

        let db_result = self.atomic_commit(
            &extended_plan,
            &mut extended_fetched_list,
            &state.removed,
            &state.all_file_conflicts,
            &guards
                .iter()
                .flat_map(RollbackGuard::journal_ids)
                .collect::<Vec<_>>(),
        );

        match db_result {
            Ok(()) => {
                // ═══════════════════════════════
                // Phase D: Finalize
                // ═══════════════════════════════
                for g in &mut guards {
                    g.preserve_committed();
                }
                for g in &mut guards {
                    g.disarm()?;
                }

                if !state.removed.is_empty() {
                    crate::output::step_info(format!(
                        "Cleaning up {} removed packages...",
                        state.removed.len()
                    ));
                }
                for (name, files, store_hash, install_type, manifest, format) in &remove_infos {
                    self.cleanup_removed(
                        name,
                        files,
                        store_hash.as_deref(),
                        install_type,
                        manifest.as_ref(),
                        format,
                    )?;
                }

                let all_files: Vec<String> = extended_fetched_list
                    .iter()
                    .flat_map(|f| f.files.iter().map(|fr| fr.filepath.clone()))
                    .collect();
                crate::package::hooks::run_install_hooks(&all_files);

                let installed_names: Vec<String> = extended_fetched_list
                    .iter()
                    .map(|f| f.pkg.name.clone())
                    .collect();
                crate::package::hooks::run_kernel_hooks(&installed_names);

                let manifests: Vec<&crate::types::Manifest> =
                    extended_fetched_list.iter().map(|f| &f.manifest).collect();
                crate::package::hooks::run_sam_v2_hooks(&manifests)?;

                // Run triggers matching newly installed packages
                crate::package::triggers::run_triggers("install", &installed_names)?;
                if !state.removed.is_empty() {
                    crate::package::triggers::run_triggers("remove", &state.removed)?;
                }

                crate::output::step_info("Installation complete");
                Ok(())
            }
            Err(e) => Err(e),
        }
    }

    fn preflight_batch(&self, plan: &TransactionPlan, state: &InstallState) -> SpmResult<()> {
        crate::package::compatibility::preflight_saved_triggers()?;
        let all: Vec<&fetch::FetchedPackage> = state
            .fetched_list
            .iter()
            .chain(state.library_fetches.iter().map(|(_, package)| package))
            .collect();
        let mut identities = HashMap::new();
        let mut destinations: HashMap<PathBuf, (String, bool)> = HashMap::new();
        for package in &all {
            crate::package::compatibility::host::preflight(package)?;
            crate::package::compatibility::preflight_manifest(
                &package.pkg.name,
                &package.manifest,
            )?;
            let id = PackageId {
                candidate: None,
                name: package.pkg.name.clone(),
                format: package.pkg.format.clone(),
                version: package.pkg.version.clone(),
                source_repo: package.pkg.source_repo.clone(),
            };
            if identities.insert(id.name.clone(), id).is_some() {
                return Err(SpmError::resolution_failed(
                    "Batch contains duplicate or incompatible package identities",
                ));
            }
            let base = Path::new(&package.extracted_dir);
            if !base.exists() {
                continue;
            }
            for entry in walkdir::WalkDir::new(base).min_depth(1) {
                let entry = entry?;
                let relative = entry
                    .path()
                    .strip_prefix(base)
                    .map_err(|_| SpmError::other("Invalid extracted package path"))?;
                store::sanitize_relative(relative)?;
                let target = Path::new("/").join(relative);
                let is_dir = entry.file_type().is_dir();
                if let Some((owner, previous_dir)) = destinations.get(&target) {
                    if !is_dir || !previous_dir {
                        return Err(SpmError::other(format!(
                            "Batch path overlap at {} between {owner} and {}",
                            target.display(),
                            package.pkg.name
                        )));
                    }
                } else {
                    destinations.insert(target, (package.pkg.name.clone(), is_dir));
                }
            }
        }
        for package in &all {
            for record in &package.files {
                if record.action == FileAction::Deleted {
                    continue;
                }
                let target = Path::new(&record.filepath);
                if !target.is_absolute() {
                    return Err(SpmError::other(
                        "Recorded package filepath must be absolute",
                    ));
                }
                store::sanitize_relative(
                    target
                        .strip_prefix("/")
                        .map_err(|_| SpmError::other("Invalid recorded package path"))?,
                )?;
                if let Some((owner, is_dir)) = destinations.get(target) {
                    if owner != &package.pkg.name || *is_dir {
                        return Err(SpmError::other(
                            "Recorded package paths overlap another package or directory",
                        ));
                    }
                } else {
                    destinations.insert(target.to_path_buf(), (package.pkg.name.clone(), false));
                }
            }
        }
        for expected in &plan.all_packages {
            if let Some(actual) = identities.get(&expected.name) {
                if actual.format != expected.format
                    || actual.version != expected.version
                    || expected
                        .source_repo
                        .as_ref()
                        .is_some_and(|repo| actual.source_repo.as_ref() != Some(repo))
                {
                    return Err(SpmError::resolution_failed(
                        "Batch does not preserve exact approved package identity",
                    ));
                }
            } else {
                let installed =
                    db::get_installed_package_by_id(self.conn, expected)?.ok_or_else(|| {
                        SpmError::resolution_failed(
                            "Approved package is neither fetched nor installed",
                        )
                    })?;
                Self::validate_planned_package(expected, &installed)?;
            }
        }
        let index = SonameIndex::load()?;
        for (_, library) in &state.library_fetches {
            let expected = identities
                .get(&library.pkg.name)
                .ok_or_else(|| SpmError::resolution_failed("Missing ELF package identity"))?;
            let providers = index.get_providers(&expected.name).ok_or_else(|| {
                SpmError::resolution_failed("ELF provider disappeared from metadata")
            })?;
            if !providers.iter().any(|provider| {
                provider.pkg == expected.name
                    && provider.version == expected.version
                    && expected.source_repo.as_ref() == Some(&provider.repo)
                    && matches!(
                        (&expected.format, &provider.source),
                        (PackageFormat::Deb, RepoSource::Deb)
                            | (PackageFormat::Rpm, RepoSource::Rpm)
                            | (PackageFormat::Sam, RepoSource::Native)
                    )
            }) {
                return Err(SpmError::resolution_failed(
                    "ELF package differs from exact cached provider",
                ));
            }
            let mut resolver = crate::package::resolver::Resolver::new()?;
            resolver.index = index.clone();
            resolver.config.enable_cache = false;
            let closure = resolver.resolve(expected)?;
            for dependency in closure.topological_order {
                if let Some(actual) = identities.get(&dependency.name) {
                    if actual != &dependency {
                        return Err(SpmError::resolution_failed(
                            "ELF dependency closure conflicts with approved package versions or repositories",
                        ));
                    }
                } else {
                    let installed = db::get_installed_package_by_id(self.conn, &dependency)?
                        .ok_or_else(|| {
                            SpmError::resolution_failed(
                                "ELF dependency closure has an unfetched package",
                            )
                        })?;
                    Self::validate_planned_package(&dependency, &installed)?;
                }
            }
        }
        for name in &state.removed {
            if let Some(package) = db::get_installed_package(self.conn, name)? {
                if matches!(package.origin, InstallOrigin::Foreign) {
                    return Err(SpmError::other(
                        "Batch cannot remove foreign system packages",
                    ));
                }
            }
        }
        Ok(())
    }

    /// Resolve ELF NEEDED library dependencies for fetched packages.
    /// For each fetched package, scan its ELF NEEDED libraries, look up providers
    /// in the SonameIndex, filter out core system packages and already-installed libs,
    /// and fetch any needed library packages.
    fn resolve_elf_library_deps(
        &self,
        fetched_list: &[fetch::FetchedPackage],
        planned_names: &HashSet<String>,
        repos_list: &[(String, RepoConfig)],
        replace: bool,
        smart: bool,
    ) -> SpmResult<Vec<(String, fetch::FetchedPackage)>> {
        let mut library_fetches = Vec::new();
        let mut seen = planned_names.clone();
        let index = SonameIndex::load()?;
        let mut pending = fetched_list.to_vec();
        let mut cursor = 0;
        while cursor < pending.len() {
            let fetched = pending[cursor].clone();
            cursor += 1;
            let mut missing =
                fetch::elf_scan::missing_elf_needed(&fetched.extracted_dir, &fetched.elf_needed)?;
            if !smart {
                missing = crate::package::policy::filter_system_libraries(&missing);
            }
            for soname in missing {
                if crate::package::policy::is_core_soname(&soname) {
                    continue;
                }
                let provider = index
                    .get_providers(&soname)
                    .and_then(|providers| {
                        providers
                            .iter()
                            .filter(|provider| {
                                repos_list.iter().any(|(name, config)| {
                                    name == &provider.repo && config.source == provider.source
                                })
                            })
                            .min_by(|left, right| {
                                left.priority
                                    .cmp(&right.priority)
                                    .then_with(|| Version::compare(&right.version, &left.version))
                            })
                    })
                    .ok_or_else(|| {
                        SpmError::resolution_failed(format!(
                            "No configured provider for {soname} required by {}",
                            fetched.pkg.name
                        ))
                    })?;
                if crate::package::policy::is_core_package(&provider.pkg) {
                    continue;
                }
                if seen.contains(&provider.pkg) {
                    continue;
                }
                let mut expected = PackageId::new_v(
                    &provider.pkg,
                    match provider.source {
                        RepoSource::Deb => PackageFormat::Deb,
                        RepoSource::Rpm => PackageFormat::Rpm,
                        RepoSource::Native => PackageFormat::Sam,
                    },
                    &provider.version,
                );
                expected.source_repo = Some(provider.repo.clone());
                expected.candidate = index
                    .candidates
                    .iter()
                    .find(|candidate| candidate.matches(&expected))
                    .cloned();
                let mut resolver = crate::package::resolver::Resolver::new()?;
                resolver.index = index.clone();
                resolver.config.enable_cache = false;
                let closure = resolver.resolve(&expected)?;
                if !closure.unresolved.is_empty()
                    || !closure.metadata_conflicts.is_empty()
                    || !closure
                        .topological_order
                        .iter()
                        .any(|package| package == &expected)
                {
                    return Err(SpmError::resolution_failed(
                        "ELF provider dependency closure does not preserve selected exact provider",
                    ));
                }
                for dependency in closure.topological_order {
                    if !seen.insert(dependency.name.clone()) {
                        continue;
                    }
                    if let Some(installed) =
                        db::get_installed_package_by_id(self.conn, &dependency)?
                    {
                        if Self::validate_planned_package(&dependency, &installed).is_ok() {
                            continue;
                        }
                        if matches!(installed.origin, InstallOrigin::Foreign) {
                            return Err(SpmError::other(
                                "Cannot replace a foreign native dependency",
                            ));
                        }
                    }
                    if crate::package::policy::is_core_package(&dependency.name) {
                        return Err(SpmError::resolution_failed(
                            "Core dependency must be supplied by the native system package manager",
                        ));
                    }
                    let source = match dependency.format {
                        PackageFormat::Deb => RepoSource::Deb,
                        PackageFormat::Rpm => RepoSource::Rpm,
                        PackageFormat::Sam => RepoSource::Native,
                    };
                    let package = self.fetch_single(&dependency, &source, repos_list, replace)?;
                    pending.push(package.clone());
                    library_fetches.push((dependency.name.clone(), package));
                }
            }
        }
        Ok(library_fetches)
    }

    // ═══════════════════════════════════════════
    // Phase A helpers
    // ═══════════════════════════════════════════

    fn validate_planned_package(expected: &PackageId, actual: &InstalledPackage) -> SpmResult<()> {
        if expected
            .source_repo
            .as_ref()
            .is_some_and(|repo| actual.source_repo.as_ref() != Some(repo))
        {
            return Err(SpmError::resolution_failed(
                "Fetched package repository differs from approved plan",
            ));
        }
        if expected.version.is_empty()
            || expected.name != actual.name
            || expected.format != actual.format
            || expected.version != actual.version
        {
            return Err(SpmError::resolution_failed(format!(
                "Package differs from plan: expected {} {} ({:?}), received {} {} ({:?})",
                expected.name,
                expected.version,
                expected.format,
                actual.name,
                actual.version,
                actual.format
            )));
        }
        Ok(())
    }

    fn fetch_single(
        &self,
        expected: &PackageId,
        matching_source: &RepoSource,
        repos_list: &[(String, RepoConfig)],
        replace: bool,
    ) -> SpmResult<fetch::FetchedPackage> {
        let mut errors = Vec::new();
        for (name, config) in repos_list {
            if config.source != *matching_source
                || expected
                    .source_repo
                    .as_ref()
                    .is_some_and(|repo| repo != name)
            {
                continue;
            }
            match fetch::fetch_planned_and_extract(expected, name, config, replace, self.conn) {
                Ok(fetched) => match Self::validate_planned_package(expected, &fetched.pkg) {
                    Ok(()) => return Ok(fetched),
                    Err(error) => errors.push(format!("{name}: {error}")),
                },
                Err(error) => errors.push(format!("{name}: {error}")),
            }
        }
        Err(SpmError::resolution_failed(format!(
            "Cannot fetch planned package '{}' version '{}': {}",
            expected.name,
            expected.version,
            errors.join("; ")
        )))
    }

    // Phase B: FS deploy (guarded)
    #[cfg(test)]
    fn fs_deploy_one(
        &self,
        fetched: &mut fetch::FetchedPackage,
        dep_store_hashes: &[String],
        smart: bool,
    ) -> SpmResult<RollbackGuard> {
        self.run_preinst(fetched)?;
        self.deploy_after_preinst(fetched, dep_store_hashes, smart)
    }

    fn deploy_after_preinst(
        &self,
        fetched: &mut fetch::FetchedPackage,
        dep_store_hashes: &[String],
        smart: bool,
    ) -> SpmResult<RollbackGuard> {
        self.fs_deploy_prechecked(fetched, dep_store_hashes, smart)
            .map_err(|error| {
                if fetched.scripts.preinst.is_some() {
                    self.script_failure(&fetched.pkg.name, "deployment after preinst", error)
                } else {
                    error
                }
            })
    }

    fn fs_deploy_prechecked(
        &self,
        fetched: &mut fetch::FetchedPackage,
        dep_store_hashes: &[String],
        smart: bool,
    ) -> SpmResult<RollbackGuard> {
        let name = fetched.pkg.name.clone();
        let mut guard = RollbackGuard::new();
        if self.preserve_root_reason {
            let old_files = db::get_files_by_package_id(
                self.conn,
                &PackageId::new(&fetched.pkg.name, fetched.pkg.format.clone()),
            )?;
            if !old_files.is_empty() && !fetched.manifest.conffiles.is_empty() {
                let mut journal = crate::package::journal::FsJournal::begin(&self.repair_base)?;
                backup_conffiles_for_upgrade(
                    &old_files,
                    &fetched.manifest,
                    &fetched.extracted_dir,
                    &mut journal,
                )?;
                guard.extra_journals.push(journal);
            }
        }
        let data_dir = Path::new(&fetched.extracted_dir);
        let origin = store::origin_from_format(&fetched.pkg.format);

        if data_dir.exists() {
            let pkg_hash = hash::hash_dir(data_dir)?;
            let already_stored = store::store_package_dir_for_origin(&pkg_hash, origin).exists();
            let store_path = store::copy_to_store_with_origin(data_dir, &pkg_hash, origin)?;
            if !already_stored {
                guard.set_store_hash(pkg_hash.clone());
                guard.set_store_origin(origin.to_string());
            }

            let dep_store_dirs: Vec<PathBuf> = dep_store_hashes
                .iter()
                .flat_map(|h| {
                    ["deb", "rpm", "sam"]
                        .into_iter()
                        .map(move |origin| store::store_package_dir_for_origin(h, origin))
                })
                .filter(|d| d.exists())
                .collect();
            let wrappers = crate::package::runtime::prepare_wrappers(&store_path, &dep_store_dirs)?;
            let symlinks =
                store::create_fhs_symlinks_with_wrappers(&store_path, smart, &wrappers, self.conn)?;
            guard.set_symlinks(symlinks);

            fetched.pkg.store_hash = Some(pkg_hash);
        }

        let script_path = crate::config::paths::scripts_dir().join(&name);
        let trigger_path = crate::config::paths::triggers_dir().join(&name);
        if !fetched.scripts.is_empty()
            || !fetched.manifest.triggers.is_empty()
            || script_path.exists()
            || trigger_path.exists()
        {
            let mut journal = crate::package::journal::FsJournal::begin(&self.repair_base)?;
            journal.capture_path(&script_path)?;
            journal.capture_path(&trigger_path)?;
            guard.metadata_journal = Some(journal);
            if !fetched.scripts.is_empty() {
                scripts::save_scripts(&name, &fetched.scripts)?;
                guard
                    .metadata_journal
                    .as_mut()
                    .expect("metadata journal present")
                    .record_created(&script_path)?;
            }
            if !fetched.manifest.triggers.is_empty() {
                crate::package::triggers::store_triggers(
                    &name,
                    &fetched.manifest,
                    &fetched.extracted_dir,
                )?;
                guard
                    .metadata_journal
                    .as_mut()
                    .expect("metadata journal present")
                    .record_created(&trigger_path)?;
            }
        }

        let _ = fs::remove_dir_all(&fetched.extracted_dir);

        Ok(guard)
    }

    fn script_failure(&self, package: &str, phase: &str, error: SpmError) -> SpmError {
        let message = format!(
            "{phase} failed for {package}: {error}; script side effects may require manual repair"
        );
        if let Err(marker_error) =
            crate::package::journal::mark_repair_required(&self.repair_base, &message)
        {
            return SpmError::other(format!(
                "{message}; could not persist repair marker: {marker_error}"
            ));
        }
        SpmError::other(message)
    }

    fn run_preinst(&self, fetched: &fetch::FetchedPackage) -> SpmResult<()> {
        if fetched.host_scripts.is_some() {
            if crate::package::compatibility::host::run(fetched, "preinst").map_err(|error| {
                self.script_failure(&fetched.pkg.name, "explicit host preinst", error)
            })? {
                return Ok(());
            }
        } else {
            scripts::ensure_engine_independent(&fetched.scripts)?;
        }
        if let Some(script) = &fetched.scripts.preinst {
            let previous = db::get_installed_package_by_id(
                self.conn,
                &PackageId::new(&fetched.pkg.name, fetched.pkg.format.clone()),
            )?;
            (self.script_runner)(
                script,
                if previous.is_some() {
                    "upgrade"
                } else {
                    "install"
                },
            )
            .map_err(|error| self.script_failure(&fetched.pkg.name, "preinst", error))?;
        }
        Ok(())
    }

    fn run_postinst(&self, fetched: &fetch::FetchedPackage) -> SpmResult<()> {
        if fetched.host_scripts.is_some()
            && crate::package::compatibility::host::run(fetched, "postinst").map_err(|error| {
                self.script_failure(&fetched.pkg.name, "explicit host postinst", error)
            })?
        {
            return Ok(());
        }
        if let Some(script) = &fetched.scripts.postinst {
            (self.script_runner)(script, "configure")
                .map_err(|error| self.script_failure(&fetched.pkg.name, "postinst", error))?;
        }
        Ok(())
    }

    fn run_configuration(
        &self,
        removed: &[String],
        replacements: &[fetch::FetchedPackage],
    ) -> SpmResult<()> {
        // Debian upgrades run the OLD postrm after unpack and BEFORE the NEW configure.
        self.run_removed_phase(removed, replacements, false)?;
        for fetched in replacements {
            self.run_postinst(fetched)?;
        }
        Ok(())
    }

    fn preflight_removed_scripts(&self, names: &[String]) -> SpmResult<()> {
        for name in names {
            let loaded = scripts::load_scripts(name)?;
            scripts::ensure_engine_independent(&loaded)?;
            let format = db::get_installed_package(self.conn, name)?.map(|p| p.format);
            self.removed_scripts
                .borrow_mut()
                .insert(name.clone(), (loaded, format));
        }
        Ok(())
    }

    fn run_removed_phase(
        &self,
        removed: &[String],
        replacements: &[fetch::FetchedPackage],
        before: bool,
    ) -> SpmResult<()> {
        for name in removed {
            let cached = self.removed_scripts.borrow().get(name).cloned();
            let (data, format) = match cached {
                Some(value) => value,
                None => (scripts::load_scripts(name)?, None),
            };
            let replacement = replacements.iter().find(|r| r.pkg.name == *name);
            let phase = if replacement.is_some_and(|r| format.as_ref() == Some(&r.pkg.format)) {
                "upgrade"
            } else {
                "remove"
            };
            let script = if before { data.prerm } else { data.postrm };
            if let Some(script) = script {
                (self.script_runner)(&script, phase).map_err(|error| {
                    self.script_failure(name, if before { "prerm" } else { "postrm" }, error)
                })?;
            }
        }
        Ok(())
    }

    // ═══════════════════════════════════════════
    // Capture remove info (read from DB, before deletion)
    // ═══════════════════════════════════════════

    #[allow(clippy::type_complexity)]
    fn capture_remove_infos(
        &self,
        removed: &[String],
    ) -> SpmResult<
        Vec<(
            String,
            Vec<FileRecord>,
            Option<String>,
            InstallType,
            Option<Manifest>,
            PackageFormat,
        )>,
    > {
        let pkgs = db::get_installed_packages_batch(self.conn, removed)?;
        let pkg_map: std::collections::HashMap<
            &str,
            (Option<String>, InstallType, Option<Manifest>, PackageFormat),
        > = pkgs
            .iter()
            .map(|(name, pkg)| {
                let manifest = pkg
                    .manifest
                    .as_ref()
                    .and_then(|m| serde_json::from_str(m).ok());
                (
                    name.as_str(),
                    (
                        pkg.store_hash.clone(),
                        pkg.install_type.clone(),
                        manifest,
                        pkg.format.clone(),
                    ),
                )
            })
            .collect();
        let all_files = db::get_files_by_packages_batch(self.conn, removed)?;
        Ok(removed
            .iter()
            .filter_map(|name| {
                let (store_hash, install_type, manifest, format) =
                    pkg_map.get(name.as_str()).cloned()?;
                let files: Vec<FileRecord> = all_files
                    .iter()
                    .filter(|f| f.package == *name)
                    .cloned()
                    .collect();
                Some((
                    name.clone(),
                    files,
                    store_hash,
                    install_type,
                    manifest,
                    format,
                ))
            })
            .collect())
    }

    // ═══════════════════════════════════════════
    // Phase C: Atomic DB commit
    // ═══════════════════════════════════════════

    fn atomic_commit(
        &self,
        plan: &TransactionPlan,
        fetched_list: &mut [fetch::FetchedPackage],
        removed: &[String],
        all_file_conflicts: &HashMap<String, Vec<String>>,
        journal_ids: &[String],
    ) -> SpmResult<()> {
        let transaction = self.conn.unchecked_transaction()?;

        let result = self.commit_inner(plan, fetched_list, removed, all_file_conflicts);

        match result {
            Ok(()) => {
                crate::package::journal::mark_committed(self.conn, journal_ids)?;
                transaction.commit()?;
                Ok(())
            }
            Err(e) => {
                transaction.rollback()?;
                if let Some(package) = fetched_list
                    .iter()
                    .find(|package| !package.scripts.is_empty())
                {
                    Err(self.script_failure(
                        &package.pkg.name,
                        "transaction after maintainer script",
                        e,
                    ))
                } else {
                    Err(e)
                }
            }
        }
    }

    fn commit_inner(
        &self,
        plan: &TransactionPlan,
        fetched_list: &mut [fetch::FetchedPackage],
        removed: &[String],
        all_file_conflicts: &HashMap<String, Vec<String>>,
    ) -> SpmResult<()> {
        // Record ONE transaction for the entire batch
        let all_pkg_names: Vec<String> = plan.all_packages.iter().map(|p| p.name.clone()).collect();
        let batch_tx_id = db::record_transaction(
            self.conn,
            &Transaction {
                id: None,
                action: TransactionAction::Install,
                timestamp: Utc::now().to_rfc3339(),
                user: crate::util::fs::whoami(),
                status: TransactionStatus::Completed,
                packages: all_pkg_names,
                snapshot_id: None,
            },
        )?;

        // Remove conflicting packages from DB (ALL in this one SQLite TX)
        for name in removed {
            if let Some(pkg) = db::get_installed_package(self.conn, name)? {
                let pid = PackageId::new(name, pkg.format);
                db::remove_installed_package_by_id(self.conn, &pid)?;
            }
        }

        // Record each new package in DB
        for fetched in fetched_list.iter() {
            let files_with_tx: Vec<FileRecord> = fetched
                .files
                .iter()
                .map(|f| {
                    let mut f2 = f.clone();
                    f2.transaction_id = batch_tx_id;
                    f2
                })
                .collect();

            if !files_with_tx.is_empty() {
                db::record_files(self.conn, &files_with_tx)?;
            }
            db::add_installed_package(self.conn, &fetched.pkg)?;
            if !self.preserve_root_reason || fetched.pkg.name != plan.name {
                db::set_install_reason(
                    self.conn,
                    &PackageId::new(&fetched.pkg.name, fetched.pkg.format.clone()),
                    fetched.pkg.name != plan.name,
                )?;
            }
        }

        self.run_configuration(removed, fetched_list)?;

        // Record conflict_log for file-level conflicts
        if !all_file_conflicts.is_empty() {
            conflict::record_conflicts_batch(
                self.conn,
                batch_tx_id,
                all_file_conflicts,
                &plan.name,
            )?;
        }

        Ok(())
    }

    // ═══════════════════════════════════════════
    // Phase D: FS cleanup after DB commit
    // ═══════════════════════════════════════════

    fn cleanup_removed(
        &self,
        name: &str,
        _file_records: &[FileRecord],
        store_hash: Option<&str>,
        install_type: &InstallType,
        manifest: Option<&Manifest>,
        format: &PackageFormat,
    ) -> SpmResult<()> {
        // Replacement metadata and scripts belong to the newly installed version.
        if db::is_installed(self.conn, name) {
            return Ok(());
        }
        // Don't delete files by path — they may now belong to the replacement package.
        // Only clean up the old store by hash (which is unique per package version).
        if let Some(hash) = store_hash {
            let origin = store::origin_from_format(format);
            let _ = store::gc_store_with_origin(self.conn, hash, origin);
        }

        if matches!(install_type, InstallType::Sandbox) {
            let sandbox_dir = crate::config::paths::sandbox_dir(name);
            if sandbox_dir.exists() {
                let _ = fs::remove_dir_all(&sandbox_dir);
            }
        }

        // SAM v2 cleanup: disable systemd units, remove sysusers/tmpfiles confs
        if let Some(m) = manifest {
            crate::package::hooks::remove_sam_v2_hooks(m)?;
        }

        let _ = crate::package::scripts::remove_scripts(name);

        Ok(())
    }
}

use crate::db::conflict::ConflictSummary;

fn capture_retired_link(
    journal: &mut crate::package::journal::FsJournal,
    path: &Path,
    expected: &Path,
    expected_hash: &str,
) -> SpmResult<bool> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(error.into()),
    };
    if !metadata.is_symlink() || expected_hash.is_empty() {
        return Ok(false);
    }
    let target = fs::read_link(path)?;
    let original =
        crate::package::runtime::managed_wrapper_target(&target)?.unwrap_or_else(|| target.clone());
    if original != expected {
        return Ok(false);
    }
    let source_metadata = match fs::symlink_metadata(expected) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(error.into()),
    };
    let actual_hash = if source_metadata.is_symlink() {
        hash::hash_bytes(fs::read_link(expected)?.as_os_str().as_encoded_bytes())
    } else if source_metadata.is_file() {
        hash::hash_file(
            expected
                .to_str()
                .ok_or_else(|| SpmError::other("Non-UTF8 store file"))?,
        )?
    } else {
        return Ok(false);
    };
    if actual_hash != expected_hash {
        return Ok(false);
    }
    journal.capture_path(path)?;
    let captured = journal
        .captured_path(path)
        .ok_or_else(|| SpmError::other("Retired link disappeared during capture"))?;
    if fs::read_link(captured)? != target {
        return Err(SpmError::other(
            "Retired link changed during capture; retained for repair",
        ));
    }
    Ok(true)
}

/// Backup user-modified conffiles before a package upgrade deploys new versions.
/// For each conffile in the new package:
///   - If file doesn't exist on disk → skip (fresh install)
///   - If disk hash matches old package hash → user didn't modify → will be replaced silently
///   - If disk hash matches new package hash → already up to date → skip
///   - Otherwise → user modified AND package changed → save as .rpmsave
fn backup_conffiles_for_upgrade(
    old_files: &[FileRecord],
    new_manifest: &Manifest,
    extracted_dir: &str,
    journal: &mut crate::package::journal::FsJournal,
) -> SpmResult<()> {
    let conffiles = &new_manifest.conffiles;
    if conffiles.is_empty() {
        return Ok(());
    }

    let old_hashes: HashMap<&str, &str> = old_files
        .iter()
        .map(|f| (f.filepath.as_str(), f.hash.as_str()))
        .collect();

    for conffile in conffiles {
        let path = Path::new(conffile);
        if !path.exists() {
            continue;
        }

        let disk_hash = match hash::hash_file(conffile) {
            Ok(h) => h,
            Err(_) => continue,
        };

        let old_hash = match old_hashes.get(conffile.as_str()) {
            Some(h) => h,
            None => continue,
        };

        let new_file_path = Path::new(extracted_dir).join(conffile.trim_start_matches('/'));
        let new_hash = match hash::hash_file(&new_file_path.to_string_lossy()) {
            Ok(h) => h,
            Err(_) => continue,
        };

        if *old_hash == disk_hash || new_hash == disk_hash {
            continue;
        }

        let backup_path = format!("{}.rpmsave", conffile);
        if fs::symlink_metadata(&backup_path).is_ok() {
            return Err(SpmError::other(format!(
                "Existing conffile backup preserved: {backup_path}"
            )));
        }
        journal.capture_path(Path::new(&backup_path))?;
        let mut output = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&backup_path)?;
        std::io::copy(&mut fs::File::open(conffile)?, &mut output)?;
        output.sync_all()?;
        journal.record_created(Path::new(&backup_path))?;
        crate::output::step_info(format!(
            "Conffile '{}' was modified locally — saved as '{}'",
            conffile, backup_path,
        ));
    }
    Ok(())
}

// ═══════════════════════════════════════════
// RollbackGuard
// ═══════════════════════════════════════════

pub(crate) struct RollbackGuard {
    store_hash: Option<String>,
    store_origin: String,
    symlinks: Vec<store::SymlinkRecord>,
    metadata_journal: Option<crate::package::journal::FsJournal>,
    extra_journals: Vec<crate::package::journal::FsJournal>,
    detached_journals: Vec<String>,
    armed: bool,
}

impl RollbackGuard {
    pub(crate) fn new() -> Self {
        Self {
            store_hash: None,
            store_origin: String::new(),
            symlinks: Vec::new(),
            metadata_journal: None,
            extra_journals: Vec::new(),
            detached_journals: Vec::new(),
            armed: true,
        }
    }

    pub(crate) fn set_store_hash(&mut self, hash: String) {
        self.store_hash = Some(hash);
    }

    pub(crate) fn set_store_origin(&mut self, origin: String) {
        self.store_origin = origin;
    }

    pub(crate) fn set_symlinks(&mut self, symlinks: Vec<store::SymlinkRecord>) {
        self.symlinks = symlinks;
    }

    pub(crate) fn journal_ids(&self) -> Vec<String> {
        let mut ids: Vec<String> = self
            .symlinks
            .iter()
            .filter_map(|record| record.journal_id.clone())
            .collect();
        if let Some(journal) = &self.metadata_journal {
            ids.push(journal.id().to_owned());
        }
        ids.extend(
            self.extra_journals
                .iter()
                .map(|journal| journal.id().to_owned()),
        );
        ids.extend(self.detached_journals.iter().cloned());
        ids.sort();
        ids.dedup();
        ids
    }

    fn preserve_committed(&mut self) {
        self.armed = false;
        self.detached_journals.extend(
            self.extra_journals
                .drain(..)
                .map(crate::package::journal::FsJournal::detach),
        );
        if let Some(journal) = self.metadata_journal.take() {
            self.detached_journals.push(journal.detach());
        }
    }

    pub(crate) fn disarm(&mut self) -> SpmResult<()> {
        self.preserve_committed();
        let base = crate::config::paths::db_base().join("journal");
        for id in self.journal_ids() {
            crate::package::journal::load(&base, &id)?.commit()?;
        }
        Ok(())
    }
}

impl Drop for RollbackGuard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        store::undo_symlinks(&self.symlinks);
        if let Some(ref hash) = self.store_hash {
            let store_dir = if self.store_origin.is_empty() {
                store::store_package_dir(hash)
            } else {
                store::store_package_dir_for_origin(hash, &self.store_origin)
            };
            if store_dir.exists() {
                let _ = fs::remove_dir_all(&store_dir);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_conflicts() -> HashMap<String, Vec<String>> {
        let mut map = HashMap::new();
        map.insert(
            "coreutils".to_string(),
            vec![
                "/usr/bin/ls".to_string(),
                "/usr/bin/cat".to_string(),
                "/usr/bin/rm".to_string(),
                "/usr/bin/mv".to_string(),
                "/usr/bin/cp".to_string(),
                "/usr/bin/mkdir".to_string(),
                "/usr/bin/ln".to_string(),
            ],
        );
        map.insert("bash".to_string(), vec!["/usr/bin/bash".to_string()]);
        map.insert(
            "man-pages".to_string(),
            vec!["/usr/share/man/man1/test.1.gz".to_string()],
        );
        map
    }

    fn failing_script(_: &str, _: &str) -> SpmResult<()> {
        Err(SpmError::other("injected script failure"))
    }

    fn fixture_package(dir: &Path) -> fetch::FetchedPackage {
        fetch::FetchedPackage {
            pkg: InstalledPackage {
                name: "fixture-failed".into(),
                version: "1".into(),
                format: PackageFormat::Sam,
                install_type: InstallType::Native,
                manifest: None,
                install_date: String::new(),
                source_repo: None,
                store_hash: None,
                origin: InstallOrigin::Spm,
            },
            extracted_dir: dir.to_string_lossy().into_owned(),
            files: Vec::new(),
            manifest: Manifest::default(),
            conflicting_packages: Vec::new(),
            scripts: scripts::Scripts::default(),
            elf_needed: Vec::new(),
            host_scripts: None,
            _tmp_dir: None,
        }
    }

    #[test]
    fn old_postrm_upgrade_runs_before_new_postinst_configure() {
        static STEP: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        fn ordered(script: &str, phase: &str) -> SpmResult<()> {
            let step = STEP.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            assert_eq!(
                (script, phase),
                if step == 0 {
                    ("true", "upgrade")
                } else {
                    (":", "configure")
                }
            );
            Ok(())
        }
        let conn = rusqlite::Connection::open_in_memory().unwrap();
        db::init_schema(&conn).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let mut package = fixture_package(dir.path());
        package.scripts.postinst = Some(":".into());
        let engine = TransactionEngine {
            conn: &conn,
            removed_scripts: Default::default(),
            script_runner: ordered,
            repair_base: dir.path().join("journal"),
            preserve_root_reason: false,
        };
        engine.removed_scripts.borrow_mut().insert(
            package.pkg.name.clone(),
            (
                scripts::Scripts {
                    postrm: Some("true".into()),
                    ..Default::default()
                },
                Some(PackageFormat::Sam),
            ),
        );
        engine
            .run_configuration(&[package.pkg.name.clone()], std::slice::from_ref(&package))
            .unwrap();
        assert_eq!(STEP.load(std::sync::atomic::Ordering::SeqCst), 2);
    }
    #[test]
    fn upgrade_uses_cached_old_removal_scripts_in_both_phases() {
        fn old_script(script: &str, phase: &str) -> SpmResult<()> {
            assert_eq!(script, "true");
            assert_eq!(phase, "upgrade");
            Ok(())
        }
        let conn = rusqlite::Connection::open_in_memory().unwrap();
        db::init_schema(&conn).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let mut package = fixture_package(dir.path());
        package.scripts.prerm = Some("exit 0".into());
        package.scripts.postrm = Some("exit 0".into());
        let engine = TransactionEngine {
            conn: &conn,
            removed_scripts: Default::default(),
            script_runner: old_script,
            repair_base: dir.path().join("journal"),
            preserve_root_reason: false,
        };
        engine.removed_scripts.borrow_mut().insert(
            package.pkg.name.clone(),
            (
                scripts::Scripts {
                    prerm: Some("true".into()),
                    postrm: Some("true".into()),
                    ..Default::default()
                },
                Some(PackageFormat::Sam),
            ),
        );
        engine
            .run_removed_phase(
                &[package.pkg.name.clone()],
                std::slice::from_ref(&package),
                true,
            )
            .unwrap();
        engine
            .run_removed_phase(
                &[package.pkg.name.clone()],
                std::slice::from_ref(&package),
                false,
            )
            .unwrap();
    }
    #[test]
    fn upgrade_preinst_receives_upgrade_phase() {
        fn assert_upgrade(_: &str, phase: &str) -> SpmResult<()> {
            assert_eq!(phase, "upgrade");
            Ok(())
        }
        let conn = rusqlite::Connection::open_in_memory().unwrap();
        db::init_schema(&conn).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let mut package = fixture_package(dir.path());
        db::add_installed_package(&conn, &package.pkg).unwrap();
        package.scripts.preinst = Some("true".into());
        let engine = TransactionEngine {
            conn: &conn,
            removed_scripts: Default::default(),
            script_runner: assert_upgrade,
            repair_base: dir.path().join("journal"),
            preserve_root_reason: false,
        };
        engine.run_preinst(&package).unwrap();
    }
    #[test]
    fn failed_preinst_prevents_deployment_mutations() {
        let conn = rusqlite::Connection::open_in_memory().unwrap();
        db::init_schema(&conn).unwrap();
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("payload"), b"unchanged").unwrap();
        let mut package = fixture_package(dir.path());
        package.scripts.preinst = Some("fail".into());
        let engine = TransactionEngine {
            conn: &conn,
            removed_scripts: Default::default(),
            script_runner: failing_script,
            repair_base: dir.path().join("journal"),
            preserve_root_reason: false,
        };
        assert!(engine.install_local(&mut package, false).is_err());
        assert_eq!(fs::read(dir.path().join("payload")).unwrap(), b"unchanged");
        assert!(!db::is_installed(&conn, "fixture-failed"));
        assert!(conn.is_autocommit());
    }

    #[test]
    fn failed_postinst_rolls_back_database_and_install_reason() {
        let conn = rusqlite::Connection::open_in_memory().unwrap();
        db::init_schema(&conn).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let mut package = fixture_package(dir.path());
        package.scripts.postinst = Some("fail".into());
        let plan = TransactionPlan {
            name: "fixture-failed".into(),
            all_packages: vec![PackageId::new_v("fixture-failed", PackageFormat::Sam, "1")],
            to_remove: Vec::new(),
            file_conflicts: HashMap::new(),
            classified: (Vec::new(), Vec::new(), Vec::new()),
        };
        let engine = TransactionEngine {
            conn: &conn,
            removed_scripts: Default::default(),
            script_runner: failing_script,
            repair_base: dir.path().join("journal"),
            preserve_root_reason: false,
        };
        assert!(engine
            .atomic_commit(&plan, &mut [package], &[], &HashMap::new(), &[])
            .is_err());
        assert!(!db::is_installed(&conn, "fixture-failed"));
        assert_eq!(
            db::get_install_reason(&conn, &plan.all_packages[0]).unwrap(),
            None
        );
        assert!(conn.is_autocommit());
        let count: i64 = conn
            .query_row("SELECT COUNT(*) FROM transactions", [], |r| r.get(0))
            .unwrap();
        assert_eq!(count, 0);
    }

    #[test]
    fn upgrade_conffile_backups_preserve_existing_user_backups_and_rollback_new_backups() {
        let root = tempfile::tempdir().unwrap();
        let config = root.path().join("config");
        fs::write(&config, b"user-edited").unwrap();
        let extracted = root.path().join("extracted");
        let new_file = extracted.join(config.strip_prefix("/").unwrap());
        fs::create_dir_all(new_file.parent().unwrap()).unwrap();
        fs::write(&new_file, b"new-default").unwrap();
        let mut manifest = Manifest::default();
        manifest
            .conffiles
            .push(config.to_string_lossy().into_owned());
        let record = FileRecord {
            id: None,
            transaction_id: 0,
            package: "fixture".into(),
            format: PackageFormat::Sam,
            filepath: config.to_string_lossy().into_owned(),
            hash: hash::hash_bytes(b"old-default"),
            action: FileAction::Created,
        };
        let backup = PathBuf::from(format!("{}.rpmsave", config.display()));
        fs::write(&backup, b"existing-user-backup").unwrap();
        let mut journal =
            crate::package::journal::FsJournal::begin(&root.path().join("journal")).unwrap();
        assert!(backup_conffiles_for_upgrade(
            std::slice::from_ref(&record),
            &manifest,
            extracted.to_str().unwrap(),
            &mut journal
        )
        .is_err());
        assert_eq!(fs::read(&backup).unwrap(), b"existing-user-backup");
        fs::remove_file(&backup).unwrap();
        backup_conffiles_for_upgrade(
            &[record],
            &manifest,
            extracted.to_str().unwrap(),
            &mut journal,
        )
        .unwrap();
        assert_eq!(fs::read(&backup).unwrap(), b"user-edited");
        journal.rollback().unwrap();
        assert!(!backup.exists());
        assert_eq!(fs::read(config).unwrap(), b"user-edited");
    }

    #[test]
    fn batch_install_records_manual_root_and_automatic_dependencies() {
        let conn = rusqlite::Connection::open_in_memory().unwrap();
        db::init_schema(&conn).unwrap();
        let root = tempfile::tempdir().unwrap();
        let package = fixture_package(root.path());
        let mut dependency = package.clone();
        dependency.pkg.name = "fixture-dependency".into();
        let root_id = PackageId::new_v(&package.pkg.name, PackageFormat::Sam, "1");
        let dependency_id = PackageId::new_v(&dependency.pkg.name, PackageFormat::Sam, "1");
        let plan = TransactionPlan {
            name: package.pkg.name.clone(),
            all_packages: vec![root_id.clone(), dependency_id.clone()],
            to_remove: Vec::new(),
            file_conflicts: HashMap::new(),
            classified: (Vec::new(), Vec::new(), Vec::new()),
        };
        let engine = TransactionEngine {
            conn: &conn,
            removed_scripts: Default::default(),
            script_runner: failing_script,
            repair_base: root.path().join("journal"),
            preserve_root_reason: false,
        };
        engine
            .atomic_commit(&plan, &mut [package, dependency], &[], &HashMap::new(), &[])
            .unwrap();
        assert_eq!(
            db::get_install_reason(&conn, &root_id).unwrap(),
            Some(false)
        );
        assert_eq!(
            db::get_install_reason(&conn, &dependency_id).unwrap(),
            Some(true)
        );
        assert!(conn.is_autocommit());
    }

    #[test]
    fn discovered_library_replacements_clear_old_ownership_and_check_unrelated_conflicts() {
        let conn = rusqlite::Connection::open_in_memory().unwrap();
        db::init_schema(&conn).unwrap();
        let root = tempfile::tempdir().unwrap();
        let mut previous = fixture_package(root.path());
        previous.pkg.name = "library".into();
        previous.pkg.version = "1".into();
        db::add_installed_package(&conn, &previous.pkg).unwrap();
        let mut replacement = previous.clone();
        replacement.pkg.version = "2".into();
        let mut state = InstallState {
            fetched_list: Vec::new(),
            library_fetches: vec![("library".into(), replacement.clone())],
            dep_hashes: Vec::new(),
            removed: Vec::new(),
            all_file_conflicts: HashMap::new(),
        };
        let engine = TransactionEngine {
            conn: &conn,
            removed_scripts: Default::default(),
            script_runner: failing_script,
            repair_base: root.path().join("journal"),
            preserve_root_reason: false,
        };
        engine.validate_state_ownership(&mut state, false).unwrap();
        assert_eq!(state.removed, vec!["library"]);
        let mut other = previous.pkg.clone();
        other.name = "other-owner".into();
        db::add_installed_package(&conn, &other).unwrap();
        let tx = db::record_transaction(
            &conn,
            &Transaction {
                id: None,
                action: TransactionAction::Install,
                timestamp: String::new(),
                user: "test".into(),
                status: TransactionStatus::Completed,
                packages: vec![other.name.clone()],
                snapshot_id: None,
            },
        )
        .unwrap();
        let record = FileRecord {
            id: None,
            transaction_id: tx,
            package: other.name.clone(),
            format: PackageFormat::Sam,
            filepath: "/fixture-shared-library".into(),
            hash: "old".into(),
            action: FileAction::Created,
        };
        db::record_files(&conn, std::slice::from_ref(&record)).unwrap();
        let mut new_record = record;
        new_record.package = "library".into();
        replacement.files.push(new_record);
        state.library_fetches = vec![("library".into(), replacement)];
        assert!(engine.validate_state_ownership(&mut state, false).is_err());
        engine.validate_state_ownership(&mut state, true).unwrap();
        assert!(state.removed.contains(&"other-owner".into()));
        assert!(state.all_file_conflicts.contains_key("other-owner"));
        assert!(db::is_installed(&conn, "library"));
        assert!(db::is_installed(&conn, "other-owner"));
    }

    #[test]
    fn retired_upgrade_paths_are_removed_but_foreign_changes_are_preserved() {
        use std::os::unix::fs::symlink;
        let root = tempfile::tempdir().unwrap();
        let old_file = root.path().join("old-store-file");
        let old_link = root.path().join("old-command");
        let changed = root.path().join("foreign-change");
        fs::write(&old_file, b"old package bytes").unwrap();
        symlink(&old_file, &old_link).unwrap();
        fs::write(&changed, b"external user file").unwrap();
        let expected_hash = hash::hash_file(old_file.to_str().unwrap()).unwrap();
        let mut journal =
            crate::package::journal::FsJournal::begin(&root.path().join("journal")).unwrap();
        assert!(capture_retired_link(&mut journal, &old_link, &old_file, &expected_hash).unwrap());
        assert!(!capture_retired_link(&mut journal, &changed, &old_file, &expected_hash).unwrap());
        assert!(!old_link.exists());
        journal.rollback().unwrap();
        assert_eq!(fs::read_link(&old_link).unwrap(), old_file);
        let mut journal =
            crate::package::journal::FsJournal::begin(&root.path().join("journal")).unwrap();
        assert!(capture_retired_link(&mut journal, &old_link, &old_file, &expected_hash).unwrap());
        journal.commit().unwrap();
        assert!(fs::symlink_metadata(&old_link).is_err());
        assert_eq!(fs::read(changed).unwrap(), b"external user file");
        assert_eq!(fs::read(old_file).unwrap(), b"old package bytes");
    }

    #[test]
    fn batch_overlap_including_elf_packages_fails_before_scripts_or_publication() {
        for directory_collision in [false, true] {
            let conn = rusqlite::Connection::open_in_memory().unwrap();
            db::init_schema(&conn).unwrap();
            let root = tempfile::tempdir().unwrap();
            let first = root.path().join("first");
            let second = root.path().join("second");
            fs::create_dir_all(first.join("usr/bin")).unwrap();
            fs::write(first.join("usr/bin/tool"), b"first").unwrap();
            let other_path = if directory_collision {
                second.join("usr/bin/tool/config")
            } else {
                second.join("usr/bin/tool")
            };
            fs::create_dir_all(other_path.parent().unwrap()).unwrap();
            fs::write(&other_path, b"second").unwrap();
            let mut package = fixture_package(&first);
            package.scripts.preinst = Some("exit 0".into());
            let mut library = fixture_package(&second);
            library.pkg.name = "fixture-library".into();
            let plan = TransactionPlan {
                name: package.pkg.name.clone(),
                all_packages: vec![PackageId::new_v(
                    &package.pkg.name,
                    package.pkg.format.clone(),
                    &package.pkg.version,
                )],
                to_remove: Vec::new(),
                file_conflicts: HashMap::new(),
                classified: (Vec::new(), Vec::new(), Vec::new()),
            };
            let state = InstallState {
                fetched_list: vec![package],
                library_fetches: vec![(library.pkg.name.clone(), library)],
                dep_hashes: Vec::new(),
                removed: Vec::new(),
                all_file_conflicts: HashMap::new(),
            };
            let engine = TransactionEngine {
                conn: &conn,
                removed_scripts: Default::default(),
                script_runner: failing_script,
                repair_base: root.path().join("journal"),
                preserve_root_reason: false,
            };
            let error = engine
                .deploy_and_commit(plan, state, false)
                .unwrap_err()
                .to_string();
            assert!(error.contains("overlap"), "{error}");
            assert!(!root.path().join("journal").exists());
            assert_eq!(fs::read(first.join("usr/bin/tool")).unwrap(), b"first");
            assert_eq!(fs::read(other_path).unwrap(), b"second");
        }
    }

    #[test]
    fn deployment_rejects_a_package_version_different_from_the_plan() {
        let conn = rusqlite::Connection::open_in_memory().unwrap();
        db::init_schema(&conn).unwrap();
        let tmp = tempfile::tempdir().unwrap();
        let fetched = fetch::FetchedPackage {
            pkg: InstalledPackage {
                name: "fixture-planned".into(),
                version: "2".into(),
                format: PackageFormat::Sam,
                install_type: InstallType::Native,
                manifest: None,
                install_date: String::new(),
                source_repo: None,
                store_hash: None,
                origin: InstallOrigin::Spm,
            },
            extracted_dir: tmp.path().join("absent").to_string_lossy().into_owned(),
            files: Vec::new(),
            manifest: Manifest::default(),
            conflicting_packages: Vec::new(),
            scripts: scripts::Scripts::default(),
            elf_needed: Vec::new(),
            host_scripts: None,
            _tmp_dir: None,
        };
        let plan = TransactionPlan {
            name: "fixture-planned".into(),
            all_packages: vec![PackageId::new_v("fixture-planned", PackageFormat::Sam, "1")],
            to_remove: Vec::new(),
            file_conflicts: HashMap::new(),
            classified: (Vec::new(), Vec::new(), Vec::new()),
        };
        let state = InstallState {
            fetched_list: vec![fetched],
            library_fetches: Vec::new(),
            dep_hashes: Vec::new(),
            removed: Vec::new(),
            all_file_conflicts: HashMap::new(),
        };
        assert!(TransactionEngine::new(&conn)
            .deploy_and_commit(plan, state, false)
            .is_err());
        assert!(!db::is_installed(&conn, "fixture-planned"));
    }

    #[test]
    fn local_install_requires_replace_for_tracked_file_overlap() {
        let conn = rusqlite::Connection::open_in_memory().unwrap();
        db::init_schema(&conn).unwrap();
        conn.execute("INSERT INTO transactions (id, action, timestamp, user, status, packages) VALUES (0, 'install', '', 'test', 'completed', '[]')", []).unwrap();
        conn.execute("INSERT INTO files (transaction_id, package, format, filepath, hash, action) VALUES (0, 'owner', 'sam', '/shared', 'old', 'created')", []).unwrap();
        let tmp = tempfile::tempdir().unwrap();
        let mut fetched = fetch::FetchedPackage {
            pkg: InstalledPackage {
                name: "new-package".into(),
                version: "1".into(),
                format: PackageFormat::Sam,
                install_type: InstallType::Native,
                manifest: None,
                install_date: String::new(),
                source_repo: None,
                store_hash: None,
                origin: InstallOrigin::Spm,
            },
            extracted_dir: tmp.path().join("absent").to_string_lossy().into_owned(),
            files: vec![FileRecord {
                id: None,
                transaction_id: 0,
                package: "new-package".into(),
                format: PackageFormat::Sam,
                filepath: "/shared".into(),
                hash: "new".into(),
                action: FileAction::Created,
            }],
            manifest: Manifest::default(),
            conflicting_packages: Vec::new(),
            scripts: scripts::Scripts::default(),
            elf_needed: Vec::new(),
            host_scripts: None,
            _tmp_dir: None,
        };
        let result = TransactionEngine::new(&conn).install_local(&mut fetched, false);
        assert!(
            result.is_err(),
            "a printed plan must not authorize replacement"
        );
        assert!(!db::is_installed(&conn, "new-package"));
    }

    #[test]
    fn rollback_restores_previous_link_without_removing_foreign_changes() {
        use std::os::unix::fs::symlink;
        let dir = tempfile::tempdir().unwrap();
        let link = dir.path().join("program");
        symlink("new-store-entry", &link).unwrap();
        let mut guard = RollbackGuard::new();
        guard.set_symlinks(vec![store::SymlinkRecord {
            journal_id: None,
            fhs_path: link.clone(),
            store_path: "new-store-entry".into(),
            previous_target: Some("old-store-entry".into()),
        }]);
        drop(guard);
        assert_eq!(fs::read_link(&link).unwrap(), Path::new("old-store-entry"));
        fs::remove_file(&link).unwrap();
        fs::write(&link, b"foreign modification").unwrap();
        let mut guard = RollbackGuard::new();
        guard.set_symlinks(vec![store::SymlinkRecord {
            journal_id: None,
            fhs_path: link.clone(),
            store_path: "new-store-entry".into(),
            previous_target: None,
        }]);
        drop(guard);
        assert_eq!(fs::read(link).unwrap(), b"foreign modification");
    }

    #[test]
    fn test_classify_critical() {
        let map = make_conflicts();
        let (critical, shared, minor) = conflict::classify_conflicts(&map);
        assert_eq!(critical.len(), 1, "coreutils should be critical");
        assert_eq!(critical[0].package, "coreutils");
        assert_eq!(shared.len(), 0);
        assert_eq!(minor.len(), 2);
    }

    #[test]
    fn test_rollback_guard_disarm() {
        let mut guard = RollbackGuard::new();
        guard.disarm().unwrap();
        // Should not panic on drop
    }

    #[test]
    fn test_rolling_guard_drop_noop() {
        let guard = RollbackGuard {
            store_hash: None,
            store_origin: String::new(),
            symlinks: Vec::new(),
            metadata_journal: None,
            extra_journals: Vec::new(),
            detached_journals: Vec::new(),
            armed: true,
        };
        drop(guard); // armed but no store/symlinks → no-op
    }
}
