// SPDX-License-Identifier: GPL-3.0-or-later
//! Prepared, authenticated application environments. Preparation only populates
//! retained immutable cache objects; activation requires the exact plan token.
use super::recommend::{AdvisoryEvidence, InstallFacts, Recommendation};
use super::*;
use crate::types::*;
use std::collections::HashSet;

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct PreparedApplication {
    pub descriptor: EnvironmentDescriptor,
    pub recommendation: Recommendation,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dependency_evidence: Vec<crate::package::capability::DependencyEvidence>,
}
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct InstallationPlan {
    /// Absent only for legacy system plans; user plans must include their owner.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<super::scope::InstallScope>,
    pub token: String,
    pub applications: Vec<PreparedApplication>,
    pub download_bytes: u64,
    pub new_object_bytes: u64,
    pub reused_objects: usize,
    pub preparation_errors: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub explicit_repository: Option<String>,
}

pub fn prepare(names: &[String]) -> SpmResult<InstallationPlan> {
    prepare_targets(
        names,
        &std::collections::BTreeMap::new(),
        VersionStrategy::PreferStable,
    )
}

pub(crate) fn prepare_targets(
    names: &[String],
    targets: &std::collections::BTreeMap<String, PackageId>,
    strategy: VersionStrategy,
) -> SpmResult<InstallationPlan> {
    prepare_repository(names, targets, strategy, None)
}

pub fn prepare_repository(
    names: &[String],
    targets: &std::collections::BTreeMap<String, PackageId>,
    strategy: VersionStrategy,
    repository: Option<&str>,
) -> SpmResult<InstallationPlan> {
    prepare_repository_scoped(names, targets, strategy, repository, super::scope::InstallScope::System)
}

pub fn prepare_repository_scoped(
    names: &[String],
    targets: &std::collections::BTreeMap<String, PackageId>,
    strategy: VersionStrategy,
    repository: Option<&str>,
    scope: super::scope::InstallScope,
) -> SpmResult<InstallationPlan> {
    // Until user activation and publication are wired together, never create a
    // seemingly usable user plan that the existing activation path cannot honor.
    if !matches!(scope, super::scope::InstallScope::System) {
        return Err(SpmError::other("User application activation is not available yet"));
    }
    if names.is_empty() || names.len() > 64 {
        return Err(SpmError::other("Select between 1 and 64 applications"));
    }
    for name in names {
        crate::package::fetch::validate_package_name(name)?;
    }
    crate::db::with_write_lock(|conn| {
        let repos = crate::config::repos::load_repos()?;
        if let Some(repository) = repository {
            if !repos.iter().any(|(name, _)| name == repository) {
                return Err(SpmError::config(format!("Repository '{repository}' is unavailable or disabled; no fallback was selected")));
            }
        }
        let mut resolver = crate::package::resolver::Resolver::new()?;
        resolver.config.enable_cache = false;
        resolver.config.strategy = strategy;
        resolver.config.prefer_newest = strategy == VersionStrategy::PreferNewest;
        let advisory_evidence = super::advisories::load_operator_evidence()?;
        let mut plan = InstallationPlan {
            scope: None,
            token: String::new(),
            applications: Vec::new(),
            download_bytes: 0,
            new_object_bytes: 0,
            reused_objects: 0,
            preparation_errors: Vec::new(),
            explicit_repository: repository.map(str::to_owned),
        };
        let mut seen = HashSet::new();
        for name in names {
            if plan
                .applications
                .iter()
                .any(|a| a.descriptor.application == *name)
            {
                continue;
            }
            let prepared = (|| -> SpmResult<PreparedApplication> {
                crate::output::step_info(format!("Preparing authenticated environment for {name}"));
                let previous = crate::db::get_installed_package(conn, name)?;
                let saved_repository = previous
                    .as_ref()
                    .filter(|package| matches!(package.origin, InstallOrigin::Spm))
                    .and_then(|package| package.source_repo.as_deref());
                let chosen_repository = repository.or(saved_repository);
                if let Some(repository) = chosen_repository {
                    if !repos.iter().any(|(name, _)| name == repository) {
                        return Err(SpmError::config(format!("Saved or selected repository '{repository}' is unavailable or disabled; explicitly choose another channel")));
                    }
                }
                let selected = resolver
                    .index
                    .get_providers(name)
                    .and_then(|providers| {
                        select_provider(providers, name, chosen_repository, &repos)
                    })
                    .ok_or_else(|| SpmError::package_not_found(name))?;
                let format = match selected.source {
                    RepoSource::Deb => PackageFormat::Deb,
                    RepoSource::Rpm => PackageFormat::Rpm,
                    RepoSource::Native => PackageFormat::Sam,
                };
                let mut pin_root = targets.contains_key(name) || previous.is_some();
                let mut root = PackageId::new_v(name, format, &selected.version);
                root.source_repo = Some(selected.repo.clone());
                if let Some(target) = targets.get(name) {
                    root = target.clone();
                }
                if let Some(evidence) = &advisory_evidence {
                    if let Some(candidate) = resolver
                        .index
                        .candidates
                        .iter()
                        .find(|candidate| candidate.matches(&root))
                    {
                        if let AdvisoryEvidence::Affected {
                            fixed_version: Some(fixed),
                            ..
                        } = evidence.evaluate(
                            &candidate.repository,
                            &candidate.name,
                            &candidate.version,
                            &candidate.architecture,
                            chrono::Utc::now().timestamp(),
                        ) {
                            if resolver.index.candidates.iter().any(|alternative| {
                                alternative.repository == candidate.repository
                                    && alternative.name == candidate.name
                                    && alternative.architecture == candidate.architecture
                                    && alternative.format == candidate.format
                                    && alternative.version == fixed
                            }) {
                                crate::output::step_info(format!(
                                    "{name}: selecting authenticated fixed version {fixed}"
                                ));
                                root.version = fixed;
                                pin_root = true;
                            }
                        }
                    }
                }
                if let Some(previous) = &previous {
                    let downgrade = previous.format == root.format
                        && if root.format == PackageFormat::Deb {
                            Version::compare_debian(&root.version, &previous.version).is_lt()
                        } else {
                            Version::compare(&root.version, &previous.version).is_lt()
                        };
                    if repository.is_none() && (downgrade || previous.format != root.format) {
                        return Err(SpmError::other("A downgrade or format change requires an explicit --repo selection and a new reviewed plan"));
                    }
                }
                let mut ordered_repositories: Vec<_> = repos.iter().collect();
                ordered_repositories.sort_by_key(|(name, config)| {
                    (
                        usize::from(Some(name) != root.source_repo.as_ref()),
                        config.effective_priority(),
                        name.as_str(),
                    )
                });
                for entry in resolver.index.entries.values_mut() {
                    for provider in &mut entry.providers {
                        provider.priority = ordered_repositories
                            .iter()
                            .position(|(name, _)| *name == provider.repo)
                            .unwrap_or(ordered_repositories.len())
                            as u32;
                    }
                }
                if !pin_root { root.version.clear(); }
                let resolved = resolver.resolve(&root)?;
                if !resolved.unresolved.is_empty()
                    || !resolved.unresolved_deps.is_empty()
                    || !resolved.metadata_conflicts.is_empty()
                {
                    return Err(SpmError::resolution_failed(
                        "Application environment has unresolved dependencies or metadata conflicts",
                    ));
                }
                let mut objects = Vec::new();
                let mut recipes = Vec::new();
                let mut script_bytes = 0usize;
                let mut needs_compatibility = false;
                let mut native_initialization = Vec::new();
                let mut runtime_namespaces = false;
                let mut ordered = resolved.topological_order.clone();
                ordered.sort_by_key(|p| p.name != *name);
                for id in &ordered {
                    if id.name == *name && crate::package::policy::is_core_package(&id.name) {
                        return Err(SpmError::other("Core runtime packages need explicit host integration; host libc will not be replaced by an application"));
                    }
                    // Package/configuration dependencies are never waived as host
                    // ABI. Only individual verified ELF capabilities can use host evidence.
                    let candidate = id.candidate.as_ref().ok_or_else(|| {
                        SpmError::other(format!(
                            "{} lacks an exact authenticated candidate; refresh and replan",
                            id.name
                        ))
                    })?;
                    if !candidate.matches(id) {
                        return Err(SpmError::other("Resolved candidate identity changed"));
                    }
                    let config = repos
                        .iter()
                        .find(|(name, _)| name == &candidate.repository)
                        .map(|(_, config)| config)
                        .ok_or_else(|| SpmError::other("Resolved repository missing"))?;
                    let staging = tempfile::tempdir()?;
                    let fetched = crate::package::fetch::fetch_environment_candidate(
                        candidate,
                        config,
                        &staging.path().to_string_lossy(),
                    )?;
                    for text in [
                        &fetched.scripts.preinst,
                        &fetched.scripts.postinst,
                        &fetched.scripts.prerm,
                        &fetched.scripts.postrm,
                    ]
                    .into_iter()
                    .flatten()
                    {
                        script_bytes = script_bytes
                            .checked_add(text.len())
                            .ok_or_else(|| SpmError::other("Script graph size overflow"))?;
                        if script_bytes > 32 * 1024 * 1024 {
                            return Err(SpmError::other("Application script graph exceeds 32 MiB"));
                        }
                    }
                    let installation_scripts = crate::package::scripts::Scripts {
                        preinst: fetched.scripts.preinst.clone(),
                        postinst: fetched.scripts.postinst.clone(),
                        ..Default::default()
                    };
                    match crate::package::compatibility::preflight_environment(&id.name, &installation_scripts) {
                        Ok(_) => {
                            let recipe = crate::package::compatibility::environment::prepare(&id.name, &installation_scripts, Path::new(&fetched.extracted_dir))?;
                            runtime_namespaces |= recipe.user_namespaces;
                            native_initialization.extend(recipe.records);
                        }
                        Err(error @ SpmError::RuntimeRequirement(_)) => return Err(error),
                        Err(_) if candidate.format == PackageFormat::Deb => needs_compatibility = true,
                        Err(error) => return Err(error),
                    }
                    crate::package::compatibility::preflight_manifest(&id.name, &fetched.manifest)?;
                    if !fetched.manifest.sysusers.is_empty()
                        || !fetched.manifest.tmpfiles.is_empty()
                        || !fetched.manifest.systemd_units.is_empty()
                        || !fetched.manifest.obsoletes.is_empty()
                    {
                        return Err(SpmError::other(format!("{} declares host integration; select explicit --system installation instead", id.name)));
                    }
                    let payload = PathBuf::from(&fetched.extracted_dir);
                    // Shared payloads must not expose writable library files or
                    // set-ID executables to another ordinary application.
                    use std::os::unix::fs::{MetadataExt, PermissionsExt};
                    for entry in walkdir::WalkDir::new(&payload).contents_first(true) {
                        let entry = entry?;
                        if !entry.file_type().is_symlink() {
                            let metadata = std::fs::symlink_metadata(entry.path())?;
                            std::fs::set_permissions(
                                entry.path(),
                                std::fs::Permissions::from_mode(metadata.mode() & 0o1777 & !0o022),
                            )?;
                        }
                    }
                    let hash = crate::util::hash::hash_dir(&payload)?;
                    let origin = crate::package::store::origin_from_format(&candidate.format);
                    let existing =
                        crate::package::store::store_package_dir_for_origin(&hash, origin).exists();
                    let root =
                        crate::package::store::copy_to_store_with_origin(&payload, &hash, origin)?;
                    if seen.insert(root.clone()) {
                        if existing {
                            plan.reused_objects += 1;
                        } else {
                            plan.download_bytes += candidate.size;
                            plan.new_object_bytes += walkdir::WalkDir::new(&root)
                                .into_iter()
                                .filter_map(Result::ok)
                                .filter_map(|e| e.metadata().ok())
                                .filter(|m| m.is_file())
                                .map(|m| m.len())
                                .sum::<u64>();
                        }
                    }
                    let object = PackageObject {
                        format: candidate.format.clone(),
                        name: candidate.name.clone(),
                        version: candidate.version.clone(),
                        repository: candidate.repository.clone(),
                        architecture: candidate.architecture.clone(),
                        root,
                        hash,
                    };
                    recipes.push(crate::package::compatibility::requests::RecipePackage {
                        object: object.clone(),
                        candidate: candidate.clone(),
                        scripts: fetched.scripts.clone(),
                    });
                    objects.push(object);
                }
                if needs_compatibility {
                    if !resolved.cycles.is_empty() {
                        return Err(SpmError::resolution_failed(format!("General Debian lifecycle compatibility does not support dependency cycles: {}", resolved.cycles.iter().map(|cycle| cycle.iter().map(|p| p.name.as_str()).collect::<Vec<_>>().join(" -> ")).collect::<Vec<_>>().join("; "))));
                    }
                    if previous.is_some() {
                        return Err(SpmError::other("General Debian lifecycle compatibility currently supports fresh application installations; upgrades require a version-aware adapter and are not retried as fresh installs"));
                    }
                    let basis = crate::util::hash::hash_bytes(&serde_json::to_vec(&(
                        name, &previous, repository,
                    ))?);
                    objects =
                        crate::package::compatibility::requests::prepare_after_native(name, &recipes, &basis, &native_initialization)?;
                }
                let mut descriptor = super::resolve::resolve_environment(name, objects)?;
                descriptor.runtime.managed_root |= needs_compatibility;
                descriptor.runtime.user_namespaces = runtime_namespaces;
                descriptor.runtime.initialization = native_initialization;
                descriptor.runtime.dependency_evidence = crate::package::solver::explain_requirements_for_runtime(&resolver.index, &resolved.topological_order, !descriptor.runtime.foreign_runtime)?;
                super::requirements::analyze(&mut descriptor)?;
                if descriptor.runtime.managed_root { super::virtual_root::build(&descriptor)?; }
                let existing = super::references::descriptor_path(name)?;
                if existing.is_file() {
                    preserve_policy(&super::load_descriptor(&existing)?, &mut descriptor);
                }
                super::entrypoints::discover(&descriptor)?;
                let facts = InstallFacts {
                    application: name.clone(),
                    private_libraries: descriptor.providers.iter().filter(|p| !p.host).count(),
                    host_libraries: descriptor.providers.iter().filter(|p| p.host).count(),
                    desktop: descriptor.objects[0]
                        .root
                        .join("usr/share/applications")
                        .is_dir(),
                    unresolved: Vec::new(),
                    advisory: evaluate_advisories(advisory_evidence.as_ref(), &descriptor),
                };
                let mut recommendation = super::recommend::recommend_installation(&facts);
                recommendation.mode = descriptor.mode;
                recommendation.reasons.extend(descriptor.runtime.reasons.iter().cloned());
                recommendation.warnings.extend(descriptor.warnings.iter().cloned());
                let root_object = &descriptor.objects[0];
                recommendation.reasons.push(format!("Selected build: {} {} ({}) from {}", root_object.name, root_object.version, root_object.architecture, root_object.repository));
                recommendation.reasons.push(match (repository, saved_repository) {
                    (Some(_), _) => "Channel explicitly selected for this plan".into(),
                    (None, Some(_)) => "Previously saved channel retained".into(),
                    (None, None) => "Channel selected using configured repository priorities".into(),
                });
                if let Some(previous) = &previous {
                    let current = &descriptor.objects[0];
                    recommendation.reasons.push(format!(
                        "Previous build: {} [{}]; proposed: {} [{}]",
                        previous.version,
                        previous
                            .source_repo
                            .as_deref()
                            .unwrap_or("unrecorded source"),
                        current.version,
                        current.repository
                    ));
                    if previous.format != current.format {
                        recommendation.warnings.push(format!("Archive family changes from {} to {}; distribution build versions are not directly comparable", previous.format, current.format));
                    }
                    if previous.format == current.format
                        && if current.format == PackageFormat::Deb {
                            Version::compare_debian(&current.version, &previous.version).is_lt()
                        } else {
                            Version::compare(&current.version, &previous.version).is_lt()
                        }
                    {
                        recommendation.warnings.push("Explicit channel selection proposes a downgrade; review the previous and proposed builds".into());
                    }
                }
                if !recommendation.requires_exception {
                    recommendation.permissions = descriptor.permissions;
                }
                Ok(PreparedApplication {
                    dependency_evidence: crate::package::solver::explain_requirements_for_runtime(&resolver.index, &resolved.topological_order, !descriptor.runtime.foreign_runtime)?,
                    descriptor,
                    recommendation,
                })
            })();
            match prepared {
                Ok(application) => plan.applications.push(application),
                Err(error) => plan.preparation_errors.push(format!("{name}: {error}")),
            }
        }
        plan.token = crate::util::hash::hash_bytes(&serde_json::to_vec(&plan)?);
        let plans = environments_dir().join(".plans").join(&plan.token);
        std::fs::create_dir_all(&plans)?;
        // Pin all cached objects before releasing the database serialization lock.
        for app in &plan.applications {
            super::references::publish_at(&plans, &app.descriptor)?;
        }
        let file = plans.join("plan.json");
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let bytes = serde_json::to_vec_pretty(&plan)?;
        if file.exists() {
            if std::fs::read(&file)? != bytes {
                return Err(SpmError::other("Existing plan identity mismatch"));
            }
        } else {
            let mut output = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o444)
                .open(&file)?;
            output.write_all(&bytes)?;
            output.sync_all()?;
            std::fs::File::open(&plans)?.sync_all()?;
        }
        let _ = conn; // Lock intentionally covers cache publication as well as resolution.
        Ok(plan)
    })
}

pub fn activate(token: &str, excluded: &[String], restricted: &[String]) -> SpmResult<Vec<String>> {
    activate_with_limits(token, excluded, restricted, None)
}

pub fn activate_with_limits(
    token: &str,
    excluded: &[String],
    restricted: &[String],
    limits: Option<ResourceLimits>,
) -> SpmResult<Vec<String>> {
    if token.len() != 64 || !token.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(SpmError::other("Invalid installation plan token"));
    }
    crate::db::with_write_lock(|conn| {
        let path = environments_dir()
            .join(".plans")
            .join(token)
            .join("plan.json");
        let mut plan: InstallationPlan = serde_json::from_slice(&std::fs::read(path)?)?;
        if !matches!(plan.scope, None | Some(super::scope::InstallScope::System)) {
            return Err(SpmError::other("User-scoped plan cannot be activated through the system path"));
        }
        let original = plan.token.clone();
        plan.token.clear();
        if original != token || crate::util::hash::hash_bytes(&serde_json::to_vec(&plan)?) != token
        {
            return Err(SpmError::other("Installation plan changed; prepare again"));
        }
        for name in excluded.iter().chain(restricted) {
            if !plan
                .applications
                .iter()
                .any(|app| app.descriptor.application == *name)
            {
                return Err(SpmError::other(
                    "Selection refers to an application outside the plan",
                ));
            }
        }
        let current_advisories = super::advisories::load_operator_evidence()?;
        let mut outcomes: Vec<String> = plan
            .preparation_errors
            .iter()
            .map(|error| format!("Not prepared {error}"))
            .collect();
        let explicit_repository = plan.explicit_repository.clone();
        for app in &mut plan.applications {
            let name = app.descriptor.application.clone();
            if let Some(limits) = &limits {
                app.descriptor.limits = Some(limits.clone());
            }

            if excluded.contains(&name) {
                outcomes.push(format!("Skipped {name}"));
                continue;
            }
            if app.recommendation.requires_exception
                || matches!(
                    evaluate_advisories(current_advisories.as_ref(), &app.descriptor),
                    AdvisoryEvidence::Affected { .. }
                )
            {
                outcomes.push(format!("Blocked {name}: a known vulnerability requires a fixed version; -y cannot override it"));
                continue;
            }
            if restricted.contains(&name) {
                app.descriptor.permissions = PermissionProfile::Restricted;
            }
            let outcome = (|| -> SpmResult<()> {
                crate::package::capability::revalidate_evidence(&app.dependency_evidence)?;
                if app.descriptor.runtime.user_namespaces && app.descriptor.permissions != PermissionProfile::Normal {
                    return Err(SpmError::other("The selected restrictive runtime policy does not support Chromium's nested user-namespace sandbox; no sandbox will be disabled"));
                }
                let active_path = super::references::descriptor_path(&name)?;
                let pending_path = active_path.with_file_name("activation.json");
                let mut recovering_exact_token = false;
                let mut pending_entrypoints = Vec::new();
                let mut pending_integrations = super::activation::SystemPlan::default();
                if pending_path.is_file() {
                    let pending: PendingActivation =
                        serde_json::from_slice(&std::fs::read(&pending_path)?)?;
                    if pending.descriptor.application != name {
                        return Err(SpmError::other("Pending activation identity mismatch"));
                    }
                    if pending.token == token {
                        recovering_exact_token = true;
                        pending_entrypoints = pending.entrypoints;
                        pending_integrations = pending.integrations;
                        app.descriptor = pending.descriptor;
                    } else {
                        preserve_policy(&pending.descriptor, &mut app.descriptor);
                        crate::output::step_warn(format!("{name}: superseding the incomplete activation with this newly approved plan"));
                    }
                } else if active_path.is_file() {
                    let previous = super::load_descriptor(&active_path)?;
                    preserve_policy(&previous, &mut app.descriptor);
                }
                if let Some(existing) = crate::db::get_installed_package(conn, &name)? {
                    if !matches!(existing.install_type, InstallType::Sandbox)
                        || !matches!(existing.origin, InstallOrigin::Spm)
                        || !super::references::descriptor_path(&name)?.is_file()
                    {
                        return Err(SpmError::other("An existing installation needs explicit migration; it will not be replaced automatically"));
                    }
                }
                if !recovering_exact_token {
                    if let Some(current) = crate::db::get_installed_package(conn, &name)? {
                        validate_activation_transition(
                            &current,
                            &app.descriptor.objects[0],
                            explicit_repository.as_deref(),
                        )?;
                    }
                }
                super::launch::revalidate(&app.descriptor)?;
                let identity = super::scope::ScopedApplication::new(super::scope::InstallScope::System, &name)?;
                let commands = super::entrypoints::discover(&app.descriptor)?;
                let desired: Vec<_> = commands.iter().map(|command| Ok(super::entrypoints::EntrypointRecord { name: command.name.clone(), digest: crate::util::hash::hash_bytes(&super::entrypoints::wrapper(&identity, command)?) })).collect::<SpmResult<_>>()?;
                if recovering_exact_token && !pending_entrypoints.is_empty() && pending_entrypoints != desired {
                    return Err(SpmError::other("Recorded entrypoint intent changed; prepare a new plan"));
                }
                let integration_plan = super::activation::prepare_system(&identity, Some(&app.descriptor), &pending_integrations)?;
                write_pending(
                    &pending_path,
                    &PendingActivation {
                        token: token.into(),
                        descriptor: app.descriptor.clone(),
                        entrypoints: desired.clone(),
                        integrations: integration_plan.clone(),
                    },
                )?;
                super::references::publish_environment(&app.descriptor)?;
                let root = &app.descriptor.objects[0];
                let pkg = InstalledPackage {
                    name: name.clone(),
                    version: root.version.clone(),
                    format: root.format.clone(),
                    install_type: InstallType::Sandbox,
                    manifest: None,
                    install_date: chrono::Utc::now().to_rfc3339(),
                    source_repo: Some(root.repository.clone()),
                    store_hash: None,
                    origin: InstallOrigin::Spm,
                };
                let mut integration_journal = super::activation::publish(&integration_plan)?;
                let transaction = conn.unchecked_transaction()?;
                if let Some(previous) = crate::db::get_installed_package(&transaction, &name)? {
                    if previous.format != pkg.format {
                        crate::db::remove_installed_package_by_id(
                            &transaction,
                            &PackageId::new(&name, previous.format),
                        )?;
                    }
                }
                crate::db::add_installed_package(&transaction, &pkg)?;
                crate::package::journal::mark_committed(&transaction, &[integration_journal.id().to_owned()])?;
                transaction.commit()?;
                integration_journal.commit()?;
                std::fs::remove_file(&pending_path)?;
                std::fs::File::open(pending_path.parent().unwrap())?.sync_all()?;
                Ok(())
            })();
            outcomes.push(match outcome {
                Ok(()) => format!("Installed {name}"),
                Err(error) if super::references::descriptor_path(&name)?.with_file_name("activation.json").exists() => format!(
                    "Incomplete {name}: {error}; run sudo spm sandbox repair {name} to finish the recorded activation"
                ),
                Err(error) => format!("Blocked {name}: {error}; prepare a new reviewed plan"),
            });
        }
        Ok(outcomes)
    })
}

pub(super) fn validate_activation_transition(
    current: &InstalledPackage,
    proposed: &PackageObject,
    explicit_repository: Option<&str>,
) -> SpmResult<()> {
    let downgrade = current.format == proposed.format
        && if proposed.format == PackageFormat::Deb {
            Version::compare_debian(&proposed.version, &current.version).is_lt()
        } else {
            Version::compare(&proposed.version, &current.version).is_lt()
        };
    let changed_source = current.source_repo.as_deref() != Some(proposed.repository.as_str());
    if (downgrade || changed_source || current.format != proposed.format)
        && explicit_repository != Some(proposed.repository.as_str())
    {
        return Err(SpmError::other("Installation changed since this ordinary plan was prepared; a channel/format change or downgrade requires explicit --repo selection or rollback"));
    }
    Ok(())
}

#[derive(serde::Serialize, serde::Deserialize)]
struct PendingActivation {
    token: String,
    descriptor: EnvironmentDescriptor,
    #[serde(default)]
    entrypoints: Vec<super::entrypoints::EntrypointRecord>,
    #[serde(default)]
    integrations: super::activation::SystemPlan,
}

pub(super) fn preserve_policy(
    previous: &EnvironmentDescriptor,
    updated: &mut EnvironmentDescriptor,
) {
    match previous.permissions {
        PermissionProfile::Strict => updated.permissions = PermissionProfile::Strict,
        PermissionProfile::Restricted if updated.permissions == PermissionProfile::Normal => {
            updated.permissions = PermissionProfile::Restricted
        }
        _ => {}
    }
    if updated.limits.is_none() {
        updated.limits = previous.limits.clone();
    }
}
fn write_pending(path: &Path, pending: &PendingActivation) -> SpmResult<()> {
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;
    let parent = path
        .parent()
        .ok_or_else(|| SpmError::other("Invalid activation path"))?;
    std::fs::create_dir_all(parent)?;
    let mut file = tempfile::NamedTempFile::new_in(parent)?;
    file.write_all(&serde_json::to_vec_pretty(pending)?)?;
    file.as_file()
        .set_permissions(std::fs::Permissions::from_mode(0o600))?;
    file.as_file().sync_all()?;
    file.persist(path)
        .map_err(|error| SpmError::other(error.to_string()))?;
    std::fs::File::open(parent)?.sync_all()?;
    Ok(())
}
pub fn repair(application: &str) -> SpmResult<Vec<String>> {
    let path = super::references::descriptor_path(application)?.with_file_name("activation.json");
    let pending: PendingActivation = serde_json::from_slice(&std::fs::read(path)?)?;
    let plan: InstallationPlan = serde_json::from_slice(&std::fs::read(
        environments_dir()
            .join(".plans")
            .join(&pending.token)
            .join("plan.json"),
    )?)?;
    let excluded: Vec<_> = plan
        .applications
        .iter()
        .filter(|app| app.descriptor.application != application)
        .map(|app| app.descriptor.application.clone())
        .collect();
    activate(&pending.token, &excluded, &[])
}

/// Rollback reuses retained immutable objects and retains the stricter current
/// permission policy. Its own plan token gives the normal activation journal a
/// replayable source instead of inventing a second recovery protocol.
pub fn rollback(application: &str, generation: &str) -> SpmResult<Vec<String>> {
    crate::package::fetch::validate_package_name(application)?;
    if generation.len() != 64 || !generation.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(SpmError::other("Invalid generation identity"));
    }
    let descriptor = super::load_descriptor(
        &environments_dir()
            .join(application)
            .join(generation)
            .join("environment.json"),
    )?;
    if descriptor.application != application {
        return Err(SpmError::other("Generation belongs to another application"));
    }
    let facts = InstallFacts {
        application: application.into(),
        private_libraries: descriptor.providers.iter().filter(|p| !p.host).count(),
        host_libraries: descriptor.providers.iter().filter(|p| p.host).count(),
        desktop: false,
        unresolved: Vec::new(),
        advisory: AdvisoryEvidence::Unknown,
    };
    let mut recommendation = super::recommend::recommend_installation(&facts);
    recommendation.warnings.extend(descriptor.warnings.iter().cloned());
    let mut plan = InstallationPlan {
        scope: None,
        explicit_repository: Some(descriptor.objects[0].repository.clone()),
        token: String::new(),
        applications: vec![PreparedApplication {
            recommendation,
            dependency_evidence: Vec::new(),
            descriptor,
        }],
        download_bytes: 0,
        new_object_bytes: 0,
        reused_objects: 1,
        preparation_errors: Vec::new(),
    };
    plan.token = crate::util::hash::hash_bytes(&serde_json::to_vec(&plan)?);
    let directory = environments_dir().join(".plans").join(&plan.token);
    std::fs::create_dir_all(&directory)?;
    let bytes = serde_json::to_vec_pretty(&plan)?;
    use std::io::Write;
    let mut file = tempfile::NamedTempFile::new_in(&directory)?;
    file.write_all(&bytes)?;
    file.as_file().sync_all()?;
    file.persist(directory.join("plan.json"))
        .map_err(|error| SpmError::other(error.to_string()))?;
    activate(&plan.token, &[], &[])
}

fn evaluate_advisories(
    evidence: Option<&super::advisories::AdvisorySet>,
    descriptor: &EnvironmentDescriptor,
) -> AdvisoryEvidence {
    let Some(evidence) = evidence else {
        return AdvisoryEvidence::Unknown;
    };
    let mut result = AdvisoryEvidence::NoMatch;
    for object in &descriptor.objects {
        match evidence.evaluate(
            &object.repository,
            &object.name,
            &object.version,
            &object.architecture,
            chrono::Utc::now().timestamp(),
        ) {
            affected @ AdvisoryEvidence::Affected { .. } => return affected,
            AdvisoryEvidence::Stale => result = AdvisoryEvidence::Stale,
            AdvisoryEvidence::Unknown if result != AdvisoryEvidence::Stale => {
                result = AdvisoryEvidence::Unknown
            }
            _ => {}
        }
    }
    result
}

/// Compare versions only inside one selected repository. Equal priorities use
/// repository identity as a deterministic tie-break, never cross-distro versions.
pub(crate) fn select_provider<'a>(
    providers: &'a [crate::index::SonameProvider],
    name: &str,
    repository: Option<&str>,
    repos: &[(String, RepoConfig)],
) -> Option<&'a crate::index::SonameProvider> {
    providers
        .iter()
        .filter(|provider| {
            provider.pkg == name
                && repository.is_none_or(|repository| repository == provider.repo)
                && repos.iter().any(|(repository, config)| {
                    repository == &provider.repo && config.source == provider.source
                })
        })
        .min_by(|left, right| {
            let left_priority = repos
                .iter()
                .find(|(name, _)| name == &left.repo)
                .unwrap()
                .1
                .effective_priority();
            let right_priority = repos
                .iter()
                .find(|(name, _)| name == &right.repo)
                .unwrap()
                .1
                .effective_priority();
            left_priority
                .cmp(&right_priority)
                .then_with(|| left.repo.cmp(&right.repo))
                .then_with(|| {
                    if left.source == RepoSource::Deb {
                        Version::compare_debian(&right.version, &left.version)
                    } else {
                        Version::compare(&right.version, &left.version)
                    }
                })
        })
}
