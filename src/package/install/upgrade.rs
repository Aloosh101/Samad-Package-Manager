// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 astech team

use crate::config::repos;
use crate::db;
use crate::error::{SpmError, SpmResult};
use crate::index::SonameIndex;
use crate::package::transaction::TransactionEngine;
use crate::types::*;

pub fn upgrade_package(
    name: Option<&str>,
    strategy: VersionStrategy,
    preferred_format: Option<RepoSource>,
) -> SpmResult<()> {
    upgrade_selected(name, strategy, preferred_format, true)
}

fn upgrade_selected(
    name: Option<&str>,
    strategy: VersionStrategy,
    preferred_format: Option<RepoSource>,
    yes: bool,
) -> SpmResult<()> {
    let configured = repos::load_repos()?;
    // Repository update authenticates metadata before building this cached index.
    // Upgrade checks never fetch an unauthenticated live repo-index.json.
    let index = SonameIndex::load()?;
    let (environment_upgrades, environment_names) = upgrade_application_environments(
        name,
        strategy,
        preferred_format.as_ref(),
        yes,
        &index,
        &configured,
    )?;
    if name.is_some_and(|name| environment_names.contains(name)) {
        crate::output::result_message(format!(
            "Upgraded {environment_upgrades} application environment(s)"
        ));
        return Ok(());
    }
    db::with_write_lock(|conn| {
        let installed = if let Some(name) = name {
            let package = db::get_installed_package(conn, name)?
                .ok_or_else(|| SpmError::package_not_found(name))?;
            ensure_upgrade_managed(&package)?;
            vec![package]
        } else {
            db::list_installed_packages(conn)?
                .into_iter()
                .filter(|package| matches!(package.origin, InstallOrigin::Spm))
                .collect()
        };
        let mut upgraded = environment_upgrades;
        for previous in installed {
            if environment_names.contains(&previous.name) {
                continue;
            }
            // Earlier roots in this run may already have upgraded this dependency.
            let pkg = db::get_installed_package_by_id(
                conn,
                &PackageId::new(&previous.name, previous.format.clone()),
            )?
            .ok_or_else(|| SpmError::other("Package changed during upgrade"))?;
            ensure_upgrade_managed(&pkg)?;
            ensure_saved_repository(&pkg, &configured)?;
            let Some(version) = available_version(&pkg, &index, &configured) else {
                crate::output::step_info(format!(
                    "{} has no cached provider in configured repositories; preserving installed package",
                    pkg.name
                ));
                continue;
            };
            if !if pkg.format == PackageFormat::Deb {
                Version::compare_debian(&version, &pkg.version).is_gt()
            } else {
                should_upgrade(&pkg.version, &version)
            } {
                continue;
            }
            let mut root = PackageId::new_v(&pkg.name, pkg.format.clone(), &version);
            root.source_repo = index.get_providers(&pkg.name).and_then(|providers| {
                providers
                    .iter()
                    .filter(|provider| {
                        provider.pkg == pkg.name
                            && provider.version == version
                            && pkg
                                .source_repo
                                .as_ref()
                                .is_none_or(|repo| repo == &provider.repo)
                            && provider.source == format_to_source(&pkg.format)
                            && configured.iter().any(|(name, config)| {
                                name == &provider.repo && config.source == provider.source
                            })
                    })
                    .min_by_key(|provider| provider.priority)
                    .map(|provider| provider.repo.clone())
            });
            let resolved = crate::package::resolver::resolve_dependencies_preferred(
                &root,
                strategy,
                preferred_format.clone(),
            )?;
            validate_resolved_upgrade(&root, &resolved)?;
            let engine = TransactionEngine::for_upgrade(conn);
            let mut plan = engine.plan_install(&pkg.name, &resolved)?;
            let state = engine.fetch_and_resolve_libs(&plan, false, false)?;
            for removed in &state.removed {
                if let Some(package) = db::get_installed_package(conn, removed)? {
                    ensure_upgrade_managed(&package)?;
                }
            }
            super::complete_plan(&mut plan, &state);
            TransactionEngine::display_plan(&plan);
            if !TransactionEngine::approve_plan(&plan, yes)? {
                return Err(SpmError::other("Upgrade cancelled"));
            }
            engine.deploy_and_commit(plan, state, false)?;
            upgraded += 1;
        }
        crate::output::result_message(format!("Upgraded {upgraded} package transaction(s)"));
        Ok(())
    })
}

fn upgrade_application_environments(
    name: Option<&str>,
    strategy: VersionStrategy,
    preferred: Option<&RepoSource>,
    yes: bool,
    index: &SonameIndex,
    configured: &[(String, RepoConfig)],
) -> SpmResult<(usize, std::collections::HashSet<String>)> {
    let installed = db::with_read_lock(db::list_installed_packages)?;
    let mut names = std::collections::HashSet::new();
    let mut targets = std::collections::BTreeMap::new();
    for package in installed {
        if name.is_some_and(|name| name != package.name)
            || !crate::package::environment::references::descriptor_path(&package.name)?.is_file()
        {
            continue;
        }
        ensure_upgrade_managed(&package)?;
        names.insert(package.name.clone());
        if preferred.is_some_and(|source| *source != format_to_source(&package.format)) {
            return Err(SpmError::other(
                "Changing an application environment's format requires explicit migration",
            ));
        }
        ensure_saved_repository(&package, configured)?;
        let Some(version) = available_version(&package, index, configured) else {
            return Err(SpmError::other(format!("{} has no eligible build in its saved repository; refresh or explicitly select another channel", package.name)));
        };
        let newer = if package.format == PackageFormat::Deb {
            Version::compare_debian(&version, &package.version).is_gt()
        } else {
            should_upgrade(&package.version, &version)
        };
        if !newer {
            continue;
        }
        let mut target = PackageId::new_v(&package.name, package.format.clone(), &version);
        target.source_repo = index.get_providers(&package.name).and_then(|providers| {
            providers
                .iter()
                .filter(|provider| {
                    provider.version == version
                        && provider.source == format_to_source(&package.format)
                        && package
                            .source_repo
                            .as_ref()
                            .is_none_or(|repo| repo == &provider.repo)
                })
                .min_by_key(|provider| provider.priority)
                .map(|provider| provider.repo.clone())
        });
        targets.insert(package.name, target);
    }
    if targets.is_empty() {
        return Ok((0, names));
    }
    let selected: Vec<_> = targets.keys().cloned().collect();
    let plan =
        crate::package::environment::install::prepare_targets(&selected, &targets, strategy)?;
    for application in &plan.applications {
        crate::output::step_info(format!(
            "{}: environment upgrade, preserving {:?} permissions",
            application.descriptor.application, application.descriptor.permissions
        ));
    }
    let requested: Vec<_> = selected.iter().map(String::as_str).collect();
    if !crate::verify::prompt_before_install(&requested, &requested, yes)? {
        return Err(SpmError::other("Environment upgrade cancelled"));
    }
    let outcomes = crate::package::environment::install::activate(&plan.token, &[], &[])?;
    let failed = outcomes.iter().any(|outcome| {
        outcome.starts_with("Incomplete ")
            || outcome.starts_with("Blocked ")
            || outcome.starts_with("Not prepared ")
    });
    let upgraded = outcomes
        .iter()
        .filter(|outcome| outcome.starts_with("Installed "))
        .count();
    for outcome in outcomes {
        crate::output::step_info(outcome);
    }
    if failed {
        return Err(SpmError::other("Some application environments could not be upgraded; existing generations are retained"));
    }
    Ok((upgraded, names))
}

fn ensure_upgrade_managed(package: &InstalledPackage) -> SpmResult<()> {
    if matches!(package.origin, InstallOrigin::Foreign) {
        return Err(SpmError::other(
            "Foreign system packages must be upgraded using their native package manager",
        ));
    }
    Ok(())
}

fn ensure_saved_repository(
    package: &InstalledPackage,
    configured: &[(String, RepoConfig)],
) -> SpmResult<()> {
    if let Some(repository) = package.source_repo.as_deref() {
        if !configured.iter().any(|(name, _)| name == repository) {
            return Err(SpmError::config(format!("Saved repository '{repository}' for {} is unavailable or disabled; no fallback selected", package.name)));
        }
    }
    Ok(())
}

fn available_version(
    pkg: &InstalledPackage,
    index: &SonameIndex,
    configured: &[(String, RepoConfig)],
) -> Option<String> {
    let providers: Vec<_> = index
        .get_providers(&pkg.name)?
        .iter()
        .filter(|provider| provider.source == format_to_source(&pkg.format))
        .cloned()
        .collect();
    crate::package::environment::install::select_provider(
        &providers,
        &pkg.name,
        pkg.source_repo.as_deref(),
        configured,
    )
    .map(|provider| provider.version.clone())
}

fn validate_resolved_upgrade(
    root: &PackageId,
    graph: &crate::package::resolver::ResolvedGraph,
) -> SpmResult<()> {
    if !graph.unresolved.is_empty()
        || !graph.unresolved_deps.is_empty()
        || !graph.metadata_conflicts.is_empty()
    {
        return Err(SpmError::resolution_failed(
            "Upgrade has unresolved dependencies or metadata conflicts",
        ));
    }
    if !graph.topological_order.iter().any(|package| {
        package.name == root.name
            && package.format == root.format
            && package.version == root.version
            && root
                .source_repo
                .as_ref()
                .is_none_or(|repo| package.source_repo.as_ref() == Some(repo))
    }) {
        return Err(SpmError::resolution_failed(
            "Resolver did not preserve the exact upgrade target",
        ));
    }
    Ok(())
}

fn format_to_source(format: &PackageFormat) -> RepoSource {
    match format {
        PackageFormat::Deb => RepoSource::Deb,
        PackageFormat::Rpm => RepoSource::Rpm,
        PackageFormat::Sam => RepoSource::Native,
    }
}
fn should_upgrade(installed_ver: &str, available_ver: &str) -> bool {
    installed_ver.is_empty() || Version::compare(available_ver, installed_ver).is_gt()
}

/// Upgrade managed packages through resolved transactions. Absent-repository,
/// manual, unknown and foreign packages are preserved; removal remains explicit.
pub fn dist_upgrade_packages(yes: bool) -> SpmResult<()> {
    upgrade_selected(None, VersionStrategy::default(), None, yes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn installed_fixture() -> InstalledPackage {
        InstalledPackage {
            name: "fixture".into(),
            version: "1".into(),
            format: PackageFormat::Sam,
            install_type: InstallType::Native,
            manifest: None,
            install_date: String::new(),
            source_repo: None,
            store_hash: None,
            origin: InstallOrigin::Spm,
        }
    }

    #[test]
    fn upgrade_selects_exact_highest_configured_provider_and_rejects_foreign() {
        let mut index = SonameIndex::new();
        for (repo, package, version, source) in [
            ("trusted", "fixture", "2", RepoSource::Native),
            ("trusted", "fixture", "3", RepoSource::Native),
            ("removed-repo", "fixture", "99", RepoSource::Native),
            ("trusted", "other-package", "999", RepoSource::Native),
            ("trusted", "fixture", "100", RepoSource::Deb),
        ] {
            index.insert_provider(
                "fixture",
                crate::index::SonameProvider {
                    source,
                    repo: repo.into(),
                    pkg: package.into(),
                    version: version.into(),
                    priority: 100,
                },
            );
        }
        let config: RepoConfig =
            serde_json::from_value(serde_json::json!({"source": "native"})).unwrap();
        let mut package = installed_fixture();
        assert_eq!(
            available_version(&package, &index, &[("trusted".into(), config)]),
            Some("3".into())
        );
        package.origin = InstallOrigin::Foreign;
        assert!(ensure_upgrade_managed(&package).is_err());
    }

    #[test]
    fn upgrades_preserve_channel_even_when_other_priorities_and_versions_change() {
        let mut package = installed_fixture();
        package.source_repo = Some("saved".into());
        let mut index = SonameIndex::new();
        for (repository, version) in [("saved", "2"), ("rolling", "99")] {
            index.insert_provider(
                "fixture",
                crate::index::SonameProvider {
                    source: RepoSource::Native,
                    repo: repository.into(),
                    pkg: "fixture".into(),
                    version: version.into(),
                    priority: 1,
                },
            );
        }
        let config = |priority| {
            serde_json::from_value::<RepoConfig>(
                serde_json::json!({"source":"native","priority":priority}),
            )
            .unwrap()
        };
        let configured = vec![("saved".into(), config(100)), ("rolling".into(), config(1))];
        assert_eq!(
            available_version(&package, &index, &configured),
            Some("2".into())
        );
        assert!(ensure_saved_repository(&package, &configured[1..]).is_err());
        assert_eq!(available_version(&package, &index, &configured[1..]), None);
    }

    #[test]
    fn upgrade_resolution_must_preserve_exact_target_and_resolve_dependencies() {
        let root = PackageId::new_v("fixture", PackageFormat::Sam, "2");
        let mut graph = crate::package::resolver::ResolvedGraph::new(vec![PackageId::new_v(
            "fixture",
            PackageFormat::Sam,
            "3",
        )]);
        assert!(validate_resolved_upgrade(&root, &graph).is_err());
        graph.topological_order = vec![root.clone()];
        assert!(validate_resolved_upgrade(&root, &graph).is_ok());
        graph
            .unresolved
            .push(PackageId::new("missing", PackageFormat::Sam));
        assert!(validate_resolved_upgrade(&root, &graph).is_err());
    }

    #[test]
    fn test_format_to_source_deb() {
        assert_eq!(format_to_source(&PackageFormat::Deb), RepoSource::Deb);
    }

    #[test]
    fn test_format_to_source_rpm() {
        assert_eq!(format_to_source(&PackageFormat::Rpm), RepoSource::Rpm);
    }

    #[test]
    fn test_format_to_source_sam() {
        assert_eq!(format_to_source(&PackageFormat::Sam), RepoSource::Native);
    }

    #[test]
    fn test_should_upgrade_empty_installed() {
        assert!(should_upgrade("", "2.0"));
    }

    #[test]
    fn test_should_upgrade_newer_available() {
        assert!(should_upgrade("1.0", "2.0"));
    }

    #[test]
    fn test_should_upgrade_same_version() {
        assert!(!should_upgrade("1.0", "1.0"));
    }

    #[test]
    fn test_should_upgrade_older_available() {
        assert!(!should_upgrade("2.0", "1.0"));
    }

    #[test]
    fn test_should_upgrade_with_epoch() {
        assert!(should_upgrade("1:1.0", "2:1.0"));
    }

    #[test]
    fn test_should_upgrade_empty_both() {
        assert!(should_upgrade("", ""));
    }
}
