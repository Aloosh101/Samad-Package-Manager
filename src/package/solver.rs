// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 astech team

use std::collections::HashSet;

use pubgrub::{Dependencies, DependencyConstraints, DependencyProvider, PubGrubError, Ranges};

use crate::error::{SpmError, SpmResult};
use crate::index::{SonameIndex, SonameProvider};
use crate::types::{PackageFormat, PackageId, RepoSource, Version, VersionStrategy};

const TRANSACTION_ROOT: &str = "\0spm-transaction-root";
type P = String;
type V = Version;
type VS = Ranges<V>;

/// Extract the package name from a dependency string, stripping version constraints.
/// "libssl.so.3()(64bit)" -> "libssl.so.3"
/// "libc6 (>= 2.31)" -> "libc6"
/// "libc6 >= 2.31" -> "libc6"
pub fn extract_dep_name(raw: &str) -> &str {
    crate::package::capability::name(raw)
}

/// Parse a single dependency string like `"libc6 >= 2.31"` or `"libc6 (>= 2.31)"`
/// into a package name and version range.
#[cfg(test)]
fn dep_string_to_range(raw: &str) -> (String, VS) {
    dep_string_to_range_in(raw, false)
}
fn dep_string_to_range_in(raw: &str, debian: bool) -> (String, VS) {
    match crate::package::capability::parse(raw) {
        Ok(requirement) => {
            let range = match requirement.constraint {
                Some((relation, version)) => {
                    use crate::package::capability::Relation::*;
                    let op = match relation { Equal => "=", Greater => ">", GreaterEqual => ">=", Less => "<", LessEqual => "<=" };
                    op_str_to_range_in(op, version, debian)
                }
                None => VS::full(),
            };
            (requirement.name.into(), range)
        }
        // Validation is mandatory before dependency resolution. A malformed
        // expression remains an unsatisfiable name, never an unconstrained edge.
        Err(_) => (format!("__spm_invalid_{}", crate::util::hash::hash_bytes(raw.as_bytes())), VS::empty()),
    }
}

fn op_str_to_range_in(op: &str, ver: &str, debian: bool) -> VS {
    let v = if debian {
        Version::parse_debian(ver)
    } else {
        Version::parse(ver)
    };
    match op {
        ">=" => VS::higher_than(v),
        ">" | ">>" => VS::strictly_higher_than(v),
        "<=" => VS::lower_than(v),
        "<" | "<<" => VS::strictly_lower_than(v),
        "=" => VS::singleton(v),
        _ => VS::full(),
    }
}

fn provider_version(provider: &SonameProvider) -> Version {
    if provider.source == RepoSource::Deb {
        Version::parse_debian(&provider.version)
    } else {
        Version::parse(&provider.version)
    }
}

fn validate_dependency_expression(raw: &str) -> SpmResult<()> {
    for alternative in raw.split('|') { crate::package::capability::parse(alternative.trim())?; }
    Ok(())
}

/// Match declared capability EVRs, rather than substituting the owning package's
/// version. Alias nodes still pin the actual owner package and its dependencies.
fn requirement_providers(index: &SonameIndex, raw: &str) -> SpmResult<Vec<SonameProvider>> {
    let requirement = crate::package::capability::parse(raw)?;
    let mut matches = Vec::new();
    for provider in index.get_providers(requirement.name).unwrap_or_default() {
        let capabilities = index.capabilities.get(requirement.name);
        let has_metadata = capabilities.is_some_and(|caps| caps.iter().any(|cap| same_provider(&cap.provider, provider)));
        let accepted = if has_metadata {
            capabilities.unwrap().iter().any(|cap| same_provider(&cap.provider, provider)
                && crate::package::candidate::supports_architecture(&cap.architecture)
                && requirement.overlaps(cap.version.as_deref(), cap.relation, provider.source == RepoSource::Deb))
        } else if provider.source == RepoSource::Rpm && provider.pkg != requirement.name {
            requirement.constraint.is_none()
        } else {
            requirement.accepts(Some(&provider.version), provider.source == RepoSource::Deb)
        };
        if accepted && !matches.iter().any(|other| same_provider(other, provider)) { matches.push(provider.clone()); }
    }
    Ok(matches)
}

fn same_provider(a: &SonameProvider, b: &SonameProvider) -> bool {
    a.source == b.source && a.repo == b.repo && a.pkg == b.pkg && a.version == b.version
}


/// Map a PubGrub solution (package-name + capability entries) to a deduplicated
/// list of real packages to install. Capabilities (*.so, file paths, rpmlib)
/// are resolved to their best-priority provider.
fn solution_to_packages(
    mut solution: Vec<(String, Version)>,
    provider: &SpmDepProvider,
    _format: &PackageFormat,
) -> SpmResult<Vec<PackageId>> {
    solution.sort_by(|a, b| a.0.cmp(&b.0));
    let mut packages = Vec::new();
    let mut seen = HashSet::new();
    for (name, version) in solution {
        let selected = provider
            .select_provider(&name, &VS::singleton(version))
            .ok_or_else(|| {
                SpmError::resolution_failed(format!("Selected provider disappeared for '{name}'"))
            })?;
        let format = match selected.source {
            RepoSource::Deb => PackageFormat::Deb,
            RepoSource::Rpm => PackageFormat::Rpm,
            RepoSource::Native => PackageFormat::Sam,
        };
        let mut package = PackageId::new_v(&selected.pkg, format, &selected.version);
        package.source_repo = Some(selected.repo.clone());
        package.candidate = provider
            .index
            .candidates
            .iter()
            .find(|candidate| candidate.matches(&package))
            .cloned();
        if let Some(existing) = packages.iter().find(|existing: &&PackageId| {
            existing.name == package.name && existing.format == package.format
        }) {
            if existing.version != package.version || existing.source_repo != package.source_repo {
                return Err(SpmError::resolution_failed(format!(
                    "Conflicting selected versions of '{}'",
                    package.name
                )));
            }
        }
        if seen.insert(package.clone()) {
            packages.push(package);
        }
    }
    Ok(packages)
}

pub struct SpmDepProvider {
    index: SonameIndex,
    strategy: VersionStrategy,
    preferred_source: Option<RepoSource>,
    unsupported_requirements: std::collections::HashMap<String, String>,
    transaction_root: Option<(String, VS)>,
}

impl SpmDepProvider {
    pub fn new(index: SonameIndex, strategy: VersionStrategy) -> Self {
        Self {
            index,
            strategy,
            preferred_source: None,
            unsupported_requirements: Default::default(),
            transaction_root: None,
        }
    }

    pub fn with_preferred_source(mut self, source: RepoSource) -> Self {
        self.preferred_source = Some(source);
        self
    }

    fn get_providers(&self, package: &str) -> Vec<SonameProvider> {
        self.index
            .get_providers(package)
            .map(|p| p.to_vec())
            .unwrap_or_default()
    }

    fn get_requires(&self, package: &str) -> Vec<String> {
        self.index
            .get_requires(package)
            .map(|r| r.to_vec())
            .unwrap_or_default()
    }

    fn select_provider(&self, package: &str, range: &VS) -> Option<SonameProvider> {
        let providers = self.get_providers(package);
        // Version relations are native to one format. Select the source before
        // applying bounds; never compare Debian and RPM versions as equivalents.
        let source = providers
            .iter()
            .min_by_key(|provider| {
                (
                    usize::from(
                        self.preferred_source
                            .as_ref()
                            .is_some_and(|source| *source != provider.source),
                    ),
                    provider.priority,
                    &provider.repo,
                )
            })
            .map(|provider| provider.source.clone());
        let mut candidates: Vec<_> = providers
            .into_iter()
            .filter(|provider| source.as_ref() == Some(&provider.source))
            .filter(|provider| range.contains(&provider_version(provider)))
            .collect();
        candidates.sort_by(|a, b| {
            let source_rank = |provider: &SonameProvider| {
                usize::from(
                    self.preferred_source
                        .as_ref()
                        .is_some_and(|source| *source != provider.source),
                )
            };
            match self.strategy {
                VersionStrategy::PreferStable => source_rank(a)
                    .cmp(&source_rank(b))
                    .then(a.priority.cmp(&b.priority))
                    .then_with(|| provider_version(b).cmp(&provider_version(a))),
                VersionStrategy::PreferNewest => provider_version(b)
                    .cmp(&provider_version(a))
                    .then_with(|| source_rank(a).cmp(&source_rank(b)))
                    .then(a.priority.cmp(&b.priority)),
            }
            .then_with(|| {
                let bytes = |provider: &SonameProvider| self.index.candidates.iter().find(|candidate|
                    candidate.repository == provider.repo && candidate.name == provider.pkg && candidate.version == provider.version
                ).map_or(u64::MAX, |candidate| candidate.size);
                bytes(a).cmp(&bytes(b))
            })
            .then(a.repo.cmp(&b.repo))
            .then(a.pkg.cmp(&b.pkg))
        });
        candidates.into_iter().next()
    }
}

impl DependencyProvider for SpmDepProvider {
    type P = P;
    type V = V;
    type VS = VS;
    type M = String;
    type Err = SpmError;
    type Priority = usize;

    fn choose_version(&self, _package: &P, range: &VS) -> Result<Option<V>, Self::Err> {
        if _package == TRANSACTION_ROOT && self.transaction_root.is_some() { return Ok(Some(Version::parse("0"))); }
        Ok(self
            .select_provider(_package, range)
            .map(|provider| provider_version(&provider)))
    }

    fn prioritize(
        &self,
        _package: &P,
        range: &VS,
        _conflicts_counts: &pubgrub::PackageResolutionStatistics,
    ) -> Self::Priority {
        if self.select_provider(_package, range).is_some() {
            1
        } else {
            usize::MAX
        }
    }

    fn get_dependencies(
        &self,
        package: &P,
        version: &V,
    ) -> Result<Dependencies<P, VS, Self::M>, Self::Err> {
        if package == TRANSACTION_ROOT {
            let (root, range) = self.transaction_root.as_ref().ok_or_else(|| SpmError::other("Missing transaction root"))?;
            return Ok(Dependencies::Available(std::iter::once((root.clone(), range.clone())).collect()));
        }
        let selected = self
            .select_provider(package, &VS::singleton(version.clone()))
            .ok_or_else(|| {
                SpmError::resolution_failed(format!(
                    "No provider for '{package}' version '{version}'"
                ))
            })?;
        if selected.pkg != *package {
            let owner = self
                .select_provider(&selected.pkg, &VS::singleton(version.clone()))
                .ok_or_else(|| {
                    SpmError::resolution_failed(format!(
                        "Missing package metadata for provider '{}'",
                        selected.pkg
                    ))
                })?;
            if owner.repo != selected.repo
                || owner.source != selected.source
                || owner.version != selected.version
            {
                return Err(SpmError::resolution_failed(format!(
                    "Ambiguous repository provider for '{package}'; refresh metadata or select a consistent source"
                )));
            }
            // The capability is not an independent package: require its actual
            // provider so non-ELF dependencies are included in the solution too.
            return Ok(Dependencies::Available(
                std::iter::once((selected.pkg, VS::singleton(version.clone()))).collect(),
            ));
        }
        if let Some(reason) = self.unsupported_requirements.get(&SonameIndex::provider_key(&selected)) {
            return Ok(Dependencies::Unavailable(format!("{} {} [{}]: {reason}", selected.pkg, selected.version, selected.repo)));
        }
        let requires = self.index.requires_for_provider(&selected).ok_or_else(|| {
            SpmError::resolution_failed(format!(
                "Version-specific metadata missing for '{}' in '{}'; run spm update",
                selected.pkg, selected.repo
            ))
        })?;
        for requirement in requires {
            validate_dependency_expression(requirement)?;
        }
        let constraints: DependencyConstraints<P, VS> = requires
            .iter()
            .map(|raw| {
                let name = extract_dep_name(raw);
                let source = self
                    .select_provider(name, &VS::full())
                    .map(|provider| provider.source)
                    .unwrap_or_else(|| selected.source.clone());
                dep_string_to_range_in(raw, source == RepoSource::Deb)
            })
            .filter(|(name, _)| !name.is_empty())
            .collect();
        Ok(Dependencies::Available(constraints))
    }
}

pub fn resolve_with_solver(
    root_package: &str,
    root_format: PackageFormat,
    strategy: VersionStrategy,
    preferred_source: Option<RepoSource>,
) -> SpmResult<Vec<PackageId>> {
    resolve_with_index(
        root_package,
        root_format,
        strategy,
        preferred_source,
        SonameIndex::load()?,
        None,
    )
}

/// Resolve against one consistent index snapshot; never silently weaken a failed solution.
pub(crate) fn resolve_with_index(
    root_package: &str,
    root_format: PackageFormat,
    strategy: VersionStrategy,
    preferred_source: Option<RepoSource>,
    mut index: SonameIndex,
    requested_version: Option<&str>,
) -> SpmResult<Vec<PackageId>> {
    // The requested root format is a constraint, not a source preference.
    if let Some(entry) = index.entries.get_mut(root_package) {
        entry.providers.retain(|provider| {
            matches!(
                (&root_format, &provider.source),
                (PackageFormat::Deb, RepoSource::Deb)
                    | (PackageFormat::Rpm, RepoSource::Rpm)
                    | (PackageFormat::Sam, RepoSource::Native)
            )
        });
    }
    // Normalize only providers reachable from the requested roots. Unrelated
    // repository syntax cannot abort a transaction or trigger host ABI scans.
    let mut queue: std::collections::VecDeque<_> = index.get_providers(root_package).unwrap_or_default().iter().cloned().collect();
    let mut visited = HashSet::new();
    let mut abi_cache = std::collections::HashMap::<String, bool>::new();
    let mut unsupported_requirements = std::collections::HashMap::new();
    while let Some(owner) = queue.pop_front() {
        let key = SonameIndex::provider_key(&owner);
        if !visited.insert(key.clone()) { continue; }
        let Some(values) = index.requires_for_provider(&owner).map(|values| values.to_vec()) else { continue; };
        let mut rewritten = Vec::new();
        for requirement in values {
            if let Err(error) = validate_dependency_expression(&requirement) {
                unsupported_requirements.insert(key.clone(), error.to_string());
                rewritten.push(requirement);
                continue;
            }
            let alias = format!("__spm_requirement_{}", crate::util::hash::hash_bytes(format!("{key}\0{requirement}").as_bytes()));
            let mut internally_satisfied = false;
            for alternative in requirement.split('|') {
                let alternative = alternative.trim();
                let parsed = crate::package::capability::parse(alternative)?;
                if owner.source == RepoSource::Rpm {
                    let supported = match abi_cache.get(alternative) {
                        Some(supported) => *supported,
                        None => {
                            let supported = crate::package::capability::engine_feature(&parsed).is_some() || crate::package::capability::host_abi(&parsed)?.is_some();
                            abi_cache.insert(alternative.to_owned(), supported);
                            supported
                        }
                    };
                    if supported { internally_satisfied = true; break; }
                }
                for candidate in requirement_providers(&index, alternative)? {
                    queue.push_back(candidate.clone());
                    index.insert_provider(&alias, candidate);
                }
            }
            if !internally_satisfied { rewritten.push(alias); }
        }
        index.provider_requirements.insert(key, rewritten);
    }
    let mut provider = SpmDepProvider::new(index, strategy);
    provider.unsupported_requirements = unsupported_requirements;
    if let Some(source) = preferred_source {
        provider = provider.with_preferred_source(source);
    }
    let root_range = requested_version
        .map(|version| {
            VS::singleton(if root_format == PackageFormat::Deb {
                Version::parse_debian(version)
            } else {
                Version::parse(version)
            })
        })
        .unwrap_or_else(VS::full);
    let root = provider
        .select_provider(root_package, &root_range)
        .ok_or_else(|| {
            SpmError::resolution_failed(format!(
                "No indexed provider for '{root_package}'; update repository metadata first"
            ))
        })?;
    let _ = root;
    provider.transaction_root = Some((root_package.to_owned(), root_range));
    match pubgrub::resolve(&provider, TRANSACTION_ROOT.to_owned(), Version::parse("0")) {
        Ok(solution) => {
            solution_to_packages(solution.into_iter().filter(|(name, _)| name != TRANSACTION_ROOT).collect(), &provider, &root_format)
        }
        Err(PubGrubError::NoSolution(explanation)) => Err(SpmError::resolution_failed(format!(
            "No compatible dependency solution for '{root_package}': {explanation:?}"
        ))),
        Err(error) => Err(SpmError::resolution_failed(format!(
            "Solver error for '{root_package}': {error:?}"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolution_carries_the_exact_authenticated_artifact() {
        let mut index = SonameIndex::new();
        for (version, repo, priority) in [("1", "stable", 1), ("2", "new", 2)] {
            index.insert_provider(
                "app",
                SonameProvider {
                    source: RepoSource::Deb,
                    repo: repo.into(),
                    pkg: "app".into(),
                    version: version.into(),
                    priority,
                },
            );
            index.set_requires("app", Vec::new());
            index
                .candidates
                .push(crate::package::candidate::PackageCandidate {
                    repository: repo.into(),
                    name: "app".into(),
                    version: version.into(),
                    architecture: "amd64".into(),
                    format: PackageFormat::Deb,
                    path: format!("pool/app-{version}.deb"),
                    digest_algorithm: "sha256".into(),
                    digest: version.repeat(64),
                    size: 123,
                    bases: vec![format!("https://{repo}.test")],
                });
        }
        let packages = resolve_with_index(
            "app",
            PackageFormat::Deb,
            VersionStrategy::PreferStable,
            None,
            index,
            None,
        )
        .unwrap();
        let artifact = packages[0].candidate.as_ref().unwrap();
        assert_eq!(artifact.repository, "stable");
        assert_eq!(artifact.version, "1");
        assert_eq!(artifact.path, "pool/app-1.deb");
    }

    #[test]
    fn requirements_follow_selected_provider_version() {
        let mut index = SonameIndex::new();
        for (version, priority, dependency) in [("1", 1, "old-dep"), ("2", 2, "missing-new-dep")] {
            index.insert_provider(
                "root",
                SonameProvider {
                    source: RepoSource::Native,
                    repo: format!("repo-{version}"),
                    pkg: "root".into(),
                    version: version.into(),
                    priority,
                },
            );
            index.set_requires("root", vec![dependency.into()]);
        }
        index.insert_provider(
            "old-dep",
            SonameProvider {
                source: RepoSource::Native,
                repo: "repo-1".into(),
                pkg: "old-dep".into(),
                version: "1".into(),
                priority: 1,
            },
        );
        index.set_requires("old-dep", Vec::new());
        let solved = resolve_with_index(
            "root",
            PackageFormat::Sam,
            VersionStrategy::PreferStable,
            None,
            index,
            None,
        )
        .unwrap();
        assert!(solved.iter().any(|package| package.name == "old-dep"));
        assert!(!solved
            .iter()
            .any(|package| package.name == "missing-new-dep"));
    }

    #[test]
    fn debian_strict_bounds_exclude_equal_version() {
        for raw in ["dependency (<< 2)", "dependency (>> 2)"] {
            let (_, range) = dep_string_to_range(raw);
            assert!(!range.contains(&Version::parse("2")), "{raw}");
        }
    }

    #[test]
    fn solver_selects_an_available_version_inside_constraint() {
        let mut index = SonameIndex::new();
        for version in ["1", "2"] {
            index.insert_provider(
                "dependency",
                SonameProvider {
                    source: RepoSource::Native,
                    repo: "fixture".into(),
                    pkg: "dependency".into(),
                    version: version.into(),
                    priority: 1,
                },
            );
        }
        let provider = SpmDepProvider::new(index, VersionStrategy::PreferNewest);
        let chosen = provider
            .choose_version(
                &"dependency".into(),
                &VS::strictly_lower_than(Version::parse("2")),
            )
            .unwrap();
        assert_eq!(chosen, Some(Version::parse("1")));
    }
}

/// Explain the selected closure against the original authenticated declarations.
/// This also checks that an alias solution did not lose a real package edge.
pub fn explain_requirements(index: &SonameIndex, packages: &[PackageId]) -> SpmResult<Vec<crate::package::capability::DependencyEvidence>> {
    explain_requirements_for_runtime(index, packages, true)
}

pub(crate) fn explain_requirements_for_runtime(index: &SonameIndex, packages: &[PackageId], allow_host: bool) -> SpmResult<Vec<crate::package::capability::DependencyEvidence>> {
    use crate::package::capability::{self, DependencyEvidence, Satisfaction};
    let mut evidence = Vec::new();
    for consumer in packages {
        for raw in index.requires_for_package(consumer).unwrap_or_default() {
            validate_dependency_expression(raw)?;
            let mut satisfied = None;
            for alternative in raw.split('|') {
                let requirement = capability::parse(alternative.trim())?;
                if consumer.format == PackageFormat::Rpm {
                    if let Some(version) = capability::engine_feature(&requirement) {
                        satisfied = Some(Satisfaction::Engine { feature_version: version.into() });
                        break;
                    }
                    if let Some((path, digest)) = if allow_host { capability::host_abi(&requirement)? } else { None } {
                        satisfied = Some(Satisfaction::HostAbi { path, digest });
                        break;
                    }
                }
                for provider in requirement_providers(index, alternative.trim())? {
                    if let Some(package) = packages.iter().find(|package| package.name == provider.pkg && package.version == provider.version
                        && package.source_repo.as_deref() == Some(provider.repo.as_str())
                        && matches!((&package.format, &provider.source), (PackageFormat::Deb, RepoSource::Deb) | (PackageFormat::Rpm, RepoSource::Rpm) | (PackageFormat::Sam, RepoSource::Native))) {
                        let cap = index.capabilities.get(requirement.name).into_iter().flatten().find(|cap| same_provider(&cap.provider, &provider)
                            && requirement.overlaps(cap.version.as_deref(), cap.relation, provider.source == RepoSource::Deb));
                        satisfied = Some(Satisfaction::Package {
                            repository: provider.repo.clone(), package: provider.pkg.clone(), package_version: provider.version.clone(),
                            architecture: cap.map(|cap| cap.architecture.clone()).or_else(|| package.candidate.as_ref().map(|c| c.architecture.clone())).unwrap_or_else(|| "unrecorded".into()),
                            provided_relation: cap.and_then(|cap| cap.relation),
                            provided_version: cap.and_then(|cap| cap.version.clone()).or_else(|| (provider.pkg == requirement.name).then(|| provider.version.clone())),
                            archive_bytes: package.candidate.as_ref().map_or(0, |c| c.size),
                        });
                        break;
                    }
                }
                if satisfied.is_some() { break; }
            }
            evidence.push(DependencyEvidence { consumer: consumer.name.clone(), requirement: raw.clone(), satisfaction: satisfied.ok_or_else(|| SpmError::resolution_failed(format!("{}: selected closure does not fulfill {raw}", consumer.name)))? });
        }
    }
    Ok(evidence)
}

pub(crate) fn selected_dependency_names(index: &SonameIndex, package: &PackageId, packages: &[PackageId]) -> Vec<String> {
    let mut result = Vec::new();
    for requirement in index.requires_for_package(package).unwrap_or_default() {
        for alternative in requirement.split('|') {
            if let Ok(providers) = requirement_providers(index, alternative.trim()) {
                for provider in providers {
                    if packages.iter().any(|p| p.name == provider.pkg && p.version == provider.version && p.source_repo.as_deref() == Some(provider.repo.as_str()))
                        && !result.contains(&provider.pkg) { result.push(provider.pkg); }
                }
            }
        }
    }
    result
}

#[cfg(test)]
mod capability_provider_tests {
    use super::*;
    #[test]
    fn langpack_uses_declared_capability_version_and_actual_provider_architecture() {
        let mut index = SonameIndex::new();
        for (package, owner_version, provided_version, architecture) in [
            ("language-data", "999", "2.37", std::env::consts::ARCH),
            ("real-language-data", "1", "2.39", std::env::consts::ARCH),
            ("wrong-architecture", "1", "2.99", "unsupported-machine"),
        ] {
            index.insert_capability("glibc-langpack", Some(provided_version.into()), architecture,
                SonameProvider { source: RepoSource::Rpm, repo: "fixture".into(), pkg: package.into(), version: owner_version.into(), priority: 1 });
        }
        let providers = requirement_providers(&index, "glibc-langpack >= 2.38").unwrap();
        assert_eq!(providers.len(), 1);
        assert_eq!(providers[0].pkg, "real-language-data");
        assert_eq!(providers[0].version, "1");
    }
}

#[cfg(test)]
mod reachable_requirement_regressions {
    use super::*;
    fn package(index:&mut SonameIndex,name:&str,requirements:&[&str]) {
        index.insert_capability(name,Some("1".into()),std::env::consts::ARCH,SonameProvider {source:RepoSource::Native,repo:"fixture".into(),pkg:name.into(),version:"1".into(),priority:1});
        index.set_requires(name,requirements.iter().map(|v|(*v).into()).collect());
    }
    #[test]
    fn opaque_rpm_style_capability_names_keep_unbalanced_parentheses() {
        let mut index=SonameIndex::new();
        package(&mut index,"app",&["Plasma)"]);
        package(&mut index,"provider",&[]);
        index.insert_capability("Plasma)",None,std::env::consts::ARCH,SonameProvider {source:RepoSource::Native,repo:"fixture".into(),pkg:"provider".into(),version:"1".into(),priority:1});
        let packages=resolve_with_index("app",PackageFormat::Sam,VersionStrategy::PreferStable,None,index,None).unwrap();
        assert!(packages.iter().any(|p|p.name=="provider"));
    }
    #[test]
    fn unrelated_unsupported_expression_does_not_poison_resolution() {
        let mut index=SonameIndex::new();
        package(&mut index,"app",&[]);
        package(&mut index,"unrelated",&["(unsupported if conditional)"]);
        assert_eq!(resolve_with_index("app",PackageFormat::Sam,VersionStrategy::PreferStable,None,index,None).unwrap().len(),1);
    }
    #[test]
    fn reachable_unsupported_requirement_is_not_discarded() {
        let mut index=SonameIndex::new();
        package(&mut index,"app",&["dependency"]);
        package(&mut index,"dependency",&["(unsupported if conditional)"]);
        let error=resolve_with_index("app",PackageFormat::Sam,VersionStrategy::PreferStable,None,index,None).unwrap_err().to_string();
        assert!(error.contains("dependency"),"{error}");
        assert!(error.contains("unsupported if conditional"),"{error}");
    }
}

#[cfg(test)]
mod root_backtracking_regressions {
    use super::*;
    #[test]
    fn unpinned_root_can_backtrack_but_explicit_version_cannot() {
        let mut index = SonameIndex::new();
        for (name, version, requirements) in [("app", "1", vec!["available".into()]), ("app", "2", vec!["missing".into()]), ("available", "1", vec![])] {
            index.insert_provider(name, SonameProvider { source: RepoSource::Native, repo: "fixture".into(), pkg: name.into(), version: version.into(), priority: 1 });
            index.set_requires(name, requirements);
        }
        let result = resolve_with_index("app", PackageFormat::Sam, VersionStrategy::PreferNewest, None, index.clone(), None).unwrap();
        assert_eq!(result.iter().find(|p| p.name == "app").unwrap().version, "1");
        assert!(result.iter().any(|p| p.name == "available"));
        assert!(resolve_with_index("app", PackageFormat::Sam, VersionStrategy::PreferNewest, None, index, Some("2")).is_err());
    }
}
