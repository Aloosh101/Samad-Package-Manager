// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 astech team

mod cache;
mod graph;

pub use cache::bump_dep_cache_epoch;
pub use graph::{
    Alternative, ConflictSuggestion, ConflictSuggestionKind, ConflictType, MetadataConflict,
    ResolvedGraph, UnresolvedDep, UnresolvedReason,
};

use std::collections::{HashMap, HashSet, VecDeque};

use crate::error::SpmResult;
use crate::index::SonameIndex;
use crate::package::solver;
use crate::types::{PackageId, RepoSource, VersionStrategy};
use cache::DependencyCache;

pub struct ResolverConfig {
    pub strategy: VersionStrategy,
    pub preferred_source: Option<RepoSource>,
    pub prefer_newest: bool,
    pub enable_cache: bool,
}

impl Default for ResolverConfig {
    fn default() -> Self {
        Self {
            strategy: VersionStrategy::PreferStable,
            preferred_source: None,
            prefer_newest: false,
            enable_cache: true,
        }
    }
}

pub struct Resolver {
    pub index: SonameIndex,
    pub repos: Vec<(String, crate::types::RepoConfig)>,
    pub cache: DependencyCache,
    pub config: ResolverConfig,
}

impl Resolver {
    pub fn new() -> SpmResult<Self> {
        let index = SonameIndex::load()?;
        let repos = crate::config::repos::load_repos()?;
        Ok(Self {
            index,
            repos,
            cache: DependencyCache::new(),
            config: ResolverConfig::default(),
        })
    }

    pub fn with_config(config: ResolverConfig) -> SpmResult<Self> {
        let mut resolver = Self::new()?;
        resolver.config = config;
        Ok(resolver)
    }

    pub fn resolve(&mut self, root: &PackageId) -> SpmResult<ResolvedGraph> {
        self.cache
            .set_scope(crate::util::hash::hash_bytes(&serde_json::to_vec(
                &self.index,
            )?));
        let strategy_val = match self.config.strategy {
            VersionStrategy::PreferStable => 0u8,
            VersionStrategy::PreferNewest => 1u8,
        };

        let source_tag = match self.config.preferred_source {
            None => 0,
            Some(RepoSource::Deb) => 1,
            Some(RepoSource::Rpm) => 2,
            Some(RepoSource::Native) => 3,
        };
        let strategy_val = strategy_val | (source_tag << 1);

        if self.config.enable_cache {
            if let Some(cached) = self.cache.get(root, strategy_val) {
                solver::explain_requirements(&self.index, &cached)?;
                let graph = self.phase3_detect_cycles(&cached);
                return Ok(self.phase5_classify_unresolved(self.phase4_detect_conflicts(graph)));
            }
        }

        let base = self.phase1_collect_packages(root)?;
        let solved = self.phase2_sat_solve(root, &base)?;
        solver::explain_requirements(&self.index, &solved)?;
        let with_cycles = self.phase3_detect_cycles(&solved);
        let with_conflicts = self.phase4_detect_conflicts(with_cycles);
        let final_graph = self.phase5_classify_unresolved(with_conflicts);

        if self.config.enable_cache {
            self.cache.set(root, strategy_val, solved);
        }

        Ok(final_graph)
    }

    fn phase1_collect_packages(&self, root: &PackageId) -> SpmResult<Vec<PackageId>> {
        let format = root.format.clone();
        let mut collected = Vec::new();
        let mut seen = HashSet::new();
        let mut queue = VecDeque::new();
        queue.push_back(root.name.clone());

        while let Some(name) = queue.pop_front() {
            if !seen.insert(name.clone()) {
                continue;
            }

            let pid = PackageId::new(&name, format.clone());
            collected.push(pid);

            if let Some(requires) = self.index.get_requires(&name) {
                for dep_str in requires.iter() {
                    let dep_name = solver::extract_dep_name(dep_str);
                    if !seen.contains(dep_name) {
                        queue.push_back(dep_name.to_string());
                    }
                }
            }
        }

        Ok(collected)
    }

    fn phase2_sat_solve(
        &self,
        root: &PackageId,
        _collected: &[PackageId],
    ) -> SpmResult<Vec<PackageId>> {
        solver::resolve_with_index(
            &root.name,
            root.format.clone(),
            self.config.strategy,
            self.config.preferred_source.clone(),
            {
                let mut index = self.index.clone();
                if let Some(repo) = &root.source_repo {
                    if let Some(entry) = index.entries.get_mut(&root.name) {
                        entry.providers.retain(|provider| &provider.repo == repo);
                    }
                }
                index
            },
            (!root.version.is_empty()).then_some(root.version.as_str()),
        )
    }

    fn phase3_detect_cycles(&self, packages: &[PackageId]) -> ResolvedGraph {
        fn visit(node: usize, edges: &[Vec<usize>], state: &mut [u8], order: &mut Vec<usize>) {
            if state[node] != 0 {
                return;
            }
            state[node] = 1;
            for &dependency in &edges[node] {
                visit(dependency, edges, state, order);
            }
            state[node] = 2;
            order.push(node);
        }
        let positions: HashMap<&str, usize> = packages
            .iter()
            .enumerate()
            .map(|(index, package)| (package.name.as_str(), index))
            .collect();
        let edges: Vec<Vec<usize>> = packages
            .iter()
            .map(|package| {
                solver::selected_dependency_names(&self.index, package, packages)
                    .iter().filter_map(|name| positions.get(name.as_str()).copied()).collect()
            })
            .collect();
        let mut order = Vec::with_capacity(packages.len());
        let mut state = vec![0; packages.len()];
        for node in 0..packages.len() {
            visit(node, &edges, &mut state, &mut order);
        }
        let mut graph = ResolvedGraph::new(
            order
                .into_iter()
                .map(|index| packages[index].clone())
                .collect(),
        );
        graph.cycles = self.tarjan_scc(packages);
        graph
    }

    fn tarjan_scc(&self, packages: &[PackageId]) -> Vec<Vec<PackageId>> {
        struct Traversal<'a> {
            packages: &'a [PackageId],
            edges: Vec<Vec<usize>>,
            discovered: Vec<Option<usize>>,
            low: Vec<usize>,
            on_stack: Vec<bool>,
            stack: Vec<usize>,
            next: usize,
            cycles: Vec<Vec<PackageId>>,
        }

        impl Traversal<'_> {
            fn visit(&mut self, node: usize) {
                let index = self.next;
                self.next += 1;
                self.discovered[node] = Some(index);
                self.low[node] = index;
                self.on_stack[node] = true;
                self.stack.push(node);
                for edge in 0..self.edges[node].len() {
                    let dependency = self.edges[node][edge];
                    if let Some(discovered) = self.discovered[dependency] {
                        if self.on_stack[dependency] {
                            self.low[node] = self.low[node].min(discovered);
                        }
                    } else {
                        self.visit(dependency);
                        self.low[node] = self.low[node].min(self.low[dependency]);
                    }
                }
                if self.low[node] == index {
                    let mut component = Vec::new();
                    loop {
                        let member = self.stack.pop().expect("active SCC member");
                        self.on_stack[member] = false;
                        component.push(self.packages[member].clone());
                        if member == node {
                            break;
                        }
                    }
                    if component.len() > 1 || self.edges[node].contains(&node) {
                        self.cycles.push(component);
                    }
                }
            }
        }

        let positions: HashMap<&str, usize> = packages
            .iter()
            .enumerate()
            .map(|(index, package)| (package.name.as_str(), index))
            .collect();
        let edges = packages
            .iter()
            .map(|package| {
                solver::selected_dependency_names(&self.index, package, packages)
                    .iter().filter_map(|name| positions.get(name.as_str()).copied()).collect()
            })
            .collect();
        let mut traversal = Traversal {
            packages,
            edges,
            discovered: vec![None; packages.len()],
            low: vec![0; packages.len()],
            on_stack: vec![false; packages.len()],
            stack: Vec::new(),
            next: 0,
            cycles: Vec::new(),
        };
        for node in 0..packages.len() {
            if traversal.discovered[node].is_none() {
                traversal.visit(node);
            }
        }
        traversal.cycles
    }

    fn phase4_detect_conflicts(&self, graph: ResolvedGraph) -> ResolvedGraph {
        let mut graph = graph;
        let mut conflicts = Vec::new();

        let mut version_map: HashMap<&str, (&PackageId, &str)> = HashMap::new();
        for pkg in &graph.topological_order {
            if let Some(&(existing, _)) = version_map.get(pkg.name.as_str()) {
                if existing.version != pkg.version {
                    conflicts.push(MetadataConflict {
                        package: pkg.name.clone(),
                        conflicts_with: existing.name.clone(),
                        conflict_type: ConflictType::SameBatch,
                    });
                }
            }
            version_map.insert(pkg.name.as_str(), (pkg, &pkg.version));
        }

        graph.metadata_conflicts = conflicts;
        graph
    }

    fn phase5_classify_unresolved(&self, graph: ResolvedGraph) -> ResolvedGraph {
        graph
    }
}

pub fn resolve_dependencies(
    pid: &PackageId,
    strategy: VersionStrategy,
) -> SpmResult<ResolvedGraph> {
    resolve_dependencies_preferred(pid, strategy, None)
}

pub fn resolve_dependencies_preferred(
    pid: &PackageId,
    strategy: VersionStrategy,
    preferred_source: Option<RepoSource>,
) -> SpmResult<ResolvedGraph> {
    let config = ResolverConfig {
        strategy,
        preferred_source,
        prefer_newest: strategy == VersionStrategy::PreferNewest,
        enable_cache: true,
    };
    let mut resolver = Resolver::with_config(config)?;
    resolver.resolve(pid)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::PackageFormat;

    fn resolver_with_packages(requirements: &[(&str, &[&str])]) -> Resolver {
        let mut index = SonameIndex::new();
        for (name, dependencies) in requirements {
            index.insert_provider(
                name,
                crate::index::SonameProvider {
                    source: RepoSource::Native,
                    repo: "fixture".into(),
                    pkg: (*name).into(),
                    version: "1.2".into(),
                    priority: 1,
                },
            );
            index.set_requires(
                name,
                dependencies.iter().map(|name| (*name).into()).collect(),
            );
        }
        Resolver {
            index,
            repos: Vec::new(),
            cache: DependencyCache::new(),
            config: ResolverConfig::default(),
        }
    }

    #[test]
    fn unsupported_constraint_cannot_be_weakened_to_any_version() {
        let mut resolver =
            resolver_with_packages(&[("root", &["available (!= 9)"]), ("available", &[])]);
        assert!(resolver
            .resolve(&PackageId::new("root", PackageFormat::Sam))
            .is_err());
    }

    #[test]
    fn alternatives_try_an_available_version_and_cache_tracks_metadata_changes() {
        let mut resolver = resolver_with_packages(&[
            ("root", &["missing (>= 8) | available (>= 1)"]),
            ("available", &[]),
        ]);
        let root = PackageId::new("root", PackageFormat::Sam);
        let graph = resolver.resolve(&root).unwrap();
        assert_eq!(graph.all_package_names(), vec!["available", "root"]);
        resolver
            .index
            .set_requires("root", vec!["missing-only".into()]);
        assert!(resolver.resolve(&root).is_err());
    }

    #[test]
    fn capability_provider_must_satisfy_its_package_dependencies() {
        let mut resolver = resolver_with_packages(&[
            ("fixture-root", &["libfixture.so.1"]),
            ("fixture-provider", &["missing-provider-dependency"]),
        ]);
        resolver.index.insert_provider(
            "libfixture.so.1",
            crate::index::SonameProvider {
                source: RepoSource::Native,
                repo: "fixture".into(),
                pkg: "fixture-provider".into(),
                version: "1.2".into(),
                priority: 1,
            },
        );
        resolver.index.set_requires("libfixture.so.1", Vec::new());
        assert!(resolver
            .resolve(&PackageId::new("fixture-root", PackageFormat::Sam))
            .is_err());
    }

    #[test]
    fn explicit_root_version_and_format_are_not_silently_replaced() {
        let mut resolver = resolver_with_packages(&[("fixture-root", &[])]);
        assert!(resolver
            .resolve(&PackageId::new_v("fixture-root", PackageFormat::Sam, "9"))
            .is_err());
        assert!(resolver
            .resolve(&PackageId::new("fixture-root", PackageFormat::Deb))
            .is_err());
    }

    #[test]
    fn repeated_dependency_constraints_are_intersected() {
        let mut resolver = resolver_with_packages(&[
            (
                "fixture-root",
                &["fixture-dep (>= 2)", "fixture-dep (<< 2)"],
            ),
            ("fixture-dep", &[]),
        ]);
        assert!(resolver
            .resolve(&PackageId::new("fixture-root", PackageFormat::Sam))
            .is_err());
    }

    #[test]
    fn dependencies_are_ordered_before_their_consumers() {
        let mut resolver = resolver_with_packages(&[("aaa-root", &["zzz-dep"]), ("zzz-dep", &[])]);
        let graph = resolver
            .resolve(&PackageId::new("aaa-root", PackageFormat::Sam))
            .unwrap();
        assert_eq!(graph.all_package_names(), vec!["zzz-dep", "aaa-root"]);
    }

    #[test]
    fn resolver_uses_supplied_index_and_real_root_version() {
        let mut resolver = resolver_with_packages(&[("fixture-root", &[])]);
        let result = resolver
            .resolve(&PackageId::new("fixture-root", PackageFormat::Sam))
            .unwrap();
        assert_eq!(
            result.topological_order,
            vec![{
                let mut id = PackageId::new_v("fixture-root", PackageFormat::Sam, "1.2");
                id.source_repo = Some("fixture".into());
                id
            }]
        );
    }

    #[test]
    fn resolver_rejects_unsatisfiable_transitive_dependency() {
        let mut resolver = resolver_with_packages(&[
            ("fixture-root", &["fixture-child"]),
            ("fixture-child", &["missing-fixture-dep"]),
        ]);
        assert!(resolver
            .resolve(&PackageId::new("fixture-root", PackageFormat::Sam))
            .is_err());
    }

    #[test]
    fn cached_result_preserves_cycle_diagnostics() {
        let mut resolver = resolver_with_packages(&[
            ("fixture-root", &["fixture-child"]),
            ("fixture-child", &["fixture-root"]),
        ]);
        let root = PackageId::new("fixture-root", PackageFormat::Sam);
        let first = resolver.resolve(&root).unwrap();
        let second = resolver.resolve(&root).unwrap();
        assert_eq!(first.cycles.len(), 1);
        assert_eq!(first.cycles, second.cycles);
    }

    #[test]
    fn detects_self_dependency_cycle() {
        let mut index = SonameIndex::new();
        index.insert_provider(
            "self-cycle",
            crate::index::SonameProvider {
                source: RepoSource::Native,
                repo: "fixture".into(),
                pkg: "self-cycle".into(),
                version: "1".into(),
                priority: 1,
            },
        );
        index.set_requires("self-cycle", vec!["self-cycle".into()]);
        let resolver = Resolver {
            index,
            repos: Vec::new(),
            cache: DependencyCache::new(),
            config: ResolverConfig::default(),
        };
        let mut package = PackageId::new("self-cycle", crate::types::PackageFormat::Sam);
        package.version = "1".into();
        package.source_repo = Some("fixture".into());
        let cycles = resolver.tarjan_scc(std::slice::from_ref(&package));
        assert_eq!(cycles, vec![vec![package]]);
    }

    #[test]
    fn test_resolved_graph_default() {
        let g = ResolvedGraph::default();
        assert!(g.topological_order.is_empty());
        assert!(g.cycles.is_empty());
        assert!(g.unresolved.is_empty());
        assert!(g.metadata_conflicts.is_empty());
        assert!(g.unresolved_deps.is_empty());
        assert!(g.alternatives.is_empty());
    }

    #[test]
    fn test_metadata_conflict_types() {
        let mc1 = MetadataConflict {
            package: "nginx".into(),
            conflicts_with: "apache".into(),
            conflict_type: ConflictType::SystemInstalled,
        };
        let mc2 = MetadataConflict {
            package: "nginx".into(),
            conflicts_with: "lighttpd".into(),
            conflict_type: ConflictType::SameBatch,
        };
        assert_eq!(mc1.conflict_type, ConflictType::SystemInstalled);
        assert_eq!(mc2.conflict_type, ConflictType::SameBatch);
        assert_ne!(mc1.conflict_type, mc2.conflict_type);
    }

    #[test]
    fn test_bump_dep_cache_epoch() {
        bump_dep_cache_epoch();
    }

    #[test]
    fn test_unresolved_reason_display() {
        assert!(matches!(
            UnresolvedReason::NotInRepos,
            UnresolvedReason::NotInRepos
        ));
        assert!(matches!(
            UnresolvedReason::VersionConflict,
            UnresolvedReason::VersionConflict
        ));
        assert!(matches!(
            UnresolvedReason::CircularDependency,
            UnresolvedReason::CircularDependency
        ));
        assert!(matches!(
            UnresolvedReason::MissingProvider,
            UnresolvedReason::MissingProvider
        ));
    }

    #[test]
    fn test_alternative_struct() {
        let alt = Alternative {
            name: "libssl".into(),
            format: PackageFormat::Deb,
            version: "1.1.1".into(),
            source: RepoSource::Deb,
            priority: 50,
        };
        assert_eq!(alt.name, "libssl");
        assert_eq!(alt.priority, 50);
    }

    #[test]
    fn test_resolved_graph_builder() {
        let pkg = PackageId::new("test", PackageFormat::Deb);
        let graph = ResolvedGraph::new(vec![pkg.clone()])
            .with_cycles(vec![vec![pkg.clone()]])
            .with_unresolved(vec![])
            .with_metadata_conflicts(vec![])
            .with_alternatives(vec![]);
        assert_eq!(graph.topological_order.len(), 1);
        assert_eq!(graph.cycles.len(), 1);
    }

    #[test]
    fn test_dependency_cache() {
        let mut cache = DependencyCache::new();
        let pkg = PackageId::new("test", PackageFormat::Deb);
        let deps = vec![PackageId::new("dep1", PackageFormat::Deb)];
        cache.set(&pkg, 0, deps.clone());
        let cached = cache.get(&pkg, 0);
        assert!(cached.is_some());
        assert_eq!(cached.unwrap().len(), 1);
        cache.invalidate_all();
        assert!(cache.get(&pkg, 0).is_none());
    }

    #[test]
    fn test_resolve_dependencies_api() {
        if std::env::var("SPM_RESOLVER_TEST_CHILD").as_deref()
            != Ok("test_resolve_dependencies_api")
        {
            let root = tempfile::tempdir().unwrap();
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "package::resolver::tests::test_resolve_dependencies_api",
                    "--nocapture",
                ])
                .env("SPM_ROOT", root.path())
                .env("SPM_RESOLVER_TEST_CHILD", "test_resolve_dependencies_api")
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }
        let pid = PackageId::new("nonexistent-test-pkg", PackageFormat::Sam);
        let result = resolve_dependencies(&pid, VersionStrategy::PreferStable);
        // Missing packages cannot produce an executable install plan.
        assert!(result.is_err());
    }

    #[test]
    fn test_resolve_dependencies_preferred_api() {
        if std::env::var("SPM_RESOLVER_TEST_CHILD").as_deref()
            != Ok("test_resolve_dependencies_preferred_api")
        {
            let root = tempfile::tempdir().unwrap();
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "package::resolver::tests::test_resolve_dependencies_preferred_api",
                    "--nocapture",
                ])
                .env("SPM_ROOT", root.path())
                .env(
                    "SPM_RESOLVER_TEST_CHILD",
                    "test_resolve_dependencies_preferred_api",
                )
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }
        let pid = PackageId::new("nonexistent-test-pkg", PackageFormat::Sam);
        let result = resolve_dependencies_preferred(
            &pid,
            VersionStrategy::PreferStable,
            Some(RepoSource::Native),
        );
        // Missing packages cannot produce an executable install plan.
        assert!(result.is_err());
    }

    #[test]
    fn test_all_package_names() {
        let pkg1 = PackageId::new("a", PackageFormat::Deb);
        let pkg2 = PackageId::new("b", PackageFormat::Deb);
        let graph = ResolvedGraph::new(vec![pkg1, pkg2]);
        let names = graph.all_package_names();
        assert_eq!(names, vec!["a", "b"]);
    }

    #[test]
    fn test_conflict_suggestion() {
        let s = ConflictSuggestion {
            kind: ConflictSuggestionKind::Sandbox,
            description: "Install in sandbox".into(),
        };
        assert_eq!(s.kind, ConflictSuggestionKind::Sandbox);
    }
}
