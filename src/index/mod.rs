// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 astech team

use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::error::SpmResult;
use crate::types::RepoSource;

pub mod deb;
pub mod rpm;
pub mod sam;

const SONAME_INDEX_VERSION: u32 = 3;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SonameIndex {
    #[serde(default)]
    pub candidates: Vec<crate::package::candidate::PackageCandidate>,
    pub version: u32,
    pub entries: HashMap<String, SonameEntry>,
    #[serde(default)]
    pub provider_requirements: HashMap<String, Vec<String>>,
    #[serde(default)]
    pub capabilities: HashMap<String, Vec<CapabilityProvider>>,
}

impl Default for SonameIndex {
    fn default() -> Self {
        Self::new()
    }
}

impl SonameIndex {
    pub fn new() -> Self {
        Self {
            version: SONAME_INDEX_VERSION,
            candidates: Vec::new(),
            entries: HashMap::new(),
            provider_requirements: HashMap::new(),
            capabilities: HashMap::new(),
        }
    }

    pub fn insert_provider(&mut self, soname: &str, provider: SonameProvider) {
        let entry = self
            .entries
            .entry(soname.to_string())
            .or_insert_with(|| SonameEntry {
                requires: Vec::new(),
                providers: Vec::new(),
            });
        entry.providers.push(provider);
    }

    pub fn insert_capability(&mut self, name: &str, version: Option<String>, architecture: &str, provider: SonameProvider) {
        self.insert_capability_range(name, version, None, architecture, provider);
    }

    pub fn insert_capability_range(&mut self, name: &str, version: Option<String>, relation: Option<crate::package::capability::Relation>, architecture: &str, provider: SonameProvider) {
        self.insert_provider(name, provider.clone());
        self.capabilities.entry(name.to_owned()).or_default().push(CapabilityProvider {
            provider, version, relation, architecture: architecture.to_owned(),
        });
    }

    pub fn set_requires(&mut self, soname: &str, requires: Vec<String>) {
        let entry = self
            .entries
            .entry(soname.to_string())
            .or_insert_with(|| SonameEntry {
                requires: Vec::new(),
                providers: Vec::new(),
            });
        entry.requires = requires.clone();
        // Associate metadata with the provider just registered, never overwrite
        // requirements belonging to an older version or a different repository.
        if let Some(provider) = entry
            .providers
            .last()
            .filter(|provider| provider.pkg == soname)
        {
            self.provider_requirements
                .insert(Self::provider_key(provider), requires);
        }
    }

    pub(crate) fn provider_key(provider: &SonameProvider) -> String {
        serde_json::to_string(&(
            &provider.source,
            &provider.repo,
            &provider.pkg,
            &provider.version,
        ))
        .expect("string-only provider identity serializes")
    }

    pub fn requires_for_provider(&self, provider: &SonameProvider) -> Option<&[String]> {
        self.provider_requirements
            .get(&Self::provider_key(provider))
            .map(Vec::as_slice)
    }

    pub fn requires_for_package(&self, package: &crate::types::PackageId) -> Option<&[String]> {
        let provider = self
            .get_providers(&package.name)?
            .iter()
            .filter(|provider| {
                provider.pkg == package.name && (package.version.is_empty() || provider.version == package.version)
                    && package
                        .source_repo
                        .as_ref()
                        .is_none_or(|repo| *repo == provider.repo)
                    && matches!(
                        (&package.format, &provider.source),
                        (crate::types::PackageFormat::Deb, RepoSource::Deb)
                            | (crate::types::PackageFormat::Rpm, RepoSource::Rpm)
                            | (crate::types::PackageFormat::Sam, RepoSource::Native)
                    )
            })
            .min_by(|a, b| a.priority.cmp(&b.priority).then(a.repo.cmp(&b.repo)))?;
        self.requires_for_provider(provider)
    }

    pub fn get_providers(&self, soname: &str) -> Option<&[SonameProvider]> {
        self.entries.get(soname).map(|e| e.providers.as_slice())
    }

    pub fn get_requires(&self, soname: &str) -> Option<&[String]> {
        self.entries.get(soname).map(|e| e.requires.as_slice())
    }

    pub fn load() -> SpmResult<Self> {
        // Only cache in this process, after authenticating the underlying inputs.
        // An unsigned on-disk derived index must never become the trust root.
        use std::sync::{Mutex, OnceLock};
        type CachedIndex = Option<(Vec<u8>, SonameIndex)>;
        static CACHE: OnceLock<Mutex<CachedIndex>> = OnceLock::new();
        let refresh_lock = crate::config::repos::health::refresh_lock()?;
        let _refresh_guard = refresh_lock.try_read().map_err(|e| crate::error::SpmError::other(format!("Cannot lock repository inputs: {e}")))?;
        let configs = crate::config::repos::load_repos()?;
        crate::package::query::catalog::validate_roots(&configs)?;
        let before = crate::package::query::catalog::dependency_fingerprint(&configs)?;
        let mut cached = CACHE.get_or_init(|| Mutex::new(None)).lock()
            .map_err(|_| crate::error::SpmError::other("Dependency index cache lock poisoned"))?;
        if let Some((key, index)) = cached.as_ref() {
            if *key == before {
                crate::package::query::catalog::validate_roots(&configs)?;
                if serde_json::to_vec(&configs)? == serde_json::to_vec(&crate::config::repos::load_repos()?)?
                    && before == crate::package::query::catalog::dependency_fingerprint(&configs)? {
                    crate::output::step_info("Reusing authenticated dependency index");
                    return Ok(index.clone());
                }
                return Err(crate::error::SpmError::other("Repository inputs changed during index lookup; retry"));
            }
        }
        crate::output::step_info("Building authenticated dependency index");
        let index = authenticated_index()?;
        crate::package::query::catalog::validate_roots(&configs)?;
        if serde_json::to_vec(&configs)? != serde_json::to_vec(&crate::config::repos::load_repos()?)? || before != crate::package::query::catalog::dependency_fingerprint(&configs)? {
            return Err(crate::error::SpmError::other("Repository inputs changed during indexing; retry"));
        }
        *cached = Some((before, index.clone()));
        Ok(index)
    }

    pub fn save(&self) -> SpmResult<()> {
        let path = index_path();
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let content = serde_json::to_string_pretty(self)?;
        fs::write(&path, content)?;
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CapabilityProvider {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relation: Option<crate::package::capability::Relation>,
    pub provider: SonameProvider,
    pub version: Option<String>,
    pub architecture: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SonameEntry {
    pub requires: Vec<String>,
    pub providers: Vec<SonameProvider>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SonameProvider {
    pub source: RepoSource,
    pub repo: String,
    pub pkg: String,
    pub version: String,
    pub priority: u32,
}

fn index_path() -> PathBuf {
    crate::config::paths::repos_cache_dir().join("soname-index.json")
}

fn authenticated_index() -> SpmResult<SonameIndex> {
    let mut index = SonameIndex::new();
    for (name, config) in crate::config::repos::load_repos()? {
        crate::output::step_info(format!("Indexing authenticated metadata for {name}"));
        match config.source {
            RepoSource::Deb => deb::update_index(&mut index, &name, &config)?,
            RepoSource::Rpm => rpm::update_index(&mut index, &name, &config)?,
            RepoSource::Native => sam::update_index(&mut index, &name, &config)?,
        }
    }
    Ok(index)
}

pub fn build_index() -> SpmResult<()> {
    let index = authenticated_index()?;
    index.save()?;
    tracing::info!("SONAME index built: {} entries", index.entries.len());
    Ok(())
}

#[cfg(test)]
mod live_dependency_index_regression {
    use super::*;
    #[test]
    #[ignore="read-only full indexing/resolution against authenticated host caches; no downloads or activation"]
    fn blender_fastfetch_cached_dependency_diagnostics() {
        let configs=crate::config::repos::load_repos().unwrap();
        let before=crate::package::query::catalog::dependency_fingerprint(&configs).unwrap();
        let index=authenticated_index().unwrap();
        assert!(index.get_providers("Plasma)").is_some());
        for name in ["blender","fastfetch"] {
            let root=crate::package::environment::install::select_provider(index.get_providers(name).unwrap(),name,None,&configs).unwrap();
            eprintln!("Selected {name}: {} {} {:?}",root.repo,root.version,root.source);
            eprintln!("Root requirements: {:?}",index.requires_for_provider(root));
            let mut scoped=index.clone();
            scoped.entries.get_mut(name).unwrap().providers.retain(|p|p.repo==root.repo && p.source==root.source);
            let format=match root.source {crate::types::RepoSource::Deb=>crate::types::PackageFormat::Deb,crate::types::RepoSource::Rpm=>crate::types::PackageFormat::Rpm,crate::types::RepoSource::Native=>crate::types::PackageFormat::Sam};
            match crate::package::solver::resolve_with_index(name,format,crate::types::VersionStrategy::PreferStable,None,scoped,Some(&root.version)) {
                Ok(packages)=> {
                    if let Err(error) = crate::package::solver::explain_requirements(&index, &packages) {
                        for p in &packages { eprintln!("SELECTED {} {} {:?} {:?}", p.name, p.version, p.format, p.source_repo); }
                        panic!("Incomplete solved closure: {error}");
                    }
                    if name == "fastfetch" {
                        assert!(!packages.iter().any(|p| p.name == "glibc"), "loader feature must not pull foreign libc");
                        let evidence = crate::package::solver::explain_requirements(&index, &packages).unwrap();
                        assert!(evidence.iter().any(|entry| entry.requirement == "rtld(GNU_HASH)" && matches!(entry.satisfaction, crate::package::capability::Satisfaction::HostAbi { .. })));
                        crate::package::capability::revalidate_evidence(&evidence).unwrap();
                    }
                    eprintln!("{name}: resolved {} packages; this does not certify application startup",packages.len());
                },
                Err(error)=> {
                    let message=error.to_string();
                    assert!(!message.contains("Unsupported dependency expression: Plasma)"),"{message}");
                    assert!(!message.contains("I/O error"), "Unclassified I/O failure: {message}");
                    assert_ne!(name, "fastfetch", "Fastfetch dependency resolution remains blocked: {message}");
                    eprintln!("{name}: blocked before archive preparation: {message}");
                }
            }
        }
        assert_eq!(before,crate::package::query::catalog::dependency_fingerprint(&configs).unwrap(),"metadata changed during read-only diagnostics");
    }
}

#[cfg(test)]
mod concrete_identity_regressions {
    use super::*;
    #[test]
    fn virtual_provider_cannot_replace_concrete_package_metadata_at_equal_version() {
        let mut index = SonameIndex::new();
        let alias = SonameProvider { source: RepoSource::Deb, repo: "fixture".into(), pkg: "codec-extra".into(), version: "1".into(), priority: 1 };
        index.insert_provider("codec-extra", alias.clone());
        index.set_requires("codec-extra", vec!["extra-only".into()]);
        index.insert_provider("codec", alias);
        let concrete = SonameProvider { source: RepoSource::Deb, repo: "fixture".into(), pkg: "codec".into(), version: "1".into(), priority: 1 };
        index.insert_provider("codec", concrete);
        index.set_requires("codec", vec!["base-only".into()]);
        let mut package = crate::types::PackageId::new_v("codec", crate::types::PackageFormat::Deb, "1");
        package.source_repo = Some("fixture".into());
        assert_eq!(index.requires_for_package(&package).unwrap(), &["base-only".to_string()]);
    }
}
