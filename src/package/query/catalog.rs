// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 astech team
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn cached_catalog_builds_once_and_invalidates_changed_inputs() {
        let mut cache = CatalogCache::default();
        let mut builds = 0;
        for key in [b"first".as_slice(), b"first", b"changed"] {
            cache
                .load(key, || {
                    builds += 1;
                    Ok(Vec::new())
                })
                .unwrap();
        }
        assert_eq!(builds, 2);
    }
    #[test]
    fn results_preserve_repository_version_and_architecture() {
        let records = vec![
            Package {
                name: "hello".into(),
                version: "1".into(),
                architecture: "amd64".into(),
                source_repo: Some("debian".into()),
                ..Default::default()
            },
            Package {
                name: "hello".into(),
                version: "2".into(),
                architecture: "x86_64".into(),
                source_repo: Some("fedora".into()),
                format: PackageFormat::Rpm,
                ..Default::default()
            },
        ];
        let result = filter_catalog(&records, "HELLO");
        assert_eq!(result.len(), 2);
        assert_eq!(result[0].version, "1");
        assert_eq!(result[1].source_repo.as_deref(), Some("fedora"));
    }
}

use crate::{
    config::{paths, repos},
    error::{SpmError, SpmResult},
    types::{Package, PackageFormat, RepoConfig, RepoSource},
};
use std::{
    fs,
    io::Read,
    path::Path,
    sync::{Arc, Mutex, OnceLock},
};

#[derive(Default)]
struct CatalogCache {
    key: Vec<u8>,
    packages: Option<Arc<Vec<Package>>>,
}
impl CatalogCache {
    fn load(
        &mut self,
        key: &[u8],
        build: impl FnOnce() -> SpmResult<Vec<Package>>,
    ) -> SpmResult<Arc<Vec<Package>>> {
        if self.key == key {
            if let Some(packages) = &self.packages {
                return Ok(packages.clone());
            }
        }
        let packages = Arc::new(build()?);
        self.key = key.to_vec();
        self.packages = Some(packages.clone());
        Ok(packages)
    }
}
static CACHE: OnceLock<Mutex<CatalogCache>> = OnceLock::new();

/// Hash actual authenticated input bytes, not mtimes or the untrusted derived SONAME index.
fn fingerprint_with_mode(configs: &[(String, RepoConfig)], catalog_only: bool) -> SpmResult<Vec<u8>> {
    fn add_tree(hash: &mut blake3::Hasher, root: &Path, catalog_only: bool) -> SpmResult<()> {
        hash.update(root.as_os_str().as_encoded_bytes());
        if !root.exists() {
            hash.update(b"absent");
            return Ok(());
        }
        let mut files = Vec::new();
        for entry in walkdir::WalkDir::new(root).follow_links(false) {
            let entry = entry?;
            let name = entry.file_name().to_string_lossy();
            if catalog_only
                && !(name == "InRelease"
                    || name.starts_with(".authenticated-") && !name.contains("Contents")
                    || name.starts_with("repomd-")
                    || name.starts_with("primary-")
                    || name.starts_with("sources.")
                    || name.starts_with("repo-index.json"))
            {
                continue;
            }
            if entry.file_type().is_symlink() {
                return Err(SpmError::invalid_format(
                    "Symlink in authenticated search inputs",
                ));
            }
            if entry.file_type().is_file() {
                files.push(entry.path().to_owned());
            }
        }
        files.sort();
        for path in files {
            let name = path
                .strip_prefix(root)
                .unwrap()
                .as_os_str()
                .as_encoded_bytes();
            hash.update(&(name.len() as u64).to_le_bytes());
            hash.update(name);
            let mut file = fs::File::open(&path)?;
            // Separate each file digest so boundaries cannot be forged by concatenation.
            let mut content = blake3::Hasher::new();
            let mut buffer = [0u8; 65536];
            loop {
                let count = file.read(&mut buffer)?;
                if count == 0 {
                    break;
                }
                content.update(&buffer[..count]);
            }
            hash.update(content.finalize().as_bytes());
        }
        Ok(())
    }
    let mut hash = blake3::Hasher::new();
    hash.update(&serde_json::to_vec(configs)?);
    for (name, config) in configs {
        add_tree(
            &mut hash,
            &paths::repos_cache_dir()
                .join(config.source.to_string())
                .join(name),
            catalog_only,
        )?;
    }
    add_tree(&mut hash, &paths::trusted_keys_dir(), false)?;
    let public = paths::db_base().join("metadata-attestation.pub");
    if public.exists() {
        hash.update(&fs::read(public)?);
    }
    Ok(hash.finalize().as_bytes().to_vec())
}
fn fingerprint(configs: &[(String, RepoConfig)]) -> SpmResult<Vec<u8>> {
    fingerprint_with_mode(configs, true)
}

/// Include all repository cache inputs for dependency metadata, including content indexes.
pub(crate) fn dependency_fingerprint(configs: &[(String, RepoConfig)]) -> SpmResult<Vec<u8>> {
    fingerprint_with_mode(configs, false)
}

/// Time-dependent trust must still be checked on cache hits (expiry, revocation,
/// provenance age and changed configuration); no TTL can extend publisher expiry.
pub(crate) fn validate_roots(configs: &[(String, RepoConfig)]) -> SpmResult<()> {
    use crate::package::fetch::verify;
    for (name, config) in configs {
        let cache = paths::repos_cache_dir()
            .join(config.source.to_string())
            .join(name);
        match config.source {
            RepoSource::Deb => {
                let keys = verify::repository_keys(config)?;
                let keys: Vec<_> = keys.iter().map(Vec::as_slice).collect();
                verify::verified_inrelease_for_repo(&fs::read(cache.join("InRelease"))?, &keys, config)?;
            }
            RepoSource::Rpm => {
                for (position, source) in repos::cached_rpm_sources(&cache, config)?
                    .iter()
                    .enumerate()
                {
                    let signature = fs::read(cache.join(format!("repomd-{position}.xml.asc")))?;
                    repos::verify_rpm_metadata(
                        config,
                        source,
                        &fs::read(cache.join(format!("repomd-{position}.xml")))?,
                        Some(&signature),
                    )?;
                }
            }
            RepoSource::Native => {
                repos::authenticated_repo_index(name, config)?;
            }
        }
    }
    Ok(())
}
fn build_catalog(configs: &[(String, RepoConfig)]) -> SpmResult<Vec<Package>> {
    let mut packages = Vec::new();
    crate::output::step_info("Loading authenticated package catalog (no library indexing)");
    for (name, config) in configs {
        match config.source {
            RepoSource::Deb => {
                for (_, text) in repos::authenticated_deb_packages(name, config)? {
                    for paragraph in text.split("\n\n").filter(|p| !p.trim().is_empty()) {
                        let mut package = Package {
                            format: PackageFormat::Deb,
                            source_repo: Some(name.clone()),
                            ..Default::default()
                        };
                        for line in paragraph.lines() {
                            if let Some((field, value)) = line.split_once(": ") {
                                match field {
                                    "Package" => package.name = value.into(),
                                    "Version" => package.version = value.into(),
                                    "Architecture" => package.architecture = value.into(),
                                    _ => {}
                                }
                            }
                        }
                        if package.name.is_empty() || package.version.is_empty() {
                            return Err(SpmError::invalid_format(
                                "Authenticated search record lacks package identity",
                            ));
                        }
                        if crate::package::candidate::supports_architecture(&package.architecture) {
                            packages.push(package);
                        }
                    }
                }
            }
            RepoSource::Rpm | RepoSource::Native => {
                for record in repos::authenticated_repo_index(name, config)?.packages {
                    if !crate::package::candidate::supports_architecture(&record.architecture) {
                        continue;
                    }
                    packages.push(Package {
                        name: record.name,
                        version: record.version,
                        architecture: record.architecture,
                        description: record.description,
                        source_repo: Some(name.clone()),
                        format: if config.source == RepoSource::Rpm {
                            PackageFormat::Rpm
                        } else {
                            PackageFormat::Sam
                        },
                        ..Default::default()
                    });
                }
            }
        }
    }
    Ok(packages)
}
fn filter_catalog(packages: &[Package], query: &str) -> Vec<Package> {
    let query = query.to_lowercase();
    let mut result: Vec<_> = packages
        .iter()
        .filter(|p| p.name.to_lowercase().contains(&query))
        .cloned()
        .collect();
    result.sort_by(|a, b| {
        a.name
            .cmp(&b.name)
            .then(a.source_repo.cmp(&b.source_repo))
            .then(a.version.cmp(&b.version))
            .then(a.architecture.cmp(&b.architecture))
    });
    result.dedup_by(|a, b| {
        a.name == b.name
            && a.source_repo == b.source_repo
            && a.version == b.version
            && a.architecture == b.architecture
            && a.format == b.format
    });
    result
}
pub(super) fn search(query: &str) -> SpmResult<Vec<Package>> {
    let configs = repos::load_repos()?;
    let mut cache = CACHE
        .get_or_init(Default::default)
        .lock()
        .map_err(|_| SpmError::other("Search catalog lock poisoned"))?;
    // A refresh can publish during a read. Never retain mixed generations.
    for _ in 0..2 {
        let before = fingerprint(&configs)?;
        validate_roots(&configs)?;
        let packages = cache.load(&before, || build_catalog(&configs))?;
        if before == fingerprint(&repos::load_repos()?)? {
            return Ok(filter_catalog(&packages, query));
        }
        cache.packages = None;
    }
    Err(SpmError::other(
        "Repository metadata changed during search; retry after refresh",
    ))
}
