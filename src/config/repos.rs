// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 astech team

use std::fs;
use std::io::Read;
use std::io::Write;
use std::time::Duration;

use crate::config::paths;
use crate::error::{SpmError, SpmResult};
use crate::types::{RepoConfig, RepoIndex, RepoSource};

pub mod health;
pub mod jobs;
pub mod mirrors;

thread_local! { static CACHE_ONLY: std::cell::Cell<bool> = const { std::cell::Cell::new(false) }; }

/// Pin retained metadata for this operation; downloads of authenticated package
/// archives remain allowed. Freshness/signature checks are never waived.
pub fn with_cached_metadata<T>(enabled: bool, operation: impl FnOnce() -> SpmResult<T>) -> SpmResult<T> {
    if !enabled { return operation(); }
    let lock = health::refresh_lock()?;
    let _guard = lock.try_read().map_err(|_| SpmError::other("Repository refresh is running; --no-refresh does not wait for or start an update. Retry after it finishes"))?;
    struct Reset(bool);
    impl Drop for Reset { fn drop(&mut self) { CACHE_ONLY.set(self.0); } }
    let _reset = Reset(CACHE_ONLY.replace(true));
    crate::output::step_info("Using authenticated cached metadata (--no-refresh); package downloads remain allowed");
    operation()
}
fn require_metadata_network() -> SpmResult<()> {
    if CACHE_ONLY.get() { return Err(SpmError::other("--no-refresh forbids repository metadata downloads; run spm update explicitly if the authenticated cache is missing or expired")); }
    Ok(())
}

const SIGNING_DIR_NAME: &str = "signing-keys";

pub fn load_repos() -> SpmResult<Vec<(String, RepoConfig)>> {
    load_repos_at(&paths::repos_config_dir())
}

fn load_repos_at(repos_dir: &std::path::Path) -> SpmResult<Vec<(String, RepoConfig)>> {
    let mut repos = Vec::new();

    tracing::debug!(
        "load_repos: repos_dir={:?} exists={}",
        repos_dir,
        repos_dir.exists()
    );

    if !repos_dir.exists() {
        return Ok(repos);
    }

    let read_dir = fs::read_dir(repos_dir)
        .map_err(|e| SpmError::config(format!("Failed to read repos.d: {e}")))?;
    for entry in read_dir {
        let entry = entry?;
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) == Some("list") {
            let content = fs::read_to_string(&path)
                .map_err(|e| SpmError::config(format!("Failed to read {:?}: {e}", path)))?;
            let stem = path
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("unknown");
            if !health::enabled(&content)? {
                continue;
            }
            match toml::from_str::<RepoConfig>(&content) {
                Ok(config) => repos.push((stem.to_string(), config)),
                Err(e) => {
                    return Err(SpmError::config(format!(
                        "Failed to parse repo config {}: {e}",
                        path.display()
                    )))
                }
            }
        }
    }

    repos.sort_by_key(|(_, rc)| rc.effective_priority());
    Ok(repos)
}

pub fn add_repo(
    name: &str,
    source: RepoSource,
    url: Option<String>,
    mirrors: Option<Vec<String>>,
    priority: Option<u32>,
) -> SpmResult<()> {
    validate_repo_name(name)?;
    let repos_dir = paths::repos_config_dir();
    fs::create_dir_all(&repos_dir)
        .map_err(|e| SpmError::config(format!("Cannot create repos.d: {e}")))?;

    let config = RepoConfig {
        metalink: None,
        mirrorlist: None,
        metadata_auth: None,
        release_max_age_days: None,
        key_fingerprints: None,
        source,
        priority,
        distro: None,
        codename: None,
        components: None,
        mirrors,
        release: None,
        repos: None,
        url,
        signing_key: None,
    };

    let toml_str = toml::to_string(&config)
        .map_err(|e| SpmError::config(format!("Failed to serialize repo config: {e}")))?;

    let path = repos_dir.join(format!("{}.list", name));
    let mut file = fs::File::create(&path)
        .map_err(|e| SpmError::config(format!("Cannot create {:?}: {e}", path)))?;
    file.write_all(toml_str.as_bytes())
        .map_err(|e| SpmError::config(format!("Cannot write {:?}: {e}", path)))?;

    Ok(())
}

pub fn create_repo(
    name: &str,
    source: RepoSource,
    path: Option<&str>,
    codename: Option<&str>,
    component: Option<&str>,
    mirror: Option<&str>,
) -> SpmResult<()> {
    validate_repo_name(name)?;

    let base_path = match path {
        Some(p) => std::path::PathBuf::from(p),
        None => paths::db_base()
            .join("repos")
            .join(source.to_string())
            .join(name),
    };

    match source {
        RepoSource::Native => create_native_repo(name, &base_path),
        RepoSource::Deb => create_deb_repo(name, &base_path, codename, component, mirror),
        RepoSource::Rpm => create_rpm_repo(name, &base_path),
    }
}

fn create_native_repo(name: &str, base_path: &std::path::Path) -> SpmResult<()> {
    fs::create_dir_all(base_path)
        .map_err(|e| SpmError::config(format!("Cannot create repo dir {:?}: {e}", base_path)))?;

    let index = crate::types::RepoIndex {
        repo_name: name.to_string(),
        format_version: 1,
        packages: Vec::new(),
    };
    let index_path = base_path.join("spm-repo.json");
    let json = serde_json::to_string_pretty(&index)
        .map_err(|e| SpmError::config(format!("Failed to serialise repo index: {e}")))?;
    fs::write(&index_path, &json)
        .map_err(|e| SpmError::config(format!("Cannot write {:?}: {e}", index_path)))?;

    crate::output::step_success(format!("Initialised native repo at {:?}", base_path));

    // Auto-add as a configured repository if not already present
    let repos = load_repos()?;
    if !repos.iter().any(|(n, _)| n == name) {
        let repo_url = format!("file://{}", base_path.to_string_lossy());
        add_repo(name, RepoSource::Native, Some(repo_url.clone()), None, None)?;
        crate::output::step_success(format!(
            "Added '{}' to repository list (url={})",
            name, repo_url
        ));
    }

    Ok(())
}

fn create_deb_repo(
    name: &str,
    base_path: &std::path::Path,
    codename: Option<&str>,
    component: Option<&str>,
    mirror: Option<&str>,
) -> SpmResult<()> {
    let codename = codename.unwrap_or("stable");
    let component = component.unwrap_or("main");
    let arch = deb_architecture(std::env::consts::ARCH);

    // pool/ — where .deb files go
    let pool_dir = base_path.join("pool").join(component);
    fs::create_dir_all(&pool_dir)
        .map_err(|e| SpmError::config(format!("Cannot create {:?}: {e}", pool_dir)))?;

    // dists/<codename>/<component>/binary-<arch>/ — metadata
    let dists_binary = base_path
        .join("dists")
        .join(codename)
        .join(component)
        .join(format!("binary-{arch}"));
    fs::create_dir_all(&dists_binary)
        .map_err(|e| SpmError::config(format!("Cannot create {:?}: {e}", dists_binary)))?;

    // Empty Packages file (will be populated by spm repo publish or manual addition)
    let packages_path = dists_binary.join("Packages");
    if !packages_path.exists() {
        fs::write(&packages_path, "")
            .map_err(|e| SpmError::config(format!("Cannot write {:?}: {e}", packages_path)))?;
    }

    // Compressed version
    let packages_gz_path = dists_binary.join("Packages.gz");
    if !packages_gz_path.exists() {
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        encoder
            .write_all(b"")
            .map_err(|e| SpmError::compression(e.to_string()))?;
        let compressed = encoder
            .finish()
            .map_err(|e| SpmError::compression(e.to_string()))?;
        fs::write(&packages_gz_path, &compressed)
            .map_err(|e| SpmError::config(format!("Cannot write {:?}: {e}", packages_gz_path)))?;
    }

    // Release file
    let release_path = base_path.join("dists").join(codename).join("Release");
    if !release_path.exists() {
        let release_content =
            format!("Codename: {codename}\nComponents: {component}\nArchitectures: {arch}\n");
        let mut f = fs::File::create(&release_path)
            .map_err(|e| SpmError::config(format!("Cannot create {:?}: {e}", release_path)))?;
        f.write_all(release_content.as_bytes())
            .map_err(|e| SpmError::config(format!("Cannot write {:?}: {e}", release_path)))?;
    }

    crate::output::step_success(format!("Initialised deb repo at {:?}", base_path));
    crate::output::step_info("Structure: pool/ → .deb files, dists/ → metadata");

    // Auto-add as a configured repository
    let repos = load_repos()?;
    if !repos.iter().any(|(n, _)| n == name) {
        let repo_url = format!("file://{}", base_path.to_string_lossy());
        let mirrors = mirror.map(|m| vec![m.to_string()]);
        add_repo(name, RepoSource::Deb, Some(repo_url), mirrors, None)?;
        crate::output::step_success(format!("Added '{}' to repository list", name));
    }

    Ok(())
}

fn create_rpm_repo(name: &str, base_path: &std::path::Path) -> SpmResult<()> {
    // Packages/ — where .rpm files go
    let packages_dir = base_path.join("Packages");
    fs::create_dir_all(&packages_dir)
        .map_err(|e| SpmError::config(format!("Cannot create {:?}: {e}", packages_dir)))?;

    // repodata/ — metadata
    let repodata_dir = base_path.join("repodata");
    fs::create_dir_all(&repodata_dir)
        .map_err(|e| SpmError::config(format!("Cannot create {:?}: {e}", repodata_dir)))?;

    // Create a minimal repomd.xml
    let repomd_path = repodata_dir.join("repomd.xml");
    if !repomd_path.exists() {
        let repomd_content = r#"<?xml version="1.0" encoding="UTF-8"?>
<repomd>
  <data type="primary">
    <location href="repodata/primary.xml.gz"/>
    <checksum type="sha256">e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855</checksum>
    <open-checksum type="sha256">e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855</open-checksum>
  </data>
</repomd>
"#;
        fs::write(&repomd_path, repomd_content)
            .map_err(|e| SpmError::config(format!("Cannot write {:?}: {e}", repomd_path)))?;
    }

    // Empty primary.xml.gz
    let primary_path = repodata_dir.join("primary.xml.gz");
    if !primary_path.exists() {
        let empty_primary = r#"<?xml version="1.0" encoding="UTF-8"?>
<metadata xmlns="http://linux.duke.edu/metadata/common" packages="0"/>
"#;
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        encoder
            .write_all(empty_primary.as_bytes())
            .map_err(|e| SpmError::compression(e.to_string()))?;
        let compressed = encoder
            .finish()
            .map_err(|e| SpmError::compression(e.to_string()))?;
        fs::write(&primary_path, &compressed)
            .map_err(|e| SpmError::config(format!("Cannot write {:?}: {e}", primary_path)))?;
    }

    // Empty filelists.xml.gz
    let filelists_path = repodata_dir.join("filelists.xml.gz");
    if !filelists_path.exists() {
        let empty = r#"<?xml version="1.0" encoding="UTF-8"?>
<filelists xmlns="http://linux.duke.edu/metadata/filelists" packages="0"/>
"#;
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        encoder
            .write_all(empty.as_bytes())
            .map_err(|e| SpmError::compression(e.to_string()))?;
        let compressed = encoder
            .finish()
            .map_err(|e| SpmError::compression(e.to_string()))?;
        fs::write(&filelists_path, &compressed)
            .map_err(|e| SpmError::config(format!("Cannot write {:?}: {e}", filelists_path)))?;
    }

    crate::output::step_success(format!("Initialised rpm repo at {:?}", base_path));
    crate::output::step_info("Structure: Packages/ → .rpm files, repodata/ → metadata");

    // Auto-add as a configured repository
    let repos = load_repos()?;
    if !repos.iter().any(|(n, _)| n == name) {
        let repo_url = format!("file://{}", base_path.to_string_lossy());
        add_repo(name, RepoSource::Rpm, Some(repo_url.clone()), None, None)?;
        crate::output::step_success(format!(
            "Added '{}' to repository list (url={})",
            name, repo_url
        ));
    }

    Ok(())
}

pub fn publish_package(name: &str, package_path: &str) -> SpmResult<()> {
    validate_repo_name(name)?;

    let repos = load_repos()?;
    let (_repo_name, config) = repos
        .iter()
        .find(|(n, _)| n == name)
        .ok_or_else(|| SpmError::config(format!("Repository '{name}' not found")))?;

    let url = config
        .url
        .as_deref()
        .ok_or_else(|| SpmError::config(format!("Repository '{name}' has no url configured")))?;

    let base_path = url.strip_prefix("file://").ok_or_else(|| {
        SpmError::config(format!(
            "Repository '{name}' url is not a local file:// path"
        ))
    })?;
    let base = std::path::Path::new(base_path);

    let manifest = crate::package::sam::read_manifest(package_path)?;
    let sam_bytes = std::fs::read(package_path)
        .map_err(|e| SpmError::other(format!("Failed to read package: {e}")))?;
    let hash = crate::util::hash::hash_bytes(&sam_bytes);
    let filename = std::path::Path::new(package_path)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("package.sam")
        .to_string();

    match config.source {
        RepoSource::Native => publish_to_native(base, &manifest, &filename, &hash, &sam_bytes),
        RepoSource::Deb => publish_to_deb(base, config, &manifest, &filename, &hash, &sam_bytes),
        RepoSource::Rpm => publish_to_rpm(base, &manifest, &filename, &hash, &sam_bytes),
    }?;

    // Native signatures must follow the final index update; failures propagate.
    sign_after_publish(name, config, base)?;

    Ok(())
}

fn publish_to_native(
    base: &std::path::Path,
    manifest: &crate::types::Manifest,
    filename: &str,
    hash: &str,
    sam_bytes: &[u8],
) -> SpmResult<()> {
    let index_path = base.join("spm-repo.json");
    let content = std::fs::read_to_string(&index_path)
        .map_err(|e| SpmError::config(format!("Cannot read repo index: {e}")))?;
    let mut index: RepoIndex = serde_json::from_str(&content)
        .map_err(|e| SpmError::invalid_format(format!("Invalid repo index: {e}")))?;

    let pkg_path = base.join(filename);
    std::fs::write(&pkg_path, sam_bytes)
        .map_err(|e| SpmError::other(format!("Failed to write {:?}: {e}", pkg_path)))?;

    let deps: Vec<String> = manifest
        .dependencies
        .iter()
        .map(|d| d.name.clone())
        .collect();
    let conflicts: Vec<String> = manifest.conflicts.to_vec();
    let provides_soname: Vec<String> = {
        let mut from_manifest: Vec<String> = manifest
            .provides
            .iter()
            .filter(|p| p.contains(".so"))
            .cloned()
            .collect();
        if from_manifest.is_empty() {
            // Fallback: scan the .sam file's ELF binaries for SONAMEs
            let scanned = crate::package::sam::scan_sam_sonames(&pkg_path.to_string_lossy());
            if !scanned.is_empty() {
                from_manifest = scanned;
            }
        }
        from_manifest
    };
    index.packages.push(crate::types::RepoIndexRecord {
        name: manifest.name.clone(),
        version: manifest.version.clone(),
        architecture: manifest.architecture.clone(),
        description: manifest.description.clone(),
        dependencies: deps,
        provides_soname,
        conflicts,
        filename: filename.to_string(),
        hash: hash.to_string(),
        size: sam_bytes.len() as u64,
    });

    let json = serde_json::to_string_pretty(&index)
        .map_err(|e| SpmError::config(format!("Failed to serialize repo index: {e}")))?;
    std::fs::write(&index_path, &json)
        .map_err(|e| SpmError::config(format!("Cannot write repo index: {e}")))?;

    crate::output::step_success(format!("Published {} to native repo", filename));
    Ok(())
}

fn publish_to_deb(
    base: &std::path::Path,
    config: &RepoConfig,
    manifest: &crate::types::Manifest,
    filename: &str,
    _hash: &str,
    sam_bytes: &[u8],
) -> SpmResult<()> {
    let component = config
        .components
        .as_ref()
        .and_then(|c| c.first())
        .map(|s| s.as_str())
        .unwrap_or("main");
    let codename = config.codename.as_deref().unwrap_or("stable");

    let pool_dir = base.join("pool").join(component);
    std::fs::create_dir_all(&pool_dir)
        .map_err(|e| SpmError::config(format!("Cannot create {:?}: {e}", pool_dir)))?;

    let pkg_path = pool_dir.join(filename);
    std::fs::write(&pkg_path, sam_bytes)
        .map_err(|e| SpmError::other(format!("Failed to write {:?}: {e}", pkg_path)))?;

    let arch = &manifest.architecture;
    let dists_binary = base
        .join("dists")
        .join(codename)
        .join(component)
        .join(format!("binary-{arch}"));

    let packages_path = dists_binary.join("Packages");
    let mut packages_content = String::new();
    if packages_path.exists() {
        packages_content = std::fs::read_to_string(&packages_path)
            .map_err(|e| SpmError::config(format!("Cannot read Packages: {e}")))?;
    }
    if !packages_content.ends_with('\n') {
        packages_content.push('\n');
    }

    let stanza = format!(
        "Package: {name}\nVersion: {version}\nArchitecture: {arch}\nMaintainer: {maintainer}\nDescription: {description}\nFilename: pool/{component}/{filename}\nSize: {size}\n\n",
        name = manifest.name,
        version = manifest.version,
        arch = arch,
        maintainer = manifest.maintainer,
        description = manifest.description,
        component = component,
        filename = filename,
        size = sam_bytes.len(),
    );
    packages_content.push_str(&stanza);

    std::fs::write(&packages_path, &packages_content)
        .map_err(|e| SpmError::config(format!("Cannot write Packages: {e}")))?;

    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    encoder
        .write_all(packages_content.as_bytes())
        .map_err(|e| SpmError::compression(e.to_string()))?;
    let compressed = encoder
        .finish()
        .map_err(|e| SpmError::compression(e.to_string()))?;
    let packages_gz_path = dists_binary.join("Packages.gz");
    std::fs::write(&packages_gz_path, &compressed)
        .map_err(|e| SpmError::config(format!("Cannot write Packages.gz: {e}")))?;

    crate::output::step_success(format!(
        "Published {} to deb repo ({}/{})",
        filename, codename, component
    ));
    Ok(())
}

fn publish_to_rpm(
    base: &std::path::Path,
    manifest: &crate::types::Manifest,
    filename: &str,
    _hash: &str,
    sam_bytes: &[u8],
) -> SpmResult<()> {
    let packages_dir = base.join("Packages");
    std::fs::create_dir_all(&packages_dir)
        .map_err(|e| SpmError::config(format!("Cannot create {:?}: {e}", packages_dir)))?;

    let pkg_path = packages_dir.join(filename);
    std::fs::write(&pkg_path, sam_bytes)
        .map_err(|e| SpmError::other(format!("Failed to write {:?}: {e}", pkg_path)))?;

    let repodata_dir = base.join("repodata");

    // Update primary.xml.gz
    let primary_path = repodata_dir.join("primary.xml.gz");
    let mut primary_content = String::new();
    if primary_path.exists() {
        let compressed = std::fs::read(&primary_path)
            .map_err(|e| SpmError::config(format!("Cannot read primary.xml.gz: {e}")))?;
        let mut decoder = flate2::read::GzDecoder::new(&compressed[..]);
        let mut text = String::new();
        decoder
            .read_to_string(&mut text)
            .map_err(|e| SpmError::compression(e.to_string()))?;
        primary_content = text;
    }

    if primary_content.contains("packages=\"") {
        let start = primary_content.find("packages=\"").unwrap() + 10;
        let end = primary_content[start..].find('"').unwrap() + start;
        let count: u32 = primary_content[start..end].parse().unwrap_or(0);
        let new_count = count + 1;
        primary_content = primary_content.replace(
            &format!("packages=\"{count}\""),
            &format!("packages=\"{new_count}\""),
        );
    }

    let pkg_xml = format!(
        r#"  <package type="sam">
    <name>{name}</name>
    <arch>{arch}</arch>
    <version epoch="0" ver="{version}" rel="1"/>
    <checksum type="sha256" pkgid="YES">{hash}</checksum>
    <summary>{description}</summary>
    <description>{description}</description>
    <packager>{maintainer}</packager>
    <size package="{size}" installed="{size}" archive="{size}"/>
    <location href="Packages/{filename}"/>
  </package>
"#,
        name = manifest.name,
        arch = manifest.architecture,
        version = manifest.version,
        hash = _hash,
        description = manifest
            .description
            .replace('&', "&amp;")
            .replace('<', "&lt;"),
        maintainer = manifest.maintainer,
        size = sam_bytes.len(),
        filename = filename,
    );

    if let Some(pos) = primary_content.rfind("</metadata>") {
        primary_content.insert_str(pos, &pkg_xml);
    }

    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    encoder
        .write_all(primary_content.as_bytes())
        .map_err(|e| SpmError::compression(e.to_string()))?;
    let compressed = encoder
        .finish()
        .map_err(|e| SpmError::compression(e.to_string()))?;
    std::fs::write(&primary_path, &compressed)
        .map_err(|e| SpmError::config(format!("Cannot write primary.xml.gz: {e}")))?;

    // Update filelists.xml.gz
    let filelists_path = repodata_dir.join("filelists.xml.gz");
    let mut filelists_content = String::new();
    if filelists_path.exists() {
        let compressed = std::fs::read(&filelists_path)
            .map_err(|e| SpmError::config(format!("Cannot read filelists.xml.gz: {e}")))?;
        let mut decoder = flate2::read::GzDecoder::new(&compressed[..]);
        let mut text = String::new();
        decoder
            .read_to_string(&mut text)
            .map_err(|e| SpmError::compression(e.to_string()))?;
        filelists_content = text;
    }

    if let Some(pos) = filelists_content.rfind("</filelists>") {
        let fl_xml = format!(
            r#"  <package pkgid="{hash}" name="{name}" arch="{arch}">
  </package>
"#,
            hash = _hash,
            name = manifest.name,
            arch = manifest.architecture,
        );
        filelists_content.insert_str(pos, &fl_xml);
    }

    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    encoder
        .write_all(filelists_content.as_bytes())
        .map_err(|e| SpmError::compression(e.to_string()))?;
    let compressed = encoder
        .finish()
        .map_err(|e| SpmError::compression(e.to_string()))?;
    std::fs::write(&filelists_path, &compressed)
        .map_err(|e| SpmError::config(format!("Cannot write filelists.xml.gz: {e}")))?;

    crate::output::step_success(format!("Published {} to rpm repo", filename));
    Ok(())
}

pub fn remove_repo(name: &str) -> SpmResult<()> {
    validate_repo_name(name)?;
    let path = paths::repos_config_dir().join(format!("{}.list", name));
    if path.exists() {
        fs::remove_file(&path)
            .map_err(|e| SpmError::config(format!("Cannot remove {:?}: {e}", path)))?;
    }
    // Clean up cached data for this repo
    for sub in &["deb", "rpm", "native"] {
        let cache_dir = paths::repos_cache_dir().join(sub).join(name);
        if cache_dir.exists() {
            let _ = fs::remove_dir_all(&cache_dir);
        }
    }
    // Also clean top-level cache (for dnf, legacy, or unknown types)
    let top_cache = paths::repos_cache_dir().join(name);
    if top_cache.exists() {
        let _ = fs::remove_dir_all(&top_cache);
    }
    Ok(())
}

pub fn list_repos() -> SpmResult<()> {
    let repos = load_repos()?;
    if repos.is_empty() {
        crate::output::step_info("No repositories configured.");
        crate::output::step_info("Add one: spm repo add <name> --source native --url <url>");
        return Ok(());
    }

    let max_name = repos.iter().map(|(n, _)| n.len()).max().unwrap_or(0);
    let col_w = max_name.max(4);
    println!(
        "  {} {:<cw$}  {:7}  URL",
        crate::output::cyan("▸"),
        "NAME",
        "TYPE",
        cw = col_w
    );
    println!(
        "  {}",
        crate::output::dim(std::iter::repeat_n('─', col_w + 30).collect::<String>())
    );
    for (name, config) in &repos {
        let url = config.url.as_deref().unwrap_or("-");
        println!(
            "  {:<cw$}  {:7}  {}",
            crate::output::bold(name),
            crate::output::green(config.source.to_string()),
            url,
            cw = col_w
        );
    }
    Ok(())
}

pub fn update_repos() -> SpmResult<()> {
    require_metadata_network()?;
    let mut refresh_lock = health::refresh_lock()?;
    let _refresh_guard = refresh_lock.try_write().map_err(|_| {
        SpmError::other("A repository refresh or repair is already running; wait for it to finish")
    })?;
    // Bump dependency cache epoch so stale entries are discarded
    crate::package::resolver::bump_dep_cache_epoch();

    let repos = load_repos()?;
    if repos.is_empty() {
        return Err(SpmError::config("No enabled repositories. Run spm repo doctor to inspect disabled or interrupted configuration"));
    }
    for line in health::list()?.lines() {
        crate::output::step_info(line);
    }
    let mut updated = 0u32;
    let mut failures = Vec::new();
    for (name, config) in &repos {
        jobs::check_cancelled()?;
        validate_repo_name(name)?;
        crate::output::section(format!("Refreshing {name} ({})", config.source));
        let result = match config.source {
            RepoSource::Deb => update_from_deb(name, config),
            RepoSource::Rpm => update_from_rpm(name, config),
            RepoSource::Native => update_from_native(name, config),
        };
        match result {
            Ok(()) => {
                crate::output::step_success(format!("Updated '{name}' ({})", config.source));
                updated += 1;
            }
            Err(e) => {
                crate::output::step_warn(format!("Failed to update '{name}' [{}]: {e}. Existing cached generation was retained; inspect with spm repo doctor", health::failure_kind(&e)));
                failures.push(format!("{name}: {e}"));
            }
        }
    }
    crate::output::result_message(format!("Updated {updated}/{} repositories", repos.len()));

    if !failures.is_empty() {
        return Err(SpmError::other(format!(
            "Repository refresh failed: {}",
            failures.join("; ")
        )));
    }

    // Build SONAME index from cached repo metadata
    crate::output::step_info("Building SONAME index...");
    jobs::check_cancelled()?;
    crate::index::build_index()?;

    Ok(())
}

fn deb_architecture(arch: &str) -> &str {
    match arch {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        "arm" => "armhf",
        other => other,
    }
}

fn rpm_architecture(arch: &str) -> &str {
    match arch {
        "x86" => "i686",
        "arm" => "armv7hl",
        "powerpc64" if cfg!(target_endian = "little") => "ppc64le",
        other => other,
    }
}

fn cache_stage(cache: &std::path::Path) -> SpmResult<tempfile::TempDir> {
    let parent = cache
        .parent()
        .ok_or_else(|| SpmError::config("Cache has no parent"))?;
    fs::create_dir_all(parent)?;
    Ok(tempfile::Builder::new()
        .prefix(".refresh-")
        .tempdir_in(parent)?)
}

/// Publish a complete generation atomically. On Linux exchange preserves the old
/// generation until the new one is visible, including when the process crashes.
fn publish_cache(stage: &tempfile::TempDir, cache: &std::path::Path) -> SpmResult<()> {
    jobs::check_cancelled()?;
    for entry in fs::read_dir(stage.path())? {
        fs::File::open(entry?.path())?.sync_all()?;
    }
    fs::File::open(stage.path())?.sync_all()?;
    if cache.exists() {
        use std::os::unix::ffi::OsStrExt;
        let old = std::ffi::CString::new(stage.path().as_os_str().as_bytes())
            .map_err(|_| SpmError::config("Invalid cache path"))?;
        let new = std::ffi::CString::new(cache.as_os_str().as_bytes())
            .map_err(|_| SpmError::config("Invalid cache path"))?;
        // SAFETY: both C strings remain valid during the call; paths are sibling
        // directories and RENAME_EXCHANGE atomically swaps their directory entries.
        let result = unsafe {
            libc::renameat2(
                libc::AT_FDCWD,
                old.as_ptr(),
                libc::AT_FDCWD,
                new.as_ptr(),
                libc::RENAME_EXCHANGE,
            )
        };
        if result != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
    } else {
        fs::rename(stage.path(), cache)?;
    }
    fs::File::open(
        cache
            .parent()
            .ok_or_else(|| SpmError::config("Cache has no parent"))?,
    )?
    .sync_all()?;
    Ok(())
}

fn update_from_deb(name: &str, config: &RepoConfig) -> SpmResult<()> {
    use crate::package::fetch::verify;
    let cache = paths::repos_cache_dir().join("deb").join(name);
    let mirrors = config
        .mirrors
        .as_ref()
        .filter(|m| !m.is_empty())
        .ok_or_else(|| SpmError::config("Deb repository requires mirrors"))?;
    let codename = config
        .codename
        .as_deref()
        .ok_or_else(|| SpmError::config("Deb repository requires codename"))?;
    let components = config
        .components
        .as_ref()
        .filter(|c| !c.is_empty())
        .ok_or_else(|| SpmError::config("Deb repository requires components"))?;
    let keys = verify::repository_keys(config)?;
    let refs: Vec<_> = keys.iter().map(Vec::as_slice).collect();
    validate_repo_name(codename)?;
    for component in components {
        validate_repo_name(component)?;
    }
    let arch = deb_architecture(std::env::consts::ARCH);
    attempt_mirrors(mirrors, |mirror| {
        let stage = cache_stage(&cache)?;
        let base = mirror.trim_end_matches('/');
        crate::output::step_info(format!(
            "{name}: fetching and verifying signed InRelease metadata"
        ));
        let signed = fetch_with_retry(&format!("{base}/dists/{codename}/InRelease"), 2)?;
        let release = verify::verified_inrelease_for_repo(&signed, &refs, config)?;
        let release_text = std::str::from_utf8(&release)
            .map_err(|_| SpmError::invalid_format("Release is not UTF-8"))?;
        if let Ok(previous) = fs::read(cache.join("InRelease")) {
            let previous = verify::authenticated_release_body(&previous, &refs)?;
            let previous = std::str::from_utf8(&previous).map_err(|_| SpmError::invalid_format("Previous Release is not UTF-8"))?;
            verify::reject_release_rollback(previous, release_text)?;
        }
        fs::write(stage.path().join("InRelease"), &signed)?;
        let contents = contents_paths(config)?
            .into_iter()
            .enumerate()
            .filter(|(_, relative)| release_advertises_path(release_text, relative))
            .collect::<Vec<_>>();
        let total = components.len() + contents.len();
        let mut number = 0;
        for component in components {
            number += 1;
            let relative = format!("{component}/binary-{arch}/Packages.gz");
            let label = format!("{name} [{number}/{total}] {relative} (package catalog)");
            let retained = format!(".authenticated-{codename}-{component}-{arch}.gz");
            let compressed = verified_deb_index_bytes(
                &format!("{base}/dists/{codename}/{relative}"),
                &relative,
                &cache.join(&retained),
                release_text,
                &label,
            )?;
            fs::write(stage.path().join(retained), &compressed)?;
            crate::output::step_info(format!("{label}: decompressing and parsing"));
            let mut text = String::new();
            flate2::read::GzDecoder::new(compressed.as_slice()).read_to_string(&mut text)?;
            for entry in crate::package::fetch::debian::parse_deb822(&text) {
                verify::require_sha256(entry.get("SHA256").map(String::as_str))?;
            }
            fs::write(
                stage
                    .path()
                    .join(format!("Packages-{codename}-{component}-{arch}")),
                text,
            )?;
        }
        for (position, relative) in contents {
            number += 1;
            let label = format!("{name} [{number}/{total}] {relative} (file ownership catalog)");
            let retained = format!(".authenticated-contents-{position}.gz");
            let compressed = verified_deb_index_bytes(
                &format!("{base}/dists/{codename}/{relative}"),
                &relative,
                &cache.join(&retained),
                release_text,
                &label,
            )?;
            fs::write(stage.path().join(retained), compressed)?;
        }
        crate::output::step_info(format!("{name}: publishing verified cache generation"));
        publish_cache(&stage, &cache)
    })
}

fn verified_deb_index_bytes(
    url: &str,
    relative: &str,
    cached: &std::path::Path,
    release: &str,
    label: &str,
) -> SpmResult<Vec<u8>> {
    jobs::check_cancelled()?;
    let permitted = crate::package::fetch::verify::release_index_size(release, relative)?;
    if permitted > MAX_METADATA_DOWNLOAD { return Err(SpmError::invalid_format("Authenticated index size exceeds metadata resource policy")); }
    if let Ok(bytes) = fs::File::open(cached).map_err(SpmError::from).and_then(|file| crate::package::extract::read_bounded(file, permitted)) {
        if crate::package::fetch::verify::verify_release_index(release, relative, &bytes).is_ok() {
            crate::output::step_success(format!("{label}: unchanged; reused authenticated bytes"));
            return Ok(bytes);
        }
    }
    crate::output::step_info(format!("{label}: downloading"));
    let bytes = fetch_bytes_limited(url, 2, label, permitted)?;
    crate::output::step_info(format!("{label}: verifying SHA256"));
    crate::package::fetch::verify::verify_release_index(release, relative, &bytes)?;
    Ok(bytes)
}

fn attempt_mirrors<T>(
    mirrors: &[String],
    mut attempt: impl FnMut(&str) -> SpmResult<T>,
) -> SpmResult<T> {
    let mut errors = Vec::new();
    let ordered = mirrors::ordered_bases(mirrors);
    for (index, mirror) in ordered.iter().enumerate() {
        jobs::check_cancelled()?;
        let started = std::time::Instant::now();
        let result = attempt(mirror);
        mirrors::record_attempt(mirror, started.elapsed(), result.is_ok());
        match result {
            Ok(value) => return Ok(value),
            Err(error) => {
                jobs::check_cancelled()?;
                let detail = format!(
                    "{}: {}: {}",
                    health::display_url(mirror),
                    health::failure_kind(&error),
                    error
                        .to_string()
                        .replace(mirror, &health::display_url(mirror))
                );
                crate::output::step_warn(&detail);
                errors.push(detail);
                if index + 1 < mirrors.len() {
                    crate::output::step_info("Trying the next configured mirror; signature verification remains required");
                }
            }
        }
    }
    if errors.is_empty() {
        return Err(SpmError::config("No mirror URL configured"));
    }
    Err(SpmError::other(format!(
        "No configured mirror succeeded: {}",
        errors.join("; ")
    )))
}

pub(crate) fn resolve_rpm_sources(config: &RepoConfig) -> SpmResult<Vec<mirrors::Metalink>> {
    require_metadata_network()?;
    let auth = config.metadata_auth.as_deref().unwrap_or("detached");
    if !matches!(auth, "detached" | "https-metalink") {
        return Err(SpmError::config("Unknown RPM metadata_auth policy"));
    }
    if let Some(endpoints) = &config.metalink {
        if endpoints.is_empty() {
            return Err(SpmError::config("Empty metalink endpoints"));
        }
        return endpoints
            .iter()
            .map(|endpoint| mirrors::discover(endpoint, true))
            .collect();
    }
    if auth == "https-metalink" {
        return Err(SpmError::config(
            "https-metalink authentication requires explicit HTTPS metalink endpoints",
        ));
    }
    if let Some(endpoints) = &config.mirrorlist {
        return endpoints
            .iter()
            .map(|endpoint| mirrors::discover(endpoint, false))
            .collect();
    }
    Ok(rpm_source_groups(config)
        .into_iter()
        .map(|bases| mirrors::Metalink {
            bases,
            sha256: String::new(),
        })
        .collect())
}

pub(crate) fn verify_rpm_metadata(
    config: &RepoConfig,
    source: &mirrors::Metalink,
    data: &[u8],
    signature: Option<&[u8]>,
) -> SpmResult<()> {
    use crate::package::fetch::verify;
    if config.metadata_auth.as_deref() == Some("https-metalink") {
        verify::verify_sha256(data, &source.sha256)?;
    } else {
        let signature = signature.ok_or_else(|| SpmError::invalid_format("RPM metadata signature missing; repository requires detached signing or an explicit HTTPS metalink trust policy"))?;
        let keys = verify::repository_keys(config)?;
        verify::verify_detached(
            data,
            signature,
            &keys.iter().map(Vec::as_slice).collect::<Vec<_>>(),
        )?;
    }
    Ok(())
}

/// Each logical RPM repository has a set of interchangeable mirror URLs.
fn rpm_source_groups(config: &RepoConfig) -> Vec<Vec<String>> {
    if config.url.is_some() {
        return repo_base_urls(config)
            .into_iter()
            .map(|u| vec![u])
            .collect();
    }
    let mut groups: Vec<Vec<String>> = Vec::new();
    for mirror in config.mirrors.as_deref().unwrap_or_default() {
        let mut one = config.clone();
        one.mirrors = Some(vec![mirror.clone()]);
        for (position, url) in repo_base_urls(&one).into_iter().enumerate() {
            if groups.len() <= position {
                groups.push(Vec::new());
            }
            groups[position].push(url);
        }
    }
    groups
}

pub(crate) fn repo_base_urls(config: &RepoConfig) -> Vec<String> {
    let arch = rpm_architecture(std::env::consts::ARCH);
    let mut urls = Vec::new();

    // If an explicit URL is set (highest priority)
    if let Some(url) = &config.url {
        urls.push(url.trim_end_matches('/').to_string());
        return urls;
    }

    // Otherwise construct from mirrors + release + repos
    let mirrors = match &config.mirrors {
        Some(m) if !m.is_empty() => m,
        _ => return urls,
    };
    let release = config.release.as_deref().unwrap_or("rawhide");
    let repos: Vec<&str> = match config.repos.as_deref() {
        Some(r) => r.iter().map(|s| s.as_str()).collect(),
        None => vec!["fedora"],
    };

    for mirror in mirrors {
        let direct = mirror.replace(
            "https://mirrors.rpmfusion.org/",
            "https://download1.rpmfusion.org/",
        );
        let base = direct.trim_end_matches('/');
        let rpmfusion = base.contains("rpmfusion.org/");
        for repo in &repos {
            match *repo {
                "fedora" | "releases" | "Everything" => {
                    urls.push(format!("{base}/releases/{release}/Everything/{arch}/os"))
                }
                "updates" if rpmfusion => urls.push(format!("{base}/updates/{release}/{arch}")),
                "updates" => urls.push(format!("{base}/updates/{release}/Everything/{arch}")),
                "updates-testing" | "testing" => urls.push(format!(
                    "{base}/updates/testing/{release}/Everything/{arch}"
                )),
                "fedora-modular" | "modular" => {
                    urls.push(format!("{base}/modular/{release}/Everything/{arch}/os"))
                }
                _ => urls.push(format!("{base}/{repo}/{release}/Everything/{arch}")),
            }
        }
    }
    urls
}

fn update_from_rpm(name: &str, config: &RepoConfig) -> SpmResult<()> {
    use crate::package::fetch::verify;
    let cache = paths::repos_cache_dir().join("rpm").join(name);
    let stage = cache_stage(&cache)?;
    let groups = resolve_rpm_sources(config)?;
    if groups.is_empty() {
        return Err(SpmError::config("RPM repository has no URL"));
    }
    mirrors::save_sources(stage.path(), config, &groups)?;
    let mut packages = Vec::new();
    for (position, mirrors) in groups.iter().enumerate() {
        let (repomd, signature, compressed, records) = attempt_mirrors(&mirrors.bases, |base| {
            let repomd = fetch_with_retry(&format!("{base}/repodata/repomd.xml"), 2)?;
            let signature = if config.metadata_auth.as_deref() == Some("https-metalink") {
                Vec::new()
            } else {
                fetch_with_retry(&format!("{base}/repodata/repomd.xml.asc"), 2)?
            };
            verify_rpm_metadata(config, mirrors, &repomd, Some(&signature))?;
            let (location, checksum) = parse_primary_location(&repomd)?;
            let authenticated_size = primary_download_size(&repomd)?;
            let permitted = authenticated_size.unwrap_or(MAX_METADATA_DOWNLOAD);
            if permitted > MAX_METADATA_DOWNLOAD { return Err(SpmError::invalid_format("Authenticated RPM metadata size exceeds resource policy")); }
            let url = metadata_url(base, &location)?;
            let label = format!(
                "{name} [{}/{}] {location} (RPM package catalog)",
                position + 1,
                groups.len()
            );
            let compressed = match fs::File::open(cache.join(format!("primary-{position}.compressed"))).map_err(SpmError::from).and_then(|file| crate::package::extract::read_bounded(file, permitted)) {
                Ok(bytes) if authenticated_size.is_none_or(|size| bytes.len() as u64 == size) && verify::verify_sha256(&bytes, &checksum).is_ok() => {
                    crate::output::step_success(format!(
                        "{label}: unchanged; reused authenticated bytes"
                    ));
                    bytes
                }
                _ => fetch_bytes_limited(&url, 2, &label, permitted)?,
            };
            if authenticated_size.is_some_and(|size| compressed.len() as u64 != size) { return Err(SpmError::invalid_format("Authenticated primary size mismatch")); }
            verify::verify_sha256(&compressed, &checksum)?;
            crate::output::step_info(format!("{label}: decompressing and parsing"));
            let records = parse_rpm_primary_xml(
                &decompress_primary(&compressed)?,
                name,
                rpm_architecture(std::env::consts::ARCH),
            )?;
            Ok((repomd, signature, compressed, records))
        })?;
        packages.extend(records);
        fs::write(
            stage.path().join(format!("primary-{position}.compressed")),
            compressed,
        )?;
        fs::write(stage.path().join(format!("repomd-{position}.xml")), repomd)?;
        fs::write(
            stage.path().join(format!("repomd-{position}.xml.asc")),
            signature,
        )?;
    }
    let index = RepoIndex {
        repo_name: name.into(),
        format_version: 1,
        packages,
    };
    fs::write(
        stage.path().join("repo-index.json"),
        serde_json::to_vec(&index)?,
    )?;
    publish_cache(&stage, &cache)
}

fn decompress_primary(compressed: &[u8]) -> SpmResult<Vec<u8>> {
    if compressed.starts_with(&[0x28, 0xb5, 0x2f, 0xfd]) {
        return crate::package::extract::read_bounded(
            zstd::Decoder::new(compressed)?,
            crate::package::extract::MAX_EXPANDED_BYTES,
        );
    }
    if compressed.starts_with(&[0x1f, 0x8b]) {
        return crate::package::extract::read_bounded(
            flate2::read::GzDecoder::new(compressed),
            crate::package::extract::MAX_EXPANDED_BYTES,
        );
    }
    Ok(compressed.into())
}

/// Reauthenticate retained signed roots and compressed indexes on every load.
/// Legacy plaintext-only cache generations have no proof and are rejected.
pub fn authenticated_deb_packages(
    name: &str,
    config: &RepoConfig,
) -> SpmResult<Vec<(String, String)>> {
    let cache = paths::repos_cache_dir().join("deb").join(name);
    let keys = crate::package::fetch::verify::repository_keys(config)?;
    let refs: Vec<_> = keys.iter().map(Vec::as_slice).collect();
    authenticated_deb_packages_at(&cache, config, &refs)
}
fn authenticated_deb_packages_at(
    cache: &std::path::Path,
    config: &RepoConfig,
    keys: &[&[u8]],
) -> SpmResult<Vec<(String, String)>> {
    use crate::package::fetch::verify;
    let codename = config
        .codename
        .as_deref()
        .ok_or_else(|| SpmError::config("Missing Debian codename"))?;
    validate_repo_name(codename)?;
    let components = config
        .components
        .as_ref()
        .ok_or_else(|| SpmError::config("Missing Debian components"))?;
    let release = verify::verified_inrelease_for_repo(&fs::read(cache.join("InRelease"))?, keys, config)?;
    let release = std::str::from_utf8(&release)
        .map_err(|_| SpmError::invalid_format("Invalid authenticated Release UTF-8"))?;
    let arch = deb_architecture(std::env::consts::ARCH);
    let mut packages = Vec::new();
    for component in components {
        validate_repo_name(component)?;
        let compressed =
            fs::read(cache.join(format!(".authenticated-{codename}-{component}-{arch}.gz")))?;
        verify::verify_release_index(
            release,
            &format!("{component}/binary-{arch}/Packages.gz"),
            &compressed,
        )?;
        let text = String::from_utf8(crate::package::extract::read_bounded(
            flate2::read::GzDecoder::new(compressed.as_slice()),
            crate::package::extract::MAX_EXPANDED_BYTES,
        )?)
        .map_err(|_| SpmError::invalid_format("Invalid Debian Packages UTF-8"))?;
        packages.push((format!("Packages-{codename}-{component}-{arch}"), text));
    }
    Ok(packages)
}

fn contents_paths(config: &RepoConfig) -> SpmResult<Vec<String>> {
    let arch = deb_architecture(std::env::consts::ARCH);
    let mut paths = Vec::new();
    if let Some(components) = &config.components {
        for component in components {
            validate_repo_name(component)?;
            paths.push(format!("{component}/Contents-{arch}.gz"));
        }
    }
    paths.push(format!("Contents-{arch}.gz"));
    Ok(paths)
}
fn release_advertises_path(release: &str, path: &str) -> bool {
    let mut sha256 = false;
    for line in release.lines() {
        if line == "SHA256:" {
            sha256 = true;
            continue;
        }
        if sha256 && !line.starts_with(' ') && !line.starts_with('\t') {
            sha256 = false;
        }
        if sha256 {
            let fields: Vec<_> = line.split_whitespace().collect();
            if fields.len() == 3 && fields[2] == path {
                return true;
            }
        }
    }
    false
}

/// Optional Debian Contents data is usable only through the same authenticated
/// Release SHA256 chain as Packages; unrelated legacy Contents caches are ignored.
pub fn authenticated_deb_contents(name: &str, config: &RepoConfig) -> SpmResult<Option<Vec<u8>>> {
    use crate::package::fetch::verify;
    let cache = paths::repos_cache_dir().join("deb").join(name);
    let keys = verify::repository_keys(config)?;
    let refs: Vec<_> = keys.iter().map(Vec::as_slice).collect();
    let release = verify::verified_inrelease_for_repo(&fs::read(cache.join("InRelease"))?, &refs, config)?;
    let release = std::str::from_utf8(&release)
        .map_err(|_| SpmError::invalid_format("Invalid Release UTF-8"))?;
    let mut contents = Vec::new();
    let mut found = false;
    for (position, relative) in contents_paths(config)?.iter().enumerate() {
        if !release_advertises_path(release, relative) {
            continue;
        }
        let compressed = fs::read(cache.join(format!(".authenticated-contents-{position}.gz")))?;
        verify::verify_release_index(release, relative, &compressed)?;
        flate2::read::GzDecoder::new(compressed.as_slice()).read_to_end(&mut contents)?;
        contents.push(b'\n');
        found = true;
    }
    Ok(found.then_some(contents))
}

pub(crate) fn verify_native_index(
    config: &RepoConfig,
    body: &[u8],
    signature: &crate::types::PackageSignature,
) -> SpmResult<()> {
    check_native_key_scope(config, Some(signature))?;
    crate::verify::verify_repository_index(body, signature)
}
pub(crate) fn check_native_key_scope(
    config: &RepoConfig,
    signature: Option<&crate::types::PackageSignature>,
) -> SpmResult<()> {
    if let Some(allowed) = &config.key_fingerprints {
        if !signature.is_some_and(|signature| {
            allowed
                .iter()
                .any(|key| key.replace(' ', "").eq_ignore_ascii_case(&signature.key_id))
        }) {
            return Err(SpmError::invalid_format(
                "Native signing key is outside repository trust scope",
            ));
        }
    }
    Ok(())
}

pub(crate) fn cached_rpm_sources(
    cache: &std::path::Path,
    config: &RepoConfig,
) -> SpmResult<Vec<mirrors::Metalink>> {
    if cache.join("sources.json").exists() {
        return mirrors::cached_sources(cache, config);
    }
    if config.metadata_auth.as_deref() == Some("https-metalink")
        || config.metalink.is_some()
        || config.mirrorlist.is_some()
    {
        return Err(SpmError::config(
            "No authenticated discovery provenance; run spm update",
        ));
    }
    Ok(rpm_source_groups(config)
        .into_iter()
        .map(|bases| mirrors::Metalink {
            bases,
            sha256: String::new(),
        })
        .collect())
}

/// Authenticate and consume each retained primary stream once. Candidate bases
/// stay attached to the exact logical source whose repomd authenticated it.
pub(crate) fn authenticated_rpm_records(name: &str, config: &RepoConfig) -> SpmResult<Vec<(crate::types::RepoIndexRecord, Vec<String>)>> {
    let cache = paths::repos_cache_dir().join("rpm").join(name);
    let sources = cached_rpm_sources(&cache, config)?;
    if sources.is_empty() { return Err(SpmError::config("RPM repository has no configured sources")); }
    let mut records = Vec::new();
    for (position, source) in sources.iter().enumerate() {
        let repomd = fs::read(cache.join(format!("repomd-{position}.xml")))?;
        let signature = fs::read(cache.join(format!("repomd-{position}.xml.asc")))?;
        verify_rpm_metadata(config, source, &repomd, Some(&signature))?;
        let (_, checksum) = parse_primary_location(&repomd)?;
        let compressed = fs::read(cache.join(format!("primary-{position}.compressed")))?;
        crate::package::fetch::verify::verify_sha256(&compressed, &checksum)?;
        for record in parse_rpm_primary_xml(&decompress_primary(&compressed)?, name, rpm_architecture(std::env::consts::ARCH))? {
            records.push((record, source.bases.clone()));
        }
    }
    Ok(records)
}

pub fn authenticated_repo_index(name: &str, config: &RepoConfig) -> SpmResult<RepoIndex> {
    let cache = paths::repos_cache_dir()
        .join(config.source.to_string())
        .join(name);
    if config.source == RepoSource::Rpm {
        let packages = authenticated_rpm_records(name, config)?.into_iter().map(|(record, _)| record).collect();
        return Ok(RepoIndex { repo_name: name.into(), format_version: 1, packages });
    }
    let body = fs::read(cache.join("repo-index.json"))?;
    let index: RepoIndex = serde_json::from_slice(&body)?;
    if index.format_version != 1 {
        return Err(SpmError::invalid_format(
            "Unsupported cached repository version",
        ));
    }
    match config.source {
        RepoSource::Native => {
            let signature = serde_json::from_slice(&fs::read(cache.join("repo-index.json.sig"))?)?;
            verify_native_index(config, &body, &signature)?;
        }
        RepoSource::Rpm => unreachable!("RPM metadata is reconstructed above"),
        RepoSource::Deb => {
            return Err(SpmError::config(
                "Use authenticated_deb_packages for Debian metadata",
            ))
        }
    }
    Ok(index)
}

fn metadata_url(base: &str, location: &str) -> SpmResult<String> {
    if location.is_empty()
        || location.starts_with('/')
        || location.contains("://")
        || location.split('/').any(|p| p == "..")
    {
        return Err(SpmError::invalid_format(
            "Repository metadata path must be relative",
        ));
    }
    Ok(format!("{}/{location}", base.trim_end_matches('/')))
}

fn xml_attribute(element: &quick_xml::events::BytesStart<'_>, name: &[u8]) -> SpmResult<String> {
    for attribute in element.attributes() {
        let attribute = attribute
            .map_err(|e| SpmError::invalid_format(format!("Invalid XML attribute: {e}")))?;
        if attribute.key.as_ref() == name {
            return Ok(attribute
                .unescape_value()
                .map_err(|e| SpmError::invalid_format(format!("Invalid XML value: {e}")))?
                .into_owned());
        }
    }
    Ok(String::new())
}

fn rpm_evr(epoch: &str, version: &str, release: &str) -> String {
    let mut value = version.to_string();
    if !release.is_empty() {
        value.push('-');
        value.push_str(release);
    }
    if !epoch.is_empty() && epoch != "0" {
        value = format!("{epoch}:{value}");
    }
    value
}

fn primary_download_size(data: &[u8]) -> SpmResult<Option<u64>> {
    use quick_xml::{Reader, events::Event};
    let mut reader = Reader::from_reader(data);
    let mut primary = false;
    let mut size = false;
    let mut value = String::new();
    loop {
        match reader.read_event() {
            Ok(Event::Start(element)) if element.local_name().as_ref() == b"data" => {
                primary = element.attributes().flatten().any(|attribute| attribute.key.as_ref() == b"type" && attribute.value.as_ref() == b"primary");
            }
            Ok(Event::Start(element)) if primary && element.local_name().as_ref() == b"size" => { size = true; }
            Ok(Event::Text(text)) if size => { value.push_str(&text.unescape().map_err(|error| SpmError::invalid_format(error.to_string()))?); }
            Ok(Event::End(element)) if element.local_name().as_ref() == b"size" => { size = false; }
            Ok(Event::End(element)) if primary && element.local_name().as_ref() == b"data" => {
                return if value.is_empty() { Ok(None) } else { value.trim().parse().map(Some).map_err(|_| SpmError::invalid_format("Invalid authenticated primary size")) };
            }
            Ok(Event::Eof) => return Err(SpmError::invalid_format("Missing primary metadata size context")),
            Err(error) => return Err(SpmError::invalid_format(error.to_string())),
            _ => {},
        }
    }
}

fn parse_primary_location(data: &[u8]) -> SpmResult<(String, String)> {
    use quick_xml::{events::Event, Reader};
    let mut reader = Reader::from_reader(data);
    reader.config_mut().trim_text(true);
    let mut primary = false;
    let mut checksum = false;
    let mut algorithm = String::new();
    let mut location = String::new();
    let mut digest = String::new();
    loop {
        match reader.read_event() {
            Ok(Event::Start(ref e) | Event::Empty(ref e)) => match e.local_name().as_ref() {
                b"data" => primary = xml_attribute(e, b"type")? == "primary",
                b"location" if primary => location = xml_attribute(e, b"href")?,
                b"checksum" if primary => {
                    checksum = true;
                    algorithm = xml_attribute(e, b"type")?;
                }
                _ => {}
            },
            Ok(Event::Text(ref e)) if primary && checksum => digest.push_str(
                &e.unescape()
                    .map_err(|e| SpmError::invalid_format(e.to_string()))?,
            ),
            Ok(Event::End(ref e)) => match e.local_name().as_ref() {
                b"checksum" => checksum = false,
                b"data" if primary => {
                    if location.is_empty() || algorithm != "sha256" {
                        return Err(SpmError::invalid_format(
                            "Primary metadata requires location and SHA256",
                        ));
                    }
                    return Ok((
                        location,
                        crate::package::fetch::verify::require_sha256(Some(&digest))?,
                    ));
                }
                _ => {}
            },
            Ok(Event::Eof) => return Err(SpmError::invalid_format("Missing primary metadata")),
            Err(e) => return Err(SpmError::invalid_format(format!("Invalid repomd XML: {e}"))),
            _ => {}
        }
    }
}

/// Parse RPM primary.xml and return a list of RepoIndexRecord.
fn parse_rpm_primary_xml(
    data: &[u8],
    _repo_name: &str,
    arch: &str,
) -> SpmResult<Vec<crate::types::RepoIndexRecord>> {
    use quick_xml::events::Event;
    use quick_xml::Reader;

    let mut reader = Reader::from_reader(data);
    reader.config_mut().trim_text(true);

    #[derive(Default)]
    struct Pkg {
        name: String,
        arch: String,
        version: String,
        summary: String,
        description: String,
        filename: String,
        hash: String,
        size: u64,
        deps: Vec<String>,
        provides: Vec<String>,
    }

    let mut pkg = Pkg::default();
    let mut in_pkg = false;
    let mut in_format = false;
    let mut in_requires = false;
    let mut in_provides = false;
    // Text tracking
    let mut text_tag = String::new();

    let mut packages: Vec<crate::types::RepoIndexRecord> = Vec::new();

    loop {
        match reader.read_event() {
            Ok(Event::Start(ref e) | Event::Empty(ref e)) => {
                let name_b = e.name();
                let tag_b = name_b.as_ref();
                // Normalize namespace-prefixed tags
                let tag = if tag_b.starts_with(b"rpm:") {
                    &tag_b[4..]
                } else {
                    tag_b
                };

                match tag {
                    b"package" => {
                        pkg = Pkg::default();
                        in_pkg = true;
                    }
                    b"format" if in_pkg => in_format = true,
                    b"requires" if in_format => in_requires = true,
                    b"provides" if in_format => in_provides = true,
                    b"file" if in_format => text_tag = "file".into(),
                    b"entry" => {
                        let name_attr = xml_attribute(e, b"name")?;
                        let flags = xml_attribute(e, b"flags")?;
                        if in_requires && !name_attr.is_empty() {
                            let evr = rpm_evr(
                                &xml_attribute(e, b"epoch")?,
                                &xml_attribute(e, b"ver")?,
                                &xml_attribute(e, b"rel")?,
                            );
                            let op = match flags.as_str() {
                                "EQ" => "=",
                                "GE" => ">=",
                                "GT" => ">",
                                "LE" => "<=",
                                "LT" => "<",
                                "" => "",
                                _ => {
                                    return Err(SpmError::invalid_format(
                                        "Unsupported RPM dependency version flag",
                                    ))
                                }
                            };
                            if op.is_empty() {
                                pkg.deps.push(name_attr.clone());
                            } else if evr.is_empty() {
                                return Err(SpmError::invalid_format(
                                    "RPM versioned dependency has no version",
                                ));
                            } else {
                                pkg.deps.push(format!("{name_attr} ({op} {evr})"));
                            }
                        }
                        if in_provides && !name_attr.is_empty() {
                            let evr = rpm_evr(&xml_attribute(e, b"epoch")?, &xml_attribute(e, b"ver")?, &xml_attribute(e, b"rel")?);
                            match flags.as_str() {
                                "" => pkg.provides.push(name_attr),
                                "EQ" | "GE" | "GT" | "LE" | "LT" if !evr.is_empty() => {
                                    let op = match flags.as_str() { "EQ" => "=", "GE" => ">=", "GT" => ">", "LE" => "<=", _ => "<" };
                                    pkg.provides.push(format!("{name_attr} ({op} {evr})"));
                                }
                                _ => return Err(SpmError::invalid_format("RPM Provide has an invalid version relation or missing EVR")),
                            }
                        }
                    }
                    b"version" if in_pkg => {
                        pkg.version = rpm_evr(
                            &xml_attribute(e, b"epoch")?,
                            &xml_attribute(e, b"ver")?,
                            &xml_attribute(e, b"rel")?,
                        );
                    }
                    b"location" => {
                        for a in e.attributes().flatten() {
                            if a.key.as_ref() == b"href" {
                                pkg.filename = String::from_utf8_lossy(&a.value).to_string();
                            }
                        }
                    }
                    b"size" => {
                        for a in e.attributes().flatten() {
                            if a.key.as_ref() == b"package" {
                                pkg.size = String::from_utf8_lossy(&a.value).parse().unwrap_or(0);
                            }
                        }
                    }
                    b"checksum" => {
                        for a in e.attributes().flatten() {
                            if a.key.as_ref() == b"type" {
                                // Only store sha256 checksums
                                let ctype = String::from_utf8_lossy(&a.value);
                                if ctype == "sha256" {
                                    // Text will follow
                                    text_tag = "checksum".to_string();
                                }
                            }
                        }
                    }
                    _ => {
                        // Track text-containing elements for text events
                        if in_pkg && !in_format {
                            match tag {
                                b"name" | b"arch" | b"summary" | b"description" => {
                                    text_tag = String::from_utf8_lossy(tag).to_string();
                                }
                                _ => {}
                            }
                        }
                    }
                }
            }
            Ok(Event::Text(ref e)) => {
                if !in_pkg || text_tag.is_empty() {
                    continue;
                }
                let txt = e
                    .unescape()
                    .map_err(|e| SpmError::invalid_format(format!("Invalid XML text: {e}")))?
                    .trim()
                    .to_string();
                if txt.is_empty() {
                    continue;
                }
                match text_tag.as_str() {
                    "name" => pkg.name = txt,
                    "arch" => pkg.arch = txt,
                    "summary" => pkg.summary = txt,
                    "description" => pkg.description = txt,
                    "checksum" => pkg.hash = txt,
                    "file" => {
                        if !txt.starts_with('/') || txt.split('/').any(|part| part == "..") {
                            return Err(SpmError::invalid_format("Unsafe RPM file capability"));
                        }
                        pkg.provides.push(txt);
                    }
                    _ => {}
                }
                text_tag.clear();
            }
            Ok(Event::End(ref e)) => {
                let end_name = e.name();
                let tag_b = end_name.as_ref();
                let tag = if tag_b.starts_with(b"rpm:") {
                    &tag_b[4..]
                } else {
                    tag_b
                };

                match tag {
                    b"package" => {
                        if in_pkg
                            && !pkg.name.is_empty()
                            && (pkg.arch == arch || pkg.arch == "noarch")
                        {
                            pkg.hash =
                                crate::package::fetch::verify::require_sha256(Some(&pkg.hash))?;
                            if pkg.version.is_empty() || pkg.filename.is_empty() {
                                return Err(SpmError::invalid_format(
                                    "RPM package is missing version or location",
                                ));
                            }
                            let desc = if pkg.summary.is_empty() {
                                pkg.description.clone()
                            } else {
                                pkg.summary.clone()
                            };
                            packages.push(crate::types::RepoIndexRecord {
                                name: pkg.name.clone(),
                                version: pkg.version.clone(),
                                architecture: pkg.arch.clone(),
                                description: desc,
                                dependencies: pkg.deps.clone(),
                                provides_soname: pkg.provides.clone(),
                                conflicts: Vec::new(),
                                filename: pkg.filename.clone(),
                                hash: pkg.hash.clone(),
                                size: pkg.size,
                            });
                        }
                        in_pkg = false;
                        in_format = false;
                        in_requires = false;
                        in_provides = false;
                    }
                    b"format" => in_format = false,
                    b"requires" => in_requires = false,
                    b"provides" => in_provides = false,
                    _ => {}
                }
            }
            Ok(Event::Eof) => {
                if in_pkg {
                    return Err(SpmError::invalid_format("Truncated RPM package metadata"));
                }
                break;
            }
            Err(e) => {
                return Err(SpmError::other(format!("primary.xml parse error: {e}")));
            }
            _ => {}
        }
    }

    Ok(packages)
}

fn update_from_native(name: &str, config: &RepoConfig) -> SpmResult<()> {
    let base = config
        .url
        .as_deref()
        .ok_or_else(|| SpmError::config("Native repository requires URL"))?
        .trim_end_matches('/');
    let body = fetch_with_retry(&format!("{base}/spm-repo.json"), 3)?;
    let signature_bytes = fetch_with_retry(&format!("{base}/spm-repo.json.sig"), 3)?;
    let signature = serde_json::from_slice(&signature_bytes)?;
    verify_native_index(config, &body, &signature)?;
    let index: RepoIndex = serde_json::from_slice(&body)?;
    if index.format_version != 1 {
        return Err(SpmError::invalid_format(
            "Unsupported native repository version",
        ));
    }
    let cache = paths::repos_cache_dir().join("native").join(name);
    if fs::read(cache.join("repo-index.json")).ok().as_deref() == Some(body.as_slice()) {
        crate::output::step_success(format!("{name}: signed native index unchanged"));
        // Retain the current signature too: key rotation may leave the index bytes unchanged.
    }
    let stage = cache_stage(&cache)?;
    fs::write(stage.path().join("repo-index.json"), body)?;
    fs::write(stage.path().join("repo-index.json.sig"), signature_bytes)?;
    publish_cache(&stage, &cache)
}

pub fn detect_source() -> RepoSource {
    let os_release = std::path::Path::new("/etc/os-release");
    if let Ok(content) = fs::read_to_string(os_release) {
        for line in content.lines() {
            if let Some(val) = line.strip_prefix("ID=") {
                let id = val.trim_matches('"').to_lowercase();
                if id == "debian" || id == "ubuntu" || id == "linuxmint" || id == "kali" {
                    return RepoSource::Deb;
                }
                if id == "fedora"
                    || id == "rhel"
                    || id == "centos"
                    || id == "rocky"
                    || id == "almalinux"
                {
                    return RepoSource::Rpm;
                }
                if id == "opensuse-leap" || id == "opensuse-tumbleweed" || id == "suse" {
                    return RepoSource::Rpm;
                }
            }
        }
    }
    RepoSource::Native
}

fn validate_repo_name(name: &str) -> SpmResult<()> {
    if name.is_empty() || name.contains('/') || name.contains("..") || name.contains('\0') {
        return Err(SpmError::config(format!(
            "Invalid repository name '{}': must not contain '/', '..', or null bytes",
            name
        )));
    }
    Ok(())
}

/// Generate an Ed25519 signing keypair for a repository.
/// Saves the private key as PEM and stores the path in the repo config.
pub fn generate_signing_key(repo_name: &str) -> SpmResult<()> {
    use ed25519_dalek::SigningKey;
    use rand::rngs::OsRng;
    use rand::RngCore;

    let mut repos = load_repos()?;
    let pos = repos
        .iter()
        .position(|(n, _)| n == repo_name)
        .ok_or_else(|| SpmError::config(format!("Repository '{repo_name}' not found")))?;

    if repos[pos].1.source != RepoSource::Native {
        return Err(SpmError::config(
            "Ed25519 key generation supports native repositories; DEB/RPM need OpenPGP keys",
        ));
    }
    let key_dir = paths::repos_config_dir().join(SIGNING_DIR_NAME);
    fs::create_dir_all(&key_dir)
        .map_err(|e| SpmError::config(format!("Cannot create key dir: {e}")))?;

    let secret_path = key_dir.join(format!("{repo_name}-key.pem"));

    let mut secret = [0u8; 32];
    OsRng.fill_bytes(&mut secret);
    let signing_key = SigningKey::from_bytes(&secret);
    let verify_key = signing_key.verifying_key();

    use ed25519_dalek::pkcs8::EncodePrivateKey;
    let pem = signing_key
        .to_pkcs8_pem(Default::default())
        .map_err(|e| SpmError::other(format!("Failed to encode private key: {e}")))?;
    use std::os::unix::fs::OpenOptionsExt;
    let mut private_file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&secret_path)?;
    private_file.write_all(pem.as_bytes())?;
    private_file.sync_all()?;

    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(&secret_path, fs::Permissions::from_mode(0o600))?;
    let public_path = key_dir.join(format!(
        "{}.pub",
        crate::util::hash::sha256_hex(verify_key.as_bytes())
    ));
    fs::write(&public_path, verify_key.as_bytes())?;

    // Update repo config with signing key path
    let (_name, ref mut config) = &mut repos[pos];
    config.signing_key = Some(secret_path.to_string_lossy().to_string());

    let config_path = paths::repos_config_dir().join(format!("{repo_name}.list"));
    let toml_str = toml::to_string(&config)
        .map_err(|e| SpmError::config(format!("Failed to serialize repo config: {e}")))?;
    fs::write(&config_path, &toml_str)
        .map_err(|e| SpmError::config(format!("Cannot write repo config: {e}")))?;

    crate::output::step_success(format!("Generated Ed25519 signing key for '{repo_name}'"));
    crate::output::step_info(format!("Private key: {:?}", secret_path));
    crate::output::step_info(format!("Public key:  {:?}", public_path));
    Ok(())
}

/// Sign a repository's Release file with its Ed25519 key.
pub fn sign_repo(repo_name: &str) -> SpmResult<()> {
    let repos = load_repos()?;
    let (_name, config) = repos
        .iter()
        .find(|(n, _)| n == repo_name)
        .ok_or_else(|| SpmError::config(format!("Repository '{repo_name}' not found")))?;

    let signing_key_path = config.signing_key.as_deref()
        .ok_or_else(|| SpmError::config(format!("Repository '{repo_name}' has no signing key configured. Use `spm repo gen-key {repo_name}` first.")))?;

    let url = config.url.as_deref().ok_or_else(|| {
        SpmError::config(format!("Repository '{repo_name}' has no url configured"))
    })?;
    let base_path = url.strip_prefix("file://").ok_or_else(|| {
        SpmError::config(format!(
            "Repository '{repo_name}' url is not a local file:// path"
        ))
    })?;
    let base = std::path::Path::new(base_path);

    sign_repository_metadata(config, base, signing_key_path)?;
    crate::output::step_success(format!("Signed native index for '{repo_name}'"));
    Ok(())
}

fn sign_repository_metadata(
    config: &RepoConfig,
    base: &std::path::Path,
    key_path: &str,
) -> SpmResult<()> {
    if config.source != RepoSource::Native {
        return Err(SpmError::config("DEB/RPM repositories require actual OpenPGP signing with distribution tooling; an Ed25519 Release.sig is not OpenPGP"));
    }
    let data = fs::read(base.join("spm-repo.json"))?;
    let signature = crate::verify::sign_repository_index(&data, key_path)?;
    let mut temp = tempfile::NamedTempFile::new_in(base)?;
    temp.write_all(&serde_json::to_vec(&signature)?)?;
    temp.as_file().sync_all()?;
    temp.persist(base.join("spm-repo.json.sig"))
        .map_err(|e| SpmError::other(format!("Cannot publish repository signature: {e}")))?;
    Ok(())
}

fn sign_after_publish(_name: &str, config: &RepoConfig, base: &std::path::Path) -> SpmResult<()> {
    if let Some(key_path) = &config.signing_key {
        sign_repository_metadata(config, base, key_path)?;
    }
    Ok(())
}

/// Download a URL into memory, streaming with a progress bar.
const MAX_METADATA_DOWNLOAD: u64 = 256 * 1024 * 1024;
pub(crate) fn fetch_bytes_progress(url: &str, max_retries: u32, label: &str) -> SpmResult<Vec<u8>> {
    fetch_bytes_limited(url, max_retries, label, MAX_METADATA_DOWNLOAD)
}
fn fetch_bytes_limited(url: &str, max_retries: u32, label: &str, limit: u64) -> SpmResult<Vec<u8>> {
    if limit > MAX_METADATA_DOWNLOAD { return Err(SpmError::invalid_format("Repository metadata exceeds 256 MiB limit")); }
    require_metadata_network()?;
    if let Some(path) = url.strip_prefix("file://") {
        return crate::package::extract::read_bounded(fs::File::open(path)?, limit);
    }
    let agent = ureq::Agent::config_builder()
        .timeout_connect(Some(Duration::from_secs(15)))
        .timeout_recv_body(Some(Duration::from_secs(60)))
        .build()
        .new_agent();
    let mut last_error = None;
    for attempt in 1..=max_retries {
        jobs::check_cancelled()?;
        match agent.get(url).call() {
            Ok(response) => {
                let total = response
                    .headers()
                    .get("content-length")
                    .and_then(|v| v.to_str().ok())
                    .and_then(|s| s.parse::<u64>().ok());
                if total.is_some_and(|size| size > limit) { return Err(SpmError::invalid_format("Repository metadata Content-Length exceeds its permitted size")); }
                let mut pb =
                    crate::output::ProgressBar::with_total(label.to_string(), total.unwrap_or(0));
                let mut reader = response.into_body().into_reader();
                let mut buf = vec![0u8; 32768];
                let mut data = Vec::new();
                let mut had_error = false;
                loop {
                    jobs::check_cancelled()?;
                    match reader.read(&mut buf) {
                        Ok(0) => break,
                        Ok(n) => {
                            if n as u64 > limit.saturating_sub(data.len() as u64) { return Err(SpmError::invalid_format("Repository metadata exceeds its permitted size while streaming")); }
                            data.extend_from_slice(&buf[..n]);
                            pb.tick_by(n as u64);
                            pb.update();
                        }
                        Err(e) => {
                            pb.fail(format!("Read error: {e}"));
                            if attempt < max_retries {
                                std::thread::sleep(Duration::from_secs(2u64.pow(attempt)));
                            }
                            last_error = Some(SpmError::network(format!(
                                "Read error (attempt {attempt}/{max_retries}): {e}"
                            )));
                            had_error = true;
                            break;
                        }
                    }
                }
                if !had_error {
                    pb.finish(label);
                    return Ok(data);
                }
            }
            Err(e) => {
                last_error = Some(SpmError::network(format!(
                    "Attempt {attempt}/{max_retries}: {e}"
                )));
                if attempt < max_retries {
                    std::thread::sleep(Duration::from_secs(2u64.pow(attempt)));
                }
            }
        }
    }
    jobs::check_cancelled()?;
    Err(last_error.unwrap_or_else(|| SpmError::network("Fetch failed after retries".to_string())))
}

/// Fetch a URL into memory without progress (for small files).
pub(crate) fn fetch_with_retry(url: &str, max_retries: u32) -> SpmResult<Vec<u8>> {
    require_metadata_network()?;
    if let Some(path) = url.strip_prefix("file://") {
        return crate::package::extract::read_bounded(fs::File::open(path)?, MAX_METADATA_DOWNLOAD);
    }
    let agent = ureq::Agent::config_builder()
        .timeout_connect(Some(Duration::from_secs(15)))
        .timeout_recv_body(Some(Duration::from_secs(60)))
        .build()
        .new_agent();
    let mut last_error = None;
    for attempt in 1..=max_retries {
        jobs::check_cancelled()?;
        match agent.get(url).call() {
            Ok(response) => {
                let mut reader = response.into_body().into_reader();
                let mut body = Vec::new();
                let mut buffer = [0u8; 16384];
                loop {
                    jobs::check_cancelled()?;
                    match reader.read(&mut buffer) {
                        Ok(0) => return Ok(body),
                        Ok(count) => {
                            if body.len() + count > 256 * 1024 * 1024 {
                                return Err(SpmError::invalid_format(
                                    "Repository metadata exceeds 256 MiB limit",
                                ));
                            }
                            body.extend_from_slice(&buffer[..count]);
                        }
                        Err(error) => {
                            last_error = Some(SpmError::network(format!("Read error: {error}")));
                            break;
                        }
                    }
                }
            }
            Err(e) => {
                last_error = Some(SpmError::network(format!(
                    "Attempt {attempt}/{max_retries}: {e}"
                )));
                if attempt < max_retries {
                    std::thread::sleep(Duration::from_secs(2u64.pow(attempt)));
                }
            }
        }
    }
    jobs::check_cancelled()?;
    Err(last_error.unwrap_or_else(|| SpmError::network("Fetch failed after retries".to_string())))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::SpmError;

    #[test]
    fn rpmfusion_updates_do_not_use_fedora_everything_layout() {
        let cfg: RepoConfig = toml::from_str("source='rpm'\nmirrors=['https://mirrors.rpmfusion.org/free/fedora']\nrelease='44'\nrepos=['updates']").unwrap();
        assert_eq!(
            repo_base_urls(&cfg),
            vec!["https://download1.rpmfusion.org/free/fedora/updates/44/x86_64"]
        );
    }

    #[test]
    fn cache_generation_publication_is_atomic_and_old_generation_survives_failure() {
        let temp = tempfile::tempdir().unwrap();
        let cache = temp.path().join("repo");
        fs::create_dir(&cache).unwrap();
        fs::write(cache.join("Packages-old"), b"old authenticated generation").unwrap();
        {
            let stage = cache_stage(&cache).unwrap();
            fs::write(stage.path().join("Packages-new"), b"partial generation").unwrap();
            // A download or authentication failure drops the staged generation.
        }
        assert_eq!(
            fs::read(cache.join("Packages-old")).unwrap(),
            b"old authenticated generation"
        );
        let stage = cache_stage(&cache).unwrap();
        fs::write(
            stage.path().join("Packages-new"),
            b"new authenticated generation",
        )
        .unwrap();
        publish_cache(&stage, &cache).unwrap();
        assert_eq!(
            fs::read(cache.join("Packages-new")).unwrap(),
            b"new authenticated generation"
        );
        assert!(!cache.join("Packages-old").exists());
        assert!(stage.path().join("Packages-old").exists());
    }

    #[test]
    fn repomd_parser_checks_primary_digest_even_when_minified() {
        let digest = "a".repeat(64);
        let xml = format!(
            r#"<repomd><data type="primary"><checksum type="sha256">{digest}</checksum><location href="repodata/primary.gz"/></data></repomd>"#
        );
        assert_eq!(
            parse_primary_location(xml.as_bytes()).unwrap(),
            ("repodata/primary.gz".into(), digest)
        );
        assert!(parse_primary_location(xml.replace("sha256", "sha1").as_bytes()).is_err());
        assert!(parse_primary_location(xml.replace(&"a".repeat(64), "broken").as_bytes()).is_err());
        assert!(metadata_url("https://example.invalid", "../untrusted").is_err());
        assert!(metadata_url("https://example.invalid", "https://other.invalid/metadata").is_err());
    }

    #[test]
    fn rpm_metadata_preserves_evr_and_dependency_constraints() {
        let xml = format!(
            r#"<metadata xmlns:rpm="urn:rpm"><package><name>example</name><arch>x86_64</arch><version rel="7" epoch="2" ver="1.4"/><checksum type="sha256">{}</checksum><location href="Packages/example.rpm"/><format><rpm:requires><rpm:entry name="libfoo" rel="3" ver="5.1" flags="GE" epoch="4"/></rpm:requires><rpm:provides><rpm:entry name="libfoo.so.1()(64bit)"/><rpm:entry name="glibc-langpack" flags="EQ" epoch="0" ver="2.39" rel="1"/></rpm:provides></format></package></metadata>"#,
            "b".repeat(64)
        );
        let packages = parse_rpm_primary_xml(xml.as_bytes(), "example", "x86_64").unwrap();
        assert_eq!(packages.len(), 1);
        assert_eq!(packages[0].version, "2:1.4-7");
        assert_eq!(packages[0].dependencies, ["libfoo (>= 4:5.1-3)"]);
        assert_eq!(packages[0].provides_soname, ["libfoo.so.1()(64bit)", "glibc-langpack (= 2.39-1)"]);
        assert!(parse_rpm_primary_xml(xml.replace(" ver=\"2.39\" rel=\"1\"", "").as_bytes(), "example", "x86_64").is_err());
        assert!(parse_rpm_primary_xml(
            xml.replace("sha256", "sha1").as_bytes(),
            "example",
            "x86_64"
        )
        .is_err());
        assert!(parse_rpm_primary_xml(xml.as_bytes(), "example", "aarch64")
            .unwrap()
            .is_empty());
    }

    #[test]
    fn native_signing_emits_matching_json_signature_and_rejects_fake_openpgp() {
        let temp = tempfile::tempdir().unwrap();
        let key = temp.path().join("key");
        fs::write(&key, [42; 32]).unwrap();
        fs::write(temp.path().join("spm-repo.json"), b"{\"format_version\":1}").unwrap();
        let mut config: RepoConfig = toml::from_str("source = 'native'").unwrap();
        sign_repository_metadata(&config, temp.path(), key.to_str().unwrap()).unwrap();
        let signature: crate::types::PackageSignature =
            serde_json::from_slice(&fs::read(temp.path().join("spm-repo.json.sig")).unwrap())
                .unwrap();
        assert_eq!(signature.algorithm, crate::verify::SAM_SIGNATURE_ALGORITHM);
        assert_eq!(signature.key_id.len(), 64);
        config.source = RepoSource::Deb;
        assert!(sign_repository_metadata(&config, temp.path(), key.to_str().unwrap()).is_err());
        config.source = RepoSource::Rpm;
        assert!(sign_repository_metadata(&config, temp.path(), key.to_str().unwrap()).is_err());
        assert!(!temp.path().join("Release.sig").exists());
    }

    #[test]
    fn architecture_mapping_is_explicit() {
        assert_eq!(deb_architecture("aarch64"), "arm64");
        assert_eq!(deb_architecture("x86_64"), "amd64");
        assert_eq!(deb_architecture("riscv64"), "riscv64");
        assert_eq!(rpm_architecture("aarch64"), "aarch64");
        assert_eq!(rpm_architecture("x86"), "i686");
    }

    #[test]
    fn test_validate_repo_name_valid() {
        assert!(validate_repo_name("my-repo").is_ok());
        assert!(validate_repo_name("fedora-40").is_ok());
        assert!(validate_repo_name("debian_bookworm").is_ok());
    }

    #[test]
    fn test_validate_repo_name_with_slash() {
        let err = validate_repo_name("repo/name").unwrap_err();
        assert!(format!("{}", err).contains("Invalid repository name"));
    }

    #[test]
    fn test_validate_repo_name_with_dotdot() {
        let err = validate_repo_name("..").unwrap_err();
        assert!(format!("{}", err).contains("Invalid repository name"));
    }

    #[test]
    fn test_validate_repo_name_with_null() {
        let err = validate_repo_name("bad\0name").unwrap_err();
        assert!(format!("{}", err).contains("Invalid repository name"));
    }

    #[test]
    fn test_detect_source_fallback() {
        // When /etc/os-release doesn't exist, should return Native
        let source = detect_source();
        // Can't easily test specific ID without mocking, but at least doesn't crash
        let _ = source;
    }

    #[test]
    fn test_add_repo_validates_name() {
        let err = add_repo("with/slash", RepoSource::Native, None, None, None).unwrap_err();
        assert!(matches!(err, SpmError::Config(_)));
    }

    #[test]
    fn test_remove_repo_validates_name() {
        let err = remove_repo("with/slash").unwrap_err();
        assert!(matches!(err, SpmError::Config(_)));
    }

    #[test]
    fn test_create_repo_validates_name() {
        let err =
            create_repo("with/slash", RepoSource::Native, None, None, None, None).unwrap_err();
        assert!(matches!(err, SpmError::Config(_)));
    }
    #[test]
    fn disabled_configuration_is_excluded_but_retained() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("active.list"),
            "source = 'native'\nurl = 'file:///active'\n",
        )
        .unwrap();
        fs::write(
            dir.path().join("disabled.list"),
            "source = 'native'\nenabled = false\nurl = 'file:///disabled'\n",
        )
        .unwrap();
        let loaded = load_repos_at(dir.path()).unwrap();
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].0, "active");
        assert!(dir.path().join("disabled.list").exists());
    }

    #[test]
    fn rpm_mirrors_are_alternatives_for_each_logical_repository() {
        let config: RepoConfig = toml::from_str("source = 'rpm'\nmirrors = ['https://one.test', 'https://two.test']\nrelease = '42'\nrepos = ['fedora', 'updates']").unwrap();
        let groups = rpm_source_groups(&config);
        assert_eq!(groups.len(), 2);
        assert_eq!(groups[0].len(), 2);
        assert!(groups[0][0].starts_with("https://one.test/releases/42/"));
        assert!(groups[0][1].starts_with("https://two.test/releases/42/"));
        assert!(groups[1][0].starts_with("https://one.test/updates/42/"));
        assert!(groups[1][1].starts_with("https://two.test/updates/42/"));
    }

    #[test]
    fn mirror_fallback_rejects_tampered_metadata_before_accepting_alternative() {
        use sequoia_openpgp as sq;
        use sq::cert::prelude::*;
        use sq::serialize::{
            stream::{Message, Signer},
            SerializeInto,
        };
        let (cert, _) = CertBuilder::new()
            .add_userid("astech test")
            .add_signing_subkey()
            .generate()
            .unwrap();
        let policy = sq::policy::StandardPolicy::new();
        let keypair = cert
            .keys()
            .secret()
            .with_policy(&policy, None)
            .for_signing()
            .next()
            .unwrap()
            .key()
            .clone()
            .into_keypair()
            .unwrap();
        let mut signature = Vec::new();
        let mut signer = Signer::new(Message::new(&mut signature), keypair)
            .unwrap()
            .detached()
            .build()
            .unwrap();
        signer.write_all(b"authenticated metadata").unwrap();
        signer.finalize().unwrap();
        let key = cert.to_vec().unwrap();
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("bad"), b"tampered metadata").unwrap();
        fs::write(dir.path().join("good"), b"authenticated metadata").unwrap();
        let mirrors = vec![
            format!("file://{}", dir.path().join("bad").display()),
            format!("file://{}", dir.path().join("good").display()),
        ];
        let mut attempted = 0;
        let data = attempt_mirrors(&mirrors, |url| {
            attempted += 1;
            let data = fetch_with_retry(url, 1)?;
            crate::package::fetch::verify::verify_detached(&data, &signature, &[&key])?;
            Ok(data)
        })
        .unwrap();
        assert_eq!(attempted, 2);
        assert_eq!(data, b"authenticated metadata");
        assert!(attempt_mirrors(&mirrors[..1], |url| {
            let data = fetch_with_retry(url, 1)?;
            crate::package::fetch::verify::verify_detached(&data, &signature, &[&key])
        })
        .is_err());
    }

    #[test]
    fn unchanged_indexes_are_reused_only_when_fresh_release_binds_their_bytes() {
        let dir = tempfile::tempdir().unwrap();
        let cached = dir.path().join("cached.gz");
        let source = dir.path().join("source.gz");
        let release = "SHA256:\n 2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824 5 main/Packages.gz\n";
        fs::write(&cached, b"hello").unwrap();
        assert_eq!(
            verified_deb_index_bytes(
                "file:///missing",
                "main/Packages.gz",
                &cached,
                release,
                "test"
            )
            .unwrap(),
            b"hello"
        );
        fs::write(&cached, b"evil!").unwrap();
        assert!(verified_deb_index_bytes(
            "file:///missing",
            "main/Packages.gz",
            &cached,
            release,
            "test"
        )
        .is_err());
        fs::write(&source, b"hello").unwrap();
        assert_eq!(
            verified_deb_index_bytes(
                &format!("file://{}", source.display()),
                "main/Packages.gz",
                &cached,
                release,
                "test"
            )
            .unwrap(),
            b"hello"
        );
        assert_eq!(fs::read(cached).unwrap(), b"evil!"); // publication belongs to the staged generation
    }
}

#[cfg(test)]
mod ranged_provide_regressions {
    use super::*;
    #[test]
    fn real_rpm_primary_range_forms_survive_without_becoming_equalities() {
        let xml=format!(r#"<metadata xmlns:rpm="urn:rpm"><package><name>tools</name><arch>x86_64</arch><version epoch="0" ver="1" rel="1"/><checksum type="sha256">{}</checksum><location href="Packages/tools.rpm"/><format><rpm:provides><rpm:entry name="acpidump" flags="GE" epoch="0" ver="20100513" rel="5"/><rpm:entry name="old-editor" flags="LE" ver="10.8" rel="8"/><rpm:entry name="old-doc" flags="LT" ver="8.8.0" rel="3"/><rpm:entry name="future" flags="GT" ver="2"/></rpm:provides></format></package></metadata>"#,"a".repeat(64));
        let packages=parse_rpm_primary_xml(xml.as_bytes(),"fixture","x86_64").unwrap();
        assert_eq!(packages[0].provides_soname,["acpidump (>= 20100513-5)","old-editor (<= 10.8-8)","old-doc (< 8.8.0-3)","future (> 2)"]);
        assert!(parse_rpm_primary_xml(xml.replace("GE","NE").as_bytes(),"fixture","x86_64").is_err());
    }
    #[test]
    fn cache_only_policy_blocks_metadata_network_and_restores_after_error() {
        const MARKER:&str="SPM_CACHE_POLICY_CHILD";
        if std::env::var_os(MARKER).is_none() {
            let root=tempfile::tempdir().unwrap();
            let output=std::process::Command::new(std::env::current_exe().unwrap()).args(["--exact","config::repos::ranged_provide_regressions::cache_only_policy_blocks_metadata_network_and_restores_after_error","--nocapture"]).env(MARKER,"1").env("SPM_ROOT",root.path()).output().unwrap();
            assert!(output.status.success(),"{}",String::from_utf8_lossy(&output.stderr));
            return;
        }
        with_cached_metadata(true,|| {
            assert!(fetch_with_retry("https://example.invalid/metadata",1).unwrap_err().to_string().contains("--no-refresh"));
            assert!(fetch_bytes_progress("https://example.invalid/metadata",1,"fixture").is_err());
            assert!(update_repos().is_err());
            assert!(CACHE_ONLY.get());
            Ok(())
        }).unwrap();
        assert!(!CACHE_ONLY.get());
        assert!(with_cached_metadata::<()>(true,||Err(SpmError::other("fixture"))).is_err());
        assert!(!CACHE_ONLY.get());
    }
    #[test]
    #[ignore="read-only check of currently authenticated host repository caches; requires configured metadata"]
    fn authenticated_cached_catalog_searches_fastfetch() {
        let results=crate::package::query::search_packages("fastfetch").unwrap();
        assert!(results.iter().any(|p|p.name=="fastfetch"));
    }
}

#[cfg(test)]
mod bounded_metadata_regressions {
    use super::*;
    #[test]
    fn metadata_is_bounded_before_buffer_growth_for_files_and_http() {
        let file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(file.path(), [b'x'; 128]).unwrap();
        assert!(fetch_bytes_limited(&format!("file://{}", file.path().display()), 1, "fixture", 8).is_err());
        for header in ["Content-Length: 128\r\n", ""] {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let address = listener.local_addr().unwrap();
            let server = std::thread::spawn(move || {
                use std::io::{Read, Write};
                let (mut stream, _) = listener.accept().unwrap();
                let mut input = [0; 2048];
                let _ = stream.read(&mut input);
                let _ = write!(stream, "HTTP/1.1 200 OK\r\nConnection: close\r\n{header}\r\n{}", "x".repeat(128));
            });
            assert!(fetch_bytes_limited(&format!("http://{address}/index"), 1, "fixture", 8).is_err());
            server.join().unwrap();
        }
    }
    #[test]
    fn authenticated_size_bounds_the_download_before_hash_verification() {
        let directory = tempfile::tempdir().unwrap();
        let source = directory.path().join("source");
        std::fs::write(&source, [b'x'; 128]).unwrap();
        let release = format!("SHA256:\n {} 8 main/Packages.gz\n", "a".repeat(64));
        assert!(verified_deb_index_bytes(&format!("file://{}", source.display()), "main/Packages.gz", &directory.path().join("absent"), &release, "fixture").is_err());
    }
}

#[cfg(test)]
mod rpm_metadata_size_regressions {
    #[test]
    fn primary_size_comes_from_its_authenticated_data_record() {
        let xml = b"<repomd><data type='filelists'><size>999</size></data><data type='primary'><size>123</size></data></repomd>";
        assert_eq!(super::primary_download_size(xml).unwrap(), Some(123));
        assert_eq!(super::primary_download_size(b"<repomd><data type='primary'></data></repomd>").unwrap(), None);
        assert!(super::primary_download_size(b"<repomd><data type='primary'><size>invalid</size></data></repomd>").is_err());
    }
}
