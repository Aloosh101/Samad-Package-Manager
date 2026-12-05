// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 astech team

pub(crate) mod debian;
pub(crate) mod download;
pub(crate) mod elf_scan;
pub(crate) mod gs;
pub(crate) mod scan;
pub(crate) mod verify;

use chrono::Utc;
use std::collections::HashMap;
use std::fs;
use std::path::Path;

use crate::config::paths;
use crate::error::{SpmError, SpmResult};
use crate::types::*;

pub(crate) fn validate_package_name(name: &str) -> SpmResult<()> {
    if name.is_empty()
        || name.len() > 255
        || matches!(name, "." | "..")
        || !name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._+-".contains(&byte))
    {
        return Err(SpmError::invalid_format(
            "Invalid package name for SPM metadata paths",
        ));
    }
    Ok(())
}

pub(crate) struct PackageConflict {
    pub(crate) owner: String,
}

pub(crate) struct FetchedPackage {
    pub(crate) pkg: InstalledPackage,
    pub(crate) extracted_dir: String,
    pub(crate) files: Vec<FileRecord>,
    pub(crate) manifest: Manifest,
    pub(crate) conflicting_packages: Vec<String>,
    pub(crate) scripts: super::scripts::Scripts,
    pub(crate) host_scripts: Option<super::compatibility::host::ValidatedHostScripts>,
    pub(crate) elf_needed: Vec<String>,
    #[allow(dead_code)]
    pub(crate) _tmp_dir: Option<tempfile::TempDir>,
}

impl Clone for FetchedPackage {
    fn clone(&self) -> Self {
        FetchedPackage {
            pkg: self.pkg.clone(),
            extracted_dir: self.extracted_dir.clone(),
            files: self.files.clone(),
            manifest: self.manifest.clone(),
            conflicting_packages: self.conflicting_packages.clone(),
            scripts: self.scripts.clone(),
            elf_needed: self.elf_needed.clone(),
            host_scripts: None,
            _tmp_dir: None,
        }
    }
}

pub(crate) fn fetch_and_extract(
    name: &str,
    repo_name: &str,
    repo_config: &RepoConfig,
    replace: bool,
    conn: &rusqlite::Connection,
) -> SpmResult<FetchedPackage> {
    fetch_with_candidate(name, repo_name, repo_config, replace, conn, None)
}

pub(crate) fn fetch_planned_and_extract(
    expected: &PackageId,
    repo_name: &str,
    config: &RepoConfig,
    replace: bool,
    conn: &rusqlite::Connection,
) -> SpmResult<FetchedPackage> {
    let candidate = expected.candidate.as_ref().ok_or_else(|| {
        SpmError::resolution_failed(
            "Approved plan lacks an authenticated archive identity; refresh and replan",
        )
    })?;
    if !candidate.matches(expected) || candidate.repository != repo_name {
        return Err(SpmError::resolution_failed(
            "Archive candidate differs from approved package",
        ));
    }
    fetch_with_candidate(
        &expected.name,
        repo_name,
        config,
        replace,
        conn,
        Some(candidate),
    )
}

fn fetch_with_candidate(
    name: &str,
    repo_name: &str,
    repo_config: &RepoConfig,
    replace: bool,
    conn: &rusqlite::Connection,
    candidate: Option<&crate::package::candidate::PackageCandidate>,
) -> SpmResult<FetchedPackage> {
    let tmp_dir_obj = tempfile::tempdir()
        .map_err(|e| SpmError::other(format!("Failed to create temp directory: {e}")))?;
    let tmp_dir = tmp_dir_obj.path().to_string_lossy().to_string();

    let mut fetched = if let Some(candidate) = candidate {
        fetch_candidate_to_temp(candidate, repo_config, &tmp_dir)?
    } else {
        match repo_config.source {
            RepoSource::Deb => fetch_deb_to_temp(name, repo_name, repo_config, &tmp_dir)?,
            RepoSource::Rpm => fetch_rpm_to_temp(name, repo_name, repo_config, &tmp_dir)?,
            RepoSource::Native => fetch_native_to_temp(name, repo_name, repo_config, &tmp_dir)?,
        }
    };

    super::scripts::ensure_engine_independent(&fetched.scripts)?;
    crate::package::compatibility::preflight_manifest(&fetched.pkg.name, &fetched.manifest)?;
    validate_package_name(&fetched.pkg.name)?;
    // Preserve SAM v2 fields from the original manifest (if available from SAM archive)
    let original_manifest = std::mem::take(&mut fetched.manifest);
    let mut manifest = if fetched.pkg.format == PackageFormat::Sam {
        original_manifest.clone()
    } else {
        build_manifest(&fetched.pkg, Some(&fetched.extracted_dir))?
    };
    if !original_manifest.systemd_units.is_empty()
        || !original_manifest.sysusers.is_empty()
        || !original_manifest.tmpfiles.is_empty()
        || !original_manifest.triggers.is_empty()
        || !original_manifest.obsoletes.is_empty()
        || !original_manifest.conffiles.is_empty()
        || original_manifest.format_version > 1
        || original_manifest.source.is_some()
    {
        // Carry over SAM v2 fields from the original archive manifest
        manifest.systemd_units = original_manifest.systemd_units;
        manifest.sysusers = original_manifest.sysusers;
        manifest.tmpfiles = original_manifest.tmpfiles;
        manifest.triggers = original_manifest.triggers;
        manifest.obsoletes = original_manifest.obsoletes;
        manifest.conffiles = original_manifest.conffiles;
        manifest.format_version = original_manifest
            .format_version
            .max(manifest.format_version);
        manifest.source = original_manifest.source.or(manifest.source);
        manifest.signature = original_manifest.signature.or(manifest.signature);
    }
    let (files, conflicts) =
        scan::scan_extracted_files(conn, name, &fetched.extracted_dir, &fetched.pkg, &tmp_dir)?;
    fetched.files = files;
    fetched.conflicting_packages = collect_conflicting_packages(&conflicts, replace, name);

    fetched.elf_needed = elf_scan::scan_elf_needed(&fetched.extracted_dir)?;

    let sam_path = paths::sam_archive(name);
    let sam_result = super::sam::create_sam(
        &manifest,
        &fetched.extracted_dir,
        None,
        &sam_path.to_string_lossy(),
    );
    if let Err(e) = sam_result {
        tracing::warn!(
            "Failed to create .sam for {}: {}. Installing without .sam cache.",
            name,
            e
        );
    }
    crate::package::compatibility::preflight_manifest(&fetched.pkg.name, &manifest)?;
    fetched.manifest = manifest;
    fetched._tmp_dir = Some(tmp_dir_obj);

    fetched.pkg.source_repo = Some(repo_name.to_string());

    Ok(fetched)
}

pub(crate) fn fetch_candidate_to_temp(
    candidate: &crate::package::candidate::PackageCandidate,
    config: &RepoConfig,
    tmp_dir: &str,
) -> SpmResult<FetchedPackage> {
    fetch_candidate_mode(candidate, config, tmp_dir, crate::package::extract::ExtractionMode::Host)
}

pub(crate) fn fetch_environment_candidate(candidate: &crate::package::candidate::PackageCandidate, config: &RepoConfig, tmp_dir: &str) -> SpmResult<FetchedPackage> {
    fetch_candidate_mode(candidate, config, tmp_dir, crate::package::extract::ExtractionMode::Managed)
}

fn fetch_candidate_mode(candidate: &crate::package::candidate::PackageCandidate, config: &RepoConfig, tmp_dir: &str, mode: crate::package::extract::ExtractionMode) -> SpmResult<FetchedPackage> {
    candidate.validate()?;
    let archive = download::download_candidate(candidate)?;
    if candidate.format == PackageFormat::Rpm {
        verify::verify_rpm_archive(&archive, config)?;
    }
    let info = match candidate.format {
        PackageFormat::Deb => super::deb::parse_deb_control(&archive.to_string_lossy())?,
        PackageFormat::Rpm => super::rpm::parse_rpm_header(&archive.to_string_lossy())?,
        PackageFormat::Sam => {
            let manifest = super::sam::verify_archive(&archive.to_string_lossy())?;
            crate::config::repos::check_native_key_scope(config, manifest.signature.as_ref())?;
            Package {
                name: manifest.name,
                version: manifest.version,
                architecture: manifest.architecture,
                ..Package::default()
            }
        }
    };
    if info.name != candidate.name
        || info.version != candidate.version
        || info.architecture != candidate.architecture
    {
        return Err(SpmError::resolution_failed(
            "Archive name, version or architecture differs from authenticated plan",
        ));
    }
    match candidate.format {
        PackageFormat::Deb => fetch_local_deb_mode(&archive, tmp_dir, mode),
        PackageFormat::Rpm => fetch_local_rpm_mode(&archive, tmp_dir, mode),
        PackageFormat::Sam => fetch_local_sam_mode(&archive, tmp_dir, mode),
    }
}

pub(crate) fn collect_conflicting_packages(
    conflicts: &[PackageConflict],
    replace: bool,
    name: &str,
) -> Vec<String> {
    let mut packages: Vec<String> = Vec::new();
    for c in conflicts {
        if c.owner != name && !packages.contains(&c.owner) {
            packages.push(c.owner.clone());
        }
        if c.owner == name && !replace && !packages.contains(&c.owner) {
            packages.push(c.owner.clone());
        }
    }
    packages
}

pub(crate) fn build_manifest(
    pkg: &InstalledPackage,
    extracted_dir: Option<&str>,
) -> SpmResult<Manifest> {
    let total_size = extracted_dir
        .map(|d| scan::dir_size(Path::new(d)))
        .unwrap_or(0);

    let conffiles = extracted_dir
        .map(scan::detect_conffiles)
        .unwrap_or_default();

    Ok(Manifest {
        name: pkg.name.clone(),
        version: pkg.version.clone(),
        architecture: String::new(),
        maintainer: String::new(),
        description: String::new(),
        dependencies: Vec::new(),
        conflicts: Vec::new(),
        provides: Vec::new(),
        recommends: Vec::new(),
        install_size: total_size,
        format_version: 1,
        source: None,
        ai_metadata: None,
        signature: None,
        systemd_units: vec![],
        sysusers: vec![],
        tmpfiles: vec![],
        triggers: vec![],
        obsoletes: vec![],
        conffiles,
    })
}

pub(crate) fn select_repository_candidate(
    name: &str,
    repo_name: &str,
    config: &RepoConfig,
) -> SpmResult<crate::package::candidate::PackageCandidate> {
    let mut index = crate::index::SonameIndex::new();
    match config.source {
        RepoSource::Deb => crate::index::deb::update_index(&mut index, repo_name, config)?,
        RepoSource::Rpm => crate::index::rpm::update_index(&mut index, repo_name, config)?,
        RepoSource::Native => crate::index::sam::update_index(&mut index, repo_name, config)?,
    }
    let candidate = index
        .candidates
        .into_iter()
        .filter(|entry| entry.name == name)
        .max_by(|a, b| {
            if config.source == RepoSource::Deb {
                crate::types::Version::compare_debian(&a.version, &b.version)
            } else {
                crate::types::Version::compare(&a.version, &b.version)
            }
        })
        .ok_or_else(|| {
            SpmError::package_not_found(format!(
                "No authenticated archive candidate for {name} in {repo_name}"
            ))
        })?;
    candidate.validate()?;
    Ok(candidate)
}

pub(crate) fn fetch_deb_to_temp(
    name: &str,
    repo_name: &str,
    config: &RepoConfig,
    tmp_dir: &str,
) -> SpmResult<FetchedPackage> {
    fetch_candidate_to_temp(
        &select_repository_candidate(name, repo_name, config)?,
        config,
        tmp_dir,
    )
}

fn parse_deb822_entry(text: &str, name: &str) -> Option<HashMap<String, String>> {
    let mut entry = HashMap::new();
    let mut current_key = String::new();
    let mut current_value = String::new();

    for line in text.lines() {
        if line.is_empty() {
            if entry
                .get("Package")
                .is_some_and(|s: &String| s.eq_ignore_ascii_case(name))
            {
                if !current_key.is_empty() {
                    entry.insert(current_key.clone(), current_value.trim().to_string());
                }
                return Some(entry);
            }
            entry.clear();
            current_key.clear();
            current_value.clear();
            continue;
        }

        if line.starts_with(' ') || line.starts_with('\t') {
            current_value.push(' ');
            current_value.push_str(line.trim());
        } else if let Some((k, v)) = line.split_once(':') {
            if !current_key.is_empty() {
                entry.insert(current_key.clone(), current_value.trim().to_string());
            }
            current_key = k.trim().to_string();
            current_value = v.trim().to_string();
        }
    }

    if !current_key.is_empty() {
        entry.insert(current_key, current_value.trim().to_string());
    }
    if entry
        .get("Package")
        .is_some_and(|s| s.eq_ignore_ascii_case(name))
    {
        return Some(entry);
    }

    None
}

pub(crate) fn fetch_rpm_to_temp(
    name: &str,
    repo_name: &str,
    config: &RepoConfig,
    tmp_dir: &str,
) -> SpmResult<FetchedPackage> {
    fetch_candidate_to_temp(
        &select_repository_candidate(name, repo_name, config)?,
        config,
        tmp_dir,
    )
}

fn find_rpm_in_dir(dir: &Path, name: &str) -> Option<String> {
    for entry in fs::read_dir(dir).ok()? {
        let entry = entry.ok()?;
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("rpm") {
            continue;
        }
        let fname = path.file_name().and_then(|n| n.to_str())?;
        if fname.starts_with(name) || fname.contains(&format!("/{name}-")) {
            return path.to_str().map(|s| s.to_string());
        }
    }
    None
}
pub(crate) fn fetch_native_to_temp(
    name: &str,
    repo_name: &str,
    config: &RepoConfig,
    tmp_dir: &str,
) -> SpmResult<FetchedPackage> {
    fetch_candidate_to_temp(
        &select_repository_candidate(name, repo_name, config)?,
        config,
        tmp_dir,
    )
}

pub(crate) fn fetch_local_to_temp(
    path_str: &str,
    tmp_dir: &str,
    unsigned_sha256: Option<&str>,
    host_consent: Option<super::compatibility::host::HostScriptConsent>,
) -> SpmResult<FetchedPackage> {
    use std::io::{Read, Write};
    use std::os::unix::fs::OpenOptionsExt;
    let original = Path::new(path_str);
    if !original.is_absolute() {
        return Err(SpmError::invalid_format(
            "Local archives require an absolute client-resolved path",
        ));
    }
    let extension = original
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_lowercase();
    if unsigned_sha256.is_some() && !matches!(extension.as_str(), "deb" | "rpm") {
        return Err(SpmError::invalid_format(
            "Unsigned consent is only valid for local DEB/RPM archives",
        ));
    }
    // Snapshot first: verification, extraction and user consent all refer to the
    // same bytes, even if the user-owned download is replaced during installation.
    let mut input = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(original)?;
    if !input.metadata()?.is_file() {
        return Err(SpmError::invalid_format(
            "Local archive must be a regular file",
        ));
    }
    let snapshot_dir = tempfile::tempdir()?;
    let snapshot = snapshot_dir.path().join(format!("local-input.{extension}"));
    let mut output = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&snapshot)?;
    let maximum = 4 * 1024 * 1024 * 1024u64;
    if std::io::copy(
        &mut std::io::Read::by_ref(&mut input).take(maximum + 1),
        &mut output,
    )? > maximum
    {
        return Err(SpmError::invalid_format("Local archive exceeds 4 GiB"));
    }
    output.flush()?;
    let actual = crate::util::hash::sha256_reader(&mut fs::File::open(&snapshot)?)?;
    if let Some(expected) = unsigned_sha256 {
        validate_local_consent(expected, &actual)?;
    }
    let path = snapshot.as_path();

    if matches!(extension.as_str(), "deb" | "rpm") {
        let signature_path = format!("{}.asc", original.display());
        let signature = (|| -> std::io::Result<Vec<u8>> {
            let mut file = fs::OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                .open(&signature_path)?;
            if !file.metadata()?.is_file() {
                return Err(std::io::Error::other(
                    "Detached signature must be a regular file",
                ));
            }
            let mut bytes = Vec::new();
            std::io::Read::by_ref(&mut file)
                .take(1024 * 1024 + 1)
                .read_to_end(&mut bytes)?;
            if bytes.len() > 1024 * 1024 {
                return Err(std::io::Error::other("Detached signature exceeds 1 MiB"));
            }
            Ok(bytes)
        })();
        match signature {
            Ok(signature) => {
                let keys = verify::trusted_repository_keys()?;
                let refs: Vec<_> = keys.iter().map(Vec::as_slice).collect();
                verify::verify_detached(&fs::read(path)?, &signature, &refs)?;
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if extension == "rpm" {
                    verify::verify_local_rpm(path, unsigned_sha256.is_some())?;
                } else if unsigned_sha256.is_none() {
                    return Err(SpmError::invalid_format("Local DEB requires a trusted detached <archive>.asc signature; use an authenticated repository or explicitly review --allow-unsigned-local"));
                }
            }
            Err(e) => return Err(e.into()),
        }
    }

    if unsigned_sha256.is_some() {
        crate::output::step_warn(format!("Local archive authentication exception: SHA-256 {actual}; this exception does not authorize unsupported scripts"));
    }

    let mut fetched = match extension.as_str() {
        "deb" => fetch_local_deb_to_temp(path, tmp_dir),
        "rpm" => fetch_local_rpm_to_temp(path, tmp_dir),
        "sam" => fetch_local_sam_to_temp(path, tmp_dir),
        _ => Err(SpmError::invalid_format(format!(
            "Unsupported package format: .{}. Supported formats: .deb, .rpm, .sam",
            extension
        ))),
    }?;
    if let Some(consent) = host_consent {
        if extension == "deb" {
            super::deb::validate_host_predepends(&path.to_string_lossy())?;
        }
        fetched.host_scripts = Some(super::compatibility::host::authorize(
            consent, &actual, &fetched,
        )?);
        super::compatibility::host::preflight(&fetched)?;
    } else {
        super::scripts::ensure_engine_independent(&fetched.scripts)?;
    }
    crate::package::compatibility::preflight_manifest(&fetched.pkg.name, &fetched.manifest)?;
    fetched.elf_needed = elf_scan::scan_elf_needed(&fetched.extracted_dir)?;
    Ok(fetched)
}

fn validate_local_consent(expected: &str, actual: &str) -> SpmResult<()> {
    if expected.len() != 64
        || !expected.bytes().all(|b| b.is_ascii_hexdigit())
        || expected != actual
    {
        return Err(SpmError::invalid_format("Local archive changed or consent digest is invalid; review and authorize the current file again"));
    }
    Ok(())
}

fn fetch_local_deb_to_temp(deb_path: &Path, tmp_dir: &str) -> SpmResult<FetchedPackage> {
    fetch_local_deb_mode(deb_path, tmp_dir, crate::package::extract::ExtractionMode::Host)
}
fn fetch_local_deb_mode(deb_path: &Path, tmp_dir: &str, mode: crate::package::extract::ExtractionMode) -> SpmResult<FetchedPackage> {
    let path_str = deb_path.to_string_lossy();
    let pkg_info = super::deb::parse_deb_control(&path_str)?;

    let extracted_dir = format!("{}/root", tmp_dir);
    crate::package::extract::deb::extract_deb_mode(&fs::read(deb_path)?, Path::new(&extracted_dir), mode)?;

    let scripts_dir = format!("{}/scripts", tmp_dir);
    let scripts = super::scripts::extract_deb_scripts(&path_str, &scripts_dir)?;

    let filename = deb_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(&path_str);

    Ok(FetchedPackage {
        extracted_dir,
        files: Vec::new(),
        manifest: Manifest {
            name: pkg_info.name.clone(),
            version: pkg_info.version.clone(),
            architecture: pkg_info.architecture,
            dependencies: pkg_info.dependencies,
            maintainer: pkg_info.maintainer,
            description: pkg_info.description,
            conflicts: pkg_info.conflicts,
            provides: pkg_info.provides,
            recommends: pkg_info.recommends,
            install_size: pkg_info.install_size,
            ..Manifest::default()
        },
        pkg: InstalledPackage {
            name: pkg_info.name,
            version: pkg_info.version,
            format: PackageFormat::Deb,
            install_type: InstallType::Native,
            manifest: None,
            install_date: Utc::now().to_rfc3339(),
            source_repo: Some(format!("local:{}", filename)),
            store_hash: None,
            origin: InstallOrigin::Spm,
        },
        conflicting_packages: Vec::new(),
        scripts,
        elf_needed: Vec::new(),
        host_scripts: None,
        _tmp_dir: None,
    })
}

fn fetch_local_rpm_to_temp(rpm_path: &Path, tmp_dir: &str) -> SpmResult<FetchedPackage> {
    fetch_local_rpm_mode(rpm_path, tmp_dir, crate::package::extract::ExtractionMode::Host)
}
fn fetch_local_rpm_mode(rpm_path: &Path, tmp_dir: &str, mode: crate::package::extract::ExtractionMode) -> SpmResult<FetchedPackage> {
    let path_str = rpm_path.to_string_lossy();
    let pkg_info = super::rpm::parse_rpm_header(&path_str)?;

    let extracted_dir = format!("{}/root", tmp_dir);
    fs::create_dir_all(&extracted_dir)?;

    // Pure Rust RPM extraction
    crate::package::extract::rpm::extract_rpm_mode(&fs::read(rpm_path)?, Path::new(&extracted_dir), mode)?;

    let scripts = super::scripts::extract_rpm_scripts(&path_str)?;

    let filename = rpm_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(&path_str);

    Ok(FetchedPackage {
        extracted_dir,
        files: Vec::new(),
        manifest: Manifest {
            name: pkg_info.name.clone(),
            version: pkg_info.version.clone(),
            architecture: pkg_info.architecture,
            dependencies: pkg_info.dependencies,
            maintainer: pkg_info.maintainer,
            description: pkg_info.description,
            conflicts: pkg_info.conflicts,
            provides: pkg_info.provides,
            recommends: pkg_info.recommends,
            install_size: pkg_info.install_size,
            ..Manifest::default()
        },
        pkg: InstalledPackage {
            name: pkg_info.name,
            version: pkg_info.version,
            format: PackageFormat::Rpm,
            install_type: InstallType::Native,
            manifest: None,
            install_date: Utc::now().to_rfc3339(),
            source_repo: Some(format!("local:{}", filename)),
            store_hash: None,
            origin: InstallOrigin::Spm,
        },
        conflicting_packages: Vec::new(),
        scripts,
        elf_needed: Vec::new(),
        host_scripts: None,
        _tmp_dir: None,
    })
}

fn fetch_local_sam_to_temp(sam_path: &Path, tmp_dir: &str) -> SpmResult<FetchedPackage> {
    fetch_local_sam_mode(sam_path, tmp_dir, crate::package::extract::ExtractionMode::Host)
}
fn fetch_local_sam_mode(sam_path: &Path, tmp_dir: &str, mode: crate::package::extract::ExtractionMode) -> SpmResult<FetchedPackage> {
    let path_str = sam_path.to_string_lossy();
    super::sam::verify_archive(&path_str)?;
    let (manifest, _extracted_files) = super::sam::extract_sam_mode(&path_str, tmp_dir, mode)?;

    let scripts_dir = format!("{}/scripts", tmp_dir);
    let scripts = super::scripts::extract_sam_scripts(&path_str, &scripts_dir)?;

    let filename = sam_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(&path_str);

    Ok(FetchedPackage {
        extracted_dir: tmp_dir.to_string(),
        files: Vec::new(),
        manifest: manifest.clone(),
        pkg: InstalledPackage {
            name: manifest.name.clone(),
            version: manifest.version.clone(),
            format: PackageFormat::Sam,
            install_type: InstallType::Native,
            manifest: Some(serde_json::to_string(&manifest)?),
            install_date: Utc::now().to_rfc3339(),
            source_repo: Some(format!("local:{}", filename)),
            store_hash: None,
            origin: InstallOrigin::Spm,
        },
        conflicting_packages: Vec::new(),
        scripts,
        elf_needed: Vec::new(),
        host_scripts: None,
        _tmp_dir: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unsigned_fixture(directory: &Path, script: Option<&str>) -> std::path::PathBuf {
        let mut control = tar::Builder::new(Vec::new());
        let text=b"Package: local-consent-fixture\nVersion: 1\nArchitecture: all\nDescription: fixture\n";
        for (name, data) in std::iter::once(("control", text.as_slice()))
            .chain(script.map(|text| ("postinst", text.as_bytes())))
        {
            let mut header = tar::Header::new_gnu();
            header.set_size(data.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            control.append_data(&mut header, name, data).unwrap();
        }
        let control = control.into_inner().unwrap();
        let data = tar::Builder::new(Vec::new()).into_inner().unwrap();
        let mut archive = b"!<arch>\n".to_vec();
        for (name, bytes) in [
            ("debian-binary", b"2.0\n".as_slice()),
            ("control.tar", control.as_slice()),
            ("data.tar", data.as_slice()),
        ] {
            archive.extend_from_slice(
                format!(
                    "{name:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`\n",
                    0,
                    0,
                    0,
                    "100644",
                    bytes.len()
                )
                .as_bytes(),
            );
            archive.extend_from_slice(bytes);
            if bytes.len() % 2 == 1 {
                archive.push(b'\n');
            }
        }
        let path = directory.join("fixture.deb");
        fs::write(&path, archive).unwrap();
        path
    }
    fn consent_fetch(path: &Path, digest: Option<&str>) -> SpmResult<FetchedPackage> {
        let temp = tempfile::tempdir().unwrap();
        fetch_local_to_temp(
            &path.to_string_lossy(),
            &temp.path().to_string_lossy(),
            digest,
            None,
        )
    }
    #[test]
    fn missing_local_signature_requires_exact_digest_but_existing_bad_signature_still_fails() {
        let temp = tempfile::tempdir().unwrap();
        let archive = unsigned_fixture(temp.path(), None);
        assert!(consent_fetch(&archive, None)
            .err()
            .unwrap()
            .to_string()
            .contains("trusted detached"));
        let digest =
            crate::util::hash::sha256_reader(&mut fs::File::open(&archive).unwrap()).unwrap();
        assert!(consent_fetch(&archive, Some(&digest)).is_ok());
        fs::write(
            format!("{}.asc", archive.display()),
            b"not an OpenPGP signature",
        )
        .unwrap();
        assert!(consent_fetch(&archive, Some(&digest)).is_err());
    }
    #[test]
    fn unsigned_consent_cannot_authorize_changed_bytes_scripts_or_sam() {
        let temp = tempfile::tempdir().unwrap();
        let archive = unsigned_fixture(temp.path(), Some("#!/bin/sh\nprintf not-native\n"));
        let digest =
            crate::util::hash::sha256_reader(&mut fs::File::open(&archive).unwrap()).unwrap();
        let error = consent_fetch(&archive, Some(&digest))
            .err()
            .unwrap()
            .to_string();
        assert!(error.contains("Unsupported native script"), "{error}");
        assert!(consent_fetch(&archive, Some(&"0".repeat(64)))
            .err()
            .unwrap()
            .to_string()
            .contains("changed"));
        let sam = temp.path().join("fixture.sam");
        fs::write(&sam, b"not a signed SAM").unwrap();
        assert!(consent_fetch(&sam, Some(&digest))
            .err()
            .unwrap()
            .to_string()
            .contains("only valid for local DEB/RPM"));
    }
    #[test]
    fn daemon_local_snapshot_rejects_relative_paths_symlinks_and_fifos() {
        assert!(consent_fetch(Path::new("./missing.deb"), None)
            .err()
            .unwrap()
            .to_string()
            .contains("absolute"));
        let temp = tempfile::tempdir().unwrap();
        let archive = unsigned_fixture(temp.path(), None);
        let link = temp.path().join("link.deb");
        std::os::unix::fs::symlink(&archive, &link).unwrap();
        assert!(consent_fetch(&link, None).is_err());
        let fifo = temp.path().join("fifo.deb");
        let cpath = std::ffi::CString::new(fifo.as_os_str().as_encoded_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(cpath.as_ptr(), 0o600) }, 0);
        assert!(consent_fetch(&fifo, None)
            .err()
            .unwrap()
            .to_string()
            .contains("regular file"));
    }

    #[test]
    fn local_deb_preserves_declared_non_elf_dependencies() {
        use std::io::Write;
        let control = b"Package: fixture\nVersion: 1\nArchitecture: all\nDepends: absent-helper (>= 2)\nDescription: fixture\n";
        let mut tar = tar::Builder::new(Vec::new());
        let mut header = tar::Header::new_gnu();
        header.set_size(control.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        tar.append_data(&mut header, "control", &control[..])
            .unwrap();
        let mut compressed = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        compressed.write_all(&tar.into_inner().unwrap()).unwrap();
        let control = compressed.finish().unwrap();
        let data = tar::Builder::new(Vec::new()).into_inner().unwrap();
        let mut archive = b"!<arch>\n".to_vec();
        for (name, bytes) in [
            ("debian-binary", b"2.0\n".as_slice()),
            ("control.tar.gz", control.as_slice()),
            ("data.tar", data.as_slice()),
        ] {
            archive.extend_from_slice(
                format!(
                    "{name:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`\n",
                    0,
                    0,
                    0,
                    "100644",
                    bytes.len()
                )
                .as_bytes(),
            );
            archive.extend_from_slice(bytes);
            if bytes.len() % 2 == 1 {
                archive.push(b'\n');
            }
        }
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("fixture.deb");
        fs::write(&path, archive).unwrap();
        let fetched =
            fetch_local_deb_to_temp(&path, dir.path().join("extracted").to_str().unwrap()).unwrap();
        assert_eq!(fetched.manifest.dependencies[0].name, "absent-helper");
        assert_eq!(fetched.manifest.architecture, "all");
    }

    #[test]
    fn test_parse_deb822_entry_simple() {
        let text = "Package: nginx\nVersion: 1.27.0\nArchitecture: amd64\n\n";
        let result = parse_deb822_entry(text, "nginx");
        assert!(result.is_some());
        let map = result.unwrap();
        assert_eq!(map.get("Package").unwrap(), "nginx");
        assert_eq!(map.get("Version").unwrap(), "1.27.0");
        assert_eq!(map.get("Architecture").unwrap(), "amd64");
    }

    #[test]
    fn test_parse_deb822_entry_not_found() {
        let text = "Package: nginx\nVersion: 1.27.0\n\n";
        let result = parse_deb822_entry(text, "apache");
        assert!(result.is_none());
    }

    #[test]
    fn test_parse_deb822_entry_multi_entry() {
        let text = "Package: apache\nVersion: 2.0\n\nPackage: nginx\nVersion: 1.27.0\nArchitecture: amd64\n\n";
        let result = parse_deb822_entry(text, "nginx");
        assert!(result.is_some());
        let map = result.unwrap();
        assert_eq!(map.get("Version").unwrap(), "1.27.0");
    }

    #[test]
    fn test_parse_deb822_entry_multiline_value() {
        let text =
            "Package: nginx\nDescription: A high-performance web\n server and reverse proxy\n\n";
        let result = parse_deb822_entry(text, "nginx");
        assert!(result.is_some());
        let map = result.unwrap();
        let desc = map.get("Description").unwrap();
        assert!(desc.contains("web server"));
    }

    #[test]
    fn test_parse_deb822_entry_case_insensitive() {
        let text = "Package: Nginx\nVersion: 1.0\n\n";
        let result = parse_deb822_entry(text, "nginx");
        assert!(result.is_some());
    }

    #[test]
    fn test_parse_deb822_entry_empty() {
        let result = parse_deb822_entry("", "pkg");
        assert!(result.is_none());
    }

    #[test]
    fn test_parse_deb822_entry_no_trailing_newline() {
        let text = "Package: nginx\nVersion: 1.0";
        let result = parse_deb822_entry(text, "nginx");
        assert!(result.is_some());
        assert_eq!(result.unwrap().get("Version").unwrap(), "1.0");
    }

    #[test]
    fn test_collect_conflicting_packages_no_replace() {
        let conflicts = [
            PackageConflict {
                owner: "old-pkg".into(),
            },
            PackageConflict {
                owner: "other-pkg".into(),
            },
        ];
        let result = collect_conflicting_packages(&conflicts, false, "new-pkg");
        assert_eq!(result.len(), 2);
        assert!(result.contains(&"old-pkg".to_string()));
        assert!(result.contains(&"other-pkg".to_string()));
    }

    #[test]
    fn test_collect_conflicting_packages_with_replace_skips_self() {
        let conflicts = [PackageConflict {
            owner: "self-pkg".into(),
        }];
        let result = collect_conflicting_packages(&conflicts, true, "self-pkg");
        assert!(result.is_empty(), "replace=true should skip self-conflict");
    }

    #[test]
    fn test_collect_conflicting_packages_with_replace_includes_others() {
        let conflicts = [PackageConflict {
            owner: "other-pkg".into(),
        }];
        let result = collect_conflicting_packages(&conflicts, true, "new-pkg");
        assert_eq!(
            result.len(),
            1,
            "replace=true should still include other packages"
        );
        assert!(result.contains(&"other-pkg".to_string()));
    }

    #[test]
    fn test_collect_conflicting_packages_self_conflict_without_replace() {
        let conflicts = [PackageConflict {
            owner: "self-pkg".into(),
        }];
        let result = collect_conflicting_packages(&conflicts, false, "self-pkg");
        assert_eq!(result.len(), 1, "should include self when replace=false");
    }

    #[test]
    fn test_collect_conflicting_packages_dedup() {
        let conflicts = [
            PackageConflict {
                owner: "pkg-a".into(),
            },
            PackageConflict {
                owner: "pkg-a".into(),
            },
        ];
        let result = collect_conflicting_packages(&conflicts, true, "new-pkg");
        assert_eq!(result.len(), 1, "should deduplicate");
    }
}
