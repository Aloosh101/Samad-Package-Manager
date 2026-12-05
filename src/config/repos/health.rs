// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 astech team

use super::*;
use std::path::{Path, PathBuf};

/// Advisory process lock, released by the kernel even after a crash.
pub(crate) fn refresh_lock() -> SpmResult<fd_lock::RwLock<fs::File>> {
    let base = paths::repos_cache_dir();
    fs::create_dir_all(&base)?;
    Ok(fd_lock::RwLock::new(
        fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(base.join(".refresh.lock"))?,
    ))
}

pub(super) fn enabled(content: &str) -> SpmResult<bool> {
    let value: toml::Value = toml::from_str(content)?;
    match value.get("enabled") {
        None => Ok(true),
        Some(toml::Value::Boolean(value)) => Ok(*value),
        Some(_) => Err(SpmError::config(
            "Repository 'enabled' must be true or false",
        )),
    }
}

#[derive(serde::Serialize)]
pub struct Diagnosis {
    pub name: String,
    pub state: String,
    pub details: Vec<String>,
}

fn inventory(dir: &Path) -> SpmResult<Vec<PathBuf>> {
    if !dir.exists() {
        return Ok(Vec::new());
    }
    let mut files = Vec::new();
    for entry in fs::read_dir(dir)? {
        let path = entry?.path();
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if name.ends_with(".list")
            || name.ends_with(".list.disabled")
            || name.ends_with(".list.refreshing")
        {
            files.push(path);
        }
    }
    files.sort();
    Ok(files)
}

fn read_config(path: &Path) -> SpmResult<(String, RepoConfig)> {
    if !fs::symlink_metadata(path)?.is_file() {
        return Err(SpmError::config(
            "Repository configuration must be a regular file",
        ));
    }
    let content = fs::read_to_string(path)?;
    enabled(&content).map_err(|_| {
        SpmError::config(
            "Invalid repository TOML or enabled flag; inspect the configuration as administrator",
        )
    })?;
    let config: RepoConfig = toml::from_str(&content).map_err(|_| {
        SpmError::config("Invalid repository configuration; inspect it as administrator")
    })?;
    Ok((content, config))
}

fn write_enabled(
    path: &Path,
    content: &str,
    enable: bool,
    no_clobber: bool,
    permissions: fs::Permissions,
) -> SpmResult<()> {
    let mut value: toml::Value = toml::from_str(content)?;
    value
        .as_table_mut()
        .ok_or_else(|| SpmError::config("Invalid repository configuration"))?
        .insert("enabled".into(), toml::Value::Boolean(enable));
    let parent = path
        .parent()
        .ok_or_else(|| SpmError::config("Missing configuration parent"))?;
    let mut temp = tempfile::NamedTempFile::new_in(parent)?;
    temp.write_all(toml::to_string_pretty(&value)?.as_bytes())?;
    temp.as_file().set_permissions(permissions)?;
    temp.as_file().sync_all()?;
    if no_clobber {
        temp.persist_noclobber(path)
            .map_err(|e| SpmError::Io(e.error))?;
    } else {
        temp.persist(path).map_err(|e| SpmError::Io(e.error))?;
    }
    fs::File::open(parent)?.sync_all()?;
    Ok(())
}

/// Recover only known legacy names, and never overwrite an existing config.
fn recover(dir: &Path) -> SpmResult<Vec<String>> {
    let mut repaired = Vec::new();
    for path in inventory(dir)? {
        let filename = path.file_name().unwrap().to_string_lossy();
        let (stem, enable) = if let Some(stem) = filename.strip_suffix(".list.refreshing") {
            (stem, true)
        } else if let Some(stem) = filename.strip_suffix(".list.disabled") {
            (stem, false)
        } else {
            continue;
        };
        validate_repo_name(stem)?;
        let target = dir.join(format!("{stem}.list"));
        if target.exists() {
            continue;
        }
        let (content, _) = match read_config(&path) {
            Ok(c) => c,
            Err(_) => continue,
        };
        write_enabled(
            &target,
            &content,
            enable && enabled(&content)?,
            true,
            fs::metadata(&path)?.permissions(),
        )?;
        fs::remove_file(&path)?;
        fs::File::open(dir)?.sync_all()?;
        repaired.push(stem.to_string());
    }
    Ok(repaired)
}

pub fn set_enabled(name: &str, enable: bool) -> SpmResult<()> {
    validate_repo_name(name)?;
    let mut lock = refresh_lock()?;
    let _guard = lock.try_write().map_err(|_| {
        SpmError::other("A repository refresh or repair is already running; retry when it finishes")
    })?;
    let dir = paths::repos_config_dir();
    recover(&dir)?;
    let path = dir.join(format!("{name}.list"));
    let (content, _) = read_config(&path)?;
    write_enabled(
        &path,
        &content,
        enable,
        false,
        fs::metadata(&path)?.permissions(),
    )
}

pub fn set_priority(name: &str, priority: u32) -> SpmResult<()> {
    use std::io::Write;
    validate_repo_name(name)?;
    let mut lock = refresh_lock()?;
    let _guard = lock
        .try_write()
        .map_err(|_| SpmError::other("Repository operation is busy; retry after it finishes"))?;
    let dir = paths::repos_config_dir();
    let path = dir.join(format!("{name}.list"));
    let (content, _) = read_config(&path)?;
    let mut value: toml::Value = toml::from_str(&content)?;
    value
        .as_table_mut()
        .ok_or_else(|| SpmError::config("Repository must be a TOML table"))?
        .insert("priority".into(), toml::Value::Integer(priority.into()));
    let mut temporary = tempfile::NamedTempFile::new_in(&dir)?;
    temporary.write_all(toml::to_string(&value)?.as_bytes())?;
    temporary
        .as_file()
        .set_permissions(fs::metadata(&path)?.permissions())?;
    temporary.as_file().sync_all()?;
    temporary
        .persist(&path)
        .map_err(|error| SpmError::other(error.to_string()))?;
    fs::File::open(&dir)?.sync_all()?;
    crate::package::resolver::bump_dep_cache_epoch();
    Ok(())
}

pub fn failure_kind(error: &SpmError) -> &'static str {
    let message = error.to_string().to_ascii_lowercase();
    if message.contains("no trusted")
        || message.contains("missing key")
        || message.contains("missing trusted")
        || message.contains("cannot read trusted key")
    {
        "missing-trust"
    } else if message.contains("signature")
        || message.contains("sha256")
        || message.contains("checksum")
        || message.contains("authentication")
    {
        "authentication-failed"
    } else if message.contains("404") {
        "resource-not-found"
    } else if message.contains("http status")
        || message.contains("http 4")
        || message.contains("http 5")
    {
        "http-error"
    } else if matches!(error, SpmError::Network(_)) {
        "connection-failed"
    } else if matches!(error, SpmError::Config(_) | SpmError::TomlParse(_)) {
        "configuration-error"
    } else {
        "repository-error"
    }
}

/// Diagnostics are available to ordinary users; do not disclose URL credentials.
pub(crate) fn display_url(value: &str) -> String {
    match reqwest::Url::parse(value) {
        Ok(mut url) => {
            let _ = url.set_username("");
            let _ = url.set_password(None);
            url.set_query(None);
            url.set_fragment(None);
            url.to_string()
        }
        Err(_) => "<invalid repository URL>".into(),
    }
}

fn probe(
    config: &RepoConfig,
    mut report: impl FnMut(&str, &SpmResult<()>),
) -> Vec<(String, SpmResult<()>)> {
    let rpm_sources = if config.source == RepoSource::Rpm {
        match super::resolve_rpm_sources(config) {
            Ok(sources) => sources,
            Err(error) => {
                let result = Err(error);
                report("mirror discovery", &result);
                return vec![("mirror discovery".into(), result)];
            }
        }
    } else {
        Vec::new()
    };
    let bases = match config.source {
        RepoSource::Deb => config.mirrors.clone().unwrap_or_default(),
        RepoSource::Rpm => rpm_sources
            .iter()
            .flat_map(|source| source.bases.iter().take(3).cloned())
            .collect(),
        RepoSource::Native => config.url.clone().into_iter().collect(),
    };
    bases
        .into_iter()
        .map(|base| {
            crate::output::send_msg(format!("info: Checking mirror {}", display_url(&base)));
            let result = (|| -> SpmResult<()> {
                let base = base.trim_end_matches('/');
                match config.source {
                    RepoSource::Deb => {
                        let codename = config
                            .codename
                            .as_deref()
                            .ok_or_else(|| SpmError::config("Missing codename"))?;
                        validate_repo_name(codename)?;
                        let data =
                            fetch_with_retry(&format!("{base}/dists/{codename}/InRelease"), 1)?;
                        let keys = crate::package::fetch::verify::repository_keys(config)?;
                        let refs = keys.iter().map(Vec::as_slice).collect::<Vec<_>>();
                        crate::package::fetch::verify::verified_inrelease_for_repo(&data, &refs, config)?;
                    }
                    RepoSource::Rpm => {
                        let data = fetch_with_retry(&format!("{base}/repodata/repomd.xml"), 1)?;
                        let sig = if config.metadata_auth.as_deref() == Some("https-metalink") {
                            Vec::new()
                        } else {
                            fetch_with_retry(&format!("{base}/repodata/repomd.xml.asc"), 1)?
                        };
                        let source = rpm_sources
                            .iter()
                            .find(|source| {
                                source
                                    .bases
                                    .iter()
                                    .any(|url| url.trim_end_matches('/') == base)
                            })
                            .ok_or_else(|| SpmError::config("Missing resolved RPM source"))?;
                        super::verify_rpm_metadata(config, source, &data, Some(&sig))?;
                    }
                    RepoSource::Native => {
                        let data = fetch_with_retry(&format!("{base}/spm-repo.json"), 1)?;
                        let signature = fetch_with_retry(&format!("{base}/spm-repo.json.sig"), 1)?;
                        super::verify_native_index(
                            config,
                            &data,
                            &serde_json::from_slice(&signature)?,
                        )?;
                    }
                }
                Ok(())
            })();
            report(&base, &result);
            (base, result)
        })
        .collect()
}

/// Include disabled and legacy configurations in the ordinary repository list.
pub fn list() -> SpmResult<String> {
    let mut out = String::new();
    for path in inventory(&paths::repos_config_dir())? {
        let filename = path.file_name().unwrap().to_string_lossy();
        let name = filename.split(".list").next().unwrap_or("");
        match read_config(&path) {
            Ok((content, config)) => {
                let state = if filename.ends_with(".refreshing") {
                    "interrupted/refreshing"
                } else if filename.ends_with(".disabled") || !enabled(&content)? {
                    "disabled"
                } else {
                    "enabled"
                };
                let urls = config
                    .url
                    .clone()
                    .into_iter()
                    .chain(config.mirrors.unwrap_or_default())
                    .map(|url| display_url(&url))
                    .collect::<Vec<_>>()
                    .join(", ");
                out.push_str(&format!(
                    "{name} ({}) [{state}] priority={} — {urls}\n",
                    config.source,
                    config.priority.unwrap_or(100)
                ));
                if state == "disabled" {
                    out.push_str(&format!("  Excluded from refresh: disabled in configuration; activate with sudo spm repo enable {name}\n"));
                } else if state == "interrupted/refreshing" {
                    out.push_str("  Excluded from refresh: legacy temporary filename; inspect with spm repo doctor\n");
                }
            }
            Err(error) => out.push_str(&format!("{name} [configuration-error] — {error}\n")),
        }
    }
    if out.is_empty() {
        out.push_str("No repositories configured. Add one with: spm repo add\n");
    }
    Ok(out)
}

fn report_line(out: &mut String, line: impl AsRef<str>) {
    let line = line.as_ref();
    out.push_str(line);
    out.push('\n');
    crate::output::send_msg(line);
}

pub fn doctor(fix: bool, offline: bool) -> SpmResult<String> {
    let mut lock = refresh_lock()?;
    let guard = lock.try_write();
    let running = guard.is_err();
    if fix && running {
        return Err(SpmError::other(
            "A repository refresh or repair is already running; no files were changed",
        ));
    }
    let dir = paths::repos_config_dir();
    let repaired = if fix { recover(&dir)? } else { Vec::new() };
    let mut out = String::new();
    report_line(
        &mut out,
        if running {
            "Repository operation: running"
        } else {
            "Repository operation: idle"
        },
    );
    if !repaired.is_empty() {
        report_line(
            &mut out,
            format!("Recovered legacy configuration: {}", repaired.join(", ")),
        );
    }
    if fix && repaired.is_empty() {
        report_line(&mut out, "No configuration repairs needed. Use repo enable NAME to activate an explicitly disabled repository.");
    }
    let entries = inventory(&dir)?;
    if entries.is_empty() {
        report_line(
            &mut out,
            "No repositories configured. Add one with: spm repo add",
        );
    }
    for path in entries {
        let filename = path.file_name().unwrap().to_string_lossy();
        let name = filename.split(".list").next().unwrap_or("");
        let (content, config) = match read_config(&path) {
            Ok(config) => config,
            Err(error) => {
                report_line(&mut out, format!("{name}: configuration-error: {error}"));
                continue;
            }
        };
        if filename.ends_with(".refreshing") {
            report_line(
                &mut out,
                format!(
                    "{name}: {}",
                    if running {
                        "refreshing"
                    } else {
                        "interrupted-configuration"
                    }
                ),
            );
            report_line(
                &mut out,
                if dir.join(format!("{name}.list")).exists() {
                    "  A canonical configuration already exists; the legacy file was retained to avoid overwriting it. Review the conflicting file before removing it."
                } else {
                    "  Run sudo spm repo doctor --fix after the refresh finishes"
                },
            );
            continue;
        }
        if filename.ends_with(".disabled") || !enabled(&content)? {
            report_line(&mut out, format!("{name}: disabled"));
            report_line(
                &mut out,
                format!("  Enable explicitly: sudo spm repo enable {name}"),
            );
            continue;
        }
        report_line(&mut out, format!("{name}: checking authenticated cache..."));
        let cache = match config.source {
            RepoSource::Deb => authenticated_deb_packages(name, &config).map(|_| ()),
            _ => authenticated_repo_index(name, &config).map(|_| ()),
        };
        report_line(
            &mut out,
            match cache {
                Ok(()) => "  Cache: authenticated (freshness not asserted)".into(),
                Err(error) => format!(
                    "  Cache: {}: {error}; run sudo spm update",
                    failure_kind(&error)
                ),
            },
        );
        if offline || running {
            report_line(
                &mut out,
                if offline {
                    "  Mirrors: not checked (--offline)"
                } else {
                    "  Mirrors: not checked while refresh is running"
                },
            );
            continue;
        }
        let checks = probe(&config, |url, result| {
            report_line(
                &mut out,
                match result {
                    Ok(()) => format!(
                        "  {}: {} (package downloads not checked)",
                        display_url(url),
                        if config.metadata_auth.as_deref() == Some("https-metalink") {
                            "metadata digest verified against trusted HTTPS metalink; package signatures checked on download"
                        } else {
                            "signed metadata verified"
                        }
                    ),
                    Err(error) => format!(
                        "  {}: {}: {}",
                        display_url(url),
                        failure_kind(error),
                        error.to_string().replace(url, &display_url(url))
                    ),
                },
            );
        });
        let successes = checks.iter().filter(|(_, result)| result.is_ok()).count();
        let state = if checks.is_empty() {
            "configuration-error: No mirror URL configured"
        } else if successes == checks.len() {
            "reachable-and-authenticated"
        } else if successes > 0 {
            "degraded-mirrors"
        } else {
            "no-verified-mirror"
        };
        report_line(&mut out, format!("{name}: {state}"));
    }
    if crate::output::progress_active() {
        Ok("Repository diagnosis completed".into())
    } else {
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn recovery_preserves_explicit_disable_and_never_overwrites() {
        let dir = tempfile::tempdir().unwrap();
        let config = "source = 'deb'\nmirrors = ['https://example.test']\ncodename = 'stable'\ncomponents = ['main']\n";
        fs::write(dir.path().join("debian.list.refreshing"), config).unwrap();
        fs::write(dir.path().join("other.list.disabled"), config).unwrap();
        assert_eq!(recover(dir.path()).unwrap().len(), 2);
        assert!(enabled(&fs::read_to_string(dir.path().join("debian.list")).unwrap()).unwrap());
        assert!(!enabled(&fs::read_to_string(dir.path().join("other.list")).unwrap()).unwrap());
        fs::write(dir.path().join("debian.list.refreshing"), "broken").unwrap();
        let before = fs::read(dir.path().join("debian.list")).unwrap();
        recover(dir.path()).unwrap();
        assert_eq!(fs::read(dir.path().join("debian.list")).unwrap(), before);
        assert!(dir.path().join("debian.list.refreshing").exists());
    }
    #[test]
    fn enable_validation_and_failure_categories() {
        assert!(enabled("source = 'deb'").unwrap());
        assert!(!enabled("enabled = false").unwrap());
        assert!(enabled("enabled = 'false'").is_err());
        assert_eq!(
            failure_kind(&SpmError::network("timed out")),
            "connection-failed"
        );
        assert_eq!(
            failure_kind(&SpmError::invalid_format("Missing key: 123")),
            "missing-trust"
        );
        assert_eq!(
            failure_kind(&SpmError::invalid_format("SHA256 checksum mismatch")),
            "authentication-failed"
        );
    }
    #[test]
    fn process_lock_rejects_overlapping_refresh_and_releases_after_drop() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("lock");
        let mut first = fd_lock::RwLock::new(fs::File::create(&path).unwrap());
        let second = fd_lock::RwLock::new(fs::File::open(&path).unwrap());
        let guard = first.try_write().unwrap();
        assert!(second.try_read().is_err());
        drop(guard);
        assert!(second.try_read().is_ok());
    }
    #[test]
    fn interrupted_recovery_respects_embedded_explicit_disable() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("private.list.refreshing"),
            "source = 'native'\nurl = 'file:///private'\nenabled = false\n",
        )
        .unwrap();
        recover(dir.path()).unwrap();
        assert!(!enabled(&fs::read_to_string(dir.path().join("private.list")).unwrap()).unwrap());
    }

    #[test]
    fn recovery_preserves_private_configuration_permissions() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("private.list.disabled");
        fs::write(
            &source,
            "source = 'native'\nurl = 'https://user:secret@example.test'\n",
        )
        .unwrap();
        fs::set_permissions(&source, fs::Permissions::from_mode(0o600)).unwrap();
        recover(dir.path()).unwrap();
        assert_eq!(
            fs::metadata(dir.path().join("private.list"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }

    #[test]
    fn reports_redact_url_credentials_and_access_tokens() {
        let displayed =
            display_url("https://user:secret@example.test/repo?token=private#credential");
        assert_eq!(displayed, "https://example.test/repo");
        assert_eq!(
            display_url("not a URL with a secret"),
            "<invalid repository URL>"
        );
    }

    #[test]
    fn toggling_preserves_permissions_and_unrelated_configuration() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("private.list");
        let content =
            "source = 'native'\nurl = 'https://user:secret@example.test'\npriority = 12\n";
        fs::write(&path, content).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        write_enabled(
            &path,
            content,
            false,
            false,
            fs::metadata(&path).unwrap().permissions(),
        )
        .unwrap();
        let (content, config) = read_config(&path).unwrap();
        assert!(!enabled(&content).unwrap());
        assert_eq!(config.priority, Some(12));
        assert_eq!(
            config.url.as_deref(),
            Some("https://user:secret@example.test")
        );
        assert_eq!(
            fs::metadata(path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
}

#[cfg(test)]
mod http_classification_tests {
    #[test]
    fn missing_resources_are_not_transport_failures() {
        assert_eq!(
            super::failure_kind(&crate::error::SpmError::network("http status: 404")),
            "resource-not-found"
        );
    }
}

/// Import only the public certificate matching an administrator-supplied full fingerprint.
pub fn trust_key(name: &str, path: &Path, fingerprint: &str) -> SpmResult<()> {
    use sequoia_openpgp::{parse::Parse, serialize::Serialize};
    validate_repo_name(name)?;
    let fingerprint = fingerprint.replace(' ', "").to_ascii_uppercase();
    if !matches!(fingerprint.len(), 40 | 64)
        || !fingerprint.bytes().all(|byte| byte.is_ascii_hexdigit())
    {
        return Err(SpmError::config(
            "Specify the full fingerprint verified against the publisher's official source",
        ));
    }
    let mut lock = refresh_lock()?;
    let _guard = lock.try_write().map_err(|_| {
        SpmError::other("Repository refresh is running; retry key import after it finishes")
    })?;
    let config_path = paths::repos_config_dir().join(format!("{name}.list"));
    let (content, _) = read_config(&config_path)?;
    let bytes = crate::package::extract::read_bounded(fs::File::open(path)?, 16 * 1024 * 1024)?;
    let parser = sequoia_openpgp::cert::CertParser::from_bytes(&bytes)
        .map_err(|_| SpmError::invalid_format("Key file contains no OpenPGP certificates"))?;
    let certificate = parser
        .flatten()
        .find(|certificate| certificate.fingerprint().to_hex() == fingerprint)
        .ok_or_else(|| {
            SpmError::invalid_format(
                "Downloaded certificate does not match the verified fingerprint",
            )
        })?
        .strip_secret_key_material();
    let mut public = Vec::new();
    certificate
        .serialize(&mut public)
        .map_err(|error| SpmError::invalid_format(error.to_string()))?;
    let scoped = paths::trusted_keys_dir().join("scoped");
    fs::create_dir_all(&scoped)?;
    let mut keyfile = tempfile::NamedTempFile::new_in(&scoped)?;
    keyfile.write_all(&public)?;
    keyfile.as_file().sync_all()?;
    use std::os::unix::fs::PermissionsExt;
    keyfile
        .as_file()
        .set_permissions(fs::Permissions::from_mode(0o644))?;
    keyfile
        .persist(scoped.join(format!("{fingerprint}.gpg")))
        .map_err(|error| error.error)?;
    let mut value: toml::Value = toml::from_str(&content)?;
    let table = value
        .as_table_mut()
        .ok_or_else(|| SpmError::config("Invalid repository configuration"))?;
    let fingerprints = table
        .entry("key_fingerprints")
        .or_insert_with(|| toml::Value::Array(Vec::new()))
        .as_array_mut()
        .ok_or_else(|| SpmError::config("Invalid repository fingerprint list"))?;
    if !fingerprints
        .iter()
        .any(|value| value.as_str() == Some(&fingerprint))
    {
        fingerprints.push(toml::Value::String(fingerprint));
    }
    let mut file = tempfile::NamedTempFile::new_in(paths::repos_config_dir())?;
    file.as_file()
        .set_permissions(fs::metadata(&config_path)?.permissions())?;
    file.write_all(toml::to_string_pretty(&value)?.as_bytes())?;
    file.as_file().sync_all()?;
    file.persist(config_path).map_err(|error| error.error)?;
    fs::File::open(paths::repos_config_dir())?.sync_all()?;
    Ok(())
}
