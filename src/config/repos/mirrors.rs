// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 astech team
use crate::error::{SpmError, SpmResult};
const MAX_DISCOVERY_BYTES: usize = 2 * 1024 * 1024;
const MAX_MIRRORS: usize = 64;

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct Metalink {
    pub bases: Vec<String>,
    pub sha256: String,
}

fn https_url(value: &str) -> SpmResult<String> {
    let url = reqwest::Url::parse(value).map_err(|_| SpmError::config("Invalid mirror URL"))?;
    if url.scheme() != "https"
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
    {
        return Err(SpmError::config(
            "Discovered mirrors require HTTPS without credentials or fragments",
        ));
    }
    Ok(value.trim_end_matches('/').to_string())
}
pub fn parse_mirrorlist(text: &str) -> SpmResult<Vec<String>> {
    if text.len() > MAX_DISCOVERY_BYTES {
        return Err(SpmError::config("Mirror response too large"));
    }
    let mut result = Vec::new();
    for line in text
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
    {
        let url = https_url(line)?;
        if !result.contains(&url) && result.len() < MAX_MIRRORS {
            result.push(url);
        }
    }
    if result.is_empty() {
        return Err(SpmError::config(
            "Mirrorlist contains no usable HTTPS mirrors",
        ));
    }
    Ok(result)
}
pub fn parse_metalink(data: &[u8]) -> SpmResult<Metalink> {
    use quick_xml::{events::Event, Reader};
    if data.len() > MAX_DISCOVERY_BYTES {
        return Err(SpmError::config("Metalink response too large"));
    }
    let mut reader = Reader::from_reader(data);
    reader.config_mut().trim_text(true);
    let mut skip_depth = 0usize;
    let mut in_file = false;
    let mut tag = String::new();
    let mut digest = String::new();
    let mut bases = Vec::new();
    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) => {
                let local = e.local_name();
                if skip_depth > 0 {
                    skip_depth += 1;
                    continue;
                }
                if local.as_ref() == b"alternates" {
                    skip_depth = 1;
                    continue;
                }
                if local.as_ref() == b"file" {
                    in_file = super::xml_attribute(&e, b"name")? == "repomd.xml";
                } else if in_file
                    && local.as_ref() == b"hash"
                    && super::xml_attribute(&e, b"type")? == "sha256"
                {
                    tag = "hash".into();
                } else if in_file && local.as_ref() == b"url" {
                    tag = "url".into();
                }
            }
            Ok(Event::Text(e)) if in_file && skip_depth == 0 => {
                let text = e
                    .unescape()
                    .map_err(|_| SpmError::invalid_format("Invalid metalink text"))?;
                if tag == "hash" {
                    let hash = crate::package::fetch::verify::require_sha256(Some(&text))?;
                    if !digest.is_empty() && digest != hash {
                        return Err(SpmError::invalid_format("Conflicting metalink hashes"));
                    }
                    digest = hash;
                } else if tag == "url" && bases.len() < MAX_MIRRORS {
                    // Non-HTTPS mirrors may be advertised, but are never selected.
                    if text.starts_with("https://") {
                        let url = https_url(&text)?;
                        if let Some(base) = url.strip_suffix("/repodata/repomd.xml") {
                            if !bases.iter().any(|entry| entry == base) {
                                bases.push(base.to_string());
                            }
                        }
                    }
                }
            }
            Ok(Event::End(e)) => {
                if skip_depth > 0 {
                    skip_depth -= 1;
                    continue;
                }
                if e.local_name().as_ref() == b"file" {
                    in_file = false;
                }
                if matches!(e.local_name().as_ref(), b"hash" | b"url") {
                    tag.clear();
                }
            }
            Ok(Event::DocType(_)) => {
                return Err(SpmError::invalid_format("DTD is not supported in metalink"))
            }
            Ok(Event::Eof) => break,
            Err(_) => return Err(SpmError::invalid_format("Malformed metalink XML")),
            _ => {}
        }
    }
    if digest.is_empty() || bases.is_empty() {
        return Err(SpmError::invalid_format(
            "Metalink lacks repomd SHA256 or HTTPS mirrors",
        ));
    }
    Ok(Metalink {
        bases,
        sha256: digest,
    })
}

pub fn discover(endpoint: &str, metalink: bool) -> SpmResult<Metalink> {
    use std::io::Read;
    https_url(endpoint)?;
    let client = reqwest::blocking::Client::builder()
        .connect_timeout(std::time::Duration::from_secs(15))
        .timeout(std::time::Duration::from_secs(30))
        .redirect(reqwest::redirect::Policy::custom(|attempt| {
            if attempt.previous().len() >= 5 || attempt.url().scheme() != "https" {
                attempt.stop()
            } else {
                attempt.follow()
            }
        }))
        .build()
        .map_err(|e| SpmError::network(e.to_string()))?;
    let response = client
        .get(endpoint)
        .send()
        .map_err(|_| SpmError::network("Mirror discovery connection failed"))?;
    if !response.status().is_success() {
        return Err(SpmError::network(format!(
            "Mirror discovery HTTP {}",
            response.status()
        )));
    }
    let mut body = Vec::new();
    response
        .take(MAX_DISCOVERY_BYTES as u64 + 1)
        .read_to_end(&mut body)?;
    if metalink {
        parse_metalink(&body)
    } else {
        let text = std::str::from_utf8(&body)
            .map_err(|_| SpmError::invalid_format("Mirrorlist is not UTF-8"))?;
        Ok(Metalink {
            bases: parse_mirrorlist(text)?,
            sha256: String::new(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn historical_metalink_alternates_do_not_replace_current_digest() {
        let xml = format!(
            r#"<metalink><files><file name="repomd.xml"><verification><hash type="sha256">{}</hash></verification><alternates><alternate><verification><hash type="sha256">{}</hash></verification></alternate></alternates><resources><url>https://one.test/repo/repodata/repomd.xml</url></resources></file></files></metalink>"#,
            "a".repeat(64),
            "b".repeat(64)
        );
        assert_eq!(
            parse_metalink(xml.as_bytes()).unwrap().sha256,
            "a".repeat(64)
        );
    }
    #[test]
    fn mirrorlist_is_bounded_deduplicated_and_https_only() {
        assert_eq!(
            parse_mirrorlist(
                "# comment\nhttps://one.test/repo/\nhttps://one.test/repo\nhttps://two.test/repo\n"
            )
            .unwrap(),
            vec!["https://one.test/repo", "https://two.test/repo"]
        );
        assert!(parse_mirrorlist("http://one.test/repo").is_err());
        assert!(parse_mirrorlist("https://user:secret@one.test/repo").is_err());
    }
    #[test]
    fn metalink_binds_repomd_hash_to_mirror_urls() {
        let xml = format!(
            r#"<metalink><files><file name="repomd.xml"><verification><hash type="sha256">{}</hash></verification><resources><url protocol="https">https://one.test/repo/repodata/repomd.xml</url></resources></file></files></metalink>"#,
            "a".repeat(64)
        );
        let result = parse_metalink(xml.as_bytes()).unwrap();
        assert_eq!(result.bases, vec!["https://one.test/repo"]);
        assert_eq!(result.sha256, "a".repeat(64));
        assert!(parse_metalink(b"<metalink/>").is_err());
    }
}

#[derive(serde::Serialize, serde::Deserialize)]
struct CachedSources {
    config_hash: String,
    fetched_at: i64,
    sources: Vec<Metalink>,
}
fn attestation_key(create: bool) -> SpmResult<ed25519_dalek::SigningKey> {
    use std::io::Write;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let dir = crate::config::paths::db_base();
    if create {
        std::fs::create_dir_all(&dir)?;
    }
    let parent = std::fs::symlink_metadata(&dir)?;
    if !parent.is_dir() || parent.uid() != unsafe { libc::geteuid() } || parent.mode() & 0o022 != 0
    {
        return Err(SpmError::config(
            "Metadata attestation directory is not privately administered",
        ));
    }
    let path = dir.join("metadata-attestation.key");
    if create {
        let mut bytes = [0; 32];
        use rand::RngCore;
        rand::rngs::OsRng.fill_bytes(&mut bytes);
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&path)
        {
            Ok(mut file) => {
                file.write_all(&bytes)?;
                file.sync_all()?;
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error.into()),
        }
    }
    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&path)?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.uid() != unsafe { libc::geteuid() } || meta.mode() & 0o077 != 0 {
        return Err(SpmError::config(
            "Metadata attestation key has unsafe ownership or permissions",
        ));
    }
    let mut bytes = Vec::new();
    use std::io::Read;
    file.read_to_end(&mut bytes)?;
    let bytes: [u8; 32] = bytes
        .try_into()
        .map_err(|_| SpmError::config("Invalid metadata attestation key"))?;
    Ok(ed25519_dalek::SigningKey::from_bytes(&bytes))
}
/// Preserve the HTTPS-authenticated discovery result with the cache generation.
/// A local private key seals provenance so editable cache files are not trust roots.
pub(super) fn save_sources(
    stage: &std::path::Path,
    config: &crate::types::RepoConfig,
    sources: &[Metalink],
) -> SpmResult<()> {
    use ed25519_dalek::Signer;
    let key = attestation_key(true)?;
    let pubpath = crate::config::paths::db_base().join("metadata-attestation.pub");
    let mut public = tempfile::NamedTempFile::new_in(crate::config::paths::db_base())?;
    use std::io::Write;
    public.write_all(&key.verifying_key().to_bytes())?;
    use std::os::unix::fs::PermissionsExt;
    public
        .as_file()
        .set_permissions(std::fs::Permissions::from_mode(0o644))?;
    public.as_file().sync_all()?;
    public.persist(&pubpath).map_err(|error| error.error)?;
    let payload = serde_json::to_vec(&CachedSources {
        config_hash: crate::util::hash::sha256_hex(&serde_json::to_vec(config)?),
        fetched_at: chrono::Utc::now().timestamp(),
        sources: sources.to_vec(),
    })?;
    std::fs::write(stage.join("sources.json"), &payload)?;
    std::fs::write(stage.join("sources.sig"), key.sign(&payload).to_bytes())?;
    Ok(())
}
pub(super) fn cached_sources(
    cache: &std::path::Path,
    config: &crate::types::RepoConfig,
) -> SpmResult<Vec<Metalink>> {
    use ed25519_dalek::Verifier;
    // The public key lives outside the editable cache; ordinary readers never need the private key.
    let key_path = crate::config::paths::db_base().join("metadata-attestation.pub");
    use std::os::unix::fs::MetadataExt;
    let meta = std::fs::symlink_metadata(&key_path)?;
    if !meta.is_file()
        || (meta.uid() != 0 && meta.uid() != unsafe { libc::geteuid() })
        || meta.mode() & 0o022 != 0
    {
        return Err(SpmError::config(
            "Metadata attestation public key is not administrator-controlled",
        ));
    }
    let public: [u8; 32] = std::fs::read(key_path)?
        .try_into()
        .map_err(|_| SpmError::config("Invalid metadata attestation public key"))?;
    let public = ed25519_dalek::VerifyingKey::from_bytes(&public)
        .map_err(|_| SpmError::config("Invalid metadata attestation public key"))?;
    let body = std::fs::read(cache.join("sources.json"))?;
    let signature =
        ed25519_dalek::Signature::from_slice(&std::fs::read(cache.join("sources.sig"))?)
            .map_err(|_| SpmError::invalid_format("Invalid source provenance signature"))?;
    public
        .verify(&body, &signature)
        .map_err(|_| SpmError::invalid_format("Cached source provenance authentication failed"))?;
    let saved: CachedSources = serde_json::from_slice(&body)?;
    if saved.config_hash != crate::util::hash::sha256_hex(&serde_json::to_vec(config)?) {
        return Err(SpmError::config(
            "Repository configuration changed; refresh authenticated metadata",
        ));
    }
    let age = chrono::Utc::now()
        .timestamp()
        .saturating_sub(saved.fetched_at);
    if !(-300..=7 * 24 * 3600).contains(&age) {
        return Err(SpmError::config(
            "Cached RPM discovery provenance expired or clock changed; refresh metadata",
        ));
    }
    Ok(saved.sources)
}

#[derive(Clone)]
struct MirrorHealth {
    elapsed: std::time::Duration,
    failed_at: Option<std::time::Instant>,
}
static HEALTH: std::sync::OnceLock<
    std::sync::Mutex<std::collections::HashMap<String, MirrorHealth>>,
> = std::sync::OnceLock::new();
pub(crate) fn record_attempt(base: &str, elapsed: std::time::Duration, success: bool) {
    let mut health = HEALTH
        .get_or_init(Default::default)
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    if health.len() >= 256 && !health.contains_key(base) {
        health.clear();
    }
    health.insert(
        base.into(),
        MirrorHealth {
            elapsed,
            failed_at: (!success).then(std::time::Instant::now),
        },
    );
}
pub(crate) fn ordered_bases(bases: &[String]) -> Vec<String> {
    let health = HEALTH
        .get_or_init(Default::default)
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    let mut ranked: Vec<_> = bases.iter().enumerate().collect();
    ranked.sort_by_key(|(position, base)| {
        let state = health.get(*base);
        let failed = state
            .and_then(|state| state.failed_at)
            .is_some_and(|when| when.elapsed() < std::time::Duration::from_secs(60));
        (
            failed,
            state
                .map(|state| state.elapsed)
                .unwrap_or(std::time::Duration::MAX),
            *position,
        )
    });
    ranked.into_iter().map(|(_, base)| base.clone()).collect()
}
#[cfg(test)]
mod ranking_tests {
    #[test]
    fn failed_mirrors_are_deprioritized_without_losing_alternatives() {
        let bases = vec![
            "https://ranking-one.test".into(),
            "https://ranking-two.test".into(),
        ];
        assert_eq!(super::ordered_bases(&bases), bases);
        super::record_attempt(&bases[0], std::time::Duration::from_millis(10), false);
        assert_eq!(
            super::ordered_bases(&bases),
            vec![bases[1].clone(), bases[0].clone()]
        );
        super::record_attempt(&bases[0], std::time::Duration::from_millis(10), true);
        assert_eq!(super::ordered_bases(&bases), bases);
    }
}
