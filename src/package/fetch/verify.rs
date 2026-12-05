// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 astech team

use crate::error::SpmResult;

pub fn require_sha256(value: Option<&str>) -> SpmResult<String> {
    let value =
        value.ok_or_else(|| crate::error::SpmError::invalid_format("Missing SHA256 checksum"))?;
    if value.len() != 64 || !value.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(crate::error::SpmError::invalid_format(
            "Malformed SHA256 checksum",
        ));
    }
    Ok(value.to_ascii_lowercase())
}

pub fn verify_sha256(data: &[u8], expected: &str) -> SpmResult<()> {
    let expected = require_sha256(Some(expected))?;
    if crate::util::hash::sha256_hex(data) != expected {
        return Err(crate::error::SpmError::invalid_format(
            "SHA256 checksum mismatch",
        ));
    }
    Ok(())
}

pub fn trusted_repository_keys() -> SpmResult<Vec<Vec<u8>>> {
    let dir = crate::config::paths::trusted_keys_dir();
    let mut keys = Vec::new();
    if dir.exists() {
        for entry in std::fs::read_dir(dir)? {
            let path = entry?.path();
            if path.is_file() {
                keys.push(std::fs::read(path)?);
            }
        }
    }
    Ok(keys)
}

/// Restrict OpenPGP trust to explicitly pinned certificate fingerprints.
/// Legacy configurations retain the administrator-installed global key set.
pub fn repository_keys(config: &crate::types::RepoConfig) -> SpmResult<Vec<Vec<u8>>> {
    let mut keys = trusted_repository_keys()?;
    let Some(allowed) = &config.key_fingerprints else {
        return Ok(keys);
    };
    let scoped = crate::config::paths::trusted_keys_dir().join("scoped");
    if scoped.exists() {
        for entry in std::fs::read_dir(scoped)? {
            let path = entry?.path();
            if path.is_file() {
                keys.push(std::fs::read(path)?);
            }
        }
    }
    if allowed.is_empty() {
        return Err(crate::error::SpmError::config(
            "No trusted repository fingerprints configured",
        ));
    }
    let allowed: Vec<String> = allowed
        .iter()
        .map(|key| key.replace(' ', "").to_ascii_uppercase())
        .collect();
    if allowed
        .iter()
        .any(|key| !matches!(key.len(), 40 | 64) || !key.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return Err(crate::error::SpmError::config(
            "Repository trust requires full certificate fingerprints",
        ));
    }
    use sq::serialize::Serialize;
    let mut selected = Vec::new();
    for bytes in keys {
        if let Ok(parser) = sq::cert::CertParser::from_bytes(&bytes) {
            for certificate in parser.flatten() {
                if allowed.contains(&certificate.fingerprint().to_hex()) {
                    let mut encoded = Vec::new();
                    certificate
                        .serialize(&mut encoded)
                        .map_err(|e| crate::error::SpmError::invalid_format(e.to_string()))?;
                    selected.push(encoded);
                }
            }
        }
    }
    if selected.is_empty() {
        return Err(crate::error::SpmError::config(
            "Missing trusted key matching repository fingerprints",
        ));
    }
    Ok(selected)
}

/// Size is read only from already authenticated Release text.
pub fn release_index_size(release: &str, relative_path: &str) -> SpmResult<u64> {
    let mut section = false;
    for line in release.lines() {
        if line == "SHA256:" { section = true; continue; }
        if section && !line.starts_with([' ', '\t']) { section = false; }
        if section {
            let fields: Vec<_> = line.split_whitespace().collect();
            if fields.len() == 3 && fields[2] == relative_path {
                require_sha256(Some(fields[0]))?;
                return fields[1].parse().map_err(|_| crate::error::SpmError::invalid_format("Invalid authenticated index size"));
            }
        }
    }
    Err(crate::error::SpmError::invalid_format("Index missing from authenticated Release"))
}

/// The Release SHA256 section binds the downloaded compressed index bytes.
pub fn verify_release_index(release: &str, relative_path: &str, data: &[u8]) -> SpmResult<()> {
    let mut in_sha256 = false;
    for line in release.lines() {
        if line == "SHA256:" {
            in_sha256 = true;
            continue;
        }
        if in_sha256 && !line.starts_with(' ') && !line.starts_with('\t') {
            in_sha256 = false;
        }
        if in_sha256 {
            let fields: Vec<_> = line.split_whitespace().collect();
            if fields.len() == 3 && fields[2] == relative_path {
                let size = fields[1]
                    .parse::<usize>()
                    .map_err(|_| crate::error::SpmError::invalid_format("Invalid Release size"))?;
                if data.len() != size {
                    return Err(crate::error::SpmError::invalid_format(
                        "Release index size mismatch",
                    ));
                }
                return verify_sha256(data, fields[0]);
            }
        }
    }
    Err(crate::error::SpmError::invalid_format(
        "Index missing from authenticated Release SHA256 section",
    ))
}

use sequoia_openpgp as sq;
use sq::parse::{
    stream::{
        DetachedVerifierBuilder, MessageLayer, MessageStructure, VerificationHelper,
        VerifierBuilder,
    },
    Parse,
};

#[cfg(test)]
fn verify_release_freshness(release: &[u8]) -> SpmResult<()> {
    verify_release_policy(release, Some(365))
}
fn verify_release_policy(release: &[u8], max_age_days: Option<u32>) -> SpmResult<()> {
    if max_age_days.is_some_and(|days| days == 0 || days > 36500) { return Err(crate::error::SpmError::config("release_max_age_days must be between 1 and 36500")); }
    let text = std::str::from_utf8(release).map_err(|_| crate::error::SpmError::invalid_format("Invalid Release UTF-8"))?;
    let mut date = None;
    let mut expiration = None;
    for line in text.lines() {
        let (slot, value) = if let Some(value) = line.strip_prefix("Date:") { (&mut date, value) }
            else if let Some(value) = line.strip_prefix("Valid-Until:") { (&mut expiration, value) }
            else { continue; };
        if slot.is_some() { return Err(crate::error::SpmError::invalid_format("Duplicate authenticated Release date")); }
        *slot = Some(chrono::DateTime::parse_from_rfc2822(&value.trim().replace(" UTC", " +0000"))
            .map_err(|_| crate::error::SpmError::invalid_format("Malformed authenticated Release date"))?.with_timezone(&chrono::Utc));
    }
    let now = chrono::Utc::now();
    if expiration.is_some_and(|expires| expires < now) { return Err(crate::error::SpmError::invalid_format("Authenticated Release has expired; refresh from a current mirror")); }
    if date.is_some_and(|date| date > now + chrono::Duration::hours(24)) { return Err(crate::error::SpmError::invalid_format("Authenticated Release Date is in the future; check the system clock")); }
    if expiration.is_none() && date.is_none() { return Err(crate::error::SpmError::invalid_format("Non-expiring Release must have an authenticated Date; undated metadata is not accepted")); }
    if let (None, Some(date), Some(days)) = (expiration, date, max_age_days) {
        if date < now - chrono::Duration::days(i64::from(days)) { return Err(crate::error::SpmError::invalid_format("Non-expiring Release exceeds configured release_max_age_days")); }
    }
    if date.zip(expiration).is_some_and(|(date, expiration)| expiration < date) { return Err(crate::error::SpmError::invalid_format("Release expiry precedes its Date")); }
    Ok(())
}

fn release_date(text: &str) -> SpmResult<Option<chrono::DateTime<chrono::Utc>>> {
    let mut date = None;
    for line in text.lines().filter_map(|line| line.strip_prefix("Date:")) {
        if date.is_some() { return Err(crate::error::SpmError::invalid_format("Duplicate Release Date")); }
        date = Some(chrono::DateTime::parse_from_rfc2822(&line.trim().replace(" UTC", " +0000")).map_err(|_| crate::error::SpmError::invalid_format("Malformed Release Date"))?.with_timezone(&chrono::Utc));
    }
    Ok(date)
}
pub(crate) fn reject_release_rollback(previous: &str, current: &str) -> SpmResult<()> {
    if let Some(previous) = release_date(previous)? {
        if release_date(current)?.is_none_or(|current| current < previous) {
            return Err(crate::error::SpmError::invalid_format("Authenticated repository Date moved backwards or disappeared; explicit repository migration/recovery is required"));
        }
    }
    Ok(())
}

struct TrustedCertificates(Vec<sq::Cert>);
impl VerificationHelper for TrustedCertificates {
    fn get_certs(&mut self, _: &[sq::KeyHandle]) -> sq::Result<Vec<sq::Cert>> {
        Ok(self.0.clone())
    }
    fn check(&mut self, structure: MessageStructure<'_>) -> sq::Result<()> {
        let mut valid = false;
        for layer in structure.iter() {
            if let MessageLayer::SignatureGroup { results } = layer {
                for result in results {
                    result
                        .as_ref()
                        .map_err(|e| anyhow::anyhow!("Invalid repository signature: {e}"))?;
                    valid = true;
                }
            }
        }
        if valid {
            Ok(())
        } else {
            Err(anyhow::anyhow!("No trusted repository signature"))
        }
    }
}
fn trusted_certificates(keys: &[&[u8]]) -> SpmResult<TrustedCertificates> {
    let mut merged = std::collections::BTreeMap::<String, sq::Cert>::new();
    for key in keys {
        if let Ok(parser) = sq::cert::CertParser::from_bytes(key) {
            for certificate in parser.flatten() {
                let identity = certificate.fingerprint().to_hex();
                let certificate = if let Some(previous) = merged.remove(&identity) {
                    previous.merge_public(certificate).map_err(|error| {
                        crate::error::SpmError::invalid_format(format!(
                            "Cannot merge trusted certificate updates: {error}"
                        ))
                    })?
                } else {
                    certificate
                };
                merged.insert(identity, certificate);
            }
        }
    }
    let policy = sq::policy::StandardPolicy::new();
    let certs: Vec<_> = merged
        .into_values()
        .filter(|cert| {
            cert.with_policy(&policy, None).is_ok_and(|valid| {
                valid.alive().is_ok()
                    && !matches!(
                        valid.revocation_status(),
                        sq::types::RevocationStatus::Revoked(_)
                    )
            })
        })
        .collect();
    if certs.is_empty() {
        return Err(crate::error::SpmError::invalid_format(
            "No trusted OpenPGP certificates",
        ));
    }
    Ok(TrustedCertificates(certs))
}
/// Return only authenticated cleartext; do not parse unauthenticated InRelease bytes.
pub fn verified_inrelease(data: &[u8], keys: &[&[u8]]) -> SpmResult<Vec<u8>> {
    let body = authenticated_release_body(data, keys)?;
    verify_release_policy(&body, Some(365))?;
    Ok(body)
}
pub fn verified_inrelease_for_repo(data: &[u8], keys: &[&[u8]], config: &crate::types::RepoConfig) -> SpmResult<Vec<u8>> {
    let body = authenticated_release_body(data, keys)?;
    verify_release_policy(&body, config.release_max_age_days)?;
    Ok(body)
}
/// Signature verification without freshness is only for the previous trusted
/// generation's rollback baseline, never for authorizing a new installation.
pub(crate) fn authenticated_release_body(data: &[u8], keys: &[&[u8]]) -> SpmResult<Vec<u8>> {
    let policy = sq::policy::StandardPolicy::new();
    let mut verifier = VerifierBuilder::from_bytes(data)
        .and_then(|v| {
            v.with_policy(
                &policy,
                None,
                trusted_certificates(keys).map_err(|e| anyhow::anyhow!("{e}"))?,
            )
        })
        .map_err(|e| {
            crate::error::SpmError::invalid_format(format!("Repository signature: {e}"))
        })?;
    let mut body = Vec::new();
    let mut bounded = std::io::Read::take(&mut verifier, 16 * 1024 * 1024 + 1);
    std::io::Read::read_to_end(&mut bounded, &mut body).map_err(|e| {
        crate::error::SpmError::invalid_format(format!("Repository authentication failed: {e}"))
    })?;
    if body.len() > 16 * 1024 * 1024 { return Err(crate::error::SpmError::invalid_format("Authenticated Release body exceeds 16 MiB resource policy")); }
    Ok(body)
}
pub fn verify_detached(data: &[u8], signature: &[u8], keys: &[&[u8]]) -> SpmResult<()> {
    let policy = sq::policy::StandardPolicy::new();
    let mut verifier = DetachedVerifierBuilder::from_bytes(signature)
        .and_then(|v| {
            v.with_policy(
                &policy,
                None,
                trusted_certificates(keys).map_err(|e| anyhow::anyhow!("{e}"))?,
            )
        })
        .map_err(|e| {
            crate::error::SpmError::invalid_format(format!("Repository signature: {e}"))
        })?;
    verifier.verify_bytes(data).map_err(|e| {
        crate::error::SpmError::invalid_format(format!("Repository authentication failed: {e}"))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn sha256_is_mandatory_and_strict() {
        assert!(require_sha256(None).is_err());
        assert!(require_sha256(Some("deadbeef")).is_err());
        assert!(require_sha256(Some(&"g".repeat(64))).is_err());
        let digest = crate::util::hash::sha256_hex(b"package");
        assert!(verify_sha256(b"package", &digest.to_ascii_uppercase()).is_ok());
        assert!(verify_sha256(b"tampered", &digest).is_err());
    }
    #[test]
    fn detached_signature_authenticates_metadata_and_rejects_tampering() {
        use sq::cert::prelude::*;
        use sq::serialize::{
            stream::{Message, Signer},
            SerializeInto,
        };
        use std::io::Write;
        let (cert, _) = CertBuilder::new()
            .add_userid("SPM test")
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
        signer.write_all(b"repository metadata").unwrap();
        signer.finalize().unwrap();
        let key = cert.to_vec().unwrap();
        assert!(verify_detached(b"repository metadata", &signature, &[&key]).is_ok());
        assert!(verify_detached(b"modified metadata", &signature, &[&key]).is_err());
    }

    #[test]
    fn updated_revocation_supersedes_older_global_certificate() {
        use sq::cert::prelude::*;
        use sq::serialize::{
            stream::{Message, Signer},
            SerializeInto,
        };
        use std::io::Write;
        let (cert, revocation) = CertBuilder::new().add_signing_subkey().generate().unwrap();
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
        signer.write_all(b"metadata").unwrap();
        signer.finalize().unwrap();
        let original = cert.to_vec().unwrap();
        let revoked = cert
            .insert_packets(std::iter::once(sq::Packet::Signature(revocation)))
            .unwrap()
            .0
            .to_vec()
            .unwrap();
        assert!(verify_detached(b"metadata", &signature, &[&original]).is_ok());
        assert!(verify_detached(b"metadata", &signature, &[&original, &revoked]).is_err());
    }

    #[test]
    fn expired_openpgp_certificates_are_rejected() {
        use sq::cert::prelude::*;
        use sq::serialize::{
            stream::{Message, Signer},
            SerializeInto,
        };
        use std::io::Write;
        let created = std::time::UNIX_EPOCH + std::time::Duration::from_secs(946684800);
        let (cert, _) = CertBuilder::new()
            .set_creation_time(created)
            .set_validity_period(std::time::Duration::from_secs(86400))
            .add_signing_subkey()
            .generate()
            .unwrap();
        let policy = sq::policy::StandardPolicy::new();
        let keypair = cert
            .keys()
            .secret()
            .with_policy(&policy, created)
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
            .creation_time(created)
            .detached()
            .build()
            .unwrap();
        signer.write_all(b"metadata").unwrap();
        signer.finalize().unwrap();
        assert!(verify_detached(b"metadata", &signature, &[&cert.to_vec().unwrap()]).is_err());
    }

    #[test]
    fn unsigned_metadata_rejected() {
        assert!(verified_inrelease(b"plain release", &[]).is_err());
        assert!(verify_detached(b"metadata", b"garbage", &[]).is_err());
    }
}

/// Verify embedded RPM header signatures and require a signed payload digest.
/// rpm-rs handles the format; the existing Sequoia policy handles cryptography.
pub fn verify_rpm_archive(
    path: &std::path::Path,
    config: &crate::types::RepoConfig,
) -> SpmResult<()> {
    let keys = repository_keys(config)?;
    verify_rpm_archive_with_keys(path, &keys)
}

pub(crate) fn verify_local_rpm(
    path: &std::path::Path,
    allow_missing_signature: bool,
) -> SpmResult<()> {
    let package = ::rpm::Package::open(path)
        .map_err(|error| crate::error::SpmError::invalid_format(format!("RPM parse: {error}")))?;
    let signatures_present = [267u32, 268, 1002, 1005, 278]
        .iter()
        .any(|tag| package.metadata.signature.entry_is_present(*tag))
        || !package
            .raw_signatures()
            .map_err(|error| crate::error::SpmError::invalid_format(error.to_string()))?
            .is_empty();
    package
        .check_digests()
        .map_err(|error| crate::error::SpmError::invalid_format(error.to_string()))?
        .result()
        .map_err(|error| crate::error::SpmError::invalid_format(error.to_string()))?;
    if allow_missing_signature && !signatures_present {
        return Ok(());
    }
    let config: crate::types::RepoConfig = toml::from_str("source='rpm'")?;
    verify_rpm_archive(path, &config)
}
fn verify_rpm_archive_with_keys(path: &std::path::Path, keys: &[Vec<u8>]) -> SpmResult<()> {
    let package = ::rpm::Package::open(path)
        .map_err(|e| crate::error::SpmError::invalid_format(format!("RPM parse: {e}")))?;
    let refs: Vec<_> = keys.iter().map(Vec::as_slice).collect();
    let signatures = package
        .raw_signatures()
        .map_err(|e| crate::error::SpmError::invalid_format(e.to_string()))?;
    let header = package
        .header_bytes()
        .map_err(|e| crate::error::SpmError::invalid_format(e.to_string()))?;
    if !signatures
        .iter()
        .any(|signature| verify_detached(&header, signature, &refs).is_ok())
    {
        return Err(crate::error::SpmError::invalid_format(
            "No trusted RPM package signature",
        ));
    }
    let report = package
        .check_digests()
        .map_err(|e| crate::error::SpmError::invalid_format(e.to_string()))?;
    report
        .result()
        .map_err(|e| crate::error::SpmError::invalid_format(e.to_string()))?;
    if !report.payload_sha256.is_verified()
        && !report.payload_sha512.is_verified()
        && !report.payload_sha3_256.is_verified()
    {
        return Err(crate::error::SpmError::invalid_format(
            "Signed RPM header lacks a verified compressed payload digest",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod rpm_signature_tests {
    use super::*;
    #[test]
    fn embedded_rpm_signature_binds_payload_without_external_programs() {
        use sq::cert::prelude::*;
        use sq::serialize::{
            stream::{Message, Signer},
            SerializeInto,
        };
        use std::io::Write;
        let (cert, _) = CertBuilder::new()
            .add_userid("SPM fixture")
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
        let package = ::rpm::PackageBuilder::new("fixture", "1", "MIT", "noarch", "fixture")
            .epoch(0)
            .release("1")
            .using_config(::rpm::BuildConfig::default().compression(::rpm::CompressionType::None))
            .build()
            .unwrap();
        let mut signature = Vec::new();
        let mut signer = Signer::new(Message::new(&mut signature), keypair)
            .unwrap()
            .detached()
            .build()
            .unwrap();
        signer.write_all(&package.header_bytes().unwrap()).unwrap();
        signer.finalize().unwrap();
        let header = package.header_bytes().unwrap();
        let mut original = Vec::new();
        package.write(&mut original).unwrap();
        let digest = crate::util::hash::sha256_hex(&header);
        let mut store = digest.into_bytes();
        store.push(0);
        store.extend_from_slice(&signature);
        let mut sig_header = vec![0x8e, 0xad, 0xe8, 1, 0, 0, 0, 0];
        sig_header.extend_from_slice(&2u32.to_be_bytes());
        sig_header.extend_from_slice(&(store.len() as u32).to_be_bytes());
        for (tag, kind, offset, count) in [
            (273u32, 6u32, 0u32, 1u32),
            (268u32, 7u32, 65u32, signature.len() as u32),
        ] {
            for value in [tag, kind, offset, count] {
                sig_header.extend_from_slice(&value.to_be_bytes());
            }
        }
        sig_header.extend_from_slice(&store);
        while sig_header.len() % 8 != 0 {
            sig_header.push(0);
        }
        let mut signed = original[..96].to_vec();
        signed.extend_from_slice(&sig_header);
        signed.extend_from_slice(&header);
        signed.extend_from_slice(&package.payload);
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("fixture.rpm");
        std::fs::write(&path, signed).unwrap();
        let keys = vec![cert.to_vec().unwrap()];
        verify_rpm_archive_with_keys(&path, &keys).unwrap();
        assert!(verify_rpm_archive_with_keys(&path, &[]).is_err());
        assert_eq!(
            crate::package::rpm::parse_rpm_header(path.to_str().unwrap())
                .unwrap()
                .version,
            "1-1"
        );
        let mut bytes = std::fs::read(&path).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 1;
        std::fs::write(&path, bytes).unwrap();
        assert!(verify_rpm_archive_with_keys(&path, &keys).is_err());
    }
}

#[cfg(test)]
mod freshness_tests {
    #[test]
    fn expired_and_malformed_signed_release_dates_are_rejected() {
        assert!(
            super::verify_release_freshness(b"Valid-Until: Sat, 01 Jan 2000 00:00:00 UTC\n")
                .is_err()
        );
        assert!(super::verify_release_freshness(b"Valid-Until: invalid\n").is_err());
        assert!(
            super::verify_release_freshness(b"Valid-Until: Fri, 01 Jan 2100 00:00:00 UTC\n")
                .is_ok()
        );
        assert!(super::verify_release_freshness(b"Codename: fixture\n").is_err());
    }
}

#[cfg(test)]
mod freshness_policy_regressions {
    use super::*;
    #[test]
    fn undated_or_old_nonexpiring_release_cannot_be_replayed_forever() {
        assert!(verify_release_freshness(b"Origin: fixture\n").is_err());
        assert!(verify_release_freshness(b"Date: Sat, 01 Jan 2000 00:00:00 UTC\n").is_err());
        let current = format!("Date: {}\n", chrono::Utc::now().to_rfc2822());
        assert!(verify_release_freshness(current.as_bytes()).is_ok());
        let future = format!("Date: {}\n", (chrono::Utc::now() + chrono::Duration::days(2)).to_rfc2822());
        assert!(verify_release_freshness(future.as_bytes()).is_err());
        assert!(reject_release_rollback(&current, "Date: Sat, 01 Jan 2000 00:00:00 UTC\n").is_err());
        assert!(reject_release_rollback(&current, "Valid-Until: Fri, 01 Jan 2100 00:00:00 UTC\n").is_err());
        assert!(reject_release_rollback(&current, &current).is_ok());
    }
}
