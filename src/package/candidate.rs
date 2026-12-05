// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 astech team

use crate::error::{SpmError, SpmResult};
use crate::types::{PackageFormat, PackageId};
use serde::{Deserialize, Serialize};

/// Artifact identity copied from authenticated repository metadata at resolution.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct PackageCandidate {
    pub repository: String,
    pub name: String,
    pub version: String,
    pub architecture: String,
    pub format: PackageFormat,
    pub path: String,
    pub digest: String,
    pub digest_algorithm: String,
    pub size: u64,
    pub bases: Vec<String>,
}
impl PackageCandidate {
    pub fn matches(&self, id: &PackageId) -> bool {
        self.name == id.name
            && self.version == id.version
            && self.format == id.format
            && id
                .source_repo
                .as_ref()
                .is_none_or(|repo| repo == &self.repository)
    }
    pub fn cache_name(&self) -> String {
        format!("{}-{}.{}", self.digest_algorithm, self.digest, self.format)
    }
    pub fn verify_bytes(&self, bytes: &[u8]) -> SpmResult<()> {
        let actual = match self.digest_algorithm.as_str() {
            "sha256" => crate::util::hash::sha256_hex(bytes),
            "blake3" => crate::util::hash::hash_bytes(bytes),
            _ => {
                return Err(SpmError::invalid_format(
                    "Unsupported archive digest algorithm",
                ))
            }
        };
        if actual != self.digest.to_ascii_lowercase() || bytes.len() as u64 != self.size {
            return Err(SpmError::invalid_format("Archive size or digest mismatch"));
        }
        Ok(())
    }
    pub fn validate(&self) -> SpmResult<()> {
        if !matches!(self.digest_algorithm.as_str(), "sha256" | "blake3") {
            return Err(SpmError::invalid_format(
                "Unsupported archive digest algorithm",
            ));
        }
        super::fetch::validate_package_name(&self.name)?;
        validate_archive_path(&self.path)?;
        super::fetch::verify::require_sha256(Some(&self.digest))?;
        if self.version.is_empty()
            || !supports_architecture(&self.architecture)
            || self.bases.is_empty()
        {
            return Err(SpmError::invalid_format(
                "Incomplete authenticated package candidate",
            ));
        }
        Ok(())
    }
}

pub fn supports_architecture(architecture: &str) -> bool {
    matches!(architecture, "all" | "any" | "noarch")
        || architecture == std::env::consts::ARCH
        || architecture
            == match std::env::consts::ARCH {
                "x86_64" => "amd64",
                "aarch64" => "arm64",
                "x86" => "i386",
                other => other,
            }
}

pub fn validate_archive_path(path: &str) -> SpmResult<()> {
    if path.is_empty()
        || path.starts_with('/')
        || path.contains([':', '\\', '?', '#', '%'])
        || path.chars().any(char::is_control)
        || path.split('/').any(|part| matches!(part, ".." | "." | ""))
    {
        return Err(SpmError::invalid_format(
            "Archive path must stay relative to its repository",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn candidate_paths_cannot_escape_repository() {
        for path in [
            "../evil.deb",
            "/evil.deb",
            "https://evil.test/a",
            "pool/%2e%2e/a",
            "pool/a?x=1",
            "pool/a\\b",
        ] {
            assert!(validate_archive_path(path).is_err(), "{path}");
        }
        assert!(validate_archive_path("pool/main/a/app_1_amd64.deb").is_ok());
    }
    #[test]
    fn candidate_cache_identity_includes_digest() {
        let a = PackageCandidate {
            repository: "one".into(),
            name: "app".into(),
            version: "1".into(),
            architecture: "amd64".into(),
            format: crate::types::PackageFormat::Deb,
            path: "pool/app.deb".into(),
            digest_algorithm: "sha256".into(),
            digest: "a".repeat(64),
            size: 1,
            bases: vec!["https://one.test".into()],
        };
        let mut b = a.clone();
        b.digest = "b".repeat(64);
        assert_ne!(a.cache_name(), b.cache_name());
        assert!(a.matches(&crate::types::PackageId::new_v(
            "app",
            crate::types::PackageFormat::Deb,
            "1"
        )));
        b.version = "2".into();
        assert!(!b.matches(&crate::types::PackageId::new_v(
            "app",
            crate::types::PackageFormat::Deb,
            "1"
        )));
    }
}
