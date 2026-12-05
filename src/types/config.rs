// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 astech team

use serde::{Deserialize, Serialize};

use super::package::PackageFormat;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RepoConfig {
    pub source: RepoSource,
    /// Each endpoint describes one logical repository with alternative mirrors.
    pub metalink: Option<Vec<String>>,
    pub mirrorlist: Option<Vec<String>>,
    /// detached (default) or https-metalink for RPM metadata.
    pub metadata_auth: Option<String>,
    /// Optional strict age bound for non-expiring Debian metadata. Immutable
    /// distribution base snapshots may omit it; refreshes still reject rollback.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release_max_age_days: Option<u32>,
    /// Full OpenPGP certificate fingerprints allowed for this repository.
    pub key_fingerprints: Option<Vec<String>>,
    pub priority: Option<u32>,
    pub distro: Option<String>,
    pub codename: Option<String>,
    pub components: Option<Vec<String>>,
    pub mirrors: Option<Vec<String>>,
    pub release: Option<String>,
    pub repos: Option<Vec<String>>,
    pub url: Option<String>,
    /// Path to Ed25519 private key (PEM) for signing Release files
    pub signing_key: Option<String>,
}

impl RepoConfig {
    pub fn effective_priority(&self) -> u32 {
        self.priority.unwrap_or(100)
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum RepoSource {
    #[serde(rename = "deb")]
    Deb,
    #[serde(rename = "rpm")]
    Rpm,
    #[serde(rename = "native")]
    Native,
}

impl std::fmt::Display for RepoSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RepoSource::Deb => write!(f, "deb"),
            RepoSource::Rpm => write!(f, "rpm"),
            RepoSource::Native => write!(f, "native"),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SpmConfig {
    pub db_path: Option<String>,
    pub cache_path: Option<String>,
    pub sandbox_path: Option<String>,
    pub log_level: Option<String>,
    pub auto_snapshot: Option<bool>,
    pub auto_update_interval: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SandboxLevel {
    #[serde(rename = "none")]
    None,
    #[serde(rename = "standard")]
    Standard,
    #[serde(rename = "strict")]
    Strict,
    #[serde(rename = "full")]
    Full,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserInstall {
    pub user_id: u32,
    pub package_name: String,
    pub package_format: PackageFormat,
    pub package_hash: String,
    pub installed_at: String,
}

/// Single package entry in a remote repo index
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RepoIndexRecord {
    pub name: String,
    pub version: String,
    pub architecture: String,
    pub description: String,
    pub dependencies: Vec<String>,
    pub provides_soname: Vec<String>,
    pub conflicts: Vec<String>,
    pub filename: String,
    pub hash: String,
    pub size: u64,
}

/// The index file downloaded from a Native repo (`spm-repo.json`)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RepoIndex {
    pub repo_name: String,
    pub format_version: u32,
    pub packages: Vec<RepoIndexRecord>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_repo_source_deser_deb() {
        let toml_str = r#"source = "deb""#;
        #[derive(Deserialize)]
        struct Wrap {
            source: RepoSource,
        }
        let w: Wrap = toml::from_str(toml_str).unwrap();
        assert_eq!(w.source, RepoSource::Deb);
    }

    #[test]
    fn test_repo_source_deser_rpm() {
        let toml_str = r#"source = "rpm""#;
        #[derive(Deserialize)]
        struct Wrap {
            source: RepoSource,
        }
        let w: Wrap = toml::from_str(toml_str).unwrap();
        assert_eq!(w.source, RepoSource::Rpm);
    }

    #[test]
    fn test_repo_source_deser_native() {
        let toml_str = r#"source = "native""#;
        #[derive(Deserialize)]
        struct Wrap {
            source: RepoSource,
        }
        let w: Wrap = toml::from_str(toml_str).unwrap();
        assert_eq!(w.source, RepoSource::Native);
    }
}
