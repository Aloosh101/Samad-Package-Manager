// SPDX-License-Identifier: GPL-3.0-or-later
//! Optional operator-reviewed evidence. Exact distribution builds deliberately
//! avoid treating an upstream version comparison as proof about vendor backports.
use super::recommend::AdvisoryEvidence;
use crate::error::{SpmError, SpmResult};
use serde::{Deserialize, Serialize};
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdvisorySet {
    pub source: String,
    pub generated_at: i64,
    pub expires_at: i64,
    pub records: Vec<AdvisoryRecord>,
}
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdvisoryRecord {
    pub repository: String,
    pub package: String,
    pub architecture: String,
    pub assessed_versions: Vec<String>,
    pub affected_versions: Vec<String>,
    pub advisory: String,
    pub fixed_version: Option<String>,
}
impl AdvisorySet {
    pub fn evaluate(
        &self,
        repository: &str,
        package: &str,
        version: &str,
        architecture: &str,
        now: i64,
    ) -> AdvisoryEvidence {
        if self.source.is_empty() || self.generated_at > now || self.expires_at <= self.generated_at
        {
            return AdvisoryEvidence::Unknown;
        }
        if self.expires_at <= now {
            return AdvisoryEvidence::Stale;
        }
        let mut assessed = false;
        for record in &self.records {
            if record.repository != repository
                || record.package != package
                || record.architecture != architecture
            {
                continue;
            }
            if record.affected_versions.iter().any(|v| v == version) {
                return AdvisoryEvidence::Affected {
                    source: self.source.clone(),
                    advisory: record.advisory.clone(),
                    fixed_version: record.fixed_version.clone(),
                };
            }
            assessed |= record.assessed_versions.iter().any(|v| v == version);
        }
        if assessed {
            AdvisoryEvidence::NoMatch
        } else {
            AdvisoryEvidence::Unknown
        }
    }
}
pub fn load_operator_evidence() -> SpmResult<Option<AdvisorySet>> {
    use std::os::unix::fs::MetadataExt;
    let path =
        crate::config::paths::maybe_root(std::path::PathBuf::from("/etc/spm/advisories.json"));
    let metadata = match std::fs::symlink_metadata(&path) {
        Ok(meta) => meta,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    if !metadata.is_file()
        || metadata.uid() != 0
        || metadata.mode() & 0o022 != 0
        || metadata.len() > 4 * 1024 * 1024
    {
        return Err(SpmError::other(
            "Advisory evidence must be a root-owned non-writable regular file",
        ));
    }
    for parent in path.ancestors().skip(1) {
        let metadata = std::fs::symlink_metadata(parent)?;
        if !metadata.is_dir() || metadata.uid() != 0 || metadata.mode() & 0o022 != 0 {
            return Err(SpmError::other("Untrusted advisory evidence ancestry"));
        }
    }
    Ok(Some(serde_json::from_slice(&std::fs::read(path)?)?))
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_vendor_builds_do_not_misclassify_backports_or_other_repositories() {
        let set = AdvisorySet {
            source: "operator-reviewed fixture".into(),
            generated_at: 1,
            expires_at: 100,
            records: vec![AdvisoryRecord {
                repository: "vendor".into(),
                package: "viewer".into(),
                architecture: "amd64".into(),
                assessed_versions: vec!["1.0-2vendor1".into()],
                affected_versions: vec!["1.0-1".into()],
                advisory: "fixture-only".into(),
                fixed_version: Some("1.0-2vendor1".into()),
            }],
        };
        assert!(matches!(
            set.evaluate("vendor", "viewer", "1.0-1", "amd64", 2),
            AdvisoryEvidence::Affected { .. }
        ));
        assert_eq!(
            set.evaluate("vendor", "viewer", "1.0-2vendor1", "amd64", 2),
            AdvisoryEvidence::NoMatch
        );
        assert_eq!(
            set.evaluate("other", "viewer", "1.0-1", "amd64", 2),
            AdvisoryEvidence::Unknown
        );
        assert_eq!(
            set.evaluate("vendor", "viewer", "1.0-2vendor2", "amd64", 2),
            AdvisoryEvidence::Unknown
        );
        assert_eq!(
            set.evaluate("vendor", "viewer", "1.0-1", "amd64", 101),
            AdvisoryEvidence::Stale
        );
    }
}
