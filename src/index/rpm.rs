// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 astech team
use crate::error::SpmResult;
use crate::types::RepoSource;
use super::{SonameIndex, SonameProvider};

pub fn update_index(index: &mut SonameIndex, repo_name: &str, config: &crate::types::RepoConfig) -> SpmResult<()> {
    for (record, bases) in crate::config::repos::authenticated_rpm_records(repo_name, config)? {
        index.candidates.push(crate::package::candidate::PackageCandidate {
            repository: repo_name.into(), name: record.name.clone(), version: record.version.clone(),
            architecture: record.architecture.clone(), format: crate::types::PackageFormat::Rpm,
            path: record.filename.clone(), digest: record.hash.clone(), digest_algorithm: "sha256".into(), size: record.size, bases,
        });
        if !crate::package::candidate::supports_architecture(&record.architecture) { continue; }
        let provider = SonameProvider {
            source: RepoSource::Rpm, repo: repo_name.into(), pkg: record.name.clone(),
            version: record.version.clone(), priority: config.effective_priority(),
        };
        // Register the real package independently of its virtual capability EVRs.
        index.insert_capability(&record.name, Some(record.version.clone()), &record.architecture, provider.clone());
        index.set_requires(&record.name, record.dependencies.clone());
        // The historical field name is retained for signed/native JSON compatibility;
        // RPM records now preserve ALL Provides, including exact capability EVRs.
        for declaration in &record.provides_soname {
            let cap = crate::package::capability::parse(declaration)?;
            index.insert_capability_range(cap.name, cap.constraint.map(|(_, version)| version.to_owned()), cap.constraint.map(|(relation, _)| relation), &record.architecture, provider.clone());
        }
    }
    Ok(())
}
