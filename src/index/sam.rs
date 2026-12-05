// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 astech team

use crate::error::SpmResult;
use crate::types::RepoSource;

use super::{SonameIndex, SonameProvider};

pub fn update_index(
    index: &mut SonameIndex,
    repo_name: &str,
    config: &crate::types::RepoConfig,
) -> SpmResult<()> {
    let mut repo_index = crate::config::repos::authenticated_repo_index(repo_name, config)?;
    repo_index
        .packages
        .retain(|record| crate::package::candidate::supports_architecture(&record.architecture));

    let priority = config.effective_priority();

    for record in &repo_index.packages {
        index
            .candidates
            .push(crate::package::candidate::PackageCandidate {
                repository: repo_name.into(),
                name: record.name.clone(),
                version: record.version.clone(),
                architecture: record.architecture.clone(),
                format: crate::types::PackageFormat::Sam,
                path: record.filename.clone(),
                digest_algorithm: "blake3".into(),
                digest: record.hash.clone(),
                size: record.size,
                bases: config.url.clone().into_iter().collect(),
            });
    }
    for record in &repo_index.packages {
        let provides_sonames = record.provides_soname.clone();
        if provides_sonames.is_empty() {
            continue;
        }

        for soname in &provides_sonames {
            index.insert_provider(
                soname,
                SonameProvider {
                    source: RepoSource::Native,
                    repo: repo_name.to_string(),
                    pkg: record.name.clone(),
                    version: record.version.clone(),
                    priority,
                },
            );
            index.set_requires(soname, record.dependencies.clone());
        }
    }

    // Register package-name entries so the solver can resolve package names
    for record in &repo_index.packages {
        let deps: Vec<String> = record
            .dependencies
            .iter()
            .map(|d| d.trim().to_string())
            .collect();

        index.insert_provider(
            &record.name,
            SonameProvider {
                source: RepoSource::Native,
                repo: repo_name.to_string(),
                pkg: record.name.clone(),
                version: record.version.clone(),
                priority,
            },
        );
        index.set_requires(&record.name, deps);
    }

    Ok(())
}
