// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 astech team
use super::{SonameIndex, SonameProvider};
use crate::error::{SpmError, SpmResult};
use crate::types::RepoSource;

pub fn update_index(
    index: &mut SonameIndex,
    repo_name: &str,
    config: &crate::types::RepoConfig,
) -> SpmResult<()> {
    for (_, text) in crate::config::repos::authenticated_deb_packages(repo_name, config)? {
        for paragraph in text.split("\n\n") {
            if paragraph.trim().is_empty() {
                continue;
            }
            let mut fields = std::collections::HashMap::<&str, String>::new();
            let mut last = None;
            for line in paragraph.lines() {
                if line.starts_with(' ') || line.starts_with('\t') {
                    if let Some(key) = last {
                        fields.entry(key).or_default().push_str(line);
                    }
                } else if let Some((key, value)) = line.split_once(':') {
                    fields.insert(key, value.trim().into());
                    last = Some(key);
                } else {
                    return Err(SpmError::invalid_format(
                        "Malformed authenticated Debian package metadata",
                    ));
                }
            }
            let name = fields
                .get("Package")
                .ok_or_else(|| SpmError::invalid_format("Debian metadata lacks Package"))?;
            let version = fields
                .get("Version")
                .ok_or_else(|| SpmError::invalid_format("Debian metadata lacks Version"))?;
            let dependencies: Vec<String> = ["Pre-Depends", "Depends"]
                .into_iter()
                .filter_map(|key| fields.get(key))
                .flat_map(|value| value.split(','))
                .map(|dependency| dependency.trim().to_owned())
                .filter(|value| !value.is_empty())
                .collect();
            let provider = SonameProvider {
                source: RepoSource::Deb,
                repo: repo_name.into(),
                pkg: name.clone(),
                version: version.clone(),
                priority: config.effective_priority(),
            };
            if let (Some(path), Some(hash), Some(architecture), Some(size)) = (
                fields.get("Filename"),
                fields.get("SHA256"),
                fields.get("Architecture"),
                fields.get("Size"),
            ) {
                index
                    .candidates
                    .push(crate::package::candidate::PackageCandidate {
                        repository: repo_name.into(),
                        name: name.clone(),
                        version: version.clone(),
                        architecture: architecture.clone(),
                        format: crate::types::PackageFormat::Deb,
                        path: path.clone(),
                        digest_algorithm: "sha256".into(),
                        digest: hash.clone(),
                        size: size
                            .parse()
                            .map_err(|_| SpmError::invalid_format("Invalid Debian archive size"))?,
                        bases: config.mirrors.clone().unwrap_or_default(),
                    });
            }
            index.insert_provider(name, provider.clone());
            index.set_requires(name, dependencies);
            if let Some(provides) = fields.get("Provides") {
                for capability in provides.split(',') {
                    let capability = crate::package::solver::extract_dep_name(capability.trim());
                    if !capability.is_empty() {
                        index.insert_provider(capability, provider.clone());
                    }
                }
            }
        }
    }
    if let Some(contents) = crate::config::repos::authenticated_deb_contents(repo_name, config)? {
        let text = String::from_utf8(contents)
            .map_err(|_| SpmError::invalid_format("Debian Contents is not UTF-8"))?;
        for line in text.lines() {
            let Some((path, packages)) = line.split_once(char::is_whitespace) else {
                continue;
            };
            let Some(soname) = path.rsplit('/').next().filter(|name| name.contains(".so")) else {
                continue;
            };
            for name in packages
                .trim()
                .split(',')
                .filter_map(|name| name.rsplit('/').next())
            {
                for provider in index.get_providers(name).unwrap_or_default().to_vec() {
                    if provider.repo == repo_name && provider.source == RepoSource::Deb {
                        index.insert_provider(soname, provider);
                    }
                }
            }
        }
    }
    Ok(())
}
