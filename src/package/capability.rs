// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 astech team
//! Dependency identities are not SONAMEs. Parentheses in RPM capability names
//! encode ABI/architecture and must survive until a specific provider is checked.
use crate::error::{SpmError, SpmResult};
use crate::types::Version;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Relation { Equal, Greater, GreaterEqual, Less, LessEqual }

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Requirement<'a> {
    pub name: &'a str,
    pub constraint: Option<(Relation, &'a str)>,
}

pub fn name(raw: &str) -> &str {
    raw.trim().split_once(char::is_whitespace).map_or(raw.trim(), |(name, _)| name)
}

pub fn parse(raw: &str) -> SpmResult<Requirement<'_>> {
    let raw = raw.trim();
    let bad = || SpmError::resolution_failed(format!("Unsupported dependency expression: {raw}"));
    if raw.is_empty() || raw.chars().any(char::is_control) || raw.starts_with('(') || raw.contains('|') {
        return Err(bad());
    }
    let (name, rest) = raw.split_once(char::is_whitespace).map_or((raw, ""), |(name, rest)| (name, rest.trim()));
    if name.is_empty() { return Err(bad()); }
    // Capability names are opaque RPM tokens, not balanced expression syntax.
    // Real repositories include names such as `Plasma)`. Parentheses within a
    // name must survive verbatim; rich expressions are distinguished by syntax.
    if rest.is_empty() { return Ok(Requirement { name, constraint: None }); }
    let rest = if rest.starts_with('(') {
        rest.strip_prefix('(').and_then(|r| r.strip_suffix(')')).ok_or_else(bad)?.trim()
    } else { rest };
    let (operator, value) = [(">=", Relation::GreaterEqual), ("<=", Relation::LessEqual),
        (">>", Relation::Greater), ("<<", Relation::Less), ("=", Relation::Equal),
        (">", Relation::Greater), ("<", Relation::Less)]
        .into_iter().find_map(|(op, relation)| rest.strip_prefix(op).map(|value| (relation, value.trim())))
        .ok_or_else(bad)?;
    if value.is_empty() || value.chars().any(char::is_whitespace) || value.contains(['(', ')', '|', '<', '>', '=']) {
        return Err(bad());
    }
    if let Some((epoch, rest)) = value.split_once(':') {
        if epoch.is_empty() || !epoch.bytes().all(|b| b.is_ascii_digit()) || epoch.parse::<u32>().is_err() || rest.is_empty() {
            return Err(bad());
        }
    }
    Ok(Requirement { name, constraint: Some((operator, value)) })
}

impl Requirement<'_> {
    /// RPM dependencies match overlapping capability version ranges.
    pub fn overlaps(&self, provided: Option<&str>, relation: Option<Relation>, debian: bool) -> bool {
        let Some((required_relation, required)) = self.constraint else { return true; };
        let Some(provided) = provided else { return false; };
        let provided_relation = relation.unwrap_or(Relation::Equal);
        if debian { return provided_relation == Relation::Equal && self.accepts(Some(provided), true); }
        let mut a = Version::parse(required);
        let mut b = Version::parse(provided);
        let (a_release, b_release) = (a.release.clone(), b.release.clone());
        a.release.clear(); b.release.clear();
        let mut order = a.cmp(&b);
        let inclusive = |r| matches!(r, Relation::Equal | Relation::GreaterEqual | Relation::LessEqual);
        if order.is_eq() {
            if a_release.is_empty() || b_release.is_empty() {
                if (!a_release.is_empty() && inclusive(provided_relation)) || (!b_release.is_empty() && inclusive(required_relation)) { return true; }
            } else {
                a.release = a_release; b.release = b_release;
                order = a.cmp(&b);
            }
        }
        let lower = |r| matches!(r, Relation::Greater | Relation::GreaterEqual);
        let upper = |r| matches!(r, Relation::Less | Relation::LessEqual);
        match order {
            std::cmp::Ordering::Less => lower(required_relation) || upper(provided_relation),
            std::cmp::Ordering::Greater => upper(required_relation) || lower(provided_relation),
            std::cmp::Ordering::Equal => (inclusive(required_relation) && inclusive(provided_relation)) || (lower(required_relation) && lower(provided_relation)) || (upper(required_relation) && upper(provided_relation)),
        }
    }

    /// A versioned requirement cannot be satisfied by an unversioned Provide.
    pub fn accepts(&self, provided: Option<&str>, debian: bool) -> bool {
        if !debian { return self.overlaps(provided, Some(Relation::Equal), false); }
        let Some((relation, required)) = self.constraint else { return true; };
        let Some(provided) = provided else { return false; };
        let mut actual = if debian { Version::parse_debian(provided) } else { Version::parse(provided) };
        let expected = if debian { Version::parse_debian(required) } else { Version::parse(required) };
        // RPM equality/range comparisons omit the release when the requirement
        // itself omits it. Do not compare a virtual EVR to its owner's version.
        if !debian && expected.release.is_empty() { actual.release.clear(); }
        let order = actual.cmp(&expected);
        match relation {
            Relation::Equal => order.is_eq(), Relation::Greater => order.is_gt(),
            Relation::GreaterEqual => !order.is_lt(), Relation::Less => order.is_lt(),
            Relation::LessEqual => !order.is_gt(),
        }
    }
}

/// These are implemented archive/metadata features, not executable package-engine
/// shims. Unknown format features stay unsatisfied. Original declarations remain
/// in the authenticated index for explanation and audit.
pub fn engine_feature(requirement: &Requirement<'_>) -> Option<&'static str> {
    let version = match requirement.name {
        "rpmlib(VersionedDependencies)" => "3.0.3-1",
        "rpmlib(CompressedFileNames)" => "3.0.4-1",
        "rpmlib(PayloadFilesHavePrefix)" => "4.0-1",
        "rpmlib(FileDigests)" => "4.6.0-1",
        "rpmlib(PayloadIsXz)" => "5.2-1",
        "rpmlib(PayloadIsZstd)" => "5.4.18-1",
        _ => return None,
    };
    requirement.accepts(Some(version), false).then_some(version)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "satisfied-by", rename_all = "kebab-case")]
pub enum Satisfaction {
    Package { repository: String, package: String, package_version: String, architecture: String, #[serde(default, skip_serializing_if = "Option::is_none")] provided_relation: Option<Relation>, provided_version: Option<String>, archive_bytes: u64 },
    HostAbi { path: std::path::PathBuf, digest: String },
    Engine { feature_version: String },
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DependencyEvidence {
    pub consumer: String,
    pub requirement: String,
    pub satisfaction: Satisfaction,
}

fn host_architecture() -> SpmResult<crate::integration::elf::ElfArchitecture> {
    static ARCHITECTURE: std::sync::OnceLock<crate::integration::elf::ElfArchitecture> = std::sync::OnceLock::new();
    if let Some(architecture) = ARCHITECTURE.get() { return Ok(architecture.clone()); }
    // The process executable inode remains authoritative even when a build or
    // upgrade replaces its former pathname. Inspect it once, not for every edge.
    #[cfg(target_os = "linux")]
    let executable = std::path::PathBuf::from("/proc/self/exe");
    #[cfg(not(target_os = "linux"))]
    let executable = std::env::current_exe()?;
    let architecture = crate::integration::elf::inspect_elf(&executable)?.architecture;
    let _ = ARCHITECTURE.set(architecture.clone());
    Ok(architecture)
}

/// A conservative static contract for the actual GNU loader. Unknown loaders,
/// features and older GNU ABIs remain unresolved rather than being guessed.
/// GLIBC_2.35 is deliberately a lower support boundary, not a version inferred
/// from the distro or from an unrelated libc pathname.
fn host_loader_feature(requirement: &Requirement<'_>) -> SpmResult<Option<(std::path::PathBuf, String)>> {
    use std::os::unix::fs::MetadataExt;
    if requirement.name != "rtld(GNU_HASH)" || requirement.constraint.is_some() { return Ok(None); }
    let process = crate::integration::elf::inspect_elf(std::path::Path::new("/proc/self/exe"))?;
    let Some(interpreter) = process.interpreter else { return Ok(None); };
    let path = std::path::Path::new(&interpreter).canonicalize()?;
    let file = std::fs::symlink_metadata(&path)?;
    if !file.is_file() || file.uid() != 0 || file.mode() & 0o022 != 0 { return Ok(None); }
    // Bind the evidence to the loader mapped in this process, not just to a
    // replacement at the interpreter pathname after an operating-system update.
    let mappings = std::fs::read_to_string("/proc/self/maps")?;
    let mapped = mappings.lines().any(|line| {
        let mut fields = line.split_whitespace();
        let _address = fields.next();
        let permissions = fields.next().unwrap_or_default();
        let _offset = fields.next();
        let device = fields.next().unwrap_or_default();
        let inode = fields.next().and_then(|value| value.parse::<u64>().ok());
        let expected_device = format!("{:02x}:{:02x}", libc::major(file.dev()), libc::minor(file.dev()));
        permissions.contains('x') && inode == Some(file.ino()) && device == expected_device
    });
    if !mapped { return Ok(None); }
    let bytes = std::fs::read(&path)?;
    let loader = crate::integration::elf::inspect_bytes(&bytes)?;
    if loader.architecture != process.architecture || !loader.gnu_hash
        || !loader.provided_versions.contains("GLIBC_2.35")
        || !loader.soname.as_deref().is_some_and(crate::package::policy::is_core_soname) {
        return Ok(None);
    }
    // Detect concurrent replacement while inspecting the provider.
    if std::fs::read(&path)? != bytes { return Ok(None); }
    Ok(Some((path, crate::util::hash::hash_bytes(&bytes))))
}

/// Only actual ELF ABI capabilities can be fulfilled this way. Package names,
/// langpacks, config(...), unknown loader features and interpreter requirements are not ABI
/// proof, even if an apparently related host file is present.
pub fn host_abi(requirement: &Requirement<'_>) -> SpmResult<Option<(std::path::PathBuf, String)>> {
    use std::path::Path;
    if requirement.name.starts_with("rtld(") { return host_loader_feature(requirement); }
    if requirement.constraint.is_some() { return Ok(None); }
    let (soname, suffix) = requirement.name.split_once('(').map_or((requirement.name, ""), |(name, tail)| (name, tail));
    if !soname.contains(".so") || soname.contains('/') || soname.is_empty() { return Ok(None); }
    let mut version = None;
    let mut bits = None;
    if !suffix.is_empty() {
        let mut suffix = suffix;
        loop {
            let Some((item, tail)) = suffix.split_once(')') else { return Ok(None); };
            match item {
                "" => {},
                "64bit" if bits.is_none() => bits = Some(true),
                value if version.is_none() && value.bytes().all(|b| b.is_ascii_alphanumeric() || b"._".contains(&b)) => version = Some(value),
                _ => return Ok(None),
            }
            if tail.is_empty() { break; }
            let Some(tail) = tail.strip_prefix('(') else { return Ok(None); };
            suffix = tail;
        }
    }
    let host = host_architecture()?;
    for directory in crate::package::verify::HOST_LIBRARY_DIRS {
        let path = Path::new(directory).join(soname);
        if !path.is_file() { continue; }
        let Ok(metadata) = crate::integration::elf::inspect_elf(&path) else { continue; };
        if metadata.soname.as_deref() != Some(soname) || metadata.architecture != host
            || bits.is_some_and(|bits| bits != metadata.architecture.is_64)
            || version.is_some_and(|version| !metadata.provided_versions.contains(version)) { continue; }
        let path = path.canonicalize()?;
        use std::os::unix::fs::MetadataExt;
        let file = std::fs::symlink_metadata(&path)?;
        if !file.is_file() || file.uid() != 0 || file.mode() & 0o022 != 0 { continue; }
        let digest = crate::util::hash::hash_bytes(&std::fs::read(&path)?);
        return Ok(Some((path, digest)));
    }
    Ok(None)
}

pub fn revalidate_evidence(evidence: &[DependencyEvidence]) -> SpmResult<()> {
    for entry in evidence {
        match &entry.satisfaction {
            Satisfaction::HostAbi { path, digest } => {
                let mut valid = false;
                for alternative in entry.requirement.split('|') {
                    if host_abi(&parse(alternative.trim())?)?.as_ref() == Some(&(path.clone(), digest.clone())) { valid = true; break; }
                }
                if !valid { return Err(SpmError::other(format!("Host ABI evidence changed for {}; prepare a new plan", entry.requirement))); }
            }
            Satisfaction::Engine { feature_version } => {
                if !entry.requirement.split('|').filter_map(|raw| parse(raw.trim()).ok()).any(|r| engine_feature(&r) == Some(feature_version.as_str())) {
                    return Err(SpmError::other("Archive feature support changed; prepare a new plan"));
                }
            }
            Satisfaction::Package { .. } => {},
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preserves_virtual_abi_and_architecture_names() {
        let requirement = parse("libc.so.6(GLIBC_2.34)(64bit)").unwrap();
        assert_eq!(requirement.name, "libc.so.6(GLIBC_2.34)(64bit)");
        assert!(requirement.constraint.is_none());
        assert_eq!(parse("python(abi) (= 3.11)").unwrap().name, "python(abi)");
    }

    #[test]
    fn virtual_versions_are_not_owner_versions_or_unversioned_provides() {
        let requirement = parse("glibc-langpack >= 2.38").unwrap();
        assert!(requirement.accepts(Some("2.39-2"), false));
        assert!(!requirement.accepts(Some("2.37-99"), false));
        assert!(!requirement.accepts(None, false));
        assert!(parse("virtual (= 1:2.0)").unwrap().accepts(Some("1:2.0-7"), false));
    }

    #[test]
    fn unknown_and_rich_requirements_never_become_success() {
        for value in ["(a or b)", "a | b", "a >=", "a (= 1) trailing", "a (= bad:1)"] {
            assert!(parse(value).is_err(), "{value}");
        }
        assert!(engine_feature(&parse("rpmlib(UnknownFeature)").unwrap()).is_none());
        assert!(engine_feature(&parse("rpmlib(PayloadIsZstd) <= 5.4.18-1").unwrap()).is_some());
        assert!(engine_feature(&parse("rpmlib(PayloadIsZstd) >= 99").unwrap()).is_none());
    }

    #[test]
    fn package_and_configuration_requirements_are_not_host_abi() {
        for value in ["glibc-langpack", "glibc", "config(glibc)", "python(abi)", "/bin/sh", "rtld(UNKNOWN_FEATURE)"] {
            assert!(host_abi(&parse(value).unwrap()).unwrap().is_none(), "{value}");
        }
    }
}

#[cfg(test)]
mod rpm_range_tests {
    use super::*;
    #[test]
    fn ranged_provides_match_overlap_including_exclusive_edges_and_epochs() {
        for (requirement, provided, relation, expected) in [
            ("cap >= 5", "5", Relation::Less, false),
            ("cap >= 5", "5", Relation::LessEqual, true),
            ("cap > 5", "5", Relation::LessEqual, false),
            ("cap < 5", "4", Relation::Greater, true),
            ("cap = 5", "4", Relation::GreaterEqual, true),
            ("cap = 5", "4", Relation::LessEqual, false),
            ("cap <= 5", "99", Relation::Less, true),
            ("cap > 5", "99", Relation::Greater, true),
            ("cap >= 1:5", "0:99", Relation::LessEqual, false),
            ("cap = 5", "5-9", Relation::Greater, true),
        ] {
            assert_eq!(parse(requirement).unwrap().overlaps(Some(provided),Some(relation),false), expected, "{requirement} / {relation:?} {provided}");
        }
        assert!(!parse("cap >= 5").unwrap().overlaps(None,Some(Relation::Greater),false));
    }
}

#[cfg(test)]
mod loader_feature_tests {
    use super::*;
    #[test]
    fn loader_features_are_exact_and_versioned_claims_are_not_invented() {
        for raw in ["rtld(UNKNOWN)", "rtld(GNU_HASH) >= 1", "glibc"] {
            assert!(host_loader_feature(&parse(raw).unwrap()).unwrap().is_none());
        }
    }
    #[test]
    fn actual_loader_evidence_can_be_revalidated_and_tampering_is_rejected() {
        let requirement = "rtld(GNU_HASH)";
        let Some((path, digest)) = host_abi(&parse(requirement).unwrap()).unwrap() else { return; };
        let mut evidence = vec![DependencyEvidence { consumer: "fixture".into(), requirement: requirement.into(), satisfaction: Satisfaction::HostAbi { path, digest } }];
        revalidate_evidence(&evidence).unwrap();
        if let Satisfaction::HostAbi { digest, .. } = &mut evidence[0].satisfaction { *digest = "changed".into(); }
        assert!(revalidate_evidence(&evidence).is_err());
    }
}
