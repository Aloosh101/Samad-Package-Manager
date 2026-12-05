// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 astech team
//! Runtime compatibility evidence is distinct from runtime permissions and from
//! consent to run a package's installation scripts.
use super::*;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::os::unix::fs::MetadataExt;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostBinding { pub target: PathBuf, pub source: PathBuf, pub digest: String }

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InitializationRecord {
    pub package: String,
    pub phase: String,
    pub script_digest: String,
    pub actions: Vec<crate::package::compatibility::NativeAction>,
    pub result: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeRequirements {
    #[serde(default)]
    pub managed_root: bool,
    #[serde(default)]
    pub foreign_runtime: bool,
    #[serde(default)]
    pub user_namespaces: bool,
    #[serde(default)]
    pub reasons: Vec<String>,
    #[serde(default)]
    pub host_bindings: Vec<HostBinding>,
    #[serde(default)]
    pub initialization: Vec<InitializationRecord>,
    #[serde(default)]
    pub dependency_evidence: Vec<crate::package::capability::DependencyEvidence>,
    #[serde(default)]
    pub host_integration_required: Vec<String>,
}
impl RuntimeRequirements {
    pub fn is_empty(&self) -> bool {
        !self.foreign_runtime && !self.managed_root && !self.user_namespaces && self.reasons.is_empty() && self.host_bindings.is_empty()
            && self.initialization.is_empty() && self.dependency_evidence.is_empty() && self.host_integration_required.is_empty()
    }
}

fn add_host_interpreter(descriptor: &mut EnvironmentDescriptor, requested: &Path) -> SpmResult<()> {
    if descriptor.runtime.foreign_runtime { return Err(SpmError::other("Foreign runtime requires packaged interpreters and their complete library/module closure; importing a host interpreter would mix runtimes")); }
    // Only an actual system shell is adapted here. Python/Perl/foreign interpreters
    // also need their modules and are not certified by finding one host binary.
    if !matches!(requested.to_str(), Some("/bin/sh" | "/usr/bin/sh" | "/bin/bash" | "/usr/bin/bash")) {
        return Err(SpmError::other(format!("Managed interpreter {} is absent from the package closure; a complete interpreter/module adapter is required", requested.display())));
    }
    let mut pending = vec![(requested.to_path_buf(), None)];
    let mut seen = BTreeSet::new();
    while let Some((target, expected_soname)) = pending.pop() {
        if !seen.insert(target.clone()) { continue; }
        let source = target.canonicalize()?;
        let metadata = std::fs::symlink_metadata(&source)?;
        if !metadata.is_file() || metadata.uid() != 0 || metadata.mode() & 0o022 != 0 {
            return Err(SpmError::other("Untrusted host interpreter/provider"));
        }
        let elf = crate::integration::elf::inspect_elf(&source)?;
        if expected_soname.as_ref().is_some_and(|name| elf.soname.as_ref() != Some(name)) {
            return Err(SpmError::other("Host interpreter library SONAME mismatch"));
        }
        let digest = crate::util::hash::hash_bytes(&std::fs::read(&source)?);
        if !descriptor.runtime.host_bindings.iter().any(|b| b.target == target) {
            descriptor.runtime.host_bindings.push(HostBinding { target: target.clone(), source: source.clone(), digest: digest.clone() });
        }
        if let Some(loader) = &elf.interpreter { pending.push((loader.into(), None)); }
        for soname in &elf.needed {
            if let Some(provider) = descriptor.providers.iter().find(|p| &p.soname == soname) {
                crate::integration::elf::validate_compatibility(&elf, soname, &crate::integration::elf::inspect_elf(&provider.path)?)?;
                continue;
            }
            let path = crate::package::verify::HOST_LIBRARY_DIRS.iter().map(|dir| Path::new(dir).join(soname))
                .find(|path| path.is_file() && crate::integration::elf::inspect_elf(path).is_ok_and(|p| crate::integration::elf::validate_compatibility(&elf, soname, &p).is_ok()))
                .ok_or_else(|| SpmError::other(format!("No compatible host shell provider for {soname}")))?;
            let canonical = path.canonicalize()?;
            descriptor.providers.push(Provider { soname: soname.clone(), path: canonical.clone(), host: true, digest: crate::util::hash::hash_bytes(&std::fs::read(&canonical)?) });
            pending.push((path, Some(soname.clone())));
        }
    }
    Ok(())
}

/// Inspect files and declarations only. No unshare probe, application or script
/// is executed while preparing this evidence.
pub fn analyze(descriptor: &mut EnvironmentDescriptor) -> SpmResult<()> {
    let mut interpreters = BTreeSet::new();
    for object in &descriptor.objects {
        for entry in walkdir::WalkDir::new(&object.root).follow_links(false).min_depth(1) {
            let entry = entry?;
            if entry.file_type().is_symlink() {
                let target = std::fs::read_link(entry.path())?;
                if target.is_absolute() || !entry.path().exists() {
                    descriptor.runtime.managed_root = true;
                    descriptor.runtime.reasons.push(format!("Managed filesystem link: {} -> {}", entry.path().strip_prefix(&object.root).unwrap().display(), target.display()));
                }
            } else if entry.file_type().is_file() && entry.metadata()?.mode() & 0o111 != 0 {
                use std::io::Read;
                let mut header = [0u8; 4096];
                let count = std::fs::File::open(entry.path())?.read(&mut header)?;
                if header[..count].starts_with(b"#!") {
                    let line = header[2..count].split(|b| *b == b'\n').next().unwrap_or_default();
                    let line = std::str::from_utf8(line).map_err(|_| SpmError::other("Invalid application shebang"))?;
                    let interpreter = line.split_whitespace().next().ok_or_else(|| SpmError::other("Empty application shebang"))?;
                    if !Path::new(interpreter).is_absolute() || Path::new(interpreter).components().any(|c| matches!(c, std::path::Component::ParentDir)) {
                        return Err(SpmError::other("Unsafe application interpreter"));
                    }
                    interpreters.insert(PathBuf::from(interpreter));
                    descriptor.runtime.managed_root = true;
                }
                // A Chromium runtime component, not an application-name exception.
                if entry.file_name() == "chrome-sandbox" && header[..count].starts_with(b"\x7fELF") {
                    descriptor.runtime.user_namespaces = true;
                    descriptor.runtime.reasons.push(format!("Chromium sandbox component: {}; set-ID execution is not authorized", entry.path().display()));
                }
            }
        }
    }
    if descriptor.runtime.managed_root {
        for interpreter in interpreters {
            let provided = super::virtual_root::inspect(descriptor)?.file(&interpreter)?.is_some();
            if !provided { add_host_interpreter(descriptor, &interpreter)?; }
        }
        // Fill only missing OS runtime data, without importing an arbitrary host
        // /etc tree or shadowing package-owned configuration.
        for target in ["/etc/resolv.conf", "/etc/hosts", "/etc/nsswitch.conf", "/etc/passwd", "/etc/group", "/etc/localtime"] {
            if super::virtual_root::inspect(descriptor)?.file(Path::new(target))?.is_some() { continue; }
            let Ok(source) = Path::new(target).canonicalize() else { continue; };
            let metadata = std::fs::symlink_metadata(&source)?;
            if metadata.is_file() && metadata.uid() == 0 && metadata.mode() & 0o022 == 0 {
                descriptor.runtime.host_bindings.push(HostBinding { target: target.into(), digest: crate::util::hash::hash_bytes(&std::fs::read(&source)?), source });
            }
        }
        descriptor.mode = RuntimeMode::Compatibility;
        descriptor.runtime.reasons.push("Read-only managed filesystem; package files and absolute links resolve across the selected closure; library payloads remain shared".into());
        descriptor.runtime.reasons.push("Runtime permissions are separate: Normal retains network and the authenticated user's home/session; Restricted/Strict deny those mounts. Neither grants installation scripts host execution".into());
    }
    if descriptor.runtime.user_namespaces {
        descriptor.runtime.reasons.push("Chromium requires its own user-namespace sandbox at launch. The installation sandbox is not a runtime capability test; no --no-sandbox or SUID fallback is applied".into());
        if std::fs::read_to_string("/proc/sys/kernel/unprivileged_userns_clone").is_ok_and(|v| v.trim() == "0")
            || std::fs::read_to_string("/proc/sys/user/max_user_namespaces").is_ok_and(|v| v.trim() == "0") {
            descriptor.runtime.host_integration_required.push("Unprivileged user namespaces are disabled by host policy; an explicit host policy decision is required".into());
        }
        if std::fs::read_to_string("/proc/sys/kernel/apparmor_restrict_unprivileged_userns").is_ok_and(|v| v.trim() == "1") {
            descriptor.runtime.host_integration_required.push("AppArmor restricts unprivileged user namespaces; a separately reviewed runtime profile/policy is required. SPM will not load one automatically".into());
        }
    }
    descriptor.runtime.reasons.sort();
    descriptor.runtime.reasons.dedup();
    if !descriptor.runtime.host_integration_required.is_empty() {
        return Err(SpmError::other(format!("Unsupported runtime integration before activation: {}", descriptor.runtime.host_integration_required.join("; "))));
    }
    Ok(())
}

pub fn revalidate(descriptor: &EnvironmentDescriptor) -> SpmResult<()> {
    if descriptor.runtime.user_namespaces && (std::fs::read_to_string("/proc/sys/kernel/unprivileged_userns_clone").is_ok_and(|v| v.trim() == "0")
        || std::fs::read_to_string("/proc/sys/user/max_user_namespaces").is_ok_and(|v| v.trim() == "0")
        || std::fs::read_to_string("/proc/sys/kernel/apparmor_restrict_unprivileged_userns").is_ok_and(|v| v.trim() == "1")) {
        return Err(SpmError::RuntimeRequirement("Host user namespace/AppArmor policy requires a separate explicit integration decision".into()));
    }
    if descriptor.runtime.user_namespaces && descriptor.permissions != PermissionProfile::Normal {
        return Err(SpmError::other("The restrictive policy does not support Chromium's nested user-namespace sandbox; no escalation or sandbox-disable fallback is allowed"));
    }
    crate::package::capability::revalidate_evidence(&descriptor.runtime.dependency_evidence)?;
    for binding in &descriptor.runtime.host_bindings {
        let metadata = std::fs::symlink_metadata(&binding.source)?;
        if !metadata.is_file() || metadata.uid() != 0 || metadata.mode() & 0o022 != 0 || crate::util::hash::hash_bytes(&std::fs::read(&binding.source)?) != binding.digest {
            return Err(SpmError::other("Host runtime binding changed; prepare a new plan"));
        }
    }
    if !descriptor.runtime.host_integration_required.is_empty() { return Err(SpmError::other("Runtime host integration remains unsupported")); }
    Ok(())
}
