// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 astech team
//! Versioned application environments: compatibility and permissions are independent.
pub mod advisories;
pub mod activation;
pub mod entrypoints;
pub mod install;
pub mod launch;
pub mod recommend;
pub mod references;
pub mod resolve;
pub mod foreign;
pub mod requirements;
pub mod virtual_root;
pub mod scope;

use crate::error::{SpmError, SpmResult};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum RuntimeMode {
    Direct,
    #[default]
    Compatibility,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum PermissionProfile {
    #[default]
    Normal,
    Restricted,
    Strict,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResourceLimits {
    pub memory_bytes: u64,
    pub cpu_quota: u32,
    pub cpu_period: u32,
    pub tasks: u32,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Provider {
    pub soname: String,
    pub path: PathBuf,
    pub digest: String,
    pub host: bool,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackageObject {
    pub format: crate::types::PackageFormat,
    pub name: String,
    pub version: String,
    pub repository: String,
    pub architecture: String,
    pub root: PathBuf,
    pub hash: String,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InterpreterBinding {
    pub executable: PathBuf,
    pub requested: PathBuf,
    pub canonical: PathBuf,
    pub digest: String,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnvironmentDescriptor {
    pub schema: u32,
    pub application: String,
    pub mode: RuntimeMode,
    pub permissions: PermissionProfile,
    pub limits: Option<ResourceLimits>,
    pub objects: Vec<PackageObject>,
    pub providers: Vec<Provider>,
    pub interpreters: Vec<InterpreterBinding>,
    pub warnings: Vec<String>,
    #[serde(default, skip_serializing_if = "requirements::RuntimeRequirements::is_empty")]
    pub runtime: requirements::RuntimeRequirements,
}
impl EnvironmentDescriptor {
    pub fn validate(&self) -> SpmResult<()> {
        if self.schema != 1 {
            return Err(SpmError::other(
                "Unsupported environment schema; explicit migration required",
            ));
        }
        crate::package::fetch::validate_package_name(&self.application)?;
        if self.objects.is_empty() {
            return Err(SpmError::other("Environment has no package objects"));
        }
        if self.runtime.foreign_runtime && (!self.runtime.managed_root || self.mode != RuntimeMode::Compatibility || self.providers.iter().any(|p| p.host)) {
            return Err(SpmError::other("Foreign runtime requires a complete private provider set and a managed compatibility root"));
        }
        for object in &self.objects {
            if !object.root.is_absolute()
                || object.hash.len() != 64
                || !object.hash.bytes().all(|b| b.is_ascii_hexdigit())
            {
                return Err(SpmError::other("Invalid immutable environment object"));
            }
        }
        for interpreter in &self.interpreters {
            if !interpreter.executable.is_absolute()
                || !interpreter.requested.is_absolute()
                || !interpreter.canonical.is_absolute()
                || interpreter.digest.len() != 64
            {
                return Err(SpmError::other("Invalid interpreter binding"));
            }
        }
        for provider in &self.providers {
            if provider.soname.is_empty()
                || Path::new(&provider.soname).components().count() != 1
                || provider.soname.contains('/')
                || !provider.path.is_absolute()
                || (provider.digest.len() != 64
                    || !provider.digest.bytes().all(|b| b.is_ascii_hexdigit()))
            {
                return Err(SpmError::other("Invalid environment provider"));
            }
        }
        for binding in &self.runtime.host_bindings {
            if !binding.target.is_absolute() || !binding.source.is_absolute() || binding.target.components().any(|c| matches!(c, std::path::Component::ParentDir))
                || binding.digest.len() != 64 || !binding.digest.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(SpmError::other("Invalid runtime host binding"));
            }
        }
        if let Some(limits) = &self.limits {
            if limits.memory_bytes == 0
                || limits.cpu_period == 0
                || limits.cpu_quota == 0
                || limits.tasks == 0
            {
                return Err(SpmError::other("Resource limits must be positive"));
            }
        }
        Ok(())
    }
}
pub fn environments_dir() -> PathBuf {
    crate::config::paths::db_base().join("environments")
}
pub fn load_descriptor(path: &Path) -> SpmResult<EnvironmentDescriptor> {
    use std::os::unix::fs::MetadataExt;
    let meta = std::fs::symlink_metadata(path)?;
    if !meta.is_file()
        || meta.mode() & 0o022 != 0
        || (meta.uid() != 0 && meta.uid() != unsafe { libc::getuid() })
        || meta.len() > 4 * 1024 * 1024
    {
        return Err(SpmError::other("Untrusted environment descriptor"));
    }
    let descriptor: EnvironmentDescriptor = serde_json::from_slice(&std::fs::read(path)?)?;
    descriptor.validate()?;
    Ok(descriptor)
}

pub fn parse_resource_limits(input: &str) -> SpmResult<ResourceLimits> {
    let values: Vec<u64> = input
        .split(',')
        .map(|value| {
            value
                .parse::<u64>()
                .map_err(|_| SpmError::other("Expected MEMORY_MIB,CPU_PERCENT,TASKS"))
        })
        .collect::<SpmResult<_>>()?;
    if values.len() != 3 || values.contains(&0) {
        return Err(SpmError::other(
            "Expected three positive resource limits: MEMORY_MIB,CPU_PERCENT,TASKS",
        ));
    }
    Ok(ResourceLimits {
        memory_bytes: values[0]
            .checked_mul(1048576)
            .ok_or_else(|| SpmError::other("Memory limit overflow"))?,
        cpu_quota: u32::try_from(
            values[1]
                .checked_mul(1000)
                .ok_or_else(|| SpmError::other("CPU limit overflow"))?,
        )
        .map_err(|_| SpmError::other("CPU limit overflow"))?,
        cpu_period: 100000,
        tasks: u32::try_from(values[2]).map_err(|_| SpmError::other("Task limit overflow"))?,
    })
}

#[cfg(test)]
mod tests;
