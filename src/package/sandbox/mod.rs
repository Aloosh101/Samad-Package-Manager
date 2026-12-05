// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 astech team

pub mod cgroups;
pub mod landlock;
pub mod launcher;
pub mod namespaces;
pub mod seccomp;
pub mod worker;

use std::collections::HashMap;
use std::path::PathBuf;
use std::process::Command;

use crate::error::{SpmError, SpmResult};

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize,
)]
pub enum SandboxLevel {
    None,
    Standard,
    Strict,
    Full,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct MountSpec {
    pub source: PathBuf,
    pub target: PathBuf,
    pub fstype: Option<String>,
    pub readonly: bool,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct SandboxBuilder {
    level: SandboxLevel,
    mounts: Vec<MountSpec>,
    env: HashMap<String, String>,
    #[serde(default)]
    limits: Option<crate::package::environment::ResourceLimits>,
    #[serde(default)]
    read_paths: Option<Vec<PathBuf>>,
    #[serde(default)]
    application_environment: bool,
    #[serde(default)]
    virtual_environment: Option<crate::package::environment::EnvironmentDescriptor>,
}

impl SandboxBuilder {
    pub fn new(level: SandboxLevel) -> Self {
        Self {
            level,
            mounts: Vec::new(),
            env: HashMap::new(),
            limits: None,
            read_paths: None,
            application_environment: false,
            virtual_environment: None,
        }
    }

    pub fn application_environment(mut self) -> Self {
        self.application_environment = true;
        self
    }

    pub fn virtual_environment(mut self, descriptor: crate::package::environment::EnvironmentDescriptor) -> Self {
        self.virtual_environment = Some(descriptor);
        self.application_environment = true;
        self
    }

    pub fn read_access(mut self, paths: Vec<PathBuf>) -> Self {
        self.read_paths = Some(paths);
        self
    }

    pub fn resource_limits(mut self, limits: crate::package::environment::ResourceLimits) -> Self {
        self.limits = Some(limits);
        self
    }

    pub fn add_mount(mut self, spec: MountSpec) -> Self {
        self.mounts.push(spec);
        self
    }

    pub fn set_env(mut self, key: String, value: String) -> Self {
        self.env.insert(key, value);
        self
    }

    pub fn spawn(self, cmd: &str, args: &[&str]) -> SpmResult<launcher::SandboxProcess> {
        if unsafe { libc::geteuid() } == 0 || unsafe { libc::getuid() } == 0 {
            return Err(SpmError::sandbox(
                "Sandbox commands require an unprivileged worker",
            ));
        }
        self.spawn_worker(cmd, args, None)
    }

    /// Root daemon may launch only a peer-authenticated non-root identity.
    pub fn spawn_as_user(
        self,
        cmd: &str,
        args: &[&str],
        uid: u32,
        gid: u32,
    ) -> SpmResult<launcher::SandboxProcess> {
        if uid == 0 || unsafe { libc::geteuid() } != 0 {
            return Err(SpmError::sandbox(
                "Worker identity must be non-root and assigned by the privileged broker",
            ));
        }
        self.spawn_worker(cmd, args, Some((uid, gid)))
    }

    fn spawn_worker(
        self,
        cmd: &str,
        args: &[&str],
        identity: Option<(u32, u32)>,
    ) -> SpmResult<launcher::SandboxProcess> {
        let helper = std::env::current_exe()?.with_file_name("spm-sandbox-worker");
        use std::os::unix::fs::MetadataExt;
        let metadata = std::fs::symlink_metadata(&helper)
            .map_err(|e| SpmError::sandbox(format!("Trusted sandbox worker unavailable: {e}")))?;
        if !metadata.is_file() || metadata.uid() != 0 || metadata.mode() & 0o022 != 0 {
            return Err(SpmError::sandbox(
                "Sandbox worker must be a root-owned non-writable regular file",
            ));
        }
        for ancestor in helper
            .parent()
            .into_iter()
            .flat_map(|parent| parent.ancestors())
        {
            let metadata = std::fs::symlink_metadata(ancestor)?;
            if !metadata.is_dir() || metadata.uid() != 0 || metadata.mode() & 0o022 != 0 {
                return Err(SpmError::sandbox(
                    "Sandbox worker ancestry must be owned and writable only by root",
                ));
            }
        }
        if self.application_environment {
            let protocol = Command::new(&helper)
                .env_clear()
                .arg("--protocol-version")
                .output()?;
            let expected = if self.virtual_environment.is_some() { b"spm-sandbox-worker environment-v2\n".as_slice() } else { b"spm-sandbox-worker environment-v1\n".as_slice() };
            if !protocol.status.success()
                || (protocol.stdout != expected && !(self.virtual_environment.is_none() && protocol.stdout == b"spm-sandbox-worker environment-v2\n"))
            {
                return Err(SpmError::sandbox("Sandbox worker does not support application environments; update all SPM binaries together"));
            }
        }
        let request = worker::WorkerRequest {
            builder: self,
            command: cmd.to_owned(),
            args: args.iter().map(|s| (*s).to_owned()).collect(),
        };
        let mut child = Command::new(helper);
        child.env_clear().arg(serde_json::to_string(&request)?);
        if let Some((uid, gid)) = identity {
            use std::os::unix::process::CommandExt;
            // All data is prepared before fork; only credential syscalls occur here.
            unsafe {
                child.pre_exec(move || {
                    if libc::setgroups(0, std::ptr::null()) != 0
                        || libc::setgid(gid) != 0
                        || libc::setuid(uid) != 0
                    {
                        return Err(std::io::Error::last_os_error());
                    }
                    Ok(())
                });
            }
        }
        let child = child.spawn()?;
        Ok(launcher::SandboxProcess { child })
    }
}

/// This is a launch-time capability check in an ordinary user's real context,
/// never an installation-script emulation or an auto-escalation decision.
pub fn probe_runtime_user_namespaces() -> SpmResult<()> {
    use std::os::unix::fs::MetadataExt;
    if unsafe { libc::getuid() } == 0 || unsafe { libc::geteuid() } == 0 { return Err(SpmError::sandbox("Runtime namespace checks require an ordinary user")); }
    let helper = std::env::current_exe()?.with_file_name("spm-sandbox-worker");
    for path in helper.ancestors() {
        let metadata = std::fs::symlink_metadata(path)?;
        if metadata.uid() != 0 || metadata.mode() & 0o022 != 0 || (path == helper && !metadata.is_file()) || (path != helper && !metadata.is_dir()) {
            return Err(SpmError::sandbox("Untrusted runtime capability worker"));
        }
    }
    let output = Command::new(helper).env_clear().arg("--probe-userns").output()?;
    if !output.status.success() || output.stdout != b"user-namespace-created\n" {
        return Err(SpmError::sandbox(format!("Runtime user-namespace creation failed; inspect host/AppArmor policy or request a separate reviewed adapter. No SUID or --no-sandbox fallback: {}", String::from_utf8_lossy(&output.stderr).trim())));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn worker_request_preserves_exact_level_and_arguments() {
        let request = worker::WorkerRequest {
            builder: SandboxBuilder::new(SandboxLevel::Full),
            command: "program".into(),
            args: vec!["space value".into()],
        };
        let decoded: worker::WorkerRequest =
            serde_json::from_str(&serde_json::to_string(&request).unwrap()).unwrap();
        assert_eq!(decoded.builder.level, SandboxLevel::Full);
        assert_eq!(decoded.args, ["space value"]);
    }
    #[test]
    fn privileged_worker_api_rejects_root_identity_without_execution() {
        assert!(SandboxBuilder::new(SandboxLevel::Full)
            .spawn_as_user("/bin/true", &[], 0, 0)
            .is_err());
    }
}
