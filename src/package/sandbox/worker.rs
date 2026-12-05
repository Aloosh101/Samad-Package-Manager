// SPDX-License-Identifier: GPL-3.0-or-later
use super::{SandboxBuilder, SandboxLevel};
use crate::error::{SpmError, SpmResult};
use std::os::unix::process::CommandExt;

#[derive(serde::Serialize, serde::Deserialize)]
pub struct WorkerRequest {
    pub builder: SandboxBuilder,
    pub command: String,
    pub args: Vec<String>,
}

/// Dedicated single-threaded worker: no Command pre_exec error pipe survives fork.
pub fn run(request: WorkerRequest) -> SpmResult<i32> {
    if unsafe { libc::getuid() } == 0 || unsafe { libc::geteuid() } == 0 {
        return Err(SpmError::sandbox("Sandbox worker refuses root commands"));
    }
    #[cfg(not(target_os = "linux"))]
    return Err(SpmError::sandbox("Sandbox isolation requires Linux"));
    #[cfg(target_os = "linux")]
    {
        let strict = request.builder.level >= SandboxLevel::Strict;
        let managed = request.builder.virtual_environment.is_some();
        let isolated = managed || request.builder.level >= SandboxLevel::Standard;
        if let Some(descriptor) = &request.builder.virtual_environment {
            crate::package::environment::launch::revalidate(descriptor)?;
            if strict && descriptor.runtime.user_namespaces {
                return Err(SpmError::sandbox("Nested Chromium user namespaces are unsupported by the selected strict seccomp policy; no sandbox will be disabled"));
            }
        }
        let root_directory = if managed { Some(tempfile::Builder::new().prefix("spm-runtime-root-").tempdir()?) } else { None };
        if !isolated && !request.builder.mounts.is_empty() {
            return Err(SpmError::sandbox("Mounts require a mount namespace"));
        }
        if request
            .builder
            .mounts
            .iter()
            .any(|mount| mount.fstype.is_some())
        {
            return Err(SpmError::sandbox("Only bind mounts are supported"));
        }
        let limits =
            if request.builder.level == SandboxLevel::Full || request.builder.limits.is_some() {
                let limits = request
                    .builder
                    .limits
                    .as_ref()
                    .map(super::cgroups::CgroupLimits::configured)
                    .unwrap_or_default();
                limits.create()?;
                limits.add_pid(std::process::id())?;
                Some(limits)
            } else {
                None
            };
        if isolated {
            let data =
                super::namespaces::PreExecData::build(&request.builder.mounts, true, true, strict)?
                    .with_pid(strict || managed);
            // This is a dedicated single-threaded executable, before user code.
            unsafe {
                super::namespaces::configure_namespaces(&data)?;
            }
        }
        let mounted_root = match (&request.builder.virtual_environment, root_directory) {
            (Some(descriptor), Some(directory)) => Some(crate::package::environment::virtual_root::mount_private(descriptor, directory)?),
            _ => None,
        };
        if strict || managed || limits.is_some() {
            let pid = unsafe { libc::fork() };
            if pid < 0 {
                return Err(std::io::Error::last_os_error().into());
            }
            if pid > 0 {
                let mut status = 0;
                loop {
                    if unsafe { libc::waitpid(pid, &mut status, 0) } >= 0 {
                        break;
                    }
                    let error = std::io::Error::last_os_error();
                    if error.kind() != std::io::ErrorKind::Interrupted {
                        return Err(error.into());
                    }
                }
                drop(limits);
                return Ok(if libc::WIFEXITED(status) {
                    libc::WEXITSTATUS(status)
                } else {
                    128 + libc::WTERMSIG(status)
                });
            }
        }
        if let Some(root) = &mounted_root {
            root.enter()?;
            crate::package::environment::virtual_root::mount_process_view()?;
        }
        if strict && !managed {
            // Namespace PID 1 receives its own proc view and private writable temp.
            for (source, target, kind) in
                [(c"proc", c"/proc", c"proc"), (c"tmpfs", c"/tmp", c"tmpfs")]
            {
                if unsafe {
                    libc::mount(
                        source.as_ptr(),
                        target.as_ptr(),
                        kind.as_ptr(),
                        (libc::MS_NOSUID | libc::MS_NODEV) as _,
                        std::ptr::null(),
                    )
                } != 0
                {
                    return Err(std::io::Error::last_os_error().into());
                }
            }
        }
        unsafe {
            super::namespaces::harden_process_with_defaults(
                !request.builder.application_environment,
            )?;
        }
        if strict {
            let mut rules = super::landlock::LandlockRules::default();
            if managed {
                rules = rules.allow_read(std::path::Path::new("/")).allow_exec(std::path::Path::new("/"));
            } else if let Some(paths) = &request.builder.read_paths {
                for path in paths {
                    rules = rules.allow_read(path).allow_exec(path);
                }
                rules = rules.allow_read(std::path::Path::new("/tmp"));
            } else {
                // Preserve legacy Strict behavior until explicit migration.
                rules = rules
                    .allow_read(std::path::Path::new("/"))
                    .allow_exec(std::path::Path::new("/"));
            }
            rules.allow_write(std::path::Path::new("/tmp")).apply()?;
            super::seccomp::SeccompProfile::default_allowlist().apply()?;
        }
        let mut command = std::process::Command::new(request.command);
        command
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .envs(request.builder.env)
            .args(request.args);
        Err(command.exec().into())
    }
}
