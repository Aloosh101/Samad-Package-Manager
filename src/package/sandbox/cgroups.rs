// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 astech team

#[cfg(target_os = "linux")]
mod imp {
    use std::fs;
    use std::path::PathBuf;

    const CGROUP_BASE: &str = "/sys/fs/cgroup";
    static NEXT_CGROUP: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

    #[derive(Debug, Clone)]
    pub struct CgroupLimits {
        pub memory_max: u64,
        pub cpu_quota: u32,
        pub cpu_period: u32,
        pub pids_max: u32,
        #[allow(dead_code)]
        path: PathBuf,
        restore_path: PathBuf,
        disable_swap: bool,
    }

    impl Default for CgroupLimits {
        fn default() -> Self {
            Self {
                memory_max: 512 * 1024 * 1024,
                cpu_quota: 50000,
                cpu_period: 100000,
                pids_max: 64,
                disable_swap: false,
                restore_path: {
                    let group = fs::read_to_string("/proc/self/cgroup")
                        .ok()
                        .and_then(|text| {
                            text.lines()
                                .find_map(|line| line.strip_prefix("0::").map(str::to_owned))
                        })
                        .unwrap_or_default();
                    let relative = group.trim_start_matches('/');
                    if relative.split('/').any(|part| part == "..") {
                        PathBuf::from("/nonexistent-spm-cgroup")
                    } else {
                        PathBuf::from(CGROUP_BASE).join(relative)
                    }
                },
                path: {
                    let group = fs::read_to_string("/proc/self/cgroup")
                        .ok()
                        .and_then(|text| {
                            text.lines()
                                .find_map(|line| line.strip_prefix("0::").map(str::to_owned))
                        })
                        .unwrap_or_default();
                    let relative = group.trim_start_matches('/');
                    let safe = !relative.split('/').any(|part| part == "..");
                    let base = if safe {
                        PathBuf::from(CGROUP_BASE).join(relative)
                    } else {
                        PathBuf::from("/nonexistent-spm-cgroup")
                    };
                    base.join(format!(
                        "spm-{}-{}",
                        std::process::id(),
                        NEXT_CGROUP.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
                    ))
                },
            }
        }
    }

    impl Drop for CgroupLimits {
        fn drop(&mut self) {
            // The supervising worker is itself enrolled. Move it back to the
            // delegated parent before removing an otherwise empty child group.
            let current = fs::read_to_string("/proc/self/cgroup")
                .ok()
                .and_then(|text| {
                    text.lines()
                        .find_map(|line| line.strip_prefix("0::").map(str::to_owned))
                });
            if current.as_ref().is_some_and(|group| {
                PathBuf::from(CGROUP_BASE).join(group.trim_start_matches('/')) == self.path
            }) {
                {
                    if let Err(error) = fs::write(
                        self.restore_path.join("cgroup.procs"),
                        format!("{}\n", std::process::id()),
                    ) {
                        tracing::debug!("Cgroup supervisor restoration deferred: {error}");
                    }
                }
            }
            if let Err(error) = fs::remove_dir(&self.path) {
                if error.kind() != std::io::ErrorKind::NotFound {
                    tracing::debug!("Cgroup cleanup deferred: {error}");
                }
            }
        }
    }

    impl CgroupLimits {
        /// systemd DelegateSubgroup keeps spmd in a leaf and delegates the empty
        /// service root for bounded sibling workers. Never modify parent controls.
        pub fn script_worker(
            limits: &crate::package::environment::ResourceLimits,
        ) -> crate::error::SpmResult<Self> {
            let mut configured = Self::configured(limits);
            let leaf = configured
                .path
                .parent()
                .ok_or_else(|| crate::error::SpmError::sandbox("Missing cgroup parent"))?;
            let delegated = leaf.parent().ok_or_else(|| {
                crate::error::SpmError::sandbox("Missing delegated service cgroup")
            })?;
            let required = ["cpu", "memory", "pids"];
            let available =
                fs::read_to_string(delegated.join("cgroup.controllers")).unwrap_or_default();
            if !delegated
                .file_name()
                .is_some_and(|name| name.to_string_lossy().ends_with(".service"))
                || !required
                    .iter()
                    .all(|wanted| available.split_whitespace().any(|name| name == *wanted))
                || !fs::read_to_string(delegated.join("cgroup.procs"))?
                    .trim()
                    .is_empty()
            {
                return Err(crate::error::SpmError::sandbox("Script compatibility requires delegated cpu/memory/pids controllers and a service worker subgroup; configure spmd Delegate=yes and DelegateSubgroup=daemon. No script executed."));
            }
            // Enable only this service's empty, delegated subtree. Never touch
            // system.slice or any unrelated/global controller configuration.
            fs::write(
                delegated.join("cgroup.subtree_control"),
                "+cpu +memory +pids\n",
            )?;
            let enabled = fs::read_to_string(delegated.join("cgroup.subtree_control"))?;
            if !required
                .iter()
                .all(|wanted| enabled.split_whitespace().any(|name| name == *wanted))
            {
                return Err(crate::error::SpmError::sandbox(
                    "Required script resource controllers did not enable",
                ));
            }
            configured.path = delegated.join(configured.path.file_name().unwrap());
            configured.disable_swap = true;
            Ok(configured)
        }

        pub fn configured(limits: &crate::package::environment::ResourceLimits) -> Self {
            let mut configured = Self::default();
            configured.memory_max = limits.memory_bytes;
            configured.cpu_quota = limits.cpu_quota;
            configured.cpu_period = limits.cpu_period;
            configured.pids_max = limits.tasks;
            configured
        }

        pub fn create(&self) -> crate::error::SpmResult<()> {
            use crate::error::SpmError;

            let path = &self.path;

            fs::create_dir(path).map_err(|e| {
                SpmError::sandbox(format!("Failed to create cgroup directory: {e}"))
            })?;

            fs::write(path.join("memory.max"), format!("{}\n", self.memory_max))
                .map_err(|e| SpmError::sandbox(format!("Failed to set memory.max: {e}")))?;

            if self.disable_swap {
                fs::write(path.join("memory.swap.max"), "0\n").map_err(|e| {
                    SpmError::sandbox(format!("Failed to disable worker swap: {e}"))
                })?;
            }

            fs::write(
                path.join("cpu.max"),
                format!("{} {}\n", self.cpu_quota, self.cpu_period),
            )
            .map_err(|e| SpmError::sandbox(format!("Failed to set cpu.max: {e}")))?;

            fs::write(path.join("pids.max"), format!("{}\n", self.pids_max))
                .map_err(|e| SpmError::sandbox(format!("Failed to set pids.max: {e}")))?;

            Ok(())
        }

        pub fn add_pid(&self, pid: u32) -> crate::error::SpmResult<()> {
            use crate::error::SpmError;

            let procs_path = self.path.join("cgroup.procs");

            fs::write(&procs_path, format!("{}\n", pid))
                .map_err(|e| SpmError::sandbox(format!("Failed to add PID {pid} to cgroup: {e}")))
        }
    }
}

#[cfg(not(target_os = "linux"))]
mod imp {
    #[derive(Debug, Clone)]
    pub struct CgroupLimits;

    impl Default for CgroupLimits {
        fn default() -> Self {
            Self
        }
    }

    impl CgroupLimits {
        pub fn create(&self) -> crate::error::SpmResult<()> {
            Err(crate::error::SpmError::sandbox(
                "cgroups not supported on this platform",
            ))
        }

        pub fn add_pid(&self, _pid: u32) -> crate::error::SpmResult<()> {
            Err(crate::error::SpmError::sandbox(
                "cgroups not supported on this platform",
            ))
        }
    }
}

pub use imp::CgroupLimits;
