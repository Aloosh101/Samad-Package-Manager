// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 astech team

use std::ffi::CString;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use crate::error::{SpmError, SpmResult};

#[derive(Debug, Clone, Copy)]
pub enum ServiceOperation {
    Start,
    Stop,
    Restart,
    Enable,
    Disable,
    Reload,
}
impl ServiceOperation {
    fn method(self) -> &'static str {
        match self {
            Self::Start => "StartUnit",
            Self::Stop => "StopUnit",
            Self::Restart => "RestartUnit",
            Self::Enable => "EnableUnitFiles",
            Self::Disable => "DisableUnitFiles",
            Self::Reload => "Reload",
        }
    }
}
pub(crate) fn validate_unit(unit: &str) -> SpmResult<()> {
    if unit.is_empty()
        || unit.len() > 255
        || unit.starts_with('.')
        || !unit.contains('.')
        || !unit
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-.@:".contains(&b))
    {
        return Err(SpmError::invalid_format("Invalid systemd unit name"));
    }
    Ok(())
}
/// Run D-Bus work on a private runtime, safe from synchronous hooks and Tokio workers.
pub fn service_operation(operation: ServiceOperation, unit: &str) -> SpmResult<()> {
    if !matches!(operation, ServiceOperation::Reload) {
        validate_unit(unit)?;
    }
    let unit = unit.to_owned();
    std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        runtime.block_on(async {
            tokio::time::timeout(
                std::time::Duration::from_secs(30),
                service_request(operation, &unit),
            )
            .await
            .map_err(|_| {
                SpmError::other("systemd D-Bus operation timed out; inspect service state")
            })?
        })
    })
    .join()
    .map_err(|_| SpmError::other("systemd D-Bus worker panicked"))?
}
async fn service_request(operation: ServiceOperation, unit: &str) -> SpmResult<()> {
    let connection = zbus::Connection::system()
        .await
        .map_err(|e| SpmError::other(e.to_string()))?;
    service_request_on(&connection, operation, unit).await
}
async fn service_request_on(
    connection: &zbus::Connection,
    operation: ServiceOperation,
    unit: &str,
) -> SpmResult<()> {
    use futures::StreamExt;
    let result: Result<(), zbus::Error> = async {
        let manager = zbus::Proxy::new(
            connection,
            "org.freedesktop.systemd1",
            "/org/freedesktop/systemd1",
            "org.freedesktop.systemd1.Manager",
        )
        .await?;
        match operation {
            ServiceOperation::Reload => manager.call::<_, _, ()>("Reload", &()).await?,
            ServiceOperation::Enable | ServiceOperation::Disable => {
                let units = vec![unit];
                let _: (bool, Vec<(String, String, String)>) =
                    if matches!(operation, ServiceOperation::Enable) {
                        manager
                            .call(operation.method(), &(units, false, false))
                            .await?
                    } else {
                        let changes: Vec<(String, String, String)> =
                            manager.call(operation.method(), &(units, false)).await?;
                        (false, changes)
                    };
                manager.call::<_, _, ()>("Reload", &()).await?;
            }
            ServiceOperation::Start | ServiceOperation::Stop | ServiceOperation::Restart => {
                manager.call::<_, _, ()>("Subscribe", &()).await?;
                let mut completed = manager.receive_signal("JobRemoved").await?;
                let job: zbus::zvariant::OwnedObjectPath =
                    manager.call(operation.method(), &(unit, "replace")).await?;
                while let Some(signal) = completed.next().await {
                    let (_, path, _, status): (
                        u32,
                        zbus::zvariant::OwnedObjectPath,
                        String,
                        String,
                    ) = signal.body().deserialize()?;
                    if path == job {
                        if status == "done" {
                            return Ok(());
                        }
                        return Err(zbus::Error::Failure(format!(
                            "systemd job for {unit}: {status}"
                        )));
                    }
                }
                return Err(zbus::Error::Failure("systemd job observation lost".into()));
            }
        }
        Ok(())
    }
    .await;
    result.map_err(|e| SpmError::other(format!("systemd D-Bus {}: {e}", operation.method())))
}
pub fn daemon_reload() -> SpmResult<()> {
    service_operation(ServiceOperation::Reload, "")
}

fn read_etc_passwd() -> SpmResult<String> {
    Ok(fs::read_to_string("/etc/passwd").unwrap_or_default())
}

fn read_etc_group() -> SpmResult<String> {
    Ok(fs::read_to_string("/etc/group").unwrap_or_default())
}

fn next_gid() -> SpmResult<u32> {
    let group = read_etc_group()?;
    let max_gid = group
        .lines()
        .filter_map(|line| line.split(':').nth(2))
        .filter_map(|gid_str| gid_str.parse::<u32>().ok())
        .max()
        .unwrap_or(999);
    Ok(max_gid + 1)
}

fn next_uid() -> SpmResult<u32> {
    let passwd = read_etc_passwd()?;
    let max_uid = passwd
        .lines()
        .filter_map(|line| line.split(':').nth(2))
        .filter_map(|uid_str| uid_str.parse::<u32>().ok())
        .max()
        .unwrap_or(999);
    Ok(max_uid + 1)
}

pub fn create_sysuser(
    username: &str,
    uid: Option<u32>,
    gid: Option<u32>,
    _groups: &[String],
) -> SpmResult<()> {
    let passwd = read_etc_passwd()?;
    if passwd
        .lines()
        .any(|line| line.split(':').next() == Some(username))
    {
        tracing::debug!("User '{}' already exists, skipping", username);
        return Ok(());
    }

    let group_content = read_etc_group()?;
    let gid = gid.unwrap_or_else(|| next_gid().unwrap_or(1000));
    let uid = uid.unwrap_or_else(|| next_uid().unwrap_or(1000));

    if !group_content
        .lines()
        .any(|line| line.split(':').next() == Some(username))
    {
        let group_line = format!("{}:x:{}:\n", username, gid);
        fs::write(
            "/etc/group",
            format!("{}{}", group_content.trim_end(), group_line),
        )
        .map_err(|e| SpmError::other(format!("Failed to write /etc/group: {e}")))?;
    }

    let passwd_line = format!("{}:x:{}:{}::/:/sbin/nologin\n", username, uid, gid);
    fs::write(
        "/etc/passwd",
        format!("{}{}", passwd.trim_end(), passwd_line),
    )
    .map_err(|e| SpmError::other(format!("Failed to write /etc/passwd: {e}")))?;

    Ok(())
}

pub fn create_tmpfile(path: &Path, mode: u32, owner: &str) -> SpmResult<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }

    let file = fs::File::create(path).map_err(|e| {
        SpmError::other(format!("Failed to create tmpfile {}: {e}", path.display()))
    })?;
    file.set_permissions(fs::Permissions::from_mode(mode))
        .map_err(|e| {
            SpmError::other(format!(
                "Failed to set permissions on {}: {e}",
                path.display()
            ))
        })?;
    drop(file);

    let (uid_val, gid_val) = if let Some((user, group)) = owner.split_once(':') {
        let u = lookup_user(user)?;
        let g = if !group.is_empty() {
            lookup_group(group)?
        } else {
            lookup_user_group(user)?
        };
        (u, g)
    } else {
        let u = lookup_user(owner)?;
        let g = lookup_user_group(owner)?;
        (u, g)
    };

    // Open with O_NOFOLLOW to prevent symlink attacks, then fchown
    let cpath = CString::new(path.to_string_lossy().as_ref())
        .map_err(|e| SpmError::other(format!("Invalid path: {e}")))?;
    let fd = unsafe {
        libc::open(
            cpath.as_ptr(),
            libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW,
        )
    };
    if fd < 0 {
        return Err(SpmError::other(format!(
            "Failed to open {} for ownership change: {}",
            path.display(),
            std::io::Error::last_os_error()
        )));
    }
    let rc = unsafe { libc::fchown(fd, uid_val, gid_val) };
    unsafe { libc::close(fd) };
    if rc != 0 {
        return Err(SpmError::other(format!(
            "Failed to change ownership of {}: {}",
            path.display(),
            std::io::Error::last_os_error()
        )));
    }

    Ok(())
}

fn lookup_user(user: &str) -> SpmResult<u32> {
    let passwd = read_etc_passwd()?;
    for line in passwd.lines() {
        let parts: Vec<&str> = line.split(':').collect();
        if parts.len() >= 3 && parts[0] == user {
            return parts[2]
                .parse::<u32>()
                .map_err(|e| SpmError::other(format!("Invalid UID for {user}: {e}")));
        }
    }
    Err(SpmError::other(format!("User '{user}' not found")))
}

fn lookup_group(group: &str) -> SpmResult<u32> {
    let group_content = read_etc_group()?;
    for line in group_content.lines() {
        let parts: Vec<&str> = line.split(':').collect();
        if parts.len() >= 3 && parts[0] == group {
            return parts[2]
                .parse::<u32>()
                .map_err(|e| SpmError::other(format!("Invalid GID for {group}: {e}")));
        }
    }
    Err(SpmError::other(format!("Group '{group}' not found")))
}

fn lookup_user_group(user: &str) -> SpmResult<u32> {
    let passwd = read_etc_passwd()?;
    for line in passwd.lines() {
        let parts: Vec<&str> = line.split(':').collect();
        if parts.len() >= 4 && parts[0] == user {
            return parts[3]
                .parse::<u32>()
                .map_err(|e| SpmError::other(format!("Invalid GID for {user}: {e}")));
        }
    }
    Err(SpmError::other(format!("User '{user}' not found")))
}

#[cfg(test)]
mod native_service_tests {
    #[test]
    fn service_operations_have_distinct_native_requests() {
        assert_eq!(super::ServiceOperation::Start.method(), "StartUnit");
        assert_eq!(super::ServiceOperation::Stop.method(), "StopUnit");
        assert_eq!(super::ServiceOperation::Enable.method(), "EnableUnitFiles");
        assert_eq!(
            super::ServiceOperation::Disable.method(),
            "DisableUnitFiles"
        );
        assert!(super::validate_unit("x.service\nBad").is_err());
        assert!(super::validate_unit("../evil.service").is_err());
        assert!(super::validate_unit("spmd.service").is_ok());
    }
}

#[cfg(test)]
#[path = "system_bus_tests.rs"]
mod bus_tests;
