// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 astech team

use std::fs;

use crate::config::paths;
use crate::error::{SpmError, SpmResult};

pub mod desktop;

pub fn list_sandboxes() -> SpmResult<()> {
    let sandbox_dir = paths::sandboxes_dir();
    let environments = crate::package::environment::environments_dir();
    let mut environment_count = 0;
    if environments.is_dir() {
        for entry in fs::read_dir(&environments)? {
            let entry = entry?;
            if entry.file_name().to_string_lossy().starts_with('.') {
                continue;
            }
            let current = entry.path().join("current.json");
            if current.is_file() {
                let descriptor = crate::package::environment::load_descriptor(&current)?;
                println!(
                    "  {} ({:?}, {:?}{})",
                    descriptor.application,
                    descriptor.mode,
                    descriptor.permissions,
                    if entry.path().join("activation.json").exists() {
                        ", repair required"
                    } else {
                        ""
                    }
                );
                environment_count += 1;
            }
        }
    }
    if !sandbox_dir.exists() {
        if environment_count == 0 {
            println!("No sandboxes found");
        }
        return Ok(());
    }

    let entries = fs::read_dir(&sandbox_dir)?;
    let mut count = environment_count;

    for entry in entries {
        let entry = entry?;
        if entry.file_type()?.is_dir() {
            let name = entry.file_name();
            let manifest_path = entry.path().join("manifest.sam");
            let level = if manifest_path.exists() {
                "symlink"
            } else {
                "basic"
            };
            println!("  {} ({})", name.to_string_lossy(), level);
            count += 1;
        }
    }

    if count == 0 {
        println!("No sandboxes found");
    } else {
        println!("\nTotal: {} sandbox(es)", count);
    }

    Ok(())
}

pub fn run_in_sandbox(package: &str, command: &[String]) -> SpmResult<()> {
    run_in_sandbox_scoped(package, command, None)
}

pub fn run_in_sandbox_scoped(package: &str, command: &[String], selected_scope: Option<crate::package::environment::scope::InstallScope>) -> SpmResult<()> {
    if package.is_empty()
        || package == "."
        || package == ".."
        || !package
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._+-".contains(&b))
    {
        return Err(SpmError::sandbox("Invalid sandbox package name"));
    }
    if unsafe { libc::geteuid() } == 0 || unsafe { libc::getuid() } == 0 {
        return Err(SpmError::sandbox(
            "Sandbox user commands must run from an unprivileged worker",
        ));
    }
    use crate::package::environment::scope::{InstallScope, ScopedApplication};
    let uid = unsafe { libc::getuid() };
    let scopes = match selected_scope {
        Some(scope) => vec![scope],
        None => vec![InstallScope::User { uid }, InstallScope::System],
    };
    for scope in scopes {
        let app = ScopedApplication::new(scope, package)?;
        let descriptor_path = crate::package::environment::scope::descriptor_path(&app)?;
        if descriptor_path.exists() {
            let descriptor = crate::package::environment::load_descriptor(&descriptor_path)?;
            let argv: Vec<std::ffi::OsString> = command.iter().map(Into::into).collect();
            let status = crate::package::environment::launch::exec_scoped_environment(&app, &descriptor, &argv)?;
            return if status.success() {
                Ok(())
            } else {
                Err(SpmError::command_failed(format!("Application exited with {status}")))
            };
        }
    }
    if selected_scope.is_some() {
        return Err(SpmError::sandbox(format!("Application '{package}' is not installed in the selected scope")));
    }
    let sandbox_path = paths::sandbox_dir(package);
    if !sandbox_path.is_dir() {
        return Err(SpmError::sandbox(format!(
            "Sandbox for '{package}' not found. Install with --sandbox first."
        )));
    }
    let requested = command.first().map(String::as_str).unwrap_or("/bin/sh");
    let mapped;
    let executable = if command.is_empty() {
        requested
    } else {
        let requested_path = std::path::Path::new(requested);
        let candidates: Vec<_> = if requested_path.is_absolute() {
            vec![sandbox_path.join(requested_path.strip_prefix("/").unwrap())]
        } else {
            ["usr/bin", "bin", "usr/sbin", "sbin"]
                .iter()
                .map(|dir| sandbox_path.join(dir).join(requested))
                .collect()
        };
        mapped = candidates
            .into_iter()
            .find(|path| path.is_file())
            .ok_or_else(|| {
                SpmError::sandbox(
                    "Executable is not present in the legacy sandbox; migrate its environment",
                )
            })?;
        if !mapped
            .canonicalize()?
            .starts_with(sandbox_path.canonicalize()?)
        {
            return Err(SpmError::sandbox(
                "Legacy executable escapes its sandbox payload",
            ));
        }
        mapped
            .to_str()
            .ok_or_else(|| SpmError::sandbox("Non-UTF8 executable path"))?
    };
    let args: Vec<&str> = command.iter().skip(1).map(String::as_str).collect();
    let bin = sandbox_path.join("usr/bin");
    let libraries = [sandbox_path.join("usr/lib"), sandbox_path.join("usr/lib64")];
    let builder =
        crate::package::sandbox::SandboxBuilder::new(crate::package::sandbox::SandboxLevel::Strict)
            .set_env("PATH".into(), format!("{}:/usr/bin:/bin", bin.display()))
            .set_env(
                "LD_LIBRARY_PATH".into(),
                std::env::join_paths(libraries)
                    .map_err(|e| SpmError::sandbox(e.to_string()))?
                    .to_string_lossy()
                    .into_owned(),
            );
    let output = builder.spawn(executable, &args)?.wait()?;
    if !output.status.success() {
        return Err(SpmError::command_failed(format!(
            "Sandbox command exited with {}",
            output.status
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_run_in_sandbox_not_found() {
        let result = run_in_sandbox("nonexistent-sandbox", &[]);
        assert!(result.is_err());
        let err = result.unwrap_err();
        let msg = format!("{}", err);
        assert!(msg.contains("not found") || msg.contains("unprivileged worker"));
    }

    #[test]
    fn test_list_sandboxes_default() {
        // Should not panic even if sandbox dir doesn't exist
        let result = list_sandboxes();
        assert!(result.is_ok());
    }
}
