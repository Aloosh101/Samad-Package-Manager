// SPDX-License-Identifier: GPL-3.0-or-later
use super::*;
use std::ffi::OsString;
use std::process::{Command, ExitStatus};

pub fn revalidate(descriptor: &EnvironmentDescriptor) -> SpmResult<()> {
    descriptor.validate()?;
    super::requirements::revalidate(descriptor)?;
    for object in &descriptor.objects {
        if crate::util::hash::hash_dir(&object.root)? != object.hash {
            return Err(SpmError::other(format!(
                "Environment object changed: {}; repair before launch",
                object.name
            )));
        }
    }
    for interpreter in &descriptor.interpreters {
        let metadata = crate::integration::elf::inspect_elf(&interpreter.executable)?;
        if metadata.interpreter.as_deref().map(Path::new) != Some(interpreter.requested.as_path())
            || (!descriptor.runtime.foreign_runtime && interpreter.requested.canonicalize()? != interpreter.canonical)
            || crate::util::hash::hash_bytes(&std::fs::read(&interpreter.canonical)?)
                != interpreter.digest
        {
            return Err(SpmError::other(
                "ELF interpreter binding changed; replan before launch",
            ));
        }
    }
    for provider in &descriptor.providers {
        if crate::util::hash::hash_bytes(&std::fs::read(&provider.path)?) != provider.digest {
            return Err(SpmError::other(format!(
                "Library changed: {}; replan the environment before launch",
                provider.soname
            )));
        }
    }
    if descriptor.runtime.foreign_runtime { super::foreign::validate(descriptor)?; }
    Ok(())
}
fn executable(descriptor: &EnvironmentDescriptor, value: &std::ffi::OsStr) -> SpmResult<PathBuf> {
    let command = Path::new(value);
    if command
        .components()
        .any(|part| matches!(part, std::path::Component::ParentDir))
    {
        return Err(SpmError::other("Unsafe executable path"));
    }
    if descriptor.runtime.managed_root {
        let tree = super::virtual_root::build(descriptor)?;
        let candidates = if command.is_absolute() { vec![command.to_path_buf()] }
            else if command.components().count() == 1 { ["/usr/bin", "/bin", "/usr/local/bin", "/usr/sbin", "/sbin"].iter().map(|dir| Path::new(dir).join(command)).collect() }
            else { return Err(SpmError::other("Use an absolute managed executable or an executable name")); };
        for path in candidates {
            if let Some((_, mode)) = tree.file(&path)? {
                if mode & 0o005 == 0o005 { return Ok(Path::new("/").join(tree.resolve(&path)?)); }
            }
        }
        return Err(SpmError::other(format!("No readable/executable managed command {}", command.display())));
    }
    for object in &descriptor.objects {
        let candidates = if command.is_absolute() {
            vec![object.root.join(command.strip_prefix("/").unwrap())]
        } else if command.components().count() == 1 {
            ["usr/bin", "bin", "usr/local/bin", "usr/sbin", "sbin"]
                .iter()
                .map(|dir| object.root.join(dir).join(command))
                .collect()
        } else {
            return Err(SpmError::other(
                "Use an absolute packaged executable or an executable name",
            ));
        };
        for path in candidates {
            if path.is_file() {
                let canonical = path.canonicalize()?;
                if descriptor
                    .objects
                    .iter()
                    .any(|o| canonical.starts_with(&o.root))
                {
                    return Ok(canonical);
                }
            }
        }
    }
    Err(SpmError::other(format!(
        "Executable {} is not in the selected environment",
        command.display()
    )))
}
pub fn launch_environment(
    descriptor: &EnvironmentDescriptor,
    argv: &[OsString],
) -> SpmResult<ExitStatus> {
    let app = super::scope::ScopedApplication::new(super::scope::InstallScope::System, &descriptor.application)?;
    launch_scoped_environment(&app, descriptor, argv)
}

pub fn launch_scoped_environment(
    app: &super::scope::ScopedApplication,
    descriptor: &EnvironmentDescriptor,
    argv: &[OsString],
) -> SpmResult<ExitStatus> {
    launch_scoped_inner(app, descriptor, argv, false)
}

/// CLI launch replaces the supervisor when no namespace worker is necessary,
/// preserving the real invoking shell as the application's parent.
pub fn exec_scoped_environment(app: &super::scope::ScopedApplication, descriptor: &EnvironmentDescriptor, argv: &[OsString]) -> SpmResult<ExitStatus> {
    launch_scoped_inner(app, descriptor, argv, true)
}

fn launch_scoped_inner(app: &super::scope::ScopedApplication, descriptor: &EnvironmentDescriptor, argv: &[OsString], replace: bool) -> SpmResult<ExitStatus> {
    if app.application != descriptor.application {
        return Err(SpmError::other("Environment belongs to another application"));
    }
    if let super::scope::InstallScope::User { uid } = app.scope {
        if uid != unsafe { libc::getuid() } || uid != unsafe { libc::geteuid() } {
            return Err(SpmError::other("User environment belongs to another user"));
        }
    }
    if unsafe { libc::getuid() } == 0 || unsafe { libc::geteuid() } == 0 {
        return Err(SpmError::other("Applications must run as an ordinary user"));
    }
    if super::scope::descriptor_path(app)?
        .with_file_name("activation.json")
        .exists()
    {
        return Err(SpmError::other(format!(
            "Application activation is incomplete; run sudo spm sandbox repair {}",
            descriptor.application
        )));
    }
    revalidate(descriptor)?;
    let first = argv
        .first()
        .ok_or_else(|| SpmError::other("Specify an application executable"))?;
    let mut index = 0;
    let mut assignments = Vec::new();
    if ["env", "/usr/bin/env", "/bin/env"]
        .iter()
        .any(|value| first == value)
    {
        index = 1;
        while let Some(argument) = argv.get(index).and_then(|argument| argument.to_str()) {
            let Some((key, value)) = argument.split_once('=') else {
                break;
            };
            if key.is_empty()
                || !key
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
                || key.as_bytes()[0].is_ascii_digit()
                || key.starts_with("LD_")
                || key == "PATH"
            {
                return Err(SpmError::other(
                    "Desktop environment assignment requires an explicit compatibility recipe",
                ));
            }
            assignments.push((key.to_owned(), value.to_owned()));
            index += 1;
        }
    }
    let entry = argv
        .get(index)
        .ok_or_else(|| SpmError::other("Desktop env launcher lacks an application executable"))?;
    if descriptor.runtime.user_namespaces {
        if descriptor.permissions != PermissionProfile::Normal { return Err(SpmError::other("The selected runtime policy blocks Chromium's own user-namespace sandbox")); }
        crate::package::sandbox::probe_runtime_user_namespaces()?;
    }
    let binary = executable(descriptor, entry)?;
    let mut data = session_paths(
        descriptor,
        "usr/share",
        "XDG_DATA_DIRS",
        "/usr/local/share:/usr/share",
    )?;
    let mut config = session_paths(descriptor, "etc/xdg", "XDG_CONFIG_DIRS", "/etc/xdg")?;
    let mut libraries = super::scope::library_view(app, descriptor)?;
    for provider in &descriptor.providers {
        if std::fs::read_link(libraries.join(&provider.soname))? != provider.path {
            return Err(SpmError::other("Environment library view changed"));
        }
    }
    let mut paths = Vec::new();
    for object in &descriptor.objects {
        paths.push(object.root.join("usr/bin"));
        paths.push(object.root.join("bin"));
    }
    paths.extend([PathBuf::from("/usr/bin"), PathBuf::from("/bin")]);
    let mut search = std::env::join_paths(paths).map_err(|e| SpmError::other(e.to_string()))?;
    if descriptor.runtime.managed_root {
        libraries = PathBuf::from("/spm-libraries");
        search = OsString::from("/usr/bin:/bin:/usr/sbin:/sbin");
        data = OsString::from("/usr/local/share:/usr/share");
        config = OsString::from("/etc/xdg");
    }
    if descriptor.permissions == PermissionProfile::Normal && descriptor.limits.is_none() && !descriptor.runtime.managed_root {
        let mut command = Command::new(binary);
        command
            .args(&argv[index + 1..])
            .env("PATH", search)
            .env("LD_LIBRARY_PATH", libraries);
        command
            .env("XDG_DATA_DIRS", &data)
            .env("XDG_CONFIG_DIRS", &config)
            .envs(assignments.iter().cloned());
        for (key, _) in std::env::vars_os() {
            if key.to_string_lossy().starts_with("LD_") && key != "LD_LIBRARY_PATH" {
                command.env_remove(key);
            }
        }
        use std::os::unix::process::CommandExt;
        unsafe {
            command.pre_exec(|| {
                if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        if replace { return Err(command.exec().into()); }
        return Ok(command.status()?);
    }
    let level = match descriptor.permissions {
        PermissionProfile::Normal => crate::package::sandbox::SandboxLevel::None,
        PermissionProfile::Restricted | PermissionProfile::Strict => {
            crate::package::sandbox::SandboxLevel::Strict
        }
    };
    let mut builder = crate::package::sandbox::SandboxBuilder::new(level).application_environment();
    if descriptor.runtime.managed_root { builder = builder.virtual_environment(descriptor.clone()); }

    // Restricted currently uses the proven strict worker; its limitations are explicit.
    for (key, value) in std::env::vars() {
        if !key.starts_with("LD_") {
            builder = builder.set_env(key, value);
        }
    }
    builder = builder
        .set_env("PATH".into(), search.to_string_lossy().into())
        .set_env("LD_LIBRARY_PATH".into(), libraries.to_string_lossy().into());
    builder = builder
        .set_env("XDG_DATA_DIRS".into(), data.to_string_lossy().into_owned())
        .set_env(
            "XDG_CONFIG_DIRS".into(),
            config.to_string_lossy().into_owned(),
        );
    for (key, value) in assignments {
        builder = builder.set_env(key, value);
    }
    if descriptor.runtime.managed_root {
        let uid = unsafe { libc::getuid() };
        let user = nix::unistd::User::from_uid(nix::unistd::Uid::from_raw(uid)).map_err(|e| std::io::Error::from_raw_os_error(e as i32))?.ok_or_else(|| SpmError::other("Runtime user is unavailable"))?;
        let home = if descriptor.permissions == PermissionProfile::Normal { user.dir } else { PathBuf::from("/tmp/home") };
        builder = builder.set_env("HOME".into(), home.to_string_lossy().into_owned())
            .set_env("XDG_RUNTIME_DIR".into(), format!("/run/user/{uid}"));
    }
    if descriptor.permissions != PermissionProfile::Normal {
        let mut readable: Vec<PathBuf> = [
            "/usr", "/lib", "/lib64", "/bin", "/sbin", "/etc", "/proc", "/dev",
        ]
        .iter()
        .map(PathBuf::from)
        .filter(|path| path.exists())
        .collect();
        readable.extend(descriptor.objects.iter().map(|object| object.root.clone()));
        readable.push(libraries.clone());
        builder = builder.read_access(readable);
    }
    if let Some(limits) = &descriptor.limits {
        builder = builder.resource_limits(limits.clone());
    }
    let binary = binary
        .to_str()
        .ok_or_else(|| SpmError::other("Sandbox executable must be UTF-8"))?;
    let args: Vec<&str> = argv[index + 1..]
        .iter()
        .map(|arg| {
            arg.to_str()
                .ok_or_else(|| SpmError::other("Sandbox arguments must be UTF-8"))
        })
        .collect::<SpmResult<_>>()?;
    Ok(builder.spawn(binary, &args)?.wait()?.status)
}

fn session_paths(
    descriptor: &EnvironmentDescriptor,
    relative: &str,
    key: &str,
    default: &str,
) -> SpmResult<OsString> {
    let mut paths: Vec<_> = descriptor
        .objects
        .iter()
        .map(|object| object.root.join(relative))
        .filter(|path| path.is_dir())
        .collect();
    let inherited = std::env::var_os(key)
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| default.into());
    paths.extend(std::env::split_paths(&inherited).filter(|path| path.is_absolute()));
    std::env::join_paths(paths).map_err(|error| SpmError::other(error.to_string()))
}
