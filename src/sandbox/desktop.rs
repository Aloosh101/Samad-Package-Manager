// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 astech team

use std::fs;
use std::path::{Path, PathBuf};

use crate::error::{SpmError, SpmResult};
use crate::integration;

fn system_apps_dir() -> PathBuf {
    if unsafe { libc::geteuid() } == 0 {
        PathBuf::from("/usr/share/applications")
    } else {
        let home = std::env::var("HOME").unwrap_or_else(|_| "/root".to_string());
        PathBuf::from(home).join(".local/share/applications")
    }
}

pub(crate) fn wrapper_name(sandbox_name: &str, desktop_basename: &str) -> String {
    let identity =
        crate::util::hash::hash_bytes(format!("{sandbox_name}\0{desktop_basename}").as_bytes());
    format!(
        "spm-sandbox-{}-{}-{}",
        sandbox_name,
        &identity[..16],
        desktop_basename
    )
}

fn find_icon_path(sandbox_dir: &Path, icon_name: &str) -> Option<String> {
    if icon_name.starts_with('/') {
        let candidate = Path::new(icon_name);
        if candidate.exists() {
            return Some(icon_name.to_string());
        }
        return None;
    }

    let icon_extensions = [".png", ".svg", ".xpm", ".svgz"];
    let icon_dirs = [
        sandbox_dir.join("usr/share/icons/hicolor/256x256/apps"),
        sandbox_dir.join("usr/share/icons/hicolor/128x128/apps"),
        sandbox_dir.join("usr/share/icons/hicolor/64x64/apps"),
        sandbox_dir.join("usr/share/icons/hicolor/48x48/apps"),
        sandbox_dir.join("usr/share/icons/hicolor/32x32/apps"),
        sandbox_dir.join("usr/share/icons/hicolor/scalable/apps"),
        sandbox_dir.join("usr/share/icons/hicolor/16x16/apps"),
        sandbox_dir.join("usr/share/icons"),
        sandbox_dir.join("usr/share/pixmaps"),
    ];

    for dir in &icon_dirs {
        if !dir.exists() {
            continue;
        }
        for ext in &icon_extensions {
            let candidate = dir.join(format!("{}{}", icon_name, ext));
            if candidate.exists() {
                return candidate.to_str().map(|s| s.to_string());
            }
        }
        let without_ext = dir.join(icon_name);
        if without_ext.exists() {
            return without_ext.to_str().map(|s| s.to_string());
        }
    }

    None
}

#[cfg(test)]
fn strip_exec_path(exec_value: &str) -> String {
    // Retained only for legacy fixture coverage; new launchers preserve paths.
    let (binary, rest) = exec_value
        .trim()
        .split_once(' ')
        .unwrap_or((exec_value.trim(), ""));
    let binary = Path::new(binary)
        .file_name()
        .unwrap_or_default()
        .to_string_lossy();
    if rest.is_empty() {
        binary.into_owned()
    } else {
        format!("{binary} {rest}")
    }
}

fn desktop_exec_quote(value: &str) -> String {
    let mut output = String::from("\"");
    for ch in value.chars() {
        match ch {
            '\\' => output.push_str("\\\\\\\\"),
            '"' | '`' | '$' => {
                output.push_str("\\\\");
                output.push(ch);
            }
            '%' => output.push_str("%%"),
            _ => output.push(ch),
        }
    }
    output.push('"');
    output
}

/// Desktop Exec is already desktop-entry syntax, not shell text. Preserve its
/// executable and field codes; prepend only trusted, independently quoted args.
fn rewrite_desktop(
    content: &str,
    launcher: &str,
    name: &str,
    root: &Path,
) -> SpmResult<Option<String>> {
    rewrite_desktop_scoped(content, launcher, name, root, None)
}

pub(crate) fn rewrite_desktop_scoped(
    content: &str,
    launcher: &str,
    name: &str,
    root: &Path,
    scope: Option<&str>,
) -> SpmResult<Option<String>> {
    if content.contains('\0') {
        return Err(SpmError::other("NUL in desktop entry"));
    }
    let mut output = Vec::new();
    let mut group = String::new();
    let mut main_exec = false;
    let mut is_application = false;
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            group = trimmed.to_owned();
        }
        if group == "[Desktop Entry]" && trimmed == "Type=Application" {
            is_application = true;
        }
        let relevant = group == "[Desktop Entry]" || group.starts_with("[Desktop Action ");
        if relevant {
            if let Some(value) = trimmed.strip_prefix("Exec=") {
                if value.trim().is_empty() {
                    return Err(SpmError::other("Empty desktop executable"));
                }
                if group == "[Desktop Entry]" {
                    main_exec = true;
                }
                output.push(format!(
                    "Exec={} sandbox run {}{} -- {}",
                    desktop_exec_quote(launcher),
                    scope.map(|scope| format!("--scope {scope} ")).unwrap_or_default(),
                    desktop_exec_quote(name),
                    value
                ));
                continue;
            }
            if trimmed.starts_with("TryExec=") {
                output.push(format!("TryExec={launcher}"));
                continue;
            }
            if trimmed.starts_with("DBusActivatable=") {
                output.push("DBusActivatable=false".into());
                output.push("X-SPM-Activation=Exec-only".into());
                continue;
            }
            if let Some(path) = trimmed.strip_prefix("Path=") {
                let relative = Path::new(path)
                    .strip_prefix("/")
                    .unwrap_or_else(|_| Path::new(path));
                if relative
                    .components()
                    .any(|c| matches!(c, std::path::Component::ParentDir))
                {
                    return Err(SpmError::other("Unsafe desktop working directory"));
                }
                let mapped = root.join(relative);
                if mapped.is_dir() {
                    output.push(format!("Path={}", mapped.display()));
                }
                continue;
            }
            if let Some(icon) = trimmed.strip_prefix("Icon=") {
                let relative = Path::new(icon).strip_prefix("/").ok().map(|p| root.join(p));
                let mapped = relative
                    .filter(|p| p.is_file())
                    .and_then(|p| p.to_str().map(str::to_owned))
                    .or_else(|| find_icon_path(root, icon));
                if let Some(mapped) = mapped {
                    output.push(format!("Icon={mapped}"));
                    continue;
                }
            }
        }
        output.push(line.to_owned());
    }
    if !main_exec || !is_application {
        return Ok(None);
    }
    output.push(format!("X-SPM-Environment={name}"));
    Ok(Some(output.join("\n") + "\n"))
}

pub fn create_sandbox_desktop_entries(sandbox_name: &str, sandbox_dir: &Path) -> SpmResult<()> {
    create_desktop_entries(sandbox_name, sandbox_dir, false)
}

pub fn create_system_environment_desktop_entries(sandbox_name: &str, sandbox_dir: &Path) -> SpmResult<()> {
    create_desktop_entries(sandbox_name, sandbox_dir, true)
}

fn create_desktop_entries(sandbox_name: &str, sandbox_dir: &Path, system_scope: bool) -> SpmResult<()> {
    let apps_source = sandbox_dir.join("usr/share/applications");
    if !apps_source.exists() {
        return remove_sandbox_desktop_entries(sandbox_name);
    }

    crate::package::fetch::validate_package_name(sandbox_name)?;
    let spm_bin = std::env::current_exe()?.with_file_name("spm");
    let spm_bin_str = spm_bin
        .to_str()
        .ok_or_else(|| SpmError::other("Non-UTF8 launcher path"))?;
    let apps_target = system_apps_dir();
    fs::create_dir_all(&apps_target)?;
    let mut created_count = 0;
    let mut created_paths = std::collections::HashSet::new();
    for entry in fs::read_dir(&apps_source)? {
        let entry = entry?;
        if !entry.file_type()?.is_file()
            || entry.path().extension().and_then(|v| v.to_str()) != Some("desktop")
        {
            continue;
        }
        let path = entry.path();
        let basename = path
            .file_name()
            .and_then(|v| v.to_str())
            .ok_or_else(|| SpmError::other("Invalid desktop name"))?;
        let content = fs::read_to_string(&path)?;
        if content
            .lines()
            .any(|line| line.trim() == "DBusActivatable=true")
        {
            crate::output::step_warn(format!("{sandbox_name}: D-Bus activation disabled; desktop Exec will use the selected environment"));
        }
        let output = if system_scope {
            rewrite_desktop_scoped(&content, "/usr/local/bin/spm", sandbox_name, sandbox_dir, Some("system"))?
        } else {
            rewrite_desktop(&content, spm_bin_str, sandbox_name, sandbox_dir)?
        };
        let Some(output) = output else {
            continue;
        };
        let destination = apps_target.join(wrapper_name(sandbox_name, basename));
        if destination.exists() {
            let previous = fs::read_to_string(&destination)?;
            if !previous
                .lines()
                .any(|line| line == format!("X-SPM-Environment={sandbox_name}"))
            {
                return Err(SpmError::other(format!(
                    "Desktop entry belongs to another installation: {}",
                    destination.display()
                )));
            }
        }
        use std::io::Write;
        let mut staged = tempfile::NamedTempFile::new_in(&apps_target)?;
        staged.write_all(output.as_bytes())?;
        staged.as_file().sync_all()?;
        use std::os::unix::fs::PermissionsExt;
        staged
            .as_file()
            .set_permissions(fs::Permissions::from_mode(0o644))?;
        created_paths.insert(destination.clone());
        staged
            .persist(destination)
            .map_err(|error| SpmError::other(error.to_string()))?;
        created_count += 1;
    }

    let prefix = format!("spm-sandbox-{sandbox_name}-");
    for entry in fs::read_dir(&apps_target)? {
        let entry = entry?;
        let path = entry.path();
        if !entry.file_type()?.is_file()
            || created_paths.contains(&path)
            || !entry.file_name().to_string_lossy().starts_with(&prefix)
        {
            continue;
        }
        let content = fs::read_to_string(&path)?;
        if content
            .lines()
            .any(|line| line == format!("X-SPM-Environment={sandbox_name}"))
        {
            fs::remove_file(path)?;
        }
    }
    integration::desktop::update_desktop_database(&apps_target)?;
    if created_count > 0 {
        crate::output::step_info(format!(
            "Created {} desktop entr{} for sandbox '{}'",
            created_count,
            if created_count == 1 { "y" } else { "ies" },
            sandbox_name,
        ));
    }

    Ok(())
}

pub fn remove_sandbox_desktop_entries(sandbox_name: &str) -> SpmResult<()> {
    let apps_dir = system_apps_dir();
    if !apps_dir.exists() {
        return Ok(());
    }

    let prefix = format!("spm-sandbox-{}-", sandbox_name);
    let mut removed_count = 0;

    let entries = match fs::read_dir(&apps_dir) {
        Ok(e) => e,
        Err(_) => return Ok(()),
    };

    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let fname = match path.file_name().and_then(|n| n.to_str()) {
            Some(n) => n,
            None => continue,
        };
        if !fname.starts_with(&prefix) || !fname.ends_with(".desktop") {
            continue;
        }
        let content = fs::read_to_string(&path)?;
        if !content
            .lines()
            .any(|line| line == format!("X-SPM-Environment={sandbox_name}"))
        {
            continue;
        }
        fs::remove_file(&path)?;
        removed_count += 1;
    }

    if removed_count > 0 {
        integration::desktop::update_desktop_database(&apps_dir)?;
        tracing::debug!(
            "Removed {} desktop entr{} for sandbox '{}'",
            removed_count,
            if removed_count == 1 { "y" } else { "ies" },
            sandbox_name,
        );
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_strip_exec_path_relative() {
        assert_eq!(strip_exec_path("steam %u"), "steam %u");
    }

    #[test]
    fn test_strip_exec_path_absolute() {
        assert_eq!(strip_exec_path("/usr/bin/steam %u"), "steam %u");
    }

    #[test]
    fn test_strip_exec_path_no_args() {
        assert_eq!(strip_exec_path("/opt/steam/steam.sh"), "steam.sh");
    }

    #[test]
    fn test_strip_exec_path_with_flags() {
        assert_eq!(
            strip_exec_path("/usr/bin/firefox --new-window %u"),
            "firefox --new-window %u"
        );
    }

    #[test]
    fn test_strip_exec_path_bare() {
        assert_eq!(strip_exec_path("steam"), "steam");
    }

    #[test]
    fn test_wrapper_name() {
        assert!(wrapper_name("steam", "steam.desktop").starts_with("spm-sandbox-steam-"));
        assert!(wrapper_name("steam", "steam.desktop").ends_with("-steam.desktop"));
        assert_ne!(
            wrapper_name("a-b", "c.desktop"),
            wrapper_name("a", "b-c.desktop")
        );
    }

    #[test]
    fn test_system_apps_dir_format() {
        let dir = system_apps_dir();
        assert!(dir.to_string_lossy().ends_with("/applications"));
    }

    #[test]
    fn test_find_icon_path_nonexistent() {
        let dir = tempfile::tempdir().unwrap();
        let result = find_icon_path(dir.path(), "nonexistent");
        assert!(result.is_none());
    }

    #[test]
    fn test_find_icon_path_in_sandbox() {
        let dir = tempfile::tempdir().unwrap();
        let icon_dir = dir.path().join("usr/share/icons/hicolor/256x256/apps");
        fs::create_dir_all(&icon_dir).unwrap();
        fs::write(icon_dir.join("steam.png"), b"icon").unwrap();

        let result = find_icon_path(dir.path(), "steam");
        assert!(result.is_some());
        assert!(result.unwrap().ends_with("/steam.png"));
    }

    #[test]
    fn test_find_icon_path_svg() {
        let dir = tempfile::tempdir().unwrap();
        let icon_dir = dir.path().join("usr/share/icons/hicolor/scalable/apps");
        fs::create_dir_all(&icon_dir).unwrap();
        fs::write(icon_dir.join("app.svg"), b"icon").unwrap();

        let result = find_icon_path(dir.path(), "app");
        assert!(result.is_some());
        assert!(result.unwrap().ends_with("/app.svg"));
    }

    #[test]
    fn test_remove_sandbox_desktop_no_dir() {
        let result = remove_sandbox_desktop_entries("nonexistent");
        assert!(result.is_ok());
    }
}

#[cfg(test)]
mod environment_tests {
    use super::*;
    #[test]
    fn desktop_actions_keep_paths_arguments_and_field_codes() {
        let input = "[Desktop Entry]\nType=Application\nName=Example\nName[ar]=Example\nExec=\"/opt/example app/bin/app\" --open %U\nDBusActivatable=true\nActions=New;\n[Desktop Action New]\nExec=/opt/example/bin/app --new %f\n";
        let result = rewrite_desktop(input, "/usr/bin/spm", "example", Path::new("/store/obj"))
            .unwrap()
            .unwrap();
        assert!(result.contains("-- \"/opt/example app/bin/app\" --open %U"));
        assert!(result.contains("-- /opt/example/bin/app --new %f"));
        assert!(result.contains("DBusActivatable=false"));
        assert!(result.contains("Name[ar]="));
        assert_eq!(result.matches("sandbox run").count(), 2);
    }
    #[test]
    fn non_gui_and_missing_exec_are_not_registered() {
        assert!(rewrite_desktop(
            "[Desktop Entry]\nType=Link\nURL=https://example.test\n",
            "/usr/bin/spm",
            "example",
            Path::new("/store")
        )
        .unwrap()
        .is_none());
        assert!(rewrite_desktop(
            "[Desktop Entry]\nType=Application\n",
            "/usr/bin/spm",
            "example",
            Path::new("/store")
        )
        .unwrap()
        .is_none());
    }
    #[test]
    fn desktop_quoting_does_not_inject_field_codes() {
        let quoted = desktop_exec_quote("/some path/%f/$value");
        assert!(quoted.contains("%%f"));
        assert!(quoted.starts_with('"'));
        assert!(quoted.ends_with('"'));
    }
}


/// Render the root application's menu files through managed resolution. No
/// publication or host symlink traversal is performed while preparing a plan.
pub(crate) fn environment_entries(descriptor: &crate::package::environment::EnvironmentDescriptor) -> SpmResult<Vec<(String, Vec<u8>)>> {
    use crate::package::environment::virtual_root::{self, Node};
    let tree = virtual_root::build(descriptor)?;
    let root = &descriptor.objects[0].root;
    let directory = tree.resolve(Path::new("usr/share/applications"))?;
    let mut entries = Vec::new();
    for entry in walkdir::WalkDir::new(root).follow_links(false).min_depth(1) {
        let entry = entry?;
        if (!entry.file_type().is_file() && !entry.file_type().is_symlink()) || entry.path().extension().and_then(|s| s.to_str()) != Some("desktop") { continue; }
        let relative = entry.path().strip_prefix(root).map_err(|_| SpmError::other("Invalid desktop source"))?;
        if tree.resolve(relative.parent().unwrap_or(Path::new("")))? != directory { continue; }
        let (source, _) = tree.file(relative)?.ok_or_else(|| SpmError::other("Desktop source is not a managed regular file"))?;
        let bytes = crate::package::extract::read_bounded(fs::File::open(source)?, 1024*1024)?;
        let content = std::str::from_utf8(&bytes).map_err(|_| SpmError::other("Invalid desktop UTF-8"))?;
        let mut prepared = Vec::new();
        for line in content.lines() {
            let value = line.trim();
            if let Some(icon) = value.strip_prefix("Icon=") {
                let mut candidates = Vec::new();
                if Path::new(icon).is_absolute() { candidates.push(PathBuf::from(icon)); }
                else {
                    for dir in ["usr/share/icons/hicolor/256x256/apps", "usr/share/icons/hicolor/128x128/apps", "usr/share/icons/hicolor/64x64/apps", "usr/share/icons/hicolor/48x48/apps", "usr/share/icons/hicolor/scalable/apps", "usr/share/pixmaps"] {
                        for extension in ["", ".png", ".svg", ".xpm"] { candidates.push(Path::new(dir).join(format!("{icon}{extension}"))); }
                    }
                }
                let mut mapped = None;
                for candidate in candidates { if let Some((source, _)) = tree.file(&candidate)? { mapped = Some(source); break; } }
                if let Some(source) = mapped { prepared.push(format!("Icon={}", source.display())); continue; }
                if Path::new(icon).is_absolute() { return Err(SpmError::other("Absolute desktop icon is not supplied by the selected environment")); }
            }
            if let Some(path) = value.strip_prefix("Path=") {
                let managed = tree.resolve(Path::new(path))?;
                if !matches!(tree.nodes.get(&managed), Some(Node::Directory)) { return Err(SpmError::other("Desktop working directory is absent from the environment")); }
                let local = crate::package::compatibility::staging::inside(root, Path::new(path))?;
                if !local.is_dir() { return Err(SpmError::other("Cross-package desktop working directory needs a runtime adapter")); }
            }
            prepared.push(line.to_owned());
        }
        let basename = relative.file_name().and_then(|s| s.to_str()).ok_or_else(|| SpmError::other("Invalid desktop basename"))?;
        if basename.chars().any(char::is_control) || basename.contains('/') { return Err(SpmError::other("Unsafe desktop basename")); }
        if let Some(mut output) = rewrite_desktop_scoped(&prepared.join("\n"), "/usr/local/bin/spm", &descriptor.application, root, Some("system"))? {
            output.push_str("X-SPM-Scope=system\n");
            entries.push((wrapper_name(&descriptor.application, basename), output.into_bytes()));
        }
    }
    Ok(entries)
}
