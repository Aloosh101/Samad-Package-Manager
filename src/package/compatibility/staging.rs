// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 astech team
//! Private filesystem construction. Never follow a payload symlink on the host.
use crate::error::{SpmError, SpmResult};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::{
    fs,
    path::{Component, Path, PathBuf},
};

pub const MAX_BYTES: u64 = 2 * 1024 * 1024 * 1024;
pub const MAX_FILES: usize = 100_000;

fn relative(path: &Path) -> SpmResult<&Path> {
    if path.is_absolute()
        || path
            .components()
            .any(|part| !matches!(part, Component::Normal(_)))
    {
        return Err(SpmError::other("Unsafe compatibility filesystem path"));
    }
    Ok(path)
}

/// Resolve symlinks using container path semantics, including absolute targets.
/// The returned path never leaves `root`; excessive links and .. escapes fail.
pub fn inside(root: &Path, path: &Path) -> SpmResult<PathBuf> {
    use std::collections::VecDeque;
    let path = path.strip_prefix("/").unwrap_or(path);
    let mut pending: VecDeque<_> = path
        .components()
        .map(|c| c.as_os_str().to_owned())
        .collect();
    let mut parts = Vec::new();
    let mut links = 0;
    while let Some(part) = pending.pop_front() {
        if part == "." {
            continue;
        }
        if part == ".." {
            if parts.pop().is_none() {
                return Err(SpmError::other("Compatibility symlink escapes its root"));
            }
            continue;
        }
        if part == "/" {
            parts.clear();
            continue;
        }
        parts.push(part);
        let target = parts
            .iter()
            .fold(root.to_path_buf(), |base, p| base.join(p));
        match fs::symlink_metadata(&target) {
            Ok(metadata) if metadata.is_symlink() => {
                links += 1;
                if links > 40 {
                    return Err(SpmError::other("Compatibility symlink loop"));
                }
                parts.pop();
                let link = fs::read_link(&target)?;
                if link.is_absolute() {
                    parts.clear();
                }
                for component in link.components().rev() {
                    if !matches!(component, Component::RootDir) {
                        pending.push_front(component.as_os_str().to_owned());
                    }
                }
            }
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
    }
    Ok(parts
        .iter()
        .fold(root.to_path_buf(), |base, p| base.join(p)))
}

pub fn copy_tree(source: &Path, destination: &Path) -> SpmResult<()> {
    fs::create_dir_all(destination)?;
    let mut bytes = 0u64;
    for (count, entry) in walkdir::WalkDir::new(source)
        .follow_links(false)
        .min_depth(1)
        .into_iter()
        .enumerate()
    {
        if count >= MAX_FILES {
            return Err(SpmError::other(
                "Compatibility filesystem has too many entries",
            ));
        }
        let entry = entry?;
        let path = relative(
            entry
                .path()
                .strip_prefix(source)
                .map_err(|_| SpmError::other("Invalid staging source"))?,
        )?;
        let parent = inside(destination, path.parent().unwrap_or(Path::new("")))?;
        fs::create_dir_all(&parent)?;
        let target = parent.join(
            path.file_name()
                .ok_or_else(|| SpmError::other("Empty staging entry"))?,
        );
        let metadata = fs::symlink_metadata(entry.path())?;
        if metadata.is_dir() {
            let resolved = inside(destination, path)?;
            let mode = fs::symlink_metadata(&resolved)
                .map(|m| m.mode() & metadata.mode() & 0o777)
                .unwrap_or(metadata.mode() & 0o777);
            fs::create_dir_all(&resolved)?;
            fs::set_permissions(resolved, fs::Permissions::from_mode(mode))?;
        } else if metadata.is_symlink() {
            let link = fs::read_link(entry.path())?;
            if let Ok(existing) = fs::symlink_metadata(&target) {
                if !existing.is_symlink() || fs::read_link(&target)? != link {
                    return Err(SpmError::other(format!(
                        "Conflicting compatibility entry {}",
                        path.display()
                    )));
                }
            } else {
                std::os::unix::fs::symlink(&link, &target)?;
            }
            inside(destination, path)?;
        } else if metadata.is_file() {
            bytes = bytes
                .checked_add(metadata.len())
                .ok_or_else(|| SpmError::other("Staging size overflow"))?;
            if bytes > MAX_BYTES {
                return Err(SpmError::other("Compatibility filesystem exceeds 2 GiB"));
            }
            if let Ok(existing) = fs::symlink_metadata(&target) {
                if !existing.is_file()
                    || crate::util::hash::hash_file(&target.to_string_lossy())?
                        != crate::util::hash::hash_file(&entry.path().to_string_lossy())?
                {
                    return Err(SpmError::other(format!(
                        "Conflicting compatibility payload {}",
                        path.display()
                    )));
                }
                fs::set_permissions(
                    &target,
                    fs::Permissions::from_mode(existing.mode() & metadata.mode() & 0o777),
                )?;
            } else {
                fs::copy(entry.path(), &target)?;
                fs::set_permissions(target, fs::Permissions::from_mode(metadata.mode() & 0o777))?;
            }
        } else {
            return Err(SpmError::other(
                "Special files are not accepted in compatibility payloads",
            ));
        }
    }
    Ok(())
}

pub fn validate(root: &Path) -> SpmResult<()> {
    let mut bytes = 0u64;
    for (count, entry) in walkdir::WalkDir::new(root)
        .follow_links(false)
        .min_depth(1)
        .into_iter()
        .enumerate()
    {
        let entry = entry?;
        let metadata = fs::symlink_metadata(entry.path())?;
        if count >= MAX_FILES
            || (!metadata.is_file() && !metadata.is_dir() && !metadata.is_symlink())
            || metadata.mode() & 0o6000 != 0
        {
            return Err(SpmError::other(
                "Unsafe generated compatibility filesystem entry",
            ));
        }
        if metadata.is_file() {
            bytes = bytes
                .checked_add(metadata.len())
                .ok_or_else(|| SpmError::other("Filesystem size overflow"))?;
        }
        if bytes > MAX_BYTES {
            return Err(SpmError::other("Compatibility output exceeds 2 GiB"));
        }
        if metadata.is_symlink() {
            inside(
                root,
                entry
                    .path()
                    .strip_prefix(root)
                    .map_err(|_| SpmError::other("Invalid output path"))?,
            )?;
        }
    }
    Ok(())
}

/// Publication may remove access, never broaden private permissions. Runtime
/// tmp directories may be writable, but immutable objects must not be.
pub fn seal_permissions(root: &Path) -> SpmResult<()> {
    validate(root)?;
    for entry in walkdir::WalkDir::new(root)
        .follow_links(false)
        .contents_first(true)
    {
        let entry = entry?;
        let metadata = fs::symlink_metadata(entry.path())?;
        if !metadata.is_symlink() {
            fs::set_permissions(
                entry.path(),
                fs::Permissions::from_mode(metadata.mode() & 0o755),
            )?;
        }
    }
    validate_sealed(root)
}
pub fn validate_sealed(root: &Path) -> SpmResult<()> {
    validate(root)?;
    for entry in walkdir::WalkDir::new(root).follow_links(false) {
        let entry = entry?;
        let metadata = fs::symlink_metadata(entry.path())?;
        if !metadata.is_symlink() && metadata.mode() & 0o022 != 0 {
            return Err(SpmError::other("Writable shared compatibility object"));
        }
    }
    Ok(())
}

pub fn seal_links(root: &Path) -> SpmResult<()> {
    let mut links = Vec::new();
    for entry in walkdir::WalkDir::new(root).follow_links(false).min_depth(1) {
        let entry = entry?;
        if !entry.file_type().is_symlink() {
            continue;
        }
        let relative = entry
            .path()
            .strip_prefix(root)
            .map_err(|_| SpmError::other("Invalid generated link"))?;
        let target = inside(root, relative)?;
        let target = target
            .strip_prefix(root)
            .map_err(|_| SpmError::other("Generated link escaped staging"))?;
        let parent = relative.parent().unwrap_or(Path::new(""));
        let mut link = PathBuf::new();
        for _ in parent.components() {
            link.push("..");
        }
        link.push(target);
        if link.as_os_str().is_empty() {
            link.push(".");
        }
        links.push((entry.path().to_path_buf(), link));
    }
    for (path, target) in links {
        fs::remove_file(&path)?;
        std::os::unix::fs::symlink(target, path)?;
    }
    validate(root)
}

/// Bootstrap only actual host utilities and their ELF dependencies, never engines
/// or host state. Snapshot contents are included in the reviewed job identity.
pub fn bootstrap(root: &Path) -> SpmResult<()> {
    let mut pending: Vec<PathBuf> = [
        "/bin/sh",
        "/bin/bash",
        "/usr/bin/bash",
        "/usr/bin/sleep",
        "/usr/bin/setsid",
        "/usr/bin/printf",
        "/usr/bin/id",
        "/usr/bin/uname",
        "/usr/bin/test",
        "/usr/bin/install",
        "/usr/bin/find",
        "/usr/bin/awk",
        "/usr/bin/sort",
        "/usr/bin/cut",
        "/usr/bin/tr",
        "/usr/bin/head",
        "/usr/bin/tail",
        "/usr/bin/env",
        "/usr/bin/mkdir",
        "/usr/bin/cat",
        "/usr/bin/chmod",
        "/usr/bin/rm",
        "/usr/bin/ln",
        "/usr/bin/cp",
        "/usr/bin/mv",
        "/usr/bin/touch",
        "/usr/bin/dirname",
        "/usr/bin/basename",
        "/usr/bin/readlink",
        "/usr/bin/sed",
        "/usr/bin/grep",
        "/usr/bin/true",
        "/usr/bin/false",
        "/usr/bin/perl",
        "/sbin/ldconfig",
    ]
    .into_iter()
    .filter(|path| Path::new(path).exists())
    .map(PathBuf::from)
    .collect();
    if !Path::new("/bin/sh").exists() {
        return Err(SpmError::other(
            "Compatibility requires a system /bin/sh interpreter",
        ));
    }
    let mut seen = std::collections::HashSet::new();
    while let Some(path) = pending.pop() {
        if !seen.insert(path.clone()) {
            continue;
        }
        let canonical = path.canonicalize()?;
        let metadata = fs::metadata(&canonical)?;
        if !metadata.is_file() || metadata.uid() != 0 || metadata.mode() & 0o022 != 0 {
            return Err(SpmError::other("Untrusted system compatibility utility"));
        }
        let target = inside(root, &path)?;
        if !target.exists() {
            fs::create_dir_all(
                target
                    .parent()
                    .ok_or_else(|| SpmError::other("Missing utility parent"))?,
            )?;
            fs::copy(&canonical, &target)?;
            fs::set_permissions(&target, fs::Permissions::from_mode(0o755))?;
        }
        let elf = crate::integration::elf::inspect_elf(&canonical)?;
        if let Some(interpreter) = elf.interpreter {
            pending.push(interpreter.into());
        }
        for soname in elf.needed {
            let library = crate::package::verify::HOST_LIBRARY_DIRS
                .iter()
                .map(|dir| Path::new(dir).join(&soname))
                .find(|path| path.is_file())
                .ok_or_else(|| {
                    SpmError::other(format!("Missing system utility library {soname}"))
                })?;
            pending.push(library);
        }
    }
    // Perl needs its real modules, not a fake debconf helper. Missing modules or
    // incompatible distribution scripts remain a visible runtime failure.
    for directory in [
        "/usr/share/perl5",
        "/usr/lib/perl5",
        "/usr/lib64/perl5",
        "/usr/share/perl",
    ] {
        let source = Path::new(directory);
        if source.is_dir() {
            for entry in walkdir::WalkDir::new(source).follow_links(false) {
                let entry = entry?;
                let metadata = fs::symlink_metadata(entry.path())?;
                if metadata.uid() != 0 || (!metadata.is_symlink() && metadata.mode() & 0o022 != 0) {
                    return Err(SpmError::other("Untrusted Perl module tree"));
                }
            }
            copy_tree(source, &inside(root, source)?)?;
        }
    }
    validate(root)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn sealed_publication_removes_public_write_without_broadening_secrets() {
        let temp = tempfile::tempdir().unwrap();
        fs::write(temp.path().join("public"), b"data").unwrap();
        fs::set_permissions(
            temp.path().join("public"),
            fs::Permissions::from_mode(0o666),
        )
        .unwrap();
        fs::write(temp.path().join("secret"), b"secret").unwrap();
        fs::set_permissions(
            temp.path().join("secret"),
            fs::Permissions::from_mode(0o600),
        )
        .unwrap();
        assert!(validate_sealed(temp.path()).is_err());
        seal_permissions(temp.path()).unwrap();
        assert_eq!(
            fs::metadata(temp.path().join("public")).unwrap().mode() & 0o777,
            0o644
        );
        assert_eq!(
            fs::metadata(temp.path().join("secret")).unwrap().mode() & 0o777,
            0o600
        );
    }
    #[test]
    fn copying_private_state_never_adds_read_or_search_permissions() {
        let temp = tempfile::tempdir().unwrap();
        let source = temp.path().join("source");
        let target = temp.path().join("target");
        fs::create_dir_all(source.join("private")).unwrap();
        fs::set_permissions(source.join("private"), fs::Permissions::from_mode(0o700)).unwrap();
        fs::write(source.join("private/secret"), b"credential").unwrap();
        fs::set_permissions(
            source.join("private/secret"),
            fs::Permissions::from_mode(0o600),
        )
        .unwrap();
        copy_tree(&source, &target).unwrap();
        assert_eq!(
            fs::metadata(target.join("private")).unwrap().mode() & 0o777,
            0o700
        );
        assert_eq!(
            fs::metadata(target.join("private/secret")).unwrap().mode() & 0o777,
            0o600
        );
    }
    #[test]
    fn virtual_symlinks_never_resolve_against_the_host_and_are_sealed_relative() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("root");
        fs::create_dir_all(root.join("usr/bin")).unwrap();
        fs::write(root.join("usr/bin/app"), b"payload").unwrap();
        std::os::unix::fs::symlink("/usr/bin/app", root.join("link")).unwrap();
        assert_eq!(
            inside(&root, Path::new("link")).unwrap(),
            root.join("usr/bin/app")
        );
        seal_links(&root).unwrap();
        assert!(!fs::read_link(root.join("link")).unwrap().is_absolute());
        assert_eq!(fs::read(root.join("link")).unwrap(), b"payload");
        std::os::unix::fs::symlink("../../etc/shadow", root.join("escape")).unwrap();
        assert!(validate(&root).is_err());
    }
    #[test]
    fn payload_conflicts_privilege_bits_sparse_oversize_and_link_loops_fail() {
        let temp = tempfile::tempdir().unwrap();
        let source = temp.path().join("source");
        let target = temp.path().join("target");
        fs::create_dir(&source).unwrap();
        fs::create_dir(&target).unwrap();
        fs::write(source.join("app"), b"new").unwrap();
        fs::write(target.join("app"), b"old").unwrap();
        assert!(copy_tree(&source, &target).is_err());
        assert_eq!(fs::read(target.join("app")).unwrap(), b"old");
        fs::set_permissions(target.join("app"), fs::Permissions::from_mode(0o4755)).unwrap();
        assert!(validate(&target).is_err());
        fs::set_permissions(target.join("app"), fs::Permissions::from_mode(0o644)).unwrap();
        let large = fs::File::create(target.join("large")).unwrap();
        large.set_len(MAX_BYTES + 1).unwrap();
        assert!(validate(&target).is_err());
        fs::remove_file(target.join("large")).unwrap();
        std::os::unix::fs::symlink("b", target.join("a")).unwrap();
        std::os::unix::fs::symlink("a", target.join("b")).unwrap();
        assert!(inside(&target, Path::new("a")).is_err());
    }
}
