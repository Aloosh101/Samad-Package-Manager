// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 astech team
//! A logical union of immutable package payloads. Absolute symlinks are data until
//! a dedicated worker installs the union inside its own mount/PID/user namespace.
//! No package symlink is traversed through the host filesystem.
use super::*;
use std::collections::{BTreeMap, VecDeque};
use std::os::unix::fs::{MetadataExt, PermissionsExt};

#[derive(Debug, Clone)]
pub enum Node {
    Directory,
    File { source: PathBuf, mode: u32 },
    Link { target: PathBuf },
}
#[derive(Debug, Clone)]
pub struct VirtualTree { pub nodes: BTreeMap<PathBuf, Node> }

fn relative(path: &Path) -> SpmResult<PathBuf> {
    use std::path::Component;
    let mut result = PathBuf::new();
    for part in path.components() {
        match part {
            Component::RootDir | Component::CurDir => {},
            Component::Normal(name) => result.push(name),
            Component::ParentDir if result.pop() => {},
            _ => return Err(SpmError::other("Virtual filesystem path escapes its root")),
        }
    }
    Ok(result)
}
fn resolve_links(links: &BTreeMap<PathBuf, PathBuf>, path: &Path) -> SpmResult<PathBuf> {
    use std::path::Component;
    let mut pending: VecDeque<_> = path.components().map(|c| c.as_os_str().to_owned()).collect();
    let mut result = PathBuf::new();
    let mut count = 0;
    while let Some(part) = pending.pop_front() {
        if part == "/" { result.clear(); continue; }
        if part == "." { continue; }
        if part == ".." {
            if !result.pop() { return Err(SpmError::other("Virtual symlink escapes its root")); }
            continue;
        }
        result.push(part);
        if let Some(target) = links.get(&result) {
            count += 1;
            if count > 40 { return Err(SpmError::other("Virtual symlink loop or excessive chain")); }
            result.pop();
            if target.is_absolute() { result.clear(); }
            for component in target.components().rev() {
                if !matches!(component, Component::RootDir) { pending.push_front(component.as_os_str().to_owned()); }
            }
        }
    }
    Ok(result)
}
fn reserved(path: &Path) -> bool {
    ["proc", "sys", "dev", "run", "tmp", "spm-libraries"].iter().any(|dir| path.starts_with(dir))
}
fn same_file(a: &Path, b: &Path) -> SpmResult<bool> {
    let a_meta = std::fs::symlink_metadata(a)?;
    let b_meta = std::fs::symlink_metadata(b)?;
    Ok(a_meta.len() == b_meta.len() && a_meta.mode() & 0o777 == b_meta.mode() & 0o777
        && crate::util::hash::hash_file(&a.to_string_lossy())? == crate::util::hash::hash_file(&b.to_string_lossy())?)
}
impl VirtualTree {
    pub fn resolve(&self, path: &Path) -> SpmResult<PathBuf> {
        let links = self.nodes.iter().filter_map(|(path, node)| match node { Node::Link { target } => Some((path.clone(), target.clone())), _ => None }).collect();
        resolve_links(&links, path)
    }
    pub fn file(&self, path: &Path) -> SpmResult<Option<(PathBuf, u32)>> {
        let path = self.resolve(path)?;
        Ok(match self.nodes.get(&path) { Some(Node::File { source, mode }) => Some((source.clone(), *mode)), _ => None })
    }
    fn insert_file(&mut self, target: &Path, source: &Path) -> SpmResult<()> {
        let target = self.resolve(target)?;
        let metadata = std::fs::symlink_metadata(source)?;
        if !metadata.is_file() { return Err(SpmError::other("Virtual file binding must refer to a regular file")); }
        if let Some(existing) = self.nodes.get(&target) {
            match existing {
                Node::File { source: old, .. } if same_file(old, source)? => return Ok(()),
                _ => return Err(SpmError::other(format!("Conflicting virtual file binding: {}", target.display()))),
            }
        }
        for parent in target.ancestors().skip(1) {
            if parent.as_os_str().is_empty() { continue; }
            match self.nodes.get(parent) {
                None => { self.nodes.insert(parent.to_path_buf(), Node::Directory); },
                Some(Node::Directory) => {},
                _ => return Err(SpmError::other("Virtual binding parent is not a directory")),
            }
        }
        self.nodes.insert(target, Node::File { source: source.to_path_buf(), mode: metadata.mode() & 0o755 });
        Ok(())
    }
}

pub fn build(descriptor: &EnvironmentDescriptor) -> SpmResult<VirtualTree> {
    build_inner(descriptor, true)
}
pub fn inspect(descriptor: &EnvironmentDescriptor) -> SpmResult<VirtualTree> {
    build_inner(descriptor, false)
}
fn build_inner(descriptor: &EnvironmentDescriptor, check_links: bool) -> SpmResult<VirtualTree> {
    let mut raw = Vec::new();
    let mut links = BTreeMap::<PathBuf, PathBuf>::new();
    for object in &descriptor.objects {
        if object.root.canonicalize()? != object.root { return Err(SpmError::other("Virtual object root must be canonical")); }
        for entry in walkdir::WalkDir::new(&object.root).follow_links(false).min_depth(1) {
            let entry = entry?;
            if raw.len() >= 100_000 { return Err(SpmError::other("Virtual filesystem exceeds 100000 entries")); }
            let path = relative(entry.path().strip_prefix(&object.root).map_err(|_| SpmError::other("Invalid virtual object path"))?)?;
            let metadata = std::fs::symlink_metadata(entry.path())?;
            if reserved(&path) {
                if metadata.is_dir() { continue; }
                return Err(SpmError::other(format!("Payload entry collides with reserved virtual runtime path {}", path.display())));
            }
            let node = if metadata.is_symlink() {
                let target = std::fs::read_link(entry.path())?;
                crate::package::extract::virtual_link_target(&path, &target)?;
                if let Some(previous) = links.insert(path.clone(), target.clone()) {
                    if previous != target { return Err(SpmError::other(format!("Conflicting virtual symlink {}", path.display()))); }
                }
                Node::Link { target }
            } else if metadata.is_dir() { Node::Directory }
            else if metadata.is_file() { Node::File { source: entry.path().to_path_buf(), mode: metadata.mode() & 0o755 } }
            else { return Err(SpmError::other("Special payload file in virtual filesystem")); };
            raw.push((path, node));
        }
    }
    // Normalize directory aliases (for example /lib -> /usr/lib) before merging
    // files from another package. A late symlink never redirects a host write.
    let mut converged = false;
    for _ in 0..40 {
        let mut next = BTreeMap::new();
        for (path, target) in &links {
            let parent = resolve_links(&links, path.parent().unwrap_or(Path::new("")))?;
            let path = parent.join(path.file_name().ok_or_else(|| SpmError::other("Empty virtual link"))?);
            if let Some(previous) = next.insert(path, target.clone()) {
                if previous != *target { return Err(SpmError::other("Conflicting virtual directory aliases")); }
            }
        }
        if next == links { converged = true; break; }
        links = next;
    }
    if !converged { return Err(SpmError::other("Virtual directory alias normalization did not converge")); }
    let mut tree = VirtualTree { nodes: BTreeMap::new() };
    for (path, node) in raw {
        let target = match &node {
            Node::Directory => resolve_links(&links, &path)?,
            _ => resolve_links(&links, path.parent().unwrap_or(Path::new("")))?.join(path.file_name().ok_or_else(|| SpmError::other("Empty virtual path"))?),
        };
        if reserved(&target) { return Err(SpmError::other("Virtual symlink redirects payload into a reserved runtime path")); }
        if let Some(existing) = tree.nodes.get(&target) {
            match (existing, &node) {
                (Node::Directory, Node::Directory) => continue,
                (Node::Link { target: a }, Node::Link { target: b }) if a == b => continue,
                (Node::File { source: a, .. }, Node::File { source: b, .. }) if same_file(a, b)? => continue,
                _ => return Err(SpmError::other(format!("Conflicting environment payload at {}", target.display()))),
            }
        }
        tree.nodes.insert(target, node);
    }
    for provider in &descriptor.providers {
        tree.insert_file(&Path::new("spm-libraries").join(&provider.soname), &provider.path)?;
        if provider.host {
            for directory in crate::package::verify::HOST_LIBRARY_DIRS {
                let target = Path::new(directory).join(&provider.soname);
                if target.canonicalize().ok().as_ref() == Some(&provider.path) { tree.insert_file(&target, &provider.path)?; }
            }
        }
    }
    for interpreter in &descriptor.interpreters { tree.insert_file(&interpreter.requested, &interpreter.canonical)?; }
    for binding in &descriptor.runtime.host_bindings { tree.insert_file(&binding.target, &binding.source)?; }
    // Resolve all links against the complete closure, including host provider
    // bindings. A dangling cross-package link is diagnosed before activation.
    for (path, node) in &tree.nodes {
        if check_links && matches!(node, Node::Link { .. }) {
            let target = tree.resolve(path)?;
            if !tree.nodes.contains_key(&target) { return Err(SpmError::other(format!("Unresolved managed link {} -> {}", path.display(), target.display()))); }
        }
    }
    let parents: Vec<_> = tree.nodes.keys().flat_map(|path| path.ancestors().skip(1).filter(|p| !p.as_os_str().is_empty()).map(Path::to_path_buf)).collect();
    for parent in parents { tree.nodes.entry(parent).or_insert(Node::Directory); }
    for (path, node) in &tree.nodes {
        if path.ancestors().skip(1).filter(|p| !p.as_os_str().is_empty()).any(|parent| !matches!(tree.nodes.get(parent), Some(Node::Directory))) {
            return Err(SpmError::other(format!("Virtual entry has a non-directory ancestor: {}", path.display())));
        }
        if let Node::File { source, .. } = node {
            // A foreign libc cannot enter the managed root just because an archive
            // includes it. Core host replacements need a separate coherent adapter.
            use std::io::Read;
            let mut magic = [0u8; 4];
            let count = std::fs::File::open(source)?.read(&mut magic)?;
            if count == 4 && &magic == b"\x7fELF" {
                let elf = crate::integration::elf::inspect_elf(source)?;
                if let Some(soname) = elf.soname.filter(|name| crate::package::policy::is_core_soname(name)) {
                    if !descriptor.providers.iter().any(|p| (p.host || descriptor.runtime.foreign_runtime) && p.soname == soname && same_file(source, &p.path).unwrap_or(false)) {
                        return Err(SpmError::other(format!("Unselected core runtime at {}; only the verified runtime cohort may enter the managed root", path.display())));
                    }
                }
            }
        }
    }
    Ok(tree)
}

#[cfg(target_os = "linux")]
pub struct MountedRoot { directory: tempfile::TempDir }
#[cfg(target_os = "linux")]
impl MountedRoot {
    pub fn enter(&self) -> SpmResult<()> {
        use std::os::unix::ffi::OsStrExt;
        let root = std::ffi::CString::new(self.directory.path().as_os_str().as_bytes()).map_err(|_| SpmError::other("Invalid virtual root"))?;
        if unsafe { libc::chdir(root.as_ptr()) } != 0 || unsafe { libc::chroot(c".".as_ptr()) } != 0 || unsafe { libc::chdir(c"/".as_ptr()) } != 0 { return Err(std::io::Error::last_os_error().into()); }
        // No directory descriptors from outside the root may reach application code.
        if unsafe { libc::syscall(libc::SYS_close_range, 3u32, u32::MAX, 0u32) } != 0 {
            return Err(SpmError::other("Cannot close external descriptors before managed-root execution"));
        }
        Ok(())
    }
}
#[cfg(target_os = "linux")]
impl Drop for MountedRoot {
    fn drop(&mut self) {
        use std::os::unix::ffi::OsStrExt;
        if let Ok(path) = std::ffi::CString::new(self.directory.path().as_os_str().as_bytes()) {
            unsafe { libc::umount2(path.as_ptr(), libc::MNT_DETACH); }
        }
    }
}
#[cfg(target_os = "linux")]
fn mount(source: Option<&Path>, target: &Path, kind: Option<&str>, mut flags: libc::c_ulong, data: Option<&str>) -> SpmResult<()> {
    use std::os::unix::ffi::OsStrExt;
    if flags & (libc::MS_REMOUNT | libc::MS_BIND) as libc::c_ulong == (libc::MS_REMOUNT | libc::MS_BIND) as libc::c_ulong {
        // User namespaces lock inherited mount restrictions. Preserve them rather
        // than accidentally requesting removal of nodev/noexec/atime policy.
        let path = std::ffi::CString::new(target.as_os_str().as_bytes()).map_err(|_| SpmError::other("Invalid mount target"))?;
        let mut status = std::mem::MaybeUninit::<libc::statvfs>::uninit();
        if unsafe { libc::statvfs(path.as_ptr(), status.as_mut_ptr()) } != 0 { return Err(std::io::Error::last_os_error().into()); }
        let inherited = unsafe { status.assume_init() }.f_flag;
        flags |= inherited & (libc::MS_RDONLY | libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC | libc::MS_NOATIME | libc::MS_NODIRATIME) as libc::c_ulong;
        if inherited & libc::ST_RELATIME != 0 { flags |= libc::MS_RELATIME as libc::c_ulong; }
    }
    let source = source.map(|p| std::ffi::CString::new(p.as_os_str().as_bytes())).transpose().map_err(|_| SpmError::other("Invalid mount source"))?;
    let target = std::ffi::CString::new(target.as_os_str().as_bytes()).map_err(|_| SpmError::other("Invalid mount target"))?;
    let kind = kind.map(std::ffi::CString::new).transpose().map_err(|_| SpmError::other("Invalid mount type"))?;
    let data = data.map(std::ffi::CString::new).transpose().map_err(|_| SpmError::other("Invalid mount data"))?;
    if unsafe { libc::mount(source.as_ref().map_or(std::ptr::null(), |s| s.as_ptr()), target.as_ptr(), kind.as_ref().map_or(std::ptr::null(), |s| s.as_ptr()), flags, data.as_ref().map_or(std::ptr::null(), |s| s.as_ptr().cast())) } != 0 { return Err(std::io::Error::last_os_error().into()); }
    Ok(())
}

/// Called only after a worker has entered its private user/mount namespace.
/// Every payload file is a read-only bind of the shared immutable object, not a
/// copied application tree or a hardlink to a mutable host file.
#[cfg(target_os = "linux")]
pub fn mount_private(descriptor: &EnvironmentDescriptor, directory: tempfile::TempDir) -> SpmResult<MountedRoot> {
    let tree = build(descriptor)?;
    mount(Some(Path::new("tmpfs")), directory.path(), Some("tmpfs"), (libc::MS_NOSUID | libc::MS_NODEV) as _, Some("size=128m,nr_inodes=200000,mode=0755"))?;
    let root = MountedRoot { directory };
    let base = root.directory.path();
    let mut directories: Vec<_> = tree.nodes.iter().filter_map(|(p,n)| matches!(n, Node::Directory).then_some(p)).collect();
    directories.sort_by_key(|p| p.components().count());
    for path in directories { std::fs::create_dir_all(base.join(path))?; }
    for (path, node) in &tree.nodes {
        let target = base.join(path);
        match node {
            Node::Directory => {},
            Node::File { source, mode } => {
                std::fs::OpenOptions::new().write(true).create_new(true).open(&target)?;
                std::fs::set_permissions(&target, std::fs::Permissions::from_mode(*mode))?;
                mount(Some(source), &target, None, libc::MS_BIND as _, None)?;
                mount(None, &target, None, (libc::MS_REMOUNT | libc::MS_BIND | libc::MS_RDONLY | libc::MS_NOSUID) as _, None)?;
            }
            Node::Link { .. } => {},
        }
    }
    // Install links last: construction never traverses an absolute payload link.
    for (path, node) in &tree.nodes {
        if let Node::Link { target } = node { std::os::unix::fs::symlink(target, base.join(path))?; }
    }
    for path in ["tmp", "proc", "dev", "dev/shm", "run", "sys"] { std::fs::create_dir_all(base.join(path))?; }
    for path in ["null", "zero", "random", "urandom"] {
        let target = base.join("dev").join(path);
        std::fs::File::create(&target)?;
        mount(Some(&Path::new("/dev").join(path)), &target, None, libc::MS_BIND as _, None)?;
    }
    mount(Some(Path::new("tmpfs")), &base.join("tmp"), Some("tmpfs"), (libc::MS_NOSUID | libc::MS_NODEV) as _, Some("size=256m,nr_inodes=65536,mode=1777"))?;
    mount(Some(Path::new("tmpfs")), &base.join("dev/shm"), Some("tmpfs"), (libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC) as _, Some("size=64m,mode=1777"))?;
    if descriptor.permissions == PermissionProfile::Normal {
        // Preserve the reviewed normal runtime policy. These are ordinary-user
        // data/session mounts, never installation-script mounts or root authority.
        let uid = unsafe { libc::getuid() };
        let user = nix::unistd::User::from_uid(nix::unistd::Uid::from_raw(uid)).map_err(|e| std::io::Error::from_raw_os_error(e as i32))?.ok_or_else(|| SpmError::other("Authenticated runtime user is unavailable"))?;
        let home = user.dir;
        if !home.is_absolute() || home == Path::new("/") || home.components().any(|c| matches!(c, std::path::Component::ParentDir)) {
            return Err(SpmError::other("Unsafe authenticated runtime home"));
        }
        for source in [home, PathBuf::from(format!("/run/user/{uid}"))] {
            if !source.is_dir() { continue; }
            let relative = relative(&source)?;
            if tree.nodes.keys().any(|p| p == &relative || p.starts_with(&relative)) {
                return Err(SpmError::other("Payload collides with an approved user data/session mount"));
            }
            if relative.ancestors().any(|parent| matches!(tree.nodes.get(parent), Some(Node::Link { .. } | Node::File { .. }))) {
                return Err(SpmError::other("Payload symlink/file collides with an approved session mount ancestor"));
            }
            let target = base.join(relative);
            std::fs::create_dir_all(&target)?;
            mount(Some(&source), &target, None, (libc::MS_BIND | libc::MS_REC) as _, None)?;
            mount(None, &target, None, (libc::MS_REMOUNT | libc::MS_BIND | libc::MS_NOSUID | libc::MS_NODEV) as _, None)?;
        }
        let source = Path::new("/tmp/.X11-unix");
        if source.is_dir() {
            let target = base.join("tmp/.X11-unix");
            std::fs::create_dir(&target)?;
            mount(Some(source), &target, None, libc::MS_BIND as _, None)?;
            mount(None, &target, None, (libc::MS_REMOUNT | libc::MS_BIND | libc::MS_RDONLY | libc::MS_NOSUID | libc::MS_NODEV) as _, None)?;
        }
    }
    mount(None, base, None, (libc::MS_REMOUNT | libc::MS_RDONLY | libc::MS_NOSUID | libc::MS_NODEV) as _, None)?;
    Ok(root)
}

#[cfg(target_os = "linux")]
pub fn mount_process_view() -> SpmResult<()> {
    mount(Some(Path::new("proc")), Path::new("/proc"), Some("proc"), (libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC | libc::MS_RDONLY) as _, None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn absolute_cross_package_links_resolve_inside_virtual_root() {
        let links = BTreeMap::from([
            (PathBuf::from("usr/lib/python3.11/sitecustomize.py"), PathBuf::from("/etc/python3.11/sitecustomize.py")),
            (PathBuf::from("etc/python3.11/sitecustomize.py"), PathBuf::from("../../usr/share/python/sitecustomize.py")),
        ]);
        assert_eq!(resolve_links(&links, Path::new("/usr/lib/python3.11/sitecustomize.py")).unwrap(), PathBuf::from("usr/share/python/sitecustomize.py"));
    }

    #[test]
    fn symlink_parent_and_remaining_components_follow_virtual_semantics() {
        let links = BTreeMap::from([(PathBuf::from("lib"), PathBuf::from("/usr/lib"))]);
        assert_eq!(resolve_links(&links, Path::new("lib/../share/data")).unwrap(), PathBuf::from("usr/share/data"));
    }

    #[test]
    fn virtual_links_reject_escape_and_cycles() {
        let escape = BTreeMap::from([(PathBuf::from("a"), PathBuf::from("../outside"))]);
        assert!(resolve_links(&escape, Path::new("a")).is_err());
        let cycle = BTreeMap::from([(PathBuf::from("a"), PathBuf::from("/b")), (PathBuf::from("b"), PathBuf::from("a"))]);
        assert!(resolve_links(&cycle, Path::new("a")).is_err());
        assert!(relative(Path::new("/../outside")).is_err());
    }
}
