// SPDX-License-Identifier: GPL-3.0-or-later
//! Closed GNU runtime cohorts. This grants compatibility, never host authority.
use super::*;
use crate::integration::elf;

fn glibc_component(name: &str) -> bool {
    crate::package::policy::is_core_soname(name)
        && !matches!(name, "libgcc_s.so.1" | "libcrypt.so.1" | "libnsl.so.1")
}

pub(crate) fn validate_cohort(objects: &[PackageObject], files: &[(PathBuf, elf::ElfMetadata)]) -> SpmResult<()> {
    let libc = files.iter().find(|(_, metadata)| metadata.soname.as_deref() == Some("libc.so.6"))
        .ok_or_else(|| SpmError::other("A private GNU runtime requires packaged libc.so.6"))?;
    let owner = |path: &Path| objects.iter().find(|object| path.starts_with(&object.root));
    let basis = owner(&libc.0).ok_or_else(|| SpmError::other("Private libc is outside managed objects"))?;
    for (path, metadata) in files {
        if !metadata.soname.as_deref().is_some_and(glibc_component) { continue; }
        let object = owner(path).ok_or_else(|| SpmError::other("Private runtime component is outside managed objects"))?;
        if object.repository != basis.repository || object.version != basis.version
            || object.format != basis.format || object.architecture != basis.architecture {
            return Err(SpmError::other("GNU runtime components must belong to one repository, format, architecture and exact package version; mixing libc/loader cohorts is unsupported"));
        }
    }
    Ok(())
}

/// Reconstruct the bindings and dependency checks, rather than trusting the
/// serialized foreign_runtime flag as permission to mount arbitrary core files.
pub fn validate(descriptor: &EnvironmentDescriptor) -> SpmResult<()> {
    descriptor.validate()?;
    if !descriptor.runtime.foreign_runtime { return Ok(()); }
    let mut packaged = Vec::new();
    for object in &descriptor.objects {
        if crate::util::hash::hash_dir(&object.root)? != object.hash { return Err(SpmError::other("Private runtime object content changed")); }
        packaged.extend(crate::package::fetch::elf_scan::scan_elf_metadata(&object.root)?);
    }
    validate_cohort(&descriptor.objects, &packaged)?;
    let host = elf::inspect_elf(Path::new("/proc/self/exe"))?.architecture;
    let mut selected = std::collections::BTreeMap::new();
    for provider in &descriptor.providers {
        if provider.host || !packaged.iter().any(|(path, metadata)| path == &provider.path && metadata.soname.as_deref() == Some(&provider.soname)) {
            return Err(SpmError::other("Foreign runtime provider is not a packaged ELF with the selected SONAME"));
        }
        let metadata = elf::inspect_elf(&provider.path)?;
        if metadata.architecture != host || crate::util::hash::hash_bytes(&std::fs::read(&provider.path)?) != provider.digest {
            return Err(SpmError::other("Foreign runtime provider architecture/content changed"));
        }
        if selected.insert(provider.soname.as_str(), metadata).is_some() { return Err(SpmError::other("Duplicate foreign runtime provider")); }
    }
    let tree = super::virtual_root::inspect(descriptor)?;
    for (path, consumer) in &packaged {
        for name in &consumer.needed {
            let provider = selected.get(name.as_str()).ok_or_else(|| SpmError::other(format!("Incomplete foreign runtime: {name}")))?;
            elf::validate_compatibility(consumer, name, provider)?;
        }
        if let Some(requested) = &consumer.interpreter {
            let binding = descriptor.interpreters.iter().find(|binding| binding.executable == *path && binding.requested == Path::new(requested))
                .ok_or_else(|| SpmError::other("Missing private kernel interpreter binding"))?;
            let (source, _) = tree.file(Path::new(requested))?.ok_or_else(|| SpmError::other("Kernel interpreter is absent from managed root"))?;
            let name = Path::new(requested).file_name().and_then(|name| name.to_str()).ok_or_else(|| SpmError::other("Invalid private interpreter"))?;
            if !descriptor.providers.iter().any(|provider| provider.soname == name && provider.path == source) {
                return Err(SpmError::other("Private interpreter is not the selected loader provider"));
            }
            if source != binding.canonical || crate::util::hash::hash_bytes(&std::fs::read(&source)?) != binding.digest {
                return Err(SpmError::other("Kernel interpreter does not match the selected private loader"));
            }
        }
    }
    for (_, root) in packaged.iter().filter(|(_, metadata)| metadata.soname.is_none()) {
        let mut loaded = vec![root];
        let mut pending = root.needed.clone();
        if let Some(interpreter) = &root.interpreter {
            pending.push(Path::new(interpreter).file_name().unwrap().to_string_lossy().into_owned());
        }
        let mut seen = std::collections::BTreeSet::new();
        while let Some(name) = pending.pop() {
            if !seen.insert(name.clone()) { continue; }
            let metadata = selected.get(name.as_str()).ok_or_else(|| SpmError::other("Incomplete private process symbol scope"))?;
            pending.extend(metadata.needed.clone());
            loaded.push(metadata);
        }
        let exported: std::collections::BTreeSet<_> = loaded.iter().flat_map(|metadata| metadata.exported_symbols.iter()).collect();
        if loaded.iter().flat_map(|metadata| metadata.required_symbols.iter()).any(|symbol| !exported.contains(symbol)) {
            return Err(SpmError::other("Private process symbol scope has unresolved imports"));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn fixture(root: &Path) -> EnvironmentDescriptor {
        let binary = Path::new("/usr/bin/true");
        let metadata = elf::inspect_elf(binary).unwrap();
        let interpreter = PathBuf::from(metadata.interpreter.unwrap());
        let libc = crate::package::verify::HOST_LIBRARY_DIRS.iter().map(|dir| Path::new(dir).join("libc.so.6")).find(|path| path.is_file()).unwrap();
        for (source, target) in [(binary.to_path_buf(), root.join("usr/bin/fixture")), (libc, root.join("usr/lib/libc.so.6")), (interpreter.clone(), root.join(interpreter.strip_prefix("/").unwrap()))] {
            std::fs::create_dir_all(target.parent().unwrap()).unwrap();
            let mut bytes = std::fs::read(source).unwrap();
            // A distinct immutable fixture, without changing ELF load segments.
            bytes.extend_from_slice(b"SPM-private-runtime-fixture");
            std::fs::write(&target, bytes).unwrap();
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(target, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let object = PackageObject { format: crate::types::PackageFormat::Sam, name: "fixture".into(), version: "1".into(), repository: "fixture".into(), architecture: std::env::consts::ARCH.into(), root: root.to_path_buf(), hash: crate::util::hash::hash_dir(root).unwrap() };
        super::super::resolve::resolve_environment("fixture", vec![object]).unwrap()
    }
    #[test]
    fn foreign_cohort_selects_private_root_and_revalidates_without_host_replacement() {
        let root = tempfile::tempdir().unwrap();
        let descriptor = fixture(root.path());
        assert!(descriptor.runtime.foreign_runtime && descriptor.runtime.managed_root);
        assert!(descriptor.providers.iter().all(|provider| !provider.host && provider.path.starts_with(root.path())));
        assert_eq!(descriptor.mode, RuntimeMode::Compatibility);
        super::super::launch::revalidate(&descriptor).unwrap();
        super::super::virtual_root::build(&descriptor).unwrap();
        let mut unsafe_descriptor = descriptor.clone();
        unsafe_descriptor.runtime.managed_root = false;
        assert!(unsafe_descriptor.validate().is_err());
        let mut missing = descriptor.clone();
        missing.providers.retain(|provider| provider.soname != "libc.so.6");
        assert!(validate(&missing).is_err());
        let mut mixed = descriptor.clone();
        mixed.providers[0].host = true;
        assert!(validate(&mixed).is_err());
        std::fs::write(&descriptor.interpreters[0].canonical, b"changed loader").unwrap();
        assert!(super::super::launch::revalidate(&descriptor).is_err());
    }
    #[test]
    fn missing_or_inconsistent_cohorts_fail_before_activation() {
        let root = tempfile::tempdir().unwrap();
        let descriptor = fixture(root.path());
        let files = crate::package::fetch::elf_scan::scan_elf_metadata(root.path()).unwrap();
        let mut objects = descriptor.objects.clone();
        let loader = descriptor.interpreters[0].canonical.clone();
        let mut conflicting = objects[0].clone();
        conflicting.root = loader.parent().unwrap().to_path_buf();
        conflicting.version = "different".into();
        objects.insert(0, conflicting);
        assert!(validate_cohort(&objects, &files).is_err());
        assert!(validate_cohort(&objects, &[]).is_err());
    }
    #[test]
    #[ignore = "requires a matching release worker and unprivileged namespaces; temporary fixture only"]
    fn private_runtime_executes_through_managed_kernel_interpreter() {
        let root = tempfile::tempdir().unwrap();
        let mut descriptor = fixture(root.path());
        let worker = std::env::var_os("SPM_TEST_RUNTIME_WORKER").expect("set SPM_TEST_RUNTIME_WORKER to matching worker");
        for (permissions, level) in [(PermissionProfile::Normal, crate::package::sandbox::SandboxLevel::None), (PermissionProfile::Restricted, crate::package::sandbox::SandboxLevel::Strict)] {
            descriptor.permissions = permissions;
            let builder = crate::package::sandbox::SandboxBuilder::new(level).virtual_environment(descriptor.clone())
                .set_env("LD_LIBRARY_PATH".into(), "/spm-libraries".into());
            let request = crate::package::sandbox::worker::WorkerRequest { builder, command: "/usr/bin/fixture".into(), args: Vec::new() };
            let result = std::process::Command::new(&worker).env_clear().arg(serde_json::to_string(&request).unwrap()).output().unwrap();
            assert!(result.status.success(), "private runtime execution failed: {}", String::from_utf8_lossy(&result.stderr));
        }
    }

}
