// SPDX-License-Identifier: GPL-3.0-or-later
use super::*;
use crate::integration::elf;
use std::collections::{BTreeMap, BTreeSet};

fn select(
    soname: &str,
    users: &[&elf::ElfMetadata],
    packaged: &[(PathBuf, elf::ElfMetadata)],
    symbols: Option<&BTreeSet<String>>,
    private: bool,
) -> SpmResult<(PathBuf, bool)> {
    for dir in crate::package::verify::HOST_LIBRARY_DIRS.iter().filter(|_| !private) {
        let path = Path::new(dir).join(soname);
        if !path.is_file() {
            continue;
        }
        if let Ok(metadata) = elf::inspect_elf(&path) {
            if symbols.is_none_or(|symbols| symbols.is_subset(&metadata.exported_symbols))
                && users
                    .iter()
                    .all(|user| elf::validate_compatibility(user, soname, &metadata).is_ok())
            {
                return Ok((path.canonicalize()?, true));
            }
        }
    }
    if !private && crate::package::policy::is_core_soname(soname) {
        return Err(SpmError::other(format!("{soname}: host core runtime is incompatible; a coherent foreign loader/libc recipe is required")));
    }
    for (path, metadata) in packaged {
        if symbols.is_none_or(|symbols| symbols.is_subset(&metadata.exported_symbols))
            && users
                .iter()
                .all(|user| elf::validate_compatibility(user, soname, metadata).is_ok())
        {
            return Ok((path.canonicalize()?, false));
        }
    }
    Err(SpmError::other(format!(
        "No coherent provider for {soname}; mixed architectures require separate environments"
    )))
}

/// Validate the entire inspected closure, including dependencies of selected host
/// providers. Stop at a fixed point; never silently accept an oscillating graph.
pub fn resolve_environment(
    application: &str,
    objects: Vec<PackageObject>,
) -> SpmResult<EnvironmentDescriptor> {
    match resolve_inner(application, objects.clone(), false) {
        Ok(descriptor) => {
            // A retained foreign core payload must never be exposed under the
            // host loader, even if the executable itself accepts host libc.
            match super::virtual_root::inspect(&descriptor) {
                Ok(_) => Ok(descriptor),
                Err(host_error) => resolve_inner(application, objects, true).map_err(|private_error| SpmError::other(format!(
                    "Host runtime cannot represent the payload safely: {host_error}; managed foreign runtime is incomplete: {private_error}"
                ))),
            }
        }
        Err(host_error) => resolve_inner(application, objects, true).map_err(|private_error| SpmError::other(format!(
            "Host runtime is incompatible: {host_error}; managed foreign runtime is incomplete: {private_error}"
        ))),
    }
}

fn resolve_inner(application: &str, objects: Vec<PackageObject>, private: bool) -> SpmResult<EnvironmentDescriptor> {
    let mut packaged = Vec::new();
    for object in &objects {
        packaged.extend(crate::package::fetch::elf_scan::scan_elf_metadata(
            &object.root,
        )?);
    }
    if private {
        let host = elf::inspect_elf(Path::new("/proc/self/exe"))?.architecture;
        if packaged.iter().any(|(_, metadata)| metadata.architecture != host) {
            return Err(SpmError::other("Foreign runtime architecture requires an explicit emulation adapter"));
        }
        super::foreign::validate_cohort(&objects, &packaged)?;
    }
    let mut previous = BTreeMap::<String, (PathBuf, bool)>::new();
    let mut converged = false;
    let mut extra_symbols = BTreeMap::<String, BTreeSet<String>>::new();
    for _ in 0..64 {
        let mut consumers = packaged.clone();
        for (path, _) in previous.values() {
            if !consumers.iter().any(|(p, _)| p == path) {
                consumers.push((path.clone(), elf::inspect_elf(path)?));
            }
        }
        let mut needs: BTreeMap<String, Vec<&elf::ElfMetadata>> = BTreeMap::new();
        for (path, consumer) in &consumers {
            if consumer.legacy_rpath {
                return Err(SpmError::other(format!(
                    "{}: legacy RPATH requires an explicit compatibility recipe",
                    path.display()
                )));
            }
            if let Some(interpreter) = &consumer.interpreter {
                let interpreter_path = Path::new(interpreter);
                if !interpreter_path.is_absolute() {
                    return Err(SpmError::other("ELF interpreter must be absolute"));
                }
                let name = interpreter_path
                    .file_name()
                    .and_then(|s| s.to_str())
                    .ok_or_else(|| SpmError::other("Invalid interpreter path"))?;
                let loader = if private {
                    packaged.iter().find(|(_, metadata)| metadata.soname.as_deref() == Some(name))
                        .map(|(_, metadata)| metadata.clone()).ok_or_else(|| SpmError::other(format!("Missing packaged ELF interpreter {interpreter}")))?
                } else { elf::inspect_elf(interpreter_path).map_err(|error| {
                    SpmError::other(format!(
                        "Host interpreter unavailable: {interpreter}: {error}"
                    ))
                })? };
                if loader.architecture != consumer.architecture {
                    return Err(SpmError::other("ELF interpreter architecture mismatch"));
                }
                needs.entry(name.into()).or_default().push(consumer);
            }
            for soname in &consumer.needed {
                if soname.contains('/') || soname == "." || soname == ".." {
                    return Err(SpmError::other("Unsafe library name"));
                }
                needs.entry(soname.clone()).or_default().push(consumer);
            }
        }
        if private {
            for (_, metadata) in &packaged {
                if let Some(soname) = &metadata.soname { needs.entry(soname.clone()).or_default().push(metadata); }
            }
        }
        let mut next = BTreeMap::new();
        for (soname, users) in needs {
            next.insert(
                soname.clone(),
                select(&soname, &users, &packaged, extra_symbols.get(&soname), private)?,
            );
        }
        // Interpreter is chosen by the kernel, independently of LD_LIBRARY_PATH.
        for (_, consumer) in &consumers {
            if let Some(interpreter) = &consumer.interpreter {
                let path = Path::new(interpreter);
                let name = path.file_name().unwrap().to_string_lossy();
                if !private && next.get(name.as_ref()).is_none_or(|(selected, host)| {
                    !host || path.canonicalize().ok().as_ref() != Some(selected)
                }) {
                    return Err(SpmError::other(
                        "Selected core runtime differs from the kernel's ELF interpreter",
                    ));
                }
            }
        }
        // Newly selected host libraries can introduce transitive dependencies.
        // Expand them on the next fixed-point iteration before validating each
        // executable's symbol scope; absence here is not an unsatisfied graph.
        let mut expanding = false;
        for (path, _) in next.values() {
            let metadata = elf::inspect_elf(path)?;
            if metadata.needed.iter().any(|name| !next.contains_key(name)) {
                expanding = true;
                break;
            }
        }
        if expanding {
            previous = next;
            continue;
        }
        let mut adjusted = false;
        let mut missing_symbols = BTreeSet::new();
        // Each packaged executable has its own process symbol scope. An unrelated
        // executable in the same package cannot satisfy its imports.
        let roots: Vec<_> = packaged
            .iter()
            .filter(|(_, metadata)| metadata.soname.is_none())
            .map(|(_, metadata)| metadata)
            .collect();
        for root in roots {
            let mut loaded = vec![(*root).clone()];
            let mut queue = root.needed.clone();
            if let Some(interpreter) = &root.interpreter {
                queue.push(
                    Path::new(interpreter)
                        .file_name()
                        .unwrap()
                        .to_string_lossy()
                        .into_owned(),
                );
            }
            let mut seen = BTreeSet::new();
            while let Some(soname) = queue.pop() {
                if !seen.insert(soname.clone()) {
                    continue;
                }
                let (path, _) = next.get(&soname).ok_or_else(|| {
                    SpmError::other(format!("Missing selected provider {soname}"))
                })?;
                let metadata = elf::inspect_elf(path)?;
                queue.extend(metadata.needed.clone());
                loaded.push(metadata);
            }
            let exported: BTreeSet<_> = loaded
                .iter()
                .flat_map(|metadata| metadata.exported_symbols.iter().cloned())
                .collect();
            let required: BTreeSet<_> = loaded
                .iter()
                .flat_map(|metadata| metadata.required_symbols.iter().cloned())
                .collect();
            for symbol in required.difference(&exported) {
                missing_symbols.insert(symbol.clone());
                let fallback = packaged.iter().find(|(_, metadata)| {
                    metadata.exported_symbols.contains(symbol)
                        && metadata
                            .soname
                            .as_ref()
                            .is_some_and(|name| seen.contains(name))
                });
                let Some((_, metadata)) = fallback else {
                    return Err(SpmError::other(format!(
                        "No selected runtime provider exports required symbol {symbol}"
                    )));
                };
                let soname = metadata.soname.as_ref().unwrap();
                adjusted |= extra_symbols
                    .entry(soname.clone())
                    .or_default()
                    .insert(symbol.clone());
            }
        }
        if !adjusted && !missing_symbols.is_empty() {
            return Err(SpmError::other(format!(
                "Cannot satisfy required symbols with one coherent provider: {}",
                missing_symbols.into_iter().collect::<Vec<_>>().join(", ")
            )));
        }
        if !adjusted && next == previous {
            converged = true;
            break;
        }
        previous = next;
    }
    if !converged {
        return Err(SpmError::other("Dependency provider selection did not converge; explicit compatibility recipe required"));
    }
    let providers: Vec<_> = previous
        .into_iter()
        .map(|(soname, (path, host))| {
            Ok(Provider {
                soname,
                digest: crate::util::hash::hash_bytes(&std::fs::read(&path)?),
                path,
                host,
            })
        })
        .collect::<SpmResult<_>>()?;
    let mode = if providers.iter().all(|p| p.host) {
        RuntimeMode::Direct
    } else {
        RuntimeMode::Compatibility
    };
    let mut interpreters = Vec::new();
    for (executable, metadata) in &packaged {
        if let Some(requested) = &metadata.interpreter {
            let requested = PathBuf::from(requested);
            let canonical = if private {
                let name = requested.file_name().and_then(|name| name.to_str()).ok_or_else(|| SpmError::other("Invalid interpreter name"))?;
                providers.iter().find(|provider| provider.soname == name).ok_or_else(|| SpmError::other("Missing private interpreter provider"))?.path.clone()
            } else { requested.canonicalize()? };
            interpreters.push(InterpreterBinding {
                executable: executable.clone(),
                requested,
                digest: crate::util::hash::hash_bytes(&std::fs::read(&canonical)?),
                canonical,
            });
        }
    }
    let mut descriptor = EnvironmentDescriptor { runtime: Default::default(), interpreters, schema: 1, application: application.into(), mode, permissions: PermissionProfile::Normal, limits: None, objects, providers,
        warnings: vec!["Dynamic plugins, dlopen names, graphics drivers and nested runtimes require application-specific testing".into()] };
    if private {
        descriptor.runtime.foreign_runtime = true;
        descriptor.runtime.managed_root = true;
        descriptor.runtime.reasons.push("Complete private runtime selected from managed package objects; kernel ELF interpreter and libraries are bound inside a read-only root, without replacing host libc".into());
    }
    descriptor.validate()?;
    if private { super::foreign::validate(&descriptor)?; }
    Ok(descriptor)
}
