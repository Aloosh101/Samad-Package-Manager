// SPDX-License-Identifier: GPL-3.0-or-later
//! Process-scoped dynamic loader wrappers outside immutable store objects.
use crate::error::{SpmError, SpmResult};
use std::collections::BTreeMap;
use std::io::Write;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

pub fn wrappers_dir() -> PathBuf {
    crate::config::paths::db_base().join("runtime")
}
#[derive(serde::Serialize, serde::Deserialize)]
struct WrapperMetadata {
    executable: PathBuf,
    libraries: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    wrapper_root: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    store_root: Option<PathBuf>,
}
fn path_for_script(script: &[u8]) -> PathBuf {
    wrappers_dir().join(blake3::hash(script).to_hex().as_str())
}
fn quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}
fn legacy_wrapper_script(executable: &Path, libraries: &std::ffi::OsStr) -> SpmResult<Vec<u8>> {
    let executable = executable.to_str().ok_or_else(|| {
        SpmError::other("Non-UTF8 executable path is unsupported by shell wrappers")
    })?;
    let libraries = libraries
        .to_str()
        .ok_or_else(|| SpmError::other("Non-UTF8 loader path is unsupported by shell wrappers"))?;
    let metadata = serde_json::to_string(&WrapperMetadata {
        executable: executable.into(),
        libraries: libraries.into(),
        wrapper_root: None,
        store_root: None,
    })?;
    Ok(format!(
        "#!/bin/sh\n# SPM runtime wrapper\n# {metadata}\nLD_LIBRARY_PATH={} exec {} \"$@\"\n",
        quote(libraries),
        quote(executable)
    )
    .into_bytes())
}
const WRAPPER_MAGIC: &[u8; 8] = b"SPMRUN01";
fn encode_wrapper(
    worker: &[u8],
    executable: &Path,
    libraries: &std::ffi::OsStr,
) -> SpmResult<Vec<u8>> {
    encode_wrapper_at(
        worker,
        executable,
        libraries,
        &wrappers_dir(),
        &super::store::store_dir(),
    )
}
fn encode_wrapper_at(
    worker: &[u8],
    executable: &Path,
    libraries: &std::ffi::OsStr,
    wrapper_root: &Path,
    store_root: &Path,
) -> SpmResult<Vec<u8>> {
    if !worker.starts_with(b"\x7fELF") {
        return Err(SpmError::other("Runtime worker is not ELF"));
    }
    let metadata = serde_json::to_vec(&WrapperMetadata {
        executable: executable.to_owned(),
        libraries: libraries
            .to_str()
            .ok_or_else(|| SpmError::other("Non-UTF8 library path"))?
            .into(),
        wrapper_root: Some(wrapper_root.into()),
        store_root: Some(store_root.into()),
    })?;
    if metadata.len() > 65536 {
        return Err(SpmError::other("Runtime descriptor too large"));
    }
    let mut result = worker.to_vec();
    result.extend_from_slice(&metadata);
    result.extend_from_slice(&(metadata.len() as u64).to_le_bytes());
    result.extend_from_slice(WRAPPER_MAGIC);
    Ok(result)
}
fn decode_wrapper(bytes: &[u8]) -> SpmResult<WrapperMetadata> {
    if bytes.len() < 20 || !bytes.starts_with(b"\x7fELF") || !bytes.ends_with(WRAPPER_MAGIC) {
        return Err(SpmError::other("Invalid native runtime wrapper"));
    }
    let length = u64::from_le_bytes(bytes[bytes.len() - 16..bytes.len() - 8].try_into().unwrap());
    if length > 65536 || length as usize > bytes.len() - 20 {
        return Err(SpmError::other("Invalid runtime descriptor size"));
    }
    Ok(serde_json::from_slice(
        &bytes[bytes.len() - 16 - length as usize..bytes.len() - 16],
    )?)
}
fn wrapper_script(executable: &Path, libraries: &std::ffi::OsStr) -> SpmResult<Vec<u8>> {
    let helper = std::env::current_exe()?.with_file_name("spm-runtime-worker");
    let metadata = std::fs::symlink_metadata(&helper)?;
    if !metadata.is_file() || metadata.uid() != 0 || metadata.mode() & 0o022 != 0 {
        return Err(SpmError::other(
            "Runtime worker must be a trusted root-owned executable",
        ));
    }
    encode_wrapper(&std::fs::read(helper)?, executable, libraries)
}
/// Entry point for immutable ELF wrappers; argv and exit status pass through exec.
pub fn run_native_wrapper() -> SpmResult<()> {
    use std::os::unix::process::CommandExt;
    let path = std::env::current_exe()?;
    let bytes = std::fs::read(&path)?;
    let target = validate_native_descriptor(&path, &bytes)?
        .ok_or_else(|| SpmError::other("Runtime worker must run as a validated SPM wrapper"))?;
    let info = decode_wrapper(&bytes)?;
    let mut command = std::process::Command::new(target);
    command
        .args(std::env::args_os().skip(1))
        .env("LD_LIBRARY_PATH", info.libraries);
    Err(command.exec().into())
}
fn validate_native_descriptor(path: &Path, bytes: &[u8]) -> SpmResult<Option<PathBuf>> {
    let metadata = std::fs::symlink_metadata(path)?;
    if !metadata.is_file()
        || (metadata.uid() != 0 && metadata.uid() != unsafe { libc::geteuid() })
        || metadata.mode() & 0o222 != 0
    {
        return Ok(None);
    }
    let info = decode_wrapper(bytes)?;
    let root = info
        .wrapper_root
        .ok_or_else(|| SpmError::other("Runtime installation root missing"))?;
    let store = info
        .store_root
        .ok_or_else(|| SpmError::other("Runtime store root missing"))?;
    if !root.is_absolute()
        || !store.is_absolute()
        || path.parent() != Some(root.as_path())
        || path.file_name().and_then(|s| s.to_str()) != Some(blake3::hash(bytes).to_hex().as_str())
    {
        return Ok(None);
    }
    let target = info.executable.canonicalize()?;
    let store = store.canonicalize()?;
    if target == store || !target.starts_with(store) {
        return Ok(None);
    }
    Ok(Some(target))
}
/// Generate immutable executable wrappers. Return original store path -> wrapper path.
pub fn prepare_wrappers(
    store: &Path,
    dependencies: &[PathBuf],
) -> SpmResult<BTreeMap<PathBuf, PathBuf>> {
    let issues = super::verify::verify_elf_tree(store, dependencies)?;
    if !issues.is_empty() {
        return Err(SpmError::other(format!(
            "ELF dependency validation failed: {}",
            issues.join("; ")
        )));
    }
    let mut roots = vec![store.to_path_buf()];
    roots.extend_from_slice(dependencies);
    let private = crate::integration::elf::loader_library_path(&roots)?;
    let mut directories: Vec<_> = std::env::split_paths(&private)
        .filter(|path| !path.as_os_str().is_empty())
        .collect();
    directories.extend(
        super::verify::HOST_LIBRARY_DIRS
            .iter()
            .map(PathBuf::from)
            .filter(|path| path.is_dir()),
    );
    let libraries =
        std::env::join_paths(directories).map_err(|error| SpmError::other(error.to_string()))?;
    // Validate the provider the loader will actually open, in search order.
    // Merely finding some compatible SONAME elsewhere in the closure is unsafe.
    let search: Vec<_> = std::env::split_paths(&libraries).collect();
    for root in &roots {
        for (path, consumer) in super::fetch::elf_scan::scan_elf_metadata(root)? {
            if consumer.legacy_rpath {
                return Err(SpmError::other(format!("{} uses legacy DT_RPATH before the private loader environment; rebuild with RUNPATH or remove the legacy path before packaging", path.display())));
            }
            for soname in &consumer.needed {
                if Path::new(soname).components().count() != 1 {
                    return Err(SpmError::invalid_format("Unsafe ELF library name"));
                }
                let provider = search
                    .iter()
                    .map(|directory| directory.join(soname))
                    .find(|path| path.exists())
                    .ok_or_else(|| {
                        SpmError::other(format!("No loader-visible provider for {soname}"))
                    })?;
                crate::integration::elf::validate_compatibility(
                    &consumer,
                    soname,
                    &crate::integration::elf::inspect_elf(&provider)?,
                )
                .map_err(|error| {
                    SpmError::other(format!(
                        "{}: loader provider {} is incompatible: {error}",
                        path.display(),
                        provider.display()
                    ))
                })?;
            }
        }
    }
    let mut result = BTreeMap::new();
    for (executable, metadata) in super::fetch::elf_scan::scan_elf_metadata(store)? {
        if metadata.needed.is_empty()
            || metadata.soname.is_some()
            || std::fs::metadata(&executable)?.mode() & 0o111 == 0
        {
            continue;
        }
        let script = wrapper_script(&executable, &libraries)?;
        let target = path_for_script(&script);
        std::fs::create_dir_all(wrappers_dir())?;
        let directory = std::fs::symlink_metadata(wrappers_dir())?;
        if !directory.is_dir()
            || directory.uid() != unsafe { libc::geteuid() }
            || directory.mode() & 0o022 != 0
        {
            return Err(SpmError::other(
                "Unsafe SPM runtime wrapper directory ownership",
            ));
        }
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o555)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&target)
        {
            Ok(mut file) => {
                file.write_all(&script)?;
                file.sync_all()?;
                file.set_permissions(std::fs::Permissions::from_mode(0o555))?;
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                let metadata = std::fs::symlink_metadata(&target)?;
                if !metadata.is_file()
                    || metadata.uid() != directory.uid()
                    || metadata.mode() & 0o222 != 0
                    || std::fs::read(&target)? != script
                {
                    return Err(SpmError::other(
                        "Runtime wrapper collision or unsafe existing wrapper",
                    ));
                }
            }
            Err(error) => return Err(error.into()),
        }
        result.insert(executable, target);
    }
    Ok(result)
}
/// Validate owner, exact content hash, canonical store target and script metadata.
pub fn managed_wrapper_target(path: &Path) -> SpmResult<Option<PathBuf>> {
    if path.parent() != Some(wrappers_dir().as_path()) {
        return Ok(None);
    }
    let metadata = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    if !metadata.is_file()
        || (metadata.uid() != 0 && metadata.uid() != unsafe { libc::geteuid() })
        || metadata.mode() & 0o222 != 0
    {
        return Ok(None);
    }
    let bytes = std::fs::read(path)?;
    if path_for_script(&bytes) != path {
        return Ok(None);
    }
    let info = if bytes.ends_with(WRAPPER_MAGIC) {
        return validate_native_descriptor(path, &bytes);
    } else {
        // Read-only recognition permits upgrades/removal of legacy shell wrappers.
        let text = std::str::from_utf8(&bytes)
            .map_err(|_| SpmError::other("Invalid legacy wrapper UTF8"))?;
        let Some(line) = text.lines().nth(2).and_then(|line| line.strip_prefix("# ")) else {
            return Ok(None);
        };
        let info: WrapperMetadata = serde_json::from_str(line)?;
        if legacy_wrapper_script(&info.executable, std::ffi::OsStr::new(&info.libraries))? != bytes
        {
            return Ok(None);
        }
        info
    };
    let target = info.executable.canonicalize()?;
    let root = super::store::store_dir().canonicalize()?;
    if !target.starts_with(root) {
        return Ok(None);
    }
    Ok(Some(target))
}
pub fn is_managed_wrapper(path: &Path) -> bool {
    managed_wrapper_target(path).is_ok_and(|target| target.is_some())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn wrapper_execution_uses_embedded_installation_not_callers_database() {
        let temp = tempfile::tempdir().unwrap();
        let runtime = temp.path().join("runtime");
        let store = temp.path().join("store");
        std::fs::create_dir_all(&runtime).unwrap();
        std::fs::create_dir_all(&store).unwrap();
        let target = store.join("program");
        std::fs::write(&target, b"fixture").unwrap();
        let bytes = encode_wrapper_at(
            b"\x7fELFfixture",
            &target,
            std::ffi::OsStr::new(""),
            &runtime,
            &store,
        )
        .unwrap();
        let path = runtime.join(blake3::hash(&bytes).to_hex().as_str());
        std::fs::write(&path, &bytes).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o555)).unwrap();
        assert_ne!(path.parent().unwrap(), wrappers_dir());
        assert_eq!(
            validate_native_descriptor(&path, &bytes).unwrap(),
            Some(target)
        );
    }
    #[test]
    fn native_wrapper_embeds_exact_paths_without_shell_interpretation() {
        let bytes = encode_wrapper(
            b"\x7fELFfixture",
            Path::new("/store/a'b/program"),
            std::ffi::OsStr::new("/store/lib's"),
        )
        .unwrap();
        assert!(bytes.starts_with(b"\x7fELF"));
        assert!(!bytes.starts_with(b"#!/bin/sh"));
        let info = decode_wrapper(&bytes).unwrap();
        assert_eq!(info.executable, Path::new("/store/a'b/program"));
        assert_eq!(info.libraries, "/store/lib's");
        let mut truncated = bytes.clone();
        truncated.pop();
        assert!(decode_wrapper(&truncated).is_err());
    }
    #[test]
    fn wrapper_quotes_paths_and_preserves_arguments() {
        let script = legacy_wrapper_script(
            Path::new("/store/a'b/program"),
            std::ffi::OsStr::new("/store/lib's"),
        )
        .unwrap();
        let text = String::from_utf8(script).unwrap();
        assert!(text.contains("'/store/a'\\''b/program'"));
        assert!(text.contains("LD_LIBRARY_PATH='/store/lib'\\''s'"));
        assert!(text.ends_with(" \"$@\"\n"));
    }
}
