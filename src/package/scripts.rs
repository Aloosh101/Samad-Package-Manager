// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 astech team

use std::fs;
use std::io::Read;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::config::paths;
use crate::error::{SpmError, SpmResult};
use crate::package::store::sanitize_relative;

const SCRIPT_TIMEOUT_SECS: u64 = 30;

#[derive(Debug, Default, Clone, serde::Serialize, serde::Deserialize)]
pub struct Scripts {
    pub preinst: Option<String>,
    pub postinst: Option<String>,
    pub prerm: Option<String>,
    pub postrm: Option<String>,
}

impl Scripts {
    pub fn is_empty(&self) -> bool {
        self.preinst.is_none()
            && self.postinst.is_none()
            && self.prerm.is_none()
            && self.postrm.is_none()
    }
}

fn read_script(path: &Path) -> SpmResult<Option<String>> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    if !metadata.is_file() || metadata.len() > 16 * 1024 * 1024 {
        return Err(SpmError::invalid_format(
            "Unsafe or oversized package script",
        ));
    }
    let bytes = crate::package::extract::read_bounded(fs::File::open(path)?, 16 * 1024 * 1024)?;
    Ok(Some(String::from_utf8(bytes).map_err(|_| {
        SpmError::invalid_format("Package script is not UTF-8")
    })?))
}

pub fn extract_deb_scripts(path: &str, scripts_dir: &str) -> SpmResult<Scripts> {
    extract_deb_scripts_fallback(path, scripts_dir)
}

fn extract_deb_scripts_fallback(path: &str, scripts_dir: &str) -> SpmResult<Scripts> {
    let mut file = fs::File::open(path)
        .map_err(|e| SpmError::invalid_format(format!("Failed to open .deb file {path}: {e}")))?;
    let mut magic = [0u8; 8];
    file.read_exact(&mut magic)
        .map_err(|e| SpmError::invalid_format(format!("Failed to read ar magic: {e}")))?;
    if &magic != b"!<arch>\n" {
        return Err(SpmError::invalid_format(
            "Invalid .deb file: not an ar archive",
        ));
    }

    fn read_ar_header(reader: &mut dyn Read) -> SpmResult<Option<(String, usize)>> {
        let mut header = [0u8; 60];
        match reader.read_exact(&mut header) {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
            Err(e) => return Err(SpmError::other(format!("Failed to read ar header: {e}"))),
        }
        let name = String::from_utf8_lossy(&header[0..16]).trim().to_string();
        if &header[58..60] != b"`\n" {
            return Err(SpmError::invalid_format("Invalid DEB ar header"));
        }
        let size_str = std::str::from_utf8(&header[48..58])
            .map_err(|_| SpmError::invalid_format("Invalid DEB member size"))?
            .trim();
        let size: usize = size_str
            .parse()
            .map_err(|_| SpmError::invalid_format("Invalid DEB member size"))?;
        Ok(Some((name, size)))
    }

    fn read_ar_data(reader: &mut dyn Read, size: usize) -> SpmResult<Vec<u8>> {
        let mut data = vec![0u8; size];
        reader
            .read_exact(&mut data)
            .map_err(|e| SpmError::other(format!("Failed to read ar data: {e}")))?;
        if size % 2 == 1 {
            let mut pad = [0u8; 1];
            reader
                .read_exact(&mut pad)
                .map_err(|e| SpmError::other(format!("Failed to read ar padding: {e}")))?;
        }
        Ok(data)
    }

    let scripts_dir = PathBuf::from(scripts_dir);
    fs::create_dir_all(&scripts_dir)?;

    let mut found = false;
    let mut members = 0;
    let mut seen = std::collections::HashSet::new();
    while let Some((name, size)) = read_ar_header(&mut file)? {
        members += 1;
        if members > 64 || size as u64 > 4 * 1024 * 1024 * 1024u64 {
            return Err(SpmError::invalid_format(
                "DEB archive exceeds script inspection limits",
            ));
        }
        if name.starts_with("control.tar") {
            if size > 16 * 1024 * 1024 {
                return Err(SpmError::invalid_format(
                    "Control archive exceeds resource limit",
                ));
            }
            let data = read_ar_data(&mut file, size)?;
            found = true;
            let decompressed;
            if data.starts_with(&[0x28, 0xB5, 0x2F, 0xFD]) {
                let mut decoder = zstd::Decoder::new(&data[..])
                    .map_err(|e| SpmError::compression(format!("zstd init: {e}")))?;
                decompressed =
                    crate::package::extract::read_bounded(&mut decoder, 16 * 1024 * 1024)?;
            } else if data.starts_with(&[0xFD, 0x37, 0x7A, 0x58, 0x5A]) {
                let mut decoder = xz2::read::XzDecoder::new(&data[..]);
                decompressed =
                    crate::package::extract::read_bounded(&mut decoder, 16 * 1024 * 1024)?;
            } else if name.trim_end_matches('/') == "control.tar" {
                if data.len() > 16 * 1024 * 1024 {
                    return Err(SpmError::invalid_format(
                        "Control archive exceeds resource limit",
                    ));
                }
                decompressed = data;
            } else {
                let mut decoder = flate2::read::GzDecoder::new(&data[..]);
                decompressed =
                    crate::package::extract::read_bounded(&mut decoder, 16 * 1024 * 1024)?;
            }
            if !decompressed.is_empty() {
                let mut archive = tar::Archive::new(&decompressed[..]);
                for entry in archive.entries()? {
                    let mut entry = entry?;
                    if let Ok(name) = entry.path().map(|p| p.to_string_lossy().to_string()) {
                        let clean = name.strip_prefix("./").unwrap_or(&name);
                        if clean == "preinst"
                            || clean == "postinst"
                            || clean == "prerm"
                            || clean == "postrm"
                        {
                            if !entry.header().entry_type().is_file()
                                || entry.size() > 16 * 1024 * 1024
                                || !seen.insert(clean.to_owned())
                            {
                                return Err(SpmError::invalid_format(
                                    "DEB scripts must be unique bounded regular files",
                                ));
                            }
                            let target = scripts_dir.join(clean);
                            sanitize_relative(&target)?;
                            entry.unpack(&target)?;
                        }
                    }
                }
            }
            break;
        } else {
            let skipped = std::io::copy(
                &mut std::io::Read::by_ref(&mut file).take(size as u64),
                &mut std::io::sink(),
            )?;
            if skipped != size as u64 {
                return Err(SpmError::invalid_format("Truncated DEB archive member"));
            }
            if size % 2 == 1 {
                let mut padding = [0u8; 1];
                file.read_exact(&mut padding)?;
            }
        }
    }
    if !found {
        return Err(SpmError::invalid_format("Missing DEB control archive"));
    }

    let mut scripts = Scripts::default();
    for script_name in &["preinst", "postinst", "prerm", "postrm"] {
        let script_path = scripts_dir.join(script_name);
        {
            let content = read_script(&script_path)?;
            match *script_name {
                "preinst" => scripts.preinst = content,
                "postinst" => scripts.postinst = content,
                "prerm" => scripts.prerm = content,
                "postrm" => scripts.postrm = content,
                _ => {}
            }
        }
    }

    Ok(scripts)
}

pub fn extract_sam_scripts(sam_path: &str, scripts_dir: &str) -> SpmResult<Scripts> {
    let mut file = fs::File::open(sam_path).map_err(|e| {
        SpmError::invalid_format(format!("Failed to open .sam file {sam_path}: {e}"))
    })?;
    let mut magic = [0u8; 4];
    file.read_exact(&mut magic)?;
    if &magic != b"SAM1" {
        return Err(SpmError::invalid_format("Invalid .sam file: bad magic"));
    }

    let mut len_buf = [0u8; 4];
    file.read_exact(&mut len_buf)?;
    let manifest_len = u32::from_le_bytes(len_buf) as usize;
    if manifest_len > 16 * 1024 * 1024 {
        return Err(SpmError::invalid_format("SAM manifest exceeds 16 MiB"));
    }

    let mut manifest_bytes = vec![0u8; manifest_len];
    file.read_exact(&mut manifest_bytes)?;

    let scripts_dir = PathBuf::from(scripts_dir);
    fs::create_dir_all(&scripts_dir)?;

    // Decode exactly one zstd frame at a time so buffered reads cannot consume
    // the optional scripts frame while skipping the data archive.
    let mut compressed = Vec::new();
    file.read_to_end(&mut compressed)?;
    let cursor = std::io::Cursor::new(compressed.as_slice());
    let mut data_decoder = zstd::Decoder::with_buffer(cursor)?.single_frame();
    crate::package::extract::read_bounded(
        &mut data_decoder,
        crate::package::extract::MAX_EXPANDED_BYTES,
    )?;
    let cursor = data_decoder.finish();
    let mut scripts = Scripts::default();
    if cursor.position() < compressed.len() as u64 {
        let mut meta_decoder = zstd::Decoder::with_buffer(cursor)?.single_frame();
        let meta = crate::package::extract::read_bounded(&mut meta_decoder, 16 * 1024 * 1024)?;
        if meta_decoder.finish().position() != compressed.len() as u64 {
            return Err(SpmError::invalid_format("Unexpected trailing SAM frames"));
        }
        let mut archive = tar::Archive::new(meta.as_slice());
        for entry in archive.entries()? {
            let mut entry = entry?;
            let path = entry.path()?.to_path_buf();
            let name = path.to_string_lossy();
            let name = name.strip_prefix("./").unwrap_or(&name);
            let name = name.strip_suffix(".sh").unwrap_or(name);
            let slot = match name {
                "preinst" => &mut scripts.preinst,
                "postinst" => &mut scripts.postinst,
                "prerm" => &mut scripts.prerm,
                "postrm" => &mut scripts.postrm,
                _ => continue,
            };
            if !entry.header().entry_type().is_file() || slot.is_some() {
                return Err(SpmError::invalid_format(
                    "SAM scripts must be unique regular files",
                ));
            }
            let mut content = String::new();
            entry.read_to_string(&mut content)?;
            *slot = Some(content);
        }
    }

    Ok(scripts)
}

pub fn extract_rpm_scripts(path: &str) -> SpmResult<Scripts> {
    use rpm::IndexTag::*;
    let mut reader = std::io::BufReader::new(fs::File::open(path)?);
    let metadata = rpm::PackageMetadata::parse(&mut reader)
        .map_err(|e| SpmError::invalid_format(format!("RPM script metadata: {e}")))?;
    // These phases need their own native lifecycle/trigger implementation.
    for tag in [1065u32, 1079, 1151, 1152, 5066, 5076, 5103, 5104] {
        if metadata.header.entry_is_present(tag) {
            return Err(SpmError::invalid_format(format!(
                "Unsupported RPM scriptlet phase/tag {tag}; native recipe required"
            )));
        }
    }
    let mut scripts = Scripts::default();
    for (tag, program_tag, slot) in [
        (RPMTAG_PREIN, RPMTAG_PREINPROG, &mut scripts.preinst),
        (RPMTAG_POSTIN, RPMTAG_POSTINPROG, &mut scripts.postinst),
        (RPMTAG_PREUN, RPMTAG_PREUNPROG, &mut scripts.prerm),
        (RPMTAG_POSTUN, RPMTAG_POSTUNPROG, &mut scripts.postrm),
    ] {
        if !metadata.header.entry_is_present(tag) {
            continue;
        }
        let script = metadata
            .header
            .get_entry_data_as_string(tag)
            .map_err(|e| SpmError::invalid_format(e.to_string()))?;
        if metadata.header.entry_is_present(program_tag) {
            let program = metadata
                .header
                .get_entry_data_as_string_array(program_tag)
                .map_err(|e| SpmError::invalid_format(e.to_string()))?;
            if matches!(
                program.as_slice(),
                ["/sbin/ldconfig" | "/usr/sbin/ldconfig"]
            ) && script.trim().is_empty()
            {
                *slot = Some("/sbin/ldconfig".into());
                continue;
            }
            if program != ["/bin/sh"] {
                return Err(SpmError::invalid_format(
                    "Unsupported RPM script interpreter; native recipe required",
                ));
            }
        }
        if script.len() > 16 * 1024 * 1024 {
            return Err(SpmError::invalid_format(
                "RPM script exceeds resource limit",
            ));
        }
        if crate::package::compatibility::compile_text("RPM", "scriptlet", script)
            .is_ok_and(|p| p.uses_phase_argument())
        {
            return Err(SpmError::invalid_format("RPM scriptlet requires numeric lifecycle arguments; Debian-style phase recipes cannot be applied"));
        }
        *slot = Some(script.into());
    }
    Ok(scripts)
}

pub fn run_script_in_sandbox(content: &str, phase: &str, sandbox_dir: &str) -> SpmResult<()> {
    let _ = sandbox_dir;
    let scripts = Scripts {
        postinst: Some(content.into()),
        ..Scripts::default()
    };
    let _ = phase;
    crate::package::compatibility::preflight_nonhost("sandbox package", &scripts)
}

/// Isolate the child process into a lightweight container using
/// Linux-native namespaces + chroot + capability dropping.
///
/// Call ONLY from pre_exec (async-signal-safe — no heap allocation).
///
/// # Safety
///
/// `sandbox_c` must be a pre-validated CString with no interior nulls.
unsafe fn isolate_sandbox_process(sandbox_c: &std::ffi::CStr) -> Result<(), std::io::Error> {
    // 1. New mount namespace — isolates all mount changes from parent
    if libc::unshare(libc::CLONE_NEWNS) != 0 {
        return Err(std::io::Error::last_os_error());
    }

    // 2. Make all existing mounts private so parent mount events don't leak in
    let root = b"/\0" as *const u8 as *const libc::c_char;
    if libc::mount(
        std::ptr::null(),
        root,
        std::ptr::null(),
        (libc::MS_PRIVATE | libc::MS_REC) as libc::c_ulong,
        std::ptr::null(),
    ) != 0
    {
        return Err(std::io::Error::last_os_error());
    }

    // 3. chroot into sandbox directory (only visible within this mount namespace)
    if libc::chroot(sandbox_c.as_ptr()) != 0 {
        return Err(std::io::Error::last_os_error());
    }

    // 4. Change working directory to new root
    if libc::chdir(root) != 0 {
        return Err(std::io::Error::last_os_error());
    }

    // PID namespace isolation is not provided: unshare(CLONE_NEWPID) only
    // affects later children and cannot isolate this exec'd process.
    // 6. NoNewPrivs — prevent privilege escalation via setuid binaries
    if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
        return Err(std::io::Error::last_os_error());
    }

    // 7. Drop all capabilities from bounding set
    for cap in 0..64u64 {
        if libc::prctl(libc::PR_CAPBSET_DROP, cap, 0, 0, 0) != 0
            && *libc::__errno_location() != libc::EINVAL
        {
            return Err(std::io::Error::last_os_error());
        }
    }
    // Verify no capabilities remain
    for cap in 0..64u64 {
        if libc::prctl(libc::PR_CAPBSET_READ, cap, 0, 0, 0) == 1 {
            return Err(std::io::Error::from_raw_os_error(libc::EPERM));
        }
    }
    if libc::prctl(libc::PR_SET_KEEPCAPS, 0, 0, 0, 0) != 0 {
        return Err(std::io::Error::last_os_error());
    }

    // 8. Resource limits
    let nofile = libc::rlimit {
        rlim_cur: 1024,
        rlim_max: 1024,
    };
    if libc::setrlimit(libc::RLIMIT_NOFILE, &nofile) != 0 {
        return Err(std::io::Error::last_os_error());
    }
    let nproc = libc::rlimit {
        rlim_cur: 64,
        rlim_max: 64,
    };
    if libc::setrlimit(libc::RLIMIT_NPROC, &nproc) != 0 {
        return Err(std::io::Error::last_os_error());
    }

    Ok(())
}

pub fn run_script(content: &str, phase: &str) -> SpmResult<()> {
    crate::package::compatibility::execute_text(content, phase)
}

const SCRIPT_OUTPUT_LIMIT: usize = 64 * 1024;

fn drain_output(reader: &mut impl Read, output: &mut Vec<u8>) -> std::io::Result<()> {
    let mut chunk = [0u8; 4096];
    // Bound work per polling iteration even if a child produces endless output.
    for _ in 0..16 {
        match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(count) => {
                let keep = count.min(SCRIPT_OUTPUT_LIMIT.saturating_sub(output.len()));
                output.extend_from_slice(&chunk[..keep]);
            }
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => break,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

pub(crate) fn run_command_bounded(
    command: &mut Command,
    phase: &str,
    timeout: std::time::Duration,
) -> SpmResult<()> {
    use std::os::fd::AsRawFd;
    use std::process::Stdio;
    use std::time::Instant;
    command
        .process_group(0)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = command
        .spawn()
        .map_err(|e| SpmError::command_failed(format!("Failed to execute {phase} script: {e}")))?;
    let group = child.id() as libc::pid_t;
    let mut stdout = child.stdout.take().expect("stdout configured as piped");
    let mut stderr = child.stderr.take().expect("stderr configured as piped");
    let result = (|| -> SpmResult<_> {
        for fd in [stdout.as_raw_fd(), stderr.as_raw_fd()] {
            // SAFETY: these are open pipe descriptors owned by this function.
            let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
            if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0
            {
                return Err(std::io::Error::last_os_error().into());
            }
        }
        let start = Instant::now();
        let mut out = Vec::new();
        let mut err = Vec::new();
        loop {
            drain_output(&mut stdout, &mut out)?;
            drain_output(&mut stderr, &mut err)?;
            if let Some(status) = child.try_wait()? {
                drain_output(&mut stderr, &mut err)?;
                return Ok((status, err));
            }
            if start.elapsed() >= timeout {
                return Err(SpmError::other(format!(
                    "{phase} script timed out after {}ms",
                    timeout.as_millis()
                )));
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    })();
    // Terminate descendants too, including children holding inherited pipes open
    // after the shell exits. The direct child is always reaped before return.
    // SAFETY: negative PGID targets the process group created for this child.
    let kill_result = unsafe { libc::kill(-group, libc::SIGKILL) };
    let kill_error = (kill_result != 0).then(std::io::Error::last_os_error);
    let wait_result = child.wait();
    if let Some(error) = kill_error {
        if error.raw_os_error() != Some(libc::ESRCH) {
            return Err(error.into());
        }
    }
    wait_result?;
    let (status, stderr) = result?;
    if !status.success() {
        return Err(SpmError::other(format!(
            "{phase} script failed (exit code: {}): {}",
            status.code().unwrap_or(-1),
            String::from_utf8_lossy(&stderr).trim()
        )));
    }
    Ok(())
}

/// Apply security isolation in the child process after fork but before exec.
/// Called from `pre_exec` — must use only async-signal-safe syscalls.
fn isolate_child_process() -> Result<(), std::io::Error> {
    // 1. Prevent privilege escalation
    if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
        return Err(std::io::Error::last_os_error());
    }

    // 2. Drop all capabilities from the bounding set via PR_CAPBSET_DROP
    for cap in 0..64u64 {
        let ret = unsafe { libc::prctl(libc::PR_CAPBSET_DROP, cap, 0, 0, 0) };
        if ret != 0 {
            // EINVAL means the capability number is not valid; ignore it
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() != Some(libc::EINVAL) {
                return Err(err);
            }
        }
    }

    // 3. Resource limits
    let nofile = libc::rlimit {
        rlim_cur: 1024,
        rlim_max: 1024,
    };
    if unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &nofile) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    let nproc = libc::rlimit {
        rlim_cur: 64,
        rlim_max: 64,
    };
    if unsafe { libc::setrlimit(libc::RLIMIT_NPROC, &nproc) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    let fsize = libc::rlimit {
        rlim_cur: 10 * 1024 * 1024,
        rlim_max: 10 * 1024 * 1024,
    };
    if unsafe { libc::setrlimit(libc::RLIMIT_FSIZE, &fsize) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    let as_limit = libc::rlimit {
        rlim_cur: 512 * 1024 * 1024,
        rlim_max: 512 * 1024 * 1024,
    };
    if unsafe { libc::setrlimit(libc::RLIMIT_AS, &as_limit) } != 0 {
        return Err(std::io::Error::last_os_error());
    }

    // No PID namespace claim: isolation requires a helper that forks after
    // unshare, which this direct-exec runner intentionally does not provide.

    Ok(())
}

pub fn save_scripts(name: &str, scripts: &Scripts) -> SpmResult<()> {
    let scripts_dir = paths::scripts_dir().join(name);
    fs::create_dir_all(&scripts_dir)?;

    if let Some(ref content) = scripts.preinst {
        fs::write(scripts_dir.join("preinst"), content)?;
    }
    if let Some(ref content) = scripts.postinst {
        fs::write(scripts_dir.join("postinst"), content)?;
    }
    if let Some(ref content) = scripts.prerm {
        fs::write(scripts_dir.join("prerm"), content)?;
    }
    if let Some(ref content) = scripts.postrm {
        fs::write(scripts_dir.join("postrm"), content)?;
    }

    Ok(())
}

pub fn load_scripts(name: &str) -> SpmResult<Scripts> {
    let scripts_dir = paths::scripts_dir().join(name);

    if !scripts_dir.exists() {
        return Ok(Scripts::default());
    }

    let mut scripts = Scripts::default();

    for script_name in &["preinst", "postinst", "prerm", "postrm"] {
        let path = scripts_dir.join(script_name);
        {
            let content = read_script(&path)?;
            match *script_name {
                "preinst" => scripts.preinst = content,
                "postinst" => scripts.postinst = content,
                "prerm" => scripts.prerm = content,
                "postrm" => scripts.postrm = content,
                _ => {}
            }
        }
    }

    Ok(scripts)
}

pub fn remove_scripts(name: &str) -> SpmResult<()> {
    let scripts_dir = paths::scripts_dir().join(name);
    if scripts_dir.exists() {
        fs::remove_dir_all(&scripts_dir)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounded_runner_kills_descendants_before_delayed_marker() {
        let dir = tempfile::tempdir().unwrap();
        let marker = dir.path().join("marker");
        let mut command = Command::new("/bin/sh");
        command
            .arg("-c")
            .arg("(sleep 0.3; printf bad > \"$1\") & wait")
            .arg("test")
            .arg(&marker);
        let result =
            run_command_bounded(&mut command, "test", std::time::Duration::from_millis(30));
        assert!(result.unwrap_err().to_string().contains("timed out"));
        std::thread::sleep(std::time::Duration::from_millis(400));
        assert!(!marker.exists());
    }

    #[test]
    fn bounded_runner_cleans_background_children_after_shell_success() {
        let dir = tempfile::tempdir().unwrap();
        let marker = dir.path().join("marker");
        let mut command = Command::new("/bin/sh");
        command
            .arg("-c")
            .arg("(sleep 0.3; printf bad > \"$1\") & exit 0")
            .arg("test")
            .arg(&marker);
        assert!(
            run_command_bounded(&mut command, "test", std::time::Duration::from_secs(1)).is_ok()
        );
        std::thread::sleep(std::time::Duration::from_millis(400));
        assert!(!marker.exists());
    }

    #[test]
    fn bounded_runner_handles_output_flood_and_nonzero_exit() {
        let mut command = Command::new("/bin/sh");
        command.arg("-c").arg("i=0; while [ $i -lt 10000 ]; do printf '0123456789abcdef0123456789abcdef\\n' >&2; i=$((i+1)); done; exit 7");
        let error = run_command_bounded(&mut command, "test", std::time::Duration::from_secs(5))
            .unwrap_err()
            .to_string();
        assert!(error.contains("exit code: 7"));
        assert!(error.len() < SCRIPT_OUTPUT_LIMIT + 200);
    }

    #[test]
    fn bounded_runner_reaps_success_and_spawn_failure() {
        let mut command = Command::new("/bin/sh");
        command.arg("-c").arg("exit 0");
        assert!(
            run_command_bounded(&mut command, "test", std::time::Duration::from_secs(1)).is_ok()
        );
        assert!(run_command_bounded(
            &mut Command::new("/nonexistent/spm-command"),
            "test",
            std::time::Duration::from_secs(1)
        )
        .is_err());
    }

    #[test]
    fn test_scripts_is_empty_all_none() {
        let s = Scripts::default();
        assert!(s.is_empty());
    }

    #[test]
    fn test_scripts_is_empty_with_preinst() {
        let s = Scripts {
            preinst: Some("echo hello".into()),
            ..Default::default()
        };
        assert!(!s.is_empty());
    }

    #[test]
    fn test_scripts_is_empty_with_postinst() {
        let s = Scripts {
            postinst: Some("echo done".into()),
            ..Default::default()
        };
        assert!(!s.is_empty());
    }

    #[test]
    fn test_scripts_is_empty_with_prerm() {
        let s = Scripts {
            prerm: Some("echo remove".into()),
            ..Default::default()
        };
        assert!(!s.is_empty());
    }

    #[test]
    fn test_scripts_is_empty_with_postrm() {
        let s = Scripts {
            postrm: Some("echo purge".into()),
            ..Default::default()
        };
        assert!(!s.is_empty());
    }
}

/// Preflight known package-engine calls before any installation script runs.
/// This detects declared requirements, not arbitrary shell behavior.
pub fn ensure_engine_independent(scripts: &Scripts) -> SpmResult<()> {
    crate::package::compatibility::preflight_record("package", scripts).map(|_| ())
}

#[cfg(test)]
mod deb_script_inspection_limits {
    use super::*;
    fn archive(control: Vec<u8>) -> Vec<u8> {
        let mut bytes = b"!<arch>\n".to_vec();
        bytes.extend_from_slice(
            format!(
                "{:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`\n",
                "control.tar",
                0,
                0,
                0,
                "100644",
                control.len()
            )
            .as_bytes(),
        );
        bytes.extend_from_slice(&control);
        if control.len() % 2 == 1 {
            bytes.push(b'\n');
        }
        bytes
    }
    #[test]
    fn duplicate_and_linked_deb_scripts_are_rejected_before_unpack() {
        for linked in [false, true] {
            let mut control = tar::Builder::new(Vec::new());
            for i in 0..if linked { 1 } else { 2 } {
                let mut header = tar::Header::new_gnu();
                header.set_mode(0o644);
                if linked {
                    header.set_entry_type(tar::EntryType::Symlink);
                    header.set_link_name("/tmp/spm-script-outside").unwrap();
                    header.set_size(0);
                } else {
                    header.set_size(1);
                }
                header.set_cksum();
                control
                    .append_data(
                        &mut header,
                        "postinst",
                        if linked {
                            b"".as_slice()
                        } else {
                            b":".as_slice()
                        },
                    )
                    .unwrap();
                let _ = i;
            }
            let temp = tempfile::tempdir().unwrap();
            let path = temp.path().join("bad.deb");
            fs::write(&path, archive(control.into_inner().unwrap())).unwrap();
            assert!(extract_deb_scripts(
                &path.to_string_lossy(),
                &temp.path().join("scripts").to_string_lossy()
            )
            .is_err());
        }
    }
    #[test]
    fn oversized_control_header_is_rejected_without_allocating_its_declared_size() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("bad.deb");
        let bytes = format!(
            "!<arch>\n{:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`\n",
            "control.tar",
            0,
            0,
            0,
            "100644",
            17 * 1024 * 1024
        );
        fs::write(&path, bytes).unwrap();
        assert!(extract_deb_scripts(
            &path.to_string_lossy(),
            &temp.path().join("scripts").to_string_lossy()
        )
        .unwrap_err()
        .to_string()
        .contains("resource limit"));
    }
}
#[cfg(test)]
mod independence_tests {
    use super::*;
    #[test]
    fn declared_engine_requirements_fail_before_execution() {
        let script = Scripts {
            postinst: Some("#!/bin/sh\n/usr/bin/dpkg --configure app".into()),
            ..Scripts::default()
        };
        assert!(ensure_engine_independent(&script).is_err());
        let script = Scripts {
            postinst: Some("#!/bin/sh\n# apt is absent\nprintf done".into()),
            ..Scripts::default()
        };
        assert!(ensure_engine_independent(&script).is_err());
    }
}

#[cfg(test)]
mod native_script_regressions {
    use super::*;
    #[test]
    fn rpm_ldconfig_interpreter_compiles_to_native_linker_action() {
        let temp = tempfile::tempdir().unwrap();
        let mut builder = rpm::PackageBuilder::new("fixture", "1", "MIT", "noarch", "fixture");
        builder.post_install_script(rpm::Scriptlet::new("").prog(vec!["/sbin/ldconfig"]));
        let package = builder
            .using_config(rpm::BuildConfig::default().compression(rpm::CompressionType::None))
            .build()
            .unwrap();
        let path = temp.path().join("fixture.rpm");
        package.write_file(&path).unwrap();
        let scripts = extract_rpm_scripts(path.to_str().unwrap()).unwrap();
        assert_eq!(scripts.postinst.as_deref(), Some("/sbin/ldconfig"));
        assert!(ensure_engine_independent(&scripts).is_ok());
    }
    #[test]
    fn scalar_rpm_interpreter_tags_preserve_supported_script_body() {
        let temp = tempfile::tempdir().unwrap();
        let mut builder = rpm::PackageBuilder::new("fixture", "1", "MIT", "noarch", "fixture");
        builder.post_install_script(rpm::Scriptlet::new("true").prog(vec!["/bin/sh"]));
        let package = builder
            .using_config(rpm::BuildConfig::default().compression(rpm::CompressionType::None))
            .build()
            .unwrap();
        let path = temp.path().join("fixture.rpm");
        package.write_file(&path).unwrap();
        assert_eq!(
            extract_rpm_scripts(path.to_str().unwrap())
                .unwrap()
                .postinst
                .as_deref(),
            Some("true")
        );
    }
    #[test]
    fn scalar_rpm_scriptlets_are_not_lost_and_transaction_hooks_reject() {
        let temp = tempfile::tempdir().unwrap();
        let mut builder = rpm::PackageBuilder::new("fixture", "1", "MIT", "noarch", "fixture");
        builder.pre_install_script("rpm -i hidden");
        let package = builder
            .using_config(rpm::BuildConfig::default().compression(rpm::CompressionType::None))
            .build()
            .unwrap();
        let path = temp.path().join("fixture.rpm");
        package.write_file(&path).unwrap();
        let scripts = extract_rpm_scripts(path.to_str().unwrap()).unwrap();
        assert_eq!(scripts.preinst.as_deref(), Some("rpm -i hidden"));
        assert!(ensure_engine_independent(&scripts).is_err());
        let mut builder = rpm::PackageBuilder::new("fixture", "1", "MIT", "noarch", "fixture");
        builder.pre_trans_script("echo unsupported");
        builder
            .using_config(rpm::BuildConfig::default().compression(rpm::CompressionType::None))
            .build()
            .unwrap()
            .write_file(&path)
            .unwrap();
        assert!(extract_rpm_scripts(path.to_str().unwrap()).is_err());
    }
    #[test]
    fn unreadable_script_is_an_error_not_absence() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("postrm");
        fs::write(&path, [0xff, 0xfe]).unwrap();
        assert!(read_script(&path).is_err());
    }
}
