// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 astech team
//! Exact, durable, single-attempt consent for general lifecycle execution.
use crate::error::{SpmError, SpmResult};
use crate::package::{candidate::PackageCandidate, environment::PackageObject, scripts::Scripts};
use serde::{Deserialize, Serialize};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecipePackage {
    pub object: PackageObject,
    pub candidate: PackageCandidate,
    pub scripts: Scripts,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Invocation {
    pub package: String,
    pub architecture: String,
    pub phase: String,
    pub interpreter: String,
    pub interpreter_arguments: Vec<String>,
    pub arguments: Vec<String>,
    pub text: String,
    pub sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScriptRequest {
    pub schema: u32,
    pub adapter: String,
    pub application: String,
    pub graph: Vec<RecipePackage>,
    pub plan_basis: String,
    pub input_hash: String,
    pub worker_sha256: String,
    pub nonce: String,
    pub invocations: Vec<Invocation>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub native_initialization: Vec<crate::package::environment::requirements::InitializationRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScriptAttempt {
    pub request: String,
    pub state: String,
    pub operator_uid: u32,
    pub output: Option<PackageObject>,
    pub detail: String,
    pub executor: Option<(u32, String)>,
}

fn base() -> PathBuf {
    crate::config::paths::db_base().join("script-requests")
}
fn root_only() -> SpmResult<()> {
    if unsafe { libc::geteuid() } != 0 {
        return Err(SpmError::permission_denied("Script requests require root"));
    }
    Ok(())
}
pub fn validate_id(id: &str) -> SpmResult<()> {
    if id.len() != 64 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(SpmError::other("Invalid script request ID"));
    }
    Ok(())
}
fn trusted(path: &Path, directory: bool) -> SpmResult<()> {
    let meta = fs::symlink_metadata(path)?;
    if meta.uid() != unsafe { libc::geteuid() }
        || meta.mode() & 0o022 != 0
        || (directory && !meta.is_dir())
        || (!directory && !meta.is_file())
    {
        return Err(SpmError::other("Untrusted script request path"));
    }
    Ok(())
}
fn ensure_base() -> SpmResult<PathBuf> {
    let path = base();
    // Validate existing ancestors before creating anything through them.
    for ancestor in path.ancestors().skip(1) {
        if ancestor.exists() {
            trusted(ancestor, true)?;
        }
        if ancestor == crate::config::paths::db_base() {
            break;
        }
    }
    fs::create_dir_all(&path)?;
    trusted(&path, true)?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o700))?;
    Ok(path)
}
fn directory(id: &str) -> SpmResult<PathBuf> {
    validate_id(id)?;
    let base = ensure_base()?;
    let path = base.join(id);
    trusted(&path, true)?;
    Ok(path)
}
pub fn write_json(path: &Path, value: &impl Serialize) -> SpmResult<()> {
    let parent = path
        .parent()
        .ok_or_else(|| SpmError::other("Missing journal directory"))?;
    trusted(parent, true)?;
    let mut temporary = tempfile::NamedTempFile::new_in(parent)?;
    temporary.write_all(&serde_json::to_vec_pretty(value)?)?;
    temporary.as_file().sync_all()?;
    temporary.persist(path).map_err(|error| error.error)?;
    fs::File::open(parent)?.sync_all()?;
    Ok(())
}

/// Debian installation phases only. Upgrade/removal need their own reviewed
/// adapter/state and are deliberately refused rather than given wrong arguments.
pub fn invocation(package: &str, phase: &str, text: &str) -> SpmResult<Invocation> {
    let arguments = match phase {
        "preinst" => vec!["install".into()],
        "postinst" => vec!["configure".into(), String::new()],
        _ => return Err(SpmError::other("Unsupported Debian lifecycle phase")),
    };
    let header = text.lines().next().unwrap_or("");
    let words: Vec<_> = header
        .strip_prefix("#!")
        .unwrap_or("/bin/sh")
        .split_whitespace()
        .collect();
    let interpreter = words.first().copied().unwrap_or("/bin/sh");
    if !interpreter.starts_with('/')
        || interpreter.contains("..")
        || words.len() > 2
        || matches!(interpreter, "/usr/bin/env" | "/bin/env")
    {
        return Err(SpmError::other(
            "Unsupported package script interpreter declaration",
        ));
    }
    Ok(Invocation {
        package: package.into(),
        architecture: "unknown".into(),
        phase: phase.into(),
        interpreter: interpreter.into(),
        interpreter_arguments: words.iter().skip(1).map(|s| s.to_string()).collect(),
        arguments,
        text: text.into(),
        sha256: crate::util::hash::sha256_hex(text.as_bytes()),
    })
}

/// Preparation only records and snapshots inputs. No shell is launched here.
pub fn prepare(
    application: &str,
    graph: &[RecipePackage],
    plan_basis: &str,
) -> SpmResult<Vec<PackageObject>> {
    prepare_after_native(application, graph, plan_basis, &[])
}

pub(crate) fn prepare_after_native(
    application: &str, graph: &[RecipePackage], plan_basis: &str,
    native: &[crate::package::environment::requirements::InitializationRecord],
) -> SpmResult<Vec<PackageObject>> {
    root_only()?;
    if graph.is_empty() || graph.len() > 1024 {
        return Err(SpmError::other("Invalid script dependency graph"));
    }
    if graph
        .iter()
        .any(|p| p.object.format != crate::types::PackageFormat::Deb)
    {
        return Err(SpmError::other(
            "General compatibility currently supports Debian installation scripts only",
        ));
    }
    let base = ensure_base()?;
    let staging = tempfile::Builder::new()
        .prefix(".prepare-")
        .tempdir_in(&base)?;
    let input = staging.path().join("input");
    fs::create_dir(&input)?;
    let mut invocations = Vec::new();
    // The root object is first in the environment, dependencies precede it for
    // lifecycle execution. Never run prerm/postrm during a fresh installation.
    for package in graph.iter().skip(1).chain(graph.first()) {
        if crate::util::hash::hash_dir(&package.object.root)? != package.object.hash {
            return Err(SpmError::other("Script package object changed"));
        }
        package.candidate.validate()?;
        for (phase, text) in [
            ("preinst", &package.scripts.preinst),
            ("postinst", &package.scripts.postinst),
        ] {
            if let Some(text) = text {
                if native.iter().any(|record| record.package == package.object.name && record.phase == phase && record.script_digest == crate::util::hash::hash_bytes(text.as_bytes()) && record.result == "prepared-private-payload") {
                    continue;
                }
                let mut script = invocation(&package.object.name, phase, text)?;
                script.architecture = package.object.architecture.clone();
                invocations.push(script);
            }
        }
    }
    super::staging::bootstrap(&input)?;
    let input_hash = crate::util::hash::hash_dir(&input)?;
    let worker = std::env::current_exe()?.with_file_name("spm-script-worker");
    let metadata = fs::symlink_metadata(&worker)?;
    if !metadata.is_file() || metadata.uid() != 0 || metadata.mode() & 0o022 != 0 {
        return Err(SpmError::other("Install the matching root-owned spm-script-worker before preparing script compatibility"));
    }
    let worker_sha256 = crate::util::hash::sha256_reader(&mut fs::File::open(&worker)?)?;
    let graph_key = crate::util::hash::hash_bytes(&serde_json::to_vec(&(
        application,
        graph,
        plan_basis,
        &input_hash,
        &worker_sha256,
        "debian-private-v1",
    ))?);
    let graph_key = if native.is_empty() { graph_key } else { crate::util::hash::hash_bytes(&serde_json::to_vec(&(&graph_key, native))?) };
    let pointer = base.join(format!("graph-{graph_key}.json"));
    if pointer.exists() {
        trusted(&pointer, false)?;
        let id: String = serde_json::from_slice(&fs::read(&pointer)?)?;
        let (_, state) = inspect(&id)?;
        if let Some(state) = state {
            if state.state == "completed" {
                let output = state
                    .output
                    .ok_or_else(|| SpmError::other("Missing completed script output"))?;
                if crate::util::hash::hash_dir(&output.root)? != output.hash {
                    return Err(SpmError::other("Script output identity changed"));
                }
                return Ok(graph
                    .iter()
                    .map(|p| PackageObject {
                        root: output.root.clone(),
                        hash: output.hash.clone(),
                        ..p.object.clone()
                    })
                    .collect());
            }
            return Err(SpmError::other(format!("Script request {id} is {}; inspect with sudo spm scripts inspect {id}; no automatic retry",state.state)));
        }
        return Err(pending(&id));
    }
    let request = ScriptRequest {
        native_initialization: native.to_vec(),
        schema: 1,
        adapter: "debian-private-v1".into(),
        application: application.into(),
        graph: graph.to_vec(),
        plan_basis: plan_basis.into(),
        input_hash,
        worker_sha256,
        nonce: staging.path().file_name().unwrap().to_string_lossy().into(),
        invocations,
    };
    if serde_json::to_vec(&request)?.len() > 32 * 1024 * 1024 {
        return Err(SpmError::other("Script dependency request exceeds 32 MiB"));
    }
    let id = crate::util::hash::hash_bytes(&serde_json::to_vec(&request)?);
    write_json(&staging.path().join("request.json"), &request)?;
    fs::rename(staging.path(), base.join(&id))?;
    pin_objects(
        &id,
        application,
        graph.iter().map(|p| p.object.clone()).collect(),
        false,
    )?;
    write_json(&pointer, &id)?;
    Err(pending(&id))
}
fn pending(id: &str) -> SpmError {
    SpmError::other(format!("Unsupported package script requires explicit isolated compatibility consent. Inspect: sudo spm scripts inspect {id}; authorize: sudo spm scripts authorize {id} --allow-unsupported-script. No script has run."))
}

fn pin_objects(
    id: &str,
    application: &str,
    objects: Vec<PackageObject>,
    output: bool,
) -> SpmResult<()> {
    use crate::package::environment::{EnvironmentDescriptor, PermissionProfile, RuntimeMode};
    let base = crate::package::environment::environments_dir().join(".script-inputs");
    fs::create_dir_all(&base)?;
    trusted(&base, true)?;
    fs::set_permissions(&base, fs::Permissions::from_mode(0o700))?;
    let directory = if output {
        base.join(id).join("output")
    } else {
        base.join(id)
    };
    fs::create_dir_all(&directory)?;
    trusted(&directory, true)?;
    let descriptor = EnvironmentDescriptor {
        runtime: Default::default(),
        schema: 1,
        application: application.into(),
        mode: RuntimeMode::Compatibility,
        permissions: PermissionProfile::Strict,
        limits: None,
        objects,
        providers: Vec::new(),
        interpreters: Vec::new(),
        warnings: vec![
            "Retention pin for script inspection only; not an active application environment"
                .into(),
        ],
    };
    descriptor.validate()?;
    write_json(&directory.join("environment.json"), &descriptor)
}

pub fn inspect(id: &str) -> SpmResult<(ScriptRequest, Option<ScriptAttempt>)> {
    root_only()?;
    let dir = directory(id)?;
    trusted(&dir.join("request.json"), false)?;
    if fs::metadata(dir.join("request.json"))?.len() > 32 * 1024 * 1024 {
        return Err(SpmError::other("Script request exceeds size limit"));
    }
    let request: ScriptRequest = serde_json::from_slice(&fs::read(dir.join("request.json"))?)?;
    if request.schema != 1
        || request.adapter != "debian-private-v1"
        || crate::util::hash::hash_bytes(&serde_json::to_vec(&request)?) != id
    {
        return Err(SpmError::other("Script request identity changed"));
    }
    let state = if dir.join("attempt.json").exists() {
        trusted(&dir.join("attempt.json"), false)?;
        let mut state: ScriptAttempt =
            serde_json::from_slice(&fs::read(dir.join("attempt.json"))?)?;
        if state.request != id {
            return Err(SpmError::other("Script attempt identity mismatch"));
        }
        if state.state == "running"
            && state
                .executor
                .as_ref()
                .is_none_or(|(pid, start)| process_start(*pid).ok().as_ref() != Some(start))
        {
            state.state = "incomplete".into();
        }
        Some(state)
    } else if dir.join("consumed").exists() {
        Some(ScriptAttempt {
            request: id.into(),
            state: "incomplete".into(),
            operator_uid: 0,
            output: None,
            detail: "Grant consumed before interruption; no automatic replay".into(),
            executor: None,
        })
    } else {
        None
    };
    Ok((request, state))
}

pub fn authorize(id: &str, confirmation: &str) -> SpmResult<()> {
    root_only()?;
    if confirmation != id {
        return Err(SpmError::other(
            "Exact script request confirmation required",
        ));
    }
    crate::db::with_write_lock(|_| {
        let (request, state) = inspect(id)?;
        if state.is_some() {
            return Err(SpmError::other("Script consent was already consumed; inspect the retained attempt instead of replaying it"));
        }
        let dir = directory(id)?;
        if crate::util::hash::hash_dir(&dir.join("input"))? != request.input_hash {
            return Err(SpmError::other(
                "Compatibility inputs changed; no execution",
            ));
        }
        // Diagnose an unmigrated service before consuming a one-shot grant.
        crate::package::sandbox::cgroups::CgroupLimits::script_worker(
            &crate::package::environment::ResourceLimits {
                memory_bytes: 1024 * 1024 * 1024,
                cpu_quota: 100000,
                cpu_period: 100000,
                tasks: 64,
            },
        )?;
        let mut state = ScriptAttempt {
            request: id.into(),
            state: "running".into(),
            operator_uid: 0,
            output: None,
            detail: "Single isolated attempt consumed before worker launch".into(),
            executor: Some((std::process::id(), process_start(std::process::id())?)),
        };
        // A create-only consumption marker survives daemon death and is never
        // reset by an exception, timeout or a subsequent client.
        let marker = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(dir.join("consumed"))?;
        marker.sync_all()?;
        fs::File::open(&dir)?.sync_all()?;
        write_json(&dir.join("attempt.json"), &state)?;
        let result = (|| -> SpmResult<PackageObject> {
            let executable = std::env::current_exe()?.with_file_name("spm-script-worker");
            let metadata = fs::symlink_metadata(&executable)?;
            if !metadata.is_file() || metadata.uid() != 0 || metadata.mode() & 0o022 != 0 {
                return Err(SpmError::other(
                    "Compatibility worker must be trusted and root-owned",
                ));
            }
            if crate::util::hash::sha256_reader(&mut fs::File::open(&executable)?)?
                != request.worker_sha256
            {
                return Err(SpmError::other(
                    "Compatibility worker changed since review; no execution",
                ));
            }
            let protocol = std::process::Command::new(&executable)
                .arg("--protocol-version")
                .output()?;
            if !protocol.status.success()
                || protocol.stdout != b"spm-script-worker private-debian-v1\n"
            {
                return Err(SpmError::other("Compatibility worker protocol mismatch"));
            }
            let mut command = std::process::Command::new(&executable);
            command.arg(&dir).env_clear().env("PATH", "/usr/bin:/bin");
            if let Some(root) = std::env::var_os("SPM_ROOT") {
                command.env("SPM_ROOT", root);
            }
            crate::package::scripts::run_command_bounded(
                &mut command,
                "isolated compatibility",
                std::time::Duration::from_secs(90),
            )?;
            let output = dir.join("output");
            super::staging::validate_sealed(&output)?;
            super::staging::seal_links(&output)?;
            let hash = crate::util::hash::hash_dir(&output)?;
            let stored = crate::package::store::copy_to_store_with_origin(&output, &hash, "deb")?;
            pin_objects(
                id,
                &request.application,
                request
                    .graph
                    .iter()
                    .map(|p| PackageObject {
                        root: stored.clone(),
                        hash: hash.clone(),
                        ..p.object.clone()
                    })
                    .collect(),
                true,
            )?;
            Ok(PackageObject {
                root: stored,
                hash,
                ..request.graph[0].object.clone()
            })
        })();
        match result {
            Ok(output) => {
                state.state = "completed".into();
                state.output = Some(output);
                state.detail="Private script execution completed; re-run installation to review the resulting environment".into();
                write_json(&dir.join("attempt.json"), &state)
            }
            Err(error) => {
                state.state = "failed".into();
                state.detail = error.to_string();
                write_json(&dir.join("attempt.json"), &state)?;
                Err(error)
            }
        }
    })
}

pub fn worker_request(dir: &Path) -> SpmResult<ScriptRequest> {
    root_only()?;
    let id = dir
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| SpmError::other("Invalid worker request path"))?;
    if directory(id)? != dir {
        return Err(SpmError::other("Worker request outside journal"));
    }
    let (request, _) = inspect(id)?;
    if !dir.join("consumed").is_file()
        || crate::util::hash::hash_dir(&dir.join("input"))? != request.input_hash
    {
        return Err(SpmError::other(
            "Worker request not consumed or inputs changed",
        ));
    }
    if dir.join("cancelled").exists() {
        return Err(SpmError::other(
            "Script attempt was cancelled before worker setup",
        ));
    }
    Ok(request)
}

fn process_start(pid: u32) -> SpmResult<String> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat"))?;
    stat.rsplit_once(") ")
        .and_then(|(_, tail)| tail.split_whitespace().nth(19))
        .map(str::to_owned)
        .ok_or_else(|| SpmError::other("Invalid process start identity"))
}

pub fn register_worker(dir: &Path) -> SpmResult<()> {
    let executable = std::env::current_exe()?;
    write_json(
        &dir.join("worker.json"),
        &serde_json::json!({"pid":std::process::id(),"start":process_start(std::process::id())?,"sha256":crate::util::hash::sha256_reader(&mut fs::File::open(&executable)?)?}),
    )?;
    if dir.join("cancelled").exists() {
        return Err(SpmError::other("Script attempt cancelled"));
    }
    Ok(())
}

pub fn cancel(id: &str) -> SpmResult<()> {
    root_only()?;
    let (request, attempt) = inspect(id)?;
    let attempt = attempt.ok_or_else(|| SpmError::other("Script request has no active attempt"))?;
    if attempt.state != "running" {
        return Err(SpmError::other("Script attempt is not running"));
    }
    let dir = directory(id)?;
    let marker = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(dir.join("cancelled"))?;
    marker.sync_all()?;
    fs::File::open(&dir)?.sync_all()?;
    if !dir.join("worker.json").exists() {
        return Ok(());
    }
    trusted(&dir.join("worker.json"), false)?;
    let worker: serde_json::Value = serde_json::from_slice(&fs::read(dir.join("worker.json"))?)?;
    let pid = u32::try_from(
        worker["pid"]
            .as_u64()
            .ok_or_else(|| SpmError::other("Invalid worker PID"))?,
    )
    .map_err(|_| SpmError::other("Invalid worker PID"))?;
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) } as i32;
    if fd < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    use std::os::fd::{AsRawFd, FromRawFd};
    let pidfd = unsafe { fs::File::from_raw_fd(fd) };
    if process_start(pid).ok().as_deref() != worker["start"].as_str()
        || worker["sha256"].as_str() != Some(request.worker_sha256.as_str())
        || crate::util::hash::sha256_reader(&mut fs::File::open(format!("/proc/{pid}/exe"))?)?
            != request.worker_sha256
    {
        return Err(SpmError::other(
            "Worker identity changed; refusing to signal another process",
        ));
    }
    if unsafe {
        libc::syscall(
            libc::SYS_pidfd_send_signal,
            pidfd.as_raw_fd(),
            libc::SIGKILL,
            std::ptr::null::<libc::siginfo_t>(),
            0,
        )
    } < 0
    {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(())
}

pub fn renew(id: &str) -> SpmResult<String> {
    root_only()?;
    crate::db::with_write_lock(|_| {
        let (mut request, state) = inspect(id)?;
        if !state.is_some_and(|state| matches!(state.state.as_str(), "failed" | "incomplete")) {
            return Err(SpmError::other("Only a failed or interrupted attempt can be renewed; active attempts cannot be replayed"));
        }
        let original = directory(id)?;
        if crate::util::hash::hash_dir(&original.join("input"))? != request.input_hash {
            return Err(SpmError::other(
                "Original inputs changed; prepare from repositories again",
            ));
        }
        let base = ensure_base()?;
        let staging = tempfile::Builder::new()
            .prefix(".renew-")
            .tempdir_in(&base)?;
        super::staging::copy_tree(&original.join("input"), &staging.path().join("input"))?;
        request.nonce = crate::util::hash::hash_bytes(&rand::random::<[u8; 32]>());
        let new_id = crate::util::hash::hash_bytes(&serde_json::to_vec(&request)?);
        write_json(&staging.path().join("request.json"), &request)?;
        fs::rename(staging.path(), base.join(&new_id))?;
        pin_objects(
            &new_id,
            &request.application,
            request.graph.iter().map(|p| p.object.clone()).collect(),
            false,
        )?;
        let key = crate::util::hash::hash_bytes(&serde_json::to_vec(&(
            &request.application,
            &request.graph,
            &request.plan_basis,
            &request.input_hash,
            &request.worker_sha256,
            "debian-private-v1",
        ))?);
        write_json(&base.join(format!("graph-{key}.json")), &new_id)?;
        Ok(new_id)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn debian_arguments_and_interpreter_are_explicit_and_removal_is_not_installation() {
        let script = invocation(
            "fixture",
            "preinst",
            "#!/bin/sh -e\n. /usr/share/fixture/helper\n",
        )
        .unwrap();
        assert_eq!(script.interpreter, "/bin/sh");
        assert_eq!(script.interpreter_arguments, ["-e"]);
        assert_eq!(script.arguments, ["install"]);
        assert_eq!(
            script.sha256,
            crate::util::hash::sha256_hex(script.text.as_bytes())
        );
        assert_eq!(
            invocation("fixture", "postinst", ":").unwrap().arguments,
            ["configure", ""]
        );
        assert!(invocation("fixture", "prerm", ":").is_err());
        assert!(invocation("fixture", "postrm", ":").is_err());
        assert!(invocation("fixture", "postinst", "#!/usr/bin/env sh\n:").is_err());
        assert!(invocation("fixture", "postinst", "#!/bin/sh -e extra\n:").is_err());
        assert!(validate_id("../request").is_err());
        assert!(validate_id(&"a".repeat(64)).is_ok());
    }
}
