// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 astech team
use super::parser::{CompiledScript, NativeAction};
use crate::error::{SpmError, SpmResult};
use serde::{Deserialize, Serialize};
use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
};

#[derive(Serialize, Deserialize)]
struct ActionRecord {
    root: PathBuf,
    version: u32,
    script_digest: String,
    phase: String,
    actions: Vec<NativeAction>,
    completed: usize,
    status: String,
}
fn persist(path: &Path, record: &ActionRecord) -> SpmResult<()> {
    let parent = path
        .parent()
        .ok_or_else(|| SpmError::other("Missing native action directory"))?;
    let mut temp = tempfile::NamedTempFile::new_in(parent)?;
    temp.write_all(&serde_json::to_vec_pretty(record)?)?;
    temp.as_file().sync_all()?;
    temp.persist(path).map_err(|e| e.error)?;
    fs::File::open(parent)?.sync_all()?;
    Ok(())
}
/// Durable intent precedes each non-reversible host action. Successful evidence is
/// retained; interrupted/failed actions are explicit repair work, never rolled back as SQL.
pub fn execute(
    script: &CompiledScript,
    phase: &str,
    root: &Path,
    record_dir: &Path,
) -> SpmResult<()> {
    let actions = script.actions(phase, root);
    if actions.is_empty() {
        return Ok(());
    }
    ensure_record_dir(root, record_dir)?;
    let id = crate::util::hash::hash_bytes(
        format!(
            "{}:{}:{}",
            script.digest,
            phase,
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or_default()
        )
        .as_bytes(),
    );
    let path = record_dir.join(format!("{id}.json"));
    let mut record = ActionRecord {
        root: root.into(),
        version: 1,
        script_digest: script.digest.clone(),
        phase: phase.into(),
        actions,
        completed: 0,
        status: "pending".into(),
    };
    persist(&path, &record)?;
    for action in &record.actions {
        if let Err(error) = execute_action(action, root) {
            record.status = format!("failed: {error}");
            persist(&path, &record)?;
            return Err(SpmError::other(format!(
                "Native action failed: {error}; inspect {}",
                path.display()
            )));
        }
        record.completed += 1;
        persist(&path, &record)?;
    }
    record.status = "completed".into();
    persist(&path, &record)
}
fn execute_action(action: &NativeAction, root: &Path) -> SpmResult<()> {
    use crate::integration::{
        accounts, directories,
        system::{self, ServiceOperation},
    };
    match action {
        NativeAction::WithOutput { action, output } => {
            if matches!(action.unwrapped(), NativeAction::LinkerCache) {
                if root != Path::new("/") { return Err(SpmError::other("Host linker action is unavailable for a private root")); }
                return native_command_with_output(std::process::Command::new("/sbin/ldconfig"), *output);
            }
            // Structured SPM diagnostics/journals are not shell command output;
            // suppressing stdout/stderr does not suppress an action's failure.
            execute_action(action, root)
        }
        NativeAction::ApplicationLink { .. } | NativeAction::DesktopRegistration { .. } | NativeAction::MimeRegistration { .. } | NativeAction::MimeDatabase { .. } => Err(SpmError::other("This registration requires SPM's owned application activation pipeline; it cannot run as an untracked host script action")),
        NativeAction::FileMode { .. } => Err(SpmError::other("File mode initialization is supported only in a managed payload before sealing; no host chmod performed")),
        NativeAction::DesktopDatabase { directory } if root == Path::new("/") && directory == "/usr/share/applications" => crate::integration::desktop::update_desktop_database(Path::new(directory)),
        NativeAction::DesktopDatabase { .. } => Err(SpmError::other("Host desktop cache is unavailable for an alternate root")),
        NativeAction::RequireSetid { .. } => Err(SpmError::other("Set-ID setup is an unsupported privilege request; no SUID authorization was granted")),
        NativeAction::RequireHostIntegration { description } => Err(SpmError::other(description.clone())),
        NativeAction::DeferredUserNamespace { .. } => Err(SpmError::other("User namespace capability is a runtime decision; installation cannot execute its privileged fallback")),
        NativeAction::Group {name,gid}=>accounts::ensure_group_at(root,name,*gid),
        NativeAction::User {name,uid,group,home,shell}=>accounts::ensure_user_at(root,name,*uid,group,home,shell),
        NativeAction::Directory {path,mode,uid,gid}=>directories::ensure_directory_at(root,Path::new(path),*mode,*uid,*gid),
        NativeAction::ReloadServices|NativeAction::Service{..}|NativeAction::LinkerCache if root!=Path::new("/")=>Err(SpmError::other("Host service/linker actions are unavailable for an alternate root; no host changes performed")),
        NativeAction::ReloadServices=>system::daemon_reload(),
        NativeAction::Service {operation,unit}=>system::service_operation(match operation.as_str(){
            "start"=>ServiceOperation::Start,"stop"=>ServiceOperation::Stop,"enable"=>ServiceOperation::Enable,"disable"=>ServiceOperation::Disable,"restart"=>ServiceOperation::Restart,
            _=>return Err(SpmError::other("Invalid native service operation")),
        },unit),
        NativeAction::LinkerCache => crate::package::scripts::run_command_bounded(
            &mut std::process::Command::new("/sbin/ldconfig"),
            "native linker-cache refresh",
            std::time::Duration::from_secs(30),
        ),
    }
}
pub fn execute_default(script: &CompiledScript, phase: &str) -> SpmResult<()> {
    let root = crate::config::paths::maybe_root(PathBuf::from("/"));
    execute(
        script,
        phase,
        &root,
        &crate::config::paths::db_base().join("native-actions"),
    )
}

fn ensure_record_dir(root: &Path, record_dir: &Path) -> SpmResult<()> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    if !record_dir.starts_with(root)
        || record_dir
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(SpmError::other("Invalid native action record directory"));
    }
    let mut parent = record_dir.parent();
    while let Some(path) = parent {
        let meta = fs::symlink_metadata(path)?;
        if !meta.is_dir() || meta.uid() != unsafe { libc::geteuid() } || meta.mode() & 0o022 != 0 {
            return Err(SpmError::other("Untrusted native action journal ancestry"));
        }
        if path == root {
            break;
        }
        parent = path.parent();
    }
    match fs::create_dir(record_dir) {
        Ok(()) => fs::set_permissions(record_dir, fs::Permissions::from_mode(0o700))?,
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e.into()),
    }
    let meta = fs::symlink_metadata(record_dir)?;
    if !meta.is_dir() || meta.uid() != unsafe { libc::geteuid() } || meta.mode() & 0o022 != 0 {
        return Err(SpmError::other("Unsafe native action journal directory"));
    }
    Ok(())
}

pub fn recorded_hook<T>(
    label: &str,
    digest: &str,
    operation: impl FnOnce() -> SpmResult<T>,
) -> SpmResult<T> {
    let root = crate::config::paths::maybe_root(PathBuf::from("/"));
    let dir = crate::config::paths::db_base().join("native-actions");
    ensure_record_dir(&root, &dir)?;
    let id = blake3::hash(
        format!(
            "{digest}:{label}:{}",
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or_default()
        )
        .as_bytes(),
    )
    .to_hex();
    let path = dir.join(format!("{id}.json"));
    let mut record = ActionRecord {
        root: root.clone(),
        version: 1,
        script_digest: digest.into(),
        phase: label.into(),
        actions: vec![],
        completed: 0,
        status: "pending".into(),
    };
    persist(&path, &record)?;
    match operation() {
        Ok(value) => {
            record.status = "completed".into();
            record.completed = 1;
            persist(&path, &record)?;
            Ok(value)
        }
        Err(error) => {
            record.status = format!("failed: {error}");
            persist(&path, &record)?;
            Err(SpmError::other(format!(
                "{error}; native hook evidence: {}",
                path.display()
            )))
        }
    }
}
pub fn check_pending(dir: &Path) -> SpmResult<()> {
    if !dir.exists() {
        return Ok(());
    }
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        if entry.path().extension().is_some_and(|e| e == "json") {
            let meta = entry.path().symlink_metadata()?;
            if !meta.is_file() || meta.len() > 1024 * 1024 {
                return Err(SpmError::other("Unsafe native action recovery record"));
            }
            let record: ActionRecord = serde_json::from_slice(&fs::read(entry.path())?)?;
            if record.version != 1
                || record.status != "completed" && !record.status.starts_with("acknowledged: ")
            {
                return Err(SpmError::other(format!("Native package configuration is pending; inspect {} use spm native-actions to inspect/retry or acknowledge after reconciliation; then inspect filesystem repair",entry.path().display())));
            }
        }
    }
    Ok(())
}

pub fn recover_record(
    root: &Path,
    dir: &Path,
    id: &str,
    acknowledge: Option<&str>,
) -> SpmResult<()> {
    if id.len() != 64 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(SpmError::invalid_format("Invalid native action record ID"));
    }
    ensure_record_dir(root, dir)?;
    let path = dir.join(format!("{id}.json"));
    let meta = path.symlink_metadata()?;
    use std::os::unix::fs::MetadataExt;
    if !meta.is_file()
        || meta.uid() != unsafe { libc::geteuid() }
        || meta.mode() & 0o022 != 0
        || meta.len() > 1024 * 1024
    {
        return Err(SpmError::other("Unsafe native action record"));
    }
    let mut record: ActionRecord = serde_json::from_slice(&fs::read(&path)?)?;
    if record.version != 1 || record.root != root {
        return Err(SpmError::other("Native action installation root changed"));
    }
    if record.status == "completed" || record.status.starts_with("acknowledged: ") {
        return Ok(());
    }
    if let Some(note) = acknowledge {
        if note.trim().len() < 12 || note.chars().any(char::is_control) {
            return Err(SpmError::other(
                "Provide a specific reconciliation note of at least 12 characters",
            ));
        }
        record.status = format!("acknowledged: {note}");
        return persist(&path, &record);
    }
    if record.actions.is_empty() {
        return Err(SpmError::other(
            "Manifest hook requires inspection and explicit acknowledgement; no speculative replay",
        ));
    }
    if record.completed > record.actions.len() {
        return Err(SpmError::other("Invalid native action completion position"));
    }
    for action in record.actions.iter().skip(record.completed) {
        execute_action(action, root)?;
        record.completed += 1;
        persist(&path, &record)?;
    }
    record.status = "completed".into();
    persist(&path, &record)
}

fn native_command_with_output(mut command: std::process::Command, output: super::OutputPolicy) -> SpmResult<()> {
    use std::os::unix::{net::UnixStream, process::CommandExt};
    use std::os::fd::OwnedFd;
    use std::io::{Read, Write};
    use std::process::Stdio;
    use super::OutputTarget;
    let (mut stdout, out_writer) = UnixStream::pair()?;
    let (mut stderr, err_writer) = UnixStream::pair()?;
    stdout.set_nonblocking(true)?;
    stderr.set_nonblocking(true)?;
    let target = |target| -> SpmResult<Stdio> {
        Ok(match target {
            OutputTarget::Null => Stdio::null(),
            OutputTarget::Stdout => { let fd: OwnedFd = out_writer.try_clone()?.into(); Stdio::from(fd) },
            OutputTarget::Stderr => { let fd: OwnedFd = err_writer.try_clone()?.into(); Stdio::from(fd) },
        })
    };
    command.process_group(0).stdout(target(output.stdout)?).stderr(target(output.stderr)?);
    let mut child = command.spawn()?;
    drop(out_writer);
    drop(err_writer);
    command.stdout(Stdio::null()).stderr(Stdio::null());
    let group = child.id() as libc::pid_t;
    let mut out = Vec::new();
    let mut err = Vec::new();
    fn drain(stream: &mut UnixStream, output: &mut Vec<u8>) -> std::io::Result<()> {
        let mut buffer = [0u8; 4096];
        for _ in 0..16 {
            match stream.read(&mut buffer) {
                Ok(0) => break,
                Ok(count) => { let count = count.min((64*1024usize).saturating_sub(output.len())); output.extend_from_slice(&buffer[..count]); },
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }
    let result = (|| -> SpmResult<_> {
        let start = std::time::Instant::now();
        loop {
            drain(&mut stdout, &mut out)?;
            drain(&mut stderr, &mut err)?;
            if let Some(status) = child.try_wait()? { drain(&mut stdout, &mut out)?; drain(&mut stderr, &mut err)?; return Ok(status); }
            if start.elapsed() > std::time::Duration::from_secs(30) { return Err(SpmError::other("Native command timed out")); }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    })();
    let killed = unsafe { libc::kill(-group, libc::SIGKILL) };
    let kill_error = (killed != 0).then(std::io::Error::last_os_error);
    child.wait()?;
    std::io::stdout().write_all(&out)?;
    std::io::stderr().write_all(&err)?;
    if let Some(error) = kill_error { if error.raw_os_error() != Some(libc::ESRCH) { return Err(error.into()); } }
    let status = result?;
    if !status.success() { return Err(SpmError::other(format!("Native command failed with {status}; redirection did not suppress its exit status"))); }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn failed_directory_action_can_be_explicitly_retried_without_replaying_completed_steps() {
        let t = tempfile::tempdir().unwrap();
        let uid = unsafe { libc::geteuid() };
        let gid = unsafe { libc::getegid() };
        let compiled = super::super::parser::compile(&format!(
            "install -d -m 0700 -o {uid} -g {gid} /parent/app"
        ))
        .unwrap();
        let dir = t.path().join("records");
        assert!(execute(&compiled, "configure", t.path(), &dir).is_err());
        assert!(check_pending(&dir).is_err());
        let entry = fs::read_dir(&dir).unwrap().next().unwrap().unwrap();
        let id = entry
            .path()
            .file_stem()
            .unwrap()
            .to_str()
            .unwrap()
            .to_owned();
        fs::create_dir(t.path().join("parent")).unwrap();
        recover_record(t.path(), &dir, &id, None).unwrap();
        assert!(t.path().join("parent/app").is_dir());
        assert!(check_pending(&dir).is_ok());
        recover_record(t.path(), &dir, &id, None).unwrap();
    }
    #[test]
    fn interrupted_native_actions_gate_future_mutations() {
        let t = tempfile::tempdir().unwrap();
        let record = ActionRecord {
            root: t.path().into(),
            version: 1,
            script_digest: "digest".into(),
            phase: "configure".into(),
            actions: vec![],
            completed: 0,
            status: "pending".into(),
        };
        persist(&t.path().join("fixture.json"), &record).unwrap();
        assert!(check_pending(t.path()).is_err());
        let mut record = record;
        record.status = "completed".into();
        persist(&t.path().join("fixture.json"), &record).unwrap();
        assert!(check_pending(t.path()).is_ok());
    }
}
