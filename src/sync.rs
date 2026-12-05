// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 astech team
//! Observations only: never package ownership, dependency authority or execution.
use crate::error::{SpmError, SpmResult};
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    io::Read,
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
};

const MAX_ENTRIES: usize = 30_000;
const MAX_RECORDS: usize = 10_000;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Observation {
    pub id: String,
    pub name: String,
    pub executable: Option<PathBuf>,
    pub arguments: String,
    pub evidence: Vec<PathBuf>,
    pub kind: String,
    pub version: Option<String>,
    pub icon: Option<String>,
}

#[derive(Default)]
pub struct Scan {
    pub applications: BTreeMap<String, Observation>,
    pub warnings: Vec<String>,
}

fn managed(path: &Path) -> bool {
    path.starts_with(crate::config::paths::db_base().join("store"))
        || path.starts_with(crate::config::paths::db_base().join("environments"))
        || path.starts_with(crate::config::paths::sandboxes_dir())
        || path.components().any(|part| part.as_os_str() == ".spm")
        || path
            .components()
            .zip(path.components().skip(1))
            .any(|(left, right)| left.as_os_str() == ".local" && right.as_os_str() == "spm")
}

fn bounded_read(path: &Path, maximum: u64) -> std::io::Result<Vec<u8>> {
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW)
        .open(path)?;
    if !file.metadata()?.is_file() {
        return Err(std::io::Error::other("Not a regular file"));
    }
    let mut bytes = Vec::new();
    file.take(maximum + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > maximum {
        return Err(std::io::Error::other("File exceeds discovery limit"));
    }
    Ok(bytes)
}

// Parse only the executable token. This deliberately does not interpret shell
// syntax, env wrappers, desktop expansions or application-owned scripts.
fn executable_token(value: &str) -> Option<(String, String)> {
    let mut token = String::new();
    let mut quoted = false;
    let mut escaped = false;
    let mut end = value.len();
    for (index, character) in value.char_indices() {
        if escaped {
            token.push(character);
            escaped = false;
            continue;
        }
        match character {
            '\\' => escaped = true,
            '"' => quoted = !quoted,
            character if character.is_whitespace() && !quoted => {
                end = index;
                break;
            }
            character => token.push(character),
        }
    }
    if token.is_empty() || quoted || escaped || token.contains('%') {
        return None;
    }
    Some((token, value[end..].trim().to_owned()))
}

fn in_scope(path: &Path, roots: &[PathBuf]) -> bool {
    ["/usr", "/opt", "/bin", "/sbin"]
        .iter()
        .any(|root| path.starts_with(root))
        || roots.iter().any(|root| path.starts_with(root))
}

fn resolve_executable(token: &str, search: &[PathBuf], roots: &[PathBuf]) -> Option<PathBuf> {
    let path = Path::new(token);
    if path
        .components()
        .any(|component| matches!(component, std::path::Component::ParentDir))
    {
        return None;
    }
    let candidates = if path.is_absolute() {
        vec![path.to_owned()]
    } else if path.components().count() == 1 {
        search.iter().map(|root| root.join(path)).collect()
    } else {
        return None;
    };
    candidates.into_iter().find_map(|path| {
        if !in_scope(&path, roots) {
            return None;
        }
        let canonical = path.canonicalize().ok()?;
        if !in_scope(&canonical, roots) {
            return None;
        }
        let metadata = std::fs::metadata(&canonical).ok()?;
        (metadata.is_file() && metadata.mode() & 0o111 != 0 && !managed(&canonical))
            .then_some(canonical)
    })
}

fn desktop(path: &Path, search: &[PathBuf], roots: &[PathBuf]) -> SpmResult<Option<Observation>> {
    let bytes = bounded_read(path, 64 * 1024)?;
    let content =
        String::from_utf8(bytes).map_err(|_| SpmError::other("Desktop entry is not UTF-8"))?;
    let mut fields = BTreeMap::new();
    let mut main = false;
    for line in content.lines().map(str::trim) {
        if line.starts_with('[') {
            main = line == "[Desktop Entry]";
            continue;
        }
        if main && !line.starts_with('#') {
            if let Some((key, value)) = line.split_once('=') {
                fields.insert(key, value);
            }
        }
    }
    if fields.get("Type") != Some(&"Application")
        || fields.get("Hidden") == Some(&"true")
        || fields.contains_key("X-SPM-Environment")
    {
        return Ok(None);
    }
    let Some(name) = fields.get("Name") else {
        return Ok(None);
    };
    let exec = fields.get("Exec").copied().unwrap_or("");
    if name.len() > 1024
        || exec.len() > 8192
        || fields.get("Icon").is_some_and(|value| value.len() > 4096)
        || fields
            .get("X-AppVersion")
            .is_some_and(|value| value.len() > 128)
    {
        return Err(SpmError::other(
            "Desktop metadata exceeds discovery field limits",
        ));
    }
    let parsed = executable_token(exec);
    if parsed.as_ref().is_some_and(|(token, _)| {
        Path::new(token)
            .file_name()
            .is_some_and(|name| name == "spm")
    }) {
        return Ok(None);
    }
    let executable = parsed
        .as_ref()
        .and_then(|(token, _)| resolve_executable(token, search, roots));
    // Do not reinterpret a system-owned wrapper as the application's identity.
    let wrapper = parsed.as_ref().is_some_and(|(token, _)| {
        ["env", "sh", "bash", "flatpak", "snap"].contains(
            &Path::new(token)
                .file_name()
                .unwrap_or_default()
                .to_string_lossy()
                .as_ref(),
        )
    });
    let executable = if wrapper { None } else { executable };
    let arguments = parsed
        .map(|(_, arguments)| arguments)
        .unwrap_or_else(|| exec.to_owned());
    let identity_arguments = arguments
        .split_whitespace()
        .filter(|word| !["%f", "%F", "%u", "%U", "%i", "%c", "%k"].contains(word))
        .collect::<Vec<_>>()
        .join(" ");
    let identity = executable
        .as_ref()
        .map(|exe| format!("{}\0{identity_arguments}", exe.display()))
        .unwrap_or_else(|| format!("desktop:{}", path.display()));
    Ok(Some(Observation {
        id: crate::util::hash::hash_bytes(identity.as_bytes()),
        name: (*name).into(),
        executable,
        arguments,
        evidence: vec![path.to_owned()],
        kind: "desktop-application".into(),
        version: fields.get("X-AppVersion").map(|value| (*value).into()),
        icon: fields.get("Icon").map(|value| (*value).into()),
    }))
}

pub fn scan(roots: &[PathBuf], search: &[PathBuf]) -> Scan {
    let mut scan = Scan::default();
    let mut count = 0;
    for root in roots {
        match std::fs::symlink_metadata(root) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => {
                scan.warnings.push(format!("{}: {error}", root.display()));
                continue;
            }
            Ok(metadata) if !metadata.is_dir() => {
                scan.warnings.push(format!(
                    "{}: directory symlinks and non-directories are not traversed",
                    root.display()
                ));
                continue;
            }
            _ => {}
        }
        for entry in walkdir::WalkDir::new(root).follow_links(false).max_depth(5) {
            count += 1;
            if count > MAX_ENTRIES || scan.applications.len() >= MAX_RECORDS {
                scan.warnings.push(
                    "Discovery limit reached; inventory is partial and pruning is disabled".into(),
                );
                return scan;
            }
            let entry = match entry {
                Ok(entry) => entry,
                Err(error) => {
                    scan.warnings.push(error.to_string());
                    continue;
                }
            };
            if entry.file_type().is_dir() {
                continue;
            }
            let path = entry.path();
            let canonical = match path.canonicalize() {
                Ok(path) => path,
                Err(_) => continue,
            };
            if !in_scope(&canonical, roots) {
                scan.warnings.push(format!(
                    "{}: target outside discovery scope; skipped",
                    path.display()
                ));
                continue;
            }
            if managed(&canonical) {
                continue;
            }
            let found = if path
                .extension()
                .is_some_and(|extension| extension == "desktop")
            {
                desktop(&canonical, search, roots)
            } else {
                let metadata = match std::fs::metadata(&canonical) {
                    Ok(metadata) => metadata,
                    Err(_) => continue,
                };
                if !metadata.is_file()
                    || metadata.mode() & 0o111 == 0
                    || path
                        .file_name()
                        .unwrap_or_default()
                        .to_string_lossy()
                        .contains(".so")
                {
                    continue;
                }
                let header = match bounded_read_prefix(&canonical) {
                    Ok(header) => header,
                    Err(_) => continue,
                };
                if !header.starts_with(b"\x7fELF") && !header.starts_with(b"#!") {
                    continue;
                }
                let identity = format!("{}\0", canonical.display());
                Ok(Some(Observation {
                    id: crate::util::hash::hash_bytes(identity.as_bytes()),
                    name: path
                        .file_name()
                        .unwrap_or_default()
                        .to_string_lossy()
                        .into(),
                    executable: Some(canonical),
                    arguments: String::new(),
                    evidence: vec![path.to_owned()],
                    kind: "executable-candidate".into(),
                    version: None,
                    icon: None,
                }))
            };
            match found {
                Ok(Some(mut application)) => {
                    if let Some(previous) = scan.applications.get_mut(&application.id) {
                        if application.kind == "desktop-application"
                            && previous.kind != "desktop-application"
                        {
                            application.evidence.extend(previous.evidence.clone());
                            *previous = application;
                        } else {
                            previous.evidence.extend(application.evidence);
                        }
                        previous.evidence.sort();
                        previous.evidence.dedup();
                    } else {
                        scan.applications
                            .insert(application.id.clone(), application);
                    }
                }
                Ok(None) => {}
                Err(error) => scan.warnings.push(format!("{}: {error}", path.display())),
            }
        }
    }
    scan
}

fn bounded_read_prefix(path: &Path) -> std::io::Result<Vec<u8>> {
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW)
        .open(path)?;
    if !file.metadata()?.is_file() {
        return Err(std::io::Error::other("Not a regular file"));
    }
    let mut bytes = Vec::new();
    file.take(4).read_to_end(&mut bytes)?;
    Ok(bytes)
}

fn inventory_path() -> SpmResult<PathBuf> {
    if unsafe { libc::geteuid() } == 0 {
        return Ok(crate::config::paths::db_base().join("applications.sqlite"));
    }
    let user = nix::unistd::User::from_uid(nix::unistd::Uid::effective())
        .map_err(|error| SpmError::other(error.to_string()))?
        .ok_or_else(|| SpmError::other("Cannot determine current user's home"))?;
    Ok(user.dir.join(".local/state/spm/applications.sqlite"))
}

fn open_inventory(path: &Path) -> SpmResult<Connection> {
    let parent = path
        .parent()
        .ok_or_else(|| SpmError::other("Invalid inventory path"))?;
    if !parent.exists() {
        std::fs::create_dir_all(parent)?;
        std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))?;
    }
    let metadata = std::fs::symlink_metadata(parent)?;
    if !metadata.is_dir()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o022 != 0
    {
        return Err(SpmError::other("Untrusted inventory directory"));
    }
    match std::fs::symlink_metadata(path) {
        Ok(metadata)
            if !metadata.is_file()
                || metadata.uid() != unsafe { libc::geteuid() }
                || metadata.mode() & 0o022 != 0 =>
        {
            return Err(SpmError::other("Untrusted inventory file"))
        }
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(path)?;
        }
        Err(error) => return Err(error.into()),
    }
    let connection = Connection::open(path)?;
    connection.busy_timeout(std::time::Duration::from_secs(5))?;
    connection.execute_batch("CREATE TABLE IF NOT EXISTS observations (id TEXT PRIMARY KEY, data TEXT NOT NULL, seen TEXT NOT NULL)")?;
    Ok(connection)
}

fn save(connection: &mut Connection, scan: &Scan, prune: bool) -> SpmResult<usize> {
    let transaction = connection.transaction()?;
    for application in scan.applications.values() {
        transaction.execute("INSERT INTO observations (id,data,seen) VALUES (?1,?2,?3) ON CONFLICT(id) DO UPDATE SET data=excluded.data,seen=excluded.seen", params![application.id, serde_json::to_string(application)?, chrono::Utc::now().to_rfc3339()])?;
    }
    let mut removed = 0;
    if prune && scan.warnings.is_empty() {
        let old: Vec<(String, String)> = transaction
            .prepare("SELECT id,data FROM observations")?
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
            .collect::<Result<_, _>>()?;
        for (id, data) in old {
            let application: Observation = serde_json::from_str(&data)?;
            if !scan.applications.contains_key(&id)
                && application
                    .evidence
                    .iter()
                    .chain(application.executable.iter())
                    .all(|path| {
                        std::fs::symlink_metadata(path)
                            .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
                    })
            {
                removed += transaction.execute("DELETE FROM observations WHERE id=?1", [id])?;
            }
        }
    }
    transaction.commit()?;
    Ok(removed)
}

fn terminal_safe(value: &str) -> String {
    value
        .chars()
        .flat_map(|character| {
            if character.is_control() {
                character.escape_default().collect::<Vec<_>>()
            } else {
                vec![character]
            }
        })
        .collect()
}

pub fn discover_applications(additional: &[PathBuf], list: bool, prune: bool) -> SpmResult<String> {
    let mut roots: Vec<PathBuf> = [
        "/usr/share/applications",
        "/usr/local/share/applications",
        "/usr/bin",
        "/usr/local/bin",
        "/opt",
    ]
    .iter()
    .map(PathBuf::from)
    .collect();
    let mut search: Vec<PathBuf> = ["/usr/local/bin", "/usr/bin", "/bin"]
        .iter()
        .map(PathBuf::from)
        .collect();
    if unsafe { libc::geteuid() } != 0 {
        let user = nix::unistd::User::from_uid(nix::unistd::Uid::effective())
            .map_err(|error| SpmError::other(error.to_string()))?
            .ok_or_else(|| SpmError::other("Cannot determine current user"))?;
        let home = user.dir.canonicalize()?;
        roots.extend([
            home.join(".local/share/applications"),
            home.join(".local/bin"),
            home.join("Applications"),
        ]);
        search.insert(0, home.join(".local/bin"));
    }
    for path in additional {
        if !path.is_absolute() {
            return Err(SpmError::other("Discovery paths must be absolute"));
        }
        let directory = std::fs::symlink_metadata(path)?;
        if !directory.is_dir() {
            return Err(SpmError::other(
                "Explicit discovery roots must be directories, not symlinks",
            ));
        }
        let path = path.canonicalize()?;
        roots.push(path.clone());
        search.push(path);
    }
    roots.sort();
    roots.dedup();
    let path = inventory_path()?;
    if list && !path.exists() {
        return Ok("No saved application observations; run spm sync first".into());
    }
    let mut connection = open_inventory(&path)?;
    if list {
        let mut output = String::from(
            "External observations (not package ownership; version claims unverified):\n",
        );
        let mut statement = connection.prepare("SELECT data FROM observations ORDER BY id")?;
        for row in statement.query_map([], |row| row.get::<_, String>(0))? {
            let observation: Observation = serde_json::from_str(&row?)?;
            let location = observation
                .executable
                .as_ref()
                .map(|path| path.display().to_string())
                .unwrap_or_else(|| "unresolved launcher".into());
            let status = observation
                .executable
                .as_ref()
                .map(|path| match std::fs::metadata(path) {
                    Ok(metadata) if metadata.is_file() => "present",
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => "missing",
                    _ => "unknown",
                })
                .unwrap_or("unresolved");
            output.push_str(&format!(
                "{} [{}; {status}] — {} — version {}\n",
                terminal_safe(&observation.name),
                observation.kind,
                terminal_safe(&location),
                terminal_safe(observation.version.as_deref().unwrap_or("Unknown"))
            ));
        }
        return Ok(output);
    }
    let scan = scan(&roots, &search);
    let removed = save(&mut connection, &scan, prune)?;
    let mut output = format!("Observed {} external applications/executable candidates; removed {removed} missing observations.\nInventory: {}\nNo application was executed or adopted as a managed package.", scan.applications.len(), path.display());
    if prune && !scan.warnings.is_empty() {
        output.push_str("\nPruning skipped: discovery was incomplete.");
    }
    for warning in scan.warnings.iter().take(20) {
        output.push_str(&format!("\nNotice: {}", terminal_safe(warning)));
    }
    Ok(output)
}

#[cfg(test)]
mod tests;
