// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 astech team
//! Deliberately uncontained root script exception, scoped to a local DEB only.
use crate::error::{SpmError, SpmResult};
use crate::package::{fetch::FetchedPackage, scripts::Scripts};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs,
    io::Write,
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    },
    path::{Path, PathBuf},
};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostScriptConsent {
    pub nonce: String,
    pub archive_sha256: String,
    pub scripts: BTreeMap<String, String>,
    pub confirmation: String,
}
#[derive(Debug, Clone)]
pub(crate) struct ValidatedHostScripts {
    identity: HostScriptConsent,
    package: String,
    version: String,
    journal: PathBuf,
}
pub fn script_digests(scripts: &Scripts) -> BTreeMap<String, String> {
    [
        ("preinst", &scripts.preinst),
        ("postinst", &scripts.postinst),
    ]
    .into_iter()
    .filter_map(|(phase, text)| {
        text.as_ref()
            .map(|text| (phase.into(), crate::util::hash::sha256_hex(text.as_bytes())))
    })
    .collect()
}
fn base() -> PathBuf {
    crate::config::paths::db_base().join("host-script-attempts")
}
fn ensure_base() -> SpmResult<PathBuf> {
    let base = base();
    for ancestor in base.ancestors().skip(1) {
        if ancestor.exists() {
            let meta = fs::symlink_metadata(ancestor)?;
            if !meta.is_dir()
                || meta.uid() != unsafe { libc::geteuid() }
                || meta.mode() & 0o022 != 0
            {
                return Err(SpmError::other("Untrusted host script journal ancestry"));
            }
        }
        if ancestor == crate::config::paths::db_base() {
            break;
        }
    }
    fs::create_dir_all(&base)?;
    let meta = fs::symlink_metadata(&base)?;
    if !meta.is_dir() || meta.uid() != unsafe { libc::geteuid() } || meta.mode() & 0o022 != 0 {
        return Err(SpmError::other("Untrusted host script journal"));
    }
    fs::set_permissions(&base, fs::Permissions::from_mode(0o700))?;
    Ok(base)
}
pub(crate) fn validate_identity(
    consent: &HostScriptConsent,
    actual: &str,
    scripts: &Scripts,
) -> SpmResult<()> {
    if actual.len() != 64
        || !actual.bytes().all(|b| b.is_ascii_hexdigit())
        || consent.nonce.len() != 64
        || !consent.nonce.bytes().all(|b| b.is_ascii_hexdigit())
        || consent.archive_sha256.len() != 64
        || !consent
            .archive_sha256
            .bytes()
            .all(|b| b.is_ascii_hexdigit())
        || consent.archive_sha256 != actual
        || consent.scripts != script_digests(scripts)
        || consent.confirmation != format!("RUN ON HOST {}", &actual[..12])
    {
        return Err(SpmError::other(
            "Host script consent does not match the archive, scripts or typed confirmation",
        ));
    }
    for (phase, text) in [
        ("preinst", &scripts.preinst),
        ("postinst", &scripts.postinst),
    ] {
        if let Some(text) = text {
            let invocation = super::requests::invocation("local", phase, text)?;
            validate_interpreter(&invocation.interpreter)?;
        }
    }
    Ok(())
}
fn validate_interpreter(interpreter: &str) -> SpmResult<()> {
    if !matches!(
        interpreter,
        "/bin/sh" | "/bin/bash" | "/usr/bin/bash" | "/usr/bin/perl" | "/usr/bin/python3"
    ) {
        return Err(SpmError::other(
            "Host script exception supports explicit sh/bash/perl/python3 interpreters only",
        ));
    }
    Ok(())
}
pub(crate) fn authorize(
    consent: HostScriptConsent,
    actual: &str,
    package: &FetchedPackage,
) -> SpmResult<ValidatedHostScripts> {
    if unsafe { libc::geteuid() } != 0
        || package.pkg.format != crate::types::PackageFormat::Deb
        || crate::config::paths::maybe_root(PathBuf::from("/")) != Path::new("/")
    {
        return Err(SpmError::other(
            "Host script exceptions require a real-root local Debian installation",
        ));
    }
    validate_identity(&consent, actual, &package.scripts)?;
    let id = crate::util::hash::hash_bytes(&serde_json::to_vec(&consent)?);
    let journal = ensure_base()?.join(&id);
    fs::create_dir(&journal).map_err(|error|SpmError::other(format!("Host consent is already used or cannot be journaled: {error}; obtain fresh typed consent instead of replaying the request")))?;
    fs::set_permissions(&journal, fs::Permissions::from_mode(0o700))?;
    super::requests::write_json(
        &journal.join("identity.json"),
        &serde_json::json!({"schema":1,"scope":"uncontained-host-root","consent":consent,"package":package.pkg.name,"version":package.pkg.version,"time":chrono::Utc::now().to_rfc3339()}),
    )?;
    crate::output::step_warn(format!("Explicit host script exception {id}; external effects are not covered by filesystem rollback"));
    Ok(ValidatedHostScripts {
        identity: consent,
        package: package.pkg.name.clone(),
        version: package.pkg.version.clone(),
        journal,
    })
}
pub(crate) fn preflight(package: &FetchedPackage) -> SpmResult<()> {
    if let Some(consent) = &package.host_scripts {
        if consent.package != package.pkg.name
            || consent.version != package.pkg.version
            || package.pkg.format != crate::types::PackageFormat::Deb
            || consent.identity.scripts != script_digests(&package.scripts)
        {
            return Err(SpmError::other(
                "Host script authorization identity changed",
            ));
        }
        for (phase, text) in [
            ("preinst", &package.scripts.preinst),
            ("postinst", &package.scripts.postinst),
        ] {
            if let Some(text) = text {
                if super::compile_text(&package.pkg.name, phase, text).is_ok() {
                    let scripts = if phase == "preinst" {
                        Scripts {
                            preinst: Some(text.clone()),
                            ..Default::default()
                        }
                    } else {
                        Scripts {
                            postinst: Some(text.clone()),
                            ..Default::default()
                        }
                    };
                    super::preflight_payload(
                        &package.pkg.name,
                        &scripts,
                        &package.manifest,
                        Path::new(&package.extracted_dir),
                    )?;
                } else {
                    validate_interpreter(
                        &super::requests::invocation(&package.pkg.name, phase, text)?.interpreter,
                    )?;
                }
            }
        }
        return Ok(());
    }
    crate::package::scripts::ensure_engine_independent(&package.scripts)?;
    super::preflight_payload(
        &package.pkg.name,
        &package.scripts,
        &package.manifest,
        Path::new(&package.extracted_dir),
    )
}
impl ValidatedHostScripts {
    pub(crate) fn bind_plan(&self, plan: &impl Serialize) -> SpmResult<()> {
        if self.journal.join("plan.json").exists() {
            return Err(SpmError::other(
                "Host consent cannot be reused for another transaction",
            ));
        }
        super::requests::write_json(&self.journal.join("plan.json"), plan)
    }
    pub(crate) fn finish(&self) -> SpmResult<()> {
        super::requests::write_json(
            &self.journal.join("complete.json"),
            &serde_json::json!({"state":"completed","time":chrono::Utc::now().to_rfc3339(),"rollback_guaranteed":false}),
        )?;
        let marker = crate::config::paths::db_base().join("journal/repair-required");
        if let Ok(text) = fs::read_to_string(&marker) {
            let expected = format!(
                "Host script exception {} may have untracked effects",
                self.journal.file_name().unwrap().to_string_lossy()
            );
            let remaining: Vec<_> = text.lines().filter(|line| *line != expected).collect();
            if remaining.is_empty() {
                fs::remove_file(&marker)?;
            } else {
                super::requests::write_json(
                    &self.journal.join("retained-repair-marker.json"),
                    &serde_json::json!({"detail":"Other recovery messages were retained"}),
                )?;
            }
        }
        Ok(())
    }
}
pub(crate) fn run(package: &FetchedPackage, phase: &str) -> SpmResult<bool> {
    let text = match phase {
        "preinst" => package.scripts.preinst.as_deref(),
        "postinst" => package.scripts.postinst.as_deref(),
        _ => return Err(SpmError::other("Unsupported host exception phase")),
    };
    let Some(text) = text else {
        return Ok(false);
    };
    if super::compile_text(&package.pkg.name, phase, text).is_ok() {
        return Ok(false);
    }
    let consent = package.host_scripts.as_ref().ok_or_else(|| {
        SpmError::other("Unsupported script requires an exact host authorization")
    })?;
    preflight(package)?;
    if !consent.journal.join("plan.json").is_file() {
        return Err(SpmError::other(
            "Host script consent has not been bound to an approved transaction",
        ));
    }
    let marker = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(consent.journal.join(format!("{phase}.consumed")))?;
    marker.sync_all()?;
    fs::File::open(&consent.journal)?.sync_all()?;
    crate::package::journal::mark_repair_required(
        &crate::config::paths::db_base().join("journal"),
        &format!(
            "Host script exception {} may have untracked effects",
            consent.journal.file_name().unwrap().to_string_lossy()
        ),
    )?;
    super::requests::write_json(
        &consent.journal.join(format!("{phase}.json")),
        &serde_json::json!({"state":"running","sha256":crate::util::hash::sha256_hex(text.as_bytes())}),
    )?;
    let invocation = super::requests::invocation(&package.pkg.name, phase, text)?;
    let fd = unsafe { libc::memfd_create(c"spm-host-script".as_ptr(), libc::MFD_ALLOW_SEALING) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    let mut script = unsafe { fs::File::from_raw_fd(fd) };
    script.write_all(text.as_bytes())?;
    if unsafe {
        libc::fcntl(
            fd,
            libc::F_ADD_SEALS,
            libc::F_SEAL_WRITE | libc::F_SEAL_GROW | libc::F_SEAL_SHRINK | libc::F_SEAL_SEAL,
        )
    } < 0
    {
        return Err(std::io::Error::last_os_error().into());
    }
    let mut command = std::process::Command::new(&invocation.interpreter);
    command
        .args(invocation.interpreter_arguments)
        .arg(format!("/proc/self/fd/{}", script.as_raw_fd()))
        .args(invocation.arguments)
        .current_dir("/")
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .env("HOME", "/root")
        .env("LC_ALL", "C")
        .env("DEBIAN_FRONTEND", "noninteractive")
        .env("DPKG_MAINTSCRIPT_PACKAGE", &package.pkg.name)
        .env("DPKG_MAINTSCRIPT_NAME", phase)
        .env("DPKG_MAINTSCRIPT_ARCH", &package.manifest.architecture)
        .env("DPKG_ROOT", "/")
        .stdin(std::process::Stdio::null());
    let result = crate::package::scripts::run_command_bounded(
        &mut command,
        "explicit uncontained host script",
        std::time::Duration::from_secs(60),
    );
    super::requests::write_json(
        &consent.journal.join(format!("{phase}.json")),
        &serde_json::json!({"state":if result.is_ok(){"completed"}else{"failed"},"detail":result.as_ref().err().map(ToString::to_string),"rollback_guaranteed":false}),
    )?;
    result.map(|_| true)
}

pub(crate) fn inspect(id: &str) -> SpmResult<serde_json::Value> {
    if unsafe { libc::geteuid() } != 0 {
        return Err(SpmError::permission_denied(
            "Host script journals require root",
        ));
    }
    super::requests::validate_id(id)?;
    let directory = ensure_base()?.join(id);
    let metadata = fs::symlink_metadata(&directory)?;
    if !metadata.is_dir() || metadata.uid() != 0 || metadata.mode() & 0o022 != 0 {
        return Err(SpmError::other("Untrusted host attempt directory"));
    }
    let mut records = BTreeMap::new();
    for name in [
        "identity.json",
        "plan.json",
        "preinst.json",
        "postinst.json",
        "complete.json",
        "acknowledged.json",
    ] {
        let path = directory.join(name);
        if path.exists() {
            let metadata = fs::symlink_metadata(&path)?;
            if !metadata.is_file()
                || metadata.uid() != 0
                || metadata.mode() & 0o022 != 0
                || metadata.len() > 16 * 1024 * 1024
            {
                return Err(SpmError::other("Untrusted host attempt record"));
            }
            records.insert(
                name,
                serde_json::from_slice::<serde_json::Value>(&fs::read(path)?)?,
            );
        }
    }
    Ok(
        serde_json::json!({"id":id,"scope":"uncontained-host-root","records":records,"policy":"Acknowledge only after manual reconciliation; no automatic replay or rollback guarantee"}),
    )
}
pub(crate) fn acknowledge(id: &str, note: &str, confirmation: &str) -> SpmResult<()> {
    if confirmation != format!("ACKNOWLEDGE HOST {id}")
        || note.trim().is_empty()
        || note.len() > 4096
    {
        return Err(SpmError::other(
            "Exact host acknowledgement and a nonempty note up to 4096 bytes are required",
        ));
    }
    crate::db::with_repair_lock(|_| {
        inspect(id)?;
        super::requests::write_json(
            &ensure_base()?.join(id).join("acknowledged.json"),
            &serde_json::json!({"operator_uid":0,"note":note,"time":chrono::Utc::now().to_rfc3339(),"policy":"Operator reports manual reconciliation; no rollback claimed"}),
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn host_consent_binds_archive_scripts_and_fresh_nonce_without_executing() {
        let scripts = Scripts {
            postinst: Some("#!/bin/sh\n. /usr/share/fixture/helper\n".into()),
            ..Default::default()
        };
        let digest = "a".repeat(64);
        let original = HostScriptConsent {
            nonce: "b".repeat(64),
            archive_sha256: digest.clone(),
            scripts: script_digests(&scripts),
            confirmation: format!("RUN ON HOST {}", &digest[..12]),
        };
        validate_identity(&original, &digest, &scripts).unwrap();
        let mut changed = original.clone();
        changed.nonce.clear();
        assert!(validate_identity(&changed, &digest, &scripts).is_err());
        let mut changed = original.clone();
        changed.scripts.insert("prerm".into(), "c".repeat(64));
        assert!(validate_identity(&changed, &digest, &scripts).is_err());
        let mut changed = original.clone();
        changed.confirmation = "yes".into();
        assert!(validate_identity(&changed, &digest, &scripts).is_err());
        assert!(validate_identity(&original, "short", &scripts).is_err());
        assert!(validate_identity(&original, &"0".repeat(64), &scripts).is_err());
        let modified = Scripts {
            postinst: Some("#!/bin/sh\nprintf different".into()),
            ..Default::default()
        };
        assert!(validate_identity(&original, &digest, &modified).is_err());
        assert!(validate_interpreter("/tmp/interpreter").is_err());
        let mut second = original.clone();
        second.nonce = "c".repeat(64);
        assert_ne!(
            crate::util::hash::hash_bytes(&serde_json::to_vec(&original).unwrap()),
            crate::util::hash::hash_bytes(&serde_json::to_vec(&second).unwrap())
        );
    }
}
