// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 astech team
use crate::error::{SpmError, SpmResult};
use std::io::{IsTerminal, Write};
use std::path::{Path, PathBuf};

pub(super) fn resolve(path: &str) -> SpmResult<PathBuf> {
    let resolved = std::fs::canonicalize(path)
        .map_err(|error| SpmError::other(format!("Cannot open local archive {path}: {error}")))?;
    if !resolved.is_file() {
        return Err(SpmError::other("Local archive must be a regular file"));
    }
    Ok(resolved)
}

pub(super) fn consent(path: &Path) -> SpmResult<String> {
    if !matches!(
        path.extension().and_then(|s| s.to_str()),
        Some("deb" | "rpm")
    ) {
        return Err(SpmError::other(
            "--allow-unsigned-local supports local .deb/.rpm archives only",
        ));
    }
    if !std::io::stdin().is_terminal() {
        return Err(SpmError::other(
            "Unsigned local archive consent requires a terminal; -y does not grant it",
        ));
    }
    let digest = crate::util::hash::sha256_reader(&mut std::fs::File::open(path)?)?;
    eprintln!(
        "{}",
        crate::output::red("DANGER: LOCAL ARCHIVE AUTHENTICATION EXCEPTION")
    );
    eprintln!("Archive: {}\nSHA-256: {digest}", path.display());
    eprintln!("The publisher and origin of these bytes will not be authenticated. A malicious package can compromise your system and data. You accept this risk for this archive only. This does not authorize unsupported scripts or weaken repository verification. Invalid existing signatures still fail.");
    let expected = "INSTALL";
    eprint!("Type '{expected}' to continue: ");
    std::io::stderr().flush()?;
    let mut answer = String::new();
    std::io::stdin().read_line(&mut answer)?;
    if answer.trim() != expected {
        return Err(SpmError::other("Unsigned archive consent cancelled"));
    }
    Ok(digest)
}

pub(super) fn host_consent(
    path: &Path,
) -> SpmResult<crate::package::compatibility::host::HostScriptConsent> {
    use crate::package::compatibility::host::{script_digests, HostScriptConsent};
    if path.extension().and_then(|s| s.to_str()) != Some("deb") {
        return Err(SpmError::other(
            "Host script exceptions currently support local DEB archives only",
        ));
    }
    if !std::io::stdin().is_terminal() {
        return Err(SpmError::other(
            "Host script exceptions require typed terminal consent; -y does not authorize them",
        ));
    }
    let digest = crate::util::hash::sha256_reader(&mut std::fs::File::open(path)?)?;
    let temp = tempfile::tempdir()?;
    let scripts = crate::package::scripts::extract_deb_scripts(
        &path.to_string_lossy(),
        &temp.path().to_string_lossy(),
    )?;
    eprintln!(
        "{}",
        crate::output::red("DANGER: UNCONTAINED ROOT SCRIPT EXECUTION ON YOUR REAL SYSTEM")
    );
    eprintln!(
        "Archive: {}\nSHA-256: {digest}",
        crate::output::safe_terminal_text(&path.to_string_lossy())
    );
    for (phase, text) in [
        ("preinst", scripts.preinst.as_ref()),
        ("postinst", scripts.postinst.as_ref()),
    ] {
        if let Some(text) = text {
            eprintln!("--- {phase} ---\n{}", crate::output::safe_output_text(text));
        }
    }
    eprintln!("Unsupported scripts may modify or delete ANY files, accounts, services or data; expose credentials; invoke available system tools; and damage this installation. These effects cannot be reliably contained or rolled back. This authorizes only the displayed scripts in this exact local archive for one fresh system installation. It does NOT waive archive verification, approve other packages' scripts, or authorize future removal/upgrade scripts.");
    let expected = format!("RUN ON HOST {}", &digest[..12]);
    eprint!("Type '{expected}' to accept responsibility: ");
    std::io::stderr().flush()?;
    let mut confirmation = String::new();
    std::io::stdin().read_line(&mut confirmation)?;
    if confirmation.trim() != expected {
        return Err(SpmError::other("Host script consent cancelled"));
    }
    Ok(HostScriptConsent {
        nonce: crate::util::hash::hash_bytes(&rand::random::<[u8; 32]>()),
        archive_sha256: digest,
        scripts: script_digests(&scripts),
        confirmation: expected,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn relative_client_paths_resolve_before_daemon_dispatch() {
        let cwd = std::env::current_dir().unwrap();
        let temp = tempfile::tempdir_in(&cwd).unwrap();
        let file = temp.path().join("fixture.deb");
        std::fs::write(&file, b"fixture").unwrap();
        let relative = file.strip_prefix(&cwd).unwrap();
        assert_eq!(
            resolve(&format!("./{}", relative.display())).unwrap(),
            file.canonicalize().unwrap()
        );
        assert!(resolve(&temp.path().to_string_lossy()).is_err());
    }
    #[test]
    fn redirected_input_and_yes_do_not_supply_exception_consent() {
        if std::io::stdin().is_terminal() {
            return;
        }
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("fixture.deb");
        std::fs::write(&path, b"fixture").unwrap();
        assert!(consent(&path)
            .unwrap_err()
            .to_string()
            .contains("requires a terminal"));
        assert!(host_consent(&path)
            .unwrap_err()
            .to_string()
            .contains("terminal consent"));
    }
}
