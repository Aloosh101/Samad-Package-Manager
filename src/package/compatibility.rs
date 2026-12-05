// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 astech team
#[cfg(test)]
mod tests {
    use crate::package::scripts::Scripts;
    #[test]
    fn service_recipe_must_reference_a_unit_from_the_same_payload() {
        let temp = tempfile::tempdir().unwrap();
        let scripts = Scripts {
            postinst: Some("systemctl start app.service".into()),
            ..Default::default()
        };
        let manifest = crate::types::Manifest::default();
        assert!(super::preflight_payload("app", &scripts, &manifest, temp.path()).is_err());
        std::fs::create_dir_all(temp.path().join("usr/lib/systemd/system")).unwrap();
        std::fs::write(
            temp.path().join("usr/lib/systemd/system/app.service"),
            "[Service]\nExecStart=/usr/bin/app\n",
        )
        .unwrap();
        assert!(super::preflight_payload("app", &scripts, &manifest, temp.path()).is_ok());
    }
    #[test]
    fn native_script_recipes_accept_real_operations() {
        for text in [
            "#!/bin/sh\nset -e\n/sbin/ldconfig\n",
            "set -e\nif [ \"$1\" = configure ]; then systemctl daemon-reload; systemctl start example.service; fi",
            "set -e\ncase \"$1\" in configure) groupadd --system example; useradd --system --gid example --home-dir /var/lib/example --shell /usr/sbin/nologin example ;; remove) : ;; esac",
            "install -d -m 0750 -o 0 -g 0 /var/lib/example",
        ] { assert!(super::preflight_text("example", "postinst", text).is_ok(), "{text}"); }
    }
    #[test]
    fn unknown_and_indirect_scripts_fail_before_execution() {
        for script in [
            "printf done",
            "x=dpkg; $x -i app",
            "sh -c 'rpm -i app'",
            "/tmp/renamed-engine app",
            "exit 1",
            "true; rpm -i app",
        ] {
            let scripts = Scripts {
                postinst: Some(script.into()),
                ..Scripts::default()
            };
            assert!(
                super::preflight_record("fixture", &scripts).is_err(),
                "{script}"
            );
        }
        let scripts = Scripts {
            postinst: Some("#!/bin/sh\n# nothing to configure\nset -e\nexit 0\n".into()),
            ..Scripts::default()
        };
        assert!(super::preflight_record("fixture", &scripts).is_ok());
    }
}

mod executor;
pub(crate) mod environment;
pub(crate) mod mime;
pub(crate) mod host;
mod parser;
pub mod requests;
pub mod staging;
pub mod worker;
use crate::error::{SpmError, SpmResult};
use crate::package::{candidate::PackageCandidate, scripts::Scripts};
pub use parser::{CompiledScript, NativeAction, OutputPolicy, OutputTarget};

#[derive(Debug, Default)]
pub struct CompatibilityReport {
    pub scripts: Vec<CompiledScript>,
}
pub fn compile_text(package: &str, phase: &str, text: &str) -> SpmResult<CompiledScript> {
    parser::compile(text).map_err(|error| {
        if let SpmError::RuntimeRequirement(reason) = error {
            return SpmError::RuntimeRequirement(format!("{package} {phase}: {reason}"));
        }
        let mut boundaries = Vec::new();
        if text.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '-')).any(|word| word == "unshare") {
            boundaries.push("the script mentions a namespace probe: evaluate the actual requirement at application launch, never fake a preparation-time probe");
        }
        if text.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '-')).any(|word| matches!(word, "apparmor_parser" | "apparmor_status")) {
            boundaries.push("the script mentions AppArmor integration: loading host policy requires a separate reviewed decision");
        }
        SpmError::invalid_format(format!(
            "{package} {phase}: {error}; {}; no external package-engine fallback or raw host script execution", boundaries.join("; ")
        ))
    })
}
pub fn preflight_text(package: &str, phase: &str, text: &str) -> SpmResult<()> {
    compile_text(package, phase, text).map(|_| ())
}
pub fn execute_text(text: &str, phase: &str) -> SpmResult<()> {
    let compiled = compile_text("package", phase, text)?;
    executor::execute_default(&compiled, phase)
}
pub fn preflight_environment(package: &str, scripts: &Scripts) -> SpmResult<bool> {
    let report = preflight_record(package, scripts)?;
    if report
        .scripts
        .iter()
        .any(CompiledScript::has_actions_other_than_linker_cache)
    {
        return Err(SpmError::RuntimeRequirement(format!("{package} declares native setup outside the supported managed actions; host integration is a separate decision")));
    }
    Ok(report.scripts.iter().any(CompiledScript::has_host_actions))
}

pub fn preflight_nonhost(package: &str, scripts: &Scripts) -> SpmResult<()> {
    let report = preflight_record(package, scripts)?;
    if report.scripts.iter().any(CompiledScript::has_host_actions) {
        return Err(SpmError::invalid_format(format!("{package} needs host-global maintainer actions; user and sandbox installs cannot apply them")));
    }
    Ok(())
}
pub fn preflight_record(package: &str, scripts: &Scripts) -> SpmResult<CompatibilityReport> {
    let mut report = CompatibilityReport::default();
    for (phase, script) in [
        ("preinst", &scripts.preinst),
        ("postinst", &scripts.postinst),
        ("prerm", &scripts.prerm),
        ("postrm", &scripts.postrm),
    ] {
        if let Some(script) = script {
            report.scripts.push(compile_text(package, phase, script)?);
        }
    }
    Ok(report)
}
pub fn preflight_scripts(
    package: &PackageCandidate,
    scripts: &Scripts,
) -> SpmResult<CompatibilityReport> {
    package.validate()?;
    preflight_record(&package.name, scripts)
}

/// Trigger scripts have no reviewed native recipe yet; never skip them silently.
pub fn preflight_manifest(package: &str, manifest: &crate::types::Manifest) -> SpmResult<()> {
    if !manifest.triggers.is_empty() {
        return Err(SpmError::invalid_format(format!(
            "Unsupported triggers for {package}: native trigger recipes are required"
        )));
    }
    crate::package::hooks::validate_manifest_hooks(manifest)?;
    for unit in &manifest.systemd_units {
        crate::integration::system::validate_unit(unit)?;
    }
    Ok(())
}
pub fn preflight_saved_triggers() -> SpmResult<()> {
    let root = crate::config::paths::triggers_dir();
    if !root.exists() {
        return Ok(());
    }
    for entry in walkdir::WalkDir::new(root).follow_links(false) {
        let entry = entry?;
        if entry.file_type().is_symlink() {
            return Err(SpmError::invalid_format(
                "Unsafe saved trigger symlink; reconciliation required",
            ));
        }
        if entry.file_type().is_file() && entry.file_name() == "script" {
            let script = std::fs::read_to_string(entry.path())?;
            let compiled = compile_text("saved trigger", "trigger", &script)?;
            if compiled.has_host_actions() {
                return Err(SpmError::invalid_format(
                    "Effectful saved trigger requires an ordered native trigger recipe",
                ));
            }
        }
    }
    Ok(())
}

/// Record host effects separately from filesystem/SQL rollback.
pub fn recorded_hook<T>(
    label: &str,
    digest: &str,
    operation: impl FnOnce() -> SpmResult<T>,
) -> SpmResult<T> {
    executor::recorded_hook(label, digest, operation)
}
pub(crate) fn check_pending_actions() -> SpmResult<()> {
    executor::check_pending(&crate::config::paths::db_base().join("native-actions"))
}

pub fn action_recovery(
    retry: Option<&str>,
    acknowledge: Option<&str>,
    note: Option<&str>,
) -> SpmResult<()> {
    if unsafe { libc::geteuid() } != 0 {
        return Err(SpmError::permission_denied(
            "Native action recovery requires root",
        ));
    }
    crate::db::with_repair_lock(|_| {
        let root = crate::config::paths::maybe_root(std::path::PathBuf::from("/"));
        let dir = crate::config::paths::db_base().join("native-actions");
        match (retry, acknowledge) {
            (Some(id), None) => executor::recover_record(&root, &dir, id, None),
            (None, Some(id)) => executor::recover_record(
                &root,
                &dir,
                id,
                Some(note.ok_or_else(|| {
                    SpmError::other("Acknowledgement requires --note after inspection")
                })?),
            ),
            (None, None) => {
                if dir.exists() {
                    for entry in std::fs::read_dir(dir)? {
                        let entry = entry?;
                        if entry.path().extension().is_some_and(|e| e == "json") {
                            println!("{}", std::fs::read_to_string(entry.path())?);
                        }
                    }
                }
                Ok(())
            }
            _ => Err(SpmError::other("Choose either --retry or --acknowledge")),
        }
    })
}

pub fn preflight_payload(
    package: &str,
    scripts: &Scripts,
    manifest: &crate::types::Manifest,
    extracted: &std::path::Path,
) -> SpmResult<()> {
    let report = preflight_record(package, scripts)?;
    let units = report
        .scripts
        .iter()
        .flat_map(CompiledScript::service_units)
        .chain(manifest.systemd_units.iter().cloned());
    for unit in units {
        crate::integration::system::validate_unit(&unit)?;
        if ![
            "usr/lib/systemd/system",
            "lib/systemd/system",
            "etc/systemd/system",
        ]
        .iter()
        .any(|dir| {
            let path = extracted.join(dir).join(&unit);
            path.symlink_metadata().is_ok_and(|m| m.is_file())
        }) {
            return Err(SpmError::invalid_format(format!("{package}: native service recipe references unit {unit} not shipped as a regular file by this package")));
        }
    }
    Ok(())
}
