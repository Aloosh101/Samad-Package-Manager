// SPDX-License-Identifier: GPL-3.0-or-later
use super::recommend::*;
use super::*;
fn object(root: &Path) -> PackageObject {
    PackageObject {
        format: crate::types::PackageFormat::Sam,
        name: "fixture".into(),
        version: "1".into(),
        repository: "fixture".into(),
        architecture: std::env::consts::ARCH.into(),
        root: root.to_owned(),
        hash: crate::util::hash::hash_dir(root).unwrap(),
    }
}
fn descriptor(root: &Path) -> EnvironmentDescriptor {
    EnvironmentDescriptor {
        runtime: Default::default(),
        schema: 1,
        application: "fixture".into(),
        mode: RuntimeMode::Compatibility,
        permissions: PermissionProfile::Normal,
        limits: None,
        objects: vec![object(root)],
        providers: Vec::new(),
        interpreters: Vec::new(),
        warnings: Vec::new(),
    }
}
fn facts(private: usize) -> InstallFacts {
    InstallFacts {
        application: "app".into(),
        private_libraries: private,
        host_libraries: 1,
        desktop: true,
        unresolved: Vec::new(),
        advisory: AdvisoryEvidence::Unknown,
    }
}
#[test]
fn schema_round_trip_and_unknown_schema_rejected() {
    let root = tempfile::tempdir().unwrap();
    let mut env = descriptor(root.path());
    let decoded: EnvironmentDescriptor =
        serde_json::from_slice(&serde_json::to_vec(&env).unwrap()).unwrap();
    decoded.validate().unwrap();
    env.schema = 2;
    assert!(env.validate().is_err());
}
#[test]
fn identity_and_resource_limits_validated() {
    let root = tempfile::tempdir().unwrap();
    let mut env = descriptor(root.path());
    env.application = "../escape".into();
    assert!(env.validate().is_err());
    env.application = "fixture".into();
    env.limits = Some(ResourceLimits {
        memory_bytes: 0,
        cpu_quota: 1,
        cpu_period: 1,
        tasks: 1,
    });
    assert!(env.validate().is_err());
}
#[test]
fn compatible_old_complex_and_vulnerable_recommendations() {
    assert_eq!(recommend_installation(&facts(0)).mode, RuntimeMode::Direct);
    let old = recommend_installation(&facts(2));
    assert_eq!(old.mode, RuntimeMode::Compatibility);
    assert_eq!(old.permissions, PermissionProfile::Normal);
    let mut complex = facts(1);
    complex
        .unresolved
        .push("Nested runtime needs testing".into());
    assert_eq!(recommend_installation(&complex).confidence, "low");
    let mut vulnerable = facts(0);
    vulnerable.advisory = AdvisoryEvidence::Affected {
        source: "fixture".into(),
        advisory: "fixture-only".into(),
        fixed_version: Some("2".into()),
    };
    let result = recommend_installation(&vulnerable);
    assert!(result.requires_exception);
    assert_eq!(result.permissions, PermissionProfile::Restricted);
    assert!(result.reasons.iter().any(|r| r.contains("2")));
}
#[test]
fn unknown_stale_and_no_match_are_distinct() {
    let mut input = facts(0);
    let unknown = recommend_installation(&input).warnings;
    input.advisory = AdvisoryEvidence::Stale;
    let stale = recommend_installation(&input).warnings;
    input.advisory = AdvisoryEvidence::NoMatch;
    let no_match = recommend_installation(&input).warnings;
    assert_ne!(unknown, stale);
    assert_ne!(stale, no_match);
}
#[test]
fn publication_reuses_generation_and_retains_old_objects() {
    let root = tempfile::tempdir().unwrap();
    let objects = tempfile::tempdir().unwrap();
    std::fs::write(objects.path().join("payload"), b"first").unwrap();
    let env = descriptor(objects.path());
    let first = references::publish_at(root.path(), &env).unwrap();
    references::publish_at(root.path(), &env).unwrap();
    assert!(references::references_object_at(root.path(), &env.objects[0].hash).unwrap());
    assert_eq!(load_descriptor(&first).unwrap().application, "fixture");
    assert_eq!(
        std::fs::read_dir(root.path().join("fixture"))
            .unwrap()
            .count(),
        2
    );
    std::fs::write(objects.path().join("payload"), b"second").unwrap();
    let updated = descriptor(objects.path());
    references::publish_at(root.path(), &updated).unwrap();
    assert!(references::references_object_at(root.path(), &env.objects[0].hash).unwrap());
    assert!(references::references_object_at(root.path(), &updated.objects[0].hash).unwrap());
}
#[test]
fn mutation_prevents_launch_revalidation() {
    let root = tempfile::tempdir().unwrap();
    std::fs::write(root.path().join("payload"), b"first").unwrap();
    let env = descriptor(root.path());
    launch::revalidate(&env).unwrap();
    std::fs::write(root.path().join("payload"), b"changed").unwrap();
    assert!(launch::revalidate(&env).is_err());
}
#[test]
fn changed_host_provider_requires_replanning() {
    let root = tempfile::tempdir().unwrap();
    let lib = root.path().join("libfixture.so");
    std::fs::write(&lib, b"first").unwrap();
    let mut env = descriptor(root.path());
    env.providers.push(Provider {
        soname: "libfixture.so".into(),
        path: lib.clone(),
        digest: crate::util::hash::hash_bytes(b"first"),
        host: true,
    });
    launch::revalidate(&env).unwrap();
    std::fs::write(&lib, b"changed").unwrap();
    assert!(launch::revalidate(&env).is_err());
}
#[test]
fn empty_payload_is_a_valid_direct_environment_with_dynamic_warning() {
    let root = tempfile::tempdir().unwrap();
    let env = resolve::resolve_environment("fixture", vec![object(root.path())]).unwrap();
    assert_eq!(env.mode, RuntimeMode::Direct);
    assert!(!env.warnings.is_empty());
}
#[test]
fn descriptor_cannot_be_group_writable_or_symlinked() {
    use std::os::unix::fs::PermissionsExt;
    let root = tempfile::tempdir().unwrap();
    let file = root.path().join("env.json");
    std::fs::write(&file, serde_json::to_vec(&descriptor(root.path())).unwrap()).unwrap();
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o666)).unwrap();
    assert!(load_descriptor(&file).is_err());
    let link = root.path().join("link.json");
    std::os::unix::fs::symlink(&file, &link).unwrap();
    assert!(load_descriptor(&link).is_err());
}

#[test]
fn direct_launch_preserves_arguments_and_session_without_root() {
    const CHILD: &str = "SPM_ENVIRONMENT_LAUNCH_FIXTURE";
    if std::env::var_os(CHILD).is_none() {
        let root = tempfile::tempdir().unwrap();
        let result = std::process::Command::new(std::env::current_exe().unwrap()).args(["--exact", "package::environment::tests::direct_launch_preserves_arguments_and_session_without_root", "--nocapture"]).env(CHILD, "1").env("SPM_ROOT", root.path()).output().unwrap();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        return;
    }
    if unsafe { libc::geteuid() } == 0 {
        assert!(launch::launch_environment(&descriptor(Path::new("/tmp")), &[]).is_err());
        return;
    }
    let payload = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(payload.path().join("usr/bin")).unwrap();
    let script = payload.path().join("usr/bin/fixture");
    std::fs::write(&script, b"#!/bin/sh\n[ \"$1\" = 'space value' ] && [ \"$2\" = '--literal' ] && [ -n \"$SPM_ENVIRONMENT_LAUNCH_FIXTURE\" ]\n").unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
    let env = resolve::resolve_environment("fixture", vec![object(payload.path())]).unwrap();
    references::publish_environment(&env).unwrap();
    assert!(launch::launch_environment(
        &env,
        &[
            "/usr/bin/fixture".into(),
            "space value".into(),
            "--literal".into()
        ]
    )
    .unwrap()
    .success());
}

#[test]
fn upgrade_preserves_restricted_policy_and_resource_limits() {
    let root = tempfile::tempdir().unwrap();
    let mut previous = descriptor(root.path());
    previous.permissions = PermissionProfile::Restricted;
    previous.limits = Some(ResourceLimits {
        memory_bytes: 1024,
        cpu_quota: 50000,
        cpu_period: 100000,
        tasks: 10,
    });
    let mut updated = descriptor(root.path());
    install::preserve_policy(&previous, &mut updated);
    assert_eq!(updated.permissions, PermissionProfile::Restricted);
    assert_eq!(updated.limits, previous.limits);
    previous.permissions = PermissionProfile::Strict;
    install::preserve_policy(&previous, &mut updated);
    assert_eq!(updated.permissions, PermissionProfile::Strict);
}

#[test]
fn real_elf_closure_records_interpreter_and_symbols() {
    let root = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(root.path().join("usr/bin")).unwrap();
    std::fs::copy("/bin/echo", root.path().join("usr/bin/fixture")).unwrap();
    let metadata =
        crate::integration::elf::inspect_elf(&root.path().join("usr/bin/fixture")).unwrap();
    assert!(metadata.interpreter.is_some());
    assert!(!metadata.required_symbols.is_empty());
    let env = resolve::resolve_environment("fixture", vec![object(root.path())]).unwrap();
    let interpreter = Path::new(metadata.interpreter.as_ref().unwrap())
        .canonicalize()
        .unwrap();
    assert!(env
        .providers
        .iter()
        .any(|provider| provider.path == interpreter && provider.host));
}

#[test]
fn version_namespace_without_required_symbol_is_incompatible() {
    let consumer = crate::integration::elf::inspect_elf(Path::new("/bin/echo")).unwrap();
    let (soname, required) = consumer.required_symbols_by_library.iter().next().unwrap();
    let provider_path = crate::package::verify::HOST_LIBRARY_DIRS
        .iter()
        .map(|directory| Path::new(directory).join(soname))
        .find(|path| path.is_file())
        .unwrap();
    let mut provider = crate::integration::elf::inspect_elf(&provider_path).unwrap();
    crate::integration::elf::validate_compatibility(&consumer, soname, &provider).unwrap();
    provider.exported_symbols.remove(required.first().unwrap());
    assert!(crate::integration::elf::validate_compatibility(&consumer, soname, &provider).is_err());
}

#[test]
#[ignore = "requires a native C toolchain and host libz; uses temporary fixture files only"]
fn unversioned_symbol_falls_back_to_private_library() {
    let root = tempfile::tempdir().unwrap();
    std::fs::write(
        root.path().join("library.c"),
        "int fixture_new_api(void) { return 7; }\n",
    )
    .unwrap();
    std::fs::write(root.path().join("application.c"), "extern int fixture_new_api(void); int main(void) { return fixture_new_api() == 7 ? 0 : 1; }\n").unwrap();
    let compiler = |args: &[&str]| {
        assert!(std::process::Command::new("cc")
            .current_dir(root.path())
            .args(args)
            .status()
            .unwrap()
            .success());
    };
    compiler(&[
        "-shared",
        "-fPIC",
        "-Wl,-soname,libz.so.1",
        "-o",
        "libz.so.1",
        "library.c",
    ]);
    compiler(&["-o", "fixture", "application.c", "-L.", "-l:libz.so.1"]);
    compiler(&["-o", "fixture-two", "application.c", "-L.", "-l:libz.so.1"]);
    std::fs::write(
        root.path().join("unrelated.c"),
        "int fixture_new_api(void) { return 7; } int main(void) { return 0; }\n",
    )
    .unwrap();
    compiler(&["-Wl,--export-dynamic", "-o", "unrelated", "unrelated.c"]);
    assert!(
        crate::integration::elf::inspect_elf(&root.path().join("unrelated"))
            .unwrap()
            .exported_symbols
            .contains("fixture_new_api")
    );
    let consumer = crate::integration::elf::inspect_elf(&root.path().join("fixture")).unwrap();
    let host = crate::package::verify::HOST_LIBRARY_DIRS
        .iter()
        .map(|directory| Path::new(directory).join("libz.so.1"))
        .find(|path| path.is_file())
        .expect("fixture requires host libz");
    let metadata = crate::integration::elf::inspect_elf(&host).unwrap();
    assert!(
        crate::integration::elf::validate_compatibility(&consumer, "libz.so.1", &metadata).is_ok()
    );
    assert!(!metadata.exported_symbols.contains("fixture_new_api"));
    let env = resolve::resolve_environment("fixture", vec![object(root.path())]).unwrap();
    assert!(env
        .providers
        .iter()
        .any(|provider| provider.soname == "libz.so.1" && !provider.host));
}

#[test]
fn explicit_resource_limits_are_independent_and_checked() {
    let limits = parse_resource_limits("1024,200,256").unwrap();
    assert_eq!(limits.memory_bytes, 1073741824);
    assert_eq!(limits.cpu_quota, 200000);
    assert_eq!(limits.tasks, 256);
    for invalid in [
        "0,50,10",
        "1024,50",
        "1024,invalid,10",
        "18446744073709551615,50,10",
        "1,9999999999999999,10",
    ] {
        assert!(parse_resource_limits(invalid).is_err());
    }
}

#[test]
fn repointed_interpreter_is_detected_even_when_old_target_survives() {
    let temporary = tempfile::Builder::new()
        .prefix("se-")
        .tempdir_in("/tmp")
        .unwrap();
    let payload = temporary.path().join("p");
    std::fs::create_dir(&payload).unwrap();
    let original = crate::integration::elf::inspect_elf(Path::new("/bin/echo"))
        .unwrap()
        .interpreter
        .unwrap();
    let alias = temporary
        .path()
        .join("l".repeat(original.len() - temporary.path().to_str().unwrap().len() - 1));
    let requested = alias.to_str().unwrap();
    assert!(requested.len() <= original.len());
    let mut binary = std::fs::read("/bin/echo").unwrap();
    let offset = binary
        .windows(original.len())
        .position(|bytes| bytes == original.as_bytes())
        .unwrap();
    binary[offset..offset + original.len()].fill(0);
    binary[offset..offset + requested.len()].copy_from_slice(requested.as_bytes());
    let executable = payload.join("fixture");
    std::fs::write(&executable, binary).unwrap();
    let old = temporary.path().join("old");
    let new = temporary.path().join("new");
    std::fs::write(&old, b"old loader fixture").unwrap();
    std::fs::write(&new, b"new loader fixture").unwrap();
    std::os::unix::fs::symlink(&old, &alias).unwrap();
    let mut env = descriptor(&payload);
    env.interpreters.push(InterpreterBinding {
        executable,
        requested: alias.clone(),
        canonical: old.clone(),
        digest: crate::util::hash::hash_bytes(b"old loader fixture"),
    });
    launch::revalidate(&env).unwrap();
    std::fs::remove_file(&alias).unwrap();
    std::os::unix::fs::symlink(&new, &alias).unwrap();
    assert!(old.exists());
    assert!(launch::revalidate(&env).is_err());
}

#[test]
fn environment_adapts_only_linker_cache_recipes_and_rejects_hidden_host_actions() {
    let scripts = crate::package::scripts::Scripts {
        postinst: Some("#!/bin/sh\nset -e\n/sbin/ldconfig\n".into()),
        ..Default::default()
    };
    assert!(crate::package::compatibility::preflight_environment("fixture", &scripts).unwrap());
    let scripts = crate::package::scripts::Scripts {
        postinst: Some("if [ \"$1\" = remove ]; then groupadd --system hidden; fi".into()),
        ..Default::default()
    };
    assert!(crate::package::compatibility::preflight_environment("fixture", &scripts).is_err());
}

#[test]
fn repository_selection_uses_configuration_priority_and_never_cross_channel_versions() {
    use crate::{
        index::SonameProvider,
        types::{RepoConfig, RepoSource},
    };
    let provider = |repo: &str, source: RepoSource, version: &str, priority| SonameProvider {
        repo: repo.into(),
        source,
        pkg: "example".into(),
        version: version.into(),
        priority,
    };
    let providers = vec![
        provider("debian", RepoSource::Deb, "1.0-2", 100),
        provider("debian", RepoSource::Deb, "1.0-10", 100),
        provider("fedora", RepoSource::Rpm, "99.0", 1),
        provider("disabled-custom", RepoSource::Rpm, "999.0", 0),
    ];
    let config = |source, priority| {
        serde_json::from_value::<RepoConfig>(
            serde_json::json!({"source": source, "priority": priority}),
        )
        .unwrap()
    };
    let mut repositories = vec![
        ("debian".into(), config("deb", 10)),
        ("fedora".into(), config("rpm", 100)),
    ];
    let selected =
        super::install::select_provider(&providers, "example", None, &repositories).unwrap();
    assert_eq!(selected.repo, "debian");
    assert_eq!(selected.version, "1.0-10");
    assert_eq!(
        super::install::select_provider(&providers, "example", Some("fedora"), &repositories)
            .unwrap()
            .repo,
        "fedora"
    );
    repositories[1].1.priority = Some(1);
    assert_eq!(
        super::install::select_provider(&providers, "example", None, &repositories)
            .unwrap()
            .repo,
        "fedora"
    );
    assert_eq!(
        super::install::select_provider(&providers, "example", Some("debian"), &repositories)
            .unwrap()
            .repo,
        "debian"
    );
    assert!(super::install::select_provider(
        &providers,
        "example",
        Some("disabled-custom"),
        &repositories
    )
    .is_none());
}

#[test]
fn activation_rechecks_stale_plan_channel_format_and_version() {
    use crate::types::*;
    let root = tempfile::tempdir().unwrap();
    let current = InstalledPackage {
        name: "fixture".into(),
        version: "2".into(),
        format: PackageFormat::Deb,
        install_type: InstallType::Sandbox,
        manifest: None,
        install_date: String::new(),
        source_repo: Some("saved".into()),
        store_hash: None,
        origin: InstallOrigin::Spm,
    };
    let mut proposed = object(root.path());
    proposed.format = PackageFormat::Deb;
    proposed.repository = "saved".into();
    proposed.version = "1".into();
    assert!(super::install::validate_activation_transition(&current, &proposed, None).is_err());
    assert!(
        super::install::validate_activation_transition(&current, &proposed, Some("saved")).is_ok()
    );
    proposed.version = "3".into();
    proposed.repository = "other".into();
    assert!(super::install::validate_activation_transition(&current, &proposed, None).is_err());
    assert!(
        super::install::validate_activation_transition(&current, &proposed, Some("other")).is_ok()
    );
    proposed.format = PackageFormat::Rpm;
    assert!(super::install::validate_activation_transition(&current, &proposed, None).is_err());
    assert!(
        super::install::validate_activation_transition(&current, &proposed, Some("saved")).is_err()
    );
}

#[test]
fn cli_exec_keeps_the_invoking_parent_without_a_waiting_spm_process() {
    const CHILD: &str = "SPM_EXEC_PARENT_FIXTURE";
    if std::env::var_os(CHILD).is_none() {
        let root = tempfile::tempdir().unwrap();
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "package::environment::tests::cli_exec_keeps_the_invoking_parent_without_a_waiting_spm_process", "--nocapture"])
            .env(CHILD, std::process::id().to_string()).env("SPM_ROOT", root.path()).status().unwrap();
        assert!(status.success());
        return;
    }
    if unsafe { libc::geteuid() } == 0 { return; }
    let payload = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(payload.path().join("usr/bin")).unwrap();
    let command = payload.path().join("usr/bin/fixture");
    std::fs::write(&command, b"#!/bin/sh\n[ \"$PPID\" = \"$SPM_EXEC_PARENT_FIXTURE\" ]\n").unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(command, std::fs::Permissions::from_mode(0o755)).unwrap();
    let descriptor = resolve::resolve_environment("fixture", vec![object(payload.path())]).unwrap();
    references::publish_environment(&descriptor).unwrap();
    let app = scope::ScopedApplication::new(scope::InstallScope::System, "fixture").unwrap();
    launch::exec_scoped_environment(&app, &descriptor, &["fixture".into()]).unwrap();
    panic!("successful exec must replace the launcher");
}
