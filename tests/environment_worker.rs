// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 astech team
use std::{path::Path, process::Command};

#[test]
#[ignore = "requires ordinary-user Linux namespaces and Landlock; writes disposable fixture files only"]
fn restricted_application_worker_enforces_runtime_policy() {
    assert_ne!(
        unsafe { libc::geteuid() },
        0,
        "Run this fixture as an ordinary user"
    );
    let parent = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join(".superpowers/sdd/2026-12-04-application-environments");
    std::fs::create_dir_all(&parent).unwrap();
    let fixture = tempfile::Builder::new()
        .prefix("worker-fixture-")
        .tempdir_in(&parent)
        .unwrap();
    let secret = fixture.path().join("secret");
    std::fs::write(&secret, b"private fixture").unwrap();
    assert_eq!(std::fs::read(&secret).unwrap(), b"private fixture");
    let worker = env!("CARGO_BIN_EXE_spm-sandbox-worker");
    let protocol = Command::new(worker)
        .arg("--protocol-version")
        .output()
        .unwrap();
    assert!(protocol.status.success());
    assert_eq!(protocol.stdout, b"spm-sandbox-worker environment-v2\n");
    let readable: Vec<_> = [
        "/usr", "/lib", "/lib64", "/bin", "/sbin", "/etc", "/proc", "/dev",
    ]
    .into_iter()
    .filter(|path| Path::new(path).exists())
    .collect();
    let builder = serde_json::json!({
        "level": "Strict", "mounts": [], "env": {}, "limits": null,
        "application_environment": true,
        "read_paths": readable
    });
    let run = |command: &str, arguments: Vec<String>| {
        Command::new(worker)
            .arg(
                serde_json::json!({"builder": builder, "command": command, "args": arguments})
                    .to_string(),
            )
            .output()
            .unwrap()
    };
    let start = run("/bin/true", Vec::new());
    assert!(
        start.status.success(),
        "{}",
        String::from_utf8_lossy(&start.stderr)
    );
    let denied = run("/bin/cat", vec![secret.to_string_lossy().into_owned()]);
    assert!(!denied.status.success());
    assert!(denied.stdout.is_empty());
    assert!(String::from_utf8_lossy(&denied.stderr).contains("Permission denied"));
    let temporary = format!("/tmp/spm-worker-fixture-{}", std::process::id());
    assert!(!Path::new(&temporary).exists());
    let write = run(
        "/bin/sh",
        vec![
            "-c".into(),
            format!("printf fixture > {temporary} && test -f {temporary}"),
        ],
    );
    assert!(
        write.status.success(),
        "status={} stderr={}",
        write.status,
        String::from_utf8_lossy(&write.stderr)
    );
    assert!(
        !Path::new(&temporary).exists(),
        "private temp leaked into the host view"
    );
    let hostname = run("/bin/uname", vec!["-n".into()]);
    assert!(hostname.status.success());
    assert_eq!(hostname.stdout, b"sandbox\n");
    let routes = run("/bin/cat", vec!["/proc/net/route".into()]);
    assert!(routes.status.success());
    assert!(String::from_utf8_lossy(&routes.stdout).lines().count() <= 1);
}

#[test]
#[ignore = "requires ordinary-user Linux namespaces; executes only temporary managed-root fixtures"]
fn managed_root_resolves_absolute_cross_object_links_and_blocks_host_writes() {
    use spm::package::environment::{PackageObject, PermissionProfile};
    assert_ne!(unsafe { libc::geteuid() }, 0);
    let temporary = tempfile::tempdir().unwrap();
    let application = temporary.path().join("application");
    let dependency = temporary.path().join("dependency");
    std::fs::create_dir_all(application.join("usr/bin")).unwrap();
    std::fs::create_dir_all(application.join("usr/lib/python3.11")).unwrap();
    std::fs::create_dir_all(dependency.join("etc/python3.11")).unwrap();
    std::fs::copy("/bin/sh", application.join("usr/bin/fixture")).unwrap();
    std::fs::write(dependency.join("etc/python3.11/sitecustomize.py"), b"managed-value\n").unwrap();
    std::os::unix::fs::symlink("/etc/python3.11/sitecustomize.py", application.join("usr/lib/python3.11/sitecustomize.py")).unwrap();
    let sentinel = temporary.path().join("host-sentinel");
    std::fs::write(&sentinel, b"unchanged").unwrap();
    let objects = [("fixture", &application), ("dependency", &dependency)].into_iter().map(|(name, root)| PackageObject {
        name: name.into(), version: "1".into(), repository: "fixture".into(),
        architecture: std::env::consts::ARCH.into(), format: spm::types::PackageFormat::Sam,
        root: root.clone(), hash: spm::util::hash::hash_dir(root).unwrap(),
    }).collect();
    let mut descriptor = spm::package::environment::resolve::resolve_environment("fixture", objects).unwrap();
    descriptor.runtime.managed_root = true;
    descriptor.permissions = PermissionProfile::Restricted;
    let builder = serde_json::json!({"level":"Strict", "mounts":[], "env":{"LD_LIBRARY_PATH":"/spm-libraries"}, "limits":null,
        "application_environment":true, "read_paths":["/"], "virtual_environment":descriptor});
    let script = format!("set -e; IFS= read -r value < /usr/lib/python3.11/sitecustomize.py; test \"$value\" = managed-value; test ! -e '{}'; if printf bad > /etc/python3.11/sitecustomize.py; then exit 9; fi; printf private > /tmp/managed-only; printf passed", sentinel.display());
    let output = Command::new(env!("CARGO_BIN_EXE_spm-sandbox-worker"))
        .arg(serde_json::json!({"builder":builder,"command":"/usr/bin/fixture","args":["-c",script]}).to_string()).output().unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    assert_eq!(output.stdout, b"passed");
    assert_eq!(std::fs::read(sentinel).unwrap(), b"unchanged");
    assert_eq!(std::fs::read(dependency.join("etc/python3.11/sitecustomize.py")).unwrap(), b"managed-value\n");
}
