// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 astech team
//! Run explicitly in a disposable SPM_ROOT under a delegated root test service.
use spm::package::{
    candidate::PackageCandidate,
    compatibility::requests::{self, RecipePackage},
    environment::PackageObject,
    scripts::Scripts,
};
use spm::types::PackageFormat;
use std::{
    fs,
    path::Path,
    time::{Duration, Instant},
};

fn fixture(base: &Path, name: &str, preinst: &str, postinst: &str) -> RecipePackage {
    let payload = base.join(name);
    let data = payload.join("usr/share").join(name);
    fs::create_dir_all(&data).unwrap();
    fs::write(data.join("helper"), "VALUE=private-ok\n").unwrap();
    fs::write(data.join("data"), "payload\n").unwrap();
    RecipePackage {
        object: PackageObject {
            format: PackageFormat::Deb,
            name: name.into(),
            version: "1".into(),
            repository: "fixture".into(),
            architecture: "all".into(),
            hash: spm::util::hash::hash_dir(&payload).unwrap(),
            root: payload,
        },
        candidate: PackageCandidate {
            repository: "fixture".into(),
            name: name.into(),
            version: "1".into(),
            architecture: "all".into(),
            format: PackageFormat::Deb,
            path: format!("pool/{name}.deb"),
            digest: spm::util::hash::sha256_hex(b"synthetic private worker fixture"),
            digest_algorithm: "sha256".into(),
            size: 1,
            bases: vec!["https://fixture.invalid".into()],
        },
        scripts: Scripts {
            preinst: Some(preinst.into()),
            postinst: Some(postinst.into()),
            ..Default::default()
        },
    }
}
fn pending(name: &str, graph: &[RecipePackage]) -> String {
    let message = requests::prepare(name, graph, "disposable-fixture-plan")
        .unwrap_err()
        .to_string();
    message
        .split(|c: char| !c.is_ascii_hexdigit())
        .find(|word| word.len() == 64)
        .unwrap_or_else(|| panic!("No request ID in {message}"))
        .into()
}

#[test]
#[ignore = "Requires an explicitly delegated root service and root-owned adjacent spm-script-worker"]
fn private_shell_lifecycle_isolation_replay_cancellation_and_many_phases() {
    assert_eq!(
        unsafe { libc::geteuid() },
        0,
        "Run only through the explicit privileged fixture launcher"
    );
    assert_eq!(std::env::var("SPM_SCRIPT_TEST_ALLOWED").as_deref(), Ok("1"));
    let temp = tempfile::tempdir().unwrap();
    let state = temp.path().join("state");
    fs::create_dir(&state).unwrap();
    std::env::set_var("SPM_ROOT", &state);
    let sentinel = temp.path().join("host-sentinel");
    fs::write(&sentinel, "host-original").unwrap();
    let preinst = "#!/bin/sh\nset -e\ntest \"$1\" = install\ntest ! -e /usr/share/fixture/data\n";
    let postinst=format!("#!/bin/sh\nset -e\n. /usr/share/fixture/helper\ntest \"$VALUE\" = private-ok\ntest \"$1\" = configure\ntest \"$DPKG_MAINTSCRIPT_PACKAGE\" = fixture\ntest \"$DPKG_MAINTSCRIPT_NAME\" = postinst\ntest ! -e '{}'\nmkdir -p '{}'\nprintf private > '{}'\nprintf '%s' \"$VALUE\" > /usr/share/fixture/result\n",sentinel.display(),sentinel.parent().unwrap().display(),sentinel.display());
    let postinst = format!("{postinst}cat /proc/self/uid_map > /usr/share/fixture/uid-map\numask 077\nprintf secret > /usr/share/fixture/secret\n");
    let graph = vec![fixture(temp.path(), "fixture", preinst, &postinst)];
    let id = pending("fixture", &graph);
    assert!(
        spm::package::environment::references::references_object(&graph[0].object.hash).unwrap()
    );
    assert_eq!(fs::read_to_string(&sentinel).unwrap(), "host-original");
    assert!(requests::authorize(&id, "yes").is_err());
    assert!(requests::inspect(&id).unwrap().1.is_none());
    requests::authorize(&id, &id).unwrap();
    let (_, attempt) = requests::inspect(&id).unwrap();
    assert_eq!(attempt.unwrap().state, "completed");
    let ready = requests::prepare("fixture", &graph, "disposable-fixture-plan").unwrap();
    assert_eq!(
        fs::read_to_string(ready[0].root.join("usr/share/fixture/result")).unwrap(),
        "private-ok"
    );
    assert_eq!(
        fs::read_to_string(ready[0].root.join("usr/share/fixture/uid-map"))
            .unwrap()
            .split_whitespace()
            .collect::<Vec<_>>(),
        ["0", "65534", "1"]
    );
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(
        fs::metadata(ready[0].root.join("usr/share/fixture/secret"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    assert!(spm::package::environment::references::references_object(&ready[0].hash).unwrap());
    assert_eq!(fs::read_to_string(&sentinel).unwrap(), "host-original");
    assert!(requests::authorize(&id, &id).is_err());

    // Script-controlled reserved paths must not reach host targets. The only
    // target in this negative fixture is our temporary sentinel directory.
    let host_devices = temp.path().join("host-devices");
    fs::create_dir(&host_devices).unwrap();
    fs::write(host_devices.join("null"), b"host-original").unwrap();
    let attack = format!(
        "#!/bin/sh\nset -e\nmv /dev /dev-private\nln -s '{}' /dev\n",
        host_devices.display()
    );
    let graph_attack = vec![fixture(
        temp.path(),
        "reserved-path",
        &attack,
        "#!/bin/sh\n:",
    )];
    let attack_id = pending("reserved-path", &graph_attack);
    assert!(requests::authorize(&attack_id, &attack_id).is_err());
    assert_eq!(
        fs::read(host_devices.join("null")).unwrap(),
        b"host-original"
    );

    // More than 32 phases verifies restoration of pid_for_children: successive
    // phases must not accidentally accumulate nested PID namespaces.
    let graph: Vec<_> = (0..20)
        .map(|i| {
            fixture(
                temp.path(),
                &format!("many-{i}"),
                "#!/bin/sh\nset -e\n:",
                "#!/bin/sh\nset -e\n:",
            )
        })
        .collect();
    let many = pending("many-0", &graph);
    requests::authorize(&many, &many).unwrap();

    let bad = vec![fixture(
        temp.path(),
        "unsafe-output",
        "#!/bin/sh\n:",
        "#!/bin/sh\nchmod u+s /usr/share/unsafe-output/data",
    )];
    let bad_id = pending("unsafe-output", &bad);
    assert!(requests::authorize(&bad_id, &bad_id).is_err());
    assert_eq!(
        requests::inspect(&bad_id).unwrap().1.unwrap().state,
        "failed"
    );
    assert!(requests::authorize(&bad_id, &bad_id).is_err());
    let renewed = requests::renew(&bad_id).unwrap();
    assert_ne!(renewed, bad_id);
    assert!(requests::inspect(&renewed).unwrap().1.is_none());

    let graph = vec![fixture(
        temp.path(),
        "cancel-fixture",
        "#!/bin/sh\n:",
        "#!/bin/sh\nset -e\nprintf running > /usr/share/cancel-fixture/running\nsleep 30\n",
    )];
    let cancel_id = pending("cancel-fixture", &graph);
    let thread_id = cancel_id.clone();
    let running = std::thread::spawn(move || requests::authorize(&thread_id, &thread_id));
    let directory = spm::config::paths::db_base()
        .join("script-requests")
        .join(&cancel_id);
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        if let Ok(bytes) = fs::read(directory.join("worker.json")) {
            let worker: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            if let Some(pid) = worker["pid"].as_u64() {
                let visible =
                    std::path::PathBuf::from(format!("/proc/{pid}/root{}", directory.display()))
                        .join("runtime/usr/share/cancel-fixture/running");
                if visible.exists() {
                    break;
                }
            }
        }
        if running.is_finished() {
            panic!(
                "Worker finished before cancellation: {:?}",
                running.join().unwrap()
            );
        }
        assert!(
            Instant::now() < deadline,
            "Worker did not enter the long-running phase"
        );
        std::thread::sleep(Duration::from_millis(25));
    }
    requests::cancel(&cancel_id).unwrap();
    assert!(running.join().unwrap().is_err());
    assert_eq!(
        requests::inspect(&cancel_id).unwrap().1.unwrap().state,
        "failed"
    );
    assert_eq!(fs::read_to_string(&sentinel).unwrap(), "host-original");
    spm::db::with_read_lock(|conn| {
        let count: i64 = conn.query_row("SELECT COUNT(*) FROM installed_packages", [], |row| {
            row.get(0)
        })?;
        assert_eq!(count, 0);
        Ok(())
    })
    .unwrap();
}
