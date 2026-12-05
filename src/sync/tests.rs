use super::*;

fn executable(path: &Path) {
    std::fs::write(
        path,
        format!(
            "#!/bin/sh\nprintf executed > '{}'\n",
            path.parent().unwrap().join("execution-marker").display()
        ),
    )
    .unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
}

#[test]
fn discovery_merges_launch_targets_without_executing_or_inventing_versions() {
    let root = tempfile::tempdir().unwrap();
    let binary = root.path().join("test app");
    executable(&binary);
    let link = root.path().join("alias");
    std::os::unix::fs::symlink(&binary, &link).unwrap();
    for name in ["one.desktop", "two.desktop"] {
        std::fs::write(
            root.path().join(name),
            format!(
                "[Desktop Entry]\nType=Application\nName=Example\nExec=\"{}\" %U\nVersion=1.5\n",
                binary.display()
            ),
        )
        .unwrap();
    }
    let scanned = scan(&[root.path().into()], &[]);
    assert!(scanned.warnings.is_empty());
    assert_eq!(scanned.applications.len(), 1);
    assert!(!root.path().join("execution-marker").exists());
    let application = scanned.applications.values().next().unwrap();
    assert_eq!(application.name, "Example");
    assert_eq!(
        application.version, None,
        "Desktop specification Version is not an application version"
    );
    assert_eq!(application.evidence.len(), 4);
    assert_eq!(application.kind, "desktop-application");
}

#[test]
fn discovery_does_not_follow_directory_symlinks_or_adopt_managed_launchers() {
    let root = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    executable(&outside.path().join("outside"));
    std::os::unix::fs::symlink(outside.path(), root.path().join("linked-directory")).unwrap();
    std::fs::write(root.path().join("managed.desktop"), "[Desktop Entry]\nType=Application\nName=Managed\nExec=spm sandbox run managed\nX-SPM-Environment=managed\n").unwrap();
    let scanned = scan(&[root.path().into()], &[]);
    assert!(scanned.applications.is_empty());
}

#[test]
fn observation_pruning_never_mutates_application_files_or_package_database() {
    let root = tempfile::tempdir().unwrap();
    let inventory = tempfile::tempdir().unwrap();
    let binary = root.path().join("example");
    executable(&binary);
    let mut connection = open_inventory(&inventory.path().join("applications.sqlite")).unwrap();
    let scanned = scan(&[root.path().into()], &[]);
    save(&mut connection, &scanned, false).unwrap();
    assert_eq!(save(&mut connection, &Scan::default(), true).unwrap(), 0);
    assert!(binary.exists());
    std::fs::remove_file(&binary).unwrap();
    let mut incomplete = Scan::default();
    incomplete.warnings.push("unreadable root".into());
    assert_eq!(save(&mut connection, &incomplete, true).unwrap(), 0);
    assert_eq!(save(&mut connection, &Scan::default(), true).unwrap(), 1);
    let tables: Vec<String> = connection
        .prepare("SELECT name FROM sqlite_master WHERE type='table'")
        .unwrap()
        .query_map([], |row| row.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(tables, vec!["observations"]);
}

#[test]
fn wrappers_and_distinct_arguments_are_not_guessed_as_one_application() {
    let root = tempfile::tempdir().unwrap();
    let binary = root.path().join("app");
    executable(&binary);
    for (name, exec) in [
        ("one", format!("{} --one", binary.display())),
        ("two", format!("{} --two", binary.display())),
        ("wrapper", "env TEST=1 app".into()),
    ] {
        std::fs::write(
            root.path().join(format!("{name}.desktop")),
            format!("[Desktop Entry]\nType=Application\nName={name}\nExec={exec}\n"),
        )
        .unwrap();
    }
    let scanned = scan(&[root.path().into()], &[root.path().into()]);
    assert_eq!(scanned.applications.len(), 4);
    assert!(scanned
        .applications
        .values()
        .any(|application| application.name == "wrapper" && application.executable.is_none()));
}

#[test]
fn inventory_rejects_symlinks() {
    let root = tempfile::tempdir().unwrap();
    let real = root.path().join("real");
    std::fs::write(&real, b"").unwrap();
    let link = root.path().join("inventory");
    std::os::unix::fs::symlink(real, &link).unwrap();
    assert!(open_inventory(&link).is_err());
}

#[test]
fn oversized_metadata_is_reported_and_terminal_controls_are_escaped() {
    let root = tempfile::tempdir().unwrap();
    std::fs::write(root.path().join("large.desktop"), vec![b'x'; 65 * 1024]).unwrap();
    let scanned = scan(&[root.path().into()], &[]);
    assert!(!scanned.warnings.is_empty());
    assert_eq!(
        terminal_safe("name\u{1b}]52;payload\n"),
        "name\\u{1b}]52;payload\\n"
    );
}

#[test]
fn scope_fences_file_symlinks_and_absolute_launcher_targets() {
    let root = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let private_binary = outside.path().join("private-app");
    executable(&private_binary);
    let private_desktop = outside.path().join("private.desktop");
    std::fs::write(
        &private_desktop,
        format!(
            "[Desktop Entry]\nType=Application\nName=Private metadata\nExec={}\n",
            private_binary.display()
        ),
    )
    .unwrap();
    std::os::unix::fs::symlink(&private_desktop, root.path().join("linked.desktop")).unwrap();
    std::fs::write(
        root.path().join("local.desktop"),
        format!(
            "[Desktop Entry]\nType=Application\nName=Local launcher\nExec={}\n",
            private_binary.display()
        ),
    )
    .unwrap();
    let scanned = scan(&[root.path().into()], &[]);
    assert_eq!(scanned.applications.len(), 1);
    assert!(scanned.applications.values().all(
        |application| application.name == "Local launcher" && application.executable.is_none()
    ));
    assert!(!scanned.warnings.is_empty());
    let explicit = scan(&[root.path().into(), outside.path().into()], &[]);
    assert!(explicit
        .applications
        .values()
        .any(
            |application| application.executable.as_ref() == Some(&private_binary)
                && application.evidence.contains(&private_desktop)
        ));
}
