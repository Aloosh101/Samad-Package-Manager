// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 astech team
// Run: cargo test --test independence -- --ignored --nocapture
use std::{fs, io::{Read, Write}, path::Path, process::Command, sync::{Arc, atomic::{AtomicBool, Ordering}}};
use sequoia_openpgp as sq;
use sq::{cert::prelude::*, serialize::{SerializeInto, stream::{Message, Signer}}};
use spm::types::*;

fn write(path: impl AsRef<Path>, bytes: impl AsRef<[u8]>) {
    fs::create_dir_all(path.as_ref().parent().unwrap()).unwrap();
    fs::write(path, bytes).unwrap();
}
fn tar_file(name: &str, bytes: &[u8], mode: u32) -> Vec<u8> {
    let mut builder = tar::Builder::new(Vec::new());
    let mut header = tar::Header::new_gnu(); header.set_size(bytes.len() as u64); header.set_mode(mode); header.set_cksum();
    builder.append_data(&mut header, name, bytes).unwrap(); builder.into_inner().unwrap()
}
fn gzip(bytes: &[u8]) -> Vec<u8> {
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    encoder.write_all(bytes).unwrap(); encoder.finish().unwrap()
}
fn sign(cert: &sq::Cert, body: &[u8], clear: bool) -> Vec<u8> {
    let policy = sq::policy::StandardPolicy::new();
    let key = cert.keys().secret().with_policy(&policy, None).for_signing().next().unwrap().key().clone().into_keypair().unwrap();
    let mut output = Vec::new();
    let signer = Signer::new(Message::new(&mut output), key).unwrap();
    let mut signer = if clear { signer.cleartext().build().unwrap() } else { signer.detached().build().unwrap() };
    signer.write_all(body).unwrap(); signer.finalize().unwrap(); output
}
fn signed_rpm(cert: &sq::Cert, name: &str, version: &str, payload: &Path) -> Vec<u8> {
    let package = rpm::PackageBuilder::new(name, version, "MIT", "noarch", "fixture")
        .epoch(0).release("1").using_config(rpm::BuildConfig::default().compression(rpm::CompressionType::None))
        .with_file(payload, rpm::FileOptions::new(format!("/usr/bin/{name}")).mode(0o100755)).unwrap().build().unwrap();
    let header = package.header_bytes().unwrap(); let signature = sign(cert, &header, false);
    let mut original = Vec::new(); package.write(&mut original).unwrap();
    let mut store = spm::util::hash::sha256_hex(&header).into_bytes(); store.push(0); store.extend_from_slice(&signature);
    let mut sig = vec![0x8e, 0xad, 0xe8, 1, 0, 0, 0, 0];
    sig.extend_from_slice(&2u32.to_be_bytes()); sig.extend_from_slice(&(store.len() as u32).to_be_bytes());
    for (tag, kind, offset, count) in [(273u32, 6u32, 0u32, 1u32), (268u32, 7u32, 65u32, signature.len() as u32)] {
        for value in [tag, kind, offset, count] { sig.extend_from_slice(&value.to_be_bytes()); }
    }
    sig.extend_from_slice(&store); while sig.len() % 8 != 0 { sig.push(0); }
    let mut result = original[..96].to_vec(); result.extend_from_slice(&sig); result.extend_from_slice(&header); result.extend_from_slice(&package.payload); result
}
fn sam_index_signature(body: &[u8], key: &ed25519_dalek::SigningKey) -> PackageSignature {
    use ed25519_dalek::Signer;
    use base64::Engine;
    let mut payload = b"SPM-REPOSITORY-INDEX-v1\0".to_vec(); payload.extend_from_slice(body);
    let manifest = Manifest::default(); let json = serde_json::to_vec(&manifest).unwrap();
    let mut message = b"SPM-SAM-SIGNATURE-v1\0".to_vec(); message.extend_from_slice(&(json.len() as u64).to_le_bytes()); message.extend_from_slice(&json);
    message.extend_from_slice(spm::util::hash::sha256_hex(&payload).as_bytes());
    PackageSignature { algorithm: "ed25519-sam-v1".into(), key_id: spm::util::hash::sha256_hex(key.verifying_key().as_bytes()), value: base64::engine::general_purpose::STANDARD.encode(key.sign(&message).to_bytes()) }
}
fn fixtures(server: &Path, root: &Path, cert: &sq::Cert) {
    let key = ed25519_dalek::SigningKey::from_bytes(&[23;32]); let seed = server.join("signing.seed"); write(&seed, [23;32]);
    write(root.join("etc/spm/trusted-keys/fixture.gpg"), cert.to_vec().unwrap());
    write(root.join(format!("etc/spm/trusted-keys/{}.pub", spm::util::hash::sha256_hex(key.verifying_key().as_bytes()))), key.verifying_key().to_bytes());
    for version in ["1", "2"] {
        let base = server.join(version);
        for format in ["deb", "rpm", "sam"] {
            let name = format!("astech-fixture-{format}"); let payload = format!("#!/bin/sh\nprintf 'fixture-{version}\\n'\n");
            if format == "deb" {
                let control = format!("Package: {name}\nVersion: {version}\nArchitecture: all\nMaintainer: astech team\nDescription: fixture\n");
                let control = gzip(&tar_file("control", control.as_bytes(), 0o644)); let data = gzip(&tar_file(&format!("usr/bin/{name}"), payload.as_bytes(), 0o755));
                let mut archive = b"!<arch>\n".to_vec();
                for (member, bytes) in [("debian-binary", b"2.0\n".as_slice()), ("control.tar.gz", control.as_slice()), ("data.tar.gz", data.as_slice())] {
                    archive.extend_from_slice(format!("{member:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`\n", 0, 0, 0, "100644", bytes.len()).as_bytes()); archive.extend_from_slice(bytes); if bytes.len()%2==1 { archive.push(b'\n'); }
                }
                let filename = format!("pool/{name}-{version}.deb"); write(base.join("deb").join(&filename), &archive);
                let packages = gzip(format!("{control_text}Filename: {filename}\nSize: {}\nSHA256: {}\n\n", archive.len(), spm::util::hash::sha256_hex(&archive), control_text=String::from_utf8_lossy(&tar_control(&name, version))).as_bytes());
                let arch = if cfg!(target_arch="x86_64") { "amd64" } else { "arm64" };
                let relative = format!("main/binary-{arch}/Packages.gz"); write(base.join("deb/dists/stable").join(&relative), &packages);
                let release = format!("Codename: stable\nDate: {}\nSHA256:\n {} {} {relative}\n", chrono::Utc::now().to_rfc2822(), spm::util::hash::sha256_hex(&packages), packages.len());
                write(base.join("deb/dists/stable/InRelease"), sign(cert, release.as_bytes(), true));
            } else if format == "rpm" {
                let source = server.join("payload"); write(&source, &payload); let archive = signed_rpm(cert, &name, version, &source);
                let filename = format!("Packages/{name}-{version}.rpm"); write(base.join("rpm").join(&filename), &archive);
                let primary = gzip(format!(r#"<metadata><package type="rpm"><name>{name}</name><arch>noarch</arch><version epoch="0" ver="{version}" rel="1"/><checksum type="sha256">{}</checksum><size package="{}"/><location href="{filename}"/><format><provides><entry name="{name}"/></provides></format></package></metadata>"#, spm::util::hash::sha256_hex(&archive), archive.len()).as_bytes());
                write(base.join("rpm/repodata/primary.xml.gz"), &primary);
                let repomd = format!(r#"<repomd><data type="primary"><checksum type="sha256">{}</checksum><location href="repodata/primary.xml.gz"/></data></repomd>"#, spm::util::hash::sha256_hex(&primary));
                write(base.join("rpm/repodata/repomd.xml"), &repomd); write(base.join("rpm/repodata/repomd.xml.asc"), sign(cert, repomd.as_bytes(), false));
            } else {
                let payload_dir = server.join(format!("payload-{version}")); write(payload_dir.join(format!("usr/bin/{name}")), &payload);
                use std::os::unix::fs::PermissionsExt; fs::set_permissions(payload_dir.join(format!("usr/bin/{name}")), fs::Permissions::from_mode(0o755)).unwrap();
                let archive = base.join(format!("sam/{name}-{version}.sam")); fs::create_dir_all(archive.parent().unwrap()).unwrap();
                let manifest = Manifest { name: name.clone(), version: version.into(), architecture: "all".into(), ..Manifest::default() };
                spm::package::sam::create_sam(&manifest, payload_dir.to_str().unwrap(), None, archive.to_str().unwrap()).unwrap(); spm::package::sam::sign_archive(archive.to_str().unwrap(), seed.to_str().unwrap()).unwrap();
                let bytes = fs::read(&archive).unwrap();
                let index = RepoIndex { repo_name: "sam".into(), format_version:1, packages: vec![RepoIndexRecord { name, version:version.into(), architecture:"all".into(), description:"fixture".into(), dependencies:vec![], provides_soname:vec![], conflicts:vec![], filename:archive.file_name().unwrap().to_str().unwrap().into(), hash:spm::util::hash::hash_bytes(&bytes), size:bytes.len() as u64 }] };
                let index = serde_json::to_vec(&index).unwrap(); write(base.join("sam/spm-repo.json"), &index); write(base.join("sam/spm-repo.json.sig"), serde_json::to_vec(&sam_index_signature(&index, &key)).unwrap());
            }
        }
    }
}
fn cross_fixture(server: &Path, version: &str) {
    let name = "astech-fixture-deb";
    let directory = server.join(format!("cross-payload-{version}"));
    write(directory.join(format!("usr/bin/{name}")), b"#!/bin/sh\nprintf cross-fixture\n");
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(directory.join(format!("usr/bin/{name}")), fs::Permissions::from_mode(0o755)).unwrap();
    let archive = server.join(version).join("cross/application.sam");
    fs::create_dir_all(archive.parent().unwrap()).unwrap();
    let manifest = Manifest { name: name.into(), version: "1".into(), architecture: "all".into(), ..Manifest::default() };
    spm::package::sam::create_sam(&manifest, directory.to_str().unwrap(), None, archive.to_str().unwrap()).unwrap();
    spm::package::sam::sign_archive(archive.to_str().unwrap(), server.join("signing.seed").to_str().unwrap()).unwrap();
    let bytes = fs::read(&archive).unwrap();
    let index = RepoIndex { repo_name: "cross".into(), format_version: 1, packages: vec![RepoIndexRecord { name: name.into(), version: "1".into(), architecture: "all".into(), filename: "application.sam".into(), hash: spm::util::hash::hash_bytes(&bytes), size: bytes.len() as u64, description: "cross-format fixture".into(), dependencies: vec![], provides_soname: vec![], conflicts: vec![] }] };
    let body = serde_json::to_vec(&index).unwrap();
    write(archive.parent().unwrap().join("spm-repo.json"), &body);
    let key = ed25519_dalek::SigningKey::from_bytes(&[23;32]);
    write(archive.parent().unwrap().join("spm-repo.json.sig"), serde_json::to_vec(&sam_index_signature(&body, &key)).unwrap());
}
fn tar_control(name: &str, version: &str) -> Vec<u8> { format!("Package: {name}\nVersion: {version}\nArchitecture: all\nDescription: fixture\n").into_bytes() }

fn copy_executable(root: &Path, source: &Path, destination: &str) {
    write(root.join(destination.trim_start_matches('/')), fs::read(source).unwrap());
    use std::os::unix::fs::PermissionsExt; fs::set_permissions(root.join(destination.trim_start_matches('/')), fs::Permissions::from_mode(0o755)).unwrap();
    let output = Command::new("ldd").arg(source).output().unwrap(); assert!(output.status.success());
    for token in String::from_utf8_lossy(&output.stdout).split_whitespace().filter(|token| token.starts_with('/')) {
        write(root.join(token.trim_start_matches('/')), fs::read(token).unwrap());
        fs::set_permissions(root.join(token.trim_start_matches('/')), fs::metadata(token).unwrap().permissions()).unwrap();
    }
}

#[test]
#[ignore = "requires Linux bubblewrap user namespaces; executes an isolated lifecycle"]
fn lifecycle_without_external_engines() {
    if std::env::var_os("SPM_INDEPENDENCE_CHILD").is_some() {
        for engine in ["apt", "apt-get", "dnf", "yum", "dpkg", "rpm", "rpm2cpio", "gpg", "gpgv"] {
            assert!(!Path::new(&format!("/bin/{engine}")).exists()); assert!(!Path::new(&format!("/usr/bin/{engine}")).exists());
        }
        // A real ELF payload runs through the native launcher, preserving argv.
        let elf_stage = tempfile::tempdir().unwrap();
        fs::create_dir_all(elf_stage.path().join("usr/bin")).unwrap();
        fs::copy("/fixture-echo", elf_stage.path().join("usr/bin/echo")).unwrap();
        let digest = spm::util::hash::hash_dir(elf_stage.path()).unwrap();
        let stored = spm::package::store::copy_to_store(elf_stage.path(), &digest).unwrap();
        let wrappers = spm::package::runtime::prepare_wrappers(&stored, &[]).unwrap();
        let wrapper = wrappers.get(&stored.join("usr/bin/echo")).unwrap();
        assert!(fs::read(wrapper).unwrap().starts_with(b"\x7fELF"));
        let output = Command::new(wrapper).args(["space value", "quote'", "$literal"]).output().unwrap();
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
        assert_eq!(output.stdout, b"space value quote' $literal\n");
        spm::config::repos::update_repos().unwrap();
        let (progress, events) = std::sync::mpsc::channel();
        spm::output::with_worker_progress(Some(progress), || {
            assert_eq!(spm::package::query::search_packages("astech-fixture").unwrap().len(), 3);
            assert_eq!(spm::package::query::search_packages("astech-fixture").unwrap().len(), 3);
        });
        let events: Vec<_> = events.try_iter().collect();
        assert_eq!(events.iter().filter(|line| line.contains("Loading authenticated package catalog")).count(), 1);
        assert!(!events.iter().any(|line| line.contains("Indexing authenticated metadata")));
        for format in ["deb", "rpm", "sam"] {
            let name = format!("astech-fixture-{format}");
            spm::package::install::install_package(&name, None, false, true, false, VersionStrategy::PreferStable).unwrap();
            let output = Command::new(format!("/usr/bin/{name}")).output().unwrap(); assert!(output.status.success()); assert_eq!(output.stdout, b"fixture-1\n");
        }
        let provenance = Path::new("/var/cache/spm/repos/rpm/rpm/sources.json");
        let saved = fs::read(provenance).unwrap(); fs::write(provenance, b"{}").unwrap();
        assert!(spm::package::query::search_packages("astech-fixture").is_err());
        assert!(spm::index::SonameIndex::load().is_err()); fs::write(provenance, saved).unwrap();
        reqwest::blocking::get(format!("{}/stage/offline", std::env::var("SPM_FIXTURE_URL").unwrap())).unwrap();
        spm::index::SonameIndex::load().unwrap();
        for format in ["deb", "rpm", "sam"] {
            spm::package::install::install_package(&format!("astech-fixture-{format}"), None, true, true, false, VersionStrategy::PreferStable).unwrap();
        }
        reqwest::blocking::get(format!("{}/stage/2", std::env::var("SPM_FIXTURE_URL").unwrap())).unwrap();
        spm::config::repos::update_repos().unwrap();
        assert!(spm::package::query::search_packages("astech-fixture").unwrap().iter().all(|p| p.version.starts_with('2')));
        spm::package::install::upgrade_package(None, VersionStrategy::PreferStable, None).unwrap();
        for format in ["deb", "rpm", "sam"] {
            let name = format!("astech-fixture-{format}"); let output = Command::new(format!("/usr/bin/{name}")).output().unwrap(); assert_eq!(output.stdout, b"fixture-2\n");
            spm::package::install::remove_package(&name).unwrap(); assert!(!Path::new(&format!("/usr/bin/{name}")).exists());
        }
        // A second run supplies marker engines: absence must not hide attempted fallbacks.
        for engine in ["apt", "apt-get", "apt-cache", "dnf", "yum", "dpkg", "dpkg-query", "rpm", "rpm2cpio", "gpg", "gpgv"] {
            let path = format!("/usr/bin/{engine}");
            fs::write(&path, b"#!/bin/sh\nprintf invoked >> /tmp/native-engine-attempts\nexit 99\n").unwrap();
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
            use clap::Parser;
            let args = spm::cli::args::SpmArgs::try_parse_from(["spm", "guard", "--plan", "/nonexistent-plan", "--yes", &path]).unwrap();
            assert!(args.execute().is_err());
            assert!(spm::package::scripts::run_script(&format!("{path} hidden"), "install").is_err());
        }
        std::os::unix::fs::symlink("/usr/bin/rpm", "/usr/bin/renamed-native").unwrap();
        assert!(spm::package::scripts::run_script("x=renamed-native; $x -i app", "install").is_err());
        spm::config::repos::update_repos().unwrap();
        assert_eq!(spm::package::query::search_packages("astech-fixture").unwrap().len(), 3);
        for format in ["deb", "rpm", "sam"] {
            let name = format!("astech-fixture-{format}");
            spm::package::install::install_package(&name, None, false, true, false, VersionStrategy::PreferStable).unwrap();
            spm::package::install::remove_package(&name).unwrap();
        }
        // The new environment path must also resolve, authenticate and activate
        // a mixed-format batch while all external engines are marker traps.
        let names: Vec<String> = ["deb", "rpm", "sam"].iter().map(|format| format!("astech-fixture-{format}")).collect();
        let plan = spm::package::environment::install::prepare(&names).unwrap();
        assert!(plan.preparation_errors.is_empty(), "{:?}", plan.preparation_errors);
        assert_eq!(plan.applications.len(), 3);
        let first = &plan.applications[0].descriptor.application;
        spm::db::get_connection().unwrap().execute_batch(&format!("CREATE TRIGGER environment_failure BEFORE INSERT ON installed_packages WHEN NEW.name='{first}' BEGIN SELECT RAISE(ABORT, 'injected environment registration failure'); END;")).unwrap();
        let outcomes = spm::package::environment::install::activate(&plan.token, &[], std::slice::from_ref(first)).unwrap();
        assert!(outcomes.iter().any(|outcome| outcome.starts_with("Incomplete")), "{outcomes:?}");
        let first_path = spm::package::environment::references::descriptor_path(first).unwrap();
        assert!(first_path.with_file_name("activation.json").is_file());
        spm::db::get_connection().unwrap().execute_batch("DROP TRIGGER environment_failure").unwrap();
        let repaired = spm::package::environment::install::repair(first).unwrap();
        assert_eq!(repaired.iter().filter(|outcome| outcome.starts_with("Installed")).count(), 1);
        assert!(!first_path.with_file_name("activation.json").exists());
        let outcomes = spm::package::environment::install::activate(&plan.token, &[], &[]).unwrap();
        assert_eq!(spm::package::environment::load_descriptor(&first_path).unwrap().permissions, spm::package::environment::PermissionProfile::Restricted);
        assert!(outcomes.iter().all(|outcome| outcome.starts_with("Installed")), "{outcomes:?}");
        // Generic upgrade must keep environment packages out of host FHS deployment.
        spm::db::get_connection().unwrap().execute("UPDATE installed_packages SET version='1' WHERE name=?1", [first]).unwrap();
        spm::package::install::upgrade_package(Some(first), VersionStrategy::PreferStable, None).unwrap();
        assert!(!Path::new(&format!("/usr/bin/{first}")).exists());
        assert_eq!(spm::package::environment::load_descriptor(&first_path).unwrap().permissions, spm::package::environment::PermissionProfile::Restricted);
        // A priority change must not move an installed application. Explicit
        // channel changes may downgrade, after a separately approved plan.
        let sam_name = "astech-fixture-sam".to_string();
        let old_repository = format!("source='native'\nurl='{}/pinned-old/sam'\npriority=1\n", std::env::var("SPM_FIXTURE_URL").unwrap());
        write("/etc/spm/repos.d/sam-old.list", old_repository);
        spm::config::repos::update_repos().unwrap();
        spm::config::repos::health::set_priority("sam", 500).unwrap();
        let pinned = spm::package::environment::install::prepare(std::slice::from_ref(&sam_name)).unwrap();
        assert!(pinned.preparation_errors.is_empty(), "{:?}", pinned.preparation_errors);
        assert_eq!(pinned.applications[0].descriptor.objects[0].repository, "sam");
        assert_eq!(pinned.applications[0].descriptor.objects[0].version, "2");
        let change = spm::package::environment::install::prepare_repository(std::slice::from_ref(&sam_name), &std::collections::BTreeMap::new(), VersionStrategy::PreferStable, Some("sam-old")).unwrap();
        assert!(change.preparation_errors.is_empty(), "{:?}", change.preparation_errors);
        assert_eq!(change.applications[0].descriptor.objects[0].version, "1");
        let changed = spm::package::environment::install::activate(&change.token, &[], &[]).unwrap();
        assert!(changed.iter().all(|message| message.starts_with("Installed")), "{changed:?}");
        spm::package::install::upgrade_package(Some(&sam_name), VersionStrategy::PreferStable, None).unwrap();
        let current = spm::package::environment::load_descriptor(&spm::package::environment::references::descriptor_path(&sam_name).unwrap()).unwrap();
        assert_eq!(current.objects[0].repository, "sam-old");
        assert_eq!(current.objects[0].version, "1");
        // Retained ordinary plans cannot move a channel or downgrade on replay.
        let replay = spm::package::environment::install::activate(&pinned.token, &[], &[]).unwrap();
        assert!(replay.iter().any(|message| message.starts_with("Blocked")), "{replay:?}");
        let old_plan = spm::package::environment::install::prepare(std::slice::from_ref(&sam_name)).unwrap();
        assert_eq!(old_plan.applications[0].descriptor.objects[0].version, "1");
        write("/etc/spm/repos.d/sam-old.list", format!("source='native'\nurl='{}/sam'\npriority=1\n", std::env::var("SPM_FIXTURE_URL").unwrap()));
        spm::config::repos::update_repos().unwrap();
        spm::package::install::upgrade_package(Some(&sam_name), VersionStrategy::PreferStable, None).unwrap();
        let replay = spm::package::environment::install::activate(&old_plan.token, &[], &[]).unwrap();
        assert!(replay.iter().any(|message| message.starts_with("Blocked")), "{replay:?}");
        let active_path = spm::package::environment::references::descriptor_path(&sam_name).unwrap();
        assert!(!active_path.with_file_name("activation.json").exists());
        assert_eq!(spm::package::environment::load_descriptor(&active_path).unwrap().objects[0].version, "2");
        spm::config::repos::health::set_enabled("sam-old", false).unwrap();
        assert!(spm::package::install::upgrade_package(Some(&sam_name), VersionStrategy::PreferStable, None).is_err());
        spm::config::repos::health::set_enabled("sam-old", true).unwrap();
        write("/etc/spm/repos.d/cross.list", format!("source='native'\nurl='{}/cross'\n", std::env::var("SPM_FIXTURE_URL").unwrap()));
        spm::config::repos::update_repos().unwrap();
        let cross_name = "astech-fixture-deb".to_string();
        let cross = spm::package::environment::install::prepare_repository(std::slice::from_ref(&cross_name), &std::collections::BTreeMap::new(), VersionStrategy::PreferStable, Some("cross")).unwrap();
        assert!(cross.preparation_errors.is_empty(), "{:?}", cross.preparation_errors);
        assert_eq!(cross.applications[0].descriptor.objects[0].format, PackageFormat::Sam);
        let outcomes = spm::package::environment::install::activate(&cross.token, &[], &[]).unwrap();
        assert!(outcomes.iter().all(|message| message.starts_with("Installed")), "{outcomes:?}");
        let record = spm::db::get_installed_package(&spm::db::get_connection().unwrap(), &cross_name).unwrap().unwrap();
        assert_eq!(record.format, PackageFormat::Sam);
        assert_eq!(record.source_repo.as_deref(), Some("cross"));
        spm::package::install::upgrade_package(Some(&cross_name), VersionStrategy::PreferStable, None).unwrap();
        for app in &plan.applications {
            let path = spm::package::environment::references::descriptor_path(&app.descriptor.application).unwrap();
            let descriptor = spm::package::environment::load_descriptor(&path).unwrap();
            spm::package::environment::launch::revalidate(&descriptor).unwrap();
            assert!(spm::package::environment::references::references_object(&descriptor.objects[0].hash).unwrap());
            spm::package::install::remove_package(&descriptor.application).unwrap();
            assert!(!path.exists());
            assert!(descriptor.objects[0].root.exists());
        }
        assert!(!Path::new("/tmp/native-engine-attempts").exists());
        return;
    }
    let temp = tempfile::tempdir().unwrap(); let root = temp.path().join("root"); let server = temp.path().join("server");
    let (cert, _) = CertBuilder::new().add_userid("astech fixture").add_signing_subkey().generate().unwrap(); fixtures(&server, &root, &cert); for version in ["1", "2"] { cross_fixture(&server, version); }
    copy_executable(&root, &std::env::current_exe().unwrap(), "/checker"); copy_executable(&root, Path::new("/bin/sh"), "/bin/sh");
    copy_executable(&root, Path::new(env!("CARGO_BIN_EXE_spm-runtime-worker")), "/spm-runtime-worker");
    // Activation publishes commands through the real trusted SPM launcher.
    copy_executable(&root, Path::new(env!("CARGO_BIN_EXE_spm")), "/usr/local/bin/spm");
    copy_executable(&root, Path::new("/bin/echo"), "/fixture-echo");
    for dir in ["proc", "dev", "tmp", "run", "var/lib/spm", "usr/bin"] { fs::create_dir_all(root.join(dir)).unwrap(); }
    write(root.join("etc/passwd"), "root:x:0:0:root:/root:/bin/sh\n"); write(root.join("etc/group"), "root:x:0:\n");
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap(); let base = format!("http://{}", listener.local_addr().unwrap());
    for source in ["deb", "rpm", "sam"] {
        let config = match source { "deb" => format!("source='deb'\nmirrors=['{base}/deb']\ncodename='stable'\ncomponents=['main']\n"), "rpm"=>format!("source='rpm'\nurl='{base}/rpm'\n"), _=>format!("source='native'\nurl='{base}/sam'\n") };
        write(root.join(format!("etc/spm/repos.d/{source}.list")), config);
    }
    let stop = Arc::new(AtomicBool::new(false)); let stop_server = stop.clone(); listener.set_nonblocking(true).unwrap();
    let thread = std::thread::spawn(move || {
        let mut version = "1"; let mut offline = false;
        while !stop_server.load(Ordering::Relaxed) {
            let (mut stream, _) = match listener.accept() { Ok(pair)=>pair, Err(_)=>{ std::thread::sleep(std::time::Duration::from_millis(5)); continue; } };
            stream.set_read_timeout(Some(std::time::Duration::from_secs(5))).unwrap(); let mut request=[0;8192]; let n=stream.read(&mut request).unwrap_or(0); let request=String::from_utf8_lossy(&request[..n]); let path=request.split_whitespace().nth(1).unwrap_or("/").trim_start_matches('/');
            if path=="stage/2" {version="2"; offline=false;}
            if path=="stage/offline" {offline=true;}
            let body=if let Some(relative) = path.strip_prefix("pinned-old/") { fs::read(server.join("1").join(relative)) } else { fs::read(server.join(version).join(path)) }; let (status, body)=if path.starts_with("stage/") {("200 OK",Vec::new())} else if offline {("503 Unavailable", Vec::new())} else {match body {Ok(body)=>("200 OK",body),Err(_)=>("404 Not Found",Vec::new())}};
            let _=write!(stream,"HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",body.len()); let _=stream.write_all(&body);
        }
    });
    let output = Command::new("bwrap").args(["--unshare-user", "--uid", "0", "--gid", "0", "--unshare-pid", "--die-with-parent", "--bind"]).arg(&root).arg("/").args(["--proc", "/proc", "--dev", "/dev", "--setenv", "PATH", "/bin:/usr/bin", "--setenv", "SPM_INDEPENDENCE_CHILD", "1", "--setenv", "SPM_FIXTURE_URL"]).arg(base).args(["/checker", "--ignored", "--nocapture", "--exact", "lifecycle_without_external_engines"]).output().unwrap();
    stop.store(true, Ordering::Relaxed); thread.join().unwrap();
    assert!(output.status.success(), "{}\n{}", String::from_utf8_lossy(&output.stdout), String::from_utf8_lossy(&output.stderr));
}
