// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 astech team
use super::*;
use std::sync::{Arc, Mutex};
use zbus::zvariant::OwnedObjectPath;
type Changes = Vec<(String, String, String)>;
struct Manager {
    calls: Arc<Mutex<Vec<String>>>,
}
async fn emit_job(connection: &zbus::Connection, unit: &str) -> zbus::fdo::Result<OwnedObjectPath> {
    let path = OwnedObjectPath::try_from("/org/freedesktop/systemd1/job/1").unwrap();
    if unit != "never.service" {
        let status = if unit == "failed.service" {
            "failed"
        } else {
            "done"
        };
        connection
            .emit_signal(
                None::<&str>,
                "/org/freedesktop/systemd1",
                "org.freedesktop.systemd1.Manager",
                "JobRemoved",
                &(1u32, &path, unit, status),
            )
            .await
            .map_err(|e| zbus::fdo::Error::Failed(e.to_string()))?;
    }
    Ok(path)
}
#[zbus::interface(name = "org.freedesktop.systemd1.Manager")]
impl Manager {
    fn subscribe(&self) {}
    fn reload(&self) {
        self.calls.lock().unwrap().push("reload".into());
    }
    fn enable_unit_files(
        &self,
        files: Vec<String>,
        _runtime: bool,
        _force: bool,
    ) -> zbus::fdo::Result<(bool, Changes)> {
        if files == ["denied.service"] {
            return Err(zbus::fdo::Error::AccessDenied("fixture".into()));
        }
        self.calls.lock().unwrap().push("enable".into());
        Ok((true, vec![]))
    }
    fn disable_unit_files(&self, _files: Vec<String>, _runtime: bool) -> Changes {
        self.calls.lock().unwrap().push("disable".into());
        vec![]
    }
    async fn start_unit(
        &self,
        unit: &str,
        _mode: &str,
        #[zbus(connection)] connection: &zbus::Connection,
    ) -> zbus::fdo::Result<OwnedObjectPath> {
        self.calls.lock().unwrap().push("start".into());
        emit_job(connection, unit).await
    }
    async fn restart_unit(
        &self,
        unit: &str,
        _mode: &str,
        #[zbus(connection)] connection: &zbus::Connection,
    ) -> zbus::fdo::Result<OwnedObjectPath> {
        self.calls.lock().unwrap().push("restart".into());
        emit_job(connection, unit).await
    }
    async fn stop_unit(
        &self,
        unit: &str,
        _mode: &str,
        #[zbus(connection)] connection: &zbus::Connection,
    ) -> zbus::fdo::Result<OwnedObjectPath> {
        self.calls.lock().unwrap().push("stop".into());
        emit_job(connection, unit).await
    }
}
struct BusProcess(std::process::Child);
impl Drop for BusProcess {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
#[tokio::test]
#[ignore = "requires dbus-daemon; creates a private session bus, no host service changes"]
async fn controlled_bus_service_jobs_and_failures() {
    use std::io::BufRead;
    let mut bus = BusProcess(
        std::process::Command::new("dbus-daemon")
            .args(["--session", "--nofork", "--print-address=1"])
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let mut address = String::new();
    std::io::BufReader::new(bus.0.stdout.take().unwrap())
        .read_line(&mut address)
        .unwrap();
    let address = address.trim();
    let calls = Arc::new(Mutex::new(Vec::new()));
    let _server = zbus::connection::Builder::address(address)
        .unwrap()
        .name("org.freedesktop.systemd1")
        .unwrap()
        .serve_at(
            "/org/freedesktop/systemd1",
            Manager {
                calls: calls.clone(),
            },
        )
        .unwrap()
        .build()
        .await
        .unwrap();
    let client = zbus::connection::Builder::address(address)
        .unwrap()
        .build()
        .await
        .unwrap();
    for op in [
        ServiceOperation::Enable,
        ServiceOperation::Start,
        ServiceOperation::Stop,
        ServiceOperation::Restart,
        ServiceOperation::Disable,
    ] {
        service_request_on(&client, op, "fixture.service")
            .await
            .unwrap();
    }
    assert_eq!(
        *calls.lock().unwrap(),
        ["enable", "reload", "start", "stop", "restart", "disable", "reload"]
    );
    assert!(
        service_request_on(&client, ServiceOperation::Start, "failed.service")
            .await
            .is_err()
    );
    assert!(
        service_request_on(&client, ServiceOperation::Enable, "denied.service")
            .await
            .is_err()
    );
    assert!(tokio::time::timeout(
        std::time::Duration::from_millis(100),
        service_request_on(&client, ServiceOperation::Start, "never.service")
    )
    .await
    .is_err());
}
