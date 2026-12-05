//! Read-only observation of an externally started systemd service.
use super::process::{AttachmentIdentity, ExternalOutcome};
use crate::error::{SpmError, SpmResult};

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct ServiceBinding {
    pub unit: String,
    pub owner: String,
    pub invocation: Vec<u8>,
    pub control_group: String,
    pub main_pid: u32,
}

pub struct ServiceObserver {
    connection: zbus::blocking::Connection,
    pub binding: ServiceBinding,
    path: zbus::zvariant::OwnedObjectPath,
}
fn failure(error: impl std::fmt::Display) -> SpmError {
    SpmError::other(format!("Guardian service observation failed: {error}"))
}
fn classify(
    binding: &ServiceBinding,
    invocation: &[u8],
    result: &str,
    code: i32,
    status: i32,
) -> ExternalOutcome {
    if invocation != binding.invocation || invocation.len() != 16 {
        return ExternalOutcome::Unknown;
    }
    if result == "success" && code == libc::CLD_EXITED && status == 0 {
        ExternalOutcome::Success
    } else {
        ExternalOutcome::Failed
    }
}
// Completion evidence must be fresh reads, never the PropertiesChanged cache.
fn observation_proxy<'a>(
    connection: &'a zbus::blocking::Connection,
    destination: &'a str,
    path: &'a str,
    interface: &'a str,
) -> zbus::Result<zbus::blocking::Proxy<'a>> {
    zbus::blocking::proxy::Builder::new(connection)
        .destination(destination)?
        .path(path)?
        .interface(interface)?
        .cache_properties(zbus::proxy::CacheProperties::No)
        .build()
}
impl ServiceObserver {
    pub fn bind(unit: &str, attached: &AttachmentIdentity, pid: u32) -> SpmResult<Self> {
        Self::bind_on(
            zbus::blocking::Connection::system().map_err(failure)?,
            unit,
            attached,
            pid,
            0,
        )
    }
    fn bind_on(
        connection: zbus::blocking::Connection,
        unit: &str,
        attached: &AttachmentIdentity,
        pid: u32,
        trusted_uid: u32,
    ) -> SpmResult<Self> {
        if !unit.ends_with(".service") || unit.contains('/') {
            return Err(failure("completion requires a service unit"));
        }
        let bus = observation_proxy(
            &connection,
            "org.freedesktop.DBus",
            "/org/freedesktop/DBus",
            "org.freedesktop.DBus",
        )
        .map_err(failure)?;
        let owner: String = bus
            .call("GetNameOwner", &("org.freedesktop.systemd1",))
            .map_err(failure)?;
        let uid: u32 = bus
            .call("GetConnectionUnixUser", &(&owner,))
            .map_err(failure)?;
        if uid != trusted_uid {
            return Err(failure("systemd bus owner is not root"));
        }
        let manager = observation_proxy(
            &connection,
            owner.as_str(),
            "/org/freedesktop/systemd1",
            "org.freedesktop.systemd1.Manager",
        )
        .map_err(failure)?;
        // Subscribe before reading the binding or resuming. The same connection and
        // unique destination are retained; no reconnect or replacement owner is used.
        let _: () = manager.call("Subscribe", &()).map_err(failure)?;
        let path: zbus::zvariant::OwnedObjectPath =
            manager.call("GetUnit", &(unit,)).map_err(failure)?;
        let properties = observation_proxy(
            &connection,
            owner.as_str(),
            path.as_str(),
            "org.freedesktop.systemd1.Unit",
        )
        .map_err(failure)?;
        let service = observation_proxy(
            &connection,
            owner.as_str(),
            path.as_str(),
            "org.freedesktop.systemd1.Service",
        )
        .map_err(failure)?;
        let control_group: String = service.get_property("ControlGroup").map_err(failure)?;
        let invocation: Vec<u8> = properties.get_property("InvocationID").map_err(failure)?;
        let main_pid: u32 = service.get_property("MainPID").map_err(failure)?;
        if main_pid != pid
            || invocation.len() != 16
            || invocation.iter().all(|v| *v == 0)
            || !control_group.starts_with('/')
            || std::path::Path::new("/sys/fs/cgroup").join(control_group.trim_start_matches('/'))
                != attached.cgroup
        {
            return Err(failure("service does not match frozen attachment"));
        }
        if properties
            .get_property::<Vec<u8>>("InvocationID")
            .map_err(failure)?
            != invocation
        {
            return Err(failure("invocation changed during binding"));
        }
        let binding = ServiceBinding {
            unit: unit.into(),
            owner: owner.clone(),
            invocation,
            control_group,
            main_pid,
        };
        drop(service);
        drop(properties);
        drop(manager);
        drop(bus);
        Ok(Self {
            connection,
            binding,
            path,
        })
    }
    fn verify_owner(&self) -> SpmResult<()> {
        let bus = observation_proxy(
            &self.connection,
            "org.freedesktop.DBus",
            "/org/freedesktop/DBus",
            "org.freedesktop.DBus",
        )
        .map_err(failure)?;
        let owner: String = bus
            .call("GetNameOwner", &("org.freedesktop.systemd1",))
            .map_err(failure)?;
        if owner != self.binding.owner {
            return Err(failure("systemd bus owner changed"));
        }
        Ok(())
    }
    pub fn verify_binding(&self) -> SpmResult<()> {
        self.verify_owner()?;
        let unit = observation_proxy(
            &self.connection,
            self.binding.owner.as_str(),
            self.path.as_str(),
            "org.freedesktop.systemd1.Unit",
        )
        .map_err(failure)?;
        let service = observation_proxy(
            &self.connection,
            self.binding.owner.as_str(),
            self.path.as_str(),
            "org.freedesktop.systemd1.Service",
        )
        .map_err(failure)?;
        if unit
            .get_property::<Vec<u8>>("InvocationID")
            .map_err(failure)?
            != self.binding.invocation
            || service
                .get_property::<String>("ControlGroup")
                .map_err(failure)?
                != self.binding.control_group
            || service.get_property::<u32>("MainPID").map_err(failure)? != self.binding.main_pid
        {
            return Err(failure("bound service invocation changed before resume"));
        }
        Ok(())
    }
    pub fn outcome(&self) -> SpmResult<ExternalOutcome> {
        self.query_outcome(false)
    }
    /// systemd can prune its cgroup and publish terminal properties just after
    /// the kernel reports emptiness. Retain the pinned boundary while waiting
    /// briefly for that state transition, without accepting a missing unit.
    pub fn wait_completion(
        &self,
        attached: &super::process::AttachedTransaction,
    ) -> SpmResult<(super::process::CompletionBoundary, ExternalOutcome)> {
        let mut boundary = attached.wait_boundary()?;
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        loop {
            let outcome = self.completed_outcome(&boundary)?;
            if outcome != ExternalOutcome::Unknown || std::time::Instant::now() >= deadline {
                return Ok((boundary, outcome));
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
            boundary = attached.wait_boundary()?;
        }
    }
    pub fn completed_outcome(
        &self,
        boundary: &super::process::CompletionBoundary,
    ) -> SpmResult<ExternalOutcome> {
        self.query_outcome(boundary.is_pruned())
    }
    fn query_outcome(&self, pruned: bool) -> SpmResult<ExternalOutcome> {
        self.verify_owner()?;
        let unit = observation_proxy(
            &self.connection,
            self.binding.owner.as_str(),
            self.path.as_str(),
            "org.freedesktop.systemd1.Unit",
        )
        .map_err(failure)?;
        let invocation: Vec<u8> = unit.get_property("InvocationID").map_err(failure)?;

        let service = observation_proxy(
            &self.connection,
            self.binding.owner.as_str(),
            self.path.as_str(),
            "org.freedesktop.systemd1.Service",
        )
        .map_err(failure)?;
        let group: String = service.get_property("ControlGroup").map_err(failure)?;
        let active: String = unit.get_property("ActiveState").map_err(failure)?;
        let sub: String = unit.get_property("SubState").map_err(failure)?;
        let main_pid: u32 = service.get_property("ExecMainPID").map_err(failure)?;
        let result: String = service.get_property("Result").map_err(failure)?;
        let code: i32 = service.get_property("ExecMainCode").map_err(failure)?;
        let status: i32 = service.get_property("ExecMainStatus").map_err(failure)?;
        let after: Vec<u8> = unit.get_property("InvocationID").map_err(failure)?;
        let finished =
            active == "inactive" || active == "failed" || (active == "active" && sub == "exited");
        if !(group == self.binding.control_group || (pruned && group.is_empty()))
            || invocation != after
            || main_pid != self.binding.main_pid
            || !finished
        {
            return Ok(ExternalOutcome::Unknown);
        }
        self.verify_owner()?;
        Ok(classify(&self.binding, &invocation, &result, code, status))
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn completion_requires_same_invocation_and_normal_zero_exit() {
        let b = ServiceBinding {
            unit: "x.service".into(),
            owner: ":1.2".into(),
            invocation: vec![1; 16],
            control_group: "/x".into(),
            main_pid: 2,
        };
        assert_eq!(
            classify(&b, &[1; 16], "success", libc::CLD_EXITED, 0),
            ExternalOutcome::Success
        );
        assert_eq!(
            classify(&b, &[2; 16], "success", libc::CLD_EXITED, 0),
            ExternalOutcome::Unknown
        );
        assert_eq!(
            classify(&b, &[1; 16], "exit-code", libc::CLD_EXITED, 1),
            ExternalOutcome::Failed
        );
        assert_eq!(
            classify(&b, &[1; 16], "signal", libc::CLD_KILLED, 9),
            ExternalOutcome::Failed
        );
    }
}

#[cfg(test)]
mod bus_tests {
    use super::*;
    use std::sync::{Arc, Mutex};
    #[derive(Clone)]
    struct Unit(Arc<Mutex<u8>>);
    #[zbus::interface(name = "org.freedesktop.systemd1.Unit")]
    impl Unit {
        #[zbus(property, name = "InvocationID")]
        fn invocation_id(&self) -> Vec<u8> {
            vec![*self.0.lock().unwrap(); 16]
        }
        #[zbus(property)]
        fn active_state(&self) -> &str {
            "active"
        }
        #[zbus(property)]
        fn sub_state(&self) -> &str {
            "exited"
        }
    }
    #[derive(Clone)]
    struct Service(Arc<Mutex<i32>>);
    #[zbus::interface(name = "org.freedesktop.systemd1.Service")]
    impl Service {
        #[zbus(property)]
        fn control_group(&self) -> &str {
            "/fixture"
        }
        #[zbus(property, name = "MainPID")]
        fn main_pid(&self) -> u32 {
            42
        }
        #[zbus(property, name = "ExecMainPID")]
        fn exec_main_pid(&self) -> u32 {
            42
        }
        #[zbus(property)]
        fn result(&self) -> &str {
            "success"
        }
        #[zbus(property)]
        fn exec_main_code(&self) -> i32 {
            libc::CLD_EXITED
        }
        #[zbus(property)]
        fn exec_main_status(&self) -> i32 {
            *self.0.lock().unwrap()
        }
    }
    struct Manager;
    #[zbus::interface(name = "org.freedesktop.systemd1.Manager")]
    impl Manager {
        fn subscribe(&self) {}
        fn get_unit(&self, _name: &str) -> zbus::zvariant::OwnedObjectPath {
            "/fixture".try_into().unwrap()
        }
    }
    struct Bus(std::process::Child);
    impl Drop for Bus {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    #[test]
    fn private_bus_observes_success_failure_restart_and_collection() {
        use std::io::BufRead;
        let child = std::process::Command::new("dbus-daemon")
            .args(["--session", "--nofork", "--print-address=1"])
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let mut bus = Bus(child);
        let mut address = String::new();
        std::io::BufReader::new(bus.0.stdout.take().unwrap())
            .read_line(&mut address)
            .unwrap();
        let invocation = Arc::new(Mutex::new(1));
        let status = Arc::new(Mutex::new(0));
        let server = zbus::blocking::connection::Builder::address(address.trim())
            .unwrap()
            .name("org.freedesktop.systemd1")
            .unwrap()
            .serve_at("/org/freedesktop/systemd1", Manager)
            .unwrap()
            .serve_at("/fixture", Unit(invocation.clone()))
            .unwrap()
            .serve_at("/fixture", Service(status.clone()))
            .unwrap()
            .build()
            .unwrap();
        let connection = zbus::blocking::connection::Builder::address(address.trim())
            .unwrap()
            .build()
            .unwrap();
        let attached = AttachmentIdentity {
            cgroup: "/sys/fs/cgroup/fixture".into(),
            members: vec![],
            directory_identity: (0, 0),
        };
        assert!(ServiceObserver::bind_on(
            connection.clone(),
            "fixture.scope",
            &attached,
            42,
            unsafe { libc::geteuid() }
        )
        .is_err());
        assert!(ServiceObserver::bind_on(
            connection.clone(),
            "fixture.service",
            &attached,
            42,
            u32::MAX
        )
        .is_err());
        let observer =
            ServiceObserver::bind_on(connection, "fixture.service", &attached, 42, unsafe {
                libc::geteuid()
            })
            .unwrap();
        assert_eq!(observer.outcome().unwrap(), ExternalOutcome::Success);
        *status.lock().unwrap() = 1;
        assert_eq!(observer.outcome().unwrap(), ExternalOutcome::Failed);
        *status.lock().unwrap() = 0;
        *invocation.lock().unwrap() = 2;
        assert_eq!(observer.outcome().unwrap(), ExternalOutcome::Unknown);
        server
            .object_server()
            .remove::<Service, _>("/fixture")
            .unwrap();
        assert!(observer.outcome().is_err());
        bus.0.kill().unwrap();
        assert!(observer.outcome().is_err());
    }
}

#[cfg(test)]
mod external_service_fixture {
    use super::*;
    #[test]
    #[ignore = "requires an externally started retained service, already frozen by caller; never creates a unit"]
    fn externally_started_retained_service_verifies_completion() {
        assert_eq!(unsafe { libc::geteuid() }, 0);
        let unit = std::env::var("SPM_TEST_GUARD_UNIT").unwrap();
        let pid = std::env::var("SPM_TEST_GUARD_PID")
            .unwrap()
            .parse()
            .unwrap();
        let cgroup = std::env::var("SPM_TEST_GUARD_CGROUP").unwrap();
        let attached =
            super::super::process::AttachedTransaction::attach(pid, std::path::Path::new(&cgroup))
                .unwrap();
        let observer = ServiceObserver::bind(&unit, &attached.identity(), pid).unwrap();
        observer.verify_binding().unwrap();
        attached.resume().unwrap();
        let (boundary, outcome) = observer.wait_completion(&attached).unwrap();
        assert_eq!(outcome, ExternalOutcome::Success);
        if boundary.is_pruned() {
            attached.identity().verify_pruned().unwrap();
        } else {
            attached.identity().verify_finished().unwrap();
        }
        eprintln!(
            "Verified external service {unit}: pruned={}, binding={:?}",
            boundary.is_pruned(),
            observer.binding
        );
    }
}
