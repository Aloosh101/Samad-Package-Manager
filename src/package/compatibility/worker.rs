// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 astech team
//! Dedicated single-threaded compatibility worker. Never called in spmd itself.
use crate::error::{SpmError, SpmResult};
use std::{fs, path::Path};

// Called between phases, after the previous PID namespace has been reaped.
// Never follow script-controlled reserved paths while still in the host root.
fn reserved_directory(root: &Path, name: &str) -> SpmResult<()> {
    let path = root.join(name);
    let metadata = fs::symlink_metadata(&path)?;
    if !metadata.is_dir() || metadata.file_type().is_symlink() {
        return Err(SpmError::other(
            "Script replaced a reserved runtime directory",
        ));
    }
    Ok(())
}
fn device_placeholder(root: &Path, name: &str) -> SpmResult<fs::File> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    reserved_directory(root, "dev")?;
    let file = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(root.join("dev").join(name))?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.nlink() != 1 {
        return Err(SpmError::other("Unsafe runtime device placeholder"));
    }
    Ok(file)
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod linux {
    use super::*;
    use std::{
        ffi::{CStr, CString},
        io::{Read, Write},
        os::fd::{AsRawFd, FromRawFd},
        process::{Command, Stdio},
    };

    #[track_caller]
    fn check(result: libc::c_int) -> SpmResult<()> {
        if result < 0 {
            Err(SpmError::sandbox(format!(
                "Private worker syscall at line {}: {}",
                std::panic::Location::caller().line(),
                std::io::Error::last_os_error()
            )))
        } else {
            Ok(())
        }
    }
    fn cpath(path: &Path) -> SpmResult<CString> {
        CString::new(path.as_os_str().as_encoded_bytes())
            .map_err(|_| SpmError::other("Invalid worker path"))
    }
    fn mount(
        source: &CStr,
        target: &Path,
        kind: Option<&CStr>,
        flags: libc::c_ulong,
        data: Option<&CStr>,
    ) -> SpmResult<()> {
        let target = cpath(target)?;
        check(unsafe {
            libc::mount(
                source.as_ptr(),
                target.as_ptr(),
                kind.map_or(std::ptr::null(), CStr::as_ptr),
                flags,
                data.map_or(std::ptr::null(), |s| s.as_ptr().cast()),
            )
        })
    }
    fn wait(pid: libc::pid_t) -> SpmResult<i32> {
        let mut status = 0;
        loop {
            if unsafe { libc::waitpid(pid, &mut status, 0) } >= 0 {
                break;
            }
            let error = std::io::Error::last_os_error();
            if error.kind() != std::io::ErrorKind::Interrupted {
                return Err(error.into());
            }
        }
        Ok(if libc::WIFEXITED(status) {
            libc::WEXITSTATUS(status)
        } else {
            128 + libc::WTERMSIG(status)
        })
    }
    fn harden() -> SpmResult<()> {
        check(unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) })?;
        check(unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) })?;
        for cap in 0..64 {
            if unsafe { libc::prctl(libc::PR_CAPBSET_DROP, cap, 0, 0, 0) } < 0
                && std::io::Error::last_os_error().raw_os_error() != Some(libc::EINVAL)
            {
                return Err(std::io::Error::last_os_error().into());
            }
        }
        #[repr(C)]
        struct Header {
            version: u32,
            pid: i32,
        }
        #[repr(C)]
        struct Data {
            effective: u32,
            permitted: u32,
            inheritable: u32,
        }
        let header = Header {
            version: 0x20080522,
            pid: 0,
        };
        let data = [
            Data {
                effective: 0,
                permitted: 0,
                inheritable: 0,
            },
            Data {
                effective: 0,
                permitted: 0,
                inheritable: 0,
            },
        ];
        if unsafe { libc::syscall(libc::SYS_capset, &header, data.as_ptr()) } < 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        for (resource, limit) in [
            (libc::RLIMIT_NOFILE, 128),
            (libc::RLIMIT_CORE, 0),
            (libc::RLIMIT_FSIZE, 512 * 1024 * 1024),
            (libc::RLIMIT_CPU, 60),
        ] {
            check(unsafe {
                libc::setrlimit(
                    resource,
                    &libc::rlimit {
                        rlim_cur: limit,
                        rlim_max: limit,
                    },
                )
            })?;
        }
        // Deny namespace changes, kernel administration, cross-process access,
        // networking and x32 syscall aliases. Ordinary file/shell operations work.
        let mut filter = vec![
            libc::sock_filter {
                code: 0x20,
                jt: 0,
                jf: 0,
                k: 4,
            },
            libc::sock_filter {
                code: 0x15,
                jt: 1,
                jf: 0,
                k: 0xc000003e,
            },
            libc::sock_filter {
                code: 0x06,
                jt: 0,
                jf: 0,
                k: 0x80000000,
            },
            libc::sock_filter {
                code: 0x20,
                jt: 0,
                jf: 0,
                k: 0,
            },
            libc::sock_filter {
                code: 0x45,
                jt: 0,
                jf: 1,
                k: 0x40000000,
            },
            libc::sock_filter {
                code: 0x06,
                jt: 0,
                jf: 0,
                k: 0x80000000,
            },
        ];
        filter.extend([
            libc::sock_filter {
                code: 0x15,
                jt: 0,
                jf: 1,
                k: libc::SYS_clone3 as u32,
            },
            // libc may fall back to inspectable clone(2) only for ENOSYS.
            libc::sock_filter {
                code: 0x06,
                jt: 0,
                jf: 0,
                k: 0x50000 | libc::ENOSYS as u32,
            },
        ]);
        for syscall in [
            libc::SYS_ptrace,
            libc::SYS_process_vm_readv,
            libc::SYS_process_vm_writev,
            libc::SYS_pidfd_getfd,
            libc::SYS_mount,
            libc::SYS_umount2,
            libc::SYS_pivot_root,
            libc::SYS_chroot,
            libc::SYS_unshare,
            libc::SYS_setns,
            libc::SYS_bpf,
            libc::SYS_perf_event_open,
            libc::SYS_open_by_handle_at,
            libc::SYS_init_module,
            libc::SYS_finit_module,
            libc::SYS_delete_module,
            libc::SYS_kexec_load,
            libc::SYS_reboot,
            libc::SYS_keyctl,
            libc::SYS_add_key,
            libc::SYS_request_key,
            libc::SYS_userfaultfd,
            libc::SYS_io_uring_setup,
            libc::SYS_socket,
        ] {
            filter.push(libc::sock_filter {
                code: 0x15,
                jt: 0,
                jf: 1,
                k: syscall as u32,
            });
            filter.push(libc::sock_filter {
                code: 0x06,
                jt: 0,
                jf: 0,
                k: 0x50000 | libc::EPERM as u32,
            });
        }
        filter.extend([
            libc::sock_filter {
                code: 0x15,
                jt: 0,
                jf: 3,
                k: libc::SYS_clone as u32,
            },
            libc::sock_filter {
                code: 0x20,
                jt: 0,
                jf: 0,
                k: 16,
            },
            libc::sock_filter {
                code: 0x45,
                jt: 0,
                jf: 1,
                k: (libc::CLONE_NEWUSER
                    | libc::CLONE_NEWNS
                    | libc::CLONE_NEWPID
                    | libc::CLONE_NEWNET
                    | libc::CLONE_NEWIPC
                    | libc::CLONE_NEWUTS
                    | libc::CLONE_NEWCGROUP) as u32,
            },
            libc::sock_filter {
                code: 0x06,
                jt: 0,
                jf: 0,
                k: 0x50000 | libc::EPERM as u32,
            },
            libc::sock_filter {
                code: 0x06,
                jt: 0,
                jf: 0,
                k: 0x7fff0000,
            },
        ]);
        let program = libc::sock_fprog {
            len: filter.len() as u16,
            filter: filter.as_mut_ptr(),
        };
        check(unsafe { libc::prctl(libc::PR_SET_SECCOMP, 2, &program) })
    }

    fn phase(root: &Path, invocation: &super::super::requests::Invocation) -> SpmResult<()> {
        // No script processes survive between phases. Change only entries in the
        // private tmpfs and never dereference a script-created symlink.
        for entry in walkdir::WalkDir::new(root).follow_links(false) {
            let entry = entry?;
            check(unsafe { libc::lchown(cpath(entry.path())?.as_ptr(), 65534, 65534) })?;
        }
        if crate::util::hash::sha256_hex(invocation.text.as_bytes()) != invocation.sha256 {
            return Err(SpmError::other("Script digest mismatch"));
        }
        // A fresh PID namespace for each phase kills detached descendants when
        // its trusted init exits, even if a shell changes process groups/sessions.
        struct RestorePid(fs::File);
        impl Drop for RestorePid {
            fn drop(&mut self) {
                unsafe {
                    libc::setns(self.0.as_raw_fd(), libc::CLONE_NEWPID);
                }
            }
        }
        let restore = RestorePid(fs::File::open("/proc/self/ns/pid")?);
        check(unsafe { libc::unshare(libc::CLONE_NEWPID) })?;
        let mut pipe = [-1; 2];
        check(unsafe { libc::pipe2(pipe.as_mut_ptr(), libc::O_CLOEXEC | libc::O_NONBLOCK) })?;
        let (mut parent_channel, mut child_channel) = std::os::unix::net::UnixStream::pair()?;
        parent_channel.set_read_timeout(Some(std::time::Duration::from_secs(10)))?;
        child_channel.set_read_timeout(Some(std::time::Duration::from_secs(10)))?;
        let pid = unsafe { libc::fork() };
        if pid < 0 {
            unsafe {
                libc::close(pipe[0]);
                libc::close(pipe[1]);
            }
            return Err(std::io::Error::last_os_error().into());
        }
        if pid == 0 {
            drop(parent_channel);
            unsafe {
                libc::close(pipe[1]);
            }
            let result = (|| -> SpmResult<()> {
                check(unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) })?;
                let mut byte = 0u8;
                let result = unsafe { libc::read(pipe[0], (&mut byte as *mut u8).cast(), 1) };
                if result == 0
                    || (result < 0
                        && std::io::Error::last_os_error().raw_os_error() != Some(libc::EAGAIN))
                {
                    return Err(SpmError::other("Compatibility supervisor disappeared"));
                }
                check(unsafe { libc::unshare(libc::CLONE_NEWNS) })?;
                reserved_directory(root, "proc")?;
                reserved_directory(root, "dev")?;
                mount(
                    c"proc",
                    &root.join("proc"),
                    Some(c"proc"),
                    (libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC) as _,
                    None,
                )?;
                for device in ["null", "zero", "urandom"] {
                    let placeholder = device_placeholder(root, device)?;
                    let pinned = std::path::PathBuf::from(format!(
                        "/proc/self/fd/{}",
                        placeholder.as_raw_fd()
                    ));
                    mount(
                        &cpath(&Path::new("/dev").join(device))?,
                        &pinned,
                        None,
                        libc::MS_BIND as _,
                        None,
                    )?;
                }
                check(unsafe { libc::setgroups(0, std::ptr::null()) })?;
                check(unsafe { libc::unshare(libc::CLONE_NEWUSER) })?;
                // Only the outer supervisor retains CAP_SETUID/CAP_SETGID in
                // the parent namespace and may map an unrelated host identity.
                child_channel.write_all(b"R")?;
                let mut mapped = [0];
                child_channel.read_exact(&mut mapped)?;
                if mapped != *b"M" {
                    return Err(SpmError::sandbox(
                        "Private identity mapping was not confirmed",
                    ));
                }
                drop(child_channel);
                check(unsafe { libc::chroot(cpath(root)?.as_ptr()) })?;
                check(unsafe { libc::chdir(c"/".as_ptr()) })?;
                // Namespace root is an unprivileged kernel UID/GID on the host.
                check(unsafe { libc::setresgid(0, 0, 0) })?;
                check(unsafe { libc::setresuid(0, 0, 0) })?;
                check(unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) })?;
                let result = unsafe { libc::read(pipe[0], (&mut byte as *mut u8).cast(), 1) };
                if result == 0
                    || (result < 0
                        && std::io::Error::last_os_error().raw_os_error() != Some(libc::EAGAIN))
                {
                    return Err(SpmError::other(
                        "Compatibility supervisor disappeared during credential setup",
                    ));
                }
                unsafe {
                    libc::close(pipe[0]);
                }
                if unsafe { libc::syscall(libc::SYS_close_range, 3u32, u32::MAX, 0u32) } < 0 {
                    return Err(std::io::Error::last_os_error().into());
                }
                harden()?;
                // Keep source bytes in a sealed memfd, not a writable script
                // path that an earlier phase could replace.
                let fd =
                    unsafe { libc::memfd_create(c"spm-script".as_ptr(), libc::MFD_ALLOW_SEALING) };
                if fd < 0 {
                    return Err(std::io::Error::last_os_error().into());
                }
                let mut script = unsafe { fs::File::from_raw_fd(fd) };
                script.write_all(invocation.text.as_bytes())?;
                check(unsafe {
                    libc::fcntl(
                        fd,
                        libc::F_ADD_SEALS,
                        libc::F_SEAL_WRITE
                            | libc::F_SEAL_GROW
                            | libc::F_SEAL_SHRINK
                            | libc::F_SEAL_SEAL,
                    )
                })?;
                let mut command = Command::new(&invocation.interpreter);
                command
                    .args(&invocation.interpreter_arguments)
                    .arg(format!("/proc/self/fd/{}", script.as_raw_fd()))
                    .args(&invocation.arguments)
                    .env_clear()
                    .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
                    .env("HOME", "/root")
                    .env("LC_ALL", "C")
                    .env("DEBIAN_FRONTEND", "noninteractive")
                    .env("DPKG_MAINTSCRIPT_PACKAGE", &invocation.package)
                    .env("DPKG_MAINTSCRIPT_NAME", &invocation.phase)
                    .env("DPKG_MAINTSCRIPT_ARCH", &invocation.architecture)
                    .env("DPKG_ROOT", "/")
                    .stdin(Stdio::null());
                let status = command.status()?;
                if !status.success() {
                    return Err(SpmError::other(format!(
                        "{} {} exited {status}",
                        invocation.package, invocation.phase
                    )));
                }
                Ok(())
            })();
            if let Err(error) = &result {
                eprintln!("{error}");
            }
            unsafe {
                libc::_exit(if result.is_ok() { 0 } else { 125 });
            }
        }
        unsafe {
            libc::close(pipe[0]);
        }
        drop(child_channel);
        let mapping = (|| -> SpmResult<()> {
            let mut ready = [0];
            parent_channel.read_exact(&mut ready)?;
            if ready != *b"R" {
                return Err(SpmError::sandbox("Invalid private identity handshake"));
            }
            let process = std::path::PathBuf::from(format!("/proc/{pid}"));
            fs::write(process.join("uid_map"), "0 65534 1\n")?;
            fs::write(process.join("setgroups"), "deny\n")?;
            fs::write(process.join("gid_map"), "0 65534 1\n")?;
            parent_channel.write_all(b"M")?;
            Ok(())
        })();
        drop(parent_channel);
        if mapping.is_err() {
            unsafe {
                libc::kill(pid, libc::SIGKILL);
            }
        }
        let result = wait(pid);
        unsafe {
            libc::close(pipe[1]);
        }
        check(unsafe { libc::setns(restore.0.as_raw_fd(), libc::CLONE_NEWPID) })?;
        drop(restore);
        mapping?;
        if result? != 0 {
            return Err(SpmError::other(format!(
                "Private {} phase failed for {}; no host fallback",
                invocation.phase, invocation.package
            )));
        }
        Ok(())
    }

    pub fn run(directory: &Path) -> SpmResult<()> {
        let parent = unsafe { libc::getppid() };
        if parent <= 1 {
            return Err(SpmError::other(
                "Compatibility worker requires its live SPM supervisor",
            ));
        }
        check(unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) })?;
        if unsafe { libc::getppid() } != parent {
            return Err(SpmError::other("Worker parent changed"));
        }
        let request = super::super::requests::worker_request(directory)?;
        super::super::requests::register_worker(directory)?;
        let limits = crate::package::sandbox::cgroups::CgroupLimits::script_worker(
            &crate::package::environment::ResourceLimits {
                memory_bytes: 1024 * 1024 * 1024,
                cpu_quota: 100000,
                cpu_period: 100000,
                tasks: 64,
            },
        )?;
        limits.create()?;
        limits.add_pid(std::process::id())?;
        check(unsafe {
            libc::unshare(
                libc::CLONE_NEWNS | libc::CLONE_NEWNET | libc::CLONE_NEWIPC | libc::CLONE_NEWUTS,
            )
        })?;
        mount(
            c"none",
            Path::new("/"),
            None,
            (libc::MS_PRIVATE | libc::MS_REC) as _,
            None,
        )?;
        let runtime = directory.join("runtime");
        fs::create_dir(&runtime)?;
        mount(
            c"tmpfs",
            &runtime,
            Some(c"tmpfs"),
            (libc::MS_NOSUID | libc::MS_NODEV) as _,
            Some(c"size=2G,nr_inodes=100000,mode=0755"),
        )?;
        super::super::staging::copy_tree(&directory.join("input"), &runtime)?;
        for path in [
            "etc",
            "var/lib",
            "var/cache",
            "run",
            "tmp",
            "proc",
            "dev",
            "root",
        ] {
            fs::create_dir_all(runtime.join(path))?;
        }
        fs::write(
            runtime.join("etc/passwd"),
            "root:x:0:0:root:/root:/bin/sh\n",
        )?;
        fs::write(runtime.join("etc/group"), "root:x:0:\n")?;
        for package in request.graph.iter().skip(1).chain(request.graph.first()) {
            if crate::util::hash::hash_dir(&package.object.root)? != package.object.hash {
                return Err(SpmError::other(
                    "Payload changed before lifecycle execution",
                ));
            }
            if let Some(invocation) = request
                .invocations
                .iter()
                .find(|i| i.package == package.object.name && i.phase == "preinst")
            {
                phase(&runtime, invocation)?;
            }
            super::super::staging::copy_tree(&package.object.root, &runtime)?;
            if let Some(invocation) = request
                .invocations
                .iter()
                .find(|i| i.package == package.object.name && i.phase == "postinst")
            {
                phase(&runtime, invocation)?;
            }
        }
        super::super::staging::validate(&runtime)?;
        let output = directory.join("output");
        fs::create_dir(&output)?;
        super::super::staging::copy_tree(&runtime, &output)?;
        super::super::staging::seal_permissions(&output)?;
        drop(limits);
        Ok(())
    }
}

pub fn run(directory: &Path) -> SpmResult<()> {
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        linux::run(directory)
    }
    #[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
    {
        let _ = directory;
        Err(SpmError::other(
            "General script worker currently requires Linux x86_64",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reserved_paths_reject_symlinks_and_hardlinks_without_touching_host_files() {
        use std::os::unix::fs::symlink;
        let temporary = tempfile::tempdir().unwrap();
        let root = temporary.path().join("root");
        let host = temporary.path().join("host");
        fs::create_dir(&root).unwrap();
        fs::create_dir(&host).unwrap();
        fs::write(host.join("null"), b"untouched").unwrap();
        symlink(&host, root.join("dev")).unwrap();
        assert!(device_placeholder(&root, "null").is_err());
        assert_eq!(fs::read(host.join("null")).unwrap(), b"untouched");
        fs::remove_file(root.join("dev")).unwrap();
        fs::create_dir(root.join("dev")).unwrap();
        symlink(host.join("null"), root.join("dev/null")).unwrap();
        assert!(device_placeholder(&root, "null").is_err());
        fs::remove_file(root.join("dev/null")).unwrap();
        fs::hard_link(host.join("null"), root.join("dev/null")).unwrap();
        assert!(device_placeholder(&root, "null").is_err());
        assert_eq!(fs::read(host.join("null")).unwrap(), b"untouched");
        symlink(&host, root.join("proc")).unwrap();
        assert!(reserved_directory(&root, "proc").is_err());
    }
}
