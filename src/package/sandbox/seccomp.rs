// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 astech team

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod imp {
    use std::sync::Arc;

    const BPF_LD: u16 = 0x00;
    const BPF_JMP: u16 = 0x05;
    const BPF_RET: u16 = 0x06;
    const BPF_W: u16 = 0x00;
    const BPF_ABS: u16 = 0x20;
    const BPF_JEQ: u16 = 0x10;
    const BPF_K: u16 = 0x00;

    const SECCOMP_RET_KILL_PROCESS: u32 = 0x80000000;
    const SECCOMP_RET_ALLOW: u32 = 0x7fff0000;

    #[cfg(target_arch = "x86_64")]
    const AUDIT_ARCH: u32 = 0xc000003e;
    #[cfg(target_arch = "aarch64")]
    const AUDIT_ARCH: u32 = 0xc00000b7;
    #[cfg(target_arch = "arm")]
    const AUDIT_ARCH: u32 = 0x40000028;
    #[cfg(target_arch = "x86")]
    const AUDIT_ARCH: u32 = 0x40000006;
    #[cfg(target_arch = "riscv64")]
    const AUDIT_ARCH: u32 = 0xc00000f3;

    #[repr(C)]
    struct sock_filter {
        code: u16,
        jt: u8,
        jf: u8,
        k: u32,
    }

    #[repr(C)]
    struct sock_fprog {
        len: u16,
        filter: *const sock_filter,
    }

    fn build_bpf_program() -> Vec<sock_filter> {
        let allowed: &[libc::c_long] = &[
            libc::SYS_read,
            libc::SYS_write,
            libc::SYS_close,
            libc::SYS_openat,
            libc::SYS_fstat,
            libc::SYS_newfstatat,
            libc::SYS_lseek,
            libc::SYS_pread64,
            libc::SYS_mmap,
            libc::SYS_mprotect,
            libc::SYS_munmap,
            libc::SYS_brk,
            libc::SYS_rt_sigaction,
            libc::SYS_rt_sigprocmask,
            libc::SYS_rt_sigreturn,
            libc::SYS_ioctl,
            libc::SYS_readv,
            libc::SYS_writev,
            libc::SYS_access,
            libc::SYS_pipe,
            libc::SYS_pipe2,
            libc::SYS_dup,
            libc::SYS_dup2,
            libc::SYS_fcntl,
            libc::SYS_poll,
            libc::SYS_ppoll,
            libc::SYS_select,
            libc::SYS_futex,
            libc::SYS_set_tid_address,
            libc::SYS_set_robust_list,
            libc::SYS_rseq,
            libc::SYS_prlimit64,
            libc::SYS_getrandom,
            libc::SYS_clock_gettime,
            libc::SYS_nanosleep,
            libc::SYS_clock_nanosleep,
            libc::SYS_getpid,
            libc::SYS_getppid,
            // Shell startup may inspect an inherited stdin socket. This does
            // not permit socket creation, connection or network transmission.
            libc::SYS_getpeername,
            libc::SYS_gettid,
            libc::SYS_getuid,
            libc::SYS_geteuid,
            libc::SYS_getgid,
            libc::SYS_getegid,
            libc::SYS_getresuid,
            libc::SYS_getresgid,
            libc::SYS_getgroups,
            libc::SYS_getpgrp,
            libc::SYS_getpgid,
            libc::SYS_getsid,
            libc::SYS_faccessat,
            libc::SYS_faccessat2,
            libc::SYS_fadvise64,
            libc::SYS_uname,
            libc::SYS_readlink,
            libc::SYS_readlinkat,
            libc::SYS_getcwd,
            libc::SYS_chdir,
            libc::SYS_getdents64,
            libc::SYS_execve,
            libc::SYS_exit,
            libc::SYS_exit_group,
            libc::SYS_wait4,
            libc::SYS_clone,
            libc::SYS_sched_yield,
            libc::SYS_fsync,
            libc::SYS_fdatasync,
            libc::SYS_ftruncate,
            libc::SYS_unlinkat,
            libc::SYS_mkdirat,
            libc::SYS_renameat,
            libc::SYS_statfs,
            libc::SYS_getrlimit,
            libc::SYS_sigaltstack,
            libc::SYS_restart_syscall,
            libc::SYS_madvise,
        ];
        let mut prog = vec![
            sock_filter {
                code: BPF_LD | BPF_W | BPF_ABS,
                jt: 0,
                jf: 0,
                k: 4,
            },
            sock_filter {
                code: BPF_JMP | BPF_JEQ | BPF_K,
                jt: 1,
                jf: 0,
                k: AUDIT_ARCH,
            },
            sock_filter {
                code: BPF_RET | BPF_K,
                jt: 0,
                jf: 0,
                k: SECCOMP_RET_KILL_PROCESS,
            },
            sock_filter {
                code: BPF_LD | BPF_W | BPF_ABS,
                jt: 0,
                jf: 0,
                k: 0,
            },
        ];
        #[cfg(target_arch = "x86_64")]
        let extra = &[libc::SYS_arch_prctl];
        #[cfg(not(target_arch = "x86_64"))]
        let extra: &[libc::c_long] = &[];
        for &number in allowed.iter().chain(extra) {
            prog.push(sock_filter {
                code: BPF_JMP | BPF_JEQ | BPF_K,
                jt: 0,
                jf: 1,
                k: number as u32,
            });
            prog.push(sock_filter {
                code: BPF_RET | BPF_K,
                jt: 0,
                jf: 0,
                k: SECCOMP_RET_ALLOW,
            });
        }
        prog.push(sock_filter {
            code: BPF_RET | BPF_K,
            jt: 0,
            jf: 0,
            k: SECCOMP_RET_KILL_PROCESS,
        });

        prog
    }

    pub struct SeccompProfile {
        filter: Arc<Vec<sock_filter>>,
    }

    impl SeccompProfile {
        pub fn default_allowlist() -> Self {
            let prog = build_bpf_program();
            Self {
                filter: Arc::new(prog),
            }
        }

        pub fn apply(&self) -> Result<(), std::io::Error> {
            let fprog = sock_fprog {
                len: self.filter.len() as u16,
                filter: self.filter.as_ptr(),
            };

            let ret = unsafe {
                libc::prctl(
                    libc::PR_SET_SECCOMP,
                    libc::SECCOMP_MODE_FILTER,
                    &fprog as *const sock_fprog,
                )
            };
            if ret != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        }
    }

    impl Clone for SeccompProfile {
        fn clone(&self) -> Self {
            Self {
                filter: Arc::clone(&self.filter),
            }
        }
    }
}

#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
mod imp {
    pub struct SeccompProfile;

    impl SeccompProfile {
        pub fn default_allowlist() -> Self {
            Self
        }

        pub fn apply(&self) -> Result<(), std::io::Error> {
            Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "seccomp policy is supported on Linux x86_64 only",
            ))
        }
    }

    impl Clone for SeccompProfile {
        fn clone(&self) -> Self {
            Self
        }
    }
}

pub use imp::SeccompProfile;
