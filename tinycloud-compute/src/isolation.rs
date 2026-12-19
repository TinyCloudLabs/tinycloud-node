//! Process isolation for `compute-worker`, applied before the worker reads
//! its request or starts any thread, and filesystem isolation applied before
//! loading a precompiled module (and before reading untrusted bytes when
//! compiling).

use rustix::process::{getrlimit, setrlimit, Resource, Rlimit};

use crate::worker::{IsolationReport, NetworkIsolation, WorkerError};

/// File descriptors a worker may hold.
const MAX_OPEN_FILES: u64 = 64;

pub(crate) fn apply(policy: NetworkIsolation) -> Result<IsolationReport, WorkerError> {
    let network_namespace = enter_empty_namespaces();
    if !network_namespace && policy == NetworkIsolation::Required {
        return Err(WorkerError::Isolation(
            "network namespace isolation is required and could not be entered".into(),
        ));
    }
    let no_new_privs = set_no_new_privs();
    for (resource, limit) in [(Resource::Core, 0), (Resource::Nofile, MAX_OPEN_FILES)] {
        setrlimit(
            resource,
            Rlimit {
                current: Some(limit),
                maximum: Some(limit),
            },
        )
        .map_err(|e| WorkerError::Isolation(format!("setrlimit {resource:?}: {e}")))?;
    }
    Ok(IsolationReport {
        network_namespace,
        no_new_privs,
        rlimits: true,
        filesystem_isolated: false,
        landlock: false,
    })
}

/// Applies CPU, file-size and address-space resource caps for a compile
/// worker before reading untrusted WebAssembly bytes.
pub(crate) fn apply_compile_rlimits(
    max_memory_bytes: u64,
    max_duration_ms: u64,
) -> Result<(), WorkerError> {
    let cpu_secs = max_duration_ms.div_ceil(1000).max(1);
    set_capped_rlimit(Resource::Fsize, 0)?;
    set_capped_rlimit(Resource::Cpu, cpu_secs)?;
    set_capped_rlimit(Resource::As, max_memory_bytes)?;
    Ok(())
}

fn set_capped_rlimit(resource: Resource, requested: u64) -> Result<(), WorkerError> {
    let existing = getrlimit(resource);
    let cap = match existing.maximum {
        Some(hard) => requested.min(hard),
        None => requested,
    };
    setrlimit(
        resource,
        Rlimit {
            current: Some(cap),
            maximum: Some(cap),
        },
    )
    .map_err(|e| WorkerError::Isolation(format!("setrlimit {resource:?}: {e}")))
}

/// The filesystem lockdown a worker applied.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct FilesystemLock {
    /// The filesystem and syscall lockdown is in force.
    pub(crate) isolated: bool,
    /// The kernel accepted the deny-all Landlock ruleset.
    pub(crate) landlock: bool,
}

impl FilesystemLock {
    /// Records this lockdown in the worker's isolation report.
    pub(crate) fn record(self, report: &mut IsolationReport) {
        report.filesystem_isolated = self.isolated;
        report.landlock = self.landlock;
    }
}

/// Locks down the filesystem and syscall surface for the worker.
///
/// On Linux this always fails closed regardless of `NetworkIsolation`, stacking
/// a deny-all Landlock ruleset (when supported by the kernel, including ABI v6
/// signal/abstract-socket scoping) with a mandatory `TSYNC` seccomp-bpf syscall
/// allowlist. Whether the kernel accepted the Landlock ruleset is reported in
/// [`FilesystemLock::landlock`].
pub(crate) fn lock_filesystem(
    policy: NetworkIsolation,
    allow_threads: bool,
) -> Result<FilesystemLock, WorkerError> {
    lock_filesystem_platform(policy, allow_threads)
}

#[cfg(target_os = "linux")]
fn lock_filesystem_platform(
    _policy: NetworkIsolation,
    allow_threads: bool,
) -> Result<FilesystemLock, WorkerError> {
    if !set_no_new_privs() {
        return Err(WorkerError::Isolation(
            "failed to set PR_SET_NO_NEW_PRIVS before worker lockdown".into(),
        ));
    }
    let landlock = apply_landlock_deny_all()?;
    apply_seccomp_allowlist(allow_threads)?;
    Ok(FilesystemLock {
        isolated: true,
        landlock,
    })
}

#[cfg(not(target_os = "linux"))]
fn lock_filesystem_platform(
    policy: NetworkIsolation,
    _allow_threads: bool,
) -> Result<FilesystemLock, WorkerError> {
    if policy == NetworkIsolation::Required {
        return Err(WorkerError::Isolation(
            "filesystem isolation is required and needs Linux".into(),
        ));
    }
    Ok(FilesystemLock::default())
}

#[cfg(target_os = "linux")]
fn is_landlock_probe_unavailable(errno: Option<libc::c_int>) -> bool {
    matches!(errno, Some(libc::ENOSYS | libc::EOPNOTSUPP | libc::EPERM))
}

#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
fn apply_landlock_deny_all() -> Result<bool, WorkerError> {
    const SYS_LANDLOCK_CREATE_RULESET: libc::c_long = 444;
    const SYS_LANDLOCK_RESTRICT_SELF: libc::c_long = 446;
    const LANDLOCK_CREATE_RULESET_VERSION: libc::c_uint = 1;
    const LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET: u64 = 1 << 0;
    const LANDLOCK_SCOPE_SIGNAL: u64 = 1 << 1;

    #[repr(C)]
    struct LandlockRulesetAttrV1 {
        handled_access_fs: u64,
    }

    #[repr(C)]
    struct LandlockRulesetAttrV4 {
        handled_access_fs: u64,
        handled_access_net: u64,
    }

    #[repr(C)]
    struct LandlockRulesetAttrV6 {
        handled_access_fs: u64,
        handled_access_net: u64,
        scoped: u64,
    }

    // SAFETY: `landlock_create_ruleset` with `NULL, 0, LANDLOCK_CREATE_RULESET_VERSION`
    // is a read-only kernel ABI version probe that reads no pointers.
    let abi = unsafe {
        libc::syscall(
            SYS_LANDLOCK_CREATE_RULESET,
            std::ptr::null::<libc::c_void>(),
            0usize,
            LANDLOCK_CREATE_RULESET_VERSION,
        )
    };
    if abi < 0 {
        let err = std::io::Error::last_os_error();
        if is_landlock_probe_unavailable(err.raw_os_error()) {
            return Ok(false);
        }
        return Err(WorkerError::Isolation(format!(
            "landlock ABI probe failed: {err}"
        )));
    }
    if abi < 1 {
        return Ok(false);
    }

    let mut handled_access_fs: u64 = (1u64 << 13) - 1;
    if abi >= 2 {
        handled_access_fs |= 1u64 << 13;
    }
    if abi >= 3 {
        handled_access_fs |= 1u64 << 14;
    }
    if abi >= 5 {
        handled_access_fs |= 1u64 << 15;
    }

    // SAFETY: `LandlockRulesetAttrV{1,4,6}` match the Linux UAPI
    // `struct landlock_ruleset_attr` layout for their respective ABI versions,
    // and the exact struct size is passed.
    let ruleset_fd = if abi >= 6 {
        let attr = LandlockRulesetAttrV6 {
            handled_access_fs,
            handled_access_net: 0b11,
            scoped: LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET | LANDLOCK_SCOPE_SIGNAL,
        };
        unsafe {
            libc::syscall(
                SYS_LANDLOCK_CREATE_RULESET,
                (&raw const attr).cast::<libc::c_void>(),
                std::mem::size_of::<LandlockRulesetAttrV6>(),
                0usize,
            )
        }
    } else if abi >= 4 {
        let attr = LandlockRulesetAttrV4 {
            handled_access_fs,
            handled_access_net: 0b11,
        };
        unsafe {
            libc::syscall(
                SYS_LANDLOCK_CREATE_RULESET,
                (&raw const attr).cast::<libc::c_void>(),
                std::mem::size_of::<LandlockRulesetAttrV4>(),
                0usize,
            )
        }
    } else {
        let attr = LandlockRulesetAttrV1 { handled_access_fs };
        unsafe {
            libc::syscall(
                SYS_LANDLOCK_CREATE_RULESET,
                (&raw const attr).cast::<libc::c_void>(),
                std::mem::size_of::<LandlockRulesetAttrV1>(),
                0usize,
            )
        }
    };
    if ruleset_fd < 0 {
        let err = std::io::Error::last_os_error();
        return Err(WorkerError::Isolation(format!(
            "landlock_create_ruleset (ABI {abi}) failed: {err}"
        )));
    }
    let fd = ruleset_fd as libc::c_int;

    // SAFETY: `fd` is a valid ruleset file descriptor returned by
    // `landlock_create_ruleset`, `no_new_privs` is already set, and no path rules
    // are added so all handled filesystem operations are denied.
    let restricted = unsafe { libc::syscall(SYS_LANDLOCK_RESTRICT_SELF, fd, 0usize) };
    let restrict_err = std::io::Error::last_os_error();
    // SAFETY: `fd` is owned exclusively by this function and closed once.
    unsafe {
        libc::close(fd);
    }
    if restricted != 0 {
        return Err(WorkerError::Isolation(format!(
            "landlock_restrict_self (ABI {abi}) failed: {restrict_err}"
        )));
    }
    Ok(true)
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
fn build_seccomp_filter(self_pid: u32, allow_threads: bool) -> Option<Vec<libc::sock_filter>> {
    #[cfg(target_arch = "x86_64")]
    const AUDIT_ARCH: u32 = 0xc000_003e;
    #[cfg(target_arch = "aarch64")]
    const AUDIT_ARCH: u32 = 0xc000_00b7;

    const BPF_LD_W_ABS: u16 = (libc::BPF_LD | libc::BPF_W | libc::BPF_ABS) as u16;
    const BPF_ALU_AND_K: u16 = (libc::BPF_ALU | libc::BPF_AND | libc::BPF_K) as u16;
    const BPF_JMP_JEQ_K: u16 = (libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K) as u16;
    const BPF_RET_K: u16 = (libc::BPF_RET | libc::BPF_K) as u16;
    const SECCOMP_RET_KILL_PROCESS: u32 = 0x8000_0000;
    const SECCOMP_RET_ERRNO_EPERM: u32 = 0x0005_0000 | (libc::EPERM as u32);
    const SECCOMP_RET_ERRNO_ENOSYS: u32 = 0x0005_0000 | (libc::ENOSYS as u32);

    // `SYS_clone3` is 435 on both x86_64 and aarch64 Linux.
    const SYS_CLONE3: u32 = 435;
    const CLONE_NEWTIME: u32 = 0x0000_0080;
    const FORBIDDEN_CLONE_FLAGS: u32 = (libc::CLONE_NEWNS
        | libc::CLONE_NEWUTS
        | libc::CLONE_NEWIPC
        | libc::CLONE_NEWUSER
        | libc::CLONE_NEWPID
        | libc::CLONE_NEWNET
        | libc::CLONE_NEWCGROUP) as u32
        | CLONE_NEWTIME;
    const REQUIRED_THREAD_CLONE_FLAGS: u32 = (libc::CLONE_VM | libc::CLONE_THREAD) as u32;

    #[derive(Clone, Copy)]
    enum JumpTarget {
        Rel(u8),
        Allow,
        Eperm,
        Enosys,
    }

    enum Insn {
        Stmt {
            code: u16,
            k: u32,
        },
        Jump {
            code: u16,
            k: u32,
            jt: JumpTarget,
            jf: JumpTarget,
        },
    }

    let stmt = |code: u16, k: u32| Insn::Stmt { code, k };
    let jump = |code: u16, k: u32, jt: JumpTarget, jf: JumpTarget| Insn::Jump { code, k, jt, jf };

    let mut allowed: Vec<libc::c_long> = vec![
        libc::SYS_read,
        libc::SYS_write,
        libc::SYS_readv,
        libc::SYS_writev,
        libc::SYS_close,
        libc::SYS_fstat,
        #[cfg(target_arch = "x86_64")]
        libc::SYS_poll,
        libc::SYS_ppoll,
        libc::SYS_fcntl,
        libc::SYS_mmap,
        libc::SYS_munmap,
        libc::SYS_mprotect,
        libc::SYS_madvise,
        libc::SYS_brk,
        libc::SYS_mremap,
        libc::SYS_rt_sigaction,
        libc::SYS_rt_sigprocmask,
        libc::SYS_rt_sigreturn,
        libc::SYS_sigaltstack,
        libc::SYS_futex,
        libc::SYS_sched_yield,
        libc::SYS_nanosleep,
        libc::SYS_clock_nanosleep,
        libc::SYS_clock_gettime,
        libc::SYS_getrandom,
        libc::SYS_getpid,
        libc::SYS_gettid,
        libc::SYS_rseq,
        libc::SYS_membarrier,
        libc::SYS_restart_syscall,
        libc::SYS_exit,
        libc::SYS_exit_group,
    ];
    if allow_threads {
        allowed.push(libc::SYS_set_robust_list);
        allowed.push(libc::SYS_sched_getaffinity);
    }

    let mut insns = Vec::with_capacity(allowed.len() + 24);
    // seccomp_data.arch is at offset 4.
    insns.push(stmt(BPF_LD_W_ABS, 4));
    insns.push(jump(
        BPF_JMP_JEQ_K,
        AUDIT_ARCH,
        JumpTarget::Rel(1),
        JumpTarget::Rel(0),
    ));
    insns.push(stmt(BPF_RET_K, SECCOMP_RET_KILL_PROCESS));
    // seccomp_data.nr is at offset 0.
    insns.push(stmt(BPF_LD_W_ABS, 0));

    for nr in allowed {
        insns.push(jump(
            BPF_JMP_JEQ_K,
            nr as u32,
            JumpTarget::Allow,
            JumpTarget::Rel(0),
        ));
    }

    if allow_threads {
        // Return ENOSYS for clone3 so glibc falls back to clone, where flags
        // are directly inspectable in seccomp_data.args[0].
        insns.push(jump(
            BPF_JMP_JEQ_K,
            SYS_CLONE3,
            JumpTarget::Enosys,
            JumpTarget::Rel(0),
        ));
        // Only allow in-process threads (CLONE_VM | CLONE_THREAD) with zero
        // namespace flags. Skip the 8-instruction clone check if nr != SYS_clone.
        insns.push(jump(
            BPF_JMP_JEQ_K,
            libc::SYS_clone as u32,
            JumpTarget::Rel(0),
            JumpTarget::Rel(8),
        ));
        insns.push(stmt(BPF_LD_W_ABS, 20));
        insns.push(jump(
            BPF_JMP_JEQ_K,
            0,
            JumpTarget::Rel(0),
            JumpTarget::Eperm,
        ));
        insns.push(stmt(BPF_LD_W_ABS, 16));
        insns.push(stmt(BPF_ALU_AND_K, FORBIDDEN_CLONE_FLAGS));
        insns.push(jump(
            BPF_JMP_JEQ_K,
            0,
            JumpTarget::Rel(0),
            JumpTarget::Eperm,
        ));
        insns.push(stmt(BPF_LD_W_ABS, 16));
        insns.push(stmt(BPF_ALU_AND_K, REQUIRED_THREAD_CLONE_FLAGS));
        insns.push(jump(
            BPF_JMP_JEQ_K,
            REQUIRED_THREAD_CLONE_FLAGS,
            JumpTarget::Allow,
            JumpTarget::Eperm,
        ));
    }

    // Pin tgkill(tgid, tid, sig) strictly to this process's own tgid.
    insns.push(jump(
        BPF_JMP_JEQ_K,
        libc::SYS_tgkill as u32,
        JumpTarget::Rel(0),
        JumpTarget::Eperm,
    ));
    insns.push(stmt(BPF_LD_W_ABS, 20));
    insns.push(jump(
        BPF_JMP_JEQ_K,
        0,
        JumpTarget::Rel(0),
        JumpTarget::Eperm,
    ));
    insns.push(stmt(BPF_LD_W_ABS, 16));
    insns.push(jump(
        BPF_JMP_JEQ_K,
        self_pid,
        JumpTarget::Allow,
        JumpTarget::Eperm,
    ));

    let eperm_idx = insns.len();
    insns.push(stmt(BPF_RET_K, SECCOMP_RET_ERRNO_EPERM));
    let enosys_idx = insns.len();
    insns.push(stmt(BPF_RET_K, SECCOMP_RET_ERRNO_ENOSYS));
    let allow_idx = insns.len();
    insns.push(stmt(BPF_RET_K, libc::SECCOMP_RET_ALLOW));

    let mut filter = Vec::with_capacity(insns.len());
    for (idx, insn) in insns.into_iter().enumerate() {
        let resolve = |target: JumpTarget| -> Option<u8> {
            match target {
                JumpTarget::Rel(delta) => Some(delta),
                JumpTarget::Allow => u8::try_from(allow_idx.checked_sub(idx + 1)?).ok(),
                JumpTarget::Eperm => u8::try_from(eperm_idx.checked_sub(idx + 1)?).ok(),
                JumpTarget::Enosys => u8::try_from(enosys_idx.checked_sub(idx + 1)?).ok(),
            }
        };
        let encoded = match insn {
            Insn::Stmt { code, k } => libc::sock_filter {
                code,
                jt: 0,
                jf: 0,
                k,
            },
            Insn::Jump { code, k, jt, jf } => libc::sock_filter {
                code,
                jt: resolve(jt)?,
                jf: resolve(jf)?,
                k,
            },
        };
        filter.push(encoded);
    }
    Some(filter)
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
#[allow(unsafe_code)]
fn apply_seccomp_allowlist(allow_threads: bool) -> Result<(), WorkerError> {
    const SECCOMP_SET_MODE_FILTER: libc::c_uint = 1;
    const SECCOMP_FILTER_FLAG_TSYNC: libc::c_uint = 1;

    // SAFETY: `getpid()` always succeeds and returns the caller's tgid.
    let pid_raw = unsafe { libc::getpid() };
    let self_pid = u32::try_from(pid_raw)
        .map_err(|_| WorkerError::Isolation("invalid negative process id".into()))?;
    let mut filter = build_seccomp_filter(self_pid, allow_threads)
        .ok_or_else(|| WorkerError::Isolation("seccomp filter exceeded jump range".into()))?;
    let len = u16::try_from(filter.len())
        .map_err(|_| WorkerError::Isolation("seccomp filter length overflow".into()))?;
    let prog = libc::sock_fprog {
        len,
        filter: filter.as_mut_ptr(),
    };
    // SAFETY: `prog` points to a valid `sock_fprog` whose `filter` buffer
    // outlives the syscall, and `no_new_privs` is already set on the process.
    // `SECCOMP_FILTER_FLAG_TSYNC` fails closed if another thread already exists
    // and cannot be synchronized.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_seccomp,
            SECCOMP_SET_MODE_FILTER,
            SECCOMP_FILTER_FLAG_TSYNC,
            (&raw const prog).cast::<libc::c_void>(),
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        let err = std::io::Error::last_os_error();
        Err(WorkerError::Isolation(format!(
            "seccomp(SECCOMP_SET_MODE_FILTER | TSYNC) failed: {err}"
        )))
    }
}

#[cfg(all(
    target_os = "linux",
    not(any(target_arch = "x86_64", target_arch = "aarch64"))
))]
fn apply_seccomp_allowlist(_allow_threads: bool) -> Result<(), WorkerError> {
    Err(WorkerError::Isolation(
        "seccomp-bpf allowlist is only supported on x86_64 and aarch64 Linux".into(),
    ))
}

#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
fn enter_empty_namespaces() -> bool {
    use rustix::thread::UnshareFlags;
    // SAFETY: `unshare` with CLONE_NEWUSER requires a single-threaded caller
    // and changes process-wide state other threads could observe. The worker
    // calls this first thing in `serve_stdio` / `serve_compile_stdio`, before
    // it starts any thread, and it holds no file descriptors besides stdio
    // that a namespace change affects.
    unsafe { rustix::thread::unshare_unsafe(UnshareFlags::NEWUSER | UnshareFlags::NEWNET) }.is_ok()
}

#[cfg(not(target_os = "linux"))]
fn enter_empty_namespaces() -> bool {
    false
}

#[cfg(target_os = "linux")]
fn set_no_new_privs() -> bool {
    rustix::thread::set_no_new_privs(true).is_ok()
}

#[cfg(not(target_os = "linux"))]
fn set_no_new_privs() -> bool {
    false
}

#[cfg(test)]
mod tests {
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    #[test]
    fn seccomp_filter_program_has_valid_jump_offsets_and_signal_bounds() {
        for allow_threads in [false, true] {
            let filter = super::build_seccomp_filter(4242, allow_threads).unwrap();
            let allow_idx = filter.len() - 1;
            let enosys_idx = filter.len() - 2;
            let eperm_idx = filter.len() - 3;
            assert_eq!(filter[allow_idx].k, libc::SECCOMP_RET_ALLOW);
            assert_eq!(filter[enosys_idx].k, 0x0005_0000 | (libc::ENOSYS as u32));
            assert_eq!(filter[eperm_idx].k, 0x0005_0000 | (libc::EPERM as u32));

            let bpf_jmp = (libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K) as u16;
            for (idx, insn) in filter.iter().enumerate() {
                if insn.code == bpf_jmp {
                    assert!(idx + 1 + usize::from(insn.jt) < filter.len(), "idx {idx}");
                    assert!(idx + 1 + usize::from(insn.jf) < filter.len(), "idx {idx}");
                }
                assert!(
                    !(insn.code == bpf_jmp && insn.k == libc::SYS_kill as u32),
                    "SYS_kill must never be allowed"
                );
            }
            assert!(filter.iter().any(|insn| insn.code == bpf_jmp
                && insn.k == 4242
                && usize::from(insn.jt)
                    + 1
                    + filter.iter().position(|x| std::ptr::eq(x, insn)).unwrap()
                    == allow_idx));
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn landlock_probe_error_classification_allows_seccomp_fallback() {
        for errno in [libc::ENOSYS, libc::EOPNOTSUPP, libc::EPERM] {
            assert!(
                super::is_landlock_probe_unavailable(Some(errno)),
                "expected errno {errno} to fall back to seccomp-bpf"
            );
        }
        for errno in [
            Some(libc::EINVAL),
            Some(libc::EACCES),
            Some(libc::ENOMEM),
            None,
        ] {
            assert!(
                !super::is_landlock_probe_unavailable(errno),
                "expected errno {errno:?} to fail closed"
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[allow(unsafe_code)]
    fn child_lock_filesystem_probe() {
        if std::env::var_os("TINYCLOUD_ISOLATION_PROBE").is_none() {
            return;
        }
        assert!(std::fs::metadata("/etc/hosts").is_ok());
        // BestEffort still enforces Linux FS and seccomp-bpf lockdown.
        let lock =
            super::lock_filesystem(crate::worker::NetworkIsolation::BestEffort, false).unwrap();
        assert!(lock.isolated);
        let err = std::fs::File::open("/etc/hosts").unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied, "{err:?}");

        // `kill` is denied with EPERM.
        let self_pid = unsafe { libc::getpid() };
        assert_eq!(unsafe { libc::kill(self_pid, 0) }, -1);
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::EPERM)
        );

        // `tgkill` targeting another tgid is denied with EPERM.
        let other_tgid = unsafe { libc::getppid() }.max(1);
        let other_target = if other_tgid == self_pid {
            self_pid + 1
        } else {
            other_tgid
        };
        assert_eq!(
            unsafe { libc::syscall(libc::SYS_tgkill, other_target, other_target, 0) },
            -1
        );
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::EPERM)
        );

        // `tgkill` targeting our own tgid with signal 0 succeeds.
        let tid = unsafe { libc::syscall(libc::SYS_gettid) };
        assert_eq!(
            unsafe { libc::syscall(libc::SYS_tgkill, self_pid, tid, 0) },
            0
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn lock_filesystem_blocks_host_file_reads_in_child() {
        let exe = std::env::current_exe().unwrap();
        let status = std::process::Command::new(exe)
            .args([
                "--exact",
                "isolation::tests::child_lock_filesystem_probe",
                "--nocapture",
            ])
            .env("TINYCLOUD_ISOLATION_PROBE", "1")
            .status()
            .unwrap();
        assert!(status.success(), "{status}");
    }
}
