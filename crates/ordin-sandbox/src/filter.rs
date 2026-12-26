// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! The system calls a confined process may make.
//!
//! One filter allows a fixed list and kills the process for anything else.
//! Others, stacked on it, refuse some uses of allowed calls with an error,
//! so that a library that only probes gets an answer instead of dying:
//! `clone3`, whose flags a filter can't read, says it doesn't exist, and
//! glibc then falls back to `clone`, which may only make threads; sockets
//! are refused except, for network access, Internet ones; `ioctl` and
//! `prctl` take only a few harmless requests; and resource limits may be
//! read, not set. When filters stack, the kernel takes the strictest
//! answer, so a call one of them refuses is refused.

use std::collections::BTreeMap;

use seccompiler::{
    BpfProgram, SeccompAction, SeccompCmpArgLen, SeccompCmpOp, SeccompCondition, SeccompFilter,
    SeccompRule, TargetArch,
};

#[cfg(test)]
mod tests;

#[cfg(target_arch = "x86_64")]
const ARCH: TargetArch = TargetArch::x86_64;
#[cfg(target_arch = "aarch64")]
const ARCH: TargetArch = TargetArch::aarch64;
#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
compile_error!("Ordin runs on x86_64 and aarch64 only");

/// Calls every confined process may make: memory, threads, time, signals
/// to itself, reading and writing the descriptors it holds, and files,
/// which Landlock limits further.
const COMMON: &[libc::c_long] = &[
    // Descriptors it holds.
    libc::SYS_read,
    libc::SYS_write,
    libc::SYS_readv,
    libc::SYS_writev,
    libc::SYS_pread64,
    libc::SYS_pwrite64,
    libc::SYS_lseek,
    libc::SYS_close,
    libc::SYS_fstat,
    libc::SYS_newfstatat,
    libc::SYS_statx,
    libc::SYS_fstatfs,
    libc::SYS_fcntl,
    libc::SYS_dup,
    libc::SYS_dup3,
    libc::SYS_ioctl,
    libc::SYS_ppoll,
    libc::SYS_epoll_create1,
    libc::SYS_epoll_ctl,
    libc::SYS_epoll_pwait,
    libc::SYS_epoll_pwait2,
    libc::SYS_eventfd2,
    // Its socket to the one that started it.
    libc::SYS_sendmsg,
    libc::SYS_recvmsg,
    libc::SYS_sendto,
    libc::SYS_recvfrom,
    libc::SYS_shutdown,
    libc::SYS_getsockopt,
    libc::SYS_setsockopt,
    libc::SYS_socket,
    // A connected pair of Unix sockets, to itself only: tokio's signal
    // driver makes one with every runtime that has I/O (ORD-430). Other
    // families are refused below.
    libc::SYS_socketpair,
    // Files, as far as Landlock lets it.
    libc::SYS_openat,
    libc::SYS_getdents64,
    libc::SYS_readlinkat,
    libc::SYS_faccessat,
    libc::SYS_faccessat2,
    libc::SYS_mkdirat,
    libc::SYS_unlinkat,
    libc::SYS_renameat2,
    libc::SYS_linkat,
    libc::SYS_fchmod,
    libc::SYS_fchmodat,
    libc::SYS_ftruncate,
    libc::SYS_fallocate,
    libc::SYS_fsync,
    libc::SYS_fdatasync,
    // An advisory lock on a file it holds open, as a downloads directory
    // takes against a second download into it.
    libc::SYS_flock,
    libc::SYS_getcwd,
    // Memory.
    libc::SYS_mmap,
    libc::SYS_munmap,
    libc::SYS_mprotect,
    libc::SYS_mremap,
    libc::SYS_madvise,
    libc::SYS_brk,
    libc::SYS_membarrier,
    // Threads, and signals to itself.
    libc::SYS_clone,
    libc::SYS_clone3,
    libc::SYS_futex,
    libc::SYS_set_robust_list,
    libc::SYS_rseq,
    libc::SYS_sched_yield,
    libc::SYS_sched_getaffinity,
    libc::SYS_rt_sigaction,
    libc::SYS_rt_sigprocmask,
    libc::SYS_rt_sigreturn,
    libc::SYS_sigaltstack,
    libc::SYS_tgkill,
    libc::SYS_restart_syscall,
    libc::SYS_exit,
    libc::SYS_exit_group,
    // Time and randomness.
    libc::SYS_clock_gettime,
    libc::SYS_clock_getres,
    libc::SYS_clock_nanosleep,
    libc::SYS_nanosleep,
    libc::SYS_gettimeofday,
    libc::SYS_getrandom,
    // Who it is.
    libc::SYS_getpid,
    libc::SYS_gettid,
    libc::SYS_getppid,
    libc::SYS_getuid,
    libc::SYS_geteuid,
    libc::SYS_getgid,
    libc::SYS_getegid,
    libc::SYS_uname,
    libc::SYS_prlimit64,
    // Its own name and filters: a new filter only restricts it more.
    libc::SYS_prctl,
    libc::SYS_seccomp,
];

/// The older forms x86_64 still has, which libraries there may call. The
/// C library there makes `mkdir`, `unlink` and the other calls on a path
/// with the older call, not its `*at` form, and rustix makes `open` and
/// `access` so. Each does what its `*at` form,
/// allowed above, does, through the same checks in the kernel, so Landlock
/// and the empty root confine it the same way: allowing it gives a helper
/// that calls `std::fs::create_dir` an error to handle, where refusing it
/// would kill the helper.
#[cfg(target_arch = "x86_64")]
const OLDER: &[libc::c_long] = &[
    libc::SYS_poll,
    libc::SYS_epoll_wait,
    libc::SYS_dup2,
    libc::SYS_renameat,
    libc::SYS_getrlimit,
    libc::SYS_open,
    libc::SYS_mkdir,
    libc::SYS_rmdir,
    libc::SYS_unlink,
    libc::SYS_rename,
    libc::SYS_link,
    libc::SYS_access,
    libc::SYS_readlink,
    libc::SYS_chmod,
];
#[cfg(target_arch = "aarch64")]
const OLDER: &[libc::c_long] = &[libc::SYS_renameat];

/// Calls only network access needs: connecting, and name lookups, which
/// send several queries at once.
const NETWORK: &[libc::c_long] = &[
    libc::SYS_connect,
    libc::SYS_getsockname,
    libc::SYS_getpeername,
    libc::SYS_sendmmsg,
    libc::SYS_recvmmsg,
];

/// The flags that would make a process or a namespace, not a thread.
const NAMESPACES: &[u64] = &[
    libc::CLONE_NEWNS as u64,
    libc::CLONE_NEWUSER as u64,
    libc::CLONE_NEWPID as u64,
    libc::CLONE_NEWNET as u64,
    libc::CLONE_NEWIPC as u64,
    libc::CLONE_NEWUTS as u64,
    libc::CLONE_NEWCGROUP as u64,
];

/// The `ioctl` requests allowed: blocking or not, closing on exec or not,
/// and how much is waiting to be read. Their type is the C library's, so
/// they are widened when the filter is made.
fn ioctls() -> Vec<u64> {
    [
        widen(libc::FIONBIO),
        widen(libc::FIOCLEX),
        widen(libc::FIONCLEX),
        widen(libc::FIONREAD),
    ]
    .to_vec()
}

/// A request number as a filter compares it. They are all small and
/// positive; one that weren't would become 0, which no request is.
fn widen(request: impl Into<i128>) -> u64 {
    u64::try_from(request.into()).unwrap_or(0)
}

/// The `prctl` options allowed: a thread's name, and no new privileges,
/// which installing a filter sets again.
const PRCTLS: &[u64] = &[
    libc::PR_SET_NAME as u64,
    libc::PR_GET_NAME as u64,
    libc::PR_SET_NO_NEW_PRIVS as u64,
];

/// The address families network access may open sockets in.
const FAMILIES: &[u64] = &[libc::AF_INET as u64, libc::AF_INET6 as u64];

/// The address family any helper may make a connected pair of sockets in:
/// Unix sockets with no address, which reach nothing beyond the process.
const PAIR_FAMILIES: &[u64] = &[libc::AF_UNIX as u64];

/// The filters for a process with network access or without, in the order
/// they are to be installed: the allowing one last, since every filter
/// installed before it must let the next be installed.
///
/// # Errors
///
/// Returns seccompiler's error if a filter can't be built.
pub(crate) fn programs(network: bool) -> Result<Vec<BpfProgram>, seccompiler::BackendError> {
    let mut programs = Vec::new();

    // clone3 says it doesn't exist.
    programs.push(refuse([(libc::SYS_clone3, vec![])], libc::ENOSYS)?);

    // clone makes threads only; prctl, ioctl and prlimit64 take only what
    // is listed; sockets only for network access, and only Internet ones;
    // socket pairs only of Unix sockets.
    let mut clone = vec![SeccompRule::new(vec![masked(
        0,
        libc::CLONE_THREAD as u64,
        0,
    )?])?];
    for &flag in NAMESPACES {
        clone.push(SeccompRule::new(vec![masked(0, flag, flag)?])?);
    }
    let socket = if network {
        vec![SeccompRule::new(none_of(0, FAMILIES)?)?]
    } else {
        // An empty list matches the call whatever its arguments.
        vec![]
    };
    programs.push(refuse(
        [
            (libc::SYS_clone, clone),
            (
                libc::SYS_prctl,
                vec![SeccompRule::new(none_of(0, PRCTLS)?)?],
            ),
            (
                libc::SYS_ioctl,
                vec![SeccompRule::new(none_of(1, &ioctls())?)?],
            ),
            (
                libc::SYS_prlimit64,
                vec![SeccompRule::new(vec![SeccompCondition::new(
                    2,
                    SeccompCmpArgLen::Qword,
                    SeccompCmpOp::Ne,
                    0,
                )?])?],
            ),
            (libc::SYS_socket, socket),
            (
                libc::SYS_socketpair,
                vec![SeccompRule::new(none_of(0, PAIR_FAMILIES)?)?],
            ),
        ],
        libc::EPERM,
    )?);

    // Everything else kills the process.
    let mut allowed: BTreeMap<i64, Vec<SeccompRule>> = BTreeMap::new();
    let extra: &[libc::c_long] = if network { NETWORK } else { &[] };
    for &call in COMMON.iter().chain(OLDER).chain(extra) {
        allowed.insert(call, vec![]);
    }
    programs.push(BpfProgram::try_from(SeccompFilter::new(
        allowed,
        SeccompAction::KillProcess,
        SeccompAction::Allow,
        ARCH,
    )?)?);
    Ok(programs)
}

/// A filter that answers the calls matching `rules` with `errno` and lets
/// every other call through, to the filters stacked with it.
fn refuse<const N: usize>(
    rules: [(libc::c_long, Vec<SeccompRule>); N],
    errno: libc::c_int,
) -> Result<BpfProgram, seccompiler::BackendError> {
    BpfProgram::try_from(SeccompFilter::new(
        rules.into_iter().collect(),
        SeccompAction::Allow,
        SeccompAction::Errno(errno.unsigned_abs()),
        ARCH,
    )?)
}

/// That argument `index`, masked with `mask`, equals `value`.
fn masked(index: u8, mask: u64, value: u64) -> Result<SeccompCondition, seccompiler::BackendError> {
    SeccompCondition::new(
        index,
        SeccompCmpArgLen::Qword,
        SeccompCmpOp::MaskedEq(mask),
        value,
    )
}

/// That argument `index`, as a 32-bit value, is none of `values`.
fn none_of(index: u8, values: &[u64]) -> Result<Vec<SeccompCondition>, seccompiler::BackendError> {
    values
        .iter()
        .map(|&value| {
            SeccompCondition::new(index, SeccompCmpArgLen::Dword, SeccompCmpOp::Ne, value)
        })
        .collect()
}
