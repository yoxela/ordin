// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

use super::*;

#[test]
fn both_sets_of_filters_build() {
    for network in [false, true] {
        let programs = programs(network).unwrap();
        assert_eq!(programs.len(), 3);
        assert!(programs.iter().all(|p| !p.is_empty()));
    }
}

#[test]
fn network_access_allows_more() {
    // The allowing filter is last, and grows by a rule for each network call.
    let without = programs(false).unwrap();
    let with = programs(true).unwrap();
    assert!(with[2].len() > without[2].len());
    // And sockets are refused by family, not outright: a longer rule.
    assert!(with[1].len() > without[1].len());
}

#[test]
fn no_call_is_listed_twice() {
    let mut all: Vec<_> = COMMON.iter().chain(OLDER).chain(NETWORK).collect();
    let count = all.len();
    all.sort_unstable();
    all.dedup();
    assert_eq!(all.len(), count);
}

#[test]
fn nothing_that_starts_a_program_or_leaves_the_sandbox_is_allowed() {
    for call in [
        libc::SYS_execve,
        libc::SYS_execveat,
        libc::SYS_ptrace,
        libc::SYS_kill,
        libc::SYS_unshare,
        libc::SYS_setns,
        libc::SYS_mount,
        libc::SYS_pivot_root,
        libc::SYS_chroot,
        libc::SYS_bind,
        libc::SYS_listen,
        libc::SYS_accept4,
        libc::SYS_setuid,
        libc::SYS_setgid,
        libc::SYS_capset,
        libc::SYS_bpf,
        libc::SYS_io_uring_setup,
        libc::SYS_userfaultfd,
        libc::SYS_perf_event_open,
        libc::SYS_keyctl,
        libc::SYS_add_key,
        libc::SYS_process_vm_writev,
        libc::SYS_open_by_handle_at,
    ] {
        assert!(
            !COMMON.contains(&call) && !OLDER.contains(&call) && !NETWORK.contains(&call),
            "{call}"
        );
    }
}

#[test]
fn a_socket_pair_is_allowed_only_of_unix_sockets() {
    // Allowed (ORD-430), for tokio's signal driver, and refused with an
    // error for any other family, which the sandbox's tests check against
    // the kernel.
    assert!(COMMON.contains(&libc::SYS_socketpair));
    assert_eq!(PAIR_FAMILIES, [libc::AF_UNIX as u64]);
    assert!(FAMILIES.iter().all(|f| !PAIR_FAMILIES.contains(f)));
}

// Each older call on a path is allowed only where the `*at` form doing the
// same is: it may give a helper an error instead of killing it, but never
// reach anything more.
#[cfg(target_arch = "x86_64")]
#[test]
fn an_older_call_on_a_path_is_allowed_only_with_its_newer_form() {
    for (older, newer) in [
        (libc::SYS_open, libc::SYS_openat),
        (libc::SYS_mkdir, libc::SYS_mkdirat),
        (libc::SYS_rmdir, libc::SYS_unlinkat),
        (libc::SYS_unlink, libc::SYS_unlinkat),
        (libc::SYS_rename, libc::SYS_renameat2),
        (libc::SYS_link, libc::SYS_linkat),
        (libc::SYS_access, libc::SYS_faccessat),
        (libc::SYS_readlink, libc::SYS_readlinkat),
        (libc::SYS_chmod, libc::SYS_fchmodat),
    ] {
        assert!(OLDER.contains(&older), "{older}");
        assert!(COMMON.contains(&newer), "{newer}");
    }
    // Those it has no newer form allowed for stay out.
    for call in [
        libc::SYS_symlink,
        libc::SYS_chown,
        libc::SYS_lchown,
        libc::SYS_mknod,
    ] {
        assert!(!OLDER.contains(&call) && !COMMON.contains(&call), "{call}");
    }
}

#[test]
fn requests_are_widened_as_they_are() {
    assert_eq!(widen(0x5421_u64), 0x5421);
    assert_eq!(widen(0x5421_i32), 0x5421);
    assert_eq!(widen(-1_i32), 0);
    assert_eq!(ioctls().len(), 4);
    assert!(ioctls().iter().all(|&r| r != 0));
}
