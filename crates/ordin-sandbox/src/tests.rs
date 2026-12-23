// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

// Only what can run in the test process itself, which has several threads
// and must not be confined. The rest runs in `tests/confine.rs`.

use std::os::fd::AsFd;
use std::sync::mpsc;

use super::*;

fn user_namespace() -> std::path::PathBuf {
    fs::read_link("/proc/self/ns/user").unwrap()
}

#[test]
fn a_process_with_threads_is_refused_before_anything_changes() {
    // A thread of its own, so the count is never one whatever runs the test.
    let (release, wait) = mpsc::channel::<()>();
    let thread = std::thread::spawn(move || wait.recv());
    let before = user_namespace();
    let privileges = rustix::thread::no_new_privs().unwrap();
    let profile = Profile {
        kind: Kind::Compute,
        keep: &[],
        limits: Limits::default(),
    };
    let error = enter(&profile).unwrap_err();
    assert!(matches!(error, Error::Threads(n) if n >= 2), "{error}");
    assert_eq!(user_namespace(), before);
    assert_eq!(rustix::thread::no_new_privs().unwrap(), privileges);
    release.send(()).unwrap();
    thread.join().unwrap().unwrap();
}

#[test]
fn a_descriptor_not_named_is_refused() {
    let file = tempfile::tempfile().unwrap();
    let fd = file.as_raw_fd();
    let unnamed = Profile {
        kind: Kind::Compute,
        keep: &[],
        limits: Limits::default(),
    };
    // Something is refused: this file, if nothing else the test process
    // holds comes first.
    assert!(matches!(
        check_descriptors(&unnamed),
        Err(Error::Descriptor(_))
    ));
    // Named, it is never the one refused, whether kept or written into.
    let kept = [file.as_fd()];
    for kind in [Kind::Compute, Kind::WriteInto(file.as_fd())] {
        let named = Profile {
            kind,
            keep: if matches!(kind, Kind::Compute) {
                &kept
            } else {
                &[]
            },
            limits: Limits::default(),
        };
        match check_descriptors(&named) {
            Ok(()) => {}
            Err(Error::Descriptor(other)) => assert_ne!(other, fd),
            Err(e) => panic!("{e}"),
        }
    }
}

#[test]
fn a_directory_written_into_is_never_run_from_linked_or_made_special() {
    for allowed in [
        AccessFs::ReadFile,
        AccessFs::ReadDir,
        AccessFs::WriteFile,
        AccessFs::Truncate,
        AccessFs::MakeReg,
        AccessFs::MakeDir,
        AccessFs::RemoveFile,
        AccessFs::RemoveDir,
    ] {
        assert!(WRITE_INTO.contains(allowed), "{allowed:?}");
    }
    for refused in [
        AccessFs::Execute,
        AccessFs::MakeSym,
        AccessFs::MakeSock,
        AccessFs::MakeFifo,
        AccessFs::MakeBlock,
        AccessFs::MakeChar,
        AccessFs::Refer,
        AccessFs::IoctlDev,
    ] {
        assert!(!WRITE_INTO.contains(refused), "{refused:?}");
    }
    assert_eq!(READ_DIR, AccessFs::ReadFile | AccessFs::ReadDir);
}

#[test]
fn the_flags_each_step_uses() {
    use CloneFlags as C;
    assert_eq!(
        NAMESPACES,
        C::CLONE_NEWUSER | C::CLONE_NEWNS | C::CLONE_NEWIPC | C::CLONE_NEWUTS | C::CLONE_NEWCGROUP
    );
    // The network's namespace is added for each kind but network access.
    assert!(!NAMESPACES.intersects(C::CLONE_NEWNET | C::CLONE_NEWPID | C::CLONE_FILES));
    assert_eq!(LISTING, OFlags::DIRECTORY | OFlags::CLOEXEC);
    assert_eq!(
        PRIVATE,
        MountPropagationFlags::REC | MountPropagationFlags::PRIVATE
    );
    assert_eq!(
        EMPTY_ROOT,
        MountFlags::RDONLY | MountFlags::NOSUID | MountFlags::NODEV | MountFlags::NOEXEC
    );
}

#[test]
fn inherited_descriptors_are_made_close_on_exec_and_standard_ones_kept() {
    use rustix::io::{FdFlags, fcntl_getfd, fcntl_setfd};
    // Two descriptors a program would inherit, as a runner may leave them.
    let first = tempfile::tempfile().unwrap();
    let second = tempfile::tempfile().unwrap();
    for file in [&first, &second] {
        fcntl_setfd(file, FdFlags::empty()).unwrap();
        assert!(!fcntl_getfd(file).unwrap().contains(FdFlags::CLOEXEC));
    }
    let standard: Vec<FdFlags> = [
        io::stdin().as_fd(),
        io::stdout().as_fd(),
        io::stderr().as_fd(),
    ]
    .into_iter()
    .map(|fd| fcntl_getfd(fd).unwrap())
    .collect();
    close_on_exec_above_stdio().unwrap();
    for file in [&first, &second] {
        assert!(fcntl_getfd(file).unwrap().contains(FdFlags::CLOEXEC));
    }
    let after: Vec<FdFlags> = [
        io::stdin().as_fd(),
        io::stdout().as_fd(),
        io::stderr().as_fd(),
    ]
    .into_iter()
    .map(|fd| fcntl_getfd(fd).unwrap())
    .collect();
    assert_eq!(after, standard);
    // Nothing was closed: both still read and write.
    for mut file in [&first, &second] {
        use std::io::Write as _;
        file.write_all(b"still open").unwrap();
    }
}

#[test]
fn default_limits() {
    let limits = Limits::default();
    assert_eq!(limits.memory, 4 << 30);
    assert_eq!(limits.open_files, 256);
    assert_eq!(limits.file_size, 4 << 30);
}

#[test]
fn errors_say_what_failed() {
    let failed = step("making the namespaces")(errno(rustix::io::Errno::PERM));
    assert_eq!(
        failed.to_string(),
        format!(
            "making the namespaces: {}",
            io::Error::from_raw_os_error(libc::EPERM)
        )
    );
    assert!(
        matches!(&failed, Error::Step { cause, .. } if cause.raw_os_error() == Some(libc::EPERM))
    );
    // Each message holds its cause, which isn't given again as its source.
    assert!(std::error::Error::source(&failed).is_none());
    let status = Error::Status(io::Error::from_raw_os_error(libc::EACCES));
    assert_eq!(
        status.to_string(),
        format!(
            "reading /proc/self/status: {}",
            io::Error::from_raw_os_error(libc::EACCES)
        )
    );
    assert!(std::error::Error::source(&status).is_none());
    assert_eq!(
        Error::Threads(3).to_string(),
        "the process has 3 threads, and must have one to be confined"
    );
    assert_eq!(
        Error::Descriptor(7).to_string(),
        "descriptor 7 is open, and wasn't expected"
    );
}
