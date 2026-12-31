// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::Path;

use ordin_helper_api::{Confinement, Limits, PROTOCOL};

use super::*;

fn me() -> u32 {
    rustix::process::geteuid().as_raw()
}

fn chmod(path: &Path, mode: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

/// A root with `/var/lib/ordin`, and `/etc/passwd` holding `passwd`.
fn host(passwd: &str) -> (tempfile::TempDir, Dir) {
    let t = tempfile::tempdir().unwrap();
    fs::create_dir_all(t.path().join("var/lib/ordin")).unwrap();
    fs::create_dir_all(t.path().join("etc")).unwrap();
    let file = t.path().join("etc/passwd");
    fs::write(&file, passwd).unwrap();
    chmod(&file, 0o644);
    let root = Dir::root(t.path(), me()).unwrap();
    (t, root)
}

#[test]
fn the_helpers_user_is_found_once_and_never_roots() {
    let passwd = "root:x:0:0::/root:/bin/sh\nordin-helper:x:990:991::/:/usr/sbin/nologin\n";
    assert_eq!(user_in(passwd, HELPER_USER), Ok((990, 991)));
    // Only the name, whole, counts.
    let near = "ordin-helpers:x:5:5::/:\nordin-helper:x:7:8::/:\n";
    assert_eq!(user_in(near, HELPER_USER), Ok((7, 8)));
    for (text, why) in [
        ("root:x:0:0::/:\n", "it has no user ordin-helper"),
        ("ordin-helper:x:0:5::/:\n", "is root, or in root's group"),
        ("ordin-helper:x:5:0::/:\n", "is root, or in root's group"),
        (
            "ordin-helper:x:five:5::/:\n",
            "its entry for ordin-helper isn't one",
        ),
        ("ordin-helper:x:5\n", "its entry for ordin-helper isn't one"),
        (
            "ordin-helper:x:5:5::/:\nordin-helper:x:6:6::/:\n",
            "it has ordin-helper more than once",
        ),
    ] {
        let e = user_in(text, HELPER_USER).unwrap_err();
        assert!(e.contains(why), "{text:?}: {e}");
    }
}

#[test]
fn helpers_run_as_the_daemon_unless_it_is_root() {
    let (t, root) = host("ordin-helper:x:990:991::/:\n");
    if me() != 0 {
        assert_eq!(helper_user(&root, me()).unwrap(), None);
        // As root would read it: a file root doesn't own is refused.
        let e = helper_user(&root, 0).unwrap_err();
        assert!(matches!(e, InputError::Unsafe { .. }), "{e:?}");
        return;
    }
    assert_eq!(helper_user(&root, 0).unwrap(), Some((990, 991)));
    fs::write(t.path().join("etc/passwd"), "nobody:x:65534:65534::/:\n").unwrap();
    let e = helper_user(&root, 0).unwrap_err();
    assert!(e.to_string().contains("no user ordin-helper"), "{e}");
    fs::write(t.path().join("etc/passwd"), [0xff, b'\n']).unwrap();
    let e = helper_user(&root, 0).unwrap_err();
    assert!(e.to_string().contains("isn't UTF-8 text"), "{e}");
    chmod(&t.path().join("etc/passwd"), 0o666);
    assert!(matches!(
        helper_user(&root, 0).unwrap_err(),
        InputError::Unsafe { .. }
    ));
}

#[test]
fn the_scratch_directory_is_made_and_kept_from_everyone_but_its_user() {
    let (t, root) = host("");
    let path = t.path().join("var/lib/ordin/scratch");
    let fd = scratch(&root, me(), None).unwrap();
    let meta = fs::metadata(&path).unwrap();
    assert!(meta.is_dir());
    assert_eq!(meta.permissions().mode() & 0o7777, 0o700);
    assert_eq!(meta.uid(), me());
    let opened = rustix::fs::fstat(&fd).unwrap();
    assert_eq!((opened.st_ino, opened.st_dev), (meta.ino(), meta.dev()));

    // Whatever its mode was.
    chmod(&path, 0o777);
    drop(scratch(&root, me(), None).unwrap());
    assert_eq!(
        fs::metadata(&path).unwrap().permissions().mode() & 0o7777,
        0o700
    );
    if me() == 0 {
        drop(scratch(&root, 0, Some((990, 991))).unwrap());
        let meta = fs::metadata(&path).unwrap();
        assert_eq!((meta.uid(), meta.gid()), (990, 991));
        assert_eq!(meta.permissions().mode() & 0o7777, 0o700);
    }

    // Never another file, nor a link to another directory.
    fs::remove_dir(&path).unwrap();
    fs::write(&path, "").unwrap();
    let e = scratch(&root, me(), None).unwrap_err();
    assert!(matches!(e, InputError::Unsafe { .. }), "{e:?}");
    fs::remove_file(&path).unwrap();
    let elsewhere = tempfile::tempdir().unwrap();
    symlink(elsewhere.path(), &path).unwrap();
    let e = scratch(&root, me(), None).unwrap_err();
    assert!(matches!(e, InputError::Unsafe { .. }), "{e:?}");
    let left = fs::metadata(elsewhere.path()).unwrap();
    assert_eq!(left.uid(), me(), "what the link names is untouched");
}

/// As ordind finds it after a helper had it: a directory it may not
/// read, since the unit leaves root no way past a mode. Its owner here is
/// in that place, without CAP_DAC_OVERRIDE, unless the tests run as root.
#[test]
fn a_scratch_directory_it_cant_read_is_taken_back() {
    let (t, root) = host("");
    let path = t.path().join("var/lib/ordin/scratch");
    fs::create_dir(&path).unwrap();
    fs::write(path.join("left"), "by a helper").unwrap();
    chmod(&path, 0o000);
    let fd = scratch(&root, me(), None).unwrap();
    let meta = fs::metadata(&path).unwrap();
    assert_eq!(meta.permissions().mode() & 0o7777, 0o700);
    assert_eq!(meta.uid(), me());
    // The descriptor is the directory, open to be read.
    let opened = rustix::fs::fstat(&fd).unwrap();
    assert_eq!((opened.st_ino, opened.st_dev), (meta.ino(), meta.dev()));
    let flags = rustix::fs::fcntl_getfl(&fd).unwrap();
    assert!(!flags.contains(OFlags::PATH), "{flags:?}");
    let listed = rustix::fs::Dir::read_from(&fd).unwrap();
    let names: Vec<String> = listed
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|n| n != "." && n != "..")
        .collect();
    assert_eq!(names, ["left"]);
}

#[test]
fn the_store_must_be_there_for_a_scratch_directory() {
    let (t, root) = host("");
    fs::remove_dir(t.path().join("var/lib/ordin")).unwrap();
    let e = scratch(&root, me(), None).unwrap_err();
    assert!(matches!(e, InputError::Missing { .. }), "{e:?}");
}

#[test]
fn a_scratch_directory_cant_be_made_in_a_store_no_one_may_write() {
    let (t, root) = host("");
    let store = t.path().join("var/lib/ordin");
    chmod(&store, 0o555);
    let made = scratch(&root, me(), None);
    chmod(&store, 0o755);
    // Root may write there all the same.
    if me() != 0 {
        let e = made.unwrap_err();
        assert!(e.to_string().contains("scratch: making it: "), "{e}");
    }
}

/// A helper never heard from.
struct Silent;

impl Started for Silent {
    fn send_value(&mut self, _: &serde_json::Value, _: &[BorrowedFd<'_>]) -> Result<(), Error> {
        Ok(())
    }

    fn recv_value(&mut self, _: usize) -> Result<(serde_json::Value, Vec<OwnedFd>), Error> {
        Err(Error::Closed)
    }

    fn finish(self: Box<Self>) -> Result<(), Error> {
        Ok(())
    }
}

#[test]
fn a_running_helper_shows_nothing_of_itself() {
    assert_eq!(format!("{:?}", Running(Box::new(Silent))), "Running(..)");
}

#[test]
fn a_helper_is_started_only_from_an_absolute_path_and_never_as_root() {
    let start = Start {
        protocol: PROTOCOL,
        role: "solve".to_owned(),
        confinement: Confinement::Compute,
        limits: Limits::default(),
        fds: 0,
    };
    let e = Launched::new("ordin-helper")
        .start(None, &start, &[], ordin_helper_api::TIME_LIMIT)
        .err()
        .unwrap();
    assert!(matches!(e, Error::Program(_)), "{e:?}");
    let e = Launched::new(PROGRAM)
        .start(Some((0, 5)), &start, &[], ordin_helper_api::TIME_LIMIT)
        .err()
        .unwrap();
    assert!(matches!(e, Error::Root), "{e:?}");
    assert!(format!("{:?}", Launched::new(PROGRAM)).contains(PROGRAM));
}
