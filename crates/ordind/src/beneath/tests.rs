// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};

use super::*;

fn me() -> u32 {
    rustix::process::geteuid().as_raw()
}

/// A user the tests' files don't belong to, which isn't root: made so if
/// the tests run as root, by giving `path` to `nobody`.
fn stranger(path: &Path) -> u32 {
    if me() == 0 {
        std::os::unix::fs::chown(path, Some(65534), None).unwrap();
        0
    } else {
        me() + 1
    }
}

fn chmod(path: &Path, mode: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

/// A root, 0755, with the directory `d` and the file `d/f`, 0644.
fn tree() -> (tempfile::TempDir, Dir) {
    let t = tempfile::tempdir().unwrap();
    chmod(t.path(), 0o755);
    fs::create_dir(t.path().join("d")).unwrap();
    fs::write(t.path().join("d/f"), b"text").unwrap();
    chmod(&t.path().join("d/f"), 0o644);
    let root = Dir::root(t.path(), me()).unwrap();
    (t, root)
}

fn unsafe_why(e: InputError) -> String {
    match e {
        InputError::Unsafe { why, .. } => why,
        e => panic!("not unsafe: {e:?}"),
    }
}

#[test]
fn a_root_is_trusted_only_if_no_one_else_may_change_it() {
    let (t, root) = tree();
    assert_eq!(root.path(), t.path());
    assert_eq!(root.at("x"), t.path().join("x"));
    for mode in [0o777, 0o775, 0o757, 0o1777] {
        chmod(t.path(), mode);
        let why = unsafe_why(Dir::root(t.path(), me()).unwrap_err());
        assert_eq!(
            why,
            format!("may be changed by others than its owner (mode {mode:o})")
        );
    }
    chmod(t.path(), 0o700);
    Dir::root(t.path(), me()).unwrap();
    let e = Dir::root(&t.path().join("none"), me()).unwrap_err();
    assert!(
        matches!(
            e,
            InputError::Io {
                doing: "opening it",
                errno: Errno::NOENT,
                ..
            }
        ),
        "{e:?}"
    );
    let other = stranger(t.path());
    let why = unsafe_why(Dir::root(t.path(), other).unwrap_err());
    assert!(why.starts_with("belongs to user "), "{why}");
    assert!(why.ends_with(", not root"), "{why}");
}

#[test]
fn a_directory_beneath_is_checked_as_the_root_is() {
    let (t, root) = tree();
    let d = root.dir("d", me(), Kept::Public).unwrap();
    assert_eq!(d.path(), t.path().join("d"));
    chmod(&t.path().join("d"), 0o770);
    let why = unsafe_why(root.dir("d", me(), Kept::Public).unwrap_err());
    assert_eq!(why, "may be changed by others than its owner (mode 770)");
    // A directory kept secret is kept from being read too.
    chmod(&t.path().join("d"), 0o750);
    root.dir("d", me(), Kept::Public).unwrap();
    let why = unsafe_why(root.dir("d", me(), Kept::Secret).unwrap_err());
    assert_eq!(
        why,
        "may be read or changed by others than its owner (mode 750)"
    );
    chmod(&t.path().join("d"), 0o700);
    root.dir("d", me(), Kept::Secret).unwrap();
    let other = stranger(&t.path().join("d"));
    let why = unsafe_why(root.dir("d", other, Kept::Public).unwrap_err());
    assert!(why.starts_with("belongs to user "), "{why}");
}

#[test]
fn nothing_is_reached_through_a_link_or_outside() {
    let (t, root) = tree();
    symlink("d", t.path().join("link")).unwrap();
    symlink("d/f", t.path().join("flink")).unwrap();
    for e in [
        root.dir("link", me(), Kept::Public).unwrap_err(),
        root.file("flink", me(), Kept::Public).unwrap_err(),
        root.dir("..", me(), Kept::Public).unwrap_err(),
        root.dir("/", me(), Kept::Public).unwrap_err(),
        // A file where a directory must be.
        root.dirs(&["d", "f"], me(), Kept::Public).unwrap_err(),
    ] {
        assert_eq!(
            unsafe_why(e),
            "isn't a directory or a regular file, or is reached through a symbolic link"
        );
    }
    let e = root.dir("none", me(), Kept::Public).unwrap_err();
    assert!(matches!(&e, InputError::Missing { path } if *path == t.path().join("none")));
    assert_eq!(
        e.to_string(),
        format!("{} is missing", t.path().join("none").display())
    );
}

#[test]
fn a_file_is_regular_and_kept_as_it_must_be() {
    let (t, root) = tree();
    let d = root.dir("d", me(), Kept::Public).unwrap();
    let f = d.file("f", me(), Kept::Public).unwrap();
    assert_eq!(read_at_most(&f, Path::new("f"), 4).unwrap(), b"text");
    // Only its owner may read a secret.
    let why = unsafe_why(d.file("f", me(), Kept::Secret).unwrap_err());
    assert_eq!(
        why,
        "may be read or changed by others than its owner (mode 644)"
    );
    chmod(&t.path().join("d/f"), 0o600);
    d.file("f", me(), Kept::Secret).unwrap();
    chmod(&t.path().join("d/f"), 0o664);
    let why = unsafe_why(d.file("f", me(), Kept::Public).unwrap_err());
    assert_eq!(why, "may be changed by others than its owner (mode 664)");
    // A directory, and a FIFO, which is opened without waiting for a
    // writer.
    assert_eq!(
        unsafe_why(root.file("d", me(), Kept::Public).unwrap_err()),
        "isn't a regular file"
    );
    rustix::fs::mkfifoat(
        rustix::fs::CWD,
        t.path().join("d/fifo"),
        Mode::from_raw_mode(0o600),
    )
    .unwrap();
    assert_eq!(
        unsafe_why(d.file("fifo", me(), Kept::Secret).unwrap_err()),
        "isn't a regular file"
    );
    // One it can't open is an error, not refused as unsafe. Root may open
    // it all the same.
    chmod(&t.path().join("d/f"), 0o000);
    let opened = d.file("f", me(), Kept::Secret);
    if me() != 0 {
        let e = opened.unwrap_err();
        assert!(matches!(e, InputError::Io { .. }), "{e:?}");
        assert!(e.to_string().contains("f: opening it: "), "{e}");
    }
    chmod(&t.path().join("d/f"), 0o644);
    let other = stranger(&t.path().join("d/f"));
    let why = unsafe_why(d.file("f", other, Kept::Public).unwrap_err());
    assert!(why.starts_with("belongs to user "), "{why}");
}

#[test]
fn directories_are_walked_one_at_a_time() {
    let (t, root) = tree();
    fs::create_dir_all(t.path().join("d/e/g")).unwrap();
    let g = root.dirs(&["d", "e", "g"], me(), Kept::Public).unwrap();
    assert_eq!(g.path(), t.path().join("d/e/g"));
    chmod(&t.path().join("d/e"), 0o777);
    let e = root.dirs(&["d", "e", "g"], me(), Kept::Public).unwrap_err();
    assert!(
        matches!(&e, InputError::Unsafe { path, .. } if *path == t.path().join("d/e")),
        "{e:?}"
    );
    let e = root.dirs(&[], me(), Kept::Public).unwrap_err();
    assert_eq!(
        e.to_string(),
        format!("{}: no directory beneath it was named", t.path().display())
    );
}

#[test]
fn a_file_is_read_up_to_its_limit() {
    let t = tempfile::tempdir().unwrap();
    let path = t.path().join("f");
    fs::write(&path, b"12345").unwrap();
    let f = File::open(&path).unwrap();
    assert_eq!(read_at_most(&f, &path, 5).unwrap(), b"12345");
    assert_eq!(read_at_most(&f, &path, 6).unwrap(), b"12345");
    let e = read_at_most(&f, &path, 4).unwrap_err();
    assert_eq!(
        e.to_string(),
        format!("{}: holds more than 4 bytes", path.display())
    );
    fs::write(&path, b"").unwrap();
    assert_eq!(read_at_most(&f, &path, 0).unwrap(), b"");
    // What can't be read says so.
    let dir = File::open(t.path()).unwrap();
    let e = read_at_most(&dir, t.path(), 1).unwrap_err();
    assert_eq!(
        e.to_string(),
        format!(
            "{}: reading it: Is a directory (os error 21)",
            t.path().display()
        )
    );
}

#[test]
fn an_error_without_a_number_is_an_io_error() {
    assert_eq!(errno(&std::io::Error::other("x")), Errno::IO);
    assert_eq!(errno(&std::io::Error::from_raw_os_error(2)), Errno::NOENT);
}
