// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! Taking in what a helper wrote, as this user: the file is this user's
//! already, so making it so changes nothing, but every check runs. CI's
//! fs-verity job takes in files another user wrote, as root inside
//! `ordind.service` (`tests/adopt.rs`).

use std::fs;
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};

use ordin_tree::{FileDigests, file_digests};

use super::{kept, owned, take_back};
use crate::test_support::{Setup, setup};
use crate::{Added, Error};

const CONTENT: &[u8] = b"a file an unpack helper put together\n";

struct Lent {
    setup: Setup,
    parent: OwnedFd,
    path: PathBuf,
}

/// A store, and beside it a directory `unpack` as a helper may leave it:
/// open to everyone.
fn lent() -> Lent {
    let setup = setup();
    let base = setup.path.parent().unwrap().to_owned();
    let path = base.join("unpack");
    fs::create_dir(&path).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o777)).unwrap();
    let parent = fs::File::open(&base).unwrap().into();
    Lent {
        setup,
        parent,
        path,
    }
}

fn write(path: &Path, bytes: &[u8], mode: u32) {
    fs::write(path, bytes).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

fn digests(bytes: &[u8]) -> FileDigests {
    file_digests(bytes).unwrap()
}

fn object(store: &Path, d: &FileDigests) -> PathBuf {
    let hex: String = d
        .fsverity
        .bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    store.join("objects/files").join(&hex[..2]).join(&hex[2..])
}

fn unsafe_with(result: Result<Added, Error>, has: &str) {
    match result {
        Err(Error::Unsafe(why)) => assert!(why.contains(has), "{why}"),
        other => panic!("expected Unsafe({has}), got {other:?}"),
    }
}

#[test]
fn a_directory_is_taken_back_whatever_mode_it_was_left_with() {
    let l = lent();
    for mode in [0o777, 0o000, 0o1733] {
        fs::set_permissions(&l.path, fs::Permissions::from_mode(mode)).unwrap();
        let fd = take_back(l.parent.as_fd(), "unpack").unwrap();
        let meta = fs::metadata(&l.path).unwrap();
        assert_eq!(meta.mode() & 0o7777, 0o700, "from {mode:o}");
        assert_eq!(meta.uid(), rustix::process::geteuid().as_raw());
        let opened = rustix::fs::fstat(&fd).unwrap();
        assert_eq!(opened.st_ino, meta.ino());
    }
}

#[test]
fn only_a_directory_reached_without_a_link_is_taken_back() {
    let l = lent();
    let base = l.path.parent().unwrap();
    fs::write(base.join("file"), b"x").unwrap();
    symlink(&l.path, base.join("link")).unwrap();
    for (name, has) in [
        ("file", "isn't a directory"),
        // A link itself is reached, by path only, and isn't a directory.
        ("link", "isn't a directory"),
        ("../unpack", "outside its directory"),
    ] {
        match take_back(l.parent.as_fd(), name) {
            Err(Error::Unsafe(why)) => assert!(why.contains(has), "{name}: {why}"),
            other => panic!("{name}: {other:?}"),
        }
    }
    match take_back(l.parent.as_fd(), "missing") {
        Err(Error::Io { what, .. }) => assert_eq!(what, "reaching missing"),
        other => panic!("{other:?}"),
    }
    // The link's target was left as it was.
    let meta = fs::metadata(&l.path).unwrap();
    assert_eq!(meta.mode() & 0o7777, 0o777);
}

#[test]
fn a_file_is_taken_in_whatever_mode_it_was_left_with_and_named_by_its_digest() {
    let l = lent();
    let d = digests(CONTENT);
    write(&l.path.join("f"), CONTENT, 0o000);
    let dir = take_back(l.parent.as_fd(), "unpack").unwrap();
    let added = l.setup.store.adopt_file(dir.as_fd(), "f", &d).unwrap();
    assert!(added.new);
    let placed = object(&l.setup.path, &d);
    assert_eq!(fs::read(&placed).unwrap(), CONTENT);
    let meta = fs::metadata(&placed).unwrap();
    assert_eq!(meta.mode() & 0o7777, 0o444);
    assert_eq!(meta.nlink(), 1);
    assert!(!l.path.join("f").exists());
    assert!(l.setup.store.has_file(&d.fsverity).unwrap());
}

#[test]
fn a_file_already_in_the_store_is_checked_and_the_copy_removed() {
    let l = lent();
    let d = digests(CONTENT);
    write(&l.path.join("first"), CONTENT, 0o600);
    write(&l.path.join("second"), CONTENT, 0o600);
    let dir = take_back(l.parent.as_fd(), "unpack").unwrap();
    let store = &l.setup.store;
    assert!(store.adopt_file(dir.as_fd(), "first", &d).unwrap().new);
    let placed = fs::metadata(object(&l.setup.path, &d)).unwrap().ino();
    assert!(!store.adopt_file(dir.as_fd(), "second", &d).unwrap().new);
    assert!(!l.path.join("second").exists());
    assert_eq!(
        fs::metadata(object(&l.setup.path, &d)).unwrap().ino(),
        placed
    );

    // One there already that isn't what its name says is never replaced.
    let other = digests(b"other content\n");
    let wrong = object(&l.setup.path, &other);
    fs::create_dir_all(wrong.parent().unwrap()).unwrap();
    write(&wrong, b"not the content\n", 0o444);
    write(&l.path.join("third"), b"other content\n", 0o600);
    match store.adopt_file(dir.as_fd(), "third", &other) {
        Err(Error::Corrupt { .. }) => {}
        r => panic!("{r:?}"),
    }
    assert!(l.path.join("third").exists());
    assert_eq!(fs::read(&wrong).unwrap(), b"not the content\n");
}

#[test]
fn only_a_regular_file_with_one_link_and_no_attributes_is_taken() {
    let l = lent();
    let d = digests(CONTENT);
    write(&l.path.join("linked"), CONTENT, 0o644);
    fs::hard_link(l.path.join("linked"), l.path.join("other")).unwrap();
    write(&l.path.join("attributed"), CONTENT, 0o644);
    rustix::fs::setxattr(
        l.path.join("attributed"),
        "user.ordin-test",
        b"1",
        rustix::fs::XattrFlags::empty(),
    )
    .unwrap();
    write(&l.path.join("target"), CONTENT, 0o644);
    symlink("target", l.path.join("link")).unwrap();
    fs::create_dir(l.path.join("dir")).unwrap();
    let dir = take_back(l.parent.as_fd(), "unpack").unwrap();
    let store = &l.setup.store;
    for (name, has) in [
        ("linked", "has 2 links, not one"),
        ("attributed", "has extended attributes"),
        ("link", "isn't a regular file"),
        ("../unpack/target", "outside its directory"),
        ("dir", "isn't a regular file"),
    ] {
        unsafe_with(store.adopt_file(dir.as_fd(), name, &d), has);
    }
    // Nothing was taken, and what was refused is where it was.
    assert!(!store.has_file(&d.fsverity).unwrap());
    for name in ["linked", "other", "attributed", "target", "link", "dir"] {
        assert!(l.path.join(name).symlink_metadata().is_ok(), "{name}");
    }
}

#[test]
fn a_file_of_other_content_or_size_is_refused() {
    let l = lent();
    let d = digests(CONTENT);
    let mut same_size = CONTENT.to_vec();
    same_size[0] ^= 1;
    write(&l.path.join("changed"), &same_size, 0o644);
    write(&l.path.join("short"), &CONTENT[1..], 0o644);
    let dir = take_back(l.parent.as_fd(), "unpack").unwrap();
    let store = &l.setup.store;
    match store.adopt_file(dir.as_fd(), "short", &d) {
        Err(Error::Mismatch(why)) => assert!(why.contains("bytes, not"), "{why}"),
        r => panic!("{r:?}"),
    }
    match store.adopt_file(dir.as_fd(), "changed", &d) {
        // The kernel measures it where it can; its bytes are hashed where
        // it can't.
        Err(Error::Mismatch(why)) => assert!(why.contains("has BLAKE3"), "{why}"),
        Err(Error::VerityMismatch { .. }) => {}
        r => panic!("{r:?}"),
    }
    assert!(!store.has_file(&d.fsverity).unwrap());
    match store.adopt_file(dir.as_fd(), "missing", &d) {
        Err(Error::Io { what, .. }) => assert!(what.starts_with("reaching missing"), "{what}"),
        r => panic!("{r:?}"),
    }
}

#[test]
fn a_file_is_named_only_by_the_digests_it_must_have() {
    let l = lent();
    let mut d = digests(CONTENT);
    write(&l.path.join("f"), CONTENT, 0o644);
    let dir = take_back(l.parent.as_fd(), "unpack").unwrap();
    std::mem::swap(&mut d.content, &mut d.fsverity);
    match l.setup.store.adopt_file(dir.as_fd(), "f", &d) {
        Err(Error::WrongAlgorithm(..)) => {}
        r => panic!("{r:?}"),
    }
    assert!(l.path.join("f").exists());
}

/// One way a reopened file can differ from what was reached.
type Change = fn(&mut rustix::fs::Stat);

#[test]
fn what_is_reopened_must_be_the_same_inode_owned_so_and_a_directory_kept() {
    let l = lent();
    let first = rustix::fs::stat(&l.path).unwrap();
    let uid = rustix::fs::Uid::from_raw(first.st_uid);
    let gid = rustix::fs::Gid::from_raw(first.st_gid);
    let mut opened = first;
    opened.st_mode = (opened.st_mode & !0o7777) | 0o700;
    assert!(owned(&first, &opened, uid, gid));
    assert!(kept(&first, &opened, uid, gid));
    // Each way it can differ, alone.
    let changes: [(&str, Change); 5] = [
        ("inode", |s| s.st_ino += 1),
        ("device", |s| s.st_dev += 1),
        ("owner", |s| s.st_uid += 1),
        ("group", |s| s.st_gid += 1),
        ("mode", |s| s.st_mode |= 0o070),
    ];
    for (what, change) in changes {
        let mut other = opened;
        change(&mut other);
        assert!(!kept(&first, &other, uid, gid), "{what}");
        assert_eq!(owned(&first, &other, uid, gid), what == "mode", "{what}");
    }
}

#[test]
fn a_file_on_another_file_system_than_the_store_is_refused() {
    let l = lent();
    // /dev/shm is a file system of its own wherever there is one; a test
    // run where it isn't, or isn't there, has nothing to show.
    let Ok(shm) = fs::metadata("/dev/shm") else {
        return;
    };
    if shm.dev() == fs::metadata(&l.setup.path).unwrap().dev() {
        return;
    }
    let elsewhere = tempfile::tempdir_in("/dev/shm").unwrap();
    let path = elsewhere.path().join("unpack");
    fs::create_dir(&path).unwrap();
    write(&path.join("f"), CONTENT, 0o644);
    let parent: OwnedFd = fs::File::open(elsewhere.path()).unwrap().into();
    let dir = take_back(parent.as_fd(), "unpack").unwrap();
    let d = digests(CONTENT);
    unsafe_with(
        l.setup.store.adopt_file(dir.as_fd(), "f", &d),
        "on another file system than the store",
    );
    assert!(path.join("f").exists());
    assert!(!l.setup.store.has_file(&d.fsverity).unwrap());
}
