// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! Taking in files another user wrote, as `ordind` does (ORD-431): as root
//! inside `ordind.service`'s own sandbox, with the capabilities it ships
//! with and no others, into a store that requires fs-verity.
//!
//! CI's fs-verity job mounts ext4 with the `verity` feature on
//! `/var/lib/ordin`, the one place the unit may write, and runs this test
//! there with `scripts/ci/unit-helpers.sh --as-shipped`, which sets
//! `ORDIN_TEST_UNIT_AS_SHIPPED`. Elsewhere it has nothing to run on.
//!
//! The test runs itself again as `nobody`, as a helper would be, to write
//! the files: one it leaves with no permissions at all, in a directory it
//! leaves so too, and others that must be refused. It keeps one open for
//! writing until it is told to end.

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use ordin_store::{Error, Store, Verity, take_back};
use ordin_tree::{FileDigests, file_digests};

/// Where the store and the directory lent are made.
const BASE: &str = "/var/lib/ordin";

/// The user the files are written as: `nobody`.
const NOBODY: u32 = 65534;

/// Set in the writer, to the directory it writes into.
const WRITE: &str = "ORDIN_TEST_ADOPT_WRITE";

/// What the writer says once its files are written. The test harness
/// puts its own words before it on the same line.
const READY: &str = "ordin-test-writer-ready";

/// How long the writer may take, from its start to its end, before it is
/// killed, so that a writer that goes wrong fails the test, not the job.
const WRITER_LIMIT: std::time::Duration = std::time::Duration::from_secs(120);

/// What each file holds. "wrong" is written with other bytes of the same
/// length.
const FILES: [(&str, &[u8]); 5] = [
    (
        "good",
        b"left with no permissions, in a directory with none\n",
    ),
    ("held", b"kept open for writing by the user who wrote it\n"),
    ("linked", b"linked twice, by the user who wrote it\n"),
    ("attributed", b"given an extended attribute by its writer\n"),
    ("wrong", b"the content the tree names for this file\n"),
];

/// The writer, run as `nobody`: does nothing unless it is the writer.
#[test]
fn writer() {
    let Some(dir) = std::env::var_os(WRITE).map(PathBuf::from) else {
        return;
    };
    let mut held = None;
    for (name, bytes) in FILES {
        let path = dir.join(name);
        let content: Vec<u8> = if name == "wrong" {
            bytes.iter().map(|b| b ^ 1).collect()
        } else {
            bytes.to_vec()
        };
        let mut file = fs::File::create(&path).unwrap();
        file.write_all(&content).unwrap();
        match name {
            "good" => fs::set_permissions(&path, fs::Permissions::from_mode(0o000)).unwrap(),
            "held" => held = Some(file),
            "linked" => fs::hard_link(&path, dir.join("linked-again")).unwrap(),
            "attributed" => rustix::fs::setxattr(
                &path,
                "user.ordin-test",
                b"1",
                rustix::fs::XattrFlags::empty(),
            )
            .unwrap(),
            _ => {}
        }
    }
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o000)).unwrap();
    println!("{READY}");
    std::io::stdout().flush().unwrap();
    // Until the test closes its end.
    let mut rest = String::new();
    let _ = std::io::stdin().read_line(&mut rest);
    drop(held);
}

fn required() -> bool {
    if std::env::var_os("ORDIN_TEST_UNIT_AS_SHIPPED").is_none() {
        return false;
    }
    assert!(
        rustix::process::geteuid().is_root(),
        "ORDIN_TEST_UNIT_AS_SHIPPED is set, but this isn't root"
    );
    true
}

/// What failed, and the system call's error, if `result` is one.
fn io_errno(result: Result<ordin_store::Added, Error>) -> Option<(String, Option<i32>)> {
    match result {
        Err(Error::Io { what, cause }) => Some((what, cause.raw_os_error())),
        _ => None,
    }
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

#[test]
fn root_with_the_units_capabilities_takes_in_what_another_user_wrote() {
    if !required() {
        return;
    }
    let base = Path::new(BASE);
    let store_path = base.join("store");
    let lent = base.join("unpack");
    for path in [&store_path, &lent] {
        assert!(!path.exists(), "{} is there already", path.display());
    }
    let all: std::collections::BTreeMap<&str, FileDigests> = FILES
        .iter()
        .map(|(name, bytes)| (*name, file_digests(*bytes).unwrap()))
        .collect();
    let digests = |name: &str| all[name];
    let store = Store::create(&store_path, Verity::Require).unwrap();
    fs::create_dir(&lent).unwrap();
    fs::set_permissions(&lent, fs::Permissions::from_mode(0o700)).unwrap();
    std::os::unix::fs::chown(&lent, Some(NOBODY), Some(NOBODY)).unwrap();

    let mut writer = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "writer", "--nocapture", "--test-threads=1"])
        .env(WRITE, &lent)
        .uid(NOBODY)
        // As root, std drops every other group too.
        .gid(NOBODY)
        .current_dir("/")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let (ended, watched) = std::sync::mpsc::channel::<()>();
    let pid = rustix::process::Pid::from_child(&writer);
    std::thread::spawn(move || {
        if watched.recv_timeout(WRITER_LIMIT) == Err(std::sync::mpsc::RecvTimeoutError::Timeout) {
            let _ = rustix::process::kill_process(pid, rustix::process::Signal::KILL);
        }
    });
    let mut said = BufReader::new(writer.stdout.take().unwrap());
    let mut line = String::new();
    loop {
        line.clear();
        assert_ne!(said.read_line(&mut line).unwrap(), 0, "the writer ended");
        if line.trim_end().ends_with(READY) {
            break;
        }
    }
    let meta = fs::symlink_metadata(&lent).unwrap();
    assert_eq!((meta.uid(), meta.mode() & 0o7777), (NOBODY, 0o000));

    let parent: OwnedFd = fs::File::open(base).unwrap().into();
    let dir = take_back(parent.as_fd(), "unpack").unwrap();
    let meta = fs::symlink_metadata(&lent).unwrap();
    assert_eq!((meta.uid(), meta.mode() & 0o7777), (0, 0o700));

    let good = digests("good");
    let added = store.adopt_file(dir.as_fd(), "good", &good).unwrap();
    assert!(added.new && added.verity, "{added:?}");
    let placed = fs::symlink_metadata(object(&store_path, &good)).unwrap();
    assert_eq!(
        (
            placed.uid(),
            placed.gid(),
            placed.mode() & 0o7777,
            placed.nlink()
        ),
        (0, 0, 0o444, 1)
    );

    // Still open for writing by its writer: fs-verity can't be enabled.
    let (what, errno) = io_errno(store.adopt_file(dir.as_fd(), "held", &digests("held"))).unwrap();
    assert!(what.starts_with("enabling fs-verity"), "{what}");
    assert_eq!(errno, Some(etxtbsy()));

    match store.adopt_file(dir.as_fd(), "linked", &digests("linked")) {
        Err(Error::Unsafe(why)) => assert!(why.contains("has 2 links"), "{why}"),
        r => panic!("{r:?}"),
    }
    match store.adopt_file(dir.as_fd(), "attributed", &digests("attributed")) {
        Err(Error::Unsafe(why)) => assert!(why.contains("extended attributes"), "{why}"),
        r => panic!("{r:?}"),
    }
    match store.adopt_file(dir.as_fd(), "wrong", &digests("wrong")) {
        Err(Error::VerityMismatch { .. }) => {}
        r => panic!("{r:?}"),
    }
    for name in ["held", "linked", "attributed", "wrong"] {
        assert!(!store.has_file(&digests(name).fsverity).unwrap(), "{name}");
    }

    // Once its writer has ended, the file held is taken too.
    drop(writer.stdin.take());
    let status = writer.wait().unwrap();
    let _ = ended.send(());
    assert!(status.success(), "the writer: {status}");
    let added = store
        .adopt_file(dir.as_fd(), "held", &digests("held"))
        .unwrap();
    assert!(added.new && added.verity, "{added:?}");

    drop(store);
    fs::remove_dir_all(&store_path).unwrap();
    fs::remove_dir_all(&lent).unwrap();
}

/// `ETXTBSY`, which the kernel gives while a file is open for writing.
fn etxtbsy() -> i32 {
    rustix::io::Errno::TXTBSY.raw_os_error()
}
