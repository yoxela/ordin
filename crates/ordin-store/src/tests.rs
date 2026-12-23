// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Write};
use std::os::fd::{AsFd, BorrowedFd};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use ordin_core::{Algorithm, Digest};
use ordin_tree::{FileDigests, file_digests};

use super::*;
use crate::object::Content;

/// Each file with fs-verity, by device and inode, and its digest.
type Enabled = Arc<Mutex<BTreeMap<(u64, u64), [u8; 32]>>>;

/// fs-verity as it would be, for file systems without it: enabling records
/// the file's digest by inode, and measuring gives it back.
#[derive(Clone, Default)]
struct Fake {
    unsupported: bool,
    lie: bool,
    forget: bool,
    enabled: Enabled,
}

fn key(fd: BorrowedFd<'_>) -> (u64, u64) {
    let stat = sys::fstat(fd).unwrap();
    (stat.st_dev, stat.st_ino)
}

impl Fsverity for Fake {
    fn enable(&self, fd: BorrowedFd<'_>) -> io::Result<bool> {
        if self.unsupported {
            return Ok(false);
        }
        // As the kernel does: whoever enables it must be allowed to write
        // the file. Root always is.
        let stat = sys::fstat(fd)?;
        if stat.st_mode & 0o200 == 0 && !rustix::process::geteuid().is_root() {
            return Err(io::Error::from(io::ErrorKind::PermissionDenied));
        }
        let file = std::fs::File::from(fd.try_clone_to_owned()?);
        let digests = file_digests(&mut std::io::BufReader::new(file))?;
        self.enabled
            .lock()
            .unwrap()
            .insert(key(fd), *digests.fsverity.bytes());
        Ok(true)
    }

    fn measure(&self, fd: BorrowedFd<'_>) -> io::Result<Option<[u8; 32]>> {
        if self.unsupported {
            return Ok(None);
        }
        if self.forget {
            return Ok(None);
        }
        let found = self.enabled.lock().unwrap().get(&key(fd)).copied();
        Ok(found.map(|d| if self.lie { [0; 32] } else { d }))
    }
}

struct Setup {
    _dir: tempfile::TempDir,
    path: PathBuf,
}

fn setup() -> Setup {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("store");
    Store::create(&path, Verity::WhereSupported).unwrap();
    Setup { _dir: dir, path }
}

fn store(path: &Path, verity: Verity, fake: &Fake) -> Store {
    Store::with(path, verity, Box::new(fake.clone())).unwrap()
}

fn digests(bytes: &[u8]) -> FileDigests {
    file_digests(bytes).unwrap()
}

/// Writes `bytes` as the content.
fn writing(bytes: &[u8]) -> impl FnOnce(&mut Content) -> Result<(), io::Error> + '_ {
    move |c: &mut Content| c.write_all(bytes)
}

fn hex(d: &Digest) -> String {
    d.bytes().iter().map(|b| format!("{b:02x}")).collect()
}

/// Where a file object is.
fn file_path(root: &Path, d: &FileDigests) -> PathBuf {
    let h = hex(&d.fsverity);
    root.join("objects/files").join(&h[..2]).join(&h[2..])
}

fn meta_path(root: &Path, d: &Digest) -> PathBuf {
    let h = hex(d);
    root.join("objects/meta").join(&h[..2]).join(&h[2..])
}

fn make_writable(path: &Path) {
    fs::set_permissions(path, fs::Permissions::from_mode(0o644)).unwrap();
}

#[test]
fn a_store_is_created_with_its_directories() {
    let s = setup();
    for dir in ["", "objects", "objects/files", "objects/meta"] {
        let meta = fs::symlink_metadata(s.path.join(dir)).unwrap();
        assert!(meta.is_dir(), "{dir}");
        assert_eq!(meta.mode() & 0o022, 0, "{dir}");
    }
    let opened = Store::open(&s.path, Verity::Require).unwrap();
    assert_eq!(opened.verity(), Verity::Require);
    assert!(format!("{opened:?}").contains("Require"));
    // It can't be created twice, nor opened where there is none.
    assert!(Store::create(&s.path, Verity::Require).is_err());
    assert!(Store::open(&s.path.join("nope"), Verity::Require).is_err());
}

#[test]
fn a_store_is_created_relative_to_a_directory() {
    let dir = tempfile::tempdir().unwrap();
    let fd = sys::open(dir.path(), DIR_OPEN, Mode::empty()).unwrap();
    let store = Store::create_at(fd.as_fd(), "made", "the made store", Verity::Require).unwrap();
    assert_eq!(store.verity(), Verity::Require);
    for sub in [
        "",
        "objects",
        "objects/files",
        "objects/meta",
        "generations",
        "refs",
    ] {
        let meta = fs::symlink_metadata(dir.path().join("made").join(sub)).unwrap();
        assert!(meta.is_dir(), "{sub}");
        assert_eq!(meta.mode() & 0o777, 0o755, "{sub}");
    }
    assert!(dir.path().join("made/lock").is_file());
    assert!(Store::open(&dir.path().join("made"), Verity::Require).is_ok());
    // Not twice, and never through a symbolic link: the name must be new.
    let e = Store::create_at(fd.as_fd(), "made", "the made store", Verity::Require).unwrap_err();
    assert!(
        e.to_string().contains("making the store the made store"),
        "{e}"
    );
    std::os::unix::fs::symlink(dir.path().join("made"), dir.path().join("link")).unwrap();
    assert!(Store::create_at(fd.as_fd(), "link", "link", Verity::Require).is_err());
    assert!(Store::create_at(fd.as_fd(), "a/b", "a/b", Verity::Require).is_err());
    assert!(!dir.path().join("a").exists());
}

#[test]
fn a_store_others_could_change_is_refused() {
    let s = setup();
    for dir in ["", "objects", "objects/files", "objects/meta"] {
        let path = s.path.join(dir);
        fs::set_permissions(&path, fs::Permissions::from_mode(0o777)).unwrap();
        let e = Store::open(&s.path, Verity::WhereSupported).unwrap_err();
        assert!(
            e.to_string()
                .contains("can be written by its group or others"),
            "{dir}: {e}"
        );
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
    }
    // A symbolic link in place of a directory is never followed.
    let elsewhere = s.path.join("elsewhere");
    fs::rename(s.path.join("objects/meta"), &elsewhere).unwrap();
    std::os::unix::fs::symlink(&elsewhere, s.path.join("objects/meta")).unwrap();
    assert!(Store::open(&s.path, Verity::WhereSupported).is_err());
    let link = s._dir.path().join("link");
    std::os::unix::fs::symlink(&s.path, &link).unwrap();
    assert!(Store::open(&link, Verity::WhereSupported).is_err());
}

#[test]
fn only_the_owner_or_root_is_trusted() {
    assert!(owner_ok(1000, 1000));
    assert!(owner_ok(0, 1000));
    assert!(!owner_ok(1001, 1000));
    assert!(owner_ok(0, 0));
    assert!(mode_ok(0o755));
    assert!(mode_ok(0o700));
    assert!(!mode_ok(0o775));
    assert!(!mode_ok(0o757));
    assert!(mode_ok(0o40755));
}

#[test]
fn a_file_object_is_written_once_with_fs_verity() {
    let s = setup();
    let fake = Fake::default();
    let st = store(&s.path, Verity::Require, &fake);
    let d = digests(b"hello world");
    assert!(!st.has_file(&d.fsverity).unwrap());
    assert_eq!(
        st.add_file(&d, writing(b"hello world")).unwrap(),
        Added {
            new: true,
            verity: true
        }
    );
    assert!(st.has_file(&d.fsverity).unwrap());
    // Another in the same directory, by its first two digits, isn't there.
    let mut near = *d.fsverity.bytes();
    near[31] ^= 1;
    let near = Digest::new(Algorithm::Sha256, near);
    assert!(!st.has_file(&near).unwrap());
    assert!(matches!(
        st.has_file(&d.content),
        Err(Error::WrongAlgorithm(..))
    ));
    let path = file_path(&s.path, &d);
    assert_eq!(fs::read(&path).unwrap(), b"hello world");
    let meta = fs::metadata(&path).unwrap();
    assert_eq!(meta.mode() & 0o7777, 0o444);
    // Added again: checked by its measurement, and nothing is written.
    let added = st
        .add_file(&d, |_: &mut Content| -> Result<(), io::Error> {
            panic!("an object already there isn't written again")
        })
        .unwrap();
    assert_eq!(
        added,
        Added {
            new: false,
            verity: true
        }
    );
    // An empty file is an object too.
    let empty = digests(b"");
    assert!(st.add_file(&empty, writing(b"")).unwrap().new);
    assert_eq!(fs::read(file_path(&s.path, &empty)).unwrap(), b"");
}

#[test]
fn without_fs_verity_objects_are_checked_by_reading() {
    let s = setup();
    let fake = Fake {
        unsupported: true,
        ..Fake::default()
    };
    let st = store(&s.path, Verity::WhereSupported, &fake);
    let d = digests(b"content");
    let not_verity = Added {
        new: true,
        verity: false,
    };
    assert_eq!(st.add_file(&d, writing(b"content")).unwrap(), not_verity);
    assert_eq!(
        st.add_file(&d, writing(b"content")).unwrap(),
        Added {
            new: false,
            verity: false
        }
    );
    // Changed in place: the same size, other bytes.
    let path = file_path(&s.path, &d);
    make_writable(&path);
    fs::write(&path, b"CONTENT").unwrap();
    let e = st.add_file(&d, writing(b"content")).unwrap_err();
    assert!(matches!(e, Error::Corrupt { .. }), "{e}");
    assert!(e.to_string().contains("its content has BLAKE3"), "{e}");
    // Another size.
    fs::write(&path, b"longer content").unwrap();
    let e = st.add_file(&d, writing(b"content")).unwrap_err();
    assert!(e.to_string().contains("it is 14 bytes, not 7"), "{e}");
    // Not a file at all.
    fs::remove_file(&path).unwrap();
    fs::create_dir(&path).unwrap();
    let e = st.add_file(&d, writing(b"content")).unwrap_err();
    assert!(e.to_string().contains("it isn't a regular file"), "{e}");
    // A symbolic link is never followed.
    fs::remove_dir(&path).unwrap();
    std::os::unix::fs::symlink("/etc/hostname", &path).unwrap();
    assert!(matches!(
        st.add_file(&d, writing(b"content")),
        Err(Error::Io { .. })
    ));
}

#[test]
fn a_store_that_requires_fs_verity_refuses_without_it() {
    let s = setup();
    let fake = Fake {
        unsupported: true,
        ..Fake::default()
    };
    let st = store(&s.path, Verity::Require, &fake);
    let d = digests(b"content");
    let e = st.add_file(&d, writing(b"content")).unwrap_err();
    assert!(matches!(e, Error::VerityUnsupported(_)), "{e}");
    assert!(!file_path(&s.path, &d).exists());
    // Nor does it accept an object written elsewhere without it.
    let lax = store(&s.path, Verity::WhereSupported, &fake);
    lax.add_file(&d, writing(b"content")).unwrap();
    let e = st.add_file(&d, writing(b"content")).unwrap_err();
    assert!(matches!(e, Error::VerityUnsupported(_)), "{e}");
}

#[test]
fn an_object_without_fs_verity_gets_it_when_it_can() {
    let s = setup();
    let off = Fake {
        unsupported: true,
        ..Fake::default()
    };
    let d = digests(b"content");
    store(&s.path, Verity::WhereSupported, &off)
        .add_file(&d, writing(b"content"))
        .unwrap();
    let on = Fake::default();
    assert_eq!(
        store(&s.path, Verity::Require, &on)
            .add_file(&d, writing(b"content"))
            .unwrap(),
        Added {
            new: false,
            verity: true
        }
    );
}

#[test]
fn content_other_than_expected_is_never_placed() {
    let s = setup();
    let fake = Fake::default();
    let st = store(&s.path, Verity::Require, &fake);
    let d = digests(b"expected");
    let e = st.add_file(&d, writing(b"EXPECTED")).unwrap_err();
    assert!(matches!(e, Error::Mismatch(_)), "{e}");
    assert!(e.to_string().contains("8 bytes with BLAKE3"), "{e}");
    let e = st.add_file(&d, writing(b"expected!")).unwrap_err();
    assert!(matches!(e, Error::Content(_)), "{e}");
    assert!(
        e.to_string().contains("more than the 8 bytes expected"),
        "{e}"
    );
    let e = st
        .add_file(&d, |_: &mut Content| Err(io::Error::other("source failed")))
        .unwrap_err();
    assert_eq!(e.to_string(), "writing the content failed: source failed");
    // The message holds the cause, so the cause isn't given again.
    assert!(std::error::Error::source(&e).is_none());
    let io = Error::io("reading x", io::Error::other("it broke"));
    assert_eq!(io.to_string(), "reading x: it broke");
    assert!(std::error::Error::source(&io).is_none());
    let e = st.add_file(&d, writing(b"expec")).unwrap_err();
    assert!(matches!(e, Error::Mismatch(_)), "{e}");
    assert!(!file_path(&s.path, &d).exists());
    // The kernel's measurement must agree.
    let liar = Fake {
        lie: true,
        ..Fake::default()
    };
    let st = store(&s.path, Verity::Require, &liar);
    let e = st.add_file(&d, writing(b"expected")).unwrap_err();
    assert!(matches!(e, Error::VerityMismatch { .. }), "{e}");
    assert!(
        e.to_string()
            .contains("measured fs-verity digest sha256:0000"),
        "{e}"
    );
    assert!(!file_path(&s.path, &d).exists());
}

#[test]
fn a_measurement_that_disagrees_is_damage() {
    let s = setup();
    let fake = Fake::default();
    let d = digests(b"content");
    store(&s.path, Verity::Require, &fake)
        .add_file(&d, writing(b"content"))
        .unwrap();
    let liar = Fake { lie: true, ..fake };
    let e = store(&s.path, Verity::Require, &liar)
        .add_file(&d, writing(b"content"))
        .unwrap_err();
    assert!(matches!(e, Error::Corrupt { .. }), "{e}");
    assert!(
        e.to_string().contains("fs-verity measures sha256:0000"),
        "{e}"
    );
}

#[test]
fn a_file_added_meanwhile_is_checked_and_kept() {
    let s = setup();
    let fake = Fake::default();
    let st = store(&s.path, Verity::Require, &fake);
    let d = digests(b"race");
    let added = st
        .add_file(&d, |c: &mut Content| {
            // Someone else adds it while this content is written.
            st.add_file(&d, writing(b"race")).unwrap();
            c.write_all(b"race")
        })
        .unwrap();
    assert_eq!(
        added,
        Added {
            new: false,
            verity: true
        }
    );
}

#[test]
fn objects_are_named_by_the_right_kind_of_digest() {
    let s = setup();
    let st = store(&s.path, Verity::WhereSupported, &Fake::default());
    let mut d = digests(b"x");
    let wrong = d.content;
    d.fsverity = wrong;
    let e = st.add_file(&d, writing(b"x")).unwrap_err();
    assert_eq!(e.to_string(), format!("{wrong} isn't a sha256 digest"));
    let mut d = digests(b"x");
    d.content = d.fsverity;
    assert!(matches!(
        st.add_file(&d, writing(b"x")),
        Err(Error::WrongAlgorithm(..))
    ));
    let sha = Digest::new(Algorithm::Sha256, [1; 32]);
    assert!(matches!(
        st.add_meta(&sha, b""),
        Err(Error::WrongAlgorithm(..))
    ));
    assert!(matches!(st.has_meta(&sha), Err(Error::WrongAlgorithm(..))));
    assert!(matches!(
        st.read_meta(&sha, 1),
        Err(Error::WrongAlgorithm(..))
    ));
    assert!(matches!(
        st.add_signature(&sha, b""),
        Err(Error::WrongAlgorithm(..))
    ));
    assert!(matches!(
        st.signatures(&sha, 1),
        Err(Error::WrongAlgorithm(..))
    ));
}

#[test]
fn metadata_is_kept_by_its_digest_and_checked_when_read() {
    let s = setup();
    let st = store(&s.path, Verity::Require, &Fake::default());
    let bytes = b"{\"ordin\":1}";
    let d = Digest::blake3(bytes);
    assert!(!st.has_meta(&d).unwrap());
    assert!(st.add_meta(&d, bytes).unwrap());
    assert!(!st.add_meta(&d, bytes).unwrap());
    assert!(st.has_meta(&d).unwrap());
    assert_eq!(st.read_meta(&d, 100).unwrap(), bytes);
    assert_eq!(st.read_meta(&d, bytes.len() as u64).unwrap(), bytes);
    let e = st.read_meta(&d, 3).unwrap_err();
    assert!(
        e.to_string().contains(&format!(
            "is {} bytes, more than the 3 allowed",
            bytes.len()
        )),
        "{e}"
    );
    let path = meta_path(&s.path, &d);
    assert_eq!(fs::metadata(&path).unwrap().mode() & 0o7777, 0o444);
    // Bytes that aren't the digest are refused.
    let e = st.add_meta(&d, b"other").unwrap_err();
    assert!(matches!(e, Error::Mismatch(_)), "{e}");
    // A damaged object is found when read, or added again.
    make_writable(&path);
    fs::write(&path, b"{\"ordin\":2}").unwrap();
    assert!(matches!(st.read_meta(&d, 100), Err(Error::Corrupt { .. })));
    assert!(matches!(st.add_meta(&d, bytes), Err(Error::Corrupt { .. })));
    fs::write(&path, b"{\"ordin\":1} and more").unwrap();
    assert!(matches!(
        st.add_meta(&d, bytes),
        Err(Error::TooLarge { .. })
    ));
    // One that isn't there.
    let missing = Digest::blake3(b"missing");
    assert!(!st.has_meta(&missing).unwrap());
    assert!(matches!(st.read_meta(&missing, 100), Err(Error::Io { .. })));
    let near = Digest::new(Algorithm::Blake3, {
        let mut b = *d.bytes();
        b[31] ^= 1;
        b
    });
    assert!(!st.has_meta(&near).unwrap());
    assert!(matches!(st.read_meta(&near, 100), Err(Error::Io { .. })));
}

#[test]
fn signatures_are_kept_beside_their_manifest() {
    let s = setup();
    let st = store(&s.path, Verity::Require, &Fake::default());
    let manifest = Digest::blake3(b"manifest");
    assert!(st.signatures(&manifest, 100).unwrap().is_empty());
    let a = st.add_signature(&manifest, b"signature a").unwrap();
    let b = st.add_signature(&manifest, b"signature b").unwrap();
    assert_eq!(st.add_signature(&manifest, b"signature a").unwrap(), a);
    assert_eq!(a, Digest::blake3(b"signature a"));
    let mut expected = vec![
        (hex(&a), b"signature a".to_vec()),
        (hex(&b), b"signature b".to_vec()),
    ];
    expected.sort();
    assert_eq!(
        st.signatures(&manifest, 100).unwrap(),
        expected.into_iter().map(|(_, s)| s).collect::<Vec<_>>()
    );
    // Another manifest in the same directory has none.
    let h = hex(&manifest);
    let mut sibling = *manifest.bytes();
    sibling[31] ^= 1;
    let sibling = Digest::new(Algorithm::Blake3, sibling);
    assert_eq!(&hex(&sibling)[..2], &h[..2]);
    assert!(st.signatures(&sibling, 100).unwrap().is_empty());
    let dir = s
        .path
        .join("objects/meta")
        .join(&h[..2])
        .join(format!("{}.sig", &h[2..]));
    // A damaged one, or anything else there, is an error.
    let path = dir.join(hex(&a));
    make_writable(&path);
    fs::write(&path, b"signature A").unwrap();
    assert!(matches!(
        st.signatures(&manifest, 100),
        Err(Error::Corrupt { .. })
    ));
    fs::write(&path, b"signature a").unwrap();
    assert!(st.signatures(&manifest, 5).is_err());
    fs::write(dir.join("notes"), b"").unwrap();
    let e = st.signatures(&manifest, 100).unwrap_err();
    assert!(
        e.to_string().contains("its name isn't a BLAKE3 digest"),
        "{e}"
    );
}

#[test]
fn the_kernel_says_when_it_has_no_fs_verity() {
    // tmpfs has no fs-verity, and neither has every kernel.
    let dir = tempfile::tempdir_in("/dev/shm").unwrap_or_else(|_| tempfile::tempdir().unwrap());
    let path = dir.path().join("f");
    fs::write(&path, b"x").unwrap();
    let file = fs::File::open(&path).unwrap();
    use std::os::fd::AsFd;
    if Kernel.enable(file.as_fd()).unwrap() {
        // This file system has it after all: then it measures the content.
        assert_eq!(
            Kernel.measure(file.as_fd()).unwrap(),
            Some(*digests(b"x").fsverity.bytes())
        );
    } else {
        assert_eq!(Kernel.measure(file.as_fd()).unwrap(), None);
    }
    // A file open for writing can't have it enabled.
    let w = fs::OpenOptions::new().write(true).open(&path).unwrap();
    assert!(Kernel.enable(w.as_fd()).is_err() || !Kernel.enable(file.as_fd()).unwrap());
}

#[test]
fn fs_verity_that_measures_nothing_after_enabling_is_refused() {
    let s = setup();
    let forgetful = Fake {
        forget: true,
        ..Fake::default()
    };
    let st = store(&s.path, Verity::WhereSupported, &forgetful);
    let d = digests(b"content");
    let e = st.add_file(&d, writing(b"content")).unwrap_err();
    assert!(
        e.to_string().contains("measured fs-verity digest nothing"),
        "{e}"
    );
}

#[test]
fn content_can_be_flushed_as_it_is_written() {
    let s = setup();
    let st = store(&s.path, Verity::WhereSupported, &Fake::default());
    let d = digests(b"flushed");
    st.add_file(&d, |c: &mut Content| {
        c.write_all(b"flushed")?;
        c.flush()
    })
    .unwrap();
}

#[test]
fn something_else_where_a_directory_belongs_is_an_error() {
    let s = setup();
    let st = store(&s.path, Verity::WhereSupported, &Fake::default());
    let manifest = Digest::blake3(b"manifest");
    let h = hex(&manifest);
    let dir = s.path.join("objects/meta").join(&h[..2]);
    fs::create_dir(&dir).unwrap();
    // A file where the signatures' directory goes.
    fs::write(dir.join(format!("{}.sig", &h[2..])), b"").unwrap();
    assert!(matches!(
        st.add_signature(&manifest, b"sig"),
        Err(Error::Io { .. })
    ));
    assert!(matches!(
        st.signatures(&manifest, 100),
        Err(Error::Io { .. })
    ));
    // A file where a two-digit directory goes.
    let other = Digest::blake3(b"other");
    let o = hex(&other);
    let path = s.path.join("objects/meta").join(&o[..2]);
    if !path.exists() {
        fs::write(&path, b"").unwrap();
        assert!(matches!(st.has_meta(&other), Err(Error::Io { .. })));
        assert!(matches!(
            st.add_meta(&other, b"other"),
            Err(Error::Io { .. })
        ));
    }
}

#[test]
fn a_damaged_signature_is_found_when_added_again() {
    let s = setup();
    let st = store(&s.path, Verity::WhereSupported, &Fake::default());
    let manifest = Digest::blake3(b"manifest");
    let sig = st.add_signature(&manifest, b"signature").unwrap();
    let h = hex(&manifest);
    let path = s
        .path
        .join("objects/meta")
        .join(&h[..2])
        .join(format!("{}.sig", &h[2..]))
        .join(hex(&sig));
    make_writable(&path);
    fs::write(&path, b"SIGNATURE").unwrap();
    assert!(matches!(
        st.add_signature(&manifest, b"signature"),
        Err(Error::Corrupt { .. })
    ));
}

#[test]
fn a_directory_that_cant_be_written_stops_an_add() {
    if rustix::process::geteuid().is_root() {
        return;
    }
    let s = setup();
    let st = store(&s.path, Verity::WhereSupported, &Fake::default());
    let files = s.path.join("objects/files");
    fs::set_permissions(&files, fs::Permissions::from_mode(0o555)).unwrap();
    let d = digests(b"content");
    let e = st.add_file(&d, writing(b"content")).unwrap_err();
    fs::set_permissions(&files, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(e.to_string().starts_with("making objects/files/"), "{e}");
}

#[test]
fn every_open_uses_the_flags_its_safety_rests_on() {
    use crate::object::{ANONYMOUS, OBJECT_OPEN, REOPEN};
    assert_eq!(
        RESOLVE,
        ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS
    );
    assert_eq!(
        DIR_OPEN,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW
    );
    assert_eq!(
        OBJECT_OPEN,
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW
    );
    assert_eq!(ANONYMOUS, OFlags::TMPFILE | OFlags::RDWR | OFlags::CLOEXEC);
    assert_eq!(REOPEN, OFlags::RDONLY | OFlags::CLOEXEC);
}

#[test]
fn one_inode_is_the_same_device_and_number() {
    use crate::object::same;
    let dir = tempfile::tempdir().unwrap();
    let a = dir.path().join("a");
    let b = dir.path().join("b");
    fs::write(&a, b"a").unwrap();
    fs::write(&b, b"b").unwrap();
    let stat = |p: &Path| sys::stat(p).unwrap();
    let (sa, sb) = (stat(&a), stat(&b));
    assert!(same(&sa, &stat(&a)));
    assert!(!same(&sa, &sb));
    // The same number on another device is another file.
    let mut elsewhere = sa;
    elsewhere.st_dev = sa.st_dev.wrapping_add(1);
    assert!(!same(&sa, &elsewhere));
}
