// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

use ordin_core::Arch;
use ordin_plan::{Lock, Policy, Ref, Usr};
use rustix::fs::{self as sys, FlockOperation, Mode, OFlags};
use rustix::io::Errno;

use super::*;
use crate::{Error, Store, Verity};

struct Setup {
    _dir: tempfile::TempDir,
    path: PathBuf,
    store: Store,
}

fn setup() -> Setup {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("store");
    let store = Store::create(&path, Verity::WhereSupported).unwrap();
    Setup {
        _dir: dir,
        path,
        store,
    }
}

fn lock(arch: Arch) -> Lock {
    Lock {
        arch,
        request: Vec::new(),
        snapshot: None,
        policy: Policy::default(),
        packages: Vec::new(),
        choices: Vec::new(),
        soft: Vec::new(),
    }
}

fn record_path(root: &Path, n: u64) -> PathBuf {
    root.join("generations")
        .join(n.to_string())
        .join("generation.json")
}

fn writable(path: &Path) {
    fs::set_permissions(path, fs::Permissions::from_mode(0o644)).unwrap();
}

#[test]
fn a_new_store_has_room_for_generations() {
    let s = setup();
    for dir in ["generations", "refs"] {
        assert!(s.path.join(dir).is_dir(), "{dir}");
    }
    let lock = fs::metadata(s.path.join("lock")).unwrap();
    assert!(lock.is_file());
    assert_eq!(lock.mode() & 0o777, 0o600);
    assert!(s.store.generations().unwrap().is_empty());
    for name in RefName::ALL {
        assert!(s.store.read_ref(name).unwrap().is_none());
    }
}

#[test]
fn generations_are_numbered_and_name_their_parent() {
    let s = setup();
    let (first, d1) = s
        .store
        .new_generation(&lock(Arch::X86_64), None, None)
        .unwrap();
    assert_eq!(first.number, 1);
    assert_eq!(first.parent, None);
    assert_eq!(first.usr, None);
    assert_eq!(s.store.generation(1).unwrap(), (first.clone(), d1));
    let path = record_path(&s.path, 1);
    assert_eq!(fs::metadata(&path).unwrap().mode() & 0o777, 0o444);
    assert_eq!(
        Generation::from_bytes(&fs::read(&path).unwrap()).unwrap().1,
        d1
    );
    // Its lock is in the store, by its identity.
    let stored = s.store.read_meta(&first.lock, 1 << 20).unwrap();
    assert_eq!(Lock::from_bytes(&stored).unwrap().0, lock(Arch::X86_64));
    assert_eq!(s.store.add_lock(&lock(Arch::X86_64)).unwrap(), first.lock);
    let image = b"an image of /usr".repeat(500);
    let usr = Usr {
        image: ordin_tree::file_digests(image.as_slice()).unwrap().fsverity,
    };
    let (second, _) = s
        .store
        .new_generation(&lock(Arch::Aarch64), Some(1), Some(&image))
        .unwrap();
    // The image is beside the record, read-only, and recorded by its
    // fs-verity digest.
    let written = s.path.join("generations/2/usr.erofs");
    assert_eq!(fs::read(&written).unwrap(), image);
    assert_eq!(fs::metadata(&written).unwrap().mode() & 0o777, 0o444);
    assert!(!s.path.join("generations/1/usr.erofs").exists());
    assert_eq!(second.number, 2);
    assert_eq!(
        second.parent,
        Some(Parent {
            number: 1,
            digest: d1
        })
    );
    assert_eq!(second.usr, Some(usr));
    assert_eq!(s.store.generations().unwrap(), [1, 2]);
    // A parent that isn't there.
    assert!(
        s.store
            .new_generation(&lock(Arch::X86_64), Some(7), None)
            .is_err()
    );
    assert_eq!(s.store.generations().unwrap(), [1, 2]);
}

#[test]
fn what_an_interrupted_write_left_is_cleared() {
    let s = setup();
    let new = s.path.join("generations/.new");
    fs::create_dir(&new).unwrap();
    fs::write(new.join("generation.json"), b"half").unwrap();
    fs::write(new.join("usr.erofs"), b"half").unwrap();
    assert!(s.store.generations().unwrap().is_empty());
    let (g, _) = s
        .store
        .new_generation(&lock(Arch::X86_64), None, None)
        .unwrap();
    assert_eq!(g.number, 1);
    assert!(!new.exists());
    // An empty leftover too.
    fs::create_dir(&new).unwrap();
    assert_eq!(
        s.store
            .new_generation(&lock(Arch::X86_64), Some(1), None)
            .unwrap()
            .0
            .number,
        2
    );
}

#[test]
fn refs_point_at_generations_and_are_checked() {
    let s = setup();
    s.store
        .new_generation(&lock(Arch::X86_64), None, None)
        .unwrap();
    let (two, d2) = s
        .store
        .new_generation(&lock(Arch::X86_64), Some(1), None)
        .unwrap();
    let r = s.store.set_ref(RefName::Current, 1).unwrap();
    assert_eq!(r.generation, 1);
    assert_eq!(s.store.read_ref(RefName::Current).unwrap().unwrap().0, r);
    // Moved on: the ref is replaced whole.
    s.store.set_ref(RefName::Current, 2).unwrap();
    let (r, record) = s.store.read_ref(RefName::Current).unwrap().unwrap();
    assert_eq!(
        r,
        Ref {
            generation: 2,
            digest: d2
        }
    );
    assert_eq!(record, two);
    assert_eq!(
        fs::read(s.path.join("refs/current")).unwrap(),
        r.to_canonical_bytes().unwrap()
    );
    assert!(!s.path.join("refs/.current.new").exists());
    // Only at a generation there is.
    assert!(s.store.set_ref(RefName::Staged, 3).is_err());
    assert!(s.store.read_ref(RefName::Staged).unwrap().is_none());
    s.store.set_ref(RefName::Staged, 2).unwrap();
    s.store.clear_ref(RefName::Staged).unwrap();
    assert!(s.store.read_ref(RefName::Staged).unwrap().is_none());
    s.store.clear_ref(RefName::Staged).unwrap();
    // A ref whose digest isn't its generation's record.
    let wrong = Ref {
        generation: 1,
        digest: d2,
    };
    fs::write(
        s.path.join("refs/booted"),
        wrong.to_canonical_bytes().unwrap(),
    )
    .unwrap();
    let e = s.store.read_ref(RefName::Booted).unwrap_err();
    assert!(e.to_string().contains("it records generation 1 as"), "{e}");
    // One that isn't a ref at all, or is too large.
    fs::write(s.path.join("refs/booted"), b"{}").unwrap();
    assert!(matches!(
        s.store.read_ref(RefName::Booted),
        Err(Error::Corrupt { .. })
    ));
    fs::write(s.path.join("refs/booted"), vec![b' '; MAX_RECORD_SIZE + 1]).unwrap();
    assert!(matches!(
        s.store.read_ref(RefName::Booted),
        Err(Error::TooLarge { .. })
    ));
    // Exactly the limit isn't too large, only not a ref.
    fs::write(s.path.join("refs/booted"), vec![b' '; MAX_RECORD_SIZE]).unwrap();
    assert!(matches!(
        s.store.read_ref(RefName::Booted),
        Err(Error::Corrupt { .. })
    ));
    // One that names a generation that isn't there.
    let gone = Ref {
        generation: 9,
        digest: d2,
    };
    fs::write(
        s.path.join("refs/booted"),
        gone.to_canonical_bytes().unwrap(),
    )
    .unwrap();
    assert!(matches!(
        s.store.read_ref(RefName::Booted),
        Err(Error::Io { .. })
    ));
    // A symbolic link isn't followed.
    fs::remove_file(s.path.join("refs/booted")).unwrap();
    std::os::unix::fs::symlink("current", s.path.join("refs/booted")).unwrap();
    assert!(matches!(
        s.store.read_ref(RefName::Booted),
        Err(Error::Io { .. })
    ));
}

#[test]
fn a_record_that_isnt_what_it_should_be_is_damage() {
    let s = setup();
    let (one, _) = s
        .store
        .new_generation(&lock(Arch::X86_64), None, None)
        .unwrap();
    s.store
        .new_generation(&lock(Arch::X86_64), Some(1), None)
        .unwrap();
    let path = record_path(&s.path, 2);
    writable(&path);
    // Generation 1's record in generation 2's place.
    fs::write(&path, fs::read(record_path(&s.path, 1)).unwrap()).unwrap();
    let e = s.store.generation(2).unwrap_err();
    assert!(e.to_string().contains("it says it is generation 1"), "{e}");
    fs::write(&path, b"{").unwrap();
    assert!(matches!(s.store.generation(2), Err(Error::Corrupt { .. })));
    // A record whose lock isn't in the store.
    let h: String = one
        .lock
        .bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    fs::remove_file(s.path.join("objects/meta").join(&h[..2]).join(&h[2..])).unwrap();
    let e = s.store.generation(1).unwrap_err();
    assert!(e.to_string().contains("isn't in the store"), "{e}");
    assert!(s.store.generation(5).is_err());
    // Something else in generations/.
    fs::create_dir(s.path.join("generations/notes")).unwrap();
    let e = s.store.generations().unwrap_err();
    assert!(
        e.to_string().contains("it isn't a generation's number"),
        "{e}"
    );
    assert!(
        s.store
            .new_generation(&lock(Arch::X86_64), None, None)
            .is_err()
    );
}

#[test]
fn a_lock_that_breaks_its_format_isnt_stored() {
    let s = setup();
    let bad = lock(Arch::Noarch);
    assert!(matches!(s.store.add_lock(&bad), Err(Error::Mismatch(_))));
    assert!(s.store.new_generation(&bad, None, None).is_err());
    assert!(s.store.generations().unwrap().is_empty());
}

#[test]
fn the_lock_is_shared_or_exclusive() {
    let s = setup();
    let other = || {
        sys::open(
            s.path.join("lock"),
            OFlags::RDWR | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .unwrap()
    };
    let probe = other();
    {
        let _held = s.store.lock_exclusive().unwrap();
        assert_eq!(
            sys::flock(&probe, FlockOperation::NonBlockingLockShared),
            Err(Errno::WOULDBLOCK)
        );
    }
    sys::flock(&probe, FlockOperation::NonBlockingLockShared).unwrap();
    sys::flock(&probe, FlockOperation::Unlock).unwrap();
    {
        let _a = s.store.lock_shared().unwrap();
        let _b = s.store.lock_shared().unwrap();
        sys::flock(&probe, FlockOperation::NonBlockingLockShared).unwrap();
        assert_eq!(
            sys::flock(other(), FlockOperation::NonBlockingLockExclusive),
            Err(Errno::WOULDBLOCK)
        );
        sys::flock(&probe, FlockOperation::Unlock).unwrap();
    }
    sys::flock(&probe, FlockOperation::NonBlockingLockExclusive).unwrap();
    // A store without its lock file can't be locked.
    fs::remove_file(s.path.join("lock")).unwrap();
    assert!(s.store.lock_exclusive().is_err());
}

#[test]
fn an_exclusive_store_is_had_without_waiting_only_if_nobody_holds_the_lock() {
    let s = setup();
    let probe = sys::open(
        s.path.join("lock"),
        OFlags::RDWR | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .unwrap();
    // Held shared by someone else, it isn't had, and the other keeps it.
    sys::flock(&probe, FlockOperation::NonBlockingLockShared).unwrap();
    assert!(s.store.try_exclusive().unwrap().is_none());
    sys::flock(&probe, FlockOperation::Unlock).unwrap();
    {
        let held = s.store.try_exclusive().unwrap().unwrap();
        assert!(std::ptr::eq(held.store(), &s.store));
        assert_eq!(
            sys::flock(&probe, FlockOperation::NonBlockingLockShared),
            Err(Errno::WOULDBLOCK)
        );
        // Not twice.
        assert!(s.store.try_exclusive().unwrap().is_none());
    }
    sys::flock(&probe, FlockOperation::NonBlockingLockExclusive).unwrap();
    sys::flock(&probe, FlockOperation::Unlock).unwrap();
    fs::remove_file(s.path.join("lock")).unwrap();
    assert!(s.store.try_exclusive().is_err());
}

#[test]
fn an_exclusive_store_numbers_and_moves_refs_under_one_lock() {
    let s = setup();
    let probe = sys::open(
        s.path.join("lock"),
        OFlags::RDWR | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .unwrap();
    {
        let held = s.store.exclusive().unwrap();
        assert!(std::ptr::eq(held.store(), &s.store));
        // Nobody else can take the lock, shared or exclusive, while it is
        // held: not an import, not a garbage collection.
        assert_eq!(
            sys::flock(&probe, FlockOperation::NonBlockingLockShared),
            Err(Errno::WOULDBLOCK)
        );
        // Under it, a generation is numbered and refs move without taking
        // the lock again, which would wait for itself.
        let (record, digest) = held
            .new_generation(&lock(Arch::X86_64), None, Some(b"image"))
            .unwrap();
        assert_eq!(record.number, 1);
        let r = held.set_ref(RefName::Current, 1).unwrap();
        assert_eq!(r.digest, digest);
        let (second, _) = held
            .new_generation(&lock(Arch::Aarch64), Some(1), None)
            .unwrap();
        assert_eq!(second.number, 2);
        assert!(held.set_ref(RefName::Staged, 3).is_err());
        assert_eq!(
            sys::flock(&probe, FlockOperation::NonBlockingLockExclusive),
            Err(Errno::WOULDBLOCK)
        );
    }
    // Dropped, the lock is free again, and what was done under it stays.
    sys::flock(&probe, FlockOperation::NonBlockingLockExclusive).unwrap();
    sys::flock(&probe, FlockOperation::Unlock).unwrap();
    assert_eq!(s.store.generations().unwrap(), vec![1, 2]);
    let (r, record) = s.store.read_ref(RefName::Current).unwrap().unwrap();
    assert_eq!((r.generation, record.number), (1, 1));
    assert!(record.usr.is_some());
    assert!(s.store.read_ref(RefName::Staged).unwrap().is_none());
}

#[test]
fn generation_numbers_are_plain_decimals() {
    assert_eq!(parse_number("1"), Some(1));
    assert_eq!(parse_number("42"), Some(42));
    for bad in ["", "0", "01", "-1", "+1", "1a", "é", "18446744073709551616"] {
        assert_eq!(parse_number(bad), None, "{bad}");
    }
    let names: Vec<&str> = RefName::ALL.iter().map(|r| r.as_str()).collect();
    assert_eq!(names, ["current", "staged", "committed", "booted"]);
}
