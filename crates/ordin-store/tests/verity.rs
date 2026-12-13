// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! The kernel's fs-verity, on a file system that has it (ORD-200). CI's
//! fs-verity job points `ORDIN_TEST_VERITY_DIR` at ext4 with the `verity`
//! feature, and sets `ORDIN_TEST_VERITY_REQUIRED`, so the job fails if the
//! directory is missing. Elsewhere these tests have nothing to run on.

use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

use ordin_store::{Added, Error, Store, Verity};
use ordin_tree::file_digests;

fn dir() -> Option<PathBuf> {
    match std::env::var_os("ORDIN_TEST_VERITY_DIR") {
        Some(d) => Some(PathBuf::from(d)),
        None => {
            assert!(
                std::env::var_os("ORDIN_TEST_VERITY_REQUIRED").is_none(),
                "ORDIN_TEST_VERITY_REQUIRED is set, but ORDIN_TEST_VERITY_DIR isn't"
            );
            None
        }
    }
}

fn object(root: &std::path::Path, fsverity: &ordin_core::Digest) -> PathBuf {
    let h: String = fsverity
        .bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    root.join("objects/files").join(&h[..2]).join(&h[2..])
}

#[test]
fn file_objects_get_fs_verity_from_the_kernel() {
    let Some(base) = dir() else { return };
    let tmp = tempfile::tempdir_in(base).unwrap();
    let root = tmp.path().join("store");
    let store = Store::create(&root, Verity::Require).unwrap();
    let d = file_digests(&b"hello world"[..]).unwrap();
    let added = store.add_file(&d, |c| c.write_all(b"hello world")).unwrap();
    assert_eq!(
        added,
        Added {
            new: true,
            verity: true
        }
    );
    let path = object(&root, &d.fsverity);
    assert_eq!(fs::read(&path).unwrap(), b"hello world");
    // A file with fs-verity can't be opened for writing, even by its owner.
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(fs::OpenOptions::new().write(true).open(&path).is_err());
    assert_eq!(
        store.add_file(&d, |c| c.write_all(b"hello world")).unwrap(),
        Added {
            new: false,
            verity: true
        }
    );
}

#[test]
fn an_object_placed_without_fs_verity_is_checked_and_given_it() {
    let Some(base) = dir() else { return };
    let tmp = tempfile::tempdir_in(base).unwrap();
    let root = tmp.path().join("store");
    let store = Store::create(&root, Verity::Require).unwrap();
    for (content, good) in [(&b"planted"[..], true), (&b"PLANTED"[..], false)] {
        let d = file_digests(&b"planted"[..]).unwrap();
        let path = object(&root, &d.fsverity);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        let _ = fs::remove_file(&path);
        fs::write(&path, content).unwrap();
        // As objects are: only readable, so enabling fs-verity needs the
        // owner given write permission for a moment.
        fs::set_permissions(&path, fs::Permissions::from_mode(0o444)).unwrap();
        let result = store.add_file(&d, |c| c.write_all(b"planted"));
        if good {
            assert_eq!(
                result.unwrap(),
                Added {
                    new: false,
                    verity: true
                }
            );
        } else {
            assert!(matches!(result, Err(Error::Corrupt { .. })), "{result:?}");
        }
    }
}

#[test]
fn a_generations_image_gets_fs_verity_and_is_checked_by_it() {
    let Some(base) = dir() else { return };
    let tmp = tempfile::tempdir_in(base).unwrap();
    let root = tmp.path().join("store");
    let store = Store::create(&root, Verity::Require).unwrap();
    let lock = ordin_plan::Lock {
        arch: ordin_core::Arch::X86_64,
        request: Vec::new(),
        snapshot: None,
        policy: ordin_plan::Policy::default(),
        packages: Vec::new(),
        choices: Vec::new(),
        soft: Vec::new(),
    };
    let image = b"an erofs image".repeat(1000);
    let (record, _) = store.new_generation(&lock, None, Some(&image)).unwrap();
    assert_eq!(
        record.usr.map(|u| u.image),
        Some(file_digests(image.as_slice()).unwrap().fsverity)
    );
    let path = root.join("generations/1/usr.erofs");
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(fs::OpenOptions::new().write(true).open(&path).is_err());
    // Checked by the kernel's measurement.
    assert!(store.verify().unwrap().findings.is_empty());
}
