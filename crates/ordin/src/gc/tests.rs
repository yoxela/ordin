// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};

use super::*;

/// A running system's root, with a store, and another root with none.
fn roots() -> (tempfile::TempDir, tempfile::TempDir) {
    let system = tempfile::tempdir().unwrap();
    fs::create_dir_all(system.path().join(STORE)).unwrap();
    let other = tempfile::tempdir().unwrap();
    fs::create_dir_all(other.path().join("var/lib")).unwrap();
    (system, other)
}

fn refused(root: &Path, system: &Path) -> String {
    format!("{:#}", run(root, None, true, system).unwrap_err())
}

#[test]
fn the_running_systems_root_is_refused_however_it_is_reached() {
    let (system, other) = roots();
    let tell = "it is the running system's: run `ordin gc` without --root, which asks ordind";
    assert_eq!(
        refused(system.path(), system.path()),
        format!("{} is refused: {tell}", system.path().display())
    );
    let link = other.path().join("link");
    symlink(system.path(), &link).unwrap();
    assert_eq!(
        refused(&link, system.path()),
        format!("{} is refused: {tell}", link.display())
    );
    // Its store, under another root.
    symlink(system.path().join(STORE), other.path().join(STORE)).unwrap();
    assert_eq!(
        refused(other.path(), system.path()),
        format!(
            "the store {} is refused: {tell}",
            other.path().join(STORE).display()
        )
    );
}

#[test]
fn another_root_is_collected_in_or_says_why_not() {
    let (system, other) = roots();
    // No store: it gets as far as opening one.
    let e = refused(other.path(), system.path());
    assert!(e.starts_with("opening the store "), "{e}");
    // A system with no store of its own refuses nothing.
    let bare = tempfile::tempdir().unwrap();
    let e = refused(other.path(), bare.path());
    assert!(e.starts_with("opening the store "), "{e}");
    let store = Store::create(&other.path().join(STORE), Verity::WhereSupported).unwrap();
    drop(store);
    let c = run(other.path(), Some(1), true, system.path()).unwrap();
    assert_eq!(
        c,
        Collected {
            bytes: 0,
            dry_run: true,
            files: 0,
            kept: vec![],
            meta: 0,
            removed: vec![]
        }
    );
    assert!(
        !run(other.path(), None, false, system.path())
            .unwrap()
            .dry_run
    );
}

#[test]
fn a_root_that_cant_be_looked_at_is_an_error() {
    if rustix::process::geteuid().is_root() {
        // Root may look at anything.
        return;
    }
    let (system, other) = roots();
    let shut = other.path().join("shut");
    fs::create_dir(&shut).unwrap();
    fs::set_permissions(&shut, fs::Permissions::from_mode(0o000)).unwrap();
    let e = refused(&shut.join("root"), system.path());
    fs::set_permissions(&shut, fs::Permissions::from_mode(0o700)).unwrap();
    assert!(
        e.starts_with(&format!("reading {}", shut.join("root").display())),
        "{e}"
    );
}
