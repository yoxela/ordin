// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! Removing what a failed install made: never through a link, never on
//! another file system, never too deep, and saying what is left.

use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::Path;

use super::*;

fn open(path: &Path) -> OwnedFd {
    sys::open(path, ROOT_OPEN, Mode::empty()).unwrap()
}

#[test]
fn a_tree_is_removed_without_following_links() {
    let base = tempfile::tempdir().unwrap();
    let b = base.path();
    let outside = b.join("outside");
    fs::create_dir(&outside).unwrap();
    fs::write(outside.join("keep"), "keep").unwrap();
    let tree = b.join("tree");
    fs::create_dir_all(tree.join("a/b/c")).unwrap();
    fs::write(tree.join("a/b/c/file"), "x").unwrap();
    fs::write(tree.join("a/read-only"), "x").unwrap();
    fs::set_permissions(tree.join("a/read-only"), fs::Permissions::from_mode(0o444)).unwrap();
    symlink(&outside, tree.join("a/link")).unwrap();
    symlink(outside.join("keep"), tree.join("file-link")).unwrap();
    let dir = open(b);
    remove_tree(&dir, "tree", MAX_DEPTH).unwrap();
    assert!(!tree.exists());
    assert_eq!(fs::read(outside.join("keep")).unwrap(), b"keep");
}

#[test]
fn a_tree_too_deep_or_not_a_directory_is_left() {
    let base = tempfile::tempdir().unwrap();
    let b = base.path();
    fs::create_dir_all(b.join("deep/1/2/3")).unwrap();
    let dir = open(b);
    assert_eq!(remove_tree(&dir, "deep", 3), Err(Errno::LOOP));
    assert!(b.join("deep/1/2/3").is_dir());
    remove_tree(&dir, "deep", 4).unwrap();
    assert!(!b.join("deep").exists());
    // Nor is the top followed or taken for a directory.
    fs::create_dir(b.join("real")).unwrap();
    symlink(b.join("real"), b.join("link")).unwrap();
    assert_eq!(remove_tree(&dir, "link", MAX_DEPTH), Err(Errno::LOOP));
    fs::write(b.join("file"), "x").unwrap();
    assert_eq!(remove_tree(&dir, "file", MAX_DEPTH), Err(Errno::NOTDIR));
    assert!(b.join("real").is_dir() && b.join("file").is_file());
    assert_eq!(remove_tree(&dir, "gone", MAX_DEPTH), Err(Errno::NOENT));
}

#[test]
fn undoing_removes_what_was_made_and_says_what_is_left() {
    let base = tempfile::tempdir().unwrap();
    let b = base.path();
    fs::create_dir_all(b.join("var/lib/.ordin-new/objects")).unwrap();
    let root = open(b);
    let var = open(&b.join("var"));
    let lib = open(&b.join("var/lib"));
    let made = |made| Made {
        shown: "/r",
        root: &root,
        var: &var,
        lib: Some(&lib),
        made,
    };
    // A store that can't be removed is left, and said.
    fs::create_dir_all(b.join("var/lib/.ordin-new/1/2/3/4/5/6/7/8")).unwrap();
    let e = made((false, false)).undo(Error::Root("why".to_owned()));
    assert!(
        e.to_string().starts_with("why; /r/var/lib/.ordin-new ("),
        "{e}"
    );
    fs::remove_dir_all(b.join("var/lib/.ordin-new/1")).unwrap();
    // What wasn't made stays.
    let e = made((false, false)).undo(Error::Root("why".to_owned()));
    assert_eq!(e.to_string(), "why");
    assert!(b.join("var/lib").is_dir());
    assert!(!b.join("var/lib/.ordin-new").exists());
    // What was made goes, unless something else is in it now.
    fs::create_dir(b.join("var/lib/.ordin-new")).unwrap();
    fs::write(b.join("var/lib/other"), "").unwrap();
    let e = made((true, true)).undo(Error::Root("why".to_owned()));
    assert!(matches!(e, Error::Unfinished { .. }), "{e}");
    let text = e.to_string();
    assert!(text.starts_with("why; /r/var/lib ("), "{text}");
    assert!(text.contains("), /r/var ("), "{text}");
    assert!(
        text.ends_with(" is left, and must be removed by hand"),
        "{text}"
    );
    assert!(!b.join("var/lib/.ordin-new").exists());
    fs::remove_file(b.join("var/lib/other")).unwrap();
    // A store that was never made isn't left.
    let e = made((true, true)).undo(Error::Root("why".to_owned()));
    assert_eq!(e.to_string(), "why");
    assert!(!b.join("var").exists());
    // Without var/lib, only var is removed.
    fs::create_dir(b.join("var")).unwrap();
    let var = open(&b.join("var"));
    let e = Made {
        shown: "/r",
        root: &root,
        var: &var,
        lib: None,
        made: (true, false),
    }
    .undo(Error::Root("why".to_owned()));
    assert_eq!(e.to_string(), "why");
    assert!(!b.join("var").exists());
}

#[test]
fn only_a_directory_of_this_user_or_root_that_others_cant_change_is_trusted() {
    assert!(owner_ok(1000, 1000));
    assert!(owner_ok(0, 1000));
    assert!(owner_ok(0, 0));
    assert!(!owner_ok(1001, 1000));
    assert!(!owner_ok(1000, 0));
    // `/` belongs to root, and nobody else can change it.
    check_dir(&open(Path::new("/")), "/").unwrap();
    let base = tempfile::tempdir().unwrap();
    fs::set_permissions(base.path(), fs::Permissions::from_mode(0o757)).unwrap();
    let e = check_dir(&open(base.path()), "it").unwrap_err();
    assert_eq!(
        e.to_string(),
        "it can be written by its group or others (mode 757)"
    );
}
