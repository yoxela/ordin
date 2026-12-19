// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

use std::fs;
use std::io::Write;
use std::path::PathBuf;

use ordin_core::Digest;
use ordin_manifest::Manifest;
use ordin_tree::{FileDigests, file_digests};

use super::*;
use crate::RefName;
use crate::test_support::*;

/// Three generations: 1 has aa, 2 has aa and bb, 3 has bb and cc.
fn three(s: &Setup) -> (Digest, Digest, Digest) {
    let aa = add_package(
        &s.store,
        "aa",
        &[("aa", b"aa runtime"), ("shared", b"shared")],
        &[("aa.doc", b"aa doc")],
    );
    let bb = add_package(
        &s.store,
        "bb",
        &[("bb", b"bb runtime"), ("shared", b"shared")],
        &[],
    );
    let cc = add_package(
        &s.store,
        "cc",
        &[("cc", b"cc runtime")],
        &[("cc.doc", b"cc doc")],
    );
    let rt = &["runtime"][..];
    s.store
        .new_generation(&lock(&[("aa", aa, rt)]), None, None)
        .unwrap();
    s.store
        .new_generation(&lock(&[("aa", aa, rt), ("bb", bb, rt)]), Some(1), None)
        .unwrap();
    s.store
        .new_generation(
            &lock(&[("bb", bb, rt), ("cc", cc, &["doc", "runtime"])]),
            Some(2),
            None,
        )
        .unwrap();
    (aa, bb, cc)
}

#[test]
fn an_empty_store_has_nothing_to_collect() {
    let s = setup();
    assert_eq!(
        s.store.collect(DEFAULT_KEEP, false).unwrap(),
        Collected::default()
    );
    assert_eq!(DEFAULT_KEEP, 3);
}

#[test]
fn what_no_kept_generation_refers_to_is_removed() {
    let s = setup();
    let (aa, bb, cc) = three(&s);
    s.store.set_ref(RefName::Current, 3).unwrap();
    // What should go: aa's manifest and two trees, the locks of 1 and 2,
    // and aa's two files of its own.
    let m = Manifest::from_signed_bytes(&fs::read(meta_path(&s.path, &aa)).unwrap())
        .unwrap()
        .0;
    let mut doomed: Vec<PathBuf> = vec![meta_path(&s.path, &aa)];
    doomed.extend(m.facets.values().map(|e| meta_path(&s.path, &e.tree)));
    for n in [1, 2] {
        doomed.push(meta_path(&s.path, &s.store.generation(n).unwrap().0.lock));
    }
    doomed.push(file_path(&s.path, b"aa runtime"));
    doomed.push(file_path(&s.path, b"aa doc"));
    let bytes: u64 = doomed.iter().map(|p| fs::metadata(p).unwrap().len()).sum();
    let collected = s.store.collect(1, false).unwrap();
    assert_eq!(collected.kept, [3]);
    assert_eq!(collected.removed, [1, 2]);
    assert_eq!(s.store.generations().unwrap(), [3]);
    assert!(!s.path.join("generations/1").exists());
    // aa is gone, with its files, signatures and doc; what 3 uses stays.
    assert!(!meta_path(&s.path, &aa).exists());
    assert!(!file_path(&s.path, b"aa runtime").exists());
    assert!(!file_path(&s.path, b"aa doc").exists());
    assert!(s.store.signatures(&aa, 100).unwrap().is_empty());
    for content in [&b"bb runtime"[..], b"shared", b"cc runtime", b"cc doc"] {
        assert!(file_path(&s.path, content).exists());
    }
    for digest in [bb, cc, Digest::blake3(LICENSE)] {
        assert!(meta_path(&s.path, &digest).exists());
    }
    assert_eq!(s.store.signatures(&bb, 100).unwrap().len(), 1);
    // Removed: aa's manifest and its two trees, and the locks of 1 and 2.
    assert_eq!(collected.meta, 5);
    assert_eq!(collected.files, 2);
    assert_eq!(collected.bytes, bytes);
    assert!(doomed.iter().all(|p| !p.exists()));
    // Again: nothing more to do, and the kept generation reads whole.
    let again = s.store.collect(1, false).unwrap();
    assert_eq!(
        (again.removed.len(), again.meta, again.files, again.bytes),
        (0, 0, 0, 0)
    );
    assert!(s.store.read_ref(RefName::Current).unwrap().is_some());
}

#[test]
fn a_dry_run_only_reports() {
    let s = setup();
    three(&s);
    let before = tree_listing(&s.path);
    let report = s.store.collect(1, true).unwrap();
    assert_eq!(report.removed, [1, 2]);
    assert_eq!((report.meta, report.files), (5, 2));
    assert!(report.bytes > 0);
    assert_eq!(tree_listing(&s.path), before);
    assert_eq!(s.store.collect(1, false).unwrap(), report);
}

#[test]
fn every_generation_a_ref_names_is_kept() {
    let s = setup();
    three(&s);
    s.store.set_ref(RefName::Booted, 1).unwrap();
    s.store.set_ref(RefName::Committed, 2).unwrap();
    let c = s.store.collect(0, false).unwrap();
    assert_eq!(c.kept, [1, 2]);
    assert_eq!(c.removed, [3]);
    // The newest three, by default.
    let s = setup();
    three(&s);
    assert_eq!(
        s.store.collect(DEFAULT_KEEP, false).unwrap().kept,
        [1, 2, 3]
    );
    assert_eq!(s.store.collect(2, false).unwrap().kept, [2, 3]);
}

#[test]
fn only_the_facets_a_lock_installs_keep_their_files() {
    let s = setup();
    let aa = add_package(&s.store, "aa", &[("aa", b"runtime")], &[("aa.doc", b"doc")]);
    s.store
        .new_generation(&lock(&[("aa", aa, &["runtime"])]), None, None)
        .unwrap();
    let c = s.store.collect(1, false).unwrap();
    assert_eq!((c.files, c.meta), (1, 0));
    assert!(!file_path(&s.path, b"doc").exists());
    assert!(file_path(&s.path, b"runtime").exists());
}

#[test]
fn objects_nothing_ever_referred_to_are_removed() {
    let s = setup();
    // An import that stopped before its manifest.
    let d: FileDigests = file_digests(&b"half an import"[..]).unwrap();
    s.store
        .add_file(&d, |c| c.write_all(b"half an import"))
        .unwrap();
    s.store
        .add_meta(&Digest::blake3(b"a tree"), b"a tree")
        .unwrap();
    let c = s.store.collect(DEFAULT_KEEP, false).unwrap();
    assert_eq!((c.files, c.meta), (1, 1));
    assert!(!file_path(&s.path, b"half an import").exists());
}

#[test]
fn nothing_is_removed_when_a_kept_generation_cant_be_read() {
    let s = setup();
    let (_, bb, _) = three(&s);
    let before = tree_listing(&s.path);
    let path = meta_path(&s.path, &bb);
    let saved = fs::read(&path).unwrap();
    fs::remove_file(&path).unwrap();
    assert!(s.store.collect(1, false).is_err());
    let mut expected = before.clone();
    expected.retain(|p| *p != path);
    assert_eq!(tree_listing(&s.path), expected);
    // A damaged lock or tree stops it too.
    fs::write(&path, &saved).unwrap();
    let (record, _) = s.store.generation(3).unwrap();
    let lock_path = meta_path(&s.path, &record.lock);
    fs::set_permissions(
        &lock_path,
        std::os::unix::fs::PermissionsExt::from_mode(0o644),
    )
    .unwrap();
    let good_lock = fs::read(&lock_path).unwrap();
    fs::write(&lock_path, b"{}").unwrap();
    assert!(s.store.collect(1, false).is_err());
    fs::write(&lock_path, &good_lock).unwrap();
    // A ref that can't be read stops it before anything else.
    fs::write(s.path.join("refs/booted"), b"{").unwrap();
    assert!(s.store.collect(1, false).is_err());
    fs::remove_file(s.path.join("refs/booted")).unwrap();
    assert_eq!(s.store.collect(1, false).unwrap().removed, [1, 2]);
}

#[test]
fn a_manifest_or_tree_that_isnt_one_stops_the_mark() {
    let s = setup();
    let fake = b"{\"not\":\"a manifest\"}";
    let fake_digest = Digest::blake3(fake);
    s.store.add_meta(&fake_digest, fake).unwrap();
    s.store
        .new_generation(&lock(&[("aa", fake_digest, &["runtime"])]), None, None)
        .unwrap();
    let e = s.store.collect(1, false).unwrap_err();
    assert!(
        e.to_string()
            .contains(&format!("the manifest {fake_digest}")),
        "{e}"
    );
    let s = setup();
    let aa = add_package(&s.store, "aa", &[("aa", b"runtime")], &[]);
    s.store
        .new_generation(&lock(&[("aa", aa, &["runtime"])]), None, None)
        .unwrap();
    let m = Manifest::from_signed_bytes(&fs::read(meta_path(&s.path, &aa)).unwrap())
        .unwrap()
        .0;
    let tree_digest = m.facets[&facet("runtime")].tree;
    let tp = meta_path(&s.path, &tree_digest);
    fs::set_permissions(&tp, std::os::unix::fs::PermissionsExt::from_mode(0o644)).unwrap();
    fs::write(&tp, b"x").unwrap();
    let e = s.store.collect(1, false).unwrap_err();
    assert!(!e.to_string().is_empty());
}

#[test]
fn an_interrupted_collection_is_finished_next_time() {
    let s = setup();
    three(&s);
    // A generation renamed away, and a ref being written, when it stopped.
    let dead = s.path.join("generations/.dead-9");
    fs::create_dir_all(dead.join("etc/deep")).unwrap();
    fs::write(dead.join("generation.json"), b"{}").unwrap();
    fs::write(dead.join("etc/deep/file"), b"x").unwrap();
    // A link inside is removed, never followed.
    let outside = s._dir.path().join("outside");
    fs::write(&outside, b"keep me").unwrap();
    std::os::unix::fs::symlink(&outside, dead.join("etc/link")).unwrap();
    fs::write(s.path.join("refs/.current.new"), b"half").unwrap();
    assert_eq!(s.store.generations().unwrap(), [1, 2, 3]);
    s.store.collect(DEFAULT_KEEP, false).unwrap();
    assert!(!dead.exists());
    assert!(!s.path.join("refs/.current.new").exists());
    assert_eq!(fs::read(&outside).unwrap(), b"keep me");
}

#[test]
fn names_the_store_doesnt_use_are_left_alone() {
    let s = setup();
    let files = s.path.join("objects/files/ab");
    fs::create_dir_all(&files).unwrap();
    fs::write(files.join("notes"), b"").unwrap();
    fs::create_dir(files.join("c".repeat(62))).unwrap();
    let meta = s.path.join("objects/meta/cd");
    fs::create_dir_all(&meta).unwrap();
    fs::write(meta.join("README"), b"").unwrap();
    fs::create_dir(meta.join("e".repeat(62))).unwrap();
    fs::write(s.path.join("objects/files/zz"), b"").unwrap();
    fs::write(s.path.join("refs/notes"), b"").unwrap();
    // Not a ref being written: hidden but not `.new`, or `.new` but not hidden.
    fs::write(s.path.join("refs/.hidden"), b"").unwrap();
    fs::write(s.path.join("refs/x.new"), b"").unwrap();
    let c = s.store.collect(DEFAULT_KEEP, false).unwrap();
    assert_eq!((c.files, c.meta), (0, 0));
    for path in [
        files.join("notes"),
        files.join("c".repeat(62)),
        meta.join("README"),
        meta.join("e".repeat(62)),
        s.path.join("objects/files/zz"),
        s.path.join("refs/notes"),
        s.path.join("refs/.hidden"),
        s.path.join("refs/x.new"),
    ] {
        assert!(path.exists(), "{}", path.display());
    }
}

#[test]
fn object_names_are_two_and_sixty_two_hex_digits() {
    let ok = object_digest("ab", &"c".repeat(62), Algorithm::Sha256).unwrap();
    assert_eq!(ok.algorithm(), Algorithm::Sha256);
    assert!(object_digest("ab", &"c".repeat(62), Algorithm::Blake3).is_some());
    for (prefix, rest) in [
        ("a", "c".repeat(63)),
        ("abc", "c".repeat(61)),
        ("ab", "c".repeat(61)),
        ("ab", "c".repeat(63)),
        ("AB", "c".repeat(62)),
        ("ab", "C".repeat(62)),
        ("ag", "c".repeat(62)),
        ("ab", format!("{}g", "c".repeat(61))),
    ] {
        assert!(
            object_digest(prefix, &rest, Algorithm::Sha256).is_none(),
            "{prefix} {rest}"
        );
    }
}

/// Everything `collect_with` says, with the answer `f` gives to each.
fn told(
    s: &Setup,
    dry_run: bool,
    f: impl Fn(Stage) -> bool,
) -> (Vec<Stage>, Result<Collected, Error>) {
    let mut said = Vec::new();
    let result = s.store.collect_with(1, dry_run, &mut |stage| {
        said.push(stage);
        assert!(said.len() < 20, "it goes on and on");
        f(stage)
    });
    (said, result)
}

#[test]
fn a_collection_says_how_far_it_has_got() {
    let s = setup();
    three(&s);
    // 1 is kept by the ref and 3 by the count, so two are read.
    s.store.set_ref(RefName::Current, 1).unwrap();
    let (said, dry) = told(&s, true, |_| true);
    assert_eq!(said, [Stage::Marking, Stage::Marking]);
    let (said, done) = told(&s, false, |_| true);
    assert_eq!(said, [Stage::Marking, Stage::Marking, Stage::Removing]);
    let done = done.unwrap();
    assert_eq!(done, dry.unwrap());
    assert_eq!(done.removed, [2]);
    assert_eq!(s.store.generations().unwrap(), [1, 3]);
}

#[test]
fn a_collection_stopped_in_time_removes_nothing() {
    let s = setup();
    three(&s);
    // Left by an interrupted collection: the first thing a removal takes.
    fs::create_dir(s.path.join("generations/.dead-9")).unwrap();
    let before = tree_listing(&s.path);
    for (stop, calls) in [(Stage::Marking, 1), (Stage::Removing, 2)] {
        let (said, result) = told(&s, false, |stage| stage != stop);
        assert!(matches!(result, Err(Error::Cancelled)), "{stop:?}");
        assert_eq!(said.len(), calls, "{stop:?}");
        assert_eq!(said.last(), Some(&stop));
        assert_eq!(tree_listing(&s.path), before, "{stop:?}");
    }
    // The lock was let go each time.
    assert_eq!(s.store.collect(1, false).unwrap().removed, [1, 2]);
}

#[test]
fn a_collection_waits_for_the_lock_and_can_stop_waiting() {
    let s = setup();
    three(&s);
    let held = s.store.lock_shared().unwrap();
    assert!(s.store.try_lock_exclusive().unwrap().is_none());
    let (said, result) = told(&s, false, |_| false);
    assert!(matches!(result, Err(Error::Cancelled)));
    assert_eq!(said, [Stage::Waiting]);
    assert_eq!(s.store.generations().unwrap(), [1, 2, 3]);
    // Once the lock is let go, it goes on.
    let mut held = Some(held);
    let mut said = Vec::new();
    let done = s
        .store
        .collect_with(1, false, &mut |stage| {
            said.push(stage);
            assert!(said.len() < 20, "it goes on and on");
            if said.len() == 2 {
                held = None;
            }
            true
        })
        .unwrap();
    assert_eq!(
        said,
        [
            Stage::Waiting,
            Stage::Waiting,
            Stage::Marking,
            Stage::Removing
        ]
    );
    assert_eq!(done.removed, [1, 2]);
    assert!(s.store.try_lock_exclusive().unwrap().is_some());
    fs::remove_file(s.path.join(crate::LOCK)).unwrap();
    assert!(s.store.try_lock_exclusive().is_err());
}
