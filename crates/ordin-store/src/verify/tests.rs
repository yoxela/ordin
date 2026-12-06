// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use ordin_core::Digest;
use ordin_manifest::Manifest;
use ordin_tree::file_digests;

use super::*;
use crate::Error;
use crate::RefName;
use crate::test_support::*;

fn writable(path: &Path) {
    fs::set_permissions(path, fs::Permissions::from_mode(0o644)).unwrap();
}

/// 1 has aa, 2 has aa and bb, 3 has bb; aa and bb share a file.
fn store() -> (Setup, Digest, Digest) {
    let s = setup();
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
    let rt = &["runtime"][..];
    s.store
        .new_generation(&lock(&[("aa", aa, rt)]), None, None)
        .unwrap();
    s.store
        .new_generation(&lock(&[("aa", aa, rt), ("bb", bb, rt)]), Some(1), None)
        .unwrap();
    s.store
        .new_generation(&lock(&[("bb", bb, rt)]), Some(2), None)
        .unwrap();
    s.store.set_ref(RefName::Current, 3).unwrap();
    (s, aa, bb)
}

/// The one finding about `object`.
fn about<'a>(v: &'a Verification, object: &Object) -> &'a Finding {
    let found: Vec<&Finding> = v.findings.iter().filter(|f| f.object == *object).collect();
    assert_eq!(found.len(), 1, "{object}: {:?}", v.findings);
    found[0]
}

#[test]
fn an_intact_store_has_no_findings() {
    let (s, _, _) = store();
    // The doc facet of aa is installed nowhere, so its file is an orphan;
    // remove it for a clean store.
    fs::remove_file(file_path(&s.path, b"aa doc")).unwrap();
    let v = s.store.verify().unwrap();
    assert_eq!(v.generations, [1, 2, 3]);
    assert!(v.findings.is_empty(), "{:?}", v.findings);
    assert!(!v.damaged());
    assert!(v.locked);
    // Three locks, two manifests, four trees, one license text.
    assert_eq!(v.meta, 10);
    assert_eq!(v.files, 3);
}

#[test]
fn a_missing_or_damaged_file_names_the_generations_it_breaks() {
    let (s, _, _) = store();
    fs::remove_file(file_path(&s.path, b"shared")).unwrap();
    let path = file_path(&s.path, b"bb runtime");
    writable(&path);
    fs::write(&path, b"BB RUNTIME").unwrap();
    let v = s.store.verify().unwrap();
    assert!(v.damaged());
    let shared = file_digests(&b"shared"[..]).unwrap().fsverity;
    let f = about(&v, &Object::File(shared));
    assert_eq!(f.problem, Problem::Missing);
    assert_eq!(f.generations, [1, 2, 3]);
    let bb = file_digests(&b"bb runtime"[..]).unwrap().fsverity;
    let f = about(&v, &Object::File(bb));
    assert!(matches!(&f.problem, Problem::Corrupt(why) if why.contains("its content has BLAKE3")));
    assert_eq!(f.generations, [2, 3]);
    // Of another size.
    fs::write(&path, b"short").unwrap();
    let v = s.store.verify().unwrap();
    assert!(
        matches!(&about(&v, &Object::File(bb)).problem, Problem::Corrupt(why) if why.contains("bytes, not"))
    );
}

#[test]
fn missing_and_damaged_metadata_is_found() {
    let (s, aa, bb) = store();
    fs::remove_file(meta_path(&s.path, &aa)).unwrap();
    let v = s.store.verify().unwrap();
    let f = about(&v, &Object::Manifest(aa));
    assert_eq!(
        (f.problem.clone(), f.generations.clone()),
        (Problem::Missing, vec![1, 2])
    );
    // Its files are then referred to by nothing that can be read.
    assert!(v.findings.iter().any(|f| f.problem == Problem::Orphaned));
    // A damaged manifest, lock, tree and license text.
    let (s, aa, bb2) = store();
    assert_eq!(bb, bb2);
    let m = Manifest::from_signed_bytes(&fs::read(meta_path(&s.path, &bb)).unwrap())
        .unwrap()
        .0;
    let tree = m.facets[&facet("runtime")].tree;
    let lock3 = s.store.generation(3).unwrap().0.lock;
    let license = Digest::blake3(LICENSE);
    for d in [aa, tree, lock3, license] {
        let p = meta_path(&s.path, &d);
        writable(&p);
        let mut bytes = fs::read(&p).unwrap();
        bytes[0] ^= 1;
        fs::write(&p, bytes).unwrap();
    }
    let v = s.store.verify().unwrap();
    for object in [
        Object::Manifest(aa),
        Object::Tree(tree),
        Object::Lock(lock3),
        Object::License(license),
    ] {
        let f = about(&v, &object);
        assert!(
            matches!(f.problem, Problem::Corrupt(_)),
            "{object}: {:?}",
            f.problem
        );
    }
    assert_eq!(about(&v, &Object::Lock(lock3)).generations, [3]);
    // With aa's manifest and 3's lock damaged, only bb in 2 is known to use
    // the license text.
    assert_eq!(about(&v, &Object::License(license)).generations, [2]);
}

#[test]
fn bytes_that_hash_right_but_arent_their_format_are_corrupt() {
    let s = setup();
    // A lock that hashes to its name but isn't a lock.
    let fake = br#"{"not":"a lock"}"#;
    let d = Digest::blake3(fake);
    s.store.add_meta(&d, fake).unwrap();
    let aa = add_package(&s.store, "aa", &[("aa", b"x")], &[]);
    s.store
        .new_generation(&lock(&[("aa", aa, &["runtime", "gui"])]), None, None)
        .unwrap();
    // Generation 1's record pointed at the fake lock.
    let record = s.path.join("generations/1/generation.json");
    let (mut g, _) = ordin_plan::Generation::from_bytes(&fs::read(&record).unwrap()).unwrap();
    g.lock = d;
    writable(&record);
    fs::write(&record, g.to_canonical_bytes().unwrap()).unwrap();
    let v = s.store.verify().unwrap();
    assert!(matches!(
        &about(&v, &Object::Lock(d)).problem,
        Problem::Corrupt(_)
    ));
    // A lock installing a facet its manifest lacks.
    let s = setup();
    let aa = add_package(&s.store, "aa", &[("aa", b"x")], &[]);
    s.store
        .new_generation(&lock(&[("aa", aa, &["runtime", "gui"])]), None, None)
        .unwrap();
    let v = s.store.verify().unwrap();
    let f = about(&v, &Object::Manifest(aa));
    assert!(matches!(&f.problem, Problem::Corrupt(why) if why.contains("no facet gui")));
    // A manifest and a tree that hash right but don't parse.
    let s = setup();
    let not = b"not a manifest";
    let nd = Digest::blake3(not);
    s.store.add_meta(&nd, not).unwrap();
    s.store
        .new_generation(&lock(&[("aa", nd, &["runtime"])]), None, None)
        .unwrap();
    assert!(matches!(
        &about(&s.store.verify().unwrap(), &Object::Manifest(nd)).problem,
        Problem::Corrupt(_)
    ));
}

#[test]
fn records_and_refs_are_checked() {
    let (s, _, _) = store();
    let record = s.path.join("generations/2/generation.json");
    writable(&record);
    fs::write(&record, b"{").unwrap();
    // A ref that names the wrong record, one that names no generation,
    // and one that isn't a ref.
    let r1 = s.store.generation(1).unwrap().1;
    let wrong = Ref {
        generation: 3,
        digest: r1,
    };
    fs::write(
        s.path.join("refs/committed"),
        wrong.to_canonical_bytes().unwrap(),
    )
    .unwrap();
    let gone = Ref {
        generation: 9,
        digest: r1,
    };
    fs::write(
        s.path.join("refs/staged"),
        gone.to_canonical_bytes().unwrap(),
    )
    .unwrap();
    fs::write(s.path.join("refs/booted"), b"{}").unwrap();
    let v = s.store.verify().unwrap();
    let f = about(&v, &Object::Generation(2));
    assert!(matches!(f.problem, Problem::Corrupt(_)));
    assert_eq!(f.generations, [2]);
    let f = about(&v, &Object::Ref(RefName::Committed));
    assert!(
        matches!(&f.problem, Problem::Corrupt(why) if why.contains("it records generation 3 as"))
    );
    assert_eq!(f.generations, [3]);
    let f = about(&v, &Object::Ref(RefName::Staged));
    assert!(matches!(&f.problem, Problem::Corrupt(why) if why.contains("it names generation 9")));
    assert!(
        about(&v, &Object::Ref(RefName::Booted))
            .generations
            .is_empty()
    );
    // A link where a ref should be.
    fs::remove_file(s.path.join("refs/booted")).unwrap();
    std::os::unix::fs::symlink("current", s.path.join("refs/booted")).unwrap();
    assert!(matches!(
        about(&s.store.verify().unwrap(), &Object::Ref(RefName::Booted)).problem,
        Problem::Corrupt(_)
    ));
    // A missing record directory is damage to that generation.
    let (s, _, _) = store();
    fs::remove_file(s.path.join("generations/1/generation.json")).unwrap();
    assert!(matches!(
        about(&s.store.verify().unwrap(), &Object::Generation(1)).problem,
        Problem::Corrupt(_)
    ));
}

#[test]
fn what_nothing_refers_to_is_an_orphan_and_not_damage() {
    let (s, aa, _) = store();
    let d = file_digests(&b"half an import"[..]).unwrap();
    s.store
        .add_file(&d, |c| c.write_all(b"half an import"))
        .unwrap();
    fs::create_dir(s.path.join("generations/.dead-7")).unwrap();
    fs::create_dir(s.path.join("generations/.new")).unwrap();
    fs::write(s.path.join("refs/.current.new"), b"").unwrap();
    fs::write(s.path.join("objects/files/zz"), b"").unwrap();
    let h = hex(&aa);
    fs::write(
        s.path.join("objects/meta").join(&h[..2]).join("README"),
        b"",
    )
    .unwrap();
    // A signature directory whose manifest nothing refers to.
    let lone = Digest::blake3(b"nobody's manifest");
    s.store.add_signature(&lone, b"sig").unwrap();
    let v = s.store.verify().unwrap();
    assert!(!v.damaged(), "{:?}", v.findings);
    let orphans: Vec<String> = v.findings.iter().map(|f| f.object.to_string()).collect();
    let fh = hex(&d.fsverity);
    let lh = hex(&lone);
    for expected in [
        format!("objects/files/{}/{}", &fh[..2], &fh[2..]),
        format!(
            "objects/files/{}/{}",
            &hex(&file_digests(&b"aa doc"[..]).unwrap().fsverity)[..2],
            &hex(&file_digests(&b"aa doc"[..]).unwrap().fsverity)[2..]
        ),
        "generations/.dead-7".to_owned(),
        "generations/.new".to_owned(),
        "refs/.current.new".to_owned(),
        "objects/files/zz".to_owned(),
        format!("objects/meta/{}/README", &h[..2]),
        format!("objects/meta/{}/{}.sig", &lh[..2], &lh[2..]),
    ] {
        assert!(orphans.contains(&expected), "{expected} in {orphans:?}");
    }
    assert!(
        v.findings
            .iter()
            .all(|f| f.problem == Problem::Orphaned && f.generations.is_empty())
    );
    // Something in generations/ that is neither is damage.
    fs::create_dir(s.path.join("generations/notes")).unwrap();
    let v = s.store.verify().unwrap();
    assert!(v.damaged());
    assert!(matches!(
        about(&v, &Object::Path("generations/notes".into())).problem,
        Problem::Corrupt(_)
    ));
}

#[test]
fn damaged_signatures_are_found() {
    let (s, aa, _) = store();
    let h = hex(&aa);
    let dir = s
        .path
        .join("objects/meta")
        .join(&h[..2])
        .join(format!("{}.sig", &h[2..]));
    let sig = fs::read_dir(&dir).unwrap().next().unwrap().unwrap().path();
    writable(&sig);
    fs::write(&sig, b"another").unwrap();
    let v = s.store.verify().unwrap();
    let f = about(&v, &Object::Signatures(aa));
    assert!(matches!(f.problem, Problem::Corrupt(_)));
    assert_eq!(f.generations, [1, 2]);
}

#[test]
fn verifying_changes_nothing() {
    let (s, _, _) = store();
    fs::remove_file(file_path(&s.path, b"shared")).unwrap();
    let before = tree_listing(&s.path);
    let modes: Vec<u32> = before
        .iter()
        .map(|p| fs::symlink_metadata(p).unwrap().permissions().mode())
        .collect();
    s.store.verify().unwrap();
    assert_eq!(tree_listing(&s.path), before);
    let after: Vec<u32> = before
        .iter()
        .map(|p| fs::symlink_metadata(p).unwrap().permissions().mode())
        .collect();
    assert_eq!(after, modes);
}

#[test]
fn findings_read_as_what_and_why() {
    let d = Digest::blake3(b"x");
    let cases = [
        (Object::Generation(4), "generation 4".to_owned()),
        (Object::Ref(RefName::Booted), "refs/booted".to_owned()),
        (Object::Lock(d), format!("lock {d}")),
        (Object::Manifest(d), format!("manifest {d}")),
        (Object::Tree(d), format!("tree {d}")),
        (Object::License(d), format!("license text {d}")),
        (Object::Signatures(d), format!("signatures of manifest {d}")),
        (Object::File(d), format!("file {d}")),
        (Object::Path("refs/x".into()), "refs/x".to_owned()),
    ];
    for (object, text) in cases {
        assert_eq!(object.to_string(), text);
    }
    assert_eq!(Problem::Missing.to_string(), "missing");
    assert_eq!(Problem::Orphaned.to_string(), "orphaned");
    assert_eq!(Problem::Corrupt("why".into()).to_string(), "corrupt: why");
}

#[test]
fn a_store_that_cant_be_read_is_an_error_not_a_finding() {
    if rustix::process::geteuid().is_root() {
        return;
    }
    let (s, _, _) = store();
    let dir = s.path.join("generations/2");
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o000)).unwrap();
    let result = s.store.verify();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(matches!(result, Err(Error::Io { .. })), "{result:?}");
}

#[test]
fn a_store_whose_lock_cant_be_written_is_checked_without_it() {
    if rustix::process::geteuid().is_root() {
        return;
    }
    let (s, _, _) = store();
    let lock = s.path.join("lock");
    fs::set_permissions(&lock, fs::Permissions::from_mode(0o444)).unwrap();
    let v = s.store.verify().unwrap();
    writable(&lock);
    assert!(!v.locked);
    assert_eq!(v.generations, [1, 2, 3]);
    assert!(!v.damaged(), "{:?}", v.findings);
}

#[test]
fn a_store_without_its_lock_is_an_error() {
    let (s, _, _) = store();
    fs::remove_file(s.path.join("lock")).unwrap();
    let result = s.store.verify();
    assert!(
        matches!(&result, Err(e @ Error::Io { .. }) if e.to_string().starts_with("opening the store's lock")),
        "{result:?}"
    );
}

#[test]
fn a_signature_name_among_file_objects_is_an_orphan() {
    let (s, _, _) = store();
    fs::remove_file(file_path(&s.path, b"aa doc")).unwrap();
    let dir = s.path.join("objects/files/ab");
    fs::create_dir_all(&dir).unwrap();
    let name = format!("{}.sig", "c".repeat(62));
    fs::write(dir.join(&name), b"").unwrap();
    let v = s.store.verify().unwrap();
    assert_eq!(v.findings.len(), 1, "{:?}", v.findings);
    assert_eq!(
        v.findings[0].object,
        Object::Path(format!("objects/files/ab/{name}"))
    );
}

#[test]
fn a_generations_image_is_checked_against_its_record() {
    let s = setup();
    let image = b"composed /usr".repeat(400);
    s.store
        .new_generation(&lock(&[]), None, Some(&image))
        .unwrap();
    s.store.new_generation(&lock(&[]), None, None).unwrap();
    assert!(s.store.verify().unwrap().findings.is_empty());
    let path = s.path.join("generations/1/usr.erofs");
    // Changed: corrupt, unless fs-verity stopped the write.
    writable(&path);
    if fs::write(&path, b"another image").is_ok() {
        let found = s.store.verify().unwrap().findings;
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(found[0].object, Object::Image(1));
        assert!(
            matches!(&found[0].problem, Problem::Corrupt(why) if why.starts_with("its fs-verity digest is sha256:")),
            "{found:?}"
        );
        assert_eq!(found[0].generations, [1]);
    }
    fs::remove_file(&path).unwrap();
    let found = s.store.verify().unwrap().findings;
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[0].object, Object::Image(1));
    assert_eq!(found[0].problem, Problem::Missing);
    assert_eq!(
        Object::Image(1).to_string(),
        "the /usr image of generation 1"
    );
}

#[test]
fn small_files_are_read_and_checked() {
    let s = setup();
    let content = b"#!/bin/sh\n";
    let d = file_digests(content.as_slice()).unwrap();
    s.store.add_file(&d, |c| c.write_all(content)).unwrap();
    assert_eq!(s.store.read_file(&d, 64).unwrap(), content);
    assert_eq!(s.store.read_file(&d, 10).unwrap(), content);
    assert!(matches!(
        s.store.read_file(&d, 9),
        Err(Error::TooLarge {
            size: 10,
            max: 9,
            ..
        })
    ));
    let other = file_digests(b"not stored".as_slice()).unwrap();
    assert!(matches!(
        s.store.read_file(&other, 64),
        Err(Error::Io { source, .. }) if source.kind() == std::io::ErrorKind::NotFound
    ));
    // Its BLAKE3 must match too, not only the name it is found by.
    let wrong = ordin_tree::FileDigests {
        content: Digest::blake3(b"x"),
        ..d
    };
    assert!(matches!(
        s.store.read_file(&wrong, 64),
        Err(Error::Corrupt { why, .. }) if why.starts_with("it is 10 bytes with BLAKE3 ")
    ));
    // Damaged: refused.
    let path = file_path(&s.path, content);
    writable(&path);
    if fs::write(&path, b"#!/bin/xx\n").is_ok() {
        assert!(matches!(
            s.store.read_file(&d, 64),
            Err(Error::Corrupt { .. })
        ));
    }
}

/// A writer that fails, as a full disk would.
struct Full;

impl std::io::Write for Full {
    fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
        Err(std::io::Error::from(std::io::ErrorKind::StorageFull))
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[test]
fn files_of_any_size_are_copied_and_checked() {
    let s = setup();
    // Several reads' worth, and not a whole number of them.
    let content: Vec<u8> = (0..200_000u32).map(|i| (i * 13) as u8).collect();
    let d = file_digests(content.as_slice()).unwrap();
    s.store.add_file(&d, |c| c.write_all(&content)).unwrap();
    let mut copy = Vec::new();
    s.store.copy_file(&d, &mut copy).unwrap();
    assert_eq!(copy, content);
    assert!(matches!(
        s.store.copy_file(&d, &mut Full),
        Err(Error::Io { what, source }) if what.starts_with("copying objects/files/")
            && source.kind() == std::io::ErrorKind::StorageFull
    ));
    // The wrong algorithms are refused before anything is read.
    let wrong = ordin_tree::FileDigests {
        content: d.fsverity,
        ..d
    };
    assert!(matches!(
        s.store.copy_file(&wrong, &mut Vec::new()),
        Err(Error::WrongAlgorithm(..))
    ));
    let wrong = ordin_tree::FileDigests {
        fsverity: d.content,
        ..d
    };
    assert!(matches!(
        s.store.copy_file(&wrong, &mut Vec::new()),
        Err(Error::WrongAlgorithm(..))
    ));
    // Longer than its record says: refused, though the first bytes match.
    let short = file_digests(&content[..100_000]).unwrap();
    let path = file_path(&s.path, &content);
    let renamed = file_path(&s.path, &content[..100_000]);
    fs::create_dir_all(renamed.parent().unwrap()).unwrap();
    fs::copy(&path, &renamed).unwrap();
    assert!(matches!(
        s.store.copy_file(&short, &mut Vec::new()),
        Err(Error::Corrupt { why, .. }) if why.starts_with("it is 100001 bytes ")
    ));
}
