// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

use ordin_tree::Entry;

use super::*;
use crate::tests::{dir, file, lock, package_declaring, setup};
use crate::{Accounts, initial_etc};

const D: &str = "/usr/share/ordin/defaults";

fn paths(list: &[&str]) -> Vec<TreePath> {
    list.iter().map(|p| p.parse().unwrap()).collect()
}

fn names(found: &[Vec<PackageName>]) -> Vec<Vec<&str>> {
    found
        .iter()
        .map(|f| f.iter().map(PackageName::as_str).collect())
        .collect()
}

fn defaults(name: &str) -> Vec<Entry> {
    vec![
        dir("/usr", 0o755),
        dir("/usr/share", 0o755),
        dir("/usr/share/ordin", 0o755),
        dir(D, 0o755),
        dir(&format!("{D}/{name}"), 0o755),
    ]
}

/// Three packages:
///
/// - `web`: `/usr/bin/web`, a drop-in `/etc/web/conf.d` holding `a.conf`
///   beside a default file `conf.d-old` that no entry names, a three-way
///   `/etc/web/web.conf`, a doc facet the lock doesn't install, and a
///   config entry whose default is in that facet;
/// - `lib`: `/usr/bin/lib`, sharing `/usr/bin`, and a path outside `/usr`
///   that composing would refuse;
/// - `deep`: a three-way default three levels into `/etc`, its parents
///   made up.
fn fixture(s: &crate::tests::Setup) -> Lock {
    let (web_bin, web_bytes) = file("/usr/bin/web", b"web", 0o755);
    let (a, a_bytes) = file(&format!("{D}/web/conf.d/a.conf"), b"a", 0o644);
    let (old, old_bytes) = file(&format!("{D}/web/conf.d-old"), b"old", 0o644);
    let (conf, conf_bytes) = file(&format!("{D}/web/web.conf"), b"conf", 0o644);
    let (doc, doc_bytes) = file(&format!("{D}/web/doc.conf"), b"doc", 0o644);
    let mut runtime = defaults("web");
    runtime.extend([
        dir("/usr/bin", 0o755),
        web_bin,
        dir(&format!("{D}/web/conf.d"), 0o755),
        a,
        old,
        conf,
    ]);
    let web = package_declaring(
        &s.store,
        "web",
        &[
            ("runtime", runtime),
            ("doc", {
                let mut d = defaults("web");
                d.push(doc);
                d
            }),
        ],
        &[web_bytes, a_bytes, old_bytes, conf_bytes, doc_bytes],
        &format!(
            r#""config":[{{"default":"{D}/web/conf.d","target":"/etc/web/conf.d"}},{{"default":"{D}/web/doc.conf","target":"/etc/web/doc.conf","merge":"three-way"}},{{"default":"{D}/web/web.conf","target":"/etc/web/web.conf","merge":"three-way"}}]"#
        ),
    );
    let (lib_bin, lib_bytes) = file("/usr/bin/lib", b"lib", 0o755);
    let (opt, opt_bytes) = file("/opt/lib", b"opt", 0o644);
    let lib = package_declaring(
        &s.store,
        "lib",
        &[(
            "runtime",
            vec![
                dir("/usr", 0o755),
                dir("/usr/bin", 0o755),
                lib_bin,
                dir("/opt", 0o755),
                opt,
            ],
        )],
        &[lib_bytes, opt_bytes],
        "",
    );
    let (x, x_bytes) = file(&format!("{D}/deep/x.conf"), b"x", 0o644);
    let mut runtime = defaults("deep");
    runtime.push(x);
    let deep = package_declaring(
        &s.store,
        "deep",
        &[("runtime", runtime)],
        &[x_bytes],
        &format!(
            r#""config":[{{"default":"{D}/deep/x.conf","target":"/etc/a/b/x.conf","merge":"three-way"}}]"#
        ),
    );
    lock(&[
        ("deep", deep, &["runtime"]),
        ("lib", lib, &["runtime"]),
        ("web", web, &["runtime"]),
    ])
}

#[test]
fn a_path_is_from_every_package_that_puts_it_there() {
    let s = setup();
    let lock = fixture(&s);
    let asked = paths(&[
        "/usr/bin",
        "/usr/bin/web",
        "/usr/bin/lib",
        "/usr/bin/none",
        "/usr/share/ordin/defaults",
        "/etc/web",
        "/etc/web/conf.d",
        "/etc/web/conf.d/a.conf",
        "/etc/web/conf.d/added-by-the-admin.conf",
        "/etc/web/conf.d-old",
        "/etc/web/web.conf",
        "/etc/web/doc.conf",
        "/etc/a",
        "/etc/a/b",
        "/etc/a/b/x.conf",
        "/etc",
        "/opt/lib",
        "/var/lib/web",
    ]);
    let found = owners(&s.store, &lock, &asked).unwrap();
    assert_eq!(
        names(&found),
        [
            &["lib", "web"][..],
            &["web"],
            &["lib"],
            &[],
            &["deep", "web"],
            &["web"],
            &["web"],
            &["web"],
            &[],
            &[],
            &["web"],
            &[],
            &["deep"],
            &["deep"],
            &["deep"],
            &[],
            &[],
            &[],
        ]
    );
}

#[test]
fn every_path_of_the_initial_etc_is_from_its_package() {
    let s = setup();
    let mut lock = fixture(&s);
    // initial_etc refuses web's default in a facet it doesn't install;
    // install it, and the config entry is planned and owned.
    for p in &mut lock.packages {
        if p.name.as_str() == "web" {
            p.facets.insert("doc".parse().unwrap());
        }
    }
    let plan = initial_etc(&s.store, &lock, &Accounts::default()).unwrap();
    let planned: Vec<(String, &str)> = plan
        .entries()
        .map(|(p, e)| (format!("/etc/{p}"), e.package.as_str()))
        .collect();
    let asked: Vec<TreePath> = planned.iter().map(|(p, _)| p.parse().unwrap()).collect();
    let found = owners(&s.store, &lock, &asked).unwrap();
    for ((path, package), found) in planned.iter().zip(&found) {
        assert!(
            found.iter().any(|f| f.as_str() == *package),
            "{path}: {found:?}"
        );
    }
    assert!(planned.iter().any(|(p, _)| p == "/etc/web/doc.conf"));
    assert_eq!(planned.len(), 8, "{planned:?}");
}

#[test]
fn nothing_installed_owns_nothing() {
    let s = setup();
    let found = owners(&s.store, &lock(&[]), &paths(&["/usr/bin"])).unwrap();
    assert_eq!(names(&found), [&[] as &[&str]]);
}

#[test]
fn a_lock_is_read_and_checked() {
    let s = setup();
    let lock = fixture(&s);
    let digest = s.store.add_lock(&lock).unwrap();
    assert_eq!(read_lock(&s.store, &digest).unwrap(), lock);
    // Not in the store.
    let missing = Digest::blake3(b"no lock");
    assert!(matches!(
        read_lock(&s.store, &missing),
        Err(Error::Store(_))
    ));
    // In the store, and not a lock.
    let bytes = br#"{"not":"a lock"}"#;
    let other = Digest::blake3(bytes);
    s.store.add_meta(&other, bytes).unwrap();
    let e = read_lock(&s.store, &other).unwrap_err();
    assert!(
        matches!(e, Error::Lock { digest, .. } if digest == other),
        "{e}"
    );
    assert!(
        e.to_string().starts_with(&format!("the lock {other}: ")),
        "{e}"
    );
}

#[test]
fn what_the_store_lacks_is_an_error() {
    let s = setup();
    let mut lock = fixture(&s);
    lock.packages[0].manifest = Digest::blake3(b"no manifest");
    assert!(owners(&s.store, &lock, &paths(&["/usr/bin"])).is_err());
}

/// The messages of an error and its causes, outermost first.
fn chain(e: &Error) -> Vec<String> {
    let mut out = vec![e.to_string()];
    let mut at: &dyn std::error::Error = e;
    while let Some(next) = at.source() {
        out.push(next.to_string());
        at = next;
    }
    out
}

/// Two generations, the first with `fixture`'s packages and the second,
/// made from it and current, with none.
fn two(s: &crate::tests::Setup) -> Lock {
    let first = fixture(s);
    s.store.new_generation(&first, None, None).unwrap();
    s.store.new_generation(&lock(&[]), Some(1), None).unwrap();
    s.store.set_ref(RefName::Current, 2).unwrap();
    s.store.set_ref(RefName::Booted, 1).unwrap();
    first
}

#[test]
fn a_status_has_every_ref_and_generation() {
    let s = setup();
    let first = two(&s);
    let found = status(&s.store).unwrap();
    assert_eq!(
        found.refs,
        [
            (RefName::Current, Some(2)),
            (RefName::Staged, None),
            (RefName::Committed, None),
            (RefName::Booted, Some(1)),
        ]
    );
    let shown: Vec<_> = found
        .generations
        .iter()
        .map(|g| (g.number, g.parent, g.packages))
        .collect();
    assert_eq!(shown, [(1, None, 3), (2, Some(1), 0)]);
    let (record, digest) = s.store.generation(1).unwrap();
    assert_eq!(found.generations[0].record, digest);
    assert_eq!(found.generations[0].lock, record.lock);
    assert_eq!(read_lock(&s.store, &record.lock).unwrap(), first);
    assert_eq!(found.refs_of(2), ["current"]);
    assert_eq!(found.refs_of(1), ["booted"]);
    assert!(found.refs_of(3).is_empty());
}

#[test]
fn a_generation_collected_meanwhile_is_left_out_and_a_damaged_one_is_not() {
    let s = setup();
    two(&s);
    // Listed before a collection took 1 away; 7 was never there.
    s.store.set_ref(RefName::Booted, 2).unwrap();
    s.store.collect(1, false).unwrap();
    let left: Vec<u64> = list(&s.store, &[1, 2, 7])
        .unwrap()
        .iter()
        .map(|g| g.number)
        .collect();
    assert_eq!(left, [2]);
    // One that is there and can't be read is an error.
    let lock = s.store.generation(2).unwrap().0.lock;
    let hex = lock.to_string().split_once(':').unwrap().1.to_owned();
    let path = s
        .dir
        .path()
        .join("store/objects/meta")
        .join(&hex[..2])
        .join(&hex[2..]);
    std::fs::remove_file(path).unwrap();
    let e = list(&s.store, &[2]).unwrap_err();
    assert_eq!(chain(&e)[0], "reading generation 2");
    assert!(chain(&e).len() > 1, "{:?}", chain(&e));
}

#[test]
fn what_is_installed_is_the_generation_asked_for_or_the_current_one() {
    let s = setup();
    let e = installed(&s.store, None).unwrap_err();
    assert!(matches!(e, Error::NothingCurrent));
    let first = two(&s);
    let current = installed(&s.store, None).unwrap();
    assert_eq!((current.number, current.lock.packages.len()), (2, 0));
    assert_eq!(current.record, s.store.generation(2).unwrap().0);
    let one = installed(&s.store, Some(1)).unwrap();
    assert_eq!((one.number, one.lock), (1, first));
    let e = installed(&s.store, Some(9)).unwrap_err();
    assert_eq!(chain(&e)[0], "reading generation 9");
}
