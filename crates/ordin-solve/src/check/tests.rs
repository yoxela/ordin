// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

use ordin_plan::{Package, Policy};

use super::*;

fn exprs(texts: &[&str]) -> Vec<Expr> {
    texts.iter().map(|t| t.parse().unwrap()).collect()
}

/// A package providing `cap:<name>-cap`, version 1 of both.
fn candidate(name: &str, requires: &[&str], conflicts: &[&str]) -> Candidate {
    Candidate {
        name: name.parse().unwrap(),
        version: "1".parse().unwrap(),
        arch: Arch::X86_64,
        manifest: Digest::blake3(name.as_bytes()),
        facets: BTreeMap::from([("runtime".parse().unwrap(), true)]),
        provides: vec![(
            format!("cap:{name}-cap").parse().unwrap(),
            Some("1".parse().unwrap()),
        )],
        requires: exprs(requires),
        conflicts: exprs(conflicts),
        recommends: Vec::new(),
        supplements: Vec::new(),
        priority: 0,
    }
}

fn lock(chosen: &[&Candidate]) -> Lock {
    Lock {
        arch: Arch::X86_64,
        request: Vec::new(),
        snapshot: None,
        policy: Policy::default(),
        packages: chosen
            .iter()
            .map(|c| Package {
                name: c.name.clone(),
                version: c.version.clone(),
                arch: c.arch,
                manifest: c.manifest,
                facets: BTreeSet::from(["runtime".parse().unwrap()]),
            })
            .collect(),
        choices: Vec::new(),
        soft: Vec::new(),
    }
}

/// What a lock of all of `cands` breaks, for `request` and `wishes`.
fn all(cands: &[Candidate], request: &[&str], wishes: &[Wish]) -> Option<String> {
    let chosen: Vec<&Candidate> = cands.iter().collect();
    broken(
        cands,
        &Request::new(Arch::X86_64, exprs(request)),
        wishes,
        &lock(&chosen),
    )
}

#[test]
fn the_request_must_hold() {
    let cands = [candidate("aa", &[], &[]), candidate("bb", &[], &[])];
    for good in [
        "aa",
        "aa = 1",
        "aa[runtime]",
        "cap:aa-cap = 1",
        "aa and bb",
        "aa or cc",
        "not cc",
        "not (aa and cc)",
        "cc if dd",
        "aa if bb",
    ] {
        assert_eq!(all(&cands, &[good], &[]), None, "{good}");
    }
    for bad in [
        "cc",
        "aa >= 2",
        "aa[doc]",
        "cap:aa-cap >= 2",
        "aa and cc",
        "cc or dd",
        "not aa",
        "cc if aa",
        "cc if cap:bb-cap",
    ] {
        let e: Expr = bad.parse().unwrap();
        assert_eq!(
            all(&cands, &["aa", bad], &[]),
            Some(format!("the request '{e}' doesn't hold"))
        );
    }
}

#[test]
fn requirements_and_conflicts_must_hold_without_counting_the_package_itself() {
    let with = |requires: &[&str], conflicts: &[&str]| {
        all(
            &[
                candidate("aa", requires, conflicts),
                candidate("bb", &[], &[]),
            ],
            &[],
            &[],
        )
    };
    assert_eq!(with(&["bb", "cap:bb-cap"], &["cc", "bb >= 2"]), None);
    assert_eq!(
        with(&["bb", "cc"], &[]).as_deref(),
        Some("'cc', which aa 1 requires, doesn't hold")
    );
    assert_eq!(
        with(&[], &["cc", "cap:bb-cap"]).as_deref(),
        Some("'cap:bb-cap', which aa 1 conflicts with, holds")
    );
    // Its own name and provides meet what it requires, and never what it
    // conflicts with or a condition.
    assert_eq!(
        with(&["aa", "cap:aa-cap", "not aa", "cc if aa"], &["cap:aa-cap"]),
        None
    );
    // A conflict's `not` turns back to everything.
    assert_eq!(with(&[], &["not aa"]), None);
    assert_eq!(
        with(&[], &["not cc"]).as_deref(),
        Some("'not cc', which aa 1 conflicts with, holds")
    );
}

#[test]
fn wishes_must_hold() {
    let cands = [candidate("aa", &[], &[]), candidate("bb", &[], &[])];
    let recommends = |e: &str| Wish {
        by: "aa".parse().unwrap(),
        wants: Wants::Expr(e.parse().unwrap()),
    };
    let itself = |by: &str| Wish {
        by: by.parse().unwrap(),
        wants: Wants::Itself,
    };
    // As in a requirement, its own provides aren't a condition.
    let good = [recommends("bb"), recommends("cc if aa"), itself("bb")];
    assert_eq!(all(&cands, &[], &good), None);
    assert_eq!(
        all(&cands, &[], &[itself("aa"), recommends("cc")]).as_deref(),
        Some("'cc', which aa recommends, doesn't hold")
    );
    assert_eq!(
        all(&cands, &[], &[recommends("bb"), itself("cc")]).as_deref(),
        Some("cc, which supplements, isn't installed")
    );
}

#[test]
fn packages_are_candidates_for_the_machine_one_version_each() {
    let aa = candidate("aa", &[], &[]);
    let request = Request::new(Arch::X86_64, Vec::new());
    assert_eq!(
        broken(&[], &request, &[], &lock(&[&aa])).as_deref(),
        Some("aa 1 isn't a candidate")
    );
    let newer = Candidate {
        version: "2".parse().unwrap(),
        manifest: Digest::blake3(b"aa 2"),
        ..aa.clone()
    };
    assert_eq!(
        all(&[aa.clone(), newer], &[], &[]).as_deref(),
        Some("two versions of aa are installed")
    );
    for (arch, want) in [
        (Arch::Noarch, None),
        (Arch::Aarch64, Some("aa 1 is built for aarch64")),
    ] {
        let other = Candidate { arch, ..aa.clone() };
        assert_eq!(all(&[other], &[], &[]).as_deref(), want);
    }
}

#[test]
fn a_package_is_locked_as_its_candidate_lists_it() {
    let aa = candidate("aa", &[], &[]);
    let request = Request::new(Arch::X86_64, Vec::new());
    assert_eq!(
        broken(std::slice::from_ref(&aa), &request, &[], &lock(&[&aa])),
        None
    );
    let renamed = Candidate {
        name: "bb".parse().unwrap(),
        ..aa.clone()
    };
    let other_version = Candidate {
        version: "2".parse().unwrap(),
        ..aa.clone()
    };
    let other_arch = Candidate {
        arch: Arch::Noarch,
        ..aa.clone()
    };
    for (locked, want) in [
        (
            renamed,
            "bb 1 for x86_64 is listed with the manifest of aa 1 for x86_64",
        ),
        (
            other_version,
            "aa 2 for x86_64 is listed with the manifest of aa 1 for x86_64",
        ),
        (
            other_arch,
            "aa 1 for noarch is listed with the manifest of aa 1 for x86_64",
        ),
    ] {
        assert_eq!(
            broken(std::slice::from_ref(&aa), &request, &[], &lock(&[&locked])).as_deref(),
            Some(want)
        );
    }
}

#[test]
fn a_package_is_locked_with_its_default_facets_and_none_it_lacks() {
    let aa = Candidate {
        facets: BTreeMap::from([
            ("runtime".parse().unwrap(), true),
            ("doc".parse().unwrap(), false),
        ]),
        ..candidate("aa", &[], &[])
    };
    let request = Request::new(Arch::X86_64, Vec::new());
    let with = |facets: &[&str]| {
        let mut lock = lock(&[&aa]);
        lock.packages[0].facets = facets.iter().map(|f| f.parse().unwrap()).collect();
        broken(std::slice::from_ref(&aa), &request, &[], &lock)
    };
    assert_eq!(with(&["runtime"]), None);
    assert_eq!(with(&["doc", "runtime"]), None);
    assert_eq!(
        with(&["runtime", "src"]).as_deref(),
        Some("aa 1 has no facet src")
    );
    assert_eq!(
        with(&["doc"]).as_deref(),
        Some("aa 1 leaves out runtime, which it installs by default")
    );
}

#[test]
fn a_foreign_lock_is_for_the_request_as_asked() {
    let aa = candidate("aa", &[], &[]);
    let bb = candidate("bb", &["aa"], &[]);
    let cands = [aa.clone(), bb.clone()];
    // As the solver records it: sorted, each once.
    let request = Request::new(Arch::X86_64, exprs(&["bb", "aa", "bb"]));
    let good = Lock {
        request: exprs(&["aa", "bb"]),
        ..lock(&[&aa, &bb])
    };
    assert_eq!(foreign(&cands, &request, &good), None);

    let aarch = Lock {
        arch: Arch::Aarch64,
        ..good.clone()
    };
    assert_eq!(
        foreign(&cands, &request, &aarch).as_deref(),
        Some("the lock is for aarch64, and the request for x86_64")
    );
    for recorded in [&["aa"][..], &["bb", "aa"], &["aa", "bb", "bb"]] {
        let other = Lock {
            request: exprs(recorded),
            ..good.clone()
        };
        assert!(
            foreign(&cands, &request, &other)
                .unwrap()
                .starts_with("the lock records the request "),
            "{recorded:?}"
        );
    }
    let mut preferring = good.clone();
    preferring
        .policy
        .prefer
        .insert("cap:aa-cap".parse().unwrap(), "aa".parse().unwrap());
    assert_eq!(
        foreign(&cands, &request, &preferring).as_deref(),
        Some("the lock records another policy than the request's")
    );
    // And then its packages are checked, with no wishes.
    let without = Lock {
        request: exprs(&["aa", "bb"]),
        ..lock(&[&bb])
    };
    assert_eq!(
        foreign(&cands, &request, &without).as_deref(),
        Some("the request 'aa' doesn't hold")
    );
}
