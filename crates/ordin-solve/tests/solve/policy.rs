// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! The preference policy, each rule and the reason it records, and what
//! makes a lock the same every time.

use std::collections::BTreeMap;
use std::time::Duration;

use ordin_core::{Arch, Digest};
use ordin_plan::{Lock, Package, Policy};
use ordin_solve::{Candidate, DEFAULT_BUDGET, Error, Request, solve};

use crate::common::{c, check, exprs};
use crate::grammar::installed;

fn request(texts: &[&str]) -> Request {
    Request::new(Arch::X86_64, exprs(texts))
}

fn solved(cands: &[Candidate], r: &Request) -> Lock {
    let lock = solve(cands, r).unwrap_or_else(|e| panic!("{e}"));
    check(&lock, cands);
    lock
}

/// The single choice in `lock`: what it chose and why.
fn choice(lock: &Lock) -> (String, String) {
    assert_eq!(lock.choices.len(), 1, "{:?}", lock.choices);
    let c = &lock.choices[0];
    (c.chose.to_string(), c.reason.to_string())
}

/// A lock with `cand` installed.
fn installed_lock(cands: &[&Candidate]) -> Lock {
    Lock {
        arch: Arch::X86_64,
        request: Vec::new(),
        snapshot: None,
        policy: Policy::default(),
        packages: cands
            .iter()
            .map(|c| Package {
                name: c.name.clone(),
                version: c.version.clone(),
                arch: c.arch,
                manifest: c.manifest,
                facets: c.facets.keys().cloned().collect(),
            })
            .collect(),
        choices: Vec::new(),
        soft: Vec::new(),
    }
}

fn pair() -> Vec<Candidate> {
    vec![
        c("aa", "1", &[("provides", "cap:xx")]),
        c("bb", "1", &[("provides", "cap:xx")]),
    ]
}

#[test]
fn each_rule_decides_and_is_recorded() {
    let cands = pair();
    // Lexical: providers of one atom have no written order.
    assert_eq!(
        choice(&solved(&cands, &request(&["cap:xx"]))),
        ("aa".into(), "lexical".into())
    );
    // A provider can sort before the package of the name itself.
    let cands = vec![c("zz", "1", &[]), c("aa", "1", &[("provides", "zz")])];
    assert_eq!(
        choice(&solved(&cands, &request(&["zz"]))),
        ("aa".into(), "lexical".into())
    );
    let cands = pair();
    // Order: an `or` group as written.
    assert_eq!(
        choice(&solved(&cands, &request(&["bb or aa"]))),
        ("bb".into(), "order".into())
    );
    // Prefer, for the atom.
    let mut r = request(&["cap:xx"]);
    r.policy.prefer = BTreeMap::from([("cap:xx".parse().unwrap(), "bb".parse().unwrap())]);
    let lock = solved(&cands, &r);
    assert_eq!(choice(&lock), ("bb".into(), "prefer".into()));
    assert_eq!(lock.policy, r.policy);
    // Prefer names a package for an atom; another atom isn't affected.
    let mut r = request(&["aa or bb"]);
    r.policy.prefer = BTreeMap::from([("cap:xx".parse().unwrap(), "bb".parse().unwrap())]);
    assert_eq!(choice(&solved(&cands, &r)), ("aa".into(), "order".into()));
    // Installed.
    let mut r = request(&["cap:xx"]);
    r.installed = Some(installed_lock(&[&cands[1]]));
    assert_eq!(
        choice(&solved(&cands, &r)),
        ("bb".into(), "installed".into())
    );
    // Level.
    let mut r = request(&["cap:xx"]);
    r.level = ["bb".parse().unwrap()].into();
    assert_eq!(choice(&solved(&cands, &r)), ("bb".into(), "level".into()));
    // Priority.
    let cands = vec![
        c("aa", "1", &[("provides", "cap:xx")]),
        c("bb", "1", &[("provides", "cap:xx"), ("priority", "10")]),
    ];
    assert_eq!(
        choice(&solved(&cands, &request(&["cap:xx"]))),
        ("bb".into(), "priority".into())
    );
}

#[test]
fn rules_apply_in_the_policys_order() {
    let cands = vec![
        c("aa", "1", &[("provides", "cap:xx"), ("priority", "10")]),
        c("bb", "1", &[("provides", "cap:xx")]),
    ];
    // Installed beats priority, prefer beats installed.
    let mut r = request(&["cap:xx"]);
    r.installed = Some(installed_lock(&[&cands[1]]));
    assert_eq!(
        choice(&solved(&cands, &r)),
        ("bb".into(), "installed".into())
    );
    r.policy.prefer = BTreeMap::from([("cap:xx".parse().unwrap(), "aa".parse().unwrap())]);
    assert_eq!(choice(&solved(&cands, &r)), ("aa".into(), "prefer".into()));
    // Level beats priority, installed beats level.
    let mut r = request(&["cap:xx"]);
    r.level = ["bb".parse().unwrap()].into();
    assert_eq!(choice(&solved(&cands, &r)), ("bb".into(), "level".into()));
    r.installed = Some(installed_lock(&[&cands[0]]));
    assert_eq!(
        choice(&solved(&cands, &r)),
        ("aa".into(), "installed".into())
    );
    // Priority beats written order.
    assert_eq!(
        choice(&solved(&cands, &request(&["bb or aa"]))),
        ("aa".into(), "priority".into())
    );
}

#[test]
fn an_alternative_needed_anyway_adds_no_package() {
    let cands = pair();
    let lock = solved(&cands, &request(&["aa or bb", "bb"]));
    assert_eq!(installed(&lock), ["bb 1"]);
    assert_eq!(choice(&lock), ("bb".into(), "present".into()));
    // The same through a dependency.
    let cands = vec![
        c("aa", "1", &[]),
        c("bb", "1", &[]),
        c("app", "1", &[("requires", "aa or bb; tool")]),
        c("tool", "1", &[("requires", "bb")]),
    ];
    let lock = solved(&cands, &request(&["app"]));
    assert_eq!(installed(&lock), ["app 1", "bb 1", "tool 1"]);
    assert_eq!(choice(&lock), ("bb".into(), "present".into()));
}

#[test]
fn a_package_is_tried_installed_first_then_newest() {
    let cands = vec![
        c("lib", "1", &[]),
        c("lib", "2", &[]),
        c("lib", "3", &[("arch", "aarch64")]),
    ];
    assert_eq!(installed(&solved(&cands, &request(&["lib"]))), ["lib 2"]);
    let mut r = request(&["lib"]);
    r.installed = Some(installed_lock(&[&cands[0]]));
    assert_eq!(installed(&solved(&cands, &r)), ["lib 1"]);
    // An installed package that is no longer a candidate isn't kept.
    let gone = c("lib", "0", &[]);
    r.installed = Some(installed_lock(&[&gone]));
    assert_eq!(installed(&solved(&cands, &r)), ["lib 2"]);
    // The same version from two sources: the higher priority, then the
    // smaller identity.
    let cands = vec![
        c("lib", "2", &[("manifest", "low")]),
        c("lib", "2", &[("manifest", "high"), ("priority", "5")]),
    ];
    let lock = solved(&cands, &request(&["lib"]));
    assert_eq!(lock.packages[0].manifest, Digest::blake3(b"high"));
    let cands = vec![
        c("lib", "2", &[("manifest", "one")]),
        c("lib", "2", &[("manifest", "two")]),
    ];
    let smaller = [Digest::blake3(b"one"), Digest::blake3(b"two")]
        .into_iter()
        .min_by_key(ToString::to_string)
        .unwrap();
    assert_eq!(
        solved(&cands, &request(&["lib"])).packages[0].manifest,
        smaller
    );
}

#[test]
fn a_lock_doesnt_depend_on_the_candidates_order() {
    let mut cands = vec![
        c("app", "1", &[("requires", "cap:xx or cc; dd[doc] if ee")]),
        c("aa", "1", &[("provides", "cap:xx")]),
        c("bb", "2", &[("provides", "cap:xx"), ("conflicts", "aa")]),
        c("cc", "1", &[]),
        c("dd", "1", &[("facets", "runtime*; doc")]),
        c("ee", "1", &[]),
    ];
    let r = request(&["app", "ee"]);
    let first = solved(&cands, &r).to_canonical_bytes().unwrap();
    for _ in 0..cands.len() {
        cands.rotate_left(1);
        assert_eq!(solved(&cands, &r).to_canonical_bytes().unwrap(), first);
        cands.reverse();
        assert_eq!(solved(&cands, &r).to_canonical_bytes().unwrap(), first);
    }
    // A candidate given twice is one candidate.
    let twice: Vec<Candidate> = cands.iter().chain(&cands).cloned().collect();
    assert_eq!(solved(&twice, &r).to_canonical_bytes().unwrap(), first);
    // The same request twice gives one entry.
    let r = request(&["app", "ee", "app"]);
    assert_eq!(solved(&cands, &r).request.len(), 2);
}

#[test]
fn a_choice_inside_a_branch_names_the_branchs_package() {
    let cands = vec![
        c("aa", "1", &[]),
        c("bb", "1", &[]),
        c("cc", "1", &[]),
        c("zz", "1", &[("conflicts", "aa")]),
        c("app", "1", &[("requires", "aa or (zz and (bb or cc))")]),
    ];
    let lock = solved(&cands, &request(&["app", "zz"]));
    let chosen: Vec<(String, String, String)> = lock
        .choices
        .iter()
        .map(|c| {
            (
                c.requires.to_string(),
                c.chose.to_string(),
                c.reason.to_string(),
            )
        })
        .collect();
    assert_eq!(
        chosen,
        [
            (
                "aa or (zz and (bb or cc))".into(),
                "zz and (bb or cc)".into(),
                "fallback".into()
            ),
            ("bb or cc".into(), "bb".into(), "order".into()),
        ]
    );
    assert!(
        lock.choices
            .iter()
            .all(|c| c.by.as_ref().is_some_and(|b| b.as_str() == "app"))
    );
}

#[test]
fn the_solver_stops_at_its_budget() {
    let cands = pair();
    let mut r = request(&["cap:xx"]);
    r.budget = Duration::ZERO;
    assert_eq!(solve(&cands, &r), Err(Error::TimedOut(Duration::ZERO)));
    assert_eq!(
        Error::TimedOut(Duration::from_secs(3)).to_string(),
        "the solver gave up after 3 seconds"
    );
    // A budget too large to add to the clock is no limit.
    r.budget = Duration::MAX;
    assert!(solve(&cands, &r).is_ok());
    assert_eq!(
        Request::new(Arch::X86_64, Vec::new()).budget,
        DEFAULT_BUDGET
    );
    assert_eq!(DEFAULT_BUDGET, Duration::from_secs(60));
}

#[test]
fn errors_say_what_happened() {
    assert_eq!(
        Error::Unsolvable("because".into()).to_string(),
        "the request can't be met:\nbecause"
    );
    assert_eq!(
        Error::Noarch.to_string(),
        "a request is for x86_64 or aarch64, not noarch"
    );
    assert_eq!(
        Error::Internal("boom".into()).to_string(),
        "the solver failed: boom"
    );
}
