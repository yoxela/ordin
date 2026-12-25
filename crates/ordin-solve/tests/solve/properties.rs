// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! Laws, on small random universes: every lock the solver gives is valid,
//! and passes the check a lock solved elsewhere must pass, and the solver
//! finds a lock exactly when some set of packages is one, which a search
//! through every set decides.

use std::collections::BTreeSet;

use ordin_core::{Arch, Facet};
use ordin_depexpr::{Expr, Provide};
use ordin_plan::{Lock, Soft, SoftKind, SoftResult};
use ordin_solve::{Candidate, Error, Request, solve};
use proptest::prelude::*;

use crate::common::{c, check, holds, provides_of, valid};

const NAMES: &[&str] = &["pa", "pb", "pc", "pd"];
const CAPS: &[&str] = &["cap:xa", "cap:xb"];

/// An atom with perhaps a constraint, as text.
fn atom() -> impl Strategy<Value = String> {
    let names: Vec<&str> = NAMES.iter().chain(CAPS).copied().collect();
    (
        prop::sample::select(names),
        prop_oneof![Just(""), Just(" >= 2"), Just(" < 2"), Just(" = 1")],
    )
        .prop_map(|(n, c)| format!("{n}{c}"))
}

/// An expression of every kind, as text, every group in parentheses.
fn expr() -> impl Strategy<Value = String> {
    atom().prop_recursive(3, 12, 2, |inner| {
        prop_oneof![
            inner.clone().prop_map(|e| format!("not ({e})")),
            (inner.clone(), inner.clone()).prop_map(|(a, b)| format!("({a}) and ({b})")),
            (inner.clone(), inner.clone()).prop_map(|(a, b)| format!("({a}) or ({b})")),
            (inner.clone(), inner).prop_map(|(a, b)| format!("({a}) if ({b})")),
        ]
    })
}

fn canonical(text: &str) -> String {
    text.parse::<Expr>().unwrap().to_string()
}

/// One package version: its provides, requirements and conflicts.
fn package() -> impl Strategy<Value = (Vec<String>, Vec<String>, Vec<String>)> {
    (
        proptest::collection::vec(
            (
                prop::sample::select(CAPS),
                prop_oneof![Just(""), Just(" = 1"), Just(" = 2")],
            )
                .prop_map(|(c, v)| format!("{c}{v}")),
            0..2,
        ),
        proptest::collection::vec(expr(), 0..3),
        proptest::collection::vec(expr(), 0..2),
    )
}

/// Up to two versions of each name.
fn universe() -> impl Strategy<Value = Vec<Candidate>> {
    proptest::collection::vec(proptest::collection::vec(package(), 0..3), NAMES.len()).prop_map(
        |by_name| {
            let mut out = Vec::new();
            for (name, versions) in NAMES.iter().zip(by_name) {
                for (i, (provides, requires, conflicts)) in versions.into_iter().enumerate() {
                    // Two provides of one atom would be two versions of it.
                    let mut seen = BTreeSet::new();
                    let provides: Vec<String> = provides
                        .into_iter()
                        .filter(|p| seen.insert(p.split(' ').next().unwrap_or("").to_owned()))
                        .collect();
                    let requires: Vec<String> = requires.iter().map(|e| canonical(e)).collect();
                    let conflicts: Vec<String> = conflicts.iter().map(|e| canonical(e)).collect();
                    out.push(c(
                        name,
                        &(i + 1).to_string(),
                        &[
                            ("provides", &provides.join(";")),
                            ("requires", &requires.join(";")),
                            ("conflicts", &conflicts.join(";")),
                        ],
                    ));
                }
            }
            out
        },
    )
}

/// The universe and request, as text, for a failure's message.
fn describe(cands: &[Candidate], request: &[Expr]) -> String {
    let list = |items: Vec<String>| items.join("; ");
    let mut out = String::new();
    for c in cands {
        out.push_str(&format!(
            "  {} {} provides [{}] requires [{}] conflicts [{}]\n",
            c.name,
            c.version,
            list(
                c.provides
                    .iter()
                    .map(|(a, v)| v.as_ref().map_or(a.to_string(), |v| format!("{a} = {v}")))
                    .collect()
            ),
            list(c.requires.iter().map(ToString::to_string).collect()),
            list(c.conflicts.iter().map(ToString::to_string).collect()),
        ));
    }
    out.push_str(&format!(
        "  request [{}]",
        list(request.iter().map(ToString::to_string).collect())
    ));
    out
}

/// Whether any set of packages, at most one version of each name, is a
/// valid installation for `request`.
fn some_solution(cands: &[Candidate], request: &[Expr]) -> bool {
    let by_name: Vec<Vec<&Candidate>> = NAMES
        .iter()
        .map(|n| cands.iter().filter(|c| c.name.as_str() == *n).collect())
        .collect();
    let runtime: Facet = "runtime".parse().unwrap();
    let mut picks = vec![0usize; by_name.len()];
    loop {
        let chosen: Vec<(&Candidate, BTreeSet<Facet>)> = by_name
            .iter()
            .zip(&picks)
            .filter(|(_, p)| **p > 0)
            .map(|(versions, p)| (versions[p - 1], BTreeSet::from([runtime.clone()])))
            .collect();
        if valid(request, &chosen) {
            return true;
        }
        // The next combination, like counting with a digit per name.
        let mut i = 0;
        loop {
            if i == picks.len() {
                return false;
            }
            picks[i] += 1;
            if picks[i] <= by_name[i].len() {
                break;
            }
            picks[i] = 0;
            i += 1;
        }
    }
}

/// Whether what `s` wishes for is in `lock`: what it recommends, or the
/// supplementing package.
fn met(s: &Soft, lock: &Lock, cands: &[Candidate]) -> bool {
    if s.kind == SoftKind::Supplements {
        return lock.packages.iter().any(|p| p.name == s.by);
    }
    let all = provides_of(lock, cands);
    let everything: Vec<Provide> = all.iter().map(|(_, p)| p.clone()).collect();
    let others: Vec<Provide> = all
        .iter()
        .filter(|(by, _)| *by != s.by)
        .map(|(_, p)| p.clone())
        .collect();
    holds(&s.requires, &everything, &others, true)
}

/// A universe whose packages also recommend and supplement.
fn soft_universe() -> impl Strategy<Value = Vec<Candidate>> {
    (
        universe(),
        proptest::collection::vec(
            (
                proptest::collection::vec(expr(), 0..2),
                proptest::collection::vec(expr(), 0..2),
            ),
            NAMES.len() * 2,
        ),
    )
        .prop_map(|(mut cands, soft)| {
            for (cand, (recommends, supplements)) in cands.iter_mut().zip(soft) {
                cand.recommends = recommends.iter().map(|e| e.parse().unwrap()).collect();
                cand.supplements = supplements.iter().map(|e| e.parse().unwrap()).collect();
            }
            cands
        })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn soft_dependencies_only_ever_add_to_the_hard_solution(
        cands in soft_universe(),
        request in proptest::collection::vec(expr(), 1..3),
    ) {
        let request: Vec<Expr> = request.iter().map(|e| e.parse().unwrap()).collect();
        let text = describe(&cands, &request);
        let mut hard_only = Request::new(Arch::X86_64, request.clone());
        hard_only.soft = false;
        let soft_too = Request::new(Arch::X86_64, request);
        let hard = solve(&cands, &hard_only);
        let soft = solve(&cands, &soft_too);
        match (hard, soft) {
            (Ok(hard), Ok(soft)) => {
                check(&soft, &cands);
                prop_assert_eq!(ordin_solve::check(&cands, &hard_only, &hard), Ok(()));
                prop_assert_eq!(ordin_solve::check(&cands, &soft_too, &soft), Ok(()));
                for h in &hard.packages {
                    prop_assert!(
                        soft.packages.iter().any(|p| p.name == h.name
                            && p.manifest == h.manifest
                            && h.facets.is_subset(&p.facets)),
                        "{} changed:\n{}", h.name, text
                    );
                }
                for s in soft.soft.iter().filter(|s| s.result != SoftResult::Installed) {
                    prop_assert!(
                        !met(s, &soft, &cands),
                        "{} {:?} '{}' was skipped, but it is met:\n{}", s.by, s.kind, s.requires, text
                    );
                }
                let bytes = soft.to_canonical_bytes().unwrap();
                prop_assert_eq!(Lock::from_bytes(&bytes).unwrap().0, soft);
            }
            (Err(Error::Unsolvable(_)), Err(Error::Unsolvable(_))) => {}
            (hard, soft) => prop_assert!(false, "{:?} but {:?}\n{}", hard, soft, text),
        }
    }

    #[test]
    fn the_solver_finds_a_valid_lock_exactly_when_one_exists(
        cands in universe(),
        request in proptest::collection::vec(expr(), 1..3),
    ) {
        let request: Vec<Expr> = request.iter().map(|e| e.parse().unwrap()).collect();
        let exists = some_solution(&cands, &request);
        let text = describe(&cands, &request);
        let asked = Request::new(Arch::X86_64, request.clone());
        match solve(&cands, &asked) {
            Ok(lock) => {
                check(&lock, &cands);
                prop_assert_eq!(ordin_solve::check(&cands, &asked, &lock), Ok(()));
                prop_assert!(exists, "the solver found a lock the search didn't:\n{}", text);
            }
            Err(Error::Unsolvable(why)) => {
                prop_assert!(!exists, "a solution exists, but the solver said:\n{}\n{}", why, text);
            }
            Err(other) => prop_assert!(false, "{}\n{}", other, text),
        }
    }
}
