// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! The solver (ORD-210), on universes read from text: the first line is
//! the request, and each other line a package,
//! `name version | provides | requires | conflicts | recommends |
//! supplements`, each list separated by `;`. Whatever is malformed is skipped. The solver must never fail
//! with an internal error, and every lock it gives must be valid in its
//! format and as an installation.

#![no_main]

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use libfuzzer_sys::fuzz_target;
use ordin_core::{Arch, Atom, Digest, PackageName};
use ordin_depexpr::{Expr, Provide};
use ordin_solve::{Candidate, Error, Request, solve};

fn exprs(text: &str) -> Vec<Expr> {
    text.split(';')
        .filter_map(|e| e.trim().parse().ok())
        .collect()
}

fn candidate(line: &str) -> Option<Candidate> {
    let mut parts = line.split('|');
    let mut head = parts.next()?.split_whitespace();
    let name: PackageName = head.next()?.parse().ok()?;
    let version = head.next()?.parse().ok()?;
    let provides = parts
        .next()
        .unwrap_or("")
        .split(';')
        .filter_map(|p| match p.trim().split_once(" = ") {
            Some((a, v)) => Some((a.parse().ok()?, Some(v.parse().ok()?))),
            None => Some((p.trim().parse().ok()?, None)),
        })
        .collect();
    let requires = exprs(parts.next().unwrap_or(""));
    let conflicts = exprs(parts.next().unwrap_or(""));
    let recommends = exprs(parts.next().unwrap_or(""));
    let supplements = exprs(parts.next().unwrap_or(""));
    Some(Candidate {
        manifest: Digest::blake3(line.as_bytes()),
        name,
        version,
        arch: Arch::X86_64,
        facets: BTreeMap::from([
            ("runtime".parse().ok()?, true),
            ("doc".parse().ok()?, false),
        ]),
        provides,
        requires,
        conflicts,
        recommends,
        supplements,
        priority: 0,
    })
}

/// `e` holds, an atom under negation checked without the owner's provides.
fn holds(e: &Expr, all: &[Provide], others: &[Provide], positive: bool) -> bool {
    match e {
        Expr::Req(r) => r.is_satisfied_by(if positive { all } else { others }),
        Expr::Not(x) => !holds(x, all, others, !positive),
        Expr::And(es) => es.iter().all(|x| holds(x, all, others, positive)),
        Expr::Or(es) => es.iter().any(|x| holds(x, all, others, positive)),
        Expr::If { then, cond } => {
            !holds(cond, all, others, !positive) || holds(then, all, others, positive)
        }
    }
}

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let mut lines = text.lines();
    let request = exprs(lines.next().unwrap_or(""));
    let candidates: Vec<Candidate> = lines.take(32).filter_map(candidate).collect();
    let mut r = Request::new(Arch::X86_64, request);
    r.budget = Duration::from_secs(2);
    // ordin-solve catches a panic inside resolvo, while solving or while
    // explaining, and reports it as an error, but libFuzzer's panic hook
    // aborts on any panic, caught or not. So while solve() runs, a silent
    // hook stands in; libFuzzer's comes back before anything here is
    // checked, and what was caught still fails below.
    let fuzzer_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(|_| {}));
    let solved = solve(&candidates, &r);
    std::panic::set_hook(fuzzer_hook);
    let lock = match solved {
        Ok(lock) => lock,
        Err(Error::Internal(e)) => panic!("the solver failed: {e}"),
        Err(Error::Unsolvable(why)) => {
            // An explanation never fails, and stays short. resolvo 0.12.2
            // had a debug assertion in its conflict explanation
            // (conflict.rs:348) that some unsolvable requests tripped, and
            // was let through here; 0.13.0 has no such assertion, so any
            // panic while explaining is a finding.
            if let Some(panic) = why.strip_prefix("the solver couldn't explain it: ") {
                panic!("the explanation failed: {panic}");
            }
            assert!(why.lines().count() <= 40, "{why}");
            return;
        }
        Err(_) => return,
    };
    let bytes = lock.to_canonical_bytes().expect("a lock in its format");
    assert_eq!(
        ordin_plan::Lock::from_bytes(&bytes).map(|l| l.0).ok(),
        Some(lock.clone())
    );
    let mut all: Vec<(PackageName, Provide)> = Vec::new();
    for p in &lock.packages {
        let c = candidates
            .iter()
            .find(|c| c.manifest == p.manifest)
            .expect("a candidate");
        all.push((
            p.name.clone(),
            Provide {
                atom: Atom::Package(p.name.clone()),
                version: Some(p.version.clone()),
                facets: p.facets.clone(),
            },
        ));
        for (atom, version) in &c.provides {
            all.push((
                p.name.clone(),
                Provide {
                    atom: atom.clone(),
                    version: version.clone(),
                    facets: BTreeSet::new(),
                },
            ));
        }
    }
    let everything: Vec<Provide> = all.iter().map(|(_, p)| p.clone()).collect();
    for e in &lock.request {
        assert!(holds(e, &everything, &everything, true), "the request {e}");
    }
    for p in &lock.packages {
        let c = candidates
            .iter()
            .find(|c| c.manifest == p.manifest)
            .expect("a candidate");
        let others: Vec<Provide> = all
            .iter()
            .filter(|(by, _)| *by != p.name)
            .map(|(_, x)| x.clone())
            .collect();
        for e in &c.requires {
            assert!(holds(e, &everything, &others, true), "{}: {e}", p.name);
        }
        for e in &c.conflicts {
            assert!(
                !holds(e, &everything, &others, false),
                "{} conflicts {e}",
                p.name
            );
        }
    }
});
