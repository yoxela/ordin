// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! Shared test helpers: candidates from text, and a checker for locks that
//! doesn't use the solver's model.

use std::collections::{BTreeMap, BTreeSet};

use ordin_core::{Arch, Atom, Digest, Facet, PackageName};
use ordin_depexpr::{Expr, Provide};
use ordin_plan::Lock;
use ordin_solve::Candidate;
use ordin_version::Version;

/// A candidate: `name`, `version`, then fields as `key: value; value`.
///
/// `arch: noarch`, `requires: a >= 1; b or c`, `conflicts: d`,
/// `recommends: e`, `supplements: f`,
/// `provides: cap:x = 1; cap:y`, `facets: runtime*; doc` (`*` marks a
/// default), `priority: 10`. Without `facets`, a package has `runtime` by
/// default.
pub fn c(name: &str, version: &str, fields: &[(&str, &str)]) -> Candidate {
    let mut cand = Candidate {
        name: name.parse().unwrap(),
        version: version.parse().unwrap(),
        arch: Arch::X86_64,
        manifest: Digest::blake3(format!("{name} {version}").as_bytes()),
        facets: BTreeMap::from([("runtime".parse().unwrap(), true)]),
        provides: Vec::new(),
        requires: Vec::new(),
        conflicts: Vec::new(),
        recommends: Vec::new(),
        supplements: Vec::new(),
        priority: 0,
    };
    for (key, value) in fields {
        let items = value.split(';').map(str::trim).filter(|s| !s.is_empty());
        match *key {
            "arch" => cand.arch = value.parse().unwrap(),
            "requires" => cand.requires = items.map(|e| e.parse().unwrap()).collect(),
            "conflicts" => cand.conflicts = items.map(|e| e.parse().unwrap()).collect(),
            "recommends" => cand.recommends = items.map(|e| e.parse().unwrap()).collect(),
            "supplements" => cand.supplements = items.map(|e| e.parse().unwrap()).collect(),
            "provides" => cand.provides = items.map(provide).collect(),
            "facets" => {
                cand.facets = items
                    .map(|f| match f.strip_suffix('*') {
                        Some(f) => (f.parse().unwrap(), true),
                        None => (f.parse().unwrap(), false),
                    })
                    .collect()
            }
            "priority" => cand.priority = value.parse().unwrap(),
            "manifest" => cand.manifest = Digest::blake3(value.as_bytes()),
            other => panic!("unknown field {other}"),
        }
    }
    cand
}

/// A provide's text: `cap:x = 1` or `cap:x`.
pub fn provide(text: &str) -> (Atom, Option<Version>) {
    match text.split_once(" = ") {
        Some((atom, v)) => (atom.parse().unwrap(), Some(v.parse().unwrap())),
        None => (text.parse().unwrap(), None),
    }
}

pub fn exprs(texts: &[&str]) -> Vec<Expr> {
    texts.iter().map(|t| t.parse().unwrap()).collect()
}

/// The sample of real Debian data: its candidates and targets.
pub fn sample() -> (Vec<Candidate>, Vec<String>) {
    let text = include_str!("../data/trixie-server.jsonl");
    let mut targets = Vec::new();
    let mut out = Vec::new();
    for line in text.lines() {
        if let Some(t) = line.strip_prefix("# targets: ") {
            targets = t.split(' ').map(str::to_owned).collect();
            continue;
        }
        if line.starts_with('#') {
            continue;
        }
        let v: serde_json::Value = serde_json::from_str(line).unwrap();
        let strings = |key: &str| -> Vec<String> {
            v.get(key)
                .and_then(|a| a.as_array())
                .map(|a| a.iter().map(|s| s.as_str().unwrap().to_owned()).collect())
                .unwrap_or_default()
        };
        let name = v["name"].as_str().unwrap();
        let version = v["version"].as_str().unwrap();
        out.push(Candidate {
            name: name.parse().unwrap(),
            version: version.parse().unwrap(),
            arch: v["arch"].as_str().unwrap().parse().unwrap(),
            manifest: Digest::blake3(format!("{name} {version}").as_bytes()),
            facets: BTreeMap::from([("runtime".parse().unwrap(), true)]),
            provides: strings("provides").iter().map(|p| provide(p)).collect(),
            requires: strings("requires")
                .iter()
                .map(|e| e.parse().unwrap())
                .collect(),
            conflicts: strings("conflicts")
                .iter()
                .map(|e| e.parse().unwrap())
                .collect(),
            recommends: Vec::new(),
            supplements: Vec::new(),
            priority: 0,
        });
    }
    (out, targets)
}

/// What the lock installs, as provides, by the package that provides
/// them.
pub fn provides_of(lock: &Lock, candidates: &[Candidate]) -> Vec<(PackageName, Provide)> {
    let mut out = Vec::new();
    for p in &lock.packages {
        let c = candidates
            .iter()
            .find(|c| c.manifest == p.manifest)
            .unwrap_or_else(|| panic!("{} isn't a candidate", p.name));
        assert_eq!((&c.name, &c.version, c.arch), (&p.name, &p.version, p.arch));
        out.push((
            p.name.clone(),
            Provide {
                atom: Atom::Package(p.name.clone()),
                version: Some(p.version.clone()),
                facets: p.facets.clone(),
            },
        ));
        for (atom, version) in &c.provides {
            out.push((
                p.name.clone(),
                Provide {
                    atom: atom.clone(),
                    version: version.clone(),
                    facets: BTreeSet::new(),
                },
            ));
        }
    }
    out
}

/// Whether `e` holds, with `ordin-depexpr`'s evaluation of each atom: an
/// atom under an odd number of `not`s (or in a condition) is checked
/// against `others`, so a package's own provides never count against it;
/// any other atom against `all`.
pub fn holds(e: &Expr, all: &[Provide], others: &[Provide], positive: bool) -> bool {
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

/// Whether a set of packages, each with its facets, is a valid
/// installation for `request`: one per name, every requirement holds and
/// no conflict does.
pub fn valid(request: &[Expr], chosen: &[(&Candidate, BTreeSet<Facet>)]) -> bool {
    let mut all: Vec<(PackageName, Provide)> = Vec::new();
    for (c, facets) in chosen {
        all.push((
            c.name.clone(),
            Provide {
                atom: Atom::Package(c.name.clone()),
                version: Some(c.version.clone()),
                facets: facets.clone(),
            },
        ));
        for (atom, version) in &c.provides {
            all.push((
                c.name.clone(),
                Provide {
                    atom: atom.clone(),
                    version: version.clone(),
                    facets: BTreeSet::new(),
                },
            ));
        }
    }
    let everything: Vec<Provide> = all.iter().map(|(_, p)| p.clone()).collect();
    let names: BTreeSet<&PackageName> = chosen.iter().map(|(c, _)| &c.name).collect();
    if names.len() != chosen.len() {
        return false;
    }
    if !request
        .iter()
        .all(|e| holds(e, &everything, &everything, true))
    {
        return false;
    }
    chosen.iter().all(|(c, _)| {
        let others: Vec<Provide> = all
            .iter()
            .filter(|(by, _)| *by != c.name)
            .map(|(_, x)| x.clone())
            .collect();
        c.requires
            .iter()
            .all(|e| holds(e, &everything, &others, true))
            && c.conflicts
                .iter()
                .all(|e| !holds(e, &everything, &others, false))
    })
}

/// Checks a lock against the candidates without the solver's model: every
/// package is a candidate for the machine, every request and requirement
/// holds, no conflict holds (a package's own provides never count against
/// it), the facets are the defaults plus those asked for and present, and
/// one package per name.
pub fn check(lock: &Lock, candidates: &[Candidate]) {
    let all = provides_of(lock, candidates);
    let everything: Vec<Provide> = all.iter().map(|(_, p)| p.clone()).collect();
    let names: BTreeSet<&PackageName> = lock.packages.iter().map(|p| &p.name).collect();
    assert_eq!(names.len(), lock.packages.len(), "one package per name");
    for e in &lock.request {
        assert!(
            holds(e, &everything, &everything, true),
            "the request {e} doesn't hold"
        );
    }
    for p in &lock.packages {
        assert!(p.arch == lock.arch || p.arch == Arch::Noarch);
        let c = candidates
            .iter()
            .find(|c| c.manifest == p.manifest)
            .unwrap();
        for (f, default) in &c.facets {
            if *default {
                assert!(
                    p.facets.contains(f),
                    "{} lacks its default facet {f}",
                    p.name
                );
            }
        }
        for f in &p.facets {
            assert!(c.facets.contains_key(f), "{} has no facet {f}", p.name);
        }
        let others: Vec<Provide> = all
            .iter()
            .filter(|(by, _)| *by != p.name)
            .map(|(_, x)| x.clone())
            .collect();
        for e in &c.requires {
            assert!(
                holds(e, &everything, &others, true),
                "{}'s requirement {e} doesn't hold",
                p.name
            );
        }
        for e in &c.conflicts {
            assert!(
                !holds(e, &everything, &others, false),
                "{}'s conflict {e} holds",
                p.name
            );
        }
    }
    // The lock is valid in its own format.
    let bytes = lock.to_canonical_bytes().unwrap();
    assert_eq!(&Lock::from_bytes(&bytes).unwrap().0, lock);
}

pub fn facet(text: &str) -> Facet {
    text.parse().unwrap()
}
