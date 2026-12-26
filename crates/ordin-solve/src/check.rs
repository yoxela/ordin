// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! Checking a lock against the dependency language itself, without the
//! solver's model.
//!
//! resolvo is trusted to search, not to be right: before 0.13.0 it could
//! drop a conditional requirement and return a solution that breaks it
//! (resolvo#316, fixed by resolvo#347), and the next bug may be another.
//! So every lock is checked here before anything uses it:
//! one version of each package, each for the machine, and the request,
//! every wish, and every package's requirements and conflicts as written.
//!
//! As in the model, a package's own provides never count against it: an
//! atom under an odd number of `not`s, or in a condition, is met only by
//! other packages.

use std::collections::{BTreeMap, BTreeSet};

use ordin_core::{Arch, Atom, Digest, PackageName};
use ordin_depexpr::{Expr, Provide, Requirement};
use ordin_plan::Lock;

use crate::input::{Candidate, Request};
use crate::model::{Wants, Wish};

/// What a lock's packages provide, by atom, each with the package that
/// provides it.
#[derive(Default)]
struct Installed<'a>(BTreeMap<&'a Atom, Vec<(&'a PackageName, Provide)>>);

impl<'a> Installed<'a> {
    fn add(&mut self, by: &'a PackageName, atom: &'a Atom, provide: Provide) {
        self.0.entry(atom).or_default().push((by, provide));
    }

    /// Whether a package other than `except` meets `r`.
    fn meets(&self, r: &Requirement, except: Option<&PackageName>) -> bool {
        self.0.get(&r.atom).is_some_and(|provides| {
            provides
                .iter()
                .any(|(by, p)| Some(*by) != except && r.is_satisfied_by(std::slice::from_ref(p)))
        })
    }

    /// Whether `e`, written by `own`, holds. `positive` is false under an
    /// odd number of `not`s.
    fn holds(&self, e: &Expr, own: Option<&PackageName>, positive: bool) -> bool {
        match e {
            Expr::Req(r) => self.meets(r, if positive { None } else { own }),
            Expr::Not(x) => !self.holds(x, own, !positive),
            Expr::And(es) => es.iter().all(|x| self.holds(x, own, positive)),
            Expr::Or(es) => es.iter().any(|x| self.holds(x, own, positive)),
            Expr::If { then, cond } => {
                !self.holds(cond, own, !positive) || self.holds(then, own, positive)
            }
        }
    }
}

/// The first rule `lock` breaks as an answer to `request` from
/// `candidates`, or none (ORD-430): what a lock someone else solved must
/// pass before it is believed.
///
/// Its machine, request and policy must be the request's, and its
/// packages must break no rule. Wishes aren't asked for: each only adds a
/// package, whose own rules are checked like any other's. Its choices and
/// soft records explain it, and change nothing installed, so they aren't
/// checked.
pub(crate) fn foreign(candidates: &[Candidate], request: &Request, lock: &Lock) -> Option<String> {
    if lock.arch != request.arch {
        return Some(format!(
            "the lock is for {}, and the request for {}",
            lock.arch, request.arch
        ));
    }
    let mut requires: Vec<String> = request.requires.iter().map(ToString::to_string).collect();
    requires.sort();
    requires.dedup();
    let recorded: Vec<String> = lock.request.iter().map(ToString::to_string).collect();
    if recorded != requires {
        return Some(format!(
            "the lock records the request {recorded:?}, not {requires:?}"
        ));
    }
    if lock.policy != request.policy {
        return Some("the lock records another policy than the request's".to_owned());
    }
    broken(candidates, request, &[], lock)
}

/// The first rule `lock` breaks, or none if it is a valid answer to
/// `request` and `wishes` from `candidates`.
pub(crate) fn broken(
    candidates: &[Candidate],
    request: &Request,
    wishes: &[Wish],
    lock: &Lock,
) -> Option<String> {
    let by_manifest: BTreeMap<Digest, &Candidate> =
        candidates.iter().map(|c| (c.manifest, c)).collect();
    let mut names = BTreeSet::new();
    let mut chosen = Vec::with_capacity(lock.packages.len());
    // Each package's own name, as an atom, to be found by.
    let atoms: Vec<Atom> = lock
        .packages
        .iter()
        .map(|p| Atom::Package(p.name.clone()))
        .collect();
    let mut installed = Installed::default();
    for (p, atom) in lock.packages.iter().zip(&atoms) {
        let Some(c) = by_manifest.get(&p.manifest) else {
            return Some(format!("{} {} isn't a candidate", p.name, p.version));
        };
        if !names.insert(&p.name) {
            return Some(format!("two versions of {} are installed", p.name));
        }
        if (&p.name, &p.version, p.arch) != (&c.name, &c.version, c.arch) {
            return Some(format!(
                "{} {} for {} is listed with the manifest of {} {} for {}",
                p.name, p.version, p.arch, c.name, c.version, c.arch
            ));
        }
        if c.arch != request.arch && c.arch != Arch::Noarch {
            return Some(format!("{} {} is built for {}", p.name, p.version, c.arch));
        }
        if let Some(f) = p.facets.iter().find(|f| !c.facets.contains_key(*f)) {
            return Some(format!("{} {} has no facet {f}", p.name, p.version));
        }
        if let Some((f, _)) = c
            .facets
            .iter()
            .find(|(f, default)| **default && !p.facets.contains(*f))
        {
            return Some(format!(
                "{} {} leaves out {f}, which it installs by default",
                p.name, p.version
            ));
        }
        installed.add(
            &p.name,
            atom,
            Provide {
                atom: atom.clone(),
                version: Some(p.version.clone()),
                facets: p.facets.clone(),
            },
        );
        for (atom, version) in &c.provides {
            installed.add(
                &p.name,
                atom,
                Provide {
                    atom: atom.clone(),
                    version: version.clone(),
                    facets: BTreeSet::new(),
                },
            );
        }
        chosen.push(*c);
    }
    for e in &request.requires {
        if !installed.holds(e, None, true) {
            return Some(format!("the request '{e}' doesn't hold"));
        }
    }
    for w in wishes {
        match &w.wants {
            Wants::Expr(e) if !installed.holds(e, Some(&w.by), true) => {
                return Some(format!("'{e}', which {} recommends, doesn't hold", w.by));
            }
            Wants::Itself if !names.contains(&w.by) => {
                return Some(format!("{}, which supplements, isn't installed", w.by));
            }
            _ => {}
        }
    }
    for c in chosen {
        for e in &c.requires {
            if !installed.holds(e, Some(&c.name), true) {
                return Some(format!(
                    "'{e}', which {} {} requires, doesn't hold",
                    c.name, c.version
                ));
            }
        }
        for e in &c.conflicts {
            if installed.holds(e, Some(&c.name), false) {
                return Some(format!(
                    "'{e}', which {} {} conflicts with, holds",
                    c.name, c.version
                ));
            }
        }
    }
    None
}

#[cfg(test)]
mod tests;
