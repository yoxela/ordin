// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! Recommends and supplements (ORD-213), after the hard requirements.
//!
//! resolvo's soft requirements take single solvables, not expressions, so
//! soft dependencies are a second pass over the hard solution:
//!
//! 1. **Wishes.** Every recommend of an installed package that what is
//!    installed doesn't meet already, and, for each package not installed,
//!    the version the solver would try first if one of its supplements
//!    holds for what is installed: that package is wished for.
//! 2. **Trials.** The wishes are added to the request as requirements
//!    their packages wrote: first all of them, then, if that fails, one at
//!    a time in order. A trial is taken only if every package installed
//!    stays, with the same identity and at least its facets, so a soft
//!    dependency never changes what the hard requirements chose. A
//!    supplement wants the supplementing package itself, never another
//!    that provides its name.
//! 3. **Again**, with what the new packages recommend and what they make
//!    supplements hold, until no wish is new. A wish is tried once.
//!
//! Each wish tried is recorded in the lock: installed, or skipped as
//! missing (it can't be installed at all, even alone) or as conflicting.
//! What a later wish installs can meet one skipped before it, so at the end
//! each skipped wish is checked against the lock, and one it meets is
//! recorded as installed. That changes the record, never the packages.
//! Every step is deterministic, so the lock is too; the request's budget
//! bounds the whole.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Instant;

use ordin_core::{Arch, Atom, Digest, PackageName};
use ordin_depexpr::{Expr, Provide};
use ordin_plan::{Lock, Package, Soft, SoftKind, SoftResult};

use crate::check::broken;
use crate::input::{Candidate, Error, Request};
use crate::model::{Wants, Wish};
use crate::run;

/// A wish: who wrote it, which kind, and the expression written.
type Key = (PackageName, SoftKind, String);

/// A wish not yet tried.
struct Pending {
    key: Key,
    /// Its expression as written.
    written: Expr,
    wish: Wish,
}

/// The hard solution `hard`, with what its packages recommend and the
/// packages that supplement them, as far as each can be installed.
///
/// # Errors
///
/// Returns [`Error::TimedOut`] if the trials run past `deadline`, and
/// [`Error::Internal`] if the solver fails.
pub(crate) fn resolve(
    candidates: &[Candidate],
    request: &Request,
    deadline: Option<Instant>,
    hard: Lock,
) -> Result<Lock, Error> {
    let mut current = hard;
    let mut taken: Vec<Wish> = Vec::new();
    let mut tried: BTreeSet<Key> = BTreeSet::new();
    let mut outcomes: BTreeMap<Key, Soft> = BTreeMap::new();
    let mut skipped: Vec<(Key, Wish)> = Vec::new();
    loop {
        let pending: Vec<Pending> = wishes(candidates, request.arch, &current)
            .into_iter()
            .filter(|p| !tried.contains(&p.key))
            .collect();
        if pending.is_empty() {
            break;
        }
        tried.extend(pending.iter().map(|p| p.key.clone()));
        let mut all = taken.clone();
        all.extend(pending.iter().map(|p| p.wish.clone()));
        if let Some(lock) = attempt(candidates, request, &all, deadline, &current)? {
            taken = all;
            current = lock;
            for p in pending {
                outcomes.insert(p.key.clone(), entry(p, SoftResult::Installed));
            }
            continue;
        }
        for p in pending {
            let mut with = taken.clone();
            with.push(p.wish.clone());
            let result = match attempt(candidates, request, &with, deadline, &current)? {
                Some(lock) => {
                    taken = with;
                    current = lock;
                    SoftResult::Installed
                }
                None if alone(candidates, request, &p.wish, deadline)? => SoftResult::Conflicts,
                None => SoftResult::Missing,
            };
            if result != SoftResult::Installed {
                skipped.push((p.key.clone(), p.wish.clone()));
            }
            outcomes.insert(p.key.clone(), entry(p, result));
        }
    }
    // The lock was checked when it was solved, so the wish is all that can
    // be broken here.
    for (key, wish) in skipped {
        if broken(candidates, request, std::slice::from_ref(&wish), &current).is_none() {
            outcomes
                .entry(key)
                .and_modify(|s| s.result = SoftResult::Installed);
        }
    }
    current.soft = outcomes.into_values().collect();
    Ok(current)
}

fn entry(p: Pending, result: SoftResult) -> Soft {
    let (by, kind, _) = p.key;
    Soft {
        by,
        kind,
        requires: p.written,
        result,
    }
}

/// A trial's lock, or none if it can't be met.
fn trial(result: Result<Lock, Error>) -> Result<Option<Lock>, Error> {
    match result {
        Ok(lock) => Ok(Some(lock)),
        Err(Error::Unsolvable(_)) => Ok(None),
        Err(e) => Err(e),
    }
}

/// The lock for the request with `wishes`, if it keeps every package of
/// `base`.
fn attempt(
    candidates: &[Candidate],
    request: &Request,
    wishes: &[Wish],
    deadline: Option<Instant>,
    base: &Lock,
) -> Result<Option<Lock>, Error> {
    let lock = trial(run(candidates, request, wishes, deadline))?;
    Ok(lock.filter(|l| keeps(base, l)))
}

/// Whether `lock` has every package of `base`, the same one, with at least
/// its facets.
fn keeps(base: &Lock, lock: &Lock) -> bool {
    base.packages.iter().all(|b| {
        lock.packages
            .iter()
            .any(|p| p.name == b.name && p.manifest == b.manifest && b.facets.is_subset(&p.facets))
    })
}

fn has(lock: &Lock, name: &PackageName) -> bool {
    lock.packages.iter().any(|p| p.name == *name)
}

/// Whether `wish` can be installed at all, with nothing else required.
fn alone(
    candidates: &[Candidate],
    request: &Request,
    wish: &Wish,
    deadline: Option<Instant>,
) -> Result<bool, Error> {
    let nothing = Request {
        requires: Vec::new(),
        ..request.clone()
    };
    let lock = trial(run(
        candidates,
        &nothing,
        std::slice::from_ref(wish),
        deadline,
    ))?;
    Ok(lock.is_some())
}

/// What the packages installed provide: each package with its version and
/// facets, and what its candidate provides.
fn provided(installed: &[(&Package, &Candidate)]) -> Vec<Provide> {
    let mut out = Vec::new();
    for (p, c) in installed {
        out.push(Provide {
            atom: Atom::Package(p.name.clone()),
            version: Some(p.version.clone()),
            facets: p.facets.clone(),
        });
        out.extend(c.provides.iter().map(|(atom, version)| Provide {
            atom: atom.clone(),
            version: version.clone(),
            facets: BTreeSet::new(),
        }));
    }
    out
}

/// The wishes `lock` gives rise to, sorted, one each.
fn wishes(candidates: &[Candidate], arch: Arch, lock: &Lock) -> Vec<Pending> {
    let by_manifest: BTreeMap<Digest, &Candidate> =
        candidates.iter().map(|c| (c.manifest, c)).collect();
    // Every package in a lock is one of the candidates.
    let installed: Vec<(&Package, &Candidate)> = lock
        .packages
        .iter()
        .filter_map(|p| by_manifest.get(&p.manifest).map(|c| (p, *c)))
        .collect();
    let provides = provided(&installed);
    let mut out = Vec::new();
    for (p, c) in &installed {
        for e in &c.recommends {
            if !e.is_satisfied_by(&provides) {
                out.push(Pending {
                    key: (p.name.clone(), SoftKind::Recommends, e.to_string()),
                    written: e.clone(),
                    wish: Wish {
                        by: p.name.clone(),
                        wants: Wants::Expr(e.clone()),
                    },
                });
            }
        }
    }
    // Of each package not installed, the version the solver tries first:
    // the highest, then the highest priority, then by identity.
    let mut first: BTreeMap<&PackageName, &Candidate> = BTreeMap::new();
    for c in candidates {
        if has(lock, &c.name) || (c.arch != arch && c.arch != Arch::Noarch) {
            continue;
        }
        first
            .entry(&c.name)
            .and_modify(|b| {
                if before(c, b) {
                    *b = c;
                }
            })
            .or_insert(c);
    }
    for (name, c) in first {
        for e in &c.supplements {
            if e.is_satisfied_by(&provides) {
                out.push(Pending {
                    key: (name.clone(), SoftKind::Supplements, e.to_string()),
                    written: e.clone(),
                    wish: Wish {
                        by: name.clone(),
                        wants: Wants::Itself,
                    },
                });
            }
        }
    }
    out.sort_by(|a, b| a.key.cmp(&b.key));
    out.dedup_by(|a, b| a.key == b.key);
    out
}

/// Whether the solver tries `a` before `b`, two versions of one package.
fn before(a: &Candidate, b: &Candidate) -> bool {
    a.version
        .cmp(&b.version)
        .then_with(|| a.priority.cmp(&b.priority))
        .then_with(|| b.manifest.to_string().cmp(&a.manifest.to_string()))
        .is_gt()
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use ordin_core::Digest;

    use super::*;

    fn candidate(name: &str, recommends: &[&str]) -> Candidate {
        Candidate {
            name: name.parse().unwrap_or_else(|_| unreachable!()),
            version: "1".parse().unwrap_or_else(|_| unreachable!()),
            arch: Arch::X86_64,
            manifest: Digest::blake3(name.as_bytes()),
            facets: BTreeMap::from([("runtime".parse().unwrap_or_else(|_| unreachable!()), true)]),
            provides: Vec::new(),
            requires: Vec::new(),
            conflicts: Vec::new(),
            recommends: recommends
                .iter()
                .map(|e| e.parse().unwrap_or_else(|_| unreachable!()))
                .collect(),
            supplements: Vec::new(),
            priority: 0,
        }
    }

    #[test]
    fn a_trial_past_the_deadline_stops_the_resolution() {
        let cands = [candidate("app", &["doc"]), candidate("doc", &[])];
        let request = Request::new(
            Arch::X86_64,
            vec!["app".parse().unwrap_or_else(|_| unreachable!())],
        );
        let hard = run(&cands, &request, &[], None);
        let Ok(hard) = hard else { unreachable!() };
        assert_eq!(
            resolve(&cands, &request, Some(Instant::now()), hard),
            Err(Error::TimedOut(request.budget))
        );
    }

    #[test]
    fn only_a_request_that_cant_be_met_is_no_lock() {
        assert_eq!(trial(Err(Error::Unsolvable(String::new()))), Ok(None));
        assert_eq!(
            trial(Err(Error::Internal("boom".to_owned()))),
            Err(Error::Internal("boom".to_owned()))
        );
    }
}
