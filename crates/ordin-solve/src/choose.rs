// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! The lock for a solution: its packages and facets, and every choice with
//! the policy rule that decided it.

use std::collections::{BTreeMap, BTreeSet};

use ordin_core::PackageName;
use ordin_plan::{Choice, Chosen, Lock, Package, Reason};
use resolvo::{DenseIndex, NameId, SolvableId, VersionSetId};

use crate::input::Request;
use crate::model::{Rank, Record, SolvableKind, Universe};

/// The lock for the solvables in `chosen`.
pub(crate) fn lock(u: &Universe<'_>, request: &Request, chosen: &BTreeSet<SolvableId>) -> Lock {
    let mut by_name: BTreeMap<NameId, Vec<SolvableId>> = BTreeMap::new();
    for &s in chosen {
        by_name
            .entry(u.solvables[s.to_index()].name)
            .or_default()
            .push(s);
    }
    let mut packages = Vec::new();
    for &s in chosen {
        let Some(c) = u.candidate(s) else { continue };
        let mut facets: BTreeSet<_> = c
            .facets
            .iter()
            .filter(|(_, default)| **default)
            .map(|(f, _)| f.clone())
            .collect();
        for &other in chosen {
            if let SolvableKind::Facet(of, f) = &u.solvables[other.to_index()].kind
                && *of == s
            {
                facets.insert(f.clone());
            }
        }
        packages.push(Package {
            name: c.name.clone(),
            version: c.version.clone(),
            arch: c.arch,
            manifest: c.manifest,
            facets,
        });
    }
    packages.sort_by(|a, b| a.name.cmp(&b.name));

    // Which solvable satisfies each active requirement, and how many
    // active requirements each solvable satisfies.
    let satisfier = |set: VersionSetId| -> Option<SolvableId> {
        let name = u.sets[set.to_index()].name;
        by_name
            .get(&name)?
            .iter()
            .copied()
            .find(|&s| u.holds(set, s))
    };
    let active = |r: &Record| {
        r.owner.is_none_or(|o| chosen.contains(&o))
            && r.condition.is_none_or(|c| u.condition_holds(c, chosen))
    };
    let met: Vec<Option<(usize, SolvableId)>> = u
        .records
        .iter()
        .map(|r| {
            if !active(r) {
                return None;
            }
            r.sets
                .iter()
                .enumerate()
                .find_map(|(i, (set, _))| satisfier(*set).map(|s| (i, s)))
        })
        .collect();
    let mut uses: BTreeMap<SolvableId, usize> = BTreeMap::new();
    for (_, s) in met.iter().flatten() {
        *uses.entry(identity(u, *s)).or_default() += 1;
    }

    let mut choices: BTreeMap<(Option<PackageName>, String), Choice> = BTreeMap::new();
    for (r, m) in u.records.iter().zip(&met) {
        let (Some((at, s)), true) = (*m, r.choice) else {
            continue;
        };
        let chose = match &u.solvables[s.to_index()].kind {
            SolvableKind::Branch(e) => Chosen::Branch(e.clone()),
            _ => match u.real(s).and_then(|x| u.candidate(x)) {
                Some(c) => Chosen::Package(c.name.clone()),
                None => continue,
            },
        };
        let reason = reason(u, r, at, uses.get(&identity(u, s)).copied().unwrap_or(0));
        choices
            .entry((r.by.clone(), r.requires.to_string()))
            .or_insert(Choice {
                by: r.by.clone(),
                requires: r.requires.clone(),
                chose,
                reason,
            });
    }

    let mut requires: Vec<_> = request.requires.clone();
    requires.sort_by_key(ToString::to_string);
    requires.dedup_by_key(|e| e.to_string());
    Lock {
        arch: request.arch,
        request: requires,
        snapshot: None,
        policy: request.policy.clone(),
        packages,
        choices: choices.into_values().collect(),
        soft: Vec::new(),
    }
}

/// What a satisfying solvable counts as: its package, or the branch.
fn identity(u: &Universe<'_>, s: SolvableId) -> SolvableId {
    u.real(s).unwrap_or(s)
}

/// What an alternative is: a package or a branch, by name.
fn alternative(u: &Universe<'_>, set: VersionSetId) -> String {
    let name = u.sets[set.to_index()].name;
    format!("{:?}", package_of(u, name))
}

fn package_of(u: &Universe<'_>, name: NameId) -> crate::model::NameKind {
    use crate::model::NameKind;
    match &u.names[name.to_index()].kind {
        NameKind::Facet(p, _) => NameKind::Package(p.clone()),
        other => other.clone(),
    }
}

/// Whether some solvable of the set's name could be installed at all.
fn installable(u: &Universe<'_>, set: VersionSetId) -> bool {
    let name = u.sets[set.to_index()].name;
    u.names[name.to_index()].solvables.iter().any(|&s| {
        u.holds(set, s)
            && !u.unknown.contains_key(&s)
            && u.real(s).is_none_or(|r| !u.excluded.contains(&r))
    })
}

/// The rule that put the alternative at `at` first. `uses` is how many
/// active requirements its package or branch satisfies.
fn reason(u: &Universe<'_>, r: &Record, at: usize, uses: usize) -> Reason {
    let open: Vec<usize> = (0..r.sets.len())
        .filter(|&i| installable(u, r.sets[i].0))
        .collect();
    let kinds: BTreeSet<String> = open.iter().map(|&i| alternative(u, r.sets[i].0)).collect();
    if kinds.len() <= 1 {
        return Reason::Only;
    }
    // Two kinds of alternative, so `open` isn't empty.
    if at != open[0] {
        return if uses > 1 {
            Reason::Present
        } else {
            Reason::Fallback
        };
    }
    let mine = alternative(u, r.sets[at].0);
    // The best alternative of another kind; there is one, as above.
    open.iter()
        .map(|&i| &r.sets[i])
        .find(|(set, _)| alternative(u, *set) != mine)
        .map_or(Reason::Only, |(_, next)| deciding(&r.sets[at].1, next))
}

/// The first rule on which `a` ranks before `b`.
fn deciding(a: &Rank, b: &Rank) -> Reason {
    if a.not_preferred != b.not_preferred {
        Reason::Prefer
    } else if a.not_installed != b.not_installed {
        Reason::Installed
    } else if a.not_in_level != b.not_in_level {
        Reason::Level
    } else if a.priority != b.priority {
        Reason::Priority
    } else if a.position != b.position {
        Reason::Order
    } else {
        Reason::Lexical
    }
}
