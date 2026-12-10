// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! The solver's view of the packages: names, solvables, version sets,
//! unions and conditions, built once before solving.
//!
//! Every expression is lowered onto resolvo's model here:
//!
//! - An atom is a union of version sets: the package of that name, if it
//!   is a package atom, and every package that provides it. With one facet
//!   (`nginx[doc]`) it is the version set of a facet proxy, a name whose
//!   solvables each stand for one version of the package with that facet
//!   selected. A versioned requirement is met only by a versioned provide.
//! - `and` adds each part; `or` is one union, sorted by the policy; a
//!   branch of an `or` that is more than one atom becomes a branch: a name
//!   with one solvable that carries the branch's requirements.
//! - `not` and conflicts are constraints on every name that could meet the
//!   atom, except the package's own, so a package never conflicts with
//!   itself. `not` over `and` becomes an `or` of branches.
//! - `a if b` is a conditional requirement when `b` has no `not` and `a`
//!   needs no constraint; otherwise it is `a or not b`. resolvo treats a
//!   condition on a version set as holding unless a version outside the
//!   set is installed, so with nothing installed it would hold. Each atom
//!   of a condition is therefore a condition proxy: a name with one
//!   solvable for each solvable that meets the atom, the two requiring each
//!   other, so the proxy is installed exactly when something meets the
//!   atom, and every solvable of the proxy's name meets the condition. An
//!   atom with one facet also holds when the facet is a default. resolvo
//!   expands a condition into an `or` of `and`s, which grows
//!   exponentially, so a condition larger than [`MAX_CONDITION`] in that
//!   form, counting the conditions around it, is written as `a or not b`
//!   instead, which grows linearly. With [`Conditions::Written`] every
//!   condition is written that way.
//!
//! Facets under `not` can't be expressed, so a package that has them is
//! excluded, with that as the reason.

use std::collections::{BTreeMap, BTreeSet};

use ordin_core::{Arch, Atom, Facet, PackageName};
use ordin_depexpr::{Expr, Op, Requirement};
use ordin_plan::Lock;
use ordin_version::Version;
use resolvo::{
    Condition, ConditionId, ConditionalRequirement, DenseIndex, LogicalOperator, NameId,
    Requirement as Need, SolvableId, StringId, VersionSetId, VersionSetUnionId,
};

use crate::input::{Candidate, Request};

/// The most `and` groups a condition may expand to, counting the
/// conditions it is nested in.
pub(crate) const MAX_CONDITION: u64 = 64;

/// How `a if b` is given to resolvo.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Conditions {
    /// As a conditional requirement, where it can be.
    Native,
    /// Always as `a or not b`, for when resolvo's answer fails the check:
    /// before 0.13.0 it could drop a conditional requirement
    /// (resolvo#316).
    Written,
}

/// What a name stands for.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum NameKind {
    /// A package.
    Package(PackageName),
    /// A package with a facet selected.
    Facet(PackageName, Facet),
    /// A branch of an `or` group, written by a package or the request.
    Branch(Option<PackageName>, String),
    /// An atom nothing provides, so resolvo can say so.
    Missing(String),
    /// A condition proxy, by its version set, shown as its atom.
    Cond(usize, String),
}

pub(crate) struct Name {
    pub(crate) kind: NameKind,
    pub(crate) solvables: Vec<SolvableId>,
    pub(crate) excluded: Vec<(SolvableId, StringId)>,
}

/// What a solvable stands for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum SolvableKind {
    /// A candidate, by its position.
    Real(usize),
    /// A candidate with a facet selected.
    Facet(SolvableId, Facet),
    /// A branch.
    Branch(Expr),
    /// A condition proxy for a solvable.
    Cond(SolvableId),
}

pub(crate) struct Solvable {
    pub(crate) name: NameId,
    pub(crate) kind: SolvableKind,
    pub(crate) deps: Deps,
}

/// Which solvables of a name a version set holds.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Pred {
    /// The package's versions that meet the constraint.
    Own(Option<(Op, Version)>),
    /// The package's versions that provide the atom, with a version that
    /// meets the constraint if there is one.
    Provides(Atom, Option<(Op, Version)>),
    /// The facet proxies whose package's version meets the constraint.
    Facet(Option<(Op, Version)>),
    /// The package's versions that meet the constraint and have the facet
    /// by default.
    DefaultFacet(Facet, Option<(Op, Version)>),
    /// Exactly one solvable.
    Exactly(SolvableId),
    /// Every solvable of the name.
    Any,
    /// The solvables the inner set doesn't hold.
    Not(Box<Pred>),
}

pub(crate) struct VersionSet {
    pub(crate) name: NameId,
    pub(crate) pred: Pred,
}

/// A solvable's requirements and constraints, or why it can't be
/// installed.
#[derive(Clone, Debug, Default)]
pub(crate) struct Deps {
    pub(crate) requirements: Vec<ConditionalRequirement>,
    pub(crate) constrains: Vec<VersionSetId>,
    pub(crate) unknown: Option<String>,
}

/// How the policy ranks an alternative: the smallest first.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Rank {
    pub(crate) not_preferred: bool,
    pub(crate) not_installed: bool,
    pub(crate) not_in_level: bool,
    /// The highest priority among the name's candidates, negated.
    pub(crate) priority: i64,
    /// The alternative's place in its `or` group, as written.
    pub(crate) position: usize,
    pub(crate) text: String,
}

/// A soft requirement taken, as a requirement written by its package.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Wish {
    /// The package that wrote it.
    pub(crate) by: PackageName,
    /// What it requires.
    pub(crate) wants: Wants,
}

/// What a wish requires.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Wants {
    /// A recommend: the expression.
    Expr(Expr),
    /// A supplement: the package itself, never something that provides
    /// its name.
    Itself,
}

/// What a requirement was, for recording choices after solving.
#[derive(Clone, Debug)]
pub(crate) struct Record {
    /// The solvable it belongs to; `None` for the request.
    pub(crate) owner: Option<SolvableId>,
    /// The package that wrote it; `None` for the request.
    pub(crate) by: Option<PackageName>,
    /// The `or` group or the atom.
    pub(crate) requires: Expr,
    /// When it applies.
    pub(crate) condition: Option<ConditionId>,
    /// Its version sets in the policy's order, each with its rank.
    pub(crate) sets: Vec<(VersionSetId, Rank)>,
    /// Whether it is a choice: an `or` group, or an atom more than one
    /// name could meet.
    pub(crate) choice: bool,
}

/// Everything the solver works on.
pub(crate) struct Universe<'c> {
    pub(crate) candidates: &'c [Candidate],
    pub(crate) names: Vec<Name>,
    pub(crate) solvables: Vec<Solvable>,
    pub(crate) sets: Vec<VersionSet>,
    pub(crate) unions: Vec<Vec<VersionSetId>>,
    pub(crate) conditions: Vec<Condition>,
    pub(crate) strings: Vec<String>,
    pub(crate) records: Vec<Record>,
    /// The request's requirements and constraints.
    pub(crate) root: Deps,
    /// The solvables that can't be installed because their requirements
    /// can't be expressed, with why.
    pub(crate) unknown: BTreeMap<SolvableId, StringId>,
    /// The candidates for another machine.
    pub(crate) excluded: BTreeSet<SolvableId>,
    /// The installed packages' manifests, by name.
    pub(crate) installed: BTreeMap<PackageName, ordin_core::Digest>,
    by_kind: BTreeMap<NameKind, NameId>,
    by_set: BTreeMap<(NameId, Pred), VersionSetId>,
    /// Each condition's version set, by the version set it stands for.
    by_condition: BTreeMap<VersionSetId, VersionSetId>,
    /// Requirements to add once every candidate is lowered: a solvable on
    /// its condition proxy.
    pending: Vec<(SolvableId, VersionSetId)>,
    /// How `a if b` is written.
    how: Conditions,
    /// How many `and` groups the conditions around the requirement being
    /// lowered expand to.
    scale: u64,
    /// Names whose packages provide an atom, by atom.
    providers: BTreeMap<Atom, BTreeSet<NameId>>,
    level: BTreeSet<PackageName>,
    prefer: BTreeMap<Atom, PackageName>,
}

/// Where a requirement is being lowered: its owner and the package that
/// wrote it.
#[derive(Clone)]
struct Owner {
    solvable: Option<SolvableId>,
    by: Option<PackageName>,
}

impl<'c> Universe<'c> {
    /// Builds the universe: `candidates` must be sorted and without
    /// duplicate identities. `wishes` are required with the request, each
    /// written by its package. `how` is how conditions are written.
    pub(crate) fn new(
        candidates: &'c [Candidate],
        request: &Request,
        wishes: &[Wish],
        how: Conditions,
    ) -> Self {
        let mut u = Universe {
            candidates,
            names: Vec::new(),
            solvables: Vec::new(),
            sets: Vec::new(),
            unions: Vec::new(),
            conditions: Vec::new(),
            strings: Vec::new(),
            records: Vec::new(),
            root: Deps::default(),
            unknown: BTreeMap::new(),
            excluded: BTreeSet::new(),
            installed: installed(request.installed.as_ref()),
            by_kind: BTreeMap::new(),
            by_set: BTreeMap::new(),
            by_condition: BTreeMap::new(),
            pending: Vec::new(),
            how,
            scale: 1,
            providers: BTreeMap::new(),
            level: request.level.clone(),
            prefer: request.policy.prefer.clone(),
        };
        // Every candidate is a solvable; those for another machine are
        // excluded, with the reason, and resolvo names them when nothing
        // else meets a requirement.
        for (i, c) in candidates.iter().enumerate() {
            let name = u.name(NameKind::Package(c.name.clone()));
            let id = u.add_solvable(name, SolvableKind::Real(i));
            u.names[name.to_index()].solvables.push(id);
            if c.arch != request.arch && c.arch != Arch::Noarch {
                let why = u.string(format!("{} {} is built for {}", c.name, c.version, c.arch));
                u.names[name.to_index()].excluded.push((id, why));
                u.excluded.insert(id);
            }
            for (atom, _) in &c.provides {
                if *atom != Atom::Package(c.name.clone()) {
                    u.providers.entry(atom.clone()).or_default().insert(name);
                }
            }
        }
        // Lower each candidate's requirements, then the request's.
        // The first solvables are the candidates, in order.
        for (i, c) in candidates.iter().enumerate() {
            let id = SolvableId::from_index(i);
            let owner = Owner {
                solvable: Some(id),
                by: Some(c.name.clone()),
            };
            let mut deps = Deps::default();
            for e in &c.requires {
                u.lower(e, true, &owner, &mut deps);
            }
            for e in &c.conflicts {
                u.lower(e, false, &owner, &mut deps);
            }
            u.solvables[id.to_index()].deps = deps;
        }
        let owner = Owner {
            solvable: None,
            by: None,
        };
        let mut root = Deps::default();
        for e in &request.requires {
            u.lower(e, true, &owner, &mut root);
        }
        for w in wishes {
            let owner = Owner {
                solvable: None,
                by: Some(w.by.clone()),
            };
            match &w.wants {
                Wants::Expr(e) => u.lower(e, true, &owner, &mut root),
                Wants::Itself => {
                    let name = u.name(NameKind::Package(w.by.clone()));
                    let set = u.set(name, Pred::Own(None));
                    let rank = u.rank(name, None);
                    let itself = Expr::Req(Requirement {
                        atom: Atom::Package(w.by.clone()),
                        constraint: None,
                        facets: BTreeSet::new(),
                    });
                    u.require(&owner, itself, vec![(set, rank)], false, &mut root);
                }
            }
        }
        u.root = root;
        for (s, proxy) in std::mem::take(&mut u.pending) {
            u.solvables[s.to_index()]
                .deps
                .requirements
                .push(proxy.into());
        }
        // A solvable whose requirements can't be expressed is excluded,
        // with the reason.
        for i in 0..u.solvables.len() {
            if let Some(why) = u.solvables[i].deps.unknown.take() {
                let id = SolvableId::from_index(i);
                let text = match u.candidate(id) {
                    Some(c) => format!("{} {}: {why}", c.name, c.version),
                    None => why,
                };
                let sid = u.string(text);
                u.unknown.insert(id, sid);
            }
        }
        u
    }

    pub(crate) fn string(&mut self, text: String) -> StringId {
        self.strings.push(text);
        StringId::from_index(self.strings.len() - 1)
    }

    fn name(&mut self, kind: NameKind) -> NameId {
        if let Some(id) = self.by_kind.get(&kind) {
            return *id;
        }
        let id = NameId::from_index(self.names.len());
        self.names.push(Name {
            kind: kind.clone(),
            solvables: Vec::new(),
            excluded: Vec::new(),
        });
        self.by_kind.insert(kind, id);
        id
    }

    fn add_solvable(&mut self, name: NameId, kind: SolvableKind) -> SolvableId {
        self.solvables.push(Solvable {
            name,
            kind,
            deps: Deps::default(),
        });
        SolvableId::from_index(self.solvables.len() - 1)
    }

    fn set(&mut self, name: NameId, pred: Pred) -> VersionSetId {
        let key = (name, pred);
        if let Some(id) = self.by_set.get(&key) {
            return *id;
        }
        let id = VersionSetId::from_index(self.sets.len());
        self.sets.push(VersionSet {
            name,
            pred: key.1.clone(),
        });
        self.by_set.insert(key, id);
        id
    }

    /// A requirement on any of `sets`: a union, even of one, which
    /// resolvo treats as that one.
    fn need(&mut self, sets: Vec<VersionSetId>) -> Need {
        self.unions.push(sets);
        Need::Union(VersionSetUnionId::from_index(self.unions.len() - 1))
    }

    fn condition(&mut self, c: Condition) -> ConditionId {
        self.conditions.push(c);
        ConditionId::from_index(self.conditions.len() - 1)
    }

    /// The candidate a real solvable stands for.
    pub(crate) fn candidate(&self, s: SolvableId) -> Option<&'c Candidate> {
        match self.solvables.get(s.to_index())?.kind {
            SolvableKind::Real(i) => self.candidates.get(i),
            _ => None,
        }
    }

    /// The real solvable a solvable stands for: itself, or a facet proxy's
    /// package.
    pub(crate) fn real(&self, s: SolvableId) -> Option<SolvableId> {
        match &self.solvables.get(s.to_index())?.kind {
            SolvableKind::Real(_) => Some(s),
            SolvableKind::Facet(of, _) => Some(*of),
            SolvableKind::Branch(_) | SolvableKind::Cond(_) => None,
        }
    }

    /// Whether solvable `s` is in the version set.
    pub(crate) fn holds(&self, set: VersionSetId, s: SolvableId) -> bool {
        self.sets
            .get(set.to_index())
            .is_some_and(|vs| self.matches(&vs.pred, s))
    }

    fn matches(&self, pred: &Pred, s: SolvableId) -> bool {
        let meets = |c: &Option<(Op, Version)>, v: &Version| {
            c.as_ref().is_none_or(|(op, wanted)| op.holds(v, wanted))
        };
        match pred {
            // A facet proxy's version is its package's.
            Pred::Own(c) | Pred::Facet(c) => self
                .real(s)
                .and_then(|r| self.candidate(r))
                .is_some_and(|cand| meets(c, &cand.version)),
            Pred::Provides(atom, c) => self.candidate(s).is_some_and(|cand| {
                cand.provides.iter().any(|(a, v)| {
                    a == atom
                        && match c {
                            None => true,
                            Some(_) => v.as_ref().is_some_and(|v| meets(c, v)),
                        }
                })
            }),
            Pred::DefaultFacet(f, c) => self
                .candidate(s)
                .is_some_and(|cand| cand.facets.get(f) == Some(&true) && meets(c, &cand.version)),
            Pred::Exactly(x) => *x == s,
            Pred::Any => true,
            Pred::Not(inner) => !self.matches(inner, s),
        }
    }

    fn rank(&self, name: NameId, atom: Option<&Atom>) -> Rank {
        let Some(n) = self.names.get(name.to_index()) else {
            return Rank::last(String::new());
        };
        match &n.kind {
            NameKind::Package(p) | NameKind::Facet(p, _) => {
                let priority = n
                    .solvables
                    .iter()
                    .filter_map(|s| self.real(*s))
                    .filter(|r| !self.excluded.contains(r))
                    .filter_map(|r| self.candidate(r))
                    .map(|c| c.priority)
                    .max()
                    .unwrap_or(0);
                Rank {
                    not_preferred: atom.is_none_or(|a| self.prefer.get(a) != Some(p)),
                    not_installed: !self.installed.contains_key(p),
                    not_in_level: !self.level.contains(p),
                    priority: priority.saturating_neg(),
                    position: 0,
                    text: p.to_string(),
                }
            }
            // A missing atom has no candidates, so its place never matters.
            NameKind::Branch(_, text) | NameKind::Cond(_, text) | NameKind::Missing(text) => {
                Rank::last(text.clone())
            }
        }
    }

    /// The version sets that meet a positive atom with at most one facet,
    /// in the policy's order.
    fn atom_sets(&mut self, r: &Requirement) -> Vec<(VersionSetId, Rank)> {
        let mut out = Vec::new();
        if let Some(facet) = r.facets.iter().next() {
            // Only the package itself has facets; provides have none.
            if let Atom::Package(p) = &r.atom {
                let name = self.facet_name(p, facet);
                let set = self.set(name, Pred::Facet(r.constraint.clone()));
                out.push((set, self.rank(name, Some(&r.atom))));
            }
            return out;
        }
        if let Atom::Package(p) = &r.atom
            && let Some(&name) = self.by_kind.get(&NameKind::Package(p.clone()))
        {
            let set = self.set(name, Pred::Own(r.constraint.clone()));
            out.push((set, self.rank(name, Some(&r.atom))));
        }
        let providers: Vec<NameId> = self
            .providers
            .get(&r.atom)
            .map(|p| p.iter().copied().collect())
            .unwrap_or_default();
        for name in providers {
            let set = self.set(name, Pred::Provides(r.atom.clone(), r.constraint.clone()));
            out.push((set, self.rank(name, Some(&r.atom))));
        }
        if out.is_empty() {
            let name = self.name(NameKind::Missing(r.to_string()));
            let set = self.set(name, Pred::Any);
            out.push((set, self.rank(name, None)));
        }
        out.sort_by(|a, b| a.1.cmp(&b.1));
        out
    }

    /// The proxy name for `package` with `facet`, with one solvable for
    /// each installable version that has the facet.
    fn facet_name(&mut self, package: &PackageName, facet: &Facet) -> NameId {
        let kind = NameKind::Facet(package.clone(), facet.clone());
        if let Some(id) = self.by_kind.get(&kind) {
            return *id;
        }
        let name = self.name(kind);
        let real = self
            .by_kind
            .get(&NameKind::Package(package.clone()))
            .map(|n| self.names[n.to_index()].solvables.clone())
            .unwrap_or_default();
        for of in real {
            let has = self
                .candidate(of)
                .is_some_and(|c| c.facets.contains_key(facet));
            if !has || self.excluded.contains(&of) {
                continue;
            }
            let id = self.add_solvable(name, SolvableKind::Facet(of, facet.clone()));
            let package_name = self.solvables[of.to_index()].name;
            let exactly = self.set(package_name, Pred::Exactly(of));
            self.solvables[id.to_index()]
                .deps
                .requirements
                .push(exactly.into());
            self.names[name.to_index()].solvables.push(id);
        }
        name
    }

    /// The names that could meet `atom`, other than `own`.
    fn meeting(&self, atom: &Atom, own: Option<&PackageName>) -> Vec<(NameId, bool)> {
        let mut out = Vec::new();
        if let Atom::Package(p) = atom
            && Some(p) != own
            && let Some(&name) = self.by_kind.get(&NameKind::Package(p.clone()))
        {
            out.push((name, true));
        }
        if let Some(providers) = self.providers.get(atom) {
            for &name in providers {
                let is_own = matches!(
                    &self.names[name.to_index()].kind,
                    NameKind::Package(p) if Some(p) == own
                );
                if !is_own {
                    out.push((name, false));
                }
            }
        }
        out
    }

    /// Lowers `e` (or its negation, when `positive` is false) into `deps`.
    fn lower(&mut self, e: &Expr, positive: bool, owner: &Owner, deps: &mut Deps) {
        match (e, positive) {
            (Expr::Req(r), true) if r.facets.len() > 1 => {
                for f in &r.facets {
                    let one = Requirement {
                        facets: BTreeSet::from([f.clone()]),
                        ..r.clone()
                    };
                    self.lower(&Expr::Req(one), true, owner, deps);
                }
            }
            (Expr::Req(r), true) => {
                let sets = self.atom_sets(r);
                let choice = sets.len() > 1;
                self.require(owner, Expr::Req(r.clone()), sets, choice, deps);
            }
            (Expr::Req(r), false) => {
                if !r.facets.is_empty() {
                    deps.unknown = Some(format!("'not {r}' names facets, which can't be excluded"));
                    return;
                }
                for (name, own) in self.meeting(&r.atom, owner.by.as_ref()) {
                    let pred = if own {
                        Pred::Own(r.constraint.clone())
                    } else {
                        Pred::Provides(r.atom.clone(), r.constraint.clone())
                    };
                    let set = self.set(name, Pred::Not(Box::new(pred)));
                    deps.constrains.push(set);
                }
            }
            (Expr::Not(inner), _) => self.lower(inner, !positive, owner, deps),
            (Expr::And(es), true) | (Expr::Or(es), false) => {
                for x in es {
                    self.lower(x, positive, owner, deps);
                }
            }
            (Expr::Or(es), true) => {
                let alternatives: Vec<Expr> = es.clone();
                self.alternatives(owner, e.clone(), &alternatives, deps);
            }
            (Expr::And(es), false) => {
                let alternatives: Vec<Expr> = es.iter().map(negate).collect();
                let group = Expr::Or(alternatives.clone());
                self.alternatives(owner, group, &alternatives, deps);
            }
            (Expr::If { then, cond }, true) => {
                // A condition with `not` or `if` has no positive form.
                let c = if self.how == Conditions::Written || constrains(then, true) {
                    None
                } else {
                    self.positive_condition(cond, owner.by.as_ref())
                };
                let scale = c.map(|c| self.scale.saturating_mul(self.groups(c)));
                match (c, scale) {
                    (Some(c), Some(scale)) if scale <= MAX_CONDITION => {
                        let mut scratch = Deps::default();
                        let before = self.records.len();
                        let outer = std::mem::replace(&mut self.scale, scale);
                        self.lower(then, true, owner, &mut scratch);
                        self.scale = outer;
                        for mut r in scratch.requirements {
                            r.condition = Some(self.and(c, r.condition));
                            deps.requirements.push(r);
                        }
                        for i in before..self.records.len() {
                            if self.records[i].owner == owner.solvable {
                                let inner = self.records[i].condition;
                                self.records[i].condition = Some(self.and(c, inner));
                            }
                        }
                    }
                    _ => {
                        let alternatives = vec![(**then).clone(), negate(cond)];
                        let group = Expr::Or(alternatives.clone());
                        self.alternatives(owner, group, &alternatives, deps);
                    }
                }
            }
            (Expr::If { then, cond }, false) => {
                self.lower(cond, true, owner, deps);
                self.lower(then, false, owner, deps);
            }
        }
    }

    /// One requirement on `sets`, recorded for choices.
    fn require(
        &mut self,
        owner: &Owner,
        requires: Expr,
        sets: Vec<(VersionSetId, Rank)>,
        choice: bool,
        deps: &mut Deps,
    ) {
        let need = self.need(sets.iter().map(|(s, _)| *s).collect());
        deps.requirements.push(need.into());
        self.records.push(Record {
            owner: owner.solvable,
            by: owner.by.clone(),
            requires,
            condition: None,
            sets,
            choice,
        });
    }

    /// An `or` group: one union of every alternative's version sets, in
    /// the policy's order. An alternative that is more than one atom is a
    /// branch.
    fn alternatives(&mut self, owner: &Owner, group: Expr, alternatives: &[Expr], deps: &mut Deps) {
        // Nested groups are flattened; each alternative keeps its place.
        let flat: Vec<&Expr> = alternatives
            .iter()
            .flat_map(|a| match a {
                Expr::Or(inner) => inner.iter().collect::<Vec<_>>(),
                other => vec![other],
            })
            .collect();
        let mut sets = Vec::new();
        for (position, a) in flat.into_iter().enumerate() {
            let found = match a {
                Expr::Req(r) if r.facets.len() <= 1 => self.atom_sets(r),
                other => vec![self.branch(owner, other)],
            };
            sets.extend(
                found
                    .into_iter()
                    .map(|(set, rank)| (set, Rank { position, ..rank })),
            );
        }
        sets.sort_by(|a, b| a.1.cmp(&b.1));
        self.require(owner, group, sets, true, deps);
    }

    /// A branch: a name with one solvable carrying `e`'s requirements.
    fn branch(&mut self, owner: &Owner, e: &Expr) -> (VersionSetId, Rank) {
        let text = e.to_string();
        let kind = NameKind::Branch(owner.by.clone(), text);
        let existing = self.by_kind.get(&kind).copied();
        let name = self.name(kind);
        if existing.is_none() {
            let id = self.add_solvable(name, SolvableKind::Branch(e.clone()));
            self.names[name.to_index()].solvables.push(id);
            let inner = Owner {
                solvable: Some(id),
                by: owner.by.clone(),
            };
            // A branch's requirements are its own, under no condition.
            let mut deps = Deps::default();
            let outer = std::mem::replace(&mut self.scale, 1);
            self.lower(e, true, &inner, &mut deps);
            self.scale = outer;
            self.solvables[id.to_index()].deps = deps;
        }
        let set = self.set(name, Pred::Any);
        (set, self.rank(name, None))
    }

    /// `cond` as a resolvo condition, if it has no `not` and no `if`. A
    /// condition is negated in `then or not cond`, so the owner's own
    /// provides never make it hold.
    fn positive_condition(
        &mut self,
        cond: &Expr,
        own: Option<&PackageName>,
    ) -> Option<ConditionId> {
        match cond {
            Expr::Req(r) => {
                let mut parts = Vec::new();
                if r.facets.len() > 1 {
                    for f in &r.facets {
                        let one = Requirement {
                            facets: BTreeSet::from([f.clone()]),
                            ..r.clone()
                        };
                        parts.push(self.positive_condition(&Expr::Req(one), own)?);
                    }
                    return self.combine(LogicalOperator::And, &parts);
                }
                let mut sets: Vec<VersionSetId> =
                    self.atom_sets(r).into_iter().map(|(s, _)| s).collect();
                // A facet is there by default, too.
                if let (Some(f), Atom::Package(p)) = (r.facets.iter().next(), &r.atom)
                    && let Some(&name) = self.by_kind.get(&NameKind::Package(p.clone()))
                {
                    sets.push(self.set(name, Pred::DefaultFacet(f.clone(), r.constraint.clone())));
                }
                for set in sets {
                    let name = self.sets[set.to_index()].name;
                    let owned = matches!(
                        &self.names[name.to_index()].kind,
                        NameKind::Package(p) | NameKind::Facet(p, _) if Some(p) == own
                    );
                    if !owned {
                        let proxy = self.condition_proxy(set, r.to_string());
                        parts.push(self.condition(Condition::Requirement(proxy)));
                    }
                }
                if parts.is_empty() {
                    // Only the owner could meet it: a condition that never
                    // holds.
                    let name = self.name(NameKind::Missing(format!(
                        "{r} (other than {})",
                        own.map_or_else(String::new, ToString::to_string)
                    )));
                    let set = self.set(name, Pred::Any);
                    parts.push(self.condition(Condition::Requirement(set)));
                }
                self.combine(LogicalOperator::Or, &parts)
            }
            Expr::And(es) | Expr::Or(es) => {
                let op = if matches!(cond, Expr::And(_)) {
                    LogicalOperator::And
                } else {
                    LogicalOperator::Or
                };
                let mut parts = Vec::new();
                for x in es {
                    parts.push(self.positive_condition(x, own)?);
                }
                self.combine(op, &parts)
            }
            Expr::Not(_) | Expr::If { .. } => None,
        }
    }

    /// The version set of the condition proxy for `set`: every solvable of
    /// its name, each standing for one solvable `set` holds.
    fn condition_proxy(&mut self, set: VersionSetId, label: String) -> VersionSetId {
        if let Some(proxy) = self.by_condition.get(&set) {
            return *proxy;
        }
        let name = self.name(NameKind::Cond(set.to_index(), label));
        let of = self.sets[set.to_index()].name;
        let meeting: Vec<SolvableId> = self.names[of.to_index()]
            .solvables
            .iter()
            .copied()
            .filter(|&m| {
                self.holds(set, m) && self.real(m).is_none_or(|r| !self.excluded.contains(&r))
            })
            .collect();
        for m in meeting {
            let q = self.add_solvable(name, SolvableKind::Cond(m));
            self.names[name.to_index()].solvables.push(q);
            let back = self.set(of, Pred::Exactly(m));
            self.solvables[q.to_index()]
                .deps
                .requirements
                .push(back.into());
            let forth = self.set(name, Pred::Exactly(q));
            self.pending.push((m, forth));
        }
        let proxy = self.set(name, Pred::Any);
        self.by_condition.insert(set, proxy);
        proxy
    }

    /// How many `and` groups condition `c` expands to.
    fn groups(&self, c: ConditionId) -> u64 {
        match self.conditions.get(c.to_index()) {
            Some(Condition::Binary(LogicalOperator::Or, a, b)) => {
                self.groups(*a).saturating_add(self.groups(*b))
            }
            Some(Condition::Binary(LogicalOperator::And, a, b)) => {
                self.groups(*a).saturating_mul(self.groups(*b))
            }
            _ => 1,
        }
    }

    /// `c`, and `inner` if there is one.
    fn and(&mut self, c: ConditionId, inner: Option<ConditionId>) -> ConditionId {
        match inner {
            None => c,
            Some(inner) => self.condition(Condition::Binary(LogicalOperator::And, c, inner)),
        }
    }

    /// `parts` joined by `op` as a balanced tree, so its depth grows with
    /// the logarithm of their number; none if there are none.
    fn combine(&mut self, op: LogicalOperator, parts: &[ConditionId]) -> Option<ConditionId> {
        let (first, rest) = parts.split_first()?;
        Some(self.join(op, *first, rest))
    }

    /// `first` and `rest` joined by `op`, halving `rest` each time.
    fn join(
        &mut self,
        op: LogicalOperator,
        first: ConditionId,
        rest: &[ConditionId],
    ) -> ConditionId {
        if rest.is_empty() {
            return first;
        }
        let (left, right) = rest.split_at(rest.len() / 2);
        let a = self.join(op, first, left);
        // `right` holds at least one, because `rest` does.
        let b = self.join(op, right[0], &right[1..]);
        self.condition(Condition::Binary(op, a, b))
    }

    /// Whether a condition holds for the solvables in `chosen`.
    pub(crate) fn condition_holds(&self, c: ConditionId, chosen: &BTreeSet<SolvableId>) -> bool {
        match self.conditions.get(c.to_index()) {
            Some(Condition::Requirement(set)) => chosen.iter().any(|s| {
                self.sets
                    .get(set.to_index())
                    .is_some_and(|vs| vs.name == self.solvables[s.to_index()].name)
                    && self.holds(*set, *s)
            }),
            Some(Condition::Binary(op, a, b)) => {
                let (a, b) = (
                    self.condition_holds(*a, chosen),
                    self.condition_holds(*b, chosen),
                );
                match op {
                    LogicalOperator::And => a && b,
                    LogicalOperator::Or => a || b,
                }
            }
            None => false,
        }
    }
}

impl Rank {
    fn last(text: String) -> Self {
        Self {
            not_preferred: true,
            not_installed: true,
            not_in_level: true,
            priority: 0,
            position: 0,
            text,
        }
    }
}

/// Whether lowering `e` (or its negation) adds constraints, or can't be
/// done, at its own level. Alternatives become branches, which carry
/// their own.
fn constrains(e: &Expr, positive: bool) -> bool {
    match (e, positive) {
        (Expr::Req(_), p) => !p,
        (Expr::Not(inner), p) => constrains(inner, !p),
        (Expr::And(es), true) | (Expr::Or(es), false) => es.iter().any(|x| constrains(x, positive)),
        (Expr::Or(_), true) | (Expr::And(_), false) => false,
        (Expr::If { .. }, true) => false,
        (Expr::If { then, cond }, false) => constrains(cond, true) || constrains(then, false),
    }
}

/// `not e`, without a double negation.
fn negate(e: &Expr) -> Expr {
    match e {
        Expr::Not(inner) => (**inner).clone(),
        other => Expr::Not(Box::new(other.clone())),
    }
}

/// The installed packages' manifests, by name.
fn installed(lock: Option<&Lock>) -> BTreeMap<PackageName, ordin_core::Digest> {
    lock.map(|l| {
        l.packages
            .iter()
            .map(|p| (p.name.clone(), p.manifest))
            .collect()
    })
    .unwrap_or_default()
}

#[cfg(test)]
mod tests;
