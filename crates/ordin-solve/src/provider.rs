// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! resolvo's view of the universe: its interner and dependency provider.

use std::any::Any;
use std::cmp::Ordering;
use std::fmt::Display;
use std::time::Instant;

use resolvo::{
    Candidates, Condition, ConditionId, DenseIndex, Dependencies, DependencyProvider,
    HintDependenciesAvailable, Interner, KnownDependencies, NameId, SolvableId, SolverCache,
    StringId, VersionSetId, VersionSetUnionId,
};

use crate::model::{NameKind, Pred, Universe};

/// Why the solver stopped early.
pub(crate) struct OutOfTime;

pub(crate) struct Provider<'c> {
    pub(crate) universe: Universe<'c>,
    /// When to give up, if ever.
    pub(crate) deadline: Option<Instant>,
}

impl Provider<'_> {
    /// The version a solvable stands for; branches have none.
    fn version_of(&self, s: SolvableId) -> Option<String> {
        let u = &self.universe;
        u.real(s)
            .and_then(|r| u.candidate(r))
            .map(|c| c.version.to_string())
    }

    fn constraint(c: Option<&(ordin_depexpr::Op, ordin_version::Version)>) -> String {
        c.map_or_else(|| "any version".to_owned(), |(op, v)| format!("{op} {v}"))
    }

    fn pred(&self, p: &Pred) -> String {
        match p {
            // A default facet's set is only ever part of a condition proxy,
            // which resolvo shows by its atom.
            Pred::Own(c) | Pred::Facet(c) | Pred::DefaultFacet(_, c) => {
                Self::constraint(c.as_ref())
            }
            Pred::Provides(atom, c) => match c {
                None => format!("providing {atom}"),
                Some((op, v)) => format!("providing {atom} {op} {v}"),
            },
            Pred::Exactly(s) => self.display_solvable(*s).to_string(),
            Pred::Any => String::new(),
            Pred::Not(inner) => format!("not {}", self.pred(inner)),
        }
    }

    /// The order to try a name's solvables in: the highest version, then
    /// the highest priority, then by identity. The installed one is
    /// `favored`, which resolvo tries before all of these.
    fn order(&self, a: SolvableId, b: SolvableId) -> Ordering {
        let u = &self.universe;
        let key = |s: SolvableId| u.real(s).and_then(|r| u.candidate(r));
        match (key(a), key(b)) {
            (Some(x), Some(y)) => y
                .version
                .cmp(&x.version)
                .then_with(|| y.priority.cmp(&x.priority))
                .then_with(|| x.manifest.to_string().cmp(&y.manifest.to_string())),
            _ => a.cmp(&b),
        }
    }
}

impl Interner for Provider<'_> {
    type NameId = NameId;
    type SolvableId = SolvableId;

    fn display_solvable(&self, solvable: SolvableId) -> impl Display + '_ {
        match self.version_of(solvable) {
            Some(v) => format!("{} {v}", self.display_solvable_name(solvable)),
            None => self.display_solvable_name(solvable).to_string(),
        }
    }

    fn display_merged_solvables(&self, solvables: &[SolvableId]) -> impl Display + '_ {
        let Some(first) = solvables.first() else {
            return String::new();
        };
        let mut versions: Vec<String> = solvables
            .iter()
            .filter_map(|&s| self.version_of(s))
            .collect();
        versions.sort();
        versions.dedup();
        let name = self.display_solvable_name(*first).to_string();
        if versions.is_empty() {
            name
        } else {
            format!("{name} {}", versions.join(" | "))
        }
    }

    fn display_name(&self, name: NameId) -> impl Display + '_ {
        match self.universe.names.get(name.to_index()).map(|n| &n.kind) {
            Some(NameKind::Package(p)) => p.to_string(),
            Some(NameKind::Facet(p, f)) => format!("{p}[{f}]"),
            Some(NameKind::Branch(_, text)) => format!("({text})"),
            Some(NameKind::Missing(text)) => text.clone(),
            Some(NameKind::Cond(_, text)) => format!("{text} (as a condition)"),
            None => String::new(),
        }
    }

    fn display_version_set(&self, version_set: VersionSetId) -> impl Display + '_ {
        self.universe
            .sets
            .get(version_set.to_index())
            .map(|s| self.pred(&s.pred))
            .unwrap_or_default()
    }

    fn display_string(&self, string_id: StringId) -> impl Display + '_ {
        self.universe
            .strings
            .get(string_id.to_index())
            .cloned()
            .unwrap_or_default()
    }

    fn version_set_name(&self, version_set: VersionSetId) -> NameId {
        self.universe
            .sets
            .get(version_set.to_index())
            .map_or(NameId::from_index(0), |s| s.name)
    }

    fn solvable_name(&self, solvable: SolvableId) -> NameId {
        self.universe
            .solvables
            .get(solvable.to_index())
            .map_or(NameId::from_index(0), |s| s.name)
    }

    fn version_sets_in_union(
        &self,
        version_set_union: VersionSetUnionId,
    ) -> impl Iterator<Item = VersionSetId> {
        self.universe
            .unions
            .get(version_set_union.to_index())
            .cloned()
            .unwrap_or_default()
            .into_iter()
    }

    fn resolve_condition(&self, condition: ConditionId) -> Condition {
        self.universe
            .conditions
            .get(condition.to_index())
            .cloned()
            .unwrap_or(Condition::Requirement(VersionSetId(0)))
    }
}

impl DependencyProvider for Provider<'_> {
    async fn filter_candidates(
        &self,
        candidates: &[SolvableId],
        version_set: VersionSetId,
        inverse: bool,
    ) -> Vec<SolvableId> {
        candidates
            .iter()
            .copied()
            .filter(|&s| self.universe.holds(version_set, s) != inverse)
            .collect()
    }

    async fn get_candidates(&self, name: NameId) -> Option<Candidates<SolvableId>> {
        let n = self.universe.names.get(name.to_index())?;
        let favored = n.solvables.iter().copied().find(|&s| {
            self.universe
                .candidate(s)
                .is_some_and(|c| self.universe.installed.get(&c.name) == Some(&c.manifest))
        });
        Some(Candidates {
            candidates: n.solvables.clone(),
            favored,
            locked: None,
            hint_dependencies_available: HintDependenciesAvailable::All,
            excluded: n.excluded.clone(),
            allow_multiple: false,
        })
    }

    async fn sort_candidates(&self, _solver: &SolverCache<Self>, solvables: &mut [SolvableId]) {
        solvables.sort_by(|&a, &b| self.order(a, b));
    }

    async fn get_dependencies(&self, solvable: SolvableId) -> Dependencies {
        let Some(s) = self.universe.solvables.get(solvable.to_index()) else {
            return Dependencies::Unknown(StringId(0));
        };
        if let Some(why) = self.universe.unknown.get(&solvable) {
            return Dependencies::Unknown(*why);
        }
        Dependencies::Known(KnownDependencies {
            requirements: s.deps.requirements.clone(),
            constrains: s.deps.constrains.clone(),
        })
    }

    fn should_cancel_with_value(&self) -> Option<Box<dyn Any>> {
        self.deadline
            .is_some_and(|d| Instant::now() >= d)
            .then(|| Box::new(OutOfTime) as Box<dyn Any>)
    }
}
