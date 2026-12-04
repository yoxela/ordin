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

use crate::model::Universe;

/// Why the solver stopped early.
pub(crate) struct OutOfTime;

pub(crate) struct Provider<'c> {
    pub(crate) universe: Universe<'c>,
    /// When to give up, if ever.
    pub(crate) deadline: Option<Instant>,
}

impl Provider<'_> {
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

    // resolvo's own explanation isn't used (the `explain` module writes
    // one), but its logs show solvables, names and sets these ways.
    fn display_solvable(&self, solvable: SolvableId) -> impl Display + '_ {
        self.universe.solvable_text(solvable)
    }

    fn display_merged_solvables(&self, solvables: &[SolvableId]) -> impl Display + '_ {
        solvables
            .iter()
            .map(|s| self.universe.solvable_text(*s))
            .collect::<Vec<_>>()
            .join(", ")
    }

    fn display_name(&self, name: NameId) -> impl Display + '_ {
        self.universe.name_text(name)
    }

    fn display_version_set(&self, version_set: VersionSetId) -> impl Display + '_ {
        self.universe.set_text(version_set)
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

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use ordin_core::{Arch, Digest};
    use resolvo::{DenseIndex, Interner, NameId, SolvableId, StringId, VersionSetId};

    use super::Provider;
    use crate::input::{Candidate, Request};
    use crate::model::{Conditions, SolvableKind, Universe};

    fn candidate(name: &str, version: &str, requires: &[&str]) -> Candidate {
        Candidate {
            name: name.parse().unwrap_or_else(|_| unreachable!()),
            version: version.parse().unwrap_or_else(|_| unreachable!()),
            arch: Arch::X86_64,
            manifest: Digest::blake3(format!("{name} {version}").as_bytes()),
            facets: BTreeMap::from([("runtime".parse().unwrap_or_else(|_| unreachable!()), true)]),
            provides: Vec::new(),
            requires: requires
                .iter()
                .map(|e| e.parse().unwrap_or_else(|_| unreachable!()))
                .collect(),
            conflicts: Vec::new(),
            recommends: Vec::new(),
            supplements: Vec::new(),
            priority: 0,
        }
    }

    #[test]
    fn resolvo_sees_the_names_explanations_use() {
        let cands = [
            candidate("aa", "1", &[]),
            candidate("aa", "2", &[]),
            candidate("cc", "1", &["dd if aa"]),
        ];
        let p = Provider {
            universe: Universe::new(
                &cands,
                &Request::new(Arch::X86_64, Vec::new()),
                &[],
                Conditions::Native,
            ),
            deadline: None,
        };
        let (one, two) = (SolvableId::from_index(0), SolvableId::from_index(1));
        assert_eq!(p.display_solvable(one).to_string(), "aa 1");
        assert_eq!(
            p.display_merged_solvables(&[one, two]).to_string(),
            "aa 1, aa 2"
        );
        assert_eq!(p.display_name(NameId::from_index(0)).to_string(), "aa");
        assert_eq!(
            p.display_version_set(VersionSetId::from_index(0))
                .to_string(),
            "aa"
        );
        assert_eq!(p.display_string(StringId::from_index(999)).to_string(), "");
        // Condition proxies have no version of their own: they keep their
        // order.
        let conds: Vec<SolvableId> = p
            .universe
            .solvables
            .iter()
            .enumerate()
            .filter(|(_, s)| matches!(s.kind, SolvableKind::Cond(_)))
            .map(|(i, _)| SolvableId::from_index(i))
            .collect();
        assert_eq!(conds.len(), 2);
        assert_eq!(p.order(conds[0], conds[1]), conds[0].cmp(&conds[1]));
        assert_eq!(p.order(conds[1], conds[0]), conds[1].cmp(&conds[0]));
    }
}
