// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! Why a request can't be met, in Ordin's terms (ORD-211).
//!
//! resolvo describes a failure as a graph: from the request, through each
//! requirement, to the solvables that could meet it, and from those to
//! what stops them: a requirement nothing meets, a constraint, two
//! versions of one package, or an exclusion. This module writes that graph
//! as an indented chain, one step a line:
//!
//! ```text
//! the request requires libssl = 1.1
//!   libssl 1.1 matches
//! the request requires nginx
//!   nginx 1.26 requires libssl >= 3
//!     libssl 3.5 can't be installed with libssl 1.1: only one version of libssl can be installed
//! ```
//!
//! Requirements are shown as written, with their `if`. The model's own
//! machinery is folded away: a facet proxy is shown as the package with
//! its facet, a condition proxy not at all. Where nothing meets a
//! requirement, the versions that do exist are named. Each conflict is
//! told once, at whichever of its two sides comes later, so it reads as
//! the reason the chain stops there.
//!
//! The graph comes from the repository, which may be hostile, so the
//! chain is cut at [`MAX_DEPTH`] steps and [`MAX_LINES`] lines, and each
//! solvable is followed once.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};

use ordin_version::Version;
use petgraph::Direction;
use petgraph::graph::{EdgeIndex, NodeIndex};
use petgraph::visit::EdgeRef;
use resolvo::conflict::{ConflictCause, ConflictEdge, ConflictGraph, ConflictNode};
use resolvo::{
    Condition, ConditionId, ConditionalRequirement, DenseIndex, LogicalOperator, NameId,
    Requirement, SolvableId, VersionSetId, VersionSetUnionId,
};

use crate::model::{NameKind, Pred, SolvableKind, Universe};

/// The most lines an explanation has, counting the line saying how many
/// were left out.
pub(crate) const MAX_LINES: usize = 40;

/// How many steps from the request the chain is followed.
pub(crate) const MAX_DEPTH: usize = 12;

/// How many existing versions are named where none matches.
const MAX_NAMED: usize = 3;

/// A solvable as shown, and what follows from it.
struct Shown {
    node: NodeIndex,
    /// The graph nodes it stands for: itself, and the package a facet
    /// proxy stands for.
    members: Vec<NodeIndex>,
    /// Why it isn't followed, if it isn't.
    stop: Option<Stop>,
    needs: Vec<Need>,
}

/// Why a solvable isn't followed.
#[derive(Clone, Copy)]
enum Stop {
    /// It was shown before.
    Again,
    /// It is [`MAX_DEPTH`] steps from the request.
    Deep,
}

/// A requirement as shown: what could meet it, and what doesn't exist.
struct Need {
    union: VersionSetUnionId,
    candidates: Vec<Shown>,
    unmet: Vec<String>,
}

struct Writer<'a, 'c> {
    u: &'a Universe<'c>,
    graph: &'a ConflictGraph<SolvableId>,
    /// When each node was first shown.
    order: BTreeMap<NodeIndex, usize>,
    seen: BTreeSet<NodeIndex>,
    /// The conflicts to tell at each node, by edge.
    told: BTreeMap<NodeIndex, Vec<EdgeIndex>>,
    lines: Vec<String>,
}

/// Explains the conflict `graph` of a request on `u`.
pub(crate) fn explain(u: &Universe<'_>, graph: &ConflictGraph<SolvableId>) -> String {
    let mut w = Writer {
        u,
        graph,
        order: BTreeMap::new(),
        seen: BTreeSet::new(),
        told: BTreeMap::new(),
        lines: Vec::new(),
    };
    let root = w.build(graph.root_node, 0);
    let leftover = w.assign();
    for need in &root.needs {
        w.need("the request", need, 0);
    }
    // What the request rules out that isn't shown otherwise, then any
    // conflict between solvables never shown.
    let at_root = w.told.remove(&graph.root_node).unwrap_or_default();
    for edge in at_root {
        let line = w.conflict(edge, graph.root_node);
        w.line(0, line);
    }
    for edge in leftover {
        let (a, _) = w.ends(edge);
        let line = w.conflict(edge, a);
        w.line(0, line);
    }
    let mut lines = w.lines;
    if lines.len() > MAX_LINES {
        let more = lines.len() - (MAX_LINES - 1);
        lines.truncate(MAX_LINES - 1);
        lines.push(format!("and {more} more lines"));
    }
    lines.join("\n")
}

impl Writer<'_, '_> {
    /// The solvable at `node`, followed through its requirements.
    fn build(&mut self, node: NodeIndex, depth: usize) -> Shown {
        let members = self.members(node);
        let again = !self.seen.insert(node);
        for m in &members {
            let next = self.order.len();
            self.order.entry(*m).or_insert(next);
        }
        let stop = if again {
            Some(Stop::Again)
        } else if depth >= MAX_DEPTH {
            Some(Stop::Deep)
        } else {
            None
        };
        let mut needs = Vec::new();
        if stop.is_none() {
            for (union, targets) in self.requirements(&members) {
                let unresolved = targets.iter().any(|t| self.is_unresolved(*t));
                let mut solvables: Vec<NodeIndex> = targets
                    .into_iter()
                    .filter(|t| !self.is_unresolved(*t))
                    .collect();
                solvables.sort_by_key(|t| self.sort_key(*t));
                solvables.dedup();
                let candidates = solvables
                    .into_iter()
                    .map(|t| self.build(t, depth + 1))
                    .collect();
                let unmet = self.unmet(union, unresolved);
                needs.push(Need {
                    union,
                    candidates,
                    unmet,
                });
            }
        }
        Shown {
            node,
            members,
            stop,
            needs,
        }
    }

    /// `node`, and the package it stands for if it is a facet proxy.
    fn members(&self, node: NodeIndex) -> Vec<NodeIndex> {
        let mut out = vec![node];
        if !matches!(self.kind(node), Some(SolvableKind::Facet(..))) {
            return out;
        }
        for e in self.graph.graph.edges_directed(node, Direction::Outgoing) {
            if matches!(
                e.weight(),
                ConflictEdge::Requires(ConditionalRequirement {
                    requirement: Requirement::Single(_),
                    ..
                })
            ) {
                out.push(e.target());
            }
        }
        out
    }

    /// The requirements of `members` in the graph, in the order they were
    /// written, each with the nodes it leads to. The model's own links (a
    /// proxy to its package, a package to its condition proxy) are left
    /// out: they are single version sets, and every requirement written is
    /// a union.
    fn requirements(&self, members: &[NodeIndex]) -> Vec<(VersionSetUnionId, Vec<NodeIndex>)> {
        let mut by_union: BTreeMap<usize, (VersionSetUnionId, Vec<NodeIndex>)> = BTreeMap::new();
        for m in members {
            for e in self.graph.graph.edges_directed(*m, Direction::Outgoing) {
                if let ConflictEdge::Requires(ConditionalRequirement {
                    requirement: Requirement::Union(id),
                    ..
                }) = e.weight()
                {
                    by_union
                        .entry(id.to_index())
                        .or_insert_with(|| (*id, Vec::new()))
                        .1
                        .push(e.target());
                }
            }
        }
        by_union.into_values().collect()
    }

    fn is_unresolved(&self, node: NodeIndex) -> bool {
        matches!(self.graph.graph[node], ConflictNode::UnresolvedDependency)
    }

    fn solvable(&self, node: NodeIndex) -> Option<SolvableId> {
        match self.graph.graph[node] {
            ConflictNode::Solvable(s) => Some(s),
            _ => None,
        }
    }

    fn kind(&self, node: NodeIndex) -> Option<&SolvableKind> {
        self.solvable(node)
            .and_then(|s| self.u.solvables.get(s.to_index()))
            .map(|s| &s.kind)
    }

    /// Candidates sort by name, then the highest version first.
    fn sort_key(&self, node: NodeIndex) -> (String, Reverse<Option<Version>>, NodeIndex) {
        let s = self.solvable(node);
        let version = s
            .and_then(|s| self.u.real(s))
            .and_then(|r| self.u.candidate(r))
            .map(|c| c.version.clone());
        let name = s.map(|s| self.u.package_text(s)).unwrap_or_default();
        (name, Reverse(version), node)
    }

    /// The alternatives of the requirement `id` that nothing meets, each as a
    /// line: all of them if `unresolved`, else those with no solvable.
    fn unmet(&self, id: VersionSetUnionId, unresolved: bool) -> Vec<String> {
        let sets = self
            .u
            .unions
            .get(id.to_index())
            .cloned()
            .unwrap_or_default();
        sets.into_iter()
            .filter(|set| unresolved || !self.has_solvable(*set))
            .map(|set| self.nothing_meets(set))
            .collect()
    }

    fn has_solvable(&self, set: VersionSetId) -> bool {
        self.u.sets.get(set.to_index()).is_some_and(|vs| {
            self.u
                .names
                .get(vs.name.to_index())
                .is_some_and(|n| n.solvables.iter().any(|s| self.u.holds(set, *s)))
        })
    }

    /// Why nothing meets `set`, naming what does exist.
    fn nothing_meets(&self, set: VersionSetId) -> String {
        let text = self.u.set_text(set);
        let existing = self.existing(set);
        if existing.is_empty() {
            return format!("nothing provides {text}");
        }
        let shown: Vec<&str> = existing
            .iter()
            .take(MAX_NAMED)
            .map(String::as_str)
            .collect();
        let list = match (existing.len(), shown.as_slice()) {
            (1, [one]) => format!("there is only {one}"),
            (n, [rest @ .., last]) if n <= MAX_NAMED => {
                format!("there are only {} and {last}", rest.join(", "))
            }
            (n, _) => format!(
                "there are only {} and {} more",
                shown.join(", "),
                n - shown.len()
            ),
        };
        format!("nothing matches {text}: {list}")
    }

    /// The versions of the package or provider `set` is about, highest
    /// first, with the machine of those built for another.
    fn existing(&self, set: VersionSetId) -> Vec<String> {
        let name = self
            .u
            .sets
            .get(set.to_index())
            .and_then(|vs| self.u.names.get(vs.name.to_index()));
        let package = match name.map(|n| &n.kind) {
            Some(NameKind::Package(p) | NameKind::Facet(p, _)) => p,
            _ => return Vec::new(),
        };
        let Some(n) = self
            .u
            .names
            .iter()
            .find(|n| n.kind == NameKind::Package(package.clone()))
        else {
            return Vec::new();
        };
        let mut found: Vec<_> = n
            .solvables
            .iter()
            .filter_map(|s| self.u.candidate(*s).map(|c| (s, c)))
            .collect();
        found.sort_by(|a, b| b.1.version.cmp(&a.1.version));
        found
            .into_iter()
            .map(|(s, c)| {
                if self.u.excluded.contains(s) {
                    format!("{} {} (for {})", c.name, c.version, c.arch)
                } else {
                    format!("{} {}", c.name, c.version)
                }
            })
            .collect()
    }

    /// Decides where each conflict is told: at the side shown later, or
    /// the one side shown. Returns those whose sides were never shown.
    fn assign(&mut self) -> Vec<EdgeIndex> {
        let mut leftover = Vec::new();
        let edges: Vec<EdgeIndex> = self.graph.graph.edge_indices().collect();
        for edge in edges {
            if !matches!(self.graph.graph[edge], ConflictEdge::Conflict(_)) {
                continue;
            }
            let (a, b) = self.ends(edge);
            let at = [a, b]
                .into_iter()
                .filter_map(|n| self.order.get(&n).map(|i| (*i, n)))
                .max()
                .map(|(_, n)| n);
            match at {
                Some(node) => self.told.entry(node).or_default().push(edge),
                None => leftover.push(edge),
            }
        }
        leftover
    }

    fn ends(&self, edge: EdgeIndex) -> (NodeIndex, NodeIndex) {
        self.graph
            .graph
            .edge_endpoints(edge)
            .unwrap_or((self.graph.root_node, self.graph.root_node))
    }

    /// Writes a requirement of `by`, and what follows from it.
    fn need(&mut self, by: &str, need: &Need, depth: usize) {
        let text = self.u.requirement_text(Requirement::Union(need.union));
        self.line(depth, format!("{by} requires {text}"));
        for candidate in &need.candidates {
            self.shown(candidate, depth + 1);
        }
        for unmet in &need.unmet {
            self.line(depth + 1, unmet.clone());
        }
    }

    /// Writes a solvable: its conflicts, then its requirements.
    fn shown(&mut self, s: &Shown, depth: usize) {
        let name = self.show(s.node);
        match s.stop {
            Some(Stop::Again) => {
                self.line(depth, format!("{name}, as above"));
                return;
            }
            Some(Stop::Deep) => {
                self.line(depth, format!("{name}, and so on"));
                return;
            }
            None => {}
        }
        let edges: Vec<EdgeIndex> = s
            .members
            .iter()
            .flat_map(|m| self.told.remove(m).unwrap_or_default())
            .collect();
        if edges.is_empty() && s.needs.is_empty() {
            self.line(depth, format!("{name} matches"));
            return;
        }
        for edge in edges {
            let line = self.conflict(edge, s.node);
            self.line(depth, line);
        }
        for need in &s.needs {
            self.need(&name, need, depth);
        }
    }

    fn line(&mut self, depth: usize, text: String) {
        self.lines.push(format!("{}{text}", "  ".repeat(depth)));
    }

    /// A node as shown.
    fn show(&self, node: NodeIndex) -> String {
        match self.graph.graph[node] {
            ConflictNode::Root => "the request".to_owned(),
            ConflictNode::Solvable(s) => self.u.solvable_text(s),
            ConflictNode::UnresolvedDependency => "nothing".to_owned(),
            ConflictNode::Excluded(why) => self
                .u
                .strings
                .get(why.to_index())
                .cloned()
                .unwrap_or_default(),
        }
    }

    /// A conflict, told at `at`, one of its sides.
    fn conflict(&self, edge: EdgeIndex, at: NodeIndex) -> String {
        let (a, b) = self.ends(edge);
        let ConflictEdge::Conflict(cause) = self.graph.graph[edge] else {
            return String::new();
        };
        let (here, there) = if at == b { (b, a) } else { (a, b) };
        let (this, other) = (self.show(here), self.show(there));
        match cause {
            // The reason names the package already.
            ConflictCause::Excluded => self.show(b),
            ConflictCause::ForbidMultipleInstances => {
                let package = self
                    .solvable(here)
                    .map(|s| self.u.package_text(s))
                    .unwrap_or_default();
                format!(
                    "{this} can't be installed with {other}: only one version of {package} can be installed"
                )
            }
            ConflictCause::Constrains(set) => {
                let what = self.u.set_text(set);
                match (here == a, self.graph.graph[a]) {
                    (true, ConflictNode::Root) => {
                        format!("the request rules out {what}, which rules out {other}")
                    }
                    (true, _) => format!("{this} conflicts with {what}, which rules out {other}"),
                    (false, ConflictNode::Root) => {
                        format!("{this} is ruled out: the request rules out {what}")
                    }
                    (false, _) => format!("{this} is ruled out: {other} conflicts with {what}"),
                }
            }
            // From the request to what the lock rules out.
            ConflictCause::Locked(by) => format!(
                "{} is ruled out: {} is locked",
                self.show(b),
                self.u.solvable_text(by)
            ),
        }
    }
}

impl Universe<'_> {
    /// A solvable as shown: a package and its version, with a facet if it
    /// is a facet proxy; a branch by its alternative; a condition proxy as
    /// the solvable it stands for.
    pub(crate) fn solvable_text(&self, s: SolvableId) -> String {
        match self.solvables.get(s.to_index()).map(|x| &x.kind) {
            Some(SolvableKind::Real(_)) => self
                .candidate(s)
                .map(|c| format!("{} {}", c.name, c.version))
                .unwrap_or_default(),
            Some(SolvableKind::Facet(of, facet)) => self
                .candidate(*of)
                .map(|c| format!("{}[{facet}] {}", c.name, c.version))
                .unwrap_or_default(),
            Some(SolvableKind::Branch(e)) => format!("the alternative {e}"),
            Some(SolvableKind::Cond(of)) => self.solvable_text(*of),
            None => String::new(),
        }
    }

    /// The package a solvable belongs to, as shown.
    pub(crate) fn package_text(&self, s: SolvableId) -> String {
        match self.solvables.get(s.to_index()).map(|x| &x.kind) {
            Some(SolvableKind::Cond(of)) => self.package_text(*of),
            Some(_) => self
                .solvables
                .get(s.to_index())
                .map(|x| self.name_text(x.name))
                .unwrap_or_default(),
            None => String::new(),
        }
    }

    /// A name as shown.
    pub(crate) fn name_text(&self, name: NameId) -> String {
        match self.names.get(name.to_index()).map(|n| &n.kind) {
            Some(NameKind::Package(p)) => p.to_string(),
            Some(NameKind::Facet(p, f)) => format!("{p}[{f}]"),
            Some(NameKind::Branch(_, text) | NameKind::Missing(text) | NameKind::Cond(_, text)) => {
                text.clone()
            }
            None => String::new(),
        }
    }

    /// A version set as written: the atom and its constraint. A
    /// constraint's set is shown as what it rules out.
    pub(crate) fn set_text(&self, set: VersionSetId) -> String {
        let Some(vs) = self.sets.get(set.to_index()) else {
            return String::new();
        };
        let pred = match &vs.pred {
            Pred::Not(inner) => inner.as_ref(),
            other => other,
        };
        let constraint = |c: &Option<(ordin_depexpr::Op, Version)>| {
            c.as_ref()
                .map_or_else(String::new, |(op, v)| format!(" {op} {v}"))
        };
        let name = self.name_text(vs.name);
        match pred {
            Pred::Own(c) | Pred::Facet(c) => format!("{name}{}", constraint(c)),
            Pred::Provides(atom, c) => format!("{atom}{}", constraint(c)),
            Pred::DefaultFacet(f, c) => format!("{name}[{f}]{}", constraint(c)),
            Pred::Exactly(s) => self.solvable_text(*s),
            Pred::Any | Pred::Not(_) => name,
        }
    }

    /// A requirement as written, with its condition.
    pub(crate) fn requirement_text(&self, r: Requirement) -> String {
        match r {
            Requirement::Union(id) => match self.records.get(id.to_index()) {
                Some(record) => match record.condition {
                    Some(c) => format!("{} if {}", record.requires, self.condition_text(c, None)),
                    None => record.requires.to_string(),
                },
                None => String::new(),
            },
            Requirement::Single(set) => self.set_text(set),
        }
    }

    /// A condition as written, bracketed inside another operator.
    fn condition_text(&self, c: ConditionId, outer: Option<LogicalOperator>) -> String {
        match self.conditions.get(c.to_index()) {
            Some(Condition::Requirement(set)) => self
                .sets
                .get(set.to_index())
                .map(|vs| self.name_text(vs.name))
                .unwrap_or_default(),
            Some(Condition::Binary(op, a, b)) => {
                let word = match op {
                    LogicalOperator::And => "and",
                    LogicalOperator::Or => "or",
                };
                let text = format!(
                    "{} {word} {}",
                    self.condition_text(*a, Some(*op)),
                    self.condition_text(*b, Some(*op))
                );
                if outer.is_some_and(|o| o != *op) {
                    format!("({text})")
                } else {
                    text
                }
            }
            None => String::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use ordin_core::{Arch, Digest};
    use petgraph::graph::DiGraph;
    use resolvo::conflict::{ConflictCause, ConflictEdge, ConflictGraph, ConflictNode};

    use super::*;
    use crate::input::{Candidate, Request};
    use crate::model::Conditions;

    fn candidate(name: &str, version: &str, requires: &[&str], conflicts: &[&str]) -> Candidate {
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
            conflicts: conflicts
                .iter()
                .map(|e| e.parse().unwrap_or_else(|_| unreachable!()))
                .collect(),
            recommends: Vec::new(),
            supplements: Vec::new(),
            priority: 0,
        }
    }

    fn request(requires: &[&str]) -> Request {
        Request::new(
            Arch::X86_64,
            requires
                .iter()
                .map(|e| e.parse().unwrap_or_else(|_| unreachable!()))
                .collect(),
        )
    }

    #[test]
    fn every_requirement_written_is_the_union_of_its_record() {
        let cands = [
            candidate(
                "aa",
                "1",
                &["bb or (cc and dd)", "ee if bb", "ff[doc]"],
                &["gg"],
            ),
            candidate("bb", "1", &["not (aa and cc)", "cc if (dd or ee)"], &[]),
        ];
        let u = Universe::new(
            &cands,
            &request(&["aa", "bb or cc", "not dd"]),
            &[],
            Conditions::Native,
        );
        assert_eq!(u.records.len(), u.unions.len());
        for (record, union) in u.records.iter().zip(&u.unions) {
            let sets: Vec<VersionSetId> = record.sets.iter().map(|(s, _)| *s).collect();
            assert_eq!(&sets, union);
        }
    }

    /// A graph with only the root and the candidates' solvables.
    fn graph() -> ConflictGraph<SolvableId> {
        let mut graph = DiGraph::new();
        let root_node = graph.add_node(ConflictNode::Root);
        ConflictGraph {
            graph,
            root_node,
            unresolved_node: None,
        }
    }

    #[test]
    fn a_conflict_between_solvables_never_shown_is_still_told() {
        let cands = [
            candidate("aa", "1", &[], &[]),
            candidate("aa", "2", &[], &[]),
        ];
        let u = Universe::new(&cands, &request(&[]), &[], Conditions::Native);
        let mut g = graph();
        let one = g
            .graph
            .add_node(ConflictNode::Solvable(SolvableId::from_index(0)));
        let two = g
            .graph
            .add_node(ConflictNode::Solvable(SolvableId::from_index(1)));
        g.graph.add_edge(
            one,
            two,
            ConflictEdge::Conflict(ConflictCause::ForbidMultipleInstances),
        );
        assert_eq!(
            explain(&u, &g),
            "aa 1 can't be installed with aa 2: only one version of aa can be installed"
        );
    }

    #[test]
    fn a_conflict_from_a_solvable_never_shown_is_told_at_the_other() {
        let cands = [
            candidate("aa", "1", &[], &[]),
            candidate("aa", "2", &[], &[]),
        ];
        let u = Universe::new(&cands, &request(&["aa = 1"]), &[], Conditions::Native);
        let requirement = u.root.requirements[0];
        let mut g = graph();
        let one = g
            .graph
            .add_node(ConflictNode::Solvable(SolvableId::from_index(0)));
        let two = g
            .graph
            .add_node(ConflictNode::Solvable(SolvableId::from_index(1)));
        g.graph
            .add_edge(g.root_node, one, ConflictEdge::Requires(requirement));
        g.graph.add_edge(
            two,
            one,
            ConflictEdge::Conflict(ConflictCause::ForbidMultipleInstances),
        );
        assert_eq!(
            explain(&u, &g),
            "the request requires aa = 1\n  \
             aa 1 can't be installed with aa 2: only one version of aa can be installed"
        );
    }

    #[test]
    fn nodes_and_edges_never_told_have_plain_texts() {
        let cands = [candidate("aa", "1", &[], &[])];
        let u = Universe::new(&cands, &request(&["aa"]), &[], Conditions::Native);
        let requirement = u.root.requirements[0];
        let mut g = graph();
        let nothing = g.graph.add_node(ConflictNode::UnresolvedDependency);
        let edge = g
            .graph
            .add_edge(g.root_node, nothing, ConflictEdge::Requires(requirement));
        let w = Writer {
            u: &u,
            graph: &g,
            order: BTreeMap::new(),
            seen: BTreeSet::new(),
            told: BTreeMap::new(),
            lines: Vec::new(),
        };
        assert_eq!(w.show(nothing), "nothing");
        assert_eq!(w.conflict(edge, g.root_node), "");
    }

    #[test]
    fn every_kind_of_solvable_name_and_set_is_named() {
        let cands = [
            candidate("aa", "1", &[], &[]),
            {
                let mut tool = candidate("tool", "2", &[], &[]);
                tool.facets
                    .insert("doc".parse().unwrap_or_else(|_| unreachable!()), true);
                tool
            },
            candidate("zz", "1", &["dd if tool[doc]", "ee if aa"], &[]),
        ];
        let u = Universe::new(&cands, &request(&["tool[doc]"]), &[], Conditions::Native);
        let kind_of = |f: fn(&SolvableKind) -> bool| {
            u.solvables
                .iter()
                .position(|s| f(&s.kind))
                .map(SolvableId::from_index)
                .unwrap_or_else(|| unreachable!())
        };
        let facet = kind_of(|k| matches!(k, SolvableKind::Facet(..)));
        assert_eq!(u.solvable_text(facet), "tool[doc] 2");
        assert_eq!(u.package_text(facet), "tool[doc]");
        let cond = kind_of(|k| matches!(k, SolvableKind::Cond(of) if of.to_index() == 0));
        assert_eq!(u.solvable_text(cond), "aa 1");
        assert_eq!(u.package_text(cond), "aa");
        let set_of = |f: fn(&Pred) -> bool| {
            u.sets
                .iter()
                .position(|s| f(&s.pred))
                .map(VersionSetId::from_index)
                .unwrap_or_else(|| unreachable!())
        };
        let default = set_of(|p| matches!(p, Pred::DefaultFacet(..)));
        assert_eq!(u.set_text(default), "tool[doc]");
        let exactly = set_of(|p| matches!(p, Pred::Exactly(_)));
        assert_eq!(u.set_text(exactly), "tool 2");
        assert_eq!(u.requirement_text(Requirement::Single(exactly)), "tool 2");
        // Unknown ids are named by nothing.
        assert_eq!(u.solvable_text(SolvableId::from_index(999)), "");
        assert_eq!(u.package_text(SolvableId::from_index(999)), "");
        assert_eq!(u.name_text(NameId::from_index(999)), "");
        assert_eq!(u.set_text(VersionSetId::from_index(999)), "");
        assert_eq!(
            u.requirement_text(Requirement::Union(VersionSetUnionId::from_index(999))),
            ""
        );
        assert_eq!(u.condition_text(ConditionId::from_index(999), None), "");
    }

    #[test]
    fn an_explanation_of_max_lines_is_whole() {
        let cands = [
            candidate("aa", "1", &[], &[]),
            candidate("aa", "2", &[], &[]),
        ];
        let u = Universe::new(&cands, &request(&[]), &[], Conditions::Native);
        let mut g = graph();
        let one = g
            .graph
            .add_node(ConflictNode::Solvable(SolvableId::from_index(0)));
        let two = g
            .graph
            .add_node(ConflictNode::Solvable(SolvableId::from_index(1)));
        let line = "aa 1 can't be installed with aa 2: only one version of aa can be installed";
        for _ in 0..MAX_LINES {
            g.graph.add_edge(
                one,
                two,
                ConflictEdge::Conflict(ConflictCause::ForbidMultipleInstances),
            );
        }
        assert_eq!(explain(&u, &g), vec![line; MAX_LINES].join("\n"));
        g.graph.add_edge(
            one,
            two,
            ConflictEdge::Conflict(ConflictCause::ForbidMultipleInstances),
        );
        let mut cut = vec![line; MAX_LINES - 1];
        cut.push("and 2 more lines");
        assert_eq!(explain(&u, &g), cut.join("\n"));
    }

    #[test]
    fn what_the_request_rules_out_is_told_at_the_request() {
        let cands = [candidate("aa", "1", &[], &[])];
        let u = Universe::new(&cands, &request(&["not aa"]), &[], Conditions::Native);
        let set = u.root.constrains[0];
        let mut g = graph();
        let aa = g
            .graph
            .add_node(ConflictNode::Solvable(SolvableId::from_index(0)));
        g.graph.add_edge(
            g.root_node,
            aa,
            ConflictEdge::Conflict(ConflictCause::Constrains(set)),
        );
        g.graph.add_edge(
            g.root_node,
            aa,
            ConflictEdge::Conflict(ConflictCause::Locked(SolvableId::from_index(0))),
        );
        assert_eq!(
            explain(&u, &g),
            "the request rules out aa, which rules out aa 1\n\
             aa 1 is ruled out: aa 1 is locked"
        );
    }
}
