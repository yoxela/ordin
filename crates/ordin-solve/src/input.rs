// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! What the solver is given, and how it fails.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use ordin_core::{Arch, Atom, Digest, Facet, PackageName};
use ordin_depexpr::Expr;
use ordin_manifest::{Listing, Manifest};
use ordin_plan::{Lock, Policy};
use ordin_version::Version;

/// One package that may be installed: what the solver needs from its
/// manifest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Candidate {
    /// Its name.
    pub name: PackageName,
    /// Its version.
    pub version: Version,
    /// What it runs on.
    pub arch: Arch,
    /// Its identity: the BLAKE3 digest of its manifest.
    pub manifest: Digest,
    /// Its facets, each with whether it is installed by default.
    pub facets: BTreeMap<Facet, bool>,
    /// What it provides besides its own name, each with a version or not.
    pub provides: Vec<(Atom, Option<Version>)>,
    /// What must hold when it is installed: `requires`, and the `apply`
    /// and `boot` requirements of `requires-at`, which hold for an install
    /// too.
    pub requires: Vec<Expr>,
    /// What must not hold when it is installed.
    pub conflicts: Vec<Expr>,
    /// What to install too, if it can be.
    pub recommends: Vec<Expr>,
    /// When to install it: if any of these holds for what is installed.
    pub supplements: Vec<Expr>,
    /// Its repository's priority: higher is preferred. Every package from
    /// one source has the same.
    pub priority: i64,
}

impl Candidate {
    /// The candidate a manifest describes, from a source of `priority`.
    #[must_use]
    pub fn from_manifest(manifest: &Manifest, digest: Digest, priority: i64) -> Self {
        Self::from_listing(manifest.listing(), digest, priority)
    }

    /// The candidate a repository's index lists as `listing`, whose
    /// manifest's digest is `digest`, from a source of `priority`.
    #[must_use]
    pub fn from_listing(listing: Listing, digest: Digest, priority: i64) -> Self {
        let mut requires = listing.requires;
        requires.extend(listing.requires_apply);
        requires.extend(listing.requires_boot);
        Self {
            name: listing.name,
            version: listing.version,
            arch: listing.arch,
            manifest: digest,
            facets: listing
                .facets
                .into_iter()
                .map(|(f, e)| (f, e.default))
                .collect(),
            provides: listing
                .provides
                .into_iter()
                .map(|p| (p.atom, p.version))
                .collect(),
            requires,
            conflicts: listing.conflicts,
            recommends: listing.recommends,
            supplements: listing.supplements,
            priority,
        }
    }
}

/// What to resolve.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Request {
    /// The machine: `x86_64` or `aarch64`. Only candidates for it, or
    /// `noarch`, can be installed.
    pub arch: Arch,
    /// What must hold.
    pub requires: Vec<Expr>,
    /// The packages installed now, preferred over others.
    pub installed: Option<Lock>,
    /// The preference policy beyond its fixed order.
    pub policy: Policy,
    /// The packages the level names, preferred after installed ones.
    pub level: BTreeSet<PackageName>,
    /// How long the solver may run before it gives up.
    pub budget: Duration,
    /// Whether to install what installed packages recommend, and the
    /// packages that supplement them.
    pub soft: bool,
}

impl Request {
    /// A request for `requires` on `arch`, with nothing installed, the
    /// default policy, [`DEFAULT_BUDGET`] and soft dependencies.
    #[must_use]
    pub fn new(arch: Arch, requires: Vec<Expr>) -> Self {
        Self {
            arch,
            requires,
            installed: None,
            policy: Policy::default(),
            level: BTreeSet::new(),
            budget: DEFAULT_BUDGET,
            soft: true,
        }
    }
}

/// How long the solver may run by default.
pub const DEFAULT_BUDGET: Duration = Duration::from_secs(60);

/// Why there is no lock.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// The request can't be met. The text is the solver's explanation.
    #[error("the request can't be met:\n{0}")]
    Unsolvable(String),
    /// The solver ran out of time.
    #[error("the solver gave up after {} seconds", .0.as_secs())]
    TimedOut(Duration),
    /// The request is for `noarch`, which no machine is.
    #[error("a request is for x86_64 or aarch64, not noarch")]
    Noarch,
    /// A lock solved somewhere else isn't a valid answer to the request
    /// ([`check`](crate::check)). The text is the first rule it breaks.
    #[error("the lock isn't an answer to the request: {0}")]
    Broken(String),
    /// The solver failed. This is a bug.
    #[error("the solver failed: {0}")]
    Internal(String),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_candidate_takes_what_the_solver_needs_from_its_manifest() {
        let text = include_str!("../../ordin-manifest/tests/data/everything.json");
        let manifest = Manifest::from_json(text).unwrap();
        let digest = Digest::blake3(b"nginx");
        let c = Candidate::from_manifest(&manifest, digest, 7);
        assert_eq!(c.name.as_str(), "nginx");
        assert_eq!(c.version.to_string(), "1:1.27.3-2");
        assert_eq!(c.arch, Arch::X86_64);
        assert_eq!(c.manifest, digest);
        assert_eq!(c.priority, 7);
        let texts = |es: &[Expr]| es.iter().map(ToString::to_string).collect::<Vec<_>>();
        // requires, then requires-at apply and boot.
        assert_eq!(
            texts(&c.requires),
            [
                "cap:zlib or zlib-ng-compat",
                "so:libc.so.6@GLIBC_2.38",
                "so:libssl.so.3",
                "systemd",
                "cap:network"
            ]
        );
        assert_eq!(texts(&c.conflicts), ["nginx-legacy < 1.20"]);
        assert!(c.provides.contains(&(
            "cap:reverse-proxy".parse().unwrap(),
            Some("1.27".parse().unwrap())
        )));
        assert!(
            c.provides
                .contains(&("cap:http-server".parse().unwrap(), None))
        );
        assert_eq!(c.facets.get(&"doc".parse().unwrap()), Some(&false));
        assert_eq!(c.facets.len(), manifest.facets.len());
        assert!(c.facets.values().any(|d| *d));
    }
}
