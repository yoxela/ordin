// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! Laws of the lock and the plan: any valid one encodes to bytes that read
//! back as the same one with the same identity, and no bytes make either
//! reader panic. A diff lists exactly the packages that differ.

use std::collections::{BTreeMap, BTreeSet};

use ordin_core::{Algorithm, Arch, Digest, Facet};
use ordin_depexpr::Expr;
use ordin_plan::{
    Bound, Choice, Chosen, Lock, Package, Plan, Policy, Reason, Request, RoleVersions, Scope, Side,
    Snapshot, Soft, SoftKind, SoftResult, Start, diff,
};
use proptest::prelude::*;

/// Package names, each starting with `p`, so none is a keyword of the
/// dependency language (`and`, `or`, `not`, `if`).
fn names() -> impl Strategy<Value = BTreeSet<String>> {
    proptest::collection::btree_set("p[a-z0-9]{1,8}", 0..8)
}

fn version() -> impl Strategy<Value = String> {
    "[1-9][0-9]{0,2}(\\.[1-9][0-9]{0,2}){0,2}(-[1-9])?"
}

fn lock() -> impl Strategy<Value = Lock> {
    (
        prop_oneof![Just(Arch::X86_64), Just(Arch::Aarch64)],
        names(),
        proptest::collection::vec(
            (
                version(),
                any::<bool>(),
                proptest::collection::btree_set("[a-z]{1,6}", 0..3),
            ),
            8,
        ),
        proptest::collection::vec(
            (
                any::<prop::sample::Index>(),
                any::<bool>(),
                0..Reason::ALL.len(),
            ),
            0..6,
        ),
        proptest::collection::btree_set("r[a-z0-9]{1,6}", 0..4),
        proptest::collection::vec(
            (
                any::<prop::sample::Index>(),
                any::<bool>(),
                0..SoftResult::ALL.len(),
                0..4u8,
            ),
            0..6,
        ),
    )
        .prop_map(|(arch, names, details, choices, request, soft)| {
            let packages: Vec<Package> = names
                .iter()
                .zip(&details)
                .map(|(n, (v, noarch, facets))| Package {
                    name: n.parse().unwrap_or_else(|_| unreachable!()),
                    version: v.parse().unwrap_or_else(|_| unreachable!()),
                    arch: if *noarch { Arch::Noarch } else { arch },
                    manifest: Digest::blake3(n.as_bytes()),
                    facets: facets
                        .iter()
                        .map(|f| f.parse::<Facet>().unwrap_or_else(|_| unreachable!()))
                        .collect(),
                })
                .collect();
            let mut keyed = BTreeMap::new();
            if !packages.is_empty() {
                for (index, from_request, reason) in choices {
                    let p = &packages[index.index(packages.len())];
                    let by = (!from_request).then(|| p.name.clone());
                    let requires: Expr = format!("cap:x{reason} or {}", p.name)
                        .parse()
                        .unwrap_or_else(|_| unreachable!());
                    keyed.insert(
                        (by.clone(), requires.to_string()),
                        Choice {
                            by,
                            requires,
                            chose: Chosen::Package(p.name.clone()),
                            reason: Reason::ALL[reason],
                        },
                    );
                }
            }
            let prefer = packages
                .first()
                .map(|p| {
                    (
                        "cap:mta".parse().unwrap_or_else(|_| unreachable!()),
                        p.name.clone(),
                    )
                })
                .into_iter()
                .collect();
            Lock {
                arch,
                request: request
                    .iter()
                    .map(|r| r.parse().unwrap_or_else(|_| unreachable!()))
                    .collect(),
                snapshot: (packages.len() % 2 == 1).then(|| Snapshot {
                    name: "20261206T164012Z".to_owned(),
                    index: Digest::new(Algorithm::Sha256, [packages.len() as u8; 32]),
                }),
                policy: Policy { prefer },
                soft: soft_entries(&packages, &soft),
                packages,
                choices: keyed.into_values().collect(),
            }
        })
}

/// Soft entries for installed packages: recommends with any result, and
/// supplements that were installed. One per package, kind and expression,
/// sorted.
fn soft_entries(
    packages: &[Package],
    drawn: &[(prop::sample::Index, bool, usize, u8)],
) -> Vec<Soft> {
    let mut keyed = BTreeMap::new();
    if packages.is_empty() {
        return Vec::new();
    }
    for (index, supplements, result, n) in drawn {
        let p = &packages[index.index(packages.len())];
        let (kind, result) = if *supplements {
            (SoftKind::Supplements, SoftResult::Installed)
        } else {
            (SoftKind::Recommends, SoftResult::ALL[*result])
        };
        let requires: Expr = format!("cap:s{n}")
            .parse()
            .unwrap_or_else(|_| unreachable!());
        keyed.insert(
            (p.name.clone(), kind, requires.to_string()),
            Soft {
                by: p.name.clone(),
                kind,
                requires,
                result,
            },
        );
    }
    keyed.into_values().collect()
}

proptest! {
    #[test]
    fn a_lock_round_trips(lock in lock()) {
        let bytes = lock.to_canonical_bytes().unwrap();
        let (read, digest) = Lock::from_bytes(&bytes).unwrap();
        prop_assert_eq!(&read, &lock);
        prop_assert_eq!(digest, lock.digest().unwrap());
        prop_assert_eq!(read.to_canonical_bytes().unwrap(), bytes);
    }

    #[test]
    fn no_bytes_make_the_reader_panic(bytes in proptest::collection::vec(any::<u8>(), 0..256)) {
        let _ = Lock::from_bytes(&bytes);
    }

    #[test]
    fn a_changed_byte_is_refused_or_changes_the_identity(lock in lock(), at in any::<prop::sample::Index>(), byte in any::<u8>()) {
        let mut bytes = lock.to_canonical_bytes().unwrap();
        let i = at.index(bytes.len());
        prop_assume!(bytes[i] != byte);
        bytes[i] = byte;
        if let Ok((_, digest)) = Lock::from_bytes(&bytes) {
            prop_assert_ne!(digest, lock.digest().unwrap());
        }
    }
}

/// A plan from `old` to `new`, whose lock comes from the repository's
/// snapshot.
fn plan() -> impl Strategy<Value = Plan> {
    (
        lock(),
        lock(),
        1..=ordin_core::json::MAX_INT,
        1u64..1000,
        any::<bool>(),
    )
        .prop_map(|(old, mut new, expires, version, updates)| {
            let snapshot = Snapshot {
                name: "20261206T164012Z".to_owned(),
                index: Digest::new(Algorithm::Sha256, [7; 32]),
            };
            new.snapshot = Some(snapshot.clone());
            let bound = |url: &str| Bound {
                url: url.to_owned(),
                versions: RoleVersions {
                    root: 1,
                    targets: version,
                    snapshot: version + 1,
                    timestamp: version + 2,
                },
                snapshot: snapshot.clone(),
            };
            // One to three signatures for each package of the lock.
            let signatures: BTreeMap<Digest, BTreeSet<Digest>> = new
                .packages
                .iter()
                .map(|p| {
                    let digests = (0..=version % 3)
                        .map(|i| Digest::blake3(format!("{} {i}", p.manifest).as_bytes()))
                        .collect();
                    (p.manifest, digests)
                })
                .collect();
            Plan {
                request: Request::Update(new.packages.iter().map(|p| p.name.clone()).collect()),
                scope: Scope::System,
                from: Start {
                    generation: version,
                    digest: Digest::blake3(b"record"),
                    lock: old.digest().unwrap_or_else(|_| unreachable!()),
                },
                changes: diff(&old, &new),
                lock: new,
                repository: bound("https://repo.example.org/"),
                updates: updates.then(|| bound("oci://registry.example.org/updates")),
                signatures,
                expires,
            }
        })
}

proptest! {
    #[test]
    fn a_plan_round_trips(plan in plan()) {
        let bytes = plan.to_canonical_bytes().unwrap();
        let (read, digest) = Plan::from_bytes(&bytes).unwrap();
        prop_assert_eq!(&read, &plan);
        prop_assert_eq!(digest, plan.digest().unwrap());
        prop_assert_eq!(read.to_canonical_bytes().unwrap(), bytes);
    }

    #[test]
    fn no_bytes_make_the_plan_reader_panic(bytes in proptest::collection::vec(any::<u8>(), 0..256)) {
        let _ = Plan::from_bytes(&bytes);
    }

    #[test]
    fn a_changed_byte_is_refused_or_changes_a_plan(plan in plan(), at in any::<prop::sample::Index>(), byte in any::<u8>()) {
        let mut bytes = plan.to_canonical_bytes().unwrap();
        let i = at.index(bytes.len());
        prop_assume!(bytes[i] != byte);
        bytes[i] = byte;
        if let Ok((_, digest)) = Plan::from_bytes(&bytes) {
            prop_assert_ne!(digest, plan.digest().unwrap());
        }
    }

    #[test]
    fn a_diff_lists_exactly_the_packages_that_differ(old in lock(), new in lock()) {
        let sides = |lock: &Lock| -> BTreeMap<String, Side> {
            lock.packages.iter().map(|p| (p.name.to_string(), Side::of(p))).collect()
        };
        let (before, after) = (sides(&old), sides(&new));
        let changes = diff(&old, &new);
        let names: BTreeSet<&String> = before.keys().chain(after.keys()).collect();
        let differ: Vec<&String> = names
            .into_iter()
            .filter(|n| before.get(*n) != after.get(*n))
            .collect();
        let listed: Vec<String> = changes.iter().map(|c| c.name.to_string()).collect();
        prop_assert_eq!(listed.iter().collect::<Vec<_>>(), differ);
        for c in &changes {
            prop_assert_eq!(c.from.as_ref(), before.get(&c.name.to_string()));
            prop_assert_eq!(c.to.as_ref(), after.get(&c.name.to_string()));
        }
        // The other way round, every change is the same one reversed.
        let back = diff(&new, &old);
        prop_assert_eq!(back.len(), changes.len());
        for (b, c) in back.iter().zip(&changes) {
            prop_assert_eq!(&b.name, &c.name);
            prop_assert_eq!(&b.from, &c.to);
            prop_assert_eq!(&b.to, &c.from);
        }
        prop_assert!(diff(&old, &old).is_empty());
        // Applied to the old lock's packages, the changes give the new
        // lock's.
        let mut applied = before.clone();
        for c in changes {
            match c.to {
                Some(side) => applied.insert(c.name.to_string(), side),
                None => applied.remove(&c.name.to_string()),
            };
        }
        prop_assert_eq!(applied, after);
    }
}
