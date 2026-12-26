// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! A repository's snapshot as a source of packages (ORD-323).
//!
//! **Resolving** reads only the index shards a request can reach: the
//! packages listed under what it asks for, then under what each of those
//! asks for, and so on. A package outside that closure can't be part of
//! the answer, so the solver gives what it would give for the whole
//! index.
//!
//! Packages that may supplement what is installed are found the same way
//! (ORD-324), unless only what is required is wanted: each shard lists,
//! beside the packages that provide an atom, those whose `supplements` it
//! can make hold, so looking up what a candidate is named and provides
//! finds them. Those whose `supplements` hold with nothing installed are
//! listed under one key of their own, which is always looked up.
//!
//! **What the index says isn't trusted further than this.** Each package
//! the solver chose is read and checked, its signer against the snapshot's
//! grants, before anything is written; and everything imported is checked
//! against the package's own manifest.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;

use ordin_core::{Arch, Digest, Facet};
use ordin_depexpr::Expr;
use ordin_manifest::Listing;
use ordin_plan::{Lock, Snapshot as LockSnapshot};
use ordin_repo::index::{ALWAYS, Entry};
use ordin_repo::{Key, Package, PackageContents, Snapshot};
use ordin_solve::{Candidate, Request, solve};
use ordin_store::Store;
use ordin_tree::{File, Tree, TreePath};

use crate::{Checked, Error, Imported, Parts, Update, write_parts};

/// The keys of what may have to be installed for each of `exprs` to come
/// out as `holds`.
fn reach<'a>(exprs: impl IntoIterator<Item = &'a Expr>, holds: bool) -> impl Iterator<Item = Key> {
    exprs
        .into_iter()
        .flat_map(move |e| e.reach(holds))
        .map(|atom| Key::Provides(atom.to_string()))
}

/// The keys under which to look for what installing `candidate` on `arch`
/// may need; and if `soft`, for what it recommends, and for what may
/// supplement it.
fn needs(candidate: &Candidate, arch: Arch, soft: bool) -> BTreeSet<Key> {
    let mut keys = BTreeSet::new();
    if candidate.arch != arch && candidate.arch != Arch::Noarch {
        // It can't be installed there.
        return keys;
    }
    keys.extend(reach(&candidate.requires, true));
    // Only what a conflict wants installed has to be found.
    keys.extend(reach(&candidate.conflicts, false));
    if soft {
        keys.extend(reach(&candidate.recommends, true));
        keys.insert(Key::Supplements(candidate.name.to_string()));
        keys.extend(
            candidate
                .provides
                .iter()
                .map(|(atom, _)| Key::Supplements(atom.to_string())),
        );
    }
    keys
}

/// The candidate the index's `entry` lists, as resolving offers it to the
/// solver (ORD-430): the solve helper makes its candidates so too.
///
/// # Errors
///
/// The entry's fields aren't a listing.
pub fn candidate(entry: &Entry) -> Result<Candidate, Error> {
    let listing = Listing::from_fields(&entry.fields).map_err(|e| {
        Error::Source(format!(
            "the repository's index lists package {} ({}) wrongly: {e}",
            entry.manifest,
            entry.identity()
        ))
    })?;
    Ok(Candidate::from_listing(listing, entry.manifest, 0))
}

/// What a request reaches in a snapshot: the packages that could be part
/// of its answer, and nothing else.
#[derive(Clone, Debug)]
pub struct Reached {
    /// Every package listed under a key the request reaches, update
    /// packages among them, by manifest digest.
    pub entries: BTreeMap<Digest, Entry>,
    /// The candidates the solver is offered: each package that isn't an
    /// update, in the order it was found.
    pub candidates: Vec<Candidate>,
}

/// The packages `request` reaches in `snapshot` (ORD-430): those listed
/// under what it asks for, then under what each of those may need, and so
/// on, reading only the shards those keys are in. Updates are listed, and
/// nothing is followed from them: they aren't offered to the solver.
/// Resolving reads the snapshot so, and so does the verify helper, for
/// the solve helper.
///
/// # Errors
///
/// A shard couldn't be fetched or breaks its format, or the index lists
/// a package wrongly.
pub fn reachable(snapshot: &Snapshot<'_>, request: &Request) -> Result<Reached, Error> {
    let mut start: BTreeSet<Key> = reach(&request.requires, true).collect();
    if request.soft {
        start.insert(Key::Supplements(ALWAYS.to_owned()));
    }
    let mut candidates = Vec::new();
    let entries = snapshot.closure(start, |entry| {
        if entry.is_update() {
            return Ok(BTreeSet::new());
        }
        let candidate = candidate(entry)?;
        let keys = needs(&candidate, request.arch, request.soft);
        candidates.push(candidate);
        Ok::<_, Error>(keys)
    })?;
    Ok(Reached {
        entries,
        candidates,
    })
}

/// A lock found to be a valid answer from a snapshot, with what it chose
/// read and checked: what [`check_lock`] gives.
#[derive(Debug)]
pub struct Verified {
    /// Each package the lock chose, as the index lists it, in the lock's
    /// order.
    pub chosen: Vec<Entry>,
    /// Each package the lock chose, read and checked, in the lock's order.
    pub packages: Vec<Package>,
    /// The updates the snapshot holds of the packages chosen, which aren't
    /// installed (until ORD-432): in their order, the highest level of
    /// each first.
    pub updates: Vec<Entry>,
}

/// Checks that `lock` is an answer to `request` from what it `reached` in
/// `snapshot`, and reads and checks each package it chose (ORD-430):
/// resolving checks the lock it solved so, and the verify helper the one
/// the solve helper solved, which it doesn't take on trust.
///
/// The lock must be for `snapshot`, by name and index, and a valid answer
/// from the candidates reached (`ordin_solve::check`). Each package it
/// chose is then read, its manifest the one its entry lists, each
/// signature and bundle for it, and one of its signers granted its name
/// and all it provides by the snapshot's grants. The updates of each are
/// found in the snapshot's index; their own files aren't read.
///
/// # Errors
///
/// The lock is for another snapshot or isn't a valid answer, a file
/// couldn't be fetched, or a package fails its checks.
pub fn check_lock(
    snapshot: &Snapshot<'_>,
    reached: Reached,
    request: &Request,
    lock: &Lock,
) -> Result<Verified, Error> {
    let opened = LockSnapshot {
        name: snapshot.name().to_owned(),
        index: snapshot.digest(),
    };
    if lock.snapshot.as_ref() != Some(&opened) {
        let locked = lock.snapshot.as_ref().map_or_else(
            || "no snapshot".to_owned(),
            |s| format!("the snapshot {} with the index {}", s.name, s.index),
        );
        return Err(Error::Source(format!(
            "the lock is for {locked}, not the snapshot {} with the index {}",
            opened.name, opened.index
        )));
    }
    ordin_solve::check(&reached.candidates, request, lock)?;
    let Reached { mut entries, .. } = reached;
    let chosen = lock
        .packages
        .iter()
        .map(|p| {
            entries
                .remove(&p.manifest)
                .ok_or_else(|| Error::Source(format!("{} {} wasn't reached", p.name, p.version)))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let bases: Vec<&Entry> = chosen.iter().collect();
    let updates = snapshot.updates(&bases)?;
    let packages = snapshot.packages(chosen.clone())?;
    Ok(Verified {
        chosen,
        packages,
        updates,
    })
}

/// The updates of the packages `verified` chose from `snapshot`, which
/// aren't installed (until ORD-432): the snapshot's, then those of the
/// updates repository's snapshot `elsewhere` (ORD-341), each read and
/// checked against both repositories' grants. They are in the packages'
/// order, the highest level of each first, wherever it was found; one
/// that both hold is given once, as the snapshot's. Resolving finds them
/// so, and the verify helper too.
///
/// # Errors
///
/// A shard or a file of an update in `elsewhere` can't be fetched or read,
/// or an update there fails its checks.
pub fn updates_for(
    snapshot: &Snapshot<'_>,
    elsewhere: Option<&Snapshot<'_>>,
    verified: &Verified,
) -> Result<Vec<Update>, Error> {
    let mut updates: Vec<Update> = verified
        .updates
        .iter()
        .map(|entry| Update {
            name: entry.identity().name.clone(),
            version: entry.identity().version.clone(),
            package: entry.manifest,
            from_updates_repository: false,
        })
        .collect();
    if let Some(elsewhere) = elsewhere {
        let bases: Vec<&Entry> = verified.chosen.iter().collect();
        let here: BTreeSet<Digest> = updates.iter().map(|u| u.package).collect();
        for package in elsewhere.updates_of(snapshot, &bases)? {
            if !here.contains(&package.digest()) {
                let manifest = package.manifest();
                updates.push(Update {
                    name: manifest.name.to_string(),
                    version: manifest.version.clone(),
                    package: package.digest(),
                    from_updates_repository: true,
                });
            }
        }
        // In the bases' order, the highest level of each first, wherever
        // it was found.
        let at = |u: &Update| bases.iter().position(|b| b.identity().name == u.name);
        updates.sort_by(|a, b| at(a).cmp(&at(b)).then_with(|| b.version.cmp(&a.version)));
    }
    Ok(updates)
}

/// What resolving against a snapshot gives.
pub(crate) struct Chosen {
    /// The lock.
    pub lock: Lock,
    /// Each package chosen, read and checked, by identity.
    pub packages: BTreeMap<Digest, Package>,
    /// The updates of the packages chosen, which aren't installed.
    pub updates: Vec<Update>,
}

/// Resolves `request` against `snapshot`, checks the lock, and reads and
/// checks each package chosen ([`check_lock`]). Update packages are never offered to the solver (until
/// ORD-432 applies them on their bases); those of each package chosen are
/// returned: the snapshot's, then those of the updates repository's
/// snapshot `elsewhere` (ORD-341), each read and checked against both
/// repositories' grants. One that both hold is given once, as the first's.
pub(crate) fn resolve(
    snapshot: &Snapshot<'_>,
    elsewhere: Option<&Snapshot<'_>>,
    request: &Request,
) -> Result<Chosen, Error> {
    let reached = reachable(snapshot, request)?;
    let mut lock = solve(&reached.candidates, request)?;
    lock.snapshot = Some(LockSnapshot {
        name: snapshot.name().to_owned(),
        index: snapshot.digest(),
    });
    let verified = check_lock(snapshot, reached, request, &lock)?;
    let updates = updates_for(snapshot, elsewhere, &verified)?;
    let packages = verified
        .packages
        .into_iter()
        .map(|p| (p.digest(), p))
        .collect();
    Ok(Chosen {
        lock,
        packages,
        updates,
    })
}

/// The parts of a repository's package.
struct FromRepository<'s>(PackageContents<'s>);

impl Parts for FromRepository<'_> {
    type Error = ordin_repo::Error;

    fn tree(&mut self, facet: &Facet) -> Result<Tree, Error> {
        match self.0.trees().get(facet) {
            Some((_, tree)) => Ok(tree.clone()),
            None => Err(Error::NoFacet(facet.clone())),
        }
    }

    fn license_text(&mut self, id: &str, digest: &Digest) -> Result<Vec<u8>, Error> {
        match self.0.license_texts().get(digest) {
            Some(text) => Ok(text.clone()),
            None => Err(Error::Source(format!("the license text {id} wasn't read"))),
        }
    }

    fn expect(&mut self, _: &Facet, files: &[(&TreePath, &File)]) -> Result<(), Error> {
        Ok(self.0.expect(files.iter().map(|(_, file)| *file))?)
    }

    fn read_file(
        &mut self,
        facet: &Facet,
        path: &TreePath,
        file: &File,
        out: &mut dyn Write,
    ) -> Result<(), ordin_repo::Error> {
        self.0.read_file(facet, path, file, out)
    }
}

/// Imports `package` of `snapshot` into `store`, with the files of
/// `facets`. Only the chunks of files the store doesn't have are fetched.
pub(crate) fn import(
    store: &Store,
    snapshot: &Snapshot<'_>,
    package: &Package,
    facets: &BTreeSet<Facet>,
) -> Result<Imported, Error> {
    let checked = Checked {
        package: package.digest(),
        manifest: package.manifest(),
        trusted_by: Some(package.signer()),
        signatures: package.signatures().collect(),
    };
    let mut parts = FromRepository(snapshot.contents(package)?);
    let imported = write_parts(store, &checked, facets, &mut parts)?;
    parts.0.done()?;
    Ok(imported)
}

#[cfg(test)]
mod tests;
