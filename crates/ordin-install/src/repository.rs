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
//! One thing is left out: packages that supplement what is installed. The
//! index lists a package under its name and what it provides, not under
//! what it supplements, so they can't be found without reading all of it.
//! So `supplements` is taken as empty, always, rather than only for the
//! packages that happen to be found.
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
use ordin_repo::index::Entry;
use ordin_repo::{Package, PackageContents, Snapshot};
use ordin_solve::{Candidate, Request, solve};
use ordin_store::Store;
use ordin_tree::{File, Tree, TreePath};

use crate::{Checked, Error, Imported, Parts, write_parts};

/// Adds to `keys` each atom of `expr` that something installed may have to
/// provide for `expr` to be `wanted`: to hold, or not to.
///
/// An atom that must be absent needs nothing found, as only what is found
/// can be installed. Nor does the condition of an `if`.
fn reach(expr: &Expr, wanted: bool, keys: &mut BTreeSet<String>) {
    match expr {
        Expr::Req(requirement) => {
            if wanted {
                keys.insert(requirement.atom.to_string());
            }
        }
        Expr::Not(inner) => reach(inner, !wanted, keys),
        Expr::And(all) | Expr::Or(all) => {
            for inner in all {
                reach(inner, wanted, keys);
            }
        }
        Expr::If { then, cond } => {
            reach(then, wanted, keys);
            reach(cond, !wanted, keys);
        }
    }
}

/// The keys under which to look for what installing `candidate` on `arch`
/// may need, with what it recommends if `soft`.
fn needs(candidate: &Candidate, arch: Arch, soft: bool) -> BTreeSet<String> {
    let mut keys = BTreeSet::new();
    if candidate.arch != arch && candidate.arch != Arch::Noarch {
        // It can't be installed there.
        return keys;
    }
    for expr in &candidate.requires {
        reach(expr, true, &mut keys);
    }
    for expr in &candidate.conflicts {
        reach(expr, false, &mut keys);
    }
    if soft {
        for expr in &candidate.recommends {
            reach(expr, true, &mut keys);
        }
    }
    keys
}

/// The candidate the index's `entry` lists, without what it supplements,
/// and the keys under which to look for what it may need for `request`.
fn candidate(entry: &Entry, request: &Request) -> Result<(Candidate, BTreeSet<String>), Error> {
    let listing = Listing::from_fields(&entry.fields).map_err(|e| {
        Error::Source(format!(
            "the repository's index lists package {} ({}) wrongly: {e}",
            entry.manifest,
            entry.identity()
        ))
    })?;
    let mut candidate = Candidate::from_listing(listing, entry.manifest, 0);
    candidate.supplements.clear();
    let keys = needs(&candidate, request.arch, request.soft);
    Ok((candidate, keys))
}

/// Resolves `request` against `snapshot`, and reads and checks each
/// package chosen.
pub(crate) fn resolve(
    snapshot: &Snapshot<'_>,
    request: &Request,
) -> Result<(Lock, BTreeMap<Digest, Package>), Error> {
    let mut start = BTreeSet::new();
    for expr in &request.requires {
        reach(expr, true, &mut start);
    }
    let mut candidates = Vec::new();
    let mut entries = snapshot.closure(start, |entry| {
        let (candidate, keys) = candidate(entry, request)?;
        candidates.push(candidate);
        Ok::<_, Error>(keys)
    })?;
    let mut lock = solve(&candidates, request)?;
    lock.snapshot = Some(LockSnapshot {
        name: snapshot.name().to_owned(),
        index: snapshot.digest(),
    });
    let chosen = lock
        .packages
        .iter()
        .filter_map(|p| entries.remove(&p.manifest))
        .collect();
    let packages = snapshot
        .packages(chosen)?
        .into_iter()
        .map(|p| (p.digest(), p))
        .collect();
    Ok((lock, packages))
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
