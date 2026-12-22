// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! Composing a generation's `/usr` (ORD-220).
//!
//! [`compose`] reads, from the store, the manifest of every package a lock
//! installs and the tree of each facet the lock selects for it, merges
//! those trees, and writes the result as a composefs image
//! (`ordin-composefs`): the metadata of `/usr`, with every regular file
//! larger than 64 bytes pointing at its object in the store by fs-verity
//! digest, and smaller ones inline. The store keeps the image as the
//! generation's `usr.erofs` (`Store::new_generation`).
//!
//! **Merging.** Every path a tree has is under `/usr`, the image's root.
//! Several packages may have the same directory if they agree on its
//! mode, owner, group and attributes, and the same file, symbolic link or
//! hard link only if both entries are identical. Anything else is a
//! conflict, an error naming the path and both packages; declaring a
//! deliberate override waits for a manifest field to say it.
//!
//! **Owners.** Trees name owners; an image holds numbers, and every mount
//! pins the image, so the numbers are fixed here, from [`Accounts`].
//! `root` is always 0. A name with no number is an error.
//!
//! **Small files** are read from the store, and checked against both
//! their digests, to be kept inline.
//!
//! The same lock, store contents and accounts always give the same image.

use std::collections::BTreeMap;

use ordin_composefs::{Content, FileSystem, LeafId, MAX_INLINE, Stat};
use ordin_core::{Account, Digest, Facet, PackageName};
use ordin_manifest::Manifest;
use ordin_plan::{Lock, Package};
use ordin_store::Store;
use ordin_tree::{FileDigests, Kind, Tree, TreePath, Xattrs};

mod etc;
mod query;

pub use etc::{EtcEntry, EtcKind, EtcPlan, Owners, STAGING, initial_etc, write_etc, write_etc_at};
pub use query::{Installed, Listed, Status, installed, owners, read_lock, status};

/// The mount point the image is composed for.
const USR: &str = "/usr";

/// The numbers of the users and groups that own files, by name. `root`
/// is always 0, whether listed or not.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Accounts {
    /// User numbers, by name.
    pub users: BTreeMap<String, u32>,
    /// Group numbers, by name.
    pub groups: BTreeMap<String, u32>,
}

impl Accounts {
    fn number(map: &BTreeMap<String, u32>, name: &Account) -> Option<u32> {
        if *name == Account::root() {
            return Some(0);
        }
        map.get(name.as_str()).copied()
    }
}

/// Why a lock's `/usr` can't be composed.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The store couldn't give a manifest, tree or file.
    #[error(transparent)]
    Store(#[from] ordin_store::Error),
    /// Part of what is installed can't be read.
    #[error("{what}")]
    Reading {
        /// What was being read.
        what: String,
        /// Why it couldn't be.
        #[source]
        source: Box<Error>,
    },
    /// No generation is current.
    #[error("no generation is current: nothing is installed")]
    NothingCurrent,
    /// A manifest in the store isn't one.
    #[error("the manifest of {package} ({digest}): {why}")]
    Manifest {
        /// The package.
        package: PackageName,
        /// Its manifest's identity.
        digest: Digest,
        /// What is wrong.
        why: String,
    },
    /// The lock selects a facet the package doesn't have.
    #[error("{package} has no facet {facet}")]
    NoFacet {
        /// The package.
        package: PackageName,
        /// The facet.
        facet: Facet,
    },
    /// A lock in the store isn't one.
    #[error("the lock {digest}: {why}")]
    Lock {
        /// Its identity.
        digest: Digest,
        /// What is wrong.
        why: String,
    },
    /// A tree in the store isn't one.
    #[error("the {facet} tree of {package} ({digest}): {why}")]
    Tree {
        /// The package.
        package: PackageName,
        /// The facet.
        facet: Facet,
        /// The tree's identity.
        digest: Digest,
        /// What is wrong.
        why: String,
    },
    /// A tree has a path outside `/usr`.
    #[error("{path} in {package} is outside /usr")]
    Outside {
        /// The path.
        path: String,
        /// The package.
        package: PackageName,
    },
    /// Two packages have different things at one path.
    #[error("{path} is in both {first} and {second}, and they differ")]
    Conflict {
        /// The path.
        path: String,
        /// The package that has it first, in the lock's order.
        first: PackageName,
        /// The other.
        second: PackageName,
    },
    /// An owner has no number.
    #[error("{path} in {package} is owned by the {kind} {name}, which has no number")]
    NoAccount {
        /// The path.
        path: String,
        /// The package.
        package: PackageName,
        /// `user` or `group`.
        kind: &'static str,
        /// The name.
        name: String,
    },
    /// The image can't hold the tree. Its message holds its cause, which it doesn't also return as `source`.
    #[error("the image: {0}")]
    Image(ordin_composefs::Error),
    /// A config default isn't what its `config` entry says, or can't go
    /// into `/etc`.
    #[error("the config default {path} of {package} {why}")]
    Default {
        /// The package.
        package: PackageName,
        /// The default's path, or its target's.
        path: String,
        /// What is wrong.
        why: String,
    },
    /// The root already has an `/etc` with something in it, or one that
    /// isn't a directory.
    #[error(
        "{0} is there already; the initial /etc goes only where there is none, or an empty one"
    )]
    EtcExists(String),
    /// An earlier attempt's staging directory is there.
    #[error(
        "{0} is left from an earlier attempt to write /etc; check what it holds, and remove it"
    )]
    Staging(String),
    /// Writing `/etc` failed. Its message holds its cause, which it doesn't also return as `source`.
    #[error("{what}: {cause}")]
    Write {
        /// What was being done.
        what: String,
        /// Why it failed.
        cause: std::io::Error,
    },
}

impl From<ordin_composefs::Error> for Error {
    fn from(e: ordin_composefs::Error) -> Self {
        Self::Image(e)
    }
}

/// One path of the merged tree, and the package it was taken from.
struct Merged {
    kind: Kind,
    package: PackageName,
}

/// A package's manifest, and the trees of the facets the lock selects.
fn read_package(store: &Store, package: &Package) -> Result<(Manifest, Vec<Tree>), Error> {
    let manifest = read_manifest(store, package)?;
    let trees = read_trees(store, package, &manifest)?;
    Ok((manifest, trees))
}

/// A locked package's manifest, read from the store and checked against
/// its identity.
///
/// # Errors
///
/// Returns an error if the store doesn't have it, or it isn't a manifest.
pub fn read_manifest(store: &Store, package: &Package) -> Result<Manifest, Error> {
    let bytes = store.read_meta(&package.manifest, ordin_manifest::MAX_SIZE as u64)?;
    let (manifest, _) = Manifest::from_signed_bytes(&bytes).map_err(|e| Error::Manifest {
        package: package.name.clone(),
        digest: package.manifest,
        why: e.to_string(),
    })?;
    Ok(manifest)
}

/// The trees of the facets the lock selects for a package whose manifest
/// is `manifest`, in the lock's order of facets, each read from the store
/// and checked against the digest the manifest records.
///
/// # Errors
///
/// Returns an error if the manifest has no such facet, or a tree isn't in
/// the store or isn't one.
pub fn read_trees(
    store: &Store,
    package: &Package,
    manifest: &Manifest,
) -> Result<Vec<Tree>, Error> {
    let name = &package.name;
    let mut trees = Vec::with_capacity(package.facets.len());
    for facet in &package.facets {
        let entry = manifest.facets.get(facet).ok_or_else(|| Error::NoFacet {
            package: name.clone(),
            facet: facet.clone(),
        })?;
        let bytes = store.read_meta(&entry.tree, ordin_tree::MAX_SIZE as u64)?;
        let (tree, _) = Tree::from_canonical_bytes(&bytes).map_err(|e| Error::Tree {
            package: name.clone(),
            facet: facet.clone(),
            digest: entry.tree,
            why: e.to_string(),
        })?;
        trees.push(tree);
    }
    Ok(trees)
}

/// The trees of the facets `lock` selects, merged by path.
fn merge(store: &Store, lock: &Lock) -> Result<BTreeMap<TreePath, Merged>, Error> {
    let mut merged: BTreeMap<TreePath, Merged> = BTreeMap::new();
    for package in &lock.packages {
        let name = &package.name;
        let (_, trees) = read_package(store, package)?;
        for tree in &trees {
            for e in tree.entries() {
                let path = e.path.as_str();
                if path != USR && !path.starts_with("/usr/") {
                    return Err(Error::Outside {
                        path: path.to_owned(),
                        package: name.clone(),
                    });
                }
                match merged.get(&e.path) {
                    Some(there) if there.kind == e.kind => {}
                    Some(there) => {
                        return Err(Error::Conflict {
                            path: path.to_owned(),
                            first: there.package.clone(),
                            second: name.clone(),
                        });
                    }
                    None => {
                        merged.insert(
                            e.path.clone(),
                            Merged {
                                kind: e.kind.clone(),
                                package: name.clone(),
                            },
                        );
                    }
                }
            }
        }
    }
    Ok(merged)
}

/// An entry's owner and group as numbers, its mode, and its attributes:
/// its `user.*` ones, and its capabilities as `security.capability`.
fn stat(
    accounts: &Accounts,
    path: &str,
    package: &PackageName,
    (owner, group): (&Account, &Account),
    mode: u16,
    xattrs: Option<&Xattrs>,
    capabilities: Option<Vec<u8>>,
) -> Result<Stat, Error> {
    let missing = |kind, name: &Account| Error::NoAccount {
        path: path.to_owned(),
        package: package.clone(),
        kind,
        name: name.as_str().to_owned(),
    };
    let uid = Accounts::number(&accounts.users, owner).ok_or_else(|| missing("user", owner))?;
    let gid = Accounts::number(&accounts.groups, group).ok_or_else(|| missing("group", group))?;
    let mut all: BTreeMap<Vec<u8>, Vec<u8>> = xattrs
        .into_iter()
        .flatten()
        .map(|(k, v)| (k.as_str().as_bytes().to_vec(), v.clone()))
        .collect();
    if let Some(value) = capabilities {
        all.insert(b"security.capability".to_vec(), value);
    }
    Ok(Stat {
        mode,
        uid,
        gid,
        xattrs: all,
    })
}

/// `/usr` for `lock`: the image, composed from the store.
///
/// # Errors
///
/// Returns an error if a manifest, tree or small file can't be read from
/// the store or isn't what it should be, two packages conflict, a path is
/// outside `/usr`, an owner has no number in `accounts`, or the image
/// can't hold the tree.
pub fn compose(store: &Store, lock: &Lock, accounts: &Accounts) -> Result<Vec<u8>, Error> {
    let merged = merge(store, lock)?;
    let usr: Option<TreePath> = USR.parse().ok();
    let root_stat = match usr.as_ref().and_then(|p| merged.get(p).map(|m| (p, m))) {
        Some((
            path,
            Merged {
                kind: Kind::Dir(d),
                package,
            },
        )) => stat(
            accounts,
            path.as_str(),
            package,
            (&d.owner, &d.group),
            d.mode.value(),
            Some(&d.xattrs),
            None,
        )?,
        _ => Stat {
            mode: 0o755,
            ..Stat::default()
        },
    };
    let mut fs = FileSystem::new(root_stat)?;
    let mut files: BTreeMap<&TreePath, LeafId> = BTreeMap::new();
    let mut links: Vec<(&str, &TreePath)> = Vec::new();
    // A parent sorts before what it holds, so it is always added first.
    for (path, Merged { kind, package }) in &merged {
        let Some(inside) = path.as_str().strip_prefix(USR).filter(|p| !p.is_empty()) else {
            continue;
        };
        match kind {
            Kind::Dir(d) => {
                let s = stat(
                    accounts,
                    path.as_str(),
                    package,
                    (&d.owner, &d.group),
                    d.mode.value(),
                    Some(&d.xattrs),
                    None,
                )?;
                fs.add_dir(inside, s)?;
            }
            Kind::File(f) => {
                let s = stat(
                    accounts,
                    path.as_str(),
                    package,
                    (&f.owner, &f.group),
                    f.mode.value(),
                    Some(&f.xattrs),
                    f.capabilities
                        .as_ref()
                        .map(ordin_tree::Capabilities::to_xattr),
                )?;
                let content = if f.size <= MAX_INLINE as u64 {
                    let digests = FileDigests {
                        size: f.size,
                        content: f.content,
                        fsverity: f.fsverity,
                    };
                    Content::Inline(store.read_file(&digests, MAX_INLINE as u64)?)
                } else {
                    Content::Object {
                        fsverity: *f.fsverity.bytes(),
                        size: f.size,
                    }
                };
                files.insert(path, fs.add_leaf(inside, s, content)?);
            }
            Kind::Symlink(l) => {
                // Linux gives a symbolic link no mode of its own.
                let s = stat(
                    accounts,
                    path.as_str(),
                    package,
                    (&l.owner, &l.group),
                    0o777,
                    None,
                    None,
                )?;
                let target = l.target.as_str().as_bytes().to_vec();
                fs.add_leaf(inside, s, Content::Symlink(target))?;
            }
            Kind::HardLink(target) => links.push((inside, target)),
        }
    }
    // A tree's hard link names a regular file in the same tree, which
    // the merged tree therefore has.
    for (inside, target) in links {
        let leaf = files
            .get(target)
            .ok_or_else(|| ordin_composefs::Error::NoSuchFile(inside.to_owned()))?;
        fs.add_link(inside, *leaf)?;
    }
    Ok(fs.write()?)
}

#[cfg(test)]
mod tests;
