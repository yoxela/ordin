// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! What an installed generation holds, for the read-only commands
//! (ORD-240).
//!
//! Everything is read from the store and checked against its name as it
//! is read; nothing is written, and the store's lock isn't taken, so these
//! work on a store the caller can't write, such as a read-only `/var`.
//! Records, locks, manifests and trees never change once written, so a
//! read without the lock sees each whole; a collection running meanwhile
//! can only make one missing, which is an error.
//!
//! [`owners`] says which packages a path is from by the same rules that
//! put it there: in `/usr`, the trees of the facets the lock installs
//! ([`compose`](crate::compose)); in `/etc`, the config defaults as
//! [`initial_etc`](crate::initial_etc) plans them. Paths are as the
//! generation has them: nothing on disk is read, and no symbolic link is
//! followed.

use ordin_core::{Digest, PackageName};
use ordin_plan::{Generation, Lock};
use ordin_store::{RefName, Store};
use ordin_tree::TreePath;

use crate::etc::{gives, own, within};
use crate::{Error, USR, read_package};

/// The lock whose identity is `digest`, read from the store and checked
/// against it.
///
/// # Errors
///
/// Returns an error if the store doesn't have it, or it isn't a lock.
pub fn read_lock(store: &Store, digest: &Digest) -> Result<Lock, Error> {
    let bytes = store.read_meta(digest, ordin_plan::MAX_SIZE as u64)?;
    let (lock, _) = Lock::from_bytes(&bytes).map_err(|e| Error::Lock {
        digest: *digest,
        why: e.to_string(),
    })?;
    Ok(lock)
}

/// Says what was being read when `e` happened.
fn reading<E: Into<Error>>(what: impl Into<String>) -> impl FnOnce(E) -> Error {
    |e| Error::Reading {
        what: what.into(),
        source: Box::new(e.into()),
    }
}

/// A generation, as a system's status lists it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Listed {
    /// Its number.
    pub number: u64,
    /// Its record's identity.
    pub record: Digest,
    /// Its parent's number.
    pub parent: Option<u64>,
    /// Its lock's identity.
    pub lock: Digest,
    /// What its lock was resolved for.
    pub request: Vec<String>,
    /// How many packages it installs.
    pub packages: usize,
    /// Its `/usr` image's fs-verity digest.
    pub image: Option<Digest>,
}

/// A system's refs and generations.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Status {
    /// Every ref, and the generation it points at.
    pub refs: Vec<(RefName, Option<u64>)>,
    /// Every generation, in order.
    pub generations: Vec<Listed>,
}

impl Status {
    /// The refs that point at generation `number`, by name.
    #[must_use]
    pub fn refs_of(&self, number: u64) -> Vec<&'static str> {
        self.refs
            .iter()
            .filter(|(_, at)| *at == Some(number))
            .map(|(name, _)| name.as_str())
            .collect()
    }
}

/// The store's refs and generations.
///
/// # Errors
///
/// A ref, record or lock in the store can't be read or isn't what it
/// should be.
pub fn status(store: &Store) -> Result<Status, Error> {
    let mut refs = Vec::new();
    for name in RefName::ALL {
        let at = store
            .read_ref(name)
            .map_err(reading(format!("reading refs/{}", name.as_str())))?;
        refs.push((name, at.map(|(r, _)| r.generation)));
    }
    let numbers = generations(store)?;
    Ok(Status {
        refs,
        generations: list(store, &numbers)?,
    })
}

fn generations(store: &Store) -> Result<Vec<u64>, Error> {
    store
        .generations()
        .map_err(reading("listing the generations"))
}

/// The generations `numbers`, without any a collection has removed since
/// they were listed: it takes a generation out of the way before anything
/// the generation needs, so one that can't be read and isn't listed any
/// more is gone, not damaged.
fn list(store: &Store, numbers: &[u64]) -> Result<Vec<Listed>, Error> {
    let mut out = Vec::new();
    for number in numbers {
        match listed(store, *number) {
            Ok(g) => out.push(g),
            Err(e) if generations(store)?.contains(number) => return Err(e),
            Err(_) => {}
        }
    }
    Ok(out)
}

fn listed(store: &Store, number: u64) -> Result<Listed, Error> {
    let (record, digest) = store
        .generation(number)
        .map_err(reading(format!("reading generation {number}")))?;
    let lock = lock_of(store, number, &record)?;
    Ok(Listed {
        number,
        record: digest,
        parent: record.parent.map(|p| p.number),
        lock: record.lock,
        request: lock.request.iter().map(ToString::to_string).collect(),
        packages: lock.packages.len(),
        image: record.usr.map(|u| u.image),
    })
}

fn lock_of(store: &Store, number: u64, record: &Generation) -> Result<Lock, Error> {
    read_lock(store, &record.lock)
        .map_err(reading(format!("reading the lock of generation {number}")))
}

/// A generation, and what it installs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Installed {
    /// Its number.
    pub number: u64,
    /// Its record.
    pub record: Generation,
    /// Its lock.
    pub lock: Lock,
}

/// Generation `number`, or the current one if it is `None`.
///
/// # Errors
///
/// There is no such generation, none is current, or its record or lock
/// can't be read.
pub fn installed(store: &Store, number: Option<u64>) -> Result<Installed, Error> {
    let (number, record) = match number {
        Some(n) => {
            let (record, _) = store
                .generation(n)
                .map_err(reading(format!("reading generation {n}")))?;
            (n, record)
        }
        None => {
            let (r, record) = store
                .read_ref(RefName::Current)
                .map_err(reading("reading refs/current"))?
                .ok_or(Error::NothingCurrent)?;
            (r.generation, record)
        }
    };
    let lock = lock_of(store, number, &record)?;
    Ok(Installed {
        number,
        record,
        lock,
    })
}

/// For each of `paths`, the packages of `lock` it is from, in the lock's
/// order: every package whose installed facets have it under `/usr`, and
/// every package whose config defaults put it in a first generation's
/// `/etc`. A directory several packages share names each of them; a path
/// no package has, none.
///
/// # Errors
///
/// Returns an error if a manifest or tree can't be read from the store.
pub fn owners(
    store: &Store,
    lock: &Lock,
    paths: &[TreePath],
) -> Result<Vec<Vec<PackageName>>, Error> {
    let mut out = vec![Vec::new(); paths.len()];
    for package in &lock.packages {
        let (manifest, trees) = read_package(store, package)?;
        let own = own(&trees);
        for (path, found) in paths.iter().zip(&mut out) {
            let path = path.as_str();
            let usr = within(USR, path) && own.contains_key(path);
            if usr
                || manifest
                    .declares
                    .config
                    .iter()
                    .any(|c| gives(&package.name, &own, c, path))
            {
                found.push(package.name.clone());
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests;
