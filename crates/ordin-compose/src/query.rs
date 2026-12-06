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
use ordin_plan::Lock;
use ordin_store::Store;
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
