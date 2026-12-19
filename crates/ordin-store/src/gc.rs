// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! Garbage collection: removing generations nobody keeps, and the objects
//! nothing kept refers to.
//!
//! Collection holds the store's lock exclusive throughout, so no object is
//! added meanwhile: an import holds it shared, and writes a package's file
//! objects before the manifest that refers to them.
//!
//! 1. **Keep.** Every generation a ref names, and the newest few.
//! 2. **Mark.** From each kept generation: its record, its lock, each
//!    package's manifest, every facet's tree, its license texts and its
//!    signatures, and the file objects of the facets the lock installs. If
//!    any of that can't be read, nothing is removed: what is live would be
//!    unknown.
//! 3. **Sweep**, in an order that never breaks a kept generation: first
//!    the generations not kept (each renamed to `generations/.dead-<n>`,
//!    then removed), then unmarked metadata objects, then unmarked file
//!    objects, then temporary files a crash left in `refs/`.
//!
//! An interrupted collection leaves every kept generation whole, and only
//! unreachable objects behind, which the next collection removes. Names the
//! store doesn't use are left alone.

use std::collections::BTreeSet;
use std::os::fd::OwnedFd;
use std::time::Duration;

use ordin_core::{Algorithm, Digest};
use ordin_manifest::Manifest;
use ordin_plan::Lock;
use ordin_tree::{Kind, Tree};
use rustix::fs::{self as sys, AtFlags, FileType, RenameFlags};
use rustix::io::Errno;

use crate::error::Error;
use crate::generation::RefName;
use crate::{Store, open_dir};

/// What a renamed generation awaiting removal is called.
const DEAD: &str = ".dead-";

/// How many of the newest generations are kept by default, besides those
/// the refs name.
pub const DEFAULT_KEEP: usize = 3;

/// What a collection removed, or would remove.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Collected {
    /// The generations kept, in order.
    pub kept: Vec<u64>,
    /// The generations removed, in order.
    pub removed: Vec<u64>,
    /// How many metadata objects were removed.
    pub meta: usize,
    /// How many file objects were removed.
    pub files: usize,
    /// How many bytes those file and metadata objects held.
    pub bytes: u64,
}

/// How far a collection has got, as [`Store::collect_with`] says it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stage {
    /// Someone else holds the store's lock.
    Waiting,
    /// Reading what the kept generations refer to.
    Marking,
    /// About to remove. Only said once, and never in a dry run; from here
    /// the collection runs to its end.
    Removing,
}

/// How long [`Store::collect_with`] waits before it tries the store's lock
/// again.
const LOCK_RETRY: Duration = Duration::from_millis(100);

/// What every kept generation refers to.
#[derive(Default)]
struct Marked {
    meta: BTreeSet<Digest>,
    files: BTreeSet<Digest>,
}

/// The digest of `algorithm` a two-digit directory and an object's name
/// make, if they make one. Parsing the digest requires 64 lowercase hex
/// digits; the directory's two must be the first of them.
pub(crate) fn object_digest(prefix: &str, rest: &str, algorithm: Algorithm) -> Option<Digest> {
    if prefix.len() != 2 {
        return None;
    }
    format!("{}:{prefix}{rest}", algorithm.as_str())
        .parse()
        .ok()
}

/// The names in a directory, without `.` and `..`.
pub(crate) fn names(dir: &OwnedFd, label: &str) -> Result<Vec<String>, Error> {
    let mut out = Vec::new();
    for entry in sys::Dir::read_from(dir).map_err(|e| Error::io(format!("listing {label}"), e))? {
        let entry = entry.map_err(|e| Error::io(format!("listing {label}"), e))?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if name != "." && name != ".." {
            out.push(name);
        }
    }
    out.sort();
    Ok(out)
}

/// What `name` in `dir` is, without following it.
fn kind(dir: &OwnedFd, name: &str, label: &str) -> Result<(FileType, u64), Error> {
    let stat = sys::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW)
        .map_err(|e| Error::io(format!("checking {label}"), e))?;
    Ok((
        FileType::from_raw_mode(stat.st_mode),
        u64::try_from(stat.st_size).unwrap_or(0),
    ))
}

/// Removes `name` in `dir` and everything below it, following no link.
fn remove_tree(dir: &OwnedFd, name: &str, label: &str) -> Result<(), Error> {
    let (file_type, _) = kind(dir, name, label)?;
    if file_type == FileType::Directory {
        let below = open_dir(dir, name).map_err(|e| Error::io(format!("opening {label}"), e))?;
        for entry in names(&below, label)? {
            remove_tree(&below, &entry, &format!("{label}/{entry}"))?;
        }
        sys::unlinkat(dir, name, AtFlags::REMOVEDIR)
            .map_err(|e| Error::io(format!("removing {label}"), e))
    } else {
        sys::unlinkat(dir, name, AtFlags::empty())
            .map_err(|e| Error::io(format!("removing {label}"), e))
    }
}

impl Store {
    /// Removes the generations neither a ref names nor are among the
    /// newest `keep`, then every object no kept generation refers to. With
    /// `dry_run`, removes nothing and says what it would remove.
    ///
    /// # Errors
    ///
    /// Returns an error, before removing anything, if a ref or a kept
    /// generation's record, lock, manifest or tree can't be read; and
    /// afterwards if removing fails, which leaves the store as an
    /// interrupted collection would.
    pub fn collect(&self, keep: usize, dry_run: bool) -> Result<Collected, Error> {
        let _locked = self.lock_exclusive()?;
        self.collect_locked(keep, dry_run, &mut |_| true)
    }

    /// Collects as [`collect`](Self::collect) does, telling `go_on` how far
    /// it has got. As soon as `go_on` returns false the collection stops,
    /// having removed nothing: it is asked again and again while the store's lock
    /// is waited for, before each generation is read, and once before the
    /// first removal.
    ///
    /// # Errors
    ///
    /// As for [`collect`](Self::collect), and [`Error::Cancelled`] if
    /// `go_on` stopped it.
    pub fn collect_with(
        &self,
        keep: usize,
        dry_run: bool,
        go_on: &mut dyn FnMut(Stage) -> bool,
    ) -> Result<Collected, Error> {
        let _locked = loop {
            if let Some(locked) = self.try_lock_exclusive()? {
                break locked;
            }
            if !go_on(Stage::Waiting) {
                return Err(Error::Cancelled);
            }
            std::thread::sleep(LOCK_RETRY);
        };
        self.collect_locked(keep, dry_run, go_on)
    }

    /// Collects, under the store's lock.
    fn collect_locked(
        &self,
        keep: usize,
        dry_run: bool,
        go_on: &mut dyn FnMut(Stage) -> bool,
    ) -> Result<Collected, Error> {
        let all = self.generations()?;
        let mut kept: BTreeSet<u64> = all.iter().rev().take(keep).copied().collect();
        for name in RefName::ALL {
            if let Some((r, _)) = self.read_ref(name)? {
                kept.insert(r.generation);
            }
        }
        let marked = self.mark(&kept, go_on)?;
        let mut collected = Collected {
            kept: kept.iter().copied().collect(),
            removed: all.iter().filter(|n| !kept.contains(n)).copied().collect(),
            ..Collected::default()
        };
        if !dry_run {
            if !go_on(Stage::Removing) {
                return Err(Error::Cancelled);
            }
            self.finish_dead()?;
            for n in &collected.removed {
                self.remove_generation(*n)?;
            }
        }
        self.sweep_meta(&marked, dry_run, &mut collected)?;
        self.sweep_files(&marked, dry_run, &mut collected)?;
        if !dry_run {
            for name in names(&self.refs, "refs/")? {
                if name.starts_with('.') && name.ends_with(".new") {
                    sys::unlinkat(&self.refs, &name, AtFlags::empty())
                        .map_err(|e| Error::io(format!("removing refs/{name}"), e))?;
                }
            }
        }
        Ok(collected)
    }

    /// Everything the generations in `kept` refer to.
    fn mark(
        &self,
        kept: &BTreeSet<u64>,
        go_on: &mut dyn FnMut(Stage) -> bool,
    ) -> Result<Marked, Error> {
        let mut marked = Marked::default();
        for n in kept {
            if !go_on(Stage::Marking) {
                return Err(Error::Cancelled);
            }
            let (record, _) = self.generation(*n)?;
            if !marked.meta.insert(record.lock) {
                continue;
            }
            let bytes = self.read_meta(&record.lock, ordin_plan::MAX_SIZE as u64)?;
            let (lock, _) = Lock::from_bytes(&bytes).map_err(|e| Error::Corrupt {
                name: format!("the lock of generation {n}"),
                why: e.to_string(),
            })?;
            for package in &lock.packages {
                self.mark_package(&package.manifest, &package.facets, &mut marked)?;
            }
        }
        Ok(marked)
    }

    /// A package's manifest, its trees, license texts and signatures, and
    /// the file objects of `facets`.
    fn mark_package(
        &self,
        manifest: &Digest,
        facets: &BTreeSet<ordin_core::Facet>,
        marked: &mut Marked,
    ) -> Result<(), Error> {
        marked.meta.insert(*manifest);
        let bytes = self.read_meta(manifest, ordin_manifest::MAX_SIZE as u64)?;
        let (m, _) = Manifest::from_signed_bytes(&bytes).map_err(|e| Error::Corrupt {
            name: format!("the manifest {manifest}"),
            why: e.to_string(),
        })?;
        marked.meta.extend(m.license.texts.values().copied());
        for (facet, entry) in &m.facets {
            marked.meta.insert(entry.tree);
            if !facets.contains(facet) {
                continue;
            }
            let bytes = self.read_meta(&entry.tree, ordin_tree::MAX_SIZE as u64)?;
            let (tree, _) = Tree::from_canonical_bytes(&bytes).map_err(|e| Error::Corrupt {
                name: format!("the tree {}", entry.tree),
                why: e.to_string(),
            })?;
            for e in tree.entries() {
                if let Kind::File(file) = &e.kind {
                    marked.files.insert(file.fsverity);
                }
            }
        }
        Ok(())
    }

    /// Removes what an interrupted collection left in `generations/`.
    fn finish_dead(&self) -> Result<(), Error> {
        for name in names(&self.generations, "generations/")? {
            if name.starts_with(DEAD) {
                remove_tree(&self.generations, &name, &format!("generations/{name}"))?;
            }
        }
        Ok(())
    }

    /// Removes generation `n`: renamed out of the way first, so it is never
    /// half there under its number.
    fn remove_generation(&self, n: u64) -> Result<(), Error> {
        let dead = format!("{DEAD}{n}");
        sys::renameat_with(
            &self.generations,
            n.to_string(),
            &self.generations,
            &dead,
            RenameFlags::NOREPLACE,
        )
        .map_err(|e| Error::io(format!("moving generations/{n}/ aside"), e))?;
        sys::fsync(&self.generations).map_err(|e| Error::io("syncing generations/", e))?;
        remove_tree(&self.generations, &dead, &format!("generations/{dead}"))
    }

    fn sweep_meta(
        &self,
        marked: &Marked,
        dry_run: bool,
        collected: &mut Collected,
    ) -> Result<(), Error> {
        for prefix in names(&self.meta, "objects/meta/")? {
            let label = format!("objects/meta/{prefix}/");
            let Ok(dir) = open_dir(&self.meta, &prefix) else {
                continue;
            };
            for name in names(&dir, &label)? {
                let (object, signatures) = match name.strip_suffix(".sig") {
                    Some(rest) => (rest, true),
                    None => (name.as_str(), false),
                };
                let Some(digest) = object_digest(&prefix, object, Algorithm::Blake3) else {
                    continue;
                };
                if marked.meta.contains(&digest) {
                    continue;
                }
                let at = format!("{label}{name}");
                if signatures {
                    if !dry_run {
                        remove_tree(&dir, &name, &at)?;
                    }
                    continue;
                }
                let (file_type, size) = kind(&dir, &name, &at)?;
                if file_type != FileType::RegularFile {
                    continue;
                }
                if !dry_run {
                    sys::unlinkat(&dir, &name, AtFlags::empty())
                        .map_err(|e| Error::io(format!("removing {at}"), e))?;
                }
                collected.meta += 1;
                collected.bytes = collected.bytes.saturating_add(size);
            }
            // A dry run changed nothing, so this is harmless then.
            sys::fsync(&dir).map_err(|e| Error::io(format!("syncing {label}"), e))?;
        }
        Ok(())
    }

    fn sweep_files(
        &self,
        marked: &Marked,
        dry_run: bool,
        collected: &mut Collected,
    ) -> Result<(), Error> {
        for prefix in names(&self.files, "objects/files/")? {
            let label = format!("objects/files/{prefix}/");
            let Ok(dir) = open_dir(&self.files, &prefix) else {
                continue;
            };
            for name in names(&dir, &label)? {
                let Some(digest) = object_digest(&prefix, &name, Algorithm::Sha256) else {
                    continue;
                };
                if marked.files.contains(&digest) {
                    continue;
                }
                let at = format!("{label}{name}");
                let (file_type, size) = kind(&dir, &name, &at)?;
                if file_type != FileType::RegularFile {
                    continue;
                }
                if !dry_run {
                    match sys::unlinkat(&dir, &name, AtFlags::empty()) {
                        Ok(()) | Err(Errno::NOENT) => {}
                        Err(e) => return Err(Error::io(format!("removing {at}"), e)),
                    }
                }
                collected.files += 1;
                collected.bytes = collected.bytes.saturating_add(size);
            }
            // A dry run changed nothing, so this is harmless then.
            sys::fsync(&dir).map_err(|e| Error::io(format!("syncing {label}"), e))?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
