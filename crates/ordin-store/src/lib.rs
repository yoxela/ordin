// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! The on-disk object store: writing objects, reference counting and
//! garbage collection.
//!
//! A store is a directory:
//!
//! ```text
//! objects/files/xx/<62 hex>            file content, named by its fs-verity SHA-256 digest
//!                                      (composefs's layout), mode 0444, fs-verity where supported
//! objects/meta/xx/<62 hex>             manifests, trees and license texts, named by their BLAKE3
//!                                      digest, mode 0444
//! objects/meta/xx/<62 hex>.sig/<hex>   each signature of that manifest, exactly as the package
//!                                      carried it, named by its BLAKE3 digest
//! generations/<n>/generation.json      each generation's record, never changed
//! refs/current, staged, committed, booted
//!                                      which generation each is, by number and digest
//! lock                                 shared to add objects, exclusive to number generations,
//!                                      move refs and collect garbage
//! ```
//!
//! A generation's status is what the refs say, not part of its record, so
//! a record never changes once written. Locks are metadata objects.
//!
//! Nothing in the store is trusted because it is there:
//!
//! - **Adding checks.** Content is written to an anonymous file
//!   (`O_TMPFILE`) and hashed as it is written; it must be the size and
//!   digests the caller expects. It is then reopened read-only, fs-verity is
//!   enabled, and the kernel's measurement must be the expected digest,
//!   before the file is linked into place. A crash leaves nothing behind.
//! - **An object already there is checked too**, by the kernel's
//!   measurement where it has fs-verity and by hashing it where it doesn't.
//!   One that isn't what its name says is an error, never replaced quietly.
//! - **No path is followed.** The store's directories are opened once, and
//!   everything below them is opened relative to them with `openat2`,
//!   beneath them and without following any symbolic link. The store and
//!   every directory in it must belong to the user opening it, or to root,
//!   and be writable by nobody else.
//!
//! Reopening the anonymous file and linking it go through `/proc/self/fd`.
//! The store checks that the file reopened and the object linked are the
//! very inode it wrote, so a substituted `/proc` can't make it link
//! anything else.

mod adopt;
mod error;
mod gc;
mod generation;
mod object;
mod verify;
mod verity;

use std::os::fd::{BorrowedFd, OwnedFd};
use std::path::Path;

use rustix::fs::{self as sys, Mode, OFlags, ResolveFlags};
use rustix::io::Errno;

pub use adopt::take_back;
pub use error::Error;
pub use gc::{Collected, DEFAULT_KEEP, Stage};
pub use generation::{Exclusive, Locked, RefName};
pub use object::Added;
pub use verify::{Finding, Object, Problem, Verification};
pub use verity::Verity;

use verity::{Fsverity, Kernel};

/// A directory's mode.
const DIR_MODE: u32 = 0o755;

/// The store's lock file.
const LOCK: &str = "lock";

/// An object store, opened.
pub struct Store {
    root: OwnedFd,
    generations: OwnedFd,
    refs: OwnedFd,
    files: OwnedFd,
    meta: OwnedFd,
    verity: Verity,
    fsverity: Box<dyn Fsverity>,
}

impl std::fmt::Debug for Store {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Store")
            .field("verity", &self.verity)
            .finish_non_exhaustive()
    }
}

/// How the store opens what is below its directories: beneath them, never
/// through a symbolic link, `/proc`'s magic links included.
pub(crate) const RESOLVE: ResolveFlags = ResolveFlags::BENEATH
    .union(ResolveFlags::NO_SYMLINKS)
    .union(ResolveFlags::NO_MAGICLINKS);

/// How a directory is opened: read-only, not inherited by programs it
/// runs, and never through a symbolic link at its last component.
pub(crate) const DIR_OPEN: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::CLOEXEC)
    .union(OFlags::NOFOLLOW);

/// Opens the directory `name` below `dir`.
fn open_dir(dir: &OwnedFd, name: &str) -> Result<OwnedFd, Errno> {
    sys::openat2(dir, name, DIR_OPEN, Mode::empty(), RESOLVE)
}

/// Whether a mode lets only the owner write.
fn mode_ok(mode: u32) -> bool {
    mode & 0o022 == 0
}

/// Whether a directory owned by `uid` may be trusted by user `me`: it is
/// theirs, or root's.
fn owner_ok(uid: u32, me: u32) -> bool {
    uid == me || uid == 0
}

/// Refuses a directory that someone other than its owner could change, or
/// that belongs to neither this user nor root.
fn check_dir(fd: &OwnedFd, what: &str) -> Result<(), Error> {
    let stat = sys::fstat(fd).map_err(|e| Error::io(format!("checking {what}"), e))?;
    if !mode_ok(stat.st_mode) {
        return Err(Error::Unsafe(format!(
            "{what} can be written by its group or others (mode {:o})",
            stat.st_mode & 0o7777
        )));
    }
    let me = rustix::process::geteuid().as_raw();
    if !owner_ok(stat.st_uid, me) {
        return Err(Error::Unsafe(format!(
            "{what} belongs to user {}, not to this user ({me}) or root",
            stat.st_uid
        )));
    }
    Ok(())
}

/// Makes the directory `name` below `dir` if it isn't there, and opens and
/// checks it.
fn make_dir(dir: &OwnedFd, name: &str, what: &str) -> Result<OwnedFd, Error> {
    match sys::mkdirat(dir, name, Mode::from_raw_mode(DIR_MODE)) {
        Ok(()) => sys::fsync(dir).map_err(|e| Error::io(format!("syncing {what}'s parent"), e))?,
        Err(Errno::EXIST) => {}
        Err(e) => return Err(Error::io(format!("making {what}"), e)),
    }
    let fd = open_dir(dir, name).map_err(|e| Error::io(format!("opening {what}"), e))?;
    check_dir(&fd, what)?;
    Ok(fd)
}

impl Store {
    /// Creates a store at `path`, which must not exist yet.
    ///
    /// # Errors
    ///
    /// Returns an error if `path` exists or can't be made, or anything
    /// [`open`](Self::open) refuses.
    pub fn create(path: &Path, verity: Verity) -> Result<Self, Error> {
        let what = path.display().to_string();
        sys::mkdir(path, Mode::from_raw_mode(DIR_MODE))
            .map_err(|e| Error::io(format!("making the store {what}"), e))?;
        let root = sys::open(path, DIR_OPEN, Mode::empty())
            .map_err(|e| Error::io(format!("opening the store {what}"), e))?;
        Self::fill(&root)?;
        Self::open(path, verity)
    }

    /// Creates a store as `name` in the directory `dir`, which must not
    /// have it yet; `what` names it in errors. Nothing is reached through
    /// a path: the store is made and opened relative to `dir`, and never
    /// through a symbolic link.
    ///
    /// # Errors
    ///
    /// Returns an error if `name` is in `dir` already or can't be made, or
    /// anything [`open`](Self::open) refuses.
    pub fn create_at(
        dir: BorrowedFd<'_>,
        name: &str,
        what: &str,
        verity: Verity,
    ) -> Result<Self, Error> {
        sys::mkdirat(dir, name, Mode::from_raw_mode(DIR_MODE))
            .map_err(|e| Error::io(format!("making the store {what}"), e))?;
        let root = sys::openat2(dir, name, DIR_OPEN, Mode::empty(), RESOLVE)
            .map_err(|e| Error::io(format!("opening the store {what}"), e))?;
        Self::fill(&root)?;
        Self::from_root(root, what, verity, Box::new(Kernel))
    }

    /// Makes a new store's directories and lock in `root`.
    fn fill(root: &OwnedFd) -> Result<(), Error> {
        let objects = make_dir(root, "objects", "objects/")?;
        make_dir(&objects, "files", "objects/files/")?;
        make_dir(&objects, "meta", "objects/meta/")?;
        make_dir(root, "generations", "generations/")?;
        make_dir(root, "refs", "refs/")?;
        generation::make_lock(root)
    }

    /// Opens the store at `path`.
    ///
    /// # Errors
    ///
    /// Returns an error if `path` or one of the store's directories is
    /// missing, is a symbolic link, or could be changed by anyone but its
    /// owner, or belongs to neither this user nor root.
    pub fn open(path: &Path, verity: Verity) -> Result<Self, Error> {
        Self::with(path, verity, Box::new(Kernel))
    }

    fn with(path: &Path, verity: Verity, fsverity: Box<dyn Fsverity>) -> Result<Self, Error> {
        let what = path.display().to_string();
        let root = sys::open(path, DIR_OPEN, Mode::empty())
            .map_err(|e| Error::io(format!("opening the store {what}"), e))?;
        Self::from_root(root, &what, verity, fsverity)
    }

    /// The store whose directory is open as `root`.
    fn from_root(
        root: OwnedFd,
        what: &str,
        verity: Verity,
        fsverity: Box<dyn Fsverity>,
    ) -> Result<Self, Error> {
        check_dir(&root, what)?;
        // Each message names the store: whoever opened it needn't.
        let open = |dir: &OwnedFd, name: &str, label: &str| -> Result<OwnedFd, Error> {
            let label = format!("{what}/{label}");
            let fd = open_dir(dir, name).map_err(|e| Error::io(format!("opening {label}"), e))?;
            check_dir(&fd, &label)?;
            Ok(fd)
        };
        let objects = open(&root, "objects", "objects/")?;
        Ok(Self {
            generations: open(&root, "generations", "generations/")?,
            refs: open(&root, "refs", "refs/")?,
            root,
            files: open(&objects, "files", "objects/files/")?,
            meta: open(&objects, "meta", "objects/meta/")?,
            verity,
            fsverity,
        })
    }

    /// Whether the store requires fs-verity.
    #[must_use]
    pub fn verity(&self) -> Verity {
        self.verity
    }
}

#[cfg(test)]
mod test_support;
#[cfg(test)]
mod tests;
