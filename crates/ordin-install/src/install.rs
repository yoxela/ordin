// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! Installing a first generation into an empty root (ORD-230).
//!
//! [`install`] resolves a request against a [`Source`], imports what the
//! lock chooses into a new store, composes `/usr`, writes generation 1 and
//! points `refs/current` and `refs/committed` at it, and writes the root's
//! `/etc` from the packages' config defaults. `refs/booted` waits for the
//! machine's first boot.
//!
//! **The root** must be a directory that belongs to this user or root and
//! that nobody else can change. It must have no store (`var/lib/ordin`),
//! and no `etc` or an empty one. Anything else may be there, such as
//! `lost+found` or a mount point for the EFI system partition. Below the
//! root nothing is reached through a symbolic link: `var` and `var/lib`
//! are made if they aren't there, and must pass the same checks if they
//! are.
//!
//! **All or nothing.** The store is built as `var/lib/.ordin-new`, and
//! renamed to `var/lib/ordin` only once its generation and refs are
//! written; then `/etc` is written (beside the root's `etc` and renamed
//! into place, as `ordin_compose::write_etc_at` does). If anything fails,
//! what was written is removed again, the store included, and `var` and
//! `var/lib` if the install made them, so the root is as it was. A crash before the store's rename leaves only
//! `var/lib/.ordin-new`, which no store is named, and which the next
//! install refuses until it is removed. A crash between the two renames
//! leaves a store and no `/etc`.
//!
//! **Garbage collection** can't remove what is imported before the
//! generation that refers to it is written: the store's lock is held
//! exclusive from the first import until the refs are set.
//!
//! **Owners.** Only `root` has a number until users and groups are
//! allocated (milestone 5), so a package with anything owned by another
//! user or group is refused. Owners in `/etc` are set only with
//! [`Owners::Set`], which needs root; the store's files belong to whoever
//! runs the install.

use std::ffi::CString;
use std::os::fd::{AsFd, OwnedFd};
use std::path::Path;

use ordin_compose::{Accounts, EtcPlan, Owners, compose, initial_etc, write_etc_at};
use ordin_core::Digest;
use ordin_plan::{Generation, Lock};
use ordin_solve::Request;
use ordin_store::{RefName, Store, Verity};
use rustix::fs::{self as sys, AtFlags, FileType, Mode, OFlags, RenameFlags, ResolveFlags};
use rustix::io::Errno;

use crate::{Error, Imported, Resolved, Source, Update};

/// Where the store is below a system's root.
pub const STORE: &str = "var/lib/ordin";

/// The store's name in `var/lib`.
const STORE_NAME: &str = "ordin";

/// Where the store is built before it is renamed into place, in `var/lib`.
const NEW_STORE: &str = ".ordin-new";

/// The deepest a store goes below its own directory, with room to spare:
/// `objects/meta/xx/<digest>.sig/<digest>` is four.
const MAX_DEPTH: usize = 8;

/// A directory's mode.
const DIR_MODE: u32 = 0o755;

/// How the root is opened: read-only, not inherited, and never through a
/// symbolic link at its last component.
const ROOT_OPEN: OFlags = BELOW_OPEN.union(OFlags::NOFOLLOW);

/// How a directory below the root is opened, with [`RESOLVE`], which
/// refuses a symbolic link at any component, the last included, with
/// `ELOOP`. (`O_NOFOLLOW` would make that `ENOTDIR`.)
const BELOW_OPEN: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::CLOEXEC);

/// How anything below the root is reached: beneath the directory it is
/// opened from, and never through a symbolic link.
const RESOLVE: ResolveFlags = ResolveFlags::BENEATH
    .union(ResolveFlags::NO_SYMLINKS)
    .union(ResolveFlags::NO_MAGICLINKS);

/// How an install is done.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Options {
    /// Whether every file object, and the image, must have fs-verity. A
    /// root whose `/usr` is to be mounted needs [`Verity::Require`].
    pub verity: Verity,
    /// Whether `/etc` gets the owners the packages give it.
    pub owners: Owners,
}

/// What [`install`] did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Installed {
    /// The lock installed.
    pub lock: Lock,
    /// The generation's record.
    pub generation: Generation,
    /// The record's identity.
    pub record: Digest,
    /// Each package imported, in the lock's order.
    pub imported: Vec<Imported>,
    /// How many paths `/etc` got.
    pub etc: usize,
    /// How it was done.
    pub options: Options,
    /// The update packages found for the packages installed, which aren't
    /// applied yet (ORD-432).
    pub updates: Vec<Update>,
}

/// Whether a directory owned by `uid` may be trusted by user `me`: it is
/// theirs, or root's.
fn owner_ok(uid: u32, me: u32) -> bool {
    uid == me || uid == 0
}

/// Refuses a directory that someone other than its owner could change, or
/// that belongs to neither this user nor root.
fn check_dir(fd: &OwnedFd, what: &str) -> Result<(), Error> {
    let stat = sys::fstat(fd).map_err(|e| Error::Root(format!("checking {what}: {e}")))?;
    if stat.st_mode & 0o022 != 0 {
        return Err(Error::Root(format!(
            "{what} can be written by its group or others (mode {:o})",
            stat.st_mode & 0o7777
        )));
    }
    let me = rustix::process::geteuid().as_raw();
    if !owner_ok(stat.st_uid, me) {
        return Err(Error::Root(format!(
            "{what} belongs to user {}, not to this user ({me}) or root",
            stat.st_uid
        )));
    }
    Ok(())
}

/// Opens the directory `name` below `dir`, if it is there, and checks it.
fn open_checked(dir: &OwnedFd, name: &str, what: &str) -> Result<Option<OwnedFd>, Error> {
    match sys::openat2(dir, name, BELOW_OPEN, Mode::empty(), RESOLVE) {
        Ok(fd) => {
            check_dir(&fd, what)?;
            Ok(Some(fd))
        }
        Err(Errno::NOENT) => Ok(None),
        Err(Errno::NOTDIR) => Err(Error::Root(format!("{what} isn't a directory"))),
        Err(Errno::LOOP) => Err(Error::Root(format!("{what} is a symbolic link"))),
        Err(e) => Err(Error::Root(format!("opening {what}: {e}"))),
    }
}

/// Opens the directory `name` below `dir`, making it if it isn't there,
/// and checks it. True if it was made.
fn make_checked(dir: &OwnedFd, name: &str, what: &str) -> Result<(OwnedFd, bool), Error> {
    if let Some(fd) = open_checked(dir, name, what)? {
        return Ok((fd, false));
    }
    sys::mkdirat(dir, name, Mode::from_raw_mode(DIR_MODE))
        .map_err(|e| Error::Root(format!("making {what}: {e}")))?;
    sys::fsync(dir).map_err(|e| Error::Root(format!("syncing {what}'s parent: {e}")))?;
    let fd =
        open_checked(dir, name, what)?.ok_or_else(|| Error::Root(format!("{what} went away")))?;
    Ok((fd, true))
}

/// Whether the directory `dir` is empty.
fn is_empty(dir: &OwnedFd, what: &str) -> Result<bool, Error> {
    let listing = |e: Errno| Error::Root(format!("reading {what}: {e}"));
    for entry in sys::Dir::read_from(dir).map_err(listing)? {
        let name = entry.map_err(listing)?.file_name().to_bytes().to_vec();
        if name != b"." && name != b".." {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Refuses `name` in `dir` if it is there, whatever it is.
fn absent(dir: &OwnedFd, name: &str, shown: &str, why: &str) -> Result<(), Error> {
    match sys::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW) {
        Err(Errno::NOENT) => Ok(()),
        Ok(_) => Err(Error::Root(format!("{shown} is there{why}"))),
        Err(e) => Err(Error::Root(format!("checking {shown}: {e}"))),
    }
}

/// Checks the root: a directory nobody else may change, with no store,
/// nothing left by an interrupted install, and no `/etc` or an empty one.
fn check_root(fd: &OwnedFd, shown: &str) -> Result<(), Error> {
    let stat = sys::fstat(fd).map_err(|e| Error::Root(format!("checking {shown}: {e}")))?;
    if FileType::from_raw_mode(stat.st_mode) != FileType::Directory {
        return Err(Error::Root(format!("{shown} isn't a directory")));
    }
    check_dir(fd, shown)?;
    if let Some(etc) = open_checked(fd, "etc", &format!("{shown}/etc"))?
        && !is_empty(&etc, &format!("{shown}/etc"))?
    {
        return Err(Error::Root(format!(
            "{shown}/etc isn't empty: a first generation's /etc never replaces one"
        )));
    }
    let var = open_checked(fd, "var", &format!("{shown}/var"))?;
    let lib = match &var {
        Some(var) => open_checked(var, "lib", &format!("{shown}/var/lib"))?,
        None => None,
    };
    if let Some(lib) = lib {
        absent(&lib, STORE_NAME, &format!("{shown}/{STORE}"), " already")?;
        absent(
            &lib,
            NEW_STORE,
            &format!("{shown}/var/lib/{NEW_STORE}"),
            ": an earlier install was interrupted, so remove it first",
        )?;
    }
    Ok(())
}

/// Removes `name` in `dir` and everything below it, down to `depth`
/// levels: never through a symbolic link (a link is removed, not
/// followed), and never on another file system.
fn remove_tree<P: rustix::path::Arg + Copy>(
    dir: &OwnedFd,
    name: P,
    depth: usize,
) -> Result<(), Errno> {
    let Some(below) = depth.checked_sub(1) else {
        return Err(Errno::LOOP);
    };
    let child = sys::openat2(
        dir,
        name,
        BELOW_OPEN,
        Mode::empty(),
        RESOLVE.union(ResolveFlags::NO_XDEV),
    )?;
    let mut names: Vec<(CString, bool)> = Vec::new();
    for entry in sys::Dir::read_from(&child)? {
        let entry = entry?;
        let n = entry.file_name();
        if n == c"." || n == c".." {
            continue;
        }
        // Asked of the file itself, not the listing, which may not know.
        let stat = sys::statat(&child, n, AtFlags::SYMLINK_NOFOLLOW)?;
        let is_dir = FileType::from_raw_mode(stat.st_mode) == FileType::Directory;
        names.push((n.to_owned(), is_dir));
    }
    for (n, is_dir) in names {
        if is_dir {
            remove_tree(&child, n.as_c_str(), below)?;
        } else {
            sys::unlinkat(&child, n.as_c_str(), AtFlags::empty())?;
        }
    }
    sys::unlinkat(dir, name, AtFlags::REMOVEDIR)?;
    sys::fsync(dir)
}

/// What an install made below the root, to remove again if it fails.
struct Made<'a> {
    shown: &'a str,
    root: &'a OwnedFd,
    var: &'a OwnedFd,
    /// `var/lib`, once it is there.
    lib: Option<&'a OwnedFd>,
    /// Whether it made `var`, and `var/lib`.
    made: (bool, bool),
}

impl Made<'_> {
    /// Removes the new store, and `var/lib` and `var` if the install made
    /// them, and returns `error`; or, if something can't be removed,
    /// `error` and what is left.
    fn undo(&self, error: Error) -> Error {
        let shown = self.shown;
        let mut left = Vec::new();
        if let Some(lib) = self.lib
            && let Err(e) = remove_tree(lib, NEW_STORE, MAX_DEPTH)
            && e != Errno::NOENT
        {
            left.push(format!("{shown}/var/lib/{NEW_STORE} ({e})"));
        }
        let dirs = [
            (self.made.1, self.var, "lib", "var/lib"),
            (self.made.0, self.root, "var", "var"),
        ];
        for (made, parent, name, path) in dirs {
            if made && let Err(e) = sys::unlinkat(parent, name, AtFlags::REMOVEDIR) {
                left.push(format!("{shown}/{path} ({e})"));
            }
        }
        if left.is_empty() {
            error
        } else {
            Error::Unfinished {
                error: Box::new(error),
                left: left.join(", "),
            }
        }
    }
}

/// Installs what `request` asks for, from `source`, into the empty root
/// `root`, as its first generation.
///
/// # Errors
///
/// Returns an error, before writing anything, if `root` isn't a directory
/// this user may install into, already has a store or a non-empty `/etc`,
/// the request can't be met ([`Error::Solve`]), or a package a repository
/// offers fails its checks; and afterwards, having
/// removed what it wrote, if a package can't be imported, `/usr` or `/etc`
/// can't be composed, or the store, `/etc` or the root can't be written.
pub fn install(
    root: &Path,
    source: &Source<'_>,
    request: &Request,
    options: Options,
) -> Result<Installed, Error> {
    let shown = root.display().to_string();
    let fd = sys::open(root, ROOT_OPEN, Mode::empty())
        .map_err(|e| Error::Root(format!("opening {shown}: {e}")))?;
    install_at(fd, &shown, source, request, options)
}

/// [`install`] into the root `root`, already opened, which errors and
/// results call `shown`: a directory opened read-only, such as a file
/// system mounted with `fsmount` that has no path (ORD-231).
///
/// # Errors
///
/// As [`install`]'s, and if `root` isn't a directory.
pub fn install_at(
    root: OwnedFd,
    shown: &str,
    source: &Source<'_>,
    request: &Request,
    options: Options,
) -> Result<Installed, Error> {
    check_root(&root, shown)?;
    let shown = shown.to_owned();
    let resolved = source.resolve(request)?;
    let (var, made_var) = make_checked(&root, "var", &format!("{shown}/var"))?;
    let (lib, made_lib) = make_checked(&var, "lib", &format!("{shown}/var/lib")).map_err(|e| {
        let made = Made {
            shown: &shown,
            root: &root,
            var: &var,
            lib: None,
            made: (made_var, false),
        };
        made.undo(e)
    })?;
    let made = Made {
        shown: &shown,
        root: &root,
        var: &var,
        lib: Some(&lib),
        made: (made_var, made_lib),
    };
    let new_shown = format!("{shown}/var/lib/{NEW_STORE}");
    let store = Store::create_at(lib.as_fd(), NEW_STORE, &new_shown, options.verity)
        .map_err(|e| made.undo(e.into()))?;
    let (generation, record, imported, plan) =
        build(&store, &resolved).map_err(|e| made.undo(e))?;
    sys::renameat_with(&lib, NEW_STORE, &lib, STORE_NAME, RenameFlags::NOREPLACE)
        .and_then(|()| sys::fsync(&lib))
        .map_err(|e| {
            made.undo(Error::Root(format!(
                "placing the store at {shown}/{STORE}: {e}"
            )))
        })?;
    if let Err(e) = write_etc_at(&root, &shown, &plan, &store, options.owners) {
        let back = sys::renameat_with(&lib, STORE_NAME, &lib, NEW_STORE, RenameFlags::NOREPLACE);
        return Err(match back {
            Ok(()) => made.undo(e.into()),
            Err(why) => Error::Unfinished {
                error: Box::new(e.into()),
                left: format!("{shown}/{STORE} ({why})"),
            },
        });
    }
    Ok(Installed {
        lock: resolved.lock,
        generation,
        record,
        imported,
        etc: plan.entries().count(),
        options,
        updates: resolved.updates,
    })
}

/// Fills the new store under its lock: imports, the image, generation 1
/// and its refs. Returns them, and the plan for `/etc`.
fn build(
    store: &Store,
    resolved: &Resolved<'_>,
) -> Result<(Generation, Digest, Vec<Imported>, EtcPlan), Error> {
    let lock = &resolved.lock;
    let held = store.exclusive()?;
    let mut imported = Vec::with_capacity(lock.packages.len());
    for package in &lock.packages {
        imported.push(resolved.import(&held, package)?);
    }
    let accounts = Accounts::default();
    let image = compose(store, lock, &accounts)?;
    let plan = initial_etc(store, lock, &accounts)?;
    let (generation, record) = held.new_generation(lock, None, Some(&image))?;
    for name in [RefName::Current, RefName::Committed] {
        held.set_ref(name, generation.number)?;
    }
    Ok((generation, record, imported, plan))
}

#[cfg(test)]
mod tests;
