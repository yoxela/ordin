// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! The initial `/etc` of a first generation (ORD-221).
//!
//! Packages never write `/etc`. Each config default ships in the package's
//! tree under `/usr/share/ordin/defaults/<name>/`, and the manifest's
//! `config` entries say where it goes. A first generation has no `/etc` to
//! merge with, so its `/etc` is the defaults, copied: [`initial_etc`]
//! plans the copy, and [`write_etc`] writes it. Every later generation
//! merges instead (ORD-530), at switch time.
//!
//! **Planning.** A `three-way` default must be a regular file, and a
//! `drop-in` default a directory, copied with everything in it (files and
//! directories only). A default must be in the declaring package's own
//! `/usr/share/ordin/defaults/<name>/`, in a facet the lock installs. The
//! directories above a target take their mode, owner, group and
//! attributes from the matching directories above its default, as long as
//! those are still the package's own defaults, and are otherwise
//! `root:root 0755`; such a made-up directory gives way to one a default
//! does give. Two packages may put the same thing at one path, and
//! anything else there is a conflict. A file that is setuid, setgid or
//! has capabilities is refused: no config file needs them, and `/etc` is
//! the admin's to change. Owners are numbered from [`Accounts`], as in
//! `/usr`.
//!
//! **Writing.** Everything is written into a new directory beside where
//! `/etc` goes, each file checked against both its digests as it is
//! copied from the store, and nothing is followed through a symbolic
//! link. Then that directory is renamed to `etc`, which succeeds only if
//! there is no `/etc` or it is empty: an existing `/etc` is never
//! overwritten or added to, and a crash leaves either no new `/etc` or all
//! of it. If anything fails, what was written is removed.

use std::collections::BTreeMap;
use std::fs::File;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::Path;

use ordin_composefs::Stat;
use ordin_core::PackageName;
use ordin_manifest::{Config, Merge};
use ordin_plan::Lock;
use ordin_store::Store;
use ordin_tree::{FileDigests, Kind, Tree};
use rustix::fs::{self as sys, AtFlags, Gid, Mode, OFlags, ResolveFlags, Uid, XattrFlags};
use rustix::io::Errno;

use crate::{Accounts, Error, read_package, stat};

/// Where config defaults are, under each package's name.
const DEFAULTS: &str = "/usr/share/ordin/defaults";

/// The mode, owner and group of a directory no default gives, and of
/// `/etc` itself.
const MADE_UP: Stat = Stat {
    mode: 0o755,
    uid: 0,
    gid: 0,
    xattrs: BTreeMap::new(),
};

/// The directory the new `/etc` is written in, beside where it goes.
pub const STAGING: &str = ".ordin-etc.new";

/// How directories are opened: read-only, never through a symbolic link.
const DIR_OPEN: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::CLOEXEC)
    .union(OFlags::NOFOLLOW);

/// How a new file is created: only if nothing is there.
const FILE_CREATE: OFlags = OFlags::WRONLY
    .union(OFlags::CREATE)
    .union(OFlags::EXCL)
    .union(OFlags::CLOEXEC)
    .union(OFlags::NOFOLLOW);

/// Paths below the staging directory stay below it, and no link is
/// followed.
const RESOLVE: ResolveFlags = ResolveFlags::BENEATH
    .union(ResolveFlags::NO_SYMLINKS)
    .union(ResolveFlags::NO_MAGICLINKS);

/// The mode a directory or file has until it is finished: its writer's
/// alone.
const WORKING_DIR: u32 = 0o700;
const WORKING_FILE: u32 = 0o600;

/// What an `/etc` path is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EtcKind {
    /// A directory.
    Dir,
    /// A regular file, copied from the store.
    File(FileDigests),
}

/// One path of the initial `/etc`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EtcEntry {
    /// What it is.
    pub kind: EtcKind,
    /// Its mode, owner, group and attributes.
    pub stat: Stat,
    /// The package whose config default it is, or above whose target it
    /// is.
    pub package: PackageName,
    /// A directory above a target that no default gives: `root:root 0755`.
    pub made_up: bool,
}

/// The initial `/etc`: every path in it, relative to it, parents first.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EtcPlan {
    entries: BTreeMap<String, EtcEntry>,
}

impl EtcPlan {
    /// Every path, relative to `/etc`, in order: a directory before what
    /// it holds.
    pub fn entries(&self) -> impl Iterator<Item = (&str, &EtcEntry)> {
        self.entries.iter().map(|(p, e)| (p.as_str(), e))
    }

    /// Adds `entry` at `path`, unless the same is there, or `entry` is a
    /// made-up directory and a directory is there. A made-up directory
    /// there gives way to a directory a default gives.
    fn add(&mut self, path: String, entry: EtcEntry) -> Result<(), Error> {
        let Some(there) = self.entries.get(&path) else {
            self.entries.insert(path, entry);
            return Ok(());
        };
        let dirs = there.kind == EtcKind::Dir && entry.kind == EtcKind::Dir;
        if (there.kind == entry.kind && there.stat == entry.stat) || (dirs && entry.made_up) {
            return Ok(());
        }
        if dirs && there.made_up {
            self.entries.insert(path, entry);
            return Ok(());
        }
        Err(Error::Conflict {
            path: format!("/etc/{path}"),
            first: there.package.clone(),
            second: entry.package,
        })
    }
}

/// Whether `path` is `dir` or below it.
pub(crate) fn within(dir: &str, path: &str) -> bool {
    path.strip_prefix(dir)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

/// A config default's error.
fn bad(package: &PackageName, path: &str, why: impl Into<String>) -> Error {
    Error::Default {
        package: package.clone(),
        path: path.to_owned(),
        why: why.into(),
    }
}

/// The `/etc` entry for the tree entry `kind` at `path` of `package`.
fn entry(
    accounts: &Accounts,
    package: &PackageName,
    path: &str,
    kind: &Kind,
) -> Result<EtcEntry, Error> {
    let (kind, stat) = match kind {
        Kind::Dir(d) => (
            EtcKind::Dir,
            stat(
                accounts,
                path,
                package,
                (&d.owner, &d.group),
                d.mode.value(),
                Some(&d.xattrs),
                None,
            )?,
        ),
        Kind::File(f) if f.mode.value() & 0o6000 != 0 => {
            return Err(bad(
                package,
                path,
                "is setuid or setgid, which no config file needs",
            ));
        }
        Kind::File(f) if f.capabilities.is_some() => {
            return Err(bad(
                package,
                path,
                "has file capabilities, which no config file needs",
            ));
        }
        Kind::File(f) => (
            EtcKind::File(FileDigests {
                size: f.size,
                content: f.content,
                fsverity: f.fsverity,
            }),
            stat(
                accounts,
                path,
                package,
                (&f.owner, &f.group),
                f.mode.value(),
                Some(&f.xattrs),
                None,
            )?,
        ),
        Kind::Symlink(_) => {
            return Err(bad(
                package,
                path,
                "is a symbolic link; a config default holds only files and directories",
            ));
        }
        Kind::HardLink(_) => {
            return Err(bad(
                package,
                path,
                "is a hard link; a config default holds only files and directories",
            ));
        }
    };
    Ok(EtcEntry {
        kind,
        stat,
        package: package.clone(),
        made_up: false,
    })
}

/// The paths of `trees`, and what each is.
pub(crate) fn own(trees: &[Tree]) -> BTreeMap<&str, &Kind> {
    trees
        .iter()
        .flat_map(|t| t.entries())
        .map(|e| (e.path.as_str(), &e.kind))
        .collect()
}

/// The config entry `config` of `package`, whose installed trees are
/// `own`, checked: its default and its target relative to `/etc`.
fn checked<'c>(
    package: &PackageName,
    own: &BTreeMap<&str, &Kind>,
    config: &'c Config,
) -> Result<(&'c str, &'c str), Error> {
    let default = config.default.as_str();
    let prefix = format!("{DEFAULTS}/{package}");
    if !within(&prefix, default) {
        return Err(bad(
            package,
            default,
            format!("isn't under the package's own {prefix}"),
        ));
    }
    let target = config.target.as_str();
    let relative = target
        .strip_prefix("/etc/")
        .ok_or_else(|| bad(package, target, "the target isn't under /etc"))?;
    let kind = own
        .get(default)
        .ok_or_else(|| bad(package, default, "isn't in the facets the lock installs"))?;
    match (config.merge, kind) {
        (Merge::ThreeWay, Kind::File(_)) | (Merge::DropIn, Kind::Dir(_)) => {}
        (Merge::ThreeWay, _) => {
            return Err(bad(
                package,
                default,
                "a three-way default is a regular file",
            ));
        }
        (Merge::DropIn, _) => {
            return Err(bad(package, default, "a drop-in default is a directory"));
        }
    }
    Ok((default, relative))
}

/// Whether the config entry `config` of `package`, whose installed trees
/// are `own`, puts `path` (absolute) in a first generation's `/etc`, as
/// [`initial_etc`] plans it: a copy of its default, or of something in it,
/// or a directory above its target. An entry `initial_etc` refuses puts
/// nothing there.
pub(crate) fn gives(
    package: &PackageName,
    own: &BTreeMap<&str, &Kind>,
    config: &Config,
    path: &str,
) -> bool {
    let Ok((default, relative)) = checked(package, own, config) else {
        return false;
    };
    let Some(path) = path.strip_prefix("/etc/") else {
        return false;
    };
    if within(relative, path) {
        return own.contains_key(format!("{default}{}", &path[relative.len()..]).as_str());
    }
    within(path, relative)
}

/// Adds the config entry `config` of `package`, whose installed trees
/// are `own`, to `plan`.
fn plan_config(
    plan: &mut EtcPlan,
    accounts: &Accounts,
    package: &PackageName,
    own: &BTreeMap<&str, &Kind>,
    config: &Config,
) -> Result<(), Error> {
    let (default, relative) = checked(package, own, config)?;
    let prefix = format!("{DEFAULTS}/{package}");
    // The default, and whatever a directory holds.
    for (path, kind) in own.iter().filter(|(p, _)| within(default, p)) {
        let at = format!("{relative}{}", &path[default.len()..]);
        plan.add(at, entry(accounts, package, path, kind)?)?;
    }
    // The directories above the target, from those above the default
    // while they are still this package's defaults.
    let (mut up, mut from) = (relative, default);
    while let Some((parent, _)) = up.rsplit_once('/') {
        from = from.rsplit_once('/').map_or("", |(p, _)| p);
        let made = match own.get(from) {
            Some(kind @ Kind::Dir(_)) if within(&prefix, from) => {
                entry(accounts, package, from, kind)?
            }
            _ => EtcEntry {
                kind: EtcKind::Dir,
                stat: MADE_UP,
                package: package.clone(),
                made_up: true,
            },
        };
        plan.add(parent.to_owned(), made)?;
        up = parent;
    }
    Ok(())
}

/// The initial `/etc` for `lock`: the config defaults of every package it
/// installs, planned from the store.
///
/// # Errors
///
/// Returns an error if a manifest or tree can't be read from the store, a
/// config default isn't what its entry says or is outside its package's
/// defaults, two packages put different things at one path, or an owner
/// has no number in `accounts`.
pub fn initial_etc(store: &Store, lock: &Lock, accounts: &Accounts) -> Result<EtcPlan, Error> {
    let mut plan = EtcPlan::default();
    for package in &lock.packages {
        let (manifest, trees) = read_package(store, package)?;
        let own = own(&trees);
        for config in &manifest.declares.config {
            plan_config(&mut plan, accounts, &package.name, &own, config)?;
        }
    }
    Ok(plan)
}

/// Whether [`write_etc`] gives each path the owner and group the plan
/// says. Only root can, for owners other than itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Owners {
    /// Set them: needs root, or the plan's owners to be the caller.
    Set,
    /// Leave every path owned by the caller.
    Leave,
}

fn failed(what: impl Into<String>, errno: Errno) -> Error {
    Error::Write {
        what: what.into(),
        source: errno.into(),
    }
}

/// Opens the directory `path` below `dir`.
fn open_dir(dir: BorrowedFd<'_>, path: &str) -> Result<OwnedFd, Error> {
    sys::openat2(dir, path, DIR_OPEN, Mode::empty(), RESOLVE)
        .map_err(|e| failed(format!("opening /etc/{path}"), e))
}

/// Gives the open `fd` its owner, attributes and mode, and syncs it. The
/// mode comes last, since changing the owner may clear setgid.
fn finish(fd: BorrowedFd<'_>, stat: &Stat, owners: Owners, label: &str) -> Result<(), Error> {
    if owners == Owners::Set {
        sys::fchown(
            fd,
            Some(Uid::from_raw(stat.uid)),
            Some(Gid::from_raw(stat.gid)),
        )
        .map_err(|e| failed(format!("setting the owner of {label}"), e))?;
    }
    for (name, value) in &stat.xattrs {
        sys::fsetxattr(fd, name.as_slice(), value, XattrFlags::CREATE)
            .map_err(|e| failed(format!("setting attributes of {label}"), e))?;
    }
    sys::fchmod(fd, Mode::from_raw_mode(u32::from(stat.mode)))
        .map_err(|e| failed(format!("setting the mode of {label}"), e))?;
    sys::fsync(fd).map_err(|e| failed(format!("syncing {label}"), e))
}

/// Writes every path of `plan` into `staging`: directories and files
/// first, then each directory's owner and mode, deepest first, so none is
/// closed to its writer while it is being filled, then `staging`'s own.
fn fill(staging: &OwnedFd, plan: &EtcPlan, store: &Store, owners: Owners) -> Result<(), Error> {
    for (path, e) in plan.entries() {
        let label = format!("/etc/{path}");
        let (parent, name) = match path.rsplit_once('/') {
            Some((parent, name)) => (Some(open_dir(staging.as_fd(), parent)?), name),
            None => (None, path),
        };
        let at = parent.as_ref().map_or(staging.as_fd(), AsFd::as_fd);
        match &e.kind {
            EtcKind::Dir => sys::mkdirat(at, name, Mode::from_raw_mode(WORKING_DIR))
                .map_err(|e| failed(format!("creating {label}"), e))?,
            EtcKind::File(digests) => {
                let fd = sys::openat2(
                    at,
                    name,
                    FILE_CREATE,
                    Mode::from_raw_mode(WORKING_FILE),
                    RESOLVE,
                )
                .map_err(|e| failed(format!("creating {label}"), e))?;
                let mut file = File::from(fd);
                store.copy_file(digests, &mut file)?;
                finish(file.as_fd(), &e.stat, owners, &label)?;
            }
        }
    }
    for (path, e) in plan.entries.iter().rev() {
        if e.kind == EtcKind::Dir {
            let fd = open_dir(staging.as_fd(), path)?;
            finish(fd.as_fd(), &e.stat, owners, &format!("/etc/{path}"))?;
        }
    }
    finish(staging.as_fd(), &MADE_UP, owners, "/etc")
}

/// Removes what [`fill`] wrote of `plan` in `staging`, and `staging`.
/// Directories are opened to their writer again first, since a finished
/// one may be closed to it. Errors are ignored: there is an error to
/// report already, and what can't be removed is in the staging directory,
/// which the next attempt refuses to reuse.
fn clean(root: &OwnedFd, staging: &OwnedFd, plan: &EtcPlan) {
    let _ = sys::fchmod(staging, Mode::from_raw_mode(WORKING_DIR));
    for (path, e) in plan.entries() {
        if e.kind == EtcKind::Dir
            && let Ok(fd) = open_dir(staging.as_fd(), path)
        {
            let _ = sys::fchmod(&fd, Mode::from_raw_mode(WORKING_DIR));
        }
    }
    for (path, e) in plan.entries.iter().rev() {
        let flags = if e.kind == EtcKind::Dir {
            AtFlags::REMOVEDIR
        } else {
            AtFlags::empty()
        };
        let _ = sys::unlinkat(staging, path.as_str(), flags);
    }
    let _ = sys::unlinkat(root, STAGING, AtFlags::REMOVEDIR);
}

/// Writes `plan` as `root`'s `/etc`, with file content from `store`.
///
/// `root` must be a directory, not a symbolic link, with no `etc` in it or
/// an empty one. The new `/etc` is written in [`STAGING`] beside it and
/// renamed into place, so `root` gets all of it or none of it; on an
/// error, what was written is removed.
///
/// # Errors
///
/// Returns an error if `root` can't be opened, [`STAGING`] is there
/// already (left by an attempt that couldn't clean up), `root` has an
/// `etc` that isn't an empty directory, a file in the store isn't what
/// the plan says, or a system call fails, such as setting an owner
/// without root.
pub fn write_etc(root: &Path, plan: &EtcPlan, store: &Store, owners: Owners) -> Result<(), Error> {
    let shown = root.display().to_string();
    let root = sys::open(root, DIR_OPEN, Mode::empty())
        .map_err(|e| failed(format!("opening {shown}"), e))?;
    write_etc_at(&root, &shown, plan, store, owners)
}

/// [`write_etc`], into the directory open as `root`, which `shown` names
/// in errors.
///
/// # Errors
///
/// As [`write_etc`].
pub fn write_etc_at(
    root: &OwnedFd,
    shown: &str,
    plan: &EtcPlan,
    store: &Store,
    owners: Owners,
) -> Result<(), Error> {
    match sys::mkdirat(root, STAGING, Mode::from_raw_mode(WORKING_DIR)) {
        Ok(()) => {}
        Err(Errno::EXIST) => return Err(Error::Staging(format!("{shown}/{STAGING}"))),
        Err(e) => return Err(failed(format!("creating {shown}/{STAGING}"), e)),
    }
    let staging = sys::openat2(root, STAGING, DIR_OPEN, Mode::empty(), RESOLVE)
        .map_err(|e| failed(format!("opening {shown}/{STAGING}"), e))?;
    let renamed = fill(&staging, plan, store, owners).and_then(|()| {
        sys::renameat(root, STAGING, root, "etc").map_err(|e| match e {
            Errno::NOTEMPTY | Errno::EXIST | Errno::NOTDIR => {
                Error::EtcExists(format!("{shown}/etc"))
            }
            e => failed(format!("renaming {shown}/{STAGING} to etc"), e),
        })
    });
    if let Err(e) = renamed {
        clean(root, &staging, plan);
        return Err(e);
    }
    sys::fsync(root).map_err(|e| failed(format!("syncing {shown}"), e))
}

#[cfg(test)]
mod tests;
