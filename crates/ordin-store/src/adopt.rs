// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! Taking in what a helper wrote (ORD-431).
//!
//! An unpack helper writes the files it put together, and checked, into a
//! directory it was lent, as its own user. Only this process writes the
//! store, so each file is taken in from there, and believed only once the
//! kernel has measured it:
//!
//! 1. [`take_back`] makes the directory this user's again, kept from
//!    everyone else, whatever mode the helper left it with. Nothing of the
//!    helper's user can reach it or anything in it after that.
//! 2. [`Store::adopt_file`] takes each file: a regular file with one link
//!    and no extended attributes, the size expected, made this user's,
//!    with fs-verity enabled and measured as the digest expected, before
//!    it is renamed into `objects/files/`.
//!
//! The process that does this may have no way past a file's mode: as
//! `ordind` under its unit, root has no `CAP_DAC_OVERRIDE` or
//! `CAP_FOWNER`. So a directory or file is first reached by path only,
//! which needs no permission on it, and made this user's through that
//! descriptor, which needs only `CAP_CHOWN` for someone else's; its mode
//! is then set by its name, the one step that uses the name, in a
//! directory nobody else may write.

use std::os::fd::{AsFd, BorrowedFd, OwnedFd};

use ordin_core::Algorithm;
use ordin_tree::FileDigests;
use rustix::fs::{self as sys, AtFlags, FileType, Gid, Mode, OFlags, RenameFlags, Stat, Uid};
use rustix::io::Errno;

use crate::error::Error;
use crate::object::{
    Added, ENABLING_MODE, OBJECT_OPEN, digests_of, file_label, open_object, require, same, split,
};
use crate::{RESOLVE, Store, make_dir};

/// How a directory or file is first reached: by path only, never through
/// a symbolic link.
const REACH: OFlags = OFlags::PATH.union(OFlags::CLOEXEC).union(OFlags::NOFOLLOW);

/// How a directory taken back is opened.
const DIR_READ: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::CLOEXEC)
    .union(OFlags::NOFOLLOW);

/// The mode of a directory taken back.
const KEPT: u32 = 0o700;

/// This process's user and group.
fn me() -> (Uid, Gid) {
    (rustix::process::geteuid(), rustix::process::getegid())
}

/// Reaches `name` in `dir` by path only, and refuses a symbolic link or a
/// path that leaves `dir`.
fn reach(dir: BorrowedFd<'_>, name: &str, shown: &str) -> Result<(OwnedFd, Stat), Error> {
    let fd = sys::openat2(dir, name, REACH, Mode::empty(), RESOLVE).map_err(|e| match e {
        Errno::LOOP | Errno::XDEV => Error::Unsafe(format!(
            "{shown} is a symbolic link, is reached through one, or is outside its directory"
        )),
        e => Error::io(format!("reaching {shown}"), e),
    })?;
    let stat = sys::fstat(&fd).map_err(|e| Error::io(format!("checking {shown}"), e))?;
    Ok((fd, stat))
}

/// Takes back the directory `name` in `parent`, which another user may
/// have had, and opens it: it is made this user's, with mode 0700, so only
/// this user can reach it or anything in it from then on.
///
/// `parent` must be a directory that only this user, or root, may write,
/// so nobody else can put another directory in the place of `name`.
///
/// # Errors
///
/// `name` isn't a directory, is a symbolic link, changes while it is taken
/// back, or a system call fails.
pub fn take_back(parent: BorrowedFd<'_>, name: &str) -> Result<OwnedFd, Error> {
    let (reached, first) = reach(parent, name, name)?;
    if FileType::from_raw_mode(first.st_mode) != FileType::Directory {
        return Err(Error::Unsafe(format!("{name} isn't a directory")));
    }
    let (uid, gid) = me();
    sys::chownat(&reached, "", Some(uid), Some(gid), AtFlags::EMPTY_PATH)
        .map_err(|e| Error::io(format!("taking {name} back"), e))?;
    sys::chmodat(parent, name, Mode::from_raw_mode(KEPT), AtFlags::empty())
        .map_err(|e| Error::io(format!("keeping {name} from others"), e))?;
    let fd = sys::openat2(&reached, ".", DIR_READ, Mode::empty(), RESOLVE)
        .map_err(|e| Error::io(format!("opening {name}"), e))?;
    let opened = sys::fstat(&fd).map_err(|e| Error::io(format!("checking {name}"), e))?;
    if !kept(&first, &opened, uid, gid) {
        return Err(Error::Unsafe(format!(
            "{name} changed while it was being taken back"
        )));
    }
    Ok(fd)
}

/// Whether `opened` is the inode `first` was, and belongs to `uid` and
/// `gid`: what a file or directory taken must be once it is reopened.
fn owned(first: &Stat, opened: &Stat, uid: Uid, gid: Gid) -> bool {
    same(first, opened) && opened.st_uid == uid.as_raw() && opened.st_gid == gid.as_raw()
}

/// Whether `opened` is the directory `first` was, taken back: owned so,
/// with mode 0700.
fn kept(first: &Stat, opened: &Stat, uid: Uid, gid: Gid) -> bool {
    owned(first, opened, uid, gid) && opened.st_mode & 0o7777 == KEPT
}

/// Refuses what isn't a regular file with one link, of `size` bytes.
fn one_file(stat: &Stat, size: u64, shown: &str) -> Result<(), Error> {
    if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile {
        return Err(Error::Unsafe(format!("{shown} isn't a regular file")));
    }
    if stat.st_nlink != 1 {
        return Err(Error::Unsafe(format!(
            "{shown} has {} links, not one",
            stat.st_nlink
        )));
    }
    if u64::try_from(stat.st_size).ok() != Some(size) {
        return Err(Error::Mismatch(format!(
            "{shown} is {} bytes, not {size}",
            stat.st_size
        )));
    }
    Ok(())
}

impl Store {
    /// Takes the file `name` in `dir`, which another user wrote, into the
    /// store as the file object `expected` (ORD-431). It must be a regular
    /// file with one link and no extended attributes, of the size
    /// expected; it is made this user's, its content synced, and fs-verity
    /// enabled on it, which fails while anyone still has it open for
    /// writing. The kernel must measure the digest expected; where the
    /// store allows a file system without fs-verity, both digests are
    /// computed from its bytes instead. Only then is it renamed into
    /// place. If the object is there already, that is checked, and `name`
    /// is removed.
    ///
    /// `dir` must have been taken back first ([`take_back`]), so that
    /// nobody else can reach it, or change what is in it, while this runs.
    ///
    /// # Errors
    ///
    /// `name` isn't such a file, its content isn't what was expected, the
    /// store requires fs-verity and the file system can't enable it, it is
    /// on another file system, or a system call fails. `name` is left
    /// where it was.
    pub fn adopt_file(
        &self,
        dir: BorrowedFd<'_>,
        name: &str,
        expected: &FileDigests,
    ) -> Result<Added, Error> {
        require(&expected.fsverity, Algorithm::Sha256)?;
        require(&expected.content, Algorithm::Blake3)?;
        let label = file_label(expected);
        let shown = format!("{name}, for {label}");
        let (reached, first) = reach(dir, name, &shown)?;
        one_file(&first, expected.size, &shown)?;
        let (uid, gid) = me();
        sys::chownat(&reached, "", Some(uid), Some(gid), AtFlags::EMPTY_PATH)
            .map_err(|e| Error::io(format!("taking {shown}"), e))?;
        // Enabling fs-verity needs its owner to be allowed to write it.
        sys::chmodat(
            dir,
            name,
            Mode::from_raw_mode(ENABLING_MODE),
            AtFlags::empty(),
        )
        .map_err(|e| Error::io(format!("setting {shown}'s mode"), e))?;
        let fd = sys::openat2(dir, name, OBJECT_OPEN, Mode::empty(), RESOLVE)
            .map_err(|e| Error::io(format!("opening {shown}"), e))?;
        let opened = sys::fstat(&fd).map_err(|e| Error::io(format!("checking {shown}"), e))?;
        if !owned(&first, &opened, uid, gid) {
            return Err(Error::Unsafe(format!(
                "{shown} changed while it was being taken"
            )));
        }
        one_file(&opened, expected.size, &shown)?;
        let attributes = sys::flistxattr_query(&fd)
            .map_err(|e| Error::io(format!("listing {shown}'s extended attributes"), e))?;
        if attributes != 0 {
            return Err(Error::Unsafe(format!("{shown} has extended attributes")));
        }

        let (prefix, rest) = split(&expected.fsverity);
        let objects = make_dir(&self.files, &prefix, &format!("objects/files/{prefix}/"))?;
        if let Some(there) = open_object(&objects, &rest, &label)? {
            let added = self.check_file(&there, expected, &label)?;
            sys::unlinkat(dir, name, AtFlags::empty())
                .map_err(|e| Error::io(format!("removing {shown}"), e))?;
            return Ok(added);
        }
        sys::fsync(&fd).map_err(|e| Error::io(format!("syncing {shown}"), e))?;
        let verity = self.enable(&fd, expected, &shown)?;
        if !verity {
            let got = digests_of(fd.as_fd(), expected.size, &shown)?;
            if got != *expected {
                return Err(Error::Mismatch(format!(
                    "{shown} has BLAKE3 {} and fs-verity {}, not {} and {}",
                    got.content, got.fsverity, expected.content, expected.fsverity
                )));
            }
        }
        Self::seal(&fd, &shown)?;
        match sys::renameat_with(dir, name, &objects, &rest, RenameFlags::NOREPLACE) {
            Ok(()) => {}
            Err(Errno::EXIST) => {
                // Another process added it first; check what is there.
                let there = open_object(&objects, &rest, &label)?
                    .ok_or_else(|| Error::Unsafe(format!("{label} was there, and then wasn't")))?;
                let added = self.check_file(&there, expected, &label)?;
                sys::unlinkat(dir, name, AtFlags::empty())
                    .map_err(|e| Error::io(format!("removing {shown}"), e))?;
                return Ok(added);
            }
            Err(Errno::XDEV) => {
                return Err(Error::Unsafe(format!(
                    "{shown} is on another file system than the store"
                )));
            }
            Err(e) => return Err(Error::io(format!("moving {shown} into place"), e)),
        }
        let placed = open_object(&objects, &rest, &label)?
            .ok_or_else(|| Error::Unsafe(format!("{label} was moved, and then wasn't there")))?;
        let placed = sys::fstat(&placed).map_err(|e| Error::io(format!("checking {label}"), e))?;
        if !same(&opened, &placed) {
            return Err(Error::Unsafe(format!(
                "moving {shown} into place placed another file"
            )));
        }
        sys::fsync(&objects)
            .map_err(|e| Error::io(format!("syncing objects/files/{prefix}/"), e))?;
        sys::fsync(dir).map_err(|e| Error::io(format!("syncing {name}'s directory"), e))?;
        Ok(Added { new: true, verity })
    }
}

#[cfg(test)]
mod tests;
