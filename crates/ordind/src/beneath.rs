// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! Opening what the daemon reads and keeps beneath the system's root
//! (ORD-430): never through a symbolic link, `/proc`'s magic links
//! included, and each directory on the way checked, since whoever can
//! change a directory can put another file in a checked one's place.
//!
//! A directory or file is trusted only if it belongs to root, or in tests
//! to the user the daemon runs as, and nobody else may write it. A secret
//! nobody else may read either. Everything is opened with `openat2`, one
//! name at a time, beneath the directory checked before it.

use std::fs::File;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::{Path, PathBuf};

use rustix::fs::{self as sys, FileType, Mode, OFlags, ResolveFlags};
use rustix::io::Errno;

/// What couldn't be read or kept, and where.
#[derive(Debug, thiserror::Error)]
pub enum InputError {
    /// It isn't there.
    #[error("{} is missing", .path.display())]
    Missing {
        /// Where.
        path: PathBuf,
    },
    /// It isn't safe to trust: of the wrong kind, owner or mode.
    #[error("{} {why}", .path.display())]
    Unsafe {
        /// Where.
        path: PathBuf,
        /// Why.
        why: String,
    },
    /// It is safe, and isn't what it must be.
    #[error("{}: {why}", .path.display())]
    Invalid {
        /// Where.
        path: PathBuf,
        /// Why.
        why: String,
    },
    /// Reading or writing it failed.
    #[error("{}: {doing}: {errno}", .path.display())]
    Io {
        /// Where.
        path: PathBuf,
        /// What was being done.
        doing: &'static str,
        /// How it failed.
        errno: Errno,
    },
}

impl InputError {
    pub(crate) fn io(path: &Path, doing: &'static str, errno: Errno) -> Self {
        Self::Io {
            path: path.to_owned(),
            doing,
            errno,
        }
    }

    fn unsafe_(path: &Path, why: impl Into<String>) -> Self {
        Self::Unsafe {
            path: path.to_owned(),
            why: why.into(),
        }
    }
}

/// How everything is opened: beneath the directory it is opened from,
/// never through a symbolic link.
pub const RESOLVE: ResolveFlags = ResolveFlags::BENEATH
    .union(ResolveFlags::NO_SYMLINKS)
    .union(ResolveFlags::NO_MAGICLINKS);

/// How a directory is opened.
const DIR: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::CLOEXEC)
    .union(OFlags::NOFOLLOW);

/// How a file is opened to be read: without blocking, so that a FIFO put
/// in its place is opened, and then refused, rather than waited on.
const READ: OFlags = OFlags::RDONLY
    .union(OFlags::CLOEXEC)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::NONBLOCK)
    .union(OFlags::NOCTTY);

/// Who may know what a file holds, and change it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kept {
    /// Anyone may read it; only its owner may change it.
    Public,
    /// Only its owner may read or change it.
    Secret,
}

/// Whether a file of `owner` may be trusted by the daemon running as `me`:
/// it is root's, or the daemon's own.
fn owner_ok(owner: u32, me: u32) -> bool {
    owner == 0 || owner == me
}

/// The mode bits that may not be set on something kept as `kept`.
fn forbidden(kept: Kept) -> u32 {
    match kept {
        Kept::Public => 0o022,
        Kept::Secret => 0o077,
    }
}

/// Refuses what `fd`, at `path`, is unless it is of `kind`, belongs to root
/// or `me`, and has none of `kept`'s forbidden mode bits.
pub fn check(
    fd: BorrowedFd<'_>,
    path: &Path,
    kind: FileType,
    me: u32,
    kept: Kept,
) -> Result<(), InputError> {
    let stat = sys::fstat(fd).map_err(|e| InputError::io(path, "checking it", e))?;
    let found = FileType::from_raw_mode(stat.st_mode);
    if found != kind {
        let what = match kind {
            FileType::Directory => "a directory",
            _ => "a regular file",
        };
        return Err(InputError::unsafe_(path, format!("isn't {what}")));
    }
    if !owner_ok(stat.st_uid, me) {
        return Err(InputError::unsafe_(
            path,
            format!("belongs to user {}, not root", stat.st_uid),
        ));
    }
    let mode = stat.st_mode & 0o7777;
    if mode & forbidden(kept) != 0 {
        let who = match kept {
            Kept::Public => "may be changed by others than its owner",
            Kept::Secret => "may be read or changed by others than its owner",
        };
        return Err(InputError::unsafe_(path, format!("{who} (mode {mode:o})")));
    }
    Ok(())
}

/// Opens `name`, one component, beneath `dir`, with `flags`. `path` is
/// where it is, for messages.
fn open(
    dir: BorrowedFd<'_>,
    name: &str,
    flags: OFlags,
    path: &Path,
) -> Result<OwnedFd, InputError> {
    sys::openat2(dir, name, flags, Mode::empty(), RESOLVE).map_err(|e| match e {
        Errno::NOENT => InputError::Missing {
            path: path.to_owned(),
        },
        // A symbolic link, or something that isn't a directory where one
        // is needed.
        Errno::LOOP | Errno::XDEV | Errno::NOTDIR => InputError::unsafe_(
            path,
            "isn't a directory or a regular file, or is reached through a symbolic link",
        ),
        e => InputError::io(path, "opening it", e),
    })
}

/// A directory opened and checked, and where it is.
#[derive(Debug)]
pub struct Dir {
    fd: OwnedFd,
    path: PathBuf,
}

impl Dir {
    /// Opens the directory at `path` as the root everything else is
    /// beneath, and checks it as every directory beneath it is checked.
    /// It is the daemon's `--root`, which only systemd gives.
    pub fn root(path: &Path, me: u32) -> Result<Self, InputError> {
        let fd = sys::open(path, DIR, Mode::empty())
            .map_err(|e| InputError::io(path, "opening it", e))?;
        check(fd.as_fd(), path, FileType::Directory, me, Kept::Public)?;
        Ok(Self {
            fd,
            path: path.to_owned(),
        })
    }

    /// Where it is.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Its descriptor.
    pub fn fd(&self) -> BorrowedFd<'_> {
        self.fd.as_fd()
    }

    /// Where `name` beneath it is.
    pub fn at(&self, name: &str) -> PathBuf {
        self.path.join(name)
    }

    /// Opens the directory `name`, one component, beneath it, and checks
    /// it is kept as `kept`.
    pub fn dir(&self, name: &str, me: u32, kept: Kept) -> Result<Self, InputError> {
        let path = self.at(name);
        let fd = open(self.fd(), name, DIR, &path)?;
        check(fd.as_fd(), &path, FileType::Directory, me, kept)?;
        Ok(Self { fd, path })
    }

    /// Opens the directories of `rel` in turn, each one component and
    /// checked as [`Dir::dir`] checks it. `rel` isn't empty.
    pub fn dirs(&self, rel: &[&str], me: u32, kept: Kept) -> Result<Self, InputError> {
        let mut at: Option<Self> = None;
        for name in rel {
            let next = at.as_ref().unwrap_or(self).dir(name, me, kept)?;
            at = Some(next);
        }
        at.ok_or_else(|| InputError::Invalid {
            path: self.path.clone(),
            why: "no directory beneath it was named".to_owned(),
        })
    }

    /// Opens the regular file `name`, one component, beneath it, to read,
    /// and checks it is kept as `kept`.
    pub fn file(&self, name: &str, me: u32, kept: Kept) -> Result<File, InputError> {
        let path = self.at(name);
        let fd = open(self.fd(), name, READ, &path)?;
        check(fd.as_fd(), &path, FileType::RegularFile, me, kept)?;
        Ok(File::from(fd))
    }
}

/// The error number of `e`, or `EIO` if it has none.
pub fn errno(e: &std::io::Error) -> Errno {
    Errno::from_io_error(e).unwrap_or(Errno::IO)
}

/// Reads all of `file`, at `path`, from its start, refusing it if it holds
/// more than `max` bytes.
pub fn read_at_most(file: &File, path: &Path, max: usize) -> Result<Vec<u8>, InputError> {
    use std::os::unix::fs::FileExt;
    let mut bytes = vec![0; max.saturating_add(1)];
    let mut have = 0;
    while have < bytes.len() {
        let Some(rest) = bytes.get_mut(have..) else {
            break;
        };
        match file.read_at(rest, u64::try_from(have).unwrap_or(u64::MAX)) {
            Ok(0) => break,
            Ok(n) => have += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => {
                return Err(InputError::io(path, "reading it", errno(&e)));
            }
        }
    }
    if have > max {
        return Err(InputError::Invalid {
            path: path.to_owned(),
            why: format!("holds more than {max} bytes"),
        });
    }
    bytes.truncate(have);
    Ok(bytes)
}

#[cfg(test)]
mod tests;
