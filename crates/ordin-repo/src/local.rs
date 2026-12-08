// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! A repository in a local directory.
//!
//! Everything is reached from the directory's descriptor, beneath it and
//! never through a symbolic link. Each file is written under a temporary
//! name in its own directory, flushed, renamed into place and its
//! directory flushed, so a crash leaves either the whole file or none of
//! it. The repository's lock is held for as long as the [`LocalDir`] is.

use std::ffi::CString;
use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::{AsFd, OwnedFd};
use std::path::{Path, PathBuf};

use jiff::Timestamp;
use rustix::fs::{
    self as sys, AtFlags, FileType, FlockOperation, Mode, OFlags, RenameFlags, ResolveFlags,
    StatxFlags,
};
use rustix::io::Errno;

use crate::error::Error;
use crate::layout::{CHUNKS, LOCK, METADATA, OBJECTS, RepoPath, SNAPSHOTS, TEMP_PREFIX, dir_ok};
use crate::output::{Created, Kind, Listed, Output};

/// A file's mode: anyone may read a repository.
const FILE_MODE: u32 = 0o644;
/// A directory's mode.
const DIR_MODE: u32 = 0o755;
/// The lock's mode.
const LOCK_MODE: u32 = 0o600;

/// How a directory is opened.
const DIR_OPEN: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::CLOEXEC);

/// How anything below the repository's directory is reached: beneath the
/// directory it is opened from, and never through a symbolic link.
const RESOLVE: ResolveFlags = ResolveFlags::BENEATH
    .union(ResolveFlags::NO_SYMLINKS)
    .union(ResolveFlags::NO_MAGICLINKS);

/// What listing a directory needs to know about each name.
const DETAILS: StatxFlags = StatxFlags::TYPE
    .union(StatxFlags::SIZE)
    .union(StatxFlags::MTIME);

/// Refuses an answer from the kernel that lacks part of [`DETAILS`]: a
/// file whose time is missing must never seem old enough to remove.
fn require_details(mask: u32, shown: &str) -> Result<(), Error> {
    if StatxFlags::from_bits_retain(mask).contains(DETAILS) {
        Ok(())
    } else {
        Err(io(
            shown,
            "the kernel didn't give its type, size and modification time",
        ))
    }
}

/// How many random letters a temporary name has.
const TEMP_LETTERS: usize = 16;

/// A repository in a local directory, locked for as long as it is held.
#[derive(Debug)]
pub struct LocalDir {
    dir: OwnedFd,
    path: PathBuf,
    _lock: OwnedFd,
}

fn io(path: impl std::fmt::Display, e: impl std::fmt::Display) -> Error {
    Error::Io {
        path: path.to_string(),
        why: e.to_string(),
    }
}

/// Refuses a directory that someone other than its owner could change, or
/// that belongs to neither this user nor root.
fn check_dir(fd: &OwnedFd, shown: &str) -> Result<(), Error> {
    let stat = sys::fstat(fd).map_err(|e| io(shown, e))?;
    if stat.st_mode & 0o022 != 0 {
        return Err(Error::Repo(format!(
            "{shown}: can be written by its group or others (mode {:o}), so it can't be published from safely",
            stat.st_mode & 0o7777
        )));
    }
    let me = rustix::process::geteuid().as_raw();
    if stat.st_uid != me && stat.st_uid != 0 {
        return Err(Error::Repo(format!(
            "{shown}: belongs to user {}, not to this user ({me}) or root",
            stat.st_uid
        )));
    }
    Ok(())
}

/// A temporary name: [`TEMP_PREFIX`] and random letters.
fn temp_name() -> Result<String, Error> {
    let mut random = [0u8; TEMP_LETTERS];
    getrandom::fill(&mut random).map_err(|e| Error::Repo(format!("no random bytes: {e}")))?;
    let letters: String = random.iter().map(|b| char::from(b'a' + b % 26)).collect();
    Ok(format!("{TEMP_PREFIX}{letters}"))
}

/// The names in `dir` other than `.` and `..`, and whether each is a
/// directory (not through a symbolic link).
fn list(dir: &OwnedFd) -> Result<Vec<(CString, bool)>, Errno> {
    let mut names = Vec::new();
    for entry in sys::Dir::read_from(dir)? {
        let entry = entry?;
        let name = entry.file_name();
        if name == c"." || name == c".." {
            continue;
        }
        let stat = sys::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW)?;
        let is_dir = FileType::from_raw_mode(stat.st_mode) == FileType::Directory;
        names.push((name.to_owned(), is_dir));
    }
    Ok(names)
}

/// Each part of the relative directory `dir`, with the path up to it.
fn parts(dir: &str) -> impl Iterator<Item = (&str, &str)> {
    dir.split('/').scan(0, move |end, part| {
        *end += part.len();
        let walked = dir.get(..*end).unwrap_or(dir);
        *end += 1;
        Some((part, walked))
    })
}

/// The directory `part` in `parent`, if it is there.
fn open_part(
    parent: std::os::fd::BorrowedFd<'_>,
    part: &str,
    walked: &str,
) -> Result<Option<OwnedFd>, Error> {
    match sys::openat2(parent, part, DIR_OPEN, Mode::empty(), RESOLVE) {
        Ok(fd) => Ok(Some(fd)),
        Err(Errno::NOENT) => Ok(None),
        Err(Errno::LOOP | Errno::NOTDIR) => Err(io(walked, "isn't a directory")),
        Err(e) => Err(io(walked, e)),
    }
}

impl LocalDir {
    /// Opens the repository at `path` to publish to: takes its lock, and
    /// removes the temporary files an interrupted publish left.
    ///
    /// # Errors
    ///
    /// `path` isn't a directory (a symbolic link to one isn't taken),
    /// others can write to it, another publish holds its lock, or it
    /// couldn't be read.
    pub fn open(path: &Path) -> Result<Self, Error> {
        let dir = Self::lock(path)?;
        dir.sweep()?;
        Ok(dir)
    }

    /// Opens the repository at `path` and takes its lock, leaving every
    /// file as it is: for a look that must change nothing, such as a dry
    /// run of garbage collection.
    ///
    /// # Errors
    ///
    /// As for [`open`](Self::open).
    pub fn inspect(path: &Path) -> Result<Self, Error> {
        Self::lock(path)
    }

    /// Opens the empty directory `path` to make a repository in, and takes
    /// its lock.
    ///
    /// # Errors
    ///
    /// As for [`open`](Self::open), and the directory holds anything.
    pub fn create(path: &Path) -> Result<Self, Error> {
        let dir = Self::lock(path)?;
        let names = list(&dir.dir).map_err(|e| io(path.display(), e))?;
        if let Some((name, _)) = names.iter().find(|(n, _)| n.as_bytes() != LOCK.as_bytes()) {
            return Err(Error::Repo(format!(
                "{}: isn't empty (it holds {}); a repository is made in an empty directory",
                path.display(),
                name.to_string_lossy()
            )));
        }
        Ok(dir)
    }

    fn lock(path: &Path) -> Result<Self, Error> {
        let shown = path.display().to_string();
        let dir = sys::open(path, DIR_OPEN.union(OFlags::NOFOLLOW), Mode::empty()).map_err(
            |e| match e {
                Errno::LOOP | Errno::NOTDIR => Error::Repo(format!(
                    "{shown}: isn't a directory (a symbolic link isn't followed)"
                )),
                e => io(&shown, e),
            },
        )?;
        check_dir(&dir, &shown)?;
        // The metadata is loaded by its path, so the path must be this
        // directory's.
        let absolute = std::fs::canonicalize(path).map_err(|e| io(&shown, e))?;
        let (a, b) = (
            sys::fstat(&dir).map_err(|e| io(&shown, e))?,
            sys::stat(&absolute).map_err(|e| io(&shown, e))?,
        );
        if (a.st_dev, a.st_ino) != (b.st_dev, b.st_ino) {
            return Err(Error::Repo(format!("{shown}: changed while it was opened")));
        }
        let lock = sys::openat2(
            &dir,
            LOCK,
            OFlags::RDWR
                .union(OFlags::CREATE)
                .union(OFlags::CLOEXEC)
                .union(OFlags::NOFOLLOW),
            Mode::from_raw_mode(LOCK_MODE),
            RESOLVE,
        )
        .map_err(|e| io(format!("{shown}/{LOCK}"), e))?;
        match sys::flock(&lock, FlockOperation::NonBlockingLockExclusive) {
            Ok(()) => {}
            Err(Errno::WOULDBLOCK) => {
                return Err(Error::Repo(format!(
                    "{shown}: another publish holds the repository's lock"
                )));
            }
            Err(e) => return Err(io(format!("{shown}/{LOCK}"), e)),
        }
        Ok(Self {
            dir,
            path: absolute,
            _lock: lock,
        })
    }

    /// The directory `dir` below the repository, if it is there.
    fn open_dir(&self, dir: &str) -> Result<Option<OwnedFd>, Error> {
        let mut at = self.dir.try_clone().map_err(|e| io(dir, e))?;
        for (part, walked) in parts(dir) {
            match open_part(at.as_fd(), part, walked)? {
                Some(fd) => at = fd,
                None => return Ok(None),
            }
        }
        Ok(Some(at))
    }

    /// The directory `dir` below the repository, made if it isn't there.
    fn make_dir(&self, dir: &str) -> Result<OwnedFd, Error> {
        let mut at = self.dir.try_clone().map_err(|e| io(dir, e))?;
        for (part, walked) in parts(dir) {
            let parent = at.as_fd();
            let fd = match open_part(parent, part, walked)? {
                Some(fd) => fd,
                None => {
                    match sys::mkdirat(parent, part, Mode::from_raw_mode(DIR_MODE)) {
                        Ok(()) | Err(Errno::EXIST) => {}
                        Err(e) => return Err(io(walked, e)),
                    }
                    sys::fsync(parent).map_err(|e| io(walked, e))?;
                    open_part(parent, part, walked)?
                        .ok_or_else(|| io(walked, "was removed as it was made"))?
                }
            };
            at = fd;
        }
        Ok(at)
    }

    /// Writes `bytes` to a new temporary file in `dir`, flushed to disk.
    /// Returns its name.
    fn write_temp(dir: &OwnedFd, path: &RepoPath, bytes: &[u8]) -> Result<String, Error> {
        let name = temp_name()?;
        let fd = sys::openat2(
            dir,
            name.as_str(),
            OFlags::WRONLY
                .union(OFlags::CREATE)
                .union(OFlags::EXCL)
                .union(OFlags::CLOEXEC)
                .union(OFlags::NOFOLLOW),
            Mode::from_raw_mode(FILE_MODE),
            RESOLVE,
        )
        .map_err(|e| io(path, e))?;
        let written = (|| {
            sys::fchmod(&fd, Mode::from_raw_mode(FILE_MODE))?;
            let mut file = File::from(fd);
            file.write_all(bytes)?;
            file.sync_all()
        })();
        if let Err(e) = written {
            let _ = sys::unlinkat(dir, name.as_str(), AtFlags::empty());
            return Err(io(path, e));
        }
        Ok(name)
    }

    /// Moves the temporary file `temp` in `dir` to `path`'s name, and
    /// flushes the directory. `Ok(false)` if `NOREPLACE` and the name is
    /// taken; the temporary file is removed then, and on any error.
    fn rename(
        dir: &OwnedFd,
        temp: &str,
        path: &RepoPath,
        flags: RenameFlags,
    ) -> Result<bool, Error> {
        match sys::renameat_with(dir, temp, dir, path.name(), flags) {
            Ok(()) => {
                sys::fsync(dir).map_err(|e| io(path, e))?;
                Ok(true)
            }
            Err(e) => {
                let _ = sys::unlinkat(dir, temp, AtFlags::empty());
                match e {
                    Errno::EXIST => Ok(false),
                    e => Err(io(path, e)),
                }
            }
        }
    }

    /// Removes the temporary files in `dir`, and returns the directories in
    /// it.
    fn sweep_dir(dir: &OwnedFd, shown: &str) -> Result<Vec<CString>, Error> {
        let mut dirs = Vec::new();
        for (name, is_dir) in list(dir).map_err(|e| io(shown, e))? {
            if is_dir {
                dirs.push(name);
            } else if name.as_bytes().starts_with(TEMP_PREFIX.as_bytes()) {
                sys::unlinkat(dir, name.as_c_str(), AtFlags::empty())
                    .map_err(|e| io(format!("{shown}/{}", name.to_string_lossy()), e))?;
            }
        }
        Ok(dirs)
    }

    /// Removes every temporary file an interrupted publish could have left:
    /// in the repository's own directory, `metadata/`, `snapshots/`, and
    /// each directory of objects and chunks.
    fn sweep(&self) -> Result<(), Error> {
        Self::sweep_dir(&self.dir, ".")?;
        for top in [METADATA, SNAPSHOTS] {
            if let Some(d) = self.open_dir(top)? {
                Self::sweep_dir(&d, top)?;
            }
        }
        for (top, depth) in [(OBJECTS, 1), (CHUNKS, 2)] {
            let Some(d) = self.open_dir(top)? else {
                continue;
            };
            let mut level = vec![(d, top.to_owned())];
            for _ in 0..=depth {
                let mut next = Vec::new();
                for (d, shown) in &level {
                    for name in Self::sweep_dir(d, shown)? {
                        let shown = format!("{shown}/{}", name.to_string_lossy());
                        let child =
                            sys::openat2(d, name.as_c_str(), DIR_OPEN, Mode::empty(), RESOLVE)
                                .map_err(|e| io(&shown, e))?;
                        next.push((child, shown));
                    }
                }
                level = next;
            }
        }
        Ok(())
    }
}

impl Output for LocalDir {
    fn root(&self) -> &Path {
        &self.path
    }

    fn read(&mut self, path: &RepoPath, max: u64) -> Result<Option<Vec<u8>>, Error> {
        let Some(dir) = self.open_dir(path.dir())? else {
            return Ok(None);
        };
        let fd = match sys::openat2(
            &dir,
            path.name(),
            OFlags::RDONLY.union(OFlags::CLOEXEC),
            Mode::empty(),
            RESOLVE,
        ) {
            Ok(fd) => fd,
            Err(Errno::NOENT) => return Ok(None),
            Err(Errno::LOOP) => return Err(io(path, "is a symbolic link")),
            Err(e) => return Err(io(path, e)),
        };
        let stat = sys::fstat(&fd).map_err(|e| io(path, e))?;
        if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile {
            return Err(io(path, "isn't a regular file"));
        }
        let too_large = || io(path, format!("is larger than {max} bytes"));
        if u64::try_from(stat.st_size).unwrap_or(u64::MAX) > max {
            return Err(too_large());
        }
        let mut bytes = Vec::new();
        File::from(fd)
            .take(max.saturating_add(1))
            .read_to_end(&mut bytes)
            .map_err(|e| io(path, e))?;
        if bytes.len() as u64 > max {
            return Err(too_large());
        }
        Ok(Some(bytes))
    }

    fn exists(&mut self, path: &RepoPath) -> Result<bool, Error> {
        let Some(dir) = self.open_dir(path.dir())? else {
            return Ok(false);
        };
        match sys::statat(&dir, path.name(), AtFlags::SYMLINK_NOFOLLOW) {
            Ok(_) => Ok(true),
            Err(Errno::NOENT) => Ok(false),
            Err(e) => Err(io(path, e)),
        }
    }

    fn create(&mut self, path: &RepoPath, bytes: &[u8]) -> Result<Created, Error> {
        let dir = self.make_dir(path.dir())?;
        let temp = Self::write_temp(&dir, path, bytes)?;
        if Self::rename(&dir, &temp, path, RenameFlags::NOREPLACE)? {
            Ok(Created::Written)
        } else {
            Ok(Created::Existed)
        }
    }

    fn replace(&mut self, path: &RepoPath, bytes: &[u8]) -> Result<(), Error> {
        let dir = self.make_dir(path.dir())?;
        let temp = Self::write_temp(&dir, path, bytes)?;
        Self::rename(&dir, &temp, path, RenameFlags::empty()).map(|_| ())
    }

    fn list(&mut self, dir: &str) -> Result<Vec<Listed>, Error> {
        if !dir_ok(dir) {
            return Err(Error::Repo(format!(
                "{dir} can't name a directory in a repository"
            )));
        }
        let Some(fd) = self.open_dir(dir)? else {
            return Ok(Vec::new());
        };
        let mut listed = Vec::new();
        for entry in sys::Dir::read_from(&fd).map_err(|e| io(dir, e))? {
            let entry = entry.map_err(|e| io(dir, e))?;
            let name = entry.file_name();
            if name == c"." || name == c".." {
                continue;
            }
            let Ok(text) = name.to_str() else {
                continue;
            };
            let shown = || format!("{dir}/{text}");
            let stat = sys::statx(&fd, name, AtFlags::SYMLINK_NOFOLLOW, DETAILS)
                .map_err(|e| io(shown(), e))?;
            require_details(stat.stx_mask, &shown())?;
            let kind = match FileType::from_raw_mode(u32::from(stat.stx_mode)) {
                FileType::RegularFile => Kind::File,
                FileType::Directory => Kind::Dir,
                _ => Kind::Other,
            };
            let modified = i32::try_from(stat.stx_mtime.tv_nsec)
                .ok()
                .and_then(|nanos| Timestamp::new(stat.stx_mtime.tv_sec, nanos).ok())
                .unwrap_or(Timestamp::MAX);
            listed.push(Listed {
                name: text.to_owned(),
                kind,
                size: stat.stx_size,
                modified,
            });
        }
        listed.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(listed)
    }

    fn remove(&mut self, path: &RepoPath) -> Result<(), Error> {
        let dir = self
            .open_dir(path.dir())?
            .ok_or_else(|| io(path, "isn't there"))?;
        sys::unlinkat(&dir, path.name(), AtFlags::empty()).map_err(|e| io(path, e))
    }
}

#[cfg(test)]
mod tests;
