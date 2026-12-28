// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! The trusted state of each repository the host reads (ORD-430), kept in
//! `/var/lib/ordin/repos/`, one directory for each pinned root:
//!
//! ```text
//! repos/sha256-<hex>/      the state, as the verify helper last left it
//!   pin, root.json, …      its files, which only a verify helper reads
//!   versions               the daemon's own record of the role versions
//! repos/sha256-<hex>.new/  the next state, while it is written
//! ```
//!
//! The daemon reads no metadata: a verify helper does, and says which
//! versions of the roles it trusts. The daemon keeps that word in
//! `versions`, and refuses a state whose versions are lower than those it
//! kept, so no helper, misled or not, takes the host back to metadata it
//! has gone past. A new state is written whole beside the old one, then
//! the two are exchanged in one rename: a crash leaves the old state or
//! the new one, with its record, never a mix.
//!
//! Only the daemon writes here, and every directory is its own and kept
//! from everyone else: whoever can change the trusted state can roll the
//! host back.

use std::fs::File;
use std::io::{Seek, SeekFrom, Write};
use std::os::fd::OwnedFd;
use std::path::PathBuf;

use ordin_core::Digest;
use ordin_helper_api::verify::{MAX_STATE_FILE, MAX_STATE_FILES, Versions, is_state_name};
use rustix::fs::{self as sys, AtFlags, Mode, OFlags, RenameFlags};
use rustix::io::Errno;

use crate::beneath::{Dir, InputError, Kept, RESOLVE, errno, read_at_most};

/// The store, beneath the root.
const STORE: [&str; 3] = ["var", "lib", "ordin"];

/// Where the states are, in the store.
const REPOS: &str = "repos";

/// The record of the role versions, in each state's directory. It isn't a
/// name [`is_state_name`] allows, so no helper can give one.
const RECORD: &str = "versions";

/// The largest record read back.
const MAX_RECORD: usize = 4096;

/// What is beside a state's directory while the next is written.
const NEXT: &str = ".new";

/// How a file of the next state is made.
const CREATE: OFlags = OFlags::WRONLY
    .union(OFlags::CREATE)
    .union(OFlags::EXCL)
    .union(OFlags::CLOEXEC)
    .union(OFlags::NOFOLLOW);

/// The states, in `/var/lib/ordin/repos/` beneath a root.
#[derive(Debug)]
pub struct Trusted {
    dir: Dir,
    me: u32,
}

/// A repository's state, as it was kept.
#[derive(Debug)]
pub struct State {
    /// Its files, by name, in order, each opened to be read.
    pub files: Vec<(String, File)>,
    /// The role versions it was kept with.
    pub versions: Versions,
}

/// A role whose version went back.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error(
    "the repository's {role} metadata went back from version {kept} to {found}; \
     a host never goes back to metadata it has gone past"
)]
pub struct RolledBack {
    /// The role.
    pub role: &'static str,
    /// The version kept.
    pub kept: u64,
    /// The version found.
    pub found: u64,
}

/// Refuses `found` if any role's version is lower than in `kept`.
pub fn check_versions(kept: &Versions, found: &Versions) -> Result<(), RolledBack> {
    for (role, kept, found) in [
        ("root", kept.root, found.root),
        ("targets", kept.targets, found.targets),
        ("snapshot", kept.snapshot, found.snapshot),
        ("timestamp", kept.timestamp, found.timestamp),
    ] {
        if found < kept {
            return Err(RolledBack { role, kept, found });
        }
    }
    Ok(())
}

/// The directory a pin's state is kept in.
fn name(pin: &Digest) -> String {
    pin.to_string().replace(':', "-")
}

/// Makes the directory `name` beneath `dir`, kept from everyone else, if
/// it isn't there.
fn make_dir(dir: &Dir, name: &str) -> Result<(), InputError> {
    match sys::mkdirat(dir.fd(), name, Mode::RWXU) {
        Ok(()) | Err(Errno::EXIST) => Ok(()),
        Err(e) => Err(InputError::io(&dir.at(name), "making it", e)),
    }
}

/// Removes the directory `name` beneath `dir` and the files in it, if it
/// is there. Only files are expected in it: anything else is refused.
fn remove_dir(dir: &Dir, name: &str, me: u32) -> Result<(), InputError> {
    let inner = match dir.dir(name, me, Kept::Secret) {
        Ok(inner) => inner,
        Err(InputError::Missing { .. }) => return Ok(()),
        Err(e) => return Err(e),
    };
    for entry in entries(&inner)? {
        sys::unlinkat(inner.fd(), entry.as_str(), AtFlags::empty())
            .map_err(|e| InputError::io(&inner.at(&entry), "removing it", e))?;
    }
    sys::unlinkat(dir.fd(), name, AtFlags::REMOVEDIR)
        .map_err(|e| InputError::io(&dir.at(name), "removing it", e))
}

/// The names in `dir`, sorted, but for `.` and `..`.
fn entries(dir: &Dir) -> Result<Vec<String>, InputError> {
    let listing =
        sys::Dir::read_from(dir.fd()).map_err(|e| InputError::io(dir.path(), "listing it", e))?;
    let mut names = Vec::new();
    for entry in listing {
        let entry = entry.map_err(|e| InputError::io(dir.path(), "listing it", e))?;
        let bytes = entry.file_name().to_bytes();
        if bytes == b"." || bytes == b".." {
            continue;
        }
        let Ok(text) = std::str::from_utf8(bytes) else {
            return Err(damaged(
                dir.path().to_owned(),
                "holds a file whose name isn't UTF-8",
            ));
        };
        names.push(text.to_owned());
    }
    names.sort();
    Ok(names)
}

fn damaged(path: PathBuf, why: impl Into<String>) -> InputError {
    InputError::Invalid {
        path,
        why: format!(
            "{}; the trusted state is damaged, and is refused rather than mended, \
             since metadata lost from it could let a rollback through; to trust the \
             pinned root again from the start, remove its directory",
            why.into()
        ),
    }
}

/// Makes the file `name` in `dir` from all of `from`, from its start, and
/// makes it durable.
fn copy_in(dir: &Dir, name: &str, from: &File) -> Result<(), InputError> {
    let path = dir.at(name);
    let fd: OwnedFd = sys::openat2(dir.fd(), name, CREATE, Mode::RUSR | Mode::WUSR, RESOLVE)
        .map_err(|e| InputError::io(&path, "making it", e))?;
    let mut to = File::from(fd);
    let mut from = from;
    from.seek(SeekFrom::Start(0))
        .map_err(|e| InputError::io(&path, "reading what it is made from", errno(&e)))?;
    let copied = std::io::copy(&mut std::io::Read::take(from, MAX_STATE_FILE + 1), &mut to)
        .map_err(|e| InputError::io(&path, "writing it", errno(&e)))?;
    if copied > MAX_STATE_FILE {
        return Err(InputError::Invalid {
            path,
            why: format!("would hold more than {MAX_STATE_FILE} bytes"),
        });
    }
    to.sync_all()
        .map_err(|e| InputError::io(&path, "writing it", errno(&e)))
}

/// Writes `bytes` as the file `name` in `dir`, durably.
fn write_in(dir: &Dir, name: &str, bytes: &[u8]) -> Result<(), InputError> {
    let path = dir.at(name);
    let fd: OwnedFd = sys::openat2(dir.fd(), name, CREATE, Mode::RUSR | Mode::WUSR, RESOLVE)
        .map_err(|e| InputError::io(&path, "making it", e))?;
    let mut to = File::from(fd);
    to.write_all(bytes)
        .and_then(|()| to.sync_all())
        .map_err(|e| InputError::io(&path, "writing it", errno(&e)))
}

/// Makes `dir`'s own entries durable.
fn sync(dir: &Dir) -> Result<(), InputError> {
    sys::fsync(dir.fd()).map_err(|e| InputError::io(dir.path(), "syncing it", e))
}

impl Trusted {
    /// The states beneath `root`, in `var/lib/ordin/repos`, which is made,
    /// kept from everyone else, if it isn't there. `var/lib/ordin` must
    /// be there: it is the store.
    pub fn open(root: &Dir, me: u32) -> Result<Self, InputError> {
        let store = root.dirs(&STORE, me, Kept::Public)?;
        make_dir(&store, REPOS)?;
        let dir = store.dir(REPOS, me, Kept::Secret)?;
        Ok(Self { dir, me })
    }

    /// The state kept for `pin`, if any is.
    pub fn load(&self, pin: &Digest) -> Result<Option<State>, InputError> {
        let dir = match self.dir.dir(&name(pin), self.me, Kept::Secret) {
            Ok(dir) => dir,
            Err(InputError::Missing { .. }) => return Ok(None),
            Err(e) => return Err(e),
        };
        let mut files = Vec::new();
        let mut versions = None;
        for entry in entries(&dir)? {
            if entry == RECORD {
                let path = dir.at(RECORD);
                let file = dir.file(RECORD, self.me, Kept::Secret)?;
                let bytes = read_at_most(&file, &path, MAX_RECORD)?;
                let read: Versions = serde_json::from_slice(&bytes)
                    .map_err(|e| damaged(path, format!("isn't a record of role versions: {e}")))?;
                versions = Some(read);
            } else if is_state_name(&entry) {
                if files.len() == MAX_STATE_FILES {
                    return Err(damaged(
                        dir.path().to_owned(),
                        format!("holds more than {MAX_STATE_FILES} files"),
                    ));
                }
                let file = dir.file(&entry, self.me, Kept::Secret)?;
                files.push((entry, file));
            } else {
                return Err(damaged(dir.at(&entry), "isn't a file of the trusted state"));
            }
        }
        let versions = versions.ok_or_else(|| damaged(dir.at(RECORD), "is missing"))?;
        Ok(Some(State { files, versions }))
    }

    /// Makes `files` the state kept for `pin`, with `versions` as its
    /// record, in place of what was kept, all at once. Refused, and
    /// nothing changed, if a role's version is lower than the one kept, a
    /// file has a name the trusted state doesn't, or there are too many.
    pub fn replace(
        &self,
        pin: &Digest,
        files: &[(String, File)],
        versions: &Versions,
    ) -> Result<(), ReplaceError> {
        if let Some(kept) = self.load(pin)? {
            check_versions(&kept.versions, versions)?;
        }
        if files.len() > MAX_STATE_FILES {
            return Err(damaged(
                self.dir.path().to_owned(),
                format!("a state of more than {MAX_STATE_FILES} files was given"),
            )
            .into());
        }
        let current = name(pin);
        let next = format!("{current}{NEXT}");
        // What a crash left.
        remove_dir(&self.dir, &next, self.me)?;
        make_dir(&self.dir, &next)?;
        let dir = self.dir.dir(&next, self.me, Kept::Secret)?;
        let mut seen = Vec::new();
        for (name, from) in files {
            if !is_state_name(name) || seen.contains(&name) {
                return Err(InputError::Invalid {
                    path: dir.at(name),
                    why: "isn't the name of a file of the trusted state, or is given twice"
                        .to_owned(),
                }
                .into());
            }
            seen.push(name);
            copy_in(&dir, name, from)?;
        }
        let mut record = serde_json::to_vec(versions).map_err(|e| InputError::Invalid {
            path: dir.at(RECORD),
            why: e.to_string(),
        })?;
        record.push(b'\n');
        write_in(&dir, RECORD, &record)?;
        sync(&dir)?;
        let exchanged = sys::renameat_with(
            self.dir.fd(),
            next.as_str(),
            self.dir.fd(),
            current.as_str(),
            RenameFlags::EXCHANGE,
        );
        match exchanged {
            Ok(()) => {}
            // Nothing was kept for the pin yet.
            Err(Errno::NOENT) => sys::renameat_with(
                self.dir.fd(),
                next.as_str(),
                self.dir.fd(),
                current.as_str(),
                RenameFlags::NOREPLACE,
            )
            .map_err(|e| InputError::io(&self.dir.at(&current), "putting it in place", e))?,
            Err(e) => {
                return Err(
                    InputError::io(&self.dir.at(&current), "putting it in place", e).into(),
                );
            }
        }
        sync(&self.dir)?;
        // The old state, now beside the new one.
        remove_dir(&self.dir, &next, self.me)?;
        Ok(())
    }
}

/// Why a state wasn't kept.
#[derive(Debug, thiserror::Error)]
pub enum ReplaceError {
    /// A role's version went back.
    #[error(transparent)]
    RolledBack(#[from] RolledBack),
    /// It couldn't be read or written.
    #[error(transparent)]
    Input(#[from] InputError),
}

#[cfg(test)]
mod tests;
