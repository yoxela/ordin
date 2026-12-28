// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! The relay between a helper that reads a repository and the fetch
//! helpers that bring it the repository's files (ORD-430, ORD-431): the
//! `verify` and `unpack` roles alike. `ordind` hands on what each asks,
//! and what comes back, in memfds it seals in between, and reads none of
//! it beyond counting the files.

use std::fmt;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};

use rustix::fs::{MemfdFlags, SealFlags};
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::{Error, MAX_FDS, Talk, fetch};

/// An ask of a fetch helper, which a helper's answer may be instead of an
/// answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Asked {
    /// Whether it is for the updates repository's fetch helper, not the
    /// repository's.
    pub updates: bool,
    /// What to ask.
    pub request: fetch::Request,
}

/// What a helper that reads through the relay answers: an answer, or an
/// ask of a fetch helper.
pub trait Relaying: Sized + Serialize + DeserializeOwned + fmt::Debug + 'static {
    /// What `ordind` sends it.
    type Request: Serialize + DeserializeOwned + fmt::Debug;

    /// The ask, if it is one; else the answer itself.
    ///
    /// # Errors
    ///
    /// It is an answer, which is given back.
    fn asked(self) -> Result<Asked, Self>;

    /// The request that hands it the fetch helper's `answer`.
    fn fetched(answer: fetch::Answer) -> Self::Request;

    /// The fetch helper's answer, if `request` hands one on, as
    /// [`fetched`](Self::fetched) makes it; else the request itself.
    ///
    /// # Errors
    ///
    /// `request` hands nothing on, and is given back.
    fn handed(request: Self::Request) -> Result<fetch::Answer, Self::Request>;
}

/// How many memfds the fetch helper is handed for `request`.
fn files_for(request: &fetch::Request) -> usize {
    match request {
        fetch::Request::Files(files) => files.len(),
        fetch::Request::Metadata { .. } => 1,
        fetch::Request::Mirrors | fetch::Request::Rank | fetch::Request::Distrust { .. } => 0,
    }
}

/// How many of the memfds the fetch helper was handed hold something, by
/// its `answer`: those are handed on.
fn written(answer: &fetch::Answer, handed: usize) -> usize {
    match answer {
        fetch::Answer::Files(_) => handed,
        fetch::Answer::Metadata(Some(_)) => 1,
        fetch::Answer::Metadata(None) | fetch::Answer::Mirrors(_) | fetch::Answer::Failed(_) => 0,
    }
}

/// How each memfd is made: closed in any program `ordind` starts, and
/// sealable.
const MEMFD: MemfdFlags = MemfdFlags::CLOEXEC.union(MemfdFlags::ALLOW_SEALING);

/// The seals each memfd gets before it is handed on: nothing it holds can
/// change, and no seal can be taken off or added.
const SEALS: SealFlags = SealFlags::SEAL
    .union(SealFlags::SHRINK)
    .union(SealFlags::GROW)
    .union(SealFlags::WRITE);

/// A memfd for one helper to write into and another to read: a file the
/// fetch helper fetches, or the candidates the verify helper writes for
/// the solve helper.
///
/// # Errors
///
/// The system refused to make one.
pub fn memfd() -> Result<OwnedFd, Error> {
    rustix::fs::memfd_create("ordin-fetched", MEMFD)
        .map_err(|e| Error::Io("making a memfd", e.into()))
}

/// Seals `fd`, so that nobody can change what it holds from now on.
///
/// # Errors
///
/// `fd` isn't a memfd [`memfd`] made, or is sealed already.
pub fn seal(fd: &OwnedFd) -> Result<(), Error> {
    rustix::fs::fcntl_add_seals(fd, SEALS).map_err(|e| Error::Io("sealing a memfd", e.into()))
}

/// Whether `fd` is sealed as [`seal`] seals it: what it holds can't change,
/// whoever else has it.
///
/// # Errors
///
/// `fd` isn't a file whose seals can be read.
pub fn sealed(fd: BorrowedFd<'_>) -> Result<bool, Error> {
    let seals = rustix::fs::fcntl_get_seals(fd)
        .map_err(|e| Error::Io("reading a memfd's seals", e.into()))?;
    Ok(seals.contains(SEALS))
}

/// Sends `request` to the `reader`, a verify or unpack helper, with `fds`,
/// and relays each of its asks to the fetch helper, `fetch` for the
/// repository and `updates` for the updates repository, until it answers.
///
/// Each file a fetch helper is asked for gets a memfd of its own, which
/// is sealed before the verify helper is handed it.
///
/// # Errors
///
/// A helper failed, ended or sent something malformed, or a memfd
/// couldn't be made or sealed. A verify helper that asks for more files
/// at once than a frame can hand on is malformed, and so is one that asks
/// the updates repository when there is no fetch helper for it.
pub fn relay<A: Relaying, V: Talk, F: Talk>(
    reader: &mut V,
    fetch: &mut F,
    mut updates: Option<&mut F>,
    request: &A::Request,
    fds: &[BorrowedFd<'_>],
) -> Result<A, Error> {
    reader.send(request, fds)?;
    loop {
        let (answer, _): (A, Vec<OwnedFd>) = reader.recv(0)?;
        let asked = match answer.asked() {
            Ok(asked) => asked,
            Err(answer) => return Ok(answer),
        };
        let (fetch, ask) = if asked.updates {
            match updates.as_deref_mut() {
                Some(updates) => (updates, asked.request),
                None => {
                    return Err(Error::Frame(
                        "the helper asked the updates repository, and there is none".to_owned(),
                    ));
                }
            }
        } else {
            (&mut *fetch, asked.request)
        };
        let count = files_for(&ask);
        if count > MAX_FDS {
            return Err(Error::Descriptors(format!(
                "the helper asked for {count} files at once, and at most {MAX_FDS} are"
            )));
        }
        let fds = (0..count).map(|_| memfd()).collect::<Result<Vec<_>, _>>()?;
        let lent: Vec<_> = fds.iter().map(AsFd::as_fd).collect();
        fetch.send(&ask, &lent)?;
        let (fetched, _): (fetch::Answer, Vec<OwnedFd>) = fetch.recv(0)?;
        let handed = &fds[..written(&fetched, count)];
        for fd in handed {
            seal(fd)?;
        }
        let lent: Vec<_> = handed.iter().map(AsFd::as_fd).collect();
        reader.send(&A::fetched(fetched), &lent)?;
    }
}

#[cfg(test)]
mod tests;
