// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! The messages of the `verify` role (ORD-430), and the relay between it
//! and a `fetch` helper.
//!
//! A verify helper checks a repository as a host must: the TUF refresh
//! from the pinned root, the snapshot, the index shards a request reaches,
//! and the packages chosen. It writes only into the scratch directory
//! `ordind` hands it, which it empties first; it has no network. The
//! host's trusted state comes with its [`Setup`], each file in a sealed
//! memfd, since `ordind` keeps the state where no helper can reach it,
//! and goes back the same way once the refresh has moved it on
//! ([`Request::State`]): `ordind` never opens a file a helper wrote. Whatever it needs from the repository it asks for with
//! [`Answer::Fetch`], which `ordind` gives to a fetch helper, and answers
//! with [`Request::Fetched`], the files in sealed memfds. [`relay`] does
//! that, for `ordind` and for tests alike.
//!
//! A repository may keep the updates of its packages in another, an
//! updates repository (ORD-341), which is read without credentials: its
//! asks are [`Answer::FetchUpdates`], for a fetch helper of its own that
//! holds no login, and never reach the repository's. The verify helper
//! holds both snapshots, since an update there is taken only if one of
//! its signers is granted its names by both repositories' grants.
//!
//! Once the snapshot is open and the state given back, it is asked once
//! for the candidates of a
//! request, [`Request::Candidates`]: the index entries of every package the
//! request reaches, written into a memfd `ordind` hands it, as
//! `ordin_repo::index::entries_to_json` writes them. Then once to check
//! the lock the solve helper solved from them, [`Request::Check`]: a lock
//! is believed only once the verify helper finds it a valid answer from
//! the candidates it wrote, for the snapshot it opened, and every package
//! it chose signed by a signer the snapshot's grants allow.
//!
//! Nothing the fetch helper brings is trusted: the verify helper checks it
//! all. Nor does `ordind` read what the two pass between them, beyond
//! counting the files.

use std::os::fd::{AsFd, BorrowedFd, OwnedFd};

use ordin_core::{Arch, Digest};
use rustix::fs::{MemfdFlags, SealFlags};
use serde::{Deserialize, Serialize};

use crate::{Error, MAX_FDS, Talk, fetch};

/// The role's name.
pub const ROLE: &str = "verify";

/// Where, beneath its directory, a verify helper keeps the trusted state,
/// which `ordind` hands in with the [`Setup`] and takes back with
/// [`Request::State`].
pub const STATE: &str = "state";

/// Where, beneath its directory, a verify helper keeps what it fetched.
pub const DOWNLOADS: &str = "downloads";

/// Where, beneath its directory, a verify helper keeps the updates
/// repository's trusted state, as [`STATE`] holds the repository's.
pub const UPDATES_STATE: &str = "updates-state";

/// Where, beneath its directory, a verify helper keeps what it fetched
/// from the updates repository.
pub const UPDATES_DOWNLOADS: &str = "updates-downloads";

/// The most files one repository's trusted state holds: its pin, the
/// latest time it was used at, and the metadata of `root`, `timestamp`,
/// `snapshot`, `targets` and the newest `index`, with room to spare.
pub const MAX_STATE_FILES: usize = 8;

// Both repositories' states fit in one message.
const _: () = assert!(2 * MAX_STATE_FILES <= MAX_FDS);

/// The largest file of the trusted state, as `ordin-tuf` reads at most.
pub const MAX_STATE_FILE: u64 = 64 << 20;

/// Whether `name` is the name of a file of a repository's trusted state,
/// as `ordin-tuf` keeps it: `pin`, `latest-known-time`, or a role's
/// metadata, `.json`, one plain path segment of at most 255 bytes that
/// isn't hidden. `ordind` keeps no other file a verify helper gives it,
/// and hands it no other.
#[must_use]
pub fn is_state_name(name: &str) -> bool {
    let allowed = |b: u8| b.is_ascii_alphanumeric() || b"-._%".contains(&b);
    name == "pin"
        || name == "latest-known-time"
        || (name.len() <= 255
            && name.ends_with(".json")
            && !name.starts_with('.')
            && name.bytes().all(allowed))
}

/// The first message after [`Ready`](crate::Ready): what to check. The
/// sealed memfds of the trusted states' files come with it, in the order
/// [`Repository::state`] names them: the repository's, then the updates
/// repository's.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Setup {
    /// The repository.
    pub repository: Repository,
    /// The repository its packages' updates are looked for in too, if
    /// there is one (ORD-341).
    pub updates: Option<Repository>,
    /// Whether metadata that has expired may be used, if no mirror has
    /// any that hasn't.
    pub allow_stale: bool,
    /// The sigstore trusted root packages' bundles are checked against,
    /// as JSON; none is sigstore's public-good one.
    pub trusted_root: Option<String>,
}

/// A repository, as the verify helper knows it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Repository {
    /// The root it is trusted from: the SHA-256 digest of one root
    /// version's exact bytes.
    pub pin: Digest,
    /// The names of the files of its trusted state, as `ordind` kept it,
    /// each [`is_state_name`], at most [`MAX_STATE_FILES`]: none if it has
    /// none yet, and the refresh starts from the pin.
    pub state: Vec<String>,
}

/// What `ordind` sends a verify helper.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Request {
    /// Refresh the trusted state and open the current snapshot: answered
    /// with [`Answer::Opened`]. It comes first, once.
    Open,
    /// Give back the trusted state the refresh left, each file written
    /// into one of the empty memfds that come with it, in the order of its
    /// name: the repository's into the first [`MAX_STATE_FILES`], and the
    /// updates repository's, if there is one, into the next as many.
    /// Answered with [`Answer::State`]. It comes after [`Request::Open`],
    /// once.
    State,
    /// The fetch helper's answer to the helper's last [`Answer::Fetch`],
    /// with the memfds it wrote, sealed.
    Fetched(fetch::Answer),
    /// Write the index entries of every package `Ask` reaches, other than
    /// updates, into the one memfd that comes with it: answered with
    /// [`Answer::Candidates`]. It comes after [`Request::State`], once.
    Candidates(Ask),
    /// Check the lock in the one sealed memfd that comes with it, as the
    /// solve helper wrote it from the candidates: answered with
    /// [`Answer::Checked`]. It comes after [`Request::Candidates`], once.
    Check,
}

/// What a request asks for: what the solve helper resolves, and so what
/// the verify helper finds the candidates of.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ask {
    /// The machine.
    pub arch: Arch,
    /// What must hold, each a dependency expression.
    pub requires: Vec<String>,
    /// Whether what is recommended, and what may supplement, is wanted.
    pub soft: bool,
}

/// What a verify helper sends `ordind`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Answer {
    /// Not an answer yet: ask the fetch helper this, and send back what it
    /// says with [`Request::Fetched`].
    Fetch(fetch::Request),
    /// Not an answer yet: ask the updates repository's fetch helper this,
    /// and send back what it says with [`Request::Fetched`].
    FetchUpdates(fetch::Request),
    /// The snapshot opened, and the updates repository's too if there is
    /// one.
    Opened(Opened),
    /// The trusted state was written.
    State(States),
    /// The candidates were written.
    Candidates(Candidates),
    /// The lock was checked, and holds.
    Checked(Checked),
}

/// What the verify helper wrote of the trusted states.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct States {
    /// The repository's files, in the memfds from the first.
    pub repository: Vec<StateFile>,
    /// The updates repository's, in the memfds from the
    /// [`MAX_STATE_FILES`]th, if there is one.
    pub updates: Option<Vec<StateFile>>,
}

/// One file of a trusted state, written into the memfd in its place.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StateFile {
    /// Its name.
    pub name: String,
    /// How many bytes, from the memfd's start.
    pub length: u64,
}

/// What the verify helper found of a lock it checked.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Checked {
    /// The identity of the lock checked: the BLAKE3 digest of its bytes,
    /// for `ordind` to match against the lock it holds.
    pub lock: Digest,
    /// Each package the lock chose, in its order, checked.
    pub packages: Vec<Signed>,
    /// The updates of the packages chosen, which aren't installed (until
    /// ORD-432): the snapshot's, and the updates repository's, each read
    /// and checked against both repositories' grants. In the packages'
    /// order, the highest level of each first, wherever it was found; one
    /// both hold is given once, as the snapshot's.
    pub updates: Vec<Update>,
}

/// A package a lock chose, as it was checked.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Signed {
    /// Its manifest's digest: its identity.
    pub manifest: Digest,
    /// The signer the snapshot's grants allow it from.
    pub signer: String,
}

/// An update package of a package a lock chose.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Update {
    /// The name it updates.
    pub name: String,
    /// Its version, with its update level.
    pub version: String,
    /// Its manifest's digest.
    pub package: Digest,
    /// Whether it was found in the updates repository, not the
    /// repository.
    pub from_updates_repository: bool,
}

/// What the verify helper wrote for [`Request::Candidates`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Candidates {
    /// How many entries.
    pub count: u64,
    /// How many bytes, from the memfd's start.
    pub length: u64,
}

/// The current snapshots, as a refresh verified them.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Opened {
    /// The repository's.
    pub repository: Current,
    /// The updates repository's, if there is one.
    pub updates: Option<Current>,
}

/// A repository's current snapshot, as a refresh verified it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Current {
    /// Its name.
    pub snapshot: String,
    /// The SHA-256 digest of its index file.
    pub index: Digest,
    /// The versions of the TUF roles that verified, which `ordind` keeps,
    /// and never lets go back.
    pub versions: Versions,
    /// Each role whose metadata had expired, if expired metadata was
    /// allowed.
    pub stale: Vec<String>,
    /// The mirrors passed over, and why.
    pub passed_over: Vec<PassedOver>,
}

/// The versions of a repository's TUF roles.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Versions {
    /// `root`.
    pub root: u64,
    /// `targets`.
    pub targets: u64,
    /// `snapshot`.
    pub snapshot: u64,
    /// `timestamp`.
    pub timestamp: u64,
}

/// A mirror whose metadata couldn't be used, and why.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PassedOver {
    /// The mirror.
    pub mirror: String,
    /// Why.
    pub why: String,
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

/// Sends `request` to the verify helper with `fds`, and relays each of its
/// asks to the fetch helper, `fetch` for the repository and `updates` for
/// the updates repository, until it answers.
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
pub fn relay<V: Talk, F: Talk>(
    verify: &mut V,
    fetch: &mut F,
    mut updates: Option<&mut F>,
    request: &Request,
    fds: &[BorrowedFd<'_>],
) -> Result<Answer, Error> {
    verify.send(request, fds)?;
    loop {
        let (answer, _): (Answer, Vec<OwnedFd>) = verify.recv(0)?;
        let (fetch, ask) = match answer {
            Answer::Fetch(ask) => (&mut *fetch, ask),
            Answer::FetchUpdates(ask) => match updates.as_deref_mut() {
                Some(updates) => (updates, ask),
                None => {
                    return Err(Error::Frame(
                        "the verify helper asked the updates repository, and there is none"
                            .to_owned(),
                    ));
                }
            },
            answer => return Ok(answer),
        };
        let count = files_for(&ask);
        if count > MAX_FDS {
            return Err(Error::Descriptors(format!(
                "the verify helper asked for {count} files at once, and at most {MAX_FDS} are"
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
        verify.send(&Request::Fetched(fetched), &lent)?;
    }
}

#[cfg(test)]
mod tests;
