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

use std::os::fd::BorrowedFd;

use ordin_core::{Arch, Digest};
use serde::{Deserialize, Serialize};

use crate::relay::{Asked, Relaying};
pub use crate::relay::{memfd, seal, sealed};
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
    /// The BLAKE3 digest of each signature and sigstore bundle it carries,
    /// sorted, without duplicates.
    pub signatures: Vec<Digest>,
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

impl Relaying for Answer {
    type Request = Request;

    fn asked(self) -> Result<Asked, Self> {
        match self {
            Self::Fetch(request) => Ok(Asked {
                updates: false,
                request,
            }),
            Self::FetchUpdates(request) => Ok(Asked {
                updates: true,
                request,
            }),
            answer => Err(answer),
        }
    }

    fn fetched(answer: fetch::Answer) -> Request {
        Request::Fetched(answer)
    }

    fn handed(request: Request) -> Result<fetch::Answer, Request> {
        match request {
            Request::Fetched(answer) => Ok(answer),
            request => Err(request),
        }
    }
}

/// Sends `request` to the verify helper with `fds`, and relays each of its
/// asks to the fetch helper, `fetch` for the repository and `updates` for
/// the updates repository, until it answers, as [`relay`](crate::relay)
/// says.
///
/// # Errors
///
/// As [`relay`](crate::relay) says.
pub fn relay<V: Talk, F: Talk>(
    verify: &mut V,
    fetch: &mut F,
    updates: Option<&mut F>,
    request: &Request,
    fds: &[BorrowedFd<'_>],
) -> Result<Answer, Error> {
    crate::relay::relay(verify, fetch, updates, request, fds)
}

#[cfg(test)]
mod tests;
