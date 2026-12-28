// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! The messages of the `solve` role (ORD-430).
//!
//! A solve helper resolves one request against the candidates a verify
//! helper found for it, and reaches nothing else: it runs in the compute
//! kind of sandbox. It is asked once, with [`Request::Solve`] and three
//! memfds: the candidates, as the verify helper wrote them for the same
//! [`Ask`] and `ordind` then sealed them with [`seal`](crate::verify::seal),
//! an empty memfd for the answer, and the lock of the generation installed
//! now, sealed, whose packages are preferred but for those
//! [`Problem::free`] names. It writes into the second the lock's canonical
//! bytes, [`Answer::Solved`], or why there is none, [`Answer::Unmet`].
//!
//! The lock is untrusted, as everything a helper says is: `ordind` hands
//! it, sealed, to the verify helper, which believes it only once it is a
//! valid answer to the request from the candidates it wrote, for the
//! snapshot it opened, and every package it chose is signed by a signer the
//! snapshot's grants allow ([`Request::Check`](crate::verify::Request::Check)).

use std::collections::BTreeSet;

use ordin_core::{Digest, PackageName};
use serde::{Deserialize, Serialize};

use crate::verify::Ask;

/// The role's name.
pub const ROLE: &str = "solve";

/// The longest explanation a solve helper writes, in bytes. A longer one is
/// cut, at a character's end, and says so.
pub const MAX_EXPLANATION: usize = 1 << 20;

/// What `ordind` sends a solve helper.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Request {
    /// Resolve this, with the candidates in the first memfd that comes
    /// with it, and write the answer into the second; the third holds the
    /// installed lock.
    Solve(Problem),
}

/// What a solve helper resolves.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Problem {
    /// The request: the same the verify helper found the candidates of.
    pub ask: Ask,
    /// The snapshot the candidates are from, which the lock records.
    pub snapshot: Snapshot,
    /// The installed packages whose installed versions aren't preferred:
    /// those an update may move on.
    pub free: BTreeSet<PackageName>,
}

/// A repository snapshot, as a lock records it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Snapshot {
    /// Its name.
    pub name: String,
    /// The SHA-256 digest of its index file.
    pub index: Digest,
}

/// What a solve helper sends `ordind`: what it wrote into the memfd for
/// the answer, and how many bytes, from its start.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Answer {
    /// The lock's canonical bytes.
    Solved {
        /// How many bytes.
        length: u64,
    },
    /// Why the request can't be met, or that the solver gave up: text, at
    /// most [`MAX_EXPLANATION`] bytes of it.
    Unmet {
        /// How many bytes.
        length: u64,
    },
}

#[cfg(test)]
mod tests;
