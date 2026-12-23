// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! The messages of the `fetch` role (ORD-430): the transport, and nothing
//! more.
//!
//! A fetch helper reads a repository's files from its mirrors and writes
//! each into a descriptor it is handed, a memfd that `ordind` seals before
//! anyone else reads it. It holds no keys and no trusted state, and decides
//! nothing about trust: whatever it returns is checked by the `verify`
//! helper. The one check it makes itself is the digest and size a file is
//! asked for with, so that a mirror that serves anything else is passed
//! over for the next.

use std::path::{Path, PathBuf};

use ordin_core::Digest;
use serde::{Deserialize, Serialize};

/// The role's name.
pub const ROLE: &str = "fetch";

/// The files the C library reads to look a name up, which a fetch helper
/// may read. Each is opened through any symbolic link, so the file a link
/// such as systemd-resolved's `/etc/resolv.conf` points at is the one
/// allowed, and nothing beside it.
pub const NAME_LOOKUP: &[&str] = &[
    "/etc/nsswitch.conf",
    "/etc/hosts",
    "/etc/host.conf",
    "/etc/resolv.conf",
    "/etc/gai.conf",
];

/// Those of [`NAME_LOOKUP`] this system has: one that is missing can't be
/// allowed, and isn't needed.
#[must_use]
pub fn name_lookup_files() -> Vec<PathBuf> {
    NAME_LOOKUP
        .iter()
        .map(Path::new)
        .filter(|p| p.exists())
        .map(Path::to_path_buf)
        .collect()
}

/// The first message after [`Ready`](crate::Ready): where to fetch from.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Setup {
    /// The repository's URL, then its mirrors': `https://` or `oci://`.
    pub mirrors: Vec<String>,
    /// The certificates trusted for TLS, each in DER. None trusts the
    /// system's.
    pub roots: Option<Vec<Vec<u8>>>,
}

/// What a fetch helper is asked for.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Request {
    /// These files, each written into the descriptor handed in its place,
    /// in order. At most [`MAX_FDS`](crate::MAX_FDS) at once.
    Files(Vec<File>),
}

/// A file a repository holds, named by its digest.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct File {
    /// Where it is in the repository.
    pub path: String,
    /// The tag of the registry image it is in, for an `oci://` mirror.
    pub tag: String,
    /// Its BLAKE3 digest.
    pub digest: Digest,
    /// How large it is.
    pub size: Size,
}

/// How large a file must be.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Size {
    /// Exactly this many bytes.
    Exactly(u64),
    /// No more than this many bytes.
    AtMost(u64),
}

impl Size {
    /// The most bytes it may be.
    #[must_use]
    pub fn max(self) -> u64 {
        match self {
            Self::Exactly(n) | Self::AtMost(n) => n,
        }
    }
}

/// What a fetch helper answers.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Answer {
    /// Each file's length, as written into its descriptor, in order.
    Files(Vec<u64>),
}

#[cfg(test)]
mod tests;
