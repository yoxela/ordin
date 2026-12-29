// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! The messages of the `fetch` role (ORD-430): the transport, and nothing
//! more.
//!
//! A fetch helper reads a repository's files from its mirrors and writes
//! each into a descriptor it is handed, a memfd that `ordind` seals before
//! anyone else reads it. It holds no keys and no trusted state, and decides
//! nothing about trust: whatever it returns is checked by the `verify`
//! helper. The one check it makes itself is the digest a file is asked
//! for by, so that a mirror that serves anything else is passed over for
//! the next; and it reads no more of a file than it may be.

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

/// The files the system keeps its trusted certificates in, one of which a
/// fetch helper that trusts the system's ([`Setup::roots`] none) may read,
/// as `openssl-probe` looks for them on Linux. Each is opened through any
/// symbolic link, as [`NAME_LOOKUP`]'s are.
pub const TRUST_STORE: &[&str] = &[
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/ssl/ca-bundle.pem",
    "/etc/pki/tls/cacert.pem",
    "/etc/ssl/cert.pem",
];

/// The first of [`TRUST_STORE`] this system has, which is the one read:
/// none if it has none, when no server is trusted.
#[must_use]
pub fn trust_store_file() -> Option<PathBuf> {
    TRUST_STORE
        .iter()
        .map(Path::new)
        .find(|p| p.is_file())
        .map(Path::to_path_buf)
}

/// The first message after [`Ready`](crate::Ready): where to fetch from.
/// With a [`Login`], the descriptors it names come with it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Setup {
    /// The repository's URL, then its mirrors': `https://` or `oci://`.
    pub mirrors: Vec<String>,
    /// The certificates trusted for TLS, each in DER. None trusts the
    /// system's.
    pub roots: Option<Vec<Vec<u8>>>,
    /// What the repository's own URL is told, and only it: never a mirror.
    pub login: Option<Login>,
}

/// What proves to a repository's own server who asks. Each secret comes
/// as a descriptor beside the [`Setup`], which `ordind` opened after
/// checking that only root can read or change the file.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Login {
    /// To a web server, at an `https://` URL. The descriptors are the
    /// token's, if `token`, then the certificate's and its key's, if
    /// `client`. At least one is.
    Web {
        /// Whether a bearer token's file comes.
        token: bool,
        /// Whether a client certificate's file and its key's come.
        client: bool,
    },
    /// To a registry, at an `oci://` URL. The descriptor is the password's.
    Registry {
        /// The user.
        user: String,
    },
}

impl Login {
    /// How many descriptors come with it.
    #[must_use]
    pub fn descriptors(&self) -> usize {
        match self {
            Self::Web { token, client } => usize::from(*token) + 2 * usize::from(*client),
            Self::Registry { .. } => 1,
        }
    }
}

/// What a fetch helper is asked for. A request that fails is answered
/// with [`Answer::Failed`], and the helper goes on.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Request {
    /// These files, each from the first mirror that gives the bytes of its
    /// digest, written into the descriptor handed in its place, in order.
    /// At most [`MAX_FDS`](crate::MAX_FDS) at once.
    Files(Vec<File>),
    /// The mirrors, in the order they are tried now.
    Mirrors,
    /// Time the mirrors and try the fastest first from now on.
    Rank,
    /// A file of TUF metadata, or the index files its targets name, from
    /// one mirror alone, written into the one descriptor handed with it.
    /// All of one mirror's metadata in a session has one time limit, as
    /// one `ordin_fetch::Remote::metadata` gives it: five minutes.
    Metadata {
        /// The mirror, one of [`Setup::mirrors`] as [`Answer::Mirrors`]
        /// gives it.
        mirror: String,
        /// Where it is: one name in `metadata/` or `snapshots/`, as
        /// [`is_metadata_path`] says.
        path: String,
    },
    /// Try this mirror after the others from now on: what it served was
    /// refused.
    Distrust {
        /// The mirror.
        mirror: String,
    },
}

/// A file a repository holds, named by its digest.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct File {
    /// Where it is in the repository.
    pub path: String,
    /// The tag of the registry image it is in, for an `oci://` mirror.
    pub tag: String,
    /// What it is, and so what its digest is of.
    pub kind: Kind,
    /// Its BLAKE3 digest, which fixes its bytes, and so its size: of the
    /// bytes themselves for an object, and of the bytes a chunk's zstd
    /// frame holds for a chunk.
    pub digest: Digest,
    /// The most bytes it may be: its size, where the index gives it. A
    /// mirror that sends more is cut off there.
    pub max: u64,
}

/// What a file is, and so how a fetch helper checks it against its
/// digest.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    /// An object in `objects/`, which is the bytes its digest is of.
    Object,
    /// A chunk in `chunks/` (ORD-431): one zstd frame, which must hold the
    /// bytes its digest is of, as `ordin_repo::index::open_chunk` checks.
    Chunk,
}

/// What a fetch helper answers.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Answer {
    /// To [`Request::Files`]: each file's length, as written into its
    /// descriptor, in order.
    Files(Vec<u64>),
    /// To [`Request::Mirrors`], [`Request::Rank`] and
    /// [`Request::Distrust`]: the mirrors, each ending in `/`, in the
    /// order they are tried now.
    Mirrors(Vec<String>),
    /// To [`Request::Metadata`]: its length, as written into the
    /// descriptor, or none if the mirror doesn't have it.
    Metadata(Option<u64>),
    /// The request failed, and why.
    Failed(String),
}

/// The most bytes of a name in `metadata/` or `snapshots/`.
pub const MAX_METADATA_NAME: usize = 255;

/// Whether `path` is one a [`Request::Metadata`] may name: `metadata/` or
/// `snapshots/` and one name of ASCII letters, digits, `.`, `-` and `_`,
/// which doesn't start with `.`. So no path asked for can leave those
/// directories, nor be a URL of its own.
#[must_use]
pub fn is_metadata_path(path: &str) -> bool {
    let Some((dir, name)) = path.split_once('/') else {
        return false;
    };
    matches!(dir, "metadata" | "snapshots")
        && !name.is_empty()
        && name.len() <= MAX_METADATA_NAME
        && !name.starts_with('.')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

#[cfg(test)]
mod tests;
