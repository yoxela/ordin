// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! The messages of the `unpack` role (ORD-431): what applying a plan reads
//! of its repository, read where no network or store can be reached.
//!
//! An unpack helper reopens the snapshot a plan was made from, as a verify
//! helper opens it: the TUF refresh from the pinned root, with the host's
//! trusted state handed in with its [`Setup`] in sealed memfds, and every
//! fetch asked of `ordind` with [`Answer::Fetch`], which `ordind` relays to
//! a fetch helper as [`relay`](crate::relay) does. Nothing the refresh
//! moves on is given back: what it fetched is thrown away with its
//! directory, and the host's state changes only when a plan is made. The
//! snapshot it opens must be the plan's, by name and index digest, and the
//! plan's lock must hold against it as resolving checks a lock; else
//! applying is refused, and the host plans again.
//!
//! It then reads each package `ordind` asks for, [`Request::Package`]:
//! everything but its files, written into one memfd, each object at its
//! offset ([`Object`]), which `ordind` checks against the digest that
//! names it before it believes or keeps any. Then the files the store
//! lacks, [`Request::Files`], named by their fs-verity digests in a sealed
//! memfd: their chunks fetched, each checked by the fetch helper and again
//! here, put together, checked against the tree, and written into
//! [`FILES`], each named by its fs-verity digest's hex, where `ordind`
//! takes them in (`ordin_store::Store::adopt_file`), checking each again.
//! It does so only once the helper has ended: where the store has no
//! fs-verity, the kernel can't refuse a file someone still holds open for
//! writing, and a helper that has ended holds nothing, since it can't
//! start another process. So one session writes every file a plan needs.
//!
//! It writes only into the directory `ordind` hands it, which it empties
//! first. A plan's packages come from its repository only, so it asks no
//! other fetch helper.

use ordin_core::{Algorithm, Digest};
use serde::{Deserialize, Serialize};

use crate::relay::{Asked, Relaying};
use crate::verify::{Ask, Current, Repository, Signed};
use crate::{MAX_FDS, fetch};

/// The role's name.
pub const ROLE: &str = "unpack";

/// Where, beneath its directory, an unpack helper keeps the trusted state
/// `ordind` hands in, which it never gives back.
pub const STATE: &str = "state";

/// Where, beneath its directory, an unpack helper writes the files it is
/// asked for, for `ordind` to take in.
pub const FILES: &str = "files";

/// The most files one [`Request::Files`] may ask for.
pub const MAX_FILES: usize = 4096;

/// How many bytes each file a [`Request::Files`] asks for is in its list:
/// the 32 bytes of its fs-verity digest.
pub const LISTED: usize = 32;

/// The most objects one package's metadata may be: its manifest, a tree
/// for each facet, its license texts and its signatures.
pub const MAX_OBJECTS: usize = 1024;

/// The most bytes one package's metadata may be, all its objects
/// together.
pub const MAX_METADATA: u64 = 256 << 20;

// The trusted state fits in one message.
const _: () = assert!(crate::verify::MAX_STATE_FILES <= MAX_FDS);

/// The first message after [`Ready`](crate::Ready): what to open. The
/// sealed memfds of the trusted state's files come with it, in the order
/// [`Repository::state`] names them.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Setup {
    /// The repository the plan was made from.
    pub repository: Repository,
    /// The snapshot the plan was made from, which must be the one opened.
    pub snapshot: Bound,
    /// Whether metadata that has expired may be used, if no mirror has
    /// any that hasn't.
    pub allow_stale: bool,
    /// The sigstore trusted root packages' bundles are checked against,
    /// as JSON; none is sigstore's public-good one.
    pub trusted_root: Option<String>,
}

/// The snapshot a plan is bound to.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Bound {
    /// Its name.
    pub snapshot: String,
    /// The SHA-256 digest of its index file.
    pub index: Digest,
}

/// What `ordind` sends an unpack helper.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Request {
    /// Refresh the trusted state, open the current snapshot, which must
    /// be the [`Setup`]'s, and check the plan's lock, in the one sealed
    /// memfd that comes with it, against it, as the answer to the `Ask`:
    /// answered with [`Answer::Opened`]. It comes first, once.
    Open(Ask),
    /// The fetch helper's answer to the helper's last [`Answer::Fetch`],
    /// with the memfds it wrote, sealed.
    Fetched(fetch::Answer),
    /// Write everything but the files of the package the lock chose whose
    /// manifest has the digest `manifest` into the one empty memfd that
    /// comes with it: answered with [`Answer::Package`]. It comes after
    /// [`Request::Open`], once for each package, and ends what was asked
    /// of the one before.
    Package {
        /// The package's identity.
        manifest: Digest,
    },
    /// Write the files of the package last asked for, `manifest`, whose
    /// fs-verity digests are listed in the one sealed memfd that comes
    /// with it, [`LISTED`] bytes each, back to back, at most
    /// [`MAX_FILES`], into [`FILES`]: answered with [`Answer::Written`].
    /// Each must be a file of a facet the lock chose of the package,
    /// listed once; [`FILES`] must hold no file of that name. It comes
    /// after [`Request::Package`], as often as `ordind` likes.
    Files {
        /// The package's identity.
        manifest: Digest,
    },
}

/// What an unpack helper sends `ordind`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Answer {
    /// Not an answer yet: ask the fetch helper this, and send back what it
    /// says with [`Request::Fetched`].
    Fetch(fetch::Request),
    /// The snapshot opened, and the lock holds against it.
    Opened(Opened),
    /// The package's metadata was written: each object, in the order
    /// written.
    Package(Vec<Object>),
    /// The files were written.
    Written(Written),
}

/// What an unpack helper found of the snapshot and the lock.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Opened {
    /// The snapshot opened, as a refresh verified it.
    pub repository: Current,
    /// The identity of the lock checked: the BLAKE3 digest of its bytes.
    pub lock: Digest,
    /// Each package the lock chose, in its order, checked.
    pub packages: Vec<Signed>,
}

/// One object of a package's metadata, in the memfd.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Object {
    /// What it is.
    pub kind: ObjectKind,
    /// The BLAKE3 digest of its bytes, which names it.
    pub digest: Digest,
    /// Where it starts in the memfd.
    pub offset: u64,
    /// How many bytes.
    pub length: u64,
}

/// What an object of a package's metadata is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ObjectKind {
    /// Its manifest, whose digest is the package's identity.
    Manifest,
    /// A facet's tree, as its manifest names it.
    Tree,
    /// A license text, as its manifest names it.
    LicenseText,
    /// A signature or sigstore bundle it carries.
    Signature,
}

/// What an unpack helper wrote for [`Request::Files`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Written {
    /// How many files.
    pub files: u64,
    /// How many bytes, all of them together.
    pub bytes: u64,
}

impl Relaying for Answer {
    type Request = Request;

    fn asked(self) -> Result<Asked, Self> {
        match self {
            Self::Fetch(request) => Ok(Asked {
                updates: false,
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

/// The name an unpack helper writes the file whose fs-verity digest is
/// `fsverity` by, in [`FILES`]: the digest's hex, without its algorithm.
#[must_use]
pub fn file_name(fsverity: &Digest) -> String {
    fsverity
        .bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// The list of files a [`Request::Files`] brings, for the fs-verity
/// digests `files`.
#[must_use]
pub fn list(files: &[Digest]) -> Vec<u8> {
    files.iter().flat_map(|f| *f.bytes()).collect()
}

/// The fs-verity digests in the list `bytes`, as [`list`] writes it: at
/// most [`MAX_FILES`], and none twice.
///
/// # Errors
///
/// `bytes` isn't a whole number of digests, lists more than
/// [`MAX_FILES`], or lists one twice.
pub fn listed(bytes: &[u8]) -> Result<Vec<Digest>, String> {
    if !bytes.len().is_multiple_of(LISTED) {
        return Err(format!(
            "the files asked for are {} bytes, not a whole number of {LISTED}-byte digests",
            bytes.len()
        ));
    }
    let count = bytes.len() / LISTED;
    if count > MAX_FILES {
        return Err(format!(
            "{count} files are asked for at once, and at most {MAX_FILES} may be"
        ));
    }
    let mut seen = std::collections::BTreeSet::new();
    let (digests, _) = bytes.as_chunks::<LISTED>();
    digests
        .iter()
        .map(|bytes| {
            let digest = Digest::new(Algorithm::Sha256, *bytes);
            if seen.insert(digest) {
                Ok(digest)
            } else {
                Err(format!("the file {digest} is asked for twice"))
            }
        })
        .collect()
}

#[cfg(test)]
mod tests;
