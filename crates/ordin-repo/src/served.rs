// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! The files a mirror or a cache serves: which paths a repository can
//! hold, how large each may be, and what a cache can check of one without
//! any key (ORD-330).

use ordin_archive::{MAX_CHUNK, MAX_FRAME, MAX_LICENSE_TEXT};
use ordin_core::{Algorithm, Digest};
use ordin_tuf::MAX_FETCH;
use zstd::zstd_safe;

use crate::index::{MAX_INDEX, MAX_SHARD, decompress};
use crate::layout::{CHUNKS, METADATA, OBJECTS, SNAPSHOTS, snapshot_time};

/// The largest object: a shard, a tree or a chunk index, each at most
/// 64 MiB.
pub const MAX_OBJECT: u64 = 64 << 20;

const _: () = {
    assert!(MAX_SHARD <= MAX_OBJECT);
    assert!(ordin_tree::MAX_SIZE as u64 <= MAX_OBJECT);
    assert!(ordin_tree::chunk::MAX_SIZE as u64 <= MAX_OBJECT);
    assert!(MAX_LICENSE_TEXT <= MAX_OBJECT);
};

/// The largest grants file.
const MAX_GRANTS: u64 = crate::grants::MAX_GRANTS;

/// The TUF roles whose metadata is named `<version>.<role>.json`.
const VERSIONED: [&str; 4] = ["root", "targets", "index", "snapshot"];

/// The one file a publish replaces.
const TIMESTAMP: &str = "timestamp.json";

/// The longest path of a file a repository can hold: an index file's,
/// whose snapshot name, such as `20261206T164012Z`, is 16 characters.
pub const MAX_SERVED_PATH: usize =
    SNAPSHOTS.len() + "/".len() + 64 + ".20261206T164012Z.index.json".len();

const _: () = assert!(CHUNKS.len() + "/ab/cd/".len() + 64 <= MAX_SERVED_PATH);

/// A file a repository can hold, by its path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Served {
    /// `metadata/timestamp.json`, the one file that is replaced.
    Timestamp,
    /// `metadata/<version>.<role>.json`, written once.
    Metadata {
        /// The version, from 1.
        version: u64,
        /// `root`, `targets`, `index` or `snapshot`.
        role: &'static str,
    },
    /// `snapshots/<sha256>.<snapshot>.index.json`, named by its SHA-256
    /// digest.
    Index {
        /// The SHA-256 digest of its bytes.
        sha256: [u8; 32],
        /// The snapshot's name.
        snapshot: String,
    },
    /// `snapshots/<sha256>.grants.json`, named by its SHA-256 digest.
    Grants {
        /// The SHA-256 digest of its bytes.
        sha256: [u8; 32],
    },
    /// `objects/blake3/ab/<digest>`, named by its BLAKE3 digest.
    Object(Digest),
    /// `chunks/blake3/ab/cd/<digest>`, named by the BLAKE3 digest of the
    /// bytes its zstd frame holds.
    Chunk(Digest),
}

/// 64 lowercase hex digits as 32 bytes.
fn hex32(text: &str) -> Option<[u8; 32]> {
    if text.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    let (pairs, _) = text.as_bytes().as_chunks::<2>();
    for (byte, [high, low]) in out.iter_mut().zip(pairs) {
        let digit = |c: u8| match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            _ => None,
        };
        *byte = digit(*high)? * 16 + digit(*low)?;
    }
    Some(out)
}

/// A version as TUF writes it in a name: decimal, from 1, with no
/// leading zero, so never 0.
fn version(text: &str) -> Option<u64> {
    if text.starts_with('0') || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

impl Served {
    /// The file `path` names, relative to the repository, or `None` if a
    /// repository can't hold a file there: only the paths `FORMAT.md`
    /// lists, spelled exactly as a publisher writes them.
    #[must_use]
    pub fn parse(path: &str) -> Option<Self> {
        if path.len() > MAX_SERVED_PATH {
            return None;
        }
        if let Some(name) = path
            .strip_prefix(METADATA)
            .and_then(|p| p.strip_prefix('/'))
        {
            if name == TIMESTAMP {
                return Some(Self::Timestamp);
            }
            let (number, rest) = name.split_once('.')?;
            let role = rest.strip_suffix(".json")?;
            let role = VERSIONED.into_iter().find(|r| *r == role)?;
            return Some(Self::Metadata {
                version: version(number)?,
                role,
            });
        }
        if let Some(name) = path
            .strip_prefix(SNAPSHOTS)
            .and_then(|p| p.strip_prefix('/'))
        {
            let (digest, rest) = name.split_once('.')?;
            let sha256 = hex32(digest)?;
            if rest == "grants.json" {
                return Some(Self::Grants { sha256 });
            }
            let snapshot = rest.strip_suffix(".index.json")?;
            snapshot_time(snapshot).ok()?;
            return Some(Self::Index {
                sha256,
                snapshot: snapshot.to_owned(),
            });
        }
        if let Some(rest) = path.strip_prefix(OBJECTS).and_then(|p| p.strip_prefix('/')) {
            let (ab, name) = rest.split_once('/')?;
            let digest = hex32(name)?;
            return (name.get(..2) == Some(ab))
                .then(|| Self::Object(Digest::new(Algorithm::Blake3, digest)));
        }
        let rest = path.strip_prefix(CHUNKS)?.strip_prefix('/')?;
        let (ab, rest) = rest.split_once('/')?;
        let (cd, name) = rest.split_once('/')?;
        let digest = hex32(name)?;
        (name.get(..2) == Some(ab) && name.get(2..4) == Some(cd))
            .then(|| Self::Chunk(Digest::new(Algorithm::Blake3, digest)))
    }

    /// Its path, relative to the repository, as [`Served::parse`] reads it.
    #[must_use]
    pub fn path(&self) -> String {
        let hex =
            |bytes: &[u8; 32]| -> String { bytes.iter().map(|b| format!("{b:02x}")).collect() };
        match self {
            Self::Timestamp => format!("{METADATA}/{TIMESTAMP}"),
            Self::Metadata { version, role } => format!("{METADATA}/{version}.{role}.json"),
            Self::Index { sha256, snapshot } => {
                format!("{SNAPSHOTS}/{}.{snapshot}.index.json", hex(sha256))
            }
            Self::Grants { sha256 } => format!("{SNAPSHOTS}/{}.grants.json", hex(sha256)),
            Self::Object(digest) => {
                let hex = hex(digest.bytes());
                format!("{OBJECTS}/{}/{hex}", &hex[..2])
            }
            Self::Chunk(digest) => {
                let hex = hex(digest.bytes());
                format!("{CHUNKS}/{}/{}/{hex}", &hex[..2], &hex[2..4])
            }
        }
    }

    /// The most bytes it may hold.
    #[must_use]
    pub fn max(&self) -> u64 {
        match self {
            Self::Timestamp | Self::Metadata { .. } => MAX_FETCH,
            Self::Index { .. } => MAX_INDEX,
            Self::Grants { .. } => MAX_GRANTS,
            Self::Object(_) => MAX_OBJECT,
            Self::Chunk(_) => MAX_FRAME,
        }
    }

    /// Whether it is written once and never changed, so a copy may be kept
    /// for as long as one likes: every file but the timestamp.
    #[must_use]
    pub fn lasting(&self) -> bool {
        !matches!(self, Self::Timestamp)
    }

    /// Whether it is named by a digest of its own bytes, or of the bytes
    /// its zstd frame holds, so [`Served::check`] tells the right bytes
    /// from any others. TUF metadata needs its keys for that.
    #[must_use]
    pub fn named_by_digest(&self) -> bool {
        !matches!(self, Self::Timestamp | Self::Metadata { .. })
    }

    /// Checks `bytes` against what can be known without a key: no more
    /// than [`Served::max`], and, if it is [named by a
    /// digest](Served::named_by_digest), that digest. A chunk must be one
    /// zstd frame, as `FORMAT.md` says, of at most a chunk's largest size.
    ///
    /// # Errors
    ///
    /// They aren't the file's, and why.
    pub fn check(&self, bytes: &[u8]) -> Result<(), String> {
        let max = self.max();
        if bytes.len() as u64 > max {
            return Err(format!("is larger than {max} bytes"));
        }
        match self {
            Self::Timestamp | Self::Metadata { .. } => Ok(()),
            Self::Index { sha256, .. } | Self::Grants { sha256 } => {
                if ordin_sign::sha256(bytes) == *sha256 {
                    Ok(())
                } else {
                    Err("isn't the file its SHA-256 name says".to_owned())
                }
            }
            Self::Object(digest) => {
                if Digest::blake3(bytes) == *digest {
                    Ok(())
                } else {
                    Err("isn't the object its name says".to_owned())
                }
            }
            Self::Chunk(digest) => {
                let size = match zstd_safe::get_frame_content_size(bytes) {
                    Ok(Some(size)) if size <= MAX_CHUNK => size,
                    Ok(Some(size)) => {
                        return Err(format!(
                            "its zstd frame holds {size} bytes, more than a chunk's {MAX_CHUNK}"
                        ));
                    }
                    _ => return Err("isn't a zstd frame that records its size".to_owned()),
                };
                let chunk = decompress(bytes, size)?;
                if Digest::blake3(&chunk) == *digest {
                    Ok(())
                } else {
                    Err("isn't the chunk its name says".to_owned())
                }
            }
        }
    }
}

#[cfg(test)]
mod tests;
