// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! Reading a repository's objects and chunks, each checked against what
//! names it. A file read from a directory and one fetched from a mirror
//! are checked by the same code.

use std::borrow::Cow;
use std::fs::File;
use std::io::{ErrorKind, Read};
use std::path::Path;

use ordin_archive::MAX_FRAME;
use ordin_core::Digest;
use ordin_fetch::{Item, Place};
use ordin_tree::chunk::ChunkRef;

use crate::Error;
use crate::index::{ShardRef, decompress};
use crate::layout::{RepoPath, package_tag};
use crate::remote::Fetcher;

/// A file of a repository, and what it must be.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Needed {
    /// The object `digest`, which is exactly `size` bytes.
    Object { digest: Digest, size: u64 },
    /// The object `digest`, which is at most `max` bytes.
    AtMost { digest: Digest, max: u64 },
    /// A chunk: one zstd frame, as `FORMAT.md` says, that decompresses to
    /// the chunk's length, with the chunk's BLAKE3 digest.
    Chunk(ChunkRef),
}

/// Which image of a registry holds a file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Holder {
    /// The snapshot whose index file has this name.
    Snapshot(String),
    /// The package whose manifest has this digest.
    Package(Digest),
}

impl Holder {
    /// The image's tag.
    fn tag(&self) -> String {
        match self {
            Self::Snapshot(file) => file.clone(),
            Self::Package(package) => package_tag(package),
        }
    }
}

impl Needed {
    /// The shard the index file records as `record`.
    pub(crate) fn shard(record: &ShardRef) -> Self {
        Self::Object {
            digest: record.digest,
            size: record.length,
        }
    }

    /// Where it is.
    pub(crate) fn path(&self) -> RepoPath {
        match self {
            Self::Object { digest, .. } | Self::AtMost { digest, .. } => RepoPath::object(digest),
            Self::Chunk(chunk) => RepoPath::chunk(&chunk.digest),
        }
    }

    /// Where it is in a registry, in the image `holder`.
    pub(crate) fn place(&self, holder: &Holder) -> Place {
        Place {
            tag: holder.tag(),
            item: match self {
                Self::Object { digest, .. } | Self::AtMost { digest, .. } => Item::Blob(*digest),
                Self::Chunk(chunk) => Item::Chunk(chunk.digest),
            },
        }
    }

    /// The most bytes it may hold.
    pub(crate) fn max(&self) -> u64 {
        match self {
            Self::Object { size, .. } => *size,
            Self::AtMost { max, .. } => *max,
            Self::Chunk(_) => MAX_FRAME,
        }
    }

    /// Checks that `bytes` are the file's, and returns what it holds: a
    /// chunk's bytes decompressed, and any other file's as they are.
    pub(crate) fn open<'b>(&self, bytes: &'b [u8]) -> Result<Cow<'b, [u8]>, String> {
        match self {
            Self::Object { digest, size } => {
                if bytes.len() as u64 != *size || Digest::blake3(bytes) != *digest {
                    return Err(format!(
                        "isn't the {size} bytes its name and the index give"
                    ));
                }
                Ok(Cow::Borrowed(bytes))
            }
            Self::AtMost { digest, max } => {
                if bytes.len() as u64 > *max {
                    return Err(format!("is larger than {max} bytes"));
                }
                if Digest::blake3(bytes) != *digest {
                    return Err("isn't the object its name says".to_owned());
                }
                Ok(Cow::Borrowed(bytes))
            }
            Self::Chunk(chunk) => {
                if bytes.len() as u64 > MAX_FRAME {
                    return Err(format!("is larger than {MAX_FRAME} bytes"));
                }
                let bytes = decompress(bytes, chunk.length)?;
                if Digest::blake3(&bytes) != chunk.digest {
                    return Err("isn't the chunk its name says".to_owned());
                }
                Ok(Cow::Owned(bytes))
            }
        }
    }
}

/// Reads the file `at` of the repository `dir`, which must be a regular
/// file, as far as one byte past `max`.
fn read_limited(dir: &Path, at: &RepoPath, max: u64) -> Result<Vec<u8>, Error> {
    let path = dir.join(at.dir()).join(at.name());
    let file = match File::open(&path) {
        Ok(f) => f,
        Err(e) if e.kind() == ErrorKind::NotFound => {
            return Err(Error::corrupt(at, "is missing"));
        }
        Err(e) => {
            return Err(Error::Io {
                path: at.to_string(),
                why: e.to_string(),
            });
        }
    };
    let io = |e: std::io::Error| Error::Io {
        path: at.to_string(),
        why: e.to_string(),
    };
    if !file.metadata().map_err(io)?.is_file() {
        return Err(Error::corrupt(at, "isn't a regular file"));
    }
    let mut bytes = Vec::new();
    file.take(max.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(io)?;
    Ok(bytes)
}

/// Reads the file `needed` from the repository `dir`, and checks it.
pub(crate) fn read(dir: &Path, needed: &Needed) -> Result<Vec<u8>, Error> {
    let at = needed.path();
    let bytes = read_limited(dir, &at, needed.max())?;
    let opened = match needed.open(&bytes) {
        Ok(Cow::Owned(opened)) => Some(opened),
        Ok(Cow::Borrowed(_)) => None,
        Err(why) => return Err(Error::corrupt(at, why)),
    };
    Ok(opened.unwrap_or(bytes))
}

/// A repository's files: a directory, and what fetches the files it lacks
/// if the repository is a remote one.
#[derive(Clone, Copy)]
pub(crate) struct Files<'a> {
    dir: &'a Path,
    fetcher: Option<&'a Fetcher<'a>>,
}

impl<'a> Files<'a> {
    /// The repository in the directory `dir`.
    pub(crate) fn local(dir: &'a Path) -> Self {
        Self { dir, fetcher: None }
    }

    /// The repository `fetcher` fetches.
    pub(crate) fn remote(fetcher: &'a Fetcher<'a>) -> Self {
        Self {
            dir: fetcher.dir(),
            fetcher: Some(fetcher),
        }
    }

    /// Says that each of `needed`, with the image that holds it in a
    /// registry, is about to be read, so that they are fetched together. A
    /// local repository has them, or reading says not.
    pub(crate) fn expect(
        &self,
        needed: impl IntoIterator<Item = (Holder, Needed)>,
    ) -> Result<(), Error> {
        match self.fetcher {
            None => Ok(()),
            Some(fetcher) => fetcher.fetch(needed),
        }
    }

    /// Reads the file `needed` and checks it.
    pub(crate) fn read(&self, needed: &Needed) -> Result<Vec<u8>, Error> {
        read(self.dir, needed)
    }

    /// Says that a package's chunks have been read.
    pub(crate) fn package_done(&self) -> Result<(), Error> {
        match self.fetcher {
            None => Ok(()),
            Some(fetcher) => fetcher.package_done(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_file_may_be_as_large_as_its_limit_and_no_larger() {
        let dir = tempfile::tempdir().unwrap();
        let digest = Digest::blake3(b"abc");
        let at = RepoPath::object(&digest);
        std::fs::create_dir_all(dir.path().join(at.dir())).unwrap();
        std::fs::write(dir.path().join(at.dir()).join(at.name()), b"abc").unwrap();
        let read = |max| read(dir.path(), &Needed::AtMost { digest, max });
        assert_eq!(read(3).unwrap(), b"abc");
        assert_eq!(read(4).unwrap(), b"abc");
        let e = read(2).unwrap_err();
        assert_eq!(e.to_string(), format!("{at}: is larger than 2 bytes"));
    }

    #[test]
    fn a_chunk_may_be_as_large_as_a_frame_and_no_larger() {
        let chunk = Needed::Chunk(ChunkRef {
            digest: Digest::blake3(b"abc"),
            length: 3,
        });
        let frame = usize::try_from(MAX_FRAME).unwrap();
        let too_large = format!("is larger than {MAX_FRAME} bytes");
        assert_eq!(chunk.open(&vec![0; frame + 1]).unwrap_err(), too_large);
        assert_ne!(chunk.open(&vec![0; frame]).unwrap_err(), too_large);
    }
}
