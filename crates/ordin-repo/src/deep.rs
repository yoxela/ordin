// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! Reading everything a host would fetch to install a repository's
//! packages (ORD-312): each package's chunk index, license texts and
//! trees, and each of its files put together from its chunks, as a host
//! puts them together, and checked against its tree.

use std::collections::BTreeSet;
use std::io::{self, Cursor, Read};
use std::path::Path;

use ordin_archive::{MAX_FRAME, MAX_LICENSE_TEXT};
use ordin_core::{Digest, Facet};
use ordin_manifest::Manifest;
use ordin_tree::chunk::{ChunkIndex, ChunkRef, chunk_file};
use ordin_tree::{File, FileDigests, Kind, Tree, TreePath};

use crate::Error;
use crate::index::{Entry, decompress};
use crate::layout::RepoPath;
use crate::verify::{object, read_at_most};

/// What a deep check read, besides the packages.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ContentCount {
    /// How many trees, each counted once.
    pub trees: u64,
    /// How many files, each content counted once, were put together from
    /// their chunks.
    pub files: u64,
    /// How many bytes those files hold.
    pub bytes: u64,
    /// How many chunks, each counted once, were read.
    pub chunks: u64,
}

/// What has been checked already, so that each is checked once.
#[derive(Default)]
pub(crate) struct Seen {
    /// Each license text and tree read.
    objects: BTreeSet<Digest>,
    /// Each tree whose files were checked, with the chunk index they were
    /// checked against.
    trees: BTreeSet<(Digest, Digest)>,
    /// Each file content put together, with the chunk index that listed
    /// its chunks.
    files: BTreeSet<(Digest, Digest)>,
    /// Each chunk read.
    chunks: BTreeSet<Digest>,
    /// The counts.
    pub(crate) contents: ContentCount,
}

/// Reads the chunk `chunk` from the repository `dir`: one zstd frame, as
/// `FORMAT.md` says, that decompresses to the chunk's length, with the
/// chunk's BLAKE3 digest.
fn read_chunk(dir: &Path, chunk: &ChunkRef) -> Result<Vec<u8>, Error> {
    let at = RepoPath::chunk(&chunk.digest);
    let frame = read_at_most(dir, &at, MAX_FRAME)?;
    let bytes = decompress(&frame, chunk.length).map_err(|e| Error::corrupt(&at, e))?;
    if Digest::blake3(&bytes) != chunk.digest {
        return Err(Error::corrupt(&at, "isn't the chunk its name says"));
    }
    Ok(bytes)
}

/// A file's content, read from the repository's chunks one at a time,
/// each checked as it is read. The first error is kept, so it can be
/// given instead of the I/O error the chunker sees.
struct Content<'a> {
    dir: &'a Path,
    chunks: std::slice::Iter<'a, ChunkRef>,
    current: Cursor<Vec<u8>>,
    seen: &'a mut BTreeSet<Digest>,
    failed: Option<Error>,
}

impl Read for Content<'_> {
    /// Gives what is left of the current chunk, reading the next one when
    /// it is used up. Each pass uses up a chunk, so this always ends.
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            let count = self.current.read(buf)?;
            if count > 0 || buf.is_empty() {
                return Ok(count);
            }
            let Some(chunk) = self.chunks.next() else {
                return Ok(0);
            };
            match read_chunk(self.dir, chunk) {
                Ok(bytes) => {
                    self.seen.insert(chunk.digest);
                    self.current = Cursor::new(bytes);
                }
                Err(e) => {
                    self.failed = Some(e);
                    return Err(io::Error::other("a chunk failed its check"));
                }
            }
        }
    }
}

/// One file of a tree, and where it is.
struct At<'a> {
    index: &'a ChunkIndex,
    index_path: &'a RepoPath,
    tree: &'a Digest,
    facet: &'a Facet,
    path: &'a TreePath,
}

/// Puts the file `file` together from the chunks its chunk index lists,
/// checks it against its tree's record, and cuts it again with the
/// index's chunking, which must give the same chunks. Each chunk is
/// checked against its digest as it is read, so a file that isn't what
/// its tree records is the chunk index's fault.
fn check_file(dir: &Path, at: &At<'_>, file: &File, seen: &mut Seen) -> Result<(), Error> {
    let wrong = |why: String| {
        Error::corrupt(
            at.index_path,
            format!(
                "for {} in facet {} of tree {}: {why}",
                at.path, at.facet, at.tree
            ),
        )
    };
    let chunks = at
        .index
        .chunks_of(&file.content, file.size)
        .map_err(|e| wrong(e.to_string()))?;
    let mut content = Content {
        dir,
        chunks: chunks.iter(),
        current: Cursor::new(Vec::new()),
        seen: &mut seen.chunks,
        failed: None,
    };
    let cut = chunk_file(&mut content, at.index.chunking(), |_, _| Ok(()));
    if let Some(e) = content.failed {
        return Err(e);
    }
    let cut = cut.map_err(|e| wrong(e.to_string()))?;
    let read = cut.digests();
    let recorded = FileDigests {
        size: file.size,
        content: file.content,
        fsverity: file.fsverity,
    };
    if *read != recorded {
        return Err(wrong(format!(
            "its chunks put together {} bytes with BLAKE3 digest {} and fs-verity digest {}, but the tree records {} bytes, {} and {}",
            read.size, read.content, read.fsverity, file.size, file.content, file.fsverity
        )));
    }
    if cut.chunks() != chunks.as_slice() {
        return Err(wrong(
            "cut again with the index's chunking, the file gives other chunks than it lists"
                .to_owned(),
        ));
    }
    seen.contents.files += 1;
    seen.contents.bytes = seen.contents.bytes.saturating_add(file.size);
    Ok(())
}

/// Reads everything a host would fetch to install the package `entry`,
/// whose manifest is `manifest`: its chunk index, license texts and
/// trees, and each of its files, put together from its chunks.
///
/// # Errors
///
/// A file is missing, or isn't what its name or the file that names it
/// says; or a file of the package can't be put together into what its
/// tree records.
pub(crate) fn check(
    dir: &Path,
    entry: &Entry,
    manifest: &[u8],
    seen: &mut Seen,
) -> Result<(), Error> {
    let manifest_path = RepoPath::object(&entry.manifest);
    let (manifest, _) = Manifest::from_signed_bytes(manifest)
        .map_err(|e| Error::corrupt(&manifest_path, e.to_string()))?;
    for text in manifest.license.texts.values() {
        if seen.objects.insert(*text) {
            read_at_most(dir, &RepoPath::object(text), MAX_LICENSE_TEXT)
                .and_then(|bytes| object_is(text, &bytes))?;
        }
    }
    let index_path = RepoPath::object(&entry.chunk_index);
    let bytes = object(dir, &entry.chunk_index, entry.chunk_index_size)?;
    let (index, _) = ChunkIndex::from_canonical_bytes(&bytes)
        .map_err(|e| Error::corrupt(&index_path, e.to_string()))?;
    for (facet, listed) in &manifest.facets {
        if !seen.trees.insert((entry.chunk_index, listed.tree)) {
            continue;
        }
        let tree_path = RepoPath::object(&listed.tree);
        let bytes = read_at_most(dir, &tree_path, ordin_tree::MAX_SIZE as u64)?;
        object_is(&listed.tree, &bytes)?;
        let (tree, _) = Tree::from_canonical_bytes(&bytes)
            .map_err(|e| Error::corrupt(&tree_path, e.to_string()))?;
        if seen.objects.insert(listed.tree) {
            seen.contents.trees += 1;
        }
        for file in tree.entries() {
            let Kind::File(f) = &file.kind else {
                continue;
            };
            if !seen.files.insert((entry.chunk_index, f.content)) {
                continue;
            }
            let at = At {
                index: &index,
                index_path: &index_path,
                tree: &listed.tree,
                facet,
                path: &file.path,
            };
            check_file(dir, &at, f, seen)?;
        }
    }
    seen.contents.chunks = seen.chunks.len() as u64;
    Ok(())
}

/// Checks that `bytes`, read from `objects/`, have the BLAKE3 digest
/// `digest` that names them.
fn object_is(digest: &Digest, bytes: &[u8]) -> Result<(), Error> {
    if Digest::blake3(bytes) != *digest {
        return Err(Error::corrupt(
            RepoPath::object(digest),
            "isn't the object its name says",
        ));
    }
    Ok(())
}
