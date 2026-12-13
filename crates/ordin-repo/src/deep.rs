// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! Reading everything a host would fetch to install a repository's
//! packages (ORD-312): each package's chunk index, license texts and
//! trees, and each of its files put together from its chunks, as a host
//! puts them together, and checked against its tree.

use std::collections::BTreeSet;
use std::io::{self, Cursor, Read, Write};

use ordin_archive::MAX_LICENSE_TEXT;
use ordin_core::{Digest, Facet};
use ordin_manifest::Manifest;
use ordin_tree::chunk::{ChunkIndex, ChunkRef, chunk_file};
use ordin_tree::{File, FileDigests, Kind, Tree, TreePath};

use crate::Error;
use crate::files::{Files, Holder, Needed};
use crate::index::Entry;
use crate::layout::RepoPath;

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

/// A file's content, read from the repository's chunks one at a time,
/// each checked as it is read. The first error is kept, so it can be
/// given instead of the I/O error the chunker sees.
struct Content<'a> {
    files: Files<'a>,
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
            match self.files.read(&Needed::Chunk(*chunk)) {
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
pub(crate) struct At<'a> {
    pub(crate) index: &'a ChunkIndex,
    pub(crate) index_path: &'a RepoPath,
    pub(crate) tree: &'a Digest,
    pub(crate) facet: &'a Facet,
    pub(crate) path: &'a TreePath,
}

/// Writes the file `file` to `out`, put together from the chunks its chunk
/// index lists, checks it against its tree's record, and cuts it again with the
/// index's chunking, which must give the same chunks. Each chunk is
/// checked against its digest as it is read, so a file that isn't what
/// its tree records is the chunk index's fault. Each chunk read is added to
/// `seen`.
pub(crate) fn read_file(
    files: Files<'_>,
    at: &At<'_>,
    file: &File,
    seen: &mut BTreeSet<Digest>,
    out: &mut dyn Write,
) -> Result<(), Error> {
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
        files,
        chunks: chunks.iter(),
        current: Cursor::new(Vec::new()),
        seen,
        failed: None,
    };
    let mut unwritten = None;
    let cut = chunk_file(&mut content, at.index.chunking(), |_, bytes| {
        out.write_all(bytes).map_err(|e| {
            unwritten = Some(e.to_string());
            io::Error::other("the file couldn't be written")
        })
    });
    if let Some(e) = content.failed {
        return Err(e);
    }
    if let Some(why) = unwritten {
        return Err(Error::Io {
            path: format!("writing {} in facet {}", at.path, at.facet),
            why,
        });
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
    files: Files<'_>,
    entry: &Entry,
    manifest: &[u8],
    seen: &mut Seen,
) -> Result<(), Error> {
    let manifest_path = RepoPath::object(&entry.manifest);
    let (manifest, _) = Manifest::from_signed_bytes(manifest)
        .map_err(|e| Error::corrupt(&manifest_path, e.to_string()))?;
    let texts: Vec<Needed> = manifest
        .license
        .texts
        .values()
        .filter(|text| seen.objects.insert(**text))
        .map(|text| Needed::AtMost {
            digest: *text,
            max: MAX_LICENSE_TEXT,
        })
        .collect();
    let index_path = RepoPath::object(&entry.chunk_index);
    let index = Needed::Object {
        digest: entry.chunk_index,
        size: entry.chunk_index_size,
    };
    let trees: Vec<_> = manifest
        .facets
        .iter()
        .filter(|(_, listed)| seen.trees.insert((entry.chunk_index, listed.tree)))
        .map(|(facet, listed)| {
            let needed = Needed::AtMost {
                digest: listed.tree,
                max: ordin_tree::MAX_SIZE as u64,
            };
            (facet, listed, needed)
        })
        .collect();
    let held = |needed: Needed| (Holder::Package(entry.manifest), needed);
    files.expect(
        texts
            .iter()
            .chain([&index])
            .chain(trees.iter().map(|(_, _, tree)| tree))
            .cloned()
            .map(held),
    )?;
    for text in &texts {
        files.read(text)?;
    }
    let (index, _) = ChunkIndex::from_canonical_bytes(&files.read(&index)?)
        .map_err(|e| Error::corrupt(&index_path, e.to_string()))?;
    for (facet, listed, tree) in &trees {
        let (tree, _) = Tree::from_canonical_bytes(&files.read(tree)?)
            .map_err(|e| Error::corrupt(tree.path(), e.to_string()))?;
        if seen.objects.insert(listed.tree) {
            seen.contents.trees += 1;
        }
        // A file whose chunks the index doesn't list is refused below.
        files.expect(
            tree.entries()
                .iter()
                .filter_map(|file| match &file.kind {
                    Kind::File(f) if !seen.files.contains(&(entry.chunk_index, f.content)) => {
                        index.chunks_of(&f.content, f.size).ok()
                    }
                    _ => None,
                })
                .flatten()
                .map(|chunk| held(Needed::Chunk(chunk))),
        )?;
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
            read_file(files, &at, f, &mut seen.chunks, &mut io::sink())?;
            seen.contents.files += 1;
            seen.contents.bytes = seen.contents.bytes.saturating_add(f.size);
        }
    }
    seen.contents.chunks = seen.chunks.len() as u64;
    Ok(())
}
