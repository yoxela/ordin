// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! Retention and repository garbage collection (ORD-302): which snapshots
//! a repository keeps, and removing every file that no kept snapshot
//! reaches once it is older than a grace period.
//!
//! Everything a kept snapshot reaches is marked first, each file read
//! checked against its name and its format, and nothing is removed if any
//! of them is missing or wrong. Only then are the files nothing marked
//! removed: index files, then objects, then chunks. `metadata/` and the
//! grants files are never removed, and neither is a name the repository
//! doesn't write.

use std::collections::BTreeSet;

use jiff::{SignedDuration, Timestamp};
use ordin_core::Digest;
use ordin_manifest::Manifest;
use ordin_tree::chunk::ChunkIndex;
use ordin_tree::{Kind as TreeKind, Tree};
use ordin_tuf::{IndexTarget, Location};

use crate::error::Error;
use crate::index::{Entry, IndexFile, MAX_INDEX, Shard};
use crate::layout::{CHUNKS, METADATA, OBJECTS, RepoPath, SNAPSHOTS, snapshot_time};
use crate::output::{Kind, Listed, Output};
use crate::publish::{first_root, format_error, run};

/// How many days a snapshot is kept, by default, after it stopped being
/// current.
pub const DEFAULT_WINDOW_DAYS: u32 = 90;

/// How many days, by default, a file nothing kept reaches is left after it
/// was written.
pub const DEFAULT_GRACE_DAYS: u32 = 7;

/// The end of an index file's name.
const INDEX_SUFFIX: &str = ".index.json";

/// What a repository keeps.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Retention {
    /// How long a snapshot is kept after it stopped being current: after
    /// the publish that replaced it. The current snapshot is always kept.
    pub window: SignedDuration,
    /// How long a file that no kept snapshot reaches is left after it was
    /// written, so that a publish that was interrupted can be retried and
    /// reuse what it wrote.
    pub grace: SignedDuration,
    /// Snapshots kept whatever their age, by name: those that levels and
    /// channels refer to (ORD-800).
    pub keep: BTreeSet<String>,
}

impl Retention {
    /// A window of `window` days and a grace of `grace` days, keeping no
    /// snapshot by name.
    #[must_use]
    pub fn days(window: u32, grace: u32) -> Self {
        let days = |n: u32| SignedDuration::from_hours(i64::from(n) * 24);
        Self {
            window: days(window),
            grace: days(grace),
            keep: BTreeSet::new(),
        }
    }
}

impl Default for Retention {
    fn default() -> Self {
        Self::days(DEFAULT_WINDOW_DAYS, DEFAULT_GRACE_DAYS)
    }
}

/// Files of one kind that no kept snapshot reaches.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Swept {
    /// How many were removed, or would be in a dry run.
    pub removed: u64,
    /// Their bytes.
    pub removed_bytes: u64,
    /// How many are left until they are older than the grace.
    pub waiting: u64,
    /// Their bytes.
    pub waiting_bytes: u64,
}

impl Swept {
    fn add(&mut self, listed: &Listed, removed: bool) {
        if removed {
            self.removed += 1;
            self.removed_bytes = self.removed_bytes.saturating_add(listed.size);
        } else {
            self.waiting += 1;
            self.waiting_bytes = self.waiting_bytes.saturating_add(listed.size);
        }
    }
}

/// What garbage collection kept and removed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Collected {
    /// The current snapshot.
    pub current: String,
    /// Every snapshot kept, newest first; the current one first of all.
    pub kept: Vec<String>,
    /// The snapshots whose index files were removed, or would be in a dry
    /// run, in order of name. A publish that was interrupted leaves an
    /// index file that was never current; it is one of these too.
    pub removed: Vec<String>,
    /// The snapshots whose index files are left until they are older than
    /// the grace, in order of name.
    pub waiting: Vec<String>,
    /// Index files, as `removed` and `waiting` name them.
    pub snapshots: Swept,
    /// Objects: manifests, signatures, license texts, trees, chunk
    /// indexes and shards.
    pub objects: Swept,
    /// Chunks.
    pub chunks: Swept,
}

/// Everything the kept snapshots reach.
#[derive(Default)]
struct Marks {
    objects: BTreeSet<Digest>,
    chunks: BTreeSet<Digest>,
    /// The packages already marked.
    packages: BTreeSet<Digest>,
    /// Each tree already marked with a chunk index: two packages with the
    /// same tree may chunk its files differently.
    trees: BTreeSet<(Digest, Digest)>,
}

/// Whether `s` is `len` lowercase hex digits.
fn is_hex(s: &str, len: usize) -> bool {
    s.len() == len
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// The snapshot an index file's name says it holds, if `file` is the name
/// of an index file: 64 hex digits, a snapshot's name and `.index.json`.
fn index_file_snapshot(file: &str) -> Option<&str> {
    let (sha256, name) = file.strip_suffix(INDEX_SUFFIX)?.split_once('.')?;
    (is_hex(sha256, 64) && snapshot_time(name).is_ok()).then_some(name)
}

/// The object `digest`, checked against its name, at most `max` bytes.
pub(crate) fn read_object(
    out: &mut dyn Output,
    digest: &Digest,
    max: u64,
) -> Result<Vec<u8>, Error> {
    let path = RepoPath::object(digest);
    let bytes = out
        .read(&path, max)?
        .ok_or_else(|| Error::corrupt(&path, "is missing"))?;
    if Digest::blake3(&bytes) != *digest {
        return Err(Error::corrupt(&path, "isn't the object its name says"));
    }
    Ok(bytes)
}

/// The index file of the kept snapshot `name`, from the index files in
/// `snapshots/`, checked against its name.
fn read_kept(
    out: &mut dyn Output,
    listed: &[Listed],
    name: &str,
) -> Result<(String, IndexFile), Error> {
    let files: Vec<&Listed> = listed
        .iter()
        .filter(|l| l.kind == Kind::File && index_file_snapshot(&l.name) == Some(name))
        .collect();
    let [file] = files.as_slice() else {
        return Err(Error::Repo(format!(
            "snapshot {name} is kept, but {SNAPSHOTS}/ holds {} index files for it, not one; nothing was removed",
            files.len()
        )));
    };
    let path = RepoPath::snapshot(&file.name)?;
    let bytes = out
        .read(&path, MAX_INDEX)?
        .ok_or_else(|| Error::corrupt(&path, "is missing"))?;
    if IndexTarget::of(name, &bytes).file_name() != file.name {
        return Err(Error::corrupt(&path, "isn't the file its name says"));
    }
    let index = IndexFile::from_bytes(&bytes).map_err(format_error(&path))?;
    if index.snapshot != name {
        return Err(Error::corrupt(
            &path,
            format!("is snapshot {}'s index file", index.snapshot),
        ));
    }
    Ok((file.name.clone(), index))
}

/// Marks the package `entry` names: its manifest, signatures, chunk index,
/// license texts and trees, and every chunk of its files.
fn mark_package(out: &mut dyn Output, entry: &Entry, marks: &mut Marks) -> Result<(), Error> {
    if !marks.packages.insert(entry.manifest) {
        return Ok(());
    }
    marks.objects.insert(entry.manifest);
    marks.objects.insert(entry.chunk_index);
    marks
        .objects
        .extend(entry.signatures.iter().map(|s| s.digest));
    marks.objects.extend(entry.keyless.iter().map(|k| k.digest));

    let bytes = read_object(out, &entry.manifest, ordin_manifest::MAX_SIZE as u64)?;
    let (manifest, _) = Manifest::from_signed_bytes(&bytes)
        .map_err(|e| Error::corrupt(RepoPath::object(&entry.manifest), e.to_string()))?;
    marks
        .objects
        .extend(manifest.license.texts.values().copied());

    let index_path = RepoPath::object(&entry.chunk_index);
    let bytes = read_object(out, &entry.chunk_index, ordin_tree::chunk::MAX_SIZE as u64)?;
    let (chunk_index, _) = ChunkIndex::from_canonical_bytes(&bytes)
        .map_err(|e| Error::corrupt(&index_path, e.to_string()))?;
    for facet in manifest.facets.values() {
        marks.objects.insert(facet.tree);
        if !marks.trees.insert((entry.chunk_index, facet.tree)) {
            continue;
        }
        let tree_path = RepoPath::object(&facet.tree);
        let bytes = read_object(out, &facet.tree, ordin_tree::MAX_SIZE as u64)?;
        let (tree, _) = Tree::from_canonical_bytes(&bytes)
            .map_err(|e| Error::corrupt(&tree_path, e.to_string()))?;
        for file in tree.entries() {
            let TreeKind::File(f) = &file.kind else {
                continue;
            };
            let chunks = chunk_index
                .chunks_of(&f.content, f.size)
                .map_err(|e| Error::corrupt(&index_path, e.to_string()))?;
            marks.chunks.extend(chunks.iter().map(|c| c.digest));
        }
    }
    Ok(())
}

/// Marks everything the snapshot `index` reaches: its shards and every
/// package they list.
fn mark_snapshot(out: &mut dyn Output, index: &IndexFile, marks: &mut Marks) -> Result<(), Error> {
    for (n, record) in (0..=u8::MAX).zip(&index.shards) {
        if !marks.objects.insert(record.digest) {
            continue;
        }
        let path = RepoPath::object(&record.digest);
        let bytes = out
            .read(&path, record.length)?
            .ok_or_else(|| Error::corrupt(&path, "is missing"))?;
        let shard = Shard::from_compressed(&bytes, record, n).map_err(format_error(&path))?;
        for entry in shard.keys.values().flatten() {
            mark_package(out, entry, marks)?;
        }
    }
    Ok(())
}

/// The digest a file below `objects/` or `chunks/` is named by, if its
/// name is one the repository writes there: 64 hex digits, starting with
/// the digits of the directories it is in.
fn named_digest(prefix: &str, listed: &Listed) -> Option<Digest> {
    (listed.kind == Kind::File && is_hex(&listed.name, 64) && listed.name.starts_with(prefix))
        .then(|| format!("blake3:{}", listed.name).parse().ok())
        .flatten()
}

/// The directories of `dir` named by two hex digits, in order.
fn hex_dirs(out: &mut dyn Output, dir: &str) -> Result<Vec<String>, Error> {
    Ok(out
        .list(dir)?
        .into_iter()
        .filter(|l| l.kind == Kind::Dir && is_hex(&l.name, 2))
        .map(|l| l.name)
        .collect())
}

/// What the sweep does with each file that nothing kept reaches.
struct Sweep {
    /// Files written at or before this are removed.
    cutoff: Timestamp,
    dry_run: bool,
}

impl Sweep {
    /// Removes the file `listed` at `path` if it is older than the grace,
    /// and counts it; returns whether it was removed.
    fn file(
        &self,
        out: &mut dyn Output,
        path: &RepoPath,
        listed: &Listed,
        swept: &mut Swept,
    ) -> Result<bool, Error> {
        let old = listed.modified <= self.cutoff;
        if old && !self.dry_run {
            out.remove(path)?;
        }
        swept.add(listed, old);
        Ok(old)
    }

    /// Sweeps the files of one directory of objects or chunks.
    fn dir(
        &self,
        out: &mut dyn Output,
        dir: &str,
        prefix: &str,
        marked: &BTreeSet<Digest>,
        swept: &mut Swept,
    ) -> Result<(), Error> {
        for listed in out.list(dir)? {
            let Some(digest) = named_digest(prefix, &listed) else {
                continue;
            };
            if !marked.contains(&digest) {
                self.file(out, &RepoPath::new(dir, &listed.name)?, &listed, swept)?;
            }
        }
        Ok(())
    }
}

/// Collects the repository `out`'s garbage at `now`: keeps the snapshots
/// `retention` keeps, and removes every index file, object and chunk that
/// none of them reaches and that was written longer ago than the grace.
/// In a dry run, it says what it would remove and removes nothing.
///
/// A snapshot is kept if it is current, if it stopped being current
/// within the window, or if `retention` names it. Each kept snapshot's
/// index file is found from the one after it, through its `previous`
/// name, from the current one back.
///
/// # Errors
///
/// The repository's metadata doesn't load or verify, or `root` has
/// expired; a kept snapshot has no index file, or more than one; a file a
/// kept snapshot reaches is missing, isn't what its name says, or breaks
/// its format; or a file couldn't be read or removed. Nothing is removed
/// unless everything a kept snapshot reaches was found and checked.
pub fn collect(
    out: &mut dyn Output,
    retention: &Retention,
    now: Timestamp,
    dry_run: bool,
) -> Result<Collected, Error> {
    let root = first_root(out)?;
    let (metadata, snapshots) = (out.root().join(METADATA), out.root().join(SNAPSHOTS));
    let at = Location {
        metadata: &metadata,
        snapshots: &snapshots,
        root: &root,
    };
    let current = run(ordin_tuf::load_for_grants(&at, now))??;
    let current_file = current.index.file_name();
    let current_path = RepoPath::snapshot(&current_file)?;
    let index = IndexFile::from_bytes(&current.bytes).map_err(format_error(&current_path))?;
    if index.snapshot != current.index.snapshot {
        return Err(Error::corrupt(
            &current_path,
            format!("is snapshot {}'s index file", index.snapshot),
        ));
    }

    // The kept snapshots: the current one, back through the window, and
    // those named.
    let listed = out.list(SNAPSHOTS)?;
    let window_start = now.checked_sub(retention.window).unwrap_or(Timestamp::MIN);
    let mut kept = Vec::new();
    let mut newest = (current_file, index);
    loop {
        // The snapshot before stopped being current when this one was
        // published.
        let replaced = snapshot_time(&newest.1.snapshot).map_err(Error::Time)?;
        let previous = newest.1.previous.clone();
        kept.push(newest);
        match previous {
            Some(name) if replaced >= window_start => newest = read_kept(out, &listed, &name)?,
            _ => break,
        }
    }
    for name in &retention.keep {
        snapshot_time(name)
            .map_err(|e| Error::Repo(format!("{name:?} can't name a snapshot: {e}")))?;
        if !kept.iter().any(|(_, i)| &i.snapshot == name) {
            kept.push(read_kept(out, &listed, name)?);
        }
    }

    // Mark everything they reach, before anything is removed.
    let mut marks = Marks::default();
    for (_, index) in &kept {
        mark_snapshot(out, index, &mut marks)?;
    }

    // Sweep: index files, then objects, then chunks.
    let sweep = Sweep {
        cutoff: now.checked_sub(retention.grace).unwrap_or(Timestamp::MIN),
        dry_run,
    };
    let kept_files: BTreeSet<&str> = kept.iter().map(|(f, _)| f.as_str()).collect();
    let mut collected = Collected {
        current: current.index.snapshot.clone(),
        kept: Vec::new(),
        removed: Vec::new(),
        waiting: Vec::new(),
        snapshots: Swept::default(),
        objects: Swept::default(),
        chunks: Swept::default(),
    };
    for file in listed.iter().filter(|l| l.kind == Kind::File) {
        let Some(name) = index_file_snapshot(&file.name) else {
            continue;
        };
        if kept_files.contains(file.name.as_str()) {
            continue;
        }
        let path = RepoPath::snapshot(&file.name)?;
        if sweep.file(out, &path, file, &mut collected.snapshots)? {
            collected.removed.push(name.to_owned());
        } else {
            collected.waiting.push(name.to_owned());
        }
    }
    for a in hex_dirs(out, OBJECTS)? {
        let dir = format!("{OBJECTS}/{a}");
        sweep.dir(out, &dir, &a, &marks.objects, &mut collected.objects)?;
    }
    for a in hex_dirs(out, CHUNKS)? {
        for b in hex_dirs(out, &format!("{CHUNKS}/{a}"))? {
            let dir = format!("{CHUNKS}/{a}/{b}");
            sweep.dir(
                out,
                &dir,
                &format!("{a}{b}"),
                &marks.chunks,
                &mut collected.chunks,
            )?;
        }
    }

    collected.removed.sort_unstable();
    collected.waiting.sort_unstable();
    let mut names: Vec<String> = kept.into_iter().map(|(_, i)| i.snapshot).collect();
    names.sort_unstable_by(|a, b| b.cmp(a));
    collected.kept = names;
    Ok(collected)
}

#[cfg(test)]
mod tests;
