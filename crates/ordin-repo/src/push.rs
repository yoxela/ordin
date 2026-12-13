// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! Pushing a repository to an OCI registry (ORD-321), in the order
//! `FORMAT.md` gives: packages, the snapshot, the metadata, and
//! `timestamp.json` last. Until that last tag is moved, every client sees
//! the registry as it was.
//!
//! The directory is the repository, and the registry a copy of it: a
//! registry has no lock, and no way to move a tag only if nobody else did.
//! So a push reads the registry only to see what it lacks, and to refuse
//! one that holds another repository or a newer copy of this one.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{self, Read};
use std::path::PathBuf;
use std::sync::Arc;

use jiff::Timestamp;
use ordin_archive::{
    BlobHasher, BlobId, EMPTY_CONFIG, Image, LEVEL, MAX_FRAME, MAX_LICENSE_TEXT, PackTable, Part,
};
use ordin_core::json::{self, Value};
use ordin_core::{Digest, Facet};
use ordin_fetch::{Content, Pieces};
use ordin_manifest::Manifest;
use ordin_tree::chunk::ChunkIndex;
use ordin_tree::{Kind, Tree};
use ordin_tuf::{Location, MAX_ROOT, MAX_ROOTS};

pub use ordin_fetch::Target;

use crate::error::Error;
use crate::files::Needed;
use crate::gc::read_object;
use crate::index::{Entry, IndexFile, MAX_SHARD, Shard};
use crate::layout::{METADATA, RepoPath, SNAPSHOTS, package_tag};
use crate::output::Output;
use crate::publish::{Count, TIMESTAMP, first_root, format_error, run};
use crate::remote::runtime;

/// What [`push`] did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pushed {
    /// The snapshot the registry has now.
    pub snapshot: String,
    /// The version of its `timestamp` metadata.
    pub timestamp: u64,
    /// The packages.
    pub packages: Count,
    /// The snapshot, and the files of `metadata/` and the grants file.
    pub files: Count,
    /// How many blobs were uploaded, and how many the registry had.
    pub blobs: Count,
    /// How many bytes were uploaded.
    pub bytes: u64,
}

/// What a push has done so far, and where it goes.
struct Push<'a> {
    target: &'a Target,
    blobs: Count,
    bytes: u64,
}

impl Push<'_> {
    /// Uploads what the registry lacks of `blobs`, and tags `image`, which
    /// names them.
    async fn image(
        &mut self,
        tag: &str,
        image: &Image,
        blobs: Vec<(BlobId, Content)>,
    ) -> Result<(), Error> {
        let all = blobs.len();
        let uploaded = self.target.blobs(blobs).await?;
        self.blobs.written += uploaded.len();
        self.blobs.reused += all.saturating_sub(uploaded.len());
        let bytes = uploaded.iter().map(|id| id.size).sum();
        self.bytes = self.bytes.saturating_add(bytes);
        self.target.tag(tag, image).await?;
        Ok(())
    }

    /// Makes `image`, which never changes, the one tagged `tag`, unless it
    /// is, and says whether it wasn't.
    async fn once(
        &mut self,
        tag: &str,
        image: &Image,
        blobs: Vec<(BlobId, Content)>,
    ) -> Result<bool, Error> {
        match self.target.manifest(tag).await? {
            Some(there) if there == image.to_bytes() => Ok(false),
            Some(_) => Err(Error::Repo(format!(
                "{}: already has another {tag}, which is never replaced",
                self.target.url()
            ))),
            None => {
                self.image(tag, image, blobs).await?;
                Ok(true)
            }
        }
    }
}

fn whole(bytes: Vec<u8>) -> (BlobId, Content) {
    (BlobId::of(&bytes), Content::Bytes(bytes))
}

/// The version of the `timestamp` metadata `bytes`. Nothing is trusted for
/// it: it only says which of two copies is newer.
fn version(bytes: &[u8]) -> Option<u64> {
    let Value::Object(file) = json::parse(std::str::from_utf8(bytes).ok()?).ok()? else {
        return None;
    };
    let Value::Object(signed) = file.get("signed")? else {
        return None;
    };
    match signed.get("version")? {
        Value::Int(version) => u64::try_from(*version).ok(),
        _ => None,
    }
}

/// Refuses the registry `target` unless it is empty, or holds the
/// repository `out` as it is now or was before, and returns its
/// `timestamp.json`, if it has one.
async fn check(out: &mut dyn Output, target: &Target) -> Result<Option<Vec<u8>>, Error> {
    let refused = |why: String| Err(Error::Repo(format!("{}: {why}", target.url())));
    let root = first_root(out)?;
    let there = target.file("1.root.json", MAX_ROOT).await?;
    let timestamp = target.file(TIMESTAMP, MAX_ROOT).await?;
    if there.as_ref().is_some_and(|r| *r != root) || (there.is_none() && timestamp.is_some()) {
        return refused("holds another repository, which a push never replaces".to_owned());
    }
    let Some(theirs) = timestamp else {
        return Ok(None);
    };
    let ours = out
        .read(&RepoPath::metadata(TIMESTAMP)?, MAX_ROOT)?
        .unwrap_or_default();
    let (Some(their), Some(our)) = (version(&theirs), version(&ours)) else {
        return refused(format!("its {TIMESTAMP} can't be read"));
    };
    if their > our || (their == our && theirs != ours) {
        return refused(format!(
            "its timestamp is version {their}, and the directory's is version {our}: it was pushed from a newer or another copy of this repository"
        ));
    }
    Ok(Some(theirs))
}

/// Checks that the registry `target` can be reached, and is empty or holds
/// the repository `out` as it is now or was before, as [`push`] does first.
///
/// # Errors
///
/// `out` isn't a repository, the registry couldn't be asked, or it holds
/// another repository or a newer copy of this one.
pub fn check_target(out: &mut dyn Output, target: &Target) -> Result<(), Error> {
    runtime()?.block_on(check(out, target)).map(|_| ())
}

/// Every package of the snapshot `index`, by manifest.
fn entries(
    out: &mut dyn Output,
    index: &IndexFile,
    shards: &mut Vec<(BlobId, Content)>,
) -> Result<BTreeMap<Digest, Entry>, Error> {
    let mut entries = BTreeMap::new();
    for (number, record) in (0..=u8::MAX).zip(&index.shards) {
        let bytes = read_object(out, &record.digest, MAX_SHARD)?;
        let shard = Shard::from_compressed(&bytes, record, number)
            .map_err(format_error(RepoPath::object(&record.digest)))?;
        for entry in shard.keys.into_values().flatten() {
            entries.insert(entry.manifest, entry);
        }
        shards.push(whole(bytes));
    }
    Ok(entries)
}

/// The manifest of the package `entry`, and its bytes.
fn manifest(out: &mut dyn Output, entry: &Entry) -> Result<(Manifest, Vec<u8>), Error> {
    let bytes = read_object(out, &entry.manifest, entry.manifest_size)?;
    let (manifest, _) = Manifest::from_signed_bytes(&bytes)
        .map_err(|e| Error::corrupt(RepoPath::object(&entry.manifest), e.to_string()))?;
    Ok((manifest, bytes))
}

/// Whether `there`, an image manifest a registry has, names every part of
/// the package `entry` but its packs. A push tags a package's image once
/// all of it is uploaded, so then the packs are there too.
fn complete(there: &[u8], entry: &Entry, manifest: &Manifest) -> bool {
    let Ok(image) = Image::from_bytes(there) else {
        return false;
    };
    image.main().blake3 == entry.manifest
        && image.packs().len() == manifest.facets.len()
        && [&entry.chunk_index]
            .into_iter()
            .chain(entry.signatures.iter().map(|s| &s.digest))
            .chain(entry.keyless.iter().map(|b| &b.digest))
            .chain(manifest.license.texts.values())
            .chain(manifest.facets.values().map(|f| &f.tree))
            .all(|digest| image.find(digest).is_some())
}

/// The frames in the files `paths`, one after another.
fn frames(paths: &Arc<Vec<PathBuf>>) -> Content {
    let paths = Arc::clone(paths);
    Content::Pieces(Arc::new(move || -> Pieces {
        let paths = Arc::clone(&paths);
        Box::new((0..paths.len()).map_while(move |n| {
            let path = paths.get(n)?;
            let read = || -> io::Result<Vec<u8>> {
                let mut frame = Vec::new();
                File::open(path)?.take(MAX_FRAME).read_to_end(&mut frame)?;
                Ok(frame)
            };
            Some(read())
        }))
    }))
}

/// The chunk pack of the facet whose tree is `tree`, and its table, as a
/// `.ordin` file has them: each chunk once, in the order the files first
/// need them. Each frame is checked as it is read.
fn pack(
    out: &mut dyn Output,
    tree: &Tree,
    index: &ChunkIndex,
    index_path: &RepoPath,
) -> Result<(PackTable, BlobId, Content), Error> {
    let mut seen = BTreeSet::new();
    let (mut listed, mut paths) = (Vec::new(), Vec::new());
    let mut hasher = BlobHasher::default();
    for entry in tree.entries() {
        let Kind::File(file) = &entry.kind else {
            continue;
        };
        let chunks = index
            .chunks_of(&file.content, file.size)
            .map_err(|e| Error::corrupt(index_path, e.to_string()))?;
        for chunk in chunks {
            if !seen.insert(chunk.digest) {
                continue;
            }
            let path = RepoPath::chunk(&chunk.digest);
            let frame = out
                .read(&path, MAX_FRAME)?
                .ok_or_else(|| Error::corrupt(&path, "is missing"))?;
            Needed::Chunk(chunk)
                .open(&frame)
                .map_err(|why| Error::corrupt(&path, why))?;
            hasher.update(&frame);
            listed.push((chunk.digest, frame.len() as u64));
            paths.push(out.root().join(path.dir()).join(path.name()));
        }
    }
    let table = PackTable::of_frames(LEVEL, listed)
        .map_err(|e| Error::corrupt(index_path, format!("a pack table: {e}")))?;
    Ok((table, hasher.finish(), frames(&Arc::new(paths))))
}

/// The image of the package `entry`, as its `.ordin` file has it, and
/// every blob it names.
fn package(out: &mut dyn Output, entry: &Entry) -> Result<(Image, Vec<(BlobId, Content)>), Error> {
    let (manifest, bytes) = manifest(out, entry)?;
    let mut parts: Vec<(Part, (BlobId, Content))> = vec![(Part::Manifest, whole(bytes))];
    for s in &entry.signatures {
        let bytes = read_object(out, &s.digest, s.size)?;
        parts.push((Part::Signature(s.key.clone()), whole(bytes)));
    }
    for b in &entry.keyless {
        let part = Part::Bundle {
            identity: b.identity.clone(),
            issuer: b.issuer.clone(),
        };
        parts.push((part, whole(read_object(out, &b.digest, b.size)?)));
    }
    for (id, text) in &manifest.license.texts {
        let bytes = read_object(out, text, MAX_LICENSE_TEXT)?;
        parts.push((Part::License(id.clone()), whole(bytes)));
    }
    let index_path = RepoPath::object(&entry.chunk_index);
    let index_bytes = read_object(out, &entry.chunk_index, entry.chunk_index_size)?;
    let (index, _) = ChunkIndex::from_canonical_bytes(&index_bytes)
        .map_err(|e| Error::corrupt(&index_path, e.to_string()))?;
    let (mut tables, mut packs) = (Vec::new(), Vec::new());
    for (facet, listed) in &manifest.facets {
        let facet: &Facet = facet;
        let bytes = read_object(out, &listed.tree, ordin_tree::MAX_SIZE as u64)?;
        let (tree, _) = Tree::from_canonical_bytes(&bytes)
            .map_err(|e| Error::corrupt(RepoPath::object(&listed.tree), e.to_string()))?;
        parts.push((Part::Tree(facet.clone()), whole(bytes)));
        let (table, id, frames) = pack(out, &tree, &index, &index_path)?;
        tables.push((
            Part::PackTable(facet.clone()),
            whole(table.to_canonical_bytes()),
        ));
        packs.push((Part::ChunkPack(facet.clone()), (id, frames)));
    }
    parts.push((Part::ChunkIndex, whole(index_bytes)));
    parts.extend(tables);
    parts.extend(packs);
    let (named, blobs) = parts
        .into_iter()
        .map(|(part, (id, content))| ((part, id), (id, content)))
        .unzip();
    let image = Image::package(named)
        .map_err(|e| Error::corrupt(RepoPath::object(&entry.manifest), e.to_string()))?;
    Ok((image, blobs))
}

/// The files of `metadata/` a client needs, in the order they are pushed,
/// without `timestamp.json`: the current version of each role but `root`,
/// then every version of `root`. A new root may change the keys of the
/// other roles, so it comes as late as it can.
fn metadata(
    out: &mut dyn Output,
    [targets, index, snapshot]: [u64; 3],
) -> Result<Vec<(String, Vec<u8>)>, Error> {
    let mut files = Vec::new();
    for (version, role) in [
        (targets, "targets"),
        (index, "index"),
        (snapshot, "snapshot"),
    ] {
        let name = format!("{version}.{role}.json");
        let path = RepoPath::metadata(&name)?;
        let bytes = out
            .read(&path, ordin_tuf::MAX_FETCH)?
            .ok_or_else(|| Error::corrupt(&path, "is missing"))?;
        files.push((name, bytes));
    }
    for version in 1..=MAX_ROOTS {
        let name = format!("{version}.root.json");
        match out.read(&RepoPath::metadata(&name)?, MAX_ROOT)? {
            Some(bytes) => files.push((name, bytes)),
            None => break,
        }
    }
    Ok(files)
}

/// Makes the registry `target` a copy of the repository `out` as it is
/// now: uploads the packages of its current snapshot the registry lacks,
/// then the snapshot, its grants and its metadata, and moves
/// `timestamp.json` last. A push that was interrupted is finished by
/// running it again.
///
/// The repository's lock must be held, as a
/// [`LocalDir`](crate::LocalDir) does, so that it doesn't change
/// meanwhile. Nothing is removed from the registry.
///
/// # Errors
///
/// The repository's metadata doesn't load or verify, or its `root` or
/// `targets` has expired; a file in it isn't what its name says; the
/// registry holds another repository, a newer copy of this one, or another
/// file under a name that never changes; another push ran at the same
/// time; or the registry refused something or couldn't be reached.
pub fn push(out: &mut dyn Output, target: &Target, now: Timestamp) -> Result<Pushed, Error> {
    let root = first_root(out)?;
    let (metadata_dir, snapshots) = (out.root().join(METADATA), out.root().join(SNAPSHOTS));
    let at = Location {
        metadata: &metadata_dir,
        snapshots: &snapshots,
        root: &root,
    };
    let current = run(ordin_tuf::load(&at, now))??;
    let index_file = current.index.file_name();
    let index = IndexFile::from_bytes(&current.bytes)
        .map_err(format_error(RepoPath::snapshot(&index_file)?))?;
    let [index_version, snapshot_version, timestamp_version] = current.versions;
    let timestamp = out
        .read(&RepoPath::metadata(TIMESTAMP)?, MAX_ROOT)?
        .ok_or_else(|| Error::corrupt(TIMESTAMP, "is missing"))?;

    runtime()?.block_on(async {
        let before = check(out, target).await?;
        let mut push = Push {
            target,
            blobs: Count::default(),
            bytes: 0,
        };
        // Every image names the empty config.
        target.blobs(vec![whole(EMPTY_CONFIG.to_vec())]).await?;

        // The packages the registry lacks.
        let mut shards = Vec::new();
        let entries: Vec<Entry> = entries(out, &index, &mut shards)?.into_values().collect();
        let mut packages = Count::default();
        let mut lacking = BTreeSet::new();
        let tags = entries.iter().map(|e| package_tag(&e.manifest)).collect();
        target
            .manifests(tags, |n, there| {
                if let Some(entry) = entries.get(n) {
                    let (manifest, _) = manifest(out, entry)?;
                    if there.is_some_and(|t| complete(&t, entry, &manifest)) {
                        packages.reused += 1;
                    } else {
                        lacking.insert(n);
                    }
                }
                Ok::<(), Error>(())
            })
            .await?;
        for entry in lacking.iter().filter_map(|n| entries.get(*n)) {
            let (image, blobs) = package(out, entry)?;
            push.image(&package_tag(&entry.manifest), &image, blobs)
                .await?;
            packages.written += 1;
        }

        // The snapshot, and the files that lead to it.
        let mut files = Count::default();
        let mut count = |new: bool| {
            if new {
                files.written += 1;
            } else {
                files.reused += 1;
            }
        };
        let (index_id, index_bytes) = whole(current.bytes.clone());
        let image = Image::snapshot(index_id, shards.iter().map(|(id, _)| *id).collect())
            .map_err(|e| Error::corrupt(&index_file, e.to_string()))?;
        let blobs = std::iter::once((index_id, index_bytes))
            .chain(shards)
            .collect();
        count(push.once(&index_file, &image, blobs).await?);
        let versions = [current.targets_version, index_version, snapshot_version];
        let grants = (current.grants.file_name(), current.grants_bytes.clone());
        for (name, bytes) in std::iter::once(grants).chain(metadata(out, versions)?) {
            let (id, content) = whole(bytes);
            let image = Image::file(id);
            count(push.once(&name, &image, vec![(id, content)]).await?);
        }

        // The timestamp, unless another push moved it.
        if check(out, target).await? != before {
            return Err(Error::Repo(format!(
                "{}: another push changed it meanwhile; push again",
                target.url()
            )));
        }
        let new = before.as_ref() != Some(&timestamp);
        if new {
            let (id, content) = whole(timestamp);
            let image = Image::file(id);
            push.image(TIMESTAMP, &image, vec![(id, content)]).await?;
        }
        count(new);
        Ok(Pushed {
            snapshot: index.snapshot.clone(),
            timestamp: timestamp_version,
            packages,
            files,
            blobs: push.blobs,
            bytes: push.bytes,
        })
    })
}
