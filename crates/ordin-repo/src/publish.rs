// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! Making a repository, publishing packages to it and changing its
//! grants, in the order `FORMAT.md` gives: chunks, then each package's
//! objects with its manifest last, then the shards that changed, the index
//! file, the grants file, the metadata, and `timestamp.json` last. Until
//! that last write, every client sees the repository as it was.

use std::collections::{BTreeMap, BTreeSet, btree_map};
use std::fs::File;
use std::future::Future;
use std::path::{Path, PathBuf};

use jiff::Timestamp;
use ordin_archive::{MAX_FRAME, Part, Reader};
use ordin_core::json::{self, Value};
use ordin_core::{Digest, Facet};
use ordin_sign::{Bundle, Signature, TrustedRoot};
use ordin_tree::Kind;
use ordin_tree::chunk::ChunkRef;
use ordin_tuf::{GrantKeys, GrantsTarget, IndexTarget, InitKeys, Lifetimes, Location, OnlineKeys};

use crate::error::Error;
use crate::grants::Grants;
use crate::index::{
    self, Entry, FIELDS, FormatError, Identity, IndexFile, KeylessRef, MAX_PACKAGES, Shard,
    ShardRef, SignatureRef, decompress, shard_of,
};
use crate::layout::{METADATA, RepoPath, SNAPSHOTS, snapshot_name, snapshot_time};
use crate::output::{Created, Output};
use crate::snapshot::Snapshot;

/// The first root, from which a repository's chain is followed.
const ROOT: &str = "1.root.json";
/// The one metadata file that is replaced.
pub(crate) const TIMESTAMP: &str = "timestamp.json";
/// The largest root metadata read.
const MAX_ROOT: u64 = 1 << 20;
/// How many versions a publish skips at most, past files that interrupted
/// publishes left.
const MAX_SKIPPED: u64 = 1024;

/// How many files a publish wrote, and how many it found already there
/// and checked.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Count {
    /// Written.
    pub written: usize,
    /// Already there, and checked against their names.
    pub reused: usize,
}

impl Count {
    fn add(&mut self, created: Created) {
        match created {
            Created::Written => self.written += 1,
            Created::Existed => self.reused += 1,
        }
    }
}

/// What [`init`] made.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Initialized {
    /// The first snapshot, which is empty.
    pub snapshot: String,
    /// Its index file, as the `index` role lists it.
    pub index: IndexTarget,
    /// The grants file, as the `targets` role lists it.
    pub grants: GrantsTarget,
}

/// What [`set_grants`] did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GrantsSet {
    /// The grants file before, as the `targets` role listed it.
    pub previous: GrantsTarget,
    /// The new grants file, as the `targets` role lists it. It may be the
    /// one before: setting the same grants again renews `targets`.
    pub grants: GrantsTarget,
    /// The new versions of the `targets`, `index`, `snapshot` and
    /// `timestamp` metadata.
    pub versions: [u64; 4],
}

/// What became of one package given to [`publish`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Outcome {
    /// The file, as it was given.
    pub file: PathBuf,
    /// The package's identity.
    pub package: Digest,
    /// Its name, version and architecture.
    pub identity: Identity,
    /// Whether it is new in this snapshot. A package already in the
    /// repository, or given twice, is in it once.
    pub added: bool,
}

/// What [`publish`] did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Published {
    /// The new snapshot.
    pub snapshot: String,
    /// The snapshot before it.
    pub previous: String,
    /// Each package given, in order.
    pub packages: Vec<Outcome>,
    /// How many packages the new snapshot holds.
    pub total: u64,
    /// Chunks.
    pub chunks: Count,
    /// Objects other than shards.
    pub objects: Count,
    /// Shards that changed.
    pub shards: Count,
    /// The new versions of the `index`, `snapshot` and `timestamp`
    /// metadata.
    pub versions: [u64; 3],
    /// The new index file, as the `index` role lists it.
    pub index: IndexTarget,
}

/// Runs `f` to its end on a runtime of its own.
pub(crate) fn run<F: Future>(f: F) -> Result<F::Output, Error> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .map_err(|e| Error::Repo(format!("no async runtime: {e}")))?;
    Ok(runtime.block_on(f))
}

/// A new, empty directory for `tough` to write into, removed when dropped.
pub(crate) fn work_dir() -> Result<tempfile::TempDir, Error> {
    tempfile::tempdir().map_err(|e| Error::Repo(format!("no temporary directory: {e}")))
}

pub(crate) fn format_error(path: impl std::fmt::Display) -> impl FnOnce(FormatError) -> Error {
    move |e| Error::corrupt(path, e.0)
}

/// Writes the new file `path`, which must not exist yet.
pub(crate) fn create_new(out: &mut dyn Output, path: &RepoPath, bytes: &[u8]) -> Result<(), Error> {
    match out.create(path, bytes)? {
        Created::Written => Ok(()),
        Created::Existed => Err(Error::Repo(format!(
            "{path}: already exists, and is never replaced"
        ))),
    }
}

/// Writes `bytes` as an object, or checks the one already there.
fn put_object(out: &mut dyn Output, bytes: &[u8]) -> Result<Created, Error> {
    let digest = Digest::blake3(bytes);
    let path = RepoPath::object(&digest);
    let created = out.create(&path, bytes)?;
    if created == Created::Existed {
        let there = out.read(&path, bytes.len() as u64)?;
        if there.as_deref().map(Digest::blake3) != Some(digest) {
            return Err(Error::corrupt(
                &path,
                "isn't the object its name says; it is never overwritten",
            ));
        }
    }
    Ok(created)
}

/// Writes `frame`, the checked frame of `chunk`, or checks the one
/// already there: another package may have compressed it otherwise.
fn put_chunk(out: &mut dyn Output, chunk: &ChunkRef, frame: &[u8]) -> Result<Created, Error> {
    let path = RepoPath::chunk(&chunk.digest);
    let created = out.create(&path, frame)?;
    if created == Created::Existed {
        let there = out
            .read(&path, MAX_FRAME)?
            .ok_or_else(|| Error::corrupt(&path, "disappeared while it was checked"))?;
        let bytes = decompress(&there, chunk.length).map_err(|e| Error::corrupt(&path, e))?;
        if Digest::blake3(&bytes) != chunk.digest {
            return Err(Error::corrupt(
                &path,
                "isn't the chunk its name says; it is never overwritten",
            ));
        }
    }
    Ok(created)
}

/// Writes `bytes` as the new file `path`, whose name records their
/// digest, or checks that the file already there holds exactly them: an
/// interrupted run may have written it.
pub(crate) fn put_named(out: &mut dyn Output, path: &RepoPath, bytes: &[u8]) -> Result<(), Error> {
    if out.create(path, bytes)? == Created::Existed
        && out.read(path, bytes.len() as u64)?.as_deref() != Some(bytes)
    {
        return Err(Error::corrupt(
            path,
            "isn't the file its name says; it is never overwritten",
        ));
    }
    Ok(())
}

/// Writes the metadata files, in order. Only `timestamp.json` may
/// replace a file, and only if `replace`.
fn put_metadata(
    out: &mut dyn Output,
    files: &[(String, Vec<u8>)],
    replace: bool,
) -> Result<(), Error> {
    for (name, bytes) in files {
        let path = RepoPath::metadata(name)?;
        if replace && name == TIMESTAMP {
            out.replace(&path, bytes)?;
        } else {
            create_new(out, &path, bytes)?;
        }
    }
    Ok(())
}

/// Makes a repository in `out`, which must be empty: 256 empty shards, an
/// empty first snapshot, the grants file of `grants`, and the first
/// metadata, signed with every role's key. The keys are checked before
/// anything is written, so keys that are refused leave `out` empty.
/// `timestamp.json` is written last; until it is, `out` is no repository.
///
/// # Errors
///
/// The keys break the format's rules (one key for two roles, or a
/// threshold its keys can't meet), a file couldn't be written, or the
/// metadata couldn't be signed.
pub fn init(
    out: &mut dyn Output,
    keys: &InitKeys,
    grants: &Grants,
    now: Timestamp,
    life: &Lifetimes,
) -> Result<Initialized, Error> {
    ordin_tuf::check_init_keys(keys)?;
    let snapshot = snapshot_name(now);
    let mut shards = Vec::with_capacity(256);
    for n in 0..=u8::MAX {
        let (bytes, record) = Shard::new(n)
            .compress()
            .map_err(format_error(format!("shard {n:02x}")))?;
        put_object(out, &bytes)?;
        shards.push(record);
    }
    let bytes = IndexFile {
        snapshot: snapshot.clone(),
        previous: None,
        packages: 0,
        shards,
    }
    .to_bytes();
    let index = IndexTarget::of(&snapshot, &bytes);
    create_new(out, &RepoPath::snapshot(&index.file_name())?, &bytes)?;
    let bytes = grants.to_bytes();
    let target = GrantsTarget::of(&bytes);
    create_new(out, &RepoPath::snapshot(&target.file_name())?, &bytes)?;
    let work = work_dir()?;
    let snapshots = out.root().join(SNAPSHOTS);
    let signed = run(ordin_tuf::init(
        work.path(),
        keys,
        &index,
        &target,
        &snapshots,
        now,
        life,
    ))??;
    put_metadata(out, &signed.files, false)?;
    Ok(Initialized {
        snapshot,
        index,
        grants: target,
    })
}

/// The repository's first root, which every chain starts from.
pub(crate) fn first_root(out: &mut dyn Output) -> Result<Vec<u8>, Error> {
    out.read(&RepoPath::metadata(ROOT)?, MAX_ROOT)?
        .ok_or_else(|| {
            Error::Repo(format!(
                "{}: isn't a repository: it has no {METADATA}/{ROOT}",
                out.root().display()
            ))
        })
}

/// Makes `grants` the grants of the repository `out`: writes their file,
/// then a new version of `targets` listing it, signed with the `targets`
/// key, a new version of `index` listing the current index file, and new
/// versions of `snapshot` and `timestamp`, `timestamp.json` last. The
/// snapshot doesn't change, and nothing in it is checked again.
///
/// # Errors
///
/// The repository's metadata doesn't load or verify; `root` has expired;
/// a key isn't the repository's for its role; a file in the repository
/// isn't what its name says; a file couldn't be written; or the metadata
/// couldn't be signed.
pub fn set_grants(
    out: &mut dyn Output,
    grants: &Grants,
    keys: &GrantKeys,
    now: Timestamp,
    life: &Lifetimes,
) -> Result<GrantsSet, Error> {
    let root = first_root(out)?;
    let (metadata, snapshots) = (out.root().join(METADATA), out.root().join(SNAPSHOTS));
    let at = Location {
        metadata: &metadata,
        snapshots: &snapshots,
        root: &root,
    };
    let current = run(ordin_tuf::load_for_grants(&at, now))??;
    // Refused keys leave the repository as it was.
    run(ordin_tuf::check_grant_keys(&at, keys))??;
    let bytes = grants.to_bytes();
    let next = GrantsTarget::of(&bytes);
    put_named(out, &RepoPath::snapshot(&next.file_name())?, &bytes)?;
    let versions = [
        free_version(out, "targets", current.targets_version)?,
        free_version(out, "index", current.versions[0])?,
        free_version(out, "snapshot", current.versions[1])?,
    ];
    let work = work_dir()?;
    let signed = run(ordin_tuf::grants(
        work.path(),
        &at,
        keys,
        &next,
        versions,
        now,
        life,
    ))??;
    put_metadata(out, &signed.files, true)?;
    Ok(GrantsSet {
        previous: current.grants,
        grants: next,
        versions: [
            versions[0],
            versions[1],
            versions[2],
            current.versions[2].saturating_add(1),
        ],
    })
}

/// A package read and checked, to be published.
struct Package {
    file: PathBuf,
    image: Digest,
    entry: Entry,
    /// Its signatures, each of which verified, and its bundles.
    signatures: Vec<Signature>,
    bundles: Vec<Bundle>,
}

/// The shard `n` of the snapshot `index`, read once.
fn shard<'a>(
    out: &mut dyn Output,
    index: &IndexFile,
    shards: &'a mut BTreeMap<u8, Shard>,
    n: u8,
) -> Result<&'a mut Shard, Error> {
    match shards.entry(n) {
        btree_map::Entry::Occupied(o) => Ok(o.into_mut()),
        btree_map::Entry::Vacant(v) => {
            let record: ShardRef = index.shards[usize::from(n)];
            let path = RepoPath::object(&record.digest);
            let bytes = out
                .read(&path, record.length)?
                .ok_or_else(|| Error::corrupt(&path, "is missing"))?;
            let shard = Shard::from_compressed(&bytes, &record, n).map_err(format_error(&path))?;
            Ok(v.insert(shard))
        }
    }
}

fn package_error(file: &Path) -> impl FnOnce(ordin_archive::ReadError) -> Error + '_ {
    move |error| Error::Package {
        file: file.display().to_string(),
        error,
    }
}

fn refused(file: &Path, why: String) -> Error {
    Error::Refused {
        file: file.display().to_string(),
        why,
    }
}

/// The package's entry, made from its manifest and its parts'
/// descriptors, and every key its signer must be granted: its name, each
/// atom it provides, and each key it is listed under as supplementing.
fn entry_of(file: &Path, reader: &mut Reader<File>) -> Result<(Entry, BTreeSet<String>), Error> {
    let bytes = reader
        .part_bytes(&Part::Manifest)
        .map_err(package_error(file))?;
    // The reader checked the manifest: it is canonical JSON, an object.
    // Anything else leaves no fields, which the entry refuses.
    let fields: BTreeMap<String, Value> = match std::str::from_utf8(&bytes).map(json::parse) {
        Ok(Ok(Value::Object(manifest))) => manifest
            .into_iter()
            .filter(|(k, _)| FIELDS.contains(&k.as_str()))
            .collect(),
        _ => BTreeMap::new(),
    };
    let mut chunk_index = None;
    let (mut signatures, mut keyless) = (Vec::new(), Vec::new());
    for (part, id) in reader.parts() {
        match part {
            Part::ChunkIndex => chunk_index = Some((id.blake3, id.size)),
            Part::Signature(key) => signatures.push(SignatureRef {
                key: key.clone(),
                digest: id.blake3,
                size: id.size,
            }),
            Part::Bundle { identity, issuer } => keyless.push(KeylessRef {
                identity: identity.clone(),
                issuer: issuer.clone(),
                digest: id.blake3,
                size: id.size,
            }),
            _ => {}
        }
    }
    signatures.sort();
    keyless.sort();
    let chunk_index =
        chunk_index.ok_or_else(|| refused(file, "it has no chunk index".to_owned()))?;
    let entry = Entry::new(
        (Digest::blake3(&bytes), bytes.len() as u64),
        fields,
        chunk_index,
        signatures,
        keyless,
    )
    .map_err(|e| refused(file, e.0))?;
    let keys = entry.granted_keys();
    if let Some(key) = keys.iter().find(|k| !index::key_fits(k)) {
        return Err(refused(
            file,
            format!("{key:?} is too long to be a key of a repository's index"),
        ));
    }
    Ok((entry, keys))
}

/// Refuses the package `file` unless one of its signers is granted every
/// key of `keys`, as [`Grants::check_signers`] decides: the reader
/// verified every signature.
fn check_granted(
    file: &Path,
    reader: &Reader<File>,
    keys: &[String],
    grants: &Grants,
    root: &TrustedRoot,
) -> Result<(), Error> {
    grants
        .check_signers(reader.signatures(), reader.bundles(), keys, root)
        .map(drop)
        .map_err(|why| refused(file, why))
}

/// Opens the package `file`, reading only what [`Reader::open`] reads.
fn open_package(file: &Path) -> Result<Reader<File>, Error> {
    let f = File::open(file).map_err(|e| Error::Io {
        path: file.display().to_string(),
        why: e.to_string(),
    })?;
    Reader::open(f).map_err(package_error(file))
}

/// Opens `file` and checks every byte of it.
fn read_package(file: &Path) -> Result<Reader<File>, Error> {
    let mut reader = open_package(file)?;
    reader.verify().map_err(package_error(file))?;
    Ok(reader)
}

/// Copies every chunk of the package `reader` reads, each checked as it is
/// read, in the order its facets' files first use them.
fn copy_chunks(
    out: &mut dyn Output,
    file: &Path,
    reader: &mut Reader<File>,
    count: &mut Count,
) -> Result<(), Error> {
    let index = reader.chunk_index().map_err(package_error(file))?;
    let facets: Vec<Facet> = reader.facets().cloned().collect();
    let mut seen = BTreeSet::new();
    for facet in &facets {
        let tree = reader.tree(facet).map_err(package_error(file))?;
        let table = reader.pack_table(facet).map_err(package_error(file))?;
        for entry in tree.entries() {
            let Kind::File(f) = &entry.kind else {
                continue;
            };
            let chunks = index
                .chunks_of(&f.content, f.size)
                .map_err(|e| refused(file, e.to_string()))?;
            for chunk in chunks {
                if seen.insert(chunk.digest) {
                    let frame = reader
                        .frame(facet, &table, &chunk)
                        .map_err(package_error(file))?;
                    count.add(put_chunk(out, &chunk, &frame)?);
                }
            }
        }
    }
    Ok(())
}

/// Copies the package's chunks and objects: its license texts, trees,
/// chunk index and signatures, and then its manifest. The file is opened
/// again, and must be the one that was checked.
fn copy_package(
    out: &mut dyn Output,
    package: &Package,
    chunks: &mut Count,
    objects: &mut Count,
) -> Result<(), Error> {
    let file = package.file.as_path();
    let mut reader = open_package(file)?;
    if reader.package() != package.entry.manifest || reader.image() != package.image {
        return Err(refused(
            file,
            "it changed while it was being published".to_owned(),
        ));
    }
    copy_chunks(out, file, &mut reader, chunks)?;
    let parts: Vec<Part> = reader.parts().iter().map(|(p, _)| p.clone()).collect();
    for part in parts.iter().filter(|p| {
        matches!(
            p,
            Part::License(_)
                | Part::Tree(_)
                | Part::ChunkIndex
                | Part::Signature(_)
                | Part::Bundle { .. }
        )
    }) {
        let bytes = reader.part_bytes(part).map_err(package_error(file))?;
        objects.add(put_object(out, &bytes)?);
    }
    let manifest = reader
        .part_bytes(&Part::Manifest)
        .map_err(package_error(file))?;
    objects.add(put_object(out, &manifest)?);
    Ok(())
}

/// Refuses each update of `orphans`, whose bases this repository hasn't
/// got, unless `bases` holds its base and one of its signers is granted
/// its names by `grants` and by `bases`'s grants (ORD-341).
fn check_other_bases(
    orphans: &[&Package],
    grants: &Grants,
    bases: Option<&Snapshot<'_>>,
    sigstore: &TrustedRoot,
) -> Result<(), Error> {
    let Some(first) = orphans.first() else {
        return Ok(());
    };
    let Some(bases) = bases else {
        let base = first
            .entry
            .base()
            .map(|b| b.to_string())
            .unwrap_or_default();
        return Err(refused(
            &first.file,
            format!(
                "it is an update on {base}, which the repository hasn't got; publish the base first, or with it"
            ),
        ));
    };
    let entries: Vec<&Entry> = orphans.iter().map(|p| &p.entry).collect();
    let found = bases.bases_of(&entries)?;
    for package in orphans {
        if !found.contains(&package.entry.manifest) {
            let base = package
                .entry
                .base()
                .map(|b| b.to_string())
                .unwrap_or_default();
            return Err(refused(
                &package.file,
                format!(
                    "it is an update on {base}, which neither the repository nor the bases' repository has got"
                ),
            ));
        }
        let keys: Vec<String> = package.entry.granted_keys().into_iter().collect();
        Grants::check_signers_in(
            &[grants, bases.grants()],
            &package.signatures,
            &package.bundles,
            &keys,
            sigstore,
        )
        .map_err(|why| refused(&package.file, why))?;
    }
    Ok(())
}

/// The first version above `current` that no file of `role` has yet.
pub(crate) fn free_version(out: &mut dyn Output, role: &str, current: u64) -> Result<u64, Error> {
    for v in current.saturating_add(1)..=current.saturating_add(MAX_SKIPPED) {
        if !out.exists(&RepoPath::metadata(&format!("{v}.{role}.json"))?)? {
            return Ok(v);
        }
    }
    Err(Error::Repo(format!(
        "{METADATA}: the next {MAX_SKIPPED} versions of {role}.json are all taken"
    )))
}

/// Publishes the packages `files` to the repository `out` as a new
/// snapshot, named by `now`, with the online keys.
///
/// The new snapshot holds every package of the current one, and each
/// package given that isn't in it yet. Each is read and checked in full
/// before anything is written; one that isn't signed, that none of its
/// signers is granted in full (keyless signatures are verified against
/// the trusted root `sigstore`), or that has the name, version and
/// architecture of another package in the snapshot, is refused, and
/// nothing is published. With no files, the snapshot is published again
/// under a new name, which renews its metadata.
///
/// # Errors
///
/// The repository's metadata doesn't load or verify; `now` doesn't give a
/// name later than the current snapshot's; a package fails its checks or
/// is refused; a file in the repository isn't what its name says; a file
/// couldn't be written; or the metadata couldn't be signed.
pub fn publish(
    out: &mut dyn Output,
    files: &[PathBuf],
    keys: &OnlineKeys,
    sigstore: &TrustedRoot,
    now: Timestamp,
    life: &Lifetimes,
) -> Result<Published, Error> {
    publish_with_bases(out, files, keys, sigstore, now, life, None)
}

/// Publishes as [`publish`] does, to a repository whose updates may be on
/// bases in another repository's snapshot, `bases` (ORD-341): a vendor's
/// public repository of updates, whose bases stay in an entitled one. An
/// update whose base is neither in this repository nor among the files is
/// taken if `bases` holds its base, and one of its signers is granted its
/// name and everything it provides by both repositories' grants.
///
/// # Errors
///
/// As [`publish`]; or an update's base is in neither repository, or no
/// signer of an update on a base in `bases` is granted its names by both.
pub fn publish_with_bases(
    out: &mut dyn Output,
    files: &[PathBuf],
    keys: &OnlineKeys,
    sigstore: &TrustedRoot,
    now: Timestamp,
    life: &Lifetimes,
    bases: Option<&Snapshot<'_>>,
) -> Result<Published, Error> {
    let root = first_root(out)?;
    let (metadata, snapshots) = (out.root().join(METADATA), out.root().join(SNAPSHOTS));
    let at = Location {
        metadata: &metadata,
        snapshots: &snapshots,
        root: &root,
    };
    let current = run(ordin_tuf::load(&at, now))??;
    // Refused keys leave the repository as it was, so a retry with the
    // right ones succeeds at once.
    run(ordin_tuf::check_online_keys(&at, keys))??;
    let index_path = RepoPath::snapshot(&current.index.file_name())?;
    let index = IndexFile::from_bytes(&current.bytes).map_err(format_error(&index_path))?;
    if index.snapshot != current.index.snapshot {
        return Err(Error::corrupt(
            &index_path,
            format!("is snapshot {}'s index file", index.snapshot),
        ));
    }
    let grants_path = RepoPath::snapshot(&current.grants.file_name())?;
    let grants = Grants::from_bytes(&current.grants_bytes).map_err(format_error(&grants_path))?;
    let snapshot = snapshot_name(now);
    let previous = snapshot_time(&index.snapshot).map_err(Error::Time)?;
    if snapshot_time(&snapshot).map_err(Error::Time)? <= previous {
        return Err(Error::Time(format!(
            "the clock gives the snapshot name {snapshot}, which isn't later than the current snapshot, {}",
            index.snapshot
        )));
    }

    // Read and check every package before anything is written.
    let mut shards = BTreeMap::new();
    let mut packages: Vec<Package> = Vec::new();
    let mut outcomes = Vec::with_capacity(files.len());
    for file in files {
        let mut reader = read_package(file)?;
        if reader.signatures().is_empty() && reader.bundles().is_empty() {
            return Err(refused(
                file,
                "it isn't signed; a repository takes only signed packages".to_owned(),
            ));
        }
        let (entry, keys) = entry_of(file, &mut reader)?;
        let identity = entry.identity().clone();
        let name = &identity.name;
        let there = shard(out, &index, &mut shards, shard_of(name))?
            .keys
            .get(name)
            .into_iter()
            .flatten()
            .chain(packages.iter().map(|p| &p.entry))
            .find(|e| e.identity() == &identity)
            .map(|e| e.manifest);
        match there {
            Some(m) if m != entry.manifest => {
                return Err(refused(
                    file,
                    format!(
                        "{identity} is already package {m}; a published package is never replaced"
                    ),
                ));
            }
            _ => {}
        }
        outcomes.push(Outcome {
            file: file.clone(),
            package: entry.manifest,
            identity,
            added: there.is_none(),
        });
        if there.is_none() {
            let keys: Vec<String> = keys.into_iter().collect();
            check_granted(file, &reader, &keys, &grants, sigstore)?;
            packages.push(Package {
                file: file.clone(),
                image: reader.image(),
                entry,
                signatures: reader.signatures().to_vec(),
                bundles: reader.bundles().to_vec(),
            });
        }
    }
    // An update applies only on its base, which must be published already
    // or with it (ORD-340), or be in the bases' repository (ORD-341).
    let mut orphans = Vec::new();
    for package in &packages {
        let Some(base) = package.entry.base() else {
            continue;
        };
        let there = shard(out, &index, &mut shards, shard_of(&base.name))?
            .keys
            .get(&base.name)
            .into_iter()
            .flatten()
            .chain(packages.iter().map(|p| &p.entry))
            .any(|e| e.is_base_of(&package.entry));
        if !there {
            orphans.push(package);
        }
    }
    check_other_bases(&orphans, &grants, bases, sigstore)?;
    let total = index.packages.saturating_add(packages.len() as u64);
    if total > MAX_PACKAGES {
        return Err(Error::Repo(format!(
            "the snapshot would hold {total} packages; it may hold at most {MAX_PACKAGES}"
        )));
    }

    // The new shards.
    let mut changed = BTreeSet::new();
    for package in &packages {
        let listings = package
            .entry
            .keys()
            .into_iter()
            .map(|key| (key, false))
            .chain(
                package
                    .entry
                    .supplementing()
                    .iter()
                    .map(|key| (key.clone(), true)),
            );
        for (key, supplementing) in listings {
            let n = shard_of(&key);
            let shard = shard(out, &index, &mut shards, n)?;
            let map = if supplementing {
                &mut shard.supplements
            } else {
                &mut shard.keys
            };
            let entries = map.entry(key.clone()).or_default();
            // In order of manifest. Pass 1 refused a package already
            // there, so the search never finds it.
            let (Ok(at) | Err(at)) =
                entries.binary_search_by(|e| e.manifest.cmp(&package.entry.manifest));
            entries.insert(at, package.entry.clone());
            let entries = entries.len();
            index::check_key(&key, entries, map.len())
                .map_err(|why| refused(&package.file, format!("shard {n:02x} would have {why}")))?;
            changed.insert(n);
        }
    }

    // Chunks and objects, each package's manifest after its other parts.
    let (mut chunks, mut objects, mut shard_count) =
        (Count::default(), Count::default(), Count::default());
    for package in &packages {
        copy_package(out, package, &mut chunks, &mut objects)?;
    }
    let mut records = index.shards.clone();
    for (n, shard) in shards.iter().filter(|(n, _)| changed.contains(*n)) {
        let (bytes, record) = shard
            .compress()
            .map_err(format_error(format!("shard {n:02x}")))?;
        shard_count.add(put_object(out, &bytes)?);
        records[usize::from(*n)] = record;
    }

    // The index file, then the metadata, the timestamp last.
    let bytes = IndexFile {
        snapshot: snapshot.clone(),
        previous: Some(index.snapshot.clone()),
        packages: total,
        shards: records,
    }
    .to_bytes();
    let target = IndexTarget::of(&snapshot, &bytes);
    create_new(out, &RepoPath::snapshot(&target.file_name())?, &bytes)?;
    let versions = [
        free_version(out, "index", current.versions[0])?,
        free_version(out, "snapshot", current.versions[1])?,
    ];
    let work = work_dir()?;
    let signed = run(ordin_tuf::publish(
        work.path(),
        &at,
        keys,
        &target,
        versions,
        now,
        life,
    ))??;
    put_metadata(out, &signed.files, true)?;
    Ok(Published {
        snapshot,
        previous: index.snapshot,
        packages: outcomes,
        total,
        chunks,
        objects,
        shards: shard_count,
        versions: [
            versions[0],
            versions[1],
            current.versions[2].saturating_add(1),
        ],
        index: target,
    })
}
