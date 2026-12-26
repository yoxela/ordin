// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! Installing from a repository (ORD-323): its current snapshot, opened
//! from a pinned root, and what a host reads of it.
//!
//! Only what is needed is fetched. [`Snapshot::closure`] follows keys from
//! shard to shard, so resolving reads the shards its requirements reach
//! and no others. A [`Key`] finds what provides an atom, or what may
//! supplement what provides it (ORD-324), which the same shard lists. [`Snapshot::packages`] reads the chosen packages'
//! manifests and signatures, and [`Snapshot::contents`] a package's trees,
//! license texts and chunk index; its chunks are fetched only for the
//! files asked for ([`Contents::expect`]).
//!
//! What an index entry says is the repository's word alone. A package is
//! used only as [`Package`], once its manifest and signatures are checked
//! against the snapshot's grants.
//!
//! A vendor may keep its base packages in one repository and publish
//! their updates in another (ORD-341). [`Snapshot::updates_of`] finds, in
//! the updates' snapshot, the updates of bases chosen from the other, and
//! takes one only if a signer of it is granted its names by both
//! repositories' grants.

use std::collections::btree_map::Entry as Slot;
use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::path::{Path, PathBuf};

use ordin_archive::MAX_LICENSE_TEXT;
use ordin_core::{Algorithm, Digest, Facet};
use ordin_manifest::Manifest;
use ordin_sign::TrustedRoot;
use ordin_tree::chunk::ChunkIndex;
use ordin_tree::{File, Tree, TreePath};
use ordin_tuf::{Current, Freshness, RootPin, Source, Stale, Verified, Versions};

use crate::Error;
use crate::deep::{At, read_file};
use crate::files::{Files, Holder, Needed};
use crate::grants::Grants;
use crate::index::{Entry, IndexFile, Shard, shard_of};
use crate::layout::{METADATA, RepoPath, SNAPSHOTS};
use crate::publish::run;
use crate::remote::{Fetcher, PassedOver};
use crate::transport::Transport;
use crate::verify::{
    Checked, Depth, Signed, check_package, check_snapshot, load_shard, read_current, refused,
    signed_objects,
};

/// What to look up in a snapshot's index.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Key {
    /// The packages that provide an atom, or have it as their name.
    Provides(String),
    /// The packages that may supplement what provides an atom: whose
    /// `supplements` it can make hold. Under [`crate::index::ALWAYS`],
    /// those whose `supplements` hold with nothing installed.
    Supplements(String),
}

impl Key {
    /// The atom, or [`crate::index::ALWAYS`]: what the shard is found by.
    #[must_use]
    pub fn text(&self) -> &str {
        match self {
            Self::Provides(k) | Self::Supplements(k) => k,
        }
    }
}

/// Where a snapshot's files are read from.
#[derive(Debug)]
enum Reader<'a> {
    /// A repository's mirrors.
    Remote(Fetcher<'a>),
    /// A repository's directory, by its absolute path.
    Local(PathBuf),
}

/// A repository's current snapshot, verified from a pinned root.
#[derive(Debug)]
pub struct Snapshot<'a> {
    reader: Reader<'a>,
    sigstore: &'a TrustedRoot,
    /// The metadata the refresh verified, and the snapshot it names.
    verified: Verified,
    current: Current,
    index: IndexFile,
    /// The index file's name, which is its image's tag in a registry.
    file_name: String,
    digest: Digest,
    grants: Grants,
    stale: Vec<Stale>,
    passed_over: Vec<PassedOver>,
}

/// A package of a snapshot, checked: its manifest is the one its entry
/// lists, each signature and bundle is for it, and one of its signers is
/// granted its name and everything it provides.
#[derive(Clone, Debug)]
pub struct Package {
    entry: Entry,
    manifest: Manifest,
    signed: Signed,
}

impl Package {
    /// Its identity: its manifest's digest.
    #[must_use]
    pub fn digest(&self) -> Digest {
        self.entry.manifest
    }

    /// Its manifest.
    #[must_use]
    pub fn manifest(&self) -> &Manifest {
        &self.manifest
    }

    /// Its manifest's bytes, which its digest is of.
    #[must_use]
    pub fn manifest_bytes(&self) -> &[u8] {
        &self.signed.manifest
    }

    /// The signer the grants allow it from: a key, or an identity and
    /// issuer.
    #[must_use]
    pub fn signer(&self) -> String {
        self.signed.signer.to_string()
    }

    /// The bytes of each signature and sigstore bundle it carries.
    pub fn signatures(&self) -> impl Iterator<Item = Vec<u8>> + '_ {
        let plain = self.signed.signatures.iter().map(|s| s.to_bytes().to_vec());
        plain.chain(self.signed.bundles.iter().map(|b| b.to_bytes().to_vec()))
    }
}

impl<'a> Snapshot<'a> {
    /// Opens the current snapshot of the repository that `remote`'s
    /// mirrors serve: refreshes the trusted state in `state` from the root
    /// `pin` names, as [`verify_remote`](crate::verify_remote) does, and
    /// reads the snapshot's index file and grants. `sigstore` is what
    /// packages' sigstore bundles are checked against.
    ///
    /// Files are downloaded to `downloads`, or to a temporary directory,
    /// as [`verify_remote`](crate::verify_remote) says.
    ///
    /// # Errors
    ///
    /// The trusted state or the chain doesn't verify, metadata has expired
    /// and `freshness` doesn't allow it, no mirror's metadata could be
    /// used, the index file or the grants break their format, or
    /// `downloads` can't be used.
    pub fn open(
        remote: &'a dyn Transport,
        downloads: Option<&Path>,
        state: &Path,
        pin: &RootPin,
        freshness: Freshness,
        sigstore: &'a TrustedRoot,
    ) -> Result<Self, Error> {
        let fetcher = Fetcher::new(remote, downloads)?;
        let (verified, current, passed_over) = fetcher.refresh(state, pin, freshness)?;
        Self::new(
            Reader::Remote(fetcher),
            sigstore,
            verified,
            current,
            passed_over,
        )
    }

    /// Opens the current snapshot of the repository in the local directory
    /// `dir`, as [`open`](Self::open) opens a remote one: from the root
    /// `pin` names, with the trusted state in `state`.
    ///
    /// # Errors
    ///
    /// `dir` can't be made absolute, the trusted state or the chain doesn't
    /// verify, metadata has expired and `freshness` doesn't allow it, or
    /// the index file or the grants break their format.
    pub fn open_local(
        dir: &Path,
        state: &Path,
        pin: &RootPin,
        freshness: Freshness,
        sigstore: &'a TrustedRoot,
    ) -> Result<Self, Error> {
        let dir = std::path::absolute(dir).map_err(|e| Error::Io {
            path: dir.display().to_string(),
            why: e.to_string(),
        })?;
        let source = Source::local(&dir.join(METADATA), &dir.join(SNAPSHOTS))?;
        let verified = run(ordin_tuf::refresh(&source, state, pin, freshness))??;
        let current = run(verified.current())??;
        Self::new(Reader::Local(dir), sigstore, verified, current, Vec::new())
    }

    fn new(
        reader: Reader<'a>,
        sigstore: &'a TrustedRoot,
        verified: Verified,
        current: Current,
        passed_over: Vec<PassedOver>,
    ) -> Result<Self, Error> {
        let (index, grants) = read_current(&current)?;
        Ok(Self {
            reader,
            sigstore,
            file_name: current.index.file_name(),
            digest: Digest::new(Algorithm::Sha256, current.index.sha256),
            stale: verified.stale().to_vec(),
            verified,
            current,
            index,
            grants,
            passed_over,
        })
    }

    /// Its name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.index.snapshot
    }

    /// The SHA-256 digest of its index file, which fixes every package in
    /// it.
    #[must_use]
    pub fn digest(&self) -> Digest {
        self.digest
    }

    /// How many packages it holds.
    #[must_use]
    pub fn package_count(&self) -> u64 {
        self.index.packages
    }

    /// The versions of the top-level TUF roles the refresh verified,
    /// which a host records so that they never go back.
    #[must_use]
    pub fn versions(&self) -> Versions {
        self.verified.versions()
    }

    /// Each role whose metadata had expired, accepted only because stale
    /// metadata was allowed.
    #[must_use]
    pub fn stale(&self) -> &[Stale] {
        &self.stale
    }

    /// The mirrors whose metadata couldn't be used, before one whose
    /// could.
    #[must_use]
    pub fn passed_over(&self) -> &[PassedOver] {
        &self.passed_over
    }

    fn files(&self) -> Files<'_> {
        match &self.reader {
            Reader::Remote(fetcher) => Files::remote(fetcher),
            Reader::Local(dir) => Files::local(dir),
        }
    }

    /// Checks every package of the snapshot as [`verify`](crate::verify)
    /// does, reading what `depth` says. With `bases`, an update whose base
    /// isn't in this snapshot may be on a base in that one instead
    /// (ORD-341); then one of its signers must be granted its names by
    /// both snapshots' grants.
    ///
    /// # Errors
    ///
    /// As [`verify`](crate::verify) and [`verify_remote`](crate::verify_remote),
    /// or an update's base is in neither snapshot.
    pub fn check(&self, bases: Option<&Snapshot<'_>>, depth: Depth) -> Result<Checked, Error> {
        let checked = check_snapshot(
            self.files(),
            &self.verified,
            &self.current,
            self.sigstore,
            depth,
            bases,
        )?;
        Ok(Checked {
            passed_over: self.passed_over.clone(),
            ..checked
        })
    }

    /// Reads the shards `numbers`, fetched together.
    fn shards(&self, numbers: &BTreeSet<u8>) -> Result<Vec<(u8, Shard)>, Error> {
        let files = self.files();
        let holder = Holder::Snapshot(self.file_name.clone());
        files.expect(
            (0..=u8::MAX)
                .zip(&self.index.shards)
                .filter(|(number, _)| numbers.contains(number))
                .map(|(_, record)| (holder.clone(), Needed::shard(record))),
        )?;
        (0..=u8::MAX)
            .zip(&self.index.shards)
            .filter(|(number, _)| numbers.contains(number))
            .map(|(number, record)| Ok((number, load_shard(files, record, number)?)))
            .collect()
    }

    /// The entry of every package listed under one of `keys`, and of
    /// every package listed under a key that `follow` gives for one of
    /// those entries, and so on, by manifest digest. Only the shards those
    /// keys are in are read.
    ///
    /// # Errors
    ///
    /// A shard couldn't be fetched or breaks its format, a package is
    /// listed under a key that isn't its own or with two entries, or
    /// `follow` failed.
    pub fn closure<E: From<Error>>(
        &self,
        keys: BTreeSet<Key>,
        mut follow: impl FnMut(&Entry) -> Result<BTreeSet<Key>, E>,
    ) -> Result<BTreeMap<Digest, Entry>, E> {
        let mut shards: BTreeMap<u8, Shard> = BTreeMap::new();
        let mut entries: BTreeMap<Digest, Entry> = BTreeMap::new();
        let mut asked = keys.clone();
        let mut next = keys;
        // Each key is asked for once, so this ends.
        while !next.is_empty() {
            let missing = next
                .iter()
                .map(|key| shard_of(key.text()))
                .filter(|number| !shards.contains_key(number))
                .collect();
            shards.extend(self.shards(&missing)?);
            for key in std::mem::take(&mut next) {
                let listed = shards
                    .get_mut(&shard_of(key.text()))
                    .and_then(|shard| match &key {
                        Key::Provides(k) => shard.keys.remove(k),
                        Key::Supplements(k) => shard.supplements.remove(k),
                    })
                    .unwrap_or_default();
                for entry in listed {
                    let why = match &key {
                        Key::Provides(k) if !entry.keys().contains(k) => Some(format!(
                            "it is listed under {k:?}, which it doesn't provide"
                        )),
                        Key::Supplements(k) if !entry.supplementing().contains(k) => Some(format!(
                            "it is listed as supplementing under {k:?}, which its supplements don't reach"
                        )),
                        _ => None,
                    };
                    if let Some(why) = why {
                        return Err(refused(&entry, why).into());
                    }
                    match entries.entry(entry.manifest) {
                        Slot::Occupied(there) if *there.get() == entry => {}
                        Slot::Occupied(_) => {
                            let why = format!(
                                "its entry under {:?} isn't the one under another key",
                                key.text()
                            );
                            return Err(refused(&entry, why).into());
                        }
                        Slot::Vacant(slot) => {
                            let more = follow(&entry)?;
                            next.extend(more.into_iter().filter(|k| asked.insert(k.clone())));
                            slot.insert(entry);
                        }
                    }
                }
            }
        }
        Ok(entries)
    }

    /// The updates the snapshot holds of each of the packages `bases`, in
    /// their order, the highest level of each first (ORD-340). They are
    /// read from the shards of the bases' names, where every update of a
    /// package is listed.
    ///
    /// # Errors
    ///
    /// A shard can't be fetched or read, or lists a package wrongly.
    pub fn updates(&self, bases: &[&Entry]) -> Result<Vec<Entry>, Error> {
        let names = bases
            .iter()
            .map(|base| Key::Provides(base.identity().name.clone()))
            .collect();
        let listed = self.closure(names, |_| Ok::<_, Error>(BTreeSet::new()))?;
        Ok(bases
            .iter()
            .flat_map(|base| crate::index::updates_of(base, listed.values()))
            .cloned()
            .collect())
    }

    /// The updates this snapshot holds of `bases`, packages of the snapshot
    /// `of`, another repository's (ORD-341), as [`updates`](Self::updates)
    /// finds them, each read and checked: its manifest is the one its entry
    /// lists, each signature and bundle is for it, and one of its signers
    /// is granted its name and everything it provides by this snapshot's
    /// grants and by `of`'s.
    ///
    /// # Errors
    ///
    /// A shard or a file of an update can't be fetched or read, a shard
    /// lists a package wrongly, or an update fails its checks.
    pub fn updates_of(&self, of: &Snapshot<'_>, bases: &[&Entry]) -> Result<Vec<Package>, Error> {
        let found = self.updates(bases)?;
        let files = self.files();
        files.expect(found.iter().flat_map(signed_objects))?;
        found
            .into_iter()
            .map(|entry| self.package(files, entry, &[&self.grants, &of.grants]))
            .collect()
    }

    /// Reads and checks the packages `chosen`, whose manifests and
    /// signatures are fetched together.
    ///
    /// # Errors
    ///
    /// One of their files couldn't be fetched, a manifest isn't what its
    /// entry lists or breaks its format, a signature or bundle isn't for
    /// its package, or no signer of a package is granted its name and all
    /// it provides.
    pub fn packages(&self, chosen: Vec<Entry>) -> Result<Vec<Package>, Error> {
        let files = self.files();
        files.expect(chosen.iter().flat_map(signed_objects))?;
        chosen
            .into_iter()
            .map(|entry| self.package(files, entry, &[&self.grants]))
            .collect()
    }

    /// Reads and checks the package `entry`, whose files are expected,
    /// against each of `grants`.
    fn package(
        &self,
        files: Files<'_>,
        entry: Entry,
        grants: &[&Grants],
    ) -> Result<Package, Error> {
        let signed = check_package(files, &entry, grants, self.sigstore)?;
        let (manifest, _) = Manifest::from_signed_bytes(&signed.manifest)
            .map_err(|e| Error::corrupt(RepoPath::object(&entry.manifest), e.to_string()))?;
        Ok(Package {
            entry,
            manifest,
            signed,
        })
    }

    /// Which of `updates` this snapshot holds a base of, by manifest
    /// digest: a package of the update's name and architecture, at its
    /// version without its update level, that isn't an update itself. The
    /// shards of their names are read once.
    pub(crate) fn bases_of(&self, updates: &[&Entry]) -> Result<BTreeSet<Digest>, Error> {
        let names = updates
            .iter()
            .filter_map(|u| u.base())
            .map(|base| Key::Provides(base.name))
            .collect();
        let listed = self.closure(names, |_| Ok::<_, Error>(BTreeSet::new()))?;
        Ok(updates
            .iter()
            .filter(|u| listed.values().any(|e| e.is_base_of(u)))
            .map(|u| u.manifest)
            .collect())
    }

    /// Its grants.
    pub(crate) fn grants(&self) -> &Grants {
        &self.grants
    }

    /// Reads what `package` holds besides its files: its chunk index, and
    /// the license texts and trees its manifest lists.
    ///
    /// # Errors
    ///
    /// One of them couldn't be fetched, isn't what names it says, or
    /// breaks its format.
    pub fn contents<'s>(&'s self, package: &'s Package) -> Result<Contents<'s>, Error> {
        let files = self.files();
        let entry = &package.entry;
        let index = Needed::Object {
            digest: entry.chunk_index,
            size: entry.chunk_index_size,
        };
        let text = |digest: &Digest| Needed::AtMost {
            digest: *digest,
            max: MAX_LICENSE_TEXT,
        };
        let tree = |digest: &Digest| Needed::AtMost {
            digest: *digest,
            max: ordin_tree::MAX_SIZE as u64,
        };
        let manifest = &package.manifest;
        let holder = Holder::Package(entry.manifest);
        files.expect(
            std::iter::once(index.clone())
                .chain(manifest.license.texts.values().map(text))
                .chain(manifest.facets.values().map(|f| tree(&f.tree)))
                .map(|needed| (holder.clone(), needed)),
        )?;
        let index_path = index.path();
        let (index, _) = ChunkIndex::from_canonical_bytes(&files.read(&index)?)
            .map_err(|e| Error::corrupt(&index_path, e.to_string()))?;
        let texts = manifest
            .license
            .texts
            .values()
            .map(|digest| Ok((*digest, files.read(&text(digest))?)))
            .collect::<Result<_, Error>>()?;
        let trees = manifest
            .facets
            .iter()
            .map(|(facet, listed)| {
                let needed = tree(&listed.tree);
                let (read, _) = Tree::from_canonical_bytes(&files.read(&needed)?)
                    .map_err(|e| Error::corrupt(needed.path(), e.to_string()))?;
                Ok((facet.clone(), (listed.tree, read)))
            })
            .collect::<Result<_, Error>>()?;
        Ok(Contents {
            files,
            holder,
            index,
            index_path,
            texts,
            trees,
        })
    }
}

/// What a package holds: its license texts and trees, read, and its files,
/// put together from its chunks as they are asked for.
pub struct Contents<'s> {
    files: Files<'s>,
    holder: Holder,
    index: ChunkIndex,
    index_path: RepoPath,
    texts: BTreeMap<Digest, Vec<u8>>,
    trees: BTreeMap<Facet, (Digest, Tree)>,
}

impl Contents<'_> {
    /// Its license texts, by digest.
    #[must_use]
    pub fn license_texts(&self) -> &BTreeMap<Digest, Vec<u8>> {
        &self.texts
    }

    /// Each facet's tree, with its digest.
    #[must_use]
    pub fn trees(&self) -> &BTreeMap<Facet, (Digest, Tree)> {
        &self.trees
    }

    /// Says that `wanted`, files of the package's trees, are about to be
    /// read, so that their chunks are fetched together.
    ///
    /// # Errors
    ///
    /// A chunk couldn't be fetched, or isn't what its name says.
    pub fn expect<'f>(&self, wanted: impl IntoIterator<Item = &'f File>) -> Result<(), Error> {
        // A file whose chunks the index doesn't list is refused when it
        // is read.
        let chunks = wanted
            .into_iter()
            .filter_map(|f| self.index.chunks_of(&f.content, f.size).ok())
            .flatten();
        self.files
            .expect(chunks.map(|chunk| (self.holder.clone(), Needed::Chunk(chunk))))
    }

    /// Writes the content of `file`, at `path` in the tree of `facet`, to
    /// `out`, put together from its chunks. Each chunk is checked before
    /// it is written, and the whole against `file` at the end, so write to
    /// somewhere that can be thrown away.
    ///
    /// # Errors
    ///
    /// The package has no such facet, the chunk index doesn't list the
    /// file or lists chunks that don't make it, a chunk is missing or
    /// isn't what its name says, or `out` couldn't be written.
    pub fn read_file(
        &self,
        facet: &Facet,
        path: &TreePath,
        file: &File,
        out: &mut dyn Write,
    ) -> Result<(), Error> {
        let Some((tree, _)) = self.trees.get(facet) else {
            return Err(Error::Repo(format!("the package has no facet {facet}")));
        };
        let at = At {
            index: &self.index,
            index_path: &self.index_path,
            tree,
            facet,
            path,
        };
        read_file(self.files, &at, file, &mut BTreeSet::new(), out)
    }

    /// Says that the package's files have been read, so that its chunks
    /// can be removed from a temporary directory.
    ///
    /// # Errors
    ///
    /// They couldn't be removed.
    pub fn done(self) -> Result<(), Error> {
        self.files.package_done()
    }
}
