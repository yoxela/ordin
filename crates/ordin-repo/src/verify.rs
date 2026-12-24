// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! Checking a repository as a host would (ORD-310): its TUF chain from a
//! pinned root, then every package of its current snapshot against the
//! snapshot's grants, and, in a deep check (ORD-312), everything a host
//! would fetch to install them.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use jiff::Timestamp;
use ordin_core::Digest;
use ordin_core::json::{self, Value};
use ordin_sign::{Bundle, Signature, TrustedRoot};
use ordin_tuf::{Current, Freshness, RootPin, Source, Stale, Verified, Versions};
use ordin_version::Version;

use crate::Error;
use crate::deep::{self, ContentCount, Seen};
use crate::files::{Files, Holder, Needed};
use crate::grants::{Grants, Signer};
use crate::index::{Entry, FIELDS, IndexFile, Shard, ShardRef};
use crate::layout::{METADATA, RepoPath, SNAPSHOTS};
use crate::publish::{format_error, run};
use crate::remote::{Fetcher, PassedOver};
use crate::snapshot::Snapshot;
use crate::transport::Transport;

/// What [`verify`] checked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Checked {
    /// The current snapshot.
    pub snapshot: String,
    /// The versions of the top-level roles.
    pub versions: Versions,
    /// When the timestamp expires.
    pub timestamp_expires: Timestamp,
    /// Each role whose metadata had expired, accepted only because stale
    /// metadata was allowed.
    pub stale: Vec<Stale>,
    /// How many packages the snapshot holds, each checked.
    pub packages: u64,
    /// How many of them are update packages, each on a base the snapshot
    /// holds (ORD-340), or the bases' snapshot it was checked with
    /// (ORD-341).
    pub updates: u64,
    /// How many of those updates are on a base in the bases' snapshot,
    /// not in this one (ORD-341).
    pub on_other_bases: u64,
    /// How many namespaces its grants have.
    pub namespaces: usize,
    /// What a deep check read besides the packages, or `None` if it
    /// wasn't one.
    pub contents: Option<ContentCount>,
    /// The mirrors whose metadata couldn't be used, before one whose
    /// could. Empty for a local directory.
    pub passed_over: Vec<PassedOver>,
}

/// How much of a repository [`verify`] reads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Depth {
    /// What a host reads to resolve against the current snapshot: the
    /// metadata, the index file, grants and shards, and each package's
    /// manifest, signatures and bundles.
    Packages,
    /// All that, and everything a host would fetch to install each
    /// package: its chunk index, license texts and trees, and each of its
    /// files, put together from its chunks and checked against its tree.
    Contents,
}

/// Checks the repository in the local directory `dir` as a host would:
/// refreshes the trusted state in `state` from the root `pin` names (see
/// [`ordin_tuf::refresh`]), then reads the current snapshot's index file
/// and grants, every shard, and every package listed: its manifest, whose
/// fields must be its entry's; each signature and sigstore bundle, which
/// must verify for it (bundles against `sigstore`); and the grants, under
/// which one of its signers must be granted every key it is listed under.
/// With [`Depth::Contents`], it then reads everything a host would fetch
/// to install each package: its chunk index, license texts and trees, and
/// each of its files, put together from its chunks, each chunk checked
/// against its digest and each file against its tree.
///
/// # Errors
///
/// The trusted state or the chain doesn't verify; metadata has expired
/// and `freshness` doesn't allow it; a file isn't what its name or the
/// file that names it says; a package is listed under keys other than its
/// own; a package is refused by the grants; or, in a deep check, a file
/// of a package can't be put together into what its tree records.
pub fn verify(
    dir: &Path,
    state: &Path,
    pin: &RootPin,
    freshness: Freshness,
    sigstore: &TrustedRoot,
    depth: Depth,
) -> Result<Checked, Error> {
    let dir = std::path::absolute(dir).map_err(|e| Error::Io {
        path: dir.display().to_string(),
        why: e.to_string(),
    })?;
    let source = Source::local(&dir.join(METADATA), &dir.join(SNAPSHOTS))?;
    let verified = run(ordin_tuf::refresh(&source, state, pin, freshness))??;
    let current = run(verified.current())??;
    check_snapshot(
        Files::local(&dir),
        &verified,
        &current,
        sigstore,
        depth,
        None,
    )
}

/// Checks the repository that `remote`'s mirrors serve, as [`verify`]
/// checks a local one, reading only what that depth reads.
///
/// The metadata comes from the first mirror whose metadata can be used,
/// the fastest first, and the others passed over are in
/// [`Checked::passed_over`]. With [`Freshness::AllowStale`], expired
/// metadata is used only if no mirror has any that hasn't expired. Every
/// other file comes from whichever mirror gives the right one.
///
/// Files are downloaded to `downloads`, which is made, owner-only, if it
/// isn't there, and those it holds already are checked and not fetched
/// again: a check that was interrupted continues when it is run again.
/// Nothing is ever removed from it. With `None`, a temporary directory
/// holds them, one package's chunks at a time.
///
/// # Errors
///
/// As [`verify`]; or no mirror's metadata could be used, no mirror has the
/// right bytes of a file, or `downloads` isn't a directory of this user's
/// that no one else can write to, or is in use.
pub fn verify_remote(
    remote: &dyn Transport,
    downloads: Option<&Path>,
    state: &Path,
    pin: &RootPin,
    freshness: Freshness,
    sigstore: &TrustedRoot,
    depth: Depth,
) -> Result<Checked, Error> {
    let fetcher = Fetcher::new(remote, downloads)?;
    let (verified, current, passed_over) = fetcher.refresh(state, pin, freshness)?;
    let files = Files::remote(&fetcher);
    let checked = check_snapshot(files, &verified, &current, sigstore, depth, None)?;
    Ok(Checked {
        passed_over,
        ..checked
    })
}

/// The keys a shard lists a package under.
#[derive(Debug, Default)]
struct Listed {
    /// As providing them.
    keys: BTreeSet<String>,
    /// As supplementing what provides them.
    supplementing: BTreeSet<String>,
}

/// The index file and the grants of the snapshot `current`.
pub(crate) fn read_current(current: &Current) -> Result<(IndexFile, Grants), Error> {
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
    Ok((index, grants))
}

/// Reads the shard `number`, which the index file records as `record`.
pub(crate) fn load_shard(files: Files<'_>, record: &ShardRef, number: u8) -> Result<Shard, Error> {
    let needed = Needed::shard(record);
    let bytes = files.read(&needed)?;
    Shard::from_compressed(&bytes, record, number).map_err(format_error(&needed.path()))
}

/// The files [`check_package`] reads of the package `entry`: its manifest,
/// signatures and bundles.
pub(crate) fn signed_objects(entry: &Entry) -> impl Iterator<Item = (Holder, Needed)> + '_ {
    let signatures = entry.signatures.iter().map(|s| (s.digest, s.size));
    let bundles = entry.keyless.iter().map(|b| (b.digest, b.size));
    std::iter::once((entry.manifest, entry.manifest_size))
        .chain(signatures)
        .chain(bundles)
        .map(|(digest, size)| {
            let needed = Needed::Object { digest, size };
            (Holder::Package(entry.manifest), needed)
        })
}

/// Checks the snapshot `current` of `verified`, whose objects and chunks
/// are in `files`, as [`verify`] says. With `bases`, an update whose base
/// this snapshot hasn't got may be on a base in that snapshot, another
/// repository's (ORD-341): one of its signers must then be granted its
/// names by both repositories' grants.
pub(crate) fn check_snapshot(
    files: Files<'_>,
    verified: &Verified,
    current: &Current,
    sigstore: &TrustedRoot,
    depth: Depth,
    bases: Option<&Snapshot<'_>>,
) -> Result<Checked, Error> {
    let index_path = RepoPath::snapshot(&current.index.file_name())?;
    let (index, grants) = read_current(current)?;

    // Every package, with each key it is listed under, as providing and
    // as supplementing.
    let mut packages: BTreeMap<Digest, (Entry, Listed)> = BTreeMap::new();
    let snapshot = Holder::Snapshot(current.index.file_name());
    files.expect(
        index
            .shards
            .iter()
            .map(|r| (snapshot.clone(), Needed::shard(r))),
    )?;
    for (number, record) in (0..=u8::MAX).zip(&index.shards) {
        let at = RepoPath::object(&record.digest);
        let shard = load_shard(files, record, number)?;
        let listings = shard
            .keys
            .into_iter()
            .map(|listed| (listed, false))
            .chain(shard.supplements.into_iter().map(|listed| (listed, true)));
        for ((key, entries), supplementing) in listings {
            for entry in entries {
                let (listed, under) = packages
                    .entry(entry.manifest)
                    .or_insert_with(|| (entry.clone(), Listed::default()));
                if *listed != entry {
                    return Err(Error::corrupt(
                        &at,
                        format!(
                            "lists package {} with an entry other than another shard's",
                            entry.manifest
                        ),
                    ));
                }
                if supplementing {
                    under.supplementing.insert(key.clone());
                } else {
                    under.keys.insert(key.clone());
                }
            }
        }
    }
    if packages.len() as u64 != index.packages {
        return Err(Error::corrupt(
            &index_path,
            format!(
                "says the snapshot holds {} packages, but its shards list {}",
                index.packages,
                packages.len()
            ),
        ));
    }
    // Each update's base is in the snapshot, as publishing requires, or
    // in the bases' snapshot.
    let own: BTreeSet<(&str, &str, &Version)> = packages
        .values()
        .filter(|(entry, _)| !entry.is_update())
        .map(|(entry, _)| {
            let id = entry.identity();
            (id.name.as_str(), id.arch.as_str(), &id.version)
        })
        .collect();
    let mut updates = 0u64;
    let mut orphans = Vec::new();
    for (entry, _) in packages.values() {
        let Some(base) = entry.base() else {
            continue;
        };
        updates += 1;
        if !own.contains(&(base.name.as_str(), base.arch.as_str(), &base.version)) {
            orphans.push(entry);
        }
    }
    // The updates on a base in the bases' snapshot.
    // With none, no shard is read.
    let elsewhere = match bases {
        Some(bases) => bases.bases_of(&orphans)?,
        None => BTreeSet::new(),
    };
    if let Some(entry) = orphans.iter().find(|e| !elsewhere.contains(&e.manifest)) {
        let base = entry.base().map(|b| b.to_string()).unwrap_or_default();
        let why = if bases.is_some() {
            format!(
                "it is an update on {base}, which neither the snapshot nor the bases' repository has got"
            )
        } else {
            format!("it is an update on {base}, which the snapshot hasn't got")
        };
        return Err(refused(entry, why));
    }
    files.expect(
        packages
            .values()
            .flat_map(|(entry, _)| signed_objects(entry)),
    )?;
    let mut seen = Seen::default();
    for (entry, listed) in packages.values() {
        let keys = entry.keys();
        if listed.keys != keys {
            return Err(refused(
                entry,
                format!(
                    "it is listed under {:?}, but its name and provides are {keys:?}",
                    listed.keys
                ),
            ));
        }
        if listed.supplementing != *entry.supplementing() {
            return Err(refused(
                entry,
                format!(
                    "it is listed as supplementing under {:?}, but its supplements reach {:?}",
                    listed.supplementing,
                    entry.supplementing()
                ),
            ));
        }
        let signed = match bases {
            Some(bases) if elsewhere.contains(&entry.manifest) => {
                check_package(files, entry, &[&grants, bases.grants()], sigstore)?
            }
            _ => check_package(files, entry, &[&grants], sigstore)?,
        };
        if depth == Depth::Contents {
            deep::check(files, entry, &signed.manifest, &mut seen)?;
            files.package_done()?;
        }
    }
    Ok(Checked {
        snapshot: index.snapshot,
        versions: verified.versions(),
        timestamp_expires: verified.timestamp_expires(),
        stale: verified.stale().to_vec(),
        packages: index.packages,
        updates,
        on_other_bases: elsewhere.len() as u64,
        namespaces: grants.namespaces().len(),
        contents: (depth == Depth::Contents).then_some(seen.contents),
        passed_over: Vec::new(),
    })
}

/// Refuses the package `entry`.
pub(crate) fn refused(entry: &Entry, why: String) -> Error {
    Error::Refused {
        file: format!("package {} ({})", entry.manifest, entry.identity()),
        why,
    }
}

/// What [`check_package`] read of a package, and who signed it.
#[derive(Clone, Debug)]
pub(crate) struct Signed {
    /// Its manifest's bytes.
    pub(crate) manifest: Vec<u8>,
    /// Its signatures, each of which verified.
    pub(crate) signatures: Vec<Signature>,
    /// Its sigstore bundles.
    pub(crate) bundles: Vec<Bundle>,
    /// The signer the grants allow it from.
    pub(crate) signer: Signer,
}

/// Checks the package `entry`: its manifest's fields must be its entry's,
/// each signature and bundle must be for it, and each of `grants` must
/// grant one of its signers, the same one, its name and everything it
/// provides (see [`Grants::check_signers_in`]).
pub(crate) fn check_package(
    files: Files<'_>,
    entry: &Entry,
    grants: &[&Grants],
    sigstore: &TrustedRoot,
) -> Result<Signed, Error> {
    let refused = |why: String| refused(entry, why);
    let object = |digest: Digest, size: u64| files.read(&Needed::Object { digest, size });
    let manifest = object(entry.manifest, entry.manifest_size)?;
    let fields: BTreeMap<String, Value> = match std::str::from_utf8(&manifest).map(json::parse) {
        Ok(Ok(Value::Object(m))) => m
            .into_iter()
            .filter(|(k, _)| FIELDS.contains(&k.as_str()))
            .collect(),
        _ => return Err(refused("its manifest isn't a JSON object".to_owned())),
    };
    if fields != entry.fields {
        return Err(refused(
            "its manifest's fields aren't the ones its entry in the index gives".to_owned(),
        ));
    }
    let mut signatures = Vec::with_capacity(entry.signatures.len());
    for at in &entry.signatures {
        let bytes = object(at.digest, at.size)?;
        let signature = Signature::from_bytes(&bytes)
            .map_err(|e| refused(format!("its signature by {}: {e}", at.key)))?;
        if signature.key().to_string() != at.key || signature.package() != entry.manifest {
            return Err(refused(format!(
                "its signature listed as by {} is by {} for package {}",
                at.key,
                signature.key(),
                signature.package()
            )));
        }
        signatures.push(signature);
    }
    let mut bundles = Vec::with_capacity(entry.keyless.len());
    for at in &entry.keyless {
        let bytes = object(at.digest, at.size)?;
        let bundle = Bundle::from_bytes(&bytes, &entry.manifest).map_err(|e| {
            refused(format!(
                "its bundle from {} by {}: {e}",
                at.issuer, at.identity
            ))
        })?;
        if bundle.identity() != at.identity || bundle.issuer() != at.issuer {
            return Err(refused(format!(
                "its bundle listed as {} from {} is {} from {}",
                at.identity,
                at.issuer,
                bundle.identity(),
                bundle.issuer()
            )));
        }
        bundles.push(bundle);
    }
    if signatures.is_empty() && bundles.is_empty() {
        return Err(refused("it isn't signed".to_owned()));
    }
    let keys: Vec<String> = entry.granted_keys().into_iter().collect();
    let signer = Grants::check_signers_in(grants, &signatures, &bundles, &keys, sigstore)
        .map_err(refused)?;
    Ok(Signed {
        manifest,
        signatures,
        bundles,
        signer,
    })
}
