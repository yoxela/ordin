// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! Checking a repository as a host would (ORD-310): its TUF chain from a
//! pinned root, then every package of its current snapshot against the
//! snapshot's grants.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{ErrorKind, Read};
use std::path::Path;

use jiff::Timestamp;
use ordin_core::Digest;
use ordin_core::json::{self, Value};
use ordin_sign::{Bundle, Signature, TrustedRoot};
use ordin_tuf::{Freshness, RootPin, Source, Stale, Versions};

use crate::Error;
use crate::grants::Grants;
use crate::index::{Entry, FIELDS, IndexFile, Shard};
use crate::layout::{METADATA, RepoPath, SNAPSHOTS};
use crate::publish::{format_error, run};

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
    /// How many namespaces its grants have.
    pub namespaces: usize,
}

/// Reads the object `digest` of the repository `dir`, which must be
/// exactly `size` bytes with that BLAKE3 digest.
fn object(dir: &Path, digest: &Digest, size: u64) -> Result<Vec<u8>, Error> {
    let at = RepoPath::object(digest);
    let path = dir.join(at.dir()).join(at.name());
    let file = match File::open(&path) {
        Ok(f) => f,
        Err(e) if e.kind() == ErrorKind::NotFound => {
            return Err(Error::corrupt(&at, "is missing"));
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
        return Err(Error::corrupt(&at, "isn't a regular file"));
    }
    let mut bytes = Vec::new();
    file.take(size.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(io)?;
    if bytes.len() as u64 != size || Digest::blake3(&bytes) != *digest {
        return Err(Error::corrupt(
            &at,
            format!("isn't the {size} bytes its name and the index give"),
        ));
    }
    Ok(bytes)
}

/// Checks the repository in the local directory `dir` as a host would:
/// refreshes the trusted state in `state` from the root `pin` names (see
/// [`ordin_tuf::refresh`]), then reads the current snapshot's index file
/// and grants, every shard, and every package listed: its manifest, whose
/// fields must be its entry's; each signature and sigstore bundle, which
/// must verify for it (bundles against `sigstore`); and the grants, under
/// which one of its signers must be granted every key it is listed under.
///
/// # Errors
///
/// The trusted state or the chain doesn't verify; metadata has expired
/// and `freshness` doesn't allow it; a file isn't what its name or the
/// file that names it says; a package is listed under keys other than its
/// own; or a package is refused by the grants.
pub fn verify(
    dir: &Path,
    state: &Path,
    pin: &RootPin,
    freshness: Freshness,
    sigstore: &TrustedRoot,
) -> Result<Checked, Error> {
    let dir = std::path::absolute(dir).map_err(|e| Error::Io {
        path: dir.display().to_string(),
        why: e.to_string(),
    })?;
    let source = Source::local(&dir.join(METADATA), &dir.join(SNAPSHOTS))?;
    let verified = run(ordin_tuf::refresh(&source, state, pin, freshness))??;
    let current = run(verified.current())??;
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

    // Every package, with each key it is listed under.
    let mut packages: BTreeMap<Digest, (Entry, BTreeSet<String>)> = BTreeMap::new();
    for (number, record) in (0..=u8::MAX).zip(&index.shards) {
        let bytes = object(&dir, &record.digest, record.length)?;
        let at = RepoPath::object(&record.digest);
        let shard = Shard::from_compressed(&bytes, record, number).map_err(format_error(&at))?;
        for (key, entries) in shard.keys {
            for entry in entries {
                let (listed, keys) = packages
                    .entry(entry.manifest)
                    .or_insert_with(|| (entry.clone(), BTreeSet::new()));
                if *listed != entry {
                    return Err(Error::corrupt(
                        &at,
                        format!(
                            "lists package {} with an entry other than another shard's",
                            entry.manifest
                        ),
                    ));
                }
                keys.insert(key.clone());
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
    for (entry, listed) in packages.values() {
        check_package(&dir, entry, listed, &grants, sigstore)?;
    }
    Ok(Checked {
        snapshot: index.snapshot,
        versions: verified.versions(),
        timestamp_expires: verified.timestamp_expires(),
        stale: verified.stale().to_vec(),
        packages: index.packages,
        namespaces: grants.namespaces().len(),
    })
}

/// Checks one package listed under `listed`, as [`verify`] says.
fn check_package(
    dir: &Path,
    entry: &Entry,
    listed: &BTreeSet<String>,
    grants: &Grants,
    sigstore: &TrustedRoot,
) -> Result<(), Error> {
    let package = format!("package {} ({})", entry.manifest, entry.identity());
    let refused = |why: String| Error::Refused {
        file: package.clone(),
        why,
    };
    let keys = entry.keys();
    if *listed != keys {
        return Err(refused(format!(
            "it is listed under {listed:?}, but its name and provides are {keys:?}"
        )));
    }
    let manifest = object(dir, &entry.manifest, entry.manifest_size)?;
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
        let bytes = object(dir, &at.digest, at.size)?;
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
        let bytes = object(dir, &at.digest, at.size)?;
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
    let keys: Vec<String> = keys.into_iter().collect();
    grants
        .check_signers(&signatures, &bundles, &keys, sigstore)
        .map_err(refused)
}
