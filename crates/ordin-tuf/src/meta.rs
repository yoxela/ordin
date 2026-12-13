// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! Making, loading and advancing a repository's TUF metadata.

use std::collections::HashMap;
use std::fs;
use std::num::NonZeroU64;
use std::path::Path;

use aws_lc_rs::digest::{SHA256, digest};
use aws_lc_rs::rand::SystemRandom;
use jiff::{SignedDuration, Timestamp};
use tough::editor::RepositoryEditor;
use tough::editor::signed::SignedRole;
use tough::editor::targets::TargetsEditor;
use tough::key_source::KeySource;
use tough::schema::decoded::{Decoded, Hex};
use tough::schema::{Hashes, KeyHolder, PathPattern, PathSet, RoleType, Target};
use tough::{
    ExpirationEnforcement, FilesystemTransport, IntoVec, Repository, RepositoryLoader, TargetName,
    Transport, TransportError, TransportErrorKind, TransportStream,
};
use url::Url;

use crate::draft::{RootKeys, Signers, check_apart, root_keys};
use crate::key::RoleKey;

/// The delegated role that signs the index files.
pub(crate) const INDEX_ROLE: &str = "index";

/// The index files' target names: `<snapshot>.index.json`, with no `/`.
pub(crate) const INDEX_SUFFIX: &str = ".index.json";

/// The TUF specification version written.
pub(crate) const SPEC_VERSION: &str = "1.0.0";

/// The largest index file, as `ordin-repo`'s format allows.
const MAX_INDEX: u64 = 1 << 20;

/// The one target `targets` lists itself: the repository's grants.
pub(crate) const GRANTS: &str = "grants.json";

/// The largest grants file, as `ordin-repo`'s format allows.
pub(crate) const MAX_GRANTS: u64 = 1 << 20;

/// Why TUF metadata couldn't be made, loaded or advanced.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// `tough` refused, with its reason and each cause under it.
    #[error("TUF metadata: {0}")]
    Tuf(String),
    /// The keys given aren't the ones the repository trusts, one key was
    /// given for two roles, or a role's keys or threshold break the
    /// format's rules.
    #[error("{0}")]
    Keys(String),
    /// A draft of offline metadata can't be read, or isn't one this
    /// repository can take.
    #[error("the draft: {0}")]
    Draft(String),
    /// An offline role's metadata has expired: no client would accept
    /// anything published under it.
    #[error(
        "the {role} metadata expired at {at}; it is signed with an offline key, and must be signed again before anything is published"
    )]
    Expired {
        /// The role.
        role: &'static str,
        /// When it expired.
        at: String,
    },
    /// The index role doesn't list exactly one index file as the format
    /// requires, or an index target isn't one.
    #[error("the index metadata: {0}")]
    Index(String),
    /// The targets role doesn't list the grants file alone, as the format
    /// requires, or the file isn't what its target records.
    #[error("the targets metadata: {0}")]
    Grants(String),
    /// A file couldn't be read or written.
    #[error("{path}: {why}")]
    Io {
        /// The file.
        path: String,
        /// What failed.
        why: String,
    },
    /// A time is outside what TUF metadata can hold.
    #[error("an expiry time is out of range: {0}")]
    Time(String),
    /// A root pin can't be read, or no root of the repository is the one
    /// pinned.
    #[error("{0}")]
    Pin(String),
    /// A host's trusted state can't be used.
    #[error("the trusted state {path}: {why}")]
    State {
        /// The file or directory.
        path: String,
        /// What is wrong with it.
        why: String,
    },
    /// Metadata a host read has expired, and stale metadata wasn't
    /// allowed.
    #[error(
        "the {role} metadata has expired; a host refuses expired metadata, so that nobody can freeze it on an old snapshot, unless stale metadata is allowed explicitly"
    )]
    Stale {
        /// The role.
        role: String,
    },
    /// The clock is more than five minutes behind the latest time the
    /// trusted state was used at.
    #[error(
        "the clock reads {now}, more than 5 minutes earlier than {latest}, when this host last trusted the repository's metadata; a clock set back could make expired metadata look current"
    )]
    Clock {
        /// The time the clock read.
        now: String,
        /// The latest time the state was used at.
        latest: String,
    },
}

/// `tough`'s error, with every cause under it.
pub(crate) fn tuf(e: &dyn std::error::Error) -> Error {
    let mut text = e.to_string();
    let mut source = e.source();
    while let Some(cause) = source {
        text.push_str(": ");
        text.push_str(&cause.to_string());
        source = cause.source();
    }
    Error::Tuf(text)
}

pub(crate) fn io(path: &Path, e: &std::io::Error) -> Error {
    Error::Io {
        path: path.display().to_string(),
        why: e.to_string(),
    }
}

/// How long each role's metadata stays valid after it is signed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Lifetimes {
    /// `root`.
    pub root: SignedDuration,
    /// `targets`.
    pub targets: SignedDuration,
    /// `index`.
    pub index: SignedDuration,
    /// `snapshot`.
    pub snapshot: SignedDuration,
    /// `timestamp`.
    pub timestamp: SignedDuration,
}

impl Default for Lifetimes {
    /// The format's defaults: a year for the offline roles, 30 days for
    /// `index` and `snapshot`, and 7 days for `timestamp`.
    fn default() -> Self {
        let days = |n: i64| SignedDuration::from_hours(24 * n);
        Self {
            root: days(365),
            targets: days(365),
            index: days(30),
            snapshot: days(30),
            timestamp: days(7),
        }
    }
}

pub(crate) fn expires(now: Timestamp, life: SignedDuration) -> Result<Timestamp, Error> {
    now.checked_add(life)
        .map_err(|e| Error::Time(e.to_string()))
}

/// An offline role's keys, and how many of them must sign.
#[derive(Clone, Debug)]
pub struct OfflineKeys {
    /// The keys, at most [`MAX_ROLE_KEYS`](crate::MAX_ROLE_KEYS).
    pub keys: Vec<RoleKey>,
    /// How many of them must sign.
    pub threshold: NonZeroU64,
}

impl OfflineKeys {
    /// One key, which alone signs.
    #[must_use]
    pub fn one(key: RoleKey) -> Self {
        Self {
            keys: vec![key],
            threshold: NonZeroU64::MIN,
        }
    }
}

/// Every role's keys, for making a repository.
#[derive(Clone, Debug)]
pub struct InitKeys {
    /// `root`, offline, signed by a threshold of its keys.
    pub root: OfflineKeys,
    /// `targets`, offline, signed by a threshold of its keys.
    pub targets: OfflineKeys,
    /// `index`, online.
    pub index: RoleKey,
    /// `snapshot`, online.
    pub snapshot: RoleKey,
    /// `timestamp`, online.
    pub timestamp: RoleKey,
}

/// The keys that change a repository's grants: `targets`, offline, and
/// the online `index`, `snapshot` and `timestamp`.
#[derive(Clone, Debug)]
pub struct GrantKeys {
    /// `targets`: as many of its keys as its threshold needs.
    pub targets: Vec<RoleKey>,
    /// `index`.
    pub index: RoleKey,
    /// `snapshot`.
    pub snapshot: RoleKey,
    /// `timestamp`.
    pub timestamp: RoleKey,
}

/// The online roles' keys, for publishing.
#[derive(Clone, Debug)]
pub struct OnlineKeys {
    /// `index`.
    pub index: RoleKey,
    /// `snapshot`.
    pub snapshot: RoleKey,
    /// `timestamp`.
    pub timestamp: RoleKey,
}

/// A snapshot's index file, as the `index` role lists it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IndexTarget {
    /// The snapshot's name.
    pub snapshot: String,
    /// The file's length in bytes.
    pub length: u64,
    /// Its SHA-256 digest, which TUF checks, and which names the file.
    pub sha256: [u8; 32],
    /// Its BLAKE3 digest, as `blake3:` and hex.
    pub blake3: String,
}

impl IndexTarget {
    /// The target for the index file `bytes` of the snapshot `snapshot`.
    #[must_use]
    pub fn of(snapshot: &str, bytes: &[u8]) -> Self {
        let mut sha256 = [0; 32];
        sha256.copy_from_slice(digest(&SHA256, bytes).as_ref());
        Self {
            snapshot: snapshot.to_owned(),
            length: bytes.len() as u64,
            sha256,
            blake3: ordin_core::Digest::blake3(bytes).to_string(),
        }
    }

    /// The target's name: `<snapshot>.index.json`.
    #[must_use]
    pub fn name(&self) -> String {
        format!("{}{INDEX_SUFFIX}", self.snapshot)
    }

    /// The file's name in `snapshots/`: the SHA-256 digest, then the
    /// target's name, as consistent snapshots store it.
    #[must_use]
    pub fn file_name(&self) -> String {
        format!("{}.{}", hex(&self.sha256), self.name())
    }

    pub(crate) fn target(&self) -> Result<(TargetName, Target), Error> {
        // A name is one path segment, and holds no `:`: before a `:`, a
        // name that starts with a letter would be a URL scheme.
        let allowed = |b: u8| b.is_ascii_alphanumeric() || b"-._".contains(&b);
        if self.snapshot.is_empty() || !self.snapshot.bytes().all(allowed) {
            return Err(Error::Index(format!(
                "{:?} can't name a snapshot",
                self.snapshot
            )));
        }
        let name = TargetName::new(self.name()).map_err(|e| tuf(&e))?;
        let target = file_target(
            self.length,
            &self.sha256,
            &[("blake3", &self.blake3), ("snapshot", &self.snapshot)],
        );
        Ok((name, target))
    }
}

/// A repository's grants file, as the `targets` role lists it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GrantsTarget {
    /// The file's length in bytes.
    pub length: u64,
    /// Its SHA-256 digest, which TUF checks, and which names the file.
    pub sha256: [u8; 32],
    /// Its BLAKE3 digest, as `blake3:` and hex.
    pub blake3: String,
}

impl GrantsTarget {
    /// The target for the grants file `bytes`.
    #[must_use]
    pub fn of(bytes: &[u8]) -> Self {
        let mut sha256 = [0; 32];
        sha256.copy_from_slice(digest(&SHA256, bytes).as_ref());
        Self {
            length: bytes.len() as u64,
            sha256,
            blake3: ordin_core::Digest::blake3(bytes).to_string(),
        }
    }

    /// The file's name in `snapshots/`: the SHA-256 digest, then
    /// `grants.json`, as consistent snapshots store it.
    #[must_use]
    pub fn file_name(&self) -> String {
        format!("{}.{GRANTS}", hex(&self.sha256))
    }

    pub(crate) fn target(&self) -> Result<(TargetName, Target), Error> {
        let name = TargetName::new(GRANTS).map_err(|e| tuf(&e))?;
        let target = file_target(self.length, &self.sha256, &[("blake3", &self.blake3)]);
        Ok((name, target))
    }
}

/// A target of `length` bytes with the SHA-256 digest `sha256`, and the
/// text members `custom`.
fn file_target(length: u64, sha256: &[u8; 32], custom: &[(&str, &str)]) -> Target {
    Target {
        length,
        hashes: Hashes {
            sha256: Decoded::from(sha256.to_vec()),
            _extra: HashMap::new(),
        },
        custom: custom
            .iter()
            .map(|(k, v)| ((*k).to_owned(), serde_json::Value::String((*v).to_owned())))
            .collect(),
        _extra: HashMap::new(),
    }
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Metadata files to write, by name, in the order the format writes
/// them: `timestamp.json` last.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Signed {
    /// Each file's name in `metadata/`, and its bytes.
    pub files: Vec<(String, Vec<u8>)>,
}

/// A repository's metadata as loaded, checked through its chain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Current {
    /// The current versions of `index`, `snapshot` and `timestamp`.
    pub versions: [u64; 3],
    /// The current snapshot's index file, as the `index` role lists it.
    pub index: IndexTarget,
    /// The index file's bytes, checked against the target.
    pub bytes: Vec<u8>,
    /// The current version of `targets`.
    pub targets_version: u64,
    /// The grants file, as the `targets` role lists it.
    pub grants: GrantsTarget,
    /// The grants file's bytes, checked against the target.
    pub grants_bytes: Vec<u8>,
}

pub(crate) fn boxed(keys: &[&RoleKey]) -> Vec<Box<dyn KeySource>> {
    keys.iter()
        .map(|k| Box::new((*k).clone()) as Box<dyn KeySource>)
        .collect()
}

pub(crate) fn version(n: u64) -> Result<NonZeroU64, Error> {
    NonZeroU64::new(n).ok_or_else(|| Error::Tuf("a version can't be 0".to_owned()))
}

pub(crate) fn key_id(key: &RoleKey) -> Result<Decoded<Hex>, Error> {
    key.tuf_key().key_id().map_err(|e| tuf(&e))
}

pub(crate) fn url(dir: &Path) -> Result<Url, Error> {
    Url::from_directory_path(dir).map_err(|()| Error::Io {
        path: dir.display().to_string(),
        why: "isn't an absolute path".to_owned(),
    })
}

pub(crate) fn read(path: &Path) -> Result<Vec<u8>, Error> {
    fs::read(path).map_err(|e| io(path, &e))
}

/// Reads the files `names` that `tough` wrote into `dir`.
pub(crate) fn collect(dir: &Path, names: Vec<String>) -> Result<Signed, Error> {
    let files = names
        .into_iter()
        .map(|name| read(&dir.join(&name)).map(|bytes| (name, bytes)))
        .collect::<Result<_, _>>()?;
    Ok(Signed { files })
}

/// The first root `keys` make, expiring at `expires`, checked against
/// the format's rules for keys.
fn first_root(keys: &InitKeys, expires: Timestamp) -> Result<tough::schema::Root, Error> {
    let public = |keys: &[RoleKey]| keys.iter().map(RoleKey::public_key).collect::<Vec<_>>();
    let layout = RootKeys {
        root: Signers {
            keys: public(&keys.root.keys),
            threshold: keys.root.threshold,
        },
        targets: Signers {
            keys: public(&keys.targets.keys),
            threshold: keys.targets.threshold,
        },
        snapshot: keys.snapshot.ed25519("snapshot")?,
        timestamp: keys.timestamp.ed25519("timestamp")?,
    };
    let root = layout.root_metadata(version(1)?, expires)?;
    root_keys(&root)?;
    check_apart(&layout, &keys.index.ed25519(INDEX_ROLE)?)?;
    Ok(root)
}

/// Checks `keys` as [`init`] does, before anything is written: each role
/// has its own keys, each key is listed once, and each threshold is met
/// by its role's keys.
///
/// # Errors
///
/// The keys break one of those rules.
pub fn check_init_keys(keys: &InitKeys) -> Result<(), Error> {
    first_root(keys, Timestamp::UNIX_EPOCH).map(|_| ())
}

/// Makes a repository's first metadata, signed with every role's key, for
/// a first snapshot whose index file is `first`, under the grants file
/// `grants`: root, targets (listing `grants` and delegating the index
/// files to `index`), index, snapshot and timestamp, all at version 1.
///
/// `work` is an empty directory that `tough` writes into. Before it
/// returns, the metadata is loaded back from a copy, with `snapshots`
/// holding the index file and the grants file, as a client would load
/// it.
///
/// # Errors
///
/// One key is given for two roles, a time is out of range, `tough`
/// refuses, the metadata doesn't load back to `first`, or a file in
/// `work` couldn't be written or read.
pub async fn init(
    work: &Path,
    keys: &InitKeys,
    first: &IndexTarget,
    grants: &GrantsTarget,
    snapshots: &Path,
    now: Timestamp,
    life: &Lifetimes,
) -> Result<Signed, Error> {
    let one = version(1)?;
    let root = first_root(keys, expires(now, life.root)?)?;
    let rng = SystemRandom::new();
    let root_signers: Vec<&RoleKey> = keys.root.keys.iter().collect();
    let signed_root = SignedRole::new(
        root.clone(),
        &KeyHolder::Root(root),
        &boxed(&root_signers),
        &rng,
    )
    .await
    .map_err(|e| tuf(&e))?;
    let root_dir = work.join("root");
    signed_root
        .write(&root_dir, true)
        .await
        .map_err(|e| tuf(&e))?;
    let root_path = root_dir.join("1.root.json");

    let pattern = PathPattern::new(format!("*{INDEX_SUFFIX}")).map_err(|e| tuf(&e))?;
    let (name, target) = first.target()?;
    let (grants_name, grants_target) = grants.target()?;
    let mut editor = RepositoryEditor::new(&root_path)
        .await
        .map_err(|e| tuf(&e))?;
    editor
        .targets_version(one)
        .map_err(|e| tuf(&e))?
        .targets_expires(expires(now, life.targets)?)
        .map_err(|e| tuf(&e))?
        .add_target(grants_name, grants_target)
        .map_err(|e| tuf(&e))?;
    editor
        .delegate_role(
            INDEX_ROLE,
            &boxed(&[&keys.index]),
            PathSet::Paths(vec![pattern]),
            true,
            one,
            expires(now, life.index)?,
            one,
        )
        .await
        .map_err(|e| tuf(&e))?;
    let targets_signers: Vec<&RoleKey> = keys.targets.keys.iter().collect();
    editor
        .sign_targets_editor(&boxed(&targets_signers))
        .await
        .map_err(|e| tuf(&e))?
        .change_delegated_targets(INDEX_ROLE)
        .map_err(|e| tuf(&e))?
        .targets_version(one)
        .map_err(|e| tuf(&e))?
        .targets_expires(expires(now, life.index)?)
        .map_err(|e| tuf(&e))?
        .add_target(name, target)
        .map_err(|e| tuf(&e))?;
    editor
        .sign_targets_editor(&boxed(&[&keys.index]))
        .await
        .map_err(|e| tuf(&e))?;
    editor
        .snapshot_version(one)
        .snapshot_expires(expires(now, life.snapshot)?)
        .timestamp_version(one)
        .timestamp_expires(expires(now, life.timestamp)?);
    let signed = editor
        .sign(&boxed(&[&keys.snapshot, &keys.timestamp]))
        .await
        .map_err(|e| tuf(&e))?;
    let out = work.join("signed");
    signed.write(&out).await.map_err(|e| tuf(&e))?;

    let files = collect(
        &out,
        [
            "1.root.json",
            "1.targets.json",
            "1.index.json",
            "1.snapshot.json",
            "timestamp.json",
        ]
        .map(str::to_owned)
        .to_vec(),
    )?;
    let root_bytes = read(&root_path)?;
    let written = Location {
        metadata: &out,
        snapshots,
        root: &root_bytes,
    };
    check(&written, first, grants, now).await?;
    Ok(files)
}

/// Where a repository's metadata is, and what it is trusted from.
#[derive(Clone, Copy, Debug)]
pub struct Location<'a> {
    /// The `metadata/` directory.
    pub metadata: &'a Path,
    /// The `snapshots/` directory, holding the index files.
    pub snapshots: &'a Path,
    /// The root trusted: the repository's first, from which later roots
    /// are followed.
    pub root: &'a [u8],
}

/// Loads the metadata at `at`.
pub(crate) async fn load_repo(
    at: &Location<'_>,
    enforce: ExpirationEnforcement,
) -> Result<Repository, Error> {
    RepositoryLoader::new(&at.root, url(at.metadata)?, url(at.snapshots)?)
        .expiration_enforcement(enforce)
        .load()
        .await
        .map_err(|e| tuf(&e))
}

/// A file transport that answers that one file, at `.0`, isn't there.
#[derive(Clone, Debug)]
struct Hiding(Url);

#[tough::async_trait]
impl Transport for Hiding {
    async fn fetch(&self, url: Url) -> Result<TransportStream, TransportError> {
        if url == self.0 {
            Err(TransportError::new(TransportErrorKind::FileNotFound, url))
        } else {
            FilesystemTransport.fetch(url).await
        }
    }
}

/// Loads the repository at `at` as [`load_repo`] does, but as if its
/// metadata file `name` weren't there.
pub(crate) async fn load_repo_hiding(
    at: &Location<'_>,
    enforce: ExpirationEnforcement,
    name: &str,
) -> Result<Repository, Error> {
    let metadata = url(at.metadata)?;
    let hidden = metadata
        .join(name)
        .map_err(|e| Error::Tuf(format!("{name}: {e}")))?;
    RepositoryLoader::new(&at.root, metadata, url(at.snapshots)?)
        .transport(Hiding(hidden))
        .expiration_enforcement(enforce)
        .load()
        .await
        .map_err(|e| tuf(&e))
}

/// The one index file the `index` role's metadata `role` lists.
pub(crate) fn listed_index(role: &tough::schema::Targets) -> Result<IndexTarget, Error> {
    let listed: Vec<(&TargetName, &Target)> = role.targets.iter().collect();
    let [(name, target)] = listed.as_slice() else {
        return Err(Error::Index(format!(
            "it lists {} index files, not one",
            listed.len()
        )));
    };
    let custom = |key: &str| match target.custom.get(key) {
        Some(serde_json::Value::String(text)) => Ok(text.clone()),
        _ => Err(Error::Index(format!(
            "{} has no {key} text in its custom data",
            name.raw()
        ))),
    };
    let snapshot = custom("snapshot")?;
    let sha256: [u8; 32] = target
        .hashes
        .sha256
        .as_ref()
        .try_into()
        .map_err(|_| Error::Index(format!("{}'s SHA-256 digest isn't 32 bytes", name.raw())))?;
    let index = IndexTarget {
        snapshot,
        length: target.length,
        sha256,
        blake3: custom("blake3")?,
    };
    if name.raw() != index.name() {
        return Err(Error::Index(format!(
            "{} names snapshot {}",
            name.raw(),
            index.snapshot
        )));
    }
    if index.length > MAX_INDEX {
        return Err(Error::Index(format!(
            "{} is {} bytes; an index file is at most {MAX_INDEX}",
            name.raw(),
            index.length
        )));
    }
    Ok(index)
}

/// The one index file the `index` role lists, with its bytes.
async fn index_of(repo: &Repository) -> Result<(u64, IndexTarget, Vec<u8>), Error> {
    let role = repo
        .targets()
        .signed
        .delegated_targets(INDEX_ROLE)
        .map_err(|e| tuf(&e))?;
    let index = listed_index(&role.signed)?;
    let name = TargetName::new(index.name()).map_err(|e| tuf(&e))?;
    let bytes = repo
        .read_target(&name)
        .await
        .map_err(|e| tuf(&e))?
        .ok_or_else(|| Error::Index(format!("{} isn't listed", name.raw())))?
        .into_vec()
        .await
        .map_err(|e| tuf(&e))?;
    // `tough` takes a target's length as a limit; TUF requires it exactly.
    if bytes.len() as u64 != index.length {
        return Err(Error::Index(format!(
            "{} is {} bytes, but its target records {}",
            name.raw(),
            bytes.len(),
            index.length
        )));
    }
    // TUF checked the SHA-256 digest; the BLAKE3 one is Ordin's own.
    if ordin_core::Digest::blake3(&bytes).to_string() != index.blake3 {
        return Err(Error::Index(format!(
            "{}'s BLAKE3 digest isn't the one its target records",
            name.raw()
        )));
    }
    Ok((role.signed.version.get(), index, bytes))
}

/// The grants file `targets` lists, alone, with its bytes.
async fn grants_of(repo: &Repository) -> Result<(GrantsTarget, Vec<u8>), Error> {
    let listed: Vec<(&TargetName, &Target)> = repo.targets().signed.targets.iter().collect();
    let [(name, target)] = listed.as_slice() else {
        return Err(Error::Grants(format!(
            "it lists {} targets of its own, not the grants alone",
            listed.len()
        )));
    };
    if name.raw() != GRANTS {
        return Err(Error::Grants(format!(
            "it lists {}, not {GRANTS}",
            name.raw()
        )));
    }
    let blake3 = match target.custom.get("blake3") {
        Some(serde_json::Value::String(text)) => text.clone(),
        _ => {
            return Err(Error::Grants(format!(
                "{GRANTS} has no blake3 text in its custom data"
            )));
        }
    };
    let sha256: [u8; 32] = target
        .hashes
        .sha256
        .as_ref()
        .try_into()
        .map_err(|_| Error::Grants(format!("{GRANTS}'s SHA-256 digest isn't 32 bytes")))?;
    let grants = GrantsTarget {
        length: target.length,
        sha256,
        blake3,
    };
    if grants.length > MAX_GRANTS {
        return Err(Error::Grants(format!(
            "{GRANTS} is {} bytes; a grants file is at most {MAX_GRANTS}",
            grants.length
        )));
    }
    let bytes = repo
        .read_target(name)
        .await
        .map_err(|e| tuf(&e))?
        .ok_or_else(|| Error::Grants(format!("{GRANTS} isn't listed")))?
        .into_vec()
        .await
        .map_err(|e| tuf(&e))?;
    if bytes.len() as u64 != grants.length {
        return Err(Error::Grants(format!(
            "{GRANTS} is {} bytes, but its target records {}",
            bytes.len(),
            grants.length
        )));
    }
    if ordin_core::Digest::blake3(&bytes).to_string() != grants.blake3 {
        return Err(Error::Grants(format!(
            "{GRANTS}'s BLAKE3 digest isn't the one its target records"
        )));
    }
    Ok((grants, bytes))
}

/// Loads a repository's current metadata for publishing, through its
/// chain from the first root.
///
/// The online roles' metadata may have expired, since publishing renews
/// it; `root` and `targets` must not have, because they are signed
/// offline and no client would accept what is published under them.
///
/// # Errors
///
/// The chain doesn't verify, `root` or `targets` has expired, the
/// `index` role doesn't list exactly one index file of the format's kind,
/// or `targets` doesn't list the grants file alone.
pub async fn load(at: &Location<'_>, now: Timestamp) -> Result<Current, Error> {
    let repo = load_repo(at, ExpirationEnforcement::Unsafe).await?;
    unexpired(&repo, &["root", "targets"], now)?;
    current(&repo).await
}

/// Loads a repository's current metadata for a change of grants, as
/// [`load`] does, except that `targets` may have expired too, since a
/// change of grants signs it again.
///
/// # Errors
///
/// As [`load`]'s, but for an expired `targets`.
pub async fn load_for_grants(at: &Location<'_>, now: Timestamp) -> Result<Current, Error> {
    let repo = load_repo(at, ExpirationEnforcement::Unsafe).await?;
    unexpired(&repo, &["root"], now)?;
    current(&repo).await
}

/// Loads a repository's current metadata through its chain from the first
/// root, whatever has expired: for drafting and applying new versions of
/// the offline roles, which renew them.
///
/// # Errors
///
/// The chain doesn't verify, the `index` role doesn't list exactly one
/// index file of the format's kind, or `targets` doesn't list the grants
/// file alone.
pub async fn inspect(at: &Location<'_>) -> Result<Current, Error> {
    let repo = load_repo(at, ExpirationEnforcement::Unsafe).await?;
    current(&repo).await
}

/// Refuses metadata of `roles`, `root` or `targets`, that has expired.
fn unexpired(repo: &Repository, roles: &[&'static str], now: Timestamp) -> Result<(), Error> {
    for (role, at) in [
        ("root", repo.root().signed.expires),
        ("targets", repo.targets().signed.expires),
    ] {
        if roles.contains(&role) && at <= now {
            return Err(Error::Expired {
                role,
                at: at.to_string(),
            });
        }
    }
    Ok(())
}

/// What `repo` holds now.
pub(crate) async fn current(repo: &Repository) -> Result<Current, Error> {
    let (index_version, index, bytes) = index_of(repo).await?;
    let (grants, grants_bytes) = grants_of(repo).await?;
    Ok(Current {
        versions: [
            index_version,
            repo.snapshot().signed.version.get(),
            repo.timestamp().signed.version.get(),
        ],
        index,
        bytes,
        targets_version: repo.targets().signed.version.get(),
        grants,
        grants_bytes,
    })
}

/// Loads the metadata at `at` as a client would, with expiry enforced,
/// and checks it lists `expected` and `grants`, and that its timestamp
/// is still valid at `now`, the time it was signed for.
pub(crate) async fn check(
    at: &Location<'_>,
    expected: &IndexTarget,
    grants: &GrantsTarget,
    now: Timestamp,
) -> Result<(), Error> {
    let repo = load_repo(at, ExpirationEnforcement::Safe).await?;
    let (_, index, _) = index_of(&repo).await?;
    if &index != expected {
        return Err(Error::Index(format!(
            "the metadata just signed lists {}, not {}",
            index.name(),
            expected.name()
        )));
    }
    let (listed, _) = grants_of(&repo).await?;
    if &listed != grants {
        return Err(Error::Grants(format!(
            "the metadata just signed lists the grants {}, not {}",
            listed.file_name(),
            grants.file_name()
        )));
    }
    let expires = repo.timestamp().signed.expires;
    if expires <= now {
        return Err(Error::Time(format!(
            "the timestamp just signed expires at {expires}, which isn't after {now}"
        )));
    }
    Ok(())
}

/// The key IDs `root` trusts for `role`.
pub(crate) fn trusted(repo: &Repository, role: RoleType) -> Vec<Decoded<Hex>> {
    repo.root()
        .signed
        .roles
        .get(&role)
        .map(|r| r.keyids.clone())
        .unwrap_or_default()
}

/// Checks that the online keys are the ones the repository trusts.
fn check_keys(repo: &Repository, online: &OnlineKeys) -> Result<(), Error> {
    let index = repo
        .delegated_role(INDEX_ROLE)
        .map(|r| r.keyids.clone())
        .unwrap_or_default();
    check_trusted(&[
        ("index", &online.index, index),
        (
            "snapshot",
            &online.snapshot,
            trusted(repo, RoleType::Snapshot),
        ),
        (
            "timestamp",
            &online.timestamp,
            trusted(repo, RoleType::Timestamp),
        ),
    ])
}

/// Checks, before anything is written, that the online keys are the ones
/// the repository at `at` trusts: what [`publish`] checks again before it
/// signs. Expired metadata doesn't matter here.
///
/// # Errors
///
/// The repository's chain doesn't verify, or a key isn't the one trusted
/// for its role.
pub async fn check_online_keys(at: &Location<'_>, online: &OnlineKeys) -> Result<(), Error> {
    let repo = load_repo(at, ExpirationEnforcement::Unsafe).await?;
    check_keys(&repo, online)
}

/// Checks, before anything is written, that `keys` are the ones the
/// repository at `at` trusts, and that the `targets` keys, each given
/// once, meet the `targets` threshold: what [`grants`] checks again before
/// it signs.
///
/// # Errors
///
/// The repository's chain doesn't verify, a key isn't one trusted for its
/// role, a `targets` key is given twice, or too few are given.
pub async fn check_grant_keys(at: &Location<'_>, keys: &GrantKeys) -> Result<(), Error> {
    let repo = load_repo(at, ExpirationEnforcement::Unsafe).await?;
    check_grant_keys_in(&repo, keys)
}

/// [`check_grant_keys`] on the repository loaded.
fn check_grant_keys_in(repo: &Repository, keys: &GrantKeys) -> Result<(), Error> {
    let targets_ids = trusted(repo, RoleType::Targets);
    let mut seen = Vec::with_capacity(keys.targets.len());
    for key in &keys.targets {
        check_trusted(&[("targets", key, targets_ids.clone())])?;
        let id = key_id(key)?;
        if seen.contains(&id) {
            return Err(Error::Keys(format!(
                "the targets key {} is given twice",
                key.public_key()
            )));
        }
        seen.push(id);
    }
    let threshold = repo
        .root()
        .signed
        .roles
        .get(&RoleType::Targets)
        .map_or(1, |r| r.threshold.get());
    if (seen.len() as u64) < threshold {
        let given = if seen.len() == 1 {
            "key was"
        } else {
            "keys were"
        };
        return Err(Error::Keys(format!(
            "the targets role needs {threshold} signatures; {} targets {given} given",
            seen.len()
        )));
    }
    check_keys(
        repo,
        &OnlineKeys {
            index: keys.index.clone(),
            snapshot: keys.snapshot.clone(),
            timestamp: keys.timestamp.clone(),
        },
    )
}

/// Checks that each key is one of the key IDs trusted for its role.
pub(crate) fn check_trusted(keys: &[(&str, &RoleKey, Vec<Decoded<Hex>>)]) -> Result<(), Error> {
    for (role, key, ids) in keys {
        if !ids.contains(&key_id(key)?) {
            return Err(Error::Keys(format!(
                "the {role} key given isn't one the repository trusts for {role}"
            )));
        }
    }
    Ok(())
}

/// Signs the metadata that publishes the index file `next`: new
/// versions of `index` (listing `next` alone) and `snapshot`, numbered
/// `versions`, and the next version of `timestamp`, with the online keys
/// only. `root.json` and `targets.json` are left as they are.
///
/// `versions` must each be above the current version. They may skip
/// numbers, as TUF allows for every role but `root`: a publish that was
/// interrupted can leave files under the next numbers that nothing refers
/// to, and those are never replaced.
///
/// `at.snapshots` must already hold `next`'s file. `work` is an empty
/// directory `tough` writes into. Before it returns, the new metadata is
/// loaded back, as a client would load it once `timestamp.json` is
/// replaced.
///
/// # Errors
///
/// Any error from [`load`]; a version isn't above the current one; an
/// online key isn't the repository's; a time is out of range; `tough`
/// refuses; or a file couldn't be written or read.
pub async fn publish(
    work: &Path,
    at: &Location<'_>,
    online: &OnlineKeys,
    next: &IndexTarget,
    versions: [u64; 2],
    now: Timestamp,
    life: &Lifetimes,
) -> Result<Signed, Error> {
    let current = load(at, now).await?;
    let repo = load_repo(at, ExpirationEnforcement::Unsafe).await?;
    check_keys(&repo, online)?;
    let [index_version, snapshot_version] = versions;
    for (role, new, old) in [
        ("index", index_version, current.versions[0]),
        ("snapshot", snapshot_version, current.versions[1]),
    ] {
        if new <= old {
            return Err(Error::Tuf(format!(
                "the new {role} version, {new}, isn't above the current one, {old}"
            )));
        }
    }
    let timestamp_version = current.versions[2].saturating_add(1);
    let root_version = repo.root().signed.version.get();
    let (name, target) = next.target()?;

    let mut index = TargetsEditor::from_repo(repo, INDEX_ROLE).map_err(|e| tuf(&e))?;
    index
        .clear_targets()
        .version(version(index_version)?)
        .expires(expires(now, life.index)?)
        .add_target(name, target)
        .map_err(|e| tuf(&e))?;
    let role_dir = work.join("index");
    index
        .sign(&boxed(&[&online.index]))
        .await
        .map_err(|e| tuf(&e))?
        .write(&role_dir, false)
        .await
        .map_err(|e| tuf(&e))?;

    let root_path = at.metadata.join(format!("{root_version}.root.json"));
    let repo = load_repo(at, ExpirationEnforcement::Unsafe).await?;
    let mut editor = RepositoryEditor::from_repo(&root_path, repo)
        .await
        .map_err(|e| tuf(&e))?;
    editor
        .update_delegated_targets(INDEX_ROLE, url(&role_dir)?.as_str())
        .await
        .map_err(|e| tuf(&e))?;
    editor
        .snapshot_version(version(snapshot_version)?)
        .snapshot_expires(expires(now, life.snapshot)?)
        .timestamp_version(version(timestamp_version)?)
        .timestamp_expires(expires(now, life.timestamp)?);
    let signed = editor
        .sign(&boxed(&[&online.snapshot, &online.timestamp]))
        .await
        .map_err(|e| tuf(&e))?;
    let out = work.join("signed");
    signed.write(&out).await.map_err(|e| tuf(&e))?;
    let files = collect(
        &out,
        vec![
            format!("{index_version}.index.json"),
            format!("{snapshot_version}.snapshot.json"),
            "timestamp.json".to_owned(),
        ],
    )?;
    as_stored(
        at.metadata,
        &out,
        root_version,
        &[format!("{}.targets.json", current.targets_version)],
    )?;
    let written = Location {
        metadata: &out,
        snapshots: at.snapshots,
        root: at.root,
    };
    check(&written, next, &current.grants, now).await?;
    Ok(files)
}

/// Puts in `out` the stored copy of every file in `metadata` that a
/// client of the new metadata reads and that isn't written anew: every
/// root up to `root_version`, and `kept`. `tough` writes its own copies
/// of the roles it didn't change, serialized again, and those may differ
/// from the stored files, whose bytes the new snapshot must match; with
/// the stored ones in place, `out` loads exactly as `metadata` will once
/// the new files are in it.
pub(crate) fn as_stored(
    metadata: &Path,
    out: &Path,
    root_version: u64,
    kept: &[String],
) -> Result<(), Error> {
    let roots = (1..=root_version).map(|v| format!("{v}.root.json"));
    for name in roots.chain(kept.iter().cloned()) {
        let from = metadata.join(&name);
        fs::copy(&from, out.join(&name)).map_err(|e| io(&from, &e))?;
    }
    Ok(())
}

/// Signs the metadata that makes `next` the repository's grants: a new
/// version of `targets`, listing `next` alone, with the `targets` key;
/// a new version of `index`, listing the current index file as before,
/// with the `index` key; and new versions of `snapshot` and the next
/// version of `timestamp`, with theirs. `versions` are those of
/// `targets`, `index` and `snapshot`, each above the current one, as for
/// [`publish`]. The index file itself is left as it is.
///
/// `index` is signed again, not kept, because `tough` writes the roles
/// it keeps serialized anew, in an order that may differ from the stored
/// file's, and the new snapshot must list every role by the hash of the
/// bytes clients will read.
///
/// `targets` may have expired, since this renews it; `root` must not
/// have. `at.snapshots` must already hold `next`'s file. `work` is an
/// empty directory `tough` writes into. Before it returns, the new
/// metadata is loaded back, as a client would load it.
///
/// # Errors
///
/// The chain doesn't verify; `root` has expired; the repository's
/// metadata breaks the format; a version isn't above the current one; a
/// key isn't the repository's for its role; a time is out of range;
/// `tough` refuses; or a file couldn't be written or read.
pub async fn grants(
    work: &Path,
    at: &Location<'_>,
    keys: &GrantKeys,
    next: &GrantsTarget,
    versions: [u64; 3],
    now: Timestamp,
    life: &Lifetimes,
) -> Result<Signed, Error> {
    let repo = load_repo(at, ExpirationEnforcement::Unsafe).await?;
    unexpired(&repo, &["root"], now)?;
    let current = current(&repo).await?;
    check_grant_keys_in(&repo, keys)?;
    let [targets_version, index_version, snapshot_version] = versions;
    for (role, new, old) in [
        ("targets", targets_version, current.targets_version),
        ("index", index_version, current.versions[0]),
        ("snapshot", snapshot_version, current.versions[1]),
    ] {
        if new <= old {
            return Err(Error::Tuf(format!(
                "the new {role} version, {new}, isn't above the current one, {old}"
            )));
        }
    }
    let timestamp_version = current.versions[2].saturating_add(1);
    let root_version = repo.root().signed.version.get();
    let (index_name, index_target) = current.index.target()?;
    let (name, target) = next.target()?;

    let mut index = TargetsEditor::from_repo(repo, INDEX_ROLE).map_err(|e| tuf(&e))?;
    index
        .clear_targets()
        .version(version(index_version)?)
        .expires(expires(now, life.index)?)
        .add_target(index_name, index_target)
        .map_err(|e| tuf(&e))?;
    let role_dir = work.join("index");
    index
        .sign(&boxed(&[&keys.index]))
        .await
        .map_err(|e| tuf(&e))?
        .write(&role_dir, false)
        .await
        .map_err(|e| tuf(&e))?;

    let root_path = at.metadata.join(format!("{root_version}.root.json"));
    let repo = load_repo(at, ExpirationEnforcement::Unsafe).await?;
    let mut editor = RepositoryEditor::from_repo(&root_path, repo)
        .await
        .map_err(|e| tuf(&e))?;
    editor
        .update_delegated_targets(INDEX_ROLE, url(&role_dir)?.as_str())
        .await
        .map_err(|e| tuf(&e))?
        .change_delegated_targets("targets")
        .map_err(|e| tuf(&e))?
        .clear_targets()
        .map_err(|e| tuf(&e))?
        .add_target(name, target)
        .map_err(|e| tuf(&e))?
        .targets_version(version(targets_version)?)
        .map_err(|e| tuf(&e))?
        .targets_expires(expires(now, life.targets)?)
        .map_err(|e| tuf(&e))?;
    editor
        .snapshot_version(version(snapshot_version)?)
        .snapshot_expires(expires(now, life.snapshot)?)
        .timestamp_version(version(timestamp_version)?)
        .timestamp_expires(expires(now, life.timestamp)?);
    let mut signers: Vec<&RoleKey> = keys.targets.iter().collect();
    signers.extend([&keys.snapshot, &keys.timestamp]);
    let signed = editor.sign(&boxed(&signers)).await.map_err(|e| tuf(&e))?;
    let out = work.join("signed");
    signed.write(&out).await.map_err(|e| tuf(&e))?;
    let files = collect(
        &out,
        vec![
            format!("{targets_version}.targets.json"),
            format!("{index_version}.index.json"),
            format!("{snapshot_version}.snapshot.json"),
            "timestamp.json".to_owned(),
        ],
    )?;
    as_stored(at.metadata, &out, root_version, &[])?;
    let written = Location {
        metadata: &out,
        snapshots: at.snapshots,
        root: at.root,
    };
    check(&written, &current.index, next, now).await?;
    Ok(files)
}
