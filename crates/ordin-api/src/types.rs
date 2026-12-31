// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! What the daemon answers with.

use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;

use ordin_core::{Arch, Digest, Facet, PackageName};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// `v1.version`'s result.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct Version {
    /// The daemon's version.
    pub version: String,
    /// Every method it has.
    pub methods: Vec<String>,
}

/// `v1.status`'s result: what `ordin status --json` prints.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct Status {
    /// Every generation, in order.
    pub generations: Vec<Generation>,
    /// Every ref (`current`, `staged`, `committed`, `booted`), and the
    /// generation it points at.
    pub refs: BTreeMap<String, Option<u64>>,
    /// The system's root.
    pub root: String,
}

/// A generation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct Generation {
    /// Its `/usr` image's fs-verity digest, once it has one.
    #[cfg_attr(test, schemars(schema_with = "crate::schema::digest_or_null"))]
    pub image: Option<Digest>,
    /// Its lock's identity.
    #[cfg_attr(test, schemars(schema_with = "crate::schema::digest"))]
    pub lock: Digest,
    /// Its number.
    pub number: u64,
    /// How many packages it installs.
    pub packages: u64,
    /// The number of the generation it was made from.
    pub parent: Option<u64>,
    /// Its record's identity.
    #[cfg_attr(test, schemars(schema_with = "crate::schema::digest"))]
    pub record: Digest,
    /// The refs that point at it.
    pub refs: Vec<String>,
    /// What its lock was resolved for.
    pub request: Vec<String>,
}

/// `v1.list`'s result: what `ordin list --json` prints.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct Packages {
    /// The generation read.
    pub generation: u64,
    /// The packages it installs.
    pub packages: Vec<Package>,
    /// The system's root.
    pub root: String,
}

/// An installed package.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct Package {
    /// What it runs on.
    #[cfg_attr(test, schemars(schema_with = "crate::schema::arch"))]
    pub arch: Arch,
    /// The facets installed.
    #[cfg_attr(test, schemars(schema_with = "crate::schema::facets"))]
    pub facets: Vec<Facet>,
    /// Its identity: the digest of its manifest.
    #[cfg_attr(test, schemars(schema_with = "crate::schema::digest"))]
    pub manifest: Digest,
    /// Its name.
    #[cfg_attr(test, schemars(schema_with = "crate::schema::name"))]
    pub name: PackageName,
    /// Its version, as text.
    pub version: String,
}

/// What a collection removed, or would remove: what `ordin gc --json`
/// prints.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct Collected {
    /// How many bytes the removed objects held.
    pub bytes: u64,
    /// Whether it was a dry run, which removes nothing.
    pub dry_run: bool,
    /// How many file objects were removed.
    pub files: u64,
    /// The generations kept.
    pub kept: Vec<u64>,
    /// How many metadata objects were removed.
    pub meta: u64,
    /// The generations removed.
    pub removed: Vec<u64>,
}

/// What `v1.apply`'s job did: the generation it staged, and what it took
/// into the store for it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct Staged {
    /// The plan applied.
    #[cfg_attr(test, schemars(schema_with = "crate::schema::digest"))]
    pub plan: Digest,
    /// The generation's number, which `refs/staged` names.
    pub generation: u64,
    /// The BLAKE3 digest of its record.
    #[cfg_attr(test, schemars(schema_with = "crate::schema::digest"))]
    pub record: Digest,
    /// How many packages were taken from the repository: those the store
    /// didn't hold whole.
    pub packages: u64,
    /// How many file objects were added.
    pub files: u64,
    /// How many bytes those files hold.
    pub bytes: u64,
}

/// `v1.plan`'s result: a plan, which the daemon keeps for an hour, and
/// what was found in making it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct Planned {
    /// The plan's identity: the BLAKE3 digest of its canonical JSON.
    #[cfg_attr(test, schemars(schema_with = "crate::schema::digest"))]
    pub digest: Digest,
    /// The plan, as `ordin-plan`'s `PLAN.md` describes it: its canonical
    /// JSON is what the digest is of.
    #[cfg_attr(test, schemars(schema_with = "crate::schema::plan"))]
    pub plan: serde_json::Value,
    /// Who signed each package the plan's lock holds.
    pub signers: Vec<Signer>,
    /// The updates the repositories offer of the packages chosen, which no
    /// plan takes yet (ORD-432).
    pub updates: Vec<Offered>,
    /// The mirrors passed over, and why.
    pub passed_over: Vec<PassedOver>,
}

/// Who signed a package.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct Signer {
    /// The package: the digest of its manifest.
    #[cfg_attr(test, schemars(schema_with = "crate::schema::digest"))]
    pub manifest: Digest,
    /// Its signer, as the repository's grants name them.
    pub signer: String,
}

/// An update offered of a package chosen.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct Offered {
    /// The package it updates.
    #[cfg_attr(test, schemars(schema_with = "crate::schema::name"))]
    pub name: PackageName,
    /// The version it brings, as text.
    pub version: String,
    /// The update package: the digest of its manifest.
    #[cfg_attr(test, schemars(schema_with = "crate::schema::digest"))]
    pub package: Digest,
    /// Whether it is in the repository of updates, not the repository.
    pub from_updates_repository: bool,
}

/// A mirror passed over.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct PassedOver {
    /// Its URL.
    pub mirror: String,
    /// Why.
    pub why: String,
}

/// A job's name: 128 random bits as 32 lowercase hex digits, so that no
/// job is ever mistaken for another, even after the daemon restarts. It
/// isn't a secret: who may see a job is checked each time.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct JobId([u8; 16]);

impl JobId {
    /// The ID made of `bytes`, which should be random.
    #[must_use]
    pub fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }
}

impl fmt::Display for JobId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.iter().try_for_each(|b| write!(f, "{b:02x}"))
    }
}

impl fmt::Debug for JobId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "JobId({self})")
    }
}

/// The text isn't a job's ID.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("a job's ID is 32 lowercase hex digits")]
pub struct NotAJobId;

impl FromStr for JobId {
    type Err = NotAJobId;

    fn from_str(text: &str) -> Result<Self, NotAJobId> {
        let digit = |b: u8| match b {
            b'0'..=b'9' => Ok(b - b'0'),
            b'a'..=b'f' => Ok(b - b'a' + 10),
            _ => Err(NotAJobId),
        };
        let (pairs, rest) = text.as_bytes().as_chunks::<2>();
        let pairs: &[[u8; 2]; 16] = pairs.try_into().map_err(|_| NotAJobId)?;
        if !rest.is_empty() {
            return Err(NotAJobId);
        }
        let mut bytes = [0; 16];
        for (byte, [high, low]) in bytes.iter_mut().zip(pairs) {
            *byte = digit(*high)? * 16 + digit(*low)?;
        }
        Ok(Self(bytes))
    }
}

impl Serialize for JobId {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for JobId {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        String::deserialize(d)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}

/// Whether a job is still running, and how it ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "lowercase")]
pub enum State {
    /// It is running.
    Running,
    /// It did what was asked; `result` says what.
    Done,
    /// It failed; `error` says why.
    Failed,
    /// It was cancelled before it changed anything.
    Cancelled,
}

/// What a finished job did, under the name of what it was.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "lowercase")]
pub enum JobResult {
    /// A collection.
    Gc(Collected),
    /// A plan applied: the generation it staged.
    Apply(Staged),
    /// Something this version doesn't know, as the daemon sent it. The
    /// daemon itself never makes one.
    #[serde(untagged)]
    #[cfg_attr(test, schemars(skip))]
    Other(serde_json::Map<String, serde_json::Value>),
}

/// A job: a change that runs on its own once asked for.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct Job {
    /// Its ID.
    pub job: JobId,
    /// The method that started it.
    pub method: String,
    /// The numeric user ID of who started it.
    pub owner: u32,
    /// Whether it is still running.
    pub state: State,
    /// While it runs, what it is doing: for a collection `starting`,
    /// `waiting` (for the store's lock), `reading` or `removing`. For
    /// people: more may be added.
    pub stage: Option<String>,
    /// Whether it can still be cancelled.
    pub cancellable: bool,
    /// What it did, if it is done.
    pub result: Option<JobResult>,
    /// Why it failed, if it did.
    pub error: Option<String>,
}

/// `v1.job.list`'s result.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct Jobs {
    /// The jobs the caller may see, oldest first.
    pub jobs: Vec<Job>,
}
