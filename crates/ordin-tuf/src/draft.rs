// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! Offline metadata signed one key at a time (ORD-311): a draft of the
//! next `root` or `targets` version, made on the publishing machine
//! without any offline key, signed by each key holder on a machine of
//! their own, then applied with the online keys.
//!
//! A draft is TUF signed metadata, as it will be published, with the
//! signatures made so far. Reading one is strict: it must be exactly what
//! Ordin writes, and its roles must follow the format's rules: `root` and
//! `targets` hold 1 to [`MAX_ROLE_KEYS`] keys and a threshold no larger
//! than that, `snapshot`, `timestamp` and `index` hold one key each, and
//! no key serves two roles.

use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::num::NonZeroU64;

use jiff::Timestamp;
use ordin_sign::{P256PublicKey, PublicKey, RolePublicKey};
use serde_json::Value;
use tough::editor::RepositoryEditor;
use tough::editor::targets::TargetsEditor;
use tough::schema::decoded::Decoded;
use tough::schema::key::{Ed25519Scheme, Key};
use tough::schema::{
    KeyHolder, PathPattern, PathSet, Role as _, RoleKeys, RoleType, Root, Signature, Signed,
    Targets,
};
use tough::{ExpirationEnforcement, Repository, TargetName};

use crate::key::{RoleKey, tuf_p256, tuf_public, tuf_role_public};
use crate::meta::{
    Current, Error, GRANTS, GrantsTarget, INDEX_ROLE, INDEX_SUFFIX, Lifetimes, Location,
    MAX_GRANTS, OnlineKeys, SPEC_VERSION, Signed as Files, as_stored, boxed, check, check_trusted,
    collect, current, expires, key_id, load_repo, load_repo_hiding, tuf, url, version,
};

/// The largest draft read.
pub const MAX_DRAFT: u64 = 1 << 20;

/// The most keys `root` or `targets` holds: a key ceremony needs few, and
/// every client checks each one.
pub const MAX_ROLE_KEYS: usize = 16;

/// One role's keys, and how many of them must sign.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Signers {
    /// The keys, in the order the metadata lists them: Ed25519, or ECDSA
    /// P-256 if a hardware token holds them.
    pub keys: Vec<RolePublicKey>,
    /// How many of them must sign.
    pub threshold: NonZeroU64,
}

/// The keys a root trusts for each role.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RootKeys {
    /// `root`.
    pub root: Signers,
    /// `targets`.
    pub targets: Signers,
    /// `snapshot`, online.
    pub snapshot: PublicKey,
    /// `timestamp`, online.
    pub timestamp: PublicKey,
}

impl RootKeys {
    /// Root metadata of `version`, expiring at `expires`, trusting these
    /// keys.
    pub(crate) fn root_metadata(
        &self,
        version: NonZeroU64,
        expires: Timestamp,
    ) -> Result<Root, Error> {
        let one = Signers {
            keys: Vec::new(),
            threshold: NonZeroU64::MIN,
        };
        let snapshot = Signers {
            keys: vec![self.snapshot.into()],
            ..one.clone()
        };
        let timestamp = Signers {
            keys: vec![self.timestamp.into()],
            ..one
        };
        let mut keys = HashMap::new();
        let mut roles = HashMap::new();
        for (role, signers) in [
            (RoleType::Root, &self.root),
            (RoleType::Targets, &self.targets),
            (RoleType::Snapshot, &snapshot),
            (RoleType::Timestamp, &timestamp),
        ] {
            let mut keyids = Vec::with_capacity(signers.keys.len());
            for public in &signers.keys {
                let key = tuf_role_public(public);
                let id = key.key_id().map_err(|e| tuf(&e))?;
                keys.insert(id.clone(), key);
                keyids.push(id);
            }
            roles.insert(
                role,
                RoleKeys {
                    keyids,
                    threshold: signers.threshold,
                    _extra: HashMap::new(),
                },
            );
        }
        Ok(Root {
            spec_version: SPEC_VERSION.to_owned(),
            consistent_snapshot: true,
            version,
            expires,
            keys,
            roles,
            _extra: HashMap::new(),
        })
    }
}

/// What a `targets` version holds, as the format allows it: the grants
/// file alone, and the `index` role delegated to one key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TargetsLayout {
    /// The grants file.
    pub grants: GrantsTarget,
    /// The `index` role's key, online.
    pub index: PublicKey,
}

/// What a draft is of.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Contents {
    /// The next `root`.
    Root(RootKeys),
    /// The next `targets`.
    Targets(TargetsLayout),
}

/// `key` as an Ed25519 public key, as an online role's must be; `not`
/// says why if it isn't one.
fn ed25519_of(key: &Key, not: impl Fn() -> Error) -> Result<PublicKey, Error> {
    match key {
        Key::Ed25519 {
            keyval,
            scheme: Ed25519Scheme::Ed25519,
            _extra,
        } if _extra.is_empty() && keyval._extra.is_empty() => {
            let bytes: [u8; 32] = keyval.public.as_ref().try_into().map_err(|_| not())?;
            PublicKey::from_bytes(&bytes).map_err(|e| Error::Keys(e.to_string()))
        }
        _ => Err(not()),
    }
}

/// The `index` role's key, which is online, so Ed25519.
fn public_of(key: &Key) -> Result<PublicKey, Error> {
    ed25519_of(key, || {
        Error::Keys(format!(
            "the {INDEX_ROLE} key isn't an Ed25519 key; an online role's key is Ed25519"
        ))
    })
}

/// `key` as a role's public key: Ed25519, or ECDSA P-256 recorded exactly
/// as Ordin records it (key type `ecdsa`, scheme `ecdsa-sha2-nistp256`,
/// the key as PEM), so each key has one form and one key ID.
fn role_public_of(key: &Key) -> Result<RolePublicKey, Error> {
    let not = || {
        Error::Keys("a key isn't an Ed25519 or ECDSA P-256 key, the kinds Ordin signs with".into())
    };
    let (Key::Ecdsa { keyval, .. } | Key::EcdsaOld { keyval, .. }) = key else {
        return ed25519_of(key, not).map(RolePublicKey::Ed25519);
    };
    let not = || Error::Keys("an ECDSA key isn't a P-256 key recorded as Ordin records one".into());
    let public = P256PublicKey::from_sec1(keyval.public.as_ref()).map_err(|_| not())?;
    let as_written = serde_json::to_value(tuf_p256(&public)).map_err(|_| not())?;
    if serde_json::to_value(key).map_err(|_| not())? != as_written {
        return Err(not());
    }
    Ok(RolePublicKey::P256(public))
}

/// The key of the online role `role`, which must be Ed25519.
fn online_of(key: &RolePublicKey, role: &str) -> Result<PublicKey, Error> {
    match key {
        RolePublicKey::Ed25519(key) => Ok(*key),
        RolePublicKey::P256(key) => Err(Error::Keys(format!(
            "the {role} key {key} is ECDSA P-256; an online role's key is Ed25519"
        ))),
    }
}

/// The keys `root` lists for `role`, checked: `1..=max` of them, none
/// listed before for any role (`used`), and a threshold no larger than
/// their number.
fn signers_of(
    root: &Root,
    role: RoleType,
    name: &str,
    max: usize,
    used: &mut BTreeSet<Vec<u8>>,
) -> Result<Signers, Error> {
    let listed = root
        .roles
        .get(&role)
        .ok_or_else(|| Error::Draft(format!("the root lists no {name} role")))?;
    if !listed._extra.is_empty() {
        return Err(Error::Draft(format!(
            "the root's {name} role holds fields TUF doesn't define"
        )));
    }
    let count = listed.keyids.len();
    if count == 0 || count > max {
        return Err(Error::Keys(if max == 1 {
            format!("the {name} role has {count} keys; it is online, and has exactly one")
        } else {
            format!("the {name} role has {count} keys; it needs 1 to {max}")
        }));
    }
    if listed.threshold.get() > count as u64 {
        let keys = if count == 1 { "key" } else { "keys" };
        return Err(Error::Keys(format!(
            "the {name} role needs {} signatures, but has only {count} {keys}",
            listed.threshold
        )));
    }
    let mut keys = Vec::with_capacity(count);
    let mut own = BTreeSet::new();
    for id in &listed.keyids {
        if !own.insert(id.to_vec()) {
            return Err(Error::Keys(format!("the {name} role lists one key twice")));
        }
        if !used.insert(id.to_vec()) {
            return Err(Error::Keys(format!(
                "the {name} key is already another role's key; each role needs its own"
            )));
        }
        let key = root.keys.get(id).ok_or_else(|| {
            Error::Draft(format!(
                "the root's {name} role lists a key it doesn't hold"
            ))
        })?;
        keys.push(role_public_of(key)?);
    }
    Ok(Signers {
        keys,
        threshold: listed.threshold,
    })
}

/// Checks that `root` follows the format's rules, and returns the keys it
/// trusts.
pub(crate) fn root_keys(root: &Root) -> Result<RootKeys, Error> {
    if root.spec_version != SPEC_VERSION {
        return Err(Error::Draft(format!(
            "the root is for TUF {}, not {SPEC_VERSION}",
            root.spec_version
        )));
    }
    if !root.consistent_snapshot {
        return Err(Error::Draft(
            "the root doesn't use consistent snapshots, which the format requires".into(),
        ));
    }
    if !root._extra.is_empty() {
        return Err(Error::Draft(
            "the root holds fields TUF doesn't define".into(),
        ));
    }
    if root.roles.len() != 4 {
        return Err(Error::Draft(
            "the root lists roles other than root, targets, snapshot and timestamp".into(),
        ));
    }
    let mut used = BTreeSet::new();
    let root_signers = signers_of(root, RoleType::Root, "root", MAX_ROLE_KEYS, &mut used)?;
    let targets = signers_of(root, RoleType::Targets, "targets", MAX_ROLE_KEYS, &mut used)?;
    let snapshot = signers_of(root, RoleType::Snapshot, "snapshot", 1, &mut used)?;
    let timestamp = signers_of(root, RoleType::Timestamp, "timestamp", 1, &mut used)?;
    if root.keys.len() != used.len() {
        return Err(Error::Draft("the root holds keys no role uses".into()));
    }
    Ok(RootKeys {
        root: root_signers,
        targets,
        snapshot: online_of(&snapshot.keys[0], "snapshot")?,
        timestamp: online_of(&timestamp.keys[0], "timestamp")?,
    })
}

/// Checks that `targets` follows the format's rules: it lists the grants
/// file alone, and delegates the index files to the `index` role, with
/// one key. Returns what it holds.
pub(crate) fn targets_layout(targets: &Targets) -> Result<TargetsLayout, Error> {
    if targets.spec_version != SPEC_VERSION {
        return Err(Error::Draft(format!(
            "the targets metadata is for TUF {}, not {SPEC_VERSION}",
            targets.spec_version
        )));
    }
    if !targets._extra.is_empty() {
        return Err(Error::Draft(
            "the targets metadata holds fields TUF doesn't define".into(),
        ));
    }
    let grants_name = TargetName::new(GRANTS).map_err(|e| tuf(&e))?;
    let target = match (targets.targets.len(), targets.targets.get(&grants_name)) {
        (1, Some(target)) => target,
        _ => {
            return Err(Error::Draft(format!(
                "the targets metadata lists {} targets; it lists {GRANTS} alone",
                targets.targets.len()
            )));
        }
    };
    let blake3 = match (target.custom.len(), target.custom.get("blake3")) {
        (1, Some(Value::String(text))) => text.clone(),
        _ => {
            return Err(Error::Draft(format!(
                "{GRANTS}'s custom data is its blake3 digest alone"
            )));
        }
    };
    if !target._extra.is_empty() || !target.hashes._extra.is_empty() {
        return Err(Error::Draft(format!(
            "{GRANTS}'s target holds fields or digests other than SHA-256"
        )));
    }
    let sha256: [u8; 32] = target
        .hashes
        .sha256
        .as_ref()
        .try_into()
        .map_err(|_| Error::Draft(format!("{GRANTS}'s SHA-256 digest isn't 32 bytes")))?;
    if target.length > MAX_GRANTS {
        return Err(Error::Draft(format!(
            "{GRANTS} is {} bytes; a grants file is at most {MAX_GRANTS}",
            target.length
        )));
    }
    let delegations = targets.delegations.as_ref().ok_or_else(|| {
        Error::Draft(format!(
            "the targets metadata doesn't delegate the {INDEX_ROLE} role"
        ))
    })?;
    let pattern = PathPattern::new(format!("*{INDEX_SUFFIX}")).map_err(|e| tuf(&e))?;
    let index = match (delegations.keys.len(), delegations.roles.as_slice()) {
        (1, [role])
            if role.name == INDEX_ROLE
                && role.threshold == NonZeroU64::MIN
                && role.terminating
                && role.paths == PathSet::Paths(vec![pattern])
                && role.keyids.len() == 1 =>
        {
            let key = delegations
                .keys
                .get(&role.keyids[0])
                .ok_or_else(|| Error::Draft(format!("the {INDEX_ROLE} role's key isn't listed")))?;
            public_of(key)?
        }
        _ => {
            return Err(Error::Draft(format!(
                "the targets metadata delegates exactly the {INDEX_ROLE} role, to one key, for *{INDEX_SUFFIX}, terminating"
            )));
        }
    };
    Ok(TargetsLayout {
        grants: GrantsTarget {
            length: target.length,
            sha256,
            blake3,
        },
        index,
    })
}

/// Checks that the `index` key isn't one of the keys `root` trusts for
/// another role.
pub(crate) fn check_apart(root: &RootKeys, index: &PublicKey) -> Result<(), Error> {
    let others = root
        .root
        .keys
        .iter()
        .chain(&root.targets.keys)
        .copied()
        .chain([root.snapshot.into(), root.timestamp.into()]);
    if others
        .into_iter()
        .any(|k| k == RolePublicKey::Ed25519(*index))
    {
        return Err(Error::Keys(
            "the index key is already another role's key; each role needs its own".into(),
        ));
    }
    Ok(())
}

#[derive(Clone, Debug, PartialEq)]
enum Body {
    Root(Signed<Root>),
    Targets(Signed<Targets>),
}

/// The next version of an offline role's metadata, with the signatures
/// made so far.
#[derive(Clone, Debug, PartialEq)]
pub struct Draft {
    body: Body,
    contents: Contents,
}

impl Draft {
    /// Reads a draft, as [`to_bytes`](Self::to_bytes) writes it.
    ///
    /// # Errors
    ///
    /// It is over [`MAX_DRAFT`] bytes, isn't JSON, is neither root nor
    /// targets metadata, holds anything TUF doesn't define or writes
    /// anything otherwise than Ordin does, lists one key's signature
    /// twice, or breaks the format's rules for its role.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() as u64 > MAX_DRAFT {
            return Err(Error::Draft(format!("it is over {MAX_DRAFT} bytes")));
        }
        let value: Value = serde_json::from_slice(bytes)
            .map_err(|e| Error::Draft(format!("it isn't JSON: {e}")))?;
        let kind = value
            .get("signed")
            .and_then(|s| s.get("_type"))
            .and_then(Value::as_str);
        let unreadable = |e: serde_json::Error| Error::Draft(format!("it isn't TUF metadata: {e}"));
        let body = match kind {
            Some("root") => Body::Root(serde_json::from_value(value.clone()).map_err(unreadable)?),
            Some("targets") => {
                Body::Targets(serde_json::from_value(value.clone()).map_err(unreadable)?)
            }
            _ => {
                return Err(Error::Draft(
                    "it is neither root nor targets metadata".into(),
                ));
            }
        };
        let draft = Self::checked(body)?;
        // Byte for byte: other spacing, key order or number forms, or an
        // object key given twice, where JSON readers differ on which one
        // counts, are all refused.
        if draft.to_bytes()? != bytes {
            return Err(Error::Draft(
                "it isn't written as Ordin writes a draft: it holds something TUF doesn't define, or writes something otherwise".into(),
            ));
        }
        Ok(draft)
    }

    /// `body`, checked against the format's rules.
    fn checked(body: Body) -> Result<Self, Error> {
        let (contents, signatures) = match &body {
            Body::Root(s) => (Contents::Root(root_keys(&s.signed)?), &s.signatures),
            Body::Targets(s) => (Contents::Targets(targets_layout(&s.signed)?), &s.signatures),
        };
        let mut seen = BTreeSet::new();
        if !signatures.iter().all(|s| seen.insert(s.keyid.to_vec())) {
            return Err(Error::Draft("it lists one key's signature twice".into()));
        }
        Ok(Self { body, contents })
    }

    /// A draft of `body`, as it reads back once written.
    fn new(body: Body) -> Result<Self, Error> {
        Self::from_bytes(&Self::checked(body)?.to_bytes()?)
    }

    fn to_value(&self) -> Result<Value, Error> {
        let value = match &self.body {
            Body::Root(s) => serde_json::to_value(s),
            Body::Targets(s) => serde_json::to_value(s),
        };
        value.map_err(|e| Error::Draft(e.to_string()))
    }

    /// The draft's bytes: JSON with its object keys sorted, two spaces
    /// of indent, and a line break at the end.
    ///
    /// # Errors
    ///
    /// The metadata couldn't be written as JSON.
    pub fn to_bytes(&self) -> Result<Vec<u8>, Error> {
        let mut bytes = serde_json::to_vec_pretty(&self.to_value()?)
            .map_err(|e| Error::Draft(e.to_string()))?;
        bytes.push(b'\n');
        Ok(bytes)
    }

    /// The role: `root` or `targets`.
    #[must_use]
    pub fn role(&self) -> &'static str {
        match self.body {
            Body::Root(_) => "root",
            Body::Targets(_) => "targets",
        }
    }

    /// The version it would be.
    #[must_use]
    pub fn version(&self) -> u64 {
        match &self.body {
            Body::Root(s) => s.signed.version.get(),
            Body::Targets(s) => s.signed.version.get(),
        }
    }

    /// When it would expire.
    #[must_use]
    pub fn expires(&self) -> Timestamp {
        match &self.body {
            Body::Root(s) => s.signed.expires,
            Body::Targets(s) => s.signed.expires,
        }
    }

    /// What it holds.
    #[must_use]
    pub fn contents(&self) -> &Contents {
        &self.contents
    }

    fn signatures(&self) -> &[Signature] {
        match &self.body {
            Body::Root(s) => &s.signatures,
            Body::Targets(s) => &s.signatures,
        }
    }

    /// How many signatures it holds.
    #[must_use]
    pub fn signature_count(&self) -> usize {
        self.signatures().len()
    }

    /// Whether `key` has signed it.
    ///
    /// # Errors
    ///
    /// The key's ID couldn't be computed.
    pub fn signed_by(&self, key: &RolePublicKey) -> Result<bool, Error> {
        let id = tuf_role_public(key).key_id().map_err(|e| tuf(&e))?;
        Ok(self.signatures().iter().any(|s| s.keyid == id))
    }

    /// Adds `key`'s signature. Signatures are kept in the order of their
    /// key IDs, so the result doesn't depend on who signed first.
    ///
    /// # Errors
    ///
    /// The draft expired by `now`, `key` has signed it already, or the
    /// signature couldn't be made.
    pub fn sign(&mut self, key: &RoleKey, now: Timestamp) -> Result<(), Error> {
        let expired = self.expires();
        if expired <= now {
            return Err(Error::Draft(format!(
                "it expired at {expired}; make a new draft"
            )));
        }
        if self.signed_by(&key.public_key())? {
            return Err(Error::Keys(format!(
                "the draft is signed with {} already",
                key.public_key()
            )));
        }
        let id = key_id(key)?;
        let (canonical, signatures) = match &mut self.body {
            Body::Root(s) => (s.signed.canonical_form(), &mut s.signatures),
            Body::Targets(s) => (s.signed.canonical_form(), &mut s.signatures),
        };
        let sig = key.sign_metadata(&canonical.map_err(|e| tuf(&e))?)?;
        signatures.push(Signature {
            keyid: id,
            sig: Decoded::from(sig.to_vec()),
        });
        signatures.sort_by(|a, b| a.keyid.as_ref().cmp(b.keyid.as_ref()));
        Ok(())
    }

    fn root(&self) -> Result<&Signed<Root>, Error> {
        match &self.body {
            Body::Root(s) => Ok(s),
            Body::Targets(_) => Err(Error::Draft(
                "it is a targets draft where a root draft is needed".into(),
            )),
        }
    }

    fn targets(&self) -> Result<&Signed<Targets>, Error> {
        match &self.body {
            Body::Targets(s) => Ok(s),
            Body::Root(_) => Err(Error::Draft(
                "it is a root draft where a targets draft is needed".into(),
            )),
        }
    }
}

/// What a new root changes. Anything not given stays as it is.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RootChange {
    /// `root`'s keys.
    pub root: Option<Vec<RolePublicKey>>,
    /// How many of `root`'s keys must sign.
    pub root_threshold: Option<NonZeroU64>,
    /// `targets`' keys.
    pub targets: Option<Vec<RolePublicKey>>,
    /// How many of `targets`' keys must sign.
    pub targets_threshold: Option<NonZeroU64>,
    /// `snapshot`'s key.
    pub snapshot: Option<PublicKey>,
    /// `timestamp`'s key.
    pub timestamp: Option<PublicKey>,
}

/// Drafts the next root of the repository at `at`: one version up,
/// expiring a root's lifetime after `now`, trusting the current keys with
/// `change` made. With no change, the root is only renewed. The current
/// root may have expired, since a new one renews it.
///
/// # Errors
///
/// The chain doesn't verify, the repository's metadata breaks the
/// format, or the new root would break its rules: a role with no keys or
/// too many, a threshold above its keys, or a key serving two roles.
pub async fn draft_root(
    at: &Location<'_>,
    change: &RootChange,
    now: Timestamp,
    life: &Lifetimes,
) -> Result<Draft, Error> {
    let repo = load_repo(at, ExpirationEnforcement::Unsafe).await?;
    let current = root_keys(&repo.root().signed)?;
    let layout = targets_layout(&repo.targets().signed)?;
    let with = |signers: &Signers,
                keys: &Option<Vec<RolePublicKey>>,
                threshold: Option<NonZeroU64>| Signers {
        keys: keys.clone().unwrap_or_else(|| signers.keys.clone()),
        threshold: threshold.unwrap_or(signers.threshold),
    };
    let next = RootKeys {
        root: with(&current.root, &change.root, change.root_threshold),
        targets: with(&current.targets, &change.targets, change.targets_threshold),
        snapshot: change.snapshot.unwrap_or(current.snapshot),
        timestamp: change.timestamp.unwrap_or(current.timestamp),
    };
    let number = version(repo.root().signed.version.get().saturating_add(1))?;
    let root = next.root_metadata(number, expires(now, life.root)?)?;
    root_keys(&root)?;
    check_apart(&next, &layout.index)?;
    Draft::new(Body::Root(Signed {
        signed: root,
        signatures: Vec::new(),
    }))
}

/// Drafts the next `targets` of the repository at `at`, numbered
/// `number`: listing the grants file `grants` alone, delegating the index
/// files to `index` if given and to the current `index` key if not, and
/// expiring a `targets` lifetime after `now`. The current `targets` may
/// have expired, since a new version renews it.
///
/// # Errors
///
/// The chain doesn't verify, the repository's metadata breaks the
/// format, `number` isn't above the current version, or the `index` key
/// is a key the root trusts for another role.
pub async fn draft_targets(
    at: &Location<'_>,
    grants: &GrantsTarget,
    index: Option<&PublicKey>,
    number: u64,
    now: Timestamp,
    life: &Lifetimes,
) -> Result<Draft, Error> {
    let repo = load_repo(at, ExpirationEnforcement::Unsafe).await?;
    let root = root_keys(&repo.root().signed)?;
    let current = repo.targets().signed.clone();
    let layout = targets_layout(&current)?;
    let old = current.version.get();
    if number <= old {
        return Err(Error::Draft(format!(
            "the new targets version, {number}, isn't above the current one, {old}"
        )));
    }
    let index = index.copied().unwrap_or(layout.index);
    check_apart(&root, &index)?;
    let mut next = current;
    next.version = version(number)?;
    next.expires = expires(now, life.targets)?;
    let (name, target) = grants.target()?;
    next.targets = HashMap::from([(name, target)]);
    let key = tuf_public(&index);
    let id = key.key_id().map_err(|e| tuf(&e))?;
    if let Some(delegations) = next.delegations.as_mut() {
        delegations.keys = HashMap::from([(id.clone(), key)]);
        for role in &mut delegations.roles {
            role.keyids = vec![id.clone()];
            role.targets = None;
        }
    }
    Draft::new(Body::Targets(Signed {
        signed: next,
        signatures: Vec::new(),
    }))
}

/// The drafts [`apply`] applies: a new root, a new `targets`, or both.
#[derive(Clone, Copy, Debug, Default)]
pub struct Drafts<'a> {
    /// The next root.
    pub root: Option<&'a Draft>,
    /// The next `targets`.
    pub targets: Option<&'a Draft>,
}

/// Loads the repository at `at`, whatever has expired, as [`apply`] finds
/// it. An apply of `root` interrupted after it wrote the new root, and
/// before `timestamp.json`, leaves metadata the new root may not trust,
/// when it changed an online key. If the repository doesn't load, and
/// `root`'s file is in place with exactly its bytes, it is loaded as it was
/// before that file was written, so running the apply again finishes it.
async fn load_applying(at: &Location<'_>, root: Option<&Draft>) -> Result<Repository, Error> {
    let first = match load_repo(at, ExpirationEnforcement::Unsafe).await {
        Ok(repo) => return Ok(repo),
        Err(e) => e,
    };
    let Some(draft) = root else {
        return Err(first);
    };
    let name = format!("{}.root.json", draft.version());
    let bytes = draft.to_bytes()?;
    if fs::read(at.metadata.join(&name)).ok().as_deref() != Some(bytes.as_slice()) {
        return Err(first);
    }
    load_repo_hiding(at, ExpirationEnforcement::Unsafe, &name)
        .await
        .map_err(|_| first)
}

/// The repository's current metadata as [`apply`] finds it before it
/// applies `drafts`: as [`inspect`](crate::inspect) loads it, but over an
/// apply of the same root that was interrupted.
///
/// # Errors
///
/// As [`inspect`](crate::inspect).
pub async fn inspect_applying(at: &Location<'_>, drafts: Drafts<'_>) -> Result<Current, Error> {
    let repo = load_applying(at, drafts.root).await?;
    current(&repo).await
}

/// What [`apply`] signed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Applied {
    /// The files to write, in order: the new root first, if any, then the
    /// new `targets`, `index`, `snapshot`, and `timestamp.json` last.
    pub files: Files,
    /// The root's version before, and after.
    pub root: [u64; 2],
    /// The `targets` version before, and after.
    pub targets: [u64; 2],
    /// The grants file the `targets` metadata lists after.
    pub grants: GrantsTarget,
    /// The new versions of `index`, `snapshot` and `timestamp`.
    pub versions: [u64; 3],
}

/// `tough`'s refusal of `what`'s signatures, said plainly.
fn unsigned(what: &str, e: &dyn std::error::Error) -> Error {
    Error::Keys(format!("{what} isn't signed by enough keys: {e}"))
}

/// Applies `drafts`, a root, a `targets` or both, signed by their thresholds,
/// to the repository at `at`, and signs new versions of `index` (listing
/// the current index file, as before), `snapshot` and `timestamp` with
/// the online keys. `versions` are those of `index` and `snapshot`, each
/// above the current one, as for [`publish`](crate::publish).
///
/// A new root must be the next version, signed by a threshold of the
/// current root's `root` keys and of its own. A new `targets` must be
/// above the current version and signed by a threshold of the `targets`
/// keys of the root in effect after; without one, the current `targets`
/// must be signed so too. A root already in place with exactly the
/// draft's bytes, as an interrupted apply leaves it, is taken as done.
///
/// `at.snapshots` must hold the grants file the `targets` metadata lists.
/// `work` is an empty directory `tough` writes into. Before it returns,
/// the new metadata is loaded back, with expiry enforced, as a client
/// would load it.
///
/// # Errors
///
/// A draft is missing a threshold of signatures, isn't the version that
/// comes next, or breaks the format; the root in effect doesn't trust the
/// `targets` metadata; an online key isn't the one trusted for its role;
/// a version isn't above the current one; anything ends up expired;
/// `tough` refuses; or a file couldn't be written or read.
pub async fn apply(
    work: &std::path::Path,
    at: &Location<'_>,
    drafts: Drafts<'_>,
    online: &OnlineKeys,
    versions: [u64; 2],
    now: Timestamp,
    life: &Lifetimes,
) -> Result<Applied, Error> {
    let Drafts { root, targets } = drafts;
    let repo = load_applying(at, root).await?;
    let current_state = current(&repo).await?;
    let old_root = repo.root().clone();
    let old_version = old_root.signed.version.get();
    let mut new_root: Option<(u64, Vec<u8>)> = None;
    let mut effective = old_root.clone();
    if let Some(draft) = root {
        let signed = draft.root()?;
        let number = signed.signed.version.get();
        let bytes = draft.to_bytes()?;
        let stored = at.metadata.join(format!("{number}.root.json"));
        if number == old_version && fs::read(&stored).ok().as_deref() == Some(bytes.as_slice()) {
            // An interrupted apply put this root in place already.
        } else if number != old_version.saturating_add(1) {
            return Err(Error::Draft(format!(
                "it is root version {number}, but the repository's root is version {old_version}; a new root is the next version"
            )));
        } else {
            old_root
                .signed
                .verify_role(signed)
                .map_err(|e| unsigned("the new root, by the current root's keys,", &e))?;
            signed
                .signed
                .verify_role(signed)
                .map_err(|e| unsigned("the new root, by its own keys,", &e))?;
            effective = signed.clone();
            new_root = Some((number, bytes));
        }
    }
    let root_now = root_keys(&effective.signed)?;
    let old_targets = repo.targets().signed.version.get();
    let targets_signed = match targets {
        Some(draft) => {
            let signed = draft.targets()?;
            let number = signed.signed.version.get();
            if number <= old_targets {
                return Err(Error::Draft(format!(
                    "it is targets version {number}, but the repository's is version {old_targets} already"
                )));
            }
            signed.clone()
        }
        None => repo.targets().clone(),
    };
    effective.signed.verify_role(&targets_signed).map_err(|e| {
        unsigned(
            "the targets metadata, by the targets keys of the root in effect,",
            &e,
        )
    })?;
    let layout = targets_layout(&targets_signed.signed)?;
    check_apart(&root_now, &layout.index)?;
    let index_id = tuf_public(&layout.index).key_id().map_err(|e| tuf(&e))?;
    let role_ids = |role: RoleType| {
        effective
            .signed
            .roles
            .get(&role)
            .map(|r| r.keyids.clone())
            .unwrap_or_default()
    };
    check_trusted(&[
        ("index", &online.index, vec![index_id]),
        ("snapshot", &online.snapshot, role_ids(RoleType::Snapshot)),
        (
            "timestamp",
            &online.timestamp,
            role_ids(RoleType::Timestamp),
        ),
    ])?;
    let [index_version, snapshot_version] = versions;
    for (role, new, old) in [
        ("index", index_version, current_state.versions[0]),
        ("snapshot", snapshot_version, current_state.versions[1]),
    ] {
        if new <= old {
            return Err(Error::Tuf(format!(
                "the new {role} version, {new}, isn't above the current one, {old}"
            )));
        }
    }
    let timestamp_version = current_state.versions[2].saturating_add(1);
    let delegations = targets_signed
        .signed
        .delegations
        .clone()
        .ok_or_else(|| Error::Draft(format!("no {INDEX_ROLE} role is delegated")))?;
    let index_now = repo
        .targets()
        .signed
        .delegated_targets(INDEX_ROLE)
        .map_err(|e| tuf(&e))?
        .clone();

    // The index metadata, signed again under the delegation in effect.
    let mut index = TargetsEditor::from_targets(
        INDEX_ROLE,
        index_now.signed.clone(),
        KeyHolder::Delegations(delegations),
    );
    let (index_name, index_target) = current_state.index.target()?;
    index
        .clear_targets()
        .version(version(index_version)?)
        .expires(expires(now, life.index)?)
        .add_target(index_name, index_target)
        .map_err(|e| tuf(&e))?;
    let role_dir = work.join("index");
    index
        .sign(&boxed(&[&online.index]))
        .await
        .map_err(|e| tuf(&e))?
        .write(&role_dir, false)
        .await
        .map_err(|e| tuf(&e))?;

    let root_path = match &new_root {
        Some((number, bytes)) => {
            let dir = work.join("root");
            fs::create_dir_all(&dir).map_err(|e| crate::meta::io(&dir, &e))?;
            let path = dir.join(format!("{number}.root.json"));
            fs::write(&path, bytes).map_err(|e| crate::meta::io(&path, &e))?;
            path
        }
        None => at
            .metadata
            .join(format!("{}.root.json", effective.signed.version)),
    };
    // `tough` replaces the index role's metadata, so the targets given
    // need the current one in place.
    let mut with_index = targets_signed.clone();
    if let Some(d) = with_index.signed.delegations.as_mut() {
        for role in &mut d.roles {
            role.targets = Some(index_now.clone());
        }
    }
    let repo = load_applying(at, root).await?;
    let mut editor = RepositoryEditor::from_repo(&root_path, repo)
        .await
        .map_err(|e| tuf(&e))?;
    editor.targets(with_index).map_err(|e| tuf(&e))?;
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

    let new_targets = targets_signed.signed.version.get();
    let mut names = Vec::new();
    if targets.is_some() {
        names.push(format!("{new_targets}.targets.json"));
    }
    names.extend([
        format!("{index_version}.index.json"),
        format!("{snapshot_version}.snapshot.json"),
        "timestamp.json".to_owned(),
    ]);
    let mut files = collect(&out, names)?;
    let kept = if targets.is_some() {
        Vec::new()
    } else {
        vec![format!("{old_targets}.targets.json")]
    };
    as_stored(at.metadata, &out, old_version, &kept)?;
    if let Some((number, bytes)) = &new_root {
        let path = out.join(format!("{number}.root.json"));
        fs::write(&path, bytes).map_err(|e| crate::meta::io(&path, &e))?;
        files
            .files
            .insert(0, (format!("{number}.root.json"), bytes.clone()));
    }
    let written = Location {
        metadata: &out,
        snapshots: at.snapshots,
        root: at.root,
    };
    check(&written, &current_state.index, &layout.grants, now).await?;
    Ok(Applied {
        files,
        root: [old_version, effective.signed.version.get()],
        targets: [old_targets, new_targets],
        grants: layout.grants,
        versions: [index_version, snapshot_version, timestamp_version],
    })
}
