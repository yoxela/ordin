// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! A snapshot's index file and its shards, as `FORMAT.md` defines them.
//!
//! Both are RFC 8785 canonical JSON. Reading refuses anything the writer
//! wouldn't write: another layout, an unknown or missing member, a value
//! of another type, and anything over a limit.

use std::collections::{BTreeMap, BTreeSet};

use ordin_archive::{MAX_CHUNK, MAX_FRAME, WINDOW_LOG_MAX, zstd_window};
use ordin_core::json::{self, Value};
use ordin_core::{Algorithm, Digest};
use ordin_depexpr::Expr;
use zstd::bulk::{Compressor, Decompressor};
use zstd::zstd_safe::{self, CParameter, DParameter};

use ordin_version::Version;

use crate::layout::snapshot_time;

/// The format version of index files and shards.
pub const FORMAT: i64 = 1;
/// How many shards a snapshot has.
pub const SHARDS: usize = 256;
/// The largest index file.
pub const MAX_INDEX: u64 = 1 << 20;
/// The largest shard, compressed or not.
pub const MAX_SHARD: u64 = 64 << 20;
/// The most keys in a shard.
pub const MAX_KEYS: usize = 1 << 20;
/// The most entries under one key.
pub const MAX_ENTRIES: usize = 1 << 16;
/// The most packages in a snapshot.
pub const MAX_PACKAGES: u64 = 1 << 22;
/// The largest list of entries, [`entries_to_json`]'s: a shard's limit,
/// since it is read whole too.
pub const MAX_ENTRIES_LIST: u64 = MAX_SHARD;
/// The format version of a list of entries.
pub const ENTRIES_FORMAT: i64 = 1;
/// The longest key, in bytes: the longest atom a manifest allows, `file:`
/// and a path of [`ordin_core::PATH_MAX`] bytes.
pub const MAX_KEY: usize = "file:".len() + ordin_core::PATH_MAX;

/// The key under which a shard lists the packages whose `supplements`
/// hold with nothing installed. No atom is written so.
pub const ALWAYS: &str = "*";

/// The zstd level shards are written at: the one packages use.
const LEVEL: i32 = 19;

/// The manifest members an entry copies.
pub const FIELDS: [&str; 13] = [
    "arch",
    "conflicts",
    "facets",
    "kind",
    "name",
    "obsoletes",
    "provides",
    "recommends",
    "requires",
    "requires-at",
    "supplements",
    "updates",
    "version",
];

/// The members every manifest has, and so every entry's `fields`.
const REQUIRED_FIELDS: [&str; 5] = ["arch", "facets", "kind", "name", "version"];

/// Why an index file or a shard couldn't be read.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct FormatError(pub String);

pub(crate) fn bad(why: impl Into<String>) -> FormatError {
    FormatError(why.into())
}

/// One shard, as the index file records it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ShardRef {
    /// The BLAKE3 digest of its compressed bytes: its name in `objects/`.
    pub digest: Digest,
    /// Its compressed length.
    pub length: u64,
    /// Its uncompressed length.
    pub size: u64,
}

/// A snapshot's index file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IndexFile {
    /// The snapshot's name.
    pub snapshot: String,
    /// The snapshot before it, if there was one.
    pub previous: Option<String>,
    /// How many packages the snapshot holds.
    pub packages: u64,
    /// Every shard, by number.
    pub shards: Vec<ShardRef>,
}

/// One plain signature a package carries.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct SignatureRef {
    /// The key, as `ed25519:` and hex.
    pub key: String,
    /// The signature's digest: its name in `objects/`.
    pub digest: Digest,
    /// Its length.
    pub size: u64,
}

/// One sigstore bundle a package carries.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct KeylessRef {
    /// The identity its certificate names.
    pub identity: String,
    /// The OIDC issuer.
    pub issuer: String,
    /// The bundle's digest: its name in `objects/`.
    pub digest: Digest,
    /// Its length.
    pub size: u64,
}

/// What a shard holds about one package.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    /// The package's identity.
    pub manifest: Digest,
    /// The manifest's length.
    pub manifest_size: u64,
    /// The manifest members in [`FIELDS`] that it has, as it has them.
    pub fields: BTreeMap<String, Value>,
    /// The package's chunk index.
    pub chunk_index: Digest,
    /// The chunk index's length.
    pub chunk_index_size: u64,
    /// Its plain signatures, by key.
    pub signatures: Vec<SignatureRef>,
    /// Its sigstore bundles, by identity, then issuer.
    pub keyless: Vec<KeylessRef>,
    /// The name, version and architecture `fields` give.
    identity: Identity,
    /// The keys it is listed under as supplementing, which its
    /// `supplements` give.
    supplementing: BTreeSet<String>,
}

/// A package's name, version and architecture.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Identity {
    /// The name.
    pub name: String,
    /// The version.
    pub version: Version,
    /// The architecture.
    pub arch: String,
}

impl std::fmt::Display for Identity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} {} for {}", self.name, self.version, self.arch)
    }
}

/// The version a manifest's `version` object gives.
fn version_of(value: &Value, what: &str) -> Result<Version, FormatError> {
    let m = members(value, what, &["release", "upstream"], &["epoch", "update"])?;
    let small = |key: &str| match m.get(key) {
        None => Ok(0),
        Some(v) => as_count(v, &format!("{what}'s {key}"), 0, u64::from(u32::MAX))
            .map(|n| u32::try_from(n).unwrap_or(u32::MAX)),
    };
    Version::new(
        small("epoch")?,
        as_str(get(m, "upstream"), what)?,
        Some(as_str(get(m, "release"), what)?),
        small("update")?,
    )
    .map_err(|e| bad(format!("{what}: {e}")))
}

/// The keys a package whose manifest has `fields` is listed under as
/// supplementing: each atom in the reach of one of its `supplements`
/// towards holding, and [`ALWAYS`] if one holds with nothing installed.
fn supplementing(
    fields: &BTreeMap<String, Value>,
    what: &str,
) -> Result<BTreeSet<String>, FormatError> {
    let mut keys = BTreeSet::new();
    let Some(listed) = fields.get("supplements") else {
        return Ok(keys);
    };
    let what = format!("{what}'s supplements");
    for value in as_array(listed, &what)? {
        let text = as_str(value, &what)?;
        let expr: Expr = text
            .parse()
            .map_err(|e| bad(format!("{what}: {text:?}: {e}")))?;
        keys.extend(expr.reach(true).into_iter().map(ToString::to_string));
        if expr.is_satisfied_by(&[]) {
            keys.insert(ALWAYS.to_owned());
        }
    }
    Ok(keys)
}

/// One shard.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Shard {
    /// Its number.
    pub number: u8,
    /// Each key, and every package that provides it, by manifest digest.
    pub keys: BTreeMap<String, Vec<Entry>>,
    /// Each atom, and every package that may supplement what provides it,
    /// by manifest digest; and under [`ALWAYS`], every package whose
    /// `supplements` hold with nothing installed.
    pub supplements: BTreeMap<String, Vec<Entry>>,
}

/// The updates of `base` among `entries` (ORD-340): update packages with
/// its name and architecture whose version is its version at an update
/// level, highest level first. None if `base` is itself an update.
#[must_use]
pub fn updates_of<'e>(
    base: &Entry,
    entries: impl IntoIterator<Item = &'e Entry>,
) -> Vec<&'e Entry> {
    let mut updates: Vec<&Entry> = entries.into_iter().filter(|e| base.is_base_of(e)).collect();
    updates.sort_by(|a, b| b.identity.version.cmp(&a.identity.version));
    updates
}

/// The shard a key belongs in: the first byte of its BLAKE3 digest.
#[must_use]
pub fn shard_of(key: &str) -> u8 {
    Digest::blake3(key.as_bytes()).bytes()[0]
}

fn int(n: u64) -> Value {
    Value::Int(i64::try_from(n).unwrap_or(i64::MAX))
}

pub(crate) fn text(s: &str) -> Value {
    Value::Str(s.to_owned())
}

pub(crate) fn object<const N: usize>(members: [(&str, Value); N]) -> Value {
    Value::Object(
        members
            .into_iter()
            .map(|(k, v)| (k.to_owned(), v))
            .collect(),
    )
}

/// The members of the object `value`, which must have every name in
/// `required`, and no name outside `required` and `optional`.
pub(crate) fn members<'a>(
    value: &'a Value,
    what: &str,
    required: &[&str],
    optional: &[&str],
) -> Result<&'a BTreeMap<String, Value>, FormatError> {
    let Value::Object(map) = value else {
        return Err(bad(format!(
            "{what} is {}, not an object",
            value.type_name()
        )));
    };
    if let Some(missing) = required.iter().find(|k| !map.contains_key(**k)) {
        return Err(bad(format!("{what} has no {missing:?}")));
    }
    if let Some(unknown) = map
        .keys()
        .find(|k| !required.contains(&k.as_str()) && !optional.contains(&k.as_str()))
    {
        return Err(bad(format!("{what} has an unknown member {unknown:?}")));
    }
    Ok(map)
}

/// `map[key]`, which [`members`] already found.
pub(crate) fn get<'a>(map: &'a BTreeMap<String, Value>, key: &str) -> &'a Value {
    map.get(key).unwrap_or(&Value::Null)
}

pub(crate) fn as_str<'a>(value: &'a Value, what: &str) -> Result<&'a str, FormatError> {
    match value {
        Value::Str(s) => Ok(s),
        v => Err(bad(format!("{what} is {}, not a string", v.type_name()))),
    }
}

/// A count or length: an integer from `min` to `max`.
fn as_count(value: &Value, what: &str, min: u64, max: u64) -> Result<u64, FormatError> {
    match value {
        Value::Int(n) => u64::try_from(*n)
            .ok()
            .filter(|n| (min..=max).contains(n))
            .ok_or_else(|| bad(format!("{what} is {n}, not from {min} to {max}"))),
        v => Err(bad(format!("{what} is {}, not an integer", v.type_name()))),
    }
}

pub(crate) fn as_array<'a>(value: &'a Value, what: &str) -> Result<&'a [Value], FormatError> {
    match value {
        Value::Array(a) => Ok(a),
        v => Err(bad(format!("{what} is {}, not an array", v.type_name()))),
    }
}

fn as_digest(value: &Value, what: &str) -> Result<Digest, FormatError> {
    let text = as_str(value, what)?;
    text.parse::<Digest>()
        .ok()
        .filter(|d| d.algorithm() == Algorithm::Blake3)
        .ok_or_else(|| bad(format!("{what} is {text:?}, not a BLAKE3 digest")))
}

/// Requires `value` to be the format version `format`.
pub(crate) fn as_format(value: &Value, what: &str, format: i64) -> Result<(), FormatError> {
    match value {
        Value::Int(n) if *n == format => Ok(()),
        v => Err(bad(format!(
            "{what} is format {}, and only format {format} is read",
            json::canonical(v)
        ))),
    }
}

/// Reads the canonical JSON `bytes`, holding at most `max_values` values.
pub(crate) fn read_canonical(
    bytes: &[u8],
    what: &str,
    max_values: usize,
) -> Result<Value, FormatError> {
    let text = std::str::from_utf8(bytes).map_err(|_| bad(format!("{what} isn't UTF-8")))?;
    let value =
        json::parse_bounded(text, 0, max_values).map_err(|e| bad(format!("{what}: {}", e.0)))?;
    let written = json::canonical(&value);
    if written != text {
        return Err(bad(format!(
            "{what} isn't canonical JSON from byte {}",
            json::first_difference(text.as_bytes(), written.as_bytes())
        )));
    }
    Ok(value)
}

impl IndexFile {
    /// The file's bytes: canonical JSON.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let shards = self
            .shards
            .iter()
            .map(|s| {
                object([
                    ("digest", text(&s.digest.to_string())),
                    ("length", int(s.length)),
                    ("size", int(s.size)),
                ])
            })
            .collect();
        json::canonical(&object([
            ("ordin-repo-index", Value::Int(FORMAT)),
            ("packages", int(self.packages)),
            (
                "previous",
                self.previous.as_deref().map_or(Value::Null, text),
            ),
            ("shards", Value::Array(shards)),
            ("snapshot", text(&self.snapshot)),
        ]))
        .into_bytes()
    }

    /// Reads an index file.
    ///
    /// # Errors
    ///
    /// It is over [`MAX_INDEX`], isn't canonical JSON, or breaks a rule of
    /// the format.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, FormatError> {
        check_size("the index file", bytes.len() as u64, MAX_INDEX)?;
        let value = read_canonical(bytes, "the index file", bytes.len())?;
        let what = "the index file";
        let map = members(
            &value,
            what,
            &[
                "ordin-repo-index",
                "packages",
                "previous",
                "shards",
                "snapshot",
            ],
            &[],
        )?;
        as_format(get(map, "ordin-repo-index"), what, FORMAT)?;
        let snapshot = as_str(get(map, "snapshot"), "the snapshot")?.to_owned();
        let time = snapshot_time(&snapshot).map_err(bad)?;
        let previous = match get(map, "previous") {
            Value::Null => None,
            v => {
                let previous = as_str(v, "the previous snapshot")?;
                if snapshot_time(previous).map_err(bad)? >= time {
                    return Err(bad(format!(
                        "the previous snapshot, {previous}, isn't earlier than {snapshot}"
                    )));
                }
                Some(previous.to_owned())
            }
        };
        let packages = as_count(get(map, "packages"), "packages", 0, MAX_PACKAGES)?;
        let list = as_array(get(map, "shards"), "shards")?;
        if list.len() != SHARDS {
            return Err(bad(format!(
                "the index file lists {} shards, not {SHARDS}",
                list.len()
            )));
        }
        let shards = list
            .iter()
            .enumerate()
            .map(|(n, s)| {
                let what = format!("shard {n:02x}");
                let m = members(s, &what, &["digest", "length", "size"], &[])?;
                Ok(ShardRef {
                    digest: as_digest(get(m, "digest"), &format!("{what}'s digest"))?,
                    length: as_count(get(m, "length"), &format!("{what}'s length"), 1, MAX_SHARD)?,
                    size: as_count(get(m, "size"), &format!("{what}'s size"), 1, MAX_SHARD)?,
                })
            })
            .collect::<Result<_, FormatError>>()?;
        Ok(Self {
            snapshot,
            previous,
            packages,
            shards,
        })
    }
}

impl Entry {
    fn to_value(&self) -> Value {
        let signatures = self
            .signatures
            .iter()
            .map(|s| {
                object([
                    ("digest", text(&s.digest.to_string())),
                    ("key", text(&s.key)),
                    ("size", int(s.size)),
                ])
            })
            .collect();
        let keyless = self
            .keyless
            .iter()
            .map(|k| {
                object([
                    ("digest", text(&k.digest.to_string())),
                    ("identity", text(&k.identity)),
                    ("issuer", text(&k.issuer)),
                    ("size", int(k.size)),
                ])
            })
            .collect();
        object([
            ("chunk-index", text(&self.chunk_index.to_string())),
            ("chunk-index-size", int(self.chunk_index_size)),
            ("fields", Value::Object(self.fields.clone())),
            ("keyless", Value::Array(keyless)),
            ("manifest", text(&self.manifest.to_string())),
            ("manifest-size", int(self.manifest_size)),
            ("signatures", Value::Array(signatures)),
        ])
    }

    /// An entry, checked: `fields` holds only members in [`FIELDS`], and at
    /// least a name, version, kind, architecture and facets; and the
    /// signatures are in order.
    ///
    /// # Errors
    ///
    /// It isn't.
    pub fn new(
        manifest: (Digest, u64),
        fields: BTreeMap<String, Value>,
        chunk_index: (Digest, u64),
        signatures: Vec<SignatureRef>,
        keyless: Vec<KeylessRef>,
    ) -> Result<Self, FormatError> {
        let what = format!("the entry for {}", manifest.0);
        members(
            &Value::Object(fields.clone()),
            &format!("{what}'s fields"),
            &REQUIRED_FIELDS,
            &FIELDS,
        )?;
        let identity = Identity {
            name: as_str(get(&fields, "name"), &format!("{what}'s name"))?.to_owned(),
            version: version_of(get(&fields, "version"), &format!("{what}'s version"))?,
            arch: as_str(get(&fields, "arch"), &format!("{what}'s arch"))?.to_owned(),
        };
        let supplementing = supplementing(&fields, &what)?;
        if !signatures.is_sorted_by(|a, b| a.key < b.key) {
            return Err(bad(format!("{what}'s signatures aren't in order of key")));
        }
        if !keyless.is_sorted_by(|a, b| (&a.identity, &a.issuer) < (&b.identity, &b.issuer)) {
            return Err(bad(format!(
                "{what}'s keyless signatures aren't in order of identity, then issuer"
            )));
        }
        Ok(Self {
            manifest: manifest.0,
            manifest_size: manifest.1,
            fields,
            chunk_index: chunk_index.0,
            chunk_index_size: chunk_index.1,
            signatures,
            keyless,
            identity,
            supplementing,
        })
    }

    /// The name, version and architecture.
    #[must_use]
    pub fn identity(&self) -> &Identity {
        &self.identity
    }

    /// Whether it is an update package (ORD-340), as its `kind` says.
    #[must_use]
    pub fn is_update(&self) -> bool {
        matches!(self.fields.get("kind"), Some(Value::Str(kind)) if kind == "update")
    }

    /// The base an update package applies on: its name and architecture,
    /// and its version without the update level. `None` if it isn't an
    /// update.
    #[must_use]
    pub fn base(&self) -> Option<Identity> {
        if !self.is_update() {
            return None;
        }
        Some(Identity {
            version: self.identity.version.with_update(0)?,
            ..self.identity.clone()
        })
    }

    /// Whether it is the base `update` applies on: a package that isn't an
    /// update, with the name, version and architecture `update` names.
    #[must_use]
    pub fn is_base_of(&self, update: &Self) -> bool {
        !self.is_update() && update.base().is_some_and(|base| base == self.identity)
    }

    /// The keys the package is listed under as supplementing: each atom
    /// whose being installed can make one of its `supplements` hold, and
    /// [`ALWAYS`] if one holds with nothing installed. None if it
    /// supplements nothing.
    #[must_use]
    pub fn supplementing(&self) -> &BTreeSet<String> {
        &self.supplementing
    }

    /// Every key its signer must be granted: those it is listed under, as
    /// providing and as supplementing. A package may draw itself into an
    /// install only beside what its signer may publish.
    #[must_use]
    pub fn granted_keys(&self) -> BTreeSet<String> {
        let mut keys = self.keys();
        keys.extend(self.supplementing.iter().cloned());
        keys
    }

    /// The keys the package is listed under: its name and each atom it
    /// provides, without a provided version.
    #[must_use]
    pub fn keys(&self) -> BTreeSet<String> {
        let mut keys = BTreeSet::from([self.identity.name.clone()]);
        if let Some(Value::Array(provides)) = self.fields.get("provides") {
            keys.extend(provides.iter().filter_map(|p| {
                match p {
                    Value::Str(text) => Some(
                        text.split_once(" = ")
                            .map_or(text.as_str(), |(a, _)| a)
                            .to_owned(),
                    ),
                    _ => None,
                }
            }));
        }
        keys
    }

    fn from_value(value: &Value, what: &str) -> Result<Self, FormatError> {
        let m = members(
            value,
            what,
            &[
                "chunk-index",
                "chunk-index-size",
                "fields",
                "keyless",
                "manifest",
                "manifest-size",
                "signatures",
            ],
            &[],
        )?;
        let Value::Object(fields) = get(m, "fields") else {
            return Err(bad(format!("{what}'s fields aren't an object")));
        };
        let signatures = as_array(get(m, "signatures"), &format!("{what}'s signatures"))?
            .iter()
            .map(|s| {
                let what = format!("a signature of {what}");
                let s = members(s, &what, &["digest", "key", "size"], &[])?;
                Ok(SignatureRef {
                    key: as_str(get(s, "key"), &what)?.to_owned(),
                    digest: as_digest(get(s, "digest"), &what)?,
                    size: as_count(get(s, "size"), &what, 1, u64::MAX)?,
                })
            })
            .collect::<Result<Vec<_>, FormatError>>()?;
        let keyless = as_array(get(m, "keyless"), &format!("{what}'s keyless signatures"))?
            .iter()
            .map(|k| {
                let what = format!("a keyless signature of {what}");
                let k = members(k, &what, &["digest", "identity", "issuer", "size"], &[])?;
                Ok(KeylessRef {
                    identity: as_str(get(k, "identity"), &what)?.to_owned(),
                    issuer: as_str(get(k, "issuer"), &what)?.to_owned(),
                    digest: as_digest(get(k, "digest"), &what)?,
                    size: as_count(get(k, "size"), &what, 1, u64::MAX)?,
                })
            })
            .collect::<Result<Vec<_>, FormatError>>()?;
        Self::new(
            (
                as_digest(get(m, "manifest"), &format!("{what}'s manifest"))?,
                as_count(
                    get(m, "manifest-size"),
                    &format!("{what}'s manifest size"),
                    1,
                    u64::MAX,
                )?,
            ),
            fields.clone(),
            (
                as_digest(get(m, "chunk-index"), &format!("{what}'s chunk index"))?,
                as_count(
                    get(m, "chunk-index-size"),
                    &format!("{what}'s chunk index size"),
                    1,
                    u64::MAX,
                )?,
            ),
            signatures,
            keyless,
        )
    }
}

/// The two lowercase hex digits of a shard number.
#[must_use]
pub fn shard_name(number: u8) -> String {
    format!("{number:02x}")
}

impl Shard {
    /// An empty shard.
    #[must_use]
    pub fn new(number: u8) -> Self {
        Self {
            number,
            keys: BTreeMap::new(),
            supplements: BTreeMap::new(),
        }
    }

    /// The shard's uncompressed bytes: canonical JSON.
    #[must_use]
    pub fn to_json(&self) -> Vec<u8> {
        let listed = |map: &BTreeMap<String, Vec<Entry>>| {
            Value::Object(
                map.iter()
                    .map(|(k, entries)| {
                        (
                            k.clone(),
                            Value::Array(entries.iter().map(Entry::to_value).collect()),
                        )
                    })
                    .collect(),
            )
        };
        let mut members = BTreeMap::from([
            ("keys".to_owned(), listed(&self.keys)),
            ("ordin-repo-shard".to_owned(), Value::Int(FORMAT)),
            ("shard".to_owned(), text(&shard_name(self.number))),
        ]);
        // Left out when empty, as a default is.
        if !self.supplements.is_empty() {
            members.insert("supplements".to_owned(), listed(&self.supplements));
        }
        json::canonical(&Value::Object(members)).into_bytes()
    }

    /// Reads shard `number` from its uncompressed bytes.
    ///
    /// # Errors
    ///
    /// It is over [`MAX_SHARD`], isn't canonical JSON, isn't shard
    /// `number`, or breaks a rule of the format.
    pub fn from_json(bytes: &[u8], number: u8) -> Result<Self, FormatError> {
        let name = shard_name(number);
        let what = format!("shard {name}");
        check_size(&what, bytes.len() as u64, MAX_SHARD)?;
        let value = read_canonical(bytes, &what, bytes.len())?;
        let m = members(
            &value,
            &what,
            &["keys", "ordin-repo-shard", "shard"],
            &["supplements"],
        )?;
        as_format(get(m, "ordin-repo-shard"), &what, FORMAT)?;
        let found = as_str(get(m, "shard"), &what)?;
        if found != name {
            return Err(bad(format!("{what} says it is shard {found:?}")));
        }
        let keys = listed(get(m, "keys"), number, &format!("{what}'s keys"))?;
        let supplements = match m.get("supplements") {
            None => BTreeMap::new(),
            Some(value) => {
                let supplements = listed(value, number, &format!("{what}'s supplements"))?;
                if supplements.is_empty() {
                    return Err(bad(format!(
                        "{what}'s supplements are empty; leave them out"
                    )));
                }
                supplements
            }
        };
        Ok(Self {
            number,
            keys,
            supplements,
        })
    }

    /// The shard compressed, as `objects/` stores it, and its record for
    /// the index file.
    ///
    /// # Errors
    ///
    /// zstd failed, or the shard is over [`MAX_SHARD`] either way.
    pub fn compress(&self) -> Result<(Vec<u8>, ShardRef), FormatError> {
        let json = self.to_json();
        let what = format!("shard {}", shard_name(self.number));
        check_size(&what, json.len() as u64, MAX_SHARD)?;
        let zstd = |e: std::io::Error| bad(format!("compressing {what}: {e}"));
        let mut c = Compressor::new(LEVEL).map_err(zstd)?;
        for p in [
            CParameter::ContentSizeFlag(true),
            CParameter::ChecksumFlag(false),
            CParameter::DictIdFlag(false),
            CParameter::WindowLog(WINDOW_LOG_MAX),
        ] {
            c.set_parameter(p).map_err(zstd)?;
        }
        let bytes = c.compress(&json).map_err(zstd)?;
        let record = ShardRef {
            digest: Digest::blake3(&bytes),
            length: bytes.len() as u64,
            size: json.len() as u64,
        };
        check_size(&format!("{what}, compressed,"), record.length, MAX_SHARD)?;
        Ok((bytes, record))
    }

    /// Reads shard `number` from its compressed bytes, checked against
    /// `record` before they are decompressed.
    ///
    /// # Errors
    ///
    /// The bytes aren't the ones `record` names, aren't one zstd frame of
    /// exactly `record.size` bytes, or the shard breaks a rule.
    pub fn from_compressed(
        bytes: &[u8],
        record: &ShardRef,
        number: u8,
    ) -> Result<Self, FormatError> {
        let what = format!("shard {}", shard_name(number));
        let read = Digest::blake3(bytes);
        if bytes.len() as u64 != record.length || read != record.digest {
            return Err(bad(format!(
                "{what} is {} bytes with digest {read}, not the {} bytes with digest {} the index file records",
                bytes.len(),
                record.length,
                record.digest
            )));
        }
        let json = decompress(bytes, record.size).map_err(|e| bad(format!("{what}: {e}")))?;
        Self::from_json(&json, number)
    }
}

/// The keys and entries of `value`, one of shard `number`'s maps of keys,
/// called `what`.
fn listed(
    value: &Value,
    number: u8,
    what: &str,
) -> Result<BTreeMap<String, Vec<Entry>>, FormatError> {
    let Value::Object(listed) = value else {
        return Err(bad(format!("{what} aren't an object")));
    };
    let mut keys = BTreeMap::new();
    for (key, entries) in listed {
        if shard_of(key) != number {
            return Err(bad(format!(
                "{what} have the key {key:?}, which isn't the shard's"
            )));
        }
        let list = as_array(entries, &format!("what {what} list under {key:?}"))?;
        check_key(key, list.len(), listed.len())
            .map_err(|why| bad(format!("{what} have {why}")))?;
        let entries = list
            .iter()
            .map(|e| Entry::from_value(e, &format!("an entry under {key:?}")))
            .collect::<Result<Vec<_>, _>>()?;
        if !entries.is_sorted_by(|a, b| a.manifest < b.manifest) {
            return Err(bad(format!(
                "the entries {what} list under {key:?} aren't in order of manifest, each once"
            )));
        }
        keys.insert(key.clone(), entries);
    }
    Ok(keys)
}

/// Refuses `len` bytes of `what` if that is over `max`.
pub(crate) fn check_size(what: &str, len: u64, max: u64) -> Result<(), FormatError> {
    if len > max {
        return Err(bad(format!(
            "{what} is {len} bytes; it may be at most {max}"
        )));
    }
    Ok(())
}

/// `entries` as a list one helper hands another (ORD-430): canonical JSON,
/// `{"entries":[…],"ordin-repo-entries":1}`, each entry as a shard holds
/// it, in the order of their manifest digests.
///
/// # Errors
///
/// Two entries are of one package, there are more than [`MAX_PACKAGES`],
/// or the list is over [`MAX_ENTRIES_LIST`].
pub fn entries_to_json<'e>(
    entries: impl IntoIterator<Item = &'e Entry>,
) -> Result<Vec<u8>, FormatError> {
    let mut entries: Vec<&Entry> = entries.into_iter().collect();
    entries.sort_by_key(|e| e.manifest);
    if let Some(pair) = entries.windows(2).find(|p| p[0].manifest == p[1].manifest) {
        return Err(bad(format!(
            "package {} is in the list twice",
            pair[0].manifest
        )));
    }
    check_entries(entries.len())?;
    let value = object([
        (
            "entries",
            Value::Array(entries.iter().map(|e| e.to_value()).collect()),
        ),
        ("ordin-repo-entries", Value::Int(ENTRIES_FORMAT)),
    ]);
    let bytes = json::canonical(&value).into_bytes();
    check_size("the list of entries", bytes.len() as u64, MAX_ENTRIES_LIST)?;
    Ok(bytes)
}

/// Reads a list [`entries_to_json`] wrote. Nothing in it is trusted more
/// than an index shard: each entry is checked as one is.
///
/// # Errors
///
/// It is over [`MAX_ENTRIES_LIST`], isn't canonical JSON, isn't such a
/// list, or its entries aren't each a valid entry, in the order of their
/// manifest digests, one per package and at most [`MAX_PACKAGES`].
pub fn entries_from_json(bytes: &[u8]) -> Result<Vec<Entry>, FormatError> {
    let what = "the list of entries";
    check_size(what, bytes.len() as u64, MAX_ENTRIES_LIST)?;
    let value = read_canonical(bytes, what, bytes.len())?;
    let m = members(&value, what, &["entries", "ordin-repo-entries"], &[])?;
    as_format(get(m, "ordin-repo-entries"), what, ENTRIES_FORMAT)?;
    let listed = as_array(get(m, "entries"), &format!("{what}'s entries"))?;
    check_entries(listed.len())?;
    let mut entries: Vec<Entry> = Vec::with_capacity(listed.len());
    for (n, value) in listed.iter().enumerate() {
        let entry = Entry::from_value(value, &format!("entry {n} of {what}"))?;
        if let Some(last) = entries.last()
            && last.manifest >= entry.manifest
        {
            return Err(bad(format!(
                "entry {n} of {what}, package {}, isn't after package {}",
                entry.manifest, last.manifest
            )));
        }
        entries.push(entry);
    }
    Ok(entries)
}

/// Checks that a list of `count` entries isn't over [`MAX_PACKAGES`].
fn check_entries(count: usize) -> Result<(), FormatError> {
    if count as u64 > MAX_PACKAGES {
        return Err(bad(format!(
            "the list has {count} entries, and at most {MAX_PACKAGES} may be"
        )));
    }
    Ok(())
}

/// Whether `key` is a key the format allows: 1 to [`MAX_KEY`] bytes.
pub(crate) fn key_fits(key: &str) -> bool {
    !key.is_empty() && key.len() <= MAX_KEY
}

/// Checks `key`, with `entries` entries under it, in a shard of `keys`
/// keys, against the format's limits. Reading and publishing both check
/// with it. The error says what breaks a limit, to follow "has".
pub(crate) fn check_key(key: &str, entries: usize, keys: usize) -> Result<(), String> {
    if keys > MAX_KEYS {
        return Err(format!("{keys} keys; a shard may have at most {MAX_KEYS}"));
    }
    if !key_fits(key) {
        return Err(format!(
            "a key of {} bytes; a key is 1 to {MAX_KEY}",
            key.len()
        ));
    }
    if entries == 0 || entries > MAX_ENTRIES {
        return Err(format!(
            "{entries} entries under {key:?}; a key has 1 to {MAX_ENTRIES}"
        ));
    }
    Ok(())
}

/// The magic number every zstd frame starts with.
const ZSTD_MAGIC: [u8; 4] = [0x28, 0xb5, 0x2f, 0xfd];

/// Decompresses `frame`, which must be one zstd frame, as `FORMAT.md`
/// requires of chunks and shards: it records that it holds exactly `size`
/// bytes, has no checksum or dictionary ID, and needs a window of at most
/// 16 MiB.
///
/// # Errors
///
/// It isn't, or doesn't decompress.
pub fn decompress(frame: &[u8], size: u64) -> Result<Vec<u8>, String> {
    if frame.get(..4) != Some(ZSTD_MAGIC.as_slice())
        || zstd_safe::find_frame_compressed_size(frame).ok() != Some(frame.len())
    {
        return Err("isn't a single zstd frame".to_owned());
    }
    // The frame header descriptor: bit 2 is the checksum flag, and bits 0
    // and 1 the dictionary ID's size.
    if frame.get(4).is_none_or(|d| d & 0b111 != 0) {
        return Err("its zstd frame has a checksum or a dictionary ID".to_owned());
    }
    match zstd_safe::get_frame_content_size(frame) {
        Ok(Some(n)) if n == size => {}
        Ok(Some(n)) => {
            return Err(format!(
                "its zstd frame holds {n} bytes, not the {size} recorded"
            ));
        }
        _ => return Err("its zstd frame doesn't record its size".to_owned()),
    }
    let max = 1u64 << WINDOW_LOG_MAX;
    if zstd_window(frame).is_none_or(|w| w > max) {
        return Err(format!(
            "its zstd frame needs a window larger than {max} bytes"
        ));
    }
    let capacity = usize::try_from(size).map_err(|_| "is too large".to_owned())?;
    let mut d = Decompressor::new().map_err(|e| e.to_string())?;
    d.set_parameter(DParameter::WindowLogMax(WINDOW_LOG_MAX))
        .map_err(|e| e.to_string())?;
    let bytes = d
        .decompress(frame, capacity)
        .map_err(|e| format!("doesn't decompress: {e}"))?;
    if bytes.len() != capacity {
        return Err(format!(
            "decompresses to {} bytes, not the {size} recorded",
            bytes.len()
        ));
    }
    Ok(bytes)
}

/// Checks that `frame` is the chunk `digest` names, as one can who knows
/// nothing else of it (ORD-431): a fetch helper, which is asked for a
/// chunk by its digest alone, so that a mirror that serves anything else
/// is passed over. It must be at most [`MAX_FRAME`] bytes, one frame as
/// [`decompress`] requires, recording a size of at most [`MAX_CHUNK`], and
/// decompress to bytes whose BLAKE3 digest is `digest`, which fixes their
/// length too. Returns them.
///
/// # Errors
///
/// It isn't.
pub fn open_chunk(frame: &[u8], digest: &Digest) -> Result<Vec<u8>, String> {
    if frame.len() as u64 > MAX_FRAME {
        return Err(format!("is larger than {MAX_FRAME} bytes"));
    }
    let size = match zstd_safe::get_frame_content_size(frame) {
        Ok(Some(n)) if n <= MAX_CHUNK => n,
        Ok(Some(n)) => {
            return Err(format!(
                "its zstd frame holds {n} bytes, more than the {MAX_CHUNK} a chunk may"
            ));
        }
        _ => return Err("isn't a zstd frame that records its size".to_owned()),
    };
    let bytes = decompress(frame, size)?;
    if Digest::blake3(&bytes) == *digest {
        Ok(bytes)
    } else {
        Err("isn't the chunk its name says".to_owned())
    }
}

#[cfg(test)]
mod tests;
