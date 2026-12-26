// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! A host's side of a repository's TUF metadata (ORD-310): the root it
//! pinned, the metadata it trusted last, and each refresh, which follows
//! the TUF client workflow from there.
//!
//! **No trust on first use.** A host trusts a repository from a root it
//! pinned before it ever fetched anything: the SHA-256 digest of one root
//! version's exact bytes. The first refresh finds that root in the
//! repository (or the caller gives it, as an image that ships it does),
//! and every later root must follow from it, each signed by the one
//! before.
//!
//! **What a host keeps.** The trusted state is a directory: the pin, and
//! the newest metadata of each role that verified, which the next refresh
//! starts from and checks every new version against, so a repository or a
//! mirror can't roll a host back. `tough` writes into a temporary copy;
//! only what verified is moved into the directory, each file replaced
//! atomically. A file that doesn't parse is refused, never skipped: a
//! host that silently lost its last timestamp would accept a rollback.
//!
//! **Freshness.** Metadata that has expired is refused, so nobody can
//! freeze a host on an old snapshot. [`Freshness::AllowStale`] is the
//! explicit override; what it let through is in [`Verified::stale`], for
//! the caller to report.

use std::fmt;
use std::fs::{self, DirBuilder, File};
use std::future::Future;
use std::io::{ErrorKind, Read, Write};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::str::FromStr;
use std::sync::Arc;
use std::task::{Context, Poll};

use aws_lc_rs::digest::{SHA256, digest};
use jiff::{SignedDuration, Timestamp};
use tough::schema::RoleType;
use tough::{
    Bytes, ExpirationEnforcement, IntoVec, Repository, RepositoryLoader, TargetName, Transport,
    TransportError, TransportErrorKind, TransportStream,
};
use url::Url;

use crate::meta::{Current, Error, INDEX_ROLE, IndexTarget, current, hex, listed_index, tuf};

/// How a root pin is written: `sha256:` and 64 lowercase hex digits.
const PIN_PREFIX: &str = "sha256:";

/// The file in the trusted state that holds the pin. It is written last
/// when the state is made, so the state is complete once it is there.
const PIN_FILE: &str = "pin";

/// The trusted root's file in the state, as TUF names it.
const ROOT_FILE: &str = "root.json";

/// The time `tough` read the clock at, in its datastore.
const TIME_FILE: &str = "latest_known_time.json";

/// The latest time the state was used at, kept so that a clock set back
/// can't make expired metadata look current. It isn't named `.json`: in
/// the trusted state, every `.json` file is a role's metadata.
const TIME_STATE: &str = "latest-known-time";

/// How a snapshot is named: the UTC time it was published, to the
/// second, in ISO 8601's basic format.
const SNAPSHOT_FORMAT: &str = "%Y%m%dT%H%M%SZ";

/// How far the clock may be behind the latest time the state was used
/// at: enough for a clock stepped back by NTP, or a virtual machine
/// resumed, and small next to the lifetime of a timestamp.
pub const MAX_CLOCK_SKEW: SignedDuration = SignedDuration::from_mins(5);

/// The most root versions searched for a pinned root.
pub const MAX_ROOTS: u64 = 1024;

/// The largest root file read, as `tough` limits it by default.
pub const MAX_ROOT: u64 = 1 << 20;

/// The largest file a [`Fetch`] may return, and the largest file of the
/// trusted state read.
pub const MAX_FETCH: u64 = 64 << 20;

/// A root a host trusts: the SHA-256 digest of one root version's exact
/// bytes.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct RootPin([u8; 32]);

impl RootPin {
    /// The pin of the root file `bytes`.
    #[must_use]
    pub fn of(bytes: &[u8]) -> Self {
        let mut sha256 = [0; 32];
        sha256.copy_from_slice(digest(&SHA256, bytes).as_ref());
        Self(sha256)
    }

    /// Whether `bytes` are the pinned root.
    #[must_use]
    pub fn matches(&self, bytes: &[u8]) -> bool {
        Self::of(bytes) == *self
    }
}

impl fmt::Display for RootPin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{PIN_PREFIX}{}", hex(&self.0))
    }
}

impl fmt::Debug for RootPin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "RootPin({self})")
    }
}

impl FromStr for RootPin {
    type Err = Error;

    /// Reads `sha256:` and exactly 64 lowercase hex digits, nothing else.
    fn from_str(text: &str) -> Result<Self, Error> {
        let bad = || {
            Error::Pin(format!(
                "{:?} isn't a root pin: it is {PIN_PREFIX} and 64 lowercase hex digits",
                text.chars().take(80).collect::<String>()
            ))
        };
        let digits = text.strip_prefix(PIN_PREFIX).ok_or_else(bad)?.as_bytes();
        if digits.len() != 64 {
            return Err(bad());
        }
        let nibble = |b: u8| match b {
            b'0'..=b'9' => Some(b - b'0'),
            b'a'..=b'f' => Some(b - b'a' + 10),
            _ => None,
        };
        let mut sha256 = [0; 32];
        let (pairs, _) = digits.as_chunks::<2>();
        for (byte, [high, low]) in sha256.iter_mut().zip(pairs) {
            let (Some(high), Some(low)) = (nibble(*high), nibble(*low)) else {
                return Err(bad());
            };
            *byte = (high << 4) + low;
        }
        Ok(Self(sha256))
    }
}

/// Whether metadata that has expired is refused, as it is unless a person
/// says otherwise.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Freshness {
    /// Refuse expired metadata: the default.
    #[default]
    Enforce,
    /// Accept expired metadata, every signature and version still checked,
    /// and report each role that had expired in [`Verified::stale`].
    AllowStale,
}

/// What a [`Fetch`] returns: the file's bytes, `None` if it isn't there,
/// or why it couldn't be fetched.
pub type Fetched<'a> = Pin<Box<dyn Future<Output = Result<Option<Vec<u8>>, String>> + Send + 'a>>;

/// Fetches a repository's files from somewhere other than a local
/// directory. Everything fetched is checked against signed metadata, so a
/// fetcher needs no trust.
pub trait Fetch: fmt::Debug + Send + Sync {
    /// Fetches the file at `url`: `Ok(None)` only if it isn't there, so
    /// that a host can tell the newest root from a failed fetch. It must
    /// refuse a file larger than [`MAX_FETCH`] without reading it all.
    fn fetch<'a>(&'a self, url: &'a Url) -> Fetched<'a>;
}

/// Where a host reads a repository from: its metadata and the files its
/// targets name.
#[derive(Clone, Debug)]
pub struct Source {
    metadata: Url,
    targets: Url,
    fetch: Option<Arc<dyn Fetch>>,
}

/// A directory's URL, ending in `/`.
fn dir_url(url: Url) -> Result<Url, Error> {
    if url.as_str().ends_with('/') {
        return Ok(url);
    }
    let text = format!("{url}/");
    Url::parse(&text).map_err(|e| Error::Io {
        path: text.clone(),
        why: e.to_string(),
    })
}

impl Source {
    /// A repository in local directories: `metadata/` and the directory
    /// its targets are in.
    ///
    /// # Errors
    ///
    /// A path isn't absolute.
    pub fn local(metadata: &Path, targets: &Path) -> Result<Self, Error> {
        Ok(Self {
            metadata: crate::meta::url(metadata)?,
            targets: crate::meta::url(targets)?,
            fetch: None,
        })
    }

    /// A repository at the URLs `metadata` and `targets`, fetched with
    /// `fetch`.
    ///
    /// # Errors
    ///
    /// A URL can't be made a directory's.
    pub fn remote(metadata: Url, targets: Url, fetch: Arc<dyn Fetch>) -> Result<Self, Error> {
        Ok(Self {
            metadata: dir_url(metadata)?,
            targets: dir_url(targets)?,
            fetch: Some(fetch),
        })
    }

    /// The metadata file `name`, if it is there, at most `max` bytes.
    async fn get(&self, name: &str, max: u64) -> Result<Option<Vec<u8>>, Error> {
        let url = self.metadata.join(name).map_err(|e| Error::Io {
            path: name.to_owned(),
            why: e.to_string(),
        })?;
        let bytes = match &self.fetch {
            Some(fetch) => fetch.fetch(&url).await.map_err(|why| Error::Io {
                path: url.to_string(),
                why,
            })?,
            None => {
                let path = url.to_file_path().map_err(|()| Error::Io {
                    path: url.to_string(),
                    why: "isn't a local file".to_owned(),
                })?;
                read_limited(&path, max)?
            }
        };
        match bytes {
            Some(b) if b.len() as u64 > max => Err(Error::Io {
                path: url.to_string(),
                why: format!("is over {max} bytes"),
            }),
            other => Ok(other),
        }
    }

    fn transport(&self) -> Option<Remote> {
        self.fetch.clone().map(Remote)
    }
}

/// Reads the regular file `path`, `None` if it isn't there, refusing one
/// over `max` bytes.
fn read_limited(path: &Path, max: u64) -> Result<Option<Vec<u8>>, Error> {
    let file = match File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(crate::meta::io(path, &e)),
    };
    let meta = file.metadata().map_err(|e| crate::meta::io(path, &e))?;
    if !meta.is_file() {
        return Err(Error::Io {
            path: path.display().to_string(),
            why: "isn't a regular file".to_owned(),
        });
    }
    let mut bytes = Vec::new();
    file.take(max.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|e| crate::meta::io(path, &e))?;
    if bytes.len() as u64 > max {
        return Err(Error::Io {
            path: path.display().to_string(),
            why: format!("is over {max} bytes"),
        });
    }
    Ok(Some(bytes))
}

/// A [`Fetch`] as `tough` takes a transport.
#[derive(Clone, Debug)]
struct Remote(Arc<dyn Fetch>);

/// A whole file as a stream of one item.
struct Whole(Option<Result<Bytes, TransportError>>);

impl futures_core::Stream for Whole {
    type Item = Result<Bytes, TransportError>;

    fn poll_next(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        Poll::Ready(self.0.take())
    }
}

#[tough::async_trait]
impl Transport for Remote {
    async fn fetch(&self, url: Url) -> Result<TransportStream, TransportError> {
        match self.0.fetch(&url).await {
            Ok(Some(bytes)) if bytes.len() as u64 > MAX_FETCH => Err(TransportError::new(
                TransportErrorKind::Other,
                format!("{url} is over {MAX_FETCH} bytes"),
            )),
            Ok(Some(bytes)) => Ok(Box::pin(Whole(Some(Ok(Bytes::from(bytes)))))),
            Ok(None) => Err(TransportError::new(TransportErrorKind::FileNotFound, url)),
            Err(why) => Err(TransportError::new(
                TransportErrorKind::Other,
                format!("{url}: {why}"),
            )),
        }
    }
}

/// A role whose metadata had expired when it was accepted, with
/// [`Freshness::AllowStale`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Stale {
    /// The role.
    pub role: String,
    /// When it expired.
    pub expired: Timestamp,
}

/// A target as the role trusted for it lists it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Listed {
    /// Its length in bytes.
    pub length: u64,
    /// Its SHA-256 digest.
    pub sha256: [u8; 32],
}

/// The versions of the top-level roles a refresh verified.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Versions {
    /// `root`.
    pub root: u64,
    /// `targets`.
    pub targets: u64,
    /// `snapshot`.
    pub snapshot: u64,
    /// `timestamp`.
    pub timestamp: u64,
}

/// A repository's metadata, verified by a refresh from a pinned root.
#[derive(Debug)]
pub struct Verified {
    repo: Repository,
    /// `tough`'s own datastore, which it reads while the repository is
    /// used.
    _datastore: tempfile::TempDir,
    stale: Vec<Stale>,
}

impl Verified {
    /// The versions of the top-level roles.
    #[must_use]
    pub fn versions(&self) -> Versions {
        Versions {
            root: self.repo.root().signed.version.get(),
            targets: self.repo.targets().signed.version.get(),
            snapshot: self.repo.snapshot().signed.version.get(),
            timestamp: self.repo.timestamp().signed.version.get(),
        }
    }

    /// When the timestamp expires: the latest a host must refresh by.
    #[must_use]
    pub fn timestamp_expires(&self) -> Timestamp {
        self.repo.timestamp().signed.expires
    }

    /// Each role whose metadata had expired, accepted only with
    /// [`Freshness::AllowStale`]; empty otherwise.
    #[must_use]
    pub fn stale(&self) -> &[Stale] {
        &self.stale
    }

    /// The length and SHA-256 digest of the target `name`, as the role
    /// trusted for it lists it, or `None` if none does.
    ///
    /// # Errors
    ///
    /// The name isn't a target name, or its SHA-256 digest isn't 32 bytes.
    pub fn listed(&self, name: &str) -> Result<Option<Listed>, Error> {
        let name = TargetName::new(name).map_err(|e| tuf(&e))?;
        let Ok(target) = self.repo.targets().signed.find_target(&name, false) else {
            return Ok(None);
        };
        let sha256 =
            target.hashes.sha256.as_ref().try_into().map_err(|_| {
                Error::Tuf(format!("{}'s SHA-256 digest isn't 32 bytes", name.raw()))
            })?;
        Ok(Some(Listed {
            length: target.length,
            sha256,
        }))
    }

    /// The target `name`'s file, checked against its length and digests,
    /// or `None` if no role trusted for it lists it.
    ///
    /// # Errors
    ///
    /// The name isn't a target name, the file couldn't be fetched, or it
    /// isn't the one listed.
    pub async fn target(&self, name: &str) -> Result<Option<Vec<u8>>, Error> {
        let Some(listed) = self.listed(name)? else {
            return Ok(None);
        };
        let target = TargetName::new(name).map_err(|e| tuf(&e))?;
        let Some(stream) = self.repo.read_target(&target).await.map_err(|e| tuf(&e))? else {
            return Ok(None);
        };
        let bytes = stream.into_vec().await.map_err(|e| tuf(&e))?;
        // `tough` takes a target's length as a limit; TUF requires it
        // exactly.
        if bytes.len() as u64 != listed.length {
            return Err(Error::Tuf(format!(
                "{name} is {} bytes, but its target records {}",
                bytes.len(),
                listed.length
            )));
        }
        Ok(Some(bytes))
    }

    /// The current snapshot's index file and the grants, as Ordin's format
    /// lays them out, each checked against its target.
    ///
    /// # Errors
    ///
    /// The metadata isn't in Ordin's format, or a file isn't the one
    /// listed.
    pub async fn current(&self) -> Result<Current, Error> {
        current(&self.repo).await
    }
}

/// The trusted state's directory.
struct State {
    dir: PathBuf,
}

/// Whether `name` is a file of the trusted state's metadata: `.json`,
/// one path segment, not hidden.
fn state_file(name: &str) -> bool {
    let allowed = |b: u8| b.is_ascii_alphanumeric() || b"-._%".contains(&b);
    name.len() <= 255
        && name.ends_with(".json")
        && !name.starts_with('.')
        && name.bytes().all(allowed)
}

/// The step `doing` on `path` failed with `e`.
fn failed(path: &Path, doing: &str, e: &std::io::Error) -> Error {
    Error::Io {
        path: path.display().to_string(),
        why: format!("{doing}: {e}"),
    }
}

fn state_error(path: &Path, why: impl Into<String>) -> Error {
    Error::State {
        path: path.display().to_string(),
        why: why.into(),
    }
}

impl State {
    /// Opens the directory `dir`, making it, owner-only, if it isn't
    /// there. A directory others may write to is refused: whoever can
    /// change the trusted state can roll the host back.
    fn open(dir: &Path) -> Result<Self, Error> {
        match DirBuilder::new().recursive(true).mode(0o700).create(dir) {
            Ok(()) => {}
            Err(e) => return Err(failed(dir, "making it", &e)),
        }
        let meta = fs::symlink_metadata(dir).map_err(|e| failed(dir, "reading what it is", &e))?;
        if !meta.is_dir() {
            return Err(state_error(dir, "isn't a directory"));
        }
        if meta.permissions().mode() & 0o022 != 0 {
            return Err(state_error(
                dir,
                "may be written by others than its owner; whoever can change the trusted state can roll the host back",
            ));
        }
        Ok(Self {
            dir: dir.to_owned(),
        })
    }

    /// The index file the newest `index` metadata the state holds lists,
    /// if it holds any.
    fn index(&self) -> Result<Option<IndexTarget>, Error> {
        let names = Self::files(&self.dir)?;
        let Some(name) = newest_index(&names) else {
            return Ok(None);
        };
        let path = self.dir.join(name);
        let bytes = self
            .read(name)?
            .ok_or_else(|| state_error(&path, "disappeared while it was read"))?;
        let role: tough::schema::Signed<tough::schema::Targets> = serde_json::from_slice(&bytes)
            .map_err(|e| state_error(&path, format!("isn't the index role's metadata: {e}")))?;
        listed_index(&role.signed)
            .map(Some)
            .map_err(|e| state_error(&path, e.to_string()))
    }

    /// The pin the state was made for, if it is complete.
    fn pin(&self) -> Result<Option<RootPin>, Error> {
        let path = self.dir.join(PIN_FILE);
        let Some(bytes) = read_limited(&path, 128)? else {
            return Ok(None);
        };
        let text = std::str::from_utf8(&bytes)
            .ok()
            .and_then(|t| t.strip_suffix('\n'))
            .ok_or_else(|| state_error(&path, "isn't a root pin and a newline"))?;
        text.parse::<RootPin>()
            .map(Some)
            .map_err(|e| state_error(&path, e.to_string()))
    }

    /// The names of the metadata files in the state, sorted.
    fn files(dir: &Path) -> Result<Vec<String>, Error> {
        let mut names = Vec::new();
        for entry in fs::read_dir(dir).map_err(|e| failed(dir, "listing it", &e))? {
            let entry = entry.map_err(|e| failed(dir, "listing it", &e))?;
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            if state_file(&name) {
                names.push(name);
            }
        }
        names.sort();
        Ok(names)
    }

    /// Reads the metadata file `name`, which must be a JSON object, or
    /// for the latest known time, a time.
    fn read(&self, name: &str) -> Result<Option<Vec<u8>>, Error> {
        let path = self.dir.join(name);
        let Some(bytes) = read_limited(&path, MAX_FETCH)? else {
            return Ok(None);
        };
        let usable = if name == TIME_STATE {
            serde_json::from_slice::<Timestamp>(&bytes).is_ok()
        } else {
            matches!(
                serde_json::from_slice::<serde_json::Value>(&bytes),
                Ok(serde_json::Value::Object(_))
            )
        };
        if !usable {
            return Err(state_error(
                &path,
                "isn't what its name says; the trusted state is damaged, and is refused rather than skipped, since metadata lost from it could let a rollback through",
            ));
        }
        Ok(Some(bytes))
    }

    /// The latest time the state was used at, if it has been.
    fn latest(&self) -> Result<Option<Timestamp>, Error> {
        self.read(TIME_STATE)?
            .map(|bytes| {
                serde_json::from_slice(&bytes)
                    .map_err(|e| state_error(&self.dir.join(TIME_STATE), e.to_string()))
            })
            .transpose()
    }

    /// Replaces the file `name` with `bytes`, atomically.
    fn write(&self, name: &str, bytes: &[u8]) -> Result<(), Error> {
        let mut file = tempfile::NamedTempFile::new_in(&self.dir)
            .map_err(|e| failed(&self.dir, "making a temporary file in it", &e))?;
        let path = self.dir.join(name);
        file.write_all(bytes)
            .and_then(|()| file.as_file().sync_all())
            .map_err(|e| failed(&path, "writing it", &e))?;
        file.persist(&path)
            .map_err(|e| failed(&path, "putting it in place", &e.error))?;
        Ok(())
    }

    /// Makes the directory's own entries durable.
    fn sync(&self) -> Result<(), Error> {
        File::open(&self.dir)
            .map_err(|e| failed(&self.dir, "opening it", &e))?
            .sync_all()
            .map_err(|e| failed(&self.dir, "syncing it", &e))
    }

    /// Starts the state from the root `root`, pinned as `pin`: the root
    /// first, then the pin, which completes it.
    fn start(&self, pin: &RootPin, root: &[u8]) -> Result<(), Error> {
        for name in Self::files(&self.dir)? {
            fs::remove_file(self.dir.join(&name))
                .map_err(|e| failed(&self.dir.join(&name), "removing it", &e))?;
        }
        self.write(ROOT_FILE, root)?;
        self.sync()?;
        self.write(PIN_FILE, format!("{pin}\n").as_bytes())?;
        self.sync()
    }

    /// Copies every metadata file of the state into `tough`'s datastore
    /// `to`. The latest known time isn't copied: [`refresh`] checks the
    /// clock against it itself, allowing [`MAX_CLOCK_SKEW`], where
    /// `tough` allows none.
    fn copy_to(&self, to: &Path) -> Result<(), Error> {
        for name in Self::files(&self.dir)? {
            if let Some(bytes) = self.read(&name)? {
                let path = to.join(&name);
                fs::write(&path, bytes).map_err(|e| crate::meta::io(&path, &e))?;
            }
        }
        Ok(())
    }

    /// Makes the state's metadata exactly what `from` holds: the root
    /// first, then each other file that changed, then removes what `from`
    /// no longer has, as `tough` removes the timestamp and snapshot when
    /// their keys change. The latest known time becomes the time `tough`
    /// read the clock at, if that is later: it never goes back.
    fn take_from(&self, from: &Path) -> Result<(), Error> {
        let new: Vec<String> = Self::files(from)?
            .into_iter()
            .filter(|n| n != TIME_FILE)
            .collect();
        let mut order: Vec<(&str, &str)> = new
            .iter()
            .filter(|n| *n == ROOT_FILE)
            .map(|n| (n.as_str(), n.as_str()))
            .collect();
        order.extend(
            new.iter()
                .filter(|n| *n != ROOT_FILE)
                .map(|n| (n.as_str(), n.as_str())),
        );
        for (name, as_named) in order {
            let path = from.join(name);
            let Some(bytes) = read_limited(&path, MAX_FETCH)? else {
                continue;
            };
            if read_limited(&self.dir.join(as_named), MAX_FETCH)?.as_deref() != Some(&bytes) {
                self.write(as_named, &bytes)?;
            }
        }
        for name in Self::files(&self.dir)? {
            if !new.contains(&name) {
                let path = self.dir.join(&name);
                fs::remove_file(&path).map_err(|e| crate::meta::io(&path, &e))?;
            }
        }
        let path = from.join(TIME_FILE);
        if let Some(bytes) = read_limited(&path, MAX_FETCH)? {
            let read: Timestamp = serde_json::from_slice(&bytes)
                .map_err(|e| Error::Tuf(format!("{}: {e}", path.display())))?;
            let latest = self.latest()?;
            let kept = latest.map_or(read, |latest| latest.max(read));
            // The later time: if it isn't the state's, it is `tough`'s.
            if latest != Some(kept) {
                self.write(TIME_STATE, &bytes)?;
            }
        }
        self.sync()
    }
}

/// The version of the `index` metadata file `name`, if it is one:
/// `<version>.index.json`, as consistent snapshots name it.
fn index_version(name: &str) -> Option<u64> {
    let version = name.strip_suffix(&format!(".{INDEX_ROLE}.json"))?;
    if version.is_empty() || !version.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    version.parse().ok()
}

/// The newest of the `index` metadata files among `names`, by version.
fn newest_index(names: &[String]) -> Option<&str> {
    names
        .iter()
        .filter_map(|n| index_version(n).map(|v| (v, n.as_str())))
        .max()
        .map(|(_, n)| n)
}

/// Removes every `index` metadata file in `tough`'s datastore `dir` but
/// the one `repo`'s snapshot lists, or without one, the newest: `tough`
/// adds a file for each version and removes none, and the state keeps
/// only the one it trusts.
fn keep_one_index(dir: &Path, repo: Option<&Repository>) -> Result<(), Error> {
    let names = State::files(dir)?;
    let listed = repo
        .and_then(|r| r.snapshot().signed.meta.get(&format!("{INDEX_ROLE}.json")))
        .map(|meta| format!("{}.{INDEX_ROLE}.json", meta.version));
    let keep = listed.as_deref().or_else(|| newest_index(&names));
    for name in &names {
        if index_version(name).is_some() && Some(name.as_str()) != keep {
            let path = dir.join(name);
            fs::remove_file(&path).map_err(|e| crate::meta::io(&path, &e))?;
        }
    }
    Ok(())
}

/// The time the snapshot `name` was published at.
fn snapshot_time(name: &str) -> Result<Timestamp, Error> {
    let refused = || {
        Error::Index(format!(
            "{name:?} isn't a snapshot name: the UTC time it was published, as 20261206T164012Z"
        ))
    };
    let time = jiff::civil::DateTime::strptime(SNAPSHOT_FORMAT, name)
        .and_then(|t| t.to_zoned(jiff::tz::TimeZone::UTC))
        .map_err(|_| refused())?
        .timestamp();
    // Only the one way of writing it: names are compared as times, and
    // the index file of a snapshot has one name.
    if time.strftime(SNAPSHOT_FORMAT).to_string() != name {
        return Err(refused());
    }
    Ok(time)
}

/// Checks the snapshot `repo`'s `index` role lists at `now` against
/// `trusted`, the one the state held. Snapshot names are the times they
/// were published, each later than the one before, so a host never goes
/// back to an earlier snapshot, nor to another index file under the name
/// it trusts, even if whoever does it holds the online keys and has
/// signed new metadata versions. A name later than `now` allows is
/// refused too: a forged one could otherwise hold every later snapshot
/// off.
fn check_snapshot(
    repo: &Repository,
    trusted: Option<&IndexTarget>,
    now: Timestamp,
) -> Result<(), Error> {
    let Ok(role) = repo.targets().signed.delegated_targets(INDEX_ROLE) else {
        return match trusted {
            Some(trusted) => Err(Error::Index(format!(
                "the repository no longer delegates an {INDEX_ROLE} role, but this host trusts snapshot {}",
                trusted.snapshot
            ))),
            None => Ok(()),
        };
    };
    check_names(&listed_index(&role.signed)?, trusted, now)
}

/// Checks the snapshot of the index file `offered` at `now` against
/// `trusted`, the one the state held, as [`check_snapshot`] says.
fn check_names(
    offered: &IndexTarget,
    trusted: Option<&IndexTarget>,
    now: Timestamp,
) -> Result<(), Error> {
    let time = snapshot_time(&offered.snapshot)?;
    if now
        .checked_add(MAX_CLOCK_SKEW)
        .is_ok_and(|latest| time > latest)
    {
        return Err(Error::Index(format!(
            "it lists snapshot {}, later than this host's clock, {now}; a snapshot is named by when it was published, so either the clock is behind or the name is forged",
            offered.snapshot
        )));
    }
    let Some(trusted) = trusted else {
        return Ok(());
    };
    let before = snapshot_time(&trusted.snapshot)?;
    if time < before {
        return Err(Error::Index(format!(
            "it lists snapshot {}, earlier than snapshot {}, which this host already trusts; a host never goes back to an earlier snapshot",
            offered.snapshot, trusted.snapshot
        )));
    }
    if time == before && offered != trusted {
        return Err(Error::Index(format!(
            "it lists an index file for snapshot {} other than the one this host already trusts",
            offered.snapshot
        )));
    }
    Ok(())
}

/// Finds the root `pin` names among the repository's root versions,
/// `1.root.json` upwards.
async fn find_root(source: &Source, pin: &RootPin) -> Result<Vec<u8>, Error> {
    for version in 1..=MAX_ROOTS {
        let Some(bytes) = source
            .get(&format!("{version}.root.json"), MAX_ROOT)
            .await?
        else {
            break;
        };
        if pin.matches(&bytes) {
            return Ok(bytes);
        }
    }
    Err(Error::Pin(format!(
        "no root version of the repository is the pinned root, {pin}"
    )))
}

/// Starts the trusted state in `dir` from the root file `root`, as a host
/// whose image ships its repository's root does, and returns its pin.
/// Nothing is fetched. Anything the directory held before is replaced.
///
/// # Errors
///
/// The directory is unusable, or a file couldn't be written.
pub fn trust_root(dir: &Path, root: &[u8]) -> Result<RootPin, Error> {
    let state = State::open(dir)?;
    let pin = RootPin::of(root);
    state.start(&pin, root)?;
    Ok(pin)
}

/// The pin the trusted state in `dir` was made for, if it was made.
///
/// # Errors
///
/// The directory or its pin file is unusable.
pub fn trusted_pin(dir: &Path) -> Result<Option<RootPin>, Error> {
    State::open(dir)?.pin()
}

/// The name TUF gives `role`.
fn role_name(role: RoleType) -> &'static str {
    match role {
        RoleType::Root => "root",
        RoleType::Snapshot => "snapshot",
        RoleType::Targets => "targets",
        RoleType::Timestamp => "timestamp",
        RoleType::DelegatedTargets => "delegated targets",
    }
}

/// `tough`'s error, with expired metadata told apart.
fn refused(e: &tough::error::Error) -> Error {
    match e {
        tough::error::Error::ExpiredMetadata { role, .. } => Error::Stale {
            role: role_name(*role).to_owned(),
        },
        other => tuf(other),
    }
}

/// Refuses a clock more than [`MAX_CLOCK_SKEW`] behind `latest`, the
/// latest time the state was used at.
fn check_clock(now: Timestamp, latest: Option<Timestamp>) -> Result<(), Error> {
    match latest {
        Some(latest)
            if latest
                .checked_sub(MAX_CLOCK_SKEW)
                .is_ok_and(|floor| now < floor) =>
        {
            Err(Error::Clock {
                now: now.to_string(),
                latest: latest.to_string(),
            })
        }
        _ => Ok(()),
    }
}

/// Refreshes the trusted state in `dir` from `source`, as the TUF client
/// workflow does, and returns the metadata verified.
///
/// The state must have been made for `pin`. If it hasn't been made yet,
/// the pinned root is found in the repository first. The refresh starts
/// from the newest root the state trusts, follows every newer root, and
/// checks the timestamp, snapshot and targets against what the state
/// trusted before. What verified is kept in the state even if a later step
/// fails, as TUF requires, so a host never goes back.
///
/// # Errors
///
/// The state is unusable, or was made for another pin; the pinned root
/// isn't in the repository; the chain doesn't verify; metadata rolls back
/// or, with [`Freshness::Enforce`], has expired; or a file couldn't be
/// read or written.
pub async fn refresh(
    source: &Source,
    dir: &Path,
    pin: &RootPin,
    freshness: Freshness,
) -> Result<Verified, Error> {
    let state = State::open(dir)?;
    match state.pin()? {
        Some(trusted) if trusted != *pin => {
            return Err(state_error(
                dir,
                format!(
                    "the trusted state was made for the root {trusted}, not {pin}; to trust the new root, remove the directory"
                ),
            ));
        }
        Some(_) => {}
        None => {
            let root = find_root(source, pin).await?;
            state.start(pin, &root)?;
        }
    }
    check_clock(Timestamp::now(), state.latest()?)?;
    let root = state
        .read(ROOT_FILE)?
        .ok_or_else(|| state_error(&dir.join(ROOT_FILE), "is missing"))?;
    let datastore =
        tempfile::TempDir::new().map_err(|e| crate::meta::io(&tempfile::env::temp_dir(), &e))?;
    state.copy_to(datastore.path())?;
    let enforce = match freshness {
        Freshness::Enforce => ExpirationEnforcement::Safe,
        Freshness::AllowStale => ExpirationEnforcement::Unsafe,
    };
    let mut loader = RepositoryLoader::new(&root, source.metadata.clone(), source.targets.clone())
        .datastore(datastore.path())
        .expiration_enforcement(enforce);
    if let Some(remote) = source.transport() {
        loader = loader.transport(remote);
    }
    let trusted = state.index()?;
    let loaded = loader.load().await;
    // A snapshot that goes back is refused, and nothing fetched is kept.
    if let Ok(repo) = &loaded {
        check_snapshot(repo, trusted.as_ref(), Timestamp::now())?;
    }
    keep_one_index(datastore.path(), loaded.as_ref().ok())?;
    // Whatever `tough` kept verified, even if a later step failed.
    state.take_from(datastore.path())?;
    let repo = loaded.map_err(|e| refused(&e))?;
    let stale = match freshness {
        Freshness::Enforce => Vec::new(),
        Freshness::AllowStale => stale_roles(&repo, Timestamp::now()),
    };
    Ok(Verified {
        repo,
        _datastore: datastore,
        stale,
    })
}

/// Each role of `repo` whose metadata has expired at `now`.
fn stale_roles(repo: &Repository, now: Timestamp) -> Vec<Stale> {
    let mut roles = vec![
        ("root".to_owned(), repo.root().signed.expires),
        ("timestamp".to_owned(), repo.timestamp().signed.expires),
        ("snapshot".to_owned(), repo.snapshot().signed.expires),
        ("targets".to_owned(), repo.targets().signed.expires),
    ];
    for role in repo.targets().signed.signed_delegated_targets() {
        roles.push((role.signed.name.clone(), role.signed.targets.expires));
    }
    roles
        .into_iter()
        .filter(|(_, expired)| *expired <= now)
        .map(|(role, expired)| Stale { role, expired })
        .collect()
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    #[test]
    fn a_clock_may_be_behind_the_latest_known_time_by_the_skew_only() {
        let latest: Timestamp = "2026-12-09T12:00:00Z".parse().unwrap();
        check_clock(latest, None).unwrap();
        check_clock(latest, Some(latest)).unwrap();
        let floor = latest - MAX_CLOCK_SKEW;
        check_clock(floor, Some(latest)).unwrap();
        let e = check_clock(floor - SignedDuration::from_nanos(1), Some(latest)).unwrap_err();
        assert!(
            matches!(&e, Error::Clock { now, latest: l } if now == "2026-12-09T11:54:59.999999999Z" && l == "2026-12-09T12:00:00Z"),
            "{e}"
        );
        // The refusal's message says five minutes.
        assert_eq!(MAX_CLOCK_SKEW, SignedDuration::from_mins(5));
        // A latest time too early to subtract from refuses no clock.
        check_clock(Timestamp::MIN, Some(Timestamp::MIN)).unwrap();
    }

    #[test]
    fn a_directory_that_cant_be_synced_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let state = State {
            dir: dir.path().to_path_buf(),
        };
        state.sync().unwrap();
        // Without read permission the directory can't be opened to sync
        // it, unless this runs as root.
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o300)).unwrap();
        if fs::read_dir(dir.path()).is_err() {
            assert!(matches!(state.sync().unwrap_err(), Error::Io { .. }));
        }
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    }

    const PIN: &str = "sha256:9f2c000000000000000000000000000000000000000000000000000000000abc";

    #[test]
    fn a_pin_is_sha256_and_64_lowercase_hex_digits() {
        let pin: RootPin = PIN.parse().unwrap();
        assert_eq!(pin.to_string(), PIN);
        assert_eq!(format!("{pin:?}"), format!("RootPin({PIN})"));
        for bad in [
            "",
            "sha256:",
            "9f2c000000000000000000000000000000000000000000000000000000000abc",
            "SHA256:9f2c000000000000000000000000000000000000000000000000000000000abc",
            "sha256:9F2C000000000000000000000000000000000000000000000000000000000ABC",
            "sha256:9f2c000000000000000000000000000000000000000000000000000000000ab",
            "sha256:9f2c000000000000000000000000000000000000000000000000000000000abcd",
            "sha256:9f2c00000000000000000000000000000000000000000000000000000000 abc",
            "sha256:9f2c00000000000000000000000000000000000000000000000000000000gabc",
            "sha256:9f2c000000000000000000000000000000000000000000000000000000000ab/",
            "sha256:9f2c000000000000000000000000000000000000000000000000000000000ab:",
            "sha256:9f2c000000000000000000000000000000000000000000000000000000000ab`",
            "sha256:9f2c000000000000000000000000000000000000000000000000000000000abé",
            " sha256:9f2c000000000000000000000000000000000000000000000000000000000abc",
        ] {
            let e = bad.parse::<RootPin>().unwrap_err();
            assert!(
                matches!(&e, Error::Pin(m) if m.contains("isn't a root pin")),
                "{bad}: {e}"
            );
        }
        // Every digit value is read where it stands.
        let all = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let pin: RootPin = all.parse().unwrap();
        assert_eq!(pin.0[..8], [0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef]);
        assert_eq!(pin.to_string(), all);
        // A long bad pin is quoted only in part.
        let long = "x".repeat(1000);
        let e = long.parse::<RootPin>().unwrap_err().to_string();
        assert!(e.len() < 200, "{e}");
    }

    #[test]
    fn a_pin_is_the_digest_of_the_roots_bytes() {
        let pin = RootPin::of(b"abc");
        assert_eq!(
            pin.to_string(),
            "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert!(pin.matches(b"abc"));
        assert!(!pin.matches(b"abd"));
    }

    #[test]
    fn index_metadata_is_named_by_its_version() {
        assert_eq!(index_version("1.index.json"), Some(1));
        assert_eq!(index_version("10.index.json"), Some(10));
        for bad in [
            "index.json",
            ".index.json",
            "+1.index.json",
            "a.index.json",
            "1a.index.json",
            "-1.index.json",
            "1.targets.json",
            "99999999999999999999.index.json",
        ] {
            assert_eq!(index_version(bad), None, "{bad}");
        }
        let names: Vec<String> = ["9.index.json", "10.index.json", "root.json", "x.index.json"]
            .map(str::to_owned)
            .to_vec();
        assert_eq!(newest_index(&names), Some("10.index.json"));
        assert_eq!(newest_index(&names[2..]), None);
    }

    #[test]
    fn snapshot_names_go_forward_and_stop_at_the_clock() {
        let target = |name: &str, bytes: &[u8]| IndexTarget::of(name, bytes);
        let trusted = target("20261206T164012Z", b"one");
        let time: Timestamp = "2026-12-06T16:40:12Z".parse().unwrap();
        // A name may be as late as the clock and the skew allowed.
        let edge = time.checked_sub(MAX_CLOCK_SKEW).unwrap();
        assert_eq!(check_names(&trusted, None, edge), Ok(()));
        let before = edge.checked_sub(SignedDuration::from_nanos(1)).unwrap();
        assert!(matches!(
            check_names(&trusted, None, before),
            Err(Error::Index(why)) if why.contains("later than this host's clock")
        ));
        // Against what the state holds: the same is accepted, a later one
        // too, and an earlier one or another file for the same name isn't.
        let now = Timestamp::now();
        assert_eq!(check_names(&trusted, Some(&trusted), now), Ok(()));
        let later = target("20261206T164013Z", b"two");
        assert_eq!(check_names(&later, Some(&trusted), now), Ok(()));
        assert!(matches!(
            check_names(&trusted, Some(&later), now),
            Err(Error::Index(why)) if why.contains("earlier than snapshot 20261206T164013Z")
        ));
        let other = target("20261206T164012Z", b"other");
        assert!(matches!(
            check_names(&other, Some(&trusted), now),
            Err(Error::Index(why)) if why.contains("other than the one")
        ));
        // A trusted name that isn't one is refused too.
        let odd = target("latest", b"one");
        assert!(check_names(&trusted, Some(&odd), now).is_err());
    }

    #[test]
    fn a_snapshot_name_is_read_back_exactly() {
        let time = snapshot_time("20261206T164012Z").unwrap();
        assert_eq!(time, "2026-12-06T16:40:12Z".parse::<Timestamp>().unwrap());
        // Each of these reads as a time, but isn't how that time is
        // written.
        for name in ["20261206T164060Z", "+0261206T164012Z", "20261206T16401Z"] {
            assert!(
                matches!(snapshot_time(name), Err(Error::Index(why)) if why.contains("isn't a snapshot name")),
                "{name}"
            );
        }
    }

    #[test]
    fn the_state_keeps_json_files_by_plain_names() {
        for good in ["root.json", "1.index.json", "a%2Fb.json", "x-y_z.json"] {
            assert!(state_file(good), "{good}");
        }
        let long = format!("{}.json", "a".repeat(250));
        assert!(state_file(&long));
        let longer = format!("{}.json", "a".repeat(251));
        for bad in [
            "pin",
            ".root.json",
            ".tmpAbc",
            "a/b.json",
            "a b.json",
            "root.json.tmp",
            "ä.json",
            longer.as_str(),
        ] {
            assert!(!state_file(bad), "{bad}");
        }
    }

    #[test]
    fn each_role_has_its_tuf_name() {
        assert_eq!(role_name(RoleType::Root), "root");
        assert_eq!(role_name(RoleType::Snapshot), "snapshot");
        assert_eq!(role_name(RoleType::Targets), "targets");
        assert_eq!(role_name(RoleType::Timestamp), "timestamp");
        assert_eq!(role_name(RoleType::DelegatedTargets), "delegated targets");
    }

    #[test]
    fn a_base_url_ends_in_a_slash() {
        let with = dir_url(Url::parse("https://repo.test/a/").unwrap()).unwrap();
        assert_eq!(with.as_str(), "https://repo.test/a/");
        let without = dir_url(Url::parse("https://repo.test/a").unwrap()).unwrap();
        assert_eq!(without.as_str(), "https://repo.test/a/");
    }

    #[test]
    fn freshness_is_enforced_by_default() {
        assert_eq!(Freshness::default(), Freshness::Enforce);
    }
}
