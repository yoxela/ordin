// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! What the cache is set up with, and how it answers for a file.

use std::collections::HashMap;
use std::fs::File;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use bytes::Bytes;
use ordin_fetch::{Item, Options, Place, Remote, Url, Want};
use ordin_repo::Served;
use ordin_tuf::Fetch;
use tokio::sync::watch;

use crate::Error;
use crate::store::{self, Store};

/// The most repositories one cache serves.
pub const MAX_UPSTREAMS: usize = 64;
/// The longest name a repository is served under.
pub const MAX_NAME: usize = 64;
/// How long the timestamp is kept by default.
pub const DEFAULT_TIMESTAMP_FOR: Duration = Duration::from_secs(60);
/// The longest the timestamp may be kept: hosts see a new snapshot at most
/// this much later than they would without the cache.
pub const MAX_TIMESTAMP_FOR: Duration = Duration::from_secs(300);

/// A repository the cache serves: `https://CACHE/NAME/` holds what `url`
/// holds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Upstream {
    /// What it is served under: 1 to [`MAX_NAME`] lowercase ASCII letters,
    /// digits and `-`, starting with a letter or digit.
    pub name: String,
    /// The repository: an `https://` URL, read anonymously.
    pub url: Url,
}

/// How the cache is set up.
#[derive(Clone, Debug)]
pub struct Config {
    /// The directory it keeps files in, which it makes if it isn't there.
    /// It, and every directory above it, must belong to root or to the
    /// user the cache runs as, and be closed to others' writing.
    pub dir: PathBuf,
    /// The repositories it serves: 1 to [`MAX_UPSTREAMS`].
    pub upstreams: Vec<Upstream>,
    /// The most bytes it keeps, or `None` for no limit. The files used
    /// longest ago go first.
    pub max_size: Option<u64>,
    /// How long a repository's timestamp is kept before it is fetched
    /// again: at most [`MAX_TIMESTAMP_FOR`].
    pub timestamp_for: Duration,
    /// How the repositories are fetched from.
    pub fetch: Options,
}

impl Config {
    /// A cache in `dir` of `upstreams`, with no limit on its size, keeping
    /// the timestamp for [`DEFAULT_TIMESTAMP_FOR`].
    #[must_use]
    pub fn new(dir: PathBuf, upstreams: Vec<Upstream>) -> Self {
        Self {
            dir,
            upstreams,
            max_size: None,
            timestamp_for: DEFAULT_TIMESTAMP_FOR,
            fetch: Options::default(),
        }
    }
}

/// A file's bytes, in memory or in a kept file.
#[derive(Debug)]
pub enum Content {
    /// Bytes just fetched, or the timestamp.
    Bytes(Bytes),
    /// A kept file, opened, and its size.
    File(File, u64),
}

impl Content {
    /// How many bytes it holds.
    #[must_use]
    pub fn len(&self) -> u64 {
        match self {
            Self::Bytes(bytes) => bytes.len() as u64,
            Self::File(_, len) => *len,
        }
    }

    /// Whether it holds nothing.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// How the cache answers for a file.
#[derive(Debug)]
pub enum Answer {
    /// The file.
    Found {
        /// Its bytes.
        content: Content,
        /// Whether it is written once and never changed.
        lasting: bool,
    },
    /// The repository doesn't have it, or nothing by that name can be in
    /// one, or no repository is served under that name.
    Missing,
    /// The repository couldn't be asked, or what it gave isn't the file.
    Failed(String),
}

/// What one fetch came to, shared with every request that waited for it.
#[derive(Clone, Debug)]
enum Outcome {
    Found(Bytes),
    Missing,
    Failed(String),
}

/// A repository served.
#[derive(Debug)]
struct Up {
    /// What the cache serves it as.
    name: String,
    /// Its URL, ending in `/`.
    base: Url,
    /// Names its metadata's directory in the store.
    key: String,
    remote: Remote,
    /// Its timestamp, and when it was fetched.
    timestamp: Mutex<Option<(Instant, Bytes)>>,
}

impl Up {
    fn timestamp(&self) -> MutexGuard<'_, Option<(Instant, Bytes)>> {
        self.timestamp
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }
}

/// The cache.
#[derive(Debug)]
pub struct Cache {
    store: Arc<Store>,
    ups: HashMap<String, Arc<Up>>,
    timestamp_for: Duration,
    /// The fetches under way, by where each file is kept, so that many
    /// requests for one file ask its repository once.
    under_way: Mutex<HashMap<PathBuf, watch::Receiver<Option<Outcome>>>>,
}

/// Whether something fetched at `when` and kept for `keep` may still be
/// given at `now`.
fn fresh(when: Instant, now: Instant, keep: Duration) -> bool {
    now.saturating_duration_since(when) < keep
}

fn name_ok(name: &str) -> bool {
    (1..=MAX_NAME).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !name.starts_with('-')
}

impl Cache {
    /// Opens the cache that `config` describes.
    ///
    /// # Errors
    ///
    /// The configuration can't be used, or the directory can't.
    pub fn open(config: Config) -> Result<Self, Error> {
        if config.upstreams.is_empty() || config.upstreams.len() > MAX_UPSTREAMS {
            return Err(Error::Config(format!(
                "a cache serves 1 to {MAX_UPSTREAMS} repositories, not {}",
                config.upstreams.len()
            )));
        }
        if config.timestamp_for > MAX_TIMESTAMP_FOR {
            return Err(Error::Config(format!(
                "a timestamp is kept for at most {} seconds",
                MAX_TIMESTAMP_FOR.as_secs()
            )));
        }
        let mut ups = HashMap::new();
        for upstream in &config.upstreams {
            if !name_ok(&upstream.name) {
                return Err(Error::Config(format!(
                    "{:?} can't name a repository: it takes 1 to {MAX_NAME} lowercase letters, \
                     digits and -, starting with a letter or digit",
                    upstream.name
                )));
            }
            let remote = Remote::new(std::slice::from_ref(&upstream.url), config.fetch.clone())?;
            let base = remote
                .mirrors()
                .into_iter()
                .next()
                .ok_or_else(|| Error::Config(format!("{} has no URL", upstream.name)))?;
            let key: String = ordin_sign::sha256(base.as_str().as_bytes())
                .iter()
                .take(16)
                .map(|b| format!("{b:02x}"))
                .collect();
            let up = Up {
                name: upstream.name.clone(),
                base,
                key,
                remote,
                timestamp: Mutex::new(None),
            };
            if ups.insert(upstream.name.clone(), Arc::new(up)).is_some() {
                return Err(Error::Config(format!(
                    "two repositories are served as {:?}",
                    upstream.name
                )));
            }
        }
        Ok(Self {
            store: Arc::new(Store::open(&config.dir, config.max_size)?),
            ups,
            timestamp_for: config.timestamp_for,
            under_way: Mutex::new(HashMap::new()),
        })
    }

    /// The bytes kept, in all.
    #[must_use]
    pub fn kept_bytes(&self) -> u64 {
        self.store.total()
    }

    fn under_way(&self) -> MutexGuard<'_, HashMap<PathBuf, watch::Receiver<Option<Outcome>>>> {
        self.under_way
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// The kept file `at`, if it is kept.
    async fn kept(&self, at: &Path) -> Result<Option<(File, u64)>, String> {
        let (store, at) = (Arc::clone(&self.store), at.to_path_buf());
        tokio::task::spawn_blocking(move || store.open_file(&at))
            .await
            .map_err(|e| e.to_string())?
            .map_err(|e| e.to_string())
    }

    /// Answers for the file `path` of the repository served as `name`:
    /// from what is kept if it can, and otherwise from the repository.
    pub async fn get(self: &Arc<Self>, name: &str, path: &str) -> Answer {
        let (Some(up), Some(served)) = (self.ups.get(name), Served::parse(path)) else {
            return Answer::Missing;
        };
        let lasting = served.lasting();
        let at = store::place(&up.key, &served);
        let found = |content| Answer::Found { content, lasting };
        if lasting {
            match self.kept(&at).await {
                Ok(Some((file, len))) => return found(Content::File(file, len)),
                Ok(None) => {}
                Err(why) => return Answer::Failed(why),
            }
        } else if let Some((when, bytes)) = &*up.timestamp()
            && fresh(*when, Instant::now(), self.timestamp_for)
        {
            return found(Content::Bytes(bytes.clone()));
        }
        let mut waiting = {
            let mut under_way = self.under_way();
            if let Some(waiting) = under_way.get(&at) {
                waiting.clone()
            } else {
                let (done, waiting) = watch::channel(None);
                under_way.insert(at.clone(), waiting.clone());
                let (cache, up, at) = (Arc::clone(self), Arc::clone(up), at.clone());
                // The fetch goes on if the request that started it goes
                // away: others may be waiting for it.
                tokio::spawn(async move {
                    let outcome = cache.fetch(&up, &served, &at).await;
                    cache.under_way().remove(&at);
                    let _ = done.send(Some(outcome));
                });
                waiting
            }
        };
        // The fetch always says how it ended, unless it panicked.
        let outcome = waiting
            .wait_for(Option::is_some)
            .await
            .ok()
            .and_then(|outcome| outcome.clone());
        match outcome {
            Some(Outcome::Found(bytes)) => found(Content::Bytes(bytes)),
            Some(Outcome::Missing) => Answer::Missing,
            Some(Outcome::Failed(why)) => Answer::Failed(why),
            None => Answer::Failed("the fetch stopped".to_owned()),
        }
    }

    /// Fetches `served` from `up`, and keeps it.
    async fn fetch(&self, up: &Up, served: &Served, at: &Path) -> Outcome {
        let fetched = match served {
            Served::Object(digest) | Served::Chunk(digest) => {
                let item = if matches!(served, Served::Object(_)) {
                    Item::Blob(*digest)
                } else {
                    Item::Chunk(*digest)
                };
                let checked = served.clone();
                let want = Want {
                    path: served.path(),
                    // Only a registry reads it, and an upstream is never one.
                    place: Place {
                        tag: String::new(),
                        item,
                    },
                    max: served.max(),
                    check: Arc::new(move |bytes| checked.check(bytes)),
                };
                match up.remote.file(&want).await {
                    Ok(bytes) => Ok(Some(bytes)),
                    Err(ordin_fetch::Error::Failed { missing: true, .. }) => Ok(None),
                    Err(e) => Err(e.to_string()),
                }
            }
            _ => {
                let fetched = async {
                    let url = up.base.join(&served.path()).map_err(|e| e.to_string())?;
                    let bytes = up.remote.metadata(&up.base).fetch(&url).await?;
                    bytes.map(|b| served.check(&b).map(|()| b)).transpose()
                };
                fetched.await
            }
        };
        let path = served.path();
        let bytes = match fetched {
            Ok(Some(bytes)) => Bytes::from(bytes),
            Ok(None) => {
                tracing::info!(repository = up.name, path, "not in the repository");
                return Outcome::Missing;
            }
            Err(why) => {
                tracing::warn!(repository = up.name, path, error = why, "couldn't fetch");
                return Outcome::Failed(why);
            }
        };
        tracing::info!(repository = up.name, path, bytes = bytes.len(), "fetched");
        if served.lasting() {
            let (store, at, kept) = (Arc::clone(&self.store), at.to_path_buf(), bytes.clone());
            // A file that can't be kept is still given: the next request
            // fetches it again.
            let put = tokio::task::spawn_blocking(move || store.put(&at, &kept)).await;
            let put = put
                .map_err(|e| e.to_string())
                .and_then(|kept| kept.map_err(|e| e.to_string()));
            if let Err(why) = put {
                tracing::warn!(repository = up.name, path, error = why, "couldn't keep");
            }
        } else {
            *up.timestamp() = Some((Instant::now(), bytes.clone()));
        }
        Outcome::Found(bytes)
    }
}

#[cfg(test)]
mod tests;
