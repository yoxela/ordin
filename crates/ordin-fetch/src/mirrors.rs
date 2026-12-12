// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! Choosing among a repository's mirrors, and fetching many files at once.

use std::collections::VecDeque;
use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use ordin_tuf::{Fetch, Fetched, MAX_FETCH};
use reqwest::Client;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinSet;
use tokio::time::Instant;
use url::Url;

use crate::http::{Failure, Part, client, transfer};
use crate::{Error, MAX_PARALLEL, Options};

/// The most mirrors a repository may have.
pub const MAX_MIRRORS: usize = 64;

/// The most bytes held of files that are arriving or not yet handed over,
/// counted by their size limits. A file whose limit is larger is fetched
/// alone.
pub const MAX_HELD: u64 = 128 << 20;

/// What [`MAX_HELD`] is counted in.
const HELD_UNIT: u64 = 1 << 10;

/// The slowest a file may arrive, in bytes a second, once
/// [`Options::request`] has passed.
const SLOWEST: u64 = 32 << 10;

/// Tells the right bytes of a file from any others, or says what is wrong
/// with them.
pub type Check = Arc<dyn Fn(&[u8]) -> Result<(), String> + Send + Sync>;

/// A file to fetch.
#[derive(Clone)]
pub struct Want {
    /// Where it is in the repository: names of ASCII letters, digits, `.`,
    /// `_` and `-`, separated by `/`, none starting with a `.`.
    pub path: String,
    /// The most bytes it may hold.
    pub max: u64,
    /// What it must pass.
    pub check: Check,
}

impl fmt::Debug for Want {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Want")
            .field("path", &self.path)
            .field("max", &self.max)
            .finish_non_exhaustive()
    }
}

/// One mirror.
#[derive(Debug)]
struct Mirror {
    /// Its URL, ending in `/`.
    url: Url,
    /// Whether it failed lately in a way another file would too: it is
    /// tried after the others.
    failing: AtomicBool,
    /// Its place among the mirrors, fastest first.
    rank: AtomicUsize,
}

#[derive(Debug)]
struct Inner {
    client: Client,
    options: Options,
    mirrors: Vec<Mirror>,
    held: Arc<Semaphore>,
}

/// A repository served over HTTPS by one or more mirrors.
#[derive(Clone, Debug)]
pub struct Remote(Arc<Inner>);

/// The base URL `url`, ending in `/`, if a repository can be there.
fn base(url: &Url) -> Result<Url, Error> {
    // A password is never shown, so not even in the error that refuses it.
    let mut shown = url.clone();
    if !url.username().is_empty() || url.password().is_some() {
        let _ = shown.set_username("");
        let _ = shown.set_password(None);
    }
    let refused = |why: &str| Error::Url {
        url: shown.to_string(),
        why: why.to_owned(),
    };
    if url.scheme() != "https" {
        return Err(refused("isn't an https:// URL"));
    }
    if shown != *url {
        return Err(refused("a repository's URL can't hold a user or password"));
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err(refused("a repository's URL can't have a ? or # part"));
    }
    let mut url = url.clone();
    if !url.path().ends_with('/') {
        let path = format!("{}/", url.path());
        url.set_path(&path);
    }
    Ok(url)
}

/// Whether `path` is names below the repository, and can't leave it.
fn plain(path: &str) -> bool {
    path.split('/').all(|name| {
        !name.is_empty()
            && !name.starts_with('.')
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
    })
}

impl Remote {
    /// The repository served at each of `mirrors`, which are tried in this
    /// order until [`Remote::rank`] times them. Nothing is fetched yet.
    ///
    /// # Errors
    ///
    /// There is no mirror, or more than [`MAX_MIRRORS`]; a URL isn't an
    /// `https` one, is given twice, or has a user, password, `?` or `#`
    /// part; the options are out of range; or no HTTPS client could be
    /// made, for one because the system has no CA certificates.
    pub fn new(mirrors: &[Url], options: Options) -> Result<Self, Error> {
        if mirrors.is_empty() || mirrors.len() > MAX_MIRRORS {
            return Err(Error::Options(format!(
                "a repository has 1 to {MAX_MIRRORS} mirrors, not {}",
                mirrors.len()
            )));
        }
        if options.parallel == 0 || options.parallel > MAX_PARALLEL {
            return Err(Error::Options(format!(
                "1 to {MAX_PARALLEL} files are fetched at once, not {}",
                options.parallel
            )));
        }
        if options.attempts == 0 {
            return Err(Error::Options(
                "each mirror must be asked at least once".to_owned(),
            ));
        }
        let mut known: Vec<Mirror> = Vec::with_capacity(mirrors.len());
        for (rank, url) in mirrors.iter().enumerate() {
            let url = base(url)?;
            if known.iter().any(|m| m.url == url) {
                return Err(Error::Url {
                    url: url.to_string(),
                    why: "is given twice".to_owned(),
                });
            }
            known.push(Mirror {
                url,
                failing: AtomicBool::new(false),
                rank: AtomicUsize::new(rank),
            });
        }
        let units = usize::try_from(MAX_HELD / HELD_UNIT).unwrap_or(Semaphore::MAX_PERMITS);
        Ok(Self(Arc::new(Inner {
            client: client(&options)?,
            options,
            mirrors: known,
            held: Arc::new(Semaphore::new(units)),
        })))
    }

    /// The mirrors in the order they are tried now: those that haven't
    /// failed lately first, and the fastest first among each.
    fn order(&self) -> Vec<&Mirror> {
        let mut order: Vec<&Mirror> = self.0.mirrors.iter().collect();
        order.sort_by_key(|m| {
            (
                m.failing.load(Ordering::Relaxed),
                m.rank.load(Ordering::Relaxed),
            )
        });
        order
    }

    /// The mirrors' URLs, each ending in `/`, in the order they are tried.
    #[must_use]
    pub fn mirrors(&self) -> Vec<Url> {
        self.order().iter().map(|m| m.url.clone()).collect()
    }

    /// Times each mirror by how long it takes to answer for its
    /// `metadata/timestamp.json`, all at once, and tries the fastest first
    /// from now on. One that doesn't give it in [`Options::probe`] comes
    /// last. With one mirror, nothing is fetched.
    pub async fn rank(&self) {
        if self.0.mirrors.len() < 2 {
            return;
        }
        let mut probes = JoinSet::new();
        for n in 0..self.0.mirrors.len() {
            let inner = Arc::clone(&self.0);
            probes.spawn(async move { (n, inner.probe(n).await) });
        }
        let mut times: Vec<(Duration, usize)> = (0..self.0.mirrors.len())
            .map(|n| (Duration::MAX, n))
            .collect();
        while let Some(done) = probes.join_next().await {
            if let Ok((n, Some(time))) = done
                && let Some(entry) = times.get_mut(n)
            {
                entry.0 = time;
            }
        }
        times.sort_unstable();
        for (rank, (_, n)) in times.into_iter().enumerate() {
            if let Some(mirror) = self.0.mirrors.get(n) {
                mirror.rank.store(rank, Ordering::Relaxed);
            }
        }
    }

    /// A fetcher of TUF metadata, and of the files its targets name, from
    /// the mirror `mirror` alone, one of [`Remote::mirrors`]: a refresh
    /// must see one mirror's state, not a mix. It has
    /// [`Options::metadata`] from now for everything.
    #[must_use]
    pub fn metadata(&self, mirror: &Url) -> Metadata {
        Metadata {
            inner: Arc::clone(&self.0),
            base: mirror.clone(),
            until: Instant::now() + self.0.options.metadata,
        }
    }

    /// Tries `mirror` after the others from now on: what it serves was
    /// refused.
    pub fn distrust(&self, mirror: &Url) {
        for known in self.0.mirrors.iter().filter(|m| m.url == *mirror) {
            known.failing.store(true, Ordering::Relaxed);
        }
    }

    /// Fetches the file `want` from the first mirror that gives one that
    /// passes its check.
    ///
    /// # Errors
    ///
    /// Its path isn't one in a repository, or no mirror gave it.
    pub async fn file(&self, want: &Want) -> Result<Vec<u8>, Error> {
        self.held_file(want).await.map(|(bytes, _)| bytes)
    }

    /// As [`Remote::file`], with the file's share of [`MAX_HELD`], which
    /// it has until the share is dropped.
    async fn held_file(&self, want: &Want) -> Result<(Vec<u8>, OwnedSemaphorePermit), Error> {
        if !plain(&want.path) {
            return Err(Error::Url {
                url: want.path.clone(),
                why: "isn't a path in a repository".to_owned(),
            });
        }
        let units = want.max.min(MAX_HELD).div_ceil(HELD_UNIT);
        let share = Arc::clone(&self.0.held)
            .acquire_many_owned(u32::try_from(units).unwrap_or(u32::MAX))
            .await
            // It is never closed.
            .map_err(|e| Error::Options(e.to_string()))?;
        let mut tried = Vec::new();
        let mut part = Part::default();
        for mirror in self.order() {
            match self.0.fetch_from(mirror, want, &mut part).await {
                Ok(()) => {
                    mirror.failing.store(false, Ordering::Relaxed);
                    return Ok((part.bytes, share));
                }
                Err(failure) => {
                    // A mirror that is only behind has its other files.
                    if !matches!(failure, Failure::Missing(_)) {
                        mirror.failing.store(true, Ordering::Relaxed);
                    }
                    tried.push((mirror.url.to_string(), failure.why()));
                }
            }
        }
        Err(Error::Failed {
            path: want.path.clone(),
            tried,
        })
    }

    /// Fetches `wants`, up to [`Options::parallel`] at once, and hands each
    /// to `each` with its number as it arrives, in any order. The first
    /// error stops every download.
    ///
    /// # Errors
    ///
    /// As [`Remote::file`], or as `each` says.
    pub async fn files<E: From<Error>>(
        &self,
        wants: Vec<Want>,
        mut each: impl FnMut(usize, Vec<u8>) -> Result<(), E>,
    ) -> Result<(), E> {
        let mut waiting: VecDeque<(usize, Want)> = wants.into_iter().enumerate().collect();
        let mut running = JoinSet::new();
        loop {
            while running.len() < self.0.options.parallel
                && let Some((n, want)) = waiting.pop_front()
            {
                let remote = self.clone();
                running.spawn(async move { (n, remote.held_file(&want).await) });
            }
            match running.join_next().await {
                None => return Ok(()),
                Some(Ok((n, file))) => {
                    let (bytes, share) = file?;
                    each(n, bytes)?;
                    drop(share);
                }
                // Nothing cancels a download, so it can only have
                // panicked, in a check.
                Some(Err(e)) => return Err(Error::Client(e.to_string()).into()),
            }
        }
    }
}

impl Inner {
    /// How long a request for a file of at most `max` bytes may take.
    fn time(&self, max: u64) -> Duration {
        self.options
            .request
            .saturating_add(Duration::from_secs(max / SLOWEST))
    }

    /// How long mirror `n` takes to give its timestamp, if it does.
    async fn probe(&self, n: usize) -> Option<Duration> {
        let url = self
            .mirrors
            .get(n)?
            .url
            .join("metadata/timestamp.json")
            .ok()?;
        let start = Instant::now();
        let mut part = Part::default();
        transfer(
            &self.client,
            &url,
            &mut part,
            ordin_tuf::MAX_ROOT,
            self.options.probe,
        )
        .await
        .ok()?;
        Some(start.elapsed())
    }

    /// Fetches what `part` lacks of the file `want` from `mirror`, until it
    /// passes its check or [`Options::attempts`] requests have failed.
    async fn fetch_from(
        &self,
        mirror: &Mirror,
        want: &Want,
        part: &mut Part,
    ) -> Result<(), Failure> {
        let url = mirror
            .url
            .join(&want.path)
            .map_err(|e| Failure::Refused(e.to_string()))?;
        let mut pause = self.options.pause;
        let mut left = self.options.attempts;
        // Whether all of `part` came from this mirror.
        let mut own = part.bytes.is_empty();
        loop {
            left = left.saturating_sub(1);
            let failure =
                match transfer(&self.client, &url, part, want.max, self.time(want.max)).await {
                    Ok(()) => match (want.check)(&part.bytes) {
                        Ok(()) => return Ok(()),
                        Err(why) => {
                            let joined = std::mem::take(part).joined;
                            if !joined || own {
                                return Err(Failure::Refused(why));
                            }
                            // It may be another mirror's part that is wrong:
                            // ask this one for all of it, once, however many
                            // requests are left.
                            own = true;
                            left = left.max(1);
                            continue;
                        }
                    },
                    Err(Failure::Broken(why)) => Failure::Broken(why),
                    Err(other) => return Err(other),
                };
            if left == 0 {
                return Err(failure);
            }
            tokio::time::sleep(pause).await;
            pause = pause.saturating_mul(2);
        }
    }
}

/// Fetches TUF metadata from one mirror: see [`Remote::metadata`].
#[derive(Clone, Debug)]
pub struct Metadata {
    inner: Arc<Inner>,
    base: Url,
    until: Instant,
}

impl Metadata {
    /// The file at `url`, or `None` if the mirror doesn't have it.
    async fn get(&self, url: &Url) -> Result<Option<Vec<u8>>, String> {
        if !url.as_str().starts_with(self.base.as_str()) {
            return Err(format!("isn't in the repository at {}", self.base));
        }
        let mut pause = self.inner.options.pause;
        let mut left = self.inner.options.attempts;
        loop {
            left = left.saturating_sub(1);
            let time = self.until.saturating_duration_since(Instant::now());
            if time.is_zero() {
                return Err("the mirror took too long over its metadata".to_owned());
            }
            // Always whole: a timestamp may be replaced between requests.
            let mut part = Part::default();
            let time = time.min(self.inner.time(MAX_FETCH));
            match transfer(&self.inner.client, url, &mut part, MAX_FETCH, time).await {
                Ok(()) => return Ok(Some(part.bytes)),
                Err(Failure::Missing(_)) => return Ok(None),
                Err(Failure::Broken(_)) if left > 0 => {}
                Err(failure) => return Err(failure.why()),
            }
            tokio::time::sleep(pause).await;
            pause = pause.saturating_mul(2);
        }
    }
}

impl Fetch for Metadata {
    fn fetch<'a>(&'a self, url: &'a Url) -> Fetched<'a> {
        Box::pin(self.get(url))
    }
}
