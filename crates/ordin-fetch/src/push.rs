// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! Writing a repository to an OCI registry (ORD-321): blobs, and then the
//! images that name them. What goes into them, and in what order, is
//! `ordin-repo`'s to say.

use std::fmt;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use http_body::{Body, Frame, SizeHint};
use ordin_archive::{BlobId, Image, media};
use reqwest::header::{CONTENT_LENGTH, CONTENT_TYPE};
use reqwest::{Client, Method, StatusCode};
use tokio::task::JoinSet;
use url::Url;

use crate::http::{Failure, client, sender};
use crate::login::Credentials;
use crate::registry::{Access, Registry, SCHEME, blob, failure, location};
use crate::{Error, Options, mirrors};

/// A blob's bytes, a piece at a time.
pub type Pieces = Box<dyn Iterator<Item = io::Result<Vec<u8>>> + Send + Sync>;

/// What a blob to upload holds.
#[derive(Clone)]
pub enum Content {
    /// These bytes.
    Bytes(Vec<u8>),
    /// What this gives each time it is called: an upload that fails is
    /// started again.
    Pieces(Arc<dyn Fn() -> Pieces + Send + Sync>),
}

impl fmt::Debug for Content {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Bytes(bytes) => write!(f, "Content::Bytes({} bytes)", bytes.len()),
            Self::Pieces(_) => f.write_str("Content::Pieces(..)"),
        }
    }
}

/// Pieces as a request's body, of a length that is known.
struct Streamed {
    pieces: Pieces,
    left: u64,
}

impl Body for Streamed {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, io::Error>>> {
        Poll::Ready(match self.pieces.next() {
            None if self.left > 0 => Some(Err(io::Error::other("a file became shorter"))),
            None => None,
            Some(Err(e)) => Some(Err(e)),
            Some(Ok(piece)) => match self.left.checked_sub(piece.len() as u64) {
                Some(left) => {
                    self.left = left;
                    Some(Ok(Frame::data(Bytes::from(piece))))
                }
                None => Some(Err(io::Error::other("a file became longer"))),
            },
        })
    }

    fn is_end_stream(&self) -> bool {
        self.left == 0
    }

    fn size_hint(&self) -> SizeHint {
        SizeHint::with_exact(self.left)
    }
}

/// A repository in an OCI registry, to be written.
#[derive(Clone, Debug)]
pub struct Target(Arc<Inner>);

#[derive(Debug)]
struct Inner {
    url: Url,
    registry: Registry,
    /// What asks.
    client: Client,
    /// What uploads.
    sender: Client,
    options: Options,
}

impl Target {
    /// The repository at `url`, `oci://HOST/NAME`, written as the holder
    /// of `credentials`. Nothing is asked yet.
    ///
    /// # Errors
    ///
    /// The URL isn't a registry's, the user name has a `:`, or no HTTPS
    /// client could be made.
    pub fn new(
        url: &Url,
        credentials: Option<Credentials>,
        options: Options,
    ) -> Result<Self, Error> {
        let url = mirrors::base(url)?;
        let refused = |why: String| Error::Url {
            url: url.to_string(),
            why,
        };
        if url.scheme() != SCHEME {
            return Err(refused("isn't an oci:// URL".to_owned()));
        }
        let registry =
            Registry::new(&url, Access::Push, credentials, options.request).map_err(refused)?;
        Ok(Self(Arc::new(Inner {
            client: client(&options)?,
            sender: sender(&options)?,
            registry,
            options,
            url,
        })))
    }

    /// Its URL, ending in `/`.
    #[must_use]
    pub fn url(&self) -> &Url {
        &self.0.url
    }

    /// The image manifest tagged `tag`, if there is one.
    ///
    /// # Errors
    ///
    /// The registry couldn't be asked, or refuses to say.
    pub async fn manifest(&self, tag: &str) -> Result<Option<Vec<u8>>, Error> {
        self.0.manifest(tag).await
    }

    /// Hands each of `tags`' image manifests, or `None` where there is no
    /// such tag, to `each` with its number as it arrives, in any order.
    /// The first error ends it.
    ///
    /// # Errors
    ///
    /// As [`Target::manifest`], or as `each` says.
    pub async fn manifests<E: From<Error>>(
        &self,
        tags: Vec<String>,
        mut each: impl FnMut(usize, Option<Vec<u8>>) -> Result<(), E>,
    ) -> Result<(), E> {
        let jobs = tags.into_iter().map(|tag| {
            let target = Arc::clone(&self.0);
            async move { target.manifest(&tag).await }
        });
        parallel(self.0.options.parallel, jobs, &mut each).await
    }

    /// The file of the repository tagged `tag`, if there is one, of at
    /// most `max` bytes.
    ///
    /// # Errors
    ///
    /// The registry couldn't be asked or refuses to say, or what it has
    /// there isn't a file of a repository.
    pub async fn file(&self, tag: &str, max: u64) -> Result<Option<Vec<u8>>, Error> {
        self.0.file(tag, max).await
    }

    /// Uploads each of `blobs` the registry doesn't have, several at once,
    /// and returns those it uploaded. The registry checks each against its
    /// SHA-256 digest.
    ///
    /// # Errors
    ///
    /// The registry refused one, or it couldn't be sent.
    pub async fn blobs(&self, blobs: Vec<(BlobId, Content)>) -> Result<Vec<BlobId>, Error> {
        let ids: Vec<BlobId> = blobs.iter().map(|(id, _)| *id).collect();
        let jobs = blobs.into_iter().map(|(id, content)| {
            let target = Arc::clone(&self.0);
            async move { target.blob(&id, &content).await }
        });
        let mut uploaded = Vec::new();
        parallel(self.0.options.parallel, jobs, &mut |n, new| {
            uploaded.extend(ids.get(n).filter(|_| new));
            Ok::<(), Error>(())
        })
        .await?;
        Ok(uploaded)
    }

    /// Tags `image` as `tag`, in place of any image that is. The registry
    /// must have its blobs.
    ///
    /// # Errors
    ///
    /// The registry refused it, or it couldn't be sent.
    pub async fn tag(&self, tag: &str, image: &Image) -> Result<(), Error> {
        self.0.tag(tag, image).await
    }
}

/// Runs `jobs`, up to `limit` at once, and hands what each gives to `each`
/// with its number as it ends. The first error stops every job.
async fn parallel<T: Send + 'static, E: From<Error>>(
    limit: usize,
    jobs: impl Iterator<Item = impl Future<Output = Result<T, Error>> + Send + 'static>,
    each: &mut impl FnMut(usize, T) -> Result<(), E>,
) -> Result<(), E> {
    let mut jobs = jobs.enumerate();
    let mut running = JoinSet::new();
    loop {
        while running.len() < limit
            && let Some((n, job)) = jobs.next()
        {
            running.spawn(async move { (n, job.await) });
        }
        match running.join_next().await {
            None => return Ok(()),
            Some(Ok((n, done))) => each(n, done?)?,
            // Nothing cancels a job, so it can only have panicked.
            Some(Err(e)) => return Err(Error::Client(e.to_string()).into()),
        }
    }
}

impl Inner {
    /// How often something is tried.
    fn tries(&self) -> Tries {
        Tries {
            left: self.options.attempts,
            pause: self.options.pause,
        }
    }

    /// `failure`, of what was done to `what`, as an error.
    fn failed(&self, what: &str, failure: Failure) -> Error {
        Error::Failed {
            path: what.to_owned(),
            missing: matches!(failure, Failure::Missing(_) | Failure::Forbidden(_)),
            tried: vec![(self.url.to_string(), failure.why())],
        }
    }

    /// The image manifest tagged `tag`, if there is one.
    async fn manifest(&self, tag: &str) -> Result<Option<Vec<u8>>, Error> {
        let mut tries = self.tries();
        loop {
            let time = self.options.request;
            match self.registry.manifest(&self.client, tag, time).await {
                Ok(bytes) => return Ok(Some(bytes)),
                Err(Failure::Missing(_)) => return Ok(None),
                Err(e) => tries.again(e).await.map_err(|e| self.failed(tag, e))?,
            }
        }
    }

    /// The file tagged `tag`, if there is one.
    async fn file(&self, tag: &str, max: u64) -> Result<Option<Vec<u8>>, Error> {
        let mut tries = self.tries();
        loop {
            let time = self.options.time(max);
            match self.registry.named(&self.client, tag, max, time).await {
                Ok(bytes) => return Ok(Some(bytes)),
                Err(Failure::Missing(_)) => return Ok(None),
                Err(e) => tries.again(e).await.map_err(|e| self.failed(tag, e))?,
            }
        }
    }

    /// Uploads the blob `id`, unless the registry has it, and says whether
    /// it was uploaded.
    async fn blob(&self, id: &BlobId, content: &Content) -> Result<bool, Error> {
        let mut tries = self.tries();
        loop {
            let done = match self.has(id).await {
                Ok(true) => return Ok(false),
                Ok(false) => self.upload(id, content).await,
                Err(e) => Err(e),
            };
            match done {
                Ok(()) => return Ok(true),
                Err(e) => tries
                    .again(e)
                    .await
                    .map_err(|e| self.failed(&blob(id), e))?,
            }
        }
    }

    /// Tags `image` as `tag`.
    async fn tag(&self, tag: &str, image: &Image) -> Result<(), Error> {
        let bytes = image.to_bytes();
        let mut tries = self.tries();
        loop {
            match self.put(tag, &bytes).await {
                Ok(()) => return Ok(()),
                Err(e) => tries.again(e).await.map_err(|e| self.failed(tag, e))?,
            }
        }
    }

    /// Sends the image manifest `bytes` as `tag`.
    async fn put(&self, tag: &str, bytes: &[u8]) -> Result<(), Failure> {
        let time = self.options.time(bytes.len() as u64);
        let url = self.registry.tag_url(tag)?;
        let response = self
            .registry
            .send(&self.sender, Method::PUT, &url, &|r| {
                r.timeout(time)
                    .header(CONTENT_TYPE, media::OCI_MANIFEST)
                    .body(bytes.to_vec())
            })
            .await?;
        created(response.status())
    }

    /// Whether the registry has the blob `id`.
    async fn has(&self, id: &BlobId) -> Result<bool, Failure> {
        let url = self.registry.url(&blob(id))?;
        let time = self.options.request;
        let response = self
            .registry
            .send(&self.client, Method::HEAD, &url, &|r| r.timeout(time))
            .await?;
        match response.status() {
            StatusCode::NOT_FOUND => Ok(false),
            // It is where the redirect leads.
            status if status.is_success() || status.is_redirection() => Ok(true),
            status => Err(failure(status)),
        }
    }

    /// Uploads the blob `id` in one piece: the registry says where to.
    async fn upload(&self, id: &BlobId, content: &Content) -> Result<(), Failure> {
        let request = self.options.request;
        let url = self.registry.url("blobs/uploads/")?;
        let response = self
            .registry
            .send(&self.client, Method::POST, &url, &|r| {
                r.timeout(request).header(CONTENT_LENGTH, 0)
            })
            .await?;
        if response.status() != StatusCode::ACCEPTED {
            return Err(failure(response.status()));
        }
        let mut to = location(&response)
            .filter(|to| to.scheme() == "https")
            .ok_or_else(|| {
                Failure::Refused("it doesn't say where to upload, at an https:// URL".to_owned())
            })?;
        to.query_pairs_mut()
            .append_pair("digest", &id.sha256.to_string());
        let time = self.options.time(id.size);
        let response = self
            .registry
            .send(&self.sender, Method::PUT, &to, &|r| {
                let body = match content {
                    Content::Bytes(bytes) => reqwest::Body::from(bytes.clone()),
                    Content::Pieces(pieces) => reqwest::Body::wrap(Streamed {
                        pieces: pieces(),
                        left: id.size,
                    }),
                };
                r.timeout(time)
                    .header(CONTENT_TYPE, "application/octet-stream")
                    .body(body)
            })
            .await?;
        created(response.status())
    }
}

/// How often something is still tried, and how long to wait before.
struct Tries {
    left: u32,
    pause: Duration,
}

impl Tries {
    /// Waits until it is time to try again after `failure`, or gives it
    /// back if trying again is no use or was done often enough.
    async fn again(&mut self, failure: Failure) -> Result<(), Failure> {
        self.left = self.left.saturating_sub(1);
        if self.left == 0 || !matches!(failure, Failure::Broken(_)) {
            return Err(failure);
        }
        tokio::time::sleep(self.pause).await;
        self.pause = self.pause.saturating_mul(2);
        Ok(())
    }
}

/// Whether `status` says that what was sent is there now.
fn created(status: StatusCode) -> Result<(), Failure> {
    if status.is_success() {
        Ok(())
    } else {
        Err(match failure(status) {
            // Nothing was asked for that could be missing.
            Failure::Missing(why) => Failure::Refused(why),
            other => other,
        })
    }
}

impl Options {
    /// How long a request for, or with, a file of at most `max` bytes may
    /// take.
    pub(crate) fn time(&self, max: u64) -> Duration {
        self.request
            .saturating_add(Duration::from_secs(max / mirrors::SLOWEST))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::task::Waker;

    /// What a body of `left` bytes made of `pieces` gives each time it is
    /// asked: a piece's length, or an error.
    fn polled(left: u64, pieces: &[usize]) -> Vec<Option<Result<usize, String>>> {
        let pieces: Vec<_> = pieces.iter().map(|n| Ok(vec![0; *n])).collect();
        let mut body = Streamed {
            pieces: Box::new(pieces.into_iter()),
            left,
        };
        let mut all = Vec::new();
        loop {
            assert_eq!(body.is_end_stream(), body.left == 0);
            assert_eq!(body.size_hint().exact(), Some(body.left));
            let next = Pin::new(&mut body).poll_frame(&mut Context::from_waker(Waker::noop()));
            let Poll::Ready(next) = next else {
                panic!("it waits for something");
            };
            let next = next.map(|frame| match frame {
                Ok(frame) => Ok(frame.into_data().unwrap().len()),
                Err(e) => Err(e.to_string()),
            });
            let more = matches!(next, Some(Ok(_)));
            all.push(next);
            if !more {
                return all;
            }
        }
    }

    #[test]
    fn a_body_is_exactly_as_long_as_it_says() {
        assert_eq!(polled(0, &[]), [None]);
        assert_eq!(polled(5, &[2, 3]), [Some(Ok(2)), Some(Ok(3)), None]);
        let shorter = Some(Err("a file became shorter".to_owned()));
        assert_eq!(polled(5, &[2]), [Some(Ok(2)), shorter]);
        let longer = Some(Err("a file became longer".to_owned()));
        assert_eq!(polled(4, &[2, 3]), [Some(Ok(2)), longer]);
    }

    #[test]
    fn jobs_run_up_to_the_limit_at_once() {
        let (running, most) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
        let jobs = (0..10).map(|n| {
            let (running, most) = (Arc::clone(&running), Arc::clone(&most));
            async move {
                let now = running.fetch_add(1, Ordering::SeqCst) + 1;
                most.fetch_max(now, Ordering::SeqCst);
                for _ in 0..20 {
                    tokio::task::yield_now().await;
                }
                running.fetch_sub(1, Ordering::SeqCst);
                Ok(n * 2)
            }
        });
        let mut done = Vec::new();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        runtime
            .block_on(parallel(3, jobs, &mut |n, got| {
                done.push((n, got));
                Ok::<(), Error>(())
            }))
            .unwrap();
        done.sort_unstable();
        let all: Vec<(usize, usize)> = (0..10).map(|n| (n, n * 2)).collect();
        assert_eq!(done, all);
        assert_eq!(most.load(Ordering::SeqCst), 3);
    }
}
