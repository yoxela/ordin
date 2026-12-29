// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! A repository read through `ordind`, which asks a fetch helper: the
//! [`Transport`] the `verify` and `unpack` roles read their repository
//! through, with no network of their own. Each role's answers say how it
//! asks (`ordin_helper_api::Relaying`); everything that comes is checked
//! by `ordin-repo` as it is read, whatever brought it.

use std::fmt;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::os::fd::OwnedFd;
use std::sync::{Arc, Mutex, MutexGuard};

use ordin_fetch::{Item, Url, Want};
use ordin_helper_api::fetch::{self, is_metadata_path};
use ordin_helper_api::{MAX_FDS, Relaying, Session};
use ordin_repo::{Each, Error, Pending, Transport};
use ordin_tuf::{Fetch, Fetched, MAX_FETCH};

/// How the relay reaches `ordind`: over the session, or, in tests, an
/// `ordind` that answers as each test says.
pub(crate) trait Link<A: Relaying>: fmt::Debug + Send + Sync {
    /// Sends `answer`, with no descriptors: an ask hands nothing on.
    fn send(&self, answer: &A) -> Result<(), String>;

    /// Takes `ordind`'s next request, with at most `max_fds` memfds.
    fn recv(&self, max_fds: usize) -> Result<(A::Request, Vec<OwnedFd>), String>;
}

impl<A: Relaying> Link<A> for Session {
    fn send(&self, answer: &A) -> Result<(), String> {
        Session::send(self, answer, &[]).map_err(|e| e.to_string())
    }

    fn recv(&self, max_fds: usize) -> Result<(A::Request, Vec<OwnedFd>), String> {
        Session::recv(self, max_fds).map_err(|e| e.to_string())
    }
}

/// A repository read through `ordind`, which asks a fetch helper.
#[derive(Debug)]
pub(crate) struct Relay<A: Relaying> {
    link: Arc<dyn Link<A>>,
    /// Held for each exchange, so that two never interleave: one turn for
    /// the repository and the updates repository alike, which share the
    /// link.
    turn: Arc<Mutex<()>>,
    /// How an ask of this repository's fetch helper is put to `ordind`.
    ask_as: fn(fetch::Request) -> A,
    /// The mirrors, in the order the fetch helper last said.
    mirrors: Mutex<Vec<Url>>,
    /// Why ranking or distrusting the mirrors failed, if it did: every
    /// exchange after it fails too, since the fetch helper's order of the
    /// mirrors is no longer known.
    broken: Mutex<Option<String>>,
}

impl<A: Relaying> Relay<A> {
    /// Asks the fetch helper `request`, through `ordind`, and returns its
    /// answer with at most `max_fds` memfds.
    fn ask(
        &self,
        request: fetch::Request,
        max_fds: usize,
    ) -> Result<(fetch::Answer, Vec<OwnedFd>), String> {
        let _turn = lock(&self.turn)?;
        if let Some(why) = lock(&self.broken)?.as_ref() {
            return Err(why.clone());
        }
        self.link.send(&(self.ask_as)(request))?;
        let (request, fds) = self.link.recv(max_fds)?;
        match A::handed(request) {
            Ok(answer) => Ok((answer, fds)),
            Err(other) => Err(format!("ordind sent {other:?} while a fetch was awaited")),
        }
    }

    /// Asks for the mirrors' order with `request`, and keeps it.
    fn order(&self, request: fetch::Request) -> Result<(), String> {
        match self.ask(request, 0)? {
            (fetch::Answer::Mirrors(mirrors), _) => {
                let mirrors = mirrors
                    .iter()
                    .map(|m| Url::parse(m).map_err(|e| format!("the mirror {m:?}: {e}")))
                    .collect::<Result<Vec<_>, _>>()?;
                *lock(&self.mirrors)? = mirrors;
                Ok(())
            }
            (other, _) => Err(format!("the mirrors were answered with {other:?}")),
        }
    }

    /// Asks for the mirrors' order with `request`, for a caller that can't
    /// fail: a failure is kept, and the next exchange fails with it.
    fn reorder(&self, request: fetch::Request) {
        if let Err(why) = self.order(request)
            && let Ok(mut broken) = self.broken.lock()
        {
            broken.get_or_insert(why);
        }
    }
}

fn lock<T>(mutex: &Mutex<T>) -> Result<MutexGuard<'_, T>, String> {
    mutex
        .lock()
        .map_err(|_| "a fetch failed half way, and nothing more can be asked".to_owned())
}

/// The [`Transport`] over a [`Relay`].
#[derive(Debug)]
pub(crate) struct Relayed<A: Relaying>(Arc<Relay<A>>);

impl<A: Relaying> Relayed<A> {
    /// A transport for a repository over `link`, whose asks are put to
    /// `ordind` as `ask_as` puts them, and which knows the mirrors.
    pub(crate) fn new(
        link: Arc<dyn Link<A>>,
        ask_as: fn(fetch::Request) -> A,
    ) -> Result<Self, String> {
        Self::asking(link, Arc::new(Mutex::new(())), ask_as)
    }

    /// A transport for another repository, the updates repository, over
    /// the same link, taking the same turns: its asks are put as `ask_as`
    /// puts them, for that repository's fetch helper, never this one's.
    pub(crate) fn sharing(&self, ask_as: fn(fetch::Request) -> A) -> Result<Self, String> {
        Self::asking(Arc::clone(&self.0.link), Arc::clone(&self.0.turn), ask_as)
    }

    fn asking(
        link: Arc<dyn Link<A>>,
        turn: Arc<Mutex<()>>,
        ask_as: fn(fetch::Request) -> A,
    ) -> Result<Self, String> {
        let relay = Relay {
            link,
            turn,
            ask_as,
            mirrors: Mutex::new(Vec::new()),
            broken: Mutex::new(None),
        };
        relay.order(fetch::Request::Mirrors)?;
        Ok(Self(Arc::new(relay)))
    }
}

/// Reads all of `fd`, which must be `length` bytes, and at most `max`.
fn whole(fd: OwnedFd, length: u64, max: u64) -> Result<Vec<u8>, String> {
    if length > max {
        return Err(format!("{length} bytes came, and at most {max} may"));
    }
    let mut file = File::from(fd);
    file.seek(SeekFrom::Start(0)).map_err(|e| e.to_string())?;
    let mut bytes = Vec::new();
    file.take(max.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|e| e.to_string())?;
    if bytes.len() as u64 != length {
        return Err(format!(
            "{} bytes came, and the fetch helper said {length}",
            bytes.len()
        ));
    }
    Ok(bytes)
}

/// What the fetch helper is asked for `want`: an object, named by its
/// bytes, or a chunk, named by the bytes its frame decompresses to, which
/// the fetch helper decompresses to check. What comes is checked again
/// here, as `want` says.
fn file(want: &Want) -> fetch::File {
    let (kind, digest) = match want.place.item {
        Item::Blob(digest) => (fetch::Kind::Object, digest),
        Item::Chunk(digest) => (fetch::Kind::Chunk, digest),
    };
    fetch::File {
        path: want.path.clone(),
        tag: want.place.tag.clone(),
        kind,
        digest,
        max: want.max,
    }
}

impl<A: Relaying> Transport for Relayed<A> {
    fn mirrors(&self) -> Vec<Url> {
        lock(&self.0.mirrors).map(|m| m.clone()).unwrap_or_default()
    }

    fn rank(&self) -> Pending<'_, ()> {
        self.0.reorder(fetch::Request::Rank);
        Box::pin(async {})
    }

    fn metadata(&self, mirror: &Url) -> Arc<dyn Fetch> {
        Arc::new(Metadata {
            relay: Arc::clone(&self.0),
            mirror: mirror.clone(),
        })
    }

    fn distrust(&self, mirror: &Url) {
        self.0.reorder(fetch::Request::Distrust {
            mirror: mirror.to_string(),
        });
    }

    fn files<'a>(
        &'a self,
        wants: Vec<Want>,
        each: &'a mut Each<'_>,
    ) -> Pending<'a, Result<(), Error>> {
        Box::pin(async move {
            let mut done = 0;
            for batch in wants.chunks(MAX_FDS) {
                let files = batch.iter().map(file).collect();
                let (answer, fds) = self
                    .0
                    .ask(fetch::Request::Files(files), batch.len())
                    .map_err(Error::Repo)?;
                let lengths = match answer {
                    fetch::Answer::Files(lengths) => lengths,
                    fetch::Answer::Failed(why) => return Err(Error::Repo(why)),
                    other => {
                        return Err(Error::Repo(format!("files were answered with {other:?}")));
                    }
                };
                if lengths.len() != batch.len() || fds.len() != batch.len() {
                    return Err(Error::Repo(format!(
                        "{} files were asked for, and {} lengths and {} memfds came",
                        batch.len(),
                        lengths.len(),
                        fds.len()
                    )));
                }
                for ((want, length), fd) in batch.iter().zip(lengths).zip(fds) {
                    let bytes = whole(fd, length, want.max)
                        .and_then(|bytes| (want.check)(&bytes).map(|()| bytes))
                        .map_err(|why| Error::Repo(format!("{}: {why}", want.path)))?;
                    each(done, bytes)?;
                    done += 1;
                }
            }
            Ok(())
        })
    }
}

/// One mirror's metadata, through the relay.
#[derive(Debug)]
struct Metadata<A: Relaying> {
    relay: Arc<Relay<A>>,
    mirror: Url,
}

impl<A: Relaying> Metadata<A> {
    fn get(&self, url: &Url) -> Result<Option<Vec<u8>>, String> {
        let path = url
            .as_str()
            .strip_prefix(self.mirror.as_str())
            .filter(|path| is_metadata_path(path))
            .ok_or_else(|| format!("{url} isn't a file of {}'s metadata", self.mirror))?;
        let request = fetch::Request::Metadata {
            mirror: self.mirror.to_string(),
            path: path.to_owned(),
        };
        match self.relay.ask(request, 1)? {
            (fetch::Answer::Metadata(None), _) => Ok(None),
            (fetch::Answer::Metadata(Some(length)), fds) => {
                let [fd]: [OwnedFd; 1] = fds
                    .try_into()
                    .map_err(|_| format!("{url} came without its memfd"))?;
                whole(fd, length, MAX_FETCH).map(Some)
            }
            (fetch::Answer::Failed(why), _) => Err(why),
            (other, _) => Err(format!("{url} was answered with {other:?}")),
        }
    }
}

impl<A: Relaying> Fetch for Metadata<A> {
    fn fetch<'a>(&'a self, url: &'a Url) -> Fetched<'a> {
        Box::pin(async move { self.get(url) })
    }
}

#[cfg(test)]
mod tests;
