// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! The `verify` role: a repository checked as a host must check it, with
//! no network. See `ordin_helper_api::verify`.
//!
//! It works beneath the one directory it may write into, which is its
//! root and working directory: the trusted state in [`STATE`], what it
//! fetched in [`DOWNLOADS`], and every temporary file the libraries make
//! in [`TEMP`]. Everything comes through [`Relayed`], which asks `ordind`
//! over the session, and everything that comes is checked by `ordin-repo`
//! as it is read, whatever brought it.
//!
//! It speaks only in answer to a request: a fetch it needs is asked while
//! `ordind` waits for the answer to one, never before the first. It is
//! asked to open the snapshot, then once for the candidates of a request:
//! the index entries of every package the request reaches, found as
//! resolving finds them, written into the memfd that comes with it.

use std::fmt;
use std::fs::{DirBuilder, File};
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::fd::OwnedFd;
use std::os::unix::fs::DirBuilderExt;
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard};

use ordin_depexpr::Expr;
use ordin_fetch::{Item, Url, Want};
use ordin_helper_api::fetch::{self, is_metadata_path};
use ordin_helper_api::verify::{
    Answer, Ask, Candidates, DOWNLOADS, Opened, PassedOver, Request, STATE, Setup, Versions,
};
use ordin_helper_api::{Error as HelperError, MAX_FDS, Session};
use ordin_repo::index::entries_to_json;
use ordin_repo::{Each, Error, Freshness, Pending, RootPin, Snapshot, Transport};
use ordin_sign::TrustedRoot;
use ordin_tuf::{Fetch, Fetched, MAX_FETCH};

/// Where the libraries' temporary files go, beneath the directory it may
/// write into, which is its root: the directory starts empty, so this is
/// made first, and every library's `tempfile` is pointed at it whatever
/// the environment says.
const TEMP: &str = "tmp";

/// Serves one session: its setup, then opening the snapshot.
pub(crate) fn run(session: &Arc<Session>) -> Result<(), String> {
    temporary(Path::new(TEMP))?;
    let (setup, _): (Setup, Vec<OwnedFd>) = session.recv(0).map_err(|e| e.to_string())?;
    let pin: RootPin = setup
        .repository
        .pin
        .to_string()
        .parse()
        .map_err(|e| format!("the pin: {e}"))?;
    let sigstore = match &setup.trusted_root {
        None => TrustedRoot::public_good(),
        Some(json) => TrustedRoot::from_json(json.as_bytes()),
    }
    .map_err(|e| format!("the sigstore trusted root: {e}"))?;
    let freshness = if setup.allow_stale {
        Freshness::AllowStale
    } else {
        Freshness::Enforce
    };
    match next(session, 0)? {
        Some((Request::Open, _)) => {}
        Some((other, _)) => {
            return Err(format!("the snapshot is opened first, not asked {other:?}"));
        }
        None => return Ok(()),
    }
    let relayed = Relayed::new(Arc::clone(session) as Arc<dyn Link>)?;
    let snapshot = Snapshot::open(
        &relayed,
        Some(Path::new(DOWNLOADS)),
        Path::new(STATE),
        &pin,
        freshness,
        &sigstore,
    )
    .map_err(|e| e.to_string())?;
    session
        .send(&Answer::Opened(opened(&snapshot)), &[])
        .map_err(|e| e.to_string())?;
    let (ask, out) = match next(session, 1)? {
        None => return Ok(()),
        Some((Request::Candidates(ask), fds)) => {
            let [out]: [OwnedFd; 1] = fds
                .try_into()
                .map_err(|_| "the candidates come with one memfd to write them into")?;
            (ask, out)
        }
        Some((other, _)) => return Err(format!("{other:?} isn't asked of an open snapshot")),
    };
    let written = candidates(&snapshot, &ask, out)?;
    session
        .send(&Answer::Candidates(written), &[])
        .map_err(|e| e.to_string())?;
    // One memfd, as more candidates would come with, so that what was
    // asked is named.
    match next(session, 1)? {
        None => Ok(()),
        Some((other, _)) => Err(format!("{other:?} is asked after the candidates")),
    }
}

/// What `ask` asks the solver, as resolving asks it.
fn request(ask: &Ask) -> Result<ordin_solve::Request, String> {
    let requires = ask
        .requires
        .iter()
        .map(|text| {
            text.parse::<Expr>()
                .map_err(|e| format!("the requirement {text:?}: {e}"))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let mut request = ordin_solve::Request::new(ask.arch, requires);
    request.soft = ask.soft;
    Ok(request)
}

/// Writes into `out`, which must be empty, the index entries of every
/// package `ask` reaches in `snapshot`, other than updates.
fn candidates(snapshot: &Snapshot<'_>, ask: &Ask, out: OwnedFd) -> Result<Candidates, String> {
    let reached = ordin_install::reachable(snapshot, &request(ask)?).map_err(|e| e.to_string())?;
    let entries: Vec<_> = reached
        .entries
        .values()
        .filter(|e| !e.is_update())
        .collect();
    let bytes = entries_to_json(entries.iter().copied()).map_err(|e| e.to_string())?;
    let mut file = File::from(out);
    let held = file.metadata().map_err(|e| e.to_string())?.len();
    if held != 0 {
        return Err(format!(
            "the memfd for the candidates holds {held} bytes, and must be empty"
        ));
    }
    file.write_all(&bytes)
        .map_err(|e| format!("writing the candidates: {e}"))?;
    Ok(Candidates {
        count: entries.len() as u64,
        length: bytes.len() as u64,
    })
}

/// Makes `dir`, for the process's temporary files, and makes it the
/// temporary directory every library's `tempfile` uses.
fn temporary(dir: &Path) -> Result<(), String> {
    DirBuilder::new()
        .mode(0o700)
        .create(dir)
        .map_err(|e| format!("making {}: {e}", dir.display()))?;
    tempfile::env::override_temp_dir(dir).map_err(|was| {
        format!(
            "the temporary directory was already {}, not {}",
            was.display(),
            dir.display()
        )
    })
}

/// The next request, with at most `max_fds` descriptors, or none if
/// `ordind` has stopped asking.
fn next(session: &Session, max_fds: usize) -> Result<Option<(Request, Vec<OwnedFd>)>, String> {
    match session.recv::<Request>(max_fds) {
        Ok(next) => Ok(Some(next)),
        Err(HelperError::Closed) => Ok(None),
        Err(e) => Err(e.to_string()),
    }
}

/// What `ordind` is told of the snapshot.
fn opened(snapshot: &Snapshot<'_>) -> Opened {
    let versions = snapshot.versions();
    Opened {
        snapshot: snapshot.name().to_owned(),
        index: snapshot.digest(),
        versions: Versions {
            root: versions.root,
            targets: versions.targets,
            snapshot: versions.snapshot,
            timestamp: versions.timestamp,
        },
        stale: snapshot.stale().iter().map(|s| s.role.clone()).collect(),
        passed_over: snapshot
            .passed_over()
            .iter()
            .map(|p| PassedOver {
                mirror: p.mirror.clone(),
                why: p.why.clone(),
            })
            .collect(),
    }
}

/// How the relay reaches `ordind`: over the session, or, in tests, an
/// `ordind` that answers as each test says.
trait Link: fmt::Debug + Send + Sync {
    /// Sends `answer`, with no descriptors: a verify helper hands nothing
    /// on.
    fn send(&self, answer: &Answer) -> Result<(), String>;

    /// Takes `ordind`'s next request, with at most `max_fds` memfds.
    fn recv(&self, max_fds: usize) -> Result<(Request, Vec<OwnedFd>), String>;
}

impl Link for Session {
    fn send(&self, answer: &Answer) -> Result<(), String> {
        Session::send(self, answer, &[]).map_err(|e| e.to_string())
    }

    fn recv(&self, max_fds: usize) -> Result<(Request, Vec<OwnedFd>), String> {
        Session::recv(self, max_fds).map_err(|e| e.to_string())
    }
}

/// A repository read through `ordind`, which asks a fetch helper.
#[derive(Debug)]
struct Relay {
    link: Arc<dyn Link>,
    /// Held for each exchange, so that two never interleave.
    turn: Mutex<()>,
    /// The mirrors, in the order the fetch helper last said.
    mirrors: Mutex<Vec<Url>>,
    /// Why ranking or distrusting the mirrors failed, if it did: every
    /// exchange after it fails too, since the fetch helper's order of the
    /// mirrors is no longer known.
    broken: Mutex<Option<String>>,
}

impl Relay {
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
        self.link.send(&Answer::Fetch(request))?;
        match self.link.recv(max_fds)? {
            (Request::Fetched(answer), fds) => Ok((answer, fds)),
            (other, _) => Err(format!("ordind sent {other:?} while a fetch was awaited")),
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
struct Relayed(Arc<Relay>);

impl Relayed {
    /// A transport over `link`, which knows the mirrors.
    fn new(link: Arc<dyn Link>) -> Result<Self, String> {
        let relay = Relay {
            link,
            turn: Mutex::new(()),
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

/// What the fetch helper is asked for `want`: whole objects only. A chunk
/// is named by the bytes it decompresses to, which a fetch helper can't
/// check, so it is never asked for one.
fn file(want: &Want) -> Result<fetch::File, Error> {
    match want.place.item {
        Item::Blob(digest) => Ok(fetch::File {
            path: want.path.clone(),
            tag: want.place.tag.clone(),
            digest,
            max: want.max,
        }),
        Item::Chunk(_) => Err(Error::Repo(format!(
            "{}: a chunk isn't fetched through ordind, which fetches whole objects only",
            want.path
        ))),
    }
}

impl Transport for Relayed {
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
                let files = batch.iter().map(file).collect::<Result<Vec<_>, _>>()?;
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
struct Metadata {
    relay: Arc<Relay>,
    mirror: Url,
}

impl Metadata {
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

impl Fetch for Metadata {
    fn fetch<'a>(&'a self, url: &'a Url) -> Fetched<'a> {
        Box::pin(async move { self.get(url) })
    }
}

#[cfg(test)]
mod tests;
