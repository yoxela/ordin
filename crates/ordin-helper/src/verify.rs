// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! The `verify` role: a repository checked as a host must check it, with
//! no network. See `ordin_helper_api::verify`.
//!
//! It works beneath the one directory it may write into, which is its
//! root and working directory: the trusted state in [`STATE`], what it
//! fetched in [`DOWNLOADS`], the updates repository's in [`UPDATES_STATE`]
//! and [`UPDATES_DOWNLOADS`] if there is one, and every temporary file the
//! libraries make in [`TEMP`]. The updates repository is read through a
//! relay of its own, whose asks go to its own fetch helper. Everything comes through [`Relayed`], which asks `ordind`
//! over the session, and everything that comes is checked by `ordin-repo`
//! as it is read, whatever brought it.
//!
//! It speaks only in answer to a request: a fetch it needs is asked while
//! `ordind` waits for the answer to one, never before the first. It empties
//! its directory, writes in the trusted state the setup brings, and is
//! asked to open the snapshot, then to give the state back, which `ordind`
//! keeps; then once for the candidates of a request:
//! the index entries of every package the request reaches, found as
//! resolving finds them, written into the memfd that comes with it. Then
//! once to check the lock the solve helper solved from them: it must be
//! for the snapshot opened, a valid answer to the request from those
//! candidates (`ordin_solve::check`), and every package it chose is read
//! and checked as resolving checks it, its signer against the snapshot's
//! grants. The solve helper reads what the repository sent, so its answer
//! is never taken on trust.

use std::fmt;
use std::fs::{self, DirBuilder, File};
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::fd::OwnedFd;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard};

use ordin_core::Digest;
use ordin_depexpr::Expr;
use ordin_fetch::{Item, Url, Want};
use ordin_helper_api::fetch::{self, is_metadata_path};
use ordin_helper_api::verify::{
    Answer, Ask, Candidates, Checked, Current, DOWNLOADS, MAX_STATE_FILE, MAX_STATE_FILES, Opened,
    PassedOver, Request, STATE, Setup, Signed, StateFile, States, UPDATES_DOWNLOADS, UPDATES_STATE,
    Update, Versions, is_state_name,
};
use ordin_helper_api::{Error as HelperError, MAX_FDS, Session};
use ordin_install::{Reached, Verified};
use ordin_plan::Lock;
use ordin_repo::index::entries_to_json;
use ordin_repo::{Each, Error, Freshness, Pending, RootPin, Snapshot, Transport};
use ordin_sign::TrustedRoot;
use ordin_tuf::{Fetch, Fetched, MAX_FETCH};

use crate::memfd;

/// Where the libraries' temporary files go, beneath the directory it may
/// write into, which is its root: the directory starts empty, so this is
/// made first, and every library's `tempfile` is pointed at it whatever
/// the environment says.
const TEMP: &str = "tmp";

/// Serves one session in the directory it writes into, which is its
/// root: the temporary directory first, then [`serve`].
pub(crate) fn run(session: &Arc<Session>) -> Result<(), String> {
    empty(Path::new("."))?;
    temporary(Path::new(TEMP))?;
    serve(session, Path::new(""))
}

/// Removes everything beneath `dir`, which an earlier helper may have left
/// there: nothing it fetched or trusted is kept from one session to the
/// next, but in `ordind`, which hands the trusted state in.
fn empty(dir: &Path) -> Result<(), String> {
    let listing = fs::read_dir(dir).map_err(|e| format!("listing {}: {e}", dir.display()))?;
    for entry in listing {
        let entry = entry.map_err(|e| format!("listing {}: {e}", dir.display()))?;
        let path = entry.path();
        let kind = entry
            .file_type()
            .map_err(|e| format!("reading what {} is: {e}", path.display()))?;
        let removed = if kind.is_dir() {
            fs::remove_dir_all(&path)
        } else {
            fs::remove_file(&path)
        };
        removed.map_err(|e| format!("removing {}: {e}", path.display()))?;
    }
    Ok(())
}

/// Writes the trusted state `ordind` handed in, the files `names` in the
/// sealed memfds `fds`, into `dir`, which it makes, kept from everyone
/// else.
fn take_state(dir: &Path, names: &[String], fds: Vec<OwnedFd>) -> Result<(), String> {
    if names.len() > MAX_STATE_FILES {
        return Err(format!(
            "a trusted state is at most {MAX_STATE_FILES} files, not {}",
            names.len()
        ));
    }
    DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .map_err(|e| format!("making {}: {e}", dir.display()))?;
    for (name, fd) in names.iter().zip(fds) {
        if !is_state_name(name) {
            return Err(format!(
                "{name:?} isn't the name of a file of the trusted state"
            ));
        }
        let bytes = memfd::read_sealed(fd, MAX_STATE_FILE, &format!("the trusted state's {name}"))?;
        let path = dir.join(name);
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .map_err(|e| format!("making {}: {e}", path.display()))?;
        file.write_all(&bytes)
            .map_err(|e| format!("writing {}: {e}", path.display()))?;
    }
    Ok(())
}

/// Writes the trusted state in `dir` into the memfds `outs`, a file in
/// each, in the order of their names, as [`Request::State`] asks.
fn give_state(dir: &Path, outs: Vec<OwnedFd>) -> Result<Vec<StateFile>, String> {
    let listing = fs::read_dir(dir).map_err(|e| format!("listing {}: {e}", dir.display()))?;
    let mut names = Vec::new();
    for entry in listing {
        let entry = entry.map_err(|e| format!("listing {}: {e}", dir.display()))?;
        // What isn't the state's, such as a temporary file, isn't given.
        if let Some(name) = entry.file_name().to_str().filter(|n| is_state_name(n)) {
            names.push(name.to_owned());
        }
    }
    names.sort();
    if names.len() > outs.len() {
        return Err(format!(
            "the trusted state in {} is {} files, and at most {} are given back",
            dir.display(),
            names.len(),
            outs.len()
        ));
    }
    let mut given = Vec::new();
    for (name, out) in names.into_iter().zip(outs) {
        let path = dir.join(&name);
        let mut bytes = Vec::new();
        File::open(&path)
            .and_then(|f| f.take(MAX_STATE_FILE + 1).read_to_end(&mut bytes))
            .map_err(|e| format!("reading {}: {e}", path.display()))?;
        if bytes.len() as u64 > MAX_STATE_FILE {
            return Err(format!(
                "{} holds more than {MAX_STATE_FILE} bytes",
                path.display()
            ));
        }
        memfd::fill(out, &bytes, &format!("the trusted state's {name}"))?;
        given.push(StateFile {
            name,
            length: bytes.len() as u64,
        });
    }
    Ok(given)
}

/// Serves one session: its setup, opening the snapshot, the candidates,
/// and the check of a lock, keeping what it trusts and downloads beneath
/// `dir`.
fn serve(session: &Arc<Session>, dir: &Path) -> Result<(), String> {
    let (setup, mut fds): (Setup, Vec<OwnedFd>) =
        session.recv(MAX_FDS).map_err(|e| e.to_string())?;
    let own = setup.repository.state.len();
    let theirs = setup.updates.as_ref().map_or(0, |u| u.state.len());
    if fds.len() != own + theirs {
        return Err(format!(
            "the setup names {} files of trusted state, and came with {} memfds",
            own + theirs,
            fds.len()
        ));
    }
    let updates_fds = fds.split_off(own);
    take_state(&dir.join(STATE), &setup.repository.state, fds)?;
    if let Some(updates) = &setup.updates {
        take_state(&dir.join(UPDATES_STATE), &updates.state, updates_fds)?;
    }
    let pin = root_pin(&setup.repository.pin, "the pin")?;
    let updates_pin = setup
        .updates
        .as_ref()
        .map(|u| root_pin(&u.pin, "the updates repository's pin"))
        .transpose()?;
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
        Some(&dir.join(DOWNLOADS)),
        &dir.join(STATE),
        &pin,
        freshness,
        &sigstore,
    )
    .map_err(|e| e.to_string())?;
    let updates_relayed = match updates_pin {
        Some(_) => Some(relayed.updates()?),
        None => None,
    };
    let elsewhere = match (&updates_relayed, &updates_pin) {
        (Some(transport), Some(pin)) => Some(
            Snapshot::open(
                transport,
                Some(&dir.join(UPDATES_DOWNLOADS)),
                &dir.join(UPDATES_STATE),
                pin,
                freshness,
                &sigstore,
            )
            .map_err(|e| format!("the updates repository: {e}"))?,
        ),
        _ => None,
    };
    let opened = Opened {
        repository: current(&snapshot),
        updates: elsewhere.as_ref().map(current),
    };
    session
        .send(&Answer::Opened(opened), &[])
        .map_err(|e| e.to_string())?;
    let wanted = MAX_STATE_FILES * if elsewhere.is_some() { 2 } else { 1 };
    let mut outs = match next(session, wanted)? {
        None => return Ok(()),
        Some((Request::State, fds)) if fds.len() == wanted => fds,
        Some((Request::State, _)) => {
            return Err(format!(
                "the trusted state is given back into {wanted} memfds"
            ));
        }
        Some((other, _)) => {
            return Err(format!(
                "{other:?} is asked of an open snapshot before its state"
            ));
        }
    };
    let updates_outs = outs.split_off(MAX_STATE_FILES);
    let states = States {
        repository: give_state(&dir.join(STATE), outs)?,
        updates: match elsewhere {
            Some(_) => Some(give_state(&dir.join(UPDATES_STATE), updates_outs)?),
            None => None,
        },
    };
    session
        .send(&Answer::State(states), &[])
        .map_err(|e| e.to_string())?;
    let (ask, out) = match next(session, 1)? {
        None => return Ok(()),
        Some((Request::Candidates(ask), fds)) => {
            let [out]: [OwnedFd; 1] = fds
                .try_into()
                .map_err(|_| "the candidates come with one memfd to write them into")?;
            (ask, out)
        }
        Some((other, _)) => {
            return Err(format!(
                "{other:?} isn't asked once the state is given back"
            ));
        }
    };
    let request = request(&ask)?;
    let (written, reached) = candidates(&snapshot, &request, out)?;
    session
        .send(&Answer::Candidates(written), &[])
        .map_err(|e| e.to_string())?;
    // One memfd, as more candidates would come with, so that what was
    // asked is named.
    let lock = match next(session, 1)? {
        None => return Ok(()),
        Some((Request::Check, fds)) => {
            let [lock]: [OwnedFd; 1] = fds.try_into().map_err(|_| "a lock comes in one memfd")?;
            lock
        }
        Some((other, _)) => return Err(format!("{other:?} is asked after the candidates")),
    };
    let checked = check(&snapshot, elsewhere.as_ref(), &request, reached, lock)?;
    session
        .send(&Answer::Checked(checked), &[])
        .map_err(|e| e.to_string())?;
    match next(session, 1)? {
        None => Ok(()),
        Some((other, _)) => Err(format!("{other:?} is asked after the check")),
    }
}

/// What `ask` asks the solver, as resolving asks it: the solve helper
/// solves the same.
pub(crate) fn request(ask: &Ask) -> Result<ordin_solve::Request, String> {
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
/// package `request` reaches in `snapshot`, other than updates; and
/// returns, besides, what it reached, for the check of the lock solved
/// from them.
fn candidates(
    snapshot: &Snapshot<'_>,
    request: &ordin_solve::Request,
    out: OwnedFd,
) -> Result<(Candidates, Reached), String> {
    let reached = ordin_install::reachable(snapshot, request).map_err(|e| e.to_string())?;
    let entries: Vec<_> = reached
        .entries
        .values()
        .filter(|e| !e.is_update())
        .collect();
    let bytes = entries_to_json(entries.iter().copied()).map_err(|e| e.to_string())?;
    memfd::fill(out, &bytes, "the candidates")?;
    let written = Candidates {
        count: entries.len() as u64,
        length: bytes.len() as u64,
    };
    Ok((written, reached))
}

/// Checks the lock in the sealed memfd `fd`, which the solve helper
/// solved for `request` from what `reached` offered it in `snapshot`, as
/// resolving checks its own (`ordin_install::check_lock`); and finds the
/// updates of what it chose, in `snapshot` and in the updates repository's
/// `elsewhere` (`ordin_install::updates_for`).
fn check(
    snapshot: &Snapshot<'_>,
    elsewhere: Option<&Snapshot<'_>>,
    request: &ordin_solve::Request,
    reached: Reached,
    fd: OwnedFd,
) -> Result<Checked, String> {
    let bytes = memfd::read_sealed(fd, ordin_plan::MAX_SIZE as u64, "the lock")?;
    let (lock, digest) = Lock::from_bytes(&bytes).map_err(|e| format!("the lock: {e}"))?;
    let verified =
        ordin_install::check_lock(snapshot, reached, request, &lock).map_err(|e| e.to_string())?;
    let updates = ordin_install::updates_for(snapshot, elsewhere, &verified)
        .map_err(|e| format!("the updates repository: {e}"))?;
    Ok(checked(digest, &verified, &updates))
}

/// What `ordind` is told of the lock `digest` names, once it is verified,
/// and of the `updates` found for it.
fn checked(digest: Digest, verified: &Verified, updates: &[ordin_install::Update]) -> Checked {
    Checked {
        lock: digest,
        packages: verified
            .packages
            .iter()
            .map(|p| Signed {
                manifest: p.digest(),
                signer: p.signer(),
            })
            .collect(),
        updates: updates
            .iter()
            .map(|u| Update {
                name: u.name.clone(),
                version: u.version.to_string(),
                package: u.package,
                from_updates_repository: u.from_updates_repository,
            })
            .collect(),
    }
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

/// The root `pin` names, as a [`RootPin`]: `what`, if it isn't one.
fn root_pin(pin: &Digest, what: &str) -> Result<RootPin, String> {
    pin.to_string().parse().map_err(|e| format!("{what}: {e}"))
}

/// What `ordind` is told of a snapshot.
fn current(snapshot: &Snapshot<'_>) -> Current {
    let versions = snapshot.versions();
    Current {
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
    /// Held for each exchange, so that two never interleave: one turn for
    /// the repository and the updates repository alike, which share the
    /// link.
    turn: Arc<Mutex<()>>,
    /// How an ask of this repository's fetch helper is put to `ordind`.
    ask_as: fn(fetch::Request) -> Answer,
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
        self.link.send(&(self.ask_as)(request))?;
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
    /// A transport for the repository over `link`, which knows the
    /// mirrors.
    fn new(link: Arc<dyn Link>) -> Result<Self, String> {
        Self::asking(link, Arc::new(Mutex::new(())), Answer::Fetch)
    }

    /// A transport for the updates repository, over the same link, taking
    /// the same turns: its asks are for the updates repository's fetch
    /// helper, never the repository's.
    fn updates(&self) -> Result<Self, String> {
        Self::asking(
            Arc::clone(&self.0.link),
            Arc::clone(&self.0.turn),
            Answer::FetchUpdates,
        )
    }

    fn asking(
        link: Arc<dyn Link>,
        turn: Arc<Mutex<()>>,
        ask_as: fn(fetch::Request) -> Answer,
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
mod served;
#[cfg(test)]
mod tests;
