// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! The `verify` role: a repository checked as a host must check it, with
//! no network. See `ordin_helper_api::verify`.
//!
//! It works beneath the one directory it may write into, which is its
//! root and working directory: the trusted state in [`STATE`], what it
//! fetched in [`DOWNLOADS`], the updates repository's in [`UPDATES_STATE`]
//! and [`UPDATES_DOWNLOADS`] if there is one, and every temporary file the
//! libraries make in [`TEMP`]. Everything comes through [`Relayed`], which
//! asks `ordind` over the session, and everything that comes is checked by
//! `ordin-repo` as it is read, whatever brought it. The updates repository
//! is read through a relay of its own, whose asks go to its own fetch
//! helper.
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

use std::collections::BTreeSet;
use std::fs::{self, DirBuilder, File};
use std::io::{Read, Write};
use std::os::fd::OwnedFd;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::Path;
use std::sync::Arc;

use ordin_core::Digest;
use ordin_depexpr::Expr;
use ordin_helper_api::verify::{
    Answer, Ask, Candidates, Checked, Current, DOWNLOADS, MAX_STATE_FILE, MAX_STATE_FILES, Opened,
    PassedOver, Request, STATE, Setup, Signed, StateFile, States, UPDATES_DOWNLOADS, UPDATES_STATE,
    Update, Versions, is_state_name,
};
use ordin_helper_api::{Error as HelperError, MAX_FDS, Relaying, Session};
use ordin_install::{Reached, Verified};
use ordin_plan::Lock;
use ordin_repo::index::entries_to_json;
use ordin_repo::{Freshness, RootPin, Snapshot};
use ordin_sign::TrustedRoot;

use crate::memfd;
use crate::relay::{Link, Relayed};

/// Where the libraries' temporary files go, beneath the directory it may
/// write into, which is its root: the directory starts empty, so this is
/// made first, and every library's `tempfile` is pointed at it whatever
/// the environment says.
pub(crate) const TEMP: &str = "tmp";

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
pub(crate) fn empty(dir: &Path) -> Result<(), String> {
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
pub(crate) fn take_state(dir: &Path, names: &[String], fds: Vec<OwnedFd>) -> Result<(), String> {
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
    let sigstore = sigstore(setup.trusted_root.as_deref())?;
    let freshness = freshness(setup.allow_stale);
    match next::<Answer>(session, 0)? {
        Some((Request::Open, _)) => {}
        Some((other, _)) => {
            return Err(format!("the snapshot is opened first, not asked {other:?}"));
        }
        None => return Ok(()),
    }
    let relayed = Relayed::new(Arc::clone(session) as Arc<dyn Link<Answer>>, Answer::Fetch)?;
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
        Some(_) => Some(relayed.sharing(Answer::FetchUpdates)?),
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
    let mut outs = match next::<Answer>(session, wanted)? {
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
    let (ask, out) = match next::<Answer>(session, 1)? {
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
    let lock = match next::<Answer>(session, 1)? {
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
    match next::<Answer>(session, 1)? {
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

/// What `ordind` is told of a package a lock chose, once it is verified:
/// its identity, its signer, and the BLAKE3 digest of each of its
/// signatures, sorted.
pub(crate) fn signed(package: &ordin_repo::Package) -> Signed {
    let signatures: BTreeSet<Digest> = package.signatures().map(|s| Digest::blake3(&s)).collect();
    Signed {
        manifest: package.digest(),
        signer: package.signer(),
        signatures: signatures.into_iter().collect(),
    }
}

/// What `ordind` is told of the lock `digest` names, once it is verified,
/// and of the `updates` found for it.
fn checked(digest: Digest, verified: &Verified, updates: &[ordin_install::Update]) -> Checked {
    Checked {
        lock: digest,
        packages: verified.packages.iter().map(signed).collect(),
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
pub(crate) fn temporary(dir: &Path) -> Result<(), String> {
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

/// The sigstore trusted root `json` is, or sigstore's public-good one if
/// there is none.
pub(crate) fn sigstore(json: Option<&str>) -> Result<TrustedRoot, String> {
    match json {
        None => TrustedRoot::public_good(),
        Some(json) => TrustedRoot::from_json(json.as_bytes()),
    }
    .map_err(|e| format!("the sigstore trusted root: {e}"))
}

/// Whether metadata that has expired may be used, as the setup says.
pub(crate) fn freshness(allow_stale: bool) -> Freshness {
    if allow_stale {
        Freshness::AllowStale
    } else {
        Freshness::Enforce
    }
}

/// A request `ordind` sent a role whose answers are `A`, with the
/// descriptors that came with it.
pub(crate) type Received<A> = (<A as Relaying>::Request, Vec<OwnedFd>);

/// The next request of a role whose answers are `A`, with at most
/// `max_fds` descriptors, or none if `ordind` has stopped asking.
pub(crate) fn next<A: Relaying>(
    session: &Session,
    max_fds: usize,
) -> Result<Option<Received<A>>, String> {
    match session.recv::<A::Request>(max_fds) {
        Ok(next) => Ok(Some(next)),
        Err(HelperError::Closed) => Ok(None),
        Err(e) => Err(e.to_string()),
    }
}

/// The root `pin` names, as a [`RootPin`]: `what`, if it isn't one.
pub(crate) fn root_pin(pin: &Digest, what: &str) -> Result<RootPin, String> {
    pin.to_string().parse().map_err(|e| format!("{what}: {e}"))
}

/// What `ordind` is told of a snapshot.
pub(crate) fn current(snapshot: &Snapshot<'_>) -> Current {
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

#[cfg(test)]
pub(crate) mod served;
#[cfg(test)]
mod tests;
