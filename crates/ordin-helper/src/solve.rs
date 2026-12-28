// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! The `solve` role: one request resolved against the candidates a verify
//! helper found for it, reaching nothing else. See
//! `ordin_helper_api::solve`.
//!
//! The candidates are offered to the solver as resolving offers them, and
//! the request is the one the verify helper found them for, so the lock is
//! the one `ordin resolve` gives against the same snapshot. The packages
//! the installed lock holds are preferred, as installing beside them
//! prefers them, but for those the problem frees.

use std::os::fd::OwnedFd;
use std::sync::Arc;

use ordin_helper_api::solve::{Answer, MAX_EXPLANATION, Problem, Request};
use ordin_helper_api::{Error as HelperError, Session};
use ordin_plan::{Lock, Snapshot};
use ordin_repo::index::{MAX_ENTRIES_LIST, entries_from_json};
use ordin_solve::{Candidate, Error as SolveError, solve};

use crate::memfd;
use crate::verify::request;

/// How many memfds a problem comes with: the candidates, one for the
/// answer, and the installed lock.
const FDS: usize = 3;

/// Serves one session: one problem, answered.
pub(crate) fn run(session: &Arc<Session>) -> Result<(), String> {
    let (problem, fds) = match next(session)? {
        None => return Ok(()),
        Some((Request::Solve(problem), fds)) => (problem, fds),
    };
    let [candidates, out, installed]: [OwnedFd; FDS] = fds.try_into().map_err(|_| {
        "a problem comes with three memfds: the candidates, one for the answer, and the installed lock"
    })?;
    let listed = memfd::read_sealed(candidates, MAX_ENTRIES_LIST, "the candidates")?;
    let installed =
        memfd::read_sealed(installed, ordin_plan::MAX_SIZE as u64, "the installed lock")?;
    let (installed, _) =
        Lock::from_bytes(&installed).map_err(|e| format!("the installed lock: {e}"))?;
    let (answer, bytes) = answer(&problem, &offered(&listed)?, installed)?;
    memfd::fill(out, &bytes, "the answer")?;
    session.send(&answer, &[]).map_err(|e| e.to_string())?;
    match next(session)? {
        None => Ok(()),
        Some((other, _)) => Err(format!("{other:?} is asked after the answer")),
    }
}

/// The next request, with as many memfds as a problem comes with, or none
/// if `ordind` has stopped asking.
fn next(session: &Session) -> Result<Option<(Request, Vec<OwnedFd>)>, String> {
    match session.recv::<Request>(FDS) {
        Ok(next) => Ok(Some(next)),
        Err(HelperError::Closed) => Ok(None),
        Err(e) => Err(e.to_string()),
    }
}

/// The candidates the list of entries `listed` offers: each package, as
/// resolving offers it. An update is never offered, so a list that holds
/// one is refused.
fn offered(listed: &[u8]) -> Result<Vec<Candidate>, String> {
    let entries = entries_from_json(listed).map_err(|e| format!("the candidates: {e}"))?;
    entries
        .iter()
        .map(|entry| {
            if entry.is_update() {
                return Err(format!(
                    "the candidates hold the update {}, and updates are never offered",
                    entry.manifest
                ));
            }
            ordin_install::candidate(entry).map_err(|e| e.to_string())
        })
        .collect()
}

/// The packages of `installed` the solver prefers for `problem`: all but
/// those it frees.
fn preferred(mut installed: Lock, problem: &Problem) -> Lock {
    installed
        .packages
        .retain(|p| !problem.free.contains(&p.name));
    installed
}

/// What solving `problem` against `candidates`, preferring the packages
/// `installed` holds but for those it frees, answers, and the bytes to
/// write for it.
fn answer(
    problem: &Problem,
    candidates: &[Candidate],
    installed: Lock,
) -> Result<(Answer, Vec<u8>), String> {
    let mut request = request(&problem.ask)?;
    request.installed = Some(preferred(installed, problem));
    match solve(candidates, &request) {
        Ok(mut lock) => {
            lock.snapshot = Some(Snapshot {
                name: problem.snapshot.name.clone(),
                index: problem.snapshot.index,
            });
            let bytes = lock
                .to_canonical_bytes()
                .map_err(|e| format!("the lock: {e}"))?;
            Ok((
                Answer::Solved {
                    length: len(&bytes),
                },
                bytes,
            ))
        }
        Err(why @ (SolveError::Unsolvable(_) | SolveError::TimedOut(_))) => {
            let bytes = cut(why.to_string()).into_bytes();
            Ok((
                Answer::Unmet {
                    length: len(&bytes),
                },
                bytes,
            ))
        }
        Err(e) => Err(e.to_string()),
    }
}

/// How many bytes `bytes` are.
fn len(bytes: &[u8]) -> u64 {
    bytes.len() as u64
}

/// What says it was cut, at the end of an explanation that was.
const CUT: &str = "\n(cut: the explanation is longer than a solve helper writes)";

/// `text`, cut at a character's end so that it is at most
/// [`MAX_EXPLANATION`] bytes, saying so if it was.
fn cut(mut text: String) -> String {
    if text.len() <= MAX_EXPLANATION {
        return text;
    }
    let end = text.floor_char_boundary(MAX_EXPLANATION - CUT.len());
    text.truncate(end);
    text.push_str(CUT);
    text
}

#[cfg(test)]
mod tests;
