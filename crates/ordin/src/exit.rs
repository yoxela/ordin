// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! The exit codes, every one of them: the README's table lists the same.
//! Each keeps its meaning once released.

use ordin_api::{ClientError, ErrorKind};

/// The command did what it was asked.
pub const OK: u8 = 0;
/// It couldn't: the error says why.
pub const FAILED: u8 = 1;
/// The command line itself is wrong.
pub const USAGE: u8 = 2;
/// `ordin verify`: a package that isn't intact, or a damaged store.
pub const CORRUPT: u8 = 3;
/// `ordin verify`: an intact package with no signature.
pub const UNSIGNED: u8 = 4;
/// `ordin lint`: warnings remain.
pub const WARNINGS: u8 = 4;
/// `ordin verify`: an intact package signed by no trusted key.
pub const UNTRUSTED: u8 = 5;
/// `ordin resolve`, `ordin install`, `ordin image` and `ordin plan`: the
/// request can't be met.
pub const UNSOLVABLE: u8 = 6;
/// `ordin owns`: a path is from no package.
pub const UNOWNED: u8 = 7;
/// The daemon refused: polkit, or the daemon itself, didn't allow it.
pub const REFUSED: u8 = 8;
/// The daemon is busy with another change.
pub const BUSY: u8 = 9;
/// The daemon can't be reached, or is stopping or full and can't take a
/// call now.
pub const UNREACHABLE: u8 = 10;
/// The job was cancelled before it changed anything.
pub const CANCELLED: u8 = 11;
/// `ordin apply`: the plan is gone, or no longer holds: plan again.
pub const PLAN_AGAIN: u8 = 12;
/// `ordin apply`: a generation is staged already, to be committed or
/// rejected first.
pub const STAGED: u8 = 13;

/// A job that was cancelled.
#[derive(Debug)]
pub struct Cancelled(pub ordin_api::JobId);

impl std::fmt::Display for Cancelled {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "job {} was cancelled before it changed anything", self.0)
    }
}

impl std::error::Error for Cancelled {}

/// The exit code for `e`: what the daemon said, if it said anything, and
/// otherwise [`FAILED`].
pub fn of(e: &anyhow::Error) -> u8 {
    for cause in e.chain() {
        if cause.is::<Cancelled>() {
            return CANCELLED;
        }
        if let Some(e) = cause.downcast_ref::<ClientError>() {
            return of_client(e);
        }
    }
    FAILED
}

fn of_client(e: &ClientError) -> u8 {
    match e {
        ClientError::Connect { .. } => UNREACHABLE,
        ClientError::Refused(e) => match e.kind() {
            Some(ErrorKind::Forbidden | ErrorKind::AuthorizationRequired) => REFUSED,
            Some(ErrorKind::Busy) => BUSY,
            Some(ErrorKind::Unsolvable) => UNSOLVABLE,
            Some(ErrorKind::NoSuchPlan | ErrorKind::PlanStale) => PLAN_AGAIN,
            Some(ErrorKind::AlreadyStaged) => STAGED,
            Some(ErrorKind::Stopping | ErrorKind::TooManyConnections) => UNREACHABLE,
            _ => FAILED,
        },
        _ => FAILED,
    }
}

#[cfg(test)]
mod tests;
