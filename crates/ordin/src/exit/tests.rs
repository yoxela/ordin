// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

use std::io;
use std::path::PathBuf;

use ordin_api::{ClientError, ErrorKind, JobId, NotAJobId, RpcError};

use super::*;

/// Every code.
const CODES: [u8; 15] = [
    OK,
    FAILED,
    USAGE,
    CORRUPT,
    UNSIGNED,
    WARNINGS,
    UNTRUSTED,
    UNSOLVABLE,
    UNOWNED,
    REFUSED,
    BUSY,
    UNREACHABLE,
    CANCELLED,
    PLAN_AGAIN,
    STAGED,
];

#[test]
fn the_readme_lists_every_code_once_and_no_other() {
    let readme = include_str!("../../README.md");
    let start = readme.find("## Exit codes").unwrap();
    let rows: Vec<u8> = readme[start..]
        .lines()
        .skip_while(|l| !l.starts_with("| Code"))
        .skip(2)
        .take_while(|l| l.starts_with('|'))
        .map(|l| l.split('|').nth(1).unwrap().trim().parse().unwrap())
        .collect();
    let mut want = CODES.to_vec();
    want.sort_unstable();
    want.dedup();
    assert_eq!(rows, want);
    // 4 is the only code with two meanings, one per command.
    assert_eq!(want.len(), CODES.len() - 1);
    assert_eq!(UNSIGNED, WARNINGS);
}

fn refused(kind: ErrorKind) -> anyhow::Error {
    ClientError::Refused(RpcError::new(kind, "no")).into()
}

#[test]
fn what_the_daemon_said_decides() {
    for kind in ErrorKind::ALL {
        let want = match kind {
            ErrorKind::Forbidden | ErrorKind::AuthorizationRequired => REFUSED,
            ErrorKind::Busy => BUSY,
            ErrorKind::Unsolvable => UNSOLVABLE,
            ErrorKind::NoSuchPlan | ErrorKind::PlanStale => PLAN_AGAIN,
            ErrorKind::AlreadyStaged => STAGED,
            ErrorKind::Stopping | ErrorKind::TooManyConnections => UNREACHABLE,
            _ => FAILED,
        };
        assert_eq!(of(&refused(kind)), want, "{kind:?}");
        // However deep in the chain it is.
        assert_eq!(of(&refused(kind).context("asking")), want, "{kind:?}");
    }
    let mut odd = RpcError::new(ErrorKind::Busy, "no");
    odd.data.kind = "newer".to_owned();
    assert_eq!(of(&ClientError::Refused(odd).into()), FAILED);
    let connect = ClientError::Connect {
        path: PathBuf::from("/x"),
        error: io::Error::from(io::ErrorKind::NotFound),
    };
    assert_eq!(of(&connect.into()), UNREACHABLE);
    for other in [
        ClientError::Closed,
        ClientError::TimedOut,
        ClientError::Io(io::Error::from(io::ErrorKind::BrokenPipe)),
        ClientError::Forgotten(JobId::from_bytes([1; 16])),
    ] {
        assert_eq!(of(&other.into()), FAILED);
    }
}

#[test]
fn a_cancelled_job_and_anything_else() {
    let job = JobId::from_bytes([7; 16]);
    let e: anyhow::Error = Cancelled(job).into();
    assert_eq!(of(&e), CANCELLED);
    assert_eq!(of(&e.context("following")), CANCELLED);
    assert_eq!(
        Cancelled(job).to_string(),
        format!("job {job} was cancelled before it changed anything")
    );
    assert_eq!(of(&anyhow::anyhow!("no store")), FAILED);
    assert_eq!(of(&anyhow::Error::from(NotAJobId)), FAILED);
}
