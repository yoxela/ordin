// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

use super::*;
use crate::message::Limits;
use std::fs::File;
use std::sync::Arc;

fn nothing(_: &Arc<Session>) -> Result<(), String> {
    Ok(())
}

const ROLES: &[Role] = &[
    Role {
        name: "compute",
        kind: Kinds::Compute,
        run: nothing,
    },
    Role {
        name: "write",
        kind: Kinds::WriteInto,
        run: nothing,
    },
];

fn start(role: &str, confinement: Confinement, fds: u32) -> Start {
    Start {
        protocol: PROTOCOL,
        role: role.to_owned(),
        confinement,
        limits: Limits::default(),
        fds,
    }
}

fn dir() -> OwnedFd {
    File::open(env::temp_dir()).unwrap().into()
}

#[test]
fn a_start_that_fits_its_role_is_taken() {
    let role = check(
        &start("compute", Confinement::Compute, 0),
        "compute",
        ROLES,
        &[],
    )
    .unwrap();
    assert_eq!(role.name, "compute");
    let handed = [dir()];
    let role = check(
        &start("write", Confinement::WriteInto, 1),
        "write",
        ROLES,
        &handed,
    )
    .unwrap();
    assert_eq!(role.name, "write");
}

#[test]
fn a_start_that_doesnt_is_refused_with_the_reason() {
    let file: OwnedFd = tempfile::tempfile().unwrap().into();
    let handed = [dir()];
    let cases: Vec<(Start, &str, Vec<OwnedFd>, &str)> = vec![
        (
            Start {
                protocol: PROTOCOL + 1,
                ..start("compute", Confinement::Compute, 0)
            },
            "compute",
            vec![],
            "is for protocol 2, and this helper speaks 1",
        ),
        (
            start("write", Confinement::Compute, 0),
            "compute",
            vec![],
            "started for the role \"compute\", and the start is for \"write\"",
        ),
        (
            start("other", Confinement::Compute, 0),
            "other",
            vec![],
            "has no role \"other\"",
        ),
        (
            start("compute", Confinement::WriteInto, 0),
            "compute",
            vec![],
            "is confined as Compute, and the start asks for WriteInto",
        ),
        (
            start("compute", Confinement::Compute, 1),
            "compute",
            vec![],
            "counts 1 descriptors, and 0 came",
        ),
        (
            start("write", Confinement::WriteInto, 1),
            "write",
            vec![file],
            "the first descriptor isn't one",
        ),
        (
            start("write", Confinement::WriteInto, 0),
            "write",
            vec![],
            "the first descriptor isn't one",
        ),
    ];
    for (start, name, fds, says) in cases {
        let error = check(&start, name, ROLES, &fds).unwrap_err();
        assert!(error.contains(says), "{error}");
    }
    drop(handed);
}

#[test]
fn refusing_sends_the_reason() {
    let (a, b) = UnixStream::pair().unwrap();
    let (a, b) = (Channel::new(a), Channel::new(b));
    assert_eq!(refuse(&a, "a reason"), Err(()));
    let (outcome, _): (Outcome<Ready>, _) = b.recv(0).unwrap();
    assert_eq!(outcome, Outcome::Failed("a reason".to_owned()));
}

#[test]
fn a_session_answers_with_an_outcome() {
    let (a, b) = UnixStream::pair().unwrap();
    let (a, b) = (Channel::new(a), Channel::new(b));
    let handed = vec![dir()];
    let session = Session { channel: a, handed };
    assert_eq!(session.handed().len(), 1);
    session.send(&"answer", &[]).unwrap();
    let (outcome, _): (Outcome<String>, _) = b.recv(0).unwrap();
    assert_eq!(outcome, Outcome::Ok("answer".to_owned()));
    b.send(&"question", &[]).unwrap();
    let (question, _): (String, _) = session.recv(0).unwrap();
    assert_eq!(question, "question");
}

#[test]
fn a_session_answers_as_ok_and_takes_what_it_is_sent() {
    let (helper, ordind) = UnixStream::pair().unwrap();
    let handed = vec![dir()];
    let session = Session::new(Channel::new(helper), handed);
    assert_eq!(session.handed().len(), 1);
    let ordind = Channel::new(ordind);
    ordind.send(&"asked", &[]).unwrap();
    let (asked, fds): (String, Vec<OwnedFd>) = session.recv(0).unwrap();
    assert_eq!((asked.as_str(), fds.len()), ("asked", 0));
    let lent = dir();
    session.send(&"answered", &[lent.as_fd()]).unwrap();
    let (answer, fds): (Outcome<String>, Vec<OwnedFd>) = ordind.recv(1).unwrap();
    assert_eq!(answer, Outcome::Ok("answered".to_owned()));
    assert_eq!(fds.len(), 1);
}
