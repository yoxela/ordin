// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! `ordin-api`'s own client, asking the real server.

use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use ordin_api::{Client, ClientError, ErrorKind, Gc, JobResult, List, State};

use super::*;

fn client(d: &Daemon) -> Client {
    Client::connect_to(&d.dir.path().join("socket")).unwrap()
}

fn refused<T: std::fmt::Debug>(r: std::result::Result<T, ClientError>) -> ErrorKind {
    match r {
        Err(ClientError::Refused(e)) => e.kind().unwrap(),
        other => panic!("{other:?}"),
    }
}

#[test]
fn it_reads_what_the_raw_protocol_says() {
    let d = Daemon::start(|_| {});
    let (mut c, mut raw) = (client(&d), d.connect());
    let none = json!({});
    for (typed, method, params) in [
        (
            serde_json::to_value(c.version().unwrap()),
            "v1.version",
            &none,
        ),
        (
            serde_json::to_value(c.status().unwrap()),
            "v1.status",
            &none,
        ),
        (
            serde_json::to_value(c.list(List::default()).unwrap()),
            "v1.list",
            &none,
        ),
        (
            serde_json::to_value(
                c.list(List {
                    generation: Some(1),
                })
                .unwrap(),
            ),
            "v1.list",
            &json!({"generation": 1}),
        ),
    ] {
        assert_eq!(typed.unwrap(), raw.result(method, params), "{method}");
    }
    let missing = List {
        generation: Some(9),
    };
    assert_eq!(refused(c.list(missing)), ErrorKind::NoSuchGeneration);
    // A refusal leaves the connection as it was.
    assert!(c.jobs().unwrap().is_empty());
}

#[test]
fn it_starts_a_job_and_follows_it_to_its_end() {
    let d = Daemon::start(|_| {});
    let mut c = client(&d);
    let started = c.gc(Gc {
        keep: Some(1),
        ..Gc::default()
    });
    let started = started.unwrap();
    assert_eq!(started.state, State::Running);
    let mut seen = Vec::new();
    let end = c.follow(started.job, |job| seen.push(job.clone())).unwrap();
    assert_eq!(end.state, State::Done);
    assert_eq!(seen.first(), Some(&started));
    assert_eq!(seen.last(), Some(&end));
    let Some(JobResult::Gc(gc)) = &end.result else {
        panic!("{end:?}");
    };
    assert_eq!((gc.removed.as_slice(), gc.dry_run), (&[1, 2][..], false));
    assert_eq!(c.jobs().unwrap(), std::slice::from_ref(&end));
    // Followed once it has ended, it has only its end to say.
    let mut seen = Vec::new();
    let again = c.follow(end.job, |job| seen.push(job.clone())).unwrap();
    assert_eq!((again, seen), (end.clone(), vec![end]));
}

#[test]
fn it_can_ask_other_things_while_a_job_runs() {
    let d = Daemon::start(|_| {});
    let held = d.hold();
    let mut c = client(&d);
    let job = c.gc(Gc::default()).unwrap().job;
    // Updates of the job come between these answers.
    let busy = match c.gc(Gc::default()) {
        Err(ClientError::Refused(e)) => e,
        other => panic!("{other:?}"),
    };
    assert_eq!(
        (busy.kind(), busy.data.job),
        (Some(ErrorKind::Busy), Some(job))
    );
    assert_eq!(c.status().unwrap().generations.len(), 3);
    // Another client may cancel it, and this one sees that.
    client(&d).cancel(job).unwrap();
    let end = c.follow(job, |_| {}).unwrap();
    assert_eq!((end.state, end.result), (State::Cancelled, None));
    drop(held);
}

/// Stands between a client and a daemon, and can cut them off.
struct Proxy {
    dir: tempfile::TempDir,
    /// The daemon's socket, and every stream there is.
    state: Arc<Mutex<(PathBuf, Vec<UnixStream>)>>,
}

impl Proxy {
    fn to(d: &Daemon) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let listener = StdListener::bind(dir.path().join("socket")).unwrap();
        let state = Arc::new(Mutex::new((d.dir.path().join("socket"), Vec::new())));
        let shared = Arc::clone(&state);
        // It ends with the test's process.
        std::thread::spawn(move || {
            for near in listener.incoming() {
                let near = near.unwrap();
                let mut state = shared.lock().unwrap();
                let far = UnixStream::connect(&state.0).unwrap();
                for (from, to) in [(&near, &far), (&far, &near)] {
                    let (mut from, mut to) = (from.try_clone().unwrap(), to.try_clone().unwrap());
                    state.1.push(from.try_clone().unwrap());
                    std::thread::spawn(move || {
                        let _ = std::io::copy(&mut from, &mut to);
                        let _ = to.shutdown(Shutdown::Write);
                    });
                }
            }
        });
        Self { dir, state }
    }

    fn client(&self) -> Client {
        Client::connect_to(&self.dir.path().join("socket")).unwrap()
    }

    fn cut(&self) {
        for stream in self.state.lock().unwrap().1.drain(..) {
            let _ = stream.shutdown(Shutdown::Both);
        }
    }
}

#[test]
fn it_picks_a_job_up_again_after_losing_the_connection() {
    let d = Daemon::start(|_| {});
    let mut held = Some(d.hold());
    let proxy = Proxy::to(&d);
    let mut c = proxy.client();
    // Generation 1's package isn't in the store: keeping it would fail.
    let keep = Some(1);
    let how = Gc {
        keep,
        ..Gc::default()
    };
    let job = c.gc(how).unwrap().job;
    let mut waiting = 0;
    let end = c.follow(job, |now| {
        if now.stage.as_deref() == Some("waiting") {
            waiting += 1;
            if waiting <= 2 {
                proxy.cut();
            } else {
                held = None;
            }
        }
    });
    let end = end.unwrap();
    assert_eq!((end.job, end.state), (job, State::Done));
    assert_eq!(waiting, 3);
    // It was one collection all along.
    assert_eq!(c.jobs().unwrap(), [end]);
}

#[test]
fn a_daemon_that_restarted_has_forgotten_the_job() {
    let (d, other) = (Daemon::start(|_| {}), Daemon::start(|_| {}));
    let _held = d.hold();
    let proxy = Proxy::to(&d);
    let mut c = proxy.client();
    let job = c.gc(Gc::default()).unwrap().job;
    proxy.state.lock().unwrap().0 = other.dir.path().join("socket");
    proxy.cut();
    let e = c.follow(job, |_| {}).unwrap_err();
    assert!(matches!(e, ClientError::Forgotten(j) if j == job), "{e:?}");
    // The new connection is good for other questions, and the change was
    // not asked for again.
    assert!(c.jobs().unwrap().is_empty());
}

#[test]
fn a_call_is_never_sent_twice() {
    let d = Daemon::start(|_| {});
    let proxy = Proxy::to(&d);
    let mut c = proxy.client();
    c.version().unwrap();
    proxy.cut();
    for _ in 0..2 {
        let e = c.gc(Gc::default()).unwrap_err();
        assert!(matches!(e, ClientError::Closed), "{e:?}");
    }
    assert!(client(&d).jobs().unwrap().is_empty());
}

#[test]
fn a_stopping_daemon_tells_the_client_how_its_job_ended() {
    let mut d = Daemon::start(|_| {});
    let _held = d.hold();
    let mut c = client(&d);
    let job = c.gc(Gc::default()).unwrap().job;
    let end = c.follow(job, |now| {
        if now.stage.as_deref() == Some("waiting") {
            d.stop();
        }
    });
    assert_eq!(end.unwrap().state, State::Cancelled);
}

#[test]
fn one_connection_too_many_is_told_so() {
    let d = Daemon::start(|c| c.limits.admins = 1);
    let first = client(&d);
    let mut second = client(&d);
    assert_eq!(refused(second.status()), ErrorKind::TooManyConnections);
    let e = second.status().unwrap_err();
    assert!(matches!(e, ClientError::Closed), "{e:?}");
    drop(first);
}
