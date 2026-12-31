// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! The client against a daemon that misbehaves. `ordind`'s own tests have
//! it ask the real one.

use std::os::unix::net::UnixListener;
use std::thread::JoinHandle;

use serde_json::{Value, json};

use super::*;

/// Long enough that only a hang reaches it.
const HANG: Duration = Duration::from_secs(10);

/// One connection, as the fake daemon has it.
struct Peer(BufReader<UnixStream>);

impl Peer {
    /// The next request.
    fn asked(&mut self) -> Value {
        let mut line = String::new();
        self.0.read_line(&mut line).unwrap();
        serde_json::from_str(&line).unwrap()
    }

    /// Writes `line`; the client may have gone.
    fn say(&mut self, line: &str) {
        let _ = self.0.get_mut().write_all(format!("{line}\n").as_bytes());
    }

    /// Reads a request and answers it with `result`.
    fn answer(&mut self, method: &str, result: &Value) {
        let request = self.asked();
        assert_eq!(request["method"], method);
        let id = &request["id"];
        self.say(&json!({"jsonrpc": "2.0", "id": id, "result": result}).to_string());
    }

    /// Reads a request and refuses it.
    fn refuse(&mut self, kind: ErrorKind) {
        let id = serde_json::from_value(self.asked()["id"].clone()).unwrap();
        self.say(crate::error_line(Some(&id), &RpcError::new(kind, "no")).trim_end());
    }

    fn update(&mut self, job: &Job) {
        self.say(crate::update_line(job).unwrap().trim_end());
    }

    /// Waits until the client is gone.
    fn gone(mut self) {
        let mut rest = Vec::new();
        let _ = io::Read::read_to_end(&mut self.0, &mut rest);
        assert!(rest.is_empty(), "{}", String::from_utf8_lossy(&rest));
    }
}

/// A daemon whose connections go as `script` says, one after another.
struct Fake {
    dir: tempfile::TempDir,
    thread: JoinHandle<()>,
}

type Part = Box<dyn FnOnce(Peer) + Send>;

impl Fake {
    fn new(script: Vec<Part>) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let listener = UnixListener::bind(dir.path().join("s")).unwrap();
        let thread = std::thread::spawn(move || {
            for part in script {
                let (stream, _) = listener.accept().unwrap();
                stream.set_read_timeout(Some(HANG)).unwrap();
                part(Peer(BufReader::new(stream)));
            }
        });
        Self { dir, thread }
    }

    /// A client that waits only a moment before it connects again.
    fn client(&self) -> Client {
        let mut c = Client::connect_to(&self.dir.path().join("s")).unwrap();
        c.pause = Duration::from_millis(1);
        c.answer = HANG;
        c
    }

    /// Checks that all of the script happened.
    fn done(self) {
        self.thread.join().unwrap();
    }
}

fn part(f: impl FnOnce(Peer) + Send + 'static) -> Part {
    Box::new(f)
}

fn job(state: State) -> Job {
    Job {
        job: JobId::from_bytes([7; 16]),
        method: "v1.gc".to_owned(),
        owner: 0,
        state,
        stage: None,
        cancellable: false,
        result: None,
        error: None,
    }
}

fn at(stage: &str) -> Job {
    Job {
        stage: Some(stage.to_owned()),
        ..job(State::Running)
    }
}

#[test]
fn an_answer_that_makes_no_sense_closes_the_connection() {
    let failure = crate::error_line(Some(&Id::Number(9)), &RpcError::new(ErrorKind::Busy, "no"));
    for (line, why) in [
        ("hello", "expected value"),
        ("{}", "missing field"),
        (r#"{"jsonrpc":"2.0","id":2,"result":{}}"#, "something else"),
        (
            r#"{"jsonrpc":"2.0","id":"1","result":{}}"#,
            "something else",
        ),
        (failure.trim_end(), "something else"),
        (
            r#"{"jsonrpc":"2.0","id":1,"result":{"version":1}}"#,
            "v1.version: invalid type",
        ),
    ] {
        let said = line.to_owned();
        let fake = Fake::new(vec![part(move |mut p| {
            assert_eq!(p.asked()["id"], 1);
            p.say(&said);
            p.gone();
        })]);
        let mut c = fake.client();
        let e = c.version().unwrap_err();
        assert!(matches!(e, ClientError::Nonsense(_)), "{line}: {e:?}");
        assert!(e.to_string().contains(why), "{line}: {e}");
        // The message holds the cause, which isn't given again as its source.
        assert!(std::error::Error::source(&e).is_none(), "{line}");
        assert!(matches!(c.version(), Err(ClientError::Closed)), "{line}");
        fake.done();
    }
}

#[test]
fn what_it_doesnt_know_is_ignored() {
    let result = json!({"version": "9", "methods": [], "later": 1});
    let fake = Fake::new(vec![part(move |mut p| {
        p.say(r#"{"jsonrpc":"2.0","method":"v9.news","params":7}"#);
        // Of a job that this client doesn't follow.
        p.update(&at("x"));
        p.answer("v1.version", &result);
        p.answer("v1.gc", &json!(job(State::Running)));
        p.say(r#"{"jsonrpc":"2.0","method":"v9.news"}"#);
        let other = Job {
            job: JobId::from_bytes([8; 16]),
            ..job(State::Failed)
        };
        p.update(&other);
        p.update(&job(State::Done));
    })]);
    let mut c = fake.client();
    assert_eq!(c.version().unwrap().version, "9");
    assert!(c.followed.is_empty());
    let id = c.gc(Gc::default()).unwrap().job;
    assert_eq!(c.follow(id, |_| {}).unwrap(), job(State::Done));
    assert!(c.followed.is_empty());
    fake.done();
}

#[test]
fn a_plan_is_applied_by_its_digest_and_followed_as_a_job() {
    let plan = ordin_core::Digest::blake3(b"a plan");
    let fake = Fake::new(vec![part(move |mut p| {
        let asked = p.asked();
        assert_eq!(asked["method"], "v1.apply");
        assert_eq!(
            asked["params"],
            json!({"plan": plan.to_string(), "interactive": true})
        );
        let id = Id::Number(1);
        p.say(
            crate::reply_line(&id, &job(State::Running))
                .unwrap()
                .trim_end(),
        );
        p.update(&job(State::Done));
    })]);
    let mut c = fake.client();
    let started = c
        .apply(Apply {
            plan,
            interactive: true,
        })
        .unwrap();
    assert_eq!(started.state, State::Running);
    assert_eq!(c.follow(started.job, |_| {}).unwrap(), job(State::Done));
    fake.done();
}

#[test]
fn updates_that_come_before_an_answer_arent_lost() {
    let fake = Fake::new(vec![part(|mut p| {
        p.answer("v1.gc", &json!(job(State::Running)));
        p.update(&at("a"));
        p.update(&job(State::Done));
        p.answer("v1.job.list", &json!({"jobs": []}));
    })]);
    let mut c = fake.client();
    let id = c.gc(Gc::default()).unwrap().job;
    c.jobs().unwrap();
    let mut seen = Vec::new();
    c.follow(id, |j| seen.push(j.clone())).unwrap();
    assert_eq!(seen, [job(State::Done)]);
    fake.done();
}

#[test]
fn an_answer_has_a_time_to_come_and_a_person_has_longer() {
    let moment = Duration::from_millis(60);
    // Bytes that trickle in don't make it wait longer.
    let fake = Fake::new(vec![part(move |mut p| {
        p.asked();
        while p.0.get_mut().write_all(b" ").is_ok() {
            std::thread::sleep(moment / 6);
        }
    })]);
    let mut c = fake.client();
    c.answer = moment;
    let start = Instant::now();
    let e = c.gc(Gc::default()).unwrap_err();
    assert!(matches!(e, ClientError::TimedOut), "{e:?}");
    assert!(start.elapsed() >= moment && start.elapsed() < HANG);
    assert!(matches!(c.jobs(), Err(ClientError::Closed)));
    fake.done();

    let fake = Fake::new(vec![part(move |mut p| {
        assert_eq!(p.asked()["params"]["interactive"], true);
        std::thread::sleep(moment * 3);
        let id = Id::Number(1);
        p.say(
            crate::reply_line(&id, &job(State::Running))
                .unwrap()
                .trim_end(),
        );
        // Nor does a job that takes long run into that limit.
        std::thread::sleep(moment * 3);
        p.update(&job(State::Done));
    })]);
    let mut c = fake.client();
    c.answer = moment;
    let interactive = Gc {
        interactive: true,
        ..Gc::default()
    };
    let id = c.gc(interactive).unwrap().job;
    assert_eq!(c.follow(id, |_| {}).unwrap().state, State::Done);
    fake.done();
}

#[test]
fn a_daemon_that_says_nothing_isnt_waited_for() {
    // It hangs up in the end, which a client that waits would see.
    let fake = Fake::new(vec![part(|mut p| {
        p.asked();
        p.gone();
    })]);
    let mut c = fake.client();
    c.answer = Duration::from_millis(60);
    let e = c.version().unwrap_err();
    assert!(matches!(e, ClientError::TimedOut), "{e:?}");
    fake.done();
}

#[test]
fn a_line_has_a_limit() {
    for (more, fits) in [(0, true), (1, false)] {
        let fake = Fake::new(vec![part(move |mut p| {
            p.asked();
            let line = r#"{"jsonrpc":"2.0","id":1,"result":{"jobs":[]}}"#;
            p.say(&(line.to_owned() + &" ".repeat(MAX_REPLY + more - line.len())));
        })]);
        let mut c = fake.client();
        let r = c.jobs();
        if fits {
            assert!(r.unwrap().is_empty());
        } else {
            let e = r.unwrap_err().to_string();
            assert!(e.ends_with("it is longer than 4194304 bytes"), "{e}");
        }
        drop(c);
        fake.done();
    }
}

#[test]
fn a_connection_that_ends_in_the_middle_of_a_line_is_closed() {
    let fake = Fake::new(vec![part(|mut p| {
        p.asked();
        let whole = br#"{"jsonrpc":"2.0","id":1,"result":{"jobs":[]}}"#;
        p.0.get_mut().write_all(whole).unwrap();
    })]);
    let e = fake.client().jobs().unwrap_err();
    assert!(matches!(e, ClientError::Closed), "{e:?}");
    fake.done();
}

#[test]
fn a_job_is_picked_up_until_the_daemon_stays_away() {
    let hang_up = || part(|mut p| drop(p.asked()));
    let mut script = vec![part(|mut p| {
        p.answer("v1.gc", &json!(job(State::Running)));
        p.update(&at("a"));
        // The daemon may say why it closes a connection.
        p.say(crate::error_line(None, &RpcError::new(ErrorKind::Stopping, "no")).trim_end());
    })];
    script.push(part(|mut p| p.refuse(ErrorKind::Stopping)));
    script.push(part(|mut p| p.refuse(ErrorKind::TooManyConnections)));
    script.extend([hang_up(), hang_up()]);
    // Each time it is picked up, it may be lost as often again.
    script.push(part(|mut p| p.answer("v1.job.watch", &json!(at("b")))));
    script.extend((0..PICK_UPS).map(|_| hang_up()));
    let fake = Fake::new(script);
    let mut c = fake.client();
    let id = c.gc(Gc::default()).unwrap().job;
    let mut stages = Vec::new();
    let e = c.follow(id, |j| stages.push(j.stage.clone().unwrap_or_default()));
    assert!(matches!(e, Err(ClientError::Closed)), "{e:?}");
    assert_eq!(stages, ["", "a", "b"]);
    fake.done();
    // Now nobody listens.
    let dir = tempfile::tempdir().unwrap();
    c.path = dir.path().join("none");
    let e = c.pick_up(id, ClientError::Closed).unwrap_err();
    assert!(matches!(e, ClientError::Connect { .. }), "{e:?}");
}

#[test]
fn a_job_the_daemon_no_longer_knows_is_forgotten() {
    let fake = Fake::new(vec![
        part(|mut p| p.answer("v1.gc", &json!(job(State::Running)))),
        part(|mut p| p.refuse(ErrorKind::NoSuchJob)),
    ]);
    let mut c = fake.client();
    let id = c.gc(Gc::default()).unwrap().job;
    let e = c.follow(id, |_| {}).unwrap_err();
    assert!(matches!(e, ClientError::Forgotten(of) if of == id), "{e:?}");
    fake.done();
}

#[test]
fn a_daemon_that_hung_up_may_have_said_why() {
    let fake = Fake::new(vec![part(|mut p| {
        p.say(
            crate::error_line(None, &RpcError::new(ErrorKind::TooManyConnections, "no")).trim_end(),
        );
    })]);
    let mut c = fake.client();
    // It is gone before anything is asked, so the request can't be sent.
    fake.done();
    let e = c.version().unwrap_err();
    assert!(
        matches!(&e, ClientError::Refused(r) if r.kind() == Some(ErrorKind::TooManyConnections)),
        "{e:?}"
    );
    assert!(matches!(c.version(), Err(ClientError::Closed)));
}

#[test]
fn a_daemon_that_reads_nothing_isnt_waited_for() {
    let (done, wait) = std::sync::mpsc::channel::<()>();
    let fake = Fake::new(vec![part(move |p| {
        let _ = wait.recv();
        drop(p);
    })]);
    let mut c = fake.client();
    let stream = c.stream.as_mut().unwrap().get_mut();
    stream.set_nonblocking(true).unwrap();
    while stream.write(&[b' '; 4096]).is_ok() {}
    while stream.write(b" ").is_ok() {}
    stream.set_nonblocking(false).unwrap();
    let moment = Duration::from_millis(20);
    stream.set_write_timeout(Some(moment)).unwrap();
    let e = c.version().unwrap_err();
    assert!(matches!(e, ClientError::TimedOut), "{e:?}");
    assert!(matches!(c.version(), Err(ClientError::Closed)));
    drop(done);
    fake.done();
}

/// Reads that go as they are listed, and then the end.
struct Reads(std::collections::VecDeque<io::Result<&'static [u8]>>);

impl io::Read for Reads {
    fn read(&mut self, into: &mut [u8]) -> io::Result<usize> {
        let some = self.0.pop_front().unwrap_or(Ok(b""))?;
        into[..some.len()].copy_from_slice(some);
        Ok(some.len())
    }
}

#[test]
fn a_signal_doesnt_end_a_read_but_an_error_does() {
    let read = |reads: Vec<io::Result<&'static [u8]>>| {
        line(
            &mut BufReader::new(Reads(reads.into())),
            |_, _| Ok(()),
            None,
        )
    };
    let signal = || Err(io::ErrorKind::Interrupted.into());
    let got = read(vec![signal(), Ok(b"a"), signal(), Ok(b"b\nc")]);
    assert_eq!(got.unwrap(), b"ab");
    let e = read(vec![Ok(b"a"), Err(io::Error::other("why")), Ok(b"\n")]).unwrap_err();
    assert!(
        matches!(&e, ClientError::Io(e) if e.to_string() == "why"),
        "{e:?}"
    );
}

#[test]
fn only_a_lost_connection_is_worth_another() {
    for (line, answers) in [
        ("nonsense", false),
        (r#"{"jsonrpc":"2.0","id":5,"result":1}"#, true),
    ] {
        let fake = Fake::new(vec![part(move |mut p| {
            p.answer("v1.gc", &json!(job(State::Running)));
            p.say(line);
            p.gone();
        })]);
        let mut c = fake.client();
        let id = c.gc(Gc::default()).unwrap().job;
        let e = c.follow(id, |_| {}).unwrap_err();
        assert!(matches!(e, ClientError::Nonsense(_)), "{e:?}");
        assert_eq!(e.to_string().ends_with("an answer to nothing"), answers);
        fake.done();
    }
    // A refusal when it is picked up is the end, too.
    let fake = Fake::new(vec![
        part(|mut p| p.answer("v1.gc", &json!(job(State::Running)))),
        part(|mut p| p.refuse(ErrorKind::Failed)),
        part(|mut p| p.refuse(ErrorKind::NoSuchJob)),
    ]);
    let mut c = fake.client();
    let id = c.gc(Gc::default()).unwrap().job;
    let e = c.follow(id, |_| {}).unwrap_err();
    assert!(matches!(&e, ClientError::Refused(r) if r.kind() == Some(ErrorKind::Failed)));
    // A job it was never told of isn't one the daemon has forgotten.
    let mut c = fake.client();
    let e = c.follow(id, |_| {}).unwrap_err();
    assert!(matches!(&e, ClientError::Refused(r) if r.kind() == Some(ErrorKind::NoSuchJob)));
    fake.done();
}

#[test]
fn errors_say_what_happened() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("none");
    let e = Client::connect_to(&path).unwrap_err().to_string();
    let start = format!("can't connect to ordind at {}: ", path.display());
    assert!(e.starts_with(&start), "{e}");
    let id = JobId::from_bytes([7; 16]);
    for (e, text) in [
        (
            ClientError::from(RpcError::new(ErrorKind::Failed, "why")),
            "why".to_owned(),
        ),
        (
            ClientError::Forgotten(id),
            format!("ordind no longer knows job {id}: how it ended isn't known"),
        ),
        (
            failed(io::ErrorKind::ConnectionReset.into()),
            "ordind closed the connection".to_owned(),
        ),
        (
            failed(io::ErrorKind::TimedOut.into()),
            "ordind didn't answer in time".to_owned(),
        ),
        (
            failed(io::Error::other("why")),
            "the connection to ordind failed: why".to_owned(),
        ),
    ] {
        assert_eq!(e.to_string(), text);
    }
    assert!(ClientError::Io(io::Error::other("")).lost());
    assert!(!ClientError::TimedOut.lost());
}
