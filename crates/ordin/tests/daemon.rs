// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! `ordin gc` and `ordin job` (ORD-413) against a daemon that says what
//! each test needs, on a socket of its own: what the CLI asks, what it
//! prints, and the exit code it gives.

#[cfg(test)]
mod daemon {
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::UnixListener;
    use std::path::{Path, PathBuf};
    use std::process::{Command, Output};
    use std::sync::mpsc;
    use std::thread::JoinHandle;
    use std::time::Duration;

    use ordin_api::{
        Call, Collected, ErrorKind, Gc, Id, Job, JobId, JobResult, Jobs, Named, Request, RpcError,
        State, error_line, reply_line, update_line,
    };
    use serde_json::{Value, json};

    /// What the daemon does next.
    enum Step {
        /// Reads a request, which must be this call.
        Expect(Call),
        /// Answers the last request.
        Reply(Value),
        /// Refuses the last request.
        Refuse(RpcError),
        /// Says how a job is now.
        Update(Job),
        /// Closes the connection, and takes the next.
        Hang,
    }

    /// A daemon on a socket in its own directory, doing `steps` in order.
    struct Daemon {
        _dir: tempfile::TempDir,
        socket: PathBuf,
        done: JoinHandle<()>,
        /// Says when every step is done.
        finished: mpsc::Receiver<()>,
    }

    /// How long the daemon waits to be asked what it is to be asked.
    const ASKED: Duration = Duration::from_secs(30);

    fn daemon(steps: Vec<Step>) -> Daemon {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("ordind.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        let (tell, finished) = mpsc::channel();
        let done = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut read = BufReader::new(stream.try_clone().unwrap());
            let mut write = stream;
            let mut id = Id::Number(0);
            for step in steps {
                match step {
                    Step::Expect(call) => {
                        let mut line = String::new();
                        read.read_line(&mut line).unwrap();
                        let request = Request::parse(line.as_bytes()).unwrap();
                        assert_eq!(request.call, call, "{line}");
                        id = request.id;
                    }
                    Step::Reply(result) => {
                        write
                            .write_all(reply_line(&id, &result).unwrap().as_bytes())
                            .unwrap();
                    }
                    Step::Refuse(e) => write
                        .write_all(error_line(Some(&id), &e).as_bytes())
                        .unwrap(),
                    Step::Update(job) => {
                        write
                            .write_all(update_line(&job).unwrap().as_bytes())
                            .unwrap();
                    }
                    Step::Hang => {
                        write.shutdown(std::net::Shutdown::Both).unwrap();
                        let (stream, _) = listener.accept().unwrap();
                        read = BufReader::new(stream.try_clone().unwrap());
                        write = stream;
                    }
                }
            }
            let _ = tell.send(());
        });
        Daemon {
            _dir: dir,
            socket,
            done,
            finished,
        }
    }

    impl Daemon {
        /// Runs `ordin` with `args` and this daemon's socket, and checks
        /// that the daemon did everything it was to do.
        fn ordin(self, args: &[&str]) -> Output {
            let o = run(args, &self.socket);
            // A daemon still waiting for a connection or a request was
            // never asked what it was to be: that fails, never hangs.
            match self.finished.recv_timeout(ASKED) {
                Err(mpsc::RecvTimeoutError::Timeout) => panic!(
                    "the daemon wasn't asked everything: {}{}",
                    text(&o.stdout),
                    text(&o.stderr)
                ),
                // Done, or a step failed: either way it has ended.
                _ => self.done.join().unwrap(),
            }
            o
        }
    }

    fn run(args: &[&str], socket: &Path) -> Output {
        Command::new(env!("CARGO_BIN_EXE_ordin"))
            .args(args)
            .arg("--socket")
            .arg(socket)
            .output()
            .unwrap()
    }

    const ID: &str = "0123456789abcdef0123456789abcdef";

    fn id() -> JobId {
        ID.parse().unwrap()
    }

    fn job(state: State, stage: Option<&str>) -> Job {
        Job {
            job: id(),
            method: "v1.gc".to_owned(),
            owner: 1000,
            state,
            stage: stage.map(str::to_owned),
            cancellable: state == State::Running && stage != Some("removing"),
            result: None,
            error: None,
        }
    }

    fn collected(dry_run: bool) -> Collected {
        Collected {
            bytes: 2048,
            dry_run,
            files: 1,
            kept: vec![3],
            meta: 2,
            removed: vec![1, 2],
        }
    }

    fn done(dry_run: bool) -> Job {
        Job {
            result: Some(JobResult::Gc(collected(dry_run))),
            ..job(State::Done, None)
        }
    }

    fn gc(keep: Option<u32>, dry_run: bool) -> Step {
        Step::Expect(Call::Gc(Gc {
            keep,
            dry_run,
            // The tests' standard input is no terminal.
            interactive: false,
        }))
    }

    fn text(b: &[u8]) -> String {
        String::from_utf8(b.to_vec()).unwrap()
    }

    fn json(o: &Output) -> Value {
        serde_json::from_slice(&o.stdout).unwrap()
    }

    #[test]
    fn gc_asks_the_daemon_and_follows_its_job() {
        let o = daemon(vec![
            gc(None, false),
            Step::Reply(json!(job(State::Running, Some("starting")))),
            Step::Update(job(State::Running, Some("waiting"))),
            // A stage said again isn't said again.
            Step::Update(job(State::Running, Some("waiting"))),
            Step::Update(job(State::Running, Some("removing"))),
            Step::Update(done(false)),
        ])
        .ordin(&["gc"]);
        assert_eq!(o.status.code(), Some(0), "{}", text(&o.stderr));
        assert_eq!(
            text(&o.stdout),
            "kept generations: 3\nremoved generations: 1, 2\n\
             removed 1 file object and 2 metadata objects, 2.0 KiB\n"
        );
        assert_eq!(
            text(&o.stderr),
            format!(
                "ordin: job {ID} started; if this stops, `ordin job watch {ID}` follows it again\n\
                 ordin: job {ID}: starting\n\
                 ordin: job {ID}: waiting for the store's lock\n\
                 ordin: job {ID}: removing\n"
            )
        );
    }

    #[test]
    fn gc_as_json_says_nothing_else() {
        let o = daemon(vec![
            gc(Some(1), true),
            Step::Reply(json!(job(State::Running, Some("reading")))),
            Step::Update(done(true)),
        ])
        .ordin(&["gc", "--keep", "1", "--dry-run", "--json"]);
        assert_eq!(o.status.code(), Some(0));
        assert_eq!(
            text(&o.stdout),
            "{\"bytes\":2048,\"dry_run\":true,\"files\":1,\"kept\":[3],\"meta\":2,\"removed\":[1,2]}"
        );
        assert_eq!(text(&o.stderr), "");
    }

    #[test]
    fn a_job_that_is_done_at_once_is_still_said() {
        let o = daemon(vec![gc(None, true), Step::Reply(json!(done(true)))]).ordin(&[
            "gc",
            "--dry-run",
            "--no-ask-password",
        ]);
        assert_eq!(o.status.code(), Some(0));
        assert!(text(&o.stdout).contains("would remove generations: 1, 2\n"));
    }

    /// Runs `ordin gc` against a daemon that refuses with `e`, as text and
    /// as JSON, and returns the exit code and what it said.
    fn refused(e: &RpcError) -> (i32, String) {
        let o = daemon(vec![gc(None, false), Step::Refuse(e.clone())]).ordin(&["gc", "--json"]);
        let v = json(&o);
        assert_eq!(text(&o.stderr), "");
        let t = daemon(vec![gc(None, false), Step::Refuse(e.clone())]).ordin(&["gc"]);
        assert_eq!(t.status.code(), o.status.code());
        assert_eq!(text(&t.stdout), "");
        let said = text(&t.stderr);
        // The same, but made safe for a terminal.
        let error = v["error"].as_str().unwrap();
        if !error.chars().any(char::is_control) {
            assert_eq!(said, format!("ordin: error: {error}\n"));
        }
        (o.status.code().unwrap(), said)
    }

    #[test]
    fn what_the_daemon_refuses_with_is_its_exit_code() {
        for (kind, code) in [
            (ErrorKind::Forbidden, 8),
            (ErrorKind::AuthorizationRequired, 8),
            (ErrorKind::Stopping, 10),
            (ErrorKind::TooManyConnections, 10),
            (ErrorKind::Internal, 1),
            (ErrorKind::InvalidParams, 1),
        ] {
            let (got, said) = refused(&RpcError::new(kind, "no"));
            assert_eq!(got, code, "{kind:?}");
            assert_eq!(said, "ordin: error: asking ordind to collect garbage: no\n");
        }
        let (got, said) = refused(&RpcError::busy(id()));
        assert_eq!(got, 9);
        assert!(
            said.contains(&format!("another change is running: job {ID}")),
            "{said}"
        );
    }

    #[test]
    fn what_the_daemon_says_is_made_safe_for_a_terminal() {
        let (_, said) = refused(&RpcError::new(ErrorKind::Forbidden, "x\u{1b}[2J\u{202e}y"));
        assert!(said.ends_with(": x\\u{1b}[2J\\u{202e}y\n"), "{said}");
        let o = daemon(vec![
            gc(None, false),
            Step::Refuse(RpcError::new(ErrorKind::Forbidden, "x\u{1b}y")),
        ])
        .ordin(&["gc", "--json"]);
        assert_eq!(
            json(&o)["error"],
            "asking ordind to collect garbage: x\u{1b}y"
        );
        let o = daemon(vec![
            gc(None, false),
            Step::Reply(json!(job(State::Running, Some("\u{1b}]0;owned\u{7}")))),
            Step::Update(Job {
                error: Some("bad\u{1b}[1m".to_owned()),
                ..job(State::Failed, None)
            }),
        ])
        .ordin(&["gc"]);
        let said = text(&o.stderr);
        assert!(said.contains(": \\u{1b}]0;owned\\u{7}\n"), "{said}");
        assert!(
            said.ends_with(&format!("ordin: error: job {ID} failed: bad\\u{{1b}}[1m\n")),
            "{said}"
        );
    }

    #[test]
    fn a_daemon_that_isnt_there_is_unreachable() {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("none.sock");
        for (args, code) in [
            (&["gc"][..], 10),
            (&["gc", "--json"], 10),
            (&["job", "list"], 10),
            (&["job", "watch", ID], 10),
            (&["job", "cancel", ID, "--json"], 10),
        ] {
            let o = run(args, &socket);
            assert_eq!(o.status.code(), Some(code), "{args:?}");
            let said = if args.contains(&"--json") {
                json(&o)["error"].as_str().unwrap().to_owned()
            } else {
                text(&o.stderr)
            };
            assert!(said.contains("can't connect to ordind at "), "{said}");
        }
    }

    #[test]
    fn a_job_that_fails_or_is_cancelled_says_so() {
        let failed = Job {
            error: Some("the store is damaged".to_owned()),
            ..job(State::Failed, None)
        };
        let o = daemon(vec![gc(None, false), Step::Reply(json!(failed))]).ordin(&["gc", "--json"]);
        assert_eq!(o.status.code(), Some(1));
        assert_eq!(
            json(&o)["error"],
            format!("job {ID} failed: the store is damaged")
        );
        let silent = job(State::Failed, None);
        let o = daemon(vec![gc(None, false), Step::Reply(json!(silent))]).ordin(&["gc", "--json"]);
        assert_eq!(
            json(&o)["error"],
            format!("job {ID} failed: ordind didn't say why")
        );
        let o = daemon(vec![
            gc(None, false),
            Step::Reply(json!(job(State::Running, None))),
            Step::Update(job(State::Cancelled, None)),
        ])
        .ordin(&["gc"]);
        assert_eq!(o.status.code(), Some(11));
        assert!(text(&o.stderr).ends_with(&format!(
            "ordin: error: job {ID} was cancelled before it changed anything\n"
        )));
    }

    #[test]
    fn a_result_of_another_kind_isnt_a_collection() {
        let mut other = serde_json::Map::new();
        other.insert("apply".to_owned(), json!({"generation": 4}));
        let odd = Job {
            result: Some(JobResult::Other(other)),
            ..job(State::Done, None)
        };
        let o = daemon(vec![gc(None, false), Step::Reply(json!(odd))]).ordin(&["gc", "--json"]);
        assert_eq!(o.status.code(), Some(1));
        assert_eq!(
            json(&o)["error"],
            format!("job {ID} ended without a collection's result")
        );
    }

    #[test]
    fn a_lost_connection_is_picked_up_again() {
        let o = daemon(vec![
            gc(None, false),
            Step::Reply(json!(job(State::Running, Some("reading")))),
            Step::Hang,
            Step::Expect(Call::JobWatch(Named { job: id() })),
            Step::Reply(json!(job(State::Running, Some("removing")))),
            Step::Update(done(false)),
        ])
        .ordin(&["gc"]);
        assert_eq!(o.status.code(), Some(0), "{}", text(&o.stderr));
        assert!(text(&o.stderr).contains(": removing\n"));
        // A daemon that restarted has forgotten it.
        let o = daemon(vec![
            gc(None, false),
            Step::Reply(json!(job(State::Running, Some("reading")))),
            Step::Hang,
            Step::Expect(Call::JobWatch(Named { job: id() })),
            Step::Refuse(RpcError::new(ErrorKind::NoSuchJob, "no such job")),
        ])
        .ordin(&["gc", "--json"]);
        assert_eq!(o.status.code(), Some(1));
        assert_eq!(
            json(&o)["error"],
            format!(
                "following job {ID}: ordind no longer knows job {ID}: how it ended isn't known"
            )
        );
    }

    #[test]
    fn root_is_for_other_systems_and_never_meets_the_daemon() {
        let o = Command::new(env!("CARGO_BIN_EXE_ordin"))
            .args(["gc", "--root", "/", "--json"])
            .output()
            .unwrap();
        assert_eq!(o.status.code(), Some(1));
        assert_eq!(
            json(&o)["error"],
            "/ is refused: it is the running system's: run `ordin gc` without --root, which asks ordind"
        );
        for clash in ["--socket=/x", "--no-ask-password"] {
            let o = Command::new(env!("CARGO_BIN_EXE_ordin"))
                .args(["gc", "--root", "/x", clash])
                .output()
                .unwrap();
            assert_eq!(o.status.code(), Some(2), "{clash}");
        }
    }

    #[test]
    fn job_list_shows_the_jobs() {
        let running = Job {
            owner: 0,
            ..job(State::Running, Some("waiting"))
        };
        let jobs = Jobs {
            jobs: vec![done(true), running],
        };
        let o = daemon(vec![Step::Expect(Call::JobList), Step::Reply(json!(jobs))])
            .ordin(&["job", "list"]);
        assert_eq!(o.status.code(), Some(0));
        assert_eq!(
            text(&o.stdout),
            format!(
                "{ID} v1.gc by user 1000: done\n\
                 {ID} v1.gc by user 0: running (waiting for the store's lock), cancellable\n"
            )
        );
        let o = daemon(vec![Step::Expect(Call::JobList), Step::Reply(json!(jobs))])
            .ordin(&["job", "list", "--json"]);
        let v = json(&o);
        assert_eq!(v["jobs"][0]["result"]["gc"]["removed"], json!([1, 2]));
        assert_eq!(v["jobs"][1]["stage"], "waiting");
        assert_eq!(v["jobs"][1]["owner"], 0);
        assert_eq!(v["jobs"][1]["result"], Value::Null);
        let o = daemon(vec![
            Step::Expect(Call::JobList),
            Step::Reply(json!(Jobs { jobs: Vec::new() })),
        ])
        .ordin(&["job", "list"]);
        assert_eq!(text(&o.stdout), "no jobs\n");
    }

    #[test]
    fn job_watch_follows_a_job_and_says_how_it_ended() {
        let watch = || Step::Expect(Call::JobWatch(Named { job: id() }));
        let o = daemon(vec![
            watch(),
            Step::Reply(json!(job(State::Running, Some("reading")))),
            Step::Update(done(false)),
        ])
        .ordin(&["job", "watch", ID]);
        assert_eq!(o.status.code(), Some(0));
        assert_eq!(
            text(&o.stdout),
            format!(
                "job {ID} v1.gc by user 1000: done\nkept generations: 3\n\
                 removed generations: 1, 2\nremoved 1 file object and 2 metadata objects, 2.0 KiB\n"
            )
        );
        assert_eq!(
            text(&o.stderr),
            format!("ordin: job {ID}: reading what the kept generations refer to\n")
        );
        let failed = Job {
            error: Some("no\u{1b}".to_owned()),
            ..job(State::Failed, None)
        };
        let o = daemon(vec![watch(), Step::Reply(json!(failed))]).ordin(&["job", "watch", ID]);
        assert_eq!(o.status.code(), Some(1));
        assert_eq!(
            text(&o.stdout),
            format!("job {ID} v1.gc by user 1000: failed\nerror: no\\u{{1b}}\n")
        );
        let o = daemon(vec![watch(), Step::Reply(json!(failed))])
            .ordin(&["job", "watch", ID, "--json"]);
        assert_eq!(json(&o)["error"], "no\u{1b}");
        assert_eq!(json(&o)["state"], "failed");
        let o = daemon(vec![
            watch(),
            Step::Reply(json!(job(State::Cancelled, None))),
        ])
        .ordin(&["job", "watch", ID]);
        assert_eq!(o.status.code(), Some(11));
        let mut other = serde_json::Map::new();
        other.insert("apply".to_owned(), json!({"generation": 4}));
        let odd = Job {
            result: Some(JobResult::Other(other)),
            ..job(State::Done, None)
        };
        let o = daemon(vec![watch(), Step::Reply(json!(odd))]).ordin(&["job", "watch", ID]);
        assert!(
            text(&o.stdout)
                .ends_with("its result is of a kind this version of ordin doesn't know\n")
        );
        let o =
            daemon(vec![watch(), Step::Reply(json!(odd))]).ordin(&["job", "watch", ID, "--json"]);
        assert_eq!(json(&o)["result"], json!({"apply": {"generation": 4}}));
        let o = daemon(vec![
            watch(),
            Step::Refuse(RpcError::new(ErrorKind::NoSuchJob, "no such job")),
        ])
        .ordin(&["job", "watch", ID, "--json"]);
        assert_eq!(o.status.code(), Some(1));
        assert_eq!(
            json(&o)["error"],
            format!("following job {ID}: no such job")
        );
    }

    #[test]
    fn job_cancel_asks_and_says_how_the_job_is() {
        let cancel = || Step::Expect(Call::JobCancel(Named { job: id() }));
        let o = daemon(vec![
            cancel(),
            Step::Reply(json!(job(State::Running, Some("waiting")))),
        ])
        .ordin(&["job", "cancel", ID, "--json"]);
        assert_eq!(o.status.code(), Some(0));
        assert_eq!(
            text(&o.stdout),
            format!(
                "{{\"cancellable\":true,\"error\":null,\"job\":\"{ID}\",\"method\":\"v1.gc\",\
                 \"owner\":1000,\"result\":null,\"stage\":\"waiting\",\"state\":\"running\"}}"
            )
        );
        let o = daemon(vec![
            cancel(),
            Step::Refuse(RpcError::new(ErrorKind::Forbidden, "it isn't yours")),
        ])
        .ordin(&["job", "cancel", ID]);
        assert_eq!(o.status.code(), Some(8));
        let o = daemon(vec![
            cancel(),
            Step::Refuse(RpcError::new(ErrorKind::NotCancellable, "too late")),
        ])
        .ordin(&["job", "cancel", ID]);
        assert_eq!(o.status.code(), Some(1));
        assert_eq!(text(&o.stderr), "ordin: error: too late\n");
    }

    #[test]
    fn a_job_id_is_checked_before_anything_is_asked() {
        let o = Command::new(env!("CARGO_BIN_EXE_ordin"))
            .args(["job", "watch", "0123"])
            .output()
            .unwrap();
        assert_eq!(o.status.code(), Some(2));
        assert!(text(&o.stderr).contains("a job's ID is 32 lowercase hex digits"));
    }
}
