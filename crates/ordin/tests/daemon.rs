// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! `ordin gc` and `ordin job` (ORD-413), `ordin plan` (ORD-430) and
//! `ordin apply` (ORD-431) against a daemon that says what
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
        Apply, Call, Collected, ErrorKind, Gc, Id, Job, JobId, JobResult, Jobs, Named, Request,
        RpcError, Staged, State, error_line, reply_line, update_line,
    };
    use ordin_core::Digest;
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
        other.insert("later".to_owned(), json!({"generation": 4}));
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
        let staged = Job {
            method: "v1.apply".to_owned(),
            result: Some(JobResult::Apply(Staged {
                plan: Digest::blake3(b"a plan"),
                generation: 4,
                record: Digest::blake3(b"a record"),
                packages: 1,
                files: 2,
                bytes: 3072,
            })),
            ..job(State::Done, None)
        };
        let o = daemon(vec![watch(), Step::Reply(json!(staged))]).ordin(&["job", "watch", ID]);
        assert_eq!(o.status.code(), Some(0));
        assert_eq!(
            text(&o.stdout),
            format!(
                "job {ID} v1.apply by user 1000: done\nstaged generation 4, from plan {}\n\
                 took 1 package from the repository, and added 2 file objects, 3.0 KiB\n",
                Digest::blake3(b"a plan")
            )
        );
        let o = daemon(vec![watch(), Step::Reply(json!(staged))])
            .ordin(&["job", "watch", ID, "--json"]);
        assert_eq!(
            json(&o)["result"],
            json!({"apply": {
                "bytes": 3072,
                "files": 2,
                "generation": 4,
                "packages": 1,
                "plan": Digest::blake3(b"a plan").to_string(),
                "record": Digest::blake3(b"a record").to_string(),
            }})
        );
        let mut other = serde_json::Map::new();
        other.insert("later".to_owned(), json!({"generation": 4}));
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
        assert_eq!(json(&o)["result"], json!({"later": {"generation": 4}}));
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

    /// A plan that adds nginx, updates app, and removes exim4, from
    /// generation 4, with the canonical JSON the daemon would give.
    fn a_plan() -> (ordin_plan::Plan, Value) {
        use ordin_core::{Algorithm, Arch, Digest};
        use ordin_plan::{
            Bound, Lock, Package, Plan, Policy, Request, RoleVersions, Scope, Snapshot, Start,
        };
        let package = |name: &str, version: &str| Package {
            name: name.parse().unwrap(),
            version: version.parse().unwrap(),
            arch: Arch::Noarch,
            manifest: Digest::blake3(format!("{name} {version}").as_bytes()),
            facets: ["runtime".parse().unwrap()].into(),
        };
        let snapshot = Snapshot {
            name: "20261226T000000Z".to_owned(),
            index: Digest::new(Algorithm::Sha256, [7; 32]),
        };
        let lock = |request: &[&str], packages: Vec<Package>, snapshot: Option<Snapshot>| Lock {
            arch: Arch::X86_64,
            request: request.iter().map(|r| r.parse().unwrap()).collect(),
            snapshot,
            policy: Policy::default(),
            packages,
            choices: Vec::new(),
            soft: Vec::new(),
        };
        let before = lock(
            &["app", "exim4"],
            vec![package("app", "1.0-1"), package("exim4", "4.98-1")],
            None,
        );
        let after = lock(
            &["app", "nginx"],
            vec![package("app", "1.1-1"), package("nginx", "1.2-1")],
            Some(snapshot.clone()),
        );
        let signatures = after
            .packages
            .iter()
            .map(|p| {
                let signature = Digest::blake3(format!("signature of {}", p.manifest).as_bytes());
                (p.manifest, [signature].into())
            })
            .collect();
        let plan = Plan {
            request: Request::Install(vec!["nginx".parse().unwrap()]),
            scope: Scope::System,
            from: Start {
                generation: 4,
                digest: Digest::blake3(b"record"),
                lock: before.digest().unwrap(),
            },
            changes: ordin_plan::diff(&before, &after),
            lock: after,
            repository: Bound {
                url: "https://example.org/r/".to_owned(),
                versions: RoleVersions {
                    root: 1,
                    targets: 2,
                    snapshot: 3,
                    timestamp: 4,
                },
                snapshot,
            },
            updates: None,
            signatures,
            expires: 1_798_243_200,
        };
        let value = serde_json::from_slice(&plan.to_canonical_bytes().unwrap()).unwrap();
        (plan, value)
    }

    fn planned(plan: &ordin_plan::Plan, value: &Value) -> Value {
        json!({
            "digest": plan.digest().unwrap().to_string(),
            "plan": value,
            "signers": [],
            "updates": [{
                "name": "app",
                "version": "1.1-1+u1",
                "package": ordin_core::Digest::blake3(b"u").to_string(),
                "from_updates_repository": false,
            }],
            "passed_over": [{"mirror": "https://m.example.org/", "why": "late\u{1b}[2J"}],
        })
    }

    fn plan_install(requires: &[&str]) -> Step {
        Step::Expect(Call::Plan(ordin_api::Plan::Install(
            requires.iter().map(|r| (*r).to_owned()).collect(),
        )))
    }

    #[test]
    fn plan_asks_the_daemon_and_says_what_would_change() {
        let (plan, value) = a_plan();
        let o = daemon(vec![
            plan_install(&["nginx", "curl >= 8"]),
            Step::Reply(planned(&plan, &value)),
        ])
        .ordin(&["plan", "install", "nginx", "curl >= 8"]);
        assert_eq!(o.status.code(), Some(0), "{}", text(&o.stderr));
        assert_eq!(text(&o.stderr), "");
        assert_eq!(
            text(&o.stdout),
            format!(
                "plan {}\n\
                 from generation 4, until 2026-12-26T00:00:00Z\n\
                 repository https://example.org/r/ at snapshot 20261226T000000Z\n\
                 \x20 ~ app 1.0-1 (noarch) [runtime] -> 1.1-1 (noarch) [runtime]\n\
                 \x20 - exim4 4.98-1 (noarch) [runtime]\n\
                 \x20 + nginx 1.2-1 (noarch) [runtime]\n\
                 updates offered, which no plan takes yet:\n\
                 \x20 app 1.1-1+u1\n\
                 passed over https://m.example.org/: late\\u{{1b}}[2J\n",
                plan.digest().unwrap()
            )
        );
        let names = |list: &[&str]| list.iter().map(|n| n.parse().unwrap()).collect();
        for (args, change) in [
            (
                &["plan", "remove", "exim4"][..],
                ordin_api::Plan::Remove(names(&["exim4"])),
            ),
            (&["plan", "update"][..], ordin_api::Plan::Update(Vec::new())),
            (
                &["plan", "update", "app", "libc"][..],
                ordin_api::Plan::Update(names(&["app", "libc"])),
            ),
        ] {
            let o = daemon(vec![
                Step::Expect(Call::Plan(change)),
                Step::Reply(planned(&plan, &value)),
            ])
            .ordin(args);
            assert_eq!(o.status.code(), Some(0), "{args:?}: {}", text(&o.stderr));
        }
    }

    #[test]
    fn plan_as_json_is_what_the_daemon_gave() {
        let (plan, value) = a_plan();
        let given = planned(&plan, &value);
        let o = daemon(vec![plan_install(&["nginx"]), Step::Reply(given.clone())])
            .ordin(&["plan", "install", "nginx", "--json"]);
        assert_eq!(o.status.code(), Some(0), "{}", text(&o.stderr));
        assert_eq!(text(&o.stderr), "");
        assert_eq!(json(&o), given);
        // Canonical: as the plan's own bytes are, inside it.
        let canonical = String::from_utf8(plan.to_canonical_bytes().unwrap()).unwrap();
        assert!(text(&o.stdout).contains(&format!("\"plan\":{canonical}")));
    }

    #[test]
    fn a_plan_whose_digest_isnt_its_own_is_refused() {
        let (plan, value) = a_plan();
        let mut given = planned(&plan, &value);
        given["digest"] = json!(ordin_core::Digest::blake3(b"another plan").to_string());
        let o = daemon(vec![plan_install(&["nginx"]), Step::Reply(given)])
            .ordin(&["plan", "install", "nginx"]);
        assert_eq!(o.status.code(), Some(1));
        assert!(text(&o.stdout).is_empty());
        assert!(
            text(&o.stderr).contains(&format!(
                "the daemon's plan is {}, not",
                plan.digest().unwrap()
            )),
            "{}",
            text(&o.stderr)
        );
        // Nor is what isn't a plan at all.
        let mut given = planned(&plan, &value);
        given["plan"]["scope"] = json!("everywhere");
        let o = daemon(vec![plan_install(&["nginx"]), Step::Reply(given)])
            .ordin(&["plan", "install", "nginx", "--json"]);
        assert_eq!(o.status.code(), Some(1));
        assert!(
            json(&o)["error"]
                .as_str()
                .unwrap()
                .starts_with("the daemon's plan")
        );
    }

    #[test]
    fn a_plan_that_cant_be_met_says_why_and_exits_6() {
        let why = "nothing provides zsh\nasked by \u{1b}[31myou";
        let refuse = || Step::Refuse(RpcError::new(ErrorKind::Unsolvable, why));
        let o = daemon(vec![plan_install(&["zsh"]), refuse()]).ordin(&["plan", "install", "zsh"]);
        assert_eq!(o.status.code(), Some(6));
        assert_eq!(
            text(&o.stderr),
            "ordin: error: the request can't be met:\n  nothing provides zsh\n  asked by \\u{1b}[31myou\n"
        );
        let o = daemon(vec![plan_install(&["zsh"]), refuse()])
            .ordin(&["plan", "install", "zsh", "--json"]);
        assert_eq!(o.status.code(), Some(6));
        assert_eq!(
            json(&o)["error"],
            format!("asking ordind for a plan: {why}")
        );
        for (kind, code) in [
            (ErrorKind::NotInstalled, 1),
            (ErrorKind::StillNeeded, 1),
            (ErrorKind::Misconfigured, 1),
            (ErrorKind::RolledBack, 1),
        ] {
            let o = daemon(vec![
                plan_install(&["zsh"]),
                Step::Refuse(RpcError::new(kind, "no")),
            ])
            .ordin(&["plan", "install", "zsh"]);
            assert_eq!(o.status.code(), Some(code), "{kind:?}");
            assert_eq!(
                text(&o.stderr),
                "ordin: error: asking ordind for a plan: no\n"
            );
        }
    }

    #[test]
    fn what_isnt_a_plan_request_is_never_asked() {
        for args in [
            &["plan", "install"][..],
            &["plan", "remove"][..],
            &["plan", "remove", "Not A Name"][..],
            &["plan", "update", "-x-"][..],
        ] {
            let o = Command::new(env!("CARGO_BIN_EXE_ordin"))
                .args(args)
                .args(["--socket", "/nonexistent/ordind.sock"])
                .output()
                .unwrap();
            assert_eq!(o.status.code(), Some(2), "{args:?}: {}", text(&o.stderr));
        }
    }

    /// The plan `ordin apply` is given.
    const PLAN: &str = "blake3:0101010101010101010101010101010101010101010101010101010101010101";

    fn plan() -> Digest {
        PLAN.parse().unwrap()
    }

    fn apply() -> Step {
        Step::Expect(Call::Apply(Apply {
            plan: plan(),
            // The tests' standard input is no terminal.
            interactive: false,
        }))
    }

    fn applying(state: State, stage: Option<&str>) -> Job {
        Job {
            method: "v1.apply".to_owned(),
            cancellable: state == State::Running && stage != Some("staging"),
            ..job(state, stage)
        }
    }

    fn staged_from(plan: Digest) -> Job {
        Job {
            result: Some(JobResult::Apply(Staged {
                plan,
                generation: 4,
                record: Digest::blake3(b"a record"),
                packages: 2,
                files: 3,
                bytes: 4096,
            })),
            ..applying(State::Done, None)
        }
    }

    #[test]
    fn apply_asks_the_daemon_and_follows_its_job_to_the_generation_it_staged() {
        let mut steps = vec![
            apply(),
            Step::Reply(json!(applying(State::Running, Some("waiting")))),
        ];
        for stage in [
            "checking",
            "opening",
            "fetching",
            "taking in",
            "composing",
            "staging",
        ] {
            steps.push(Step::Update(applying(State::Running, Some(stage))));
        }
        steps.push(Step::Update(staged_from(plan())));
        let o = daemon(steps).ordin(&["apply", PLAN]);
        assert_eq!(o.status.code(), Some(0), "{}", text(&o.stderr));
        assert_eq!(
            text(&o.stdout),
            format!(
                "staged generation 4, from plan {PLAN}\n\
                 took 2 packages from the repository, and added 3 file objects, 4.0 KiB\n"
            )
        );
        assert_eq!(
            text(&o.stderr),
            format!(
                "ordin: job {ID} started; if this stops, `ordin job watch {ID}` follows it again\n\
                 ordin: job {ID}: waiting for the store's lock\n\
                 ordin: job {ID}: checking the plan again\n\
                 ordin: job {ID}: opening the plan's snapshot\n\
                 ordin: job {ID}: fetching and checking what the store lacks\n\
                 ordin: job {ID}: taking the files into the store\n\
                 ordin: job {ID}: composing /usr\n\
                 ordin: job {ID}: staging the new generation\n"
            )
        );
    }

    #[test]
    fn apply_as_json_says_only_what_was_staged() {
        let o = daemon(vec![
            apply(),
            Step::Reply(json!(applying(State::Running, Some("waiting")))),
            Step::Update(staged_from(plan())),
        ])
        .ordin(&["apply", PLAN, "--json", "--no-ask-password"]);
        assert_eq!(o.status.code(), Some(0));
        assert_eq!(
            text(&o.stdout),
            format!(
                "{{\"bytes\":4096,\"files\":3,\"generation\":4,\"packages\":2,\
                 \"plan\":\"{PLAN}\",\"record\":\"{}\"}}",
                Digest::blake3(b"a record")
            )
        );
        assert_eq!(text(&o.stderr), "");
    }

    #[test]
    fn a_plan_that_cant_be_applied_now_has_its_own_exit_code() {
        for (kind, code) in [
            (ErrorKind::NoSuchPlan, 12),
            (ErrorKind::PlanStale, 12),
            (ErrorKind::AlreadyStaged, 13),
            (ErrorKind::Forbidden, 8),
            (ErrorKind::AuthorizationRequired, 8),
            (ErrorKind::Misconfigured, 1),
        ] {
            let e = RpcError::new(kind, "no");
            let o = daemon(vec![apply(), Step::Refuse(e.clone())]).ordin(&["apply", PLAN]);
            assert_eq!(o.status.code(), Some(code), "{kind:?}");
            assert_eq!(
                text(&o.stderr),
                format!("ordin: error: asking ordind to apply the plan {PLAN}: no\n")
            );
            let o = daemon(vec![apply(), Step::Refuse(e)]).ordin(&["apply", PLAN, "--json"]);
            assert_eq!(o.status.code(), Some(code), "{kind:?}");
            assert_eq!(
                json(&o)["error"],
                format!("asking ordind to apply the plan {PLAN}: no")
            );
        }
        let o = daemon(vec![apply(), Step::Refuse(RpcError::busy(id()))]).ordin(&["apply", PLAN]);
        assert_eq!(o.status.code(), Some(9));
    }

    #[test]
    fn an_apply_that_fails_or_is_cancelled_says_so() {
        let failed = Job {
            error: Some(
                "nginx carries the signature blake3:00, which the plan doesn't list".to_owned(),
            ),
            ..applying(State::Failed, None)
        };
        let o = daemon(vec![apply(), Step::Reply(json!(failed))]).ordin(&["apply", PLAN]);
        assert_eq!(o.status.code(), Some(1));
        assert_eq!(text(&o.stdout), "");
        assert!(
            text(&o.stderr).ends_with(&format!(
                "ordin: error: job {ID} failed: nginx carries the signature blake3:00, \
                 which the plan doesn't list\n"
            )),
            "{}",
            text(&o.stderr)
        );
        let o = daemon(vec![
            apply(),
            Step::Reply(json!(applying(State::Running, Some("fetching")))),
            Step::Update(applying(State::Cancelled, None)),
        ])
        .ordin(&["apply", PLAN, "--json"]);
        assert_eq!(o.status.code(), Some(11));
        assert_eq!(
            json(&o)["error"],
            format!("job {ID} was cancelled before it changed anything")
        );
    }

    #[test]
    fn only_the_plan_asked_for_is_taken_as_staged() {
        // Another plan's generation, or another kind of result, is no
        // answer to this one.
        let other = Digest::blake3(b"another plan");
        let o = daemon(vec![apply(), Step::Reply(json!(staged_from(other)))])
            .ordin(&["apply", PLAN, "--json"]);
        assert_eq!(o.status.code(), Some(1));
        assert_eq!(
            json(&o)["error"],
            format!("job {ID} staged the plan {other}, not {PLAN}")
        );
        let o = daemon(vec![
            apply(),
            Step::Reply(json!(Job {
                result: Some(JobResult::Gc(collected(false))),
                ..applying(State::Done, None)
            })),
        ])
        .ordin(&["apply", PLAN, "--json"]);
        assert_eq!(o.status.code(), Some(1));
        assert_eq!(
            json(&o)["error"],
            format!("job {ID} ended without staging anything")
        );
    }

    #[test]
    fn what_isnt_a_plans_digest_is_never_asked_about() {
        let sha = PLAN.replace("blake3:", "sha256:");
        for args in [
            &["apply"][..],
            &["apply", "plan.json"],
            &["apply", "blake3:0101"],
            &["apply", &sha],
            &["apply", PLAN, PLAN],
        ] {
            let o = Command::new(env!("CARGO_BIN_EXE_ordin"))
                .args(args)
                .args(["--socket", "/nonexistent/ordind.sock"])
                .output()
                .unwrap();
            assert_eq!(o.status.code(), Some(2), "{args:?}: {}", text(&o.stderr));
        }
        let o = Command::new(env!("CARGO_BIN_EXE_ordin"))
            .args(["apply", &sha])
            .output()
            .unwrap();
        assert!(
            text(&o.stderr).contains("a plan's digest starts with 'blake3:', not \"sha256\""),
            "{}",
            text(&o.stderr)
        );
        // A daemon that isn't there can't be asked.
        let dir = tempfile::tempdir().unwrap();
        let o = run(&["apply", PLAN], &dir.path().join("none.sock"));
        assert_eq!(o.status.code(), Some(10));
    }
}
