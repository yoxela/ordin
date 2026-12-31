// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! The whole server on a socket, in this process: what a client sees.
//!
//! A job is held still by holding its store's lock: it waits for it, and
//! can be watched, cancelled or left there for as long as a test needs.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::Shutdown;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::thread::JoinHandle;

use ordin_core::{Arch, Digest};
use ordin_plan::{Lock, Package, Policy};
use ordin_store::{Locked, RefName, Store, Verity};
use serde_json::{Value, json};
use tokio::sync::oneshot;

use super::*;
use crate::helpers::Launched;

mod client;
mod polkit;

/// Long enough that only a hang reaches it.
const HANG: Duration = Duration::from_secs(10);

fn me() -> u32 {
    rustix::process::geteuid().as_raw()
}

struct Daemon {
    dir: tempfile::TempDir,
    stop: Option<oneshot::Sender<()>>,
    thread: Option<JoinHandle<Result<()>>>,
}

/// A lock on `packages`, whose manifests needn't exist: nothing here reads
/// them, but a collection would.
fn lock(arch: Arch, packages: &[&str]) -> Lock {
    Lock {
        arch,
        request: packages.iter().map(|p| p.parse().unwrap()).collect(),
        snapshot: None,
        policy: Policy::default(),
        packages: packages
            .iter()
            .map(|p| Package {
                name: p.parse().unwrap(),
                version: "1.0-1".parse().unwrap(),
                arch: Arch::Noarch,
                manifest: Digest::blake3(p.as_bytes()),
                facets: ["runtime".parse().unwrap()].into(),
            })
            .collect(),
        choices: Vec::new(),
        soft: Vec::new(),
    }
}

fn config(root: &Path) -> Config {
    Config {
        root: root.to_path_buf(),
        idle: HANG,
        keep_jobs: HANG,
        me: me(),
        verity: Verity::WhereSupported,
        limits: Limits::default(),
        // Nobody is there to ask.
        polkit: Polkit::at("unix:path=/nonexistent/bus", HANG),
        // No helper is there to start.
        roles: Arc::new(Launched::new("/nonexistent/ordin-helper")),
    }
}

impl Daemon {
    /// A daemon on a system whose store has generation 1 with `app`, and 2
    /// and 3 with nothing; 3 is current. `app` itself isn't in the store,
    /// so a collection that keeps 1 fails.
    fn start(change: impl FnOnce(&mut Config)) -> Self {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("var/lib")).unwrap();
        let store = Store::create(&dir.path().join("var/lib/ordin"), Verity::WhereSupported);
        let store = store.unwrap();
        for (arch, packages, parent) in [
            (Arch::X86_64, &["app"][..], None),
            (Arch::Aarch64, &[], Some(1)),
            (Arch::X86_64, &[], Some(2)),
        ] {
            store
                .new_generation(&lock(arch, packages), parent, None)
                .unwrap();
        }
        store.set_ref(RefName::Current, 3).unwrap();
        let mut config = config(dir.path());
        change(&mut config);
        let listener = StdListener::bind(dir.path().join("socket")).unwrap();
        listener.set_nonblocking(true).unwrap();
        let (stop, stopped) = oneshot::channel();
        let thread = std::thread::spawn(move || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(serve(listener, config, async {
                    if stopped.await.is_err() {
                        std::future::pending::<()>().await;
                    }
                }))
        });
        Self {
            dir,
            stop: Some(stop),
            thread: Some(thread),
        }
    }

    fn store(&self) -> Store {
        Store::open(
            &self.dir.path().join("var/lib/ordin"),
            Verity::WhereSupported,
        )
        .unwrap()
    }

    /// Holds the store's lock, so that a collection waits.
    fn hold(&self) -> Locked {
        self.store().lock_shared().unwrap()
    }

    fn connect(&self) -> Client {
        let stream = UnixStream::connect(self.dir.path().join("socket")).unwrap();
        stream.set_read_timeout(Some(HANG)).unwrap();
        stream.set_write_timeout(Some(HANG)).unwrap();
        Client(BufReader::new(stream), String::new())
    }

    fn stop(&mut self) {
        self.stop.take().unwrap().send(()).unwrap();
    }

    /// Waits for the daemon to end by itself.
    fn ended(&mut self) {
        let thread = self.thread.take().unwrap();
        let start = Instant::now();
        while !thread.is_finished() {
            assert!(start.elapsed() < HANG, "it never ended");
            std::thread::sleep(Duration::from_millis(5));
        }
        thread.join().unwrap().unwrap();
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
    }
}

/// A connection, and the last line it got.
struct Client(BufReader<UnixStream>, String);

impl Client {
    fn send(&mut self, text: &str) {
        self.0.get_mut().write_all(text.as_bytes()).unwrap();
    }

    fn ask(&mut self, id: u32, method: &str, params: &Value) {
        let request = json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params});
        self.send(&format!("{request}\n"));
    }

    /// The next line, or `None` if the daemon closed the connection.
    fn next(&mut self) -> Option<Value> {
        let mut line = String::new();
        match self.0.read_line(&mut line) {
            Ok(0) => None,
            Ok(_) => {
                self.1.clone_from(&line);
                Some(serde_json::from_str(&line).unwrap())
            }
            // It closed with something unread.
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => None,
            Err(e) => panic!("{e}, after {}", self.1),
        }
    }

    /// Asks, and returns what is answered.
    fn call(&mut self, method: &str, params: &Value) -> Value {
        self.ask(7, method, params);
        let v = self.next().unwrap();
        assert_eq!((&v["jsonrpc"], &v["id"]), (&json!("2.0"), &json!(7)), "{v}");
        v
    }

    fn result(&mut self, method: &str, params: &Value) -> Value {
        let v = self.call(method, params);
        assert_eq!(v.get("error"), None, "{v}");
        v["result"].clone()
    }

    fn error(&mut self, method: &str, params: &Value) -> Value {
        let v = self.call(method, params);
        assert_eq!(v.get("result"), None, "{v}");
        v["error"].clone()
    }

    /// The next message, which must be an update.
    fn update(&mut self) -> Value {
        let v = self.next().unwrap();
        assert_eq!(v["method"], "v1.job.update", "{v}");
        v["params"].clone()
    }

    /// The updates until the job has ended: how it ended.
    fn ending(&mut self) -> Value {
        loop {
            let job = self.update();
            if job["state"] != "running" {
                return job;
            }
        }
    }

    /// Updates until the job is at `stage`.
    fn stage(&mut self, stage: &str) {
        while self.update()["stage"] != stage {}
    }
}

#[test]
fn reads_are_answered() {
    let d = Daemon::start(|_| {});
    let mut c = d.connect();
    let version = c.result("v1.version", &json!({}));
    assert_eq!(version["version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(version["methods"][1], "v1.status");
    let root = d.dir.path().display().to_string();
    let status = c.result("v1.status", &json!({}));
    assert_eq!(status["root"], root);
    assert_eq!(
        status["refs"],
        json!({"current": 3, "staged": null, "committed": null, "booted": null})
    );
    let (record, digest) = d.store().generation(1).unwrap();
    assert_eq!(
        status["generations"][0],
        json!({
            "image": null, "lock": record.lock.to_string(), "number": 1, "packages": 1,
            "parent": null, "record": digest.to_string(), "refs": [], "request": ["app"],
        })
    );
    assert_eq!(status["generations"][2]["refs"], json!(["current"]));
    assert_eq!(status["generations"][2]["parent"], 2);
    let list = c.result("v1.list", &json!({"generation": 1}));
    assert_eq!(
        list,
        json!({"generation": 1, "root": root, "packages": [{
            "arch": "noarch", "facets": ["runtime"], "name": "app", "version": "1.0-1",
            "manifest": Digest::blake3(b"app").to_string(),
        }]})
    );
    let list = c.result("v1.list", &json!({}));
    assert_eq!(
        (&list["generation"], &list["packages"]),
        (&json!(3), &json!([]))
    );
}

#[test]
fn a_plan_on_a_system_with_no_repository_is_refused_and_the_connection_goes_on() {
    let d = Daemon::start(|_| {});
    let mut c = d.connect();
    let e = c.error("v1.plan", &json!({"install": ["nginx"]}));
    assert_eq!(e["data"]["kind"], "misconfigured", "{e}");
    let message = e["message"].as_str().unwrap();
    assert!(message.contains("etc"), "{message}");
    let e = c.error("v1.plan", &json!({"install": ["nginx ("]}));
    assert_eq!(e["data"]["kind"], "invalid_params", "{e}");
    assert_eq!(c.result("v1.list", &json!({}))["generation"], 3);
}

#[test]
fn a_plan_made_by_the_helpers_is_answered_whole_and_the_connection_goes_on() {
    let d = Daemon::start(|c| c.roles = Arc::new(crate::plan::tests::Fakes::scripted()));
    d.configure();
    let mut c = d.connect();
    let planned = c.result("v1.plan", &json!({"install": ["nginx"]}));
    // Its digest is of the plan's canonical JSON, as a client checks it.
    let text = serde_json::to_string(&planned["plan"]).unwrap();
    let canonical = ordin_core::json::canonical(&ordin_core::json::parse(&text).unwrap());
    let (plan, digest) = ordin_plan::Plan::from_bytes(canonical.as_bytes()).unwrap();
    assert_eq!(planned["digest"], digest.to_string());
    assert_eq!(plan.from.generation, 3);
    let added: Vec<&str> = plan
        .changes
        .iter()
        .filter(|c| c.from.is_none())
        .map(|c| c.name.as_str())
        .collect();
    assert_eq!(added, ["app", "libc", "nginx"]);
    assert_eq!(planned["signers"].as_array().unwrap().len(), 3);
    assert_eq!(c.result("v1.list", &json!({}))["generation"], 3);
}

impl Daemon {
    /// Writes the repository.toml plans are made from.
    fn configure(&self) {
        let etc = self.dir.path().join("etc");
        std::fs::create_dir_all(etc.join("ordin")).unwrap();
        for dir in [etc.clone(), etc.join("ordin")] {
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let file = etc.join("ordin/repository.toml");
        std::fs::write(&file, crate::plan::tests::plain()).unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).unwrap();
    }
}

/// A daemon whose helpers make plans, and whose unpack helper can't start.
fn planning() -> Daemon {
    let fakes = crate::plan::tests::Fakes::scripted().refusing("unpack");
    let d = Daemon::start(|c| c.roles = Arc::new(fakes));
    d.configure();
    d
}

#[test]
fn a_plan_never_made_isnt_applied() {
    let d = planning();
    let mut c = d.connect();
    let digest = Digest::blake3(b"no plan");
    let e = c.error("v1.apply", &json!({"plan": digest.to_string()}));
    assert_eq!(
        (&e["code"], &e["data"]["kind"]),
        (&json!(16), &json!("no_such_plan"))
    );
    assert_eq!(c.result("v1.job.list", &json!({}))["jobs"], json!([]));
}

#[test]
fn a_plan_is_applied_once_as_a_job() {
    let d = planning();
    let mut c = d.connect();
    let digest = c.result("v1.plan", &json!({"install": ["nginx"]}))["digest"].clone();
    let job = c.result("v1.apply", &json!({"plan": digest}));
    assert_eq!(
        (&job["method"], &job["owner"]),
        (&json!("v1.apply"), &json!(me()))
    );
    let end = c.ending();
    assert_eq!(end["state"], "failed", "{end}");
    let error = end["error"].as_str().unwrap();
    assert!(error.contains("starting the unpack helper"), "{error}");
    // Forgotten as its job started.
    let e = c.error("v1.apply", &json!({"plan": digest}));
    assert_eq!(e["data"]["kind"], "no_such_plan");
    assert!(d.store().read_ref(RefName::Staged).unwrap().is_none());
}

#[test]
fn a_plan_that_cant_start_while_another_change_runs_is_kept() {
    let d = planning();
    let mut c = d.connect();
    let digest = c.result("v1.plan", &json!({"install": ["nginx"]}))["digest"].clone();
    let held = d.hold();
    let mut other = d.connect();
    let gc = other.result("v1.gc", &json!({"dry_run": true}))["job"].clone();
    let e = c.error("v1.apply", &json!({"plan": digest}));
    assert_eq!(
        (&e["data"]["kind"], &e["data"]["job"]),
        (&json!("busy"), &gc)
    );
    drop(held);
    other.ending();
    assert_eq!(
        c.result("v1.apply", &json!({"plan": digest}))["state"],
        "running"
    );
    c.ending();
}

#[test]
fn a_plan_that_no_longer_holds_is_refused_before_it_starts() {
    let d = planning();
    let mut c = d.connect();
    let digest = c.result("v1.plan", &json!({"install": ["nginx"]}))["digest"].clone();
    d.store().set_ref(RefName::Staged, 2).unwrap();
    let e = c.error("v1.apply", &json!({"plan": digest}));
    assert_eq!(e["data"]["kind"], "already_staged", "{e}");
    d.store().clear_ref(RefName::Staged).unwrap();
    d.store().set_ref(RefName::Current, 2).unwrap();
    let e = c.error("v1.apply", &json!({"plan": digest}));
    assert_eq!(e["data"]["kind"], "plan_stale", "{e}");
    // Neither took it: as the system was, it is applied.
    d.store().set_ref(RefName::Current, 3).unwrap();
    assert_eq!(
        c.result("v1.apply", &json!({"plan": digest}))["state"],
        "running"
    );
    c.ending();
}

#[test]
fn what_cant_be_read_is_an_error_and_the_connection_goes_on() {
    let d = Daemon::start(|_| {});
    let mut c = d.connect();
    let e = c.error("v1.list", &json!({"generation": 9}));
    assert_eq!(e["data"]["kind"], "no_such_generation");
    assert_eq!(e["message"], "there is no generation 9");
    d.store().clear_ref(RefName::Current).unwrap();
    let e = c.error("v1.list", &json!({}));
    assert_eq!(e["data"]["kind"], "no_such_generation");
    let refs = d.dir.path().join("var/lib/ordin/refs");
    std::fs::write(refs.join("current"), "x").unwrap();
    for method in ["v1.status", "v1.list"] {
        let e = c.error(method, &json!({}));
        assert_eq!(e["data"]["kind"], "failed", "{method}");
        let message = e["message"].as_str().unwrap();
        assert!(message.starts_with("reading refs/current: "), "{message}");
    }
    // What went wrong is said once, its cause once: the store names
    // itself, and gives its cause as part of its message, not again.
    let missing = std::io::Error::from_raw_os_error(rustix::io::Errno::NOENT.raw_os_error());
    let store = d.dir.path().join("var/lib/ordin");
    std::fs::rename(&refs, refs.with_extension("gone")).unwrap();
    for (method, params) in [
        ("v1.status", json!({})),
        ("v1.list", json!({"generation": 1})),
    ] {
        let e = c.error(method, &params);
        assert_eq!(
            e["message"],
            format!("opening {}/refs/: {missing}", store.display()),
            "{method}"
        );
    }
    std::fs::rename(&store, store.with_extension("gone")).unwrap();
    let e = c.error("v1.status", &json!({}));
    assert_eq!(
        e["message"],
        format!("opening the store {}: {missing}", store.display())
    );
    std::fs::rename(store.with_extension("gone"), &store).unwrap();
    c.send("nonsense\n");
    let v = c.next().unwrap();
    assert_eq!(
        (&v["id"], &v["error"]["code"]),
        (&json!(null), &json!(-32700))
    );
    let e = c.error("v1.nothing", &json!({}));
    assert_eq!(e["data"]["kind"], "method_not_found");
    c.result("v1.version", &json!({}));
}

#[test]
fn a_job_answers_at_once_and_then_says_how_it_goes() {
    let d = Daemon::start(|_| {});
    let held = d.hold();
    let mut c = d.connect();
    let job = c.result("v1.gc", &json!({"keep": 1}));
    assert_eq!(
        (&job["state"], &job["method"]),
        (&json!("running"), &json!("v1.gc"))
    );
    assert_eq!(job["owner"], me());
    c.stage("waiting");
    assert_eq!(d.store().generations().unwrap(), [1, 2, 3]);
    // Reads go on meanwhile, on the same connection too.
    assert_eq!(c.result("v1.status", &json!({}))["refs"]["current"], 3);
    drop(held);
    let end = c.ending();
    assert_eq!((&end["job"], &end["state"]), (&job["job"], &json!("done")));
    let done = &end["result"]["gc"];
    assert_eq!(
        (&done["kept"], &done["removed"]),
        (&json!([3]), &json!([1, 2]))
    );
    assert_eq!(done["dry_run"], false);
    // 1's lock and 2's; 3 has its own.
    assert_eq!(done["meta"], 2);
    assert_eq!(d.store().generations().unwrap(), [3]);
    // A dry run is a job too, and changes nothing.
    let dry = c.result("v1.gc", &json!({"dry_run": true, "keep": 0}));
    assert_ne!(dry["job"], job["job"]);
    assert_eq!(c.ending()["result"]["gc"]["dry_run"], true);
}

#[test]
fn a_collection_keeps_the_newest_three_unless_told_otherwise() {
    let d = Daemon::start(|_| {});
    d.store()
        .new_generation(&lock(Arch::Aarch64, &[]), Some(3), None)
        .unwrap();
    let mut c = d.connect();
    c.result("v1.gc", &json!({}));
    let done = c.ending()["result"]["gc"].clone();
    assert_eq!(done["kept"], json!([2, 3, 4]));
    assert_eq!(done["removed"], json!([1]));
}

#[test]
fn a_second_change_is_refused_and_told_which_job_runs() {
    let d = Daemon::start(|_| {});
    let held = d.hold();
    let (mut a, mut b) = (d.connect(), d.connect());
    let job = a.result("v1.gc", &json!({}))["job"].clone();
    for client in [&mut b, &mut d.connect()] {
        let e = client.error("v1.gc", &json!({"dry_run": true}));
        assert_eq!((&e["code"], &e["data"]["job"]), (&json!(2), &job));
    }
    drop(held);
    a.ending();
    assert_eq!(b.result("v1.gc", &json!({}))["state"], "running");
}

#[test]
fn a_job_outlives_its_client_and_can_be_followed_again() {
    let d = Daemon::start(|_| {});
    let held = d.hold();
    let mut c = d.connect();
    let job = c.result("v1.gc", &json!({"keep": 1}))["job"].clone();
    drop(c);
    let mut c = d.connect();
    let jobs = c.result("v1.job.list", &json!({}));
    assert_eq!(jobs["jobs"][0]["job"], job);
    assert_eq!(jobs["jobs"][0]["state"], "running");
    let now = c.result("v1.job.watch", &json!({"job": job}));
    assert_eq!(now["state"], "running");
    drop(held);
    assert_eq!(c.ending()["state"], "done");
    assert_eq!(d.store().generations().unwrap(), [3]);
    // Afterwards, a third learns how it ended, and isn't sent updates.
    let mut c = d.connect();
    let now = c.result("v1.job.watch", &json!({"job": job}));
    assert_eq!(now["result"]["gc"]["removed"], json!([1, 2]));
    c.result("v1.version", &json!({}));
    let none = "0".repeat(32);
    for method in ["v1.job.watch", "v1.job.cancel"] {
        let e = c.error(method, &json!({"job": none}));
        assert_eq!(e["data"]["kind"], "no_such_job", "{method}");
    }
}

#[test]
fn a_jobs_end_is_sent_before_the_next_one_begins() {
    let d = Daemon::start(|_| {});
    let mut c = d.connect();
    // All in one piece, so that the first job ends while the daemon is busy
    // answering, not waiting for news of it.
    let line = |id: u32, method: &str, params: Value| {
        let request = json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params});
        format!("{request}\n")
    };
    let mut all = line(1, "v1.gc", json!({"keep": 1}));
    for _ in 0..20 {
        all.push_str(&line(2, "v1.status", json!({})));
    }
    all.push_str(&line(3, "v1.gc", json!({"keep": 1})));
    let start = Instant::now();
    loop {
        c.send(&all);
        let first = c.next().unwrap()["result"]["job"].clone();
        let mut ends = Vec::new();
        let second = loop {
            let v = c.next().unwrap();
            if v["id"] == 3 {
                break v;
            }
            if v["params"]["state"] == "done" {
                ends.push(v["params"]["job"].clone());
            }
        };
        // Unless the first was still running: then try again.
        if let Some(job) = second["result"].get("job") {
            assert_eq!(ends, [first]);
            assert_eq!(&c.ending()["job"], job);
            break;
        }
        assert_eq!(second["error"]["data"]["kind"], "busy");
        if ends.is_empty() {
            c.ending();
        }
        assert!(start.elapsed() < HANG);
    }
}

#[test]
fn a_cancelled_job_has_changed_nothing() {
    let d = Daemon::start(|_| {});
    let _held = d.hold();
    let (mut a, mut b) = (d.connect(), d.connect());
    let job = a.result("v1.gc", &json!({"keep": 1}))["job"].clone();
    let told = b.result("v1.job.cancel", &json!({"job": job}));
    assert_eq!(told["cancellable"], false);
    assert_eq!(a.ending()["state"], "cancelled");
    assert_eq!(d.store().generations().unwrap(), [1, 2, 3]);
    let e = b.error("v1.job.cancel", &json!({"job": job}));
    assert_eq!(e["data"]["kind"], "not_cancellable");
}

#[test]
fn a_job_that_fails_says_why() {
    let d = Daemon::start(|_| {});
    let mut c = d.connect();
    // Generation 1's package isn't in the store, so what is live is
    // unknown.
    d.store().set_ref(RefName::Committed, 1).unwrap();
    c.result("v1.gc", &json!({"keep": 1}));
    let end = c.ending();
    assert_eq!(
        (&end["state"], &end["result"]),
        (&json!("failed"), &json!(null))
    );
    let error = end["error"].as_str().unwrap();
    assert!(error.contains("objects/meta/"), "{error}");
    assert_eq!(d.store().generations().unwrap(), [1, 2, 3]);
}

#[test]
fn only_an_admin_may_change_anything() {
    if me() == 0 {
        // Root always may: this needs an ordinary user.
        return;
    }
    let d = Daemon::start(|c| c.me = me() + 1);
    let mut c = d.connect();
    for params in [json!({}), json!({"dry_run": true})] {
        let e = c.error("v1.gc", &params);
        assert_eq!(
            (&e["code"], &e["data"]["kind"]),
            (&json!(1), &json!("forbidden"))
        );
        // There is no polkit to say otherwise.
        let message = e["message"].as_str().unwrap();
        let start = "only root may call v1.gc now: the system bus can't be reached: ";
        assert!(message.starts_with(start), "{message}");
    }
    assert_eq!(c.result("v1.job.list", &json!({}))["jobs"], json!([]));
    assert_eq!(c.result("v1.status", &json!({}))["refs"]["current"], 3);
    assert_eq!(c.result("v1.list", &json!({}))["generation"], 3);
    assert_eq!(d.store().generations().unwrap(), [1, 2, 3]);
}

#[test]
fn requests_sent_together_are_answered_in_order() {
    let d = Daemon::start(|_| {});
    let mut c = d.connect();
    let one = |id: u32| {
        format!(
            "{}\n",
            json!({"jsonrpc": "2.0", "id": id, "method": "v1.status"})
        )
    };
    let all: String = (0..200).map(one).collect();
    // In pieces that don't end where the lines do.
    for piece in all.as_bytes().chunks(777) {
        c.0.get_mut().write_all(piece).unwrap();
    }
    for id in 0..200 {
        assert_eq!(c.next().unwrap()["id"], id);
    }
}

#[test]
fn a_client_that_says_no_more_still_gets_its_answers() {
    let d = Daemon::start(|_| {});
    let held = d.hold();
    let mut c = d.connect();
    c.ask(1, "v1.version", &json!({}));
    c.ask(2, "v1.gc", &json!({"keep": 1}));
    c.0.get_ref().shutdown(Shutdown::Write).unwrap();
    assert_eq!(c.next().unwrap()["id"], 1);
    assert_eq!(c.next().unwrap()["id"], 2);
    c.stage("waiting");
    drop(held);
    assert_eq!(c.ending()["state"], "done");
    assert!(c.next().is_none());
}

#[test]
fn a_request_too_long_ends_the_connection() {
    let d = Daemon::start(|_| {});
    let mut c = d.connect();
    let request = json!({"jsonrpc": "2.0", "id": 1, "method": "v1.version"}).to_string();
    // The longest there may be.
    let padding = " ".repeat(ordin_api::MAX_REQUEST - request.len());
    c.send(&format!("{request}{padding}\n"));
    assert_eq!(c.next().unwrap()["id"], 1);
    c.send(&" ".repeat(ordin_api::MAX_REQUEST + 1));
    let v = c.next().unwrap();
    assert_eq!(
        (&v["id"], &v["error"]["code"]),
        (&json!(null), &json!(-32600))
    );
    assert_eq!(v["error"]["message"], "a request is at most 65536 bytes");
    assert!(c.next().is_none());
}

#[test]
fn silent_and_slow_clients_are_dropped_but_not_those_who_follow_a_job() {
    let quiet = Duration::from_millis(300);
    let d = Daemon::start(|c| {
        c.limits.quiet = quiet;
        c.limits.request = quiet;
    });
    let held = d.hold();
    let mut follower = d.connect();
    follower.result("v1.gc", &json!({"keep": 1}));
    follower.stage("waiting");
    let mut silent = d.connect();
    silent.result("v1.version", &json!({}));
    // One that sends a byte now and then never finishes its request.
    let mut slow = d.connect();
    let start = Instant::now();
    slow.send("{");
    let mut writer = slow.0.get_ref().try_clone().unwrap();
    let dripping = std::thread::spawn(move || {
        while writer.write_all(b" ").is_ok() {
            std::thread::sleep(quiet / 10);
        }
    });
    assert!(slow.next().is_none());
    assert!(start.elapsed() >= quiet);
    dripping.join().unwrap();
    assert!(silent.next().is_none());
    std::thread::sleep(quiet);
    drop(held);
    assert_eq!(follower.ending()["state"], "done");
    // Once the job has ended, its follower is like anyone else.
    assert!(follower.next().is_none());
}

#[test]
fn a_client_that_doesnt_read_is_dropped() {
    let d = Daemon::start(|c| c.limits.reply = Duration::from_millis(200));
    let mut c = d.connect();
    let request = format!(
        "{}\n",
        json!({"jsonrpc": "2.0", "id": 1, "method": "v1.status"})
    );
    // More answers than the socket holds: the daemon stops reading, so
    // this write fails once it gives up.
    let all = request.repeat(50_000);
    assert!(c.0.get_mut().write_all(all.as_bytes()).is_err());
    let mut rest = Vec::new();
    let _ = c.0.read_to_end(&mut rest);
    // The daemon is none the worse.
    d.connect().result("v1.version", &json!({}));
}

#[test]
fn connections_beyond_the_limit_are_told_and_closed() {
    let d = Daemon::start(|c| c.limits.admins = 2);
    let (mut a, mut b) = (d.connect(), d.connect());
    a.result("v1.version", &json!({}));
    b.result("v1.version", &json!({}));
    let mut c = d.connect();
    let v = c.next().unwrap();
    assert_eq!(v["error"]["data"]["kind"], "too_many_connections");
    assert!(c.next().is_none());
    drop(a);
    // The place is free as soon as the daemon sees that it left.
    let start = Instant::now();
    loop {
        let mut c = d.connect();
        c.ask(7, "v1.version", &json!({}));
        if c.next().unwrap().get("result").is_some() {
            break;
        }
        assert!(start.elapsed() < HANG);
    }
}

#[test]
fn it_stops_when_nobody_needs_it() {
    let idle = Duration::from_millis(400);
    let mut d = Daemon::start(|c| {
        c.idle = idle;
        c.keep_jobs = idle * 3;
    });
    let mut c = d.connect();
    c.result("v1.version", &json!({}));
    // An open connection needs it.
    std::thread::sleep(idle * 2);
    c.result("v1.gc", &json!({}));
    c.ending();
    let ended = Instant::now();
    drop(c);
    d.ended();
    // So does a finished job, as long as it is remembered; and only then
    // does it begin to be idle, give or take a look.
    let stayed = ended.elapsed();
    assert!(stayed >= idle * 4 - look_every(idle), "{stayed:?}");
}

#[test]
fn it_looks_often_enough_to_stop_in_time() {
    let ms = Duration::from_millis;
    assert_eq!(look_every(ms(400)), ms(100));
    assert_eq!(look_every(ms(4000)), ms(1000));
    assert_eq!(look_every(ms(30_000)), ms(1000));
    assert_eq!(look_every(Duration::ZERO), Duration::ZERO);
}

#[test]
fn refusals_are_logged_with_who_was_refused() {
    #[derive(Clone, Default)]
    struct Log(Arc<std::sync::Mutex<Vec<u8>>>);
    impl Write for Log {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().write(bytes)
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let log = Log::default();
    let writer = log.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(move || writer.clone())
        .with_ansi(false)
        .without_time()
        .finish();
    let shared = Shared {
        config: config(Path::new("/")),
        jobs: Jobs::new(HANG),
        reads: [Semaphore::new(1), Semaphore::new(1)],
        questions: Semaphore::new(1),
        prompts: Arc::default(),
        refusals: Refusals::default(),
        planning: tokio::sync::Mutex::new(()),
        plans: Plans::default(),
        slots: Arc::default(),
    };
    let caller = Caller::new(1234, Some(99), 0);
    tracing::subscriber::with_default(subscriber, || {
        shared.refused(caller, "v1.gc");
        // Too soon after the first to be logged.
        shared.refused(caller, "v1.gc");
    });
    let said = String::from_utf8(log.0.lock().unwrap().clone()).unwrap();
    assert_eq!(said.lines().count(), 1, "{said}");
    for part in [
        "WARN",
        "refused: v1.gc",
        "uid=1234",
        "pid=99",
        "not_logged=0",
    ] {
        assert!(said.contains(part), "{part}: {said}");
    }
}

#[test]
fn stopping_cancels_the_job_and_tells_who_follows_it() {
    let mut d = Daemon::start(|_| {});
    let _held = d.hold();
    let mut c = d.connect();
    c.result("v1.gc", &json!({"keep": 1}));
    c.stage("waiting");
    d.stop();
    assert_eq!(c.ending()["state"], "cancelled");
    let told = Instant::now();
    assert!(c.next().is_none());
    d.ended();
    // It waits for its clients only as long as they are there.
    assert!(told.elapsed() < GOODBYE, "{:?}", told.elapsed());
    assert_eq!(d.store().generations().unwrap(), [1, 2, 3]);
}
