// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! The daemon under systemd, from the units it ships with: started by its
//! first client, asked by root and by an ordinary user, whom the system's
//! polkit allows what its rules say, and gone when idle.
//!
//! It installs the program and its units on the machine it runs on and
//! needs root, so it runs only where `ORDIN_TEST_LIVE_REQUIRED` is set: in
//! CI, on a machine made for the run. It refuses a machine that has an
//! Ordin store, and stops polkit for a while. `ORDIN_TEST_LIVE_ORDIN` names
//! the `ordin` program, whose answers the daemon's are compared with, and
//! which asks the daemon as people would.
//!
//! It also has the daemon make plans (ORD-430) from a repository served
//! over HTTPS, with real helpers: `ORDIN_TEST_LIVE_HELPER` names
//! `ordin-helper`, which is installed where the unit starts it from. For
//! that it makes the `ordin-helper` user from its sysusers file, writes
//! `/etc/ordin`, and adds the test server's CA to the system's trust
//! store, all of which it takes away again. The sandbox must be allowed
//! first, as `scripts/ci/sandbox.sh` allows it.

#[cfg(test)]
#[path = "../../ordin-fetch/tests/server/mod.rs"]
mod server;

#[cfg(test)]
mod live {
    use std::fs;
    use std::io::{BufRead, BufReader};
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::process::CommandExt;
    use std::path::Path;
    use std::process::{Command, Output, Stdio};
    use std::time::{Duration, Instant};

    use ordin_api::{
        Client, ClientError, ErrorKind, Gc, JobId, JobResult, List, RpcError, SOCKET, State,
    };
    use ordin_core::Arch;
    use ordin_plan::{Lock, Policy};
    use ordin_store::{RefName, Store, Verity};
    use serde_json::{Value, json};

    use crate::server::{Ca, Server};

    const STORE: &str = "/var/lib/ordin";
    /// The file system the store is on: ext4 with fs-verity, as ordind
    /// requires by default, in a file of its own, mounted here. The store
    /// is a directory in it, bound on [`STORE`].
    const IMAGE: &str = "/run/ordin-live-test.img";
    const MOUNTED: &str = "/run/ordin-live-test";
    const PROGRAMS: &str = "/usr/libexec/ordin";
    const UNITS: &str = "/run/systemd/system";
    const POLICY: &str = "/usr/share/polkit-1/actions/com.ordinpm.policy";
    const RULE: &str = "/etc/polkit-1/rules.d/00-ordin-test.rules";
    const ETC: &str = "/etc/ordin";
    const CA: &str = "/usr/local/share/ca-certificates/ordin-live-test.crt";
    const HELPER_USER: &str = "ordin-helper";
    /// `nobody`, on every distribution there is.
    const NOBODY: u32 = 65534;
    const HANG: Duration = Duration::from_secs(30);

    /// Set for the copies of this test that act as a client.
    const ROLE: &str = "ORDIN_TEST_LIVE_ROLE";

    fn systemctl(args: &[&str]) -> String {
        let o = Command::new("systemctl").args(args).output().unwrap();
        let out = String::from_utf8(o.stdout).unwrap();
        // is-active says no by failing.
        assert!(
            o.status.success() || args.first() == Some(&"is-active"),
            "systemctl {args:?}: {out}{}",
            String::from_utf8_lossy(&o.stderr)
        );
        out.trim().to_owned()
    }

    fn pid() -> u32 {
        systemctl(&["show", "--value", "-p", "MainPID", "ordind.service"])
            .parse()
            .unwrap()
    }

    /// Takes away everything the test put on the machine.
    struct Installed;

    impl Drop for Installed {
        fn drop(&mut self) {
            if std::thread::panicking() {
                let log = Command::new("journalctl")
                    .args(["-u", "ordind.service", "-u", "ordind.socket", "--no-pager"])
                    .output();
                if let Ok(o) = log {
                    eprintln!("{}", String::from_utf8_lossy(&o.stdout));
                }
            }
            let _ = Command::new("systemctl")
                .args(["stop", "ordind.socket", "ordind.service"])
                .status();
            let _ = fs::remove_file(format!("{UNITS}/ordind.socket"));
            let _ = fs::remove_file(format!("{UNITS}/ordind.service"));
            let _ = fs::remove_dir_all(format!("{UNITS}/ordind.service.d"));
            let _ = fs::remove_dir_all(PROGRAMS);
            // Unmounted first, so nothing below is removed through them.
            for mounted in [STORE, MOUNTED] {
                let _ = Command::new("umount").arg(mounted).status();
            }
            let _ = fs::remove_dir_all(STORE);
            let _ = fs::remove_dir_all(MOUNTED);
            let _ = fs::remove_file(IMAGE);
            let _ = fs::remove_file(POLICY);
            let _ = fs::remove_file(RULE);
            let _ = Command::new("systemctl")
                .args(["unmask", "--runtime", "polkit.service"])
                .status();
            let _ = Command::new("systemctl").arg("daemon-reload").status();
        }
    }

    fn install() -> Installed {
        for path in [STORE, IMAGE, MOUNTED, PROGRAMS, POLICY, RULE] {
            assert!(
                !Path::new(path).exists(),
                "{path} is there: this machine isn't for tests"
            );
        }
        let installed = Installed;
        fs::create_dir_all(PROGRAMS).unwrap();
        let ordin = std::env::var("ORDIN_TEST_LIVE_ORDIN").unwrap();
        let helper = std::env::var("ORDIN_TEST_LIVE_HELPER").unwrap();
        for (from, to) in [
            (Path::new(env!("CARGO_BIN_EXE_ordind")), "ordind"),
            (Path::new(&helper), "ordin-helper"),
            // The ordinary user may not be able to reach the originals.
            (&std::env::current_exe().unwrap(), "client"),
            (Path::new(&ordin), "ordin"),
        ] {
            let to = format!("{PROGRAMS}/{to}");
            fs::copy(from, &to).unwrap();
            fs::set_permissions(&to, fs::Permissions::from_mode(0o755)).unwrap();
        }
        let ours = Path::new(env!("CARGO_MANIFEST_DIR"));
        fs::copy(ours.join("polkit/com.ordinpm.policy"), POLICY).unwrap();
        // The units just as they ship, but for shorter times.
        let units = ours.join("systemd");
        for unit in ["ordind.socket", "ordind.service"] {
            fs::copy(units.join(unit), format!("{UNITS}/{unit}")).unwrap();
        }
        fs::create_dir_all(format!("{UNITS}/ordind.service.d")).unwrap();
        fs::write(
            format!("{UNITS}/ordind.service.d/test.conf"),
            format!("[Service]\nExecStart=\nExecStart={PROGRAMS}/ordind --idle 2 --keep-jobs 4\n"),
        )
        .unwrap();
        installed
    }

    fn store() -> Store {
        let image = fs::File::create_new(IMAGE).unwrap();
        image.set_len(64 << 20).unwrap();
        drop(image);
        let here = Path::new("/");
        run("mkfs.ext4", &["-q", "-O", "verity", IMAGE], here);
        fs::create_dir(MOUNTED).unwrap();
        run("mount", &["-o", "loop", IMAGE, MOUNTED], here);
        let made = format!("{MOUNTED}/store");
        drop(Store::create(Path::new(&made), Verity::Require).unwrap());
        fs::create_dir(STORE).unwrap();
        run("mount", &["--bind", &made, STORE], here);
        let store = Store::open(Path::new(STORE), Verity::Require).unwrap();
        for (arch, parent) in [
            (Arch::X86_64, None),
            (Arch::Aarch64, Some(1)),
            (Arch::X86_64, Some(2)),
        ] {
            let lock = Lock {
                arch,
                request: Vec::new(),
                snapshot: None,
                policy: Policy::default(),
                packages: Vec::new(),
                choices: Vec::new(),
                soft: Vec::new(),
            };
            store.new_generation(&lock, parent, None).unwrap();
        }
        store.set_ref(RefName::Current, 3).unwrap();
        store
    }

    /// What the daemon refused with.
    fn refused<T: std::fmt::Debug>(r: Result<T, ClientError>) -> RpcError {
        match r {
            Err(ClientError::Refused(e)) => e,
            other => panic!("{other:?}"),
        }
    }

    fn a_gc(dry_run: bool) -> Gc {
        Gc {
            dry_run,
            ..Gc::default()
        }
    }

    /// This test again, in a process of its own, as a client run by `uid`.
    fn client(role: &str, uid: u32) -> Command {
        let mut c = Command::new(format!("{PROGRAMS}/client"));
        c.args(["--exact", "live::a_client", "--nocapture"])
            .env(ROLE, role)
            .current_dir("/")
            .uid(uid)
            .gid(uid);
        c
    }

    /// The CLI, run by `uid`, with no terminal.
    fn ordin(uid: u32, args: &[&str]) -> Output {
        Command::new(format!("{PROGRAMS}/ordin"))
            .args(args)
            .current_dir("/")
            .uid(uid)
            .gid(uid)
            .output()
            .unwrap()
    }

    /// What the CLI printed as JSON, with the exit code it gave.
    fn said(o: &Output) -> (Option<i32>, Value) {
        let v = serde_json::from_slice(&o.stdout).unwrap_or_else(|e| {
            panic!(
                "{e}: {}{}",
                String::from_utf8_lossy(&o.stdout),
                String::from_utf8_lossy(&o.stderr)
            )
        });
        (o.status.code(), v)
    }

    /// Lists the jobs `uid` may see, which must all be theirs, and returns
    /// the exit code.
    fn only_theirs(uid: u32) -> Option<i32> {
        let (code, v) = said(&ordin(uid, &["job", "list", "--json"]));
        for job in v["jobs"].as_array().unwrap() {
            assert_eq!(job["owner"], uid, "{v}");
        }
        code
    }

    /// The CLI asks the daemon as people would: what it may do, it does,
    /// and what it may not, it is told, with exit codes to say so.
    fn the_cli_asks() {
        let (code, v) = said(&ordin(NOBODY, &["gc", "--dry-run", "--json"]));
        assert_eq!(code, Some(8), "{v}");
        assert!(
            v["error"].as_str().unwrap().contains("needs a password"),
            "{v}"
        );
        let o = ordin(NOBODY, &["gc", "--dry-run"]);
        assert_eq!(o.status.code(), Some(8));
        assert!(String::from_utf8_lossy(&o.stderr).starts_with("ordin: error: "));
        assert_eq!(only_theirs(NOBODY), Some(0));
        let (code, v) = said(&ordin(0, &["gc", "--dry-run", "--json"]));
        assert_eq!(code, Some(0), "{v}");
        assert_eq!(
            (&v["kept"], &v["removed"], &v["dry_run"]),
            (&json!([1, 2, 3]), &json!([]), &json!(true))
        );
        let o = ordin(0, &["gc", "--dry-run"]);
        assert_eq!(o.status.code(), Some(0));
        let notes = String::from_utf8_lossy(&o.stderr);
        assert!(notes.starts_with("ordin: job "), "{notes}");
        // The running system's store is ordind's alone.
        let (code, v) = said(&ordin(0, &["gc", "--root", "/", "--json"]));
        assert_eq!(code, Some(1), "{v}");
        assert!(
            v["error"].as_str().unwrap().contains("running system's"),
            "{v}"
        );
    }

    /// What the copies of this test do; nothing in an ordinary run.
    #[test]
    fn a_client() {
        match std::env::var(ROLE).as_deref() {
            // Anyone may read, and by default changing anything takes an
            // administrator's password.
            Ok("ordinary") => {
                assert_eq!(rustix::process::geteuid().as_raw(), NOBODY);
                let mut c = Client::connect().unwrap();
                let status = c.status().unwrap();
                assert_eq!(status.refs["current"], Some(3), "{status:?}");
                let e = refused(c.gc(a_gc(true)));
                assert_eq!(e.kind(), Some(ErrorKind::AuthorizationRequired), "{e}");
                // There is no agent here to ask for it.
                let e = refused(c.gc(Gc {
                    interactive: true,
                    ..Gc::default()
                }));
                let why = "no polkit agent is there to ask for it";
                assert!(e.message.ends_with(why), "{e}");
                assert_eq!(c.jobs().unwrap(), []);
            }
            // Says what comes of a dry run, and of a collection.
            Ok("collects") => {
                for dry_run in [true, false] {
                    let mut c = Client::connect().unwrap();
                    match c.gc(a_gc(dry_run)) {
                        Ok(job) => println!("says {:?}", c.follow(job.job, |_| {}).unwrap().state),
                        Err(ClientError::Refused(e)) => println!("says {}: {e}", e.data.kind),
                        Err(e) => panic!("{e}"),
                    }
                }
            }
            // Starts a job, says so, and is killed.
            Ok("killed") => {
                let keep = Some(1);
                let mut c = Client::connect().unwrap();
                let job = c.gc(Gc {
                    keep,
                    ..Gc::default()
                });
                println!("job {}", job.unwrap().job);
                std::thread::sleep(HANG);
            }
            _ => {}
        }
    }

    /// What an ordinary user is told of a dry run, and of a collection.
    fn collects() -> [String; 2] {
        let o = client("collects", NOBODY).output().unwrap();
        let out = String::from_utf8(o.stdout).unwrap();
        let said: Vec<String> = out
            .lines()
            .filter_map(|l| l.split_once("says ").map(|(_, s)| s.to_owned()))
            .collect();
        said.try_into().unwrap_or_else(|_| panic!("{out}"))
    }

    /// polkit's rules decide what an ordinary user may do, and without
    /// polkit they may do nothing, while root still may.
    fn polkit_decides() {
        let refused = |said: &str, kind: &str| said.starts_with(&format!("{kind}: "));
        let [dry, real] = collects();
        for said in [dry, real] {
            assert!(refused(&said, "authorization_required"), "{said}");
        }
        // The example in ordin-api's API.md, for one user.
        fs::write(
            RULE,
            "polkit.addRule(function(action, subject) {\n\
             if (action.id == \"com.ordinpm.gc\" && action.lookup(\"dry_run\") == \"true\"\n\
             && subject.user == \"nobody\") { return polkit.Result.YES; }\n});\n",
        )
        .unwrap();
        // polkit takes a moment to see it.
        within("the rule never worked", || {
            let [dry, real] = collects();
            assert!(refused(&real, "authorization_required"), "{real}");
            dry == "Done"
        });
        fs::remove_file(RULE).unwrap();
        within("the rule never went", || {
            refused(&collects()[0], "authorization_required")
        });

        systemctl(&["mask", "--runtime", "--now", "polkit.service"]);
        for said in collects() {
            assert!(refused(&said, "forbidden"), "{said}");
            assert!(said.contains("polkit failed: "), "{said}");
        }
        let mut c = Client::connect().unwrap();
        let job = c.gc(a_gc(true)).unwrap().job;
        assert_eq!(c.follow(job, |_| {}).unwrap().state, State::Done);
        systemctl(&["unmask", "--runtime", "polkit.service"]);
    }

    /// Runs `program` with `args`, which must succeed, and returns what
    /// it printed.
    fn run(program: &str, args: &[&str], dir: &Path) -> String {
        let o = Command::new(program)
            .args(args)
            .current_dir(dir)
            .output()
            .unwrap();
        assert!(
            o.status.success(),
            "{program} {args:?}: {}{}",
            String::from_utf8_lossy(&o.stdout),
            String::from_utf8_lossy(&o.stderr)
        );
        String::from_utf8(o.stdout).unwrap()
    }

    /// Takes away what planning put on the machine.
    struct Planning;

    impl Drop for Planning {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(ETC);
            if fs::remove_file(CA).is_ok() {
                let _ = Command::new("update-ca-certificates")
                    .arg("--fresh")
                    .output();
            }
            let _ = Command::new("userdel").arg(HELPER_USER).output();
            let _ = Command::new("groupdel").arg(HELPER_USER).output();
        }
    }

    /// A repository in `dir/repo` with one package, `hello`, signed by a
    /// key its grants allow every name, and the pin of its first root.
    fn repository(dir: &Path) -> String {
        let ordin = format!("{PROGRAMS}/ordin");
        for key in ["alice", "root", "targets", "index", "snapshot", "timestamp"] {
            run(&ordin, &["key", "generate", key, "--no-passphrase"], dir);
        }
        let public = fs::read_to_string(dir.join("alice.pub")).unwrap();
        let hex = public.strip_prefix("ordin-ed25519 ").unwrap().trim_end();
        fs::write(
            dir.join("grants.toml"),
            format!("[namespace.alice]\nprovides = [\"*\"]\nkeys = [\"ed25519:{hex}\"]\n"),
        )
        .unwrap();
        let tree = dir.join("tree/usr/share/hello");
        fs::create_dir_all(&tree).unwrap();
        fs::write(tree.join("README"), "hello\n").unwrap();
        fs::write(
            dir.join("hello.toml"),
            "format = 1\n\n[package]\nname = \"hello\"\nversion = \"1.0\"\narch = \"noarch\"\n\
             summary = \"A test package\"\nlicense = \"NONE\"\n",
        )
        .unwrap();
        run(
            &ordin,
            &[
                "pack",
                "tree",
                "--manifest",
                "hello.toml",
                "-o",
                "hello.ordin",
            ],
            dir,
        );
        run(&ordin, &["sign", "hello.ordin", "--key", "alice"], dir);
        let online = [
            "--index-key",
            "index",
            "--snapshot-key",
            "snapshot",
            "--timestamp-key",
            "timestamp",
        ];
        let mut init = vec![
            "repo",
            "init",
            "repo",
            "--grants",
            "grants.toml",
            "--root-key",
            "root",
            "--targets-key",
            "targets",
        ];
        init.extend(online);
        run(&ordin, &init, dir);
        // The clock must pass the first snapshot's second.
        std::thread::sleep(Duration::from_millis(1100));
        let mut publish = vec!["repo", "publish", "repo", "hello.ordin"];
        publish.extend(online);
        run(&ordin, &publish, dir);
        let sum = run("sha256sum", &["repo/metadata/1.root.json"], dir);
        format!("sha256:{}", sum.split_whitespace().next().unwrap())
    }

    /// Writes `/etc/ordin/repository.toml` as `text`, root's alone to
    /// change.
    fn configure(text: &str) {
        let file = format!("{ETC}/repository.toml");
        fs::write(&file, text).unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).unwrap();
    }

    /// What the daemon makes of plans: from a repository over HTTPS, whose
    /// CA only the system's trust store holds, through the real helpers,
    /// for root and for an ordinary user alike; and what it refuses.
    fn plans() {
        for path in [ETC, CA] {
            assert!(
                !Path::new(path).exists(),
                "{path} is there: this machine isn't for tests"
            );
        }
        let known = Command::new("getent")
            .args(["passwd", HELPER_USER])
            .status()
            .unwrap();
        assert!(!known.success(), "{HELPER_USER} is a user here already");
        let _planning = Planning;
        let dir = tempfile::tempdir().unwrap();
        let sysusers = dir.path().join("ordin.conf");
        fs::write(&sysusers, include_str!("../systemd/ordin.sysusers")).unwrap();
        run(
            "systemd-sysusers",
            &[sysusers.to_str().unwrap()],
            dir.path(),
        );

        let pin = repository(dir.path());
        let ca = Ca::new();
        fs::write(dir.path().join("ca.der"), ca.der()).unwrap();
        fs::create_dir_all(Path::new(CA).parent().unwrap()).unwrap();
        run(
            "openssl",
            &["x509", "-inform", "der", "-in", "ca.der", "-out", CA],
            dir.path(),
        );
        run("update-ca-certificates", &[], dir.path());
        let server = Server::directory(&ca, dir.path().join("repo"));
        fs::create_dir_all(format!("{ETC}/auth")).unwrap();
        fs::set_permissions(format!("{ETC}/auth"), fs::Permissions::from_mode(0o700)).unwrap();
        let plain = format!("url = \"{}\"\npin = \"{pin}\"\n", server.url());
        configure(&plain);

        // Root, then an ordinary user, through the CLI.
        let (code, v) = said(&ordin(0, &["plan", "install", "hello", "--json"]));
        assert_eq!(code, Some(0), "{v}");
        let plan = &v["plan"];
        assert_eq!(plan["from"]["generation"], 3, "{v}");
        assert_eq!(plan["repository"]["url"], server.url(), "{v}");
        let changes = plan["changes"].as_array().unwrap();
        assert_eq!(changes.len(), 1, "{v}");
        assert_eq!(changes[0]["name"], "hello", "{v}");
        assert_eq!(changes[0]["to"]["version"], "1.0-1", "{v}");
        assert_eq!(v["signers"].as_array().unwrap().len(), 1, "{v}");
        let o = ordin(NOBODY, &["plan", "install", "hello"]);
        let text = String::from_utf8_lossy(&o.stdout);
        assert_eq!(
            o.status.code(),
            Some(0),
            "{text}{}",
            String::from_utf8_lossy(&o.stderr)
        );
        assert!(text.contains("\n  + hello 1.0-1 (noarch)"), "{text}");
        assert!(text.starts_with("plan blake3:"), "{text}");
        // What isn't there can't be met.
        let o = ordin(NOBODY, &["plan", "install", "no-such-package"]);
        assert_eq!(
            o.status.code(),
            Some(6),
            "{}",
            String::from_utf8_lossy(&o.stderr)
        );

        // The fetch helper reached the repository itself, by its name,
        // and told it nothing: it has no credentials.
        let asked = server.requests();
        assert!(
            asked.iter().any(|r| r.path == "metadata/timestamp.json"),
            "{asked:?}"
        );
        let host = server
            .url()
            .trim_start_matches("https://")
            .trim_end_matches('/')
            .to_owned();
        for r in &asked {
            assert_eq!(
                (&r.host, &r.authorization, r.certificate),
                (&host, &None, false),
                "{r:?}"
            );
        }

        // The trusted state is kept, root's alone, with the versions the
        // verify helper vouched for.
        let kept = format!("/var/lib/ordin/repos/{}", pin.replace(':', "-"));
        let record: Value =
            serde_json::from_str(&fs::read_to_string(format!("{kept}/versions")).unwrap()).unwrap();
        assert_eq!(
            record["timestamp"],
            plan["repository"]["versions"]["timestamp"]
        );
        let mode = fs::metadata("/var/lib/ordin/repos")
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o077, 0, "{mode:o}");
        let scratch = fs::metadata("/var/lib/ordin/scratch").unwrap();
        assert_eq!(scratch.permissions().mode() & 0o7777, 0o700);

        // What the daemon refuses.
        let refused = |args: &[&str], kind: &str| {
            let (code, v) = said(&ordin(0, args));
            assert_eq!(code, Some(1), "{v}");
            let error = v["error"].as_str().unwrap();
            assert!(error.contains(kind), "{kind}: {v}");
            error.to_owned()
        };
        let install = ["plan", "install", "hello", "--json"];
        // A configuration others could change.
        let file = format!("{ETC}/repository.toml");
        fs::set_permissions(&file, fs::Permissions::from_mode(0o666)).unwrap();
        refused(&install, "repository.toml");
        // A credential others could read.
        let token = format!("{ETC}/auth/token");
        fs::write(&token, "secret\n").unwrap();
        fs::set_permissions(&token, fs::Permissions::from_mode(0o644)).unwrap();
        configure(&format!("{plain}token-file = \"{token}\"\n"));
        refused(&install, "auth/token");
        fs::remove_file(&token).unwrap();
        configure(&plain);
        // Metadata older than what was kept: as if the repository went back.
        let mut ahead = record.clone();
        ahead["timestamp"] = json!(record["timestamp"].as_u64().unwrap() + 100);
        fs::write(format!("{kept}/versions"), format!("{ahead}\n")).unwrap();
        let why = refused(&install, "went back");
        assert!(why.contains("timestamp metadata"), "{why}");
        fs::write(format!("{kept}/versions"), format!("{record}\n")).unwrap();
        let (code, v) = said(&ordin(0, &install));
        assert_eq!(code, Some(0), "{v}");
        applies(v["digest"].as_str().unwrap());
    }

    /// What the daemon makes of applying the plan `digest`, made from
    /// generation 3 while nothing is staged: polkit decides for others,
    /// and for root the plan is staged, once, through the real helpers,
    /// into a store on a file system with fs-verity, as ordind requires
    /// by default.
    fn applies(digest: &str) {
        // Someone else needs a password, and isn't asked for one here;
        // the plan is still kept.
        let (code, v) = said(&ordin(NOBODY, &["apply", digest, "--json"]));
        assert_eq!(code, Some(8), "{v}");
        assert!(v["error"].as_str().unwrap().contains("password"), "{v}");

        let (code, v) = said(&ordin(0, &["apply", digest, "--json"]));
        assert_eq!(code, Some(0), "{v}");
        assert_eq!(
            (&v["plan"], &v["generation"], &v["packages"], &v["files"]),
            (&json!(digest), &json!(4), &json!(1), &json!(1)),
            "{v}"
        );
        let store = Store::open(Path::new(STORE), Verity::Require).unwrap();
        let (staged, generation) = store.read_ref(RefName::Staged).unwrap().unwrap();
        assert_eq!(staged.generation, 4);
        assert_eq!(json!(staged.digest.to_string()), v["record"]);
        assert!(generation.usr.is_some(), "{generation:?}");
        let (current, _) = store.read_ref(RefName::Current).unwrap().unwrap();
        assert_eq!(current.generation, 3);
        assert_eq!(
            generation.parent.map(|p| (p.number, p.digest)),
            Some((3, current.digest))
        );
        // hello's one file is in the store: root's, read-only, with
        // fs-verity, and nothing is left where the helper wrote it.
        let mut found = Vec::new();
        for prefix in fs::read_dir(format!("{STORE}/objects/files")).unwrap() {
            for object in fs::read_dir(prefix.unwrap().path()).unwrap() {
                let path = object.unwrap().path();
                if fs::read(&path).unwrap() == b"hello\n" {
                    found.push(path);
                }
            }
        }
        assert_eq!(found.len(), 1, "{found:?}");
        let x = rustix::fs::statx(
            rustix::fs::CWD,
            &found[0],
            rustix::fs::AtFlags::SYMLINK_NOFOLLOW,
            rustix::fs::StatxFlags::BASIC_STATS,
        )
        .unwrap();
        let verity = rustix::fs::StatxAttributes::VERITY;
        assert!(
            x.stx_attributes_mask.contains(verity),
            "fs-verity isn't reported"
        );
        assert!(
            x.stx_attributes.contains(verity),
            "{} has no fs-verity",
            found[0].display()
        );
        assert_eq!((x.stx_uid, x.stx_gid, x.stx_mode & 0o7777), (0, 0, 0o444));
        let left: Vec<_> = fs::read_dir(format!("{STORE}/unpack/files"))
            .map(|d| d.map(|e| e.unwrap().path()).collect())
            .unwrap_or_default();
        assert_eq!(left, Vec::<std::path::PathBuf>::new());
        // The whole store checks.
        let o = ordin(0, &["verify", "--store", "--root", "/", "--json"]);
        let (code, v) = said(&o);
        assert_eq!(code, Some(0), "{v}");
        assert_eq!(v["damaged"], false, "{v}");

        // A plan is applied once.
        let (code, v) = said(&ordin(0, &["apply", digest, "--json"]));
        assert_eq!(code, Some(12), "{v}");
        assert!(v["error"].as_str().unwrap().contains("no plan"), "{v}");
        // Nothing more is staged while a generation is.
        let (code, v) = said(&ordin(0, &["plan", "install", "hello", "--json"]));
        assert_eq!(code, Some(0), "{v}");
        let again = v["digest"].as_str().unwrap();
        let (code, v) = said(&ordin(0, &["apply", again, "--json"]));
        assert_eq!(code, Some(13), "{v}");
        assert!(
            v["error"]
                .as_str()
                .unwrap()
                .contains("generation 4 is staged already"),
            "{v}"
        );
        assert_eq!(store.generations().unwrap(), [1, 2, 3, 4]);
    }

    fn within(what: &str, mut done: impl FnMut() -> bool) {
        let start = Instant::now();
        while !done() {
            assert!(start.elapsed() < HANG, "{what}");
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    /// The helpers' user (ORD-420), as `systemd-sysusers` makes it from the
    /// file installed beside the units, in a root of its own, so that the
    /// machine's users stay as they are.
    #[test]
    fn the_helpers_user_is_made_from_its_file() {
        if std::env::var_os("ORDIN_TEST_LIVE_REQUIRED").is_none() {
            eprintln!("skipped: ORDIN_TEST_LIVE_REQUIRED isn't set");
            return;
        }
        let root = tempfile::tempdir().unwrap();
        let conf = root.path().join("usr/lib/sysusers.d/ordin.conf");
        fs::create_dir_all(conf.parent().unwrap()).unwrap();
        fs::write(&conf, include_str!("../systemd/ordin.sysusers")).unwrap();
        let o = Command::new("systemd-sysusers")
            .arg(format!("--root={}", root.path().display()))
            .output()
            .unwrap();
        assert!(o.status.success(), "{o:?}");
        let passwd = fs::read_to_string(root.path().join("etc/passwd")).unwrap();
        let line = passwd
            .lines()
            .find(|l| l.starts_with("ordin-helper:"))
            .unwrap();
        let fields: Vec<&str> = line.split(':').collect();
        let uid: u32 = fields[2].parse().unwrap();
        let gid: u32 = fields[3].parse().unwrap();
        // A system user, never root, with nowhere to log in to.
        assert!(uid != 0 && uid < 1000, "{line}");
        assert!(gid != 0, "{line}");
        assert_eq!(fields[5..], ["/", "/usr/sbin/nologin"], "{line}");
        let group = fs::read_to_string(root.path().join("etc/group")).unwrap();
        assert!(
            group.lines().any(|l| l == format!("ordin-helper:x:{gid}:")),
            "{group}"
        );
    }

    #[test]
    fn it_serves_root_and_others_under_systemd() {
        if std::env::var_os("ORDIN_TEST_LIVE_REQUIRED").is_none() {
            eprintln!("skipped: ORDIN_TEST_LIVE_REQUIRED isn't set");
            return;
        }
        let _installed = install();
        let store = store();
        systemctl(&["daemon-reload"]);
        systemctl(&["start", "ordind.socket"]);
        assert_eq!(
            fs::metadata(SOCKET).unwrap().permissions().mode() & 0o7777,
            0o666
        );
        assert_eq!(systemctl(&["is-active", "ordind.service"]), "inactive");

        // The first client starts it, and gets its answer.
        let mut c = Client::connect().unwrap();
        let status = c.status().unwrap();
        assert_eq!(systemctl(&["is-active", "ordind.service"]), "active");
        let first = pid();
        let proc = fs::read_to_string(format!("/proc/{first}/status")).unwrap();
        // Only what starting helpers takes (ordind.service says why):
        // CAP_CHOWN, CAP_KILL, CAP_SETGID and CAP_SETUID, bits 0, 5, 6, 7.
        for line in [
            "CapEff:\t00000000000000e1",
            "CapBnd:\t00000000000000e1",
            "NoNewPrivs:\t1",
            "Seccomp:\t2",
        ] {
            assert!(proc.contains(line), "{line}: {proc}");
        }
        // It says what the CLI says.
        let program = format!("{PROGRAMS}/ordin");
        let list = c.list(List::default()).unwrap();
        for (daemon, command) in [(json!(status), "status"), (json!(list), "list")] {
            let o = Command::new(&program)
                .args([command, "--root", "/", "--json"])
                .output()
                .unwrap();
            let cli: Value = serde_json::from_slice(&o.stdout).unwrap();
            assert_eq!(daemon, cli, "{command}");
        }
        assert_eq!(status.generations.len(), 3);

        let o = client("ordinary", NOBODY).output().unwrap();
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stdout));

        polkit_decides();
        the_cli_asks();
        plans();
        assert_eq!(store.generations().unwrap(), [1, 2, 3, 4]);

        // A job whose client is killed goes on, and another follows it.
        let held = store.lock_shared().unwrap();
        let mut killed = client("killed", 0).stdout(Stdio::piped()).spawn().unwrap();
        let job: JobId = BufReader::new(killed.stdout.take().unwrap())
            .lines()
            .map(Result::unwrap)
            .find_map(|l| l.split_once("job ").map(|(_, id)| id.parse().unwrap()))
            .unwrap();
        killed.kill().unwrap();
        killed.wait().unwrap();
        let mut held = Some(held);
        let end = c.follow(job, |now| {
            if held.is_none() || now.stage.as_deref() != Some("waiting") {
                return;
            }
            // It can't end while the store is held.
            let e = refused(Client::connect().unwrap().gc(Gc::default()));
            assert_eq!((e.kind(), e.data.job), (Some(ErrorKind::Busy), Some(job)));
            // The CLI is told so too, and sees the job.
            let (code, v) = said(&ordin(0, &["gc", "--json"]));
            assert_eq!(code, Some(9), "{v}");
            let (code, v) = said(&ordin(0, &["job", "list", "--json"]));
            assert_eq!(code, Some(0), "{v}");
            let listed = v["jobs"].as_array().unwrap();
            let it = listed.iter().find(|j| j["job"] == job.to_string());
            assert_eq!(it.map(|j| &j["stage"]), Some(&json!("waiting")), "{v}");
            // Not theirs to see, or to cancel: the daemon doesn't say
            // whether it is there.
            assert_eq!(only_theirs(NOBODY), Some(0));
            let id = job.to_string();
            let (code, v) = said(&ordin(NOBODY, &["job", "cancel", &id, "--json"]));
            assert_eq!(code, Some(1), "{v}");
            assert!(
                v["error"].as_str().unwrap().ends_with("or it isn't yours"),
                "{v}"
            );
            assert_eq!(store.generations().unwrap(), [1, 2, 3, 4]);
            held = None;
        });
        let end = end.unwrap();
        assert!(held.is_none(), "it never waited for the store");
        assert_eq!(end.state, State::Done, "{end:?}");
        let Some(JobResult::Gc(gc)) = end.result else {
            panic!("{end:?}");
        };
        assert_eq!(gc.removed, [1, 2]);
        // So its sandbox lets it do its work; what a ref names stays.
        assert_eq!(store.generations().unwrap(), [3, 4]);

        // Once nobody needs it, it goes; the next client starts another.
        drop(c);
        within("it never stopped", || pid() == 0);
        assert_eq!(
            systemctl(&["show", "--value", "-p", "Result", "ordind.service"]),
            "success"
        );
        assert_eq!(systemctl(&["is-active", "ordind.socket"]), "active");
        assert_eq!(Client::connect().unwrap().jobs().unwrap(), []);
        assert_ne!(pid(), first);
        assert_ne!(pid(), 0);

        // Without its socket, the daemon can't be reached.
        systemctl(&["stop", "ordind.socket", "ordind.service"]);
        let (code, v) = said(&ordin(0, &["gc", "--json"]));
        assert_eq!(code, Some(10), "{v}");
        assert_eq!(store.generations().unwrap(), [3, 4]);
    }
}
