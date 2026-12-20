// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! The daemon under systemd, from the units it ships with: started by its
//! first client, asked by root and by an ordinary user, whom the system's
//! polkit allows what its rules say, and gone when idle.
//!
//! It installs the program and its units on the machine it runs on and
//! needs root, so it runs only where `ORDIN_TEST_LIVE_REQUIRED` is set: in
//! CI, on a machine made for the run. It refuses a machine that has an
//! Ordin store, and stops polkit for a while. `ORDIN_TEST_LIVE_ORDIN` names the `ordin` program, whose
//! answers the daemon's are compared with.

#[cfg(test)]
mod live {
    use std::fs;
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixStream;
    use std::os::unix::process::CommandExt;
    use std::path::Path;
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    use ordin_api::SOCKET;
    use ordin_core::Arch;
    use ordin_plan::{Lock, Policy};
    use ordin_store::{RefName, Store, Verity};
    use serde_json::{Value, json};

    const STORE: &str = "/var/lib/ordin";
    const PROGRAMS: &str = "/usr/libexec/ordin";
    const UNITS: &str = "/run/systemd/system";
    const POLICY: &str = "/usr/share/polkit-1/actions/com.ordinpm.policy";
    const RULE: &str = "/etc/polkit-1/rules.d/00-ordin-test.rules";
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
            let _ = fs::remove_dir_all(STORE);
            let _ = fs::remove_file(POLICY);
            let _ = fs::remove_file(RULE);
            let _ = Command::new("systemctl")
                .args(["unmask", "--runtime", "polkit.service"])
                .status();
            let _ = Command::new("systemctl").arg("daemon-reload").status();
        }
    }

    fn install() -> Installed {
        for path in [STORE, PROGRAMS, POLICY, RULE] {
            assert!(
                !Path::new(path).exists(),
                "{path} is there: this machine isn't for tests"
            );
        }
        let installed = Installed;
        fs::create_dir_all(PROGRAMS).unwrap();
        for (from, to) in [
            (Path::new(env!("CARGO_BIN_EXE_ordind")), "ordind"),
            // The ordinary user may not be able to reach the original.
            (&std::env::current_exe().unwrap(), "client"),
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
        let store = Store::create(Path::new(STORE), Verity::WhereSupported).unwrap();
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

    struct Client(BufReader<UnixStream>);

    impl Client {
        fn connect() -> Self {
            let stream = UnixStream::connect(SOCKET).unwrap();
            stream.set_read_timeout(Some(HANG)).unwrap();
            Self(BufReader::new(stream))
        }

        fn next(&mut self) -> Value {
            let mut line = String::new();
            self.0.read_line(&mut line).unwrap();
            serde_json::from_str(&line).unwrap()
        }

        fn call(&mut self, method: &str, params: &Value) -> Value {
            let request = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params});
            self.0
                .get_mut()
                .write_all(format!("{request}\n").as_bytes())
                .unwrap();
            self.next()
        }

        /// The job followed, once it has ended.
        fn end(&mut self) -> Value {
            loop {
                let update = self.next();
                if update["params"]["state"] != "running" {
                    return update["params"].clone();
                }
            }
        }

        fn result(&mut self, method: &str, params: &Value) -> Value {
            let v = self.call(method, params);
            assert_eq!(v.get("error"), None, "{method}");
            v["result"].clone()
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

    /// What the copies of this test do; nothing in an ordinary run.
    #[test]
    fn a_client() {
        match std::env::var(ROLE).as_deref() {
            // Anyone may read, and by default changing anything takes an
            // administrator's password.
            Ok("ordinary") => {
                assert_eq!(rustix::process::geteuid().as_raw(), NOBODY);
                let mut c = Client::connect();
                let status = c.call("v1.status", &json!({}));
                assert_eq!(status["result"]["refs"]["current"], 3, "{status}");
                let refused = c.call("v1.gc", &json!({"dry_run": true}));
                let kind = &refused["error"]["data"]["kind"];
                assert_eq!(kind, "authorization_required", "{refused}");
                // There is no agent here to ask for it.
                let refused = c.call("v1.gc", &json!({"interactive": true}));
                let message = refused["error"]["message"].as_str().unwrap();
                assert!(message.ends_with("no polkit agent is there to ask for it"));
                let jobs = c.call("v1.job.list", &json!({}));
                assert_eq!(jobs["result"]["jobs"], json!([]), "{jobs}");
            }
            // Says what comes of a dry run, and of a collection.
            Ok("collects") => {
                for dry_run in [true, false] {
                    let mut c = Client::connect();
                    let v = c.call("v1.gc", &json!({"dry_run": dry_run}));
                    if v.get("error").is_some() {
                        println!("says {}", v["error"]);
                    } else {
                        println!("says {}", c.end()["state"]);
                    }
                }
            }
            // Starts a job, says so, and is killed.
            Ok("killed") => {
                let job = Client::connect().call("v1.gc", &json!({"keep": 1}));
                println!("job {}", job["result"]["job"].as_str().unwrap());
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
        let refused = |said: &str, kind: &str| said.contains(&format!("\"kind\":\"{kind}\""));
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
            dry == "\"done\""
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
        let mut c = Client::connect();
        c.result("v1.gc", &json!({"dry_run": true}));
        assert_eq!(c.end()["state"], "done");
        systemctl(&["unmask", "--runtime", "polkit.service"]);
    }

    fn within(what: &str, mut done: impl FnMut() -> bool) {
        let start = Instant::now();
        while !done() {
            assert!(start.elapsed() < HANG, "{what}");
            std::thread::sleep(Duration::from_millis(100));
        }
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
        let mut c = Client::connect();
        let status = c.result("v1.status", &json!({}));
        assert_eq!(systemctl(&["is-active", "ordind.service"]), "active");
        let first = pid();
        let proc = fs::read_to_string(format!("/proc/{first}/status")).unwrap();
        for line in ["CapEff:\t0000000000000000", "NoNewPrivs:\t1", "Seccomp:\t2"] {
            assert!(proc.contains(line), "{line}: {proc}");
        }
        // It says what the CLI says.
        let ordin = std::env::var("ORDIN_TEST_LIVE_ORDIN").unwrap();
        for (method, command) in [("v1.status", "status"), ("v1.list", "list")] {
            let o = Command::new(&ordin)
                .args([command, "--root", "/", "--json"])
                .output()
                .unwrap();
            let cli: Value = serde_json::from_slice(&o.stdout).unwrap();
            assert_eq!(c.result(method, &json!({})), cli, "{method}");
        }
        assert_eq!(status["generations"].as_array().unwrap().len(), 3);

        let o = client("ordinary", NOBODY).output().unwrap();
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stdout));

        polkit_decides();
        assert_eq!(store.generations().unwrap(), [1, 2, 3]);

        // A job whose client is killed goes on, and another follows it.
        let held = store.lock_shared().unwrap();
        let mut killed = client("killed", 0).stdout(Stdio::piped()).spawn().unwrap();
        let job = BufReader::new(killed.stdout.take().unwrap())
            .lines()
            .map(Result::unwrap)
            .find_map(|l| l.split_once("job ").map(|(_, id)| id.to_owned()))
            .unwrap();
        killed.kill().unwrap();
        killed.wait().unwrap();
        let now = c.call("v1.job.watch", &json!({"job": job}));
        assert_eq!(now["result"]["state"], "running", "{now}");
        let second = c.call("v1.gc", &json!({}));
        // An update of the job may come first.
        let second = if second.get("method").is_some() {
            c.next()
        } else {
            second
        };
        assert_eq!(second["error"]["data"]["job"], json!(job), "{second}");
        assert_eq!(store.generations().unwrap(), [1, 2, 3]);
        drop(held);
        let end = c.end();
        assert_eq!(end["state"], "done", "{end}");
        assert_eq!(end["result"]["gc"]["removed"], json!([1, 2]));
        // So its sandbox lets it do its work.
        assert_eq!(store.generations().unwrap(), [3]);

        // Once nobody needs it, it goes; the next client starts another.
        drop(c);
        within("it never stopped", || pid() == 0);
        assert_eq!(
            systemctl(&["show", "--value", "-p", "Result", "ordind.service"]),
            "success"
        );
        assert_eq!(systemctl(&["is-active", "ordind.socket"]), "active");
        let mut c = Client::connect();
        let jobs = c.call("v1.job.list", &json!({}));
        assert_eq!(jobs["result"]["jobs"], json!([]), "{jobs}");
        assert_ne!(pid(), first);
        assert_ne!(pid(), 0);
    }
}
