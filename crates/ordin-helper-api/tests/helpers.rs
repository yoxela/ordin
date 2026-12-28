// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! Helpers started, confined and talked to, as `ordind` will.
//!
//! This program is its own helper: started with `--role NAME`, it serves
//! the roles below through [`ordin_helper_api::main`], as `ordin-helper`
//! does. Otherwise it runs the cases, one after the other in one thread.
//! Run as root, as CI's fs-verity jobs and the test VM run it, it starts its
//! helpers as `nobody` and checks what root must see: who the helper is,
//! and that a credential reaches it only as a descriptor.
//!
//! Where the kernel can't confine at all, the cases are skipped with a
//! note, unless `ORDIN_TEST_SANDBOX_REQUIRED` is set, as CI sets it.

use std::env;
use std::fmt::Display;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::fd::AsFd;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use ordin_helper_api::{
    Channel, Confinement, Error, Helper, Kinds, Launcher, Limits, MAX_FDS, Outcome, PROTOCOL,
    Ready, Role, Session, Start,
};

const ROLES: &[Role] = &[
    Role {
        name: "echo",
        kind: Kinds::Compute,
        run: roles::echo,
    },
    Role {
        name: "read-handed",
        kind: Kinds::Compute,
        run: roles::read_handed,
    },
    Role {
        name: "write",
        kind: Kinds::WriteInto,
        run: roles::write,
    },
    Role {
        name: "fail",
        kind: Kinds::Compute,
        run: roles::fail,
    },
    Role {
        name: "hang",
        kind: Kinds::Compute,
        run: roles::hang,
    },
    Role {
        name: "forbidden",
        kind: Kinds::Compute,
        run: roles::forbidden,
    },
    Role {
        name: "noisy-exit",
        kind: Kinds::Compute,
        run: roles::noisy_exit,
    },
    Role {
        name: "many-fds",
        kind: Kinds::Compute,
        run: roles::many_fds,
    },
    Role {
        name: "big",
        kind: Kinds::Compute,
        run: roles::big,
    },
    Role {
        name: "connect",
        kind: Kinds::Network,
        run: roles::connect,
    },
    Role {
        name: "paths",
        kind: Kinds::Network,
        run: roles::paths,
    },
    Role {
        name: "whoami",
        kind: Kinds::Compute,
        run: roles::whoami,
    },
    Role {
        name: "ask-files",
        kind: Kinds::Compute,
        run: roles::ask_files,
    },
    Role {
        name: "serve-files",
        kind: Kinds::Compute,
        run: roles::serve_files,
    },
];

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    match args
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        // Not a helper: one that answers for another protocol.
        ["--role", "wrong-protocol"] => wrong_protocol(),
        // A helper, or the usage it gives for anything but `--role`.
        ["--role" | "--not-a-role", ..] => ordin_helper_api::main(ROLES),
        _ => cases::run(),
    }
}

/// Takes the start message and answers ready for the next protocol.
fn wrong_protocol() -> ExitCode {
    let Ok(socket) = io::stdin().as_fd().try_clone_to_owned() else {
        return ExitCode::FAILURE;
    };
    let channel = Channel::new(UnixStream::from(socket));
    if channel.recv::<Start>(MAX_FDS).is_err() {
        return ExitCode::FAILURE;
    }
    let ready = Outcome::Ok(Ready {
        protocol: PROTOCOL + 1,
    });
    if channel.send(&ready, &[]).is_err() {
        return ExitCode::FAILURE;
    }
    // Until it is ended.
    let _ = channel.recv::<u8>(0);
    ExitCode::SUCCESS
}

/// `ok`, or `err:` and the error number.
fn outcome<T>(result: io::Result<T>) -> String {
    match result {
        Ok(_) => "ok".to_owned(),
        Err(e) => format!("err:{}", e.raw_os_error().unwrap_or(-1)),
    }
}

/// The roles, run by the helper this program starts.
mod roles {
    use super::*;

    fn text<E: Display>(e: E) -> String {
        e.to_string()
    }

    pub(super) fn echo(session: &Arc<Session>) -> Result<(), String> {
        loop {
            match session.recv::<serde_json::Value>(0) {
                Ok((value, _)) => session.send(&value, &[]).map_err(text)?,
                Err(Error::Closed) => return Ok(()),
                Err(e) => return Err(e.to_string()),
            }
        }
    }

    pub(super) fn read_handed(session: &Arc<Session>) -> Result<(), String> {
        let fd = session.handed().first().ok_or("nothing handed")?;
        let mut file = File::from(fd.try_clone().map_err(text)?);
        let mut text = String::new();
        file.read_to_string(&mut text).map_err(super::roles::text)?;
        session.send(&text, &[]).map_err(super::roles::text)
    }

    pub(super) fn write(session: &Arc<Session>) -> Result<(), String> {
        let (name, _): (String, _) = session.recv(0).map_err(text)?;
        let dir = session.handed().first().ok_or("nothing handed")?;
        use rustix::fs::{Mode, OFlags};
        let made = rustix::fs::openat(
            dir,
            name.as_str(),
            OFlags::CREATE | OFlags::WRONLY | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o600),
        )
        .map_err(io::Error::from)
        .and_then(|f| File::from(f).write_all(b"written"));
        let elsewhere = File::create("/tmp/elsewhere");
        // What code that works by path finds: the directory is its root
        // and working directory, so tempfile, which makes a relative
        // directory absolute through the working directory, works too.
        let cwd = match std::env::current_dir() {
            Ok(path) => format!("cwd:{}", path.display()),
            Err(e) => format!("cwd-err:{}", e.raw_os_error().unwrap_or(-1)),
        };
        let temp = tempfile::NamedTempFile::new_in(".");
        let relative = File::create("relative");
        session
            .send(
                &[
                    outcome(made),
                    outcome(elsewhere),
                    cwd,
                    format!("temp-in-dot:{}", outcome(temp)),
                    format!("relative:{}", outcome(relative)),
                ],
                &[],
            )
            .map_err(text)
    }

    pub(super) fn fail(_: &Arc<Session>) -> Result<(), String> {
        Err("asked to fail".to_owned())
    }

    /// Answers nothing, long past the case's time limit of 2 seconds, but
    /// not for ever: a run that can't end it, because the test failed or
    /// was killed, as cargo-mutants kills it, must not leave it running.
    pub(super) fn hang(_: &Arc<Session>) -> Result<(), String> {
        std::thread::sleep(Duration::from_secs(60));
        Err("it was never ended".to_owned())
    }

    pub(super) fn forbidden(_: &Arc<Session>) -> Result<(), String> {
        let _ = rustix::process::chroot("/");
        Ok(())
    }

    pub(super) fn noisy_exit(_: &Arc<Session>) -> Result<(), String> {
        eprintln!("first line");
        eprintln!("a \x1b[31mred\x1b[0m line");
        std::process::exit(5)
    }

    pub(super) fn many_fds(session: &Arc<Session>) -> Result<(), String> {
        let fd = session.handed().first().ok_or("nothing handed")?;
        session
            .send(&"two", &[fd.as_fd(), fd.as_fd()])
            .map_err(text)?;
        let _ = session.recv::<u8>(0);
        Ok(())
    }

    pub(super) fn big(session: &Arc<Session>) -> Result<(), String> {
        session.send(&"x".repeat(4096), &[]).map_err(text)?;
        let _ = session.recv::<u8>(0);
        Ok(())
    }

    pub(super) fn connect(session: &Arc<Session>) -> Result<(), String> {
        let (ports, _): (Vec<u16>, _) = session.recv(0).map_err(text)?;
        let results: Vec<String> = ports
            .iter()
            .map(|&p| outcome(TcpStream::connect(("127.0.0.1", p))))
            .collect();
        session.send(&results, &[]).map_err(text)
    }

    pub(super) fn paths(session: &Arc<Session>) -> Result<(), String> {
        let (paths, _): (Vec<(String, PathBuf)>, _) = session.recv(0).map_err(text)?;
        let results: Vec<String> = paths
            .iter()
            .map(|(what, path)| match what.as_str() {
                "read" => outcome(fs::read(path)),
                _ => outcome(File::create(path)),
            })
            .collect();
        session.send(&results, &[]).map_err(text)
    }

    /// A verify helper that, asked to open, asks for as many files as it
    /// was told first, of the updates repository if it was told so, and
    /// answers with what came: how many, how many were sealed against any
    /// change, and what they held.
    pub(super) fn ask_files(session: &Arc<Session>) -> Result<(), String> {
        use ordin_helper_api::{fetch, verify};
        use rustix::fs::SealFlags;
        let ((count, of_updates), _): ((usize, bool), _) = session.recv(0).map_err(text)?;
        let (_, _): (verify::Request, _) = session.recv(0).map_err(text)?;
        let file = fetch::File {
            path: "objects/blake3/ab/cd".to_owned(),
            tag: String::new(),
            kind: fetch::Kind::Object,
            digest: ordin_core::Digest::blake3(b"x"),
            max: 100,
        };
        let ask = fetch::Request::Files(vec![file; count]);
        let ask = if of_updates {
            verify::Answer::FetchUpdates(ask)
        } else {
            verify::Answer::Fetch(ask)
        };
        session.send(&ask, &[]).map_err(text)?;
        let (fetched, fds): (verify::Request, _) = session.recv(MAX_FDS).map_err(text)?;
        let sealed = SealFlags::SEAL | SealFlags::SHRINK | SealFlags::GROW | SealFlags::WRITE;
        let mut held = Vec::new();
        let mut kept = 0;
        for fd in &fds {
            if rustix::fs::fcntl_get_seals(fd).map_err(text)? == sealed
                && File::from(fd.try_clone().map_err(text)?)
                    .write_all(b"changed")
                    .is_err()
            {
                kept += 1;
            }
            let mut bytes = String::new();
            let mut file = File::from(fd.try_clone().map_err(text)?);
            io::Seek::seek(&mut file, io::SeekFrom::Start(0)).map_err(text)?;
            file.read_to_string(&mut bytes).map_err(text)?;
            held.push(bytes);
        }
        let current = verify::Current {
            snapshot: format!(
                "{} came, {kept} sealed, {fetched:?}: {}",
                fds.len(),
                held.join(",")
            ),
            index: ordin_core::Digest::blake3(b""),
            versions: verify::Versions {
                root: 0,
                targets: 0,
                snapshot: 0,
                timestamp: 0,
            },
            stale: Vec::new(),
            passed_over: Vec::new(),
        };
        let opened = verify::Opened {
            repository: current,
            updates: None,
        };
        session
            .send(&verify::Answer::Opened(opened), &[])
            .map_err(text)
    }

    /// A fetch helper that writes `file N` into each memfd it is handed
    /// for files, and answers a ranking with how many asks for files it
    /// had.
    pub(super) fn serve_files(session: &Arc<Session>) -> Result<(), String> {
        use ordin_helper_api::fetch;
        let mut asked = 0;
        loop {
            match session.recv::<fetch::Request>(MAX_FDS) {
                Ok((fetch::Request::Files(_), fds)) => {
                    asked += 1;
                    let mut lengths = Vec::new();
                    for (n, fd) in fds.iter().enumerate() {
                        let bytes = format!("file {n}");
                        File::from(fd.try_clone().map_err(text)?)
                            .write_all(bytes.as_bytes())
                            .map_err(text)?;
                        lengths.push(bytes.len() as u64);
                    }
                    session
                        .send(&fetch::Answer::Files(lengths), &[])
                        .map_err(text)?;
                }
                Ok((fetch::Request::Rank, _)) => session
                    .send(&fetch::Answer::Mirrors(vec![format!("asked {asked}")]), &[])
                    .map_err(text)?,
                Ok((other, _)) => return Err(format!("asked {other:?}")),
                Err(Error::Closed) => return Ok(()),
                Err(e) => return Err(e.to_string()),
            }
        }
    }

    pub(super) fn whoami(session: &Arc<Session>) -> Result<(), String> {
        let ids = [
            rustix::process::getuid().as_raw(),
            rustix::process::getgid().as_raw(),
            rustix::process::getpid()
                .as_raw_nonzero()
                .get()
                .unsigned_abs(),
        ];
        session.send(&ids, &[]).map_err(text)?;
        let _ = session.recv::<u8>(0);
        Ok(())
    }
}

/// The cases, run by this program as the parent, as `ordind` would be.
mod cases {
    use super::*;

    fn must<T, E: Display>(result: Result<T, E>, what: &str) -> T {
        match result {
            Ok(value) => value,
            Err(e) => {
                eprintln!("{what}: {e}");
                std::process::exit(2)
            }
        }
    }

    /// The error `result` must be.
    fn failure<T>(result: Result<T, Error>) -> Error {
        match result {
            Ok(_) => {
                eprintln!("it should have failed, and didn't");
                std::process::exit(2)
            }
            Err(e) => e,
        }
    }

    fn start(role: &str, confinement: Confinement, fds: u32) -> Start {
        Start {
            protocol: PROTOCOL,
            role: role.to_owned(),
            confinement,
            limits: Limits::default(),
            fds,
        }
    }

    struct Env {
        launcher: Launcher,
    }

    impl Env {
        fn start(
            &self,
            role: &str,
            confinement: Confinement,
            fds: &[std::os::fd::BorrowedFd<'_>],
        ) -> Result<Helper, Error> {
            let count = u32::try_from(fds.len()).unwrap_or(u32::MAX);
            self.launcher.start(&start(role, confinement, count), fds)
        }

        fn started(
            &self,
            role: &str,
            confinement: Confinement,
            fds: &[std::os::fd::BorrowedFd<'_>],
        ) -> Helper {
            must(self.start(role, confinement, fds), role)
        }
    }

    fn run_case(name: &str, env: &Env, case: fn(&Env)) {
        print!("test {name} ... ");
        let _ = io::stdout().flush();
        case(env);
        println!("ok");
    }

    pub(super) fn run() -> ExitCode {
        // What ran these tests may have left descriptors that every helper
        // would inherit, and refuse, as ordind will make sure at its start.
        must(
            ordin_sandbox::close_on_exec_above_stdio(),
            "marking inherited descriptors",
        );
        let me = must(env::current_exe(), "finding this program");
        let root = rustix::process::geteuid().is_root();
        let mut launcher = Launcher::new(&me).time_limit(Duration::from_secs(30));
        if root {
            let error = launcher.start(&start("echo", Confinement::Compute, 0), &[]);
            assert!(matches!(error, Err(Error::Root)), "{error:?}");
            let (uid, gid) = nobody();
            launcher = must(launcher.as_user(uid, gid), "the helpers' user");
        }
        let env = Env { launcher };
        match env.start("echo", Confinement::Compute, &[]) {
            Ok(helper) => must(helper.finish(), "ending the first helper"),
            Err(Error::Refused(why)) if why.contains("couldn't be confined") => {
                if env::var_os("ORDIN_TEST_SANDBOX_REQUIRED").is_some() {
                    eprintln!("the sandbox is required, and helpers can't be confined here: {why}");
                    return ExitCode::FAILURE;
                }
                println!("skipping the helpers' cases: they can't be confined here: {why}");
                return ExitCode::SUCCESS;
            }
            Err(e) => {
                eprintln!("starting a helper: {e}");
                return ExitCode::FAILURE;
            }
        }
        if root {
            run_case("the_helper_is_its_own_user_with_no_groups", &env, whoami);
            run_case("a_credential_reaches_it_only_handed", &env, credentials);
        }
        run_case("messages_go_back_and_forth", &env, echo);
        run_case("a_handed_descriptor_is_read", &env, read_handed);
        run_case("it_writes_only_into_its_directory", &env, write);
        run_case("it_connects_only_to_its_ports", &env, connect);
        run_case("it_reads_only_its_paths", &env, paths);
        run_case(
            "its_id_is_its_process_and_dropping_it_ends_it",
            &env,
            dropped,
        );
        run_case(
            "a_helper_of_another_protocol_is_refused",
            &env,
            other_protocol,
        );
        run_case("anything_but_a_role_is_refused", &env, usage);
        run_case("a_role_that_fails_says_why", &env, fail);
        run_case("a_start_that_doesnt_fit_is_refused", &env, refused);
        run_case("a_helper_that_takes_too_long_is_ended", &env, hang);
        run_case("a_forbidden_call_ends_it", &env, forbidden);
        run_case("how_it_ended_comes_with_its_log", &env, noisy_exit);
        run_case("descriptors_it_shouldnt_send_end_it", &env, many_fds);
        run_case("a_frame_past_its_limit_ends_it", &env, big);
        run_case(
            "the_relay_hands_on_sealed_memfds_and_at_most_a_frames_worth",
            &env,
            relay,
        );
        ExitCode::SUCCESS
    }

    /// `nobody`'s user and group, from `/etc/passwd`.
    fn nobody() -> (u32, u32) {
        let passwd = must(fs::read_to_string("/etc/passwd"), "reading /etc/passwd");
        let line = passwd.lines().find(|l| l.starts_with("nobody:"));
        let ids = line.and_then(|l| {
            let fields: Vec<&str> = l.split(':').collect();
            Some((fields.get(2)?.parse().ok()?, fields.get(3)?.parse().ok()?))
        });
        must(ids.ok_or("no nobody in /etc/passwd"), "the helpers' user")
    }

    fn echo(env: &Env) {
        let mut helper = env.started("echo", Confinement::Compute, &[]);
        for value in [serde_json::json!("text"), serde_json::json!({"a": [1, 2]})] {
            must(helper.send(&value, &[]), "sending");
            let (back, fds): (serde_json::Value, _) = must(helper.recv(0), "receiving");
            assert_eq!(back, value);
            assert!(fds.is_empty());
        }
        must(helper.finish(), "ending it");
    }

    fn read_handed(env: &Env) {
        let dir = must(tempfile::tempdir(), "a scratch directory");
        let token = dir.path().join("token");
        must(fs::write(&token, "s3cret"), "writing a token");
        let file = must(File::open(&token), "opening the token");
        let mut helper = env.started("read-handed", Confinement::Compute, &[file.as_fd()]);
        let (text, _): (String, _) = must(helper.recv(0), "receiving");
        assert_eq!(text, "s3cret");
        must(helper.finish(), "ending it");
    }

    fn write(env: &Env) {
        let dir = must(tempfile::tempdir(), "a scratch directory");
        let into = dir.path().join("into");
        must(fs::create_dir(&into), "making the directory");
        // The helper's user must be able to write it, as ordind arranges.
        must(
            fs::set_permissions(&into, fs::Permissions::from_mode(0o777)),
            "opening it up",
        );
        must(
            fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o755)),
            "opening it up",
        );
        let handed = must(File::open(&into), "opening the directory");
        let mut helper = env.started("write", Confinement::WriteInto, &[handed.as_fd()]);
        must(helper.send(&"result", &[]), "sending");
        let (results, _): (Vec<String>, _) = must(helper.recv(0), "receiving");
        assert_eq!(
            results,
            [
                "ok",
                &format!("err:{}", libc::ENOENT),
                "cwd:/",
                "temp-in-dot:ok",
                "relative:ok"
            ]
        );
        must(helper.finish(), "ending it");
        assert_eq!(
            must(fs::read_to_string(into.join("result")), "the result"),
            "written"
        );
    }

    fn connect(env: &Env) {
        let allowed = must(TcpListener::bind("127.0.0.1:0"), "listening");
        let other = must(TcpListener::bind("127.0.0.1:0"), "listening");
        let port = |l: &TcpListener| must(l.local_addr(), "a port").port();
        let confinement = Confinement::Network {
            ports: vec![port(&allowed)],
            read: vec![],
        };
        let mut helper = env.started("connect", confinement, &[]);
        must(helper.send(&[port(&allowed), port(&other)], &[]), "sending");
        let (results, _): (Vec<String>, _) = must(helper.recv(0), "receiving");
        assert_eq!(results, ["ok".to_owned(), format!("err:{}", libc::EACCES)]);
        must(helper.finish(), "ending it");
    }

    fn paths(env: &Env) {
        let dir = must(tempfile::tempdir(), "a scratch directory");
        // The helper's user must be able to reach both, as root's would:
        // only the sandbox stands in the way.
        must(
            fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o755)),
            "opening it up",
        );
        let allowed = dir.path().join("certificate");
        let other = dir.path().join("token");
        must(fs::write(&allowed, "a certificate"), "writing a file");
        must(fs::write(&other, "s3cret"), "writing a file");
        for file in [&allowed, &other] {
            must(
                fs::set_permissions(file, fs::Permissions::from_mode(0o644)),
                "opening it up",
            );
        }
        let confinement = Confinement::Network {
            ports: vec![],
            read: vec![allowed.clone()],
        };
        let mut helper = env.started("paths", confinement, &[]);
        let asked = [
            ("read".to_owned(), allowed.clone()),
            ("read".to_owned(), other),
            ("write".to_owned(), dir.path().join("new")),
        ];
        must(helper.send(&asked, &[]), "sending");
        let (results, _): (Vec<String>, _) = must(helper.recv(0), "receiving");
        let refused = format!("err:{}", libc::EACCES);
        assert_eq!(results, ["ok".to_owned(), refused.clone(), refused]);
        must(helper.finish(), "ending it");
        assert!(!dir.path().join("new").exists());
    }

    fn dropped(env: &Env) {
        let mut helper = env.started("whoami", Confinement::Compute, &[]);
        let (ids, _): ([u32; 3], _) = must(helper.recv(0), "receiving");
        let id = helper.id();
        assert_eq!(ids[2], id);
        assert!(Path::new(&format!("/proc/{id}")).exists());
        // It waits for a message that never comes, until it is dropped.
        drop(helper);
        assert!(!Path::new(&format!("/proc/{id}")).exists());
    }

    fn other_protocol(env: &Env) {
        let error = failure(env.start("wrong-protocol", Confinement::Compute, &[]));
        assert!(
            matches!(error, Error::Protocol(p) if p == PROTOCOL + 1),
            "{error}"
        );
    }

    fn usage(_: &Env) {
        let me = must(env::current_exe(), "finding this program");
        let ran = must(
            Command::new(me)
                .args(["--not-a-role", "echo"])
                .stdin(Stdio::null())
                .output(),
            "running it",
        );
        assert_eq!(ran.status.code(), Some(2), "{ran:?}");
        let said = String::from_utf8_lossy(&ran.stderr);
        assert!(
            said.starts_with("usage: ordin-helper --role NAME"),
            "{said}"
        );
    }

    fn fail(env: &Env) {
        let mut helper = env.started("fail", Confinement::Compute, &[]);
        let error = failure(helper.recv::<u8>(0));
        assert!(
            matches!(&error, Error::Failed(why) if why == "asked to fail"),
            "{error}"
        );
    }

    fn refused(env: &Env) {
        let dir = must(File::open(env::temp_dir()), "opening a directory");
        let file = must(tempfile::tempfile(), "a file");
        for (role, confinement, fds, says) in [
            (
                "nobody-knows",
                Confinement::Compute,
                vec![],
                "has no role \"nobody-knows\"",
            ),
            (
                "echo",
                Confinement::WriteInto,
                vec![dir.as_fd()],
                "is confined as Compute",
            ),
            (
                "write",
                Confinement::WriteInto,
                vec![file.as_fd()],
                "isn't one",
            ),
        ] {
            let error = failure(env.start(role, confinement, &fds));
            assert!(
                matches!(&error, Error::Refused(why) if why.contains(says)),
                "{error}"
            );
        }
        let mut other = start("echo", Confinement::Compute, 0);
        other.protocol = PROTOCOL + 1;
        let error = failure(env.launcher.start(&other, &[]));
        let says = format!(
            "the start is for protocol {}, and this helper speaks {PROTOCOL}",
            PROTOCOL + 1
        );
        assert!(
            matches!(&error, Error::Refused(why) if why.contains(&says)),
            "{error}"
        );
    }

    fn hang(env: &Env) {
        let launcher = env.launcher.clone().time_limit(Duration::from_secs(2));
        let began = Instant::now();
        let mut helper = must(
            launcher.start(&start("hang", Confinement::Compute, 0), &[]),
            "hang",
        );
        let id = helper.id();
        assert!(matches!(helper.recv::<u8>(0), Err(Error::TimedOut)));
        assert!(began.elapsed() < Duration::from_secs(10));
        // It was ended, and reaped: there is no such process.
        assert!(!Path::new(&format!("/proc/{id}")).exists());
        // Once the time is up, nothing more is tried.
        assert!(matches!(helper.send(&1, &[]), Err(Error::TimedOut)));
    }

    fn forbidden(env: &Env) {
        let mut helper = env.started("forbidden", Confinement::Compute, &[]);
        let error = failure(helper.recv::<u8>(0));
        assert!(
            matches!(&error, Error::Ended { how, .. } if how.contains("system-call filter")),
            "{error}"
        );
    }

    fn noisy_exit(env: &Env) {
        let mut helper = env.started("noisy-exit", Confinement::Compute, &[]);
        let error = failure(helper.recv::<u8>(0));
        let Error::Ended { how, log } = error else {
            eprintln!("it should have ended without answering: {error}");
            std::process::exit(2)
        };
        assert_eq!(how, "it ended with exit code 5");
        // Finished rather than asked, it says the same.
        let helper = env.started("noisy-exit", Confinement::Compute, &[]);
        let error = failure(helper.finish());
        assert!(
            matches!(&error, Error::Ended { how, .. } if how == "it ended with exit code 5"),
            "{error}"
        );
        // Its own lines come first, as it wrote them. A build measuring
        // coverage adds one as it exits, failing to write its profile.
        let mut lines = log.lines();
        assert_eq!(lines.next(), Some("first line"), "{log}");
        assert_eq!(
            lines.next(),
            Some("a \\u{1b}[31mred\\u{1b}[0m line"),
            "{log}"
        );
        assert!(
            lines.all(|line| line.starts_with("LLVM Profile Error: ")),
            "{log}"
        );
    }

    fn many_fds(env: &Env) {
        let file = must(tempfile::tempfile(), "a file");
        let mut helper = env.started("many-fds", Confinement::Compute, &[file.as_fd()]);
        let id = helper.id();
        let error = failure(helper.recv::<String>(1));
        assert!(matches!(error, Error::Descriptors(_)), "{error}");
        assert!(!Path::new(&format!("/proc/{id}")).exists());
    }

    fn big(env: &Env) {
        let launcher = env.launcher.clone().max_frame(1024);
        let mut helper = must(
            launcher.start(&start("big", Confinement::Compute, 0), &[]),
            "big",
        );
        let error = failure(helper.recv::<String>(0));
        assert!(matches!(error, Error::Frame(_)), "{error}");
    }

    /// How many asks for files a fetch helper had, which it then ends.
    fn asked_of(mut fetcher: Helper) -> String {
        use ordin_helper_api::fetch;
        must(
            fetcher.send(&fetch::Request::Rank, &[]),
            "asking the fetcher",
        );
        let (answer, _): (fetch::Answer, _) = must(fetcher.recv(0), "its count");
        let asked = match answer {
            fetch::Answer::Mirrors(asked) => asked,
            other => must(Err(format!("{other:?}")), "what the fetcher answered"),
        };
        must(fetcher.finish(), "ending the fetcher");
        asked.join("")
    }

    /// What the relay brings a verify helper that asks for `count` files,
    /// of the updates repository if `of_updates`, with a fetch helper for
    /// the updates repository if `with_updates`; and how many asks for
    /// files each fetch helper had after, the repository's then the
    /// updates repository's.
    fn relayed(
        env: &Env,
        count: usize,
        of_updates: bool,
        with_updates: bool,
    ) -> (Result<String, Error>, String, Option<String>) {
        use ordin_helper_api::verify;
        let mut asker = env.started("ask-files", Confinement::Compute, &[]);
        let mut fetcher = env.started("serve-files", Confinement::Compute, &[]);
        let mut updates =
            with_updates.then(|| env.started("serve-files", Confinement::Compute, &[]));
        must(asker.send(&(count, of_updates), &[]), "telling it how many");
        let came = match verify::relay(
            &mut asker,
            &mut fetcher,
            updates.as_mut(),
            &verify::Request::Open,
            &[],
        ) {
            Ok(verify::Answer::Opened(opened)) => Ok(opened.repository.snapshot),
            Ok(other) => must(Err(format!("{other:?}")), "what it answered"),
            Err(e) => Err(e),
        };
        (came, asked_of(fetcher), updates.map(asked_of))
    }

    fn relay(env: &Env) {
        // One file, and as many as a frame can hand on: each in a memfd of
        // its own, sealed before the verify helper gets it.
        let came_as = |count: usize| {
            let files: Vec<String> = (0..count).map(|n| format!("file {n}")).collect();
            let lengths: Vec<String> = files.iter().map(|f| f.len().to_string()).collect();
            format!(
                "{count} came, {count} sealed, Fetched(Files([{}])): {}",
                lengths.join(", "),
                files.join(",")
            )
        };
        for count in [1, MAX_FDS] {
            let (came, asked, _) = relayed(env, count, false, false);
            assert_eq!(must(came, "relaying"), came_as(count));
            assert_eq!(asked, "asked 1");
        }
        // One more is refused before the fetch helper is asked anything.
        let (came, asked, _) = relayed(env, MAX_FDS + 1, false, false);
        let error = failure(came);
        assert_eq!(
            error.to_string(),
            Error::Descriptors(format!(
                "the verify helper asked for {} files at once, and at most {MAX_FDS} are",
                MAX_FDS + 1
            ))
            .to_string()
        );
        assert!(matches!(error, Error::Descriptors(_)), "{error}");
        assert_eq!(asked, "asked 0");
        // Each repository's asks reach only its own fetch helper.
        let (came, asked, updates) = relayed(env, 2, true, true);
        assert_eq!(must(came, "relaying"), came_as(2));
        assert_eq!(
            (asked.as_str(), updates.as_deref()),
            ("asked 0", Some("asked 1"))
        );
        let (came, asked, updates) = relayed(env, 2, false, true);
        assert_eq!(must(came, "relaying"), came_as(2));
        assert_eq!(
            (asked.as_str(), updates.as_deref()),
            ("asked 1", Some("asked 0"))
        );
        // And the updates repository is never asked of the repository's.
        let (came, asked, _) = relayed(env, 1, true, false);
        let error = failure(came);
        assert_eq!(
            error.to_string(),
            "a frame: the verify helper asked the updates repository, and there is none"
        );
        assert!(matches!(error, Error::Frame(_)), "{error}");
        assert_eq!(asked, "asked 0");
    }

    fn whoami(env: &Env) {
        let mut helper = env.started("whoami", Confinement::Compute, &[]);
        let (ids, _): ([u32; 3], _) = must(helper.recv(0), "receiving");
        assert_eq!(ids, {
            let (u, g) = nobody();
            [u, g, helper.id()]
        });
        let status = must(
            fs::read_to_string(format!("/proc/{}/status", helper.id())),
            "its status",
        );
        let field = |name: &str| {
            status
                .lines()
                .find_map(|l| l.strip_prefix(name).map(str::trim))
                .unwrap_or("(missing)")
                .to_owned()
        };
        assert_eq!(field("Groups:"), "");
        assert_eq!(field("CapEff:"), "0000000000000000");
        assert_eq!(field("Seccomp:"), "2");
        must(helper.send(&0, &[]), "letting it go");
        must(helper.finish(), "ending it");
    }

    fn credentials(env: &Env) {
        // A credential directory as ordind's would be: root's, and the
        // helper may read beneath it as far as Landlock goes.
        let dir = must(tempfile::tempdir(), "a scratch directory");
        must(
            fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o755)),
            "opening it up",
        );
        let token = dir.path().join("token");
        must(fs::write(&token, "s3cret"), "writing a token");
        must(
            fs::set_permissions(&token, fs::Permissions::from_mode(0o600)),
            "closing it",
        );
        let store = dir.path().join("store");
        must(fs::create_dir(&store), "making the store");
        let confinement = Confinement::Network {
            ports: vec![],
            read: vec![dir.path().to_owned()],
        };
        let mut helper = env.started("paths", confinement, &[]);
        let asks = vec![
            ("read".to_owned(), token.clone()),
            ("write".to_owned(), store.join("object")),
        ];
        must(helper.send(&asks, &[]), "sending");
        let (results, _): (Vec<String>, _) = must(helper.recv(0), "receiving");
        assert_eq!(
            results,
            [
                format!("err:{}", libc::EACCES),
                format!("err:{}", libc::EACCES)
            ]
        );
        must(helper.finish(), "ending it");
        // Handed, it is read.
        let file = must(File::open(&token), "opening the token");
        let mut helper = env.started("read-handed", Confinement::Compute, &[file.as_fd()]);
        let (text, _): (String, _) = must(helper.recv(0), "receiving");
        assert_eq!(text, "s3cret");
        must(helper.finish(), "ending it");
    }
}
