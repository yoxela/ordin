// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! The sandbox, tried on real processes.
//!
//! Each case runs this program again as a probe: the probe confines itself
//! with [`ordin_sandbox::enter`], tries what a helper must not be able to
//! do, and what it must, and writes what happened, one `name=result` line
//! at a time. A process with more than one thread can't be confined, and a
//! test harness runs tests on threads, so this program has its own `main`
//! and runs its cases one after the other.
//!
//! Where the kernel can't confine at all (an older Landlock, or user
//! namespaces turned off), the cases are skipped with a note, unless
//! `ORDIN_TEST_SANDBOX_REQUIRED` is set, as CI sets it.

use std::collections::BTreeMap;
use std::env;
use std::fmt::Display;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::fd::AsFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::os::unix::process::ExitStatusExt;
use std::path::Path;
use std::process::{Command, ExitCode, Output, Stdio};

use ordin_sandbox::{Kind, Limits, Profile, enter};

/// The namespaces a confined process is looked at for.
const NAMESPACES: [&str; 6] = ["user", "mnt", "ipc", "uts", "cgroup", "net"];

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    if args.get(1).map(String::as_str) == Some("--probe") {
        return probe::run(&args[2..]);
    }
    cases::run()
}

/// Ends the program, saying why, if `result` is an error.
fn must<T, E: Display>(result: Result<T, E>, what: &str) -> T {
    match result {
        Ok(value) => value,
        Err(e) => {
            eprintln!("{what}: {e}");
            std::process::exit(2)
        }
    }
}

/// `ok`, or `err:` and the error number.
fn outcome<T>(result: io::Result<T>) -> String {
    match result {
        Ok(_) => "ok".to_owned(),
        Err(e) => format!("err:{}", e.raw_os_error().unwrap_or(-1)),
    }
}

/// The side that confines itself and reports.
mod probe {
    use super::*;

    pub(super) fn run(args: &[String]) -> ExitCode {
        let arg = |i: usize| args.get(i).map_or("", String::as_str);
        match arg(0) {
            "support" => {
                confine(Kind::Compute, &[], Limits::default());
                say("entered", "yes");
            }
            "compute" => compute(Path::new(arg(1)), Path::new(arg(2))),
            "network" => network(
                must(arg(1).parse(), "the allowed port"),
                must(arg(2).parse(), "the other port"),
                Path::new(arg(3)),
                Path::new(arg(4)),
                Path::new(arg(5)),
            ),
            "write-into" => write_into(Path::new(arg(1)), Path::new(arg(2))),
            "file-size" => file_size(Path::new(arg(1))),
            "wait" => {
                confine(Kind::Compute, &[], Limits::default());
                say("entered", "yes");
                let mut byte = [0];
                let _ = io::stdin().read(&mut byte);
            }
            "kill" => {
                confine(Kind::Compute, &[], Limits::default());
                let _ = rustix::process::kill_process(
                    rustix::process::getppid().unwrap_or(rustix::process::getpid()),
                    rustix::process::Signal::TERM,
                );
                say("killed", "no");
            }
            "chroot" => {
                confine(Kind::Compute, &[], Limits::default());
                let _ = rustix::process::chroot("/");
                say("chroot", "survived");
            }
            "threads" => {
                let (_hold, wait) = std::sync::mpsc::channel::<()>();
                let _thread = std::thread::spawn(move || wait.recv());
                attempt(Kind::Compute, &[]);
            }
            "descriptor" => {
                let _open = must(File::open("/proc/self/status"), "opening a file");
                attempt(Kind::Compute, &[]);
            }
            "root" => attempt(Kind::Compute, &[]),
            other => {
                eprintln!("no case {other:?}");
                return ExitCode::from(2);
            }
        }
        ExitCode::SUCCESS
    }

    fn say(name: &str, value: impl Display) {
        println!("{name}={value}");
        let _ = io::stdout().flush();
    }

    /// The directory of the process's own namespaces, opened while it can
    /// be: confined, it still reads its links through this.
    fn namespaces() -> File {
        must(File::open("/proc/self/ns"), "opening its namespaces")
    }

    /// Says which namespace of each kind the process is in.
    fn say_namespaces(dir: &File) {
        for name in NAMESPACES {
            let link = rustix::fs::readlinkat(dir, name, Vec::new())
                .map(|l| l.to_string_lossy().into_owned())
                .unwrap_or_else(|e| format!("err:{}", e.raw_os_error()));
            say(&format!("ns-{name}"), link);
        }
    }

    /// Confines, or reports why it couldn't and ends.
    fn confine(kind: Kind<'_>, keep: &[std::os::fd::BorrowedFd<'_>], limits: Limits) {
        if let Err(e) = enter(&Profile { kind, keep, limits }) {
            say("refused", e);
            let _ = io::stdout().flush();
            std::process::exit(3);
        }
    }

    /// Tries to confine, and reports what happened either way.
    fn attempt(kind: Kind<'_>, keep: &[std::os::fd::BorrowedFd<'_>]) {
        match enter(&Profile {
            kind,
            keep,
            limits: Limits::default(),
        }) {
            Ok(()) => say("entered", "yes"),
            Err(e) => say("refused", e),
        }
    }

    fn compute(secret: &Path, store: &Path) {
        // The descriptor a helper would be handed.
        let mut handed = must(File::open(secret), "opening the secret");
        let ns = namespaces();
        let uid = rustix::process::getuid().as_raw();
        confine(
            Kind::Compute,
            &[handed.as_fd(), ns.as_fd()],
            Limits {
                memory: 512 << 20,
                ..Limits::default()
            },
        );
        let mut text = String::new();
        say("handed", outcome(handed.read_to_string(&mut text)));
        say("handed-text", text);
        say_namespaces(&ns);
        // Its root, which it can't list, and how that is mounted.
        let root = rustix::fs::open("/", rustix::fs::OFlags::PATH, rustix::fs::Mode::empty())
            .and_then(|root| rustix::fs::fstatvfs(&root));
        match root {
            Ok(stat) => {
                use rustix::fs::StatVfsMountFlags as F;
                for (name, flag) in [
                    ("read-only", F::RDONLY),
                    ("no-set-id", F::NOSUID),
                    ("no-devices", F::NODEV),
                    ("no-programs", F::NOEXEC),
                ] {
                    say(&format!("root-{name}"), stat.f_flag.contains(flag));
                }
            }
            Err(e) => say("root-stat", format!("err:{}", e.raw_os_error())),
        }
        say("by-path", outcome(File::open(secret)));
        say("root", outcome(fs::read_dir("/")));
        say("store", outcome(File::create(store.join("object"))));
        say("inet-socket", outcome(TcpStream::connect("127.0.0.1:9")));
        say(
            "unix-socket",
            outcome(UnixStream::connect("/run/ordin/ordind.sock")),
        );
        // A pair of Unix sockets to itself, as tokio makes; no other kind.
        say(
            "unix-pair",
            outcome(UnixStream::pair().and_then(|(mut a, mut b)| {
                a.write_all(b"x")?;
                let mut byte = [0];
                b.read_exact(&mut byte)?;
                Ok(byte)
            })),
        );
        say(
            "inet-pair",
            outcome(
                rustix::net::socketpair(
                    rustix::net::AddressFamily::INET,
                    rustix::net::SocketType::STREAM,
                    rustix::net::SocketFlags::CLOEXEC,
                    None,
                )
                .map_err(io::Error::from),
            ),
        );
        // Calls on paths fail, and don't kill it: x86_64's C library makes
        // these with older calls than their `*at` forms.
        say("mkdir-by-path", outcome(fs::create_dir(store.join("dir"))));
        say("remove-by-path", outcome(fs::remove_file(secret)));
        say("spawn", outcome(Command::new("/bin/true").status()));
        say("thread", std::thread::spawn(|| 7).join().unwrap_or(0));
        say("same-uid", rustix::process::getuid().as_raw() == uid);
        let limit = |r| {
            rustix::process::getrlimit(r)
                .maximum
                .map_or("none".to_owned(), |m| m.to_string())
        };
        say("memory", limit(rustix::process::Resource::As));
        say("core", limit(rustix::process::Resource::Core));
        let mut big: Vec<u8> = Vec::new();
        say(
            "big",
            outcome(big.try_reserve_exact(1 << 30).map_err(io::Error::other)),
        );
    }

    fn network(allowed: u16, other: u16, readable: &Path, store: &Path, socket: &Path) {
        let ns = namespaces();
        confine(
            Kind::Network {
                ports: &[allowed],
                read: &[readable],
            },
            &[ns.as_fd()],
            Limits::default(),
        );
        say_namespaces(&ns);
        say(
            "allowed-port",
            outcome(TcpStream::connect(("127.0.0.1", allowed))),
        );
        say(
            "other-port",
            outcome(TcpStream::connect(("127.0.0.1", other))),
        );
        say(
            "read-allowed",
            outcome(fs::read_to_string(readable.join("file"))),
        );
        say("list-allowed", outcome(fs::read_dir(readable)));
        say(
            "read-store",
            outcome(fs::read_to_string(store.join("object"))),
        );
        say("write-allowed", outcome(File::create(readable.join("new"))));
        say("write-store", outcome(File::create(store.join("new"))));
        say("unix-socket", outcome(UnixStream::connect(socket)));
        // A pair of Unix sockets to itself, as tokio makes; no other kind.
        say(
            "unix-pair",
            outcome(UnixStream::pair().and_then(|(mut a, mut b)| {
                a.write_all(b"x")?;
                let mut byte = [0];
                b.read_exact(&mut byte)?;
                Ok(byte)
            })),
        );
        say(
            "inet-pair",
            outcome(
                rustix::net::socketpair(
                    rustix::net::AddressFamily::INET,
                    rustix::net::SocketType::STREAM,
                    rustix::net::SocketFlags::CLOEXEC,
                    None,
                )
                .map_err(io::Error::from),
            ),
        );
    }

    fn write_into(dir: &Path, store: &Path) {
        let handed = must(File::open(dir), "opening the directory");
        let fd = handed.as_fd();
        confine(Kind::WriteInto(fd), &[], Limits::default());
        use rustix::fs::{Mode, OFlags};
        let create = OFlags::CREATE | OFlags::WRONLY | OFlags::CLOEXEC;
        let made = rustix::fs::openat(fd, "made", create, Mode::from_raw_mode(0o600))
            .map_err(io::Error::from)
            .and_then(|f| File::from(f).write_all(b"made"));
        say("make", outcome(made));
        say(
            "mkdir",
            outcome(
                rustix::fs::mkdirat(fd, "sub", Mode::from_raw_mode(0o700)).map_err(io::Error::from),
            ),
        );
        say(
            "remove",
            outcome(
                rustix::fs::unlinkat(fd, "made", rustix::fs::AtFlags::empty())
                    .map_err(io::Error::from),
            ),
        );
        say(
            "above",
            outcome(
                rustix::fs::openat(fd, "../escaped", create, Mode::from_raw_mode(0o600))
                    .map_err(io::Error::from),
            ),
        );
        // By path, as code that works by path does: the directory is the
        // root and the working directory, and `..` from it is itself.
        say("path-mkdir", outcome(fs::create_dir("by-path")));
        say("path-write", outcome(fs::write("by-path/kept", b"kept")));
        say(
            "path-read",
            outcome(fs::read("by-path/kept").and_then(|bytes| {
                if bytes == b"kept" {
                    Ok(())
                } else {
                    Err(io::Error::other(format!("read {bytes:?}")))
                }
            })),
        );
        say(
            "path-lock",
            outcome(File::open("by-path/kept").and_then(|file| {
                file.try_lock().map_err(|e| match e {
                    std::fs::TryLockError::Error(e) => e,
                    std::fs::TryLockError::WouldBlock => io::Error::other("held"),
                })
            })),
        );
        say(
            "path-write-gone",
            outcome(fs::write("by-path/gone", b"gone")),
        );
        say("path-remove", outcome(fs::remove_file("by-path/gone")));
        say(
            "path-above",
            outcome(fs::write("../escaped-by-path", b"out")),
        );
        say("store", outcome(File::create(store.join("object"))));
        say("socket", outcome(TcpStream::connect("127.0.0.1:9")));
        say(
            "cwd",
            std::env::current_dir().map_or_else(
                |e| format!("err:{}", e.raw_os_error().unwrap_or(-1)),
                |cwd| cwd.display().to_string(),
            ),
        );
        trusted_state();
    }

    /// What `ordin-tuf` does to start a trusted state in a directory it
    /// makes, each step said on its own (ORD-430): `tempfile` finds the
    /// working directory first.
    fn trusted_state() {
        use std::os::unix::fs::DirBuilderExt;
        let state = Path::new("state");
        say(
            "state-mkdir",
            outcome(
                fs::DirBuilder::new()
                    .recursive(true)
                    .mode(0o700)
                    .create(state),
            ),
        );
        say("state-stat", outcome(fs::symlink_metadata(state)));
        say(
            "state-list",
            outcome(fs::read_dir(state).map(Iterator::count)),
        );
        match tempfile::NamedTempFile::new_in(state) {
            Err(e) => say("state-temp", outcome::<()>(Err(e))),
            Ok(mut temp) => {
                say("state-temp", "ok");
                say(
                    "state-temp-write",
                    outcome(
                        temp.write_all(b"root")
                            .and_then(|()| temp.as_file().sync_all()),
                    ),
                );
                say(
                    "state-persist",
                    outcome(temp.persist(state.join("root.json")).map_err(|e| e.error)),
                );
            }
        }
        say(
            "state-sync",
            outcome(File::open(state).and_then(|dir| dir.sync_all())),
        );
    }

    fn file_size(dir: &Path) {
        let handed = must(File::open(dir), "opening the directory");
        let fd = handed.as_fd();
        confine(
            Kind::WriteInto(fd),
            &[],
            Limits {
                file_size: 4096,
                ..Limits::default()
            },
        );
        use rustix::fs::{Mode, OFlags};
        let file = must(
            rustix::fs::openat(
                fd,
                "big",
                OFlags::CREATE | OFlags::WRONLY | OFlags::CLOEXEC,
                Mode::from_raw_mode(0o600),
            )
            .map_err(io::Error::from),
            "making a file",
        );
        say("wrote", outcome(File::from(file).write_all(&[0; 8192])));
    }
}

/// The side that starts probes and checks what they say.
mod cases {
    use super::*;

    struct Ran {
        said: BTreeMap<String, String>,
        output: Output,
    }

    impl Ran {
        fn get(&self, name: &str) -> &str {
            self.said.get(name).map_or("(not said)", String::as_str)
        }
    }

    fn probe(case: &str, args: &[&str], stdin: Stdio) -> Ran {
        let me = must(env::current_exe(), "finding this program");
        let output = must(
            Command::new(me)
                .arg("--probe")
                .arg(case)
                .args(args)
                .stdin(stdin)
                .output(),
            "starting a probe",
        );
        let said = String::from_utf8_lossy(&output.stdout)
            .lines()
            .filter_map(|l| l.split_once('='))
            .map(|(k, v)| (k.to_owned(), v.to_owned()))
            .collect();
        Ran { said, output }
    }

    /// Which namespace of `name`'s kind this process is in.
    fn own_namespace(name: &str) -> String {
        let link = must(
            fs::read_link(format!("/proc/self/ns/{name}")),
            "reading a namespace",
        );
        link.to_string_lossy().into_owned()
    }

    fn err(code: i32) -> String {
        format!("err:{code}")
    }

    fn run_case(name: &str, case: fn()) {
        print!("test {name} ... ");
        let _ = io::stdout().flush();
        case();
        println!("ok");
    }

    pub(super) fn run() -> ExitCode {
        // What ran these tests may have left descriptors that every probe
        // would inherit, and refuse; nothing here is to be inherited.
        must(
            ordin_sandbox::close_on_exec_above_stdio(),
            "marking inherited descriptors",
        );
        let root = rustix::process::geteuid().is_root();
        if root {
            // Root's only case: a sandbox never takes root.
            run_case("root_is_refused", root_is_refused);
            return ExitCode::SUCCESS;
        }
        let support = probe("support", &[], Stdio::null());
        if support.get("entered") != "yes" {
            let why = support.get("refused").to_owned();
            if env::var_os("ORDIN_TEST_SANDBOX_REQUIRED").is_some() {
                eprintln!("the sandbox is required, and can't be entered here: {why}");
                return ExitCode::FAILURE;
            }
            println!("skipping the sandbox's cases: it can't be entered here: {why}");
            return ExitCode::SUCCESS;
        }
        run_case("compute_has_nothing_but_what_it_was_handed", compute);
        run_case("network_reaches_only_its_ports_and_reads", network);
        run_case("write_into_writes_only_beneath_its_directory", write_into);
        run_case("a_file_past_its_limit_ends_the_process", file_size);
        run_case("a_confined_process_cant_be_read_or_traced", not_dumpable);
        run_case("a_forbidden_call_kills_the_process", forbidden_calls);
        run_case("a_second_thread_is_refused", threads);
        run_case("an_unexpected_descriptor_is_refused", descriptor);
        ExitCode::SUCCESS
    }

    fn scratch() -> tempfile::TempDir {
        must(tempfile::tempdir(), "making a scratch directory")
    }

    fn write(path: &Path, text: &str) {
        must(fs::write(path, text), "writing a file");
    }

    fn compute() {
        let dir = scratch();
        // A credential the test user could read itself: only the sandbox
        // stands in the way.
        let secret = dir.path().join("token");
        write(&secret, "s3cret");
        let store = dir.path().join("store");
        must(fs::create_dir(&store), "making the store");
        let ran = probe("compute", &[path(&secret), path(&store)], Stdio::null());
        assert!(ran.output.status.success(), "{:?}", ran.output);
        assert_eq!(ran.get("handed"), "ok");
        assert_eq!(ran.get("handed-text"), "s3cret");
        // A namespace of every kind of its own.
        for name in NAMESPACES {
            assert_ne!(
                ran.get(&format!("ns-{name}")),
                own_namespace(name),
                "{name}"
            );
        }
        for flag in ["read-only", "no-set-id", "no-devices", "no-programs"] {
            assert_eq!(ran.get(&format!("root-{flag}")), "true", "{flag}");
        }
        // The root is empty: no credential, no store, nothing to list.
        assert_eq!(ran.get("by-path"), err(libc::ENOENT));
        assert_eq!(ran.get("root"), err(libc::EACCES));
        assert_eq!(ran.get("store"), err(libc::ENOENT));
        assert_eq!(ran.get("inet-socket"), err(libc::EPERM));
        assert_eq!(ran.get("unix-socket"), err(libc::EPERM));
        assert_eq!(ran.get("unix-pair"), "ok");
        assert_eq!(ran.get("inet-pair"), err(libc::EPERM));
        assert_eq!(ran.get("mkdir-by-path"), err(libc::ENOENT));
        assert_eq!(ran.get("remove-by-path"), err(libc::ENOENT));
        assert!(secret.exists());
        assert_eq!(ran.get("spawn"), err(libc::EPERM));
        assert_eq!(ran.get("thread"), "7");
        assert_eq!(ran.get("same-uid"), "true");
        assert_eq!(ran.get("memory"), (512u64 << 20).to_string());
        assert_eq!(ran.get("core"), "0");
        assert_ne!(ran.get("big"), "ok");
        assert!(!store.join("object").exists());
    }

    fn network() {
        let dir = scratch();
        let readable = dir.path().join("certs");
        must(fs::create_dir(&readable), "making a readable directory");
        write(&readable.join("file"), "a certificate");
        let store = dir.path().join("store");
        must(fs::create_dir(&store), "making the store");
        write(&store.join("object"), "an object");
        let allowed = must(TcpListener::bind("127.0.0.1:0"), "listening");
        let other = must(TcpListener::bind("127.0.0.1:0"), "listening");
        let port = |l: &TcpListener| must(l.local_addr(), "a port").port().to_string();
        let socket = dir.path().join("ordind.sock");
        let _unix = must(UnixListener::bind(&socket), "listening on a socket");
        let ran = probe(
            "network",
            &[
                &port(&allowed),
                &port(&other),
                path(&readable),
                path(&store),
                path(&socket),
            ],
            Stdio::null(),
        );
        assert!(ran.output.status.success(), "{:?}", ran.output);
        assert_eq!(ran.get("allowed-port"), "ok");
        // Refused by Landlock, not by the listener, which would accept.
        assert_eq!(ran.get("other-port"), err(libc::EACCES));
        assert_eq!(ran.get("read-allowed"), "ok");
        assert_eq!(ran.get("list-allowed"), "ok");
        assert_eq!(ran.get("read-store"), err(libc::EACCES));
        // The system's network, and a namespace of every other kind of its
        // own.
        for name in NAMESPACES {
            let own = own_namespace(name);
            if name == "net" {
                assert_eq!(ran.get("ns-net"), own);
            } else {
                assert_ne!(ran.get(&format!("ns-{name}")), own, "{name}");
            }
        }
        assert_eq!(ran.get("write-allowed"), err(libc::EACCES));
        assert_eq!(ran.get("write-store"), err(libc::EACCES));
        assert_eq!(ran.get("unix-socket"), err(libc::EPERM));
        assert_eq!(ran.get("unix-pair"), "ok");
        assert_eq!(ran.get("inet-pair"), err(libc::EPERM));
        assert!(!readable.join("new").exists() && !store.join("new").exists());
    }

    fn write_into() {
        let dir = scratch();
        let into = dir.path().join("into");
        must(fs::create_dir(&into), "making the directory");
        let store = dir.path().join("store");
        must(fs::create_dir(&store), "making the store");
        let ran = probe("write-into", &[path(&into), path(&store)], Stdio::null());
        assert!(ran.output.status.success(), "{:?}", ran.output);
        assert_eq!(ran.get("make"), "ok");
        assert_eq!(ran.get("mkdir"), "ok");
        assert_eq!(ran.get("remove"), "ok");
        assert_eq!(ran.get("above"), err(libc::EACCES));
        for by_path in [
            "path-mkdir",
            "path-write",
            "path-read",
            "path-lock",
            "path-write-gone",
            "path-remove",
        ] {
            assert_eq!(ran.get(by_path), "ok", "{by_path}");
        }
        // `..` from the root is the root: the file is made inside.
        assert_eq!(ran.get("path-above"), "ok");
        assert!(into.join("escaped-by-path").is_file());
        assert_eq!(
            must(fs::read(into.join("by-path/kept")), "the file"),
            b"kept"
        );
        assert!(!into.join("by-path/gone").exists());
        assert!(!dir.path().join("escaped-by-path").exists());
        assert_eq!(ran.get("store"), err(libc::ENOENT));
        assert_eq!(ran.get("socket"), err(libc::EPERM));
        assert_eq!(ran.get("cwd"), "/");
        for state in [
            "state-mkdir",
            "state-stat",
            "state-list",
            "state-temp",
            "state-temp-write",
            "state-persist",
            "state-sync",
        ] {
            assert_eq!(ran.get(state), "ok", "{state}");
        }
        assert!(into.join("state/root.json").is_file());
        assert!(into.join("sub").is_dir());
        assert!(!into.join("made").exists());
        assert!(!dir.path().join("escaped").exists());
        assert!(!store.join("object").exists());
    }

    fn file_size() {
        let dir = scratch();
        let ran = probe("file-size", &[path(dir.path())], Stdio::null());
        assert_eq!(
            ran.output.status.signal(),
            Some(libc::SIGXFSZ),
            "{:?}",
            ran.output
        );
        let size = must(fs::metadata(dir.path().join("big")), "the file").len();
        assert_eq!(size, 4096);
    }

    fn not_dumpable() {
        let me = must(env::current_exe(), "finding this program");
        let mut child = must(
            Command::new(me)
                .args(["--probe", "wait"])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn(),
            "starting a probe",
        );
        let mut line = [0; 11];
        if let Some(out) = child.stdout.as_mut() {
            must(out.read_exact(&mut line), "reading the probe");
        }
        assert_eq!(&line, b"entered=yes");
        // The same user can't read its memory or environment.
        let environ = fs::read(format!("/proc/{}/environ", child.id()));
        assert_eq!(
            environ.map_err(|e| e.kind()).err(),
            Some(io::ErrorKind::PermissionDenied)
        );
        // What the kernel says of it: no capabilities, no new privileges,
        // and the filters, three of them.
        let status = must(
            fs::read_to_string(format!("/proc/{}/status", child.id())),
            "reading the probe's status",
        );
        let field = |name: &str| {
            status
                .lines()
                .find_map(|l| l.strip_prefix(name).map(str::trim))
                .unwrap_or("(missing)")
                .to_owned()
        };
        for set in ["CapInh:", "CapPrm:", "CapEff:", "CapAmb:"] {
            assert_eq!(field(set), "0000000000000000", "{set}");
        }
        assert_eq!(field("NoNewPrivs:"), "1");
        assert_eq!(field("Seccomp:"), "2");
        assert_eq!(field("Seccomp_filters:"), "3");
        drop(child.stdin.take());
        assert!(must(child.wait(), "waiting").success());
    }

    fn forbidden_calls() {
        for case in ["kill", "chroot"] {
            let ran = probe(case, &[], Stdio::null());
            assert_eq!(
                ran.output.status.signal(),
                Some(libc::SIGSYS),
                "{case}: {:?}",
                ran.output
            );
            assert!(ran.said.is_empty(), "{case}: {:?}", ran.said);
        }
    }

    fn threads() {
        let ran = probe("threads", &[], Stdio::null());
        assert!(
            ran.get("refused").contains("has 2 threads"),
            "{:?}",
            ran.said
        );
    }

    fn descriptor() {
        let ran = probe("descriptor", &[], Stdio::null());
        assert!(
            ran.get("refused").contains("is open, and wasn't expected"),
            "{:?}",
            ran.said
        );
    }

    fn root_is_refused() {
        let ran = probe("root", &[], Stdio::null());
        assert!(ran.get("refused").contains("never root"), "{:?}", ran.said);
    }

    fn path(p: &Path) -> &str {
        match p.to_str() {
            Some(s) => s,
            None => {
                eprintln!("{} isn't UTF-8", p.display());
                std::process::exit(2)
            }
        }
    }
}
