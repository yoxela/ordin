// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! The program itself, given its socket as systemd gives it: as standard
//! input. `tests/live.rs` does the same under systemd.

#[cfg(test)]
mod daemon {
    use std::io::{BufRead, BufReader, Write};
    use std::os::fd::OwnedFd;
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::Path;
    use std::process::{Child, Command, Output, Stdio};
    use std::time::Duration;

    use ordin_store::{Store, Verity};
    use serde_json::{Value, json};

    fn ordind(stdin: Stdio, args: &[&str]) -> Child {
        Command::new(env!("CARGO_BIN_EXE_ordind"))
            .args(args)
            .stdin(stdin)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap()
    }

    fn system() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("var/lib")).unwrap();
        Store::create(&dir.path().join("var/lib/ordin"), Verity::WhereSupported).unwrap();
        dir
    }

    fn call(stream: &UnixStream, method: &str) -> Value {
        let request = json!({"jsonrpc": "2.0", "id": 1, "method": method});
        let mut stream = stream;
        stream.write_all(format!("{request}\n").as_bytes()).unwrap();
        let mut line = String::new();
        BufReader::new(stream).read_line(&mut line).unwrap();
        serde_json::from_str(&line).unwrap()
    }

    fn connect(path: &Path) -> UnixStream {
        let stream = UnixStream::connect(path).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        stream
    }

    fn log(o: &Output) -> String {
        // Standard output is never used: under systemd it could be the
        // socket.
        assert!(o.stdout.is_empty());
        String::from_utf8(o.stderr.clone()).unwrap()
    }

    #[test]
    fn it_serves_the_socket_on_its_standard_input_and_stops_when_idle() {
        let dir = system();
        let path = dir.path().join("s");
        let listener = UnixListener::bind(&path).unwrap();
        // Connected before the daemon runs, as the client that makes
        // systemd start it is.
        let client = connect(&path);
        let root = dir.path().to_str().unwrap();
        let start = |listener: &UnixListener| {
            let fd = OwnedFd::from(listener.try_clone().unwrap());
            ordind(fd.into(), &["--root", root, "--idle", "1"])
        };
        let first = start(&listener);
        let v = call(&client, "v1.version");
        assert_eq!(v["result"]["version"], env!("CARGO_PKG_VERSION"));
        drop(client);
        let o = first.wait_with_output().unwrap();
        assert_eq!(o.status.code(), Some(0));
        let said = log(&o);
        assert!(said.contains("INFO serving root="), "{said}");
        assert!(said.contains("INFO idle: stopping"), "{said}");
        // A client that comes while no daemon runs waits for the next one.
        let client = connect(&path);
        let second = start(&listener);
        assert_eq!(call(&client, "v1.status")["result"]["root"], root);
        // And SIGTERM stops it at once, with a client still there.
        let pid = rustix::process::Pid::from_child(&second);
        rustix::process::kill_process(pid, rustix::process::Signal::TERM).unwrap();
        let o = second.wait_with_output().unwrap();
        assert_eq!(o.status.code(), Some(0));
        assert!(log(&o).contains("INFO stopped"), "{}", log(&o));
    }

    /// The flags of descriptor `fd` of process `pid`, from `fdinfo`.
    fn flags(pid: u32, fd: u32) -> u32 {
        let info = std::fs::read_to_string(format!("/proc/{pid}/fdinfo/{fd}")).unwrap();
        let line = info.lines().find(|l| l.starts_with("flags:")).unwrap();
        u32::from_str_radix(line.trim_start_matches("flags:").trim(), 8).unwrap()
    }

    #[test]
    fn what_it_inherited_beyond_standard_error_no_helper_inherits() {
        let dir = system();
        let path = dir.path().join("s");
        let listener = UnixListener::bind(&path).unwrap();
        let client = connect(&path);
        let root = dir.path().to_str().unwrap();
        let held = dir.path().join("held");
        std::fs::write(&held, "").unwrap();
        // The shell opens descriptor 5 without close-on-exec, as a careless
        // parent would leave one, and becomes the daemon.
        let fd = OwnedFd::from(listener.try_clone().unwrap());
        let daemon = Command::new("/bin/sh")
            .args([
                "-c",
                "exec \"$0\" --root \"$1\" --idle 1 5<\"$2\"",
                env!("CARGO_BIN_EXE_ordind"),
                root,
                held.to_str().unwrap(),
            ])
            .stdin(Stdio::from(fd))
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        // Once it answers, it has marked what it inherited.
        let v = call(&client, "v1.version");
        assert_eq!(v["result"]["version"], env!("CARGO_PKG_VERSION"));
        let cloexec = cloexec_flag();
        assert_ne!(
            flags(daemon.id(), 5) & cloexec,
            0,
            "5 should be close-on-exec"
        );
        assert_eq!(flags(daemon.id(), 0) & cloexec, 0, "standard input stays");
        drop(client);
        let o = daemon.wait_with_output().unwrap();
        assert_eq!(o.status.code(), Some(0), "{}", log(&o));
    }

    /// `O_CLOEXEC`, as `fdinfo` shows it.
    fn cloexec_flag() -> u32 {
        rustix::fs::OFlags::CLOEXEC.bits()
    }

    #[test]
    fn started_by_hand_it_says_how_it_is_started() {
        let o = ordind(Stdio::null(), &[]).wait_with_output().unwrap();
        assert_eq!(o.status.code(), Some(1));
        let said = log(&o);
        assert!(
            said.contains("ERROR standard input isn't a listening Unix socket"),
            "{said}"
        );
        assert!(said.contains("ordind.socket"), "{said}");
        let o = ordind(Stdio::null(), &["--nonsense"])
            .wait_with_output()
            .unwrap();
        assert_eq!(o.status.code(), Some(2));
    }
}
