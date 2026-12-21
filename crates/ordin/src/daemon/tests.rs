// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

use ordin_api::JobId;

use super::*;

fn job(state: State) -> Job {
    Job {
        job: JobId::from_bytes([2; 16]),
        method: "v1.gc".to_owned(),
        owner: 0,
        state,
        stage: None,
        cancellable: false,
        result: None,
        error: None,
    }
}

#[test]
fn how_a_job_ended_is_its_exit_code() {
    assert_eq!(exit_code(&job(State::Running)), 0);
    assert_eq!(exit_code(&job(State::Done)), 0);
    assert_eq!(exit_code(&job(State::Failed)), 1);
    assert_eq!(exit_code(&job(State::Cancelled)), 11);
    let e = ended(&job(State::Cancelled));
    assert_eq!(crate::exit::of(&e), crate::exit::CANCELLED);
    let e = ended(&Job {
        error: Some("no".to_owned()),
        ..job(State::Failed)
    });
    assert_eq!(
        e.to_string(),
        format!("job {} failed: no", JobId::from_bytes([2; 16]))
    );
    assert_eq!(crate::exit::of(&e), crate::exit::FAILED);
}

#[test]
fn someone_is_asked_only_at_a_terminal_and_unless_told_not_to() {
    for stdin in [false, true] {
        for stderr in [false, true] {
            for root in [false, true] {
                for no_ask in [false, true] {
                    for json in [false, true] {
                        let here = Here {
                            stdin,
                            stderr,
                            root,
                        };
                        let a = Asker::of(here, no_ask, json);
                        let want = stdin && stderr && !no_ask;
                        assert_eq!(a.interactive, want, "{here:?} {no_ask} {json}");
                        assert_eq!(a.root, root);
                        assert_eq!(a.progress, !json);
                    }
                }
            }
        }
    }
}

#[test]
fn nobody_is_asked_without_a_terminal_or_when_told_not_to() {
    // The tests' standard input is no terminal.
    let here = Asker::here(false, false);
    assert!(!here.interactive);
    assert!(here.progress);
    assert_eq!(here.root, rustix::process::geteuid().is_root());
    let quiet = Asker::here(true, true);
    assert!(!quiet.interactive);
    assert!(!quiet.progress);
}

#[test]
fn an_agent_that_cant_be_trusted_isnt_started() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let path = agent::tests::program(dir.path(), agent::PROGRAM, "exit 0", 0o777);
    assert!(start_agent(&[dir.path()], false).is_none());
    assert!(start_agent(&[dir.path()], true).is_none());
    let none = tempfile::tempdir().unwrap();
    assert!(start_agent(&[none.path()], true).is_none());
    // One there to trust is started, and waited for.
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert!(start_agent(&[dir.path()], false).is_some());
}

/// Runs `gc` as `asker`, with an agent in its own directory that says it
/// was started, against a daemon that refuses. Returns what the daemon
/// was asked, and whether the agent was started.
fn asked(asker: Asker) -> (String, bool) {
    use std::io::{BufRead, BufReader, Write};
    let dir = tempfile::tempdir().unwrap();
    let started = dir.path().join("started");
    let script = format!("touch {}\nexec 1>&-\nsleep 5", started.display());
    agent::tests::program(dir.path(), agent::PROGRAM, &script, 0o755);
    let socket = dir.path().join("ordind.sock");
    let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
    let daemon = std::thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        let mut line = String::new();
        BufReader::new(&stream).read_line(&mut line).unwrap();
        let e = ordin_api::RpcError::new(ordin_api::ErrorKind::Forbidden, "no");
        (&stream)
            .write_all(ordin_api::error_line(Some(&ordin_api::Id::Number(1)), &e).as_bytes())
            .unwrap();
        line
    });
    let args = GcArgs {
        root: None,
        keep: None,
        dry_run: true,
        no_ask_password: false,
        daemon: crate::cli::DaemonArgs { socket },
        json: false,
    };
    let e = gc(&args, asker, &[dir.path()]).unwrap_err();
    assert_eq!(crate::exit::of(&e), crate::exit::REFUSED);
    (daemon.join().unwrap(), started.exists())
}

#[test]
fn only_someone_at_a_terminal_who_isnt_root_gets_an_agent() {
    let at = |interactive, root| Asker {
        interactive,
        root,
        progress: false,
    };
    let (line, agent) = asked(at(true, false));
    assert!(line.contains("\"interactive\":true"), "{line}");
    assert!(agent);
    // polkit isn't asked about root.
    let (line, agent) = asked(at(true, true));
    assert!(line.contains("\"interactive\":true"), "{line}");
    assert!(!agent);
    let (line, agent) = asked(at(false, false));
    assert!(line.contains("\"interactive\":false"), "{line}");
    assert!(!agent);
}
