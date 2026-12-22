// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

use super::*;
use crate::message::{Confinement, Limits};
use std::sync::mpsc;

fn start(fds: u32) -> Start {
    Start {
        protocol: PROTOCOL,
        role: "echo".to_owned(),
        confinement: Confinement::Compute,
        limits: Limits::default(),
        fds,
    }
}

#[test]
fn the_program_must_be_an_absolute_path() {
    let error = Launcher::new("ordin-helper")
        .start(&start(0), &[])
        .unwrap_err();
    assert!(matches!(error, Error::Program(_)), "{error}");
}

#[test]
fn root_is_never_a_helpers_user() {
    for (uid, gid) in [(0, 990), (990, 0), (0, 0)] {
        assert!(matches!(
            Launcher::new("/x").as_user(uid, gid),
            Err(Error::Root)
        ));
    }
    let launcher = Launcher::new("/x").as_user(990, 990).unwrap();
    assert_eq!(launcher.user, Some((990, 990)));
}

#[test]
fn root_must_name_the_helpers_user() {
    if !rustix::process::geteuid().is_root() {
        return;
    }
    let error = Launcher::new("/x").start(&start(0), &[]).unwrap_err();
    assert!(matches!(error, Error::Root), "{error}");
}

#[test]
fn the_descriptors_must_be_the_ones_counted() {
    let file = tempfile::tempfile().unwrap();
    let error = Launcher::new("/x")
        .as_user(990, 990)
        .unwrap()
        .start(&start(2), &[std::os::fd::AsFd::as_fd(&file)])
        .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("counts 2 descriptors, and 1 were given"),
        "{error}"
    );
}

#[test]
fn a_program_that_isnt_a_helper_ends_without_answering() {
    // This test program, which takes --role for an option it doesn't know,
    // and says so on its standard error.
    let me = std::env::current_exe().unwrap();
    let launcher = Launcher::new(me).time_limit(Duration::from_secs(60));
    let error = launcher.start(&start(0), &[]).unwrap_err();
    let Error::Ended { how, log } = error else {
        panic!("{error}");
    };
    assert!(how.starts_with("it ended with exit code"), "{how}");
    assert!(log.contains("role"), "{log}");
}

#[test]
fn a_program_that_cant_start_says_why() {
    let launcher = Launcher::new("/nonexistent/ordin-helper").max_frame(1024);
    let error = launcher.start(&start(0), &[]).unwrap_err();
    assert!(
        matches!(error, Error::Io("starting the helper", _)),
        "{error}"
    );
}

#[test]
fn how_a_helper_ended_is_said_in_words() {
    let status = |raw| ExitStatus::from_raw(raw);
    assert_eq!(describe(status(3 << 8)), "it ended with exit code 3");
    assert!(describe(status(libc::SIGSYS)).contains("system-call filter"));
    assert!(describe(status(libc::SIGXFSZ)).contains("past its limit"));
    assert_eq!(describe(status(libc::SIGKILL)), "it was killed");
    assert_eq!(describe(status(libc::SIGTERM)), "it was ended by signal 15");
    // Stopped, which a wait never reports here.
    assert_eq!(describe(status(0x137f)), "it ended");
}

#[test]
fn a_log_line_is_shown_safely() {
    assert_eq!(shown(b"plain\n"), "plain");
    assert_eq!(shown(b"no newline"), "no newline");
    assert_eq!(shown(b"\x1b[2Jcleared\rback\n"), "\\u{1b}[2Jcleared\\rback");
    assert_eq!(shown(b"bad \xff byte"), "bad \u{fffd} byte");
    let long = vec![b'a'; MAX_LINE + 10];
    let text = shown(&long);
    assert!(text.ends_with(" …"));
    assert_eq!(text.len(), MAX_LINE + " …".len());
}

#[test]
fn the_log_keeps_its_last_lines() {
    let (read, mut write) = std::io::pipe().unwrap();
    let tail = Arc::new(Mutex::new(VecDeque::new()));
    let reader = {
        let tail = Arc::clone(&tail);
        std::thread::spawn(move || read_log(read, "test", &tail))
    };
    for n in 0..TAIL + 5 {
        std::io::Write::write_all(&mut write, format!("line {n}\n").as_bytes()).unwrap();
    }
    drop(write);
    reader.join().unwrap();
    let tail = tail.lock().unwrap();
    assert_eq!(tail.len(), TAIL);
    assert_eq!(tail.front().unwrap(), "line 5");
    assert_eq!(tail.back().unwrap(), &format!("line {}", TAIL + 4));
}

#[test]
fn a_log_past_its_limit_is_read_and_dropped() {
    let (read, mut write) = std::io::pipe().unwrap();
    let tail = Arc::new(Mutex::new(VecDeque::new()));
    let reader = {
        let tail = Arc::clone(&tail);
        std::thread::spawn(move || read_log(read, "test", &tail))
    };
    // Twice the limit: the writer is never left blocked.
    let line = vec![b'x'; 1023];
    for _ in 0..(2 * MAX_LOG / 1024) {
        std::io::Write::write_all(&mut write, &line).unwrap();
        std::io::Write::write_all(&mut write, b"\n").unwrap();
    }
    std::io::Write::write_all(&mut write, b"after the limit\n").unwrap();
    drop(write);
    reader.join().unwrap();
    let tail = tail.lock().unwrap();
    assert!(tail.iter().all(|l| l != "after the limit"));
}

/// A log whose last line comes only once it is let through.
struct Gated {
    gate: mpsc::Receiver<()>,
    line: Option<&'static [u8]>,
}

impl Read for Gated {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let Some(line) = self.line.take() else {
            return Ok(0);
        };
        let _ = self.gate.recv();
        buf[..line.len()].copy_from_slice(line);
        Ok(line.len())
    }
}

#[test]
fn the_log_is_read_to_its_end_before_its_tail_is_taken() {
    let (open, gate) = mpsc::channel();
    let mut log = Log::follow(
        Some(Gated {
            gate,
            line: Some(b"the last line\n"),
        }),
        "echo",
    );
    let opener = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(100));
        open.send(()).unwrap();
    });
    assert_eq!(log.tail(), "the last line");
    opener.join().unwrap();
    // Taken again, it is the same, with nothing left to wait for.
    assert_eq!(log.tail(), "the last line");
}

#[test]
fn a_helper_without_a_log_has_an_empty_tail() {
    let mut log = Log::follow(None::<std::io::Empty>, "echo");
    assert_eq!(log.tail(), "");
}
