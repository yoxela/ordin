// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::time::Instant;

use super::*;

/// What a fake agent runs once it has started: it waits to be made to go,
/// but for no more than about 30 seconds. A test that fails, or is killed
/// at a time limit, as cargo-mutants kills it, can't stop its fake, which
/// must then end by itself rather than run for ever.
const WAIT_TO_GO: &str = "i=0; while [ $i -lt 600 ]; do sleep 0.05; i=$((i+1)); done";

/// A program in `dir` that runs `script` with `/bin/sh`.
///
/// `cp` writes it, in a process of its own: a test that writes a program
/// itself can't run it while another test's thread is starting a program,
/// whose child briefly has the file open for writing too (`ETXTBSY`).
pub(crate) fn program(dir: &Path, name: &str, script: &str, mode: u32) -> PathBuf {
    let source = dir.join(format!("{name}.sh"));
    fs::write(&source, format!("#!/bin/sh\n{script}\n")).unwrap();
    let path = dir.join(name);
    let copied = Command::new("/bin/cp")
        .arg(&source)
        .arg(&path)
        .status()
        .unwrap();
    assert!(copied.success());
    fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
    path
}

#[test]
fn it_is_found_only_where_it_is_trusted() {
    let dir = tempfile::tempdir().unwrap();
    let empty = tempfile::tempdir().unwrap();
    assert_eq!(find(&[empty.path()]), Ok(None));
    assert_eq!(find(&[]), Ok(None));
    let path = program(dir.path(), PROGRAM, "true", 0o755);
    assert_eq!(
        find(&[empty.path(), dir.path()]),
        Ok(Some(fs::canonicalize(&path).unwrap()))
    );
    fs::set_permissions(&path, fs::Permissions::from_mode(0o777)).unwrap();
    let e = find(&[dir.path()]).unwrap_err();
    assert!(e.contains("could be changed by others"), "{e}");
    // A dangling link is there, but nothing to run.
    fs::remove_file(&path).unwrap();
    std::os::unix::fs::symlink(dir.path().join("gone"), &path).unwrap();
    assert!(find(&[dir.path()]).unwrap_err().contains(PROGRAM));
}

/// Waits for `path` to have something in it.
fn written(path: &Path) -> String {
    let start = Instant::now();
    loop {
        let said = fs::read_to_string(path).unwrap_or_default();
        if !said.is_empty() || start.elapsed() > Duration::from_secs(10) {
            return said;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn it_is_waited_for_and_asked_to_go() {
    let dir = tempfile::tempdir().unwrap();
    let said = dir.path().join("said");
    // What it is given, and that it was asked to go.
    let script = format!(
        "trap 'echo term >> {s}; exit 0' TERM\necho \"$# $1 $2 $3 $(env | wc -l)\" > {s}.args\n\
         exec 1>&-\n{WAIT_TO_GO}",
        s = said.display()
    );
    let path = program(dir.path(), "agent", &script, 0o755);
    let agent = Agent::start(&path, REGISTER).unwrap();
    // The shell itself sets a few variables, and nothing comes from here.
    let args = written(&dir.path().join("said.args"));
    assert!(args.starts_with("2 --notify-fd 1  "), "{args}");
    let vars: usize = args.split(' ').nth(4).unwrap().trim().parse().unwrap();
    assert!(vars < 5, "{args}");
    drop(agent);
    assert_eq!(written(&said), "term\n");
}

#[test]
fn one_that_doesnt_register_in_time_is_made_to_go() {
    let dir = tempfile::tempdir().unwrap();
    let started = dir.path().join("started");
    // It never closes its standard output, and ignores being asked.
    let script = format!(
        "trap '' TERM\necho $$ > {}\n{WAIT_TO_GO}",
        started.display()
    );
    let path = program(dir.path(), "agent", &script, 0o755);
    let begun = Instant::now();
    let e = Agent::start(&path, Duration::from_millis(300)).unwrap_err();
    assert_eq!(e, format!("{} didn't start in time", path.display()));
    // It was waited for, then made to go.
    assert!(begun.elapsed() >= Duration::from_millis(300));
    let pid = written(&started);
    assert!(
        !Path::new(&format!("/proc/{}", pid.trim())).exists(),
        "{pid}"
    );
}

#[test]
fn one_that_ends_at_once_is_done_with() {
    let dir = tempfile::tempdir().unwrap();
    let path = program(dir.path(), "agent", "exit 3", 0o755);
    drop(Agent::start(&path, REGISTER).unwrap());
    let e = Agent::start(&dir.path().join("none"), REGISTER).unwrap_err();
    assert!(
        e.starts_with(&format!(
            "{} couldn't be run: ",
            dir.path().join("none").display()
        )),
        "{e}"
    );
}
