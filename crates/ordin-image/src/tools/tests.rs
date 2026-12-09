// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};

use super::*;

/// A shell script named `name` in `dir`, with `mode`.
fn script(dir: &Path, name: &str, body: &str, mode: u32) -> PathBuf {
    let path = dir.join(name);
    crate::tests::write_program(&path, &format!("#!/bin/sh\n{body}\n"), mode);
    path
}

fn tool_why(e: Error) -> (&'static str, String) {
    match e {
        Error::Tool { tool, why } => (tool, why),
        e => panic!("not a tool error: {e}"),
    }
}

#[test]
fn only_what_root_or_this_user_can_change_is_trusted() {
    let me = 1000;
    // Owners.
    assert!(trusted(0, 0o755, false, me));
    assert!(trusted(me, 0o755, false, me));
    assert!(!trusted(1001, 0o755, false, me));
    // Writable by the group or others.
    assert!(!trusted(0, 0o775, false, me));
    assert!(!trusted(0, 0o757, false, me));
    assert!(!trusted(0, 0o1777, false, me));
    // A sticky directory anyone may write to is trusted if it is root's.
    assert!(trusted(0, 0o1777, true, me));
    assert!(!trusted(me, 0o1777, true, me));
    assert!(!trusted(0, 0o777, true, me));
    assert!(trusted(0, 0o755, true, me));
    assert!(!trusted(1001, 0o1755, true, me));
}

#[test]
fn a_tool_is_found_in_the_first_directory_that_has_it() {
    let base = tempfile::tempdir().unwrap();
    let (a, b) = (base.path().join("a"), base.path().join("b"));
    fs::create_dir(&a).unwrap();
    fs::create_dir(&b).unwrap();
    script(&b, "mke2fs", "echo b", 0o755);
    let dirs = [a.as_path(), b.as_path()];
    let found = find("mke2fs", "e2fsprogs", &dirs).unwrap();
    assert_eq!(found.name, "mke2fs");
    assert_eq!(found.path, fs::canonicalize(b.join("mke2fs")).unwrap());
    script(&a, "mke2fs", "echo a", 0o755);
    let found = find("mke2fs", "e2fsprogs", &dirs).unwrap();
    assert_eq!(found.run::<&str>(&[]).unwrap(), "a\n");
    // A link is followed, and the file it names is the one checked.
    fs::remove_file(a.join("mke2fs")).unwrap();
    symlink(b.join("mke2fs"), a.join("mke2fs")).unwrap();
    let found = find("mke2fs", "e2fsprogs", &dirs).unwrap();
    assert_eq!(found.path, fs::canonicalize(b.join("mke2fs")).unwrap());
    // Nowhere.
    let (tool, why) = tool_why(find("losetup", "util-linux", &dirs).unwrap_err());
    assert_eq!(tool, "losetup");
    assert_eq!(
        why,
        format!(
            "isn't in {}, {}: install util-linux",
            a.display(),
            b.display()
        )
    );
}

#[test]
fn a_tool_others_could_change_is_refused() {
    let base = tempfile::tempdir().unwrap();
    let dir = base.path().join("bin");
    fs::create_dir(&dir).unwrap();
    let dirs = [dir.as_path()];
    let refused = |why: &str| {
        let (_, found) = tool_why(find("mkfs.fat", "dosfstools", &dirs).unwrap_err());
        assert!(found.contains(why), "{why}: {found}");
    };
    let path = script(&dir, "mkfs.fat", "true", 0o775);
    refused("mkfs.fat could be changed by others (user ");
    refused(", mode 775)");
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
    refused("mkfs.fat isn't an executable file");
    fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o777)).unwrap();
    refused("bin could be changed by others");
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(find("mkfs.fat", "dosfstools", &dirs).is_ok());
    // A directory, not a file.
    fs::remove_file(&path).unwrap();
    fs::create_dir(&path).unwrap();
    refused("mkfs.fat isn't an executable file");
    // What can't even be looked at.
    let file = base.path().join("file");
    fs::write(&file, "").unwrap();
    let (_, why) = tool_why(find("mkfs.fat", "dosfstools", &[file.as_path()]).unwrap_err());
    assert!(
        why.starts_with(&format!("{}: ", file.join("mkfs.fat").display())),
        "{why}"
    );
}

#[test]
fn the_tools_are_found_together() {
    let base = tempfile::tempdir().unwrap();
    let dir = base.path();
    for name in ["mkfs.fat", "mke2fs"] {
        script(dir, name, "true", 0o755);
    }
    let (tool, why) = tool_why(Tools::find(&[dir]).unwrap_err());
    assert_eq!(tool, "losetup");
    assert!(why.ends_with("install util-linux"), "{why}");
    fs::remove_file(dir.join("mke2fs")).unwrap();
    let (tool, why) = tool_why(Tools::find(&[dir]).unwrap_err());
    assert_eq!(tool, "mke2fs");
    assert!(why.ends_with("install e2fsprogs"), "{why}");
    fs::remove_file(dir.join("mkfs.fat")).unwrap();
    let (tool, why) = tool_why(Tools::find(&[dir]).unwrap_err());
    assert_eq!(tool, "mkfs.fat");
    assert!(why.ends_with("install dosfstools"), "{why}");
    for name in ["mkfs.fat", "mke2fs", "losetup"] {
        script(dir, name, &format!("echo {name}"), 0o755);
    }
    let tools = Tools::find(&[dir]).unwrap();
    for (tool, name) in [
        (&tools.mkfs_fat, "mkfs.fat"),
        (&tools.mke2fs, "mke2fs"),
        (&tools.losetup, "losetup"),
    ] {
        assert_eq!(tool.name, name);
        assert_eq!(tool.run::<&str>(&[]).unwrap(), format!("{name}\n"));
    }
    // A detach waits for the kernel's own view of block devices.
    assert_eq!(tools.sys_block, Path::new("/sys/block"));
    assert_eq!(tools.release_wait, std::time::Duration::from_secs(5));
}

#[test]
fn a_tool_runs_with_nothing_from_here() {
    let base = tempfile::tempdir().unwrap();
    let tool = Tool {
        name: "probe",
        path: script(
            base.path(),
            "probe",
            r#"printf '%s|%s|%s|' "${HOME-unset}" "${LANG-unset}" "$#"; for a in "$@"; do printf '[%s]' "$a"; done; cat"#,
            0o755,
        ),
    };
    let out = tool.run(&["a b", "", "--x=1"]).unwrap();
    assert_eq!(out, "unset|unset|3|[a b][][--x=1]");
}

#[test]
fn a_failing_tool_says_how_and_ends_with_its_errors() {
    let base = tempfile::tempdir().unwrap();
    let tool = Tool {
        name: "mke2fs",
        path: script(
            base.path(),
            "mke2fs",
            "echo out; echo '  bad device  ' >&2; exit 3",
            0o755,
        ),
    };
    let (name, why) = tool_why(tool.run::<&str>(&[]).unwrap_err());
    assert_eq!(name, "mke2fs");
    assert_eq!(why, "failed (exit status: 3): bad device");
    assert_eq!(
        tool.run::<&str>(&[]).unwrap_err().to_string(),
        "mke2fs failed (exit status: 3): bad device"
    );
    // Only the end of a long complaint, cut on a character's boundary.
    let long = Tool {
        name: "mke2fs",
        path: script(
            base.path(),
            "long",
            "printf 'start' >&2; i=0; while [ $i -lt 1100 ]; do printf 'é' >&2; i=$((i+1)); done; printf 'end' >&2; exit 1",
            0o755,
        ),
    };
    let (_, why) = tool_why(long.run::<&str>(&[]).unwrap_err());
    let said = why.strip_prefix("failed (exit status: 1): ").unwrap();
    assert!(
        said.len() <= MAX_STDERR && said.len() >= MAX_STDERR - 1,
        "{}",
        said.len()
    );
    assert!(said.ends_with("éend") && !said.contains("start"), "{said}");
    // Exactly as long as kept: all of it.
    let exact = Tool {
        name: "mke2fs",
        path: script(
            base.path(),
            "exact",
            &format!("printf '{}' >&2; exit 1", "x".repeat(MAX_STDERR)),
            0o755,
        ),
    };
    let (_, why) = tool_why(exact.run::<&str>(&[]).unwrap_err());
    assert_eq!(
        why,
        format!("failed (exit status: 1): {}", "x".repeat(MAX_STDERR))
    );
    // Killed by a signal.
    let killed = Tool {
        name: "mke2fs",
        path: script(base.path(), "killed", "kill -9 $$", 0o755),
    };
    let (_, why) = tool_why(killed.run::<&str>(&[]).unwrap_err());
    assert!(why.starts_with("failed (signal: 9"), "{why}");
}

#[test]
fn a_tool_that_cant_be_run_says_so() {
    let base = tempfile::tempdir().unwrap();
    let tool = Tool {
        name: "losetup",
        path: base.path().join("missing"),
    };
    let (_, why) = tool_why(tool.run::<&str>(&[]).unwrap_err());
    assert!(why.starts_with("couldn't be run: "), "{why}");
}
