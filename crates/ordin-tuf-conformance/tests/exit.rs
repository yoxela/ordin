// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! The suite reads only the client's exit status: 0 for success, and
//! anything else for a refusal.

use std::process::Command;

#[test]
fn success_exits_0_and_a_refusal_exits_1_saying_why() {
    let dir = tempfile::tempdir().unwrap();
    let (state, root) = (dir.path().join("state"), dir.path().join("root.json"));
    std::fs::write(&root, b"{}").unwrap();
    let client = || {
        let mut c = Command::new(env!("CARGO_BIN_EXE_ordin-tuf-conformance"));
        c.arg("--metadata-dir").arg(&state);
        c
    };
    let out = client().arg("init").arg(&root).output().unwrap();
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    assert!(out.stderr.is_empty(), "{out:?}");
    let out = client().arg("refresh").output().unwrap();
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert_eq!(
        String::from_utf8(out.stderr).unwrap(),
        "ordin-tuf-conformance: --metadata-url is needed\n"
    );
}
