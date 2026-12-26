// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! The helper program itself, started as ordind starts it.

use std::process::Command;

use ordin_helper_api::{Confinement, Error, Launcher, Limits, PROTOCOL, Start};

const HELPER: &str = env!("CARGO_BIN_EXE_ordin-helper");

#[test]
fn it_refuses_a_role_it_doesnt_have_before_confining_itself() {
    let start = Start {
        protocol: PROTOCOL,
        role: "no-such-role".to_owned(),
        confinement: Confinement::Compute,
        limits: Limits::default(),
        fds: 0,
    };
    let error = Launcher::new(HELPER).start(&start, &[]).unwrap_err();
    assert!(
        matches!(&error, Error::Refused(why) if why == "this helper has no role \"no-such-role\""),
        "{error}"
    );
}

#[test]
fn started_by_hand_it_says_how_its_started() {
    for args in [
        &[][..],
        &["--role"][..],
        &["solve"][..],
        &["--role", "a", "b"][..],
    ] {
        let output = Command::new(HELPER).args(args).output().unwrap();
        assert_eq!(output.status.code(), Some(2), "{args:?}");
        let said = String::from_utf8_lossy(&output.stderr);
        assert!(
            said.starts_with("usage: ordin-helper --role NAME"),
            "{said}"
        );
    }
}

#[test]
fn without_a_socket_it_fails_and_says_why() {
    let output = Command::new(HELPER)
        .args(["--role", "solve"])
        .stdin(std::process::Stdio::null())
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    let said = String::from_utf8_lossy(&output.stderr);
    assert!(said.contains("the start message"), "{said}");
}
