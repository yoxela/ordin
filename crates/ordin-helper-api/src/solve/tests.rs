// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

use ordin_core::Arch;

use super::*;

fn index() -> Digest {
    "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
        .parse()
        .unwrap()
}

#[test]
fn every_message_has_one_form_and_refuses_what_it_doesnt_know() {
    let request = Request::Solve(Problem {
        ask: Ask {
            arch: Arch::X86_64,
            requires: vec!["web".to_owned()],
            soft: false,
        },
        snapshot: Snapshot {
            name: "20261225T120000Z".to_owned(),
            index: index(),
        },
        free: ["libc".parse().unwrap(), "curl".parse().unwrap()].into(),
    });
    let text = serde_json::to_string(&request).unwrap();
    assert_eq!(
        text,
        format!(
            r#"{{"solve":{{"ask":{{"arch":"x86_64","requires":["web"],"soft":false}},"snapshot":{{"name":"20261225T120000Z","index":"{}"}},"free":["curl","libc"]}}}}"#,
            index()
        )
    );
    assert_eq!(serde_json::from_str::<Request>(&text).unwrap(), request);
    for refused in [
        text.replacen(r#""ask""#, r#""installed":null,"ask""#, 1),
        text.replacen(r#""name""#, r#""version":1,"name""#, 1),
        text.replacen(r#""soft""#, r#""budget":1,"soft""#, 1),
        text.replacen("x86_64", "riscv64", 1),
        text.replacen(r#""curl""#, r#""Not A Name""#, 1),
        text.replacen(r#","free":["curl","libc"]"#, "", 1),
        text.replacen(r#""solve""#, r#""open""#, 1),
    ] {
        assert!(
            serde_json::from_str::<Request>(&refused).is_err(),
            "{refused}"
        );
    }

    for (answer, text) in [
        (Answer::Solved { length: 12 }, r#"{"solved":{"length":12}}"#),
        (Answer::Unmet { length: 3 }, r#"{"unmet":{"length":3}}"#),
    ] {
        assert_eq!(serde_json::to_string(&answer).unwrap(), text);
        assert_eq!(serde_json::from_str::<Answer>(text).unwrap(), answer);
    }
    for refused in [
        r#"{"solved":{"length":12,"count":1}}"#,
        r#"{"solved":{}}"#,
        r#"{"unmet":{"length":-1}}"#,
        r#"{"failed":{"length":1}}"#,
    ] {
        assert!(
            serde_json::from_str::<Answer>(refused).is_err(),
            "{refused}"
        );
    }
}

#[test]
fn an_explanation_is_at_most_a_mebibyte() {
    assert_eq!(MAX_EXPLANATION, 1_048_576);
}
