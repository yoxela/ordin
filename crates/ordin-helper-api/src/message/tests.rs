// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

use super::*;
use serde_json::json;

fn start(confinement: Confinement) -> Start {
    Start {
        protocol: PROTOCOL,
        role: "solve".to_owned(),
        confinement,
        limits: Limits::default(),
        fds: 0,
    }
}

#[test]
fn a_start_is_written_as_documented() {
    let value = serde_json::to_value(start(Confinement::Network {
        ports: vec![443],
        read: vec![PathBuf::from("/etc/ssl")],
    }))
    .unwrap();
    assert_eq!(
        value,
        json!({
            "protocol": PROTOCOL,
            "role": "solve",
            "confinement": {"network": {"ports": [443], "read": ["/etc/ssl"]}},
            "limits": {"memory": 4_u64 << 30, "open_files": 256, "file_size": 4_u64 << 30},
            "fds": 0,
        })
    );
    let back: Start = serde_json::from_value(value).unwrap();
    assert_eq!(back.confinement.kind(), Kinds::Network);
    for (confinement, kind, text) in [
        (Confinement::Compute, Kinds::Compute, json!("compute")),
        (
            Confinement::WriteInto,
            Kinds::WriteInto,
            json!("write_into"),
        ),
    ] {
        assert_eq!(confinement.kind(), kind);
        assert_eq!(serde_json::to_value(&confinement).unwrap(), text);
    }
}

#[test]
fn unknown_fields_are_refused_everywhere() {
    let mut value = serde_json::to_value(start(Confinement::Compute)).unwrap();
    value["extra"] = json!(1);
    assert!(serde_json::from_value::<Start>(value).is_err());
    let mut value = serde_json::to_value(start(Confinement::Compute)).unwrap();
    value["limits"]["extra"] = json!(1);
    assert!(serde_json::from_value::<Start>(value).is_err());
    assert!(
        serde_json::from_value::<Confinement>(
            json!({"network": {"ports": [], "read": [], "more": 1}})
        )
        .is_err()
    );
    assert!(serde_json::from_value::<Ready>(json!({"protocol": 1, "more": 1})).is_err());
    assert!(serde_json::from_value::<Outcome<u8>>(json!({"ok": 1, "failed": "x"})).is_err());
    assert!(serde_json::from_value::<Outcome<u8>>(json!({"other": 1})).is_err());
}

#[test]
fn an_outcome_is_an_answer_or_a_reason() {
    assert_eq!(
        serde_json::to_value(Outcome::Ok(7)).unwrap(),
        json!({"ok": 7})
    );
    assert_eq!(
        serde_json::to_value(Outcome::<u8>::Failed("no".to_owned())).unwrap(),
        json!({"failed": "no"})
    );
}

#[test]
fn limits_are_the_sandboxs() {
    let ours = Limits {
        memory: 1,
        open_files: 2,
        file_size: 3,
    };
    let theirs: ordin_sandbox::Limits = ours.into();
    assert_eq!(
        (theirs.memory, theirs.open_files, theirs.file_size),
        (1, 2, 3)
    );
    assert_eq!(Limits::from(theirs), ours);
    assert_eq!(Limits::default(), ordin_sandbox::Limits::default().into());
}
