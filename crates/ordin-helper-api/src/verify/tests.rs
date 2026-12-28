// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

use std::collections::BTreeSet;

use super::*;

fn pin() -> Digest {
    "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
        .parse()
        .unwrap()
}

#[test]
fn every_message_has_one_form_and_refuses_what_it_doesnt_know() {
    let setup = Setup {
        repository: Repository {
            pin: pin(),
            state: vec!["pin".to_owned(), "root.json".to_owned()],
        },
        updates: None,
        allow_stale: false,
        trusted_root: None,
    };
    let text = serde_json::to_string(&setup).unwrap();
    assert_eq!(
        text,
        format!(
            r#"{{"repository":{{"pin":"{}","state":["pin","root.json"]}},"updates":null,"allow_stale":false,"trusted_root":null}}"#,
            pin()
        )
    );
    assert_eq!(serde_json::from_str::<Setup>(&text).unwrap(), setup);
    let extra = text.replacen(r#""allow_stale""#, r#""mirrors":[],"allow_stale""#, 1);
    assert!(serde_json::from_str::<Setup>(&extra).is_err());

    let stateless = text.replacen(r#","state":["pin","root.json"]"#, "", 1);
    assert!(serde_json::from_str::<Setup>(&stateless).is_err());

    for (request, text) in [
        (Request::Open, r#""open""#.to_owned()),
        (Request::State, r#""state""#.to_owned()),
        (
            Request::Fetched(fetch::Answer::Metadata(None)),
            r#"{"fetched":{"metadata":null}}"#.to_owned(),
        ),
        (
            Request::Candidates(Ask {
                arch: Arch::Aarch64,
                requires: vec!["web".to_owned(), "cap:log >= 2".to_owned()],
                soft: true,
            }),
            r#"{"candidates":{"arch":"aarch64","requires":["web","cap:log >= 2"],"soft":true}}"#
                .to_owned(),
        ),
    ] {
        assert_eq!(serde_json::to_string(&request).unwrap(), text);
        assert_eq!(serde_json::from_str::<Request>(&text).unwrap(), request);
    }
    let current = Current {
        snapshot: "20261223T180000Z".to_owned(),
        index: pin(),
        versions: Versions {
            root: 1,
            targets: 2,
            snapshot: 3,
            timestamp: 4,
        },
        stale: vec!["timestamp".to_owned()],
        passed_over: vec![PassedOver {
            mirror: "https://a.example/".to_owned(),
            why: "no".to_owned(),
        }],
    };
    let opened = Answer::Opened(Opened {
        repository: current.clone(),
        updates: None,
    });
    let text = serde_json::to_string(&opened).unwrap();
    assert_eq!(
        text,
        format!(
            r#"{{"opened":{{"repository":{{"snapshot":"20261223T180000Z","index":"{}","versions":{{"root":1,"targets":2,"snapshot":3,"timestamp":4}},"stale":["timestamp"],"passed_over":[{{"mirror":"https://a.example/","why":"no"}}]}},"updates":null}}}}"#,
            pin()
        )
    );
    assert_eq!(serde_json::from_str::<Answer>(&text).unwrap(), opened);
    let ask = Answer::Fetch(fetch::Request::Rank);
    assert_eq!(serde_json::to_string(&ask).unwrap(), r#"{"fetch":"rank"}"#);
    let written = Answer::Candidates(Candidates {
        count: 3,
        length: 4096,
    });
    let text = r#"{"candidates":{"count":3,"length":4096}}"#;
    assert_eq!(serde_json::to_string(&written).unwrap(), text);
    assert_eq!(serde_json::from_str::<Answer>(text).unwrap(), written);
    // An architecture Ordin doesn't know, and a member it doesn't, are
    // refused.
    for text in [
        r#"{"candidates":{"arch":"riscv64","requires":[],"soft":false}}"#,
        r#"{"candidates":{"arch":"x86_64","requires":[],"soft":false,"installed":[]}}"#,
    ] {
        assert!(serde_json::from_str::<Request>(text).is_err(), "{text}");
    }
}

#[test]
fn the_updates_repository_has_its_own_forms() {
    let other: Digest = "sha256:fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
        .parse()
        .unwrap();
    let setup = Setup {
        repository: Repository {
            pin: pin(),
            state: Vec::new(),
        },
        updates: Some(Repository {
            pin: other,
            state: vec!["pin".to_owned()],
        }),
        allow_stale: true,
        trusted_root: None,
    };
    let text = serde_json::to_string(&setup).unwrap();
    assert_eq!(
        text,
        format!(
            r#"{{"repository":{{"pin":"{}","state":[]}},"updates":{{"pin":"{other}","state":["pin"]}},"allow_stale":true,"trusted_root":null}}"#,
            pin()
        )
    );
    assert_eq!(serde_json::from_str::<Setup>(&text).unwrap(), setup);
    let ask = Answer::FetchUpdates(fetch::Request::Mirrors);
    let text = r#"{"fetch_updates":"mirrors"}"#;
    assert_eq!(serde_json::to_string(&ask).unwrap(), text);
    assert_eq!(serde_json::from_str::<Answer>(text).unwrap(), ask);
    let current = |snapshot: &str, index: Digest| Current {
        snapshot: snapshot.to_owned(),
        index,
        versions: Versions {
            root: 1,
            targets: 1,
            snapshot: 1,
            timestamp: 1,
        },
        stale: Vec::new(),
        passed_over: Vec::new(),
    };
    let opened = Answer::Opened(Opened {
        repository: current("a", pin()),
        updates: Some(current("b", other)),
    });
    let text = serde_json::to_string(&opened).unwrap();
    assert!(
        text.contains(&format!(r#""updates":{{"snapshot":"b","index":"{other}""#)),
        "{text}"
    );
    assert_eq!(serde_json::from_str::<Answer>(&text).unwrap(), opened);
    let state = Answer::State(States {
        repository: vec![StateFile {
            name: "root.json".to_owned(),
            length: 12,
        }],
        updates: Some(Vec::new()),
    });
    let text = r#"{"state":{"repository":[{"name":"root.json","length":12}],"updates":[]}}"#;
    assert_eq!(serde_json::to_string(&state).unwrap(), text);
    assert_eq!(serde_json::from_str::<Answer>(text).unwrap(), state);
    for refused in [
        r#"{"state":{"repository":[{"name":"root.json"}],"updates":null}}"#,
        r#"{"state":{"repository":[],"updates":null,"more":1}}"#,
        r#"{"state":{"repository":[{"name":"x","length":1,"mode":1}],"updates":null}}"#,
    ] {
        assert!(
            serde_json::from_str::<Answer>(refused).is_err(),
            "{refused}"
        );
    }
    // The two state directories are two, and neither is the downloads'.
    let dirs = BTreeSet::from([STATE, DOWNLOADS, UPDATES_STATE, UPDATES_DOWNLOADS]);
    assert_eq!(dirs.len(), 4);
}

#[test]
fn a_check_and_what_it_found_have_one_form() {
    assert_eq!(
        serde_json::to_string(&Request::Check).unwrap(),
        r#""check""#
    );
    assert_eq!(
        serde_json::from_str::<Request>(r#""check""#).unwrap(),
        Request::Check
    );
    let web = Digest::blake3(b"web");
    let update = Digest::blake3(b"web+u1");
    let lock = Digest::blake3(b"lock");
    let checked = Answer::Checked(Checked {
        lock,
        packages: vec![Signed {
            manifest: web,
            signer: "key:abc".to_owned(),
        }],
        updates: vec![Update {
            name: "web".to_owned(),
            version: "1.0-1+u1".to_owned(),
            package: update,
            from_updates_repository: true,
        }],
    });
    let text = serde_json::to_string(&checked).unwrap();
    assert_eq!(
        text,
        format!(
            r#"{{"checked":{{"lock":"{lock}","packages":[{{"manifest":"{web}","signer":"key:abc"}}],"updates":[{{"name":"web","version":"1.0-1+u1","package":"{update}","from_updates_repository":true}}]}}}}"#
        )
    );
    assert_eq!(serde_json::from_str::<Answer>(&text).unwrap(), checked);
    // A check carries nothing but its memfd, and what was found nothing
    // more than it says.
    for text in [
        r#"{"check":{"length":3}}"#,
        r#"{"checked":{"lock":"x","packages":[],"updates":[]}}"#,
        r#"{"checked":{"packages":[],"updates":[]}}"#,
    ] {
        assert!(
            serde_json::from_str::<Request>(text).is_err()
                && serde_json::from_str::<Answer>(text).is_err(),
            "{text}"
        );
    }
}

#[test]
fn each_file_asked_for_gets_a_memfd_and_only_written_ones_are_handed_on() {
    let file = fetch::File {
        path: "objects/blake3/ab/cd".to_owned(),
        tag: String::new(),
        digest: Digest::blake3(b"x"),
        max: 1,
    };
    let metadata = fetch::Request::Metadata {
        mirror: "https://a.example/".to_owned(),
        path: "metadata/timestamp.json".to_owned(),
    };
    for (request, count) in [
        (
            fetch::Request::Files(vec![file.clone(), file.clone(), file]),
            3,
        ),
        (fetch::Request::Files(Vec::new()), 0),
        (metadata, 1),
        (fetch::Request::Mirrors, 0),
        (fetch::Request::Rank, 0),
        (
            fetch::Request::Distrust {
                mirror: "https://a.example/".to_owned(),
            },
            0,
        ),
    ] {
        assert_eq!(files_for(&request), count, "{request:?}");
    }
    for (answer, handed, count) in [
        (fetch::Answer::Files(vec![1, 2]), 2, 2),
        (fetch::Answer::Metadata(Some(3)), 1, 1),
        (fetch::Answer::Metadata(None), 1, 0),
        (fetch::Answer::Failed("no".to_owned()), 2, 0),
        (fetch::Answer::Mirrors(Vec::new()), 0, 0),
    ] {
        assert_eq!(written(&answer, handed), count, "{answer:?}");
    }
}

#[test]
fn a_sealed_memfd_cant_be_changed() {
    use std::io::Write;
    let fd = memfd().unwrap();
    let mut file = std::fs::File::from(fd.try_clone().unwrap());
    file.write_all(b"kept").unwrap();
    seal(&fd).unwrap();
    assert!(file.write_all(b"more").is_err());
    assert!(file.set_len(0).is_err());
    assert!(file.set_len(100).is_err());
    // Exactly these, so no seal can be taken off or added either.
    let seals = rustix::fs::fcntl_get_seals(&fd).unwrap();
    assert_eq!(
        seals,
        SealFlags::SEAL | SealFlags::SHRINK | SealFlags::GROW | SealFlags::WRITE
    );
    assert!(rustix::fs::fcntl_add_seals(&fd, SealFlags::FUTURE_WRITE).is_err());
    // No program ordind starts inherits it.
    let flags = rustix::io::fcntl_getfd(&fd).unwrap();
    assert!(flags.contains(rustix::io::FdFlags::CLOEXEC));
}

#[test]
fn only_a_memfd_sealed_as_seal_seals_it_is_sealed() {
    use std::os::fd::AsFd;
    let fd = memfd().unwrap();
    assert!(!sealed(fd.as_fd()).unwrap());
    // Some of the seals aren't enough.
    rustix::fs::fcntl_add_seals(&fd, SealFlags::WRITE | SealFlags::SHRINK).unwrap();
    assert!(!sealed(fd.as_fd()).unwrap());
    let fd = memfd().unwrap();
    seal(&fd).unwrap();
    assert!(sealed(fd.as_fd()).unwrap());
    // What can't have seals is an error, not unsealed.
    let (socket, _other) = std::os::unix::net::UnixStream::pair().unwrap();
    let e = sealed(socket.as_fd()).unwrap_err();
    assert!(
        e.to_string().starts_with("reading a memfd's seals: "),
        "{e}"
    );
}

#[test]
fn the_trusted_state_has_only_the_names_ordin_tuf_keeps() {
    for good in [
        "pin",
        "latest-known-time",
        "root.json",
        "timestamp.json",
        "12.index.json",
        "a%2Fb.json",
        "x-y_z.json",
    ] {
        assert!(is_state_name(good), "{good}");
    }
    let longest = format!("{}.json", "a".repeat(250));
    assert!(is_state_name(&longest));
    let longer = format!("{}.json", "a".repeat(251));
    for bad in [
        "",
        "versions",
        "pin.json.tmp",
        "Pin",
        "latest_known_time",
        ".root.json",
        "a/b.json",
        "../root.json",
        "a b.json",
        "root.json.tmp",
        "ä.json",
        "root",
        "json",
        longer.as_str(),
    ] {
        assert!(!is_state_name(bad), "{bad}");
    }
}
