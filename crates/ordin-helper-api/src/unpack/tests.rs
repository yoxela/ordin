// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

use ordin_core::{Algorithm, Arch};

use super::*;
use crate::verify::{PassedOver, Versions};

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
            state: vec!["pin".to_owned()],
        },
        snapshot: Bound {
            snapshot: "20261227T180000Z".to_owned(),
            index: pin(),
        },
        allow_stale: true,
        trusted_root: None,
    };
    let text = serde_json::to_string(&setup).unwrap();
    assert_eq!(
        text,
        format!(
            r#"{{"repository":{{"pin":"{p}","state":["pin"]}},"snapshot":{{"snapshot":"20261227T180000Z","index":"{p}"}},"allow_stale":true,"trusted_root":null}}"#,
            p = pin()
        )
    );
    assert_eq!(serde_json::from_str::<Setup>(&text).unwrap(), setup);
    // No updates repository, and nothing else it doesn't know.
    let updates = text.replacen(r#""allow_stale""#, r#""updates":null,"allow_stale""#, 1);
    assert!(serde_json::from_str::<Setup>(&updates).is_err());
    let unbound = text.replacen(
        &format!(
            r#""snapshot":{{"snapshot":"20261227T180000Z","index":"{}"}},"#,
            pin()
        ),
        "",
        1,
    );
    assert!(serde_json::from_str::<Setup>(&unbound).is_err());

    let manifest = Digest::blake3(b"manifest");
    for (request, text) in [
        (
            Request::Open(Ask {
                arch: Arch::X86_64,
                requires: vec!["web".to_owned()],
                soft: false,
            }),
            r#"{"open":{"arch":"x86_64","requires":["web"],"soft":false}}"#.to_owned(),
        ),
        (
            Request::Fetched(fetch::Answer::Metadata(None)),
            r#"{"fetched":{"metadata":null}}"#.to_owned(),
        ),
        (
            Request::Package { manifest },
            format!(r#"{{"package":{{"manifest":"{manifest}"}}}}"#),
        ),
        (
            Request::Files { manifest },
            format!(r#"{{"files":{{"manifest":"{manifest}"}}}}"#),
        ),
    ] {
        assert_eq!(serde_json::to_string(&request).unwrap(), text);
        assert_eq!(serde_json::from_str::<Request>(&text).unwrap(), request);
    }
    // A verify helper's requests aren't an unpack helper's.
    for text in [r#""open""#, r#""state""#, r#""check""#] {
        assert!(serde_json::from_str::<Request>(text).is_err(), "{text}");
    }

    let opened = Answer::Opened(Opened {
        repository: Current {
            snapshot: "20261227T180000Z".to_owned(),
            index: pin(),
            versions: Versions {
                root: 1,
                targets: 2,
                snapshot: 3,
                timestamp: 4,
            },
            stale: Vec::new(),
            passed_over: vec![PassedOver {
                mirror: "https://a.example/".to_owned(),
                why: "no".to_owned(),
            }],
        },
        lock: manifest,
        packages: vec![Signed {
            manifest,
            signer: "ed25519:x".to_owned(),
            signatures: vec![lock_signature()],
        }],
    });
    let text = serde_json::to_string(&opened).unwrap();
    assert_eq!(
        text,
        format!(
            r#"{{"opened":{{"repository":{{"snapshot":"20261227T180000Z","index":"{p}","versions":{{"root":1,"targets":2,"snapshot":3,"timestamp":4}},"stale":[],"passed_over":[{{"mirror":"https://a.example/","why":"no"}}]}},"lock":"{m}","packages":[{{"manifest":"{m}","signer":"ed25519:x","signatures":["{s}"]}}]}}}}"#,
            p = pin(),
            m = manifest,
            s = lock_signature()
        )
    );
    assert_eq!(serde_json::from_str::<Answer>(&text).unwrap(), opened);

    let package = Answer::Package(vec![
        Object {
            kind: ObjectKind::Manifest,
            digest: manifest,
            offset: 0,
            length: 10,
        },
        Object {
            kind: ObjectKind::LicenseText,
            digest: manifest,
            offset: 10,
            length: 2,
        },
    ]);
    let text = serde_json::to_string(&package).unwrap();
    assert_eq!(
        text,
        format!(
            r#"{{"package":[{{"kind":"manifest","digest":"{manifest}","offset":0,"length":10}},{{"kind":"license_text","digest":"{manifest}","offset":10,"length":2}}]}}"#
        )
    );
    assert_eq!(serde_json::from_str::<Answer>(&text).unwrap(), package);
    for (kind, name) in [
        (ObjectKind::Tree, r#""tree""#),
        (ObjectKind::Signature, r#""signature""#),
    ] {
        assert_eq!(serde_json::to_string(&kind).unwrap(), name);
    }
    let other = text.replacen(r#""license_text""#, r#""chunk_index""#, 1);
    assert!(serde_json::from_str::<Answer>(&other).is_err());

    let written = Answer::Written(Written {
        files: 3,
        bytes: 4096,
    });
    let text = r#"{"written":{"files":3,"bytes":4096}}"#;
    assert_eq!(serde_json::to_string(&written).unwrap(), text);
    assert_eq!(serde_json::from_str::<Answer>(text).unwrap(), written);
    let extra = r#"{"written":{"files":3,"bytes":4096,"verity":true}}"#;
    assert!(serde_json::from_str::<Answer>(extra).is_err());
    // An unpack helper asks no updates repository.
    let ask = r#"{"fetch_updates":"rank"}"#;
    assert!(serde_json::from_str::<Answer>(ask).is_err());
}

#[test]
fn an_answer_is_an_ask_only_if_it_asks_the_fetch_helper() {
    let ask = fetch::Request::Rank;
    assert_eq!(
        Answer::Fetch(ask.clone()).asked(),
        Ok(Asked {
            updates: false,
            request: ask
        })
    );
    let answer = Answer::Written(Written { files: 0, bytes: 0 });
    assert_eq!(answer.clone().asked(), Err(answer));
    let fetched = <Answer as Relaying>::fetched(fetch::Answer::Mirrors(Vec::new()));
    assert_eq!(
        fetched,
        Request::Fetched(fetch::Answer::Mirrors(Vec::new()))
    );
    assert_eq!(
        Answer::handed(fetched),
        Ok(fetch::Answer::Mirrors(Vec::new()))
    );
    let other = Request::Package {
        manifest: Digest::blake3(b"m"),
    };
    assert_eq!(Answer::handed(other.clone()), Err(other));
}

#[test]
fn a_file_is_named_by_its_fs_verity_digests_hex() {
    let mut bytes = [0u8; 32];
    bytes[0] = 0xab;
    bytes[31] = 0x01;
    let digest = Digest::new(Algorithm::Sha256, bytes);
    let name = file_name(&digest);
    assert_eq!(name.len(), 64);
    assert_eq!(name, format!("ab{}01", "0".repeat(60)));
    assert_eq!(format!("sha256:{name}"), digest.to_string());
}

#[test]
fn a_files_list_is_whole_digests_none_twice_and_no_more_than_may_be() {
    let digest = |n: u8| Digest::new(Algorithm::Sha256, [n; 32]);
    let files = vec![digest(1), digest(2), digest(3)];
    let bytes = list(&files);
    assert_eq!(bytes.len(), 3 * LISTED);
    assert_eq!(&bytes[..2], &[1, 1]);
    assert_eq!(listed(&bytes).unwrap(), files);
    assert_eq!(listed(&[]).unwrap(), Vec::new());
    assert_eq!(
        listed(&bytes[1..]),
        Err("the files asked for are 95 bytes, not a whole number of 32-byte digests".to_owned())
    );
    assert_eq!(
        listed(&list(&[digest(1), digest(2), digest(1)])),
        Err(format!("the file {} is asked for twice", digest(1)))
    );
    let most: Vec<Digest> = (0..MAX_FILES)
        .map(|n| {
            let mut bytes = [0; 32];
            bytes[..8].copy_from_slice(&(n as u64).to_be_bytes());
            Digest::new(Algorithm::Sha256, bytes)
        })
        .collect();
    assert_eq!(listed(&list(&most)).unwrap().len(), MAX_FILES);
    let mut more = most;
    more.push(digest(0xff));
    assert_eq!(
        listed(&list(&more)),
        Err(format!(
            "{} files are asked for at once, and at most {MAX_FILES} may be",
            MAX_FILES + 1
        ))
    );
}

#[test]
fn the_limits_are_those_documented() {
    assert_eq!(MAX_FILES, 4096);
    assert_eq!(LISTED, 32);
    assert_eq!(MAX_OBJECTS, 1024);
    assert_eq!(MAX_METADATA, 256 * 1024 * 1024);
}

/// A signature's digest, for the forms' tests.
fn lock_signature() -> Digest {
    Digest::blake3(b"a signature")
}
