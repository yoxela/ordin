// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

use super::*;

#[test]
fn a_request_reads_back_and_refuses_what_it_doesnt_know() {
    let request = Request::Files(vec![File {
        path: "objects/ab/cd".to_owned(),
        tag: "20261206T164012Z".to_owned(),
        kind: Kind::Object,
        digest: Digest::blake3(b"x"),
        max: 10,
    }]);
    let text = serde_json::to_string(&request).unwrap();
    assert_eq!(
        text,
        format!(
            r#"{{"files":[{{"path":"objects/ab/cd","tag":"20261206T164012Z","kind":"object","digest":"{}","max":10}}]}}"#,
            Digest::blake3(b"x")
        )
    );
    assert_eq!(serde_json::from_str::<Request>(&text).unwrap(), request);
    let extra = text.replacen(r#""tag""#, r#""x":1,"tag""#, 1);
    assert!(serde_json::from_str::<Request>(&extra).is_err());
    let bad = text.replacen("blake3:", "blake4:", 1);
    assert!(serde_json::from_str::<Request>(&bad).is_err());
    // A chunk is asked as one, and nothing else is either.
    let chunk = text.replacen(r#""object""#, r#""chunk""#, 1);
    let Request::Files(files) = serde_json::from_str::<Request>(&chunk).unwrap() else {
        panic!("{chunk} is files");
    };
    assert_eq!(files[0].kind, Kind::Chunk);
    let other = text.replacen(r#""object""#, r#""pack""#, 1);
    assert!(serde_json::from_str::<Request>(&other).is_err());
    let missing = text.replacen(r#""kind":"object","#, "", 1);
    assert!(serde_json::from_str::<Request>(&missing).is_err());
    let setup = Setup {
        mirrors: vec!["https://repo.example.org/".to_owned()],
        roots: None,
        login: None,
    };
    let text = serde_json::to_string(&setup).unwrap();
    assert_eq!(serde_json::from_str::<Setup>(&text).unwrap(), setup);
    assert!(
        serde_json::from_str::<Setup>(r#"{"mirrors":[],"roots":null,"login":null,"x":1}"#).is_err()
    );
    let answer = Answer::Files(vec![3, 0]);
    let text = serde_json::to_string(&answer).unwrap();
    assert_eq!(text, r#"{"files":[3,0]}"#);
    assert_eq!(serde_json::from_str::<Answer>(&text).unwrap(), answer);
}

#[test]
fn every_request_and_answer_has_one_form() {
    let requests = [
        (Request::Mirrors, r#""mirrors""#),
        (Request::Rank, r#""rank""#),
        (
            Request::Metadata {
                mirror: "https://a.example/r/".to_owned(),
                path: "metadata/timestamp.json".to_owned(),
            },
            r#"{"metadata":{"mirror":"https://a.example/r/","path":"metadata/timestamp.json"}}"#,
        ),
        (
            Request::Distrust {
                mirror: "https://a.example/r/".to_owned(),
            },
            r#"{"distrust":{"mirror":"https://a.example/r/"}}"#,
        ),
    ];
    for (request, text) in requests {
        assert_eq!(serde_json::to_string(&request).unwrap(), text);
        assert_eq!(serde_json::from_str::<Request>(text).unwrap(), request);
    }
    let answers = [
        (
            Answer::Mirrors(vec!["https://b.example/".to_owned()]),
            r#"{"mirrors":["https://b.example/"]}"#,
        ),
        (Answer::Metadata(Some(7)), r#"{"metadata":7}"#),
        (Answer::Metadata(None), r#"{"metadata":null}"#),
        (Answer::Failed("why".to_owned()), r#"{"failed":"why"}"#),
    ];
    for (answer, text) in answers {
        assert_eq!(serde_json::to_string(&answer).unwrap(), text);
        assert_eq!(serde_json::from_str::<Answer>(text).unwrap(), answer);
    }
    let extra = r#"{"distrust":{"mirror":"https://a.example/","x":1}}"#;
    assert!(serde_json::from_str::<Request>(extra).is_err());
}

#[test]
fn a_login_says_which_descriptors_come_with_it() {
    let web = |token, client| Login::Web { token, client };
    assert_eq!(web(true, false).descriptors(), 1);
    assert_eq!(web(false, true).descriptors(), 2);
    assert_eq!(web(true, true).descriptors(), 3);
    assert_eq!(web(false, false).descriptors(), 0);
    let registry = Login::Registry {
        user: "host".to_owned(),
    };
    assert_eq!(registry.descriptors(), 1);
    let setup = Setup {
        mirrors: vec!["oci://registry.example/r".to_owned()],
        roots: Some(vec![vec![1, 2]]),
        login: Some(registry),
    };
    let text = serde_json::to_string(&setup).unwrap();
    assert_eq!(
        text,
        r#"{"mirrors":["oci://registry.example/r"],"roots":[[1,2]],"login":{"registry":{"user":"host"}}}"#
    );
    assert_eq!(serde_json::from_str::<Setup>(&text).unwrap(), setup);
    let web = r#"{"mirrors":[],"roots":null,"login":{"web":{"token":true,"client":false}}}"#;
    assert_eq!(
        serde_json::from_str::<Setup>(web).unwrap().login,
        Some(Login::Web {
            token: true,
            client: false
        })
    );
}

#[test]
fn metadata_is_asked_for_only_by_one_name_in_its_two_directories() {
    let longest = format!("metadata/{}", "a".repeat(MAX_METADATA_NAME));
    for path in [
        "metadata/1.root.json",
        "metadata/timestamp.json",
        "snapshots/0a1b.index.json",
        "metadata/A-b_c",
        longest.as_str(),
    ] {
        assert!(is_metadata_path(path), "{path}");
    }
    let over = format!("metadata/{}", "a".repeat(MAX_METADATA_NAME + 1));
    for path in [
        "",
        "metadata",
        "metadata/",
        "metadata/.hidden",
        "metadata/..",
        "metadata/a/b",
        "metadata/../objects/x",
        "objects/blake3/ab/cd",
        "chunks/x",
        "/metadata/x",
        "metadata/a b",
        "metadata/a:b",
        "metadata/é",
        "snapshots/x?y",
        "https://evil.example/x",
        over.as_str(),
    ] {
        assert!(!is_metadata_path(path), "{path:?}");
    }
}

#[test]
fn only_the_lookup_files_that_are_there_are_listed() {
    let files = name_lookup_files();
    for f in &files {
        assert!(NAME_LOOKUP.contains(&f.to_str().unwrap()), "{f:?}");
        assert!(f.exists(), "{f:?}");
    }
    for name in NAME_LOOKUP {
        assert_eq!(
            files.contains(&PathBuf::from(name)),
            Path::new(name).exists(),
            "{name}"
        );
    }
}
