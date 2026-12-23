// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

use super::*;

#[test]
fn a_request_reads_back_and_refuses_what_it_doesnt_know() {
    let request = Request::Files(vec![File {
        path: "objects/ab/cd".to_owned(),
        tag: "20261206T164012Z".to_owned(),
        digest: Digest::blake3(b"x"),
        size: Size::AtMost(10),
    }]);
    let text = serde_json::to_string(&request).unwrap();
    assert_eq!(
        text,
        format!(
            r#"{{"files":[{{"path":"objects/ab/cd","tag":"20261206T164012Z","digest":"{}","size":{{"at_most":10}}}}]}}"#,
            Digest::blake3(b"x")
        )
    );
    assert_eq!(serde_json::from_str::<Request>(&text).unwrap(), request);
    let extra = text.replacen(r#""tag""#, r#""x":1,"tag""#, 1);
    assert!(serde_json::from_str::<Request>(&extra).is_err());
    let bad = text.replacen("blake3:", "blake4:", 1);
    assert!(serde_json::from_str::<Request>(&bad).is_err());
    let setup = Setup {
        mirrors: vec!["https://repo.example.org/".to_owned()],
        roots: None,
    };
    let text = serde_json::to_string(&setup).unwrap();
    assert_eq!(serde_json::from_str::<Setup>(&text).unwrap(), setup);
    assert!(serde_json::from_str::<Setup>(r#"{"mirrors":[],"roots":null,"x":1}"#).is_err());
    let answer = Answer::Files(vec![3, 0]);
    let text = serde_json::to_string(&answer).unwrap();
    assert_eq!(text, r#"{"files":[3,0]}"#);
    assert_eq!(serde_json::from_str::<Answer>(&text).unwrap(), answer);
}

#[test]
fn a_size_has_a_most() {
    assert_eq!(Size::Exactly(4).max(), 4);
    assert_eq!(Size::AtMost(9).max(), 9);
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
