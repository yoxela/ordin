// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 The Ordin Authors

use super::*;

fn b3(text: &str) -> Digest {
    Digest::blake3(text.as_bytes())
}

fn sha(byte: u8) -> Digest {
    Digest::new(Algorithm::Sha256, [byte; 32])
}

fn full() -> Generation {
    Generation {
        number: 42,
        lock: b3("lock"),
        parent: Some(Parent {
            number: 41,
            digest: b3("parent"),
        }),
        usr: Some(Usr { image: sha(7) }),
    }
}

#[test]
fn a_record_encodes_canonically_and_reads_back() {
    let g = full();
    let bytes = g.to_canonical_bytes().unwrap();
    assert_eq!(
        String::from_utf8(bytes.clone()).unwrap(),
        format!(
            r#"{{"generation":1,"lock":"{}","number":42,"parent":{{"digest":"{}","number":41}},"usr":{{"image":"{}"}}}}"#,
            b3("lock"),
            b3("parent"),
            sha(7)
        )
    );
    let (read, digest) = Generation::from_bytes(&bytes).unwrap();
    assert_eq!(read, g);
    assert_eq!(digest, Digest::blake3(&bytes));
    assert_eq!(g.digest().unwrap(), digest);
    // The first generation has no parent, and a record need not have /usr.
    let first = Generation {
        number: 1,
        lock: b3("lock"),
        parent: None,
        usr: None,
    };
    let bytes = first.to_canonical_bytes().unwrap();
    assert_eq!(
        String::from_utf8(bytes.clone()).unwrap(),
        format!(r#"{{"generation":1,"lock":"{}","number":1}}"#, b3("lock"))
    );
    assert_eq!(Generation::from_bytes(&bytes).unwrap().0, first);
}

#[test]
fn a_ref_names_a_generation_by_number_and_identity() {
    let r = Ref {
        generation: 42,
        digest: b3("record"),
    };
    let bytes = r.to_canonical_bytes().unwrap();
    assert_eq!(
        String::from_utf8(bytes.clone()).unwrap(),
        format!(r#"{{"digest":"{}","generation":42}}"#, b3("record"))
    );
    assert_eq!(Ref::from_bytes(&bytes).unwrap(), r);
    for (text, message) in [
        (r#"{"generation":42}"#, "the field digest is missing"),
        (
            r#"{"digest":"sha256:0101010101010101010101010101010101010101010101010101010101010101","generation":42}"#,
            "digest: expected a blake3 digest",
        ),
        (
            r#"{"digest":"x","generation":0}"#,
            "generation: a generation number is at least 1",
        ),
        (
            r#"{"digest":"x","generation":"1"}"#,
            "generation: expected an integer, found a string",
        ),
    ] {
        assert_eq!(
            Ref::from_bytes(text.as_bytes()).unwrap_err().to_string(),
            message,
            "{text}"
        );
    }
}

#[test]
fn every_rule_of_a_record_is_checked() {
    let good = String::from_utf8(full().to_canonical_bytes().unwrap()).unwrap();
    let cases: &[(&str, &str, &str)] = &[
        (
            r#""generation":1"#,
            r#""generation":2"#,
            "generation: this reader reads generation format 1 only",
        ),
        (
            r#""generation":1"#,
            r#""generatio":1"#,
            "the field generation is missing",
        ),
        (
            r#""number":42"#,
            r#""number":0"#,
            "number: a generation number is at least 1",
        ),
        (
            r#""number":42"#,
            r#""number":-1"#,
            "number: a generation number is at least 1",
        ),
        (
            r#""number":42"#,
            r#""numbers":42"#,
            "the field number is missing",
        ),
        (
            r#""lock":"blake3"#,
            r#""lock":"sha256"#,
            "lock: expected a blake3 digest",
        ),
        (
            r#""lock":"blake3"#,
            r#""lack":"blake3"#,
            "the field lock is missing",
        ),
        (
            r#""number":41"#,
            r#""number":42"#,
            "parent.number: a parent comes before the generation made from it",
        ),
        (
            r#""number":41"#,
            r#""number":43"#,
            "parent.number: a parent comes before the generation made from it",
        ),
        (
            r#""number":41}"#,
            r#""number":41,"x":1}"#,
            "parent.x: x isn't a field of this format",
        ),
        (
            r#""digest":"blake3"#,
            r#""digest":"sha256"#,
            "parent.digest: expected a blake3 digest",
        ),
        (
            r#""parent":{"#,
            r#""parent":[],"old":{"#,
            "parent: expected an object, found an array",
        ),
        (
            r#""image":"sha256"#,
            r#""image":"blake3"#,
            "usr.image: expected a sha256 digest",
        ),
        (
            r#""image":"sha256"#,
            r#""imag":"sha256"#,
            "usr: the field image is missing",
        ),
        (
            r#""usr":{"#,
            r#""usr":{"x":1,"#,
            "usr.x: x isn't a field of this format",
        ),
        (
            r#""generation":1,"#,
            r#""generation":1,"boot":null,"#,
            "boot: boot isn't a field of this format",
        ),
    ];
    for (from, to, message) in cases {
        assert!(good.contains(from), "{from}");
        let text = good.replacen(from, to, 1);
        let value = json::parse(&text).unwrap();
        let error = decode_generation(&value).unwrap_err().to_string();
        assert!(error.starts_with(message), "{from} -> {to}: {error}");
    }
    // Only canonical bytes are read.
    let spaced = good.replacen(r#""number":42"#, r#""number": 42"#, 1);
    assert!(matches!(
        Generation::from_bytes(spaced.as_bytes()).unwrap_err().kind,
        ErrorKind::NotCanonical { .. }
    ));
    assert_eq!(
        Generation::from_bytes(b"\xff").unwrap_err().to_string(),
        "not UTF-8"
    );
    assert!(matches!(
        Generation::from_bytes(b"{").unwrap_err().kind,
        ErrorKind::Json(_)
    ));
    let big = vec![b' '; MAX_RECORD_SIZE + 1];
    assert!(matches!(
        Generation::from_bytes(&big).unwrap_err().kind,
        ErrorKind::TooLarge { .. }
    ));
    assert!(!matches!(
        Generation::from_bytes(&big[1..]).unwrap_err().kind,
        ErrorKind::TooLarge { .. }
    ));
}

#[test]
fn a_record_that_breaks_a_rule_isnt_written() {
    let mut g = full();
    g.parent = Some(Parent {
        number: 42,
        digest: b3("parent"),
    });
    assert!(g.to_canonical_bytes().is_err());
    assert!(g.digest().is_err());
    let mut g = full();
    g.lock = sha(1);
    assert!(g.to_canonical_bytes().is_err());
    let mut g = full();
    g.number = u64::MAX;
    assert_eq!(
        g.to_canonical_bytes().unwrap_err().to_string(),
        format!("{} is too large", u64::MAX)
    );
    let mut g = full();
    g.number = MAX_INT.unsigned_abs();
    g.parent = None;
    assert!(g.to_canonical_bytes().is_ok());
    g.number += 1;
    assert!(g.to_canonical_bytes().is_err());
    let bad = Ref {
        generation: 0,
        digest: b3("x"),
    };
    assert!(bad.to_canonical_bytes().is_err());
}
