// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

use super::*;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn frame(chunk: &[u8]) -> Vec<u8> {
    let mut c = zstd::bulk::Compressor::new(3).unwrap();
    c.include_checksum(false).unwrap();
    c.include_contentsize(true).unwrap();
    c.compress(chunk).unwrap()
}

#[test]
fn every_path_a_repository_holds_is_read_and_written_back() {
    let d = hex(Digest::blake3(b"x").bytes());
    let s = hex(&ordin_sign::sha256(b"x"));
    for (path, served) in [
        ("metadata/timestamp.json", Served::Timestamp),
        (
            "metadata/1.root.json",
            Served::Metadata {
                version: 1,
                role: "root",
            },
        ),
        (
            "metadata/12.targets.json",
            Served::Metadata {
                version: 12,
                role: "targets",
            },
        ),
        (
            "metadata/3.index.json",
            Served::Metadata {
                version: 3,
                role: "index",
            },
        ),
        (
            "metadata/18446744073709551615.snapshot.json",
            Served::Metadata {
                version: u64::MAX,
                role: "snapshot",
            },
        ),
        (
            &format!("snapshots/{s}.20261206T164012Z.index.json"),
            Served::Index {
                sha256: ordin_sign::sha256(b"x"),
                snapshot: "20261206T164012Z".to_owned(),
            },
        ),
        (
            &format!("snapshots/{s}.grants.json"),
            Served::Grants {
                sha256: ordin_sign::sha256(b"x"),
            },
        ),
        (
            &format!("objects/blake3/{}/{d}", &d[..2]),
            Served::Object(Digest::blake3(b"x")),
        ),
        (
            &format!("chunks/blake3/{}/{}/{d}", &d[..2], &d[2..4]),
            Served::Chunk(Digest::blake3(b"x")),
        ),
    ] {
        assert_eq!(Served::parse(path).as_ref(), Some(&served), "{path}");
        assert_eq!(served.path(), path);
        assert!(path.len() <= MAX_SERVED_PATH);
    }
    // The longest is an index file's.
    let index = format!("snapshots/{s}.20261206T164012Z.index.json");
    assert_eq!(index.len(), MAX_SERVED_PATH);
}

#[test]
fn only_paths_spelled_as_a_publisher_writes_them_are_read() {
    let d = hex(Digest::blake3(b"x").bytes());
    let s = hex(&ordin_sign::sha256(b"x"));
    let upper = d.to_uppercase();
    let wrong_ab = if d.starts_with("00") { "01" } else { "00" };
    for path in [
        "",
        "metadata",
        "metadata/",
        "metadata/timestamp",
        "metadata/0.root.json",
        "metadata/01.root.json",
        "metadata/+1.root.json",
        "metadata/1.root.jsonx",
        "metadata/1.mirrors.json",
        "metadata/1.timestamp.json",
        "metadata/root.json",
        "metadata/18446744073709551616.root.json",
        "metadata/../metadata/1.root.json",
        "/metadata/1.root.json",
        "Metadata/1.root.json",
        "metadata/1.root.json/",
        "metadata//1.root.json",
        ".ordin-repo.lock",
        "snapshots/x.grants.json",
        &format!("snapshots/{s}.json"),
        &format!("snapshots/{s}.Grants.json"),
        &format!("snapshots/{s}.2026.index.json"),
        &format!("snapshots/{s}.20261206T164012Z.index.json.tmp"),
        &format!("snapshots/{}.grants.json", s.to_uppercase()),
        &format!("snapshots/{}.grants.json", &s[..63]),
        &format!("snapshots/{s}0.grants.json"),
        &format!("objects/blake3/{d}"),
        &format!("objects/blake3/{wrong_ab}/{d}"),
        &format!("objects/blake3/{}/{upper}", &upper[..2]),
        &format!("objects/blake3/{}/{d}/", &d[..2]),
        &format!("objects/sha256/{}/{d}", &d[..2]),
        &format!("objects/blake3/{}/{}/{d}", &d[..2], &d[2..4]),
        &format!("chunks/blake3/{}/{d}", &d[..2]),
        &format!("chunks/blake3/{}/{wrong_ab}/{d}", &d[..2]),
        &format!("chunks/blake3/{wrong_ab}/{}/{d}", &d[2..4]),
        &format!("chunks/blake3/{}/{}/{d}/x", &d[..2], &d[2..4]),
        &format!("chunks/blake3/{}/{}/{}", &d[..2], &d[2..4], &d[..63]),
        &"a".repeat(MAX_SERVED_PATH + 1),
    ] {
        assert_eq!(Served::parse(path), None, "{path}");
    }
}

#[test]
fn a_file_is_checked_against_its_digest_name() {
    // Objects, by BLAKE3.
    let object = Served::Object(Digest::blake3(b"manifest"));
    assert_eq!(object.check(b"manifest"), Ok(()));
    assert_eq!(
        object.check(b"manifesto"),
        Err("isn't the object its name says".to_owned())
    );
    // Index and grants files, by SHA-256.
    for served in [
        Served::Grants {
            sha256: ordin_sign::sha256(b"{}"),
        },
        Served::Index {
            sha256: ordin_sign::sha256(b"{}"),
            snapshot: "20261206T164012Z".to_owned(),
        },
    ] {
        assert_eq!(served.check(b"{}"), Ok(()));
        assert_eq!(
            served.check(b"{ }"),
            Err("isn't the file its SHA-256 name says".to_owned())
        );
    }
    // Chunks, by the BLAKE3 digest of what their frame holds.
    let bytes = b"a chunk of a file".repeat(100);
    let chunk = Served::Chunk(Digest::blake3(&bytes));
    assert_eq!(chunk.check(&frame(&bytes)), Ok(()));
    assert_eq!(
        Served::Chunk(Digest::blake3(b"other")).check(&frame(&bytes)),
        Err("isn't the chunk its name says".to_owned())
    );
    assert_eq!(
        chunk.check(&bytes),
        Err("isn't a zstd frame that records its size".to_owned())
    );
    // A frame with a checksum isn't one FORMAT.md allows.
    let mut c = zstd::bulk::Compressor::new(3).unwrap();
    c.include_checksum(true).unwrap();
    let checked = c.compress(&bytes).unwrap();
    assert!(chunk.check(&checked).is_err());
    // A frame that says it holds more than any chunk is refused before it
    // is decompressed.
    let big = vec![0u8; usize::try_from(MAX_CHUNK).unwrap() + 1];
    assert_eq!(
        Served::Chunk(Digest::blake3(&big)).check(&frame(&big)),
        Err(format!(
            "its zstd frame holds {} bytes, more than a chunk's {MAX_CHUNK}",
            MAX_CHUNK + 1
        ))
    );
    // The largest chunk is read.
    let largest = vec![7u8; usize::try_from(MAX_CHUNK).unwrap()];
    assert_eq!(
        Served::Chunk(Digest::blake3(&largest)).check(&frame(&largest)),
        Ok(())
    );
    // Metadata is checked only for its size.
    let root = Served::Metadata {
        version: 1,
        role: "root",
    };
    assert_eq!(root.check(b"anything"), Ok(()));
    assert_eq!(Served::Timestamp.check(b""), Ok(()));
}

#[test]
fn nothing_larger_than_its_kind_allows_is_taken() {
    for (served, max) in [
        (Served::Timestamp, MAX_FETCH),
        (
            Served::Metadata {
                version: 1,
                role: "root",
            },
            MAX_FETCH,
        ),
        (
            Served::Index {
                sha256: [0; 32],
                snapshot: "20261206T164012Z".to_owned(),
            },
            MAX_INDEX,
        ),
        (Served::Grants { sha256: [0; 32] }, MAX_GRANTS),
        (Served::Object(Digest::blake3(b"")), MAX_OBJECT),
        (Served::Chunk(Digest::blake3(b"")), MAX_FRAME),
    ] {
        assert_eq!(served.max(), max);
        let over = vec![0u8; usize::try_from(max).unwrap() + 1];
        assert_eq!(
            served.check(&over),
            Err(format!("is larger than {max} bytes"))
        );
    }
    // Index and grants files of exactly the limit are checked on.
    let index = vec![b' '; usize::try_from(MAX_INDEX).unwrap()];
    let served = Served::Index {
        sha256: ordin_sign::sha256(&index),
        snapshot: "20261206T164012Z".to_owned(),
    };
    assert_eq!(served.check(&index), Ok(()));
}

#[test]
fn only_the_timestamp_is_replaced_and_only_metadata_needs_keys() {
    let d = Digest::blake3(b"");
    let all = [
        Served::Timestamp,
        Served::Metadata {
            version: 1,
            role: "root",
        },
        Served::Index {
            sha256: [0; 32],
            snapshot: "20261206T164012Z".to_owned(),
        },
        Served::Grants { sha256: [0; 32] },
        Served::Object(d),
        Served::Chunk(d),
    ];
    let lasting: Vec<bool> = all.iter().map(Served::lasting).collect();
    assert_eq!(lasting, [false, true, true, true, true, true]);
    let named: Vec<bool> = all.iter().map(Served::named_by_digest).collect();
    assert_eq!(named, [false, false, true, true, true, true]);
}

proptest::proptest! {
    #[test]
    fn whatever_is_read_is_written_back_the_same(path in "[a-z0-9./TZ]{0,120}") {
        if let Some(served) = Served::parse(&path) {
            proptest::prop_assert_eq!(served.path(), path);
        }
    }
}
