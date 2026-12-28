// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

use super::*;

fn digest(n: u8) -> Digest {
    Digest::blake3(&[n])
}

fn record(n: u8) -> ShardRef {
    ShardRef {
        digest: digest(n),
        length: 10 + u64::from(n),
        size: 20 + u64::from(n),
    }
}

fn index() -> IndexFile {
    IndexFile {
        snapshot: "20261206T164012Z".to_owned(),
        previous: Some("20261206T163802Z".to_owned()),
        packages: 2,
        shards: (0..=u8::MAX).map(record).collect(),
    }
}

fn fields(name: &str) -> BTreeMap<String, Value> {
    let Value::Object(m) = json::parse(&format!(
        r#"{{"arch":"x86_64","facets":{{}},"kind":"base","name":"{name}","provides":["cap:x = 1"],"version":{{"epoch":1,"release":"1","update":2,"upstream":"1.0"}}}}"#
    ))
    .unwrap() else {
        unreachable!()
    };
    m
}

fn entry(name: &str, n: u8) -> Entry {
    Entry::new(
        (digest(n), 100),
        fields(name),
        (digest(n.wrapping_add(100)), 50),
        vec![
            SignatureRef {
                key: "ed25519:aa".to_owned(),
                digest: digest(1),
                size: 99,
            },
            SignatureRef {
                key: "ed25519:bb".to_owned(),
                digest: digest(2),
                size: 99,
            },
        ],
        vec![KeylessRef {
            identity: "https://ci".to_owned(),
            issuer: "https://issuer".to_owned(),
            digest: digest(3),
            size: 4000,
        }],
    )
    .unwrap()
}

/// A shard with entries for `keys`, which must all be in it.
fn shard_with(keys: &[&str]) -> Shard {
    let number = shard_of(keys[0]);
    let mut shard = Shard::new(number);
    for k in keys {
        assert_eq!(shard_of(k), number);
        let mut entries = vec![entry(k, 7), entry(k, 9)];
        entries.sort_by_key(|e| e.manifest);
        shard.keys.insert((*k).to_owned(), entries);
    }
    shard
}

/// Keys that share one shard.
fn same_shard_keys(count: usize) -> Vec<String> {
    let first = shard_of("k0");
    (0..)
        .map(|n| format!("k{n}"))
        .filter(|k| shard_of(k) == first)
        .take(count)
        .collect()
}

fn index_error(text: &str) -> String {
    IndexFile::from_bytes(text.as_bytes()).unwrap_err().0
}

/// The index file's text with `from` replaced by `to`.
fn index_with(from: &str, to: &str) -> String {
    let text = String::from_utf8(index().to_bytes()).unwrap();
    assert!(text.contains(from), "{from}");
    text.replacen(from, to, 1)
}

#[test]
fn an_index_file_reads_back_as_written() {
    let i = index();
    let bytes = i.to_bytes();
    assert!(bytes.starts_with(br#"{"ordin-repo-index":1,"packages":2,"previous":"20261206T163802Z","shards":[{"digest":"blake3:"#));
    assert!(bytes.ends_with(br#"}],"snapshot":"20261206T164012Z"}"#));
    assert_eq!(IndexFile::from_bytes(&bytes).unwrap(), i);
    let first = IndexFile {
        previous: None,
        ..index()
    };
    assert_eq!(IndexFile::from_bytes(&first.to_bytes()).unwrap(), first);
}

#[test]
fn an_index_file_breaking_a_rule_is_refused() {
    let big = vec![b' '; usize::try_from(MAX_INDEX).unwrap() + 1];
    assert_eq!(
        IndexFile::from_bytes(&big).unwrap_err().0,
        "the index file is 1048577 bytes; it may be at most 1048576"
    );
    assert_eq!(
        IndexFile::from_bytes(b"\xff").unwrap_err().0,
        "the index file isn't UTF-8"
    );
    assert!(index_error("{").starts_with("the index file: "));
    assert_eq!(
        index_error(&index_with("{\"ordin", "{ \"ordin")),
        "the index file isn't canonical JSON from byte 1"
    );
    for (from, to, why) in [
        (
            "\"ordin-repo-index\":1",
            "\"ordin-repo-index\":2",
            "the index file is format 2, and only format 1 is read",
        ),
        (
            "\"packages\":2",
            "\"packages\":-1",
            "packages is -1, not from 0 to 4194304",
        ),
        (
            "\"packages\":2",
            "\"packages\":\"2\"",
            "packages is a string, not an integer",
        ),
        (
            "\"previous\":\"20261206T163802Z\"",
            "\"previous\":\"20261206T164012Z\"",
            "the previous snapshot, 20261206T164012Z, isn't earlier than 20261206T164012Z",
        ),
        (
            "\"previous\":\"20261206T163802Z\"",
            "\"previous\":\"2026-12-06T16:38:02Z\"",
            "\"2026-12-06T16:38:02Z\" isn't a snapshot name, a UTC time such as 20261206T164012Z",
        ),
        (
            "\"previous\":\"20261206T163802Z\"",
            "\"previous\":1",
            "the previous snapshot is an integer, not a string",
        ),
        (
            "\"snapshot\":\"20261206T164012Z\"",
            "\"snapshot\":\"latest\"",
            "\"latest\" isn't a snapshot name, a UTC time such as 20261206T164012Z",
        ),
        (
            "\"shards\":[",
            "\"shards\":[{\"digest\":\"x\"},",
            "the index file lists 257 shards, not 256",
        ),
        ("\"shards\":[", "\"shards\":{\"a\":[", "the index file: "),
        (
            "\"length\":10,",
            "\"length\":0,",
            "shard 00's length is 0, not from 1 to 67108864",
        ),
        (
            "\"size\":20}",
            "\"size\":67108865}",
            "shard 00's size is 67108865, not from 1 to 67108864",
        ),
        (
            "{\"digest\":\"blake3:",
            "{\"digest\":\"sha256:",
            "shard 00's digest is \"sha256:",
        ),
        (
            "\"size\":20}",
            "\"size\":20,\"x\":1}",
            "shard 00 has an unknown member \"x\"",
        ),
        ("\"length\":10,", "", "shard 00 has no \"length\""),
        (
            "\"ordin-repo-index\":1,",
            "",
            "the index file has no \"ordin-repo-index\"",
        ),
    ] {
        let e = index_error(&index_with(from, to));
        assert!(e.starts_with(why), "{from} -> {to}: {e}");
    }
    assert_eq!(
        index_error("[]"),
        "the index file is an array, not an object"
    );
    let too_few = IndexFile {
        shards: vec![record(0)],
        ..index()
    };
    assert_eq!(
        IndexFile::from_bytes(&too_few.to_bytes()).unwrap_err().0,
        "the index file lists 1 shards, not 256"
    );
}

#[test]
fn a_shard_reads_back_as_written_compressed_or_not() {
    let keys = same_shard_keys(3);
    let refs: Vec<&str> = keys.iter().map(String::as_str).collect();
    let shard = shard_with(&refs);
    let json = shard.to_json();
    assert!(json.ends_with(
        format!(r#","ordin-repo-shard":1,"shard":"{:02x}"}}"#, shard.number).as_bytes()
    ));
    assert_eq!(Shard::from_json(&json, shard.number).unwrap(), shard);
    let (bytes, r) = shard.compress().unwrap();
    assert_eq!(r.digest, Digest::blake3(&bytes));
    assert_eq!(r.length, bytes.len() as u64);
    assert_eq!(r.size, json.len() as u64);
    assert_eq!(
        Shard::from_compressed(&bytes, &r, shard.number).unwrap(),
        shard
    );
    // The frame records its size, and nothing else.
    assert_eq!(
        zstd_safe::get_frame_content_size(&bytes).ok(),
        Some(Some(json.len() as u64))
    );
    let empty = Shard::new(0xab);
    assert_eq!(
        empty.to_json(),
        br#"{"keys":{},"ordin-repo-shard":1,"shard":"ab"}"#
    );
    let (b, r) = empty.compress().unwrap();
    assert_eq!(Shard::from_compressed(&b, &r, 0xab).unwrap(), empty);
    // An entry's identity comes from its fields.
    let e = &shard.keys[&keys[0]][0];
    assert_eq!(
        e.identity().to_string(),
        format!("{} 1:1.0-1+u2 for x86_64", keys[0])
    );
}

#[test]
fn a_compressed_shard_is_checked_before_it_is_read() {
    let shard = shard_with(&["zlib"]);
    let n = shard.number;
    let (bytes, r) = shard.compress().unwrap();
    let e = Shard::from_compressed(
        &bytes,
        &ShardRef {
            length: r.length + 1,
            ..r
        },
        n,
    )
    .unwrap_err();
    assert!(
        e.0.starts_with(&format!("shard {n:02x} is {} bytes with digest", r.length)),
        "{e}"
    );
    let mut changed = bytes.clone();
    *changed.last_mut().unwrap() ^= 1;
    assert!(Shard::from_compressed(&changed, &r, n).is_err());
    // A frame that isn't the size recorded.
    let e = Shard::from_compressed(
        &bytes,
        &ShardRef {
            size: r.size + 1,
            ..r
        },
        n,
    )
    .unwrap_err();
    assert_eq!(
        e.0,
        format!(
            "shard {n:02x}: its zstd frame holds {} bytes, not the {} recorded",
            r.size,
            r.size + 1
        )
    );
    // Another shard's bytes.
    let e = Shard::from_compressed(&bytes, &r, n.wrapping_add(1)).unwrap_err();
    assert!(
        e.0.ends_with(&format!("says it is shard \"{n:02x}\"")),
        "{e}"
    );
}

#[test]
fn only_one_frame_recording_its_size_decompresses() {
    let plain = b"hello, hello, hello".to_vec();
    let frame = zstd::bulk::compress(&plain, 3).unwrap();
    assert_eq!(decompress(&frame, plain.len() as u64).unwrap(), plain);
    let two = [frame.clone(), frame.clone()].concat();
    assert_eq!(
        decompress(&two, 19).unwrap_err(),
        "isn't a single zstd frame"
    );
    assert_eq!(
        decompress(b"nope", 4).unwrap_err(),
        "isn't a single zstd frame"
    );
    let mut c = Compressor::new(3).unwrap();
    c.set_parameter(CParameter::ContentSizeFlag(false)).unwrap();
    let unsized_frame = c.compress(&plain).unwrap();
    assert_eq!(
        decompress(&unsized_frame, plain.len() as u64).unwrap_err(),
        "its zstd frame doesn't record its size"
    );
    // A checksum, or a dictionary ID.
    let mut c = Compressor::new(3).unwrap();
    c.set_parameter(CParameter::ChecksumFlag(true)).unwrap();
    assert_eq!(
        decompress(&c.compress(&plain).unwrap(), 19).unwrap_err(),
        "its zstd frame has a checksum or a dictionary ID"
    );
    // Magic; a single segment with a 1-byte dictionary ID (7) and a
    // 1-byte content size (2); then one raw block, the last, of 2 bytes.
    let with_id = [&ZSTD_MAGIC[..], &[0x21, 7, 2], &[2 << 3 | 1, 0, 0], b"hi"].concat();
    assert_eq!(
        zstd_safe::find_frame_compressed_size(&with_id).ok(),
        Some(with_id.len())
    );
    assert_eq!(
        decompress(&with_id, 2).unwrap_err(),
        "its zstd frame has a checksum or a dictionary ID"
    );
    // A frame needing a window larger than 16 MiB: a single segment of
    // more than 16 MiB, or a window descriptor saying so.
    let with_window = |log: u32, len: usize| {
        let mut c = Compressor::new(1).unwrap();
        c.set_parameter(CParameter::WindowLog(log)).unwrap();
        c.compress(&vec![7u8; len]).unwrap()
    };
    let single = |f: &[u8]| f[4] & 0b10_0000 != 0;
    let over = "its zstd frame needs a window larger than 16777216 bytes";
    let f = with_window(25, (1 << 24) + 1);
    assert!(single(&f));
    assert_eq!(decompress(&f, (1 << 24) + 1).unwrap_err(), over);
    let f = with_window(25, (1 << 25) + 1);
    assert!(!single(&f));
    assert_eq!(f[5] >> 3, 15);
    assert_eq!(decompress(&f, (1 << 25) + 1).unwrap_err(), over);
    // Exactly 16 MiB is allowed, either way.
    let f = with_window(24, 1 << 24);
    assert!(single(&f));
    assert_eq!(decompress(&f, 1 << 24).unwrap().len(), 1 << 24);
    let mut f = with_window(24, (1 << 24) + 1);
    assert!(!single(&f));
    assert_eq!(decompress(&f, (1 << 24) + 1).unwrap().len(), (1 << 24) + 1);
    // A window descriptor with a mantissa: 2^24 + 2^21.
    f[5] = (14 << 3) | 1;
    assert_eq!(decompress(&f, (1 << 24) + 1).unwrap_err(), over);
    // And one within the limit: 2^23 + 7 * 2^20.
    f[5] = (13 << 3) | 7;
    assert_eq!(decompress(&f, (1 << 24) + 1).unwrap().len(), (1 << 24) + 1);
    // A header cut short.
    assert_eq!(
        decompress(&frame[..4], 19).unwrap_err(),
        "isn't a single zstd frame"
    );
}

/// The shard's JSON text with `from` replaced by `to`.
fn shard_text(shard: &Shard, from: &str, to: &str) -> String {
    let text = String::from_utf8(shard.to_json()).unwrap();
    assert!(text.contains(from), "{from} not in {text}");
    text.replacen(from, to, 1)
}

#[test]
fn a_shard_breaking_a_rule_is_refused() {
    let shard = shard_with(&["zlib"]);
    let n = shard.number;
    let read = |text: &str| Shard::from_json(text.as_bytes(), n).unwrap_err().0;
    for (from, to, why) in [
        (
            "\"ordin-repo-shard\":1",
            "\"ordin-repo-shard\":0",
            "is format 0, and only format 1 is read",
        ),
        (
            "\"ordin-repo-shard\":1,",
            "\"ordin-repo-shard\":1,\"p\":1,",
            "has an unknown member \"p\"",
        ),
        (
            "\"zlib\":[",
            "\"zz\":[",
            "'s keys have the key \"zz\", which isn't the shard's",
        ),
        (
            "\"chunk-index-size\":50",
            "\"chunk-index-size\":0",
            "an entry under \"zlib\"'s chunk index size is 0",
        ),
        (
            "\"manifest-size\":100",
            "\"manifest-size\":0",
            "an entry under \"zlib\"'s manifest size is 0",
        ),
        (
            "\"version\":{\"epoch\"",
            "\"summary\":\"x\",\"version\":{\"epoch\"",
            "has an unknown member \"summary\"",
        ),
        (
            "\"name\":\"zlib\"",
            "\"name\":1",
            "'s name is an integer, not a string",
        ),
        (
            "\"arch\":\"x86_64\"",
            "\"arch\":[]",
            "'s arch is an array, not a string",
        ),
        ("\"release\":\"1\",", "", "'s version has no \"release\""),
        ("\"upstream\":\"1.0\"", "\"upstream\":\"\"", "'s version: "),
        (
            "\"epoch\":1",
            "\"epoch\":4294967296",
            "'s version's epoch is 4294967296",
        ),
        (
            "\"size\":4000}",
            "\"size\":4000,\"x\":1}",
            "has an unknown member \"x\"",
        ),
        (
            "\"key\":\"ed25519:aa\"",
            "\"key\":\"ed25519:cc\"",
            "'s signatures aren't in order of key",
        ),
        (
            "\"identity\":\"https://ci\"",
            "\"identity\":7",
            "is an integer, not a string",
        ),
        (
            "\"manifest\":\"blake3:",
            "\"manifest\":\"sha256:",
            "'s manifest is \"sha256:",
        ),
        ("\"shard\":\"", "\"shard\":\"x", "says it is shard \"x"),
    ] {
        let e = read(&shard_text(&shard, from, to));
        assert!(e.contains(why), "{from} -> {to}: {e}");
    }
    // Values of the wrong type.
    let v = json::parse(&String::from_utf8(shard.to_json()).unwrap()).unwrap();
    let Value::Object(top) = &v else {
        unreachable!()
    };
    let Some(Value::Object(listed)) = top.get("keys") else {
        unreachable!()
    };
    let Some(Value::Array(list)) = listed.get("zlib") else {
        unreachable!()
    };
    let Some(Value::Object(entry)) = list.first() else {
        unreachable!()
    };
    let with_keys = |keys: Value| {
        json::canonical(&object([
            ("keys", keys),
            ("ordin-repo-shard", Value::Int(1)),
            ("shard", text(&shard_name(n))),
        ]))
    };
    for (member, value, why) in [
        (
            "signatures",
            Value::Object(BTreeMap::new()),
            "'s signatures is an object, not an array",
        ),
        (
            "keyless",
            Value::Null,
            "'s keyless signatures is null, not an array",
        ),
        ("fields", Value::Array(vec![]), "'s fields aren't an object"),
    ] {
        let mut e = entry.clone();
        e.insert(member.to_owned(), value);
        let keys = BTreeMap::from([("zlib".to_owned(), Value::Array(vec![Value::Object(e)]))]);
        let err = read(&with_keys(Value::Object(keys)));
        assert!(err.ends_with(why), "{member}: {err}");
    }
    let mut e = entry.clone();
    e.remove("keyless");
    let keys = BTreeMap::from([("zlib".to_owned(), Value::Array(vec![Value::Object(e)]))]);
    assert!(read(&with_keys(Value::Object(keys))).ends_with("has no \"keyless\""));
    assert_eq!(
        read(&with_keys(Value::Array(vec![]))),
        format!("shard {n:02x}'s keys aren't an object")
    );
    let null = BTreeMap::from([("zlib".to_owned(), Value::Null)]);
    assert_eq!(
        read(&with_keys(Value::Object(null))),
        format!("what shard {n:02x}'s keys list under \"zlib\" is null, not an array")
    );
    // Entries in order, each once: a copy next to its twin breaks only
    // "once", and two entries swapped only "in order".
    let mut twice = shard.clone();
    let list = twice.keys.get_mut("zlib").unwrap();
    list.insert(1, list[0].clone());
    let mut swapped = shard.clone();
    swapped.keys.get_mut("zlib").unwrap().reverse();
    for broken in [twice, swapped] {
        assert!(
            read(&String::from_utf8(broken.to_json()).unwrap())
                .ends_with("aren't in order of manifest, each once")
        );
    }
    let mut none = shard.clone();
    none.keys.get_mut("zlib").unwrap().clear();
    assert_eq!(
        read(&String::from_utf8(none.to_json()).unwrap()),
        format!("shard {n:02x}'s keys have 0 entries under \"zlib\"; a key has 1 to 65536")
    );
    // Keyless signatures in order too.
    let mut keyless = shard.clone();
    let e = &mut keyless.keys.get_mut("zlib").unwrap()[0];
    e.keyless.push(e.keyless[0].clone());
    e.keyless[0].identity = "https://z".to_owned();
    assert!(
        read(&String::from_utf8(keyless.to_json()).unwrap())
            .ends_with("keyless signatures aren't in order of identity, then issuer")
    );
    // Keys of 1 to 4,101 bytes.
    let long = (0..)
        .map(|i| format!("{i}{}", "x".repeat(MAX_KEY)))
        .find(|k| shard_of(k) == n)
        .unwrap();
    let long_keys = BTreeMap::from([(long.clone(), Value::Array(vec![]))]);
    let e = read(&with_keys(Value::Object(long_keys)));
    assert_eq!(
        e,
        format!(
            "shard {n:02x}'s keys have a key of {} bytes; a key is 1 to 4101",
            long.len()
        )
    );
    let empty = Shard::new(shard_of(""));
    let text = String::from_utf8(empty.to_json())
        .unwrap()
        .replace("{}", "{\"\":[]}");
    assert!(
        Shard::from_json(text.as_bytes(), empty.number)
            .unwrap_err()
            .0
            .ends_with("a key is 1 to 4101")
    );
    let big = vec![b' '; usize::try_from(MAX_SHARD).unwrap() + 1];
    assert_eq!(
        Shard::from_json(&big, n).unwrap_err().0,
        format!("shard {n:02x} is 67108865 bytes; it may be at most 67108864")
    );
    assert!(read("[]").ends_with("is an array, not an object"));
}

#[test]
fn each_limit_allows_its_bound_and_nothing_over() {
    // Sizes.
    let most = vec![b' '; usize::try_from(MAX_INDEX).unwrap()];
    assert!(
        IndexFile::from_bytes(&most)
            .unwrap_err()
            .0
            .starts_with("the index file: "),
        "the size isn't what is refused"
    );
    assert!(check_size("x", 5, 5).is_ok());
    assert_eq!(
        check_size("x", 6, 5).unwrap_err().0,
        "x is 6 bytes; it may be at most 5"
    );
    // Keys.
    let longest = "k".repeat(MAX_KEY);
    assert!(key_fits(&longest) && key_fits("k"));
    assert!(!key_fits("") && !key_fits(&format!("{longest}k")));
    assert_eq!(check_key(&longest, MAX_ENTRIES, MAX_KEYS), Ok(()));
    assert_eq!(check_key("k", 1, 1), Ok(()));
    for (key, entries, keys, why) in [
        (
            "k",
            1,
            MAX_KEYS + 1,
            format!("{} keys; a shard may have at most {MAX_KEYS}", MAX_KEYS + 1),
        ),
        (
            "",
            1,
            1,
            format!("a key of 0 bytes; a key is 1 to {MAX_KEY}"),
        ),
        (
            "k",
            0,
            1,
            format!("0 entries under \"k\"; a key has 1 to {MAX_ENTRIES}"),
        ),
        (
            "k",
            MAX_ENTRIES + 1,
            1,
            format!(
                "{} entries under \"k\"; a key has 1 to {MAX_ENTRIES}",
                MAX_ENTRIES + 1
            ),
        ),
    ] {
        assert_eq!(check_key(key, entries, keys), Err(why));
    }
}

#[test]
fn an_entry_is_checked_as_it_is_made() {
    let mut f = fields("zlib");
    f.insert("summary".to_owned(), Value::Null);
    let e = Entry::new((digest(1), 1), f, (digest(2), 1), vec![], vec![]).unwrap_err();
    assert!(
        e.0.ends_with("'s fields has an unknown member \"summary\""),
        "{e}"
    );
    let mut f = fields("zlib");
    f.remove("kind");
    let e = Entry::new((digest(1), 1), f, (digest(2), 1), vec![], vec![]).unwrap_err();
    assert!(e.0.ends_with("'s fields has no \"kind\""), "{e}");
    let mut f = fields("zlib");
    f.insert("version".to_owned(), Value::Str("1.0".to_owned()));
    let e = Entry::new((digest(1), 1), f, (digest(2), 1), vec![], vec![]).unwrap_err();
    assert!(
        e.0.ends_with("'s version is a string, not an object"),
        "{e}"
    );
}

/// An entry for `name` whose manifest supplements `supplements`.
fn supplementing(name: &str, n: u8, supplements: &[&str]) -> Entry {
    let mut fields = fields(name);
    fields.insert(
        "supplements".to_owned(),
        Value::Array(supplements.iter().map(|s| text(s)).collect()),
    );
    Entry::new(
        (digest(n), 100),
        fields,
        (digest(n.wrapping_add(100)), 50),
        Vec::new(),
        Vec::new(),
    )
    .unwrap()
}

#[test]
fn an_entry_is_listed_as_supplementing_what_can_make_its_supplements_hold() {
    let keys = |supplements: &[&str]| -> Vec<String> {
        supplementing("lang", 1, supplements)
            .supplementing()
            .iter()
            .cloned()
            .collect()
    };
    assert!(entry("zlib", 1).supplementing().is_empty());
    assert!(keys(&[]).is_empty());
    assert_eq!(keys(&["nginx[doc] >= 1"]), ["nginx"]);
    assert_eq!(
        keys(&["nginx and cap:locale-fr", "so:libx.so.1"]),
        ["cap:locale-fr", "nginx", "so:libx.so.1"]
    );
    // What holds with nothing installed is listed under ALWAYS too.
    assert_eq!(keys(&["not apache"]), [ALWAYS]);
    assert_eq!(keys(&["nginx or not apache"]), [ALWAYS, "nginx"]);
    assert_eq!(keys(&["nginx if apache"]), [ALWAYS, "nginx"]);
    // A signer is granted those as well as its name and provides.
    let lang = supplementing("lang", 1, &["nginx"]);
    let granted: Vec<String> = lang.granted_keys().into_iter().collect();
    assert_eq!(granted, ["cap:x", "lang", "nginx"]);
    assert_eq!(lang.keys().len(), 2);
    // Supplements that aren't expressions are refused.
    for (bad, why) in [
        (
            Value::Str("nginx".to_owned()),
            "'s supplements is a string, not an array",
        ),
        (
            Value::Array(vec![Value::Int(1)]),
            "'s supplements is an integer, not a string",
        ),
        (
            Value::Array(vec![text("nginx and")]),
            "'s supplements: \"nginx and\": ",
        ),
    ] {
        let mut fields = fields("lang");
        fields.insert("supplements".to_owned(), bad);
        let e = Entry::new(
            (digest(1), 1),
            fields,
            (digest(2), 1),
            Vec::new(),
            Vec::new(),
        )
        .unwrap_err();
        assert!(e.0.contains(why), "{e}");
    }
}

#[test]
fn a_shard_lists_what_may_supplement_beside_what_provides() {
    let number = shard_of("nginx");
    let mut shard = Shard::new(number);
    shard
        .keys
        .insert("nginx".to_owned(), vec![entry("nginx", 1)]);
    // Without any, it has no member for them.
    let json = String::from_utf8(shard.to_json()).unwrap();
    assert!(!json.contains("supplements"), "{json}");
    shard.supplements.insert(
        "nginx".to_owned(),
        vec![supplementing("lang", 2, &["nginx"])],
    );
    let json = shard.to_json();
    let text = String::from_utf8(json.clone()).unwrap();
    assert!(text.contains(r#","shard":""#), "{text}");
    assert!(text.ends_with(r#"]}}"#), "{text}");
    assert!(text.contains(r#""supplements":{"nginx":[{"#), "{text}");
    assert_eq!(Shard::from_json(&json, number).unwrap(), shard);
    let (bytes, record) = shard.compress().unwrap();
    assert_eq!(
        Shard::from_compressed(&bytes, &record, number).unwrap(),
        shard
    );

    let read = |text: &str| Shard::from_json(text.as_bytes(), number).unwrap_err().0;
    let other = (0..)
        .map(|n| format!("k{n}"))
        .find(|k| shard_of(k) != number)
        .unwrap();
    let start = r#""supplements":{"nginx":"#;
    for (to, why) in [
        (
            r#""supplements":{},"x":{"nginx":"#.to_owned(),
            "has an unknown member \"x\"".to_owned(),
        ),
        (
            format!(r#""supplements":{{"{other}":"#),
            format!("'s supplements have the key \"{other}\", which isn't the shard's"),
        ),
        (
            r#""supplements":{"nginx":[],"z":"#.to_owned(),
            "0 entries under \"nginx\"".to_owned(),
        ),
    ] {
        let e = read(&shard_text(&shard, start, &to));
        assert!(e.contains(&why), "{to}: {e}");
    }
    // Present but empty, or not an object, they are refused.
    let mut none = shard.clone();
    none.supplements.clear();
    let text = String::from_utf8(none.to_json()).unwrap();
    let with = |value: &str| format!("{},\"supplements\":{value}}}", &text[..text.len() - 1]);
    assert!(
        read(&with("{}")).ends_with("'s supplements are empty; leave them out"),
        "{}",
        read(&with("{}"))
    );
    assert!(read(&with("[]")).ends_with("'s supplements aren't an object"));
}

/// A list's text with `from` written as `to`.
fn list_with(entries: &[Entry], from: &str, to: &str) -> Vec<u8> {
    let text = String::from_utf8(entries_to_json(entries).unwrap()).unwrap();
    assert!(text.contains(from), "{from:?} isn't in {text}");
    text.replacen(from, to, 1).into_bytes()
}

#[test]
fn a_list_of_entries_reads_back_in_the_order_of_their_digests() {
    // Packages 10 on: lower digests are the fixture's signatures'.
    let entries: Vec<Entry> = (10..15).map(|n| entry(&format!("p{n}"), n)).collect();
    let mut sorted = entries.clone();
    sorted.sort_by_key(|e| e.manifest);
    assert_ne!(sorted, entries, "the digests should be out of order");
    // Whatever order they come in, they are written in one.
    let mut reversed = entries.clone();
    reversed.reverse();
    let bytes = entries_to_json(&entries).unwrap();
    assert_eq!(entries_to_json(&reversed).unwrap(), bytes);
    assert_eq!(entries_from_json(&bytes).unwrap(), sorted);
    let text = std::str::from_utf8(&bytes).unwrap();
    assert!(text.starts_with(r#"{"entries":[{"chunk-index":"#), "{text}");
    assert!(text.ends_with(r#"],"ordin-repo-entries":1}"#), "{text}");
    // Each entry as a shard holds it.
    let mut shard = Shard::new(shard_of("cap:x = 1"));
    shard
        .keys
        .insert("cap:x = 1".to_owned(), vec![entry("a", 10)]);
    let held = String::from_utf8(shard.to_json()).unwrap();
    let one = String::from_utf8(entries_to_json(&[entry("a", 10)]).unwrap()).unwrap();
    let inner = &one[r#"{"entries":["#.len()..one.len() - r#"],"ordin-repo-entries":1}"#.len()];
    assert!(held.contains(inner), "{held}\n{inner}");
    // And none is a list too.
    let none = entries_to_json(&[]).unwrap();
    assert_eq!(none, br#"{"entries":[],"ordin-repo-entries":1}"#);
    assert_eq!(entries_from_json(&none).unwrap(), []);
}

#[test]
fn a_list_of_entries_breaking_a_rule_is_refused() {
    let entries: Vec<Entry> = (10..13).map(|n| entry(&format!("p{n}"), n)).collect();
    let mut sorted = entries.clone();
    sorted.sort_by_key(|e| e.manifest);
    let error = |bytes: &[u8]| entries_from_json(bytes).unwrap_err().0;

    // The same package twice is never written,
    let twice = [entry("a", 10), entry("b", 11), entry("a", 10)];
    let why = entries_to_json(&twice).unwrap_err().0;
    assert_eq!(why, format!("package {} is in the list twice", digest(10)));
    // nor read, nor out of order.
    let (first, second) = (sorted[0].manifest, sorted[1].manifest);
    let swapped = list_with(&sorted, &second.to_string(), &first.to_string());
    assert_eq!(
        error(&swapped),
        format!("entry 1 of the list of entries, package {first}, isn't after package {first}")
    );
    let text = String::from_utf8(entries_to_json(&sorted).unwrap()).unwrap();
    let (a, b) = (
        entries_to_json(&sorted[..1]).unwrap(),
        entries_to_json(&sorted[1..2]).unwrap(),
    );
    let body = |bytes: &[u8]| {
        let t = String::from_utf8(bytes.to_vec()).unwrap();
        t[r#"{"entries":["#.len()..t.len() - r#"],"ordin-repo-entries":1}"#.len()].to_owned()
    };
    let backwards = format!(
        r#"{{"entries":[{},{}],"ordin-repo-entries":1}}"#,
        body(&b),
        body(&a)
    );
    assert_eq!(
        error(backwards.as_bytes()),
        format!("entry 1 of the list of entries, package {first}, isn't after package {second}")
    );

    for (bytes, why) in [
        (
            text.replacen(r#""ordin-repo-entries":1"#, r#""ordin-repo-entries":2"#, 1),
            "the list of entries is format 2, and only format 1 is read".to_owned(),
        ),
        (
            text.replacen(
                r#""ordin-repo-entries":1"#,
                r#""ordin-repo-entries":1,"x":1"#,
                1,
            ),
            r#"the list of entries has an unknown member "x""#.to_owned(),
        ),
        (
            r#"{"ordin-repo-entries":1}"#.to_owned(),
            r#"the list of entries has no "entries""#.to_owned(),
        ),
        (
            r#"{"entries":{},"ordin-repo-entries":1}"#.to_owned(),
            "the list of entries's entries is an object, not an array".to_owned(),
        ),
        (
            r#"{"entries":[1],"ordin-repo-entries":1}"#.to_owned(),
            "entry 0 of the list of entries is an integer, not an object".to_owned(),
        ),
        (
            text.replacen(r#"{"entries":"#, r#"{ "entries":"#, 1),
            "the list of entries isn't canonical JSON from byte 1".to_owned(),
        ),
        (
            "[]".to_owned(),
            "the list of entries is an array, not an object".to_owned(),
        ),
    ] {
        assert_eq!(error(bytes.as_bytes()), why, "{bytes}");
    }
    assert_eq!(error(b"\xff"), "the list of entries isn't UTF-8".to_owned());
    // An entry that isn't one, as a shard would refuse it.
    let unnamed = list_with(&sorted, r#""name":"p"#, r#""nam":"p"#);
    assert_eq!(
        error(&unnamed),
        format!(
            r#"the entry for {}'s fields has no "name""#,
            sorted[0].manifest
        )
    );
}

#[test]
fn a_list_of_entries_is_no_larger_than_a_shard() {
    let over = vec![b' '; usize::try_from(MAX_ENTRIES_LIST).unwrap() + 1];
    assert_eq!(
        entries_from_json(&over).unwrap_err().0,
        format!(
            "the list of entries is {} bytes; it may be at most {MAX_ENTRIES_LIST}",
            MAX_ENTRIES_LIST + 1
        )
    );
    assert!(check_entries(usize::try_from(MAX_PACKAGES).unwrap()).is_ok());
    assert_eq!(
        check_entries(usize::try_from(MAX_PACKAGES).unwrap() + 1)
            .unwrap_err()
            .0,
        format!(
            "the list has {} entries, and at most {MAX_PACKAGES} may be",
            MAX_PACKAGES + 1
        )
    );
}

#[test]
fn a_chunk_is_opened_by_its_digest_alone() {
    let plain = b"a chunk of a file, fetched by its digest".to_vec();
    let digest = Digest::blake3(&plain);
    let frame = zstd::bulk::compress(&plain, 3).unwrap();
    assert_eq!(open_chunk(&frame, &digest).unwrap(), plain);
    // Another chunk's bytes, the same bytes named another way, and bytes
    // that aren't a frame, are refused.
    let other = zstd::bulk::compress(b"another chunk", 3).unwrap();
    assert_eq!(
        open_chunk(&other, &digest).unwrap_err(),
        "isn't the chunk its name says"
    );
    let sha = Digest::new(Algorithm::Sha256, *digest.bytes());
    assert_eq!(
        open_chunk(&frame, &sha).unwrap_err(),
        "isn't the chunk its name says"
    );
    assert_eq!(
        open_chunk(b"nope", &digest).unwrap_err(),
        "isn't a zstd frame that records its size"
    );
    let mut c = Compressor::new(3).unwrap();
    c.set_parameter(CParameter::ContentSizeFlag(false)).unwrap();
    assert_eq!(
        open_chunk(&c.compress(&plain).unwrap(), &digest).unwrap_err(),
        "isn't a zstd frame that records its size"
    );
    // What a frame must be besides, as decompress says.
    let two = [frame.clone(), frame.clone()].concat();
    assert_eq!(
        open_chunk(&two, &digest).unwrap_err(),
        "isn't a single zstd frame"
    );
}

#[test]
fn a_chunk_is_no_larger_than_a_chunk_may_be() {
    // The largest chunk opens; one byte more is refused before it is
    // decompressed.
    let largest = vec![1u8; usize::try_from(MAX_CHUNK).unwrap()];
    let frame = zstd::bulk::compress(&largest, 1).unwrap();
    assert_eq!(
        open_chunk(&frame, &Digest::blake3(&largest)).unwrap().len() as u64,
        MAX_CHUNK
    );
    let over = vec![1u8; usize::try_from(MAX_CHUNK + 1).unwrap()];
    let frame = zstd::bulk::compress(&over, 1).unwrap();
    assert_eq!(
        open_chunk(&frame, &Digest::blake3(&over)).unwrap_err(),
        format!(
            "its zstd frame holds {} bytes, more than the {MAX_CHUNK} a chunk may",
            MAX_CHUNK + 1
        )
    );
    // A frame larger than any chunk's may be: incompressible bytes, more
    // than MAX_FRAME of them stored.
    let mut noise = vec![0u8; usize::try_from(MAX_FRAME).unwrap() + 16];
    let mut x: u32 = 1;
    for b in &mut noise {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        *b = x.to_le_bytes()[0];
    }
    let frame = zstd::bulk::compress(&noise, 1).unwrap();
    assert!(frame.len() as u64 > MAX_FRAME);
    assert_eq!(
        open_chunk(&frame, &Digest::blake3(&noise)).unwrap_err(),
        format!("is larger than {MAX_FRAME} bytes")
    );
    // Exactly as large as a frame may be is read as a frame, and these
    // bytes aren't one.
    let most = vec![0u8; usize::try_from(MAX_FRAME).unwrap()];
    assert_eq!(
        open_chunk(&most, &Digest::blake3(b"x")).unwrap_err(),
        "isn't a zstd frame that records its size"
    );
}
