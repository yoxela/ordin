// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 The Ordin Authors

use super::*;
use ordin_core::Algorithm;

fn name(text: &str) -> PackageName {
    text.parse().unwrap()
}

fn e(text: &str) -> Expr {
    text.parse().unwrap()
}

fn package(n: &str, arch: Arch) -> Package {
    Package {
        name: name(n),
        version: "1.0-1".parse().unwrap(),
        arch,
        manifest: Digest::blake3(n.as_bytes()),
        facets: BTreeSet::new(),
    }
}

/// A lock using every field.
fn sample() -> Lock {
    let mut nginx = package("nginx", Arch::X86_64);
    nginx.facets = ["runtime", "doc"]
        .iter()
        .map(|f| f.parse().unwrap())
        .collect();
    Lock {
        arch: Arch::X86_64,
        request: vec![e("nginx[doc] >= 1.0"), e("cap:ssh-server")],
        snapshot: Some(Snapshot {
            name: "20261206T164012Z".to_owned(),
            index: Digest::new(Algorithm::Sha256, [7; 32]),
        }),
        policy: Policy {
            prefer: BTreeMap::from([("cap:mta".parse().unwrap(), name("postfix"))]),
        },
        packages: vec![
            package("postfix", Arch::X86_64),
            nginx,
            package("openssh-server", Arch::Noarch),
        ],
        choices: vec![
            Choice {
                by: Some(name("nginx")),
                requires: e("cap:mta or exim4"),
                chose: Chosen::Package(name("postfix")),
                reason: Reason::Prefer,
            },
            Choice {
                by: None,
                requires: e("cap:ssh-server"),
                chose: Chosen::Package(name("openssh-server")),
                reason: Reason::Lexical,
            },
            Choice {
                by: Some(name("nginx")),
                requires: e("aa or (bb and cc)"),
                chose: Chosen::Branch(e("bb and cc")),
                reason: Reason::Fallback,
            },
        ],
        soft: vec![
            Soft {
                by: name("nginx"),
                kind: SoftKind::Recommends,
                requires: e("geoip-database"),
                result: SoftResult::Missing,
            },
            Soft {
                by: name("postfix"),
                kind: SoftKind::Supplements,
                requires: e("cap:mta"),
                result: SoftResult::Installed,
            },
            Soft {
                by: name("lang-fr"),
                kind: SoftKind::Supplements,
                requires: e("nginx"),
                result: SoftResult::Conflicts,
            },
            Soft {
                by: name("nginx"),
                kind: SoftKind::Recommends,
                requires: e("exim4 or sendmail"),
                result: SoftResult::Conflicts,
            },
        ],
    }
}

fn sorted(mut lock: Lock) -> Lock {
    lock.request.sort_by_key(ToString::to_string);
    lock.packages.sort_by(|a, b| a.name.cmp(&b.name));
    lock.choices.sort_by(choice_order);
    lock.soft.sort_by(soft_order);
    lock
}

const SAMPLE: &str = concat!(
    r#"{"arch":"x86_64","choices":["#,
    r#"{"chose":"openssh-server","reason":"lexical","requires":"cap:ssh-server"},"#,
    r#"{"by":"nginx","chose":"bb and cc","reason":"fallback","requires":"aa or (bb and cc)"},"#,
    r#"{"by":"nginx","chose":"postfix","reason":"prefer","requires":"cap:mta or exim4"}],"#,
    r#""lock":1,"packages":["#,
    r#"{"arch":"x86_64","facets":["doc","runtime"],"manifest":"MANIFEST_nginx","name":"nginx","version":"1.0-1"},"#,
    r#"{"arch":"noarch","manifest":"MANIFEST_openssh-server","name":"openssh-server","version":"1.0-1"},"#,
    r#"{"arch":"x86_64","manifest":"MANIFEST_postfix","name":"postfix","version":"1.0-1"}],"#,
    r#""policy":{"prefer":{"cap:mta":"postfix"}},"#,
    r#""request":["cap:ssh-server","nginx[doc] >= 1.0"],"#,
    r#""snapshot":{"index":"sha256:0707070707070707070707070707070707070707070707070707070707070707","name":"20261206T164012Z"},"soft":["#,
    r#"{"by":"lang-fr","kind":"supplements","requires":"nginx","result":"conflicts"},"#,
    r#"{"by":"nginx","kind":"recommends","requires":"exim4 or sendmail","result":"conflicts"},"#,
    r#"{"by":"nginx","kind":"recommends","requires":"geoip-database","result":"missing"},"#,
    r#"{"by":"postfix","kind":"supplements","requires":"cap:mta","result":"installed"}]}"#
);

fn sample_text() -> String {
    let mut text = SAMPLE.to_owned();
    for n in ["nginx", "openssh-server", "postfix"] {
        text = text.replace(
            &format!("MANIFEST_{n}"),
            &Digest::blake3(n.as_bytes()).to_string(),
        );
    }
    text
}

#[test]
fn a_lock_encodes_canonically_and_reads_back() {
    let lock = sorted(sample());
    let bytes = lock.to_canonical_bytes().unwrap();
    assert_eq!(String::from_utf8(bytes.clone()).unwrap(), sample_text());
    let digest = lock.digest().unwrap();
    assert_eq!(digest, Digest::blake3(&bytes));
    let (read, read_digest) = Lock::from_bytes(&bytes).unwrap();
    assert_eq!(read, lock);
    assert_eq!(read_digest, digest);
    // The smallest lock.
    let empty = Lock {
        arch: Arch::Aarch64,
        request: Vec::new(),
        snapshot: None,
        policy: Policy::default(),
        packages: Vec::new(),
        choices: Vec::new(),
        soft: Vec::new(),
    };
    let bytes = empty.to_canonical_bytes().unwrap();
    assert_eq!(bytes, br#"{"arch":"aarch64","lock":1}"#);
    assert_eq!(Lock::from_bytes(&bytes).unwrap().0, empty);
}

#[test]
fn a_lock_is_held_to_its_sorted_form() {
    let unsorted = sample();
    let error = unsorted.to_canonical_bytes().unwrap_err();
    assert_eq!(
        error.to_string(),
        "sets must be sorted and hold no duplicates"
    );
    assert!(unsorted.digest().is_err());
    let mut twice = sorted(sample());
    twice.request.push(e("nginx[doc] >= 1.0"));
    assert!(twice.to_canonical_bytes().is_err());
    let mut twice = sorted(sample());
    twice.packages.push(package("postfix", Arch::X86_64));
    assert_eq!(
        twice.to_canonical_bytes().unwrap_err().to_string(),
        "packages[3].name: packages must be sorted by name, one per name"
    );
    let mut noarch = sorted(sample());
    noarch.arch = Arch::Noarch;
    assert_eq!(
        noarch.to_canonical_bytes().unwrap_err().to_string(),
        "arch: a lock is for x86_64 or aarch64, not noarch"
    );
}

#[test]
fn only_canonical_bytes_are_read() {
    let text = sample_text();
    let spaced = text.replacen(r#""lock":1"#, r#""lock": 1"#, 1);
    let at = text.find(r#""lock":1"#).unwrap() + 7;
    assert_eq!(
        Lock::from_bytes(spaced.as_bytes()).unwrap_err().kind,
        ErrorKind::NotCanonical { at }
    );
    assert_eq!(
        Lock::from_bytes(b"\xff").unwrap_err().to_string(),
        "not UTF-8"
    );
    assert!(matches!(
        Lock::from_bytes(b"{").unwrap_err().kind,
        ErrorKind::Json(_)
    ));
    assert!(matches!(
        Lock::from_bytes(br#"{"lock":1,"lock":1}"#)
            .unwrap_err()
            .kind,
        ErrorKind::Json(_)
    ));
    assert!(Lock::from_bytes(&vec![b' '; MAX_SIZE]).is_err());
    assert_eq!(
        Lock::from_bytes(&vec![b' '; MAX_SIZE + 1])
            .unwrap_err()
            .to_string(),
        format!("{} bytes, more than the {MAX_SIZE} allowed", MAX_SIZE + 1)
    );
    assert!(check_size(MAX_SIZE, MAX_SIZE).is_ok());
    assert!(check_size(MAX_SIZE + 1, MAX_SIZE).is_err());
}

#[test]
fn a_lock_too_large_to_write_is_refused() {
    // Requests of about 4,000 bytes each, so this is just over the limit
    // with few values to build.
    let request: Vec<Expr> = (0..4_200)
        .map(|i| {
            let atoms: Vec<String> = (0..200).map(|j| format!("p{i:05}-{j:09}")).collect();
            e(&atoms.join(" or "))
        })
        .collect();
    let lock = Lock {
        arch: Arch::X86_64,
        request,
        snapshot: None,
        policy: Policy::default(),
        packages: Vec::new(),
        choices: Vec::new(),
        soft: Vec::new(),
    };
    assert!(matches!(
        lock.to_canonical_bytes().unwrap_err().kind,
        ErrorKind::TooLarge { max: MAX_SIZE, .. }
    ));
}

/// The sample with `from` replaced by `to`, read.
fn read_with(from: &str, to: &str) -> Error {
    let text = sample_text();
    assert!(text.contains(from), "{from}");
    let changed = text.replacen(from, to, 1);
    let value = json::parse(&changed).unwrap();
    decode(&value, "").unwrap_err()
}

fn read_value(text: &str) -> Error {
    decode(&json::parse(text).unwrap(), "").unwrap_err()
}

#[test]
fn every_rule_is_checked_and_names_its_field() {
    let cases: &[(&str, &str, &str)] = &[
        (
            r#""lock":1"#,
            r#""lock":2"#,
            "lock: this reader reads lock format 1 only",
        ),
        (
            r#""lock":1"#,
            r#""lock":"1""#,
            "lock: this reader reads lock format 1 only",
        ),
        (r#""lock":1"#, r#""lockx":1"#, "the field lock is missing"),
        (
            r#""arch":"x86_64","choices""#,
            r#""archx":"x86_64","choices""#,
            "the field arch is missing",
        ),
        (
            r#""arch":"x86_64","choices""#,
            r#""arch":"i386","choices""#,
            "arch: unknown architecture \"i386\"",
        ),
        (
            r#""arch":"x86_64","choices""#,
            r#""arch":1,"choices""#,
            "arch: expected a string, found an integer",
        ),
        (
            r#""request":["cap:ssh-server","nginx[doc] >= 1.0"]"#,
            r#""request":[]"#,
            "request: empty; leave the field out instead",
        ),
        (
            r#""request":["cap:ssh-server","nginx[doc] >= 1.0"]"#,
            r#""request":"nginx""#,
            "request: expected an array, found a string",
        ),
        (
            r#""request":["cap:ssh-server","nginx[doc] >= 1.0"]"#,
            r#""request":["nginx[doc]>=1.0"]"#,
            "request[0]: write the expression as \"nginx[doc] >= 1.0\"",
        ),
        (
            r#""request":["cap:ssh-server","nginx[doc] >= 1.0"]"#,
            r#""request":["nginx >="]"#,
            "request[0]: at byte 8: expected a version",
        ),
        (
            r#""request":["cap:ssh-server","nginx[doc] >= 1.0"]"#,
            r#""request":["nginx","cap:ssh-server"]"#,
            "request[1]: the request must be sorted, without duplicates",
        ),
        (
            r#""request":["cap:ssh-server","nginx[doc] >= 1.0"]"#,
            r#""request":["nginx","nginx"]"#,
            "request[1]: the request must be sorted, without duplicates",
        ),
        (
            r#""request":["cap:ssh-server","nginx[doc] >= 1.0"]"#,
            r#""request":[1]"#,
            "request[0]: expected a string, found an integer",
        ),
        (
            r#""policy":{"prefer":{"cap:mta":"postfix"}}"#,
            r#""policy":{}"#,
            "policy: the field prefer is missing",
        ),
        (
            r#""policy":{"prefer":{"cap:mta":"postfix"}}"#,
            r#""policy":[]"#,
            "policy: expected an object, found an array",
        ),
        (
            r#""policy":{"prefer":{"cap:mta":"postfix"}}"#,
            r#""policy":{"prefer":{}}"#,
            "policy.prefer: empty; leave the field out instead",
        ),
        (
            r#""policy":{"prefer":{"cap:mta":"postfix"}}"#,
            r#""policy":{"prefer":[]}"#,
            "policy.prefer: expected an object, found an array",
        ),
        (
            r#""policy":{"prefer":{"cap:mta":"postfix"}}"#,
            r#""policy":{"prefer":{"Cap":"postfix"}}"#,
            "policy.prefer.Cap: ",
        ),
        (
            r#""policy":{"prefer":{"cap:mta":"postfix"}}"#,
            r#""policy":{"prefer":{"cap:mta":"Postfix"}}"#,
            "policy.prefer.cap:mta: ",
        ),
        (
            r#""policy":{"prefer":{"cap:mta":"postfix"}}"#,
            r#""policy":{"prefer":{"cap:mta":"postfix"},"x":1}"#,
            "policy.x: x isn't a field of this format",
        ),
        (
            r#""packages":["#,
            r#""packages":[],"old":["#,
            "packages: empty; leave the field out instead",
        ),
        (
            r#""packages":["#,
            r#""packages":[1,"#,
            "packages[0]: expected an object, found an integer",
        ),
        (
            r#""name":"nginx","version":"1.0-1""#,
            r#""name":"zzz","version":"1.0-1""#,
            "packages[1].name: packages must be sorted by name, one per name",
        ),
        (
            r#""name":"openssh-server""#,
            r#""name":"nginx""#,
            "packages[1].name: packages must be sorted by name, one per name",
        ),
        (
            r#""name":"nginx","version":"1.0-1""#,
            r#""nam":"nginx","version":"1.0-1""#,
            "packages[0]: the field name is missing",
        ),
        (
            r#""name":"nginx","version":"1.0-1""#,
            r#""name":"nginx","version":"0:1.0-1""#,
            "packages[0].version: write it as \"1.0-1\"",
        ),
        (
            r#""name":"nginx","version":"1.0-1""#,
            r#""name":"nginx","version":"""#,
            "packages[0].version: ",
        ),
        (
            r#""name":"nginx","version":"1.0-1""#,
            r#""name":"nginx""#,
            "packages[0]: the field version is missing",
        ),
        (
            r#""facets":["doc","runtime"]"#,
            r#""facets":["runtime","doc"]"#,
            "packages[0].facets[1]: facets must be sorted, without duplicates",
        ),
        (
            r#""facets":["doc","runtime"]"#,
            r#""facets":["doc","doc"]"#,
            "packages[0].facets[1]: facets must be sorted, without duplicates",
        ),
        (
            r#""facets":["doc","runtime"]"#,
            r#""facets":[]"#,
            "packages[0].facets: empty; leave the field out instead",
        ),
        (
            r#""facets":["doc","runtime"]"#,
            r#""facets":["Doc"]"#,
            "packages[0].facets[0]: ",
        ),
        (
            r#""arch":"x86_64","facets""#,
            r#""arch":"aarch64","facets""#,
            "packages[0].arch: a package for aarch64 in a lock for x86_64",
        ),
        (
            r#""arch":"x86_64","facets""#,
            r#""facets""#,
            "packages[0]: the field arch is missing",
        ),
        (
            r#""facets":["doc","runtime"],"manifest""#,
            r#""facets":["doc","runtime"],"manifesto":"x","manifest""#,
            "packages[0].manifesto: manifesto isn't a field of this format",
        ),
        (
            r#""by":"nginx","chose":"bb and cc""#,
            r#""by":"zz","chose":"bb and cc""#,
            "choices[1].by: zz isn't one of the lock's packages",
        ),
        (
            r#""by":"nginx","chose":"bb and cc""#,
            r#""by":"Zz","chose":"bb and cc""#,
            "choices[1].by: ",
        ),
        (
            r#""requires":"aa or (bb and cc)""#,
            r#""requires":"aa and (bb or cc)""#,
            "choices[1].requires: a choice is for an 'or' group or one atom",
        ),
        (
            r#""requires":"aa or (bb and cc)""#,
            r#""requiresx":"aa or (bb and cc)""#,
            "choices[1]: the field requires is missing",
        ),
        (
            r#""chose":"bb and cc""#,
            r#""chose":"bb >= 1""#,
            "choices[1].chose: a single requirement isn't a branch; name the package that met it",
        ),
        (
            r#""chose":"bb and cc""#,
            r#""chose":"bb  and cc""#,
            "choices[1].chose: write the expression as \"bb and cc\"",
        ),
        (
            r#""chose":"bb and cc""#,
            r#""chose":"zz""#,
            "choices[1].chose: zz isn't one of the lock's packages",
        ),
        (
            r#""chose":"bb and cc""#,
            r#""chose":"(""#,
            "choices[1].chose: ",
        ),
        (
            r#""chose":"bb and cc""#,
            r#""chosen":"bb and cc""#,
            "choices[1]: the field chose is missing",
        ),
        (
            r#""reason":"fallback""#,
            r#""reason":"luck""#,
            "choices[1].reason: \"luck\" isn't one of only, prefer, installed, level, priority, present, order, lexical, fallback",
        ),
        (
            r#""reason":"fallback""#,
            r#""why":"fallback""#,
            "choices[1]: the field reason is missing",
        ),
        (
            r#""reason":"fallback""#,
            r#""reason":"fallback","x":true"#,
            "choices[1].x: x isn't a field of this format",
        ),
        (
            r#"{"chose":"openssh-server","reason":"lexical","requires":"cap:ssh-server"},"#,
            "",
            "choices[2]: choices must be sorted by package and requirement, one per requirement",
        ),
        (
            r#""requires":"cap:mta or exim4""#,
            r#""requires":"aa or (bb and cc)""#,
            "choices[2]: choices must be sorted by package and requirement, one per requirement",
        ),
        (
            r#""choices":["#,
            r#""choices":[],"was":["#,
            "choices: empty; leave the field out instead",
        ),
        (
            r#""lock":1,"#,
            r#""lock":1,"extra":null,"#,
            "extra: extra isn't a field of this format",
        ),
        (
            r#""requires":"cap:mta","result":"installed""#,
            r#""requires":"cap:mta","result":"missing""#,
            "soft[3].by: postfix is installed, so it wasn't skipped",
        ),
        (
            r#""requires":"cap:mta","result":"installed""#,
            r#""requires":"cap:mta","result":"conflicts""#,
            "soft[3].by: postfix is installed, so it wasn't skipped",
        ),
        (
            r#""by":"lang-fr","kind":"supplements","requires":"nginx","result":"conflicts""#,
            r#""by":"lang-fr","kind":"supplements","requires":"nginx","result":"installed""#,
            "soft[0].by: lang-fr isn't one of the lock's packages",
        ),
        (
            r#""by":"lang-fr","kind":"supplements""#,
            r#""by":"lang-fr","kind":"recommends""#,
            "soft[0].by: lang-fr isn't one of the lock's packages",
        ),
        (
            r#""kind":"supplements","requires":"nginx""#,
            r#""kind":"suggests","requires":"nginx""#,
            "soft[0].kind: \"suggests\" isn't one of recommends, supplements",
        ),
        (
            r#""requires":"geoip-database","result":"missing""#,
            r#""requires":"geoip-database","result":"maybe""#,
            "soft[2].result: \"maybe\" isn't one of installed, missing, conflicts",
        ),
        (
            r#""requires":"geoip-database","result":"missing""#,
            r#""requires":"geoip-database ","result":"missing""#,
            "soft[2].requires: write the expression as \"geoip-database\"",
        ),
        (r#""by":"lang-fr","#, r#""by":"Lang","#, "soft[0].by: "),
        (
            r#""requires":"exim4 or sendmail""#,
            r#""requires":"geoip-database""#,
            "soft[2]: soft entries must be sorted by package, kind and expression, one each",
        ),
        (
            r#""kind":"recommends","requires":"exim4 or sendmail","result":"conflicts""#,
            r#""kind":"supplements","requires":"exim4 or sendmail","result":"installed""#,
            "soft[2]: soft entries must be sorted by package, kind and expression, one each",
        ),
        (
            r#""by":"lang-fr","kind":"supplements","requires":"nginx","result":"conflicts""#,
            r#""by":"postfix","kind":"recommends","requires":"nginx","result":"installed""#,
            "soft[1]: soft entries must be sorted by package, kind and expression, one each",
        ),
        (
            r#""result":"installed"}]"#,
            r#""result":"installed","x":1}]"#,
            "soft[3].x: x isn't a field of this format",
        ),
        (
            r#""soft":["#,
            r#""soft":[],"was":["#,
            "soft: empty; leave the field out instead",
        ),
    ];
    for (from, to, message) in cases {
        let error = if to.is_empty() {
            // Move the request's choice after the others.
            let mut moved = sample_text().replacen(from, "", 1);
            let end = moved.find("],\"lock\"").unwrap();
            moved.insert_str(end, &format!(",{}", from.trim_end_matches(',')));
            read_value(&moved)
        } else {
            read_with(from, to)
        };
        assert!(
            error.to_string().starts_with(message),
            "{from} -> {to}: {error}"
        );
    }
    assert_eq!(
        read_value("[]").to_string(),
        "expected an object, found an array"
    );
    assert_eq!(
        read_value(&sample_text().replacen("manifest\":\"blake3:", "manifest\":\"sha256:", 1))
            .to_string(),
        "packages[0].manifest: a package's identity is a BLAKE3 digest"
    );
    let sha = Digest::new(Algorithm::Sha256, [0; 32]);
    let mut lock = sorted(sample());
    lock.packages[0].manifest = sha;
    assert!(lock.to_canonical_bytes().is_err());
}

#[test]
fn choices_and_reasons_show_as_written() {
    assert_eq!(Chosen::Package(name("postfix")).to_string(), "postfix");
    assert_eq!(Chosen::Branch(e("bb and cc")).to_string(), "bb and cc");
    let texts: Vec<&str> = Reason::ALL.iter().map(|r| r.as_str()).collect();
    assert_eq!(
        texts,
        [
            "only",
            "prefer",
            "installed",
            "level",
            "priority",
            "present",
            "order",
            "lexical",
            "fallback"
        ]
    );
    for r in Reason::ALL {
        assert_eq!(r.to_string().parse::<Reason>().unwrap(), *r);
    }
}

#[test]
fn errors_show_their_field() {
    let e = Error::at("packages[0].name", ErrorKind::Missing("x"));
    assert_eq!(e.to_string(), "packages[0].name: the field x is missing");
    assert_eq!(Error::whole(ErrorKind::NotUtf8).to_string(), "not UTF-8");
    assert_eq!(
        ErrorKind::Json("bad".to_owned()).to_string(),
        "not acceptable JSON: bad"
    );
    assert_eq!(
        ErrorKind::NotCanonical { at: 3 }.to_string(),
        "not the canonical encoding (first difference at byte 3)"
    );
    assert_eq!(
        ErrorKind::Invalid("bad".to_owned()).to_string(),
        ErrorKind::Rule("bad".to_owned()).to_string()
    );
}

#[test]
fn a_snapshot_is_named_by_its_time_and_the_digest_of_its_index_file() {
    let bytes = sorted(sample()).to_canonical_bytes().unwrap();
    let text = String::from_utf8(bytes).unwrap();
    let index = format!("sha256:{}", "07".repeat(32));
    let snapshot = format!(r#""snapshot":{{"index":"{index}","name":"20261206T164012Z"}}"#);
    assert!(text.contains(&snapshot), "{text}");
    let refused = |with: &str| {
        let changed = text.replace(&snapshot, with);
        assert_ne!(changed, text);
        Lock::from_bytes(changed.as_bytes())
            .unwrap_err()
            .to_string()
    };
    for name in [
        "",
        "20261206T164012",
        "20261206T164012ZZ",
        "20261206t164012Z",
        "20261206T164012z",
        "2026120aT164012Z",
        "20261206T16401aZ",
        "2026-12-06T1640Z",
    ] {
        let e = refused(&format!(
            r#""snapshot":{{"index":"{index}","name":"{name}"}}"#
        ));
        assert!(e.contains("a snapshot's name is a UTC time"), "{name}: {e}");
    }
    let blake3 = index.replace("sha256", "blake3");
    let e = refused(&format!(
        r#""snapshot":{{"index":"{blake3}","name":"20261206T164012Z"}}"#
    ));
    assert!(e.contains("named by its SHA-256 digest"), "{e}");
    // Both are required, and nothing else is known.
    refused(r#""snapshot":{"name":"20261206T164012Z"}"#);
    refused(&format!(r#""snapshot":{{"index":"{index}"}}"#));
    refused(&format!(
        r#""snapshot":{{"index":"{index}","name":"20261206T164012Z","packages":1}}"#
    ));
    // Left out, there is none.
    let without = text.replace(&format!(",{snapshot}"), "");
    assert_ne!(without, text);
    assert_eq!(
        Lock::from_bytes(without.as_bytes()).unwrap().0.snapshot,
        None
    );
}
