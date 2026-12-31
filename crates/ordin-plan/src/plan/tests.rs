// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 The Ordin Authors

use super::*;
use crate::lock::{Policy, Snapshot};

fn name(text: &str) -> PackageName {
    text.parse().unwrap()
}

fn facets(list: &[&str]) -> BTreeSet<Facet> {
    list.iter().map(|f| f.parse().unwrap()).collect()
}

fn package(n: &str, version: &str, arch: Arch, with: &[&str]) -> Package {
    Package {
        name: name(n),
        version: version.parse().unwrap(),
        arch,
        manifest: Digest::blake3(format!("{n} {version}").as_bytes()),
        facets: facets(with),
    }
}

fn snapshot(n: &str, byte: u8) -> Snapshot {
    Snapshot {
        name: n.to_owned(),
        index: Digest::new(Algorithm::Sha256, [byte; 32]),
    }
}

fn lock(packages: Vec<Package>, from: Option<Snapshot>) -> Lock {
    Lock {
        arch: Arch::X86_64,
        request: vec!["nginx".parse().unwrap()],
        snapshot: from,
        policy: Policy::default(),
        packages,
        choices: Vec::new(),
        soft: Vec::new(),
    }
}

/// What is installed now: nginx 1.0, and exim4.
fn old() -> Lock {
    lock(
        vec![
            package("exim4", "4.98-1", Arch::X86_64, &[]),
            package("nginx", "1.0-1", Arch::X86_64, &["runtime"]),
            package("zlib", "1.3-1", Arch::X86_64, &[]),
        ],
        Some(snapshot("20261201T000000Z", 1)),
    )
}

/// What the plan installs: nginx 1.2 with its docs, openssl, no exim4.
fn new() -> Lock {
    lock(
        vec![
            package("nginx", "1.2-1", Arch::X86_64, &["doc", "runtime"]),
            package("openssl", "3.5.0-1", Arch::Noarch, &[]),
            package("zlib", "1.3-1", Arch::X86_64, &[]),
        ],
        Some(snapshot("20261206T164012Z", 7)),
    )
}

fn bound(url: &str, s: Snapshot) -> Bound {
    Bound {
        url: url.to_owned(),
        versions: RoleVersions {
            root: 2,
            targets: 5,
            snapshot: 40,
            timestamp: 41,
        },
        snapshot: s,
    }
}

/// The signatures of `new()`'s packages: two for nginx, one each for
/// the others, named by what the test digests.
const SIGNED: &[(&str, &[&str])] = &[
    ("nginx 1.2-1", &["nginx signature", "nginx bundle"]),
    ("openssl 3.5.0-1", &["openssl signature"]),
    ("zlib 1.3-1", &["zlib signature"]),
];

fn signatures() -> BTreeMap<Digest, BTreeSet<Digest>> {
    SIGNED
        .iter()
        .map(|(manifest, digests)| {
            (
                Digest::blake3(manifest.as_bytes()),
                digests
                    .iter()
                    .map(|d| Digest::blake3(d.as_bytes()))
                    .collect(),
            )
        })
        .collect()
}

/// A plan using every field.
fn sample() -> Plan {
    Plan {
        request: Request::Install(vec!["nginx[doc] >= 1.2".parse().unwrap()]),
        scope: Scope::System,
        from: Start {
            generation: 3,
            digest: Digest::blake3(b"record"),
            lock: Digest::blake3(b"lock"),
        },
        changes: diff(&old(), &new()),
        lock: new(),
        repository: bound(
            "https://repo.example.org/yoxela/",
            snapshot("20261206T164012Z", 7),
        ),
        updates: Some(bound(
            "oci://registry.example.org/yoxela-updates",
            snapshot("20261207T080000Z", 9),
        )),
        signatures: signatures(),
        expires: 1_797_000_000,
    }
}

fn text() -> String {
    String::from_utf8(sample().to_canonical_bytes().unwrap()).unwrap()
}

fn side(p: &Package) -> Option<Side> {
    Some(Side::of(p))
}

#[test]
fn a_diff_lists_what_is_added_removed_or_changed_by_name() {
    let (old, new) = (old(), new());
    let changes = diff(&old, &new);
    assert_eq!(
        changes,
        vec![
            Change {
                name: name("exim4"),
                from: side(&old.packages[0]),
                to: None,
            },
            Change {
                name: name("nginx"),
                from: side(&old.packages[1]),
                to: side(&new.packages[0]),
            },
            Change {
                name: name("openssl"),
                from: None,
                to: side(&new.packages[1]),
            },
        ]
    );
    // zlib, the same on both sides, isn't listed; nor is anything when
    // nothing changes.
    assert!(diff(&new, &new).is_empty());
    assert!(diff(&lock(Vec::new(), None), &lock(Vec::new(), None)).is_empty());
}

#[test]
fn a_diff_sees_every_part_of_a_package() {
    let base = package("nginx", "1.0-1", Arch::X86_64, &["runtime"]);
    let mut version = base.clone();
    version.version = "1.0-2".parse().unwrap();
    let mut arch = base.clone();
    arch.arch = Arch::Noarch;
    let mut manifest = base.clone();
    manifest.manifest = Digest::blake3(b"rebuilt");
    let mut with = base.clone();
    with.facets = facets(&["doc", "runtime"]);
    let before = lock(vec![base.clone()], None);
    for changed in [version, arch, manifest, with] {
        let after = lock(vec![changed.clone()], None);
        assert_eq!(
            diff(&before, &after),
            vec![Change {
                name: name("nginx"),
                from: side(&base),
                to: side(&changed),
            }],
            "{changed:?}"
        );
    }
}

#[test]
fn a_plan_encodes_canonically_and_reads_back() {
    let plan = sample();
    let bytes = plan.to_canonical_bytes().unwrap();
    assert_eq!(String::from_utf8(bytes.clone()).unwrap(), sample_text());
    let (read, digest) = Plan::from_bytes(&bytes).unwrap();
    assert_eq!(read, plan);
    assert_eq!(digest, Digest::blake3(&bytes));
    assert_eq!(plan.digest().unwrap(), digest);
}

const SAMPLE: &str = concat!(
    r#"{"changes":["#,
    r#"{"from":{"arch":"x86_64","manifest":"EXIM4_OLD","version":"4.98-1"},"name":"exim4"},"#,
    r#"{"from":{"arch":"x86_64","facets":["runtime"],"manifest":"NGINX_OLD","version":"1.0-1"},"name":"nginx","to":{"arch":"x86_64","facets":["doc","runtime"],"manifest":"NGINX_NEW","version":"1.2-1"}},"#,
    r#"{"name":"openssl","to":{"arch":"noarch","manifest":"OPENSSL_NEW","version":"3.5.0-1"}}],"#,
    r#""expires":1797000000,"#,
    r#""from":{"digest":"RECORD","generation":3,"lock":"LOCK"},"#,
    r#""lock":LOCK_BODY,"#,
    r#""plan":1,"#,
    r#""repository":{"snapshot":{"index":"sha256:0707070707070707070707070707070707070707070707070707070707070707","name":"20261206T164012Z"},"url":"https://repo.example.org/yoxela/","versions":{"root":2,"snapshot":40,"targets":5,"timestamp":41}},"#,
    r#""request":{"action":"install","requires":["nginx[doc] >= 1.2"]},"#,
    r#""scope":"system","#,
    r#""signatures":SIGNATURES,"#,
    r#""updates":{"snapshot":{"index":"sha256:0909090909090909090909090909090909090909090909090909090909090909","name":"20261207T080000Z"},"url":"oci://registry.example.org/yoxela-updates","versions":{"root":2,"snapshot":40,"targets":5,"timestamp":41}}}"#
);

/// `SAMPLE`, with its digests and lock written out.
fn sample_text() -> String {
    let b3 = |text: &str| Digest::blake3(text.as_bytes()).to_string();
    SAMPLE
        .replace("EXIM4_OLD", &b3("exim4 4.98-1"))
        .replace("NGINX_OLD", &b3("nginx 1.0-1"))
        .replace("NGINX_NEW", &b3("nginx 1.2-1"))
        .replace("OPENSSL_NEW", &b3("openssl 3.5.0-1"))
        .replace("RECORD", &b3("record"))
        .replace("\"LOCK\"", &format!("\"{}\"", b3("lock")))
        .replace(
            "LOCK_BODY",
            &String::from_utf8(new().to_canonical_bytes().unwrap()).unwrap(),
        )
        .replace("SIGNATURES", &signatures_text(SIGNED))
}

/// The `signatures` field's text for `signed`, sorted as text, so that
/// the order the format uses is checked to be the digests' text order.
fn signatures_text(signed: &[(&str, &[&str])]) -> String {
    let b3 = |text: &str| Digest::blake3(text.as_bytes()).to_string();
    let mut entries: Vec<(String, Vec<String>)> = signed
        .iter()
        .map(|(manifest, digests)| {
            let mut digests: Vec<String> = digests.iter().map(|d| b3(d)).collect();
            digests.sort();
            (b3(manifest), digests)
        })
        .collect();
    entries.sort();
    let entries: Vec<String> = entries
        .iter()
        .map(|(manifest, digests)| entry(manifest, digests))
        .collect();
    format!("[{}]", entries.join(","))
}

/// One entry of `signatures`.
fn entry(manifest: &str, digests: &[String]) -> String {
    let digests: Vec<String> = digests.iter().map(|d| format!("\"{d}\"")).collect();
    format!(
        r#"{{"digests":[{}],"manifest":"{manifest}"}}"#,
        digests.join(",")
    )
}

/// The error `from_bytes` gives once `from` in the sample's text is
/// replaced by `to`, after checking `from` is there.
fn read_with(from: &str, to: &str) -> String {
    let good = text();
    assert!(good.contains(from), "{from}");
    let changed = good.replacen(from, to, 1);
    let value = json::parse(&changed).unwrap_or_else(|e| panic!("{from} -> {to}: {e:?}"));
    decode(&value).map_or_else(|e| e.to_string(), |_| "read without an error".to_owned())
}

#[test]
fn every_rule_of_a_plan_is_checked() {
    let cases: &[(&str, &str, &str)] = &[
        (
            r#""plan":1"#,
            r#""plan":2"#,
            "plan: this reader reads plan format 1 only",
        ),
        (r#""plan":1,"#, "", "the field plan is missing"),
        (
            r#""scope":"system""#,
            r#""scope":"user""#,
            r#"scope: the only scope is "system""#,
        ),
        (
            r#""scope":"system""#,
            r#""scope":1"#,
            "scope: expected a string, found an integer",
        ),
        (r#""scope":"system","#, "", "the field scope is missing"),
        (
            r#""plan":1,"#,
            r#""plan":1,"x":1,"#,
            "x: x isn't a field of this format",
        ),
        // The request.
        (
            r#""action":"install""#,
            r#""action":"purge""#,
            r#"request.action: the action is "install", "remove" or "update""#,
        ),
        (
            r#""action":"install","#,
            "",
            "request: the field action is missing",
        ),
        (
            r#""requires":["nginx[doc] >= 1.2"]"#,
            r#""requires":[]"#,
            "request.requires: empty; leave the field out instead",
        ),
        (
            r#","requires":["nginx[doc] >= 1.2"]"#,
            "",
            "request: the field requires is missing",
        ),
        (
            r#""requires":["nginx[doc] >= 1.2"]"#,
            r#""requires":["nginx[doc]>=1.2"]"#,
            r#"request.requires[0]: write the expression as "nginx[doc] >= 1.2""#,
        ),
        (
            r#""requires":["nginx[doc] >= 1.2"]"#,
            r#""requires":["zz","aa"]"#,
            "request.requires[1]: requirements must be sorted, without duplicates",
        ),
        (
            r#""requires":["nginx[doc] >= 1.2"]"#,
            r#""requires":["aa","aa"]"#,
            "request.requires[1]: requirements must be sorted, without duplicates",
        ),
        (
            r#""requires":["nginx[doc] >= 1.2"]"#,
            r#""requires":["aa"],"names":["aa"]"#,
            "request.names: names isn't a field of this format",
        ),
        (
            r#""action":"install","requires":["nginx[doc] >= 1.2"]"#,
            r#""action":"remove""#,
            "request: the field names is missing",
        ),
        (
            r#""action":"install","requires":["nginx[doc] >= 1.2"]"#,
            r#""action":"remove","names":["bb","aa"]"#,
            "request.names[1]: names must be sorted, without duplicates",
        ),
        (
            r#""action":"install","requires":["nginx[doc] >= 1.2"]"#,
            r#""action":"remove","names":["aa","aa"]"#,
            "request.names[1]: names must be sorted, without duplicates",
        ),
        (
            r#""action":"install","requires":["nginx[doc] >= 1.2"]"#,
            r#""action":"update","names":[]"#,
            "request.names: empty; leave the field out instead",
        ),
        (
            r#""action":"install","requires":["nginx[doc] >= 1.2"]"#,
            r#""action":"update","names":["Nginx"]"#,
            "request.names[0]: ",
        ),
        // Where it starts.
        (
            r#""generation":3"#,
            r#""generation":0"#,
            "from.generation: a generation number is at least 1",
        ),
        (
            r#""generation":3"#,
            r#""generation":"3""#,
            "from.generation: expected an integer, found a string",
        ),
        (
            r#""from":{"digest":"blake3"#,
            r#""from":{"digest":"sha256"#,
            "from.digest: expected a blake3 digest",
        ),
        (
            r#""generation":3,"lock":"blake3"#,
            r#""generation":3,"lock":"sha256"#,
            "from.lock: expected a blake3 digest",
        ),
        (
            r#""generation":3,"#,
            "",
            "from: the field generation is missing",
        ),
        (
            r#""from":{"digest""#,
            r#""from":{"x":1,"digest""#,
            "from.x: x isn't a field of this format",
        ),
        // The lock, whose errors are named under it.
        (
            r#""lock":1,"packages""#,
            r#""lock":2,"packages""#,
            "lock.lock: this reader reads lock format 1 only",
        ),
        (
            r#""lock":{"arch":"x86_64""#,
            r#""lock":{"arch":"noarch""#,
            "lock.arch: a lock is for x86_64 or aarch64, not noarch",
        ),
        (
            r#""name":"20261206T164012Z"}},"#,
            r#""name":"20261206T164013Z"}},"#,
            "lock.snapshot: a plan's lock comes from its repository's snapshot",
        ),
        // The changes.
        (
            r#""changes":["#,
            r#""changes":[],"old":["#,
            "changes: empty; leave the field out instead",
        ),
        (
            r#""name":"exim4"}"#,
            r#""name":"zzz"}"#,
            "changes[1].name: changes must be sorted by name, one per name",
        ),
        (
            r#"{"name":"openssl","#,
            r#"{"name":"nginx","#,
            "changes[2].name: changes must be sorted by name, one per name",
        ),
        (
            r#""name":"exim4"}"#,
            r#""name":"exim4","to":{"arch":"x86_64","version":"1"}}"#,
            "changes[0].to: the field manifest is missing",
        ),
        (
            r#""name":"exim4"}"#,
            r#""name":"exim4","x":1}"#,
            "changes[0].x: x isn't a field of this format",
        ),
        (
            r#""version":"4.98-1"},"name":"exim4""#,
            r#""version":"4.98-1"}"#,
            "changes[0]: the field name is missing",
        ),
        (
            r#""version":"4.98-1"},"name":"exim4""#,
            r#""version":"4.98-1","x":1},"name":"exim4""#,
            "changes[0].from.x: x isn't a field of this format",
        ),
        (
            r#""version":"4.98-1"}"#,
            r#""version":"0:4.98-1"}"#,
            r#"changes[0].from.version: write it as "4.98-1""#,
        ),
        (
            r#""from":{"arch":"x86_64","manifest""#,
            r#""from":{"arch":"amd64","manifest""#,
            "changes[0].from.arch: ",
        ),
        (
            r#""facets":["runtime"],"manifest":"blake3"#,
            r#""facets":["runtime"],"manifest":"sha256"#,
            "changes[1].from.manifest: expected a blake3 digest",
        ),
        (
            r#""facets":["runtime"],"#,
            r#""facets":[],"#,
            "changes[1].from.facets: empty; leave the field out instead",
        ),
        (
            r#""facets":["doc","runtime"],"manifest""#,
            r#""facets":["runtime","doc"],"manifest""#,
            "changes[1].to.facets[1]: facets must be sorted, without duplicates",
        ),
        (
            r#""facets":["doc","runtime"],"manifest""#,
            r#""facets":["doc","doc"],"manifest""#,
            "changes[1].to.facets[1]: facets must be sorted, without duplicates",
        ),
        (
            r#"{"name":"openssl","to":{"#,
            r#"{"name":"openssl","from":{"#,
            r#"changes[2]: a change's "to" is the package as the plan's lock holds it"#,
        ),
        // What it is bound to.
        (
            r#""url":"https://repo.example.org/yoxela/""#,
            r#""url":"http://repo.example.org/yoxela/""#,
            "repository.url: a repository's URL starts with https:// or oci://",
        ),
        (
            r#""url":"https://repo.example.org/yoxela/""#,
            r#""url":"https://""#,
            "repository.url: a repository's URL names a host",
        ),
        (
            r#""url":"https://repo.example.org/yoxela/""#,
            r#""url":"https:///x""#,
            "repository.url: a repository's URL names a host",
        ),
        (
            r#""url":"https://repo.example.org/yoxela/""#,
            r#""url":"https://repo.example.org/a b""#,
            "repository.url: a repository's URL is printable ASCII, without spaces",
        ),
        (
            r#""url":"https://repo.example.org/yoxela/""#,
            "\"url\":\"https://repo.example.org/\\u0007\"",
            "repository.url: a repository's URL is printable ASCII, without spaces",
        ),
        (
            r#""url":"oci://registry.example.org/yoxela-updates""#,
            r#""url":"oci:/registry""#,
            "updates.url: a repository's URL starts with https:// or oci://",
        ),
        (
            r#""root":2,"snapshot":40"#,
            r#""root":0,"snapshot":40"#,
            "repository.versions.root: a version is at least 1",
        ),
        (
            r#""snapshot":40,"targets":5,"timestamp":41}},"#,
            r#""snapshot":40,"targets":5,"timestamp":-1}},"#,
            "repository.versions.timestamp: a version is at least 1",
        ),
        (
            r#""snapshot":40,"targets":5,"timestamp":41}},"#,
            r#""snapshot":40,"timestamp":41}},"#,
            "repository.versions: the field targets is missing",
        ),
        (
            r#""snapshot":40,"targets":5,"timestamp":41}},"#,
            r#""snapshot":40,"targets":5,"timestamp":41,"x":1}},"#,
            "repository.versions.x: x isn't a field of this format",
        ),
        (
            r#""repository":{"snapshot":{"index":"sha256"#,
            r#""repository":{"snapshot":{"index":"blake3"#,
            "repository.snapshot.index: an index file is named by its SHA-256 digest",
        ),
        (
            r#""repository":{"snapshot":{"#,
            r#""repository":{"x":1,"snapshot":{"#,
            "repository.x: x isn't a field of this format",
        ),
        (
            r#""name":"20261207T080000Z""#,
            r#""name":"2026-12-07""#,
            "updates.snapshot.name: a snapshot's name is a UTC time such as 20261206T164012Z",
        ),
        (
            r#""updates":{"#,
            r#""updates":1,"old":{"#,
            "updates: expected an object, found an integer",
        ),
        // Each part is where it should be, and what it should be.
        (
            r#""request":{"#,
            r#""request":1,"old":{"#,
            "request: expected an object, found an integer",
        ),
        (
            r#""request":{"#,
            r#""requests":{"#,
            "the field request is missing",
        ),
        (
            r#""action":"install""#,
            r#""action":1"#,
            "request.action: expected a string, found an integer",
        ),
        (
            r#""from":{"digest""#,
            r#""from":[],"old":{"digest""#,
            "from: expected an object, found an array",
        ),
        (
            r#""from":{"digest""#,
            r#""froms":{"digest""#,
            "the field from is missing",
        ),
        (
            r#""from":{"digest""#,
            r#""from":{"digests""#,
            "from: the field digest is missing",
        ),
        (
            r#""lock":{"arch""#,
            r#""locks":{"arch""#,
            "the field lock is missing",
        ),
        (
            r#""changes":[{"#,
            r#""changes":[1,{"#,
            "changes[0]: expected an object, found an integer",
        ),
        (
            r#""changes":[{"from":{"#,
            r#""changes":[{"from":1,"old":{"#,
            "changes[0].from: expected an object, found an integer",
        ),
        (
            r#""repository":{"#,
            r#""repositorys":{"#,
            "the field repository is missing",
        ),
        (
            r#""repository":{"snapshot""#,
            r#""repository":{"snapshots""#,
            "repository: the field snapshot is missing",
        ),
        (
            r#""url":"https://repo"#,
            r#""urls":"https://repo"#,
            "repository: the field url is missing",
        ),
        (
            r#""url":"https://repo.example.org/yoxela/""#,
            r#""url":1"#,
            "repository.url: expected a string, found an integer",
        ),
        (
            r#""versions":{"root""#,
            r#""versionz":{"root""#,
            "repository: the field versions is missing",
        ),
        (
            r#""versions":{"root""#,
            r#""versions":1,"old":{"root""#,
            "repository.versions: expected an object, found an integer",
        ),
        // When it expires.
        (
            r#""expires":1797000000"#,
            r#""expires":0"#,
            "expires: a time is at least 1",
        ),
        (
            r#""expires":1797000000"#,
            r#""expires":"tomorrow""#,
            "expires: expected an integer, found a string",
        ),
        (
            r#""expires":1797000000,"#,
            "",
            "the field expires is missing",
        ),
    ];
    let wrong: Vec<String> = cases
        .iter()
        .filter_map(|(from, to, message)| {
            let error = read_with(from, to);
            (!error.starts_with(message)).then(|| format!("{from} -> {to}: {error}"))
        })
        .collect();
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    // A change whose sides are the same changes nothing; one that keeps a
    // package the lock doesn't hold is refused too.
    let exim4 = format!(
        r#"{{"arch":"x86_64","manifest":"{}","version":"4.98-1"}}"#,
        Digest::blake3(b"exim4 4.98-1")
    );
    let removed = format!(r#""from":{exim4},"name":"exim4"}}"#);
    assert_eq!(
        read_with(
            &removed,
            &format!(r#""from":{exim4},"name":"exim4","to":{exim4}}}"#)
        ),
        "changes[0]: a change changes something"
    );
    assert_eq!(
        read_with(&removed, &format!(r#""name":"exim4","to":{exim4}}}"#)),
        r#"changes[0]: a change's "to" is the package as the plan's lock holds it"#
    );
    assert_eq!(
        read_with(&removed, r#""name":"exim4"}"#),
        "changes[0]: a change changes something"
    );
}

#[test]
fn the_signatures_of_each_package_and_only_those_are_listed() {
    let b3 = |text: &str| Digest::blake3(text.as_bytes()).to_string();
    let field = signatures_text(SIGNED);
    let read = |to: &str| read_with(&format!(r#""signatures":{field},"#), to);
    // The entries in their order, and each's digests in theirs.
    let mut entries: Vec<(String, Vec<String>)> = SIGNED
        .iter()
        .map(|(m, ds)| {
            let mut ds: Vec<String> = ds.iter().map(|d| b3(d)).collect();
            ds.sort();
            (b3(m), ds)
        })
        .collect();
    entries.sort();
    let with = |entries: &[(String, Vec<String>)]| {
        let texts: Vec<String> = entries.iter().map(|(m, ds)| entry(m, ds)).collect();
        format!(r#""signatures":[{}],"#, texts.join(","))
    };
    assert_eq!(read(&with(&entries)), "read without an error");
    assert_eq!(
        read(r#""signatures":[],"#),
        "signatures: empty; leave the field out instead"
    );
    let mut swapped = entries.clone();
    swapped.swap(0, 1);
    assert_eq!(
        read(&with(&swapped)),
        "signatures[1].manifest: signatures must be sorted by manifest, one entry per package"
    );
    let mut twice = entries.clone();
    twice.insert(1, entries[0].clone());
    assert_eq!(
        read(&with(&twice)),
        "signatures[1].manifest: signatures must be sorted by manifest, one entry per package"
    );
    // nginx's two digests, out of order and twice.
    let two = entries.iter().position(|(_, ds)| ds.len() == 2).unwrap();
    let mut reversed = entries.clone();
    reversed[two].1.reverse();
    assert_eq!(
        read(&with(&reversed)),
        format!("signatures[{two}].digests[1]: digests must be sorted, without duplicates")
    );
    let mut doubled = entries.clone();
    doubled[two].1[1] = doubled[two].1[0].clone();
    assert_eq!(
        read(&with(&doubled)),
        format!("signatures[{two}].digests[1]: digests must be sorted, without duplicates")
    );
    // Digests of another kind, a missing field, and one it doesn't know.
    let mut sha = entries.clone();
    sha[0].0 = Digest::new(Algorithm::Sha256, [1; 32]).to_string();
    assert_eq!(
        read(&with(&sha)),
        "signatures[0].manifest: expected a blake3 digest"
    );
    let mut sha = entries.clone();
    sha[0].1[0] = Digest::new(Algorithm::Sha256, [1; 32]).to_string();
    assert_eq!(
        read(&with(&sha)),
        "signatures[0].digests[0]: expected a blake3 digest"
    );
    let first = entry(&entries[0].0, &entries[0].1);
    assert_eq!(
        read_with(
            &first,
            &first.replacen(r#","manifest":"#, r#","x":1,"manifest":"#, 1)
        ),
        "signatures[0].x: x isn't a field of this format"
    );
    assert_eq!(
        read_with(&first, &format!(r#"{{"manifest":"{}"}}"#, entries[0].0)),
        "signatures[0]: the field digests is missing"
    );
    assert_eq!(
        read_with(
            &first,
            &first.replacen(r#""digests":["#, r#""digests":[],"old":["#, 1)
        ),
        "signatures[0].digests: empty; leave the field out instead"
    );
    assert_eq!(
        read_with(&first, r#"{"digests":["x"]}"#),
        "signatures[0]: the field manifest is missing"
    );
}

#[test]
fn every_package_of_the_lock_has_its_signatures_and_no_other() {
    let refused = |plan: Plan, message: &str| {
        assert_eq!(plan.to_canonical_bytes().unwrap_err().to_string(), message);
    };
    // Each package's left out in turn, by its name.
    for (manifest, name) in [
        ("nginx 1.2-1", "nginx"),
        ("openssl 3.5.0-1", "openssl"),
        ("zlib 1.3-1", "zlib"),
    ] {
        let mut plan = sample();
        plan.signatures.remove(&Digest::blake3(manifest.as_bytes()));
        refused(
            plan,
            &format!(
                "signatures: the signatures of {name}, a package of the plan's lock, aren't listed"
            ),
        );
    }
    let mut plan = sample();
    plan.signatures.clear();
    assert!(
        plan.to_canonical_bytes()
            .unwrap_err()
            .to_string()
            .ends_with("a package of the plan's lock, aren't listed")
    );
    let stranger = Digest::blake3(b"stranger 1-1");
    let mut plan = sample();
    plan.signatures
        .insert(stranger, [Digest::blake3(b"its signature")].into());
    refused(
        plan,
        &format!("signatures: the plan's lock holds no package whose manifest is {stranger}"),
    );
    // A package with no signatures, or more than a package may carry.
    let nginx = Digest::blake3(b"nginx 1.2-1");
    let at = sample()
        .signatures
        .keys()
        .position(|m| *m == nginx)
        .unwrap();
    let mut plan = sample();
    plan.signatures.insert(nginx, BTreeSet::new());
    refused(
        plan,
        &format!("signatures[{at}]: the field digests is missing"),
    );
    let many = |n: usize| -> BTreeSet<Digest> {
        (0..n)
            .map(|i| Digest::blake3(format!("{i}").as_bytes()))
            .collect()
    };
    let mut plan = sample();
    plan.signatures.insert(nginx, many(MAX_SIGNATURES));
    let bytes = plan.to_canonical_bytes().unwrap();
    assert_eq!(Plan::from_bytes(&bytes).unwrap().0, plan);
    plan.signatures.insert(nginx, many(MAX_SIGNATURES + 1));
    refused(
        plan,
        &format!(
            "signatures[{at}].digests: a package carries at most {MAX_SIGNATURES} signatures, not {}",
            MAX_SIGNATURES + 1
        ),
    );
    // A lock of no packages lists no signatures, and leaves the field out.
    let mut plan = sample();
    plan.lock.packages.clear();
    plan.changes = diff(&old(), &plan.lock);
    plan.signatures.clear();
    let text = String::from_utf8(plan.to_canonical_bytes().unwrap()).unwrap();
    assert!(!text.contains("signatures"), "{text}");
    assert_eq!(Plan::from_bytes(text.as_bytes()).unwrap().0, plan);
}

#[test]
fn every_request_reads_back() {
    let names: BTreeSet<PackageName> = [name("nginx"), name("exim4")].into();
    for (request, json) in [
        (
            Request::Remove(names.clone()),
            r#"{"action":"remove","names":["exim4","nginx"]}"#,
        ),
        (
            Request::Update(names),
            r#"{"action":"update","names":["exim4","nginx"]}"#,
        ),
        (Request::Update(BTreeSet::new()), r#"{"action":"update"}"#),
    ] {
        let mut plan = sample();
        plan.request = request;
        let bytes = plan.to_canonical_bytes().unwrap();
        let text = String::from_utf8(bytes.clone()).unwrap();
        assert!(text.contains(&format!(r#""request":{json}"#)), "{text}");
        assert_eq!(Plan::from_bytes(&bytes).unwrap().0, plan);
    }
    // No changes and no updates repository are left out.
    let mut plan = sample();
    plan.changes = Vec::new();
    plan.updates = None;
    let text = String::from_utf8(plan.to_canonical_bytes().unwrap()).unwrap();
    assert!(
        !text.contains("changes") && !text.contains("updates"),
        "{text}"
    );
    assert_eq!(Plan::from_bytes(text.as_bytes()).unwrap().0, plan);
}

#[test]
fn a_plan_is_held_to_its_sorted_form() {
    let refused = |plan: Plan| {
        assert_eq!(
            plan.to_canonical_bytes().unwrap_err().to_string(),
            "sets must be sorted and hold no duplicates"
        );
        assert!(plan.digest().is_err());
    };
    let mut plan = sample();
    plan.changes.reverse();
    refused(plan);
    let mut plan = sample();
    plan.request = Request::Install(vec!["zz".parse().unwrap(), "aa".parse().unwrap()]);
    refused(plan);
    let mut plan = sample();
    plan.request = Request::Install(vec!["aa".parse().unwrap(), "aa".parse().unwrap()]);
    refused(plan);
}

#[test]
fn a_plan_that_breaks_a_rule_isnt_written() {
    let refused = |plan: Plan, message: &str| {
        assert_eq!(plan.to_canonical_bytes().unwrap_err().to_string(), message);
    };
    let mut plan = sample();
    plan.from.generation = u64::MAX;
    refused(
        plan,
        &format!(
            "from.generation: a number from 1 to {MAX_INT}, not {}",
            u64::MAX
        ),
    );
    let mut plan = sample();
    plan.from.generation = MAX_INT.unsigned_abs();
    assert!(plan.to_canonical_bytes().is_ok());
    plan.from.generation += 1;
    assert!(plan.to_canonical_bytes().is_err());
    let mut plan = sample();
    plan.from.generation = 0;
    refused(
        plan,
        &format!("from.generation: a number from 1 to {MAX_INT}, not 0"),
    );
    let mut plan = sample();
    plan.repository.versions.timestamp = u64::MAX;
    refused(
        plan,
        &format!(
            "repository.versions.timestamp: a number from 1 to {MAX_INT}, not {}",
            u64::MAX
        ),
    );
    let mut plan = sample();
    if let Some(updates) = &mut plan.updates {
        updates.versions.root = 0;
    }
    refused(
        plan,
        &format!("updates.versions.root: a number from 1 to {MAX_INT}, not 0"),
    );
    for expires in [0, -1, i64::MIN, MAX_INT + 1] {
        let mut plan = sample();
        plan.expires = expires;
        refused(
            plan,
            &format!("expires: a number from 1 to {MAX_INT}, not {expires}"),
        );
    }
    let mut plan = sample();
    plan.expires = MAX_INT;
    assert!(plan.to_canonical_bytes().is_ok());
    // What is read is checked as it is written.
    let mut plan = sample();
    plan.lock.snapshot = None;
    refused(
        plan,
        "lock.snapshot: a plan's lock comes from its repository's snapshot",
    );
    let mut plan = sample();
    plan.repository.url = "ftp://repo.example.org/".to_owned();
    refused(
        plan,
        "repository.url: a repository's URL starts with https:// or oci://",
    );
}

#[test]
fn only_canonical_bytes_are_read() {
    let good = text();
    let spaced = good.replacen(r#""plan":1"#, r#""plan": 1"#, 1);
    assert!(matches!(
        Plan::from_bytes(spaced.as_bytes()).unwrap_err().kind,
        ErrorKind::NotCanonical { .. }
    ));
    assert_eq!(
        Plan::from_bytes(b"\xff").unwrap_err().to_string(),
        "not UTF-8"
    );
    assert!(matches!(
        Plan::from_bytes(b"{").unwrap_err().kind,
        ErrorKind::Json(_)
    ));
    let big = vec![b' '; MAX_PLAN_SIZE + 1];
    assert!(matches!(
        Plan::from_bytes(&big).unwrap_err().kind,
        ErrorKind::TooLarge { .. }
    ));
    assert!(!matches!(
        Plan::from_bytes(&big[1..]).unwrap_err().kind,
        ErrorKind::TooLarge { .. }
    ));
    // A plan too large to write isn't written.
    let mut plan = sample();
    let long = "a".repeat(MAX_PLAN_SIZE);
    plan.repository.url = format!("https://{long}/");
    assert!(matches!(
        plan.to_canonical_bytes().unwrap_err().kind,
        ErrorKind::TooLarge { .. }
    ));
}

#[test]
fn a_plan_expires_on_the_second_it_names() {
    let plan = sample();
    assert!(!plan.expired(i64::MIN));
    assert!(!plan.expired(plan.expires - 1));
    assert!(plan.expired(plan.expires));
    assert!(plan.expired(plan.expires + 1));
}
