// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

use ordin_sign::SecretKey;

use super::*;

fn key() -> PublicKey {
    SecretKey::generate().unwrap().public_key()
}

const ISSUER: &str = "https://token.actions.githubusercontent.com";
const WORKFLOW: &str =
    "https://github.com/vendorx/agent/.github/workflows/release.yml@refs/heads/main";

fn pin(identity: &str) -> Pin {
    Pin {
        identity: identity.to_owned(),
        issuer: ISSUER.to_owned(),
    }
}

/// The grants in `FORMAT.md`'s example, with `distro` for the key.
fn example(distro: &PublicKey) -> String {
    format!(
        r#"
[namespace.yoxela]
provides = ["*"]
keys = ["{distro}"]

[namespace.vendorx]
provides = ["vendorx-*", "cap:vendorx-*", "file:/usr/bin/vendorx-*"]
identities = [
  {{ identity = "{WORKFLOW}", issuer = "{ISSUER}" }},
]
"#
    )
}

fn toml_error(text: &str) -> String {
    Grants::from_toml(text).unwrap_err().0
}

fn json_error(text: &str) -> String {
    Grants::from_bytes(text.as_bytes()).unwrap_err().0
}

#[test]
fn grants_read_from_toml_write_and_read_back() {
    let distro = key();
    let grants = Grants::from_toml(&example(&distro)).unwrap();
    let names: Vec<&str> = grants
        .namespaces()
        .iter()
        .map(|n| n.name.as_str())
        .collect();
    assert_eq!(names, ["vendorx", "yoxela"]);
    let vendorx = &grants.namespaces()[0];
    assert_eq!(
        vendorx.provides,
        ["cap:vendorx-*", "file:/usr/bin/vendorx-*", "vendorx-*"]
    );
    assert!(vendorx.keys.is_empty());
    assert_eq!(vendorx.identities, [pin(WORKFLOW)]);
    let bytes = grants.to_bytes();
    assert_eq!(
        String::from_utf8(bytes.clone()).unwrap(),
        format!(
            r#"{{"namespaces":[{{"identities":[{{"identity":"{WORKFLOW}","issuer":"{ISSUER}"}}],"keys":[],"name":"vendorx","provides":["cap:vendorx-*","file:/usr/bin/vendorx-*","vendorx-*"]}},{{"identities":[],"keys":["{distro}"],"name":"yoxela","provides":["*"]}}],"ordin-repo-grants":1}}"#
        )
    );
    assert_eq!(Grants::from_bytes(&bytes).unwrap(), grants);
    // The same grants however they are listed.
    let mut reordered = grants.namespaces().to_vec();
    reordered.reverse();
    reordered[1].provides.reverse();
    assert_eq!(Grants::new(reordered).unwrap(), grants);
}

#[test]
fn a_pattern_matches_exactly_or_by_prefix() {
    assert!(matches("web", "web"));
    assert!(!matches("web", "webx"));
    assert!(!matches("web", "we"));
    assert!(matches("vendorx-*", "vendorx-agent"));
    assert!(matches("vendorx-*", "vendorx-"));
    assert!(!matches("vendorx-*", "vendorx"));
    assert!(!matches("vendorx-*", "x-vendorx-agent"));
    assert!(matches("*", ""));
    assert!(matches("*", "file:/usr/bin/sudo"));
}

#[test]
fn a_signer_is_granted_what_every_namespace_listing_it_grants() {
    let (a, b) = (key(), key());
    let ns =
        |name: &str, provides: &[&str], keys: Vec<PublicKey>, identities: Vec<Pin>| Namespace {
            name: name.to_owned(),
            provides: provides.iter().map(|p| (*p).to_owned()).collect(),
            keys,
            identities,
        };
    let grants = Grants::new(vec![
        ns("one", &["web"], vec![a], vec![]),
        ns("two", &["cap:http", "lib-*"], vec![a], vec![pin(WORKFLOW)]),
        ns("three", &["*"], vec![b], vec![]),
    ])
    .unwrap();
    let a = Signer::Key(a);
    let keys = |k: &[&str]| k.iter().map(|k| (*k).to_owned()).collect::<Vec<_>>();
    assert_eq!(
        grants.first_ungranted(&a, &keys(&["web", "cap:http", "lib-x"])),
        None
    );
    let listed = keys(&["web", "cap:http", "zlib", "lib"]);
    assert_eq!(grants.first_ungranted(&a, &listed), Some("zlib"));
    // An identity is granted only what its namespaces grant.
    let workflow = Signer::Identity(pin(WORKFLOW));
    assert_eq!(grants.first_ungranted(&workflow, &keys(&["lib-1"])), None);
    assert_eq!(
        grants.first_ungranted(&workflow, &keys(&["web"])),
        Some("web")
    );
    // Nobody else is granted anything, whatever `*` grants `b`.
    assert!(grants.grants(&Signer::Key(b), "anything"));
    assert!(!grants.grants(&Signer::Key(key()), "web"));
    assert!(!grants.grants(&Signer::Identity(pin("https://other")), "lib-1"));
    // The pins to verify bundles with.
    assert_eq!(grants.pin(WORKFLOW, ISSUER), Some(&pin(WORKFLOW)));
    assert_eq!(grants.pin(WORKFLOW, "https://other"), None);
    assert_eq!(
        a.to_string(),
        format!("key {}", grants.namespaces()[0].keys[0])
    );
    assert_eq!(workflow.to_string(), format!("{WORKFLOW} from {ISSUER}"));
}

#[test]
fn each_rule_of_a_namespace_is_kept() {
    let k = key();
    let ns = |name: &str, provides: Vec<String>| Namespace {
        name: name.to_owned(),
        provides,
        keys: vec![k],
        identities: vec![],
    };
    let one = |p: &str| vec![p.to_owned()];
    let error = |n: Namespace| Grants::new(vec![n]).unwrap_err().0;
    // Names.
    for good in ["a", "0", "a-b", &"a".repeat(MAX_NAME)] {
        assert!(Grants::new(vec![ns(good, one("x"))]).is_ok(), "{good}");
    }
    for name in ["", "-a", "A", "a_b", "a.b", &"a".repeat(MAX_NAME + 1)] {
        assert!(
            error(ns(name, one("x"))).ends_with("starting with a letter or digit"),
            "{name}"
        );
    }
    // Patterns.
    let longest = "p".repeat(MAX_KEY);
    for good in [
        longest.clone(),
        format!("{}*", "p".repeat(MAX_KEY - 1)),
        "*".to_owned(),
    ] {
        assert!(
            Grants::new(vec![ns("a", vec![good.clone()])]).is_ok(),
            "{good}"
        );
    }
    assert_eq!(
        error(ns("a", one(""))),
        format!("namespace \"a\": a pattern of 0 bytes; a pattern is 1 to {MAX_KEY}")
    );
    assert!(
        error(ns("a", vec![format!("{longest}*")])).ends_with(&format!(
            "a pattern of {} bytes; a pattern is 1 to {MAX_KEY}",
            MAX_KEY + 1
        ))
    );
    for p in ["a*b", "**", "*a"] {
        assert_eq!(
            error(ns("a", one(p))),
            format!("namespace \"a\": {p:?} has a * that isn't its last character")
        );
    }
    // Counts.
    assert_eq!(
        error(ns("a", vec![])),
        format!("namespace \"a\": 0 patterns; a namespace has 1 to {MAX_PATTERNS}")
    );
    let patterns = |n: usize| (0..n).map(|i| format!("p{i:05}")).collect::<Vec<_>>();
    assert!(Grants::new(vec![ns("a", patterns(MAX_PATTERNS))]).is_ok());
    assert!(error(ns("a", patterns(MAX_PATTERNS + 1))).contains("1025 patterns"));
    let mut many = ns("a", one("x"));
    many.keys = (0..MAX_SIGNERS).map(|_| key()).collect();
    many.identities = (0..MAX_SIGNERS).map(|i| pin(&format!("i{i:02}"))).collect();
    assert!(Grants::new(vec![many.clone()]).is_ok());
    let mut keys = many.clone();
    keys.keys.push(key());
    let mut ids = many;
    ids.identities.push(pin("i99"));
    for n in [keys, ids] {
        assert!(error(n).ends_with(&format!("a namespace has at most {MAX_SIGNERS} of each")));
    }
    let mut nobody = ns("a", one("x"));
    nobody.keys.clear();
    assert_eq!(
        error(nobody),
        "namespace \"a\": no key or identity signs for it"
    );
    // Identities.
    for (identity, issuer, ok) in [
        ("i".repeat(MAX_IDENTITY), ISSUER.to_owned(), true),
        ("i".repeat(MAX_IDENTITY + 1), ISSUER.to_owned(), false),
        (String::new(), ISSUER.to_owned(), false),
        ("i".to_owned(), "s".repeat(MAX_IDENTITY), true),
        ("i".to_owned(), String::new(), false),
    ] {
        let mut n = ns("a", one("x"));
        n.identities = vec![Pin { identity, issuer }];
        assert_eq!(Grants::new(vec![n]).is_ok(), ok);
    }
    // Twice.
    assert_eq!(
        error(ns("a", vec!["x".to_owned(), "x".to_owned()])),
        "namespace \"a\": the pattern \"x\" is listed twice"
    );
    let mut twice_key = ns("a", one("x"));
    twice_key.keys.push(k);
    assert_eq!(
        error(twice_key),
        format!("namespace \"a\": the key {k} is listed twice")
    );
    let mut twice_pin = ns("a", one("x"));
    twice_pin.identities = vec![pin(WORKFLOW), pin(WORKFLOW)];
    assert_eq!(
        error(twice_pin),
        format!("namespace \"a\": the identity {WORKFLOW} from {ISSUER} is listed twice")
    );
}

#[test]
fn the_grants_hold_one_to_the_most_namespaces_each_once() {
    let k = key();
    let ns = |name: String| Namespace {
        name,
        provides: vec!["x".to_owned()],
        keys: vec![k],
        identities: vec![],
    };
    let all = |n: usize| (0..n).map(|i| ns(format!("n{i:04}"))).collect::<Vec<_>>();
    assert_eq!(
        Grants::new(vec![]).unwrap_err().0,
        format!("the grants have 0 namespaces; they have 1 to {MAX_NAMESPACES}")
    );
    assert!(Grants::new(all(MAX_NAMESPACES)).is_ok());
    assert!(
        Grants::new(all(MAX_NAMESPACES + 1))
            .unwrap_err()
            .0
            .starts_with("the grants have 1025 namespaces")
    );
    assert_eq!(
        Grants::new(vec![ns("a".to_owned()), ns("a".to_owned())])
            .unwrap_err()
            .0,
        "the namespace \"a\" is listed twice"
    );
}

#[test]
fn toml_breaking_a_rule_is_refused_where_it_breaks_it() {
    let k = key();
    for (text, why) in [
        ("[namespace", "line 1, column 11: not valid TOML: "),
        (
            "",
            "line 1, column 1: the grants have a [namespace.NAME] table for each namespace",
        ),
        (
            "x = 1",
            "line 1, column 1: \"x\" isn't a key of the grants; expected namespace",
        ),
        (
            "namespace = 1",
            "line 1, column 13: expected a table for namespace, found an integer",
        ),
        (
            "[namespace]\na = 1",
            "line 2, column 5: expected a table for namespace \"a\", found an integer",
        ),
        (
            "[namespace.a]\nkeys = []\nx = 1",
            "line 3, column 1: \"x\" isn't a key of namespace \"a\"; expected identities, keys, provides",
        ),
        (
            "[namespace.a]\nkeys = []",
            "line 1, column 1: namespace \"a\" has no provides",
        ),
        (
            "[namespace.a]\nprovides = \"x\"",
            "line 2, column 12: expected an array of strings for namespace \"a\"'s provides, found a string",
        ),
        (
            "[namespace.a]\nprovides = [1]",
            "line 2, column 13: expected a string in namespace \"a\"'s provides, found an integer",
        ),
        (
            "[namespace.a]\nprovides = [\"x\", \"x\"]",
            "line 2, column 18: namespace \"a\"'s provides lists \"x\" twice",
        ),
        (
            "[namespace.a]\nprovides = [\"x\"]\nkeys = [\"ed25519:00\"]",
            "line 3, column 9: namespace \"a\"'s keys: ",
        ),
        (
            "[namespace.a]\nprovides = [\"x\"]",
            "line 1, column 1: namespace \"a\": no key or identity signs for it",
        ),
        (
            "[namespace.A]\nprovides = [\"x\"]\nidentities = [{ identity = \"i\", issuer = \"s\" }]",
            "line 1, column 1: namespace \"A\": \"A\" isn't a namespace name",
        ),
        (
            "[namespace.a]\nprovides = [\"x\"]\nidentities = [1]",
            "line 3, column 15: expected a table for namespace \"a\"'s identities, found an integer",
        ),
        (
            "[namespace.a]\nprovides = [\"x\"]\nidentities = 1",
            "line 3, column 14: expected an array of tables for namespace \"a\"'s identities, found an integer",
        ),
        (
            "[namespace.a]\nprovides = [\"x\"]\nidentities = [{ identity = \"i\" }]",
            "line 3, column 15: an identity in namespace \"a\"'s identities has no issuer",
        ),
        (
            "[namespace.a]\nprovides = [\"x\"]\nidentities = [{ identity = 1, issuer = \"s\" }]",
            "line 3, column 28: expected a string for identity, found an integer",
        ),
        (
            "[namespace.a]\nprovides = [\"x\"]\nidentities = [{ identity = \"i\", issuer = \"s\", x = 1 }]",
            "line 3, column 47: \"x\" isn't a key of namespace \"a\"'s identities; expected identity, issuer",
        ),
        (
            "[namespace.a]\nprovides = [\"x\"]\nidentities = [{ identity = \"i\", issuer = \"s\" }, { identity = \"i\", issuer = \"s\" }]",
            "line 3, column 49: namespace \"a\"'s identities has one identity and issuer twice",
        ),
    ] {
        let e = toml_error(text);
        assert!(e.starts_with(why), "{text:?}: {e}");
    }
    // A key listed twice is refused even in another spelling of its text,
    // since only the canonical one parses.
    let upper = k.to_string().to_uppercase().replace("ED25519:", "ed25519:");
    let e = toml_error(&format!(
        "[namespace.a]\nprovides = [\"x\"]\nkeys = [\"{k}\", \"{upper}\"]"
    ));
    assert!(e.starts_with("line 3, column "), "{e}");
    // Too large to read at all.
    let big = format!("#{}", " ".repeat(usize::try_from(MAX_GRANTS).unwrap()));
    assert_eq!(
        toml_error(&big),
        format!(
            "the grants is {} bytes; it may be at most {MAX_GRANTS}",
            MAX_GRANTS + 1
        )
    );
}

#[test]
fn a_grants_file_breaking_a_rule_is_refused() {
    let k = key();
    let good = Grants::from_toml(&example(&k)).unwrap();
    let text = String::from_utf8(good.to_bytes()).unwrap();
    let with = |from: &str, to: &str| {
        assert!(text.contains(from), "{from}");
        text.replacen(from, to, 1)
    };
    for (bad_text, why) in [
        (
            with("\"ordin-repo-grants\":1", "\"ordin-repo-grants\":2"),
            "the grants file is format 2, and only format 1 is read",
        ),
        (
            with("{\"namespaces\"", "{\"a\":1,\"namespaces\""),
            "the grants file has an unknown member \"a\"",
        ),
        (
            with("{\"namespaces\"", " {\"namespaces\""),
            "the grants file isn't canonical JSON from byte 0",
        ),
        (
            with("\"name\":\"vendorx\"", "\"name\":\"zz\""),
            "the grants file doesn't list its namespaces, and each one's patterns, keys and identities, in order",
        ),
        (
            with(
                "\"cap:vendorx-*\",\"file:/usr/bin/vendorx-*\"",
                "\"file:/usr/bin/vendorx-*\",\"cap:vendorx-*\"",
            ),
            "the grants file doesn't list its namespaces, and each one's patterns, keys and identities, in order",
        ),
        (
            with("\"keys\":[]", "\"keys\":[\"x\"]"),
            "namespace \"vendorx\"'s keys: ",
        ),
        (
            with("\"keys\":[]", "\"keys\":{}"),
            "namespace \"vendorx\"'s keys is an object, not an array",
        ),
        (
            with("\"keys\":[]", "\"keys\":[1]"),
            "one of namespace \"vendorx\"'s keys is an integer, not a string",
        ),
        (
            with(
                &format!("\"issuer\":\"{ISSUER}\"}}"),
                &format!("\"issuer\":\"{ISSUER}\",\"x\":1}}"),
            ),
            "an identity of namespace \"vendorx\" has an unknown member \"x\"",
        ),
        (
            with("\"name\":\"vendorx\"", "\"name\":1"),
            "a namespace is an integer, not a string",
        ),
        (
            with("\"name\":\"vendorx\"", "\"name\":\"Vendorx\""),
            "namespace \"Vendorx\": \"Vendorx\" isn't a namespace name",
        ),
    ] {
        let e = json_error(&bad_text);
        assert!(e.starts_with(why), "{bad_text}: {e}");
    }
    assert_eq!(
        Grants::from_bytes(b"\xff").unwrap_err().0,
        "the grants file isn't UTF-8"
    );
    let big = vec![b' '; usize::try_from(MAX_GRANTS).unwrap() + 1];
    assert_eq!(
        Grants::from_bytes(&big).unwrap_err().0,
        format!(
            "the grants file is {} bytes; it may be at most {MAX_GRANTS}",
            MAX_GRANTS + 1
        )
    );
}
