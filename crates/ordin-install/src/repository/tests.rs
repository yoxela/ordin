// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

use ordin_core::json::{self, Value};

use super::*;

/// The keys as text: `+` before a key looked up for what provides it,
/// `~` before one looked up for what supplements it.
fn shown(keys: BTreeSet<Key>) -> Vec<String> {
    keys.into_iter()
        .map(|k| match k {
            Key::Provides(k) => format!("+{k}"),
            Key::Supplements(k) => format!("~{k}"),
        })
        .collect()
}

/// An index entry with the fields of a manifest of `name` for `arch` that
/// has `more` too.
fn entry(name: &str, arch: &str, more: &str) -> Entry {
    let text = format!(
        r#"{{"arch":"{arch}","facets":{{"runtime":{{"size":1,"tree":"blake3:{tree}"}}}},"kind":"base","name":"{name}","version":{{"release":"1","upstream":"1.0"}}{more}}}"#,
        tree = "c".repeat(64)
    );
    let Value::Object(fields) = json::parse(&text).unwrap() else {
        panic!("{text}: not an object");
    };
    let digest = Digest::blake3(text.as_bytes());
    Entry::new((digest, 1), fields, (digest, 1), Vec::new(), Vec::new()).unwrap()
}

/// The candidate `entry` is, and the keys sought for what it needs for
/// `request`.
fn offer(entry: &Entry, request: &Request) -> Result<(Candidate, BTreeSet<Key>), Error> {
    let candidate = candidate(entry)?;
    let keys = needs(&candidate, request.arch, request.soft);
    Ok((candidate, keys))
}

#[test]
fn an_entry_offers_what_its_fields_say_and_what_may_supplement_it() {
    // Only an atom a conflict wants installed has to be found: here gg.
    let more = r#","conflicts":["dd","not gg"],"provides":["cap:hh = 1"],"recommends":["ee"],"requires":["bb"],"requires-at":{"apply":["cc"]},"supplements":["ff"]"#;
    let mut request = Request::new(Arch::X86_64, Vec::new());
    let (offered, keys) = offer(&entry("aa", "x86_64", more), &request).unwrap();
    assert_eq!(offered.name.as_str(), "aa");
    assert_eq!(offered.supplements.len(), 1);
    assert_eq!(shown(keys), ["+bb", "+cc", "+ee", "+gg", "~aa", "~cap:hh"]);
    // Without soft dependencies, neither what it recommends nor what may
    // supplement it is sought.
    request.soft = false;
    let (_, keys) = offer(&entry("aa", "noarch", more), &request).unwrap();
    assert_eq!(shown(keys), ["+bb", "+cc", "+gg"]);
    // One for another machine is offered, but what it needs isn't sought.
    request.soft = true;
    let (offered, keys) = offer(&entry("aa", "aarch64", more), &request).unwrap();
    assert_eq!(offered.arch, Arch::Aarch64);
    assert!(keys.is_empty());
}

#[test]
fn an_entry_whose_fields_arent_a_manifests_is_refused() {
    let bad = entry("aa", "x86_64", r#","requires":["bb","aa"]"#);
    let e = candidate(&bad).unwrap_err();
    assert!(matches!(e, Error::Source(_)), "{e}");
    let start = format!(
        "the repository's index lists package {} (aa 1.0-1 for x86_64) wrongly: requires",
        bad.manifest
    );
    assert!(e.to_string().starts_with(&start), "{e}");
}
