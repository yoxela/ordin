// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

use ordin_core::json::{self, Value};

use super::*;

fn keys(expr: &str, wanted: bool) -> Vec<String> {
    let mut keys = BTreeSet::new();
    reach(&expr.parse().unwrap(), wanted, &mut keys);
    keys.into_iter().collect()
}

#[test]
fn only_what_may_have_to_be_installed_is_looked_for() {
    assert_eq!(keys("aa[doc] >= 2", true), ["aa"]);
    assert_eq!(keys("aa", false), [""; 0]);
    assert_eq!(keys("aa and (cap:bb or not cc)", true), ["aa", "cap:bb"]);
    assert_eq!(keys("aa and (cap:bb or not cc)", false), ["cc"]);
    assert_eq!(keys("not (not aa)", true), ["aa"]);
    // With bb, aa is needed; without it, nothing is.
    assert_eq!(keys("aa if bb", true), ["aa"]);
    // It doesn't hold only with bb and without aa.
    assert_eq!(keys("aa if bb", false), ["bb"]);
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

#[test]
fn an_entry_offers_what_its_fields_say_but_never_supplements() {
    // Only an atom a conflict wants installed has to be found: here gg.
    let more = r#","conflicts":["dd","not gg"],"recommends":["ee"],"requires":["bb"],"requires-at":{"apply":["cc"]},"supplements":["ff"]"#;
    let mut request = Request::new(Arch::X86_64, Vec::new());
    let (offered, keys) = candidate(&entry("aa", "x86_64", more), &request).unwrap();
    assert_eq!(offered.name.as_str(), "aa");
    assert!(offered.supplements.is_empty());
    assert_eq!(
        keys.into_iter().collect::<Vec<_>>(),
        ["bb", "cc", "ee", "gg"]
    );
    request.soft = false;
    let (_, keys) = candidate(&entry("aa", "noarch", more), &request).unwrap();
    assert_eq!(keys.into_iter().collect::<Vec<_>>(), ["bb", "cc", "gg"]);
    // One for another machine is offered, but what it needs isn't sought.
    let (offered, keys) = candidate(&entry("aa", "aarch64", more), &request).unwrap();
    assert_eq!(offered.arch, Arch::Aarch64);
    assert!(keys.is_empty());
}

#[test]
fn an_entry_whose_fields_arent_a_manifests_is_refused() {
    let request = Request::new(Arch::X86_64, Vec::new());
    let bad = entry("aa", "x86_64", r#","requires":["bb","aa"]"#);
    let e = candidate(&bad, &request).unwrap_err();
    assert!(matches!(e, Error::Source(_)), "{e}");
    let start = format!(
        "the repository's index lists package {} (aa 1.0-1 for x86_64) wrongly: requires",
        bad.manifest
    );
    assert!(e.to_string().starts_with(&start), "{e}");
}
