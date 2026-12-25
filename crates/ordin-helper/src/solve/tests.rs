// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

use ordin_core::json::{self, Value};
use ordin_core::{Arch, Digest};
use ordin_helper_api::solve::Snapshot as Named;
use ordin_helper_api::verify::Ask;
use ordin_plan::Lock;
use ordin_repo::index::{Entry, entries_to_json};

use super::*;

/// An index entry for `name` on `arch`, of `kind`, with `more` fields.
fn entry(name: &str, arch: &str, kind: &str, more: &str) -> Entry {
    let text = format!(
        r#"{{"arch":"{arch}","facets":{{"runtime":{{"size":1,"tree":"blake3:{tree}"}}}},"kind":"{kind}","name":"{name}","version":{{"release":"1","upstream":"1.0"}}{more}}}"#,
        tree = "c".repeat(64)
    );
    let Value::Object(fields) = json::parse(&text).unwrap() else {
        panic!("{text}: not an object");
    };
    let digest = Digest::blake3(text.as_bytes());
    Entry::new((digest, 1), fields, (digest, 1), Vec::new(), Vec::new()).unwrap()
}

/// web, which requires lib, and lib.
fn web_and_lib() -> Vec<Entry> {
    vec![
        entry("web", "x86_64", "base", r#","requires":["lib"]"#),
        entry("lib", "noarch", "base", ""),
    ]
}

fn problem(requires: &[&str]) -> Problem {
    Problem {
        ask: Ask {
            arch: Arch::X86_64,
            requires: requires.iter().map(|&r| r.to_owned()).collect(),
            soft: false,
        },
        snapshot: Named {
            name: "20261225T120000Z".to_owned(),
            index: "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
                .parse()
                .unwrap(),
        },
    }
}

#[test]
fn a_list_offers_each_package_as_resolving_does() {
    let entries = web_and_lib();
    let listed = entries_to_json(&entries).unwrap();
    let offered = offered(&listed).unwrap();
    let mut expected: Vec<Candidate> = entries
        .iter()
        .map(|e| ordin_install::candidate(e).unwrap())
        .collect();
    expected.sort_by_key(|c| c.manifest.to_string());
    assert_eq!(offered, expected);
}

#[test]
fn a_list_that_holds_an_update_or_isnt_one_is_refused() {
    let mut entries = web_and_lib();
    let update = entry("lib", "noarch", "update", "");
    let manifest = update.manifest;
    entries.push(update);
    let e = offered(&entries_to_json(&entries).unwrap()).unwrap_err();
    assert_eq!(
        e,
        format!("the candidates hold the update {manifest}, and updates are never offered")
    );
    let e = offered(b"{}").unwrap_err();
    assert!(e.starts_with("the candidates: "), "{e}");
    // An entry whose fields aren't a listing.
    let bad = entry("aa", "x86_64", "base", r#","requires":["bb","aa"]"#);
    let e = offered(&entries_to_json([&bad]).unwrap()).unwrap_err();
    assert!(e.starts_with("the repository's index lists package"), "{e}");
}

#[test]
fn a_problem_that_can_be_met_is_answered_with_its_lock() {
    let candidates = offered(&entries_to_json(&web_and_lib()).unwrap()).unwrap();
    let problem = problem(&["web"]);
    let (answer, bytes) = answer(&problem, &candidates).unwrap();
    assert_eq!(
        answer,
        Answer::Solved {
            length: bytes.len() as u64
        }
    );
    let (lock, _) = Lock::from_bytes(&bytes).unwrap();
    let snapshot = lock.snapshot.as_ref().unwrap();
    assert_eq!(snapshot.name, problem.snapshot.name);
    assert_eq!(snapshot.index, problem.snapshot.index);
    let names: Vec<&str> = lock.packages.iter().map(|p| p.name.as_str()).collect();
    assert_eq!(names, ["lib", "web"]);
    // The lock is the solver's, with the snapshot recorded.
    let mut solved = solve(&candidates, &request(&problem.ask).unwrap()).unwrap();
    solved.snapshot = lock.snapshot.clone();
    assert_eq!(bytes, solved.to_canonical_bytes().unwrap());
}

#[test]
fn a_problem_that_cant_be_met_is_answered_with_why() {
    let candidates = offered(&entries_to_json(&web_and_lib()).unwrap()).unwrap();
    let (answer, bytes) = answer(&problem(&["missing"]), &candidates).unwrap();
    assert_eq!(
        answer,
        Answer::Unmet {
            length: bytes.len() as u64
        }
    );
    let why = String::from_utf8(bytes).unwrap();
    assert!(why.starts_with("the request can't be met:\n"), "{why}");
    assert!(why.contains("missing"), "{why}");
}

#[test]
fn a_problem_that_isnt_one_fails() {
    let candidates = offered(&entries_to_json(&web_and_lib()).unwrap()).unwrap();
    let mut noarch = problem(&["web"]);
    noarch.ask.arch = Arch::Noarch;
    let e = answer(&noarch, &candidates).unwrap_err();
    assert_eq!(e, "a request is for x86_64 or aarch64, not noarch");
    let e = answer(&problem(&["a b c"]), &candidates).unwrap_err();
    assert!(e.starts_with("the requirement \"a b c\": "), "{e}");
    let mut named = problem(&["web"]);
    named.snapshot.name = "not a snapshot".to_owned();
    let e = answer(&named, &candidates).unwrap_err();
    assert!(e.starts_with("the lock: "), "{e}");
}

#[test]
fn an_explanation_is_cut_at_a_characters_end_and_says_so() {
    assert_eq!(cut("short".to_owned()), "short");
    let whole = "a".repeat(MAX_EXPLANATION);
    assert_eq!(cut(whole.clone()), whole);
    let over = cut("a".repeat(MAX_EXPLANATION + 1));
    assert_eq!(over.len(), MAX_EXPLANATION);
    assert!(over.ends_with(CUT), "{}", &over[over.len() - 80..]);
    // Two-byte characters, cut where one would be split: one byte short.
    let mut wide = "é".repeat(MAX_EXPLANATION / 2 + 1);
    if (MAX_EXPLANATION - CUT.len()).is_multiple_of(2) {
        wide.insert(0, 'a');
    }
    let cut = cut(wide);
    assert_eq!(cut.len(), MAX_EXPLANATION - 1);
    assert!(cut.ends_with(CUT));
}
