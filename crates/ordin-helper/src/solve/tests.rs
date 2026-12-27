// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

use std::collections::BTreeSet;

use ordin_core::json::{self, Value};
use ordin_core::{Arch, Digest};
use ordin_helper_api::solve::Snapshot as Named;
use ordin_helper_api::verify::Ask;
use ordin_plan::Lock;
use ordin_repo::index::{Entry, entries_to_json};

use super::*;

/// An index entry for `name` 1.0 on `arch`, of `kind`, with `more` fields.
fn entry(name: &str, arch: &str, kind: &str, more: &str) -> Entry {
    versioned(name, "1.0", arch, kind, more)
}

/// An index entry for `name` at `upstream` on `arch`, of `kind`, with
/// `more` fields.
fn versioned(name: &str, upstream: &str, arch: &str, kind: &str, more: &str) -> Entry {
    let text = format!(
        r#"{{"arch":"{arch}","facets":{{"runtime":{{"size":1,"tree":"blake3:{tree}"}}}},"kind":"{kind}","name":"{name}","version":{{"release":"1","upstream":"{upstream}"}}{more}}}"#,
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
        free: BTreeSet::new(),
    }
}

/// A lock that installs nothing, as the installed lock of a first install.
fn nothing() -> Lock {
    Lock {
        arch: Arch::X86_64,
        request: Vec::new(),
        snapshot: None,
        policy: ordin_plan::Policy::default(),
        packages: Vec::new(),
        choices: Vec::new(),
        soft: Vec::new(),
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
    let (answer, bytes) = answer(&problem, &candidates, nothing()).unwrap();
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
fn the_installed_packages_are_preferred_but_for_those_freed() {
    let old = versioned("lib", "1.0", "noarch", "base", "");
    let new = versioned("lib", "2.0", "noarch", "base", "");
    let only_old = offered(&entries_to_json([&old]).unwrap()).unwrap();
    let both = offered(&entries_to_json([&old, &new]).unwrap()).unwrap();
    let version = |bytes: &[u8]| {
        let (lock, _) = Lock::from_bytes(bytes).unwrap();
        lock.packages[0].version.to_string()
    };
    // What is installed: lib 1.0.
    let (_, bytes) = answer(&problem(&["lib"]), &only_old, nothing()).unwrap();
    let (installed, _) = Lock::from_bytes(&bytes).unwrap();
    // Nothing installed: the newest.
    let (_, bytes) = answer(&problem(&["lib"]), &both, nothing()).unwrap();
    assert_eq!(version(&bytes), "2.0-1");
    // Installed, it stays.
    let (_, bytes) = answer(&problem(&["lib"]), &both, installed.clone()).unwrap();
    assert_eq!(version(&bytes), "1.0-1");
    // Freed, it moves on; so does it when the preferred lock is what the
    // session makes of the installed one.
    let mut freed = problem(&["lib"]);
    freed.free = ["lib".parse().unwrap()].into();
    let (_, bytes) = answer(&freed, &both, installed.clone()).unwrap();
    assert_eq!(version(&bytes), "2.0-1");
    assert!(preferred(installed.clone(), &freed).packages.is_empty());
    assert_eq!(preferred(installed.clone(), &problem(&["lib"])), installed);
}

#[test]
fn a_problem_that_cant_be_met_is_answered_with_why() {
    let candidates = offered(&entries_to_json(&web_and_lib()).unwrap()).unwrap();
    let (answer, bytes) = answer(&problem(&["missing"]), &candidates, nothing()).unwrap();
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
    let e = answer(&noarch, &candidates, nothing()).unwrap_err();
    assert_eq!(e, "a request is for x86_64 or aarch64, not noarch");
    let e = answer(&problem(&["a b c"]), &candidates, nothing()).unwrap_err();
    assert!(e.starts_with("the requirement \"a b c\": "), "{e}");
    let mut named = problem(&["web"]);
    named.snapshot.name = "not a snapshot".to_owned();
    let e = answer(&named, &candidates, nothing()).unwrap_err();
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

/// The solve role, served in the test process (see `crate::serving`).
fn solving() -> crate::serving::Ordind {
    crate::serving::serve(run, Vec::new())
}

#[test]
fn a_session_answers_one_problem_in_its_memfd_and_takes_nothing_after() {
    use crate::serving::{contents, sealed};
    use ordin_helper_api::verify::memfd;
    use std::os::fd::AsFd;

    let candidates = sealed(&entries_to_json(&web_and_lib()).unwrap());
    let installed = sealed(&nothing().to_canonical_bytes().unwrap());
    let out = memfd().unwrap();
    let mut solve = solving();
    let request = Request::Solve(problem(&["web"]));
    let answer: Answer = solve
        .ask(
            &request,
            &[candidates.as_fd(), out.as_fd(), installed.as_fd()],
        )
        .unwrap();
    let bytes = contents(&out);
    assert_eq!(
        answer,
        Answer::Solved {
            length: len(&bytes)
        }
    );
    let (lock, _) = Lock::from_bytes(&bytes).unwrap();
    let names: Vec<&str> = lock.packages.iter().map(|p| p.name.as_str()).collect();
    assert_eq!(names, ["lib", "web"]);
    assert_eq!(lock.snapshot.unwrap().name, "20261225T120000Z");
    solve.send(&request, &[]);
    let why = solve.recv::<Answer>(0).unwrap_err();
    assert!(why.starts_with("Solve("), "{why}");
    assert!(why.ends_with(" is asked after the answer"), "{why}");

    // What can't be met is answered with why, in the memfd.
    let out = memfd().unwrap();
    let mut solve = solving();
    let request = Request::Solve(problem(&["nothing"]));
    let answer: Answer = solve
        .ask(
            &request,
            &[candidates.as_fd(), out.as_fd(), installed.as_fd()],
        )
        .unwrap();
    let why = contents(&out);
    assert_eq!(answer, Answer::Unmet { length: len(&why) });
    assert!(String::from_utf8(why).unwrap().contains("nothing"));
    solve.finish().unwrap();

    // ordind may ask nothing at all.
    solving().finish().unwrap();
}

#[test]
fn a_problem_not_handed_rightly_is_refused() {
    use crate::serving::{holding, sealed};
    use ordin_helper_api::verify::memfd;
    use std::os::fd::{AsFd, OwnedFd};

    let listed = entries_to_json(&web_and_lib()).unwrap();
    let update = entries_to_json([&entry("lib", "noarch", "update", "")]).unwrap();
    let lock = nothing().to_canonical_bytes().unwrap();
    let cases: Vec<(Vec<OwnedFd>, &str)> = vec![
        (
            vec![sealed(&listed), memfd().unwrap()],
            "a problem comes with three memfds: the candidates, one for the answer, and the installed lock",
        ),
        (
            vec![holding(&listed), memfd().unwrap(), sealed(&lock)],
            "the memfd that holds the candidates isn't sealed",
        ),
        (
            vec![sealed(&listed), holding(b"held"), sealed(&lock)],
            "the memfd for the answer holds 4 bytes, and must be empty",
        ),
        (
            vec![sealed(b"not a list"), memfd().unwrap(), sealed(&lock)],
            "the candidates: ",
        ),
        (
            vec![sealed(&update), memfd().unwrap(), sealed(&lock)],
            "the candidates hold the update ",
        ),
        (
            vec![sealed(&listed), memfd().unwrap(), holding(&lock)],
            "the memfd that holds the installed lock isn't sealed",
        ),
        (
            vec![sealed(&listed), memfd().unwrap(), sealed(b"{}")],
            "the installed lock: ",
        ),
    ];
    let mut solve = solving();
    solve.send(&"solve, please", &[]);
    let why = solve.recv::<Answer>(0).unwrap_err();
    assert!(
        why.starts_with("a frame: unknown variant `solve, please`"),
        "{why}"
    );
    for (fds, wanted) in cases {
        let mut solve = solving();
        let lent: Vec<_> = fds.iter().map(AsFd::as_fd).collect();
        solve.send(&Request::Solve(problem(&["web"])), &lent);
        let why = solve.recv::<Answer>(0).unwrap_err();
        assert!(why.starts_with(wanted), "{why}");
    }
}
