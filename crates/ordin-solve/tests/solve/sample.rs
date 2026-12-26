// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! Real dependency data: the closure of a list of server packages in
//! Debian trixie, converted by `cargo xtask solve-sample`.

use std::fmt::Write as _;

use ordin_core::Arch;
use ordin_solve::{Error, Request, solve};

use crate::common::{check, sample};

/// A target as an atom: the package, or the capability it names.
fn atom(candidates: &[ordin_solve::Candidate], target: &str) -> String {
    if candidates.iter().any(|c| c.name.as_str() == target) {
        target.to_owned()
    } else {
        format!("cap:{target}")
    }
}

#[test]
fn every_target_resolves_on_its_own() {
    let (candidates, targets) = sample();
    assert_eq!(targets.len(), 24);
    let mut summary = String::new();
    for t in &targets {
        let request = Request::new(Arch::X86_64, vec![atom(&candidates, t).parse().unwrap()]);
        let lock = solve(&candidates, &request).unwrap_or_else(|e| panic!("{t}: {e}"));
        check(&lock, &candidates);
        assert_eq!(
            ordin_solve::check(&candidates, &request, &lock),
            Ok(()),
            "{t}"
        );
        writeln!(summary, "{t}: {} packages", lock.packages.len()).unwrap();
        for c in &lock.choices {
            let by =
                c.by.as_ref()
                    .map_or("the request".to_owned(), ToString::to_string);
            writeln!(
                summary,
                "  {by}: {} -> {} ({})",
                c.requires, c.chose, c.reason
            )
            .unwrap();
        }
    }
    insta::assert_snapshot!(summary);
}

#[test]
fn a_server_resolves_as_one_request() {
    let (candidates, _) = sample();
    let server = [
        "nginx",
        "openssh-server",
        "postgresql-17",
        "postfix",
        "bind9",
        "haproxy",
        "chrony",
        "rsyslog",
        "nftables",
        "sudo",
        "git",
        "podman",
    ];
    let request = Request::new(
        Arch::X86_64,
        server.iter().map(|t| t.parse().unwrap()).collect(),
    );
    let lock = solve(&candidates, &request).unwrap();
    check(&lock, &candidates);
    assert_eq!(ordin_solve::check(&candidates, &request, &lock), Ok(()));
    for t in server {
        assert!(lock.packages.iter().any(|p| p.name.as_str() == t), "{t}");
    }
    // Postfix is the mail transport agent, so no other is installed.
    for other in ["exim4-daemon-light", "courier-mta", "dma", "nullmailer"] {
        assert!(
            !lock.packages.iter().any(|p| p.name.as_str() == other),
            "{other}"
        );
    }
    // The same request gives the same bytes.
    let again = solve(&candidates, &request).unwrap();
    assert_eq!(
        lock.to_canonical_bytes().unwrap(),
        again.to_canonical_bytes().unwrap()
    );
}

#[test]
fn two_mail_transport_agents_conflict() {
    let (candidates, _) = sample();
    let request = Request::new(
        Arch::X86_64,
        vec![
            "postfix".parse().unwrap(),
            "exim4-daemon-light".parse().unwrap(),
        ],
    );
    match solve(&candidates, &request) {
        Err(Error::Unsolvable(why)) => {
            assert!(why.contains("postfix") && why.contains("exim4"), "{why}");
        }
        other => panic!("{other:?}"),
    }
}
