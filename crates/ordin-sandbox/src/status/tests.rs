// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

use super::*;

const PLAIN: &str = "Name:\tordin-helper\n\
Umask:\t0022\n\
State:\tR (running)\n\
Uid:\t990\t990\t990\t990\n\
Gid:\t990\t990\t990\t990\n\
FDSize:\t64\n\
Groups:\t\n\
Threads:\t1\n\
CapInh:\t0000000000000000\n\
CapPrm:\t0000000000000000\n\
CapEff:\t0000000000000000\n\
CapBnd:\t000001ffffffffff\n\
CapAmb:\t0000000000000000\n\
NoNewPrivs:\t0\n";

#[test]
fn the_fields_are_read() {
    let status = parse(PLAIN).unwrap();
    assert_eq!(
        status,
        Status {
            threads: 1,
            uids: [990; 4],
            gids: [990; 4],
            groups: vec![],
            capabilities: [0; 4],
        }
    );
    // The bounding set grants nothing.
    assert!(!status.has_capabilities());
    assert!(!status.is_root());
}

#[test]
fn groups_are_listed() {
    let text = PLAIN.replace("Groups:\t\n", "Groups:\t4 24 27 \n");
    assert_eq!(parse(&text).unwrap().groups, [4, 24, 27]);
}

#[test]
fn root_is_seen_in_any_id_and_in_the_groups() {
    for (from, to) in [
        ("Uid:\t990\t990\t990\t990", "Uid:\t0\t990\t990\t990"),
        ("Uid:\t990\t990\t990\t990", "Uid:\t990\t990\t0\t990"),
        ("Uid:\t990\t990\t990\t990", "Uid:\t990\t990\t990\t0"),
        ("Gid:\t990\t990\t990\t990", "Gid:\t990\t0\t990\t990"),
        ("Groups:\t\n", "Groups:\t4 0\n"),
    ] {
        let text = PLAIN.replace(from, to);
        assert!(parse(&text).unwrap().is_root(), "{to}");
    }
}

#[test]
fn every_set_but_the_bounding_one_counts() {
    for key in ["CapInh", "CapPrm", "CapEff", "CapAmb"] {
        let text = PLAIN.replace(
            &format!("{key}:\t0000000000000000"),
            &format!("{key}:\t0000000000000400"),
        );
        assert!(parse(&text).unwrap().has_capabilities(), "{key}");
    }
}

#[test]
fn what_is_missing_or_malformed_is_refused() {
    for (from, to, says) in [
        ("Threads:\t1\n", "", "no Threads line"),
        ("Uid:\t990\t990\t990\t990\n", "", "no Uid line"),
        ("Gid:\t990\t990\t990\t990\n", "", "no Gid line"),
        ("Groups:\t\n", "", "no Groups line"),
        ("CapInh:\t0000000000000000\n", "", "no CapInh line"),
        ("CapPrm:\t0000000000000000\n", "", "no CapPrm line"),
        ("CapEff:\t0000000000000000\n", "", "no CapEff line"),
        ("CapAmb:\t0000000000000000\n", "", "no CapAmb line"),
        ("Threads:\t1", "Threads:\tmany", "Threads line has \"many\""),
        (
            "Uid:\t990\t990\t990\t990",
            "Uid:\t990\t990",
            "Uid line hasn't four",
        ),
        (
            "Gid:\t990\t990\t990\t990",
            "Gid:\t990\tx\t990\t990",
            "Gid line has \"x\"",
        ),
        ("Groups:\t\n", "Groups:\t4 -1\n", "Groups line has \"-1\""),
        (
            "CapEff:\t0000000000000000",
            "CapEff:\tzz",
            "CapEff line has \"zz\", not a hexadecimal",
        ),
    ] {
        let text = PLAIN.replace(from, to);
        let error = parse(&text).unwrap_err();
        assert!(error.contains(says), "{error}");
    }
}

#[test]
fn lines_without_a_colon_are_passed_over() {
    let text = format!("a line of its own\n{PLAIN}");
    assert_eq!(parse(&text).unwrap(), parse(PLAIN).unwrap());
}
