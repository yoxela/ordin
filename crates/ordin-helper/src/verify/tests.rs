// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

use super::*;

#[test]
fn an_ask_is_what_resolving_would_be_asked() {
    let ask = Ask {
        arch: ordin_core::Arch::Aarch64,
        requires: vec!["web".to_owned(), "cap:log >= 2 or other".to_owned()],
        soft: false,
    };
    let asked = request(&ask).unwrap();
    assert_eq!(asked.arch, ordin_core::Arch::Aarch64);
    assert_eq!(
        asked.requires,
        [
            "web".parse::<Expr>().unwrap(),
            "cap:log >= 2 or other".parse().unwrap()
        ]
    );
    assert!(!asked.soft);
    let soft = Ask { soft: true, ..ask };
    assert!(request(&soft).unwrap().soft);
    let wrong = Ask {
        requires: vec!["web".to_owned(), "a b c".to_owned()],
        ..soft
    };
    let why = request(&wrong).unwrap_err();
    assert!(why.starts_with("the requirement \"a b c\": "), "{why}");
}

#[test]
fn a_plan_lists_as_many_signatures_as_a_package_may_carry() {
    // What the verify role reports of a package must fit in a plan.
    assert_eq!(ordin_plan::MAX_SIGNATURES, ordin_archive::MAX_SIGNATURES);
}
