// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! Which conditions resolvo's conditional requirements can carry.
//!
//! A wrong answer here is invisible in a lock: the condition is lowered the
//! other way, the lock is checked, and a broken one is solved again with
//! the condition written out. So the function is tested on its own.

use ordin_depexpr::Expr;

use super::constrains;

fn e(text: &str) -> Expr {
    text.parse().unwrap_or_else(|err| panic!("{text}: {err:?}"))
}

#[test]
fn an_atom_constrains_only_under_not() {
    assert!(!constrains(&e("lib"), true));
    assert!(constrains(&e("lib"), false));
}

#[test]
fn not_turns_the_question_around() {
    assert!(constrains(&e("not lib"), true));
    assert!(!constrains(&e("not lib"), false));
    assert!(!constrains(&e("not (not lib)"), true));
}

#[test]
fn a_group_constrains_as_its_members_do() {
    assert!(constrains(&e("app and not lib"), true));
    assert!(!constrains(&e("app and lib"), true));
    assert!(!constrains(&e("app or not lib"), true));
    assert!(constrains(&e("app or lib"), false));
}

#[test]
fn a_negated_if_constrains_through_either_side() {
    // `not (a if b)` is `b and not a`: either side can add a constraint.
    assert!(constrains(&e("app if lib"), false));
    assert!(constrains(&e("(not app) if (not lib)"), false));
    assert!(!constrains(&e("(not app) if lib"), false));
    // Unnegated, an `if` is a conditional requirement of its own.
    assert!(!constrains(&e("(not app) if (not lib)"), true));
}
