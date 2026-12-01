// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! How a request that can't be met is explained (ORD-211): one snapshot
//! for each common failure, and the limits on a long explanation.

use ordin_solve::Candidate;

use crate::common::c;
use crate::grammar::unsolvable;

fn explain(candidates: &[Candidate], request: &[&str]) -> String {
    unsolvable(candidates, request)
}

#[test]
fn nothing_provides_the_package() {
    insta::assert_snapshot!(explain(&[], &["nginx"]));
    // Nor any package with a facet of that name.
    insta::assert_snapshot!(explain(&[], &["nginx[doc]"]));
}

#[test]
fn no_version_is_new_enough() {
    let cands = [
        c("lib", "1", &[]),
        c("lib", "0.9", &[]),
        c("app", "1", &[("requires", "lib >= 2")]),
    ];
    insta::assert_snapshot!(explain(&cands, &["app"]));
}

#[test]
fn many_versions_are_counted() {
    let mut cands: Vec<Candidate> = ["1", "1.1", "1.2", "1.3", "1.4"]
        .iter()
        .map(|v| c("lib", v, &[]))
        .collect();
    cands.push(c("app", "1", &[("requires", "lib >= 2")]));
    insta::assert_snapshot!(explain(&cands, &["app"]));
}

#[test]
fn two_versions_of_one_package() {
    let cands = [
        c("nginx", "1.26", &[("requires", "libssl >= 3")]),
        c("libssl", "3.5", &[]),
        c("libssl", "1.1", &[]),
    ];
    insta::assert_snapshot!(explain(&cands, &["nginx", "libssl = 1.1"]));
}

#[test]
fn packages_that_conflict() {
    let cands = [
        c(
            "postfix",
            "3",
            &[("provides", "cap:mta"), ("conflicts", "cap:mta")],
        ),
        c(
            "exim",
            "4",
            &[("provides", "cap:mta"), ("conflicts", "cap:mta")],
        ),
    ];
    insta::assert_snapshot!(explain(&cands, &["postfix", "exim"]));
}

#[test]
fn a_package_conflicts_with_a_version() {
    let cands = [
        c("lib", "1", &[]),
        c("app", "1", &[("conflicts", "lib < 2")]),
    ];
    insta::assert_snapshot!(explain(&cands, &["lib", "app"]));
}

#[test]
fn the_request_rules_out_a_package() {
    let cands = [c("aa", "1", &[]), c("bb", "1", &[("requires", "aa")])];
    insta::assert_snapshot!(explain(&cands, &["bb", "not aa"]));
}

#[test]
fn no_alternative_exists() {
    let cands = [c("web", "1", &[("requires", "nginx or apache")])];
    insta::assert_snapshot!(explain(&cands, &["web"]));
}

#[test]
fn a_compound_alternative_fails() {
    let cands = [c("bb", "1", &[])];
    insta::assert_snapshot!(explain(&cands, &["aa or (bb and cc)"]));
}

#[test]
fn no_version_has_the_facet() {
    let cands = [
        c("tool", "2", &[("facets", "runtime*")]),
        c("tool", "1", &[("facets", "runtime*; doc")]),
    ];
    insta::assert_snapshot!(explain(&cands, &["tool[gui]"]));
}

#[test]
fn a_facet_of_a_version_ruled_out() {
    let cands = [
        c("tool", "2", &[("facets", "runtime*; doc")]),
        c("app", "1", &[("requires", "tool < 2")]),
    ];
    insta::assert_snapshot!(explain(&cands, &["app", "tool[doc] >= 2"]));
}

#[test]
fn every_version_with_the_facet_fails() {
    let cands = [
        c(
            "tool",
            "2",
            &[("facets", "runtime*; doc"), ("requires", "gone")],
        ),
        c(
            "tool",
            "1",
            &[("facets", "runtime*; doc"), ("requires", "lib >= 2")],
        ),
        c("lib", "1", &[]),
    ];
    insta::assert_snapshot!(explain(&cands, &["tool[doc]"]));
}

#[test]
fn a_library_symbol_version_is_missing() {
    let cands = [
        c("app", "1", &[("requires", "so:libc.so.6@GLIBC_2.40")]),
        c("libc6", "2.38", &[("provides", "so:libc.so.6@GLIBC_2.38")]),
    ];
    insta::assert_snapshot!(explain(&cands, &["app"]));
}

#[test]
fn a_provided_version_is_too_old() {
    let cands = [
        c("go", "1.20", &[("provides", "cap:go = 1.20")]),
        c("app", "1", &[("requires", "cap:go >= 1.21")]),
    ];
    insta::assert_snapshot!(explain(&cands, &["app"]));
}

#[test]
fn a_conditional_requirement_holds() {
    let cands = [
        c("aa", "1", &[]),
        c("bb", "1", &[]),
        c("cc", "1", &[("requires", "dd if (aa and (bb or ee))")]),
    ];
    insta::assert_snapshot!(explain(&cands, &["cc", "aa", "bb"]));
}

#[test]
fn a_package_for_another_machine() {
    let cands = [
        c("tool", "2", &[("arch", "aarch64")]),
        c("tool", "1", &[("arch", "aarch64")]),
        c("app", "1", &[("requires", "tool[doc]")]),
    ];
    insta::assert_snapshot!(explain(&cands, &["tool"]));
    insta::assert_snapshot!(explain(&cands, &["app"]));
}

#[test]
fn a_requirement_that_cant_be_expressed() {
    let cands = [
        c("tool", "1", &[("facets", "runtime*; doc")]),
        c("app", "1", &[("conflicts", "tool[doc]")]),
    ];
    insta::assert_snapshot!(explain(&cands, &["app"]));
}

#[test]
fn every_version_fails_for_its_own_reason() {
    let cands = [
        c("app", "1", &[("requires", "mid")]),
        c("mid", "1", &[("requires", "lib >= 2")]),
        c("mid", "2", &[("requires", "lib >= 3")]),
        c("lib", "1", &[]),
    ];
    insta::assert_snapshot!(explain(&cands, &["app"]));
}

#[test]
fn a_package_reached_twice_is_explained_once() {
    let cands = [
        c("mid", "1", &[("requires", "base")]),
        c("mid", "2", &[("requires", "base")]),
        c("base", "1", &[("requires", "gone")]),
    ];
    insta::assert_snapshot!(explain(&cands, &["mid"]));
}

#[test]
fn a_long_chain_is_cut() {
    let mut cands: Vec<Candidate> = (0..20)
        .map(|i| {
            c(
                &format!("p{i:02}"),
                "1",
                &[("requires", &format!("p{:02}", i + 1))],
            )
        })
        .collect();
    cands.push(c("p20", "1", &[("requires", "gone")]));
    insta::assert_snapshot!(explain(&cands, &["p00"]));
}

#[test]
fn a_long_explanation_is_cut() {
    let cands: Vec<Candidate> = (0..60)
        .map(|i| {
            c(
                "lib",
                &format!("1.{i}"),
                &[("requires", &format!("gone{i:02}"))],
            )
        })
        .collect();
    let why = explain(&cands, &["lib"]);
    assert_eq!(why.lines().count(), 40, "{why}");
    insta::assert_snapshot!(why);
}
