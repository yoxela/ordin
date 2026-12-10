// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! Every part of the dependency language, mapped onto the solver.

use ordin_core::Arch;
use ordin_plan::{Lock, SoftResult};
use ordin_solve::{Candidate, Error, Request, solve};

use crate::common::{c, check, exprs, facet};

/// Solves `request` and checks the lock.
pub fn run(candidates: &[Candidate], request: &[&str]) -> Lock {
    let lock = solve(candidates, &Request::new(Arch::X86_64, exprs(request)))
        .unwrap_or_else(|e| panic!("{request:?}: {e}"));
    check(&lock, candidates);
    lock
}

/// `name version` of each package in the lock.
pub fn installed(lock: &Lock) -> Vec<String> {
    lock.packages
        .iter()
        .map(|p| format!("{} {}", p.name, p.version))
        .collect()
}

/// The solver's explanation for a request that can't be met.
pub fn unsolvable(candidates: &[Candidate], request: &[&str]) -> String {
    match solve(candidates, &Request::new(Arch::X86_64, exprs(request))) {
        Err(Error::Unsolvable(why)) => why,
        other => panic!("{request:?} should be unsolvable: {other:?}"),
    }
}

#[test]
fn atoms_are_met_by_the_package_or_its_providers() {
    let cands = [
        c(
            "nginx",
            "1.26",
            &[(
                "requires",
                "so:libssl.so.3; cap:web-docs; file:/usr/bin/perl",
            )],
        ),
        c("libssl3", "3.5", &[("provides", "so:libssl.so.3")]),
        c("docs", "1", &[("provides", "cap:web-docs")]),
        c("perl", "5.40", &[("provides", "file:/usr/bin/perl")]),
        c("unrelated", "1", &[]),
    ];
    let lock = run(&cands, &["nginx"]);
    assert_eq!(
        installed(&lock),
        ["docs 1", "libssl3 3.5", "nginx 1.26", "perl 5.40"]
    );
    assert!(lock.choices.is_empty());
    // A package atom is met by a package that provides that name, too.
    let cands = [
        c("new-name", "2", &[("provides", "old-name = 2")]),
        c("app", "1", &[("requires", "old-name >= 2")]),
    ];
    assert_eq!(installed(&run(&cands, &["app"])), ["app 1", "new-name 2"]);
}

#[test]
fn versioned_requirements_need_versioned_provides() {
    let cands = [
        c("go-old", "1", &[("provides", "cap:go")]),
        c("go-new", "1", &[("provides", "cap:go = 1.23")]),
        c("tool", "1", &[("requires", "cap:go >= 1.21")]),
    ];
    assert_eq!(installed(&run(&cands, &["tool"])), ["go-new 1", "tool 1"]);
    let why = unsolvable(&cands[..1], &["cap:go >= 1.21"]);
    assert!(why.contains("cap:go"), "{why}");
}

#[test]
fn every_operator_picks_the_right_version() {
    let cands: Vec<Candidate> = ["1.0", "1.5", "2.0", "2.0~rc1"]
        .iter()
        .map(|v| c("lib", v, &[]))
        .collect();
    for (req, want) in [
        ("lib", "2.0"),
        ("lib = 1.5", "1.5"),
        ("lib != 2.0", "2.0~rc1"),
        ("lib < 1.5", "1.0"),
        ("lib <= 1.5", "1.5"),
        ("lib > 1.5", "2.0"),
        ("lib < 2.0", "2.0~rc1"),
        ("lib ~ 1.0", "1.5"),
    ] {
        assert_eq!(
            installed(&run(&cands, &[req])),
            [format!("lib {want}")],
            "{req}"
        );
    }
}

#[test]
fn facets_are_selected_when_asked_for() {
    let cands = [
        c("nginx", "1.26", &[("facets", "runtime*; doc; man")]),
        c("nginx", "1.20", &[("facets", "runtime*")]),
        c("app", "1", &[("requires", "nginx[doc,man]")]),
    ];
    let lock = run(&cands, &["app"]);
    let nginx = lock
        .packages
        .iter()
        .find(|p| p.name.as_str() == "nginx")
        .unwrap();
    assert_eq!(nginx.version.to_string(), "1.26");
    assert_eq!(
        nginx.facets,
        [facet("doc"), facet("man"), facet("runtime")].into()
    );
    // Without the request, only the default facet.
    let lock = run(&cands, &["nginx"]);
    assert_eq!(lock.packages[0].facets, [facet("runtime")].into());
    // A facet only an older version has picks that version.
    let cands = [
        c("tool", "2", &[("facets", "runtime*")]),
        c("tool", "1", &[("facets", "runtime*; legacy")]),
    ];
    assert_eq!(installed(&run(&cands, &["tool[legacy]"])), ["tool 1"]);
    // A facet no version has can't be met.
    let why = unsolvable(&cands, &["tool[gui]"]);
    assert!(why.contains("tool[gui]"), "{why}");
    // Providers have no facets.
    let cands = [c("other", "1", &[("provides", "tool")])];
    assert!(unsolvable(&cands, &["tool[doc]"]).contains("tool[doc]"));
}

#[test]
fn and_or_and_nested_alternatives() {
    let cands = [
        c("aa", "1", &[("conflicts", "zz")]),
        c("bb", "1", &[]),
        c("cc", "1", &[]),
        c("dd", "1", &[]),
        c("zz", "1", &[]),
    ];
    assert_eq!(installed(&run(&cands, &["aa and bb"])), ["aa 1", "bb 1"]);
    let lock = run(&cands, &["zz", "aa or (bb and cc)"]);
    assert_eq!(installed(&lock), ["bb 1", "cc 1", "zz 1"]);
    assert_eq!(lock.choices.len(), 1);
    assert_eq!(lock.choices[0].chose.to_string(), "bb and cc");
    assert_eq!(lock.choices[0].reason.as_str(), "fallback");
    // Parentheses that only group the same operator are flattened.
    let lock = run(&cands, &["zz", "aa or (dd or cc)"]);
    assert_eq!(installed(&lock), ["dd 1", "zz 1"]);
}

#[test]
fn not_and_conflicts_exclude_every_provider() {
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
        c("wants-both", "1", &[("requires", "postfix; exim")]),
        c("no-exim", "1", &[("requires", "cap:mta and not exim")]),
    ];
    // A package never conflicts with itself, so either MTA installs alone.
    assert_eq!(installed(&run(&cands, &["postfix"])), ["postfix 3"]);
    // Two that both provide the atom they conflict with can't be together.
    let why = unsolvable(&cands, &["wants-both"]);
    assert!(why.contains("postfix") && why.contains("exim"), "{why}");
    assert_eq!(
        installed(&run(&cands, &["no-exim"])),
        ["no-exim 1", "postfix 3"]
    );
    // A conflict on a version range leaves the others.
    let cands = [
        c("lib", "1", &[]),
        c("lib", "2", &[]),
        c(
            "app",
            "1",
            &[("conflicts", "lib >= 2"), ("requires", "lib")],
        ),
    ];
    assert_eq!(installed(&run(&cands, &["app"])), ["app 1", "lib 1"]);
    // `not` over `and` is an `or` of `not`s, recorded as branches.
    let cands = [c("aa", "1", &[]), c("bb", "1", &[])];
    let lock = run(&cands, &["aa", "not (aa and bb)"]);
    assert_eq!(installed(&lock), ["aa 1"]);
    assert_eq!(lock.choices[0].requires.to_string(), "not aa or not bb");
    assert_eq!(lock.choices[0].chose.to_string(), "not bb");
    // `not` over `or` excludes each.
    assert!(unsolvable(&cands, &["aa", "not (aa or bb)"]).contains("aa"));
    // A double negation is the atom.
    assert_eq!(installed(&run(&cands, &["not not bb"])), ["bb 1"]);
}

#[test]
fn conditional_requirements_apply_only_when_their_condition_holds() {
    let cands = [
        c("systemd", "257", &[]),
        c("units", "1", &[]),
        c("app", "1", &[("requires", "units if systemd")]),
        c("app-docs", "1", &[]),
    ];
    assert_eq!(installed(&run(&cands, &["app"])), ["app 1"]);
    assert_eq!(
        installed(&run(&cands, &["app", "systemd"])),
        ["app 1", "systemd 257", "units 1"]
    );
    // A condition over several atoms.
    let cands = [
        c("aa", "1", &[]),
        c("bb", "1", &[]),
        c("extra", "1", &[]),
        c("app", "1", &[("requires", "extra if aa and bb")]),
    ];
    assert_eq!(installed(&run(&cands, &["app", "aa"])), ["aa 1", "app 1"]);
    assert_eq!(
        installed(&run(&cands, &["app", "aa", "bb"])),
        ["aa 1", "app 1", "bb 1", "extra 1"]
    );
    // A condition with `not` is written as an alternative: `extra if not
    // aa` is `extra or aa`.
    let cands = [
        c("aa", "1", &[]),
        c("extra", "1", &[]),
        c("app", "1", &[("requires", "extra if not aa")]),
    ];
    assert_eq!(installed(&run(&cands, &["app"])), ["app 1", "extra 1"]);
    assert_eq!(installed(&run(&cands, &["app", "aa"])), ["aa 1", "app 1"]);
    // So is a requirement that needs a constraint: `not bb if aa`.
    let cands = [
        c("aa", "1", &[]),
        c("bb", "1", &[]),
        c("app", "1", &[("requires", "not bb if aa")]),
    ];
    assert!(unsolvable(&cands, &["app", "aa", "bb"]).contains("bb"));
    assert_eq!(installed(&run(&cands, &["app", "bb"])), ["app 1", "bb 1"]);
    // The negation of a conditional: `not (aa if bb)` is `bb and not aa`.
    assert_eq!(installed(&run(&cands, &["not (aa if bb)"])), ["bb 1"]);
}

#[test]
fn a_conditional_with_alternatives_is_recorded_only_when_it_applies() {
    let cands = [
        c("aa", "1", &[]),
        c("bb", "1", &[]),
        c("cc", "1", &[]),
        c("app", "1", &[("requires", "(bb or cc) if aa")]),
    ];
    assert!(run(&cands, &["app"]).choices.is_empty());
    let lock = run(&cands, &["app", "aa"]);
    assert_eq!(lock.choices.len(), 1);
    assert_eq!(lock.choices[0].chose.to_string(), "bb");
    // Nested conditions combine.
    let cands = [
        c("aa", "1", &[]),
        c("bb", "1", &[]),
        c("cc", "1", &[]),
        c("app", "1", &[("requires", "(cc if bb) if aa")]),
    ];
    assert_eq!(installed(&run(&cands, &["app", "aa"])), ["aa 1", "app 1"]);
    assert_eq!(
        installed(&run(&cands, &["app", "aa", "bb"])),
        ["aa 1", "app 1", "bb 1", "cc 1"]
    );
    // A facet in a condition.
    let cands = [
        c("aa", "1", &[("facets", "runtime*; doc; man")]),
        c("extra", "1", &[]),
        c("app", "1", &[("requires", "extra if aa[doc,man]")]),
    ];
    assert_eq!(
        installed(&run(&cands, &["app", "aa[doc]"])),
        ["aa 1", "app 1"]
    );
    assert_eq!(
        installed(&run(&cands, &["app", "aa[doc,man]"])),
        ["aa 1", "app 1", "extra 1"]
    );
}

#[test]
fn facets_under_not_exclude_the_package() {
    let cands = [
        c("aa", "1", &[("facets", "runtime*; doc")]),
        c("app", "2", &[("conflicts", "aa[doc]")]),
        c("app", "1", &[]),
    ];
    // app 2 can't be installed, so app 1 is.
    assert_eq!(installed(&run(&cands, &["app"])), ["app 1"]);
    let why = unsolvable(&cands, &["app >= 2"]);
    assert!(why.contains("facets, which can't be excluded"), "{why}");
    // In the request, it is an error.
    assert_eq!(
        solve(&cands, &Request::new(Arch::X86_64, exprs(&["not aa[doc]"]))),
        Err(Error::Unsolvable(
            "the request: 'not aa[doc]' names facets, which can't be excluded".to_owned()
        ))
    );
    // Also inside a branch.
    let cands = [
        c("aa", "1", &[("facets", "runtime*; doc")]),
        c("bb", "1", &[]),
    ];
    let lock = run(&cands, &["bb or (aa and not aa[doc])"]);
    assert_eq!(installed(&lock), ["bb 1"]);
}

#[test]
fn only_packages_for_the_machine_are_installed() {
    let cands = [
        c("tool", "2", &[("arch", "aarch64")]),
        c("tool", "1", &[]),
        c("data", "1", &[("arch", "noarch")]),
    ];
    assert_eq!(
        installed(&run(&cands, &["tool", "data"])),
        ["data 1", "tool 1"]
    );
    let why = unsolvable(&cands, &["tool >= 2"]);
    assert!(why.contains("tool 2 is built for aarch64"), "{why}");
    let lock = solve(&cands, &Request::new(Arch::Aarch64, exprs(&["tool"]))).unwrap();
    assert_eq!(installed(&lock), ["tool 2"]);
    check(&lock, &cands);
    assert_eq!(
        solve(&cands, &Request::new(Arch::Noarch, exprs(&["tool"]))),
        Err(Error::Noarch)
    );
}

#[test]
fn what_nothing_provides_is_named() {
    let why = unsolvable(
        &[c("app", "1", &[("requires", "cap:missing >= 2")])],
        &["app"],
    );
    assert!(why.contains("cap:missing >= 2"), "{why}");
    assert!(unsolvable(&[], &["nothing"]).contains("nothing"));
    // A requirement nothing meets, as one alternative among others.
    let cands = [c("bb", "1", &[])];
    let lock = run(&cands, &["aa or bb"]);
    assert_eq!(lock.choices[0].reason.as_str(), "only");
}

#[test]
fn a_condition_doesnt_hold_without_its_atom() {
    // resolvo alone would treat `pb if pa >= 2` as holding when no pa is
    // installed; nothing installed is the solution here.
    let cands = [c("pa", "1", &[("requires", "pz")]), c("pa", "2", &[])];
    let lock = run(&cands, &["pa or (pa if pa)", "(pb if pa >= 2) or pa < 2"]);
    assert!(lock.packages.is_empty());
    // A package's own provides never make its condition hold.
    let cands = [
        c(
            "pa",
            "1",
            &[("provides", "cap:xa"), ("requires", "pb if cap:xa")],
        ),
        c("pb", "1", &[]),
    ];
    assert_eq!(installed(&run(&cands, &["pa"])), ["pa 1"]);
    let cands = [c("pa", "1", &[("requires", "pb if pa")])];
    assert_eq!(installed(&run(&cands, &["pa"])), ["pa 1"]);
}

#[test]
fn a_default_facet_meets_a_condition() {
    let cands = [
        c("aa", "1", &[("facets", "runtime*; doc")]),
        c("extra", "1", &[]),
        c("app", "1", &[("requires", "extra if aa[runtime]")]),
    ];
    assert_eq!(installed(&run(&cands, &["app"])), ["app 1"]);
    assert_eq!(
        installed(&run(&cands, &["app", "aa"])),
        ["aa 1", "app 1", "extra 1"]
    );
}

#[test]
fn a_conflict_the_solver_cant_explain_is_still_unsolvable() {
    // resolvo's explanation of this asserts in debug builds; the request
    // still can't be met, and says so.
    let cands = [
        c("pa", "1", &[("requires", "pc or pd")]),
        c("pc", "1", &[]),
        c("pd", "1", &[]),
    ];
    assert!(matches!(
        solve(
            &cands,
            &Request::new(Arch::X86_64, exprs(&["pb if pa", "pa"]))
        ),
        Err(Error::Unsolvable(_))
    ));
}

/// `extra if` a condition of `n` `and`ed pairs, which expands to 2ⁿ
/// groups.
fn pairs(n: usize) -> String {
    let parts: Vec<String> = (0..n).map(|i| format!("(a{i} or b{i})")).collect();
    format!("extra if {}", parts.join(" and "))
}

#[test]
fn a_condition_too_large_to_expand_becomes_an_alternative() {
    let cands = [c("extra", "1", &[])];
    // 64 groups: a condition, which doesn't hold, so nothing is installed.
    let lock = run(&cands, &[&pairs(6)]);
    assert!(lock.packages.is_empty() && lock.choices.is_empty());
    // 128: `extra or not (…)`, an alternative, which takes extra.
    let lock = run(&cands, &[&pairs(7)]);
    assert_eq!(installed(&lock), ["extra 1"]);
    assert_eq!(lock.choices.len(), 1);
    // The conditions around a requirement count too: 2 × 64.
    let nested = format!("({}) if (zz or yy)", pairs(6));
    let cands = [c("extra", "1", &[]), c("zz", "1", &[])];
    let lock = run(&cands, &["zz", &nested]);
    assert_eq!(installed(&lock), ["extra 1", "zz 1"]);
    // A branch's own conditions start again from one.
    let branch = format!("qq or (zz and ({}))", pairs(6));
    let lock = run(&cands, &[&format!("({branch}) if (zz or yy)"), "zz"]);
    assert_eq!(installed(&lock), ["zz 1"]);
}

#[test]
fn a_facet_can_be_an_alternative() {
    let cands = [
        c("aa", "1", &[("facets", "runtime*; doc")]),
        c("bb", "1", &[]),
    ];
    let lock = run(&cands, &["aa[doc] or bb"]);
    assert_eq!(installed(&lock), ["aa 1"]);
    assert_eq!(lock.choices[0].chose.to_string(), "aa");
    assert_eq!(lock.choices[0].reason.as_str(), "order");
    assert_eq!(
        lock.packages[0].facets,
        [facet("doc"), facet("runtime")].into()
    );
}

#[test]
fn an_explanation_shows_branches() {
    let why = unsolvable(&[c("bb", "1", &[])], &["aa or (bb and cc)"]);
    assert!(why.contains("(bb and cc)"), "{why}");
}

#[test]
fn a_conditional_choice_is_recorded_only_while_its_condition_holds() {
    // bb is installed anyway, so the alternatives are met; the condition
    // isn't, so there is no choice.
    let cands = [
        c("aa", "1", &[]),
        c("bb", "1", &[]),
        c("cc", "1", &[]),
        c("dd", "1", &[]),
        c("app", "1", &[("requires", "(bb or cc) if (aa or dd)")]),
    ];
    assert!(run(&cands, &["app", "bb"]).choices.is_empty());
    // Either atom of an `or` condition makes it hold.
    for other in ["aa", "dd"] {
        let lock = run(&cands, &["app", "bb", other]);
        assert_eq!(lock.choices.len(), 1, "{other}");
        assert_eq!(lock.choices[0].chose.to_string(), "bb");
        assert_eq!(lock.choices[0].reason.as_str(), "order");
    }
}

#[test]
fn an_alternative_with_several_facets_needs_them_all() {
    let cands = [
        c("aa", "1", &[("facets", "runtime*; doc")]),
        c("bb", "1", &[]),
    ];
    let lock = run(&cands, &["aa[doc,man] or bb"]);
    assert_eq!(installed(&lock), ["bb 1"]);
    assert_eq!(lock.choices[0].chose.to_string(), "bb");
}

#[test]
fn a_constraint_inside_a_condition_is_kept() {
    // `not (aa if bb)` is `bb and not aa`; it needs a constraint, so the
    // conditional around it is written as an alternative.
    let cands = [c("aa", "1", &[]), c("bb", "1", &[]), c("cc", "1", &[])];
    let why = unsolvable(&cands, &["cc", "aa", "(not (aa if bb)) if cc"]);
    assert!(why.contains("aa"), "{why}");
    assert_eq!(
        installed(&run(&cands, &["cc", "(not (aa if bb)) if cc"])),
        ["bb 1", "cc 1"]
    );
}

#[test]
fn explanations_name_versions_and_constraints() {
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
    let why = unsolvable(&cands, &["postfix", "exim"]);
    assert!(why.contains("postfix 3") && why.contains("exim 4"), "{why}");
    let cands = [
        c("lib", "1", &[]),
        c("app", "1", &[("requires", "lib >= 2")]),
    ];
    let why = unsolvable(&cands, &["app"]);
    assert!(why.contains("lib >= 2"), "{why}");
    let cands = [c("app", "1", &[("requires", "pz")])];
    let why = unsolvable(&cands, &["app"]);
    assert!(why.contains("app 1 requires pz"), "{why}");
}

#[test]
fn an_and_condition_needs_both_sides() {
    let cands = [
        c("aa", "1", &[]),
        c("bb", "1", &[]),
        c("cc", "1", &[]),
        c("dd", "1", &[]),
        c("app", "1", &[("requires", "(bb or cc) if aa and dd")]),
    ];
    assert!(run(&cands, &["app", "bb", "aa"]).choices.is_empty());
    assert_eq!(run(&cands, &["app", "bb", "aa", "dd"]).choices.len(), 1);
}

#[test]
fn a_condition_over_many_providers_stays_shallow() {
    // 60,000 providers of one atom: its condition is a balanced tree, so
    // building and measuring it doesn't overflow the stack.
    let mut cands: Vec<Candidate> = (0..60_000)
        .map(|i| c(&format!("p{i:05}"), "1", &[("provides", "cap:many")]))
        .collect();
    cands.push(c("extra", "1", &[]));
    cands.push(c("app", "1", &[("requires", "extra if cap:many")]));
    // Too many groups for a condition, so it is `extra or not cap:many`.
    let lock = run(&cands, &["app"]);
    assert_eq!(installed(&lock), ["app 1", "extra 1"]);
}

/// The packages on which resolvo 0.12.2 dropped a conditional requirement
/// and returned an invalid solution (resolvo#316, fixed in 0.13.0), as
/// proptest shrank them.
/// `cap:xb` can't be met: only `pd` provides it, `pd` needs `pa`, and `pa`
/// conflicts with `cap:xb`.
fn dropped() -> Vec<Candidate> {
    vec![
        c("pa", "1", &[("conflicts", "not (not (cap:xb))")]),
        c("pb", "1", &[]),
        c("pc", "1", &[("provides", "cap:xa")]),
        c(
            "pc",
            "2",
            &[
                ("conflicts", "(pa) if ((pa) and (pa))"),
                ("supplements", "not ((pa) and (pa))"),
            ],
        ),
        c(
            "pd",
            "1",
            &[
                ("provides", "cap:xb"),
                ("requires", "((pa) or (pa)) and (pa)"),
            ],
        ),
    ]
}

#[test]
fn a_condition_resolvo_drops_is_caught() {
    // `pc` is required, so `cap:xb` is too, and nothing can meet it.
    let mut r = Request::new(
        Arch::X86_64,
        exprs(&["(cap:xb) if (pc)", "((pa) if (pa)) or (pa < 2)", "pc"]),
    );
    r.soft = false;
    let got = solve(&dropped(), &r);
    assert!(matches!(got, Err(Error::Unsolvable(_))), "{got:?}");
}

#[test]
fn a_supplement_never_breaks_the_request() {
    // Without `pc` the request holds, so `pc`, which supplements, must
    // stay out.
    let lock = solve(
        &dropped(),
        &Request::new(
            Arch::X86_64,
            exprs(&["(cap:xb) if (pc)", "((pa) if (pa)) or (pa < 2)"]),
        ),
    )
    .unwrap();
    check(&lock, &dropped());
    assert!(lock.packages.is_empty(), "{:?}", lock.packages);
    let results: Vec<_> = lock
        .soft
        .iter()
        .map(|s| (s.by.as_str(), s.result))
        .collect();
    assert_eq!(results, [("pc", SoftResult::Conflicts)]);
}
