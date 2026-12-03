// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! Recommends and supplements (ORD-213): installed when they can be,
//! never at the cost of a hard choice, and each recorded with what came of
//! it.

use ordin_core::Arch;
use ordin_plan::{Chosen, Lock, Reason, Soft, SoftKind, SoftResult};
use ordin_solve::{Candidate, Request, solve};

use crate::common::{c, check, exprs};
use crate::grammar::installed;

fn resolve(candidates: &[Candidate], request: &[&str]) -> Lock {
    let lock = solve(candidates, &Request::new(Arch::X86_64, exprs(request)))
        .unwrap_or_else(|e| panic!("{request:?}: {e}"));
    check(&lock, candidates);
    lock
}

fn soft(by: &str, kind: SoftKind, requires: &str, result: SoftResult) -> Soft {
    Soft {
        by: by.parse().unwrap(),
        kind,
        requires: requires.parse().unwrap(),
        result,
    }
}

use SoftKind::{Recommends, Supplements};
use SoftResult::{Conflicts, Installed, Missing};

#[test]
fn a_recommend_is_installed_when_it_can_be() {
    let cands = [
        c("app", "1", &[("recommends", "app-doc; gone; app-extra")]),
        c("app-doc", "1", &[("requires", "lib")]),
        c("lib", "1", &[]),
        c("app-extra", "1", &[("requires", "missing-lib")]),
    ];
    let lock = resolve(&cands, &["app"]);
    assert_eq!(installed(&lock), ["app 1", "app-doc 1", "lib 1"]);
    assert_eq!(
        lock.soft,
        [
            soft("app", Recommends, "app-doc", Installed),
            soft("app", Recommends, "app-extra", Missing),
            soft("app", Recommends, "gone", Missing),
        ]
    );
}

#[test]
fn a_recommend_never_changes_a_hard_choice() {
    let cands = [
        c(
            "web",
            "1",
            &[("requires", "nginx or apache"), ("recommends", "mod-php")],
        ),
        c("nginx", "1", &[("conflicts", "apache")]),
        c("apache", "1", &[]),
        c("mod-php", "1", &[("requires", "apache")]),
        // A newer lib would be needed, but the hard requirement holds lib 1.
        c(
            "tool",
            "1",
            &[("requires", "lib = 1"), ("recommends", "plugin")],
        ),
        c("plugin", "1", &[("requires", "lib >= 2")]),
        c("lib", "1", &[]),
        c("lib", "2", &[]),
        // An older libc would meet the recommend, but the hard solution
        // chose the newest, which stays.
        c(
            "shell",
            "1",
            &[("requires", "libc"), ("recommends", "old-plugin")],
        ),
        c("old-plugin", "1", &[("requires", "libc < 2")]),
        c("libc", "1", &[]),
        c("libc", "2", &[]),
    ];
    let lock = resolve(&cands, &["web", "tool", "shell"]);
    assert_eq!(
        installed(&lock),
        ["lib 1", "libc 2", "nginx 1", "shell 1", "tool 1", "web 1"]
    );
    assert_eq!(
        lock.soft,
        [
            soft("shell", Recommends, "old-plugin", Conflicts),
            soft("tool", Recommends, "plugin", Conflicts),
            soft("web", Recommends, "mod-php", Conflicts),
        ]
    );
}

#[test]
fn one_recommend_that_fails_doesnt_stop_the_others() {
    let cands = [
        c("app", "1", &[("recommends", "bad; good; also-good")]),
        c("bad", "1", &[("conflicts", "app")]),
        c("good", "1", &[]),
        c("also-good", "1", &[]),
    ];
    let lock = resolve(&cands, &["app"]);
    assert_eq!(installed(&lock), ["also-good 1", "app 1", "good 1"]);
    assert_eq!(
        lock.soft,
        [
            soft("app", Recommends, "also-good", Installed),
            soft("app", Recommends, "bad", Conflicts),
            soft("app", Recommends, "good", Installed),
        ]
    );
}

#[test]
fn a_recommend_already_met_isnt_recorded() {
    let cands = [
        c(
            "app",
            "1",
            &[("requires", "lib"), ("recommends", "lib; cap:tls")],
        ),
        c("lib", "1", &[("provides", "cap:tls")]),
    ];
    let lock = resolve(&cands, &["app"]);
    assert_eq!(installed(&lock), ["app 1", "lib 1"]);
    assert!(lock.soft.is_empty(), "{:?}", lock.soft);
}

#[test]
fn a_supplement_installs_its_package_when_what_it_names_is_present() {
    let cands = [
        c("nginx", "1", &[]),
        c("nginx-lang-fr", "1", &[("supplements", "nginx")]),
        c("postfix-lang-fr", "1", &[("supplements", "postfix")]),
        // Something else provides the name; the package itself is wanted.
        c("aa-lang", "1", &[("provides", "nginx-lang-fr")]),
    ];
    let lock = resolve(&cands, &["nginx"]);
    assert_eq!(installed(&lock), ["nginx 1", "nginx-lang-fr 1"]);
    assert_eq!(
        lock.soft,
        [soft("nginx-lang-fr", Supplements, "nginx", Installed)]
    );
    // A supplementing package installed already isn't recorded.
    let lock = resolve(&cands, &["nginx", "nginx-lang-fr = 1"]);
    assert_eq!(installed(&lock), ["nginx 1", "nginx-lang-fr 1"]);
    assert!(lock.soft.is_empty(), "{:?}", lock.soft);
}

#[test]
fn a_supplement_that_cant_be_installed_is_recorded() {
    let cands = [
        c("nginx", "1", &[("conflicts", "nginx-bad")]),
        c("nginx-bad", "1", &[("supplements", "nginx")]),
        c(
            "nginx-broken",
            "1",
            &[("supplements", "nginx"), ("requires", "gone")],
        ),
    ];
    let lock = resolve(&cands, &["nginx"]);
    assert_eq!(installed(&lock), ["nginx 1"]);
    assert_eq!(
        lock.soft,
        [
            soft("nginx-bad", Supplements, "nginx", Conflicts),
            soft("nginx-broken", Supplements, "nginx", Missing),
        ]
    );
}

#[test]
fn a_supplement_is_read_from_the_version_the_solver_tries_first() {
    let cands = [
        c("nginx", "1", &[]),
        // Only the older version supplements nginx, so nothing is wished.
        c("lang", "2", &[]),
        c("lang", "1", &[("supplements", "nginx")]),
        // The version for this machine is the one read.
        c(
            "driver",
            "2",
            &[("arch", "aarch64"), ("supplements", "nginx")],
        ),
        c("driver", "1", &[]),
        // Of two builds of one version, the higher priority.
        c(
            "tools",
            "1",
            &[
                ("priority", "5"),
                ("manifest", "tools-b"),
                ("supplements", "nginx"),
            ],
        ),
        c("tools", "1", &[("priority", "1"), ("manifest", "tools-a")]),
    ];
    let lock = resolve(&cands, &["nginx"]);
    assert_eq!(installed(&lock), ["nginx 1", "tools 1"]);
    assert_eq!(lock.soft, [soft("tools", Supplements, "nginx", Installed)]);
}

#[test]
fn soft_dependencies_follow_what_they_install() {
    let cands = [
        c("app", "1", &[("recommends", "mid")]),
        c("mid", "1", &[("recommends", "leaf")]),
        c("leaf", "1", &[]),
        c("leaf-lang", "1", &[("supplements", "leaf and app")]),
    ];
    let lock = resolve(&cands, &["app"]);
    assert_eq!(
        installed(&lock),
        ["app 1", "leaf 1", "leaf-lang 1", "mid 1"]
    );
    assert_eq!(
        lock.soft,
        [
            soft("app", Recommends, "mid", Installed),
            soft("leaf-lang", Supplements, "leaf and app", Installed),
            soft("mid", Recommends, "leaf", Installed),
        ]
    );
}

#[test]
fn a_recommend_may_add_a_facet_and_records_its_choice() {
    let cands = [
        c(
            "app",
            "1",
            &[
                ("facets", "runtime*; doc"),
                ("recommends", "app[doc]; postfix or exim"),
            ],
        ),
        c("postfix", "1", &[]),
        c("exim", "1", &[]),
    ];
    let lock = resolve(&cands, &["app"]);
    assert_eq!(installed(&lock), ["app 1", "postfix 1"]);
    assert_eq!(
        lock.packages[0].facets,
        ["doc", "runtime"]
            .iter()
            .map(|f| f.parse().unwrap())
            .collect()
    );
    assert_eq!(lock.choices.len(), 1);
    assert_eq!(lock.choices[0].by, Some("app".parse().unwrap()));
    assert_eq!(
        lock.choices[0].chose,
        Chosen::Package("postfix".parse().unwrap())
    );
    assert_eq!(lock.choices[0].reason, Reason::Order);
    assert_eq!(
        lock.soft,
        [
            soft("app", Recommends, "app[doc]", Installed),
            soft("app", Recommends, "postfix or exim", Installed),
        ]
    );
    // The lock is valid in its format.
    let bytes = lock.to_canonical_bytes().unwrap();
    assert_eq!(Lock::from_bytes(&bytes).unwrap().0, lock);
}

/// `addon` alone would take over `cap:web` from `lib`, a hard choice, so it
/// is skipped. `zz` needs both, and brings it in after all. `gone` makes the
/// trial of every wish at once fail.
fn skipped_then_installed(fields: &[(&str, &str)], addon: &[(&str, &str)]) -> Vec<Candidate> {
    let mut app = vec![("requires", "cap:web")];
    app.extend(fields);
    let mut extra = vec![("provides", "cap:web")];
    extra.extend(addon);
    vec![
        c("app", "1", &app),
        c("addon", "1", &extra),
        c("lib", "1", &[("provides", "cap:web"), ("priority", "10")]),
        c("zz", "1", &[("requires", "lib; addon")]),
    ]
}

#[test]
fn a_skipped_recommend_another_wish_meets_is_recorded_as_installed() {
    let cands = skipped_then_installed(&[("recommends", "addon; gone; zz")], &[]);
    let lock = resolve(&cands, &["app"]);
    assert_eq!(installed(&lock), ["addon 1", "app 1", "lib 1", "zz 1"]);
    assert_eq!(
        lock.soft,
        [
            soft("app", Recommends, "addon", Installed),
            soft("app", Recommends, "gone", Missing),
            soft("app", Recommends, "zz", Installed),
        ]
    );
}

#[test]
fn a_skipped_supplement_another_wish_installs_is_recorded_as_installed() {
    let cands = skipped_then_installed(&[("recommends", "gone; zz")], &[("supplements", "app")]);
    let lock = resolve(&cands, &["app"]);
    assert_eq!(installed(&lock), ["addon 1", "app 1", "lib 1", "zz 1"]);
    assert_eq!(
        lock.soft,
        [
            soft("addon", Supplements, "app", Installed),
            soft("app", Recommends, "gone", Missing),
            soft("app", Recommends, "zz", Installed),
        ]
    );
}

#[test]
fn a_wish_nothing_else_meets_stays_skipped() {
    // As above, without `zz`: `addon` stays out, and its record says why.
    let cands = skipped_then_installed(&[("recommends", "addon; gone")], &[]);
    let lock = resolve(&cands, &["app"]);
    assert_eq!(installed(&lock), ["app 1", "lib 1"]);
    assert_eq!(
        lock.soft,
        [
            soft("app", Recommends, "addon", Conflicts),
            soft("app", Recommends, "gone", Missing),
        ]
    );
}

#[test]
fn soft_dependencies_can_be_turned_off() {
    let cands = [
        c("app", "1", &[("recommends", "doc")]),
        c("doc", "1", &[]),
        c("lang", "1", &[("supplements", "app")]),
    ];
    let mut request = Request::new(Arch::X86_64, exprs(&["app"]));
    request.soft = false;
    let lock = solve(&cands, &request).unwrap();
    assert_eq!(installed(&lock), ["app 1"]);
    assert!(lock.soft.is_empty());
}
