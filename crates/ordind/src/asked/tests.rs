// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

use ordin_core::{Arch, Digest};
use ordin_plan::{Package, Policy};

use super::*;

/// A lock of `request` on aarch64, installing `packages`.
fn lock(request: &[&str], packages: &[&str]) -> Lock {
    Lock {
        arch: Arch::Aarch64,
        request: request.iter().map(|r| r.parse().unwrap()).collect(),
        snapshot: None,
        policy: Policy::default(),
        packages: packages
            .iter()
            .map(|p| Package {
                name: p.parse().unwrap(),
                version: "1.0-1".parse().unwrap(),
                arch: Arch::Noarch,
                manifest: Digest::blake3(p.as_bytes()),
                facets: ["runtime".parse().unwrap()].into(),
            })
            .collect(),
        choices: Vec::new(),
        soft: Vec::new(),
    }
}

fn names(list: &[&str]) -> BTreeSet<PackageName> {
    list.iter().map(|n| n.parse().unwrap()).collect()
}

fn strings(list: &[&str]) -> Vec<String> {
    list.iter().map(|s| (*s).to_owned()).collect()
}

/// What installing `list` asks of `lock`.
fn install_of(lock: &Lock, list: &[&str]) -> Result<Asked, AskError> {
    asked(lock, &request(&ordin_api::Plan::Install(strings(list)))?)
}

#[test]
fn a_request_is_recorded_as_a_plan_records_it() {
    let Request::Install(add) = request(&ordin_api::Plan::Install(strings(&[
        "nginx",
        "curl",
        "openssh-server>=9",
        "curl",
    ])))
    .unwrap() else {
        panic!("an install should be an install");
    };
    let texts: Vec<String> = add.iter().map(ToString::to_string).collect();
    assert_eq!(texts, strings(&["curl", "nginx", "openssh-server >= 9"]));
    let names_given: Vec<PackageName> = ["zsh", "curl", "zsh"]
        .iter()
        .map(|n| n.parse().unwrap())
        .collect();
    assert_eq!(
        request(&ordin_api::Plan::Remove(names_given.clone())).unwrap(),
        Request::Remove(names(&["curl", "zsh"]))
    );
    assert_eq!(
        request(&ordin_api::Plan::Update(names_given)).unwrap(),
        Request::Update(names(&["curl", "zsh"]))
    );
    assert_eq!(
        request(&ordin_api::Plan::Update(Vec::new())).unwrap(),
        Request::Update(BTreeSet::new())
    );
}

#[test]
fn install_adds_what_isnt_asked_already_on_the_installed_machine() {
    let installed = lock(
        &["nginx", "openssh-server >= 9"],
        &["nginx", "openssh-server", "libc"],
    );
    let asked = install_of(
        &installed,
        &[
            "curl",
            "nginx",
            "openssh-server>=9",
            "curl",
            "cap:http-server",
        ],
    )
    .unwrap();
    assert_eq!(
        asked.ask,
        Ask {
            arch: Arch::Aarch64,
            // The new ones as the request sorts them.
            requires: strings(&["nginx", "openssh-server >= 9", "cap:http-server", "curl"]),
            soft: true,
        }
    );
    assert!(asked.free.is_empty());
}

#[test]
fn install_refuses_what_isnt_an_expression_or_nothing() {
    let installed = lock(&["nginx"], &["nginx"]);
    let e = install_of(&installed, &["curl", "not a thing ("]).unwrap_err();
    let AskError::Expression { text, why } = &e else {
        panic!("{e:?}");
    };
    assert_eq!(text, "not a thing (");
    assert!(!why.is_empty());
    assert!(
        e.to_string()
            .starts_with("\"not a thing (\" isn't a dependency expression: "),
        "{e}"
    );
    let e = install_of(&installed, &[]).unwrap_err();
    assert_eq!(e.to_string(), "install needs something to install");
}

#[test]
fn remove_drops_only_the_requirements_that_are_the_package_alone() {
    let installed = lock(
        &[
            "nginx",
            "nginx[doc] >= 1.2",
            "nginx or apache2",
            "curl",
            "cap:http-server",
        ],
        &["nginx", "curl", "apache2"],
    );
    let one = asked(&installed, &Request::Remove(names(&["nginx"]))).unwrap();
    // In the lock's order.
    assert_eq!(
        one.ask.requires,
        strings(&["nginx or apache2", "curl", "cap:http-server"])
    );
    assert_eq!(one.ask.arch, Arch::Aarch64);
    assert!(one.ask.soft);
    assert!(one.free.is_empty());
    let both = asked(&installed, &Request::Remove(names(&["nginx", "curl"]))).unwrap();
    assert_eq!(
        both.ask.requires,
        strings(&["nginx or apache2", "cap:http-server"])
    );
}

#[test]
fn remove_and_update_refuse_what_isnt_installed() {
    let installed = lock(&["nginx"], &["nginx", "libc"]);
    let e = asked(
        &installed,
        &Request::Remove(names(&["nginx", "zsh", "curl"])),
    )
    .unwrap_err();
    assert_eq!(
        e,
        AskError::NotInstalled(names(&["curl", "zsh"]).into_iter().collect())
    );
    assert_eq!(e.to_string(), "not installed: curl, zsh");
    let e = asked(&installed, &Request::Update(names(&["zsh"]))).unwrap_err();
    assert_eq!(e.to_string(), "not installed: zsh");
    let e = asked(&installed, &Request::Remove(names(&[]))).unwrap_err();
    assert_eq!(e.to_string(), "remove needs a package to remove");
}

#[test]
fn update_frees_the_packages_named_or_every_one() {
    let installed = lock(&["nginx", "curl"], &["nginx", "curl", "libc"]);
    let some = asked(&installed, &Request::Update(names(&["libc"]))).unwrap();
    assert_eq!(some.ask.requires, strings(&["nginx", "curl"]));
    assert_eq!(some.free, names(&["libc"]));
    let all = asked(&installed, &Request::Update(names(&[]))).unwrap();
    assert_eq!(all.ask.requires, strings(&["nginx", "curl"]));
    assert_eq!(all.free, names(&["curl", "libc", "nginx"]));
}

#[test]
fn what_a_removal_still_installs_is_still_needed() {
    let answer = lock(&["curl"], &["curl", "libc", "nginx"]);
    assert_eq!(
        still_needed(&answer, &names(&["nginx", "zsh", "libc"])),
        names(&["libc", "nginx"]).into_iter().collect::<Vec<_>>()
    );
    assert!(still_needed(&answer, &names(&["zsh"])).is_empty());
}
