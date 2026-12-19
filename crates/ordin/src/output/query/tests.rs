// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

use std::path::PathBuf;

use ordin_compose::Listed;
use ordin_core::{Algorithm, Arch, Digest};
use ordin_plan::{Lock, Policy};
use ordin_store::RefName;

use super::*;

fn digest(n: u8) -> Digest {
    Digest::new(Algorithm::Blake3, [n; 32])
}

fn status() -> Status {
    Status {
        root: PathBuf::from("/mnt/\u{1b}x"),
        system: ordin_compose::Status {
            refs: vec![
                (RefName::Current, Some(2)),
                (RefName::Staged, None),
                (RefName::Committed, Some(2)),
                (RefName::Booted, Some(1)),
            ],
            generations: vec![
                Listed {
                    number: 1,
                    record: digest(1),
                    parent: None,
                    lock: digest(2),
                    request: vec!["app".to_owned(), "lib >= 1".to_owned()],
                    packages: 1,
                    image: Some(Digest::new(Algorithm::Sha256, [3; 32])),
                },
                Listed {
                    number: 2,
                    record: digest(4),
                    parent: Some(1),
                    lock: digest(5),
                    request: Vec::new(),
                    packages: 0,
                    image: None,
                },
                Listed {
                    number: 3,
                    record: digest(6),
                    parent: Some(2),
                    lock: digest(5),
                    request: Vec::new(),
                    packages: 2,
                    image: None,
                },
            ],
        },
    }
}

#[test]
fn status_shows_the_refs_and_every_generation() {
    let s = status();
    assert_eq!(
        status_text(&s),
        format!(
            "system /mnt/\\u{{1b}}x\n\
             refs: current 2, staged none, committed 2, booted 1\n\
             3 generations:\n  \
             1 (booted): 1 package\n    \
             request: app, lib >= 1\n    \
             /usr image: {}\n    \
             record: {}\n  \
             2 (current, committed): 0 packages, made from 1\n    \
             request: nothing\n    \
             record: {}\n  \
             3: 2 packages, made from 2\n    \
             request: nothing\n    \
             record: {}\n",
            Digest::new(Algorithm::Sha256, [3; 32]),
            digest(1),
            digest(4),
            digest(6)
        )
    );
}

#[test]
fn status_json_has_every_ref_and_generation() {
    let s = status();
    let out = status_json(&s);
    let v = json::parse(&out).unwrap();
    assert_eq!(json::canonical(&v), out);
    let Value::Object(top) = &v else {
        panic!("an object")
    };
    assert_eq!(
        top.keys().collect::<Vec<_>>(),
        ["generations", "refs", "root"]
    );
    assert_eq!(
        top["refs"],
        json::parse(r#"{"booted":1,"committed":2,"current":2,"staged":null}"#).unwrap()
    );
    assert_eq!(top["root"], Value::Str("/mnt/\u{1b}x".into()));
    let Value::Array(gens) = &top["generations"] else {
        panic!("an array")
    };
    assert_eq!(gens.len(), 3);
    let expected = format!(
        r#"{{"image":"{}","lock":"{}","number":1,"packages":1,"parent":null,"record":"{}","refs":["booted"],"request":["app","lib >= 1"]}}"#,
        Digest::new(Algorithm::Sha256, [3; 32]),
        digest(2),
        digest(1)
    );
    assert_eq!(gens[0], json::parse(&expected).unwrap());
    let expected = format!(
        r#"{{"image":null,"lock":"{}","number":2,"packages":0,"parent":1,"record":"{}","refs":["current","committed"],"request":[]}}"#,
        digest(5),
        digest(4)
    );
    assert_eq!(gens[1], json::parse(&expected).unwrap());
}

fn listing() -> Listing {
    Listing {
        root: PathBuf::from("root"),
        generation: 4,
        lock: Lock {
            arch: Arch::X86_64,
            request: Vec::new(),
            snapshot: None,
            policy: Policy::default(),
            packages: vec![
                ordin_plan::Package {
                    name: "app".parse().unwrap(),
                    version: "1.0-1".parse().unwrap(),
                    arch: Arch::Noarch,
                    manifest: digest(7),
                    facets: ["doc", "runtime"]
                        .iter()
                        .map(|f| f.parse().unwrap())
                        .collect(),
                },
                ordin_plan::Package {
                    name: "lib".parse().unwrap(),
                    version: "2:3.1-2".parse().unwrap(),
                    arch: Arch::X86_64,
                    manifest: digest(8),
                    facets: Default::default(),
                },
            ],
            choices: Vec::new(),
            soft: Vec::new(),
        },
    }
}

#[test]
fn list_shows_each_package_and_its_facets() {
    assert_eq!(
        list_text(&listing()),
        "generation 4 of root: 2 packages\n  \
         app 1.0-1 (noarch) [doc, runtime]\n  \
         lib 2:3.1-2 (x86_64) []\n"
    );
}

#[test]
fn list_json_has_each_package() {
    let out = list_json(&listing());
    let v = json::parse(&out).unwrap();
    assert_eq!(json::canonical(&v), out);
    let expected = format!(
        r#"{{"generation":4,"packages":[{{"arch":"noarch","facets":["doc","runtime"],"manifest":"{}","name":"app","version":"1.0-1"}},{{"arch":"x86_64","facets":[],"manifest":"{}","name":"lib","version":"2:3.1-2"}}],"root":"root"}}"#,
        digest(7),
        digest(8)
    );
    assert_eq!(v, json::parse(&expected).unwrap());
}

fn owned(paths: &[(&str, &[&str])]) -> Owned {
    Owned {
        root: PathBuf::from("/"),
        generation: 1,
        paths: paths
            .iter()
            .map(|(p, names)| {
                (
                    p.parse().unwrap(),
                    names.iter().map(|n| n.parse().unwrap()).collect(),
                )
            })
            .collect(),
    }
}

#[test]
fn owns_names_the_packages_of_each_path() {
    let o = owned(&[
        ("/usr/bin", &["app", "lib"]),
        ("/usr/bin/app", &["app"]),
        ("/var/x\u{202e}y", &[]),
    ]);
    assert!(o.unowned());
    assert_eq!(
        owns_text(&o),
        "/usr/bin: app, lib\n/usr/bin/app: app\n/var/x\\u{202e}y: no package\n"
    );
    let out = owns_json(&o);
    assert_eq!(
        out,
        "{\"generation\":1,\"paths\":[{\"packages\":[\"app\",\"lib\"],\"path\":\"/usr/bin\"},\
         {\"packages\":[\"app\"],\"path\":\"/usr/bin/app\"},\
         {\"packages\":[],\"path\":\"/var/x\u{202e}y\"}],\"root\":\"/\"}"
    );
    assert!(!owned(&[("/usr/bin", &["app"])]).unowned());
}
