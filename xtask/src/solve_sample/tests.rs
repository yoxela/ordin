// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

use std::cell::RefCell;

use super::*;
use crate::release::dist::sha256_file;
use crate::release::exec::Captured;

const PIN: Pinned<'static> = Pinned {
    url: "https://example.org/Packages.xz",
    size: 3,
    sha256: "unused",
};

/// A small index with alternatives, a virtual name, provides, conflicts,
/// a package at two versions, and packages the closure doesn't reach.
const INDEX_TEXT: &str = "\
Package: app
Version: 1:2.0-1
Architecture: amd64
Pre-Depends: dpkg (>= 1.15)
Depends: libfoo (>= 1.0), mta | postfix:any,
 libfoo-abi (= 1.2)
Conflicts: old-app (<< 1.0), unrelated
Breaks: libfoo (<< 0.5)
Description: an app
 with a long description


Package: libfoo
Version: 1.2
Architecture: amd64
Provides: libfoo-abi (= 1.2), libfoo, libfoo-unused

Package: postfix
Version: 3.10
Architecture: amd64
Provides: mta, mail-transport-agent
Conflicts: mta

Package: dpkg
Version: 1.22
Architecture: amd64

Package: dpkg
Version: 1.21
Architecture: amd64

Package: old-app
Version: 0.9
Architecture: all

Package: elsewhere
Version: 1
Architecture: all
Depends: nothing-here
";

const HEADER: &str = "\
# The real dependency data for ordin-solve's tests (ORD-210): the
# closure of a list of server packages in Debian trixie main (amd64),
# converted to Ordin's dependency language by `cargo xtask
# solve-sample --update`. Don't edit it; CI checks it against the index.
# index: https://example.org/Packages.xz
# sha256: unused
";

const PACKAGES: &str = r#"{"arch":"x86_64","conflicts":["libfoo < 0.5"],"name":"app","requires":["cap:libfoo-abi = 1.2","cap:mta or postfix","dpkg >= 1.15","libfoo >= 1.0"],"version":"1:2.0-1"}
{"arch":"x86_64","name":"dpkg","version":"1.21"}
{"arch":"x86_64","name":"dpkg","version":"1.22"}
{"arch":"x86_64","name":"libfoo","provides":["cap:libfoo-abi = 1.2"],"version":"1.2"}
{"arch":"x86_64","conflicts":["cap:mta"],"name":"postfix","provides":["cap:mta"],"version":"3.10"}
"#;

fn expected(targets: &str) -> String {
    format!("{HEADER}# targets: {targets}\n{PACKAGES}")
}

#[test]
fn the_closure_is_converted_to_ordin_requirements() {
    let (text, count) = generate(INDEX_TEXT, &PIN, &["app"]).unwrap();
    assert_eq!(count, 5);
    assert_eq!(text, expected("app"));
}

#[test]
fn a_target_keeps_the_provides_of_its_name() {
    // mail-transport-agent is a target, so postfix keeps that provide,
    // though nothing in the sample requires it.
    let (text, count) = generate(INDEX_TEXT, &PIN, &["app", "mail-transport-agent"]).unwrap();
    assert_eq!(count, 5);
    assert!(text.contains(r#""name":"postfix","provides":["cap:mail-transport-agent","cap:mta"]"#));
    assert!(text.contains("# targets: app mail-transport-agent\n"));
    // A target named twice is reached once.
    let (twice, count) = generate(INDEX_TEXT, &PIN, &["app", "app"]).unwrap();
    assert_eq!(count, 5);
    assert_eq!(twice, expected("app app"));
    // A virtual target alone reaches its providers.
    let (text, count) = generate(INDEX_TEXT, &PIN, &["mta"]).unwrap();
    assert_eq!(count, 1);
    assert!(text.ends_with(
        "{\"arch\":\"x86_64\",\"conflicts\":[\"cap:mta\"],\"name\":\"postfix\",\"provides\":[\"cap:mta\"],\"version\":\"3.10\"}\n"
    ));
}

#[test]
fn what_cant_be_converted_is_refused() {
    let e = generate(INDEX_TEXT, &PIN, &["ghost"]).unwrap_err();
    assert_eq!(
        e.to_string(),
        "nothing in the index is or provides the target ghost"
    );
    let index = |extra: &str| format!("Package: xx\nVersion: 1\n{extra}");
    let cases = [
        (
            index("Architecture: i386\n"),
            "can't parse xx's architecture: i386 isn't amd64 or all",
        ),
        (
            index("Architecture: all\nProvides: yy (>= 1)\nDepends: yy\n"),
            "can't parse xx's provide: yy has a version other than '='",
        ),
    ];
    for (text, message) in cases {
        assert_eq!(
            generate(&text, &PIN, &["xx"]).unwrap_err().to_string(),
            message
        );
    }
    let bad_version = "Package: xx\nVersion: 1 2\nArchitecture: all\n";
    assert!(
        generate(bad_version, &PIN, &["xx"])
            .unwrap_err()
            .to_string()
            .starts_with("can't parse xx's version: ")
    );
    let bad_provide =
        "Package: xx\nVersion: 1\nArchitecture: all\nProvides: yy (= 1 2)\nDepends: yy\n";
    assert!(
        generate(bad_provide, &PIN, &["xx"])
            .unwrap_err()
            .to_string()
            .starts_with("can't parse the index: a malformed version")
    );
    let bad_provide =
        "Package: xx\nVersion: 1\nArchitecture: all\nProvides: yy (= !)\nDepends: yy\n";
    assert!(
        generate(bad_provide, &PIN, &["xx"])
            .unwrap_err()
            .to_string()
            .starts_with("can't parse xx's provide: ")
    );
    // Debian has a package named "and", which Ordin can't name.
    let keyword = "Package: xx\nVersion: 1\nArchitecture: all\nDepends: and\n\n\
                   Package: and\nVersion: 1\nArchitecture: all\n";
    assert!(
        generate(keyword, &PIN, &["xx"])
            .unwrap_err()
            .to_string()
            .starts_with("can't parse xx's requirement: \"and\": ")
    );
    let conflict = "Package: xx\nVersion: 1\nArchitecture: all\nConflicts: and\n\n\
                    Package: and\nVersion: 1\nArchitecture: all\n";
    assert!(
        generate(conflict, &PIN, &["xx", "and"])
            .unwrap_err()
            .to_string()
            .starts_with("can't parse xx's conflict: \"and\": ")
    );
    let named = "Package: and\nVersion: 1\nArchitecture: all\n";
    assert!(
        generate(named, &PIN, &["and"])
            .unwrap_err()
            .to_string()
            .starts_with("can't parse and's name: ")
    );
    // Relations are parsed for every package, reached or not.
    let unparsed = "Package: xx\nVersion: 1\nArchitecture: all\n\n\
                    Package: zz\nVersion: 1\nArchitecture: all\nConflicts: yy (~ 1)\n";
    assert!(generate(unparsed, &PIN, &["xx"]).is_err());
    let unparsed = "Package: xx\nVersion: 1\nArchitecture: all\n\n\
                    Package: zz\nVersion: 1\nArchitecture: all\nProvides: yy (~ 1)\n";
    assert!(generate(unparsed, &PIN, &["xx"]).is_err());
    let unparsed = "Package: xx\nVersion: 1\nArchitecture: all\n\n\
                    Package: zz\nVersion: 1\nArchitecture: all\nDepends: a | (b)\n";
    assert!(generate(unparsed, &PIN, &["xx"]).is_err());
    assert!(generate("Package: xx\n", &PIN, &["xx"]).is_err());
}

#[test]
fn the_index_is_read_paragraph_by_paragraph() {
    let stanzas = parse_index(INDEX_TEXT).unwrap();
    assert_eq!(stanzas.len(), 7);
    let app = &stanzas[0];
    assert_eq!(
        app,
        &Stanza {
            name: "app".to_owned(),
            version: "1:2.0-1".to_owned(),
            arch: "amd64".to_owned(),
            depends: vec![
                "dpkg (>= 1.15)".to_owned(),
                "libfoo (>= 1.0)".to_owned(),
                "mta | postfix:any".to_owned(),
                "libfoo-abi (= 1.2)".to_owned(),
            ],
            provides: Vec::new(),
            conflicts: vec![
                "old-app (<< 1.0)".to_owned(),
                "unrelated".to_owned(),
                "libfoo (<< 0.5)".to_owned(),
            ],
        }
    );
    assert_eq!(stanzas[4].version, "1.21");
    assert!(parse_index("\n\n\n").unwrap().is_empty());
    for (text, message) in [
        (
            "Version: 1\nArchitecture: all\n",
            "can't parse the index: a package has no Package field",
        ),
        (
            "Package: x\nArchitecture: all\n",
            "can't parse the index: a package has no Version field",
        ),
        (
            "Package: x\nVersion: 1\n",
            "can't parse the index: a package has no Architecture field",
        ),
        (
            "Package: x\nno colon here\n",
            "can't parse the index: no colon in \"no colon here\"",
        ),
        (
            "Package: x\nVersion: 1\nArchitecture: all\n\nPackage: x\nVersion: 1\nArchitecture: amd64\n",
            "can't parse the index: x 1 appears twice",
        ),
    ] {
        assert_eq!(parse_index(text).unwrap_err().to_string(), message);
    }
    // A continuation before any field is dropped.
    let stanzas = parse_index(" stray\nPackage: x\nVersion: 1\nArchitecture: all\n").unwrap();
    assert_eq!(stanzas[0].name, "x");
}

#[test]
fn relations_take_ordins_operators() {
    let r = |text: &str| relation(text).unwrap();
    assert_eq!(
        r(" libc6 "),
        Relation {
            name: "libc6".to_owned(),
            constraint: None
        }
    );
    assert_eq!(r("perl:any").name, "perl");
    for (debian, ordin) in [
        ("<<", "<"),
        ("<=", "<="),
        ("=", "="),
        (">=", ">="),
        (">>", ">"),
    ] {
        assert_eq!(
            r(&format!("libc6:amd64 ({debian} 2.38)")),
            Relation {
                name: "libc6".to_owned(),
                constraint: Some((ordin, "2.38".to_owned()))
            }
        );
    }
    assert_eq!(
        r("a (>=1:2~rc1)").constraint,
        Some((">=", "1:2~rc1".to_owned()))
    );
    for (text, why) in [
        ("a (>= 1", "no closing bracket"),
        ("a (>=)", "no version"),
        ("a (< 1)", "an unknown operator"),
        ("a (~ 1)", "an unknown operator"),
        ("a (>= )", "no version"),
        ("a (>= 1 2)", "a malformed version"),
        ("(>= 1)", "a malformed name"),
        ("a b", "a malformed name"),
        ("", "a malformed name"),
        (":any", "a malformed name"),
    ] {
        assert_eq!(
            relation(text).unwrap_err().to_string(),
            format!("can't parse the index: {why} in {:?}", text.trim()),
            "{text}"
        );
    }
}

#[test]
fn lines_are_compared_one_by_one() {
    assert_eq!(first_different_line("a\nb", "a\nb"), None);
    assert_eq!(first_different_line("", ""), None);
    assert_eq!(first_different_line("a\nb", "a\nc"), Some(2));
    assert_eq!(first_different_line("x\nb", "a\nb"), Some(1));
    assert_eq!(first_different_line("a", "a\nb"), Some(2));
    assert_eq!(first_different_line("a\nb\n", "a\nb"), Some(3));
}

/// Writes `content` to curl's --output, prints `index` for xz, and
/// records each command.
struct Fake {
    content: &'static [u8],
    index: Vec<u8>,
    runs: RefCell<Vec<Cmd>>,
}

impl Exec for Fake {
    fn run(&self, cmd: &Cmd) -> Result<Captured, Error> {
        self.runs.borrow_mut().push(cmd.clone());
        let args = cmd.arg_strings();
        match cmd.program.as_str() {
            "curl" => {
                let out = args.iter().position(|a| a == "--output").unwrap() + 1;
                fs::write(&args[out], self.content).unwrap();
                Ok(Captured::default())
            }
            "xz" if self.index.is_empty() => Err(Error::check("xz failed")),
            "xz" => Ok(Captured {
                stdout: self.index.clone(),
                stderr: Vec::new(),
            }),
            other => panic!("unexpected {other}"),
        }
    }
}

struct Setup {
    root: tempfile::TempDir,
    target: tempfile::TempDir,
    hash: String,
}

fn setup() -> Setup {
    let root = tempfile::tempdir().unwrap();
    fs::create_dir_all(root.path().join("crates/ordin-solve/tests/data")).unwrap();
    let target = tempfile::tempdir().unwrap();
    let f = target.path().join("probe");
    fs::write(&f, b"idx").unwrap();
    let hash = sha256_file(&f).unwrap();
    Setup { root, target, hash }
}

fn fake(index: &[u8]) -> Fake {
    Fake {
        content: b"idx",
        index: index.to_vec(),
        runs: RefCell::new(Vec::new()),
    }
}

#[test]
fn a_run_writes_or_checks_the_sample() {
    let s = setup();
    let pin = Pinned {
        url: PIN.url,
        size: 3,
        sha256: &s.hash,
    };
    let opts = |update| Options {
        root: s.root.path().to_path_buf(),
        target: s.target.path().to_path_buf(),
        index: pin,
        targets: &["app"],
        max_index: INDEX_TEXT.len(),
        update,
    };
    let exec = fake(INDEX_TEXT.as_bytes());
    let mut log = Vec::new();
    assert_eq!(
        run(&exec, &opts(true), &mut log).unwrap(),
        Report { packages: 5 }
    );
    let sample = s.root.path().join(SAMPLE);
    let written = fs::read_to_string(&sample).unwrap();
    assert_eq!(
        written,
        format!("{HEADER}# targets: app\n{PACKAGES}").replace("unused", &s.hash)
    );
    let downloads = s.target.path().join("solve-sample/downloads");
    assert_eq!(
        String::from_utf8(log).unwrap(),
        format!(
            "solve-sample: downloading {}\nsolve-sample: wrote 5 packages to {SAMPLE}\n",
            PIN.url
        )
    );
    let runs = exec.runs.borrow();
    assert_eq!(runs.len(), 2);
    assert_eq!(runs[1].program, "xz");
    assert_eq!(
        runs[1].arg_strings(),
        [
            "--decompress",
            "--stdout",
            "--",
            &downloads.join(&s.hash).display().to_string()
        ]
    );
    drop(runs);
    // Checking: the download is kept, and the sample matches.
    let exec = fake(INDEX_TEXT.as_bytes());
    let mut log = Vec::new();
    assert_eq!(
        run(&exec, &opts(false), &mut log).unwrap(),
        Report { packages: 5 }
    );
    assert!(log.is_empty());
    assert_eq!(exec.runs.borrow().len(), 1);
    // A changed sample fails the check, naming the line.
    fs::write(&sample, written.replace("3.10", "3.11")).unwrap();
    assert_eq!(
        run(&fake(INDEX_TEXT.as_bytes()), &opts(false), &mut Vec::new())
            .unwrap_err()
            .to_string(),
        format!(
            "{SAMPLE} differs from the index at line 12; \
             run `cargo xtask solve-sample --update` and review the diff"
        )
    );
    fs::remove_file(&sample).unwrap();
    assert!(run(&fake(INDEX_TEXT.as_bytes()), &opts(false), &mut Vec::new()).is_err());
}

#[test]
fn a_bad_index_writes_nothing() {
    let s = setup();
    let pin = Pinned {
        url: PIN.url,
        size: 3,
        sha256: &s.hash,
    };
    let opts = |max_index| Options {
        root: s.root.path().to_path_buf(),
        target: s.target.path().to_path_buf(),
        index: pin,
        targets: &["app"],
        max_index,
        update: true,
    };
    let sample = s.root.path().join(SAMPLE);
    let e = run(
        &fake(INDEX_TEXT.as_bytes()),
        &opts(INDEX_TEXT.len() - 1),
        &mut Vec::new(),
    )
    .unwrap_err();
    assert_eq!(
        e.to_string(),
        format!(
            "the index decompresses to more than {} bytes",
            INDEX_TEXT.len() - 1
        )
    );
    let e = run(&fake(b""), &opts(100), &mut Vec::new()).unwrap_err();
    assert_eq!(e.to_string(), "xz failed");
    let e = run(&fake(b"\xff\n"), &opts(100), &mut Vec::new()).unwrap_err();
    assert_eq!(e.to_string(), "can't parse the index: it isn't UTF-8");
    assert!(!sample.exists());
    // A download that doesn't match its pin stops the run.
    let wrong = Pinned {
        url: PIN.url,
        size: 3,
        sha256: &"0".repeat(64),
    };
    let opts = Options {
        index: wrong,
        ..opts(100)
    };
    assert!(run(&fake(INDEX_TEXT.as_bytes()), &opts, &mut Vec::new()).is_err());
    // So does a target directory that can't be made.
    let blocked = s.target.path().join("file");
    fs::write(&blocked, b"").unwrap();
    let opts = Options {
        target: blocked,
        ..opts
    };
    assert!(run(&fake(INDEX_TEXT.as_bytes()), &opts, &mut Vec::new()).is_err());
}

#[test]
fn the_pinned_index_is_debians() {
    assert!(
        INDEX
            .url
            .starts_with("https://snapshot.debian.org/archive/debian/")
    );
    assert_eq!(INDEX.sha256.len(), 64);
    assert!(TARGETS.windows(2).all(|w| w[0] < w[1]));
    assert_eq!(MAX_INDEX, 256 << 20);
}
