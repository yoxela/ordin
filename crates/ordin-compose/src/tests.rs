// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

use std::collections::BTreeSet;
use std::io::Write;

use ordin_core::{Arch, Mode};
use ordin_plan::{Package, Policy};
use ordin_store::Verity;
use ordin_tree::{Capabilities, Dir, Entry, File, Symlink, file_digests};

use super::*;

pub(crate) struct Setup {
    pub(crate) dir: tempfile::TempDir,
    pub(crate) store: Store,
}

pub(crate) fn setup() -> Setup {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::create(&dir.path().join("store"), Verity::WhereSupported).unwrap();
    Setup { dir, store }
}

pub(crate) fn account(name: &str) -> Account {
    name.parse().unwrap()
}

pub(crate) fn dir(path: &str, mode: u16) -> Entry {
    Entry {
        path: path.parse().unwrap(),
        kind: Kind::Dir(Dir {
            mode: Mode::new(mode).unwrap(),
            owner: Account::root(),
            group: Account::root(),
            xattrs: Xattrs::new(),
        }),
    }
}

/// A file entry, and its content to put in the store.
pub(crate) fn file(path: &str, bytes: &[u8], mode: u16) -> (Entry, Vec<u8>) {
    let d = file_digests(bytes).unwrap();
    (
        Entry {
            path: path.parse().unwrap(),
            kind: Kind::File(File {
                mode: Mode::new(mode).unwrap(),
                owner: Account::root(),
                group: Account::root(),
                size: d.size,
                content: d.content,
                fsverity: d.fsverity,
                xattrs: Xattrs::new(),
                capabilities: None,
            }),
        },
        bytes.to_vec(),
    )
}

pub(crate) fn symlink(path: &str, target: &str) -> Entry {
    Entry {
        path: path.parse().unwrap(),
        kind: Kind::Symlink(Symlink {
            target: target.parse().unwrap(),
            owner: Account::root(),
            group: Account::root(),
        }),
    }
}

pub(crate) fn link(path: &str, target: &str) -> Entry {
    Entry {
        path: path.parse().unwrap(),
        kind: Kind::HardLink(target.parse().unwrap()),
    }
}

/// Adds a package to the store: its facets' trees, the content of every
/// file in `contents`, and its manifest. Returns the manifest's identity.
fn package(
    store: &Store,
    name: &str,
    facets: &[(&str, Vec<Entry>)],
    contents: &[Vec<u8>],
) -> Digest {
    package_declaring(store, name, facets, contents, "")
}

/// As [`package`], with `declares`, a JSON object's members (or nothing),
/// as the manifest's `declares`.
pub(crate) fn package_declaring(
    store: &Store,
    name: &str,
    facets: &[(&str, Vec<Entry>)],
    contents: &[Vec<u8>],
    declares: &str,
) -> Digest {
    for bytes in contents {
        let d = file_digests(bytes.as_slice()).unwrap();
        store.add_file(&d, |c| c.write_all(bytes)).unwrap();
    }
    let mut listed = Vec::new();
    for (facet, entries) in facets {
        let tree = Tree::new(entries.clone()).unwrap();
        let digest = tree.digest().unwrap();
        store
            .add_meta(&digest, &tree.to_canonical_bytes().unwrap())
            .unwrap();
        listed.push(format!(r#""{facet}":{{"tree":"{digest}","size":0}}"#));
    }
    let m = Manifest::from_json(&format!(
        r#"{{"ordin":1,"name":"{name}","version":{{"upstream":"1","release":"1"}},"kind":"base","arch":"x86_64","summary":"A test package","license":{{"spdx":"NONE"}},"facets":{{{}}}{}}}"#,
        listed.join(","),
        if declares.is_empty() {
            String::new()
        } else {
            format!(r#","declares":{{{declares}}}"#)
        }
    ))
    .unwrap();
    let digest = m.digest().unwrap();
    store
        .add_meta(&digest, &m.to_canonical_bytes().unwrap())
        .unwrap();
    digest
}

pub(crate) fn lock(packages: &[(&str, Digest, &[&str])]) -> Lock {
    Lock {
        arch: Arch::X86_64,
        request: Vec::new(),
        snapshot: None,
        policy: Policy::default(),
        packages: packages
            .iter()
            .map(|(name, manifest, facets)| Package {
                name: name.parse().unwrap(),
                version: "1-1".parse().unwrap(),
                arch: Arch::X86_64,
                manifest: *manifest,
                facets: facets.iter().map(|f| f.parse().unwrap()).collect(),
            })
            .collect(),
        choices: Vec::new(),
        soft: Vec::new(),
    }
}

fn stat(mode: u16, uid: u32, gid: u32) -> Stat {
    Stat {
        mode,
        uid,
        gid,
        ..Stat::default()
    }
}

#[test]
fn the_selected_facets_of_every_package_become_one_image() {
    let s = setup();
    let big = vec![7u8; 100];
    let (small, small_bytes) = file("/usr/bin/aa", b"aa\n", 0o755);
    let (mut capable, big_bytes) = file("/usr/bin/aa-ping", &big, 0o755);
    if let Kind::File(f) = &mut capable.kind {
        f.capabilities = Some(Capabilities {
            permitted: BTreeSet::from(["cap_net_raw".parse().unwrap()]),
            inheritable: BTreeSet::new(),
            effective: true,
        });
        f.xattrs.insert("user.mime".parse().unwrap(), b"x".to_vec());
    }
    let aa = package(
        &s.store,
        "aa",
        &[(
            "runtime",
            vec![
                dir("/usr", 0o755),
                dir("/usr/bin", 0o755),
                small,
                capable,
                link("/usr/bin/aa2", "/usr/bin/aa"),
                dir("/usr/lib", 0o755),
                symlink("/usr/lib/aa.so", "aa.so.1"),
            ],
        )],
        &[small_bytes, big_bytes],
    );
    let (mut owned, owned_bytes) = file("/usr/bin/bb", b"bb", 0o750);
    if let Kind::File(f) = &mut owned.kind {
        f.owner = account("www");
        f.group = account("www");
    }
    let (doc, doc_bytes) = file("/usr/share/bb.txt", b"doc", 0o644);
    let bb = package(
        &s.store,
        "bb",
        &[
            (
                "runtime",
                vec![dir("/usr", 0o755), dir("/usr/bin", 0o755), owned],
            ),
            (
                "doc",
                vec![dir("/usr", 0o755), dir("/usr/share", 0o755), doc],
            ),
        ],
        &[owned_bytes, doc_bytes],
    );
    let accounts = Accounts {
        users: BTreeMap::from([("www".to_owned(), 33)]),
        groups: BTreeMap::from([("www".to_owned(), 34)]),
    };
    let lock = lock(&[("aa", aa, &["runtime"]), ("bb", bb, &["runtime"])]);
    let image = compose(&s.store, &lock, &accounts).unwrap();

    let mut expected = FileSystem::new(stat(0o755, 0, 0)).unwrap();
    expected.add_dir("/bin", stat(0o755, 0, 0)).unwrap();
    let aa_leaf = expected
        .add_leaf(
            "/bin/aa",
            stat(0o755, 0, 0),
            Content::Inline(b"aa\n".to_vec()),
        )
        .unwrap();
    expected.add_link("/bin/aa2", aa_leaf).unwrap();
    let mut ping = stat(0o755, 0, 0);
    ping.xattrs.insert(b"user.mime".to_vec(), b"x".to_vec());
    ping.xattrs.insert(
        b"security.capability".to_vec(),
        [
            [1, 0, 0, 2],
            (1u32 << 13).to_le_bytes(),
            [0; 4],
            [0; 4],
            [0; 4],
        ]
        .concat(),
    );
    expected
        .add_leaf(
            "/bin/aa-ping",
            ping,
            Content::Object {
                fsverity: *file_digests(big.as_slice()).unwrap().fsverity.bytes(),
                size: 100,
            },
        )
        .unwrap();
    expected
        .add_leaf(
            "/bin/bb",
            stat(0o750, 33, 34),
            Content::Inline(b"bb".to_vec()),
        )
        .unwrap();
    expected.add_dir("/lib", stat(0o755, 0, 0)).unwrap();
    expected
        .add_leaf(
            "/lib/aa.so",
            stat(0o777, 0, 0),
            Content::Symlink(b"aa.so.1".to_vec()),
        )
        .unwrap();
    assert_eq!(image, expected.write().unwrap());
    // The same inputs, the same image.
    assert_eq!(compose(&s.store, &lock, &accounts).unwrap(), image);
}

#[test]
fn nothing_installed_is_an_empty_usr() {
    let s = setup();
    let image = compose(&s.store, &lock(&[]), &Accounts::default()).unwrap();
    assert_eq!(
        image,
        FileSystem::new(stat(0o755, 0, 0)).unwrap().write().unwrap()
    );
}

#[test]
fn packages_may_share_only_what_they_agree_on() {
    let s = setup();
    let (same, same_bytes) = file("/usr/share/common", b"same", 0o644);
    let (mine, mine_bytes) = file("/usr/bin/tool", b"mine", 0o755);
    let aa = package(
        &s.store,
        "aa",
        &[(
            "runtime",
            vec![
                dir("/usr", 0o755),
                dir("/usr/share", 0o755),
                dir("/usr/bin", 0o755),
                same.clone(),
                mine,
            ],
        )],
        &[same_bytes.clone(), mine_bytes],
    );
    // The same file, and the same directories: fine.
    let bb = package(
        &s.store,
        "bb",
        &[(
            "runtime",
            vec![dir("/usr", 0o755), dir("/usr/share", 0o755), same.clone()],
        )],
        std::slice::from_ref(&same_bytes),
    );
    let ok = lock(&[("aa", aa, &["runtime"]), ("bb", bb, &["runtime"])]);
    assert!(compose(&s.store, &ok, &Accounts::default()).is_ok());
    // Another file at the same path.
    let (theirs, theirs_bytes) = file("/usr/bin/tool", b"theirs", 0o755);
    let cc = package(
        &s.store,
        "cc",
        &[(
            "runtime",
            vec![dir("/usr", 0o755), dir("/usr/bin", 0o755), theirs],
        )],
        &[theirs_bytes],
    );
    let e = compose(
        &s.store,
        &lock(&[("aa", aa, &["runtime"]), ("cc", cc, &["runtime"])]),
        &Accounts::default(),
    )
    .unwrap_err();
    assert_eq!(
        e.to_string(),
        "/usr/bin/tool is in both aa and cc, and they differ"
    );
    // A directory with another mode.
    let dd = package(
        &s.store,
        "dd",
        &[(
            "runtime",
            vec![dir("/usr", 0o755), dir("/usr/share", 0o700)],
        )],
        &[],
    );
    let e = compose(
        &s.store,
        &lock(&[("aa", aa, &["runtime"]), ("dd", dd, &["runtime"])]),
        &Accounts::default(),
    )
    .unwrap_err();
    assert!(
        matches!(&e, Error::Conflict { path, first, second }
            if path == "/usr/share" && first.as_str() == "aa" && second.as_str() == "dd"),
        "{e}"
    );
}

#[test]
fn only_usr_is_composed() {
    let s = setup();
    let (conf, bytes) = file("/etc/aa.conf", b"x", 0o644);
    let aa = package(
        &s.store,
        "aa",
        &[("runtime", vec![dir("/etc", 0o755), conf])],
        &[bytes],
    );
    let e = compose(
        &s.store,
        &lock(&[("aa", aa, &["runtime"])]),
        &Accounts::default(),
    )
    .unwrap_err();
    assert_eq!(e.to_string(), "/etc in aa is outside /usr");
    let bb = package(
        &s.store,
        "bb",
        &[("runtime", vec![dir("/usrx", 0o755)])],
        &[],
    );
    let e = compose(
        &s.store,
        &lock(&[("bb", bb, &["runtime"])]),
        &Accounts::default(),
    )
    .unwrap_err();
    assert_eq!(e.to_string(), "/usrx in bb is outside /usr");
}

#[test]
fn every_owner_needs_a_number() {
    let s = setup();
    let mut d = dir("/usr/games", 0o2755);
    if let Kind::Dir(x) = &mut d.kind {
        x.group = account("games");
    }
    let mut l = symlink("/usr/link", "x");
    if let Kind::Symlink(x) = &mut l.kind {
        x.owner = account("www");
    }
    let aa = package(
        &s.store,
        "aa",
        &[("runtime", vec![dir("/usr", 0o755), d])],
        &[],
    );
    let bb = package(
        &s.store,
        "bb",
        &[("runtime", vec![dir("/usr", 0o755), l])],
        &[],
    );
    let e = compose(
        &s.store,
        &lock(&[("aa", aa, &["runtime"])]),
        &Accounts::default(),
    )
    .unwrap_err();
    assert_eq!(
        e.to_string(),
        "/usr/games in aa is owned by the group games, which has no number"
    );
    let e = compose(
        &s.store,
        &lock(&[("bb", bb, &["runtime"])]),
        &Accounts::default(),
    )
    .unwrap_err();
    assert_eq!(
        e.to_string(),
        "/usr/link in bb is owned by the user www, which has no number"
    );
    // Root is 0 whether listed or not; a listed number is used.
    let accounts = Accounts {
        users: BTreeMap::from([("root".to_owned(), 5), ("www".to_owned(), 33)]),
        groups: BTreeMap::from([("games".to_owned(), 60)]),
    };
    let image = compose(
        &s.store,
        &lock(&[("aa", aa, &["runtime"]), ("bb", bb, &["runtime"])]),
        &accounts,
    )
    .unwrap();
    let mut expected = FileSystem::new(stat(0o755, 0, 0)).unwrap();
    expected.add_dir("/games", stat(0o2755, 0, 60)).unwrap();
    expected
        .add_leaf("/link", stat(0o777, 33, 0), Content::Symlink(b"x".to_vec()))
        .unwrap();
    assert_eq!(image, expected.write().unwrap());
    // A file's owner.
    let (mut f, bytes) = file("/usr/f", b"f", 0o644);
    if let Kind::File(x) = &mut f.kind {
        x.group = account("staff");
    }
    let ff = package(
        &s.store,
        "ff",
        &[("runtime", vec![dir("/usr", 0o755), f])],
        &[bytes],
    );
    let e = compose(
        &s.store,
        &lock(&[("ff", ff, &["runtime"])]),
        &Accounts::default(),
    )
    .unwrap_err();
    assert_eq!(
        e.to_string(),
        "/usr/f in ff is owned by the group staff, which has no number"
    );
    // /usr's own owner too.
    let mut root = dir("/usr", 0o755);
    if let Kind::Dir(x) = &mut root.kind {
        x.owner = account("nobody");
    }
    let cc = package(&s.store, "cc", &[("runtime", vec![root])], &[]);
    let e = compose(
        &s.store,
        &lock(&[("cc", cc, &["runtime"])]),
        &Accounts::default(),
    )
    .unwrap_err();
    assert_eq!(
        e.to_string(),
        "/usr in cc is owned by the user nobody, which has no number"
    );
}

#[test]
fn what_the_store_lacks_or_has_wrong_is_an_error() {
    let s = setup();
    // A facet the package doesn't have.
    let aa = package(
        &s.store,
        "aa",
        &[("runtime", vec![dir("/usr", 0o755)])],
        &[],
    );
    let e = compose(
        &s.store,
        &lock(&[("aa", aa, &["doc"])]),
        &Accounts::default(),
    )
    .unwrap_err();
    assert_eq!(e.to_string(), "aa has no facet doc");
    // A manifest that isn't in the store.
    let missing = Digest::blake3(b"nothing");
    let e = compose(
        &s.store,
        &lock(&[("bb", missing, &["runtime"])]),
        &Accounts::default(),
    )
    .unwrap_err();
    assert!(matches!(e, Error::Store(_)), "{e}");
    // Bytes that are stored under their digest, but aren't a manifest.
    let junk = b"{}".to_vec();
    let junk_digest = Digest::blake3(&junk);
    s.store.add_meta(&junk_digest, &junk).unwrap();
    let e = compose(
        &s.store,
        &lock(&[("cc", junk_digest, &["runtime"])]),
        &Accounts::default(),
    )
    .unwrap_err();
    assert!(
        e.to_string()
            .starts_with(&format!("the manifest of cc ({junk_digest}): ")),
        "{e}"
    );
    // A manifest whose tree isn't a tree.
    let m = Manifest::from_json(&format!(
        r#"{{"ordin":1,"name":"dd","version":{{"upstream":"1","release":"1"}},"kind":"base","arch":"x86_64","summary":"A test package","license":{{"spdx":"NONE"}},"facets":{{"runtime":{{"tree":"{junk_digest}","size":0}}}}}}"#
    ))
    .unwrap();
    let dd = m.digest().unwrap();
    s.store
        .add_meta(&dd, &m.to_canonical_bytes().unwrap())
        .unwrap();
    let e = compose(
        &s.store,
        &lock(&[("dd", dd, &["runtime"])]),
        &Accounts::default(),
    )
    .unwrap_err();
    assert!(
        e.to_string()
            .starts_with(&format!("the runtime tree of dd ({junk_digest}): ")),
        "{e}"
    );
    // A small file whose object isn't in the store.
    let (f, _) = file("/usr/x", b"not stored", 0o644);
    let ee = package(
        &s.store,
        "ee",
        &[("runtime", vec![dir("/usr", 0o755), f])],
        &[],
    );
    let e = compose(
        &s.store,
        &lock(&[("ee", ee, &["runtime"])]),
        &Accounts::default(),
    )
    .unwrap_err();
    assert!(matches!(e, Error::Store(_)), "{e}");
}

#[test]
fn an_image_error_holds_its_cause_once() {
    // Made from the image's error, as `?` makes it; its message holds the
    // cause, which isn't given again as its source.
    let e = Error::from(ordin_composefs::Error::BadPath("x".to_owned()));
    assert!(matches!(e, Error::Image(_)), "{e}");
    assert_eq!(
        e.to_string(),
        "the image: \"x\" isn't a valid path in an image"
    );
    assert!(std::error::Error::source(&e).is_none());
}
