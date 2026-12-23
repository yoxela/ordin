// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};

use ordin_core::{Account, Digest};
use ordin_tree::{Capabilities, Entry, Symlink, file_digests};

use super::*;
use crate::tests::{account, dir, file, link, lock, package_declaring, setup};

const D: &str = "/usr/share/ordin/defaults";

/// The directories every package's defaults are under; `defaults` has a
/// mode no made-up directory has, so taking it by mistake shows.
fn base() -> Vec<Entry> {
    vec![
        dir("/usr", 0o755),
        dir("/usr/share", 0o755),
        dir("/usr/share/ordin", 0o755),
        dir(D, 0o711),
    ]
}

/// `entry`, owned by `owner` and `group`.
fn owned(mut entry: Entry, owner: &str, group: &str) -> Entry {
    match &mut entry.kind {
        Kind::Dir(d) => (d.owner, d.group) = (account(owner), account(group)),
        Kind::File(f) => (f.owner, f.group) = (account(owner), account(group)),
        _ => {}
    }
    entry
}

fn accounts() -> Accounts {
    Accounts {
        users: BTreeMap::from([("www".to_owned(), 33)]),
        groups: BTreeMap::from([("www".to_owned(), 34)]),
    }
}

fn stat(mode: u16, uid: u32, gid: u32) -> Stat {
    Stat {
        mode,
        uid,
        gid,
        xattrs: BTreeMap::new(),
    }
}

fn digests(bytes: &[u8]) -> FileDigests {
    file_digests(bytes).unwrap()
}

/// A package with one facet, `entries` above [`base`], the content of its
/// files, and `config` as its manifest's `config` entries.
fn one(
    s: &crate::tests::Setup,
    name: &str,
    entries: Vec<(Entry, Option<Vec<u8>>)>,
    config: &str,
) -> Digest {
    let mut tree = base();
    let mut contents = Vec::new();
    for (e, content) in entries {
        tree.push(e);
        contents.extend(content);
    }
    package_declaring(
        &s.store,
        name,
        &[("runtime", tree)],
        &contents,
        &format!(r#""config":[{config}]"#),
    )
}

fn d(path: &str, mode: u16) -> (Entry, Option<Vec<u8>>) {
    (dir(path, mode), None)
}

fn f(path: &str, bytes: &[u8], mode: u16) -> (Entry, Option<Vec<u8>>) {
    let (e, content) = file(path, bytes, mode);
    (e, Some(content))
}

/// The web package: a three-way file and a drop-in directory in a
/// directory owned by www, beside a file whose name starts with the
/// drop-in's.
fn web(s: &crate::tests::Setup) -> Lock {
    let m = one(
        s,
        "web",
        vec![
            d(&format!("{D}/web"), 0o755),
            (
                owned(dir(&format!("{D}/web/web"), 0o750), "www", "www"),
                None,
            ),
            d(&format!("{D}/web/web/conf.d"), 0o755),
            f(&format!("{D}/web/web/conf.d-old"), b"old", 0o644),
            {
                let (e, c) = f(&format!("{D}/web/web/web.conf"), b"listen 80;\n", 0o640);
                (owned(e, "root", "www"), c)
            },
        ],
        &format!(
            r#"{{"default":"{D}/web/web/conf.d","target":"/etc/web/conf.d"}},{{"default":"{D}/web/web/web.conf","target":"/etc/web/web.conf","merge":"three-way"}}"#
        ),
    );
    lock(&[("web", m, &["runtime"])])
}

fn shown(plan: &EtcPlan) -> Vec<(&str, &EtcKind, &Stat, &str, bool)> {
    plan.entries()
        .map(|(p, e)| (p, &e.kind, &e.stat, e.package.as_str(), e.made_up))
        .collect()
}

#[test]
fn defaults_are_planned_where_their_entries_say() {
    let s = setup();
    let plan = initial_etc(&s.store, &web(&s), &accounts()).unwrap();
    let file = EtcKind::File(digests(b"listen 80;\n"));
    assert_eq!(
        shown(&plan),
        [
            ("web", &EtcKind::Dir, &stat(0o750, 33, 34), "web", false),
            (
                "web/conf.d",
                &EtcKind::Dir,
                &stat(0o755, 0, 0),
                "web",
                false
            ),
            ("web/web.conf", &file, &stat(0o640, 0, 34), "web", false),
        ]
    );
}

#[test]
fn a_drop_in_is_copied_whole_and_parents_are_made_up_beyond_the_defaults() {
    let s = setup();
    // The default is the package's whole defaults directory, which goes
    // deeper into /etc than it is below the defaults.
    let m = one(
        &s,
        "proxy",
        vec![
            d(&format!("{D}/proxy"), 0o750),
            f(&format!("{D}/proxy/a.conf"), b"a", 0o644),
            d(&format!("{D}/proxy/sub"), 0o700),
            f(&format!("{D}/proxy/sub/b.conf"), b"b", 0o600),
        ],
        &format!(r#"{{"default":"{D}/proxy","target":"/etc/proxy/conf.d"}}"#),
    );
    // A three-way default one level below its package's, going three
    // levels into /etc.
    let n = one(
        &s,
        "deep",
        vec![
            d(&format!("{D}/deep"), 0o750),
            f(&format!("{D}/deep/x.conf"), b"x", 0o644),
        ],
        &format!(
            r#"{{"default":"{D}/deep/x.conf","target":"/etc/a/b/x.conf","merge":"three-way"}}"#
        ),
    );
    let plan = initial_etc(
        &s.store,
        &lock(&[("deep", n, &["runtime"]), ("proxy", m, &["runtime"])]),
        &accounts(),
    )
    .unwrap();
    let (a, b, x) = (
        EtcKind::File(digests(b"a")),
        EtcKind::File(digests(b"b")),
        EtcKind::File(digests(b"x")),
    );
    assert_eq!(
        shown(&plan),
        [
            ("a", &EtcKind::Dir, &MADE_UP, "deep", true),
            ("a/b", &EtcKind::Dir, &stat(0o750, 0, 0), "deep", false),
            ("a/b/x.conf", &x, &stat(0o644, 0, 0), "deep", false),
            ("proxy", &EtcKind::Dir, &MADE_UP, "proxy", true),
            (
                "proxy/conf.d",
                &EtcKind::Dir,
                &stat(0o750, 0, 0),
                "proxy",
                false
            ),
            (
                "proxy/conf.d/a.conf",
                &a,
                &stat(0o644, 0, 0),
                "proxy",
                false
            ),
            (
                "proxy/conf.d/sub",
                &EtcKind::Dir,
                &stat(0o700, 0, 0),
                "proxy",
                false
            ),
            (
                "proxy/conf.d/sub/b.conf",
                &b,
                &stat(0o600, 0, 0),
                "proxy",
                false
            ),
        ]
    );
    assert_eq!(MADE_UP, stat(0o755, 0, 0));
}

#[test]
fn defaults_are_checked() {
    let s = setup();
    let caps = {
        let (mut e, c) = f(&format!("{D}/pk/caps"), b"c", 0o644);
        if let Kind::File(file) = &mut e.kind {
            file.capabilities = Some(Capabilities {
                permitted: ["cap_net_raw".parse().unwrap()].into(),
                inheritable: Default::default(),
                effective: true,
            });
        }
        (e, c)
    };
    let common = || {
        vec![
            d(&format!("{D}/pk"), 0o755),
            d(&format!("{D}/pk/dir"), 0o755),
            f(&format!("{D}/pk/file"), b"f", 0o644),
            f(&format!("{D}/pk/suid"), b"s", 0o4644),
            f(&format!("{D}/pk/sgid"), b"g", 0o2644),
            f(&format!("{D}/pk/sticky"), b"t", 0o1644),
            (
                owned(
                    file(&format!("{D}/pk/nobody"), b"n", 0o644).0,
                    "nobody",
                    "root",
                ),
                None,
            ),
            (
                owned(
                    file(&format!("{D}/pk/nogroup"), b"n", 0o644).0,
                    "root",
                    "nobody",
                ),
                None,
            ),
            d(&format!("{D}/pk/links"), 0o755),
            (
                Entry {
                    path: format!("{D}/pk/links/sym").parse().unwrap(),
                    kind: Kind::Symlink(Symlink {
                        target: "x".parse().unwrap(),
                        owner: Account::root(),
                        group: Account::root(),
                    }),
                },
                None,
            ),
            d(&format!("{D}/pk/hard"), 0o755),
            (
                link(&format!("{D}/pk/hard/l"), &format!("{D}/pk/file")),
                None,
            ),
            d(&format!("{D}/pp"), 0o755),
            f(&format!("{D}/pp/x"), b"x", 0o644),
            caps.clone(),
        ]
    };
    let cases: [(&str, &str, &str); 12] = [
        (
            r#""default":"/usr/share/ordin/defaults/pp/x","target":"/etc/x","merge":"three-way""#,
            "/usr/share/ordin/defaults/pp/x",
            "isn't under the package's own /usr/share/ordin/defaults/pk",
        ),
        (
            r#""default":"/usr/share/ordin/defaults/pk/none","target":"/etc/x","merge":"three-way""#,
            "/usr/share/ordin/defaults/pk/none",
            "isn't in the facets the lock installs",
        ),
        (
            r#""default":"/usr/share/ordin/defaults/pk/doc","target":"/etc/x","merge":"three-way""#,
            "/usr/share/ordin/defaults/pk/doc",
            "isn't in the facets the lock installs",
        ),
        (
            r#""default":"/usr/share/ordin/defaults/pk/dir","target":"/etc/x","merge":"three-way""#,
            "/usr/share/ordin/defaults/pk/dir",
            "a three-way default is a regular file",
        ),
        (
            r#""default":"/usr/share/ordin/defaults/pk/file","target":"/etc/x""#,
            "/usr/share/ordin/defaults/pk/file",
            "a drop-in default is a directory",
        ),
        (
            r#""default":"/usr/share/ordin/defaults/pk/suid","target":"/etc/x","merge":"three-way""#,
            "/usr/share/ordin/defaults/pk/suid",
            "is setuid or setgid, which no config file needs",
        ),
        (
            r#""default":"/usr/share/ordin/defaults/pk/sgid","target":"/etc/x","merge":"three-way""#,
            "/usr/share/ordin/defaults/pk/sgid",
            "is setuid or setgid, which no config file needs",
        ),
        (
            r#""default":"/usr/share/ordin/defaults/pk/caps","target":"/etc/x","merge":"three-way""#,
            "/usr/share/ordin/defaults/pk/caps",
            "has file capabilities, which no config file needs",
        ),
        (
            r#""default":"/usr/share/ordin/defaults/pk/links","target":"/etc/x""#,
            "/usr/share/ordin/defaults/pk/links/sym",
            "is a symbolic link; a config default holds only files and directories",
        ),
        (
            r#""default":"/usr/share/ordin/defaults/pk/hard","target":"/etc/x""#,
            "/usr/share/ordin/defaults/pk/hard/l",
            "is a hard link; a config default holds only files and directories",
        ),
        // Both are fine for a target.
        (
            r#""default":"/usr/share/ordin/defaults/pk/nobody","target":"/etc/x","merge":"three-way""#,
            "",
            "user nobody",
        ),
        (
            r#""default":"/usr/share/ordin/defaults/pk/nogroup","target":"/etc/x","merge":"three-way""#,
            "",
            "group nobody",
        ),
    ];
    for (config, path, why) in cases {
        let mut doc = base();
        doc.push(dir(&format!("{D}/pk"), 0o755));
        doc.push(file(&format!("{D}/pk/doc"), b"d", 0o644).0);
        let mut runtime = base();
        let mut contents = Vec::new();
        for (e, c) in common() {
            runtime.push(e);
            contents.extend(c);
        }
        let m = package_declaring(
            &s.store,
            "pk",
            &[("doc", doc), ("runtime", runtime)],
            &contents,
            &format!(r#""config":[{{{config}}}]"#),
        );
        let got = initial_etc(&s.store, &lock(&[("pk", m, &["runtime"])]), &accounts());
        match got {
            Err(Error::Default {
                package,
                path: at,
                why: reason,
            }) => {
                assert_eq!(
                    (package.as_str(), at.as_str(), reason.as_str()),
                    ("pk", path, why)
                );
            }
            Err(Error::NoAccount { kind, name, .. }) => {
                assert_eq!(format!("{kind} {name}"), why);
            }
            other => panic!("{config}: {other:?}"),
        }
    }
    // A sticky file is fine.
    let m = one(
        &s,
        "qq",
        vec![
            d(&format!("{D}/qq"), 0o755),
            f(&format!("{D}/qq/sticky"), b"t", 0o1644),
        ],
        &format!(r#"{{"default":"{D}/qq/sticky","target":"/etc/sticky","merge":"three-way"}}"#),
    );
    let plan = initial_etc(&s.store, &lock(&[("qq", m, &["runtime"])]), &accounts()).unwrap();
    assert_eq!(
        shown(&plan),
        [(
            "sticky",
            &EtcKind::File(digests(b"t")),
            &stat(0o1644, 0, 0),
            "qq",
            false
        )]
    );
}

/// A package `name` whose defaults put `entries` (below its defaults
/// directory) at `targets`, as `(default below it, target, three-way)`.
fn at(
    s: &crate::tests::Setup,
    name: &str,
    entries: Vec<(Entry, Option<Vec<u8>>)>,
    targets: &[(&str, &str, bool)],
) -> Digest {
    let mut all = vec![d(&format!("{D}/{name}"), 0o755)];
    all.extend(entries);
    let config: Vec<String> = targets
        .iter()
        .map(|(default, target, three)| {
            format!(
                r#"{{"default":"{D}/{name}{default}","target":"{target}"{}}}"#,
                if *three {
                    r#","merge":"three-way""#
                } else {
                    ""
                }
            )
        })
        .collect();
    one(s, name, all, &config.join(","))
}

#[test]
fn packages_may_share_only_what_is_the_same() {
    let s = setup();
    let same = |s: &crate::tests::Setup, name: &str| {
        at(
            s,
            name,
            vec![f(&format!("{D}/{name}/x.conf"), b"same", 0o644)],
            &[("/x.conf", "/etc/x.conf", true)],
        )
    };
    let (a, b) = (same(&s, "aa"), same(&s, "bb"));
    let plan = initial_etc(
        &s.store,
        &lock(&[("aa", a, &["runtime"]), ("bb", b, &["runtime"])]),
        &accounts(),
    )
    .unwrap();
    assert_eq!(
        shown(&plan),
        [(
            "x.conf",
            &EtcKind::File(digests(b"same")),
            &stat(0o644, 0, 0),
            "aa",
            false
        )]
    );
    // Different content, or the same content with another mode: conflicts.
    for (bytes, mode) in [(b"other".as_slice(), 0o644), (b"same".as_slice(), 0o600)] {
        let c = at(
            &s,
            "cc",
            vec![f(&format!("{D}/cc/x.conf"), bytes, mode)],
            &[("/x.conf", "/etc/x.conf", true)],
        );
        let got = initial_etc(
            &s.store,
            &lock(&[("aa", a, &["runtime"]), ("cc", c, &["runtime"])]),
            &accounts(),
        );
        assert!(
            matches!(
                &got,
                Err(Error::Conflict { path, first, second })
                    if path == "/etc/x.conf" && first.as_str() == "aa" && second.as_str() == "cc"
            ),
            "{got:?}"
        );
    }
}

#[test]
fn a_made_up_directory_gives_way_only_to_a_directory() {
    let s = setup();
    // mm needs /etc/shared made up, above its drop-in.
    let m = at(&s, "mm", vec![], &[("", "/etc/shared/mm.d", false)]);
    // gg gives /etc/shared from its defaults, as 0750.
    let g = at(
        &s,
        "gg",
        vec![
            d(&format!("{D}/gg/shared"), 0o750),
            f(&format!("{D}/gg/shared/g.conf"), b"gg", 0o644),
        ],
        &[("/shared/g.conf", "/etc/shared/g.conf", true)],
    );
    // hh gives a different /etc/shared.
    let h = at(
        &s,
        "hh",
        vec![
            d(&format!("{D}/hh/shared"), 0o700),
            f(&format!("{D}/hh/shared/h.conf"), b"hh", 0o644),
        ],
        &[("/shared/h.conf", "/etc/shared/h.conf", true)],
    );
    // ff has a file at /etc/shared.
    let fl = at(
        &s,
        "ff",
        vec![f(&format!("{D}/ff/shared"), b"ff", 0o644)],
        &[("/shared", "/etc/shared", true)],
    );
    for order in [[("gg", g), ("mm", m)], [("mm", m), ("gg", g)]] {
        let plan = initial_etc(
            &s.store,
            &lock(&[
                (order[0].0, order[0].1, &["runtime"]),
                (order[1].0, order[1].1, &["runtime"]),
            ]),
            &accounts(),
        )
        .unwrap();
        let shared = plan.entries().find(|(p, _)| *p == "shared").unwrap().1;
        assert_eq!(
            (&shared.stat, shared.package.as_str(), shared.made_up),
            (&stat(0o750, 0, 0), "gg", false)
        );
    }
    for (one, two) in [
        (("gg", g), ("hh", h)),
        (("ff", fl), ("mm", m)),
        (("mm", m), ("ff", fl)),
    ] {
        let got = initial_etc(
            &s.store,
            &lock(&[(one.0, one.1, &["runtime"]), (two.0, two.1, &["runtime"])]),
            &accounts(),
        );
        assert!(
            matches!(
                &got,
                Err(Error::Conflict { path, first, second })
                    if path == "/etc/shared" && first.as_str() == one.0 && second.as_str() == two.0
            ),
            "{got:?}"
        );
    }
}

/// The mode bits of `path`.
fn mode(path: &Path) -> u32 {
    fs::symlink_metadata(path).unwrap().permissions().mode() & 0o7777
}

/// What is in `dir`, sorted.
fn names(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}

#[test]
fn the_plan_is_written_as_etc() {
    let s = setup();
    let plan = initial_etc(&s.store, &web(&s), &accounts()).unwrap();
    // No /etc, and an empty one: both are written.
    for empty in [false, true] {
        let root = tempfile::tempdir().unwrap();
        let r = root.path();
        if empty {
            fs::create_dir(r.join("etc")).unwrap();
        }
        write_etc(r, &plan, &s.store, Owners::Leave).unwrap();
        assert_eq!(names(r), ["etc"]);
        assert_eq!(names(&r.join("etc")), ["web"]);
        assert_eq!(names(&r.join("etc/web")), ["conf.d", "web.conf"]);
        assert_eq!(names(&r.join("etc/web/conf.d")), Vec::<String>::new());
        assert_eq!(
            fs::read(r.join("etc/web/web.conf")).unwrap(),
            b"listen 80;\n"
        );
        assert_eq!(mode(&r.join("etc")), 0o755);
        assert_eq!(mode(&r.join("etc/web")), 0o750);
        assert_eq!(mode(&r.join("etc/web/conf.d")), 0o755);
        assert_eq!(mode(&r.join("etc/web/web.conf")), 0o640);
        // Left to the caller.
        let me = fs::metadata(r).unwrap();
        let file = fs::metadata(r.join("etc/web/web.conf")).unwrap();
        assert_eq!((file.uid(), file.gid()), (me.uid(), me.gid()));
    }
}

/// A plan of `entries`, for writing.
fn plan_of(entries: Vec<(&str, EtcKind, u16)>) -> EtcPlan {
    EtcPlan {
        entries: entries
            .into_iter()
            .map(|(p, kind, mode)| {
                (
                    p.to_owned(),
                    EtcEntry {
                        kind,
                        stat: stat(mode, 0, 0),
                        package: "pk".parse().unwrap(),
                        made_up: false,
                    },
                )
            })
            .collect(),
    }
}

#[test]
fn an_existing_etc_is_never_touched_and_nothing_is_left_behind() {
    let s = setup();
    let content = b"content".to_vec();
    let digests = digests(&content);
    s.store
        .add_file(&digests, |c| std::io::Write::write_all(c, &content))
        .unwrap();
    // Closed directories and read-only files, to be cleaned up.
    let plan = plan_of(vec![
        ("a", EtcKind::Dir, 0o555),
        ("a/b", EtcKind::Dir, 0o500),
        ("a/b/f", EtcKind::File(digests), 0o444),
        ("g", EtcKind::File(digests), 0o400),
    ]);
    let root = tempfile::tempdir().unwrap();
    let r = root.path();
    // An /etc with something in it.
    fs::create_dir(r.join("etc")).unwrap();
    fs::write(r.join("etc/hostname"), b"h").unwrap();
    assert!(matches!(
        write_etc(r, &plan, &s.store, Owners::Leave),
        Err(Error::EtcExists(p)) if p.ends_with("/etc")
    ));
    assert_eq!(names(r), ["etc"]);
    assert_eq!(names(&r.join("etc")), ["hostname"]);
    // An /etc that is a file, or a symbolic link to an empty directory.
    fs::remove_dir_all(r.join("etc")).unwrap();
    fs::write(r.join("etc"), b"").unwrap();
    assert!(matches!(
        write_etc(r, &plan, &s.store, Owners::Leave),
        Err(Error::EtcExists(_))
    ));
    assert_eq!(names(r), ["etc"]);
    fs::remove_file(r.join("etc")).unwrap();
    fs::create_dir(r.join("elsewhere")).unwrap();
    std::os::unix::fs::symlink("elsewhere", r.join("etc")).unwrap();
    assert!(matches!(
        write_etc(r, &plan, &s.store, Owners::Leave),
        Err(Error::EtcExists(_))
    ));
    assert_eq!(names(r), ["elsewhere", "etc"]);
    assert!(fs::symlink_metadata(r.join("etc")).unwrap().is_symlink());
    assert_eq!(names(&r.join("elsewhere")), Vec::<String>::new());
    // And then it is written.
    fs::remove_file(r.join("etc")).unwrap();
    write_etc(r, &plan, &s.store, Owners::Leave).unwrap();
    assert_eq!(fs::read(r.join("etc/a/b/f")).unwrap(), content);
    assert_eq!(
        (
            mode(&r.join("etc/a")),
            mode(&r.join("etc/a/b")),
            mode(&r.join("etc/g"))
        ),
        (0o555, 0o500, 0o400)
    );
    // Open again, so the temporary directory can be removed.
    for d in ["etc/a", "etc/a/b"] {
        fs::set_permissions(r.join(d), fs::Permissions::from_mode(0o755)).unwrap();
    }
}

#[test]
fn a_missing_object_leaves_nothing_behind() {
    let s = setup();
    let plan = plan_of(vec![
        ("a", EtcKind::Dir, 0o755),
        ("a/f", EtcKind::File(digests(b"not stored")), 0o644),
    ]);
    let root = tempfile::tempdir().unwrap();
    let got = write_etc(root.path(), &plan, &s.store, Owners::Leave);
    assert!(matches!(got, Err(Error::Store(_))), "{got:?}");
    assert_eq!(names(root.path()), Vec::<String>::new());
}

#[test]
fn a_leftover_staging_directory_or_a_linked_root_is_refused() {
    let s = setup();
    let plan = plan_of(vec![("a", EtcKind::Dir, 0o755)]);
    let root = tempfile::tempdir().unwrap();
    let r = root.path();
    fs::create_dir(r.join(STAGING)).unwrap();
    fs::write(r.join(STAGING).join("x"), b"").unwrap();
    assert!(matches!(
        write_etc(r, &plan, &s.store, Owners::Leave),
        Err(Error::Staging(p)) if p.ends_with("/.ordin-etc.new")
    ));
    assert_eq!(names(&r.join(STAGING)), ["x"]);
    assert_eq!(names(r), [STAGING]);
    // The root itself isn't followed through a link.
    let linked = r.join("linked");
    std::os::unix::fs::symlink(r.join(STAGING), &linked).unwrap();
    assert!(matches!(
        write_etc(&linked, &plan, &s.store, Owners::Leave),
        Err(Error::Write { what, .. }) if what.starts_with("opening ")
    ));
    // Nor is a root that isn't there. The message holds the cause, which
    // isn't given again as its source.
    let e = write_etc(&r.join("none"), &plan, &s.store, Owners::Leave).unwrap_err();
    let Error::Write { what, cause } = &e else {
        panic!("{e}")
    };
    assert!(what.starts_with("opening "), "{e}");
    assert_eq!(e.to_string(), format!("{what}: {cause}"));
    assert!(std::error::Error::source(&e).is_none());
}

#[test]
fn owners_are_set_only_when_asked() {
    if rustix::process::geteuid().is_root() {
        // As root they can be set; the root-only test checks that.
        return;
    }
    let s = setup();
    let plan = plan_of(vec![("a", EtcKind::Dir, 0o755)]);
    let root = tempfile::tempdir().unwrap();
    let got = write_etc(root.path(), &plan, &s.store, Owners::Set);
    assert!(
        matches!(&got, Err(Error::Write { what, .. }) if what == "setting the owner of /etc/a"),
        "{got:?}"
    );
    assert_eq!(names(root.path()), Vec::<String>::new());
}

#[test]
fn attributes_are_written() {
    let s = setup();
    let mut plan = plan_of(vec![("a", EtcKind::Dir, 0o755)]);
    if let Some(e) = plan.entries.get_mut("a") {
        e.stat.xattrs = BTreeMap::from([(b"user.ordin".to_vec(), b"v".to_vec())]);
    }
    let root = tempfile::tempdir().unwrap();
    let r = root.path();
    // Only where the file system has user attributes.
    if rustix::fs::setxattr(r, "user.probe", b"", XattrFlags::empty()).is_err() {
        return;
    }
    write_etc(r, &plan, &s.store, Owners::Leave).unwrap();
    let mut value = [0u8; 8];
    let n = rustix::fs::getxattr(r.join("etc/a"), "user.ordin", &mut value).unwrap();
    assert_eq!(&value[..n], b"v");
}
