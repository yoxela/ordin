// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! The initial `/etc` gets the owners its plan says (ORD-221), which only
//! root can give.
//!
//! This runs only where `ORDIN_TEST_ROOT_DIR` names a directory to work
//! in, as root; CI's fs-verity job runs it with sudo, and sets
//! `ORDIN_TEST_ROOT_REQUIRED` so a missing directory fails rather than
//! skips.

#[cfg(test)]
mod root {
    use std::collections::{BTreeMap, BTreeSet};
    use std::fs;
    use std::io::Write;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    use ordin_compose::{Accounts, Owners, initial_etc, write_etc};
    use ordin_core::{Account, Arch, Digest, Mode};
    use ordin_manifest::Manifest;
    use ordin_plan::{Lock, Package, Policy};
    use ordin_store::{Store, Verity};
    use ordin_tree::{Dir, Entry, File, Kind, Tree, Xattrs, file_digests};

    const D: &str = "/usr/share/ordin/defaults/web";

    fn dir(path: &str, mode: u16, owner: &str, group: &str) -> Entry {
        Entry {
            path: path.parse().unwrap(),
            kind: Kind::Dir(Dir {
                mode: Mode::new(mode).unwrap(),
                owner: owner.parse().unwrap(),
                group: group.parse().unwrap(),
                xattrs: Xattrs::new(),
            }),
        }
    }

    fn file(path: &str, bytes: &[u8], mode: u16, owner: &str, group: &str) -> Entry {
        let d = file_digests(bytes).unwrap();
        Entry {
            path: path.parse().unwrap(),
            kind: Kind::File(File {
                mode: Mode::new(mode).unwrap(),
                owner: owner.parse().unwrap(),
                group: group.parse().unwrap(),
                size: d.size,
                content: d.content,
                fsverity: d.fsverity,
                xattrs: Xattrs::new(),
                capabilities: None,
            }),
        }
    }

    #[test]
    fn the_initial_etc_gets_its_owners() {
        let Some(base) = std::env::var_os("ORDIN_TEST_ROOT_DIR") else {
            assert!(
                std::env::var_os("ORDIN_TEST_ROOT_REQUIRED").is_none(),
                "ORDIN_TEST_ROOT_DIR isn't set"
            );
            return;
        };
        let work = tempfile::tempdir_in(base).unwrap();
        let w = work.path();
        let store = Store::create(&w.join("store"), Verity::WhereSupported).unwrap();
        let conf = b"listen 80;\n";
        let d = file_digests(conf.as_slice()).unwrap();
        store.add_file(&d, |c| c.write_all(conf)).unwrap();
        let root = Account::root().to_string();
        let tree = Tree::new(vec![
            dir("/usr", 0o755, &root, &root),
            dir("/usr/share", 0o755, &root, &root),
            dir("/usr/share/ordin", 0o755, &root, &root),
            dir("/usr/share/ordin/defaults", 0o755, &root, &root),
            dir(D, 0o755, &root, &root),
            // setgid, which a change of owner would clear if set first.
            dir(&format!("{D}/web"), 0o2750, "www", "www"),
            file(&format!("{D}/web/web.conf"), conf, 0o640, "root", "www"),
        ])
        .unwrap();
        let tree_digest = tree.digest().unwrap();
        store
            .add_meta(&tree_digest, &tree.to_canonical_bytes().unwrap())
            .unwrap();
        let manifest = Manifest::from_json(&format!(
            r#"{{"ordin":1,"name":"web","version":{{"upstream":"1","release":"1"}},"kind":"base","arch":"x86_64","summary":"A test package","license":{{"spdx":"NONE"}},"facets":{{"runtime":{{"tree":"{tree_digest}","size":0}}}},"declares":{{"config":[{{"default":"{D}/web/web.conf","target":"/etc/web/web.conf","merge":"three-way"}}]}}}}"#
        ))
        .unwrap();
        let manifest_digest: Digest = manifest.digest().unwrap();
        store
            .add_meta(&manifest_digest, &manifest.to_canonical_bytes().unwrap())
            .unwrap();
        let lock = Lock {
            arch: Arch::X86_64,
            request: Vec::new(),
            snapshot: None,
            policy: Policy::default(),
            packages: vec![Package {
                name: "web".parse().unwrap(),
                version: "1-1".parse().unwrap(),
                arch: Arch::X86_64,
                manifest: manifest_digest,
                facets: BTreeSet::from(["runtime".parse().unwrap()]),
            }],
            choices: Vec::new(),
            soft: Vec::new(),
        };
        let accounts = Accounts {
            users: BTreeMap::from([("www".to_owned(), 33)]),
            groups: BTreeMap::from([("www".to_owned(), 34)]),
        };
        let plan = initial_etc(&store, &lock, &accounts).unwrap();
        let target = w.join("root");
        fs::create_dir(&target).unwrap();
        write_etc(&target, &plan, &store, Owners::Set).unwrap();

        let check = |path: &str, mode: u32, uid: u32, gid: u32| {
            let m = fs::symlink_metadata(target.join(path)).unwrap();
            assert_eq!(
                (m.permissions().mode() & 0o7777, m.uid(), m.gid()),
                (mode, uid, gid),
                "{path}"
            );
        };
        check("etc", 0o755, 0, 0);
        check("etc/web", 0o2750, 33, 34);
        check("etc/web/web.conf", 0o640, 0, 34);
        assert_eq!(fs::read(target.join("etc/web/web.conf")).unwrap(), conf);
    }
}
