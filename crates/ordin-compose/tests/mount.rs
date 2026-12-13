// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! A composed `/usr` mounts and reads back (ORD-220), the way the
//! initramfs will mount it: the image with erofs, and over it with
//! overlayfs the store's file objects as a data-only layer, with
//! `verity=require`, so every file is checked by the kernel as it is read.
//!
//! This needs root, erofs, overlayfs and a file system with fs-verity, so
//! it runs only where `ORDIN_TEST_MOUNT_DIR` names a directory on one; CI's
//! fs-verity job runs it with sudo, and sets `ORDIN_TEST_MOUNT_REQUIRED` so
//! a missing directory fails rather than skips. `fsck.erofs` checks the
//! image first.

#[cfg(test)]
mod mount {
    use std::collections::{BTreeMap, BTreeSet};
    use std::fs;
    use std::io::Write;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use std::path::{Path, PathBuf};
    use std::process::Command;

    use ordin_compose::{Accounts, compose};
    use ordin_core::{Account, Arch, Digest, Mode};
    use ordin_manifest::Manifest;
    use ordin_plan::{Lock, Package, Policy};
    use ordin_store::{Store, Verity};
    use ordin_tree::{Capabilities, Dir, Entry, File, Kind, Symlink, Tree, Xattrs, file_digests};

    fn run(program: &str, args: &[&str]) {
        let out = Command::new(program).args(args).output().unwrap();
        assert!(
            out.status.success(),
            "{program} {args:?}: {}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    /// Unmounts what was mounted, in reverse, however the test ends.
    struct Mounts(Vec<PathBuf>);

    impl Drop for Mounts {
        fn drop(&mut self) {
            for at in self.0.iter().rev() {
                let _ = Command::new("umount").arg(at).status();
            }
        }
    }

    fn dir(path: &str, mode: u16) -> Entry {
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

    fn file(path: &str, bytes: &[u8], mode: u16, owner: &str) -> Entry {
        let d = file_digests(bytes).unwrap();
        Entry {
            path: path.parse().unwrap(),
            kind: Kind::File(File {
                mode: Mode::new(mode).unwrap(),
                owner: owner.parse().unwrap(),
                group: Account::root(),
                size: d.size,
                content: d.content,
                fsverity: d.fsverity,
                xattrs: Xattrs::new(),
                capabilities: None,
            }),
        }
    }

    #[test]
    fn a_composed_usr_mounts_and_reads_back() {
        let Some(base) = std::env::var_os("ORDIN_TEST_MOUNT_DIR") else {
            assert!(
                std::env::var_os("ORDIN_TEST_MOUNT_REQUIRED").is_none(),
                "ORDIN_TEST_MOUNT_DIR isn't set"
            );
            return;
        };
        let work = tempfile::tempdir_in(base).unwrap();
        let w = work.path();
        let store = Store::create(&w.join("store"), Verity::Require).unwrap();

        // Contents: inline and object files of several sizes.
        let contents: BTreeMap<&str, Vec<u8>> = BTreeMap::from([
            ("/usr/bin/tiny", b"#!/bin/sh\necho hi\n".to_vec()),
            ("/usr/bin/sixty-four", vec![b'6'; 64]),
            ("/usr/bin/sixty-five", vec![b'5'; 65]),
            ("/usr/lib/block", (0..4096u32).map(|i| i as u8).collect()),
            (
                "/usr/lib/large",
                (0..300_000u32).map(|i| (i * 7) as u8).collect(),
            ),
            ("/usr/share/empty", Vec::new()),
        ]);
        for bytes in contents.values() {
            let d = file_digests(bytes.as_slice()).unwrap();
            store.add_file(&d, |c| c.write_all(bytes)).unwrap();
        }
        let mut entries = vec![
            dir("/usr", 0o755),
            dir("/usr/bin", 0o755),
            dir("/usr/lib", 0o755),
            dir("/usr/share", 0o755),
            dir("/usr/share/games", 0o2775),
            Entry {
                path: "/usr/lib/libx.so".parse().unwrap(),
                kind: Kind::Symlink(Symlink {
                    target: "block".parse().unwrap(),
                    owner: Account::root(),
                    group: Account::root(),
                }),
            },
            Entry {
                path: "/usr/bin/tiny2".parse().unwrap(),
                kind: Kind::HardLink("/usr/bin/tiny".parse().unwrap()),
            },
        ];
        for (path, bytes) in &contents {
            let mode = if path.starts_with("/usr/bin/") {
                0o4755
            } else {
                0o644
            };
            let owner = if *path == "/usr/lib/large" {
                "www"
            } else {
                "root"
            };
            let mut e = file(path, bytes, mode, owner);
            if *path == "/usr/bin/sixty-five"
                && let Kind::File(f) = &mut e.kind
            {
                f.capabilities = Some(Capabilities {
                    permitted: BTreeSet::from(["cap_net_raw".parse().unwrap()]),
                    inheritable: BTreeSet::new(),
                    effective: true,
                });
            }
            entries.push(e);
        }
        let tree = Tree::new(entries).unwrap();
        let tree_digest = tree.digest().unwrap();
        store
            .add_meta(&tree_digest, &tree.to_canonical_bytes().unwrap())
            .unwrap();
        let manifest = Manifest::from_json(&format!(
            r#"{{"ordin":1,"name":"aa","version":{{"upstream":"1","release":"1"}},"kind":"base","arch":"x86_64","summary":"A test package","license":{{"spdx":"NONE"}},"facets":{{"runtime":{{"tree":"{tree_digest}","size":0}}}}}}"#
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
                name: "aa".parse().unwrap(),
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
            groups: BTreeMap::new(),
        };
        let image = compose(&store, &lock, &accounts).unwrap();
        let (record, _) = store.new_generation(&lock, None, Some(&image)).unwrap();
        let image_path = w.join("store/generations/1/usr.erofs");
        assert_eq!(
            record.usr.map(|u| u.image),
            Some(file_digests(image.as_slice()).unwrap().fsverity)
        );
        run("fsck.erofs", &[image_path.to_str().unwrap()]);

        let meta = w.join("meta");
        let usr = w.join("usr");
        fs::create_dir(&meta).unwrap();
        fs::create_dir(&usr).unwrap();
        let mut mounts = Mounts(Vec::new());
        run(
            "mount",
            &[
                "-t",
                "erofs",
                "-o",
                "ro,loop",
                image_path.to_str().unwrap(),
                meta.to_str().unwrap(),
            ],
        );
        mounts.0.push(meta.clone());
        let objects = w.join("store/objects/files");
        let options = format!(
            "ro,lowerdir={}::{},redirect_dir=on,metacopy=on,verity=require",
            meta.display(),
            objects.display()
        );
        run(
            "mount",
            &[
                "-t",
                "overlay",
                "overlay",
                "-o",
                &options,
                usr.to_str().unwrap(),
            ],
        );
        mounts.0.push(usr.clone());

        let at = |p: &str| -> PathBuf { usr.join(p.strip_prefix("/usr/").unwrap()) };
        for (path, bytes) in &contents {
            assert_eq!(&fs::read(at(path)).unwrap(), bytes, "{path}");
            let m = fs::metadata(at(path)).unwrap();
            let mode = if path.starts_with("/usr/bin/") {
                0o4755
            } else {
                0o644
            };
            assert_eq!(m.permissions().mode() & 0o7777, mode, "{path}");
            let uid = if *path == "/usr/lib/large" { 33 } else { 0 };
            assert_eq!((m.uid(), m.gid()), (uid, 0), "{path}");
        }
        let games = fs::metadata(usr.join("share/games")).unwrap();
        assert!(games.is_dir());
        assert_eq!(games.permissions().mode() & 0o7777, 0o2775);
        assert_eq!(
            fs::read_link(usr.join("lib/libx.so")).unwrap(),
            Path::new("block")
        );
        assert_eq!(
            fs::metadata(usr.join("bin/tiny")).unwrap().ino(),
            fs::metadata(usr.join("bin/tiny2")).unwrap().ino()
        );
        let cap = rustix::fs::getxattr(
            usr.join("bin/sixty-five"),
            "security.capability",
            &mut [0u8; 64],
        );
        assert_eq!(cap.unwrap(), 20);
        // Every name, and nothing else (the whiteout stubs aren't shown).
        let mut names: Vec<String> = fs::read_dir(&usr)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        assert_eq!(names, ["bin", "lib", "share"]);
        drop(mounts);
    }
}
