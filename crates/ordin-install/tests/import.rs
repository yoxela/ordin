// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! Importing packages into a store (ORD-200): what is written, and that
//! nothing is unless the package verifies and is trusted.

#[cfg(test)]
mod import {
    use std::collections::{BTreeMap, BTreeSet};
    use std::fs;
    use std::io::{self, Cursor};
    use std::path::{Path, PathBuf};

    use ordin_archive::{Options, Package, Source, write};
    use ordin_core::{Account, Digest, Facet};
    use ordin_install::{Error, Imported, Trust, import};
    use ordin_manifest::Manifest;
    use ordin_sign::{Pin, PublicKey, SecretKey, TrustedRoot};
    use ordin_store::{Store, Verity};
    use ordin_tree::chunk::ChunkParams;
    use ordin_tree::{
        DIR_MODE, Dir, Entry, FILE_MODE, File, Kind, Tree, TreePath, Xattrs, file_digests,
    };

    const LICENSE: &[u8] = b"Permission is hereby granted, free of charge...\n";
    const KEYLESS: &[u8] = include_bytes!("../../ordin-archive/tests/data/keyless.ordin");
    const IDENTITY: &str =
        "https://github.com/yoxela/ordin/.github/workflows/ci.yml@refs/pull/45/merge";
    const ISSUER: &str = "https://token.actions.githubusercontent.com";

    fn f(name: &str) -> Facet {
        name.parse().unwrap()
    }

    fn dir(path: &str) -> Entry {
        Entry {
            path: path.parse().unwrap(),
            kind: Kind::Dir(Dir {
                mode: DIR_MODE,
                owner: Account::root(),
                group: Account::root(),
                xattrs: Xattrs::new(),
            }),
        }
    }

    fn file(path: &str, bytes: &[u8]) -> Entry {
        let d = file_digests(bytes).unwrap();
        Entry {
            path: path.parse().unwrap(),
            kind: Kind::File(File {
                mode: FILE_MODE,
                owner: Account::root(),
                group: Account::root(),
                size: d.size,
                content: d.content,
                fsverity: d.fsverity,
                xattrs: Xattrs::new(),
                capabilities: None,
            }),
        }
    }

    struct Files(BTreeMap<String, Vec<u8>>);

    impl Source for Files {
        type Reader = Cursor<Vec<u8>>;
        fn open(&mut self, path: &TreePath, _: &File) -> io::Result<Self::Reader> {
            self.0
                .get(path.as_str())
                .cloned()
                .map(Cursor::new)
                .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no such file"))
        }
    }

    const HELLO: &[u8] = b"#!/bin/sh\necho hello\n";
    const README: &[u8] = b"Says hello.\n";

    fn big() -> Vec<u8> {
        (0..4000u32)
            .flat_map(|i| (i * 7919).to_le_bytes())
            .collect()
    }

    /// A package with a runtime and a doc facet: a file in both, a copy
    /// of it, and a hard link. Signed with `keys`.
    fn package(keys: &[&SecretKey]) -> (Vec<u8>, Digest) {
        let big = big();
        let runtime = Tree::new(vec![
            dir("/usr"),
            dir("/usr/bin"),
            file("/usr/bin/hello", HELLO),
            Entry {
                path: "/usr/bin/hello2".parse().unwrap(),
                kind: Kind::HardLink("/usr/bin/hello".parse().unwrap()),
            },
            dir("/usr/lib"),
            file("/usr/lib/big", &big),
            file("/usr/lib/big-copy", &big),
        ])
        .unwrap();
        let doc = Tree::new(vec![
            dir("/usr"),
            dir("/usr/share"),
            file("/usr/share/README", README),
            file("/usr/share/big", &big),
        ])
        .unwrap();
        let trees = BTreeMap::from([(f("runtime"), runtime), (f("doc"), doc)]);
        let licenses = BTreeMap::from([("MIT".to_owned(), LICENSE.to_vec())]);
        let facets: Vec<String> = trees
            .iter()
            .map(|(facet, tree)| {
                let size: u64 = tree
                    .entries()
                    .iter()
                    .map(|e| match &e.kind {
                        Kind::File(f) => f.size,
                        _ => 0,
                    })
                    .sum();
                format!(
                    r#""{facet}":{{"tree":"{}","size":{size}}}"#,
                    tree.digest().unwrap()
                )
            })
            .collect();
        let manifest = Manifest::from_json(&format!(
            r#"{{"ordin":1,"name":"hello","version":{{"upstream":"2.12","release":"1"}},"kind":"base","arch":"x86_64","summary":"Prints a friendly greeting","license":{{"spdx":"MIT","texts":{{"MIT":"{}"}}}},"facets":{{{}}}}}"#,
            Digest::blake3(LICENSE),
            facets.join(",")
        ))
        .unwrap();
        let identity = manifest.digest().unwrap();
        let signatures: Vec<_> = keys.iter().map(|k| k.sign(&identity).unwrap()).collect();
        let mut files = Files(BTreeMap::from([
            ("/usr/bin/hello".to_owned(), HELLO.to_vec()),
            ("/usr/lib/big".to_owned(), big.clone()),
            ("/usr/lib/big-copy".to_owned(), big.clone()),
            ("/usr/share/README".to_owned(), README.to_vec()),
            ("/usr/share/big".to_owned(), big),
        ]));
        let spool = tempfile::tempdir().unwrap();
        let mut out = Vec::new();
        write(
            &Package {
                manifest: &manifest,
                trees: &trees,
                licenses: &licenses,
                chunking: ChunkParams::new(64, 256, 1024, 256, 1).unwrap(),
                signatures: &signatures,
                bundles: &[],
            },
            &mut files,
            &Options::default(),
            spool.path(),
            &mut out,
        )
        .unwrap();
        (out, identity)
    }

    struct Setup {
        _dir: tempfile::TempDir,
        root: PathBuf,
        store: Store,
    }

    fn setup() -> Setup {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("store");
        let store = Store::create(&root, Verity::WhereSupported).unwrap();
        Setup {
            _dir: dir,
            root,
            store,
        }
    }

    fn object(root: &Path, content: &[u8]) -> PathBuf {
        let d = file_digests(content).unwrap();
        let h: String = d
            .fsverity
            .bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        root.join("objects/files").join(&h[..2]).join(&h[2..])
    }

    /// Every file under `dir`.
    fn files_under(dir: &Path) -> Vec<PathBuf> {
        let mut out = Vec::new();
        for entry in fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                out.extend(files_under(&path));
            } else {
                out.push(path);
            }
        }
        out.sort();
        out
    }

    fn facets(names: &[&str]) -> BTreeSet<Facet> {
        names.iter().map(|n| f(n)).collect()
    }

    fn keys(key: &SecretKey) -> BTreeSet<PublicKey> {
        BTreeSet::from([key.public_key()])
    }

    fn signers<'a>(keys: &'a BTreeSet<PublicKey>, root: &'a TrustedRoot) -> Trust<'a> {
        Trust::Signers {
            keys,
            pins: &[],
            root,
        }
    }

    #[test]
    fn a_trusted_package_is_imported_with_the_facets_asked_for() {
        let s = setup();
        let key = SecretKey::generate().unwrap();
        let (bytes, identity) = package(&[&key]);
        let trusted = keys(&key);
        let root = TrustedRoot::public_good().unwrap();
        let imported = import(
            &s.store,
            Cursor::new(&bytes),
            &facets(&["runtime"]),
            &signers(&trusted, &root),
        )
        .unwrap();
        let big = big();
        assert_eq!(
            imported,
            Imported {
                package: identity,
                trusted_by: Some(format!("key {}", key.public_key())),
                facets: facets(&["runtime"]),
                written: 2,
                present: 0,
                bytes: (HELLO.len() + big.len()) as u64,
                verity: false,
            }
        );
        assert_eq!(fs::read(object(&s.root, HELLO)).unwrap(), HELLO);
        assert_eq!(fs::read(object(&s.root, &big)).unwrap(), big);
        assert!(!object(&s.root, README).exists());
        // Every tree, the license, the signature and the manifest.
        assert!(s.store.has_meta(&identity).unwrap());
        assert!(s.store.has_meta(&Digest::blake3(LICENSE)).unwrap());
        let mut reader = ordin_archive::Reader::open(Cursor::new(&bytes)).unwrap();
        for facet in ["runtime", "doc"] {
            let tree = reader.tree(&f(facet)).unwrap();
            assert_eq!(
                s.store.read_meta(&tree.digest().unwrap(), 1 << 20).unwrap(),
                tree.to_canonical_bytes().unwrap()
            );
        }
        let manifest = s.store.read_meta(&identity, 1 << 20).unwrap();
        assert_eq!(Manifest::from_signed_bytes(&manifest).unwrap().1, identity);
        assert_eq!(
            s.store.signatures(&identity, 1 << 16).unwrap(),
            vec![reader.signatures()[0].to_bytes()]
        );
        // Again, with the doc facet: only its new file is written.
        let again = import(
            &s.store,
            Cursor::new(&bytes),
            &facets(&["doc"]),
            &signers(&trusted, &root),
        )
        .unwrap();
        assert_eq!((again.written, again.present), (1, 1));
        assert_eq!(again.bytes, README.len() as u64);
        assert_eq!(fs::read(object(&s.root, README)).unwrap(), README);
        // With no facets, only the package's metadata.
        let none = import(
            &s.store,
            Cursor::new(&bytes),
            &facets(&[]),
            &signers(&trusted, &root),
        )
        .unwrap();
        assert_eq!((none.written, none.present, none.bytes), (0, 0, 0));
        assert!(none.verity);
    }

    #[test]
    fn nothing_is_written_for_a_package_that_isnt_trusted() {
        let s = setup();
        let key = SecretKey::generate().unwrap();
        let other = SecretKey::generate().unwrap();
        let root = TrustedRoot::public_good().unwrap();
        let (signed, identity) = package(&[&key]);
        let trusted = keys(&other);
        let e = import(
            &s.store,
            Cursor::new(&signed),
            &facets(&["runtime"]),
            &signers(&trusted, &root),
        )
        .unwrap_err();
        assert!(matches!(e, Error::Untrusted(_)), "{e}");
        assert_eq!(
            e.to_string(),
            format!(
                "the package isn't signed by anyone trusted: key {} isn't trusted",
                key.public_key()
            )
        );
        let (unsigned, _) = package(&[]);
        let e = import(
            &s.store,
            Cursor::new(&unsigned),
            &facets(&["runtime"]),
            &signers(&trusted, &root),
        )
        .unwrap_err();
        assert_eq!(e.to_string(), "the package isn't signed");
        // A facet the package doesn't have.
        let trusted = keys(&key);
        let e = import(
            &s.store,
            Cursor::new(&signed),
            &facets(&["runtime", "gui"]),
            &signers(&trusted, &root),
        )
        .unwrap_err();
        assert_eq!(e.to_string(), "the package has no facet gui");
        // A changed byte.
        let mut damaged = signed.clone();
        let at = damaged.len() / 2;
        damaged[at] ^= 1;
        let e = import(
            &s.store,
            Cursor::new(&damaged),
            &facets(&["runtime"]),
            &signers(&trusted, &root),
        )
        .unwrap_err();
        // The message holds its cause, which isn't given again as its
        // source: whatever prints the chain prints the cause once.
        let Error::Package(cause) = &e else {
            panic!("{e}")
        };
        assert_eq!(e.to_string(), format!("the package {cause}"));
        assert!(std::error::Error::source(&e).is_none());
        assert!(files_under(&s.root.join("objects")).is_empty());
        assert!(!s.store.has_meta(&identity).unwrap());
    }

    #[test]
    fn unchecked_trust_still_checks_integrity() {
        let s = setup();
        let (unsigned, identity) = package(&[]);
        let imported = import(
            &s.store,
            Cursor::new(&unsigned),
            &facets(&["runtime", "doc"]),
            &Trust::Unchecked,
        )
        .unwrap();
        assert_eq!(imported.trusted_by, None);
        assert_eq!((imported.written, imported.present), (3, 0));
        assert!(s.store.has_meta(&identity).unwrap());
        let mut damaged = unsigned.clone();
        let at = damaged.len() / 2;
        damaged[at] ^= 1;
        assert!(matches!(
            import(
                &setup().store,
                Cursor::new(&damaged),
                &facets(&[]),
                &Trust::Unchecked
            ),
            Err(Error::Package(_))
        ));
    }

    #[test]
    fn a_keyless_signature_is_trusted_by_its_pinned_identity() {
        let s = setup();
        let root = TrustedRoot::public_good().unwrap();
        let none = BTreeSet::new();
        let pin = [Pin {
            identity: IDENTITY.to_owned(),
            issuer: ISSUER.to_owned(),
        }];
        let trust = Trust::Signers {
            keys: &none,
            pins: &pin,
            root: &root,
        };
        let imported = import(&s.store, Cursor::new(KEYLESS), &BTreeSet::new(), &trust).unwrap();
        assert_eq!(
            imported.trusted_by,
            Some(format!("{IDENTITY} from {ISSUER}"))
        );
        assert_eq!(
            s.store
                .signatures(&imported.package, 1 << 16)
                .unwrap()
                .len(),
            1
        );
        // Another identity isn't trusted.
        let other = [Pin {
            identity: format!("{IDENTITY}x"),
            issuer: ISSUER.to_owned(),
        }];
        let trust = Trust::Signers {
            keys: &none,
            pins: &other,
            root: &root,
        };
        let e = import(
            &setup().store,
            Cursor::new(KEYLESS),
            &BTreeSet::new(),
            &trust,
        )
        .unwrap_err();
        assert_eq!(
            e.to_string(),
            format!(
                "the package isn't signed by anyone trusted: {IDENTITY} from {ISSUER} isn't trusted"
            )
        );
        // Nor is the right identity against another trusted root.
        let staging = TrustedRoot::from_json(
            sigstore_verify::trust_root::SIGSTORE_STAGING_TRUSTED_ROOT.as_bytes(),
        )
        .unwrap();
        let trust = Trust::Signers {
            keys: &none,
            pins: &pin,
            root: &staging,
        };
        let e = import(
            &setup().store,
            Cursor::new(KEYLESS),
            &BTreeSet::new(),
            &trust,
        )
        .unwrap_err();
        assert!(
            e.to_string()
                .contains(&format!("{IDENTITY} from {ISSUER} doesn't verify: ")),
            "{e}"
        );
    }

    #[test]
    fn a_store_that_requires_fs_verity_takes_nothing_it_cant_protect() {
        let Ok(dir) = tempfile::tempdir_in("/dev/shm") else {
            return;
        };
        let root = dir.path().join("store");
        let store = Store::create(&root, Verity::Require).unwrap();
        let (unsigned, identity) = package(&[]);
        // tmpfs has no fs-verity, so the first file object is refused, and
        // the manifest never written.
        let e = import(
            &store,
            Cursor::new(&unsigned),
            &facets(&["runtime"]),
            &Trust::Unchecked,
        )
        .unwrap_err();
        assert!(
            matches!(e, Error::Store(ordin_store::Error::VerityUnsupported(_))),
            "{e}"
        );
        assert!(!store.has_meta(&identity).unwrap());
    }

    /// On a file system with fs-verity (CI's fs-verity job), every file
    /// object of an import gets it.
    #[test]
    fn an_import_into_a_store_with_fs_verity_protects_every_file() {
        let Some(base) = std::env::var_os("ORDIN_TEST_VERITY_DIR") else {
            assert!(std::env::var_os("ORDIN_TEST_VERITY_REQUIRED").is_none());
            return;
        };
        let dir = tempfile::tempdir_in(base).unwrap();
        let store = Store::create(&dir.path().join("store"), Verity::Require).unwrap();
        let (unsigned, _) = package(&[]);
        let imported = import(
            &store,
            Cursor::new(&unsigned),
            &facets(&["runtime", "doc"]),
            &Trust::Unchecked,
        )
        .unwrap();
        assert_eq!(imported.written, 3);
        assert!(imported.verity);
    }

    /// An import waits for a collection, and a collection for an import.
    #[test]
    fn an_import_holds_the_store_shared() {
        let s = setup();
        let (unsigned, identity) = package(&[]);
        let held = s.store.lock_exclusive().unwrap();
        let store = &s.store;
        std::thread::scope(|scope| {
            let import = scope.spawn(|| {
                import(
                    store,
                    Cursor::new(&unsigned),
                    &facets(&["runtime"]),
                    &Trust::Unchecked,
                )
            });
            std::thread::sleep(std::time::Duration::from_millis(200));
            assert!(!import.is_finished(), "the import didn't wait for the lock");
            assert!(!store.has_meta(&identity).unwrap());
            drop(held);
            import.join().unwrap().unwrap();
        });
        assert!(s.store.has_meta(&identity).unwrap());
    }
}
