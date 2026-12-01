// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! A directory of `.ordin` files as a source (ORD-212): which files are
//! taken, which are skipped and why, and that an import takes only the
//! package found.

#[cfg(test)]
mod source {
    use std::collections::{BTreeMap, BTreeSet};
    use std::ffi::OsStr;
    use std::fs;
    use std::io::{self, Cursor};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::symlink;
    use std::path::Path;

    use ordin_archive::{Options, Package, Source, write};
    use ordin_core::{Account, Arch, Digest, Facet};
    use ordin_install::{Error, LocalDir, MAX_FILES, Skipped, Trust};
    use ordin_manifest::Manifest;
    use ordin_sign::{PublicKey, SecretKey, TrustedRoot};
    use ordin_solve::{Request, solve};
    use ordin_store::{Store, Verity};
    use ordin_tree::chunk::ChunkParams;
    use ordin_tree::{
        DIR_MODE, Dir, Entry, FILE_MODE, File, Kind, Tree, TreePath, Xattrs, file_digests,
    };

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

    struct Files(Vec<u8>);

    impl Source for Files {
        type Reader = Cursor<Vec<u8>>;
        fn open(&mut self, _: &TreePath, _: &File) -> io::Result<Self::Reader> {
            Ok(Cursor::new(self.0.clone()))
        }
    }

    /// A package `name` at `version`, requiring `requires`, with one file
    /// in its runtime facet, signed with `keys`.
    fn package(
        name: &str,
        version: &str,
        requires: &[&str],
        keys: &[&SecretKey],
    ) -> (Vec<u8>, Digest) {
        let content = format!("{name} {version}\n").into_bytes();
        let d = file_digests(content.as_slice()).unwrap();
        let tree = Tree::new(vec![
            dir("/usr"),
            dir("/usr/share"),
            Entry {
                path: format!("/usr/share/{name}").parse().unwrap(),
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
            },
        ])
        .unwrap();
        let requires: Vec<String> = requires.iter().map(|r| format!("\"{r}\"")).collect();
        let requires = if requires.is_empty() {
            String::new()
        } else {
            format!(r#""requires":[{}],"#, requires.join(","))
        };
        let manifest = Manifest::from_json(&format!(
            r#"{{"ordin":1,"name":"{name}","version":{{"upstream":"{version}","release":"1"}},"kind":"base","arch":"x86_64","summary":"A test package","license":{{"spdx":"NONE"}},{}"facets":{{"runtime":{{"tree":"{}","size":{}}}}}}}"#,
            requires,
            tree.digest().unwrap(),
            d.size,
        ))
        .unwrap();
        let identity = manifest.digest().unwrap();
        let signatures: Vec<_> = keys.iter().map(|k| k.sign(&identity).unwrap()).collect();
        let trees = BTreeMap::from([("runtime".parse::<Facet>().unwrap(), tree)]);
        let spool = tempfile::tempdir().unwrap();
        let mut out = Vec::new();
        write(
            &Package {
                manifest: &manifest,
                trees: &trees,
                licenses: &BTreeMap::new(),
                chunking: ChunkParams::new(64, 256, 1024, 256, 1).unwrap(),
                signatures: &signatures,
                bundles: &[],
            },
            &mut Files(content),
            &Options::default(),
            spool.path(),
            &mut out,
        )
        .unwrap();
        (out, identity)
    }

    fn put(dir: &Path, name: &str, bytes: &[u8]) {
        fs::write(dir.join(name), bytes).unwrap();
    }

    fn skipped(name: &str, why: &str) -> Skipped {
        Skipped {
            name: name.to_owned(),
            why: why.to_owned(),
        }
    }

    fn names(dir: &LocalDir) -> Vec<&str> {
        dir.packages().iter().map(|p| p.name.as_str()).collect()
    }

    struct Keys {
        key: SecretKey,
        trusted: BTreeSet<PublicKey>,
        root: TrustedRoot,
    }

    impl Keys {
        fn new() -> Self {
            let key = SecretKey::generate().unwrap();
            let trusted = BTreeSet::from([key.public_key()]);
            Self {
                key,
                trusted,
                root: TrustedRoot::public_good().unwrap(),
            }
        }

        fn trust(&self) -> Trust<'_> {
            Trust::Signers {
                keys: &self.trusted,
                pins: &[],
                root: &self.root,
            }
        }
    }

    #[test]
    fn only_trusted_packages_directly_in_the_directory_are_taken() {
        let k = Keys::new();
        let other = SecretKey::generate().unwrap();
        let tmp = tempfile::tempdir().unwrap();
        let d = tmp.path();
        let (app, app_id) = package("app", "1.0", &["lib >= 1"], &[&k.key]);
        let (lib, lib_id) = package("lib", "1.2", &[], &[&other, &k.key]);
        put(d, "app.ordin", &app);
        put(d, "lib.ordin", &lib);
        put(d, "other.ordin", &package("other", "1", &[], &[&other]).0);
        put(d, "unsigned.ordin", &package("unsigned", "1", &[], &[]).0);
        put(d, "broken.ordin", b"not a package");
        put(d, "notes.txt", b"ignored");
        put(d, "app.ordin.part", &app);
        fs::create_dir(d.join("sub.ordin")).unwrap();
        fs::create_dir(d.join("below")).unwrap();
        put(&d.join("below"), "below.ordin", &app);
        symlink(d.join("app.ordin"), d.join("link.ordin")).unwrap();
        rustix::fs::mknodat(
            rustix::fs::CWD,
            d.join("fifo.ordin"),
            rustix::fs::FileType::Fifo,
            rustix::fs::Mode::from_raw_mode(0o600),
            0,
        )
        .unwrap();
        fs::write(d.join(OsStr::from_bytes(b"bad-\xff.ordin")), &app).unwrap();

        let found = LocalDir::open(d, &k.trust()).unwrap();
        assert_eq!(found.path(), d);
        assert_eq!(names(&found), ["app.ordin", "lib.ordin"]);
        let app_found = &found.packages()[0];
        assert_eq!(app_found.package, app_id);
        assert_eq!(app_found.manifest.name.as_str(), "app");
        assert_eq!(
            app_found.trusted_by,
            Some(format!("key {}", k.key.public_key()))
        );
        assert_eq!(found.packages()[1].package, lib_id);
        assert_eq!(
            found.packages()[1].trusted_by,
            Some(format!("key {}", k.key.public_key()))
        );

        let skipped_names: Vec<&str> = found.skipped().iter().map(|s| s.name.as_str()).collect();
        assert_eq!(
            skipped_names,
            [
                "bad-\u{fffd}.ordin",
                "broken.ordin",
                "fifo.ordin",
                "link.ordin",
                "other.ordin",
                "sub.ordin",
                "unsigned.ordin",
            ]
        );
        let why = |name: &str| {
            found
                .skipped()
                .iter()
                .find(|s| s.name == name)
                .map(|s| s.why.clone())
                .unwrap()
        };
        assert_eq!(why("bad-\u{fffd}.ordin"), "its name isn't UTF-8");
        assert_eq!(
            why("broken.ordin"),
            "it can't be read as a package: the archive: the file ends inside it"
        );
        assert_eq!(why("fifo.ordin"), "it isn't a regular file");
        assert_eq!(why("link.ordin"), "it is a symbolic link");
        assert_eq!(
            why("other.ordin"),
            format!(
                "the package isn't signed by anyone trusted: key {} isn't trusted",
                other.public_key()
            )
        );
        assert_eq!(why("sub.ordin"), "it isn't a regular file");
        assert_eq!(why("unsigned.ordin"), "the package isn't signed");
    }

    #[test]
    fn a_package_found_twice_is_taken_once() {
        let k = Keys::new();
        let tmp = tempfile::tempdir().unwrap();
        let (app, _) = package("app", "1.0", &[], &[&k.key]);
        put(tmp.path(), "b.ordin", &app);
        put(tmp.path(), "a.ordin", &app);
        put(tmp.path(), "c.ordin", &app);
        let found = LocalDir::open(tmp.path(), &k.trust()).unwrap();
        assert_eq!(names(&found), ["a.ordin"]);
        assert_eq!(
            found.skipped(),
            [
                skipped("b.ordin", "it is the same package as a.ordin"),
                skipped("c.ordin", "it is the same package as a.ordin"),
            ]
        );
    }

    #[test]
    fn unchecked_trust_takes_unsigned_packages() {
        let tmp = tempfile::tempdir().unwrap();
        put(tmp.path(), "app.ordin", &package("app", "1.0", &[], &[]).0);
        put(tmp.path(), "broken.ordin", b"");
        let found = LocalDir::open(tmp.path(), &Trust::Unchecked).unwrap();
        assert_eq!(names(&found), ["app.ordin"]);
        assert_eq!(found.packages()[0].trusted_by, None);
        assert_eq!(found.skipped().len(), 1);
    }

    #[test]
    fn the_packages_are_the_solvers_candidates() {
        let k = Keys::new();
        let tmp = tempfile::tempdir().unwrap();
        let (app, app_id) = package("app", "1.0", &["lib >= 1"], &[&k.key]);
        let (lib1, _) = package("lib", "1.0", &[], &[&k.key]);
        let (lib2, lib2_id) = package("lib", "2.0", &[], &[&k.key]);
        put(tmp.path(), "app.ordin", &app);
        put(tmp.path(), "lib-1.ordin", &lib1);
        put(tmp.path(), "lib-2.ordin", &lib2);
        let found = LocalDir::open(tmp.path(), &k.trust()).unwrap();
        let candidates = found.candidates(7);
        assert_eq!(candidates.len(), 3);
        assert!(candidates.iter().all(|c| c.priority == 7));
        assert_eq!(candidates[0].manifest, app_id);
        let lock = solve(
            &candidates,
            &Request::new(Arch::X86_64, vec!["app".parse().unwrap()]),
        )
        .unwrap();
        let chosen: Vec<(String, Digest)> = lock
            .packages
            .iter()
            .map(|p| (p.name.to_string(), p.manifest))
            .collect();
        assert_eq!(
            chosen,
            [("app".to_owned(), app_id), ("lib".to_owned(), lib2_id)]
        );
    }

    #[test]
    fn a_directory_that_cant_be_read_is_an_error() {
        let tmp = tempfile::tempdir().unwrap();
        let missing = tmp.path().join("missing");
        let e = LocalDir::open(&missing, &Trust::Unchecked).unwrap_err();
        assert!(
            matches!(&e, Error::Source(m) if m.starts_with(&format!("opening {}: ", missing.display()))),
            "{e}"
        );
        put(tmp.path(), "file", b"");
        let e = LocalDir::open(&tmp.path().join("file"), &Trust::Unchecked).unwrap_err();
        assert!(matches!(e, Error::Source(_)), "{e}");
        symlink(tmp.path(), tmp.path().join("link")).unwrap();
        // The directory itself may be reached through a link: it is what
        // the caller named.
        assert!(LocalDir::open(&tmp.path().join("link"), &Trust::Unchecked).is_ok());
    }

    #[test]
    fn a_directory_holds_at_most_max_files_packages() {
        let tmp = tempfile::tempdir().unwrap();
        for i in 0..MAX_FILES {
            fs::File::create(tmp.path().join(format!("{i}.ordin"))).unwrap();
        }
        put(tmp.path(), "other.txt", b"");
        let found = LocalDir::open(tmp.path(), &Trust::Unchecked).unwrap();
        assert_eq!(found.skipped().len(), MAX_FILES);
        put(tmp.path(), "one-more.ordin", b"");
        let e = LocalDir::open(tmp.path(), &Trust::Unchecked).unwrap_err();
        assert_eq!(
            e.to_string(),
            format!(
                "{} holds more than {MAX_FILES} .ordin files",
                tmp.path().display()
            )
        );
    }

    fn store(tmp: &Path) -> Store {
        Store::create(&tmp.join("store"), Verity::WhereSupported).unwrap()
    }

    fn runtime() -> BTreeSet<Facet> {
        BTreeSet::from(["runtime".parse().unwrap()])
    }

    #[test]
    fn a_package_found_is_imported() {
        let k = Keys::new();
        let tmp = tempfile::tempdir().unwrap();
        let pkgs = tmp.path().join("pkgs");
        fs::create_dir(&pkgs).unwrap();
        let (app, app_id) = package("app", "1.0", &[], &[&k.key]);
        put(&pkgs, "app.ordin", &app);
        let found = LocalDir::open(&pkgs, &k.trust()).unwrap();
        let s = store(tmp.path());
        let imported = found.import(&s, &app_id, &runtime(), &k.trust()).unwrap();
        assert_eq!(imported.package, app_id);
        assert_eq!(imported.written, 1);
        assert!(s.has_meta(&app_id).unwrap());

        let unknown = Digest::blake3(b"no such package");
        let e = found
            .import(&s, &unknown, &runtime(), &k.trust())
            .unwrap_err();
        assert_eq!(
            e.to_string(),
            format!("{} has no package {unknown}", pkgs.display())
        );
    }

    #[test]
    fn a_package_replaced_after_it_was_found_isnt_imported() {
        let k = Keys::new();
        let tmp = tempfile::tempdir().unwrap();
        let pkgs = tmp.path().join("pkgs");
        fs::create_dir(&pkgs).unwrap();
        let (app, app_id) = package("app", "1.0", &[], &[&k.key]);
        let (evil, evil_id) = package("app", "6.6.6", &[], &[&k.key]);
        put(&pkgs, "app.ordin", &app);
        let found = LocalDir::open(&pkgs, &k.trust()).unwrap();
        let s = store(tmp.path());

        put(&pkgs, "app.ordin", &evil);
        let e = found
            .import(&s, &app_id, &runtime(), &k.trust())
            .unwrap_err();
        assert!(
            matches!(e, Error::Changed { expected, found } if expected == app_id && found == evil_id),
            "{e}"
        );
        assert_eq!(
            e.to_string(),
            format!("the package is now {evil_id}, not {app_id}")
        );
        assert!(!s.has_meta(&evil_id).unwrap());
        assert!(
            fs::read_dir(tmp.path().join("store/objects/files"))
                .unwrap()
                .next()
                .is_none()
        );

        fs::remove_file(pkgs.join("app.ordin")).unwrap();
        symlink(tmp.path().join("elsewhere.ordin"), pkgs.join("app.ordin")).unwrap();
        put(tmp.path(), "elsewhere.ordin", &app);
        let e = found
            .import(&s, &app_id, &runtime(), &k.trust())
            .unwrap_err();
        assert_eq!(
            e.to_string(),
            format!(
                "{}: it is a symbolic link",
                pkgs.join("app.ordin").display()
            )
        );
        assert!(!s.has_meta(&app_id).unwrap());
    }

    #[test]
    fn an_import_uses_the_directory_opened_at_the_start() {
        let k = Keys::new();
        let tmp = tempfile::tempdir().unwrap();
        let pkgs = tmp.path().join("pkgs");
        fs::create_dir(&pkgs).unwrap();
        let (app, app_id) = package("app", "1.0", &[], &[&k.key]);
        put(&pkgs, "app.ordin", &app);
        let found = LocalDir::open(&pkgs, &k.trust()).unwrap();
        // The path now names another directory, which also holds the
        // package; the one opened at the start no longer does.
        fs::rename(&pkgs, tmp.path().join("moved")).unwrap();
        fs::remove_file(tmp.path().join("moved/app.ordin")).unwrap();
        fs::create_dir(&pkgs).unwrap();
        put(&pkgs, "app.ordin", &app);
        let s = store(tmp.path());
        let e = found
            .import(&s, &app_id, &runtime(), &k.trust())
            .unwrap_err();
        assert!(e.to_string().contains("it can't be opened"), "{e}");
        assert!(!s.has_meta(&app_id).unwrap());
    }
}
