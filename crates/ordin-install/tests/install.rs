// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! Installing a first generation into an empty root (ORD-230): what a
//! root gets, what it must be like first, and that a failed install
//! leaves it as it was.
//!
//! Two tests need more than a temporary directory. With
//! `ORDIN_TEST_VERITY_DIR` (ext4 with fs-verity), an install that
//! requires fs-verity is done there; with `ORDIN_TEST_ROOT_DIR`, as root,
//! one that sets `/etc`'s owners. CI's fs-verity job sets both, and the
//! `_REQUIRED` variables, so a missing directory fails rather than skips.

#[cfg(test)]
mod install {
    use std::collections::{BTreeMap, BTreeSet};
    use std::fs;
    use std::io::{self, Cursor};
    use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
    use std::path::{Path, PathBuf};

    use ordin_archive::{Options as Write, Package, Source as Open, write};
    use ordin_core::{Account, Arch, Digest, Facet, Mode};
    use ordin_depexpr::Expr;
    use ordin_install::{
        Error, Installed, LocalDir, Options, Owners, STORE, Source, Trust, Verity, install,
        install_at,
    };
    use ordin_manifest::Manifest;
    use ordin_sign::{PublicKey, SecretKey, TrustedRoot};
    use ordin_solve::{Error as SolveError, Request};
    use ordin_store::{RefName, Store};
    use ordin_tree::chunk::ChunkParams;
    use ordin_tree::{Dir, Entry, File, Kind, Tree, TreePath, Xattrs, file_digests};

    const DEFAULTS: &str = "/usr/share/ordin/defaults/web";
    const CONF: &[u8] = b"listen 80;\n";

    fn dir(path: &str, owner: &str) -> (Entry, Vec<u8>) {
        let entry = Entry {
            path: path.parse().unwrap(),
            kind: Kind::Dir(Dir {
                mode: Mode::new(0o755).unwrap(),
                owner: owner.parse().unwrap(),
                group: Account::root(),
                xattrs: Xattrs::new(),
            }),
        };
        (entry, Vec::new())
    }

    fn file(path: &str, bytes: &[u8], owner: &str) -> (Entry, Vec<u8>) {
        let d = file_digests(bytes).unwrap();
        let entry = Entry {
            path: path.parse().unwrap(),
            kind: Kind::File(File {
                mode: Mode::new(0o644).unwrap(),
                owner: owner.parse().unwrap(),
                group: Account::root(),
                size: d.size,
                content: d.content,
                fsverity: d.fsverity,
                xattrs: Xattrs::new(),
                capabilities: None,
            }),
        };
        (entry, bytes.to_vec())
    }

    /// File content by path.
    struct Files(BTreeMap<String, Vec<u8>>);

    impl Open for Files {
        type Reader = Cursor<Vec<u8>>;
        fn open(&mut self, path: &TreePath, _: &File) -> io::Result<Self::Reader> {
            Ok(Cursor::new(
                self.0.get(path.as_str()).cloned().unwrap_or_default(),
            ))
        }
    }

    /// A package with `entries` in its runtime facet and `extra` manifest
    /// fields (each ending in a comma), signed with `key`.
    fn package(
        name: &str,
        entries: Vec<(Entry, Vec<u8>)>,
        extra: &str,
        key: &SecretKey,
    ) -> Vec<u8> {
        let size: u64 = entries.iter().map(|(_, b)| b.len() as u64).sum();
        let files = Files(
            entries
                .iter()
                .map(|(e, b)| (e.path.as_str().to_owned(), b.clone()))
                .collect(),
        );
        let tree = Tree::new(entries.into_iter().map(|(e, _)| e).collect()).unwrap();
        let manifest = Manifest::from_json(&format!(
            r#"{{"ordin":1,"name":"{name}","version":{{"upstream":"1","release":"1"}},"kind":"base","arch":"x86_64","summary":"A test package","license":{{"spdx":"NONE"}},{extra}"facets":{{"runtime":{{"tree":"{}","size":{size}}}}}}}"#,
            tree.digest().unwrap(),
        ))
        .unwrap();
        let signature = key.sign(&manifest.digest().unwrap()).unwrap();
        let trees = BTreeMap::from([("runtime".parse::<Facet>().unwrap(), tree)]);
        let spool = tempfile::tempdir().unwrap();
        let mut out = Vec::new();
        write(
            &Package {
                manifest: &manifest,
                trees: &trees,
                licenses: &BTreeMap::new(),
                chunking: ChunkParams::new(64, 256, 1024, 256, 1).unwrap(),
                signatures: &[signature],
                bundles: &[],
            },
            &mut Files(files.0),
            &Write::default(),
            spool.path(),
            &mut out,
        )
        .unwrap();
        out
    }

    fn usr(more: &[&str]) -> Vec<(Entry, Vec<u8>)> {
        ["/usr"]
            .iter()
            .chain(more)
            .map(|p| dir(p, "root"))
            .collect()
    }

    /// The packages: `web` requires `lib` and has a config default; `odd`
    /// has a file owned by another user; `rogue` is signed by another key.
    struct Fixture {
        _dir: tempfile::TempDir,
        packages: PathBuf,
        key: PublicKey,
        trusted_root: TrustedRoot,
    }

    impl Fixture {
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let packages = dir.path().join("packages");
            fs::create_dir(&packages).unwrap();
            let key = SecretKey::generate().unwrap();
            let other = SecretKey::generate().unwrap();
            let mut web = usr(&[
                "/usr/bin",
                "/usr/share",
                "/usr/share/ordin",
                "/usr/share/ordin/defaults",
                DEFAULTS,
            ]);
            // Over 64 bytes, so the image points at its object.
            web.push(file("/usr/bin/web", &[b'w'; 100], "root"));
            web.push(file(&format!("{DEFAULTS}/web.conf"), CONF, "root"));
            let config = format!(
                r#""requires":["lib"],"declares":{{"config":[{{"default":"{DEFAULTS}/web.conf","target":"/etc/web/web.conf","merge":"three-way"}}]}},"#
            );
            let mut lib = usr(&["/usr/lib"]);
            lib.push(file("/usr/lib/libx.so.1", &[b'l'; 200], "root"));
            let mut odd = usr(&["/usr/lib"]);
            odd.push(file("/usr/lib/odd", b"odd\n", "www"));
            let mut rogue = usr(&["/usr/lib"]);
            rogue.push(file("/usr/lib/rogue", b"rogue\n", "root"));
            for (name, bytes) in [
                ("web", package("web", web, &config, &key)),
                ("lib", package("lib", lib, "", &key)),
                ("odd", package("odd", odd, "", &key)),
                ("rogue", package("rogue", rogue, "", &other)),
            ] {
                fs::write(packages.join(format!("{name}.ordin")), bytes).unwrap();
            }
            Self {
                _dir: dir,
                packages,
                key: key.public_key(),
                trusted_root: TrustedRoot::public_good().unwrap(),
            }
        }

        fn run(
            &self,
            root: &Path,
            requires: &[&str],
            keys: &BTreeSet<PublicKey>,
            options: Options,
        ) -> Result<Installed, Error> {
            let trust = Trust::Signers {
                keys,
                pins: &[],
                root: &self.trusted_root,
            };
            let source = LocalDir::open(&self.packages, &trust).unwrap();
            let requires: Vec<Expr> = requires.iter().map(|r| r.parse().unwrap()).collect();
            install(
                root,
                &Source::Dir(&source, trust),
                &Request::new(Arch::X86_64, requires),
                options,
            )
        }

        fn trusted(&self) -> BTreeSet<PublicKey> {
            BTreeSet::from([self.key])
        }
    }

    const PLAIN: Options = Options {
        verity: Verity::WhereSupported,
        owners: Owners::Leave,
    };

    /// Every path below `root`, sorted.
    fn listing(root: &Path) -> Vec<String> {
        let mut found = Vec::new();
        let mut stack = vec![root.to_path_buf()];
        while let Some(d) = stack.pop() {
            for e in fs::read_dir(&d).unwrap() {
                let e = e.unwrap();
                let path = e.path();
                found.push(path.strip_prefix(root).unwrap().display().to_string());
                if e.file_type().unwrap().is_dir() {
                    stack.push(path);
                }
            }
        }
        found.sort();
        found
    }

    /// A root with what a freshly made file system and its mount points
    /// leave, which an install keeps.
    fn root_in(base: &Path) -> PathBuf {
        let root = base.join("root");
        fs::create_dir(&root).unwrap();
        fs::create_dir(root.join("lost+found")).unwrap();
        fs::create_dir(root.join("efi")).unwrap();
        root
    }

    fn check_installed(root: &Path, installed: &Installed) {
        assert_eq!(installed.generation.number, 1);
        assert_eq!(installed.generation.parent, None);
        let names: Vec<&str> = installed
            .lock
            .packages
            .iter()
            .map(|p| p.name.as_str())
            .collect();
        assert_eq!(names, ["lib", "web"]);
        let imported: Vec<Digest> = installed.imported.iter().map(|i| i.package).collect();
        let locked: Vec<Digest> = installed.lock.packages.iter().map(|p| p.manifest).collect();
        assert_eq!(imported, locked);
        let store = Store::open(&root.join(STORE), installed.options.verity).unwrap();
        for name in [RefName::Current, RefName::Committed] {
            let (r, record) = store.read_ref(name).unwrap().unwrap();
            assert_eq!((r.generation, r.digest), (1, installed.record), "{name:?}");
            assert_eq!(record, installed.generation, "{name:?}");
        }
        for name in [RefName::Staged, RefName::Booted] {
            assert!(store.read_ref(name).unwrap().is_none(), "{name:?}");
        }
        assert!(installed.generation.usr.is_some());
        assert!(root.join(STORE).join("generations/1/usr.erofs").is_file());
        // Everything it refers to is there and whole, and nothing else is.
        let checked = store.verify().unwrap();
        assert_eq!(checked.generations, vec![1]);
        assert!(checked.findings.is_empty(), "{:?}", checked.findings);
        assert_eq!(fs::read(root.join("etc/web/web.conf")).unwrap(), CONF);
        assert_eq!(installed.etc, 2);
        assert!(!root.join("var/lib/.ordin-new").exists());
    }

    #[test]
    fn a_request_installs_as_the_first_generation() {
        let f = Fixture::new();
        let base = tempfile::tempdir().unwrap();
        let root = root_in(base.path());
        // An empty etc is taken.
        fs::create_dir(root.join("etc")).unwrap();
        let installed = f.run(&root, &["web"], &f.trusted(), PLAIN).unwrap();
        assert_eq!(installed.options, PLAIN);
        check_installed(&root, &installed);
        let top: Vec<String> = fs::read_dir(&root)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        assert_eq!(top, ["efi", "etc", "lost+found", "var"]);
        let lib: Vec<String> = listing(&root.join("var"));
        assert_eq!(&lib[..2], ["lib", "lib/ordin"]);
        // A second install into the same root is refused, and changes
        // nothing.
        let before = listing(&root);
        let e = f.run(&root, &["web"], &f.trusted(), PLAIN).unwrap_err();
        assert!(e.to_string().contains("isn't empty"), "{e}");
        fs::remove_dir_all(root.join("etc")).unwrap();
        let e = f.run(&root, &["web"], &f.trusted(), PLAIN).unwrap_err();
        assert!(
            e.to_string().ends_with("var/lib/ordin is there already"),
            "{e}"
        );
        assert_eq!(
            listing(&root),
            before
                .into_iter()
                .filter(|p| !p.starts_with("etc"))
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn an_existing_var_is_kept_and_used() {
        let f = Fixture::new();
        let base = tempfile::tempdir().unwrap();
        let root = root_in(base.path());
        fs::create_dir_all(root.join("var/lib/other")).unwrap();
        fs::create_dir(root.join("var/log")).unwrap();
        let installed = f.run(&root, &["web"], &f.trusted(), PLAIN).unwrap();
        check_installed(&root, &installed);
        assert!(root.join("var/lib/other").is_dir());
        assert!(root.join("var/log").is_dir());
    }

    /// Runs an install that must fail, and checks it left the root as it
    /// was.
    fn fails(
        f: &Fixture,
        root: &Path,
        requires: &[&str],
        keys: &BTreeSet<PublicKey>,
        options: Options,
    ) -> Error {
        let before = listing(root);
        let e = f.run(root, requires, keys, options).unwrap_err();
        assert_eq!(listing(root), before, "{e}");
        e
    }

    #[test]
    fn a_request_that_cant_be_met_writes_nothing() {
        let f = Fixture::new();
        let base = tempfile::tempdir().unwrap();
        let root = root_in(base.path());
        let e = fails(&f, &root, &["missing"], &f.trusted(), PLAIN);
        assert!(matches!(e, Error::Solve(SolveError::Unsolvable(_))), "{e}");
        // A package nobody trusted is never offered.
        let e = fails(&f, &root, &["rogue"], &f.trusted(), PLAIN);
        assert!(matches!(e, Error::Solve(SolveError::Unsolvable(_))), "{e}");
    }

    #[test]
    fn a_package_owned_by_another_user_is_refused_and_nothing_is_left() {
        let f = Fixture::new();
        let base = tempfile::tempdir().unwrap();
        let root = root_in(base.path());
        // It is imported first, then refused when /usr is composed: the
        // store, var/lib and var go again.
        let e = fails(&f, &root, &["odd"], &f.trusted(), PLAIN);
        assert!(matches!(e, Error::Compose(_)), "{e}");
        assert!(e.to_string().contains("owned by the user www"), "{e}");
        // An existing var/lib is kept.
        fs::create_dir_all(root.join("var/lib")).unwrap();
        let e = fails(&f, &root, &["odd"], &f.trusted(), PLAIN);
        assert!(matches!(e, Error::Compose(_)), "{e}");
    }

    #[test]
    fn an_import_trust_refuses_is_undone() {
        let f = Fixture::new();
        let base = tempfile::tempdir().unwrap();
        let root = root_in(base.path());
        // The source offers every intact package, but the install trusts
        // only the key: the rogue package is refused at its import.
        let source = LocalDir::open(&f.packages, &Trust::Unchecked).unwrap();
        let keys = f.trusted();
        let trust = Trust::Signers {
            keys: &keys,
            pins: &[],
            root: &f.trusted_root,
        };
        let before = listing(&root);
        let e = install(
            &root,
            &Source::Dir(&source, trust),
            &Request::new(Arch::X86_64, vec!["rogue".parse().unwrap()]),
            PLAIN,
        )
        .unwrap_err();
        assert!(matches!(e, Error::Untrusted(_)), "{e}");
        assert_eq!(listing(&root), before);
    }

    #[test]
    fn owners_need_root_and_a_failed_etc_takes_the_store_with_it() {
        if rustix::process::geteuid().is_root() {
            return;
        }
        let f = Fixture::new();
        let base = tempfile::tempdir().unwrap();
        let root = root_in(base.path());
        // Setting /etc's owners fails without root, after the store is in
        // place: it is taken away again.
        let set = Options {
            owners: Owners::Set,
            ..PLAIN
        };
        let e = fails(&f, &root, &["web"], &f.trusted(), set);
        assert!(matches!(e, Error::Compose(_)), "{e}");
        assert!(e.to_string().contains("setting the owner"), "{e}");
    }

    #[test]
    fn the_root_must_be_one_to_install_into() {
        let f = Fixture::new();
        let base = tempfile::tempdir().unwrap();
        let keys = f.trusted();
        let refused = |root: &Path, why: &str| {
            let e = fails(&f, root, &["web"], &keys, PLAIN);
            assert!(matches!(e, Error::Root(_)), "{e}");
            assert!(e.to_string().contains(why), "{why}: {e}");
        };
        let root = root_in(base.path());

        fs::create_dir(root.join("etc")).unwrap();
        fs::write(root.join("etc/hostname"), "web01\n").unwrap();
        refused(&root, "etc isn't empty");
        fs::remove_dir_all(root.join("etc")).unwrap();
        symlink(base.path(), root.join("etc")).unwrap();
        refused(&root, "etc is a symbolic link");
        fs::remove_file(root.join("etc")).unwrap();
        fs::write(root.join("etc"), "").unwrap();
        refused(&root, "etc isn't a directory");
        fs::remove_file(root.join("etc")).unwrap();

        symlink(base.path(), root.join("var")).unwrap();
        refused(&root, "var is a symbolic link");
        fs::remove_file(root.join("var")).unwrap();
        fs::create_dir_all(root.join("var/lib/.ordin-new")).unwrap();
        refused(
            &root,
            "an earlier install was interrupted, so remove it first",
        );
        fs::remove_dir(root.join("var/lib/.ordin-new")).unwrap();
        symlink(base.path(), root.join("var/lib/ordin")).unwrap();
        refused(&root, "var/lib/ordin is there already");
        fs::remove_file(root.join("var/lib/ordin")).unwrap();
        fs::set_permissions(root.join("var/lib"), fs::Permissions::from_mode(0o775)).unwrap();
        refused(&root, "var/lib can be written by its group or others");
        fs::set_permissions(root.join("var/lib"), fs::Permissions::from_mode(0o755)).unwrap();

        fs::set_permissions(&root, fs::Permissions::from_mode(0o777)).unwrap();
        refused(&root, "can be written by its group or others (mode 777)");
        fs::set_permissions(&root, fs::Permissions::from_mode(0o755)).unwrap();
        let e = f
            .run(&base.path().join("missing"), &["web"], &keys, PLAIN)
            .unwrap_err();
        assert!(e.to_string().starts_with("opening "), "{e}");
        // With all that put right, it installs.
        let installed = f.run(&root, &["web"], &keys, PLAIN).unwrap();
        check_installed(&root, &installed);
    }

    #[test]
    fn a_root_already_opened_is_installed_into() {
        let f = Fixture::new();
        let base = tempfile::tempdir().unwrap();
        let root = root_in(base.path());
        let keys = f.trusted();
        let trust = Trust::Signers {
            keys: &keys,
            pins: &[],
            root: &f.trusted_root,
        };
        let source = LocalDir::open(&f.packages, &trust).unwrap();
        let source = Source::Dir(&source, trust);
        let request = Request::new(Arch::X86_64, vec!["web".parse().unwrap()]);
        let open = |path: &Path| {
            rustix::fs::open(
                path,
                rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::CLOEXEC,
                rustix::fs::Mode::empty(),
            )
            .unwrap()
        };
        // Not a directory: refused, and named as the caller named it.
        let file = base.path().join("file");
        fs::write(&file, "").unwrap();
        let e = install_at(open(&file), "the image", &source, &request, PLAIN).unwrap_err();
        assert!(matches!(e, Error::Root(_)), "{e}");
        assert_eq!(e.to_string(), "the image isn't a directory");
        // Its checks are install's, and its errors use the name given.
        fs::set_permissions(&root, fs::Permissions::from_mode(0o777)).unwrap();
        let e = install_at(open(&root), "the image", &source, &request, PLAIN).unwrap_err();
        assert!(e.to_string().starts_with("the image can be written"), "{e}");
        fs::set_permissions(&root, fs::Permissions::from_mode(0o755)).unwrap();
        let installed = install_at(open(&root), "the image", &source, &request, PLAIN).unwrap();
        check_installed(&root, &installed);
        let e = install_at(open(&root), "the image", &source, &request, PLAIN).unwrap_err();
        assert_eq!(
            e.to_string(),
            "the image/etc isn't empty: a first generation's /etc never replaces one"
        );
    }

    fn env_dir(dir: &str, required: &str) -> Option<PathBuf> {
        match std::env::var_os(dir) {
            Some(d) => Some(PathBuf::from(d)),
            None => {
                assert!(
                    std::env::var_os(required).is_none(),
                    "{required} is set, but {dir} isn't"
                );
                None
            }
        }
    }

    #[test]
    fn a_root_on_fs_verity_gets_it_everywhere() {
        let Some(dir) = env_dir("ORDIN_TEST_VERITY_DIR", "ORDIN_TEST_VERITY_REQUIRED") else {
            return;
        };
        let f = Fixture::new();
        let base = tempfile::tempdir_in(dir).unwrap();
        let root = root_in(base.path());
        let options = Options {
            verity: Verity::Require,
            owners: Owners::Leave,
        };
        let installed = f.run(&root, &["web"], &f.trusted(), options).unwrap();
        assert!(installed.imported.iter().all(|i| i.verity));
        check_installed(&root, &installed);
    }

    #[test]
    fn as_root_etc_gets_its_owners() {
        let Some(dir) = env_dir("ORDIN_TEST_ROOT_DIR", "ORDIN_TEST_ROOT_REQUIRED") else {
            return;
        };
        let f = Fixture::new();
        let base = tempfile::tempdir_in(dir).unwrap();
        let root = root_in(base.path());
        let options = Options {
            verity: Verity::WhereSupported,
            owners: Owners::Set,
        };
        let installed = f.run(&root, &["web"], &f.trusted(), options).unwrap();
        check_installed(&root, &installed);
        for path in ["etc", "etc/web", "etc/web/web.conf"] {
            let m = fs::symlink_metadata(root.join(path)).unwrap();
            assert_eq!((m.uid(), m.gid()), (0, 0), "{path}");
        }
    }
}
