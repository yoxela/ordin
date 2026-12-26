// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! Installing from a remote repository (ORD-323), served over HTTPS by
//! the test server: a root gets what the same packages in a directory
//! would give it, only what is needed is fetched, and a package that isn't
//! what the index says, or that its signer may not publish, leaves the
//! root as it was.

#[cfg(test)]
#[path = "../../ordin-fetch/tests/server/mod.rs"]
mod server;

#[cfg(test)]
mod repository {
    use std::collections::{BTreeMap, BTreeSet};
    use std::fs;
    use std::io::{self, Cursor};
    use std::path::{Path, PathBuf};

    use jiff::{SignedDuration, Timestamp};
    use ordin_archive::{Options as Write, Package, Source as Open, write};
    use ordin_core::{Account, Arch, Digest, Facet, Mode};
    use ordin_fetch::Remote;
    use ordin_install::{
        Error, Installed, LocalDir, Options, Owners, Source, Trust, Verified, Verity, check_lock,
        install, reachable, updates_for,
    };
    use ordin_manifest::Manifest;
    use ordin_repo::grants::{Grants, Namespace};
    use ordin_repo::index::{ALWAYS, IndexFile, shard_of};
    use ordin_repo::{
        Freshness, GrantKeys, InitKeys, Lifetimes, OfflineKeys, OnlineKeys, RoleKey, RootPin,
        Snapshot, init, publish, publish_with_bases, set_grants,
    };
    use ordin_sign::{SecretKey, TrustedRoot};
    use ordin_solve::{Error as SolveError, Request, solve};
    use ordin_tree::chunk::ChunkParams;
    use ordin_tree::{Dir, Entry, File, Kind, Tree, TreePath, Xattrs, file_digests};

    use crate::server::{Ca, Server};

    const PLAIN: Options = Options {
        verity: Verity::WhereSupported,
        owners: Owners::Leave,
    };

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

    /// Bytes that cut into several chunks with the test chunking.
    fn noise(seed: u8, len: usize) -> Vec<u8> {
        let mut x = u32::from(seed).wrapping_mul(2_654_435_761) | 1;
        (0..len)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 17;
                x ^= x << 5;
                x.to_le_bytes()[0]
            })
            .collect()
    }

    /// A tree of `files`, each in `/usr/lib`.
    fn tree(files: &[(&str, Vec<u8>)]) -> Tree {
        let dir = |path: &str| Entry {
            path: path.parse().unwrap(),
            kind: Kind::Dir(Dir {
                mode: Mode::new(0o755).unwrap(),
                owner: Account::root(),
                group: Account::root(),
                xattrs: Xattrs::new(),
            }),
        };
        let mut entries = vec![dir("/usr"), dir("/usr/lib")];
        for (name, bytes) in files {
            let d = file_digests(bytes.as_slice()).unwrap();
            entries.push(Entry {
                path: format!("/usr/lib/{name}").parse().unwrap(),
                kind: Kind::File(File {
                    mode: Mode::new(0o644).unwrap(),
                    owner: Account::root(),
                    group: Account::root(),
                    size: d.size,
                    content: d.content,
                    fsverity: d.fsverity,
                    xattrs: Xattrs::new(),
                    capabilities: None,
                }),
            });
        }
        Tree::new(entries).unwrap()
    }

    /// The `.ordin` file of the package `name`, with `files` in `/usr/lib`
    /// in its runtime facet, a debug facet that isn't installed, a license
    /// text, and `extra` manifest members (each ending in a comma), signed
    /// by `key`.
    fn package(
        name: &str,
        arch: &str,
        files: &[(&str, Vec<u8>)],
        extra: &str,
        key: &SecretKey,
    ) -> Vec<u8> {
        made(name, arch, 0, files, extra, key)
    }

    /// As [`package`], an update at `level` if it isn't 0 (ORD-340).
    fn made(
        name: &str,
        arch: &str,
        level: u32,
        files: &[(&str, Vec<u8>)],
        extra: &str,
        key: &SecretKey,
    ) -> Vec<u8> {
        let (kind, update) = match level {
            0 => ("base", String::new()),
            n => ("update", format!(r#","update":{n}"#)),
        };
        let debug = [("debug", noise(name.len() as u8, 900))];
        let text = format!("The license of {name}.\n").into_bytes();
        let trees: BTreeMap<Facet, Tree> = [("debug", tree(&debug)), ("runtime", tree(files))]
            .into_iter()
            .map(|(f, t)| (f.parse().unwrap(), t))
            .collect();
        let content = files
            .iter()
            .chain(&debug)
            .map(|(n, b)| (format!("/usr/lib/{n}"), b.clone()))
            .collect();
        let size = |files: &[(&str, Vec<u8>)]| files.iter().map(|(_, b)| b.len()).sum::<usize>();
        let digest = |f: &str| trees[&f.parse::<Facet>().unwrap()].digest().unwrap();
        let manifest = Manifest::from_json(&format!(
            r#"{{"ordin":1,"name":"{name}","version":{{"upstream":"1","release":"1"{update}}},"kind":"{kind}","arch":"{arch}","summary":"A test package","license":{{"spdx":"MIT","texts":{{"MIT":"{}"}}}},{extra}"facets":{{"debug":{{"default":false,"tree":"{}","size":{}}},"runtime":{{"tree":"{}","size":{}}}}}}}"#,
            Digest::blake3(&text),
            digest("debug"),
            size(&debug),
            digest("runtime"),
            size(files),
        ))
        .unwrap();
        let signature = key.sign(&manifest.digest().unwrap()).unwrap();
        let spool = tempfile::tempdir().unwrap();
        let mut out = Vec::new();
        write(
            &Package {
                manifest: &manifest,
                trees: &trees,
                licenses: &BTreeMap::from([("MIT".to_owned(), text)]),
                chunking: ChunkParams::new(64, 256, 1024, 256, 1).unwrap(),
                signatures: &[signature],
                bundles: &[],
            },
            &mut Files(content),
            &Write::default(),
            spool.path(),
            &mut out,
        )
        .unwrap();
        out
    }

    /// A repository with its packages, also in a directory, and a root to
    /// install into.
    struct Fixture {
        dir: tempfile::TempDir,
        ca: Ca,
        signer: SecretKey,
        keys: InitKeys,
        sigstore: TrustedRoot,
    }

    impl Fixture {
        /// A repository whose one signer may publish anything, with no
        /// packages yet.
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            for name in ["repo", "packages"] {
                fs::create_dir(dir.path().join(name)).unwrap();
            }
            let role = || RoleKey::new(SecretKey::generate().unwrap());
            let keys = InitKeys {
                root: OfflineKeys::one(role()),
                targets: OfflineKeys::one(role()),
                index: role(),
                snapshot: role(),
                timestamp: role(),
            };
            let signer = SecretKey::generate().unwrap();
            let grants = grants(&signer, "*");
            let mut out = ordin_repo::LocalDir::create(&dir.path().join("repo")).unwrap();
            let start = Timestamp::now();
            init(&mut out, &keys, &grants, start, &Lifetimes::default()).unwrap();
            Self {
                dir,
                ca: Ca::new(),
                signer,
                keys,
                sigstore: TrustedRoot::public_good().unwrap(),
            }
        }

        fn path(&self, name: &str) -> PathBuf {
            self.dir.path().join(name)
        }

        /// Adds the packages to the directory and publishes them.
        fn publish(&self, packages: &[(&str, Vec<u8>)]) {
            let files: Vec<PathBuf> = packages
                .iter()
                .map(|(name, bytes)| {
                    let path = self.path("packages").join(format!("{name}.ordin"));
                    fs::write(&path, bytes).unwrap();
                    path
                })
                .collect();
            let mut out = ordin_repo::LocalDir::open(&self.path("repo")).unwrap();
            let online = OnlineKeys {
                index: self.keys.index.clone(),
                snapshot: self.keys.snapshot.clone(),
                timestamp: self.keys.timestamp.clone(),
            };
            publish(
                &mut out,
                &files,
                &online,
                &self.sigstore,
                soon(2),
                &Lifetimes::default(),
            )
            .unwrap();
        }

        /// Changes the grants: the signer may publish only `provides`.
        fn grant(&self, provides: &str) {
            let keys = GrantKeys {
                targets: self.keys.targets.keys.clone(),
                index: self.keys.index.clone(),
                snapshot: self.keys.snapshot.clone(),
                timestamp: self.keys.timestamp.clone(),
            };
            let mut out = ordin_repo::LocalDir::open(&self.path("repo")).unwrap();
            let grants = grants(&self.signer, provides);
            set_grants(&mut out, &grants, &keys, soon(3), &Lifetimes::default()).unwrap();
        }

        fn package(&self, name: &str, files: &[(&str, Vec<u8>)], extra: &str) -> Vec<u8> {
            package(name, "x86_64", files, extra, &self.signer)
        }

        /// Runs `run` with the snapshot that `server` serves, opened from
        /// a new trusted state.
        fn opened<T>(&self, server: &Server, run: impl FnOnce(&Source<'_>) -> T) -> T {
            let options = ordin_fetch::Options {
                roots: Some(vec![self.ca.der()]),
                pause: std::time::Duration::from_millis(1),
                ..ordin_fetch::Options::default()
            };
            let remote = Remote::new(&[server.url().parse().unwrap()], options).unwrap();
            let pin = RootPin::of(&fs::read(self.path("repo/metadata/1.root.json")).unwrap());
            let state = tempfile::tempdir().unwrap();
            let snapshot = Snapshot::open(
                &remote,
                None,
                &state.path().join("state"),
                &pin,
                Freshness::Enforce,
                &self.sigstore,
            )
            .unwrap();
            run(&Source::Repository(&snapshot, None))
        }

        /// Installs `requires` into `root` from the repository `server`
        /// serves.
        fn install(
            &self,
            server: &Server,
            root: &Path,
            requires: &[&str],
        ) -> Result<Installed, Error> {
            self.opened(server, |source| {
                install(root, source, &request(requires), PLAIN)
            })
        }

        /// Runs `run` with the directory of the same packages.
        fn local<T>(&self, run: impl FnOnce(&Source<'_>) -> T) -> T {
            let keys = BTreeSet::from([self.signer.public_key()]);
            let trust = Trust::Signers {
                keys: &keys,
                pins: &[],
                root: &self.sigstore,
            };
            let dir = LocalDir::open(&self.path("packages"), &trust).unwrap();
            run(&Source::Dir(&dir, trust))
        }

        fn root(&self, name: &str) -> PathBuf {
            let root = self.path(name);
            fs::create_dir(&root).unwrap();
            root
        }
    }

    /// A time `seconds` from now.
    fn soon(seconds: i64) -> Timestamp {
        Timestamp::now()
            .checked_add(SignedDuration::from_secs(seconds))
            .unwrap()
    }

    /// Grants that let `signer` publish `provides`.
    fn grants(signer: &SecretKey, provides: &str) -> Grants {
        Grants::new(vec![Namespace {
            name: "all".to_owned(),
            provides: vec![provides.to_owned()],
            keys: vec![signer.public_key()],
            identities: Vec::new(),
        }])
        .unwrap()
    }

    fn request(requires: &[&str]) -> Request {
        Request::new(
            Arch::X86_64,
            requires.iter().map(|r| r.parse().unwrap()).collect(),
        )
    }

    /// Every file below `dir`, with its content.
    fn files(dir: &Path) -> BTreeMap<String, Vec<u8>> {
        fn walk(dir: &Path, base: &Path, out: &mut BTreeMap<String, Vec<u8>>) {
            for entry in fs::read_dir(dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    walk(&path, base, out);
                } else {
                    let name = path.strip_prefix(base).unwrap().to_str().unwrap();
                    out.insert(name.to_owned(), fs::read(&path).unwrap());
                }
            }
        }
        let mut out = BTreeMap::new();
        walk(dir, dir, &mut out);
        out
    }

    /// `web`, which requires `lib`; they share a file. `other` has nothing
    /// to do with them.
    fn web_and_lib() -> Fixture {
        let f = Fixture::new();
        let shared = noise(9, 3000);
        let web = [("shared", shared.clone()), ("web", noise(1, 5000))];
        let lib = [("lib", noise(2, 200)), ("shared", shared)];
        f.publish(&[
            ("web", f.package("web", &web, r#""requires":["lib"],"#)),
            ("lib", f.package("lib", &lib, "")),
            (
                "other",
                f.package("other", &[("other", noise(3, 2000))], ""),
            ),
        ]);
        f
    }

    /// Where an object or a chunk of the repository is.
    fn at(top: &str, digest: &Digest) -> String {
        let text = digest.to_string();
        let hex = text.strip_prefix("blake3:").unwrap();
        match top {
            "objects" => format!("objects/blake3/{}/{hex}", &hex[..2]),
            _ => format!("chunks/blake3/{}/{}/{hex}", &hex[..2], &hex[2..4]),
        }
    }

    #[test]
    fn a_root_gets_what_a_directory_of_the_same_packages_gives() {
        let f = web_and_lib();
        let server = Server::directory(&f.ca, f.path("repo"));
        let (far, near) = (f.root("remote"), f.root("local"));
        let remote = f.install(&server, &far, &["web"]).unwrap();
        let local = f
            .local(|source| install(&near, source, &request(&["web"]), PLAIN))
            .unwrap();
        assert_eq!(remote.lock.packages.len(), 2);
        assert_eq!(remote.imported, local.imported);
        let signer = format!("key {}", f.signer.public_key());
        assert!(
            remote
                .imported
                .iter()
                .all(|p| p.trusted_by.as_deref() == Some(signer.as_str()))
        );

        // The lock is the same but for the snapshot, which is the
        // repository's: its index file's name starts with the digest.
        let snapshot = remote.lock.snapshot.clone().unwrap();
        let hex = snapshot.index.to_string()["sha256:".len()..].to_owned();
        let index = format!("repo/snapshots/{hex}.{}.index.json", snapshot.name);
        assert!(f.path(&index).is_file(), "{index}");
        let mut lock = remote.lock.clone();
        lock.snapshot = None;
        assert_eq!(lock, local.lock);

        // So the two stores differ only in the lock and what names it.
        let (far, near) = (files(&far), files(&near));
        let only = |a: &BTreeMap<String, Vec<u8>>, b: &BTreeMap<String, Vec<u8>>| {
            let mut paths: Vec<String> = a
                .iter()
                .filter(|(path, bytes)| b.get(*path) != Some(*bytes))
                .map(|(path, _)| path.clone())
                .collect();
            paths.sort();
            paths
        };
        let meta = |digest: &Digest| {
            let text = digest.to_string();
            let hex = text.strip_prefix("blake3:").unwrap();
            format!("var/lib/ordin/objects/meta/{}/{}", &hex[..2], &hex[2..])
        };
        let differ = |installed: &Installed, paths: Vec<String>| {
            let lock = meta(&installed.lock.digest().unwrap());
            assert!(paths.contains(&lock), "{paths:?}");
            let others: Vec<&String> = paths.iter().filter(|p| **p != lock).collect();
            assert!(
                others
                    .iter()
                    .all(|p| p.contains("/generations/") || p.contains("/refs/")),
                "{others:?}"
            );
        };
        differ(&remote, only(&far, &near));
        differ(&local, only(&near, &far));
        assert!(far.keys().any(|p| p.contains("/objects/files/")));
    }

    #[test]
    fn only_what_is_installed_is_fetched_and_once() {
        let f = web_and_lib();
        let server = Server::directory(&f.ca, f.path("repo"));
        let root = f.root("root");
        let installed = f.install(&server, &root, &["web"]).unwrap();
        let requests = server.requests();
        let below = |top: &str| -> Vec<&str> {
            requests
                .iter()
                .map(|r| r.path.as_str())
                .filter(|p| p.starts_with(top))
                .collect()
        };
        // Two shards at most, then for each of the two packages its
        // manifest, signature, chunk index, license text and two trees.
        let objects = below("objects/");
        assert!((13..=14).contains(&objects.len()), "{objects:?}");
        for package in &installed.lock.packages {
            let manifest = at("objects", &package.manifest);
            assert!(objects.contains(&manifest.as_str()));
        }
        // Chunks of the runtime facets only, and the file both packages
        // have only once.
        let chunks = below("chunks/");
        let distinct: BTreeSet<&str> = chunks.iter().copied().collect();
        assert_eq!(distinct.len(), chunks.len());
        assert!(chunks.len() > 8, "{}", chunks.len());
        for (seed, len) in [(3, 900), (3, 2000)] {
            // The debug facets' file, and the other package's. Each is
            // longer than one chunk, so its first 900 bytes hold one.
            let bytes = noise(seed, len);
            let cut = ordin_tree::chunk::chunk_file(
                bytes.as_slice(),
                &ChunkParams::new(64, 256, 1024, 256, 1).unwrap(),
                |_, _| Ok(()),
            )
            .unwrap();
            for chunk in cut.chunks() {
                let path = at("chunks", &chunk.digest);
                assert!(f.path("repo").join(&path).is_file(), "{path}");
                assert!(!chunks.contains(&path.as_str()), "{path}");
            }
        }
        let (web, lib) = (&installed.imported[1], &installed.imported[0]);
        assert_eq!((lib.written, lib.present), (2, 0));
        assert_eq!((web.written, web.present), (1, 1));

        // The server is told nothing of who asks.
        let host = server.url();
        let host = host
            .trim_start_matches("https://")
            .trim_end_matches('/')
            .to_owned();
        for r in &requests {
            assert_eq!(r.host, host);
            assert_eq!(r.authorization, None, "{r:?}");
            assert!(!r.certificate, "{r:?}");
        }
    }

    /// Packages whose requirements use the whole dependency language.
    fn related() -> Fixture {
        let f = Fixture::new();
        let plain = |name: &'static str, extra: &str| (name, f.package(name, &[], extra));
        let mut all = vec![
            plain(
                "app",
                r#""requires":["cap:log","lib if tool","one or two"],"recommends":["extra","gone"],"requires-at":{"boot":["boot"]},"#,
            ),
            plain("alog", r#""provides":["cap:log"],"#),
            plain("blog", r#""provides":["cap:log = 2"],"#),
            plain("boot", ""),
            plain("extra", r#""requires":["deep"],"#),
            plain("deep", ""),
            plain("lib", ""),
            plain("one", r#""conflicts":["not tool"],"#),
            plain("two", ""),
            plain("tool", ""),
            plain("addon", r#""supplements":["app"],"#),
            // Found through what provides cap:log, and through nothing.
            plain(
                "logpack",
                r#""requires":["deep"],"supplements":["cap:log"],"#,
            ),
            plain("lonely", r#""supplements":["not tool"],"#),
            plain("broken", r#""requires":["nowhere"],"#),
        ];
        all.push((
            "arm",
            package(
                "arm",
                "aarch64",
                &[],
                r#""provides":["cap:arm"],"requires":["deep"],"#,
                &f.signer,
            ),
        ));
        f.publish(&all);
        f
    }

    #[test]
    fn a_request_resolves_as_it_does_from_a_directory() {
        let f = related();
        let server = Server::directory(&f.ca, f.path("repo"));
        for (requires, soft, installs) in [
            // `one` needs `tool`, which brings `lib`; what supplements
            // `app` and `cap:log` comes too, but not `lonely`, as `tool`
            // is installed.
            (
                &["app"][..],
                true,
                &[
                    "addon", "alog", "app", "boot", "deep", "extra", "lib", "logpack", "one",
                    "tool",
                ][..],
            ),
            (
                &["app"],
                false,
                &["alog", "app", "boot", "lib", "one", "tool"],
            ),
            (&["app", "not tool"], false, &["alog", "app", "boot", "two"]),
            (
                &["cap:log >= 1"],
                true,
                &["blog", "deep", "logpack", "lonely"],
            ),
            (&["cap:log >= 1"], false, &["blog"]),
            (&["deep", "addon"], false, &["addon", "deep"]),
            (&["deep", "not lonely"], true, &["deep"]),
        ] {
            let mut request = request(requires);
            request.soft = soft;
            let names = |lock: &ordin_plan::Lock| -> Vec<String> {
                lock.packages.iter().map(|p| p.name.to_string()).collect()
            };
            let remote = f.opened(&server, |s| s.resolve(&request).unwrap().lock);
            assert_eq!(names(&remote), installs, "{requires:?}");
            let mut local = f.local(|s| s.resolve(&request).unwrap().lock);
            assert!(remote.snapshot.is_some());
            local.snapshot = remote.snapshot.clone();
            assert_eq!(remote, local, "{requires:?}");
        }
    }

    #[test]
    fn a_request_reaches_only_what_could_be_its_answer() {
        let f = related();
        let state = tempfile::tempdir().unwrap();
        let snapshot = snapshot_of(&f, &state.path().join("state"));
        for (arch, requires, soft, reached) in [
            // What `app` needs, may need, or must not have installed, and
            // nothing it would only recommend or be supplemented by.
            (
                Arch::X86_64,
                &["app"][..],
                false,
                &["alog", "app", "blog", "boot", "lib", "one", "tool", "two"][..],
            ),
            // A package that can't be installed on the machine is found,
            // and nothing is followed from it.
            (Arch::X86_64, &["cap:arm"], false, &["arm"]),
            (Arch::Aarch64, &["cap:arm"], false, &["arm", "deep"]),
            // What nothing provides is looked for, and not found.
            (Arch::X86_64, &["broken"], false, &["broken"]),
            // With soft dependencies, what may supplement with nothing
            // installed comes too; `lonely` needs nothing, and what its
            // `supplements` names isn't followed.
            (Arch::X86_64, &["deep"], false, &["deep"]),
            (Arch::X86_64, &["deep"], true, &["deep", "lonely"]),
        ] {
            let mut request =
                Request::new(arch, requires.iter().map(|r| r.parse().unwrap()).collect());
            request.soft = soft;
            let found = ordin_install::reachable(&snapshot, &request).unwrap();
            let names: BTreeSet<String> = found
                .entries
                .values()
                .map(|e| e.identity().name.clone())
                .collect();
            let wanted: BTreeSet<String> = reached.iter().map(|n| (*n).to_owned()).collect();
            assert_eq!(names, wanted, "{arch} {requires:?} soft {soft}");
            // Each is offered to the solver, once.
            let mut offered: Vec<Digest> = found.candidates.iter().map(|c| c.manifest).collect();
            offered.sort();
            let listed: Vec<Digest> = found.entries.keys().copied().collect();
            assert_eq!(offered, listed, "{arch} {requires:?} soft {soft}");
        }
    }

    #[test]
    fn updates_are_found_for_what_is_chosen_and_never_installed() {
        let f = Fixture::new();
        let lib = [("lib", noise(2, 200))];
        let fixed = |level: u8| [("lib", noise(20 + level, 200))];
        let update = |name: &str, level: u32| {
            let files = fixed(u8::try_from(level).unwrap());
            made(name, "x86_64", level, &files, "", &f.signer)
        };
        f.publish(&[
            (
                "web",
                f.package("web", &[("web", noise(1, 500))], r#""requires":["lib"],"#),
            ),
            ("lib", f.package("lib", &lib, "")),
            ("lib-u1", update("lib", 1)),
            ("lib-u2", update("lib", 2)),
            ("other", f.package("other", &[("other", noise(3, 200))], "")),
            ("other-u1", update("other", 1)),
        ]);
        let server = Server::directory(&f.ca, f.path("repo"));
        let request = request(&["web"]);
        let remote = f.opened(&server, |s| {
            let r = s.resolve(&request).unwrap();
            (r.lock, r.updates)
        });
        let local = f.local(|s| s.resolve(&request).unwrap().updates);
        let listed: Vec<String> = remote
            .1
            .iter()
            .map(|u| format!("{} {}", u.name, u.version))
            .collect();
        assert_eq!(listed, ["lib 1-1+u2", "lib 1-1+u1"]);
        assert_eq!(remote.1, local);
        let names: Vec<String> = remote
            .0
            .packages
            .iter()
            .map(|p| p.name.to_string())
            .collect();
        assert_eq!(names, ["lib", "web"]);
        assert!(
            remote
                .0
                .packages
                .iter()
                .all(|p| p.version.to_string() == "1-1")
        );
        // Asked for by itself, an update can't be installed.
        let e = f.opened(&server, |s| s.resolve(&request_of_update()).unwrap_err());
        assert!(matches!(e, Error::Solve(_)), "{e}");
        let root = f.root("host");
        let installed = f.install(&server, &root, &["web"]).unwrap();
        assert_eq!(installed.updates, local);
        assert_eq!(installed.lock, remote.0);
    }

    /// The current snapshot of `f`'s repository, read from its directory.
    fn snapshot_of<'a>(f: &'a Fixture, state: &Path) -> Snapshot<'a> {
        let pin = RootPin::of(&fs::read(f.path("repo/metadata/1.root.json")).unwrap());
        Snapshot::open_local(
            &f.path("repo"),
            state,
            &pin,
            Freshness::Enforce,
            &f.sigstore,
        )
        .unwrap()
    }

    #[test]
    fn updates_are_found_in_an_updates_repository_too() {
        // The vendor's bases are in `entitled`, with its first update; its
        // later ones are in `public`, which grants the vendor `lib`.
        let entitled = Fixture::new();
        let public = Fixture::new();
        let vendor = &entitled.signer;
        let update_of = |name: &str, level: u8| {
            let files = [(name, noise(20 + level, 200))];
            made(name, "x86_64", u32::from(level), &files, "", vendor)
        };
        let update = |level: u8| update_of("lib", level);
        entitled.publish(&[
            (
                "web",
                entitled.package("web", &[("web", noise(1, 500))], r#""requires":["lib"],"#),
            ),
            (
                "lib",
                entitled.package("lib", &[("lib", noise(2, 200))], ""),
            ),
            ("lib-u1", update(1)),
        ]);
        let keys = GrantKeys {
            targets: public.keys.targets.keys.clone(),
            index: public.keys.index.clone(),
            snapshot: public.keys.snapshot.clone(),
            timestamp: public.keys.timestamp.clone(),
        };
        let both = Grants::new(vec![
            Namespace {
                name: "all".to_owned(),
                provides: vec!["*".to_owned()],
                keys: vec![public.signer.public_key()],
                identities: Vec::new(),
            },
            Namespace {
                name: "vendor".to_owned(),
                provides: vec!["lib".to_owned(), "web".to_owned()],
                keys: vec![vendor.public_key()],
                identities: Vec::new(),
            },
        ])
        .unwrap();
        let mut out = ordin_repo::LocalDir::open(&public.path("repo")).unwrap();
        set_grants(&mut out, &both, &keys, soon(3), &Lifetimes::default()).unwrap();
        // The first update is in both; the second, and `web`'s, only in
        // `public`.
        let files: Vec<PathBuf> = [
            ("lib-u1", update(1)),
            ("lib-u2", update(2)),
            ("web-u1", update_of("web", 1)),
        ]
        .into_iter()
        .map(|(name, bytes)| {
            let path = public.path("packages").join(format!("{name}.ordin"));
            fs::write(&path, bytes).unwrap();
            path
        })
        .collect();
        let states = tempfile::tempdir().unwrap();
        let bases = snapshot_of(&entitled, &states.path().join("bases"));
        let online = OnlineKeys {
            index: public.keys.index.clone(),
            snapshot: public.keys.snapshot.clone(),
            timestamp: public.keys.timestamp.clone(),
        };
        publish_with_bases(
            &mut out,
            &files,
            &online,
            &public.sigstore,
            soon(4),
            &Lifetimes::default(),
            Some(&bases),
        )
        .unwrap();
        let elsewhere = snapshot_of(&public, &states.path().join("updates"));

        let request = request(&["web"]);
        let alone = Source::Repository(&bases, None).resolve(&request).unwrap();
        let paired = Source::Repository(&bases, Some(&elsewhere))
            .resolve(&request)
            .unwrap();
        // The lock is the same: nothing in the updates repository is
        // offered to the solver.
        assert_eq!(paired.lock, alone.lock);
        let listed = |updates: &[ordin_install::Update]| -> Vec<String> {
            updates
                .iter()
                .map(|u| format!("{} {} {}", u.name, u.version, u.from_updates_repository))
                .collect()
        };
        assert_eq!(listed(&alone.updates), ["lib 1-1+u1 false"]);
        // In the order of the packages chosen, the highest level of each
        // first, wherever it is, and one that both hold once, as the bases'
        // repository's.
        assert_eq!(
            listed(&paired.updates),
            ["lib 1-1+u2 true", "lib 1-1+u1 false", "web 1-1+u1 true"]
        );
        // The verify helper finds them as resolving does, from the lock.
        let reached = reachable(&bases, &request).unwrap();
        let verified = check_lock(&bases, reached, &request, &paired.lock).unwrap();
        assert_eq!(
            updates_for(&bases, Some(&elsewhere), &verified).unwrap(),
            paired.updates
        );
        assert_eq!(updates_for(&bases, None, &verified).unwrap(), alone.updates);
        // Installing installs the bases alone, and reports the same.
        let root = entitled.root("host");
        let installed = install(
            &root,
            &Source::Repository(&bases, Some(&elsewhere)),
            &request,
            PLAIN,
        )
        .unwrap();
        assert_eq!(installed.updates, paired.updates);
        assert_eq!(installed.lock, alone.lock);
    }

    /// A request for an update package alone: `lib` at its update 2.
    fn request_of_update() -> Request {
        request(&["lib = 1-1+u2"])
    }

    /// The numbers of the shards `server` was asked for, of the current
    /// snapshot of `f`'s repository.
    fn shards_asked(f: &Fixture, server: &Server) -> BTreeSet<u8> {
        let snapshots = f.path("repo/snapshots");
        let mut names: Vec<PathBuf> = fs::read_dir(&snapshots)
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| p.to_string_lossy().ends_with(".index.json"))
            .collect();
        names.sort_by_key(|p| {
            p.file_name()
                .unwrap()
                .to_string_lossy()
                .split('.')
                .nth(1)
                .unwrap()
                .to_owned()
        });
        let index = IndexFile::from_bytes(&fs::read(names.last().unwrap()).unwrap()).unwrap();
        let asked: BTreeSet<String> = server.requests().into_iter().map(|r| r.path).collect();
        (0..=u8::MAX)
            .zip(&index.shards)
            .filter(|(_, record)| asked.contains(&at("objects", &record.digest)))
            .map(|(number, _)| number)
            .collect()
    }

    #[test]
    fn what_may_supplement_is_looked_for_only_if_wanted() {
        let f = related();
        for (soft, keys) in [
            (false, &["alog"][..]),
            // What supplements `alog` or `cap:log`, and what supplements
            // with nothing installed, then what those need, and what
            // supplements them.
            (
                true,
                &["alog", "cap:log", ALWAYS, "deep", "logpack", "lonely"],
            ),
        ] {
            let server = Server::directory(&f.ca, f.path("repo"));
            let mut wanted = request(&["alog"]);
            wanted.soft = soft;
            f.opened(&server, |s| s.resolve(&wanted).map(drop)).unwrap();
            let shards: BTreeSet<u8> = keys.iter().map(|k| shard_of(k)).collect();
            assert_eq!(shards_asked(&f, &server), shards, "{soft}");
        }
    }

    #[test]
    fn a_request_that_cant_be_met_writes_nothing() {
        let f = related();
        let server = Server::directory(&f.ca, f.path("repo"));
        let root = f.root("root");
        for requires in ["broken", "nowhere", "arm", "cap:arm", "boot and not boot"] {
            let e = f.install(&server, &root, &[requires]).unwrap_err();
            assert!(
                matches!(e, Error::Solve(SolveError::Unsolvable(_))),
                "{requires}: {e}"
            );
            assert_eq!(files(&root).len(), 0);
            assert!(!root.join("var").exists());
        }
        // What an `arm` package needs isn't looked for on x86_64.
        assert!(
            !server
                .requests()
                .iter()
                .any(|r| r.path.starts_with("chunks/"))
        );
    }

    #[test]
    fn a_tampered_file_leaves_the_root_as_it_was() {
        let f = web_and_lib();
        let repo = f.path("repo");
        let manifest = f
            .local(|s| s.resolve(&request(&["web"])).unwrap().lock)
            .packages
            .iter()
            .find(|p| p.name.as_str() == "web")
            .unwrap()
            .manifest;
        let bytes = fs::read(repo.join(at("objects", &manifest))).unwrap();
        let (read, _) = Manifest::from_signed_bytes(&bytes).unwrap();
        let cut = ordin_tree::chunk::chunk_file(
            noise(1, 5000).as_slice(),
            &ChunkParams::new(64, 256, 1024, 256, 1).unwrap(),
            |_, _| Ok(()),
        )
        .unwrap();
        let tree = |facet: &str| read.facets[&facet.parse::<Facet>().unwrap()].tree;
        for (what, path) in [
            ("a manifest", at("objects", &manifest)),
            ("a tree", at("objects", &tree("runtime"))),
            (
                "the tree of a facet not installed",
                at("objects", &tree("debug")),
            ),
            ("a license text", at("objects", &read.license.texts["MIT"])),
            ("a chunk", at("chunks", &cut.chunks()[1].digest)),
        ] {
            let path = repo.join(path);
            let good = fs::read(&path).unwrap();
            let mut bad = good.clone();
            *bad.last_mut().unwrap() ^= 1;
            for damaged in [Some(&bad), None] {
                match damaged {
                    Some(bytes) => fs::write(&path, bytes).unwrap(),
                    None => fs::remove_file(&path).unwrap(),
                }
                let server = Server::directory(&f.ca, &repo);
                let root = tempfile::tempdir().unwrap();
                let e = f
                    .install(&server, root.path(), &["web"])
                    .expect_err(&format!("{what}: {}", damaged.is_some()));
                // Not left for a person to clean up.
                assert!(!matches!(e, Error::Unfinished { .. }), "{what}: {e}");
                assert_eq!(fs::read_dir(root.path()).unwrap().count(), 0, "{what}");
            }
            fs::write(&path, &good).unwrap();
        }
        // Whole again, it installs.
        let server = Server::directory(&f.ca, &repo);
        f.install(&server, &f.root("root"), &["web"]).unwrap();
    }

    #[test]
    fn a_package_its_signer_may_not_publish_is_refused_before_anything_is_written() {
        let f = web_and_lib();
        // The signer keeps `web`, and loses `lib`, which it requires.
        f.grant("web");
        let server = Server::directory(&f.ca, f.path("repo"));
        let root = f.root("root");
        let refused = |e: Error| {
            assert!(
                matches!(e, Error::Repository(ordin_repo::Error::Refused { .. })),
                "{e}"
            );
            let why = format!(
                "none of its signers is granted every name it is listed under: key {} isn't granted \"lib\"",
                f.signer.public_key()
            );
            assert!(e.to_string().ends_with(&why), "{e}");
        };
        refused(f.install(&server, &root, &["web"]).unwrap_err());
        assert_eq!(fs::read_dir(&root).unwrap().count(), 0);
        // Resolving refuses it too, and neither read what it holds.
        refused(
            f.opened(&server, |s| s.resolve(&request(&["web"])).map(|_| ()))
                .unwrap_err(),
        );
        assert!(
            !server
                .requests()
                .iter()
                .any(|r| r.path.starts_with("chunks/"))
        );
    }

    /// The lock resolving `requires` gives against `snapshot`, with what
    /// it reached.
    fn solved(
        snapshot: &Snapshot<'_>,
        requires: &[&str],
    ) -> (ordin_install::Reached, ordin_plan::Lock) {
        let reached = reachable(snapshot, &request(requires)).unwrap();
        let mut lock = solve(&reached.candidates, &request(requires)).unwrap();
        lock.snapshot = Some(ordin_plan::Snapshot {
            name: snapshot.name().to_owned(),
            index: snapshot.digest(),
        });
        (reached, lock)
    }

    #[test]
    fn a_lock_is_checked_with_every_package_it_chose() {
        let f = web_and_lib();
        let state = tempfile::tempdir().unwrap();
        let snapshot = snapshot_of(&f, &state.path().join("state"));
        let (reached, lock) = solved(&snapshot, &["web"]);
        let Verified {
            chosen,
            packages,
            updates,
        } = check_lock(&snapshot, reached, &request(&["web"]), &lock).unwrap();
        let locked: Vec<Digest> = lock.packages.iter().map(|p| p.manifest).collect();
        let names: Vec<&str> = chosen.iter().map(|e| e.identity().name.as_str()).collect();
        assert_eq!(names, ["lib", "web"]);
        assert_eq!(
            chosen.iter().map(|e| e.manifest).collect::<Vec<_>>(),
            locked
        );
        assert_eq!(
            packages.iter().map(|p| p.digest()).collect::<Vec<_>>(),
            locked
        );
        let signer = format!("key {}", f.signer.public_key());
        assert!(packages.iter().all(|p| p.signer() == signer), "{signer}");
        assert!(updates.is_empty());
    }

    #[test]
    fn a_lock_for_another_snapshot_or_that_isnt_an_answer_is_refused() {
        let f = web_and_lib();
        let state = tempfile::tempdir().unwrap();
        let snapshot = snapshot_of(&f, &state.path().join("state"));
        let (reached, lock) = solved(&snapshot, &["web"]);
        let refused = |lock: &ordin_plan::Lock| {
            check_lock(&snapshot, reached.clone(), &request(&["web"]), lock)
                .unwrap_err()
                .to_string()
        };
        let here = format!(
            "not the snapshot {} with the index {}",
            snapshot.name(),
            snapshot.digest()
        );
        let unbound = ordin_plan::Lock {
            snapshot: None,
            ..lock.clone()
        };
        assert_eq!(
            refused(&unbound),
            format!("the lock is for no snapshot, {here}")
        );
        let other = Digest::blake3(b"another index");
        for (name, index) in [
            (snapshot.name().to_owned(), other),
            ("elsewhen".to_owned(), snapshot.digest()),
        ] {
            let elsewhere = ordin_plan::Lock {
                snapshot: Some(ordin_plan::Snapshot {
                    name: name.clone(),
                    index,
                }),
                ..lock.clone()
            };
            assert_eq!(
                refused(&elsewhere),
                format!("the lock is for the snapshot {name} with the index {index}, {here}")
            );
        }
        // Without what `web` requires.
        let mut short = lock.clone();
        short.packages.retain(|p| p.name.as_str() == "web");
        assert_eq!(
            refused(&short),
            "the lock isn't an answer to the request: 'lib', which web 1-1 requires, doesn't hold"
        );
        // With a package the request doesn't reach, though the snapshot
        // holds it.
        let (_, theirs) = solved(&snapshot, &["other"]);
        let mut more = lock.clone();
        more.packages.extend(theirs.packages);
        more.packages.sort_by(|a, b| a.name.cmp(&b.name));
        assert_eq!(
            refused(&more),
            "the lock isn't an answer to the request: other 1-1 isn't a candidate"
        );
        // A candidate whose entry wasn't reached.
        let mut lost = reached.clone();
        let lib = lock.packages[0].manifest;
        lost.entries.remove(&lib);
        let e = check_lock(&snapshot, lost, &request(&["web"]), &lock).unwrap_err();
        assert_eq!(e.to_string(), "lib 1-1 wasn't reached");
    }

    #[test]
    fn a_lock_whose_package_its_signer_may_not_publish_is_refused() {
        let f = web_and_lib();
        f.grant("web");
        let state = tempfile::tempdir().unwrap();
        let snapshot = snapshot_of(&f, &state.path().join("state"));
        let (reached, lock) = solved(&snapshot, &["web"]);
        let e = check_lock(&snapshot, reached, &request(&["web"]), &lock).unwrap_err();
        assert!(
            matches!(e, Error::Repository(ordin_repo::Error::Refused { .. })),
            "{e}"
        );
        let why = format!(
            "none of its signers is granted every name it is listed under: key {} isn't granted \"lib\"",
            f.signer.public_key()
        );
        assert!(e.to_string().ends_with(&why), "{e}");
    }
}
