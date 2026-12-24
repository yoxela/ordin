// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! Making a repository and publishing to it (ORD-300), its grants
//! (ORD-301), retention and garbage collection (ORD-302), and checking one
//! from its mirrors over HTTPS (ORD-320) and in OCI registries (ORD-321),
//! and opening its snapshot to install from (ORD-323). What is published is checked as a
//! client would read the result: through the TUF chain, to the grants, the
//! index file, its shards, and each object and chunk they name.

#[cfg(test)]
#[path = "../../ordin-fetch/tests/fake/mod.rs"]
mod fake;
#[cfg(test)]
#[path = "../../ordin-fetch/tests/server/mod.rs"]
mod server;

#[cfg(test)]
mod publish {
    use std::collections::{BTreeMap, BTreeSet};
    use std::fs;
    use std::io::{self, Cursor};
    use std::os::unix::fs::symlink;
    use std::path::{Path, PathBuf};
    use std::time::SystemTime;

    use jiff::{SignedDuration, Timestamp};
    use ordin_archive::{Options as Write, Package, Source, write};
    use ordin_core::{Account, Digest, Facet, Mode, json};
    use ordin_manifest::Manifest;
    use ordin_repo::grants::{Grants, Namespace};
    use ordin_repo::index::{ALWAYS, IndexFile, Shard, decompress, shard_of};
    use ordin_repo::{
        Collected, Created, Depth, Error, GrantKeys, GrantsSet, GrantsTarget, InitKeys, Lifetimes,
        Listed, LocalDir, OnlineKeys, Output, Published, RepoPath, Retention, RoleKey, Swept,
        collect, init, publish, set_grants, snapshot_name, snapshot_time,
    };
    use ordin_sign::{Pin, PublicKey, RolePublicKey, SecretKey, TrustedRoot};
    use ordin_tree::chunk::ChunkParams;
    use ordin_tree::{Entry, File, Kind, Tree, TreePath, Xattrs, file_digests};
    use ordin_tuf::{Current, IndexTarget, Location, OfflineKeys};

    const DAY: i64 = 86_400;

    /// The Ed25519 public key of `key`, which an online role's must have.
    fn ed(key: &RoleKey) -> PublicKey {
        let RolePublicKey::Ed25519(public) = key.public_key() else {
            panic!("{key:?} isn't Ed25519")
        };
        public
    }
    fn role_key() -> RoleKey {
        RoleKey::new(SecretKey::generate().unwrap())
    }

    /// File content by path.
    struct Files(BTreeMap<String, Vec<u8>>);

    impl Source for Files {
        type Reader = Cursor<Vec<u8>>;
        fn open(&mut self, path: &TreePath, _: &File) -> io::Result<Self::Reader> {
            Ok(Cursor::new(
                self.0.get(path.as_str()).cloned().unwrap_or_default(),
            ))
        }
    }

    fn file(path: &str, bytes: &[u8]) -> (Entry, Vec<u8>) {
        let d = file_digests(bytes).unwrap();
        let entry = Entry {
            path: path.parse().unwrap(),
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
        };
        (entry, bytes.to_vec())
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

    /// The `.ordin` file of package `name` at `version`, with `files` and
    /// `extra` manifest members (each ending in a comma), signed by each
    /// of `keys`.
    fn package(
        name: &str,
        version: &str,
        files: Vec<(Entry, Vec<u8>)>,
        extra: &str,
        keys: &[&SecretKey],
    ) -> Vec<u8> {
        licensed(name, version, files, extra, &BTreeMap::new(), keys)
    }

    /// As [`package`], an update at `level` on that package (ORD-340).
    fn update(
        name: &str,
        version: &str,
        level: u32,
        files: Vec<(Entry, Vec<u8>)>,
        keys: &[&SecretKey],
    ) -> Vec<u8> {
        made(name, version, level, files, "", &BTreeMap::new(), keys)
    }

    /// As [`package`], with the license texts `licenses` by SPDX ID, all of
    /// them its license; none is `NONE`.
    fn licensed(
        name: &str,
        version: &str,
        files: Vec<(Entry, Vec<u8>)>,
        extra: &str,
        licenses: &BTreeMap<String, Vec<u8>>,
        keys: &[&SecretKey],
    ) -> Vec<u8> {
        made(name, version, 0, files, extra, licenses, keys)
    }

    /// A package, a base, or an update at `level` if it isn't 0.
    fn made(
        name: &str,
        version: &str,
        level: u32,
        files: Vec<(Entry, Vec<u8>)>,
        extra: &str,
        licenses: &BTreeMap<String, Vec<u8>>,
        keys: &[&SecretKey],
    ) -> Vec<u8> {
        let (kind, level) = match level {
            0 => ("base", String::new()),
            n => ("update", format!(r#","update":{n}"#)),
        };
        let license = if licenses.is_empty() {
            r#"{"spdx":"NONE"}"#.to_owned()
        } else {
            let ids: Vec<&str> = licenses.keys().map(String::as_str).collect();
            let texts: Vec<String> = licenses
                .iter()
                .map(|(id, text)| format!(r#""{id}":"{}""#, Digest::blake3(text)))
                .collect();
            format!(
                r#"{{"spdx":"{}","texts":{{{}}}}}"#,
                ids.join(" AND "),
                texts.join(",")
            )
        };
        let size: u64 = files.iter().map(|(_, b)| b.len() as u64).sum();
        let content = Files(
            files
                .iter()
                .map(|(e, b)| (e.path.as_str().to_owned(), b.clone()))
                .collect(),
        );
        let tree = Tree::new(files.into_iter().map(|(e, _)| e).collect()).unwrap();
        let manifest = Manifest::from_json(&format!(
            r#"{{"ordin":1,"name":"{name}","version":{{"upstream":"{version}","release":"1"{level}}},"kind":"{kind}","arch":"x86_64","summary":"A test package","license":{license},{extra}"facets":{{"runtime":{{"tree":"{}","size":{size}}}}}}}"#,
            tree.digest().unwrap(),
        ))
        .unwrap();
        let package = manifest.digest().unwrap();
        let signatures: Vec<_> = keys.iter().map(|k| k.sign(&package).unwrap()).collect();
        let trees = BTreeMap::from([("runtime".parse::<Facet>().unwrap(), tree)]);
        let spool = tempfile::tempdir().unwrap();
        let mut out = Vec::new();
        write(
            &Package {
                manifest: &manifest,
                trees: &trees,
                licenses,
                chunking: ChunkParams::new(64, 256, 1024, 256, 1).unwrap(),
                signatures: &signatures,
                bundles: &[],
            },
            &mut { content },
            &Write::default(),
            spool.path(),
            &mut out,
        )
        .unwrap();
        out
    }

    /// A namespace named `name` granting `provides` to `keys` and `pins`.
    fn namespace(name: &str, provides: &[&str], keys: &[PublicKey], pins: &[Pin]) -> Namespace {
        Namespace {
            name: name.to_owned(),
            provides: provides.iter().map(|p| (*p).to_owned()).collect(),
            keys: keys.to_vec(),
            identities: pins.to_vec(),
        }
    }

    /// Grants of the namespaces `namespaces`.
    fn grants(namespaces: Vec<Namespace>) -> Grants {
        Grants::new(namespaces).unwrap()
    }

    /// A repository with its keys, and a directory of packages.
    struct Repo {
        _dir: tempfile::TempDir,
        path: PathBuf,
        packages: PathBuf,
        keys: InitKeys,
        signer: SecretKey,
        /// The grants it was made with: `signer` may publish anything.
        grants: Grants,
        sigstore: TrustedRoot,
        start: Timestamp,
    }

    /// A new key for each role.
    fn new_keys() -> InitKeys {
        InitKeys {
            root: OfflineKeys::one(role_key()),
            targets: OfflineKeys::one(role_key()),
            index: role_key(),
            snapshot: role_key(),
            timestamp: role_key(),
        }
    }

    impl Repo {
        fn new() -> Self {
            Self::with_keys(new_keys())
        }

        /// A repository made with `keys`.
        fn with_keys(keys: InitKeys) -> Self {
            Self::made(keys, Timestamp::now())
        }

        /// A repository made with `keys` at `start`.
        fn made(keys: InitKeys, start: Timestamp) -> Self {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("repo");
            let packages = dir.path().join("packages");
            fs::create_dir(&path).unwrap();
            fs::create_dir(&packages).unwrap();
            let signer = SecretKey::generate().unwrap();
            let grants = grants(vec![namespace("all", &["*"], &[signer.public_key()], &[])]);
            let mut out = LocalDir::create(&path).unwrap();
            let made = init(&mut out, &keys, &grants, start, &Lifetimes::default()).unwrap();
            assert_eq!(made.grants, GrantsTarget::of(&grants.to_bytes()));
            Self {
                _dir: dir,
                path,
                packages,
                keys,
                signer,
                grants,
                sigstore: TrustedRoot::public_good().unwrap(),
                start,
            }
        }

        fn grant_keys(&self) -> GrantKeys {
            GrantKeys {
                targets: self.keys.targets.keys.clone(),
                index: self.keys.index.clone(),
                snapshot: self.keys.snapshot.clone(),
                timestamp: self.keys.timestamp.clone(),
            }
        }

        /// Makes `grants` the repository's, `seconds` after it was made.
        fn set(&self, grants: &Grants, seconds: i64) -> Result<GrantsSet, ordin_repo::Error> {
            let mut out = LocalDir::open(&self.path).unwrap();
            set_grants(
                &mut out,
                grants,
                &self.grant_keys(),
                self.at(seconds),
                &Lifetimes::default(),
            )
        }

        fn online(&self) -> OnlineKeys {
            OnlineKeys {
                index: self.keys.index.clone(),
                snapshot: self.keys.snapshot.clone(),
                timestamp: self.keys.timestamp.clone(),
            }
        }

        /// The time `seconds` after the repository was made.
        fn at(&self, seconds: i64) -> Timestamp {
            self.start
                .checked_add(SignedDuration::from_secs(seconds))
                .unwrap()
        }

        /// Writes `bytes` as the package file `name`.
        fn add(&self, name: &str, bytes: &[u8]) -> PathBuf {
            let path = self.packages.join(name);
            fs::write(&path, bytes).unwrap();
            path
        }

        fn publish(&self, files: &[PathBuf], seconds: i64) -> Result<Published, ordin_repo::Error> {
            let mut out = LocalDir::open(&self.path).unwrap();
            self.publish_to(&mut out, files, seconds)
        }

        fn publish_to(
            &self,
            out: &mut dyn Output,
            files: &[PathBuf],
            seconds: i64,
        ) -> Result<Published, ordin_repo::Error> {
            publish(
                out,
                files,
                &self.online(),
                &self.sigstore,
                self.at(seconds),
                &Lifetimes::default(),
            )
        }

        /// The repository as a client sees it: through its TUF chain.
        fn current(&self) -> Current {
            let root = fs::read(self.path.join("metadata/1.root.json")).unwrap();
            let (metadata, snapshots) = (self.path.join("metadata"), self.path.join("snapshots"));
            tokio::runtime::Builder::new_current_thread()
                .enable_time()
                .build()
                .unwrap()
                .block_on(ordin_tuf::load(
                    &Location {
                        metadata: &metadata,
                        snapshots: &snapshots,
                        root: &root,
                    },
                    Timestamp::now(),
                ))
                .unwrap()
        }

        fn index(&self) -> IndexFile {
            IndexFile::from_bytes(&self.current().bytes).unwrap()
        }

        fn object(&self, digest: &Digest) -> Vec<u8> {
            fs::read(self.path.join(RepoPath::object(digest).to_string())).unwrap()
        }

        /// The shard `key` is in, read as a client reads it.
        fn shard(&self, key: &str) -> Shard {
            let n = shard_of(key);
            let record = self.index().shards[usize::from(n)];
            Shard::from_compressed(&self.object(&record.digest), &record, n).unwrap()
        }

        /// Every file in the repository, by path, with its bytes.
        fn files(&self) -> BTreeMap<String, Vec<u8>> {
            fn walk(dir: &Path, base: &Path, out: &mut BTreeMap<String, Vec<u8>>) {
                for entry in fs::read_dir(dir).unwrap() {
                    let path = entry.unwrap().path();
                    if path.is_dir() {
                        walk(&path, base, out);
                    } else {
                        let name = path.strip_prefix(base).unwrap().display().to_string();
                        out.insert(name, fs::read(&path).unwrap());
                    }
                }
            }
            let mut out = BTreeMap::new();
            walk(&self.path, &self.path, &mut out);
            out
        }
    }

    #[test]
    fn a_new_repository_has_an_empty_first_snapshot() {
        let repo = Repo::new();
        let current = repo.current();
        assert_eq!(current.versions, [1, 1, 1]);
        assert_eq!(current.targets_version, 1);
        assert_eq!(current.grants, GrantsTarget::of(&repo.grants.to_bytes()));
        assert_eq!(
            Grants::from_bytes(&current.grants_bytes).unwrap(),
            repo.grants
        );
        let index = repo.index();
        assert_eq!(index.snapshot, ordin_repo::snapshot_name(repo.start));
        assert_eq!(index.previous, None);
        assert_eq!(index.packages, 0);
        assert_eq!(index.shards.len(), 256);
        for (n, record) in index.shards.iter().enumerate() {
            let n = u8::try_from(n).unwrap();
            let shard = Shard::from_compressed(&repo.object(&record.digest), record, n).unwrap();
            assert_eq!(shard, Shard::new(n));
        }
        // Each shard, the index file, the grants file, five metadata
        // files and the lock.
        assert_eq!(repo.files().len(), 256 + 1 + 1 + 5 + 1);
    }

    #[test]
    fn a_published_package_is_found_as_a_client_finds_it() {
        let repo = Repo::new();
        let big = noise(1, 5000);
        let bytes = package(
            "web",
            "1.0",
            vec![file("/web", &big), file("/web.txt", b"a\n")],
            r#""provides":["cap:http = 1.1","so:libweb.so.1"],"#,
            &[&repo.signer],
        );
        let web = repo.add("web.ordin", &bytes);
        let published = repo.publish(std::slice::from_ref(&web), 1).unwrap();

        let manifest_bytes = {
            let mut r = ordin_archive::Reader::open(Cursor::new(bytes.clone())).unwrap();
            r.part_bytes(&ordin_archive::Part::Manifest).unwrap()
        };
        let package = Digest::blake3(&manifest_bytes);
        assert_eq!(published.packages.len(), 1);
        assert_eq!(published.packages[0].package, package);
        assert!(published.packages[0].added);
        assert_eq!(
            published.packages[0].identity.to_string(),
            "web 1.0-1 for x86_64"
        );
        assert_eq!(published.total, 1);
        assert_eq!(published.versions, [2, 2, 2]);
        assert!(published.chunks.written > 2, "{:?}", published.chunks);
        assert_eq!(published.chunks.reused, 0);
        // The tree, the chunk index, the signature and the manifest.
        assert_eq!(published.objects.written, 4);
        // Shards for "web", "cap:http" and "so:libweb.so.1", unless two
        // share one.
        let keys = ["web", "cap:http", "so:libweb.so.1"];
        let mut numbers: Vec<u8> = keys.iter().map(|k| shard_of(k)).collect();
        numbers.sort_unstable();
        numbers.dedup();
        assert_eq!(published.shards.written, numbers.len());

        // A client follows the chain to the new snapshot.
        let current = repo.current();
        assert_eq!(current.versions, [2, 2, 2]);
        assert_eq!(current.index, published.index);
        let index = repo.index();
        assert_eq!(index.snapshot, published.snapshot);
        assert_eq!(index.previous.as_deref(), Some(published.previous.as_str()));
        assert_eq!(index.packages, 1);

        // Each key finds the same entry, a copy of the manifest's fields.
        for key in keys {
            let shard = repo.shard(key);
            let entries = &shard.keys[key];
            assert_eq!(entries.len(), 1, "{key}");
            let entry = &entries[0];
            assert_eq!(entry.manifest, package);
            assert_eq!(entry.manifest_size, manifest_bytes.len() as u64);
            assert_eq!(entry.identity().name, "web");
            assert_eq!(
                ordin_core::json::canonical(&entry.fields["provides"]),
                r#"["cap:http = 1.1","so:libweb.so.1"]"#
            );
            assert!(!entry.fields.contains_key("summary"));
            assert_eq!(entry.signatures.len(), 1);
            assert_eq!(
                entry.signatures[0].key,
                repo.signer.public_key().to_string()
            );
            // Every object the entry names is there, under its digest.
            assert_eq!(repo.object(&entry.manifest), manifest_bytes);
            for d in [entry.chunk_index, entry.signatures[0].digest] {
                assert_eq!(Digest::blake3(&repo.object(&d)), d);
            }
        }
        // Every chunk decompresses to the digest it is named by.
        let chunks: Vec<(String, Vec<u8>)> = repo
            .files()
            .into_iter()
            .filter(|(p, _)| p.starts_with("chunks/"))
            .collect();
        assert_eq!(chunks.len(), published.chunks.written);
        for (path, frame) in chunks {
            let name = path.rsplit('/').next().unwrap();
            let digest: Digest = format!("blake3:{name}").parse().unwrap();
            let size = zstd::zstd_safe::get_frame_content_size(&frame)
                .unwrap()
                .unwrap();
            assert_eq!(Digest::blake3(&decompress(&frame, size).unwrap()), digest);
        }
    }

    /// What [`Watched`] does with a write.
    enum Action {
        /// Writes it.
        Write,
        /// Fails, as if the publish were killed there.
        Fail,
        /// Writes nothing, and says a file was already there.
        Existed,
    }

    /// An output that asks `on_write` what to do with each write, given its
    /// path and how many writes came before it, and records each file it
    /// replaced.
    struct Watched<F: FnMut(&RepoPath, usize) -> Action> {
        inner: LocalDir,
        on_write: F,
        writes: usize,
        replaced: Vec<String>,
    }

    impl<F: FnMut(&RepoPath, usize) -> Action> Watched<F> {
        fn new(path: &Path, on_write: F) -> Self {
            Self {
                inner: LocalDir::open(path).unwrap(),
                on_write,
                writes: 0,
                replaced: Vec::new(),
            }
        }

        fn action(&mut self, path: &RepoPath) -> Result<bool, Error> {
            let action = (self.on_write)(path, self.writes);
            self.writes += 1;
            match action {
                Action::Write => Ok(true),
                Action::Fail => Err(Error::Repo("interrupted".to_owned())),
                Action::Existed => Ok(false),
            }
        }
    }

    impl<F: FnMut(&RepoPath, usize) -> Action> Output for Watched<F> {
        fn root(&self) -> &Path {
            self.inner.root()
        }
        fn read(&mut self, path: &RepoPath, max: u64) -> Result<Option<Vec<u8>>, Error> {
            self.inner.read(path, max)
        }
        fn exists(&mut self, path: &RepoPath) -> Result<bool, Error> {
            self.inner.exists(path)
        }
        fn create(&mut self, path: &RepoPath, bytes: &[u8]) -> Result<Created, Error> {
            if self.action(path)? {
                self.inner.create(path, bytes)
            } else {
                Ok(Created::Existed)
            }
        }
        fn replace(&mut self, path: &RepoPath, bytes: &[u8]) -> Result<(), Error> {
            if self.action(path)? {
                self.replaced.push(path.to_string());
                self.inner.replace(path, bytes)
            } else {
                Ok(())
            }
        }
        fn list(&mut self, dir: &str) -> Result<Vec<Listed>, Error> {
            self.inner.list(dir)
        }
        fn remove(&mut self, path: &RepoPath) -> Result<(), Error> {
            self.inner.remove(path)
        }
    }

    /// `web` at `version`, with a large file of `seed`'s noise.
    fn web(repo: &Repo, version: &str, seed: u8, keys: &[&SecretKey]) -> PathBuf {
        let bytes = package(
            "web",
            version,
            vec![
                file("/web", &noise(seed, 5000)),
                file("/web.txt", version.as_bytes()),
            ],
            r#""provides":["cap:http = 1.1"],"#,
            keys,
        );
        repo.add(&format!("web-{version}-{seed}.ordin"), &bytes)
    }

    /// Copies the directory `from` to `to`, which isn't there, with the
    /// same modes. Nothing is synced: it's only for a test's files.
    fn copy_dir(from: &Path, to: &Path) {
        fs::create_dir(to).unwrap();
        fs::set_permissions(to, fs::metadata(from).unwrap().permissions()).unwrap();
        for entry in fs::read_dir(from).unwrap() {
            let entry = entry.unwrap();
            let target = to.join(entry.file_name());
            if entry.file_type().unwrap().is_dir() {
                copy_dir(&entry.path(), &target);
            } else {
                fs::copy(entry.path(), &target).unwrap();
            }
        }
    }

    /// The file of `web` 1.0-1's update at `level`, whose one file is new.
    fn web_update(repo: &Repo, version: &str, level: u32) -> PathBuf {
        let files = vec![file("/web.txt", format!("{version}+u{level}").as_bytes())];
        let bytes = update("web", version, level, files, &[&repo.signer]);
        repo.add(&format!("web-{version}+u{level}.ordin"), &bytes)
    }

    #[test]
    fn an_update_is_published_only_with_its_base() {
        let repo = Repo::new();
        let base = web(&repo, "1.0", 1, &[&repo.signer]);
        let one = web_update(&repo, "1.0", 1);
        // Without its base, it is refused, and nothing is written.
        let before = repo.files();
        let e = repo.publish(std::slice::from_ref(&one), 1).unwrap_err();
        assert!(matches!(e, Error::Refused { .. }), "{e}");
        assert_eq!(
            e.to_string(),
            format!(
                "{}: it is an update on web 1.0-1 for x86_64, which the repository hasn't got; publish the base first, or with it",
                one.display()
            )
        );
        assert_eq!(repo.files(), before);
        // With it, given before or after it, it is published.
        for base_first in [true, false] {
            let other = Repo::new();
            let mut files = [
                web(&other, "1.0", 1, &[&other.signer]),
                web_update(&other, "1.0", 1),
            ];
            if !base_first {
                files.reverse();
            }
            assert_eq!(other.publish(&files, 1).unwrap().total, 2);
        }
        // Or once the base is there.
        repo.publish(std::slice::from_ref(&base), 1).unwrap();
        assert_eq!(repo.publish(&[one], 2).unwrap().total, 2);
        // An update on a version the repository hasn't got is refused,
        // though a base of that name is there.
        let other = web_update(&repo, "2.0", 1);
        let e = repo.publish(&[other], 3).unwrap_err();
        assert!(
            e.to_string().contains(
                "it is an update on web 2.0-1 for x86_64, which the repository hasn't got"
            ),
            "{e}"
        );
    }

    #[test]
    fn an_interrupted_publish_leaves_the_snapshot_before() {
        let repo = Repo::new();
        let first = web(&repo, "1.0", 1, &[&repo.signer]);
        repo.publish(&[first], 1).unwrap();
        let before = (repo.current(), repo.files());
        // Each attempt starts from this copy of the repository: a new one
        // made and published to each time would sync every file again.
        let kept = repo.packages.with_file_name("kept");
        copy_dir(&repo.path, &kept);
        let next = [web(&repo, "2.0", 1, &[&repo.signer]), {
            let b = package(
                "lib",
                "1",
                vec![file("/lib", &noise(3, 1200))],
                "",
                &[&repo.signer],
            );
            repo.add("lib.ordin", &b)
        }];
        let mut writes = None;
        for n in 0.. {
            fs::remove_dir_all(&repo.path).unwrap();
            copy_dir(&kept, &repo.path);
            assert_eq!(repo.files(), before.1);
            let mut out = Watched::new(&repo.path, |_, done| {
                if done < n {
                    Action::Write
                } else {
                    Action::Fail
                }
            });
            match repo.publish_to(&mut out, &next, 2) {
                Ok(published) => {
                    // Every write was done, and only the last replaced a
                    // file.
                    assert_eq!(repo.current().index, published.index);
                    assert_eq!(out.replaced, ["metadata/timestamp.json"]);
                    writes = Some(n);
                    break;
                }
                Err(e) => assert_eq!(e.to_string(), "interrupted"),
            }
            drop(out);
            // Clients see the snapshot before, and no file there changed.
            let (current, files) = (repo.current(), repo.files());
            assert_eq!(current, before.0, "after {n} writes");
            for (path, bytes) in &before.1 {
                assert_eq!(files.get(path), Some(bytes), "{path} after {n} writes");
            }
            // A retry publishes, reusing what the interrupted one wrote, and
            // skipping any metadata version it left.
            let published = repo.publish(&next, 3).unwrap();
            assert_eq!(published.total, 3, "after {n} writes");
            let current = repo.current();
            assert_eq!(current.index, published.index);
            assert_eq!(repo.index().previous, Some(before.0.index.snapshot.clone()));
            let web = &repo.shard("web").keys["web"];
            assert_eq!(web.len(), 2);
            assert_eq!(repo.shard("lib").keys["lib"].len(), 1);
            assert!(current.versions[0] >= 3 && current.versions[1] >= 3);
        }
        // Chunks, objects, shards, the index file, and three metadata
        // files.
        assert!(writes.unwrap() > 12, "{writes:?}");
    }

    #[test]
    fn a_second_publish_keeps_the_packages_before_and_reuses_chunks() {
        let repo = Repo::new();
        let one = web(&repo, "1.0", 1, &[&repo.signer]);
        let first = repo.publish(&[one], 1).unwrap();
        let two = web(&repo, "2.0", 1, &[&repo.signer]);
        let second = repo.publish(&[two], 2).unwrap();
        assert_eq!(second.previous, first.snapshot);
        assert_eq!(second.total, 2);
        assert_eq!(second.versions, [3, 3, 3]);
        // The large file is the same in both.
        assert!(second.chunks.reused > 0, "{:?}", second.chunks);
        // The trees and signatures differ, but the chunk index, which
        // lists only the large file, is the same.
        assert_eq!(second.objects.reused, 1);
        for key in ["web", "cap:http"] {
            let entries = &repo.shard(key).keys[key];
            let versions: Vec<String> = entries
                .iter()
                .map(|e| e.identity().version.to_string())
                .collect();
            assert_eq!(versions.len(), 2);
            assert!(versions.contains(&"1.0-1".to_owned()));
            assert!(entries.is_sorted_by(|a, b| a.manifest < b.manifest));
        }
        // The first snapshot's index file is still there, unchanged, with
        // the grants file.
        let files = repo.files();
        let names: Vec<&String> = files
            .keys()
            .filter(|p| p.starts_with("snapshots/") && p.ends_with(".index.json"))
            .collect();
        assert_eq!(names.len(), 3);
        assert_eq!(
            files.keys().filter(|p| p.starts_with("snapshots/")).count(),
            4
        );
    }

    #[test]
    fn a_package_is_published_once_and_never_replaced() {
        let repo = Repo::new();
        let one = web(&repo, "1.0", 1, &[&repo.signer]);
        repo.publish(std::slice::from_ref(&one), 1).unwrap();
        // The same package again, twice, changes nothing but the
        // snapshot's name.
        let again = repo.publish(&[one.clone(), one.clone()], 2).unwrap();
        assert_eq!(again.total, 1);
        assert!(again.packages.iter().all(|p| !p.added));
        assert_eq!(again.objects, ordin_repo::Count::default());
        assert_eq!(again.shards, ordin_repo::Count::default());
        // Another package with its name, version and architecture is
        // refused, and so is one whose version only orders the same.
        let before = repo.files();
        for (version, seed) in [("1.0", 2), ("1.00", 1)] {
            let other = web(&repo, version, seed, &[&repo.signer]);
            let e = repo.publish(std::slice::from_ref(&other), 3).unwrap_err();
            let package = again.packages[0].package;
            assert_eq!(
                e.to_string(),
                format!(
                    "{}: web 1.0-1 for x86_64 is already package {package}; a published package is never replaced",
                    other.display()
                )
                .replace("web 1.0-1", &format!("web {version}-1"))
            );
        }
        // Within one publish, too.
        let a = web(&repo, "3.0", 1, &[&repo.signer]);
        let b = web(&repo, "3.0", 2, &[&repo.signer]);
        assert!(matches!(
            repo.publish(&[a, b], 3),
            Err(Error::Refused { .. })
        ));
        assert_eq!(repo.files(), before);
    }

    #[test]
    fn an_unsigned_or_damaged_package_is_refused_and_nothing_is_written() {
        let repo = Repo::new();
        let before = repo.files();
        let unsigned = web(&repo, "1.0", 1, &[]);
        let e = repo
            .publish(std::slice::from_ref(&unsigned), 1)
            .unwrap_err();
        assert_eq!(
            e.to_string(),
            format!(
                "{}: it isn't signed; a repository takes only signed packages",
                unsigned.display()
            )
        );
        let good = web(&repo, "1.0", 1, &[&repo.signer]);
        let mut bytes = fs::read(&good).unwrap();
        // A byte of the large file's chunk pack, well past the headers.
        let at = bytes.len() / 2;
        bytes[at] ^= 1;
        let damaged = repo.add("damaged.ordin", &bytes);
        let e = repo.publish(&[good, damaged], 1).unwrap_err();
        assert!(matches!(e, Error::Package { .. }), "{e}");
        // The message holds the cause, which isn't given again as its source.
        if let Error::Package { file, error, .. } = &e {
            assert_eq!(e.to_string(), format!("{file}: {error}"));
        }
        assert!(std::error::Error::source(&e).is_none());
        let missing = repo.packages.join("missing.ordin");
        let e = repo.publish(&[missing], 1).unwrap_err();
        assert!(matches!(e, Error::Io { .. }), "{e}");
        assert_eq!(repo.files(), before);
    }

    #[test]
    fn the_clock_must_pass_the_current_snapshot() {
        let repo = Repo::new();
        let before = repo.files();
        for seconds in [0, -60] {
            let e = repo.publish(&[], seconds).unwrap_err();
            assert_eq!(
                e.to_string(),
                format!(
                    "the clock gives the snapshot name {}, which isn't later than the current snapshot, {}",
                    ordin_repo::snapshot_name(repo.at(seconds)),
                    ordin_repo::snapshot_name(repo.start)
                )
            );
        }
        assert_eq!(repo.files(), before);
        // With no packages, the snapshot is published again, renewed.
        let renewed = repo.publish(&[], 1).unwrap();
        assert_eq!(renewed.total, 0);
        assert_eq!(renewed.versions, [2, 2, 2]);
        assert_eq!(repo.current().index, renewed.index);
    }

    #[test]
    fn a_file_that_isnt_what_its_name_says_is_reported_and_kept() {
        let repo = Repo::new();
        let one = web(&repo, "1.0", 1, &[&repo.signer]);
        let mut reader = ordin_archive::Reader::open(fs::File::open(&one).unwrap()).unwrap();
        let tree = reader
            .part_bytes(&ordin_archive::Part::Tree("runtime".parse().unwrap()))
            .unwrap();
        let path = repo
            .path
            .join(RepoPath::object(&Digest::blake3(&tree)).to_string());
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, b"not the tree").unwrap();
        let e = repo.publish(std::slice::from_ref(&one), 1).unwrap_err();
        assert_eq!(
            e.to_string(),
            format!(
                "{}: isn't the object its name says; it is never overwritten",
                RepoPath::object(&Digest::blake3(&tree))
            )
        );
        assert_eq!(fs::read(&path).unwrap(), b"not the tree");
        fs::remove_file(&path).unwrap();

        // A chunk: not a frame, then a frame of other bytes.
        let index = reader.chunk_index().unwrap();
        let chunk = index.files()[0].chunks()[0];
        let path = repo.path.join(RepoPath::chunk(&chunk.digest).to_string());
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        let other =
            zstd::bulk::compress(&vec![0u8; usize::try_from(chunk.length).unwrap()], 3).unwrap();
        for (bad, why) in [
            (b"not a frame".to_vec(), "isn't a single zstd frame"),
            (
                other,
                "isn't the chunk its name says; it is never overwritten",
            ),
        ] {
            fs::write(&path, &bad).unwrap();
            let e = repo.publish(std::slice::from_ref(&one), 1).unwrap_err();
            assert_eq!(
                e.to_string(),
                format!("{}: {why}", RepoPath::chunk(&chunk.digest))
            );
            assert_eq!(fs::read(&path).unwrap(), bad);
        }
        // The same chunk, compressed otherwise, is reused.
        let content = {
            let table = reader.pack_table(&"runtime".parse().unwrap()).unwrap();
            reader
                .chunk(&"runtime".parse().unwrap(), &table, &chunk)
                .unwrap()
        };
        let frame = zstd::bulk::compress(&content, 1).unwrap();
        fs::write(&path, &frame).unwrap();
        let published = repo.publish(&[one], 1).unwrap();
        // The attempts before wrote every other chunk.
        assert_eq!(published.chunks.written, 0);
        assert_eq!(fs::read(&path).unwrap(), frame);
    }

    /// A repository whose first snapshot's index file is `index`, listed
    /// under the snapshot name `listed`, with 256 empty shards: one that
    /// `init` would never make.
    fn crafted(listed: &str, packages: u64, named: &str) -> Repo {
        let repo = Repo::new();
        fs::remove_dir_all(&repo.path).unwrap();
        fs::create_dir(&repo.path).unwrap();
        let mut out = LocalDir::create(&repo.path).unwrap();
        let shards = (0..=u8::MAX)
            .map(|n| {
                let (bytes, record) = Shard::new(n).compress().unwrap();
                out.create(&RepoPath::object(&record.digest), &bytes)
                    .unwrap();
                record
            })
            .collect();
        let bytes = IndexFile {
            snapshot: named.to_owned(),
            previous: None,
            packages,
            shards,
        }
        .to_bytes();
        let target = IndexTarget::of(listed, &bytes);
        out.create(&RepoPath::snapshot(&target.file_name()).unwrap(), &bytes)
            .unwrap();
        let bytes = repo.grants.to_bytes();
        let grants = GrantsTarget::of(&bytes);
        out.create(&RepoPath::snapshot(&grants.file_name()).unwrap(), &bytes)
            .unwrap();
        let work = tempfile::tempdir().unwrap();
        let signed = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap()
            .block_on(ordin_tuf::init(
                work.path(),
                &repo.keys,
                &target,
                &grants,
                &repo.path.join("snapshots"),
                repo.start,
                &Lifetimes::default(),
            ))
            .unwrap();
        for (name, bytes) in &signed.files {
            out.create(&RepoPath::metadata(name).unwrap(), bytes)
                .unwrap();
        }
        repo
    }

    #[test]
    fn an_index_file_must_be_the_snapshot_its_target_names() {
        let name = ordin_repo::snapshot_name(Timestamp::now());
        let repo = crafted(&name, 0, "20200101T000000Z");
        let e = repo.publish(&[], 1).unwrap_err();
        assert!(matches!(e, Error::Corrupt { .. }), "{e}");
        assert!(
            e.to_string()
                .ends_with(".index.json: is snapshot 20200101T000000Z's index file"),
            "{e}"
        );
        // Garbage collection refuses it too, and removes nothing.
        let before = repo.files();
        let e = gc(&repo, &Retention::days(0, 0), repo.at(1), false).unwrap_err();
        assert!(matches!(e, Error::Corrupt { .. }), "{e}");
        assert!(
            e.to_string()
                .ends_with(".index.json: is snapshot 20200101T000000Z's index file"),
            "{e}"
        );
        assert_eq!(repo.files(), before);
    }

    #[test]
    fn a_snapshot_holds_at_most_the_formats_packages() {
        let name = ordin_repo::snapshot_name(Timestamp::now());
        let repo = crafted(&name, ordin_repo::index::MAX_PACKAGES, &name);
        // Renewing it is fine; adding to it isn't.
        repo.publish(&[], 1).unwrap();
        let one = web(&repo, "1.0", 1, &[&repo.signer]);
        assert_eq!(
            repo.publish(&[one], 2).unwrap_err().to_string(),
            "the snapshot would hold 4194305 packages; it may hold at most 4194304"
        );
    }

    #[test]
    fn a_damaged_shard_is_reported() {
        let repo = Repo::new();
        let record = repo.index().shards[usize::from(shard_of("web"))];
        let path = repo.path.join(RepoPath::object(&record.digest).to_string());
        let mut bytes = fs::read(&path).unwrap();
        bytes[0] ^= 1;
        fs::write(&path, &bytes).unwrap();
        let one = web(&repo, "1.0", 1, &[&repo.signer]);
        let e = repo.publish(&[one], 1).unwrap_err();
        assert!(matches!(e, Error::Corrupt { .. }), "{e}");
        assert!(
            e.to_string().starts_with(&format!(
                "{}: shard {:02x} is ",
                RepoPath::object(&record.digest),
                shard_of("web")
            )),
            "{e}"
        );
        fs::remove_file(&path).unwrap();
        let one = web(&repo, "1.0", 1, &[&repo.signer]);
        assert_eq!(
            repo.publish(&[one], 1).unwrap_err().to_string(),
            format!("{}: is missing", RepoPath::object(&record.digest))
        );
    }

    #[test]
    fn a_directory_without_a_repository_is_refused() {
        let repo = Repo::new();
        let empty = repo.packages.join("empty");
        fs::create_dir(&empty).unwrap();
        let mut out = LocalDir::open(&empty).unwrap();
        let e = repo.publish_to(&mut out, &[], 1).unwrap_err();
        assert_eq!(
            e.to_string(),
            format!(
                "{}: isn't a repository: it has no metadata/1.root.json",
                fs::canonicalize(&empty).unwrap().display()
            )
        );
    }

    #[test]
    fn only_the_repositorys_keys_sign() {
        let repo = Repo::new();
        let mut online = repo.online();
        online.snapshot = role_key();
        let mut out = LocalDir::open(&repo.path).unwrap();
        let e = publish(
            &mut out,
            &[],
            &online,
            &repo.sigstore,
            repo.at(1),
            &Lifetimes::default(),
        )
        .unwrap_err();
        assert!(matches!(e, Error::Tuf(_)), "{e}");
        // A repository's roles each need their own key.
        let dir = tempfile::tempdir().unwrap();
        let mut keys = repo.keys.clone();
        keys.timestamp = keys.root.keys[0].clone();
        let mut out = LocalDir::create(dir.path()).unwrap();
        let e = init(
            &mut out,
            &keys,
            &repo.grants,
            Timestamp::now(),
            &Lifetimes::default(),
        )
        .unwrap_err();
        assert!(matches!(e, Error::Tuf(_)), "{e}");
    }

    #[test]
    fn metadata_versions_left_behind_are_skipped_up_to_a_limit() {
        let repo = Repo::new();
        for v in 2..=1025 {
            fs::write(repo.path.join(format!("metadata/{v}.snapshot.json")), b"").unwrap();
        }
        assert_eq!(
            repo.publish(&[], 1).unwrap_err().to_string(),
            "metadata: the next 1024 versions of snapshot.json are all taken"
        );
        fs::remove_file(repo.path.join("metadata/1025.snapshot.json")).unwrap();
        fs::write(repo.path.join("metadata/2.index.json"), b"").unwrap();
        let published = repo.publish(&[], 2).unwrap();
        assert_eq!(published.versions, [3, 1025, 2]);
        assert_eq!(repo.current().versions, [3, 1025, 2]);
    }

    #[test]
    fn a_new_snapshot_never_replaces_a_file() {
        let repo = Repo::new();
        let mut out = Watched::new(&repo.path, |path, _| {
            if path.dir() == "snapshots" {
                Action::Existed
            } else {
                Action::Write
            }
        });
        let e = repo.publish_to(&mut out, &[], 1).unwrap_err();
        assert!(
            e.to_string()
                .ends_with(".index.json: already exists, and is never replaced"),
            "{e}"
        );
    }

    #[test]
    fn a_package_that_changes_while_it_is_published_is_refused() {
        let repo = Repo::new();
        let other = fs::read(web(&repo, "1.0", 2, &[&repo.signer])).unwrap();
        let swap = |target: PathBuf, other: Vec<u8>| {
            move |_: &RepoPath, done: usize| {
                if done == 0 {
                    fs::write(&target, &other).unwrap();
                }
                Action::Write
            }
        };
        // Changed after it was checked, while the package before it is
        // copied: it is opened again, and isn't the package checked.
        let lib = repo.add(
            "lib.ordin",
            &package("lib", "1", vec![file("/lib", b"lib")], "", &[&repo.signer]),
        );
        let one = web(&repo, "1.0", 1, &[&repo.signer]);
        let mut out = Watched::new(&repo.path, swap(one.clone(), other.clone()));
        let e = repo
            .publish_to(&mut out, &[lib, one.clone()], 1)
            .unwrap_err();
        assert_eq!(
            e.to_string(),
            format!("{}: it changed while it was being published", one.display())
        );
        drop(out);
        // Changed while it is copied: what is read no longer checks.
        let one = web(&repo, "1.0", 1, &[&repo.signer]);
        let mut out = Watched::new(&repo.path, swap(one.clone(), other));
        let e = repo
            .publish_to(&mut out, std::slice::from_ref(&one), 2)
            .unwrap_err();
        assert!(matches!(e, Error::Package { .. }), "{e}");
        drop(out);
        // The same package signed again: its manifest is the same, and its
        // image isn't, so its signatures aren't the ones checked.
        let extra = SecretKey::generate().unwrap();
        let resigned = fs::read(web(&repo, "1.0", 1, &[&repo.signer, &extra])).unwrap();
        let one = web(&repo, "1.0", 1, &[&repo.signer]);
        let lib = repo.packages.join("lib.ordin");
        let mut out = Watched::new(&repo.path, swap(one.clone(), resigned));
        let e = repo
            .publish_to(&mut out, &[lib, one.clone()], 3)
            .unwrap_err();
        assert_eq!(
            e.to_string(),
            format!("{}: it changed while it was being published", one.display())
        );
    }

    #[test]
    fn entries_under_a_key_are_kept_in_order_of_manifest() {
        let repo = Repo::new();
        let batch: Vec<PathBuf> = ["1.0", "2.0", "3.0", "4.0"]
            .iter()
            .map(|v| web(&repo, v, 1, &[&repo.signer]))
            .collect();
        repo.publish(&batch, 1).unwrap();
        let more: Vec<PathBuf> = ["5.0", "6.0"]
            .iter()
            .map(|v| web(&repo, v, 1, &[&repo.signer]))
            .collect();
        repo.publish(&more, 2).unwrap();
        // Reading a shard checks the order; the manifests' digests aren't
        // in the order of the versions, so the list was really sorted.
        let entries = &repo.shard("web").keys["web"];
        assert_eq!(entries.len(), 6);
        let in_version_order: Vec<String> = entries
            .iter()
            .map(|e| e.identity().version.to_string())
            .collect();
        assert_ne!(
            in_version_order,
            ["1.0-1", "2.0-1", "3.0-1", "4.0-1", "5.0-1", "6.0-1"]
        );
        assert!(entries.is_sorted_by(|a, b| a.manifest < b.manifest));
    }

    /// A package this repository's CI `sigstore` job signed keylessly.
    const KEYLESS: &[u8] = include_bytes!("../../ordin-archive/tests/data/keyless.ordin");

    /// The identity that signed [`KEYLESS`], and its issuer.
    fn keyless_pin() -> Pin {
        Pin {
            identity: "https://github.com/yoxela/ordin/.github/workflows/ci.yml@refs/pull/45/merge"
                .to_owned(),
            issuer: "https://token.actions.githubusercontent.com".to_owned(),
        }
    }

    #[test]
    fn a_keyless_package_is_published_with_its_bundle() {
        let repo = Repo::new();
        repo.set(
            &grants(vec![namespace("ci", &["*"], &[], &[keyless_pin()])]),
            1,
        )
        .unwrap();
        let keyless = repo.add("keyless.ordin", KEYLESS);
        let published = repo.publish(std::slice::from_ref(&keyless), 2).unwrap();
        let name = published.packages[0].identity.name.clone();
        let entry = &repo.shard(&name).keys[&name][0];
        assert_eq!(entry.keyless.len(), 1);
        assert_eq!(
            entry.keyless[0].issuer,
            "https://token.actions.githubusercontent.com"
        );
        assert_eq!(
            Digest::blake3(&repo.object(&entry.keyless[0].digest)),
            entry.keyless[0].digest
        );
    }

    #[test]
    fn directories_and_repeated_content_are_published_once() {
        let repo = Repo::new();
        let big = noise(9, 4000);
        let mut files = vec![file("/a", &big), file("/b", &big), file("/c", b"small")];
        files.insert(
            0,
            (
                Entry {
                    path: "/d".parse().unwrap(),
                    kind: Kind::Dir(ordin_tree::Dir {
                        mode: Mode::new(0o755).unwrap(),
                        owner: Account::root(),
                        group: Account::root(),
                        xattrs: Xattrs::new(),
                    }),
                },
                Vec::new(),
            ),
        );
        let bytes = package("dup", "1", files, "", &[&repo.signer]);
        let dup = repo.add("dup.ordin", &bytes);
        let published = repo.publish(&[dup], 1).unwrap();
        let mut reader = ordin_archive::Reader::open(Cursor::new(bytes)).unwrap();
        let index = reader.chunk_index().unwrap();
        // The large file's chunks once, and the small file whole.
        let expected = index
            .chunks_of(
                &file_digests(big.as_slice()).unwrap().content,
                big.len() as u64,
            )
            .unwrap()
            .len()
            + 1;
        assert_eq!(published.chunks.written, expected);
    }

    #[test]
    fn the_longest_atom_a_manifest_allows_is_a_key() {
        let repo = Repo::new();
        // A path of 4,096 bytes: components of at most 255.
        let path: String = (0..16).map(|_| format!("/{}", "a".repeat(255))).collect();
        let long = format!("file:{path}");
        assert_eq!(long.len(), ordin_repo::index::MAX_KEY);
        let bytes = package(
            "long",
            "1",
            vec![file("/x", b"x")],
            &format!(r#""provides":["{long}"],"#),
            &[&repo.signer],
        );
        let file = repo.add("long.ordin", &bytes);
        repo.publish(std::slice::from_ref(&file), 1).unwrap();
        assert_eq!(repo.shard(&long).keys[&long].len(), 1);
    }

    #[test]
    fn one_signer_must_be_granted_every_name_a_package_is_listed_under() {
        let repo = Repo::new();
        let (alice, bob) = (
            SecretKey::generate().unwrap(),
            SecretKey::generate().unwrap(),
        );
        let (a, b) = (alice.public_key(), bob.public_key());
        let bytes = package(
            "web",
            "1.0",
            vec![file("/web", b"web")],
            r#""provides":["cap:http = 1.1","file:/usr/bin/web","so:libweb.so.1"],"#,
            &[&alice, &bob],
        );
        let web = repo.add("web.ordin", &bytes);
        // Between them they are granted every name, but neither alone is.
        repo.set(
            &grants(vec![
                namespace("alice", &["cap:*", "so:*", "web"], &[a], &[]),
                namespace("bob", &["file:*"], &[b], &[]),
            ]),
            1,
        )
        .unwrap();
        let before = repo.files();
        let e = repo.publish(std::slice::from_ref(&web), 2).unwrap_err();
        let mut why = [
            (a, format!("key {a} isn't granted \"file:/usr/bin/web\"")),
            (b, format!("key {b} isn't granted \"cap:http\"")),
        ];
        why.sort();
        assert_eq!(
            e.to_string(),
            format!(
                "{}: none of its signers is granted every name it is listed under: {}; {}",
                web.display(),
                why[0].1,
                why[1].1
            )
        );
        assert!(matches!(e, Error::Refused { .. }));
        assert_eq!(repo.files(), before, "a refused publish writes nothing");
        // One signer granted everything through two namespaces is enough.
        repo.set(
            &grants(vec![
                namespace("http", &["cap:http", "web"], &[a], &[]),
                namespace("lib", &["file:/usr/bin/*", "so:lib*"], &[a], &[]),
                namespace("bob", &["file:*"], &[b], &[]),
            ]),
            3,
        )
        .unwrap();
        let published = repo.publish(std::slice::from_ref(&web), 4).unwrap();
        assert!(published.packages[0].added);
        // A key no namespace lists is granted nothing.
        let carol = SecretKey::generate().unwrap();
        let lib = repo.add(
            "lib.ordin",
            &package("lib", "1", vec![file("/lib", b"lib")], "", &[&carol]),
        );
        assert_eq!(
            repo.publish(std::slice::from_ref(&lib), 5)
                .unwrap_err()
                .to_string(),
            format!(
                "{}: none of its signers is granted every name it is listed under: key {} isn't granted \"lib\"",
                lib.display(),
                carol.public_key()
            )
        );
    }

    /// Adds the package `name`, signed by `key`, that supplements
    /// `supplements` (expressions in JSON, joined by commas).
    fn supplementer(repo: &Repo, name: &str, supplements: &str, key: &SecretKey) -> PathBuf {
        let extra = format!(r#""supplements":[{supplements}],"#);
        let files = vec![file(&format!("/{name}"), name.as_bytes())];
        repo.add(
            &format!("{name}.ordin"),
            &package(name, "1", files, &extra, &[key]),
        )
    }

    #[test]
    fn a_package_supplements_only_what_its_signer_may_publish() {
        let repo = Repo::new();
        let acme = SecretKey::generate().unwrap();
        repo.set(
            &grants(vec![
                namespace("all", &["*"], &[repo.signer.public_key()], &[]),
                namespace("acme", &["acme-*"], &[acme.public_key()], &[]),
            ]),
            1,
        )
        .unwrap();
        let before = repo.files();
        // Not beside what its signer may not publish, nor with nothing
        // installed.
        for (name, supplements, key) in [
            ("acme-agent", r#""openssh-server""#, "openssh-server"),
            ("acme-always", r#""not acme-x""#, ALWAYS),
        ] {
            let file = supplementer(&repo, name, supplements, &acme);
            assert_eq!(
                repo.publish(std::slice::from_ref(&file), 2)
                    .unwrap_err()
                    .to_string(),
                format!(
                    "{}: none of its signers is granted every name it is listed under: key {} isn't granted {key:?}",
                    file.display(),
                    acme.public_key()
                )
            );
        }
        assert_eq!(repo.files(), before);
        // Beside its own, and anything for a signer granted everything.
        let own = supplementer(&repo, "acme-lang", r#""acme-agent""#, &acme);
        let lang = supplementer(
            &repo,
            "lang",
            r#""nginx and cap:locale-fr","not apache""#,
            &repo.signer,
        );
        repo.publish(&[own, lang], 3).unwrap();
        let listed = |key: &str| -> Vec<String> {
            let shard = repo.shard(key);
            let names = |map: &BTreeMap<String, Vec<ordin_repo::index::Entry>>| -> String {
                map.get(key)
                    .into_iter()
                    .flatten()
                    .map(|e| e.identity().name.clone())
                    .collect::<Vec<_>>()
                    .join(" ")
            };
            vec![names(&shard.keys), names(&shard.supplements)]
        };
        assert_eq!(listed("acme-lang"), ["acme-lang", ""]);
        assert_eq!(listed("acme-agent"), ["", "acme-lang"]);
        assert_eq!(listed("lang"), ["lang", ""]);
        for key in ["nginx", "cap:locale-fr", ALWAYS] {
            assert_eq!(listed(key), ["", "lang"], "{key}");
        }
        assert_eq!(listed("apache"), ["", ""]);
    }

    #[test]
    fn a_package_already_in_the_snapshot_isnt_checked_again() {
        let repo = Repo::new();
        let one = web(&repo, "1.0", 1, &[&repo.signer]);
        repo.publish(std::slice::from_ref(&one), 1).unwrap();
        repo.set(
            &grants(vec![namespace(
                "other",
                &["other"],
                &[repo.signer.public_key()],
                &[],
            )]),
            2,
        )
        .unwrap();
        let again = repo.publish(std::slice::from_ref(&one), 3).unwrap();
        assert!(!again.packages[0].added);
        assert_eq!(again.total, 1);
        let two = web(&repo, "2.0", 1, &[&repo.signer]);
        let e = repo.publish(&[one, two.clone()], 4).unwrap_err();
        assert_eq!(
            e.to_string(),
            format!(
                "{}: none of its signers is granted every name it is listed under: key {} isn't granted \"cap:http\"",
                two.display(),
                repo.signer.public_key()
            )
        );
    }

    #[test]
    fn a_keyless_signer_is_its_pinned_identity_verified() {
        let mut repo = Repo::new();
        let keyless = repo.add("keyless.ordin", KEYLESS);
        let pin = keyless_pin();
        let refusal = |e: Error| {
            let prefix = format!(
                "{}: none of its signers is granted every name it is listed under: ",
                keyless.display()
            );
            let text = e.to_string();
            assert!(text.starts_with(&prefix), "{text}");
            text[prefix.len()..].to_owned()
        };
        // Not pinned: never verified, and granted nothing.
        let e = repo.publish(std::slice::from_ref(&keyless), 1).unwrap_err();
        assert_eq!(
            refusal(e),
            format!("{} from {} isn't in the grants", pin.identity, pin.issuer)
        );
        // Pinned, but not granted its name.
        repo.set(
            &grants(vec![namespace(
                "ci",
                &["web"],
                &[],
                std::slice::from_ref(&pin),
            )]),
            2,
        )
        .unwrap();
        let e = repo.publish(std::slice::from_ref(&keyless), 3).unwrap_err();
        let why = refusal(e);
        assert!(
            why.starts_with(&format!(
                "{} from {} isn't granted \"",
                pin.identity, pin.issuer
            )),
            "{why}"
        );
        // Pinned and granted, against a trusted root its bundle doesn't
        // verify against.
        repo.set(
            &grants(vec![namespace(
                "ci",
                &["*"],
                &[],
                std::slice::from_ref(&pin),
            )]),
            4,
        )
        .unwrap();
        repo.sigstore = TrustedRoot::from_json(
            sigstore_verify::trust_root::SIGSTORE_STAGING_TRUSTED_ROOT.as_bytes(),
        )
        .unwrap();
        let before = repo.files();
        let e = repo.publish(std::slice::from_ref(&keyless), 5).unwrap_err();
        let why = refusal(e);
        assert!(
            why.starts_with(&format!(
                "{} from {}: its bundle doesn't verify: ",
                pin.identity, pin.issuer
            )),
            "{why}"
        );
        assert_eq!(repo.files(), before);
        repo.sigstore = TrustedRoot::public_good().unwrap();
        repo.publish(std::slice::from_ref(&keyless), 6).unwrap();
    }

    #[test]
    fn grants_change_with_the_targets_key_and_leave_the_snapshot() {
        let repo = Repo::new();
        let before = repo.current();
        let next = grants(vec![namespace(
            "web",
            &["cap:*", "web"],
            &[repo.signer.public_key()],
            &[],
        )]);
        let set = repo.set(&next, 1).unwrap();
        assert_eq!(set.previous, before.grants);
        assert_eq!(set.grants, GrantsTarget::of(&next.to_bytes()));
        assert_eq!(set.versions, [2, 2, 2, 2]);
        let after = repo.current();
        assert_eq!(after.targets_version, 2);
        assert_eq!(after.versions, [2, 2, 2]);
        assert_eq!(after.grants, set.grants);
        assert_eq!(Grants::from_bytes(&after.grants_bytes).unwrap(), next);
        assert_eq!((after.index, after.bytes), (before.index, before.bytes));
        // The same grants again renew `targets`; their file is already
        // there. A version an interrupted change left is skipped.
        fs::write(repo.path.join("metadata/3.targets.json"), b"").unwrap();
        let again = repo.set(&next, 2).unwrap();
        assert_eq!(again.previous, again.grants);
        assert_eq!(again.versions, [4, 3, 3, 3]);
        assert_eq!(repo.current().targets_version, 4);
        // A publish now goes by the new grants.
        let one = web(&repo, "1.0", 1, &[&repo.signer]);
        repo.publish(&[one], 3).unwrap();
        let lib = repo.add(
            "lib.ordin",
            &package("lib", "1", vec![file("/lib", b"lib")], "", &[&repo.signer]),
        );
        assert!(matches!(
            repo.publish(&[lib], 4).unwrap_err(),
            Error::Refused { .. }
        ));
    }

    #[test]
    fn grants_change_only_with_the_repositorys_keys_and_never_overwrite() {
        let repo = Repo::new();
        let before = repo.current();
        let next = grants(vec![namespace(
            "none",
            &["x"],
            &[repo.signer.public_key()],
            &[],
        )]);
        let mut keys = repo.grant_keys();
        keys.targets = vec![repo.keys.index.clone()];
        let mut out = LocalDir::open(&repo.path).unwrap();
        let e = set_grants(&mut out, &next, &keys, repo.at(1), &Lifetimes::default()).unwrap_err();
        assert_eq!(
            e.to_string(),
            "the targets key given isn't one the repository trusts for targets"
        );
        drop(out);
        assert_eq!(repo.current().grants, before.grants);
        // A file under the grants file's name that isn't it.
        let target = GrantsTarget::of(&next.to_bytes());
        let path = RepoPath::snapshot(&target.file_name()).unwrap();
        fs::write(repo.path.join(path.to_string()), b"{}").unwrap();
        let e = repo.set(&next, 2).unwrap_err();
        assert!(matches!(e, Error::Corrupt { .. }), "{e}");
        assert_eq!(
            e.to_string(),
            format!("{path}: isn't the file its name says; it is never overwritten")
        );
        assert_eq!(fs::read(repo.path.join(path.to_string())).unwrap(), b"{}");
    }

    /// Collects `repo`'s garbage at `now`. A dry run opens it without
    /// sweeping temporary files, as `ordin repo gc --dry-run` does.
    fn gc(
        repo: &Repo,
        retention: &Retention,
        now: Timestamp,
        dry_run: bool,
    ) -> Result<Collected, Error> {
        let mut out = if dry_run {
            LocalDir::inspect(&repo.path)
        } else {
            LocalDir::open(&repo.path)
        }
        .unwrap();
        collect(&mut out, retention, now, dry_run)
    }

    /// Every index file in `repo`, by its snapshot: its path, and what it
    /// holds.
    fn indexes(repo: &Repo) -> BTreeMap<String, (String, IndexFile)> {
        repo.files()
            .into_iter()
            .filter(|(p, _)| p.starts_with("snapshots/") && p.ends_with(".index.json"))
            .map(|(p, b)| {
                let index = IndexFile::from_bytes(&b).unwrap();
                (index.snapshot.clone(), (p, index))
            })
            .collect()
    }

    /// The paths of the shards of the snapshots `names`.
    fn shard_paths(
        indexes: &BTreeMap<String, (String, IndexFile)>,
        names: &[&String],
    ) -> BTreeSet<String> {
        names
            .iter()
            .flat_map(|n| indexes[*n].1.shards.iter())
            .map(|s| RepoPath::object(&s.digest).to_string())
            .collect()
    }

    /// `seconds` after the time the snapshot `name` was published.
    fn after(name: &str, seconds: i64) -> Timestamp {
        snapshot_time(name)
            .unwrap()
            .checked_add(SignedDuration::from_secs(seconds))
            .unwrap()
    }

    /// A repository of four snapshots: the first, empty, and one published
    /// on each of days 1, 50 and 100. Between them they hold a package
    /// signed with a key, one with a sigstore bundle, and two versions of
    /// one with a license text and the same files, so the same tree and
    /// chunk index.
    fn aged() -> (Repo, [String; 4]) {
        let repo = Repo::new();
        repo.set(
            &grants(vec![namespace(
                "all",
                &["*"],
                &[repo.signer.public_key()],
                &[keyless_pin()],
            )]),
            1,
        )
        .unwrap();
        let first = repo.index().snapshot;
        let one = web(&repo, "1.0", 1, &[&repo.signer]);
        let second = repo.publish(&[one], DAY).unwrap().snapshot;
        let keyless = repo.add("keyless.ordin", KEYLESS);
        let third = repo.publish(&[keyless], 50 * DAY).unwrap().snapshot;
        let libs: Vec<PathBuf> = ["1", "2"]
            .into_iter()
            .map(|version| {
                let lib = licensed(
                    "lib",
                    version,
                    vec![file("/lib", &noise(3, 1200))],
                    "",
                    &BTreeMap::from([("MIT".to_owned(), b"MIT License\n".to_vec())]),
                    &[&repo.signer],
                );
                repo.add(&format!("lib-{version}.ordin"), &lib)
            })
            .collect();
        let fourth = repo.publish(&libs, 100 * DAY).unwrap().snapshot;
        (repo, [first, second, third, fourth])
    }

    #[test]
    fn gc_keeps_the_window_and_removes_the_snapshots_before_it() {
        let (repo, [s0, s1, s2, s3]) = aged();
        let indexes = indexes(&repo);
        let before = repo.files();
        let window = Retention::days(30, 7);
        // s2 stopped being current when s3 was published, and is kept for
        // 30 days from then, to the second.
        let last = after(&s3, 30 * DAY);
        let later = gc(&repo, &window, after(&s3, 30 * DAY + 1), true).unwrap();
        assert_eq!(later.kept, std::slice::from_ref(&s3));
        assert_eq!(later.removed, [s0.clone(), s1.clone(), s2.clone()]);
        let dry = gc(&repo, &window, last, true).unwrap();
        assert_eq!(repo.files(), before);
        assert_eq!(dry.current, s3);
        assert_eq!(dry.kept, [s3.clone(), s2.clone()]);
        assert_eq!(dry.removed, [s0.clone(), s1.clone()]);
        assert!(dry.waiting.is_empty());
        // Every package is in every later snapshot, so only the index
        // files go, with the shards no kept snapshot shares.
        let gone_shards: BTreeSet<String> = shard_paths(&indexes, &[&s0, &s1])
            .difference(&shard_paths(&indexes, &[&s2, &s3]))
            .cloned()
            .collect();
        assert!(!gone_shards.is_empty());
        let gone: BTreeSet<String> = gone_shards
            .iter()
            .cloned()
            .chain([indexes[&s0].0.clone(), indexes[&s1].0.clone()])
            .collect();
        let bytes = |prefix: &str| -> u64 {
            gone.iter()
                .filter(|p| p.starts_with(prefix))
                .map(|p| before[p].len() as u64)
                .sum()
        };
        assert_eq!(
            dry.snapshots,
            Swept {
                removed: 2,
                removed_bytes: bytes("snapshots/"),
                ..Swept::default()
            }
        );
        assert_eq!(
            dry.objects,
            Swept {
                removed: gone_shards.len() as u64,
                removed_bytes: bytes("objects/"),
                ..Swept::default()
            }
        );
        assert_eq!(dry.chunks, Swept::default());

        // The real run removes exactly that.
        let done = gc(&repo, &window, last, false).unwrap();
        assert_eq!(done, dry);
        let mut expected = before.clone();
        expected.retain(|p, _| !gone.contains(p));
        assert_eq!(repo.files(), expected);
        // Nothing is left to remove, and publishing goes on.
        let again = gc(&repo, &window, last, false).unwrap();
        assert_eq!(again.kept, dry.kept);
        assert!(again.removed.is_empty());
        assert_eq!(again.objects, Swept::default());
        assert_eq!(repo.files(), expected);
        let next = web(&repo, "2.0", 2, &[&repo.signer]);
        let published = repo.publish(&[next], 131 * DAY).unwrap();
        assert_eq!(published.previous, s3);
        assert_eq!(published.total, 5);
    }

    #[test]
    fn what_an_interrupted_publish_left_waits_out_the_grace() {
        let repo = Repo::new();
        repo.publish(&[web(&repo, "1.0", 1, &[&repo.signer])], 1)
            .unwrap();
        let before = repo.files();
        // 2.0 shares its large file with 1.0. The publish stops before its
        // metadata, after its index file.
        let next = [web(&repo, "2.0", 1, &[&repo.signer])];
        let mut out = Watched::new(&repo.path, |p, _| {
            if p.dir() == "metadata" {
                Action::Fail
            } else {
                Action::Write
            }
        });
        let e = repo.publish_to(&mut out, &next, 2).unwrap_err();
        assert_eq!(e.to_string(), "interrupted");
        drop(out);
        let interrupted = repo.files();
        let left: BTreeMap<&String, &Vec<u8>> = interrupted
            .iter()
            .filter(|(p, _)| !before.contains_key(*p))
            .collect();
        let of = |prefix: &str| -> (u64, u64) {
            let files: Vec<&Vec<u8>> = left
                .iter()
                .filter(|(p, _)| p.starts_with(prefix))
                .map(|(_, b)| *b)
                .collect();
            (
                files.len() as u64,
                files.iter().map(|b| b.len() as u64).sum(),
            )
        };
        // Its index file; its tree, signature, manifest and shards; and
        // the chunk of its small file.
        assert_eq!(of("snapshots/").0, 1);
        assert!(of("objects/").0 >= 4, "{left:?}");
        assert!(of("chunks/").0 >= 1, "{left:?}");
        let orphan = snapshot_name(repo.at(2));
        let waiting = |(n, b): (u64, u64)| Swept {
            waiting: n,
            waiting_bytes: b,
            ..Swept::default()
        };
        let removed = |(n, b): (u64, u64)| Swept {
            removed: n,
            removed_bytes: b,
            ..Swept::default()
        };

        // Within the grace, nothing is removed.
        let retention = Retention::default();
        let c = gc(&repo, &retention, repo.at(7 * DAY - 3600), false).unwrap();
        assert_eq!(repo.files(), interrupted);
        assert!(c.removed.is_empty());
        assert_eq!(c.waiting, std::slice::from_ref(&orphan));
        assert_eq!(c.snapshots, waiting(of("snapshots/")));
        assert_eq!(c.objects, waiting(of("objects/")));
        assert_eq!(c.chunks, waiting(of("chunks/")));
        // After it, all of it goes, and only it: the chunks 2.0 shares with
        // 1.0 stay.
        let c = gc(&repo, &retention, repo.at(7 * DAY + 3600), false).unwrap();
        assert_eq!(repo.files(), before);
        assert_eq!(c.removed, [orphan]);
        assert!(c.waiting.is_empty());
        assert_eq!(c.snapshots, removed(of("snapshots/")));
        assert_eq!(c.objects, removed(of("objects/")));
        assert_eq!(c.chunks, removed(of("chunks/")));
        // A retry writes it all again.
        let published = repo.publish(&next, 8 * DAY).unwrap();
        assert_eq!(published.total, 2);
        assert_eq!(published.chunks.written as u64, of("chunks/").0);
    }

    #[test]
    fn the_grace_counts_from_when_a_file_was_written_and_strange_names_stay() {
        let repo = Repo::new();
        let written = Timestamp::from_second(repo.start.as_second() - 30 * DAY).unwrap();
        let put = |path: &str, bytes: &[u8]| {
            let full = repo.path.join(path);
            fs::create_dir_all(full.parent().unwrap()).unwrap();
            fs::write(&full, bytes).unwrap();
            fs::File::options()
                .write(true)
                .open(&full)
                .unwrap()
                .set_modified(SystemTime::from(written))
                .unwrap();
        };
        let object = RepoPath::object(&Digest::blake3(b"stray object")).to_string();
        let chunk = RepoPath::chunk(&Digest::blake3(b"stray chunk")).to_string();
        let index = format!(
            "snapshots/{}.{}.index.json",
            "0".repeat(64),
            snapshot_name(written)
        );
        put(&object, b"stray object");
        put(&chunk, b"stray chunk");
        put(&index, b"{}");
        // Names the repository doesn't write there, all as old: never
        // removed, and not counted.
        let hex = "ab".repeat(32);
        let strange = [
            "snapshots/README".to_owned(),
            format!("snapshots/{}.grants.json", "1".repeat(64)),
            "objects/blake3/ab/not-a-digest".to_owned(),
            format!("objects/blake3/zz/{hex}"),
            format!("objects/blake3/cd/{hex}"),
            format!("objects/blake3/{hex}"),
            format!("chunks/blake3/ab/{hex}"),
            format!("chunks/blake3/ab/cd/{hex}"),
            format!("chunks/blake3/{hex}"),
            // Files where a directory of two digits would be. Below
            // `objects/` the empty first snapshot's shards fill most of
            // those directories already.
            "chunks/blake3/ef".to_owned(),
            "chunks/blake3/ab/ef".to_owned(),
        ];
        for path in &strange {
            put(path, b"x");
        }
        // A directory and a symbolic link with a removable name.
        let index_dir = format!(
            "snapshots/{}.{}.index.json",
            "2".repeat(64),
            snapshot_name(written)
        );
        fs::create_dir(repo.path.join(&index_dir)).unwrap();
        fs::create_dir_all(repo.path.join(format!("objects/blake3/ab/{hex}"))).unwrap();
        fs::create_dir_all(repo.path.join("chunks/blake3/ab/ab")).unwrap();
        symlink(
            "../../../../snapshots/README",
            repo.path
                .join(format!("chunks/blake3/ab/ab/{}", "abab".repeat(16))),
        )
        .unwrap();
        let before = repo.files();

        let retention = Retention::days(90, 7);
        let grace_ends = written.checked_add(retention.grace).unwrap();
        let just_before = grace_ends
            .checked_sub(SignedDuration::from_secs(1))
            .unwrap();
        let c = gc(&repo, &retention, just_before, false).unwrap();
        assert_eq!(repo.files(), before);
        let one = |len: usize| Swept {
            waiting: 1,
            waiting_bytes: len as u64,
            ..Swept::default()
        };
        assert_eq!(
            (c.snapshots, c.objects, c.chunks),
            (one(2), one(12), one(11))
        );
        // At the end of the grace, to the second, they go.
        let c = gc(&repo, &retention, grace_ends, false).unwrap();
        let gone = |len: usize| Swept {
            removed: 1,
            removed_bytes: len as u64,
            ..Swept::default()
        };
        assert_eq!(
            (c.snapshots, c.objects, c.chunks),
            (gone(2), gone(12), gone(11))
        );
        assert_eq!(c.removed, [snapshot_name(written)]);
        let mut expected = before;
        for path in [&object, &chunk, &index] {
            expected.remove(path).unwrap();
        }
        assert_eq!(repo.files(), expected);
        for path in strange.iter().chain([&index_dir]) {
            assert!(repo.path.join(path).exists(), "{path}");
        }
    }

    #[test]
    fn a_snapshot_named_is_kept_whatever_its_age() {
        let (repo, [s0, s1, s2, s3]) = aged();
        let far = after(&s3, 200 * DAY);
        let mut retention = Retention::days(0, 0);
        retention.keep = BTreeSet::from([s1.clone(), s3.clone()]);
        let c = gc(&repo, &retention, far, true).unwrap();
        assert_eq!(c.kept, [s3.clone(), s1.clone()]);
        assert_eq!(c.removed, [s0, s2]);
        // A name with no index file, or that isn't a snapshot's, stops it
        // before anything is removed.
        let before = repo.files();
        let missing = snapshot_name(far);
        retention.keep = BTreeSet::from([missing.clone()]);
        assert_eq!(
            gc(&repo, &retention, far, false).unwrap_err().to_string(),
            format!(
                "snapshot {missing} is kept, but snapshots/ holds 0 index files for it, not one; nothing was removed"
            )
        );
        retention.keep = BTreeSet::from(["yesterday".to_owned()]);
        let e = gc(&repo, &retention, far, false).unwrap_err().to_string();
        assert!(
            e.starts_with("\"yesterday\" can't name a snapshot: "),
            "{e}"
        );
        assert_eq!(repo.files(), before);
    }

    #[test]
    fn nothing_is_removed_unless_every_kept_file_is_there_and_right() {
        let (repo, [_, s1, s2, s3]) = aged();
        let indexes = indexes(&repo);
        let window = Retention::days(30, 0);
        // Keeps s3 and s2; the two before would go.
        let now = after(&s3, 30 * DAY);
        let good = repo.packages.with_file_name("good");
        copy_dir(&repo.path, &good);
        let lib = repo.shard("lib").keys["lib"][0].clone();
        let manifest = Manifest::from_signed_bytes(&repo.object(&lib.manifest))
            .unwrap()
            .0;
        let tree = manifest.facets.values().next().unwrap().tree;
        let s2_file = indexes[&s2].0.clone();
        let s1_bytes = fs::read(repo.path.join(&indexes[&s1].0)).unwrap();
        let shard = indexes[&s3].1.shards[0];
        let object = |d: &Digest| RepoPath::object(d).to_string();
        let at = |p: &str| repo.path.join(p);

        type Damage<'a> = Box<dyn Fn() + 'a>;
        let cases: Vec<(&str, Damage<'_>, String)> = vec![
            (
                "no index file",
                Box::new(|| fs::remove_file(at(&s2_file)).unwrap()),
                format!(
                    "snapshot {s2} is kept, but snapshots/ holds 0 index files for it, not one; nothing was removed"
                ),
            ),
            (
                "two index files",
                Box::new(|| {
                    let other = format!("snapshots/{}.{s2}.index.json", "0".repeat(64));
                    fs::copy(at(&s2_file), at(&other)).unwrap();
                }),
                format!(
                    "snapshot {s2} is kept, but snapshots/ holds 2 index files for it, not one; nothing was removed"
                ),
            ),
            (
                "an altered index file",
                Box::new(|| fs::write(at(&s2_file), &s1_bytes).unwrap()),
                format!("{s2_file}: isn't the file its name says"),
            ),
            (
                "another snapshot's index file",
                Box::new(|| {
                    fs::remove_file(at(&s2_file)).unwrap();
                    let name = IndexTarget::of(&s2, &s1_bytes).file_name();
                    fs::write(at(&format!("snapshots/{name}")), &s1_bytes).unwrap();
                }),
                format!(
                    "snapshots/{}: is snapshot {s1}'s index file",
                    IndexTarget::of(&s2, &s1_bytes).file_name()
                ),
            ),
            (
                "a missing shard",
                Box::new(|| fs::remove_file(at(&object(&shard.digest))).unwrap()),
                format!("{}: is missing", object(&shard.digest)),
            ),
            (
                "an altered shard",
                Box::new(|| {
                    let len = usize::try_from(shard.length).unwrap();
                    fs::write(at(&object(&shard.digest)), vec![b'x'; len]).unwrap();
                }),
                format!(
                    "{}: shard 00 is {} bytes with digest {}, not the {} bytes with digest {} the index file records",
                    object(&shard.digest),
                    shard.length,
                    Digest::blake3(&vec![b'x'; usize::try_from(shard.length).unwrap()]),
                    shard.length,
                    shard.digest
                ),
            ),
            (
                "an altered manifest",
                Box::new(|| fs::write(at(&object(&lib.manifest)), b"{}").unwrap()),
                format!("{}: isn't the object its name says", object(&lib.manifest)),
            ),
            (
                "a missing chunk index",
                Box::new(|| fs::remove_file(at(&object(&lib.chunk_index))).unwrap()),
                format!("{}: is missing", object(&lib.chunk_index)),
            ),
            (
                "a missing tree",
                Box::new(|| fs::remove_file(at(&object(&tree))).unwrap()),
                format!("{}: is missing", object(&tree)),
            ),
        ];
        for (what, damage, expected) in cases {
            fs::remove_dir_all(&repo.path).unwrap();
            copy_dir(&good, &repo.path);
            damage();
            let before = repo.files();
            let e = gc(&repo, &window, now, false).unwrap_err();
            assert_eq!(e.to_string(), expected, "{what}");
            assert_eq!(repo.files(), before, "{what}");
        }
        // A directory with an index file's name isn't one.
        fs::remove_dir_all(&repo.path).unwrap();
        copy_dir(&good, &repo.path);
        fs::create_dir(at(&format!("snapshots/{}.{s2}.index.json", "0".repeat(64)))).unwrap();
        let c = gc(&repo, &window, now, false).unwrap();
        assert_eq!(c.kept, [s3, s2]);
    }

    /// Checking a repository as a host would (ORD-310).
    mod verify {
        use super::*;
        use ordin_repo::index::{Entry as IndexEntry, KeylessRef, SignatureRef};
        use ordin_repo::{Checked, Freshness, RootPin};

        /// The repository's pin: its first root.
        fn pin(repo: &Repo) -> RootPin {
            RootPin::of(&fs::read(repo.path.join("metadata/1.root.json")).unwrap())
        }

        /// Checks `repo` from a new trusted state.
        fn check(repo: &Repo) -> Result<Checked, Error> {
            let state = tempfile::tempdir().unwrap();
            ordin_repo::verify(
                &repo.path,
                &state.path().join("state"),
                &pin(repo),
                Freshness::Enforce,
                &repo.sigstore,
                Depth::Packages,
            )
        }

        /// The entry of the package `name` in the current snapshot.
        fn entry(repo: &Repo, name: &str) -> IndexEntry {
            repo.shard(name).keys[name][0].clone()
        }

        /// Writes `bytes` as an object.
        fn put(repo: &Repo, bytes: &[u8]) -> Digest {
            let mut out = LocalDir::open(&repo.path).unwrap();
            let digest = Digest::blake3(bytes);
            out.create(&RepoPath::object(&digest), bytes).unwrap();
            digest
        }

        /// Publishes, with the online keys alone, a snapshot whose shards
        /// list `listing` (`~` before a key for the `supplements` map) and
        /// whose index file says it holds `packages`: what a thief of the
        /// online keys could publish.
        fn recraft(repo: &Repo, listing: &[(&str, &IndexEntry)], packages: u64) {
            // Later than each snapshot before, and not in the future: a
            // host refuses a snapshot named later than its clock.
            let seconds = i64::try_from(repo.current().versions[0]).unwrap() + 10;
            recraft_as(repo, listing, packages, &snapshot_name(repo.at(seconds)));
        }

        /// As [`recraft`], naming the snapshot `snapshot`.
        fn recraft_as(repo: &Repo, listing: &[(&str, &IndexEntry)], packages: u64, snapshot: &str) {
            let mut out = LocalDir::open(&repo.path).unwrap();
            let mut shards: BTreeMap<u8, Shard> =
                (0..=u8::MAX).map(|n| (n, Shard::new(n))).collect();
            for (key, entry) in listing {
                // `~` before a key lists the package as supplementing.
                let (key, supplementing) = match key.strip_prefix('~') {
                    Some(key) => (key, true),
                    None => (*key, false),
                };
                let shard = shards.get_mut(&shard_of(key)).unwrap();
                let map = if supplementing {
                    &mut shard.supplements
                } else {
                    &mut shard.keys
                };
                let list = map.entry(key.to_owned()).or_default();
                list.push((*entry).clone());
                list.sort_by_key(|a| a.manifest);
            }
            let records = shards
                .values()
                .map(|shard| {
                    let (bytes, record) = shard.compress().unwrap();
                    out.create(&RepoPath::object(&record.digest), &bytes)
                        .unwrap();
                    record
                })
                .collect();
            let bytes = IndexFile {
                snapshot: snapshot.to_owned(),
                previous: None,
                packages,
                shards: records,
            }
            .to_bytes();
            let target = IndexTarget::of(snapshot, &bytes);
            out.create(&RepoPath::snapshot(&target.file_name()).unwrap(), &bytes)
                .unwrap();
            drop(out);
            relist(repo, &target);
        }

        /// Signs, with the online keys alone, metadata of the next
        /// versions that lists the index file `target`: what a thief of
        /// the online keys could sign.
        fn relist(repo: &Repo, target: &IndexTarget) {
            let mut out = LocalDir::open(&repo.path).unwrap();
            let current = repo.current();
            let root = fs::read(repo.path.join("metadata/1.root.json")).unwrap();
            let (metadata, snapshots) = (repo.path.join("metadata"), repo.path.join("snapshots"));
            let work = tempfile::tempdir().unwrap();
            let signed = tokio::runtime::Builder::new_current_thread()
                .enable_time()
                .build()
                .unwrap()
                .block_on(ordin_tuf::publish(
                    work.path(),
                    &Location {
                        metadata: &metadata,
                        snapshots: &snapshots,
                        root: &root,
                    },
                    &repo.online(),
                    target,
                    [current.versions[0] + 1, current.versions[1] + 1],
                    Timestamp::now(),
                    &Lifetimes::default(),
                ))
                .unwrap();
            for (name, bytes) in &signed.files {
                let at = RepoPath::metadata(name).unwrap();
                if name == "timestamp.json" {
                    out.replace(&at, bytes).unwrap();
                } else {
                    out.create(&at, bytes).unwrap();
                }
            }
        }

        /// The refusal of the package of `entry`, without its prefix.
        fn refusal(e: Error, entry: &IndexEntry) -> String {
            let prefix = format!("package {} ({}): ", entry.manifest, entry.identity());
            assert!(matches!(e, Error::Refused { .. }), "{e}");
            let text = e.to_string();
            assert!(text.starts_with(&prefix), "{text}");
            text[prefix.len()..].to_owned()
        }

        #[test]
        fn a_host_checks_every_package_of_the_current_snapshot() {
            let repo = Repo::new();
            let empty = check(&repo).unwrap();
            assert_eq!(empty.packages, 0);
            assert_eq!(empty.namespaces, 1);
            repo.set(
                &grants(vec![
                    namespace("all", &["*"], &[repo.signer.public_key()], &[]),
                    namespace("ci", &["*"], &[], &[keyless_pin()]),
                ]),
                1,
            )
            .unwrap();
            let one = web(&repo, "1.0", 1, &[&repo.signer]);
            let keyless = repo.add("keyless.ordin", KEYLESS);
            repo.publish(&[one, keyless], 2).unwrap();
            let checked = check(&repo).unwrap();
            let current = repo.current();
            assert_eq!(checked.snapshot, current.index.snapshot);
            assert_eq!(checked.packages, 2);
            assert_eq!(checked.namespaces, 2);
            assert_eq!(checked.versions.timestamp, current.versions[2]);
            assert_eq!(checked.versions.targets, current.targets_version);
            assert_eq!(checked.versions.root, 1);
            assert!(checked.stale.is_empty());
            assert!(checked.timestamp_expires > Timestamp::now());
            // An empty path names no repository.
            let state = tempfile::tempdir().unwrap();
            let e = ordin_repo::verify(
                Path::new(""),
                &state.path().join("s"),
                &pin(&repo),
                Freshness::AllowStale,
                &repo.sigstore,
                Depth::Packages,
            )
            .unwrap_err();
            assert!(matches!(e, Error::Io { .. }), "{e}");
        }

        #[test]
        fn a_package_is_checked_against_the_grants_of_its_snapshot() {
            let repo = Repo::new();
            let one = web(&repo, "1.0", 1, &[&repo.signer]);
            repo.publish(&[one], 1).unwrap();
            check(&repo).unwrap();
            // The grants change, and the snapshot doesn't: a host refuses
            // what the grants no longer allow.
            repo.set(
                &grants(vec![namespace(
                    "web",
                    &["web"],
                    &[repo.signer.public_key()],
                    &[],
                )]),
                2,
            )
            .unwrap();
            let web = entry(&repo, "web");
            assert_eq!(
                refusal(check(&repo).unwrap_err(), &web),
                format!(
                    "none of its signers is granted every name it is listed under: key {} isn't granted \"cap:http\"",
                    repo.signer.public_key()
                )
            );
        }

        #[test]
        fn a_thief_of_the_online_keys_cant_list_a_package_as_supplementing_elsewhere() {
            let repo = Repo::new();
            let lang = supplementer(&repo, "lang", r#""nginx""#, &repo.signer);
            repo.publish(&[lang], 1).unwrap();
            let lang = entry(&repo, "lang");
            check(&repo).unwrap();
            for (listing, why) in [
                (
                    &[("lang", &lang), ("~nginx", &lang), ("~sshd", &lang)][..],
                    "it is listed as supplementing under {\"nginx\", \"sshd\"}, but its supplements reach {\"nginx\"}",
                ),
                (
                    &[("lang", &lang)],
                    "it is listed as supplementing under {}, but its supplements reach {\"nginx\"}",
                ),
                (
                    &[("~nginx", &lang)],
                    "it is listed under {}, but its name and provides are {\"lang\"}",
                ),
            ] {
                recraft(&repo, listing, 1);
                assert_eq!(refusal(check(&repo).unwrap_err(), &lang), why);
            }
            recraft(&repo, &[("lang", &lang), ("~nginx", &lang)], 1);
            check(&repo).unwrap();
        }

        /// The entry of `web` at `version` in the current snapshot.
        fn web_entry(repo: &Repo, version: &str) -> IndexEntry {
            repo.shard("web").keys["web"]
                .iter()
                .find(|e| e.identity().version.to_string() == version)
                .unwrap()
                .clone()
        }

        #[test]
        fn an_update_is_checked_against_its_base() {
            let repo = Repo::new();
            let base = web(&repo, "1.0", 1, &[&repo.signer]);
            let (one, two) = (web_update(&repo, "1.0", 1), web_update(&repo, "1.0", 2));
            repo.publish(&[base, one, two], 1).unwrap();
            let checked = check(&repo).unwrap();
            assert_eq!((checked.packages, checked.updates), (3, 2));
            let (update, other) = (web_entry(&repo, "1.0-1+u2"), web_entry(&repo, "1.0-1+u1"));
            // A thief of the online keys lists an update without its base.
            recraft(&repo, &[("web", &update)], 1);
            assert_eq!(
                refusal(check(&repo).unwrap_err(), &update),
                "it is an update on web 1.0-1 for x86_64, which the snapshot hasn't got"
            );
            // Or with another update of it, but not it.
            recraft(&repo, &[("web", &other), ("web", &update)], 2);
            let e = check(&repo).unwrap_err().to_string();
            assert!(
                e.ends_with(
                    "it is an update on web 1.0-1 for x86_64, which the snapshot hasn't got"
                ),
                "{e}"
            );
        }

        #[test]
        fn a_thief_of_the_online_keys_cant_list_a_package_outside_its_grants() {
            let repo = Repo::new();
            let one = web(&repo, "1.0", 1, &[&repo.signer]);
            repo.publish(&[one], 1).unwrap();
            let web = entry(&repo, "web");
            // Listed under a key it doesn't provide.
            recraft(
                &repo,
                &[("web", &web), ("cap:http", &web), ("sshd", &web)],
                1,
            );
            assert_eq!(
                refusal(check(&repo).unwrap_err(), &web),
                "it is listed under {\"cap:http\", \"sshd\", \"web\"}, but its name and provides are {\"cap:http\", \"web\"}"
            );
            // Not listed under one it provides.
            recraft(&repo, &[("web", &web)], 1);
            assert!(
                refusal(check(&repo).unwrap_err(), &web)
                    .starts_with("it is listed under {\"web\"}"),
            );
            // Its entry's fields aren't its manifest's.
            let mut fields = web.fields.clone();
            fields.insert(
                "summary".to_owned(),
                ordin_core::json::Value::Str("other".to_owned()),
            );
            let changed = IndexEntry::new(
                (web.manifest, web.manifest_size),
                fields,
                (web.chunk_index, web.chunk_index_size),
                web.signatures.clone(),
                web.keyless.clone(),
            );
            // `summary` isn't an entry field; `kind` is.
            assert!(changed.is_err());
            let mut fields = web.fields.clone();
            fields.insert(
                "conflicts".to_owned(),
                ordin_core::json::Value::Array(vec![ordin_core::json::Value::Str(
                    "sshd".to_owned(),
                )]),
            );
            let changed = IndexEntry::new(
                (web.manifest, web.manifest_size),
                fields,
                (web.chunk_index, web.chunk_index_size),
                web.signatures.clone(),
                web.keyless.clone(),
            )
            .unwrap();
            recraft(&repo, &[("web", &changed), ("cap:http", &changed)], 1);
            assert_eq!(
                refusal(check(&repo).unwrap_err(), &changed),
                "its manifest's fields aren't the ones its entry in the index gives"
            );
            // Its signatures taken away.
            let unsigned = IndexEntry::new(
                (web.manifest, web.manifest_size),
                web.fields.clone(),
                (web.chunk_index, web.chunk_index_size),
                Vec::new(),
                Vec::new(),
            )
            .unwrap();
            recraft(&repo, &[("web", &unsigned), ("cap:http", &unsigned)], 1);
            assert_eq!(
                refusal(check(&repo).unwrap_err(), &unsigned),
                "it isn't signed"
            );
            recraft(&repo, &[("web", &web), ("cap:http", &web)], 1);
            check(&repo).unwrap();
        }

        /// `web`'s entry with its signatures `signatures` and bundles
        /// `keyless`.
        fn signed_as(
            web: &IndexEntry,
            signatures: Vec<SignatureRef>,
            keyless: Vec<KeylessRef>,
        ) -> IndexEntry {
            IndexEntry::new(
                (web.manifest, web.manifest_size),
                web.fields.clone(),
                (web.chunk_index, web.chunk_index_size),
                signatures,
                keyless,
            )
            .unwrap()
        }

        #[test]
        fn every_signature_listed_must_be_one_for_the_package() {
            let repo = Repo::new();
            let other = SecretKey::generate().unwrap();
            let one = web(&repo, "1.0", 1, &[&repo.signer]);
            let two = web(&repo, "2.0", 2, &[&other]);
            let published = repo.publish(&[one], 1).unwrap();
            let web = entry(&repo, "web");
            assert_eq!(published.packages[0].package, web.manifest);
            // A signature by another key, listed as by the signer.
            let theirs = {
                let mut reader =
                    ordin_archive::Reader::open(fs::File::open(&two).unwrap()).unwrap();
                reader.verify().unwrap();
                reader.signatures()[0].to_bytes()
            };
            let digest = put(&repo, &theirs);
            let mut listed = web.signatures[0].clone();
            listed.digest = digest;
            listed.size = theirs.len() as u64;
            let forged = signed_as(&web, vec![listed.clone()], Vec::new());
            recraft(&repo, &[("web", &forged), ("cap:http", &forged)], 1);
            let why = refusal(check(&repo).unwrap_err(), &forged);
            assert!(
                why.starts_with(&format!(
                    "its signature listed as by {} is by {} for package ",
                    repo.signer.public_key(),
                    other.public_key()
                )),
                "{why}"
            );
            // The right key, for another package.
            let mine = repo
                .signer
                .sign(&Digest::blake3(b"another package"))
                .unwrap()
                .to_bytes();
            listed.digest = put(&repo, &mine);
            listed.size = mine.len() as u64;
            let forged = signed_as(&web, vec![listed.clone()], Vec::new());
            recraft(&repo, &[("web", &forged), ("cap:http", &forged)], 1);
            let why = refusal(check(&repo).unwrap_err(), &forged);
            assert!(
                why.ends_with(&format!(
                    "for package {}",
                    Digest::blake3(b"another package")
                )),
                "{why}"
            );
            // Not a signature at all.
            listed.digest = web.manifest;
            listed.size = web.manifest_size;
            let forged = signed_as(&web, vec![listed], Vec::new());
            recraft(&repo, &[("web", &forged), ("cap:http", &forged)], 1);
            let why = refusal(check(&repo).unwrap_err(), &forged);
            assert!(
                why.starts_with(&format!("its signature by {}: ", repo.signer.public_key())),
                "{why}"
            );
        }

        #[test]
        fn every_bundle_listed_must_be_the_identity_it_is_listed_as() {
            let repo = Repo::new();
            repo.set(
                &grants(vec![namespace("ci", &["*"], &[], &[keyless_pin()])]),
                1,
            )
            .unwrap();
            let keyless = repo.add("keyless.ordin", KEYLESS);
            let published = repo.publish(&[keyless], 2).unwrap();
            let name = published.packages[0].identity.name.clone();
            let good = entry(&repo, &name);
            let keys = good.keys();
            let listing = |e: &IndexEntry| -> Vec<(String, IndexEntry)> {
                keys.iter().map(|k| (k.clone(), e.clone())).collect()
            };
            let craft = |e: &IndexEntry| {
                let l = listing(e);
                let refs: Vec<(&str, &IndexEntry)> =
                    l.iter().map(|(k, e)| (k.as_str(), e)).collect();
                recraft(&repo, &refs, 1);
            };
            check(&repo).unwrap();
            // Listed under another identity.
            let mut listed = good.keyless[0].clone();
            listed.identity = "https://example.test/other".to_owned();
            let forged = signed_as(&good, Vec::new(), vec![listed.clone()]);
            craft(&forged);
            let why = refusal(check(&repo).unwrap_err(), &forged);
            assert!(
                why.starts_with("its bundle listed as https://example.test/other from "),
                "{why}"
            );
            // Not a bundle at all.
            listed = good.keyless[0].clone();
            listed.digest = good.manifest;
            listed.size = good.manifest_size;
            let forged = signed_as(&good, Vec::new(), vec![listed]);
            craft(&forged);
            let why = refusal(check(&repo).unwrap_err(), &forged);
            assert!(
                why.starts_with(&format!(
                    "its bundle from {} by {}: ",
                    good.keyless[0].issuer, good.keyless[0].identity
                )),
                "{why}"
            );
        }

        #[test]
        fn a_snapshot_must_be_whole_and_its_objects_what_they_say() {
            let repo = Repo::new();
            let one = web(&repo, "1.0", 1, &[&repo.signer]);
            repo.publish(&[one], 1).unwrap();
            let web = entry(&repo, "web");
            // The count is the packages its shards list.
            recraft(&repo, &[("web", &web), ("cap:http", &web)], 2);
            let e = check(&repo).unwrap_err();
            assert!(
                e.to_string()
                    .ends_with("says the snapshot holds 2 packages, but its shards list 1"),
                "{e}"
            );
            // One package, one entry.
            let other = signed_as(&web, Vec::new(), Vec::new());
            recraft(&repo, &[("web", &web), ("cap:http", &other)], 1);
            let e = check(&repo).unwrap_err();
            assert!(matches!(e, Error::Corrupt { .. }), "{e}");
            assert!(
                e.to_string().ends_with(&format!(
                    "lists package {} with an entry other than another shard's",
                    web.manifest
                )),
                "{e}"
            );
            recraft(&repo, &[("web", &web), ("cap:http", &web)], 1);
            check(&repo).unwrap();
            // A manifest that isn't JSON, under its own name.
            let text = put(&repo, b"[1]");
            let fake = IndexEntry::new(
                (text, 3),
                web.fields.clone(),
                (web.chunk_index, web.chunk_index_size),
                web.signatures.clone(),
                Vec::new(),
            )
            .unwrap();
            recraft(&repo, &[("web", &fake), ("cap:http", &fake)], 1);
            assert_eq!(
                refusal(check(&repo).unwrap_err(), &fake),
                "its manifest isn't a JSON object"
            );
            recraft(&repo, &[("web", &web), ("cap:http", &web)], 1);
            // A manifest changed, missing, or not a file.
            let at = repo.path.join(RepoPath::object(&web.manifest).to_string());
            let good = fs::read(&at).unwrap();
            let mut bad = good.clone();
            bad[0] ^= 1;
            fs::write(&at, &bad).unwrap();
            assert_eq!(
                check(&repo).unwrap_err().to_string(),
                format!(
                    "{}: isn't the {} bytes its name and the index give",
                    RepoPath::object(&web.manifest),
                    web.manifest_size
                )
            );
            fs::write(&at, [good.as_slice(), b" "].concat()).unwrap();
            assert!(check(&repo).unwrap_err().to_string().contains("isn't the"));
            fs::remove_file(&at).unwrap();
            assert_eq!(
                check(&repo).unwrap_err().to_string(),
                format!("{}: is missing", RepoPath::object(&web.manifest))
            );
            fs::create_dir(&at).unwrap();
            assert_eq!(
                check(&repo).unwrap_err().to_string(),
                format!("{}: isn't a regular file", RepoPath::object(&web.manifest))
            );
            fs::remove_dir(&at).unwrap();
            symlink("/nonexistent", &at).unwrap();
            assert_eq!(
                check(&repo).unwrap_err().to_string(),
                format!("{}: is missing", RepoPath::object(&web.manifest))
            );
            fs::remove_file(&at).unwrap();
            symlink(&at, &at).unwrap();
            let e = check(&repo).unwrap_err();
            assert!(matches!(e, Error::Io { .. }), "{e}");
        }

        #[test]
        fn a_snapshots_index_file_must_be_the_one_its_target_names() {
            let name = ordin_repo::snapshot_name(Timestamp::now());
            let repo = crafted(&name, 0, "20200101T000000Z");
            let e = check(&repo).unwrap_err();
            assert!(
                e.to_string()
                    .ends_with(".index.json: is snapshot 20200101T000000Z's index file"),
                "{e}"
            );
        }

        #[test]
        fn the_chain_comes_first() {
            let repo = Repo::new();
            let state = tempfile::tempdir().unwrap();
            let e = ordin_repo::verify(
                &repo.path,
                &state.path().join("s"),
                &RootPin::of(b"not the root"),
                Freshness::Enforce,
                &repo.sigstore,
                Depth::Packages,
            )
            .unwrap_err();
            assert!(matches!(e, Error::Tuf(ordin_tuf::Error::Pin(_))), "{e}");
        }

        /// Checks `repo` from a new trusted state, reading everything a
        /// host would fetch to install its packages.
        fn deep(repo: &Repo) -> Result<Checked, Error> {
            let state = tempfile::tempdir().unwrap();
            ordin_repo::verify(
                &repo.path,
                &state.path().join("state"),
                &pin(repo),
                Freshness::Enforce,
                &repo.sigstore,
                Depth::Contents,
            )
        }

        /// Attacks a host must refuse (ORD-312): a mirror that serves old,
        /// mismatched or changed files, and a thief of the online keys, who
        /// can sign new metadata but not the offline roles' or a package's.
        mod attacks {
            use super::*;
            use ordin_repo::ContentCount;
            use ordin_tree::chunk::{ChunkIndex, ChunkRef, IndexFile as ChunkFile};

            /// A host, which keeps its trusted state from one check to the
            /// next.
            struct Host(tempfile::TempDir);

            impl Host {
                fn new() -> Self {
                    Self(tempfile::tempdir().unwrap())
                }

                fn check(&self, repo: &Repo) -> Result<Checked, Error> {
                    ordin_repo::verify(
                        &repo.path,
                        &self.0.path().join("state"),
                        &pin(repo),
                        Freshness::Enforce,
                        &repo.sigstore,
                        Depth::Packages,
                    )
                }

                /// Every metadata file of the trusted state, as JSON: `tough`
                /// writes the root it loaded again on each refresh, with
                /// its members in another order.
                fn trusted(&self) -> BTreeMap<String, json::Value> {
                    fs::read_dir(self.0.path().join("state"))
                        .unwrap()
                        .map(|e| e.unwrap())
                        .filter(|e| e.file_name().to_str().unwrap().ends_with(".json"))
                        .map(|e| {
                            let text = fs::read_to_string(e.path()).unwrap();
                            (
                                e.file_name().into_string().unwrap(),
                                json::parse(&text).unwrap(),
                            )
                        })
                        .collect()
                }
            }

            /// The repository's file `path`.
            fn read(repo: &Repo, path: &str) -> Vec<u8> {
                fs::read(repo.path.join(path)).unwrap()
            }

            /// Serves `bytes` as the repository's file `path`, as a mirror
            /// could.
            fn serve(repo: &Repo, path: &str, bytes: &[u8]) {
                fs::write(repo.path.join(path), bytes).unwrap();
            }

            /// The error, which must be the refusal of a file: its path
            /// and why.
            fn corrupt(e: Error) -> (String, String) {
                match e {
                    Error::Corrupt { path, why } => (path, why),
                    other => panic!("not a refused file: {other}"),
                }
            }

            /// The chunks of `content` in the chunk index of `entry`.
            fn chunks(repo: &Repo, entry: &IndexEntry, content: &Digest) -> Vec<ChunkRef> {
                let (index, _) =
                    ChunkIndex::from_canonical_bytes(&repo.object(&entry.chunk_index)).unwrap();
                index.get(content).unwrap().chunks().to_vec()
            }

            /// `entry`, with the chunk index `index` instead of its own.
            fn with_index(entry: &IndexEntry, index: &[u8], repo: &Repo) -> IndexEntry {
                IndexEntry::new(
                    (entry.manifest, entry.manifest_size),
                    entry.fields.clone(),
                    (put(repo, index), index.len() as u64),
                    entry.signatures.clone(),
                    entry.keyless.clone(),
                )
                .unwrap()
            }

            #[test]
            fn a_mirror_cant_roll_a_host_back() {
                let repo = Repo::new();
                let one = web(&repo, "1.0", 1, &[&repo.signer]);
                repo.publish(&[one], 1).unwrap();
                let host = Host::new();
                let first = host.check(&repo).unwrap();
                let old = read(&repo, "metadata/timestamp.json");
                let two = web(&repo, "2.0", 2, &[&repo.signer]);
                repo.publish(&[two], 2).unwrap();
                let second = host.check(&repo).unwrap();
                let new = read(&repo, "metadata/timestamp.json");
                let trusted = host.trusted();
                // The timestamp from before, and everything it lists, is
                // still there and validly signed.
                serve(&repo, "metadata/timestamp.json", &old);
                let e = host.check(&repo).unwrap_err();
                assert!(matches!(e, Error::Tuf(ordin_tuf::Error::Tuf(_))), "{e}");
                assert_eq!(host.trusted(), trusted);
                // Only what the host trusts tells: one with no state takes
                // it.
                assert_eq!(check(&repo).unwrap().snapshot, first.snapshot);
                serve(&repo, "metadata/timestamp.json", &new);
                assert_eq!(host.check(&repo).unwrap().snapshot, second.snapshot);
            }

            #[test]
            fn a_thief_of_the_online_keys_cant_take_a_host_back_to_an_earlier_snapshot() {
                let repo = Repo::new();
                let one = web(&repo, "1.0", 1, &[&repo.signer]);
                repo.publish(&[one], 1).unwrap();
                let first = repo.current().index;
                let host = Host::new();
                host.check(&repo).unwrap();
                let two = web(&repo, "2.0", 2, &[&repo.signer]);
                repo.publish(&[two], 2).unwrap();
                let second = host.check(&repo).unwrap();
                let trusted = host.trusted();
                // The first snapshot's index file again, under metadata
                // versions TUF accepts.
                relist(&repo, &first);
                let e = host.check(&repo).unwrap_err();
                assert_eq!(
                    e.to_string(),
                    format!(
                        "the index metadata: it lists snapshot {}, earlier than snapshot {}, which this host already trusts; a host never goes back to an earlier snapshot",
                        first.snapshot, second.snapshot
                    )
                );
                // Nothing it fetched is kept.
                assert_eq!(host.trusted(), trusted);
                assert_eq!(check(&repo).unwrap().snapshot, first.snapshot);
            }

            #[test]
            fn a_thief_of_the_online_keys_cant_swap_a_snapshot_the_host_trusts() {
                let repo = Repo::new();
                let one = web(&repo, "1.0", 1, &[&repo.signer]);
                let two = web(&repo, "2.0", 2, &[&repo.signer]);
                repo.publish(&[one, two], 1).unwrap();
                let host = Host::new();
                let trusted = host.check(&repo).unwrap();
                // The same snapshot, without web 2.0.
                let web = repo.shard("web").keys["web"][0].clone();
                recraft_as(
                    &repo,
                    &[("web", &web), ("cap:http", &web)],
                    1,
                    &trusted.snapshot,
                );
                let e = host.check(&repo).unwrap_err();
                assert_eq!(
                    e.to_string(),
                    format!(
                        "the index metadata: it lists an index file for snapshot {} other than the one this host already trusts",
                        trusted.snapshot
                    )
                );
                // Nor can it hold later snapshots off with a name from the
                // future.
                let later = Timestamp::now()
                    .checked_add(SignedDuration::from_hours(1))
                    .unwrap();
                recraft_as(
                    &repo,
                    &[("web", &web), ("cap:http", &web)],
                    1,
                    &snapshot_name(later),
                );
                let e = check(&repo).unwrap_err();
                assert!(
                    e.to_string().contains("later than this host's clock"),
                    "{e}"
                );
            }

            #[test]
            fn a_mirror_cant_freeze_a_host_on_old_metadata() {
                // Online metadata that lasts 10 seconds, long enough for the
                // first check on a slow disk, which a mirror goes on
                // serving unchanged.
                let repo = Repo::new();
                let one = web(&repo, "1.0", 1, &[&repo.signer]);
                let life = Lifetimes {
                    index: SignedDuration::from_secs(10),
                    snapshot: SignedDuration::from_secs(10),
                    timestamp: SignedDuration::from_secs(10),
                    ..Lifetimes::default()
                };
                let at = Timestamp::now().max(repo.at(1));
                publish(
                    &mut LocalDir::open(&repo.path).unwrap(),
                    &[one],
                    &repo.online(),
                    &repo.sigstore,
                    at,
                    &life,
                )
                .unwrap();
                let host = Host::new();
                host.check(&repo).unwrap();
                let expired = at.checked_add(SignedDuration::from_secs(11)).unwrap();
                std::thread::sleep(expired.duration_since(Timestamp::now()).unsigned_abs());
                let e = host.check(&repo).unwrap_err();
                assert!(
                    matches!(&e, Error::Tuf(ordin_tuf::Error::Stale { role }) if role == "timestamp"),
                    "{e}"
                );
                // A person may allow it; every role that had expired is
                // reported.
                let state = tempfile::tempdir().unwrap();
                let checked = ordin_repo::verify(
                    &repo.path,
                    &state.path().join("state"),
                    &pin(&repo),
                    Freshness::AllowStale,
                    &repo.sigstore,
                    Depth::Packages,
                )
                .unwrap();
                let mut stale: Vec<&str> = checked.stale.iter().map(|s| s.role.as_str()).collect();
                stale.sort_unstable();
                assert_eq!(stale, ["index", "snapshot", "timestamp"]);
            }

            #[test]
            fn a_mirror_cant_mix_files_of_different_versions() {
                let repo = Repo::new();
                let one = web(&repo, "1.0", 1, &[&repo.signer]);
                repo.publish(&[one], 1).unwrap();
                let first = repo.current();
                repo.set(
                    &grants(vec![
                        namespace("all", &["*"], &[repo.signer.public_key()], &[]),
                        namespace("ci", &["*"], &[], &[keyless_pin()]),
                    ]),
                    2,
                )
                .unwrap();
                let two = web(&repo, "2.0", 2, &[&repo.signer]);
                repo.publish(&[two], 3).unwrap();
                let current = repo.current();
                let [index, snapshot, _] = current.versions;
                let targets = current.targets_version;
                assert!(targets > 1);
                let host = Host::new();
                host.check(&repo).unwrap();
                for (served, from) in [
                    (
                        format!("metadata/{snapshot}.snapshot.json"),
                        format!("metadata/{}.snapshot.json", snapshot - 1),
                    ),
                    (
                        format!("metadata/{index}.index.json"),
                        format!("metadata/{}.index.json", index - 1),
                    ),
                    (
                        format!("metadata/{targets}.targets.json"),
                        format!("metadata/{}.targets.json", targets - 1),
                    ),
                    (
                        format!("snapshots/{}", current.index.file_name()),
                        format!("snapshots/{}", first.index.file_name()),
                    ),
                    (
                        format!("snapshots/{}", current.grants.file_name()),
                        format!("snapshots/{}", first.grants.file_name()),
                    ),
                ] {
                    let good = read(&repo, &served);
                    serve(&repo, &served, &read(&repo, &from));
                    let e = check(&repo).unwrap_err();
                    assert!(matches!(e, Error::Tuf(_)), "{served}: {e}");
                    assert!(host.check(&repo).is_err(), "{served}");
                    serve(&repo, &served, &good);
                    host.check(&repo).unwrap();
                }
            }

            #[test]
            fn a_shard_from_another_snapshot_is_refused() {
                let repo = Repo::new();
                let one = web(&repo, "1.0", 1, &[&repo.signer]);
                repo.publish(&[one], 1).unwrap();
                let first = repo.index();
                let two = web(&repo, "2.0", 2, &[&repo.signer]);
                repo.publish(&[two], 2).unwrap();
                let n = usize::from(shard_of("web"));
                let shard = RepoPath::object(&repo.index().shards[n].digest).to_string();
                assert_ne!(repo.index().shards[n], first.shards[n]);
                serve(&repo, &shard, &repo.object(&first.shards[n].digest));
                let (path, why) = corrupt(check(&repo).unwrap_err());
                assert_eq!(path, shard);
                assert!(why.starts_with("isn't the "), "{why}");
            }

            #[test]
            fn a_deep_check_reads_every_file_a_host_would_install() {
                let repo = Repo::new();
                let one = web(&repo, "1.0", 1, &[&repo.signer]);
                let doc = repo.add(
                    "doc.ordin",
                    &licensed(
                        "doc",
                        "1.0",
                        vec![file("/doc", &noise(3, 3000))],
                        "",
                        &BTreeMap::from([("MIT".to_owned(), b"The MIT text".to_vec())]),
                        &[&repo.signer],
                    ),
                );
                repo.publish(&[one, doc], 1).unwrap();
                assert_eq!(check(&repo).unwrap().contents, None);
                let chunks = repo
                    .files()
                    .keys()
                    .filter(|p| p.starts_with("chunks/"))
                    .count() as u64;
                assert!(chunks > 3, "{chunks}");
                assert_eq!(
                    deep(&repo).unwrap().contents,
                    Some(ContentCount {
                        trees: 2,
                        files: 3,
                        bytes: 5000 + 3 + 3000,
                        chunks,
                    })
                );
                // A file is put together once for each chunk index that
                // lists it: web 1.1's large file is web 1.0's, cut the same
                // way, so the two have one chunk index.
                let again = web(&repo, "1.1", 1, &[&repo.signer]);
                repo.publish(&[again], 2).unwrap();
                let entries = repo.shard("web").keys["web"].clone();
                assert_eq!(entries[0].chunk_index, entries[1].chunk_index);
                let contents = deep(&repo).unwrap().contents.unwrap();
                assert_eq!((contents.trees, contents.files), (3, 4));
                assert_eq!(contents.bytes, 5000 + 3 + 3000 + 3);
                // Nor is a tree or license text another package has too.
                let doc = repo.add(
                    "doc-1.1.ordin",
                    &licensed(
                        "doc",
                        "1.1",
                        vec![file("/doc", &noise(3, 3000))],
                        "",
                        &BTreeMap::from([("MIT".to_owned(), b"The MIT text".to_vec())]),
                        &[&repo.signer],
                    ),
                );
                repo.publish(&[doc], 3).unwrap();
                assert_eq!(deep(&repo).unwrap().contents, Some(contents));
            }

            #[test]
            fn a_tampered_chunk_is_refused() {
                let repo = Repo::new();
                let one = web(&repo, "1.0", 1, &[&repo.signer]);
                repo.publish(&[one], 1).unwrap();
                let web = repo.shard("web").keys["web"][0].clone();
                let content = file_digests(noise(1, 5000).as_slice()).unwrap().content;
                let chunk = chunks(&repo, &web, &content)[1];
                let at = RepoPath::chunk(&chunk.digest).to_string();
                let good = read(&repo, &at);
                let plain = decompress(&good, chunk.length).unwrap();
                let mut other = plain.clone();
                other[0] ^= 1;
                let oversized = vec![0; usize::try_from(ordin_archive::MAX_FRAME).unwrap() + 1];
                let mut flipped = good.clone();
                *flipped.last_mut().unwrap() ^= 1;
                for (bad, why) in [
                    // Other bytes of the same length, in a frame the format
                    // allows.
                    (
                        zstd::bulk::compress(&other, 3).unwrap(),
                        "isn't the chunk its name says",
                    ),
                    // Another chunk's frame.
                    (
                        zstd::bulk::compress(&plain[1..], 3).unwrap(),
                        "its zstd frame holds",
                    ),
                    (flipped, ""),
                    (oversized, "is larger than"),
                ] {
                    serve(&repo, &at, &bad);
                    // What a host reads to resolve reads no chunk.
                    check(&repo).unwrap();
                    let (path, refused) = corrupt(deep(&repo).unwrap_err());
                    assert_eq!(path, at);
                    assert!(refused.contains(why), "{refused}");
                }
                fs::remove_file(repo.path.join(&at)).unwrap();
                assert_eq!(
                    corrupt(deep(&repo).unwrap_err()),
                    (at.clone(), "is missing".to_owned())
                );
                serve(&repo, &at, &good);
                deep(&repo).unwrap();
            }

            #[test]
            fn a_tampered_tree_chunk_index_or_license_text_is_refused() {
                let repo = Repo::new();
                let doc = repo.add(
                    "doc.ordin",
                    &licensed(
                        "doc",
                        "1.0",
                        vec![file("/doc", &noise(3, 3000))],
                        "",
                        &BTreeMap::from([("MIT".to_owned(), b"The MIT text".to_vec())]),
                        &[&repo.signer],
                    ),
                );
                repo.publish(&[doc], 1).unwrap();
                let doc = repo.shard("doc").keys["doc"][0].clone();
                let (manifest, _) =
                    Manifest::from_signed_bytes(&repo.object(&doc.manifest)).unwrap();
                let tree = manifest.facets.values().next().unwrap().tree;
                let text = *manifest.license.texts.values().next().unwrap();
                for (digest, why) in [
                    (tree, "isn't the object its name says".to_owned()),
                    (text, "isn't the object its name says".to_owned()),
                    (
                        doc.chunk_index,
                        format!(
                            "isn't the {} bytes its name and the index give",
                            doc.chunk_index_size
                        ),
                    ),
                ] {
                    let at = RepoPath::object(&digest).to_string();
                    let good = read(&repo, &at);
                    let mut bad = good.clone();
                    *bad.last_mut().unwrap() ^= 1;
                    serve(&repo, &at, &bad);
                    check(&repo).unwrap();
                    assert_eq!(corrupt(deep(&repo).unwrap_err()), (at.clone(), why));
                    serve(&repo, &at, &good);
                }
                deep(&repo).unwrap();
            }

            #[test]
            fn a_thief_of_the_online_keys_cant_give_a_package_another_chunk_index() {
                let repo = Repo::new();
                let one = web(&repo, "1.0", 1, &[&repo.signer]);
                let two = web(&repo, "2.0", 2, &[&repo.signer]);
                repo.publish(&[one, two], 1).unwrap();
                let entries = repo.shard("web").keys["web"].clone();
                let content = file_digests(noise(1, 5000).as_slice()).unwrap().content;
                let (one, two) = if chunks_listed(&repo, &entries[0], &content) {
                    (&entries[0], &entries[1])
                } else {
                    (&entries[1], &entries[0])
                };
                let (index, _) =
                    ChunkIndex::from_canonical_bytes(&repo.object(&one.chunk_index)).unwrap();
                let republish = |forged: &IndexEntry| {
                    recraft(
                        &repo,
                        &[
                            ("web", forged),
                            ("cap:http", forged),
                            ("web", two),
                            ("cap:http", two),
                        ],
                        2,
                    );
                    // What a host reads to resolve can't tell.
                    check(&repo).unwrap();
                    corrupt(deep(&repo).unwrap_err())
                };
                // The other package's, which doesn't list the file.
                let forged = with_index(one, &repo.object(&two.chunk_index), &repo);
                let (path, why) = republish(&forged);
                assert_eq!(path, RepoPath::object(&forged.chunk_index).to_string());
                assert!(why.contains("for /web in facet runtime"), "{why}");
                // One that lists other chunks of the same size for it.
                let other = file_digests(noise(2, 5000).as_slice()).unwrap().content;
                let forged = with_index(
                    one,
                    &ChunkIndex::new(
                        *index.chunking(),
                        vec![ChunkFile::new(content, chunks(&repo, two, &other))],
                    )
                    .unwrap()
                    .to_canonical_bytes()
                    .unwrap(),
                    &repo,
                );
                let (_, why) = republish(&forged);
                assert!(why.contains("its chunks put together 5000 bytes"), "{why}");
                // One that lists the file's own bytes, cut elsewhere: its
                // first two chunks as one, which the thief adds.
                let own = chunks(&repo, one, &content);
                let joined = [
                    decompress(
                        &read(&repo, &RepoPath::chunk(&own[0].digest).to_string()),
                        own[0].length,
                    )
                    .unwrap(),
                    decompress(
                        &read(&repo, &RepoPath::chunk(&own[1].digest).to_string()),
                        own[1].length,
                    )
                    .unwrap(),
                ]
                .concat();
                assert!(joined.len() as u64 <= u64::from(index.chunking().maximum()));
                let first = ChunkRef {
                    digest: Digest::blake3(&joined),
                    length: joined.len() as u64,
                };
                LocalDir::open(&repo.path)
                    .unwrap()
                    .create(
                        &RepoPath::chunk(&first.digest),
                        &zstd::bulk::compress(&joined, 3).unwrap(),
                    )
                    .unwrap();
                let recut: Vec<ChunkRef> = std::iter::once(first)
                    .chain(own[2..].iter().copied())
                    .collect();
                let forged = with_index(
                    one,
                    &ChunkIndex::new(*index.chunking(), vec![ChunkFile::new(content, recut)])
                        .unwrap()
                        .to_canonical_bytes()
                        .unwrap(),
                    &repo,
                );
                let (_, why) = republish(&forged);
                assert!(why.contains("cut again with the index's chunking"), "{why}");
            }

            /// Whether the chunk index of `entry` lists `content`.
            fn chunks_listed(repo: &Repo, entry: &IndexEntry, content: &Digest) -> bool {
                let (index, _) =
                    ChunkIndex::from_canonical_bytes(&repo.object(&entry.chunk_index)).unwrap();
                index.get(content).is_some()
            }
        }

        /// Checking a repository from its mirrors, over HTTPS (ORD-320).
        mod remote {
            use super::*;
            use crate::server::{Ca, Reply, Request, Server};
            use ordin_fetch::{Login, Options, Remote, Token};
            use ordin_repo::PassedOver;
            use std::os::unix::fs::PermissionsExt;
            use std::time::Duration;

            mod snapshot;
            mod transport;

            /// A host, which keeps its trusted state and downloads.
            struct Host {
                dir: tempfile::TempDir,
                pin: RootPin,
                sigstore: TrustedRoot,
                freshness: Freshness,
                depth: Depth,
            }

            impl Host {
                fn new(repo: &Repo) -> Self {
                    Self {
                        dir: tempfile::tempdir().unwrap(),
                        pin: pin(repo),
                        sigstore: TrustedRoot::public_good().unwrap(),
                        freshness: Freshness::Enforce,
                        depth: Depth::Packages,
                    }
                }

                fn downloads(&self) -> PathBuf {
                    self.dir.path().join("downloads")
                }

                fn check_to(
                    &self,
                    remote: &dyn ordin_repo::Transport,
                    downloads: Option<&Path>,
                ) -> Result<Checked, Error> {
                    ordin_repo::verify_remote(
                        remote,
                        downloads,
                        &self.dir.path().join("state"),
                        &self.pin,
                        self.freshness,
                        &self.sigstore,
                        self.depth,
                    )
                }

                /// Checks what `servers` serve, each called first in turn.
                fn check(&self, ca: &Ca, servers: &[&Server]) -> Result<Checked, Error> {
                    self.check_to(&remote(ca, servers), Some(&self.downloads()))
                }
            }

            fn remote(ca: &Ca, servers: &[&Server]) -> Remote {
                let urls: Vec<_> = servers.iter().map(|s| s.url().parse().unwrap()).collect();
                let options = Options {
                    pause: Duration::from_millis(1),
                    roots: Some(vec![ca.der()]),
                    ..Options::default()
                };
                Remote::new(&urls, options).unwrap()
            }

            /// A mirror of the directory `dir` that is slower to answer
            /// for its timestamp than one that isn't `slow`, and answers
            /// what `instead` gives for a request, if anything.
            fn mirror(
                ca: &Ca,
                dir: &Path,
                slow: bool,
                instead: impl Fn(&Request) -> Option<Reply> + Send + Sync + 'static,
            ) -> Server {
                let dir = dir.to_owned();
                Server::start(ca, move |r| {
                    if slow && r.path == "metadata/timestamp.json" {
                        std::thread::sleep(Duration::from_millis(400));
                    }
                    if let Some(reply) = instead(r) {
                        return reply;
                    }
                    match fs::read(dir.join(&r.path)) {
                        Ok(bytes) => Reply::file(&bytes, r),
                        Err(_) => Reply::status(404),
                    }
                })
            }

            /// The paths requested below `top`, sorted.
            fn paths(server: &Server, top: &str) -> Vec<String> {
                let mut paths: Vec<String> = server
                    .requests()
                    .into_iter()
                    .map(|r| r.path)
                    .filter(|p| p.starts_with(top))
                    .collect();
                paths.sort_unstable();
                paths
            }

            /// ORD-322: the repository's own server gives everything to
            /// whoever has the token, and a public mirror only what
            /// resolving needs.
            #[test]
            fn a_repository_can_be_public_in_part() {
                let repo = two_packages();
                let ca = Ca::new();
                let own = mirror(&ca, &repo.path, true, |r| {
                    let known = r.authorization.as_deref() == Some("Bearer a-token");
                    (!known).then(|| Reply::status(403))
                });
                let public = mirror(&ca, &repo.path, false, |r| {
                    r.path.starts_with("chunks/").then(|| Reply::status(403))
                });
                let urls = [&own, &public].map(|s| s.url().parse().unwrap());
                let options = Options {
                    pause: Duration::from_millis(1),
                    roots: Some(vec![ca.der()]),
                    ..Options::default()
                };
                let login = |token: &str| {
                    let path = tempfile::NamedTempFile::new().unwrap();
                    fs::write(&path, token).unwrap();
                    Login::Web {
                        token: Some(Token::read(&fs::File::open(&path).unwrap()).unwrap()),
                        certificate: None,
                    }
                };
                let mut host = Host::new(&repo);
                host.depth = Depth::Contents;
                let entitled = |token| Remote::entitled(&urls, login(token), options.clone());
                let checked = host.check_to(&entitled("a-token").unwrap(), None).unwrap();
                assert_eq!(checked.packages, 2);
                assert_eq!(checked.passed_over, []);
                // The public one is the faster, and is asked first.
                assert!(!paths(&public, "objects/").is_empty());
                assert!(!paths(&own, "chunks/").is_empty());
                assert!(paths(&own, "objects/").is_empty());
                for r in public.requests() {
                    assert_eq!((r.authorization, r.certificate), (None, false));
                }

                // With a token it doesn't know, the chunks stay out of reach,
                let why = host.check_to(&entitled("another").unwrap(), None);
                let why = why.unwrap_err().to_string();
                assert!(
                    why.contains("refuses the credentials it was given"),
                    "{why}"
                );
                // and alone it says that, not that its root is another.
                let alone = Remote::entitled(&urls[..1], login("another"), options.clone());
                let why = Host::new(&repo).check_to(&alone.unwrap(), None);
                let why = why.unwrap_err().to_string();
                assert!(
                    why.contains("refuses the credentials it was given"),
                    "{why}"
                );
                let alone = Remote::new(&urls[..1], options).unwrap();
                let why = Host::new(&repo).check_to(&alone, None);
                let why = why.unwrap_err().to_string();
                assert!(why.contains("or wants credentials"), "{why}");
            }

            /// Two packages with a license text that share a file, so also
            /// its chunks, and each have one of their own.
            fn two_packages() -> Repo {
                let repo = Repo::new();
                let shared = noise(9, 5000);
                let files = [("one", 1), ("two", 2)].map(|(name, seed)| {
                    let bytes = licensed(
                        name,
                        "1.0",
                        vec![file("/shared", &shared), file("/own", &noise(seed, 5000))],
                        "",
                        &BTreeMap::from([("MIT".to_owned(), b"a license".to_vec())]),
                        &[&repo.signer],
                    );
                    repo.add(&format!("{name}.ordin"), &bytes)
                });
                repo.publish(&files, 1).unwrap();
                repo
            }

            #[test]
            fn a_remote_repository_is_checked_as_a_local_one_is() {
                let repo = two_packages();
                let ca = Ca::new();
                let server = Server::directory(&ca, &repo.path);
                let mut host = Host::new(&repo);
                assert_eq!(host.check(&ca, &[&server]).unwrap(), check(&repo).unwrap());
                // Nothing is fetched that isn't read.
                assert_eq!(paths(&server, "chunks/"), [""; 0]);
                host.depth = Depth::Contents;
                let checked = host.check(&ca, &[&server]).unwrap();
                assert_eq!(checked, deep(&repo).unwrap());
                assert_eq!(checked.passed_over, []);
                // Everything came once, into the repository's own layout.
                let files = repo.files();
                for top in ["objects/", "chunks/"] {
                    let published: Vec<&String> =
                        files.keys().filter(|p| p.starts_with(top)).collect();
                    let fetched = paths(&server, top);
                    assert!(!fetched.is_empty());
                    let mut once = fetched.clone();
                    once.dedup();
                    assert_eq!(fetched, once, "{top}");
                    for path in &fetched {
                        assert!(published.contains(&path), "{path}");
                        assert_eq!(
                            fs::read(host.downloads().join(path)).unwrap(),
                            files[path],
                            "{path}"
                        );
                    }
                }
                let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
                assert_eq!(mode(&host.downloads()), 0o700);
                assert_eq!(mode(&host.downloads().join("objects")), 0o700);
            }

            #[test]
            fn a_check_run_again_fetches_only_what_it_lacks() {
                let repo = two_packages();
                let ca = Ca::new();
                let chunk = {
                    let files = repo.files();
                    files
                        .keys()
                        .find(|p| p.starts_with("chunks/"))
                        .unwrap()
                        .clone()
                };
                let mut host = Host::new(&repo);
                host.depth = Depth::Contents;
                // One chunk is missing, so the first check fails.
                let missing = chunk.clone();
                let broken = mirror(&ca, &repo.path, false, move |r| {
                    (r.path == missing).then(|| Reply::status(404))
                });
                let e = host.check(&ca, &[&broken]).unwrap_err();
                assert!(matches!(e, Error::Fetch(_)), "{e}");
                assert!(
                    e.to_string()
                        .starts_with(&format!("{chunk}: {}", broken.url())),
                    "{e}"
                );
                assert!(!host.downloads().join(&chunk).exists());
                // What had arrived isn't fetched again.
                let had: BTreeSet<String> = repo
                    .files()
                    .into_keys()
                    .filter(|p| host.downloads().join(p).exists())
                    .collect();
                assert!(had.len() > 5, "{had:?}");
                let fine = Server::directory(&ca, &repo.path);
                host.check(&ca, &[&fine]).unwrap();
                assert!(paths(&fine, "chunks/").contains(&chunk));
                let fetched = [paths(&fine, "chunks/"), paths(&fine, "objects/")].concat();
                assert!(fetched.iter().all(|p| !had.contains(p)), "{fetched:?}");
                // A file that was damaged since is fetched again, alone.
                for damage in [&b"damaged"[..], b""] {
                    fs::write(host.downloads().join(&chunk), damage).unwrap();
                    let again = Server::directory(&ca, &repo.path);
                    host.check(&ca, &[&again]).unwrap();
                    assert_eq!(paths(&again, "chunks/"), std::slice::from_ref(&chunk));
                    assert_eq!(paths(&again, "objects/"), [""; 0]);
                }
            }

            #[test]
            fn without_a_directory_one_packages_chunks_are_held_at_a_time() {
                let repo = two_packages();
                let ca = Ca::new();
                let server = Server::directory(&ca, &repo.path);
                let mut host = Host::new(&repo);
                host.depth = Depth::Contents;
                let checked = host.check_to(&remote(&ca, &[&server]), None).unwrap();
                assert_eq!(checked, deep(&repo).unwrap());
                // The shared file's chunks came once for each package.
                let fetched = paths(&server, "chunks/");
                let mut once = fetched.clone();
                once.dedup();
                assert!(once.len() < fetched.len(), "{fetched:?}");
            }

            #[test]
            fn a_file_checked_once_isnt_fetched_again() {
                // Small files aren't in a chunk index, so all three
                // packages have the same one, and two the same tree too:
                // the last read has nothing left to fetch.
                let repo = Repo::new();
                let files = [("one", "a"), ("two", "b"), ("three", "a")].map(|(name, own)| {
                    let files = vec![
                        file("/shared", &noise(9, 5000)),
                        file("/own", own.as_bytes()),
                    ];
                    let bytes = package(name, "1.0", files, "", &[&repo.signer]);
                    repo.add(&format!("{name}.ordin"), &bytes)
                });
                repo.publish(&files, 1).unwrap();
                let indexes = ["one", "two", "three"].map(|name| entry(&repo, name).chunk_index);
                assert_eq!(indexes, [indexes[0]; 3]);
                let ca = Ca::new();
                let server = Server::directory(&ca, &repo.path);
                let mut host = Host::new(&repo);
                host.depth = Depth::Contents;
                let checked = host.check_to(&remote(&ca, &[&server]), None).unwrap();
                assert_eq!(checked, deep(&repo).unwrap());
                let fetched = paths(&server, "chunks/");
                let mut once = fetched.clone();
                once.dedup();
                assert_eq!(fetched, once);
            }

            #[test]
            fn a_mirror_whose_metadata_is_broken_is_passed_over() {
                let repo = two_packages();
                let ca = Ca::new();
                let broken = mirror(&ca, &repo.path, false, |r| {
                    r.path
                        .ends_with(".snapshot.json")
                        .then(|| Reply::file(b"{}", r))
                });
                let fine = mirror(&ca, &repo.path, true, |_| None);
                let checked = Host::new(&repo).check(&ca, &[&broken, &fine]).unwrap();
                assert_eq!(checked.packages, 2);
                let [passed] = checked.passed_over.as_slice() else {
                    panic!("{:?}", checked.passed_over);
                };
                assert_eq!(passed.mirror, broken.url());
                assert!(passed.why.starts_with("TUF metadata: "), "{}", passed.why);
                // Its other files aren't asked for either.
                assert_eq!(paths(&broken, "objects/"), [""; 0]);
            }

            #[test]
            fn a_mirror_that_is_behind_the_trusted_state_is_passed_over() {
                let repo = Repo::new();
                let one = web(&repo, "1.0", 1, &[&repo.signer]);
                repo.publish(&[one], 1).unwrap();
                let copies = tempfile::tempdir().unwrap();
                let old = copies.path().join("old");
                copy_dir(&repo.path, &old);
                let two = web(&repo, "2.0", 2, &[&repo.signer]);
                repo.publish(&[two], 2).unwrap();
                let ca = Ca::new();
                let behind = mirror(&ca, &old, false, |_| None);
                let fine = mirror(&ca, &repo.path, true, |_| None);
                let host = Host::new(&repo);
                host.check(&ca, &[&fine]).unwrap();
                let checked = host.check(&ca, &[&behind, &fine]).unwrap();
                assert_eq!(checked.snapshot, repo.current().index.snapshot);
                assert_eq!(checked.passed_over.len(), 1);
                assert_eq!(checked.passed_over[0].mirror, behind.url());
            }

            #[test]
            fn a_wrong_file_comes_from_the_next_mirror() {
                let repo = two_packages();
                let ca = Ca::new();
                let wrong = mirror(&ca, &repo.path, false, |r| {
                    r.path
                        .starts_with("objects/")
                        .then(|| Reply::file(b"wrong", r))
                });
                let fine = mirror(&ca, &repo.path, true, |_| None);
                let host = Host::new(&repo);
                let checked = host.check(&ca, &[&wrong, &fine]).unwrap();
                assert_eq!(checked, check(&repo).unwrap());
                assert!(!paths(&wrong, "objects/").is_empty());
                // Alone, it gives nothing.
                let e = Host::new(&repo).check(&ca, &[&wrong]).unwrap_err();
                assert!(matches!(e, Error::Fetch(_)), "{e}");
            }

            #[test]
            fn expired_metadata_is_used_only_if_allowed_and_no_mirror_has_better() {
                // Two mirrors that had the same empty repository: one has
                // a snapshot since, and the other a different one, whose
                // online metadata lasts 10 seconds. Nothing is published
                // on top of that, so a slow disk can't fail the test.
                let repo = Repo::new();
                let copies = tempfile::tempdir().unwrap();
                let old = copies.path().join("old");
                copy_dir(&repo.path, &old);
                let one = web(&repo, "1.0", 1, &[&repo.signer]);
                let two = web(&repo, "2.0", 2, &[&repo.signer]);
                repo.publish(&[two], 2).unwrap();
                let short = SignedDuration::from_secs(10);
                let life = Lifetimes {
                    index: short,
                    snapshot: short,
                    timestamp: short,
                    ..Lifetimes::default()
                };
                let at = Timestamp::now().max(repo.at(1));
                publish(
                    &mut LocalDir::open(&old).unwrap(),
                    &[one],
                    &repo.online(),
                    &repo.sigstore,
                    at,
                    &life,
                )
                .unwrap();
                let expired = at.checked_add(SignedDuration::from_secs(11)).unwrap();
                std::thread::sleep(expired.duration_since(Timestamp::now()).unsigned_abs());

                let ca = Ca::new();
                let stale = mirror(&ca, &old, false, |_| None);
                let down = mirror(&ca, &old, true, |r| {
                    (r.path != "metadata/timestamp.json").then(|| Reply::status(503))
                });
                let fine = mirror(&ca, &repo.path, true, |_| None);
                let mut host = Host::new(&repo);
                // Refused alone, with the reason a local one gives.
                let e = host.check(&ca, &[&stale]).unwrap_err();
                assert!(
                    matches!(&e, Error::Tuf(ordin_tuf::Error::Stale { role }) if role == "timestamp"),
                    "{e}"
                );
                // It is asked once: stale metadata wasn't allowed.
                assert_eq!(paths(&stale, "metadata/timestamp.json").len(), 1);
                // Refused with another that has nothing, each with why.
                let e = host.check(&ca, &[&stale, &down]).unwrap_err();
                let Error::Mirrors(mirrors) = &e else {
                    panic!("{e}");
                };
                let urls: Vec<&str> = mirrors.iter().map(|m| m.mirror.as_str()).collect();
                assert_eq!(urls, [stale.url(), down.url()]);
                assert!(
                    e.to_string().starts_with(&format!(
                        "no mirror's metadata can be used: {}: the timestamp metadata has expired",
                        stale.url()
                    )),
                    "{e}"
                );
                // Allowed, but another mirror has better.
                host.freshness = Freshness::AllowStale;
                let checked = host.check(&ca, &[&stale, &fine]).unwrap();
                assert_eq!(checked.stale, []);
                assert_eq!(checked.snapshot, repo.current().index.snapshot);
                let passed: Vec<&PassedOver> = checked.passed_over.iter().collect();
                assert_eq!(passed.len(), 1);
                assert_eq!(passed[0].mirror, stale.url());
                // Allowed, and no mirror has better.
                let mut host = Host::new(&repo);
                host.freshness = Freshness::AllowStale;
                let checked = host.check(&ca, &[&stale, &down]).unwrap();
                assert_eq!(checked.stale.len(), 3);
            }

            #[test]
            fn trouble_with_the_trusted_state_isnt_blamed_on_the_mirrors() {
                let repo = two_packages();
                let ca = Ca::new();
                let (a, b) = (
                    mirror(&ca, &repo.path, false, |_| None),
                    mirror(&ca, &repo.path, true, |_| None),
                );
                let mut host = Host::new(&repo);
                host.check(&ca, &[&a]).unwrap();
                host.pin = RootPin::of(b"another root");
                let before = b.requests().len();
                let e = host.check(&ca, &[&a, &b]).unwrap_err();
                assert!(
                    matches!(e, Error::Tuf(ordin_tuf::Error::State { .. })),
                    "{e}"
                );
                // Only the one request that timed it.
                assert_eq!(b.requests().len(), before + 1);
            }

            #[test]
            fn a_download_directory_must_be_this_users_alone() {
                let repo = two_packages();
                let ca = Ca::new();
                let server = Server::directory(&ca, &repo.path);
                let host = Host::new(&repo);
                let downloads = host.downloads();
                let refused = |why: &str| {
                    let e = host.check(&ca, &[&server]).unwrap_err();
                    assert_eq!(e.to_string(), format!("{}: {why}", downloads.display()));
                    assert!(server.requests().is_empty());
                };
                fs::create_dir(&downloads).unwrap();
                for mode in [0o720, 0o702, 0o777] {
                    fs::set_permissions(&downloads, fs::Permissions::from_mode(mode)).unwrap();
                    refused(
                        "can be written by its group or others, so nothing is downloaded to it",
                    );
                }
                fs::set_permissions(&downloads, fs::Permissions::from_mode(0o755)).unwrap();
                let lock = fs::File::create(downloads.join(".ordin-repo.lock")).unwrap();
                lock.lock().unwrap();
                refused("another download is using it");
                drop(lock);
                fs::remove_dir_all(&downloads).unwrap();
                let elsewhere = host.dir.path().join("elsewhere");
                fs::create_dir(&elsewhere).unwrap();
                symlink(&elsewhere, &downloads).unwrap();
                refused("isn't a directory");
                fs::remove_file(&downloads).unwrap();
                fs::write(&downloads, "").unwrap();
                let e = host.check(&ca, &[&server]).unwrap_err();
                assert!(matches!(e, Error::Io { .. }), "{e}");
                if !rustix::process::geteuid().is_root() {
                    let e = host
                        .check_to(&remote(&ca, &[&server]), Some(Path::new("/usr")))
                        .unwrap_err();
                    assert_eq!(
                        e.to_string(),
                        "/usr: belongs to another user, so nothing is downloaded to it"
                    );
                }
            }

            #[test]
            fn what_an_interrupted_download_left_is_removed() {
                let repo = two_packages();
                let ca = Ca::new();
                let server = Server::directory(&ca, &repo.path);
                let host = Host::new(&repo);
                let downloads = host.downloads();
                fs::create_dir(&downloads).unwrap();
                fs::write(downloads.join(".tmp-abc"), "half").unwrap();
                fs::write(downloads.join("notes"), "mine").unwrap();
                host.check(&ca, &[&server]).unwrap();
                let mut names: Vec<_> = fs::read_dir(&downloads)
                    .unwrap()
                    .map(|e| e.unwrap().file_name().into_string().unwrap())
                    .collect();
                names.sort_unstable();
                assert_eq!(names, [".ordin-repo.lock", "notes", "objects"]);
            }
        }
    }

    /// Drafts of the offline roles, signed one key at a time, and applied
    /// with the online keys (ORD-311).
    /// Pushing to an OCI registry, and reading from one (ORD-321).
    mod registry;
    /// Updates in one repository on bases in another (ORD-341).
    mod split;

    mod drafts {
        use super::*;
        use ordin_repo::{Draft, Freshness, RootChange, RootPin, apply, draft_root, draft_targets};
        use std::num::NonZeroU64;

        fn n(v: u64) -> NonZeroU64 {
            NonZeroU64::new(v).unwrap()
        }

        fn keys(count: usize) -> Vec<RoleKey> {
            (0..count).map(|_| role_key()).collect()
        }

        fn public(keys: &[RoleKey]) -> Vec<RolePublicKey> {
            keys.iter().map(RoleKey::public_key).collect()
        }

        fn open(repo: &Repo) -> LocalDir {
            LocalDir::open(&repo.path).unwrap()
        }

        /// `draft`, signed by each of `by`.
        fn sign(mut draft: Draft, by: &[&RoleKey]) -> Draft {
            for key in by {
                draft.sign(key, Timestamp::now()).unwrap();
            }
            draft
        }

        /// Checks `repo` as a host would, from its first root.
        fn host(repo: &Repo) -> Result<ordin_repo::Checked, Error> {
            let state = tempfile::tempdir().unwrap();
            ordin_repo::verify(
                &repo.path,
                &state.path().join("state"),
                &RootPin::of(&fs::read(repo.path.join("metadata/1.root.json")).unwrap()),
                Freshness::Enforce,
                &repo.sigstore,
                Depth::Packages,
            )
        }

        /// Publishes `files` with `online`, `seconds` after the repository
        /// was made.
        fn publish_with(
            repo: &Repo,
            online: &OnlineKeys,
            files: &[PathBuf],
            seconds: i64,
        ) -> Result<Published, Error> {
            publish(
                &mut open(repo),
                files,
                online,
                &repo.sigstore,
                repo.at(seconds),
                &Lifetimes::default(),
            )
        }

        #[test]
        fn root_keys_thresholds_and_online_keys_are_rotated_and_a_host_follows() {
            let repo = Repo::new();
            let first = web(&repo, "1.0", 1, &[&repo.signer]);
            repo.publish(&[first], 1).unwrap();
            let root = keys(3);
            let online = OnlineKeys {
                snapshot: role_key(),
                ..repo.online()
            };
            let change = RootChange {
                root: Some(public(&root)),
                root_threshold: Some(n(2)),
                snapshot: Some(ed(&online.snapshot)),
                ..RootChange::default()
            };
            let draft =
                draft_root(&mut open(&repo), &change, repo.at(2), &Lifetimes::default()).unwrap();
            assert_eq!((draft.role(), draft.version()), ("root", 2));
            // Nothing is written by drafting.
            let before = repo.files();
            // The old root's key and one new one aren't enough.
            let one = sign(draft.clone(), &[&repo.keys.root.keys[0], &root[0]]);
            let e = apply(
                &mut open(&repo),
                &[one],
                &online,
                repo.at(3),
                &Lifetimes::default(),
            )
            .unwrap_err();
            assert!(e.to_string().contains("by its own keys"), "{e}");
            assert_eq!(repo.files(), before);
            let draft = sign(draft, &[&repo.keys.root.keys[0], &root[0], &root[2]]);
            // The old snapshot key is no longer trusted.
            let e = apply(
                &mut open(&repo),
                std::slice::from_ref(&draft),
                &repo.online(),
                repo.at(3),
                &Lifetimes::default(),
            )
            .unwrap_err();
            assert!(e.to_string().contains("snapshot key given"), "{e}");
            let applied = apply(
                &mut open(&repo),
                std::slice::from_ref(&draft),
                &online,
                repo.at(3),
                &Lifetimes::default(),
            )
            .unwrap();
            assert_eq!((applied.root, applied.targets), ([1, 2], [1, 1]));
            assert_eq!(host(&repo).unwrap().packages, 1);
            // Publishing goes on with the new online keys only.
            let second = web(&repo, "2.0", 2, &[&repo.signer]);
            assert!(publish_with(&repo, &repo.online(), std::slice::from_ref(&second), 4).is_err());
            publish_with(&repo, &online, &[second], 5).unwrap();
            assert_eq!(host(&repo).unwrap().packages, 2);
            // The next root needs two of the new root keys: the old one no
            // longer counts.
            let renew = draft_root(
                &mut open(&repo),
                &RootChange::default(),
                repo.at(6),
                &Lifetimes::default(),
            )
            .unwrap();
            assert_eq!(renew.version(), 3);
            let short = sign(renew.clone(), &[&repo.keys.root.keys[0], &root[1]]);
            assert!(
                apply(
                    &mut open(&repo),
                    &[short],
                    &online,
                    repo.at(6),
                    &Lifetimes::default()
                )
                .is_err()
            );
            let renew = sign(renew, &[&root[1], &root[2]]);
            let applied = apply(
                &mut open(&repo),
                &[renew],
                &online,
                repo.at(6),
                &Lifetimes::default(),
            )
            .unwrap();
            assert_eq!(applied.root, [2, 3]);
            assert_eq!(host(&repo).unwrap().packages, 2);
        }

        #[test]
        fn a_targets_draft_brings_its_grants_file_and_apply_needs_it() {
            let repo = Repo::new();
            let other = SecretKey::generate().unwrap();
            let next = grants(vec![namespace(
                "all",
                &["*"],
                &[repo.signer.public_key(), other.public_key()],
                &[],
            )]);
            let target = GrantsTarget::of(&next.to_bytes());
            let file = repo.path.join("snapshots").join(target.file_name());
            let draft = draft_targets(
                &mut open(&repo),
                Some(&next),
                None,
                repo.at(1),
                &Lifetimes::default(),
            )
            .unwrap();
            assert_eq!((draft.role(), draft.version()), ("targets", 2));
            assert_eq!(fs::read(&file).unwrap(), next.to_bytes());
            // An index key that is another role's is refused.
            let e = draft_targets(
                &mut open(&repo),
                None,
                Some(&ed(&repo.keys.snapshot)),
                repo.at(1),
                &Lifetimes::default(),
            )
            .unwrap_err();
            assert!(e.to_string().contains("already another role's key"), "{e}");
            let draft = sign(draft, &[&repo.keys.targets.keys[0]]);
            let drafts = std::slice::from_ref(&draft);
            // Without its grants file, or with another in its place, it
            // isn't applied.
            fs::remove_file(&file).unwrap();
            let e = apply(
                &mut open(&repo),
                drafts,
                &repo.online(),
                repo.at(2),
                &Lifetimes::default(),
            )
            .unwrap_err();
            assert!(e.to_string().contains("isn't in the repository"), "{e}");
            fs::write(&file, repo.grants.to_bytes()).unwrap();
            let e = apply(
                &mut open(&repo),
                drafts,
                &repo.online(),
                repo.at(2),
                &Lifetimes::default(),
            )
            .unwrap_err();
            assert!(
                e.to_string().contains("isn't the file its name says"),
                "{e}"
            );
            fs::write(&file, b"{}").unwrap();
            let e = draft_targets(
                &mut open(&repo),
                Some(&next),
                None,
                repo.at(1),
                &Lifetimes::default(),
            )
            .unwrap_err();
            assert!(
                e.to_string().contains("isn't the file its name says"),
                "{e}"
            );
            // Drafting again with the same grants puts it back.
            fs::remove_file(&file).unwrap();
            let again = draft_targets(
                &mut open(&repo),
                Some(&next),
                None,
                repo.at(1),
                &Lifetimes::default(),
            )
            .unwrap();
            assert_eq!(again.version(), 2);
            let applied = apply(
                &mut open(&repo),
                drafts,
                &repo.online(),
                repo.at(2),
                &Lifetimes::default(),
            )
            .unwrap();
            assert_eq!((applied.targets, &applied.grants), ([1, 2], &target));
            assert_eq!(repo.current().grants, target.clone());
            host(&repo).unwrap();
            // A package signed by the new key alone is now granted.
            let package = web(&repo, "1.0", 1, &[&other]);
            repo.publish(&[package], 3).unwrap();
            assert_eq!(host(&repo).unwrap().packages, 1);
            // A draft of the current grants and a new index key keeps the
            // grants.
            let index = role_key();
            let draft = draft_targets(
                &mut open(&repo),
                None,
                Some(&ed(&index)),
                repo.at(4),
                &Lifetimes::default(),
            )
            .unwrap();
            assert_eq!(draft.version(), 3);
            let draft = sign(draft, &[&repo.keys.targets.keys[0]]);
            let online = OnlineKeys {
                index,
                ..repo.online()
            };
            let applied = apply(
                &mut open(&repo),
                &[draft],
                &online,
                repo.at(5),
                &Lifetimes::default(),
            )
            .unwrap();
            assert_eq!(applied.grants, target);
            assert_eq!(host(&repo).unwrap().packages, 1);
        }

        #[test]
        fn drafts_are_applied_at_most_one_of_each_role() {
            let repo = Repo::new();
            let draft = |seconds| {
                sign(
                    draft_root(
                        &mut open(&repo),
                        &RootChange::default(),
                        repo.at(seconds),
                        &Lifetimes::default(),
                    )
                    .unwrap(),
                    &[&repo.keys.root.keys[0]],
                )
            };
            let (a, b) = (draft(1), draft(2));
            let e = apply(
                &mut open(&repo),
                &[a, b],
                &repo.online(),
                repo.at(3),
                &Lifetimes::default(),
            )
            .unwrap_err();
            assert_eq!(
                e.to_string(),
                "two root drafts were given; apply one at a time"
            );
            let e = apply(
                &mut open(&repo),
                &[],
                &repo.online(),
                repo.at(3),
                &Lifetimes::default(),
            )
            .unwrap_err();
            assert_eq!(e.to_string(), "no draft was given to apply");
        }

        #[test]
        fn an_interrupted_apply_is_finished_by_running_it_again() {
            let repo = Repo::new();
            let first = web(&repo, "1.0", 1, &[&repo.signer]);
            repo.publish(&[first], 1).unwrap();
            // A new root with new targets and timestamp keys, and a targets
            // draft signed by the new targets keys.
            let targets = keys(2);
            let online = OnlineKeys {
                timestamp: role_key(),
                ..repo.online()
            };
            let change = RootChange {
                targets: Some(public(&targets)),
                targets_threshold: Some(n(2)),
                timestamp: Some(ed(&online.timestamp)),
                ..RootChange::default()
            };
            let root =
                draft_root(&mut open(&repo), &change, repo.at(2), &Lifetimes::default()).unwrap();
            let root = sign(root, &[&repo.keys.root.keys[0]]);
            let next = grants(vec![namespace(
                "all",
                &["*"],
                &[repo.signer.public_key()],
                &[],
            )]);
            let listed = draft_targets(
                &mut open(&repo),
                Some(&next),
                None,
                repo.at(2),
                &Lifetimes::default(),
            )
            .unwrap();
            // Signed by the current targets key alone, the new root doesn't
            // trust it.
            let old = sign(listed.clone(), &[&repo.keys.targets.keys[0]]);
            let e = apply(
                &mut open(&repo),
                &[root.clone(), old],
                &online,
                repo.at(3),
                &Lifetimes::default(),
            )
            .unwrap_err();
            assert!(
                e.to_string()
                    .contains("by the targets keys of the root in effect"),
                "{e}"
            );
            // Without a targets draft, the current targets isn't trusted by
            // the new root either.
            let e = apply(
                &mut open(&repo),
                std::slice::from_ref(&root),
                &online,
                repo.at(3),
                &Lifetimes::default(),
            )
            .unwrap_err();
            assert!(
                e.to_string()
                    .contains("by the targets keys of the root in effect"),
                "{e}"
            );
            let listed = sign(listed, &[&targets[1], &targets[0]]);
            let drafts = [root, listed];
            // Interrupted before the snapshot, with the new root, targets and
            // index already written.
            let mut watched = Watched::new(&repo.path, |path: &RepoPath, _| {
                if path.to_string().ends_with(".snapshot.json") {
                    Action::Fail
                } else {
                    Action::Write
                }
            });
            let e = apply(
                &mut watched,
                &drafts,
                &online,
                repo.at(3),
                &Lifetimes::default(),
            )
            .unwrap_err();
            assert_eq!(e.to_string(), "interrupted");
            drop(watched);
            for name in ["2.root.json", "2.targets.json", "3.index.json"] {
                assert!(repo.path.join("metadata").join(name).exists(), "{name}");
            }
            // A host can't follow it until it is finished.
            assert!(host(&repo).is_err());
            let applied = apply(
                &mut open(&repo),
                &drafts,
                &online,
                repo.at(4),
                &Lifetimes::default(),
            )
            .unwrap();
            assert_eq!((applied.root, applied.targets), ([1, 2], [1, 2]));
            // The index version the interrupted apply took is skipped.
            assert_eq!(applied.versions[0], 4);
            assert_eq!(host(&repo).unwrap().packages, 1);
            // The grants change with both new targets keys.
            let keys = GrantKeys {
                targets: targets.clone(),
                ..repo.grant_keys()
            };
            let keys = GrantKeys {
                timestamp: online.timestamp.clone(),
                ..keys
            };
            set_grants(
                &mut open(&repo),
                &repo.grants,
                &keys,
                repo.at(5),
                &Lifetimes::default(),
            )
            .unwrap();
            assert_eq!(host(&repo).unwrap().packages, 1);
        }
    }

    /// Keys are checked before anything is written, so a run refused for
    /// its keys leaves the repository as it was, and a retry with the
    /// right keys succeeds at once, in the same second (ORD-303).
    mod keys_first {
        use super::*;
        use ordin_repo::{RootChange, apply, draft_root, draft_targets};
        use std::num::NonZeroU64;

        fn open(repo: &Repo) -> LocalDir {
            LocalDir::open(&repo.path).unwrap()
        }

        /// Asserts that `e` refuses a key, as `why` says.
        fn refused(e: &Error, why: &str) {
            assert!(
                matches!(e, Error::Tuf(ordin_tuf::Error::Keys(w)) if w.contains(why)),
                "{e} / {why}"
            );
        }

        const UNTRUSTED: &str = "isn't one the repository trusts";

        #[test]
        fn a_publish_refused_for_its_keys_writes_nothing() {
            let repo = Repo::new();
            let first = web(&repo, "1.0", 1, &[&repo.signer]);
            repo.publish(&[first], 1).unwrap();
            // A package with chunks and objects not yet in the repository,
            // which a publish would write first.
            let second = web(&repo, "2.0", 2, &[&repo.signer]);
            let before = repo.files();
            let right = repo.online();
            for wrong in [
                OnlineKeys {
                    index: role_key(),
                    ..right.clone()
                },
                OnlineKeys {
                    snapshot: repo.keys.timestamp.clone(),
                    ..right.clone()
                },
                OnlineKeys {
                    timestamp: repo.keys.root.keys[0].clone(),
                    ..right.clone()
                },
            ] {
                let e = publish(
                    &mut open(&repo),
                    std::slice::from_ref(&second),
                    &wrong,
                    &repo.sigstore,
                    repo.at(2),
                    &Lifetimes::default(),
                )
                .unwrap_err();
                refused(&e, UNTRUSTED);
                assert_eq!(repo.files(), before);
            }
            // The right keys, in the same second.
            repo.publish(&[second], 2).unwrap();
            assert_eq!(repo.index().packages, 2);
        }

        #[test]
        fn a_publish_with_a_key_from_before_a_rotation_writes_nothing() {
            let repo = Repo::new();
            let first = web(&repo, "1.0", 1, &[&repo.signer]);
            repo.publish(&[first], 1).unwrap();
            let online = OnlineKeys {
                snapshot: role_key(),
                ..repo.online()
            };
            let change = RootChange {
                snapshot: Some(ed(&online.snapshot)),
                ..RootChange::default()
            };
            let mut draft =
                draft_root(&mut open(&repo), &change, repo.at(2), &Lifetimes::default()).unwrap();
            draft
                .sign(&repo.keys.root.keys[0], Timestamp::now())
                .unwrap();
            apply(
                &mut open(&repo),
                &[draft],
                &online,
                repo.at(2),
                &Lifetimes::default(),
            )
            .unwrap();
            let second = web(&repo, "2.0", 2, &[&repo.signer]);
            let before = repo.files();
            // The snapshot key from before the rotation.
            let e = repo.publish(std::slice::from_ref(&second), 3).unwrap_err();
            refused(&e, UNTRUSTED);
            assert_eq!(repo.files(), before);
            // The new one, in the same second.
            publish(
                &mut open(&repo),
                &[second],
                &online,
                &repo.sigstore,
                repo.at(3),
                &Lifetimes::default(),
            )
            .unwrap();
            assert_eq!(repo.index().packages, 2);
        }

        #[test]
        fn an_init_refused_for_its_keys_leaves_the_directory_empty() {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("repo");
            fs::create_dir(&path).unwrap();
            let signer = SecretKey::generate().unwrap();
            let grants = grants(vec![namespace("all", &["*"], &[signer.public_key()], &[])]);
            let root = role_key();
            let keys = |targets: OfflineKeys| InitKeys {
                root: OfflineKeys::one(root.clone()),
                targets,
                index: role_key(),
                snapshot: role_key(),
                timestamp: role_key(),
            };
            for (wrong, why) in [
                (OfflineKeys::one(root.clone()), "already another role's key"),
                (
                    OfflineKeys {
                        keys: vec![role_key()],
                        threshold: NonZeroU64::new(2).unwrap(),
                    },
                    "needs 2 signatures, but has only 1 key",
                ),
            ] {
                let mut out = LocalDir::create(&path).unwrap();
                let e = init(
                    &mut out,
                    &keys(wrong),
                    &grants,
                    Timestamp::now(),
                    &Lifetimes::default(),
                )
                .unwrap_err();
                assert!(e.to_string().contains(why), "{e} / {why}");
                drop(out);
                let left: Vec<_> = fs::read_dir(&path)
                    .unwrap()
                    .map(|e| e.unwrap().file_name())
                    .filter(|name| name != ".ordin-repo.lock")
                    .collect();
                assert!(left.is_empty(), "{left:?}");
            }
            // The right keys, in the same directory.
            let mut out = LocalDir::create(&path).unwrap();
            init(
                &mut out,
                &keys(OfflineKeys::one(role_key())),
                &grants,
                Timestamp::now(),
                &Lifetimes::default(),
            )
            .unwrap();
        }

        #[test]
        fn grants_refused_for_their_keys_write_nothing() {
            let targets = [role_key(), role_key()];
            let repo = Repo::with_keys(InitKeys {
                root: OfflineKeys::one(role_key()),
                targets: OfflineKeys {
                    keys: targets.to_vec(),
                    threshold: NonZeroU64::new(2).unwrap(),
                },
                index: role_key(),
                snapshot: role_key(),
                timestamp: role_key(),
            });
            // New grants, whose file a change would write first.
            let other = SecretKey::generate().unwrap();
            let next = grants(vec![namespace("all", &["*"], &[other.public_key()], &[])]);
            let before = repo.files();
            let right = repo.grant_keys();
            for (wrong, why) in [
                (
                    GrantKeys {
                        targets: vec![targets[0].clone()],
                        ..right.clone()
                    },
                    "the targets role needs 2 signatures; 1 targets key was given",
                ),
                (
                    GrantKeys {
                        targets: Vec::new(),
                        ..right.clone()
                    },
                    "the targets role needs 2 signatures; 0 targets keys were given",
                ),
                (
                    GrantKeys {
                        targets: vec![targets[0].clone(), targets[0].clone()],
                        ..right.clone()
                    },
                    "is given twice",
                ),
                (
                    GrantKeys {
                        targets: vec![targets[0].clone(), repo.keys.root.keys[0].clone()],
                        ..right.clone()
                    },
                    UNTRUSTED,
                ),
                (
                    GrantKeys {
                        snapshot: role_key(),
                        ..right.clone()
                    },
                    UNTRUSTED,
                ),
            ] {
                let e = set_grants(
                    &mut open(&repo),
                    &next,
                    &wrong,
                    repo.at(1),
                    &Lifetimes::default(),
                )
                .unwrap_err();
                refused(&e, why);
                assert_eq!(repo.files(), before);
            }
            // The right keys, in the same second.
            let set = repo.set(&next, 1).unwrap();
            assert_eq!(set.grants, GrantsTarget::of(&next.to_bytes()));
        }

        #[test]
        fn a_targets_draft_refused_writes_no_grants_file() {
            let repo = Repo::new();
            let other = SecretKey::generate().unwrap();
            let next = grants(vec![namespace("all", &["*"], &[other.public_key()], &[])]);
            let file = repo
                .path
                .join("snapshots")
                .join(GrantsTarget::of(&next.to_bytes()).file_name());
            let before = repo.files();
            let e = draft_targets(
                &mut open(&repo),
                Some(&next),
                Some(&ed(&repo.keys.snapshot)),
                repo.at(1),
                &Lifetimes::default(),
            )
            .unwrap_err();
            refused(&e, "already another role's key");
            assert_eq!(repo.files(), before);
            draft_targets(
                &mut open(&repo),
                Some(&next),
                None,
                repo.at(1),
                &Lifetimes::default(),
            )
            .unwrap();
            assert_eq!(fs::read(&file).unwrap(), next.to_bytes());
        }

        #[test]
        fn an_apply_refused_writes_nothing() {
            let repo = Repo::new();
            let draft = draft_root(
                &mut open(&repo),
                &RootChange::default(),
                repo.at(1),
                &Lifetimes::default(),
            )
            .unwrap();
            let before = repo.files();
            let apply_with = |draft: &ordin_repo::Draft, online: &OnlineKeys| {
                apply(
                    &mut open(&repo),
                    std::slice::from_ref(draft),
                    online,
                    repo.at(2),
                    &Lifetimes::default(),
                )
            };
            // Unsigned.
            let e = apply_with(&draft, &repo.online()).unwrap_err();
            refused(&e, "isn't signed by enough keys");
            assert_eq!(repo.files(), before);
            let mut draft = draft;
            draft
                .sign(&repo.keys.root.keys[0], Timestamp::now())
                .unwrap();
            // A wrong online key.
            let wrong = OnlineKeys {
                timestamp: role_key(),
                ..repo.online()
            };
            refused(&apply_with(&draft, &wrong).unwrap_err(), UNTRUSTED);
            assert_eq!(repo.files(), before);
            // The right keys, in the same second.
            let applied = apply_with(&draft, &repo.online()).unwrap();
            assert_eq!(applied.root, [1, 2]);
        }
    }
}
