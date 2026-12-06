// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! Making a repository and publishing to it (ORD-300), checked as a
//! client would read the result: through the TUF chain, to the index
//! file, its shards, and each object and chunk they name.

#[cfg(test)]
mod publish {
    use std::collections::BTreeMap;
    use std::fs;
    use std::io::{self, Cursor};
    use std::path::{Path, PathBuf};

    use jiff::{SignedDuration, Timestamp};
    use ordin_archive::{Options as Write, Package, Source, write};
    use ordin_core::{Account, Digest, Facet, Mode};
    use ordin_manifest::Manifest;
    use ordin_repo::index::{IndexFile, Shard, decompress, shard_of};
    use ordin_repo::{
        Created, Error, InitKeys, Lifetimes, LocalDir, OnlineKeys, Output, Published, RepoPath,
        RoleKey, init, publish,
    };
    use ordin_sign::SecretKey;
    use ordin_tree::chunk::ChunkParams;
    use ordin_tree::{Entry, File, Kind, Tree, TreePath, Xattrs, file_digests};
    use ordin_tuf::{Current, IndexTarget, Location};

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
        let size: u64 = files.iter().map(|(_, b)| b.len() as u64).sum();
        let content = Files(
            files
                .iter()
                .map(|(e, b)| (e.path.as_str().to_owned(), b.clone()))
                .collect(),
        );
        let tree = Tree::new(files.into_iter().map(|(e, _)| e).collect()).unwrap();
        let manifest = Manifest::from_json(&format!(
            r#"{{"ordin":1,"name":"{name}","version":{{"upstream":"{version}","release":"1"}},"kind":"base","arch":"x86_64","summary":"A test package","license":{{"spdx":"NONE"}},{extra}"facets":{{"runtime":{{"tree":"{}","size":{size}}}}}}}"#,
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
                licenses: &BTreeMap::new(),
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

    /// A repository with its keys, and a directory of packages.
    struct Repo {
        _dir: tempfile::TempDir,
        path: PathBuf,
        packages: PathBuf,
        keys: InitKeys,
        signer: SecretKey,
        start: Timestamp,
    }

    impl Repo {
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("repo");
            let packages = dir.path().join("packages");
            fs::create_dir(&path).unwrap();
            fs::create_dir(&packages).unwrap();
            let keys = InitKeys {
                root: role_key(),
                targets: role_key(),
                index: role_key(),
                snapshot: role_key(),
                timestamp: role_key(),
            };
            let start = Timestamp::now();
            let mut out = LocalDir::create(&path).unwrap();
            init(&mut out, &keys, start, &Lifetimes::default()).unwrap();
            Self {
                _dir: dir,
                path,
                packages,
                keys,
                signer: SecretKey::generate().unwrap(),
                start,
            }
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
        // Each shard, the index file, five metadata files and the lock.
        assert_eq!(repo.files().len(), 256 + 1 + 5 + 1);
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
        // The first snapshot's index file is still there, unchanged.
        let files = repo.files();
        let names: Vec<&String> = files
            .keys()
            .filter(|p| p.starts_with("snapshots/"))
            .collect();
        assert_eq!(names.len(), 3);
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
        let work = tempfile::tempdir().unwrap();
        let signed = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap()
            .block_on(ordin_tuf::init(
                work.path(),
                &repo.keys,
                &target,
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
        let e = publish(&mut out, &[], &online, repo.at(1), &Lifetimes::default()).unwrap_err();
        assert!(matches!(e, Error::Tuf(_)), "{e}");
        // A repository's roles each need their own key.
        let dir = tempfile::tempdir().unwrap();
        let mut keys = repo.keys.clone();
        keys.timestamp = keys.root.clone();
        let mut out = LocalDir::create(dir.path()).unwrap();
        let e = init(&mut out, &keys, Timestamp::now(), &Lifetimes::default()).unwrap_err();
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

    #[test]
    fn a_keyless_package_is_published_with_its_bundle() {
        let repo = Repo::new();
        let keyless = repo.add(
            "keyless.ordin",
            include_bytes!("../../ordin-archive/tests/data/keyless.ordin"),
        );
        let published = repo.publish(std::slice::from_ref(&keyless), 1).unwrap();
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
}
