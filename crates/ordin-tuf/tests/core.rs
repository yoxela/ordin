// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! A repository's TUF metadata made, loaded and advanced as ORD-300's
//! format requires: `targets` delegates the index files to an online
//! `index` role, so a publish signs only `index`, `snapshot` and
//! `timestamp`, and `tough`'s own client follows the result.

#[cfg(test)]
mod core {
    use std::fs;
    use std::path::{Path, PathBuf};

    use aws_lc_rs::digest::{SHA256, digest};
    use jiff::{SignedDuration, Timestamp};
    use ordin_sign::SecretKey;
    use ordin_tuf::{
        Current, Error, GrantKeys, GrantsTarget, IndexTarget, InitKeys, Lifetimes, Location,
        OfflineKeys, OnlineKeys, RoleKey, grants, init, load, load_for_grants, publish,
    };

    fn key() -> RoleKey {
        RoleKey::new(SecretKey::generate().unwrap())
    }

    fn run<F: std::future::Future>(f: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap()
            .block_on(f)
    }

    /// A repository directory with its keys.
    struct Repo {
        _dir: tempfile::TempDir,
        path: PathBuf,
        keys: InitKeys,
        work: usize,
    }

    impl Repo {
        fn metadata(&self) -> PathBuf {
            self.path.join("metadata")
        }
        fn snapshots(&self) -> PathBuf {
            self.path.join("snapshots")
        }
        fn root(&self) -> Vec<u8> {
            fs::read(self.metadata().join("1.root.json")).unwrap()
        }
        fn online(&self) -> OnlineKeys {
            OnlineKeys {
                index: self.keys.index.clone(),
                snapshot: self.keys.snapshot.clone(),
                timestamp: self.keys.timestamp.clone(),
            }
        }
        /// A new, empty work directory.
        fn work(&mut self) -> PathBuf {
            self.work += 1;
            let dir = self.path.join(format!(".tmp-work-{}", self.work));
            fs::create_dir(&dir).unwrap();
            dir
        }
        /// Writes `files` into `metadata/`.
        fn place(&self, files: &[(String, Vec<u8>)]) {
            for (name, bytes) in files {
                fs::write(self.metadata().join(name), bytes).unwrap();
            }
        }
        fn load(&self, now: Timestamp) -> Result<Current, Error> {
            let root = self.root();
            let (metadata, snapshots) = (self.metadata(), self.snapshots());
            run(load(
                &Location {
                    metadata: &metadata,
                    snapshots: &snapshots,
                    root: &root,
                },
                now,
            ))
        }
        fn load_for_grants(&self, now: Timestamp) -> Result<Current, Error> {
            let root = self.root();
            let (metadata, snapshots) = (self.metadata(), self.snapshots());
            run(load_for_grants(
                &Location {
                    metadata: &metadata,
                    snapshots: &snapshots,
                    root: &root,
                },
                now,
            ))
        }
        fn publish(
            &mut self,
            online: &OnlineKeys,
            next: &IndexTarget,
        ) -> Result<Vec<(String, Vec<u8>)>, Error> {
            let [index, snapshot, _] = self.load(Timestamp::now())?.versions;
            self.publish_as(online, next, [index + 1, snapshot + 1])
        }
        fn publish_as(
            &mut self,
            online: &OnlineKeys,
            next: &IndexTarget,
            versions: [u64; 2],
        ) -> Result<Vec<(String, Vec<u8>)>, Error> {
            self.publish_with(
                online,
                next,
                versions,
                Timestamp::now(),
                &Lifetimes::default(),
            )
        }
        fn grant_keys(&self) -> GrantKeys {
            GrantKeys {
                targets: self.keys.targets.keys.clone(),
                index: self.keys.index.clone(),
                snapshot: self.keys.snapshot.clone(),
                timestamp: self.keys.timestamp.clone(),
            }
        }
        /// Signs `next` as the grants, at `versions` of `targets`,
        /// `index` and `snapshot`, at `now`.
        fn grant(
            &mut self,
            keys: &GrantKeys,
            next: &GrantsTarget,
            versions: [u64; 3],
            now: Timestamp,
        ) -> Result<Vec<(String, Vec<u8>)>, Error> {
            let work = self.work();
            let root = self.root();
            let (metadata, snapshots) = (self.metadata(), self.snapshots());
            run(grants(
                &work,
                &Location {
                    metadata: &metadata,
                    snapshots: &snapshots,
                    root: &root,
                },
                keys,
                next,
                versions,
                now,
                &Lifetimes::default(),
            ))
            .map(|s| s.files)
        }
        fn publish_with(
            &mut self,
            online: &OnlineKeys,
            next: &IndexTarget,
            versions: [u64; 2],
            now: Timestamp,
            life: &Lifetimes,
        ) -> Result<Vec<(String, Vec<u8>)>, Error> {
            let work = self.work();
            let root = self.root();
            let (metadata, snapshots) = (self.metadata(), self.snapshots());
            run(publish(
                &work,
                &Location {
                    metadata: &metadata,
                    snapshots: &snapshots,
                    root: &root,
                },
                online,
                next,
                versions,
                now,
                life,
            ))
            .map(|s| s.files)
        }
    }

    /// Writes an index file for `snapshot` holding `bytes`, and its target.
    fn index_file(repo: &Path, snapshot: &str, bytes: &[u8]) -> IndexTarget {
        let target = IndexTarget::of(snapshot, bytes);
        let sha256: [u8; 32] = digest(&SHA256, bytes).as_ref().try_into().unwrap();
        assert_eq!(target.sha256, sha256);
        assert_eq!(target.length, bytes.len() as u64);
        assert_eq!(
            target.blake3,
            format!("blake3:{}", blake3::hash(bytes).to_hex())
        );
        let dir = repo.join("snapshots");
        fs::create_dir_all(&dir).unwrap();
        if !target.snapshot.is_empty() && !target.snapshot.contains('/') {
            fs::write(dir.join(target.file_name()), bytes).unwrap();
        }
        target
    }

    /// The grants bytes the first metadata lists. `ordin-tuf` doesn't
    /// read what is in them.
    const GRANTS: &[u8] = b"{\"grants\":1}";

    /// Writes a grants file holding `bytes`, and returns its target.
    fn grants_file(repo: &Path, bytes: &[u8]) -> GrantsTarget {
        let target = GrantsTarget::of(bytes);
        let sha256: [u8; 32] = digest(&SHA256, bytes).as_ref().try_into().unwrap();
        assert_eq!(target.sha256, sha256);
        assert_eq!(target.length, bytes.len() as u64);
        assert_eq!(
            target.blake3,
            format!("blake3:{}", blake3::hash(bytes).to_hex())
        );
        assert_eq!(target.file_name(), format!("{}.grants.json", hex(&sha256)));
        let dir = repo.join("snapshots");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join(target.file_name()), bytes).unwrap();
        target
    }

    fn keys() -> InitKeys {
        InitKeys {
            root: OfflineKeys::one(key()),
            targets: OfflineKeys::one(key()),
            index: key(),
            snapshot: key(),
            timestamp: key(),
        }
    }

    /// A new repository with its first snapshot, made with `life`.
    fn repo_with(life: &Lifetimes) -> (Repo, IndexTarget) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().to_path_buf();
        let mut repo = Repo {
            _dir: dir,
            path,
            keys: keys(),
            work: 0,
        };
        fs::create_dir(repo.metadata()).unwrap();
        let first = index_file(&repo.path, "20261206T164012Z", b"{\"first\":1}");
        let listed = grants_file(&repo.path, GRANTS);
        let work = repo.work();
        let snapshots = repo.snapshots();
        let signed = run(init(
            &work,
            &repo.keys,
            &first,
            &listed,
            &snapshots,
            Timestamp::now(),
            life,
        ))
        .unwrap();
        let names: Vec<&str> = signed.files.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(
            names,
            [
                "1.root.json",
                "1.targets.json",
                "1.index.json",
                "1.snapshot.json",
                "timestamp.json"
            ]
        );
        repo.place(&signed.files);
        (repo, first)
    }

    fn repo() -> (Repo, IndexTarget) {
        repo_with(&Lifetimes::default())
    }

    #[test]
    fn a_new_repository_loads_with_its_first_snapshot() {
        let (repo, first) = repo();
        let current = repo.load(Timestamp::now()).unwrap();
        assert_eq!(current.versions, [1, 1, 1]);
        assert_eq!(current.index, first);
        assert_eq!(current.bytes, b"{\"first\":1}");
        assert_eq!(current.targets_version, 1);
        assert_eq!(current.grants, GrantsTarget::of(GRANTS));
        assert_eq!(current.grants_bytes, GRANTS);
        let hex: String = first.sha256.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(
            first.file_name(),
            format!("{hex}.20261206T164012Z.index.json")
        );
    }

    #[test]
    fn publishing_signs_only_the_online_roles() {
        let (mut repo, _) = repo();
        let before: Vec<(PathBuf, Vec<u8>)> = ["1.root.json", "1.targets.json"]
            .iter()
            .map(|n| {
                let p = repo.metadata().join(n);
                let bytes = fs::read(&p).unwrap();
                (p, bytes)
            })
            .collect();
        for (n, snapshot) in [(2, "20261206T164100Z"), (3, "20261206T164200Z")] {
            let next = index_file(&repo.path, snapshot, snapshot.as_bytes());
            let online = repo.online();
            let files = repo.publish(&online, &next).unwrap();
            let names: Vec<&str> = files.iter().map(|(n, _)| n.as_str()).collect();
            assert_eq!(
                names,
                [
                    format!("{n}.index.json"),
                    format!("{n}.snapshot.json"),
                    "timestamp.json".to_owned()
                ]
            );
            // Until the files are in place, the repository is as it was.
            assert_eq!(repo.load(Timestamp::now()).unwrap().versions, [n - 1; 3]);
            repo.place(&files);
            let current = repo.load(Timestamp::now()).unwrap();
            assert_eq!(current.versions, [n; 3]);
            assert_eq!(current.index, next);
            assert_eq!(current.bytes, snapshot.as_bytes());
        }
        for (path, bytes) in before {
            assert_eq!(fs::read(&path).unwrap(), bytes, "{}", path.display());
        }
    }

    #[test]
    fn a_changed_index_file_doesnt_load() {
        let (repo, first) = repo();
        fs::write(repo.snapshots().join(first.file_name()), b"{\"first\":2}").unwrap();
        let e = repo.load(Timestamp::now()).unwrap_err();
        assert!(matches!(e, Error::Tuf(_)), "{e}");
    }

    #[test]
    fn each_role_needs_its_own_key() {
        let shared = key();
        for role in 1..5 {
            let mut keys = keys();
            keys.root = OfflineKeys::one(shared.clone());
            match role {
                1 => keys.targets = OfflineKeys::one(shared.clone()),
                2 => keys.index = shared.clone(),
                3 => keys.snapshot = shared.clone(),
                _ => keys.timestamp = shared.clone(),
            }
            let dir = tempfile::tempdir().unwrap();
            let first = index_file(dir.path(), "s", b"{}");
            let listed = grants_file(dir.path(), GRANTS);
            let e = run(init(
                dir.path(),
                &keys,
                &first,
                &listed,
                &dir.path().join("snapshots"),
                Timestamp::now(),
                &Lifetimes::default(),
            ))
            .unwrap_err();
            assert!(
                e.to_string()
                    .ends_with("key is already another role's key; each role needs its own"),
                "{e}"
            );
        }
    }

    #[test]
    fn only_the_repositorys_online_keys_publish() {
        let (mut repo, _) = repo();
        let next = index_file(&repo.path, "20261206T164100Z", b"{}");
        for role in ["index", "snapshot", "timestamp"] {
            let mut online = repo.online();
            match role {
                "index" => online.index = key(),
                "snapshot" => online.snapshot = key(),
                _ => online.timestamp = key(),
            }
            let e = repo.publish(&online, &next).unwrap_err();
            assert_eq!(
                e,
                Error::Keys(format!(
                    "the {role} key given isn't one the repository trusts for {role}"
                ))
            );
        }
        // The offline keys aren't online keys either.
        let mut online = repo.online();
        online.index = repo.keys.targets.keys[0].clone();
        assert!(matches!(repo.publish(&online, &next), Err(Error::Keys(_))));
    }

    #[test]
    fn expired_offline_metadata_stops_publishing() {
        let day = SignedDuration::from_hours(24);
        let later = |days: i32| Timestamp::now().checked_add(day * days).unwrap();
        for role in ["root", "targets"] {
            let mut life = Lifetimes::default();
            match role {
                "root" => life.root = day,
                _ => life.targets = day,
            }
            let (repo, _) = repo_with(&life);
            assert!(repo.load(Timestamp::now()).is_ok());
            match repo.load(later(2)).unwrap_err() {
                Error::Expired { role: r, .. } => assert_eq!(r, role),
                e => panic!("{e}"),
            }
        }
        // The online roles' expiry doesn't stop loading for a publish,
        // which renews them.
        let (repo, _) = repo();
        assert_eq!(repo.load(later(60)).unwrap().versions, [1, 1, 1]);
    }

    #[test]
    fn a_timestamp_must_outlast_the_time_it_is_signed_for() {
        // An hour ahead of the clock, so only the publish's own check
        // can see that a timestamp living no time at all has expired.
        let (mut repo, _) = repo();
        let now = Timestamp::now()
            .checked_add(SignedDuration::from_hours(1))
            .unwrap();
        let next = index_file(&repo.path, "20261206T164100Z", b"{}");
        let online = repo.online();
        let mut life = Lifetimes {
            timestamp: SignedDuration::ZERO,
            ..Lifetimes::default()
        };
        let e = repo
            .publish_with(&online, &next, [2, 2], now, &life)
            .unwrap_err();
        assert!(matches!(e, Error::Time(_)), "{e}");
        assert!(e.to_string().contains(", which isn't after "), "{e}");
        life.timestamp = SignedDuration::from_secs(1);
        repo.publish_with(&online, &next, [2, 2], now, &life)
            .unwrap();
    }

    #[test]
    fn grants_change_with_the_targets_key_alone_of_the_offline_ones() {
        let (mut repo, first) = repo();
        let root = fs::read(repo.metadata().join("1.root.json")).unwrap();
        let next = grants_file(&repo.path, b"{\"grants\":2}");
        let keys = repo.grant_keys();
        let files = repo
            .grant(&keys, &next, [2, 2, 2], Timestamp::now())
            .unwrap();
        let names: Vec<&str> = files.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(
            names,
            [
                "2.targets.json",
                "2.index.json",
                "2.snapshot.json",
                "timestamp.json"
            ]
        );
        // Until the files are in place, the grants are as they were.
        let before = repo.load(Timestamp::now()).unwrap();
        assert_eq!(before.grants, GrantsTarget::of(GRANTS));
        repo.place(&files);
        let current = repo.load(Timestamp::now()).unwrap();
        assert_eq!(current.targets_version, 2);
        assert_eq!(current.grants, next);
        assert_eq!(current.grants_bytes, b"{\"grants\":2}");
        // The index file is as it was, listed by a new `index` version.
        assert_eq!(current.versions, [2, 2, 2]);
        assert_eq!(current.index, first);
        assert_eq!(current.bytes, before.bytes);
        assert_eq!(fs::read(repo.metadata().join("1.root.json")).unwrap(), root);
        // A publish keeps the new grants, and versions may skip.
        let snapshot = index_file(&repo.path, "20261206T164100Z", b"{}");
        let online = repo.online();
        let files = repo.publish(&online, &snapshot).unwrap();
        repo.place(&files);
        assert_eq!(repo.load(Timestamp::now()).unwrap().grants, next);
        let again = grants_file(&repo.path, b"{\"grants\":3}");
        let files = repo
            .grant(&keys, &again, [7, 5, 9], Timestamp::now())
            .unwrap();
        repo.place(&files);
        let current = repo.load(Timestamp::now()).unwrap();
        assert_eq!((current.targets_version, current.versions), (7, [5, 9, 4]));
        assert_eq!(current.index, snapshot);
        assert_eq!(current.grants, again);
    }

    #[test]
    fn only_the_repositorys_keys_change_grants_and_only_upwards() {
        let (mut repo, _) = repo();
        let next = grants_file(&repo.path, b"{}");
        let now = Timestamp::now();
        for role in ["targets", "index", "snapshot", "timestamp"] {
            let mut keys = repo.grant_keys();
            match role {
                "targets" => keys.targets = vec![repo.keys.index.clone()],
                "index" => keys.index = repo.keys.targets.keys[0].clone(),
                "snapshot" => keys.snapshot = key(),
                _ => keys.timestamp = repo.keys.root.keys[0].clone(),
            }
            assert_eq!(
                repo.grant(&keys, &next, [2, 2, 2], now).unwrap_err(),
                Error::Keys(format!(
                    "the {role} key given isn't one the repository trusts for {role}"
                ))
            );
        }
        let keys = repo.grant_keys();
        for (versions, role) in [
            ([1, 2, 2], "targets"),
            ([2, 1, 2], "index"),
            ([2, 2, 1], "snapshot"),
        ] {
            assert_eq!(
                repo.grant(&keys, &next, versions, now).unwrap_err(),
                Error::Tuf(format!(
                    "the new {role} version, 1, isn't above the current one, 1"
                ))
            );
        }
    }

    #[test]
    fn a_grants_change_renews_expired_targets_but_not_an_expired_root() {
        let day = SignedDuration::from_hours(24);
        let later = Timestamp::now().checked_add(day * 2).unwrap();
        let life = Lifetimes {
            targets: day,
            ..Lifetimes::default()
        };
        let (mut repo, _) = repo_with(&life);
        assert!(matches!(
            repo.load(later).unwrap_err(),
            Error::Expired {
                role: "targets",
                ..
            }
        ));
        // What a change of grants loads accepts the expired `targets`.
        let current = repo.load_for_grants(later).unwrap();
        assert_eq!(current.targets_version, 1);
        let next = grants_file(&repo.path, b"{}");
        let keys = repo.grant_keys();
        let files = repo.grant(&keys, &next, [2, 2, 2], later).unwrap();
        repo.place(&files);
        assert_eq!(repo.load(later).unwrap().grants, next);
        let life = Lifetimes {
            root: day,
            ..Lifetimes::default()
        };
        let (mut repo, _) = repo_with(&life);
        let keys = repo.grant_keys();
        assert!(matches!(
            repo.grant(&keys, &next, [2, 2, 2], later).unwrap_err(),
            Error::Expired { role: "root", .. }
        ));
        assert!(matches!(
            repo.load_for_grants(later).unwrap_err(),
            Error::Expired { role: "root", .. }
        ));
    }

    /// Signs and places a new `targets` version listing `targets`, which
    /// `grants` never would, with new `index`, `snapshot` and `timestamp`
    /// versions. `index` is signed again, as `grants` does, so that every
    /// role the snapshot lists is one whose bytes it hashed.
    fn targets_raw(repo: &mut Repo, targets: Vec<(&str, tough::schema::Target)>) {
        use std::num::NonZeroU64;
        use tough::editor::RepositoryEditor;
        use tough::editor::targets::TargetsEditor;
        use tough::key_source::KeySource;
        use tough::{ExpirationEnforcement, RepositoryLoader, TargetName};
        use url::Url;

        let root = repo.root();
        let (metadata, snapshots) = (repo.metadata(), repo.snapshots());
        let work = repo.work();
        let later = Timestamp::now()
            .checked_add(SignedDuration::from_hours(24))
            .unwrap();
        let two = NonZeroU64::new(2).unwrap();
        run(async {
            let loaded = RepositoryLoader::new(
                &root,
                Url::from_directory_path(&metadata).unwrap(),
                Url::from_directory_path(&snapshots).unwrap(),
            )
            .expiration_enforcement(ExpirationEnforcement::Unsafe)
            .load()
            .await
            .unwrap();
            let index_dir = work.join("index");
            TargetsEditor::from_repo(loaded.clone(), "index")
                .unwrap()
                .version(two)
                .expires(later)
                .sign(&[Box::new(repo.keys.index.clone()) as Box<dyn KeySource>])
                .await
                .unwrap()
                .write(&index_dir, false)
                .await
                .unwrap();
            let mut editor = RepositoryEditor::from_repo(metadata.join("1.root.json"), loaded)
                .await
                .unwrap();
            editor
                .update_delegated_targets(
                    "index",
                    Url::from_directory_path(&index_dir).unwrap().as_str(),
                )
                .await
                .unwrap()
                .change_delegated_targets("targets")
                .unwrap()
                .clear_targets()
                .unwrap();
            for (name, target) in targets {
                editor
                    .add_target(TargetName::new(name).unwrap(), target)
                    .unwrap();
            }
            editor
                .targets_version(two)
                .unwrap()
                .targets_expires(later)
                .unwrap();
            editor
                .snapshot_version(two)
                .snapshot_expires(later)
                .timestamp_version(two)
                .timestamp_expires(later);
            let signed = editor
                .sign(&[
                    Box::new(repo.keys.targets.keys[0].clone()) as Box<dyn KeySource>,
                    Box::new(repo.keys.snapshot.clone()),
                    Box::new(repo.keys.timestamp.clone()),
                ])
                .await
                .unwrap();
            signed.write(work.join("out")).await.unwrap();
        });
        let files: Vec<(String, Vec<u8>)> = [
            "2.targets.json",
            "2.index.json",
            "2.snapshot.json",
            "timestamp.json",
        ]
        .iter()
        .map(|n| ((*n).to_owned(), fs::read(work.join("out").join(n)).unwrap()))
        .collect();
        repo.place(&files);
    }

    #[test]
    fn the_targets_role_must_list_the_grants_alone() {
        let own = |bytes: &[u8]| {
            let b3 = format!("blake3:{}", blake3::hash(bytes).to_hex());
            raw_target(bytes, &[("blake3", &b3)])
        };
        let g = own(GRANTS);
        for (targets, why) in [
            (
                vec![],
                "it lists 0 targets of its own, not the grants alone".to_owned(),
            ),
            (
                vec![("grants.json", g.clone()), ("x.json", g.clone())],
                "it lists 2 targets of its own, not the grants alone".to_owned(),
            ),
            (
                vec![("other.json", g.clone())],
                "it lists other.json, not grants.json".to_owned(),
            ),
            (
                vec![("grants.json", raw_target(GRANTS, &[]))],
                "grants.json has no blake3 text in its custom data".to_owned(),
            ),
            (
                vec![("grants.json", {
                    let mut t = g.clone();
                    t.hashes.sha256 = vec![0; 31].into();
                    t
                })],
                "grants.json's SHA-256 digest isn't 32 bytes".to_owned(),
            ),
            (
                vec![("grants.json", {
                    let mut t = g.clone();
                    t.length = (1 << 20) + 1;
                    t
                })],
                "grants.json is 1048577 bytes; a grants file is at most 1048576".to_owned(),
            ),
            (
                vec![("grants.json", {
                    let mut t = g.clone();
                    t.length += 1;
                    t
                })],
                format!(
                    "grants.json is {} bytes, but its target records {}",
                    GRANTS.len(),
                    GRANTS.len() + 1
                ),
            ),
            (
                vec![(
                    "grants.json",
                    raw_target(GRANTS, &[("blake3", "blake3:00")]),
                )],
                "grants.json's BLAKE3 digest isn't the one its target records".to_owned(),
            ),
        ] {
            let (mut repo, _) = repo();
            targets_raw(&mut repo, targets);
            assert_eq!(repo.load(Timestamp::now()).unwrap_err(), Error::Grants(why));
        }
        // A grants file of exactly the most bytes loads.
        let (mut repo, _) = repo();
        let most = vec![b' '; 1 << 20];
        let listed = grants_file(&repo.path, &most);
        targets_raw(&mut repo, vec![("grants.json", own(&most))]);
        let current = repo.load(Timestamp::now()).unwrap();
        assert_eq!((current.grants, current.grants_bytes), (listed, most));
    }

    #[test]
    fn a_snapshot_name_is_letters_digits_and_dashes_dots_and_underscores() {
        let (mut repo, _) = repo();
        for bad in ["", "a/b", "f1:00Z", "a b", "é", "a%3Ab"] {
            let next = index_file(&repo.path, bad, b"{}");
            let online = repo.online();
            let e = repo.publish(&online, &next).unwrap_err();
            assert_eq!(
                e.to_string(),
                format!("the index metadata: {bad:?} can't name a snapshot")
            );
        }
    }

    #[test]
    fn an_index_target_must_be_its_files_exact_length() {
        let (mut repo, _) = repo();
        let mut next = index_file(&repo.path, "20261206T164100Z", b"{}");
        next.length = 3;
        let online = repo.online();
        let e = repo.publish(&online, &next).unwrap_err();
        assert_eq!(
            e.to_string(),
            "the index metadata: 20261206T164100Z.index.json is 2 bytes, but its target records 3"
        );
        // A file that isn't there at all.
        next.length = 2;
        next.sha256 = [0; 32];
        let e = repo.publish(&online, &next).unwrap_err();
        assert!(matches!(e, Error::Tuf(_)), "{e}");
    }

    #[test]
    fn the_default_lifetimes_are_the_formats() {
        let days = |n: i64| SignedDuration::from_hours(24 * n);
        assert_eq!(
            Lifetimes::default(),
            Lifetimes {
                root: days(365),
                targets: days(365),
                index: days(30),
                snapshot: days(30),
                timestamp: days(7),
            }
        );
    }

    #[test]
    fn a_publish_may_skip_versions_but_never_go_back() {
        let (mut repo, _) = repo();
        let online = repo.online();
        let next = index_file(&repo.path, "20261206T164100Z", b"{}");
        for (versions, role) in [([1, 2], "index"), ([2, 1], "snapshot"), ([0, 5], "index")] {
            let e = repo.publish_as(&online, &next, versions).unwrap_err();
            assert!(
                e.to_string().contains(&format!("the new {role} version")),
                "{e}"
            );
        }
        let files = repo.publish_as(&online, &next, [5, 9]).unwrap();
        let names: Vec<&str> = files.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(names, ["5.index.json", "9.snapshot.json", "timestamp.json"]);
        repo.place(&files);
        assert_eq!(repo.load(Timestamp::now()).unwrap().versions, [5, 9, 2]);
    }

    #[test]
    fn an_index_file_publishes_whatever_its_digest_starts_with() {
        let (mut repo, _) = repo();
        let online = repo.online();
        let (mut letter, mut digit) = (false, false);
        for n in 0..64u32 {
            let next = index_file(
                &repo.path,
                &format!("20261206T17{:02}{:02}Z", n / 60, n % 60),
                format!("{{\"n\":{n}}}").as_bytes(),
            );
            // A name like `f3….20261206T170000Z.index.json` once read as a
            // URL with the scheme `f3…`.
            let files = repo.publish(&online, &next).unwrap();
            repo.place(&files);
            assert_eq!(repo.load(Timestamp::now()).unwrap().index, next);
            match next.file_name().as_bytes()[0] {
                b'a'..=b'f' => letter = true,
                _ => digit = true,
            }
            if letter && digit {
                return;
            }
        }
        panic!("64 index files all had digests starting with a digit, or all with a letter");
    }

    /// Signs and places a new `index` version listing `targets`, which
    /// `publish` never would, with new `snapshot` and `timestamp`
    /// versions, as `publish` does.
    fn publish_raw(repo: &mut Repo, targets: Vec<(&str, tough::schema::Target)>) {
        use std::num::NonZeroU64;
        use tough::editor::RepositoryEditor;
        use tough::editor::targets::TargetsEditor;
        use tough::key_source::KeySource;
        use tough::{ExpirationEnforcement, RepositoryLoader, TargetName};
        use url::Url;

        let root = repo.root();
        let (metadata, snapshots) = (repo.metadata(), repo.snapshots());
        let work = repo.work();
        let later = Timestamp::now()
            .checked_add(SignedDuration::from_hours(24))
            .unwrap();
        let two = NonZeroU64::new(2).unwrap();
        let keys = |k: &RoleKey| vec![Box::new(k.clone()) as Box<dyn KeySource>];
        run(async {
            let load = || {
                RepositoryLoader::new(
                    &root,
                    Url::from_directory_path(&metadata).unwrap(),
                    Url::from_directory_path(&snapshots).unwrap(),
                )
                .expiration_enforcement(ExpirationEnforcement::Unsafe)
                .load()
            };
            let mut index = TargetsEditor::from_repo(load().await.unwrap(), "index").unwrap();
            index.clear_targets().version(two).expires(later);
            for (name, target) in targets {
                index
                    .add_target(TargetName::new(name).unwrap(), target)
                    .unwrap();
            }
            let dir = work.join("index");
            index
                .sign(&keys(&repo.keys.index))
                .await
                .unwrap()
                .write(&dir, false)
                .await
                .unwrap();
            let mut editor =
                RepositoryEditor::from_repo(metadata.join("1.root.json"), load().await.unwrap())
                    .await
                    .unwrap();
            editor
                .update_delegated_targets("index", Url::from_directory_path(&dir).unwrap().as_str())
                .await
                .unwrap();
            editor
                .snapshot_version(two)
                .snapshot_expires(later)
                .timestamp_version(two)
                .timestamp_expires(later);
            let signed = editor
                .sign(&[
                    Box::new(repo.keys.snapshot.clone()) as Box<dyn KeySource>,
                    Box::new(repo.keys.timestamp.clone()),
                ])
                .await
                .unwrap();
            signed.write(work.join("out")).await.unwrap();
        });
        let files: Vec<(String, Vec<u8>)> = ["2.index.json", "2.snapshot.json", "timestamp.json"]
            .iter()
            .map(|n| ((*n).to_owned(), fs::read(work.join("out").join(n)).unwrap()))
            .collect();
        repo.place(&files);
    }

    /// The target `IndexTarget::of(snapshot, bytes)` would be, with `custom`
    /// as given.
    fn raw_target(bytes: &[u8], custom: &[(&str, &str)]) -> tough::schema::Target {
        let sha = digest(&SHA256, bytes);
        tough::schema::Target {
            length: bytes.len() as u64,
            hashes: tough::schema::Hashes {
                sha256: sha.as_ref().to_vec().into(),
                _extra: Default::default(),
            },
            custom: custom
                .iter()
                .map(|(k, v)| ((*k).to_owned(), serde_json::Value::String((*v).to_owned())))
                .collect(),
            _extra: Default::default(),
        }
    }

    #[test]
    fn the_index_role_must_list_one_index_file_of_the_formats_kind() {
        let s = "20261206T170000Z";
        let good = [("blake3", "blake3:00"), ("snapshot", s)];
        let name = format!("{s}.index.json");
        for (targets, why) in [
            (
                vec![
                    (name.as_str(), raw_target(b"{}", &good)),
                    ("x.index.json", raw_target(b"{}", &good)),
                ],
                "it lists 2 index files, not one".to_owned(),
            ),
            (
                vec![(name.as_str(), raw_target(b"{}", &[("snapshot", s)]))],
                format!("{name} has no blake3 text in its custom data"),
            ),
            (
                vec![("x.index.json", raw_target(b"{}", &good))],
                format!("x.index.json names snapshot {s}"),
            ),
            (
                vec![(name.as_str(), {
                    let mut t = raw_target(b"{}", &good);
                    t.length = (1 << 20) + 1;
                    t
                })],
                format!("{name} is 1048577 bytes; an index file is at most 1048576"),
            ),
            (
                vec![(name.as_str(), {
                    let mut t = raw_target(b"{}", &good);
                    t.hashes.sha256 = vec![0; 31].into();
                    t
                })],
                format!("{name}'s SHA-256 digest isn't 32 bytes"),
            ),
        ] {
            let (mut repo, _) = repo();
            publish_raw(&mut repo, targets);
            assert_eq!(repo.load(Timestamp::now()).unwrap_err(), Error::Index(why));
        }
        // An index file of exactly the most bytes loads, and only with
        // its own BLAKE3 digest.
        let most = vec![b' '; 1 << 20];
        let blake3 = format!("blake3:{}", blake3::hash(&most).to_hex());
        let load = |custom: &[(&str, &str)]| {
            let (mut repo, _) = repo();
            let target = raw_target(&most, custom);
            let file = format!("{}.{name}", hex(target.hashes.sha256.as_ref()));
            fs::write(repo.snapshots().join(file), &most).unwrap();
            publish_raw(&mut repo, vec![(name.as_str(), target)]);
            repo.load(Timestamp::now())
        };
        assert_eq!(
            load(&good).unwrap_err(),
            Error::Index(format!(
                "{name}'s BLAKE3 digest isn't the one its target records"
            ))
        );
        let own = [("blake3", blake3.as_str()), ("snapshot", s)];
        assert_eq!(load(&own).unwrap().bytes, most);
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// Signs `role` alone with `key`, as TUF's metadata file.
    fn signed<T: tough::schema::Role>(role: T, key: &RoleKey) -> Vec<u8> {
        use tough::schema::{Signature, Signed};
        use tough::sign::Sign;
        let canonical = role.canonical_form().unwrap();
        let sig = run(Sign::sign(
            key,
            &canonical,
            &aws_lc_rs::rand::SystemRandom::new(),
        ))
        .unwrap();
        let keyid = key.tuf_key().key_id().unwrap();
        serde_json::to_vec_pretty(&Signed {
            signed: role,
            signatures: vec![Signature {
                keyid,
                sig: sig.into(),
            }],
        })
        .unwrap()
    }

    /// Makes a snapshot or timestamp entry describe `bytes`.
    fn metafile(meta: &mut tough::schema::Metafile, bytes: &[u8]) {
        meta.length = Some(bytes.len() as u64);
        meta.hashes = Some(tough::schema::Hashes {
            sha256: digest(&SHA256, bytes).as_ref().to_vec().into(),
            _extra: Default::default(),
        });
    }

    #[test]
    fn what_is_signed_is_checked_against_the_files_clients_read() {
        use tough::schema::{Signed, Snapshot, Timestamp as TufTimestamp};
        // A valid repository whose `targets.json` isn't laid out as
        // `tough` writes it: the same signed metadata, compact.
        let (mut repo, _) = repo();
        let m = repo.metadata();
        let stored: serde_json::Value =
            serde_json::from_slice(&fs::read(m.join("1.targets.json")).unwrap()).unwrap();
        let compact = serde_json::to_vec(&stored).unwrap();
        assert_ne!(compact, fs::read(m.join("1.targets.json")).unwrap());
        fs::write(m.join("1.targets.json"), &compact).unwrap();
        let mut snapshot: Signed<Snapshot> =
            serde_json::from_slice(&fs::read(m.join("1.snapshot.json")).unwrap()).unwrap();
        metafile(
            snapshot.signed.meta.get_mut("targets.json").unwrap(),
            &compact,
        );
        let snapshot = signed(snapshot.signed, &repo.keys.snapshot);
        fs::write(m.join("1.snapshot.json"), &snapshot).unwrap();
        let mut timestamp: Signed<TufTimestamp> =
            serde_json::from_slice(&fs::read(m.join("timestamp.json")).unwrap()).unwrap();
        metafile(
            timestamp.signed.meta.get_mut("snapshot.json").unwrap(),
            &snapshot,
        );
        fs::write(
            m.join("timestamp.json"),
            signed(timestamp.signed, &repo.keys.timestamp),
        )
        .unwrap();
        repo.load(Timestamp::now()).unwrap();
        // `tough` hashes its own copy of `targets.json` into the new
        // snapshot, which no client would match with the stored file: the
        // publish is refused, and nothing is returned to write.
        let next = index_file(&repo.path, "20261206T170000Z", b"{}");
        let online = repo.online();
        let e = repo.publish(&online, &next).unwrap_err();
        assert!(matches!(e, Error::Tuf(_)), "{e}");
        assert!(e.to_string().contains("targets.json"), "{e}");
        // A change of grants signs `targets` again, so it can mend this.
        let grants = grants_file(&repo.path, b"{\"grants\":2}");
        let keys = repo.grant_keys();
        let files = repo
            .grant(&keys, &grants, [2, 2, 2], Timestamp::now())
            .unwrap();
        repo.place(&files);
        let files = repo.publish(&online, &next).unwrap();
        repo.place(&files);
        assert_eq!(repo.load(Timestamp::now()).unwrap().index, next);
    }
}
