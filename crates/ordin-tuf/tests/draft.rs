// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! The offline roles signed one key at a time (ORD-311): a draft of the
//! next root or `targets` is made without any offline key, signed by each
//! key holder until it meets its threshold, and applied with the online
//! keys; a host following the repository from its first root takes every
//! step.

#[cfg(test)]
mod draft {
    use std::fs;
    use std::num::NonZeroU64;
    use std::path::PathBuf;

    use jiff::{SignedDuration, Timestamp};
    use ordin_sign::{PublicKey, RolePublicKey, SecretKey};
    use ordin_tuf::{
        Applied, Contents, Draft, Drafts, Error, Freshness, GrantKeys, GrantsTarget, IndexTarget,
        InitKeys, Lifetimes, Location, MAX_DRAFT, MAX_ROLE_KEYS, OfflineKeys, OnlineKeys, RoleKey,
        RootChange, RootPin, Signers, Source, apply, check_grant_keys, check_init_keys,
        check_online_keys, draft_root, draft_targets, init, inspect, inspect_applying, publish,
        refresh,
    };
    use serde_json::Value;

    fn key() -> RoleKey {
        RoleKey::new(SecretKey::generate().unwrap())
    }

    fn keys(n: usize) -> Vec<RoleKey> {
        (0..n).map(|_| key()).collect()
    }

    fn public(keys: &[RoleKey]) -> Vec<RolePublicKey> {
        keys.iter().map(RoleKey::public_key).collect()
    }

    /// The Ed25519 public key of `key`, which an online role's must have.
    fn ed(key: &RoleKey) -> PublicKey {
        let RolePublicKey::Ed25519(public) = key.public_key() else {
            panic!("{key:?} isn't Ed25519")
        };
        public
    }

    fn n(v: u64) -> NonZeroU64 {
        NonZeroU64::new(v).unwrap()
    }

    fn run<F: std::future::Future>(f: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap()
            .block_on(f)
    }

    const GRANTS: &[u8] = b"{\"grants\":1}";
    const FIRST: &[u8] = b"{\"first\":1}";

    /// A repository, its keys, and a host following it.
    struct Repo {
        _dir: tempfile::TempDir,
        path: PathBuf,
        root: Vec<RoleKey>,
        targets: Vec<RoleKey>,
        online: OnlineKeys,
        work: usize,
        snapshots: usize,
    }

    impl Repo {
        /// A repository whose root has `count` keys, `threshold` of which
        /// must sign, made with `life`.
        fn with(count: usize, threshold: u64, life: &Lifetimes) -> Self {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().to_path_buf();
            let mut repo = Self {
                _dir: dir,
                path,
                root: keys(count),
                targets: keys(1),
                online: OnlineKeys {
                    index: key(),
                    snapshot: key(),
                    timestamp: key(),
                },
                work: 0,
                snapshots: 0,
            };
            fs::create_dir_all(repo.metadata()).unwrap();
            fs::create_dir_all(repo.snapshots()).unwrap();
            let first = repo.index_file("20261206T164012Z", FIRST);
            let grants = repo.grants_file(GRANTS);
            let work = repo.work();
            let init_keys = InitKeys {
                root: OfflineKeys {
                    keys: repo.root.clone(),
                    threshold: n(threshold),
                },
                targets: OfflineKeys::one(repo.targets[0].clone()),
                index: repo.online.index.clone(),
                snapshot: repo.online.snapshot.clone(),
                timestamp: repo.online.timestamp.clone(),
            };
            let signed = run(init(
                &work,
                &init_keys,
                &first,
                &grants,
                &repo.snapshots(),
                Timestamp::now(),
                life,
            ))
            .unwrap();
            repo.place(&signed.files);
            repo
        }
        fn new(count: usize, threshold: u64) -> Self {
            Self::with(count, threshold, &Lifetimes::default())
        }
        fn metadata(&self) -> PathBuf {
            self.path.join("metadata")
        }
        fn snapshots(&self) -> PathBuf {
            self.path.join("snapshots")
        }
        fn work(&mut self) -> PathBuf {
            self.work += 1;
            let dir = self.path.join(format!("work-{}", self.work));
            fs::create_dir(&dir).unwrap();
            dir
        }
        fn place(&self, files: &[(String, Vec<u8>)]) {
            for (name, bytes) in files {
                fs::write(self.metadata().join(name), bytes).unwrap();
            }
        }
        fn index_file(&self, snapshot: &str, bytes: &[u8]) -> IndexTarget {
            let target = IndexTarget::of(snapshot, bytes);
            fs::write(self.snapshots().join(target.file_name()), bytes).unwrap();
            target
        }
        fn grants_file(&self, bytes: &[u8]) -> GrantsTarget {
            let target = GrantsTarget::of(bytes);
            fs::write(self.snapshots().join(target.file_name()), bytes).unwrap();
            target
        }
        fn first_root(&self) -> Vec<u8> {
            fs::read(self.metadata().join("1.root.json")).unwrap()
        }
        fn with_at<T>(&self, f: impl FnOnce(&Location<'_>) -> T) -> T {
            let (metadata, snapshots, root) =
                (self.metadata(), self.snapshots(), self.first_root());
            f(&Location {
                metadata: &metadata,
                snapshots: &snapshots,
                root: &root,
            })
        }
        fn draft_root(&self, change: &RootChange) -> Result<Draft, Error> {
            self.with_at(|at| {
                run(draft_root(
                    at,
                    change,
                    Timestamp::now(),
                    &Lifetimes::default(),
                ))
            })
        }
        /// Drafts the next `targets`, listing `grants` and delegating to
        /// `index`.
        fn draft_targets(&self, grants: &[u8], index: Option<&PublicKey>) -> Result<Draft, Error> {
            let target = self.grants_file(grants);
            let number = self.with_at(|at| run(inspect(at))).unwrap().targets_version + 1;
            self.with_at(|at| {
                run(draft_targets(
                    at,
                    &target,
                    index,
                    number,
                    Timestamp::now(),
                    &Lifetimes::default(),
                ))
            })
        }
        /// Applies `drafts` with `online`, at the next versions, and
        /// writes the files.
        fn apply(&mut self, drafts: Drafts<'_>, online: &OnlineKeys) -> Result<Applied, Error> {
            self.apply_with(drafts, online, Timestamp::now(), &Lifetimes::default())
        }
        fn apply_with(
            &mut self,
            drafts: Drafts<'_>,
            online: &OnlineKeys,
            now: Timestamp,
            life: &Lifetimes,
        ) -> Result<Applied, Error> {
            let current = self.with_at(|at| run(inspect_applying(at, drafts)))?;
            let work = self.work();
            let applied = self.with_at(|at| {
                run(apply(
                    &work,
                    at,
                    drafts,
                    online,
                    [current.versions[0] + 1, current.versions[1] + 1],
                    now,
                    life,
                ))
            })?;
            self.place(&applied.files.files);
            Ok(applied)
        }
        /// Publishes a new snapshot with `online`.
        fn publish(&mut self, online: &OnlineKeys) -> Result<(), Error> {
            self.snapshots += 1;
            let name = format!("20261207T0000{:02}Z", self.snapshots);
            let next = self.index_file(&name, name.as_bytes());
            let current = self.with_at(|at| run(inspect(at))).unwrap();
            let work = self.work();
            let signed = self.with_at(|at| {
                run(publish(
                    &work,
                    at,
                    online,
                    &next,
                    [current.versions[0] + 1, current.versions[1] + 1],
                    Timestamp::now(),
                    &Lifetimes::default(),
                ))
            })?;
            self.place(&signed.files);
            Ok(())
        }
        /// A host's refresh, trusting the first root, with its state kept
        /// across calls.
        fn refresh(&self) -> Result<ordin_tuf::Verified, Error> {
            let source = Source::local(&self.metadata(), &self.snapshots()).unwrap();
            run(refresh(
                &source,
                &self.path.join("state"),
                &RootPin::of(&self.first_root()),
                Freshness::Enforce,
            ))
        }
    }

    fn signed(mut draft: Draft, by: &[&RoleKey]) -> Draft {
        for key in by {
            draft.sign(key, Timestamp::now()).unwrap();
        }
        draft
    }

    fn root_of(draft: &Draft) -> &ordin_tuf::RootKeys {
        match draft.contents() {
            Contents::Root(keys) => keys,
            Contents::Targets(_) => panic!("a targets draft"),
        }
    }

    fn only_root(draft: &Draft) -> Drafts<'_> {
        Drafts {
            root: Some(draft),
            targets: None,
        }
    }

    fn only_targets(draft: &Draft) -> Drafts<'_> {
        Drafts {
            root: None,
            targets: Some(draft),
        }
    }

    #[test]
    fn a_repository_can_start_with_a_threshold_of_root_keys() {
        let repo = Repo::new(3, 2);
        let verified = repo.refresh().unwrap();
        assert_eq!(verified.versions().root, 1);
        let draft = repo.draft_root(&RootChange::default()).unwrap();
        let keys = root_of(&draft);
        assert_eq!(keys.root.keys, public(&repo.root));
        assert_eq!(keys.root.threshold, n(2));
        assert_eq!(keys.targets.keys, public(&repo.targets));
        assert_eq!(keys.snapshot, ed(&repo.online.snapshot));
        assert_eq!(keys.timestamp, ed(&repo.online.timestamp));
    }

    #[test]
    fn a_new_root_needs_a_threshold_of_the_old_keys_and_of_its_own() {
        let mut repo = Repo::new(3, 2);
        let next = keys(3);
        let change = RootChange {
            root: Some(public(&next)),
            ..RootChange::default()
        };
        let draft = repo.draft_root(&change).unwrap();
        assert_eq!((draft.role(), draft.version()), ("root", 2));
        assert_eq!(draft.signature_count(), 0);
        // The draft reads back exactly, and travels as bytes.
        let bytes = draft.to_bytes().unwrap();
        assert_eq!(Draft::from_bytes(&bytes).unwrap(), draft);

        let refused = |repo: &mut Repo, draft: &Draft| {
            let e = repo
                .apply(only_root(draft), &repo.online.clone())
                .unwrap_err();
            assert!(
                matches!(&e, Error::Keys(why) if why.contains("isn't signed by enough keys")),
                "{e}"
            );
        };
        // One old key of two, and none of the new.
        let one_old = signed(draft.clone(), &[&repo.root[0]]);
        refused(&mut repo, &one_old);
        // Two old keys, one new of two.
        let old_only = signed(one_old.clone(), &[&repo.root[1], &next[0]]);
        refused(&mut repo, &old_only);
        // Two new keys, one old of two.
        let new_only = signed(draft.clone(), &[&repo.root[2], &next[0], &next[1]]);
        refused(&mut repo, &new_only);
        // A signature over other content counts for nothing.
        let mut other = repo.draft_root(&RootChange::default()).unwrap();
        other = signed(other, &[&repo.root[0], &repo.root[1]]);
        let mut value: Value = serde_json::from_slice(&old_only.to_bytes().unwrap()).unwrap();
        value["signatures"] = serde_json::from_slice::<Value>(&other.to_bytes().unwrap()).unwrap()
            ["signatures"]
            .clone();
        let forged = Draft::from_bytes(&written(&value)).unwrap();
        refused(&mut repo, &forged);
        assert_eq!(repo.refresh().unwrap().versions().root, 1);

        // Two old and two new, in any order.
        let full = signed(old_only, &[&next[2]]);
        let applied = repo.apply(only_root(&full), &repo.online.clone()).unwrap();
        assert_eq!(applied.root, [1, 2]);
        assert_eq!(applied.targets, [1, 1]);
        assert_eq!(applied.files.files[0].0, "2.root.json");
        assert_eq!(applied.files.files.last().unwrap().0, "timestamp.json");
        assert_eq!(
            fs::read(repo.metadata().join("2.root.json")).unwrap(),
            full.to_bytes().unwrap()
        );
        let verified = repo.refresh().unwrap();
        assert_eq!(verified.versions().root, 2);
        // The old root keys no longer sign a root.
        let draft = repo.draft_root(&RootChange::default()).unwrap();
        let stale = signed(
            draft.clone(),
            &[&repo.root[0], &repo.root[1], &repo.root[2]],
        );
        refused(&mut repo, &stale);
        let renewed = signed(draft, &[&next[0], &next[1]]);
        repo.apply(only_root(&renewed), &repo.online.clone())
            .unwrap();
        assert_eq!(repo.refresh().unwrap().versions().root, 3);
        repo.publish(&repo.online.clone()).unwrap();
        assert!(repo.refresh().is_ok());
    }

    #[test]
    fn signatures_are_kept_in_key_order_whoever_signs_first() {
        let repo = Repo::new(3, 2);
        let draft = repo.draft_root(&RootChange::default()).unwrap();
        let a = signed(
            draft.clone(),
            &[&repo.root[0], &repo.root[1], &repo.root[2]],
        );
        let b = signed(
            draft.clone(),
            &[&repo.root[2], &repo.root[0], &repo.root[1]],
        );
        assert_eq!(a.to_bytes().unwrap(), b.to_bytes().unwrap());
        assert!(a.signed_by(&repo.root[1].public_key()).unwrap());
        assert!(!draft.signed_by(&repo.root[1].public_key()).unwrap());
        // A key signs once.
        let mut twice = a;
        let e = twice.sign(&repo.root[0], Timestamp::now()).unwrap_err();
        assert!(
            matches!(&e, Error::Keys(why) if why.contains("signed with")),
            "{e}"
        );
        assert_eq!(twice.signature_count(), 3);
        // An expired draft isn't signed.
        let mut late = draft;
        let e = late
            .sign(&repo.root[0], late.expires() + SignedDuration::from_secs(1))
            .unwrap_err();
        assert!(
            matches!(&e, Error::Draft(why) if why.contains("expired")),
            "{e}"
        );
        late.sign(&repo.root[0], late.expires() - SignedDuration::from_secs(1))
            .unwrap();
    }

    #[test]
    fn online_keys_are_rotated_by_a_new_root() {
        let mut repo = Repo::new(1, 1);
        repo.refresh().unwrap();
        let online = OnlineKeys {
            index: repo.online.index.clone(),
            snapshot: key(),
            timestamp: key(),
        };
        let change = RootChange {
            snapshot: Some(ed(&online.snapshot)),
            timestamp: Some(ed(&online.timestamp)),
            ..RootChange::default()
        };
        let draft = signed(repo.draft_root(&change).unwrap(), &[&repo.root[0]]);
        // The old online keys can't sign under the new root.
        let e = repo
            .apply(only_root(&draft), &repo.online.clone())
            .unwrap_err();
        assert!(
            matches!(&e, Error::Keys(why) if why.contains("snapshot key given isn't one the repository trusts")),
            "{e}"
        );
        let applied = repo.apply(only_root(&draft), &online).unwrap();
        assert_eq!(applied.versions, [2, 2, 2]);
        let verified = repo.refresh().unwrap();
        assert_eq!(verified.versions().timestamp, 2);
        // Publishing goes on with the new keys only.
        assert!(repo.publish(&repo.online.clone()).is_err());
        repo.publish(&online).unwrap();
        assert_eq!(repo.refresh().unwrap().versions().snapshot, 3);
    }

    #[test]
    fn a_targets_draft_changes_the_grants_and_the_index_key() {
        let mut repo = Repo::new(1, 1);
        repo.refresh().unwrap();
        let index = key();
        let grants = b"{\"grants\":2}";
        let draft = repo.draft_targets(grants, Some(&ed(&index))).unwrap();
        assert_eq!((draft.role(), draft.version()), ("targets", 2));
        let Contents::Targets(layout) = draft.contents() else {
            panic!("a root draft");
        };
        assert_eq!(layout.grants, GrantsTarget::of(grants));
        assert_eq!(layout.index, ed(&index));
        let online = OnlineKeys {
            index,
            ..repo.online.clone()
        };
        // Unsigned, it is refused.
        let e = repo.apply(only_targets(&draft), &online).unwrap_err();
        assert!(
            matches!(&e, Error::Keys(why) if why.contains("isn't signed by enough keys")),
            "{e}"
        );
        // A root key isn't a targets key.
        let wrong = signed(draft.clone(), &[&repo.root[0]]);
        assert!(repo.apply(only_targets(&wrong), &online).is_err());
        let draft = signed(draft, &[&repo.targets[0]]);
        // The old index key can't sign under the new delegation.
        let e = repo
            .apply(only_targets(&draft), &repo.online.clone())
            .unwrap_err();
        assert!(
            matches!(&e, Error::Keys(why) if why.contains("index key given isn't one the repository trusts")),
            "{e}"
        );
        let applied = repo.apply(only_targets(&draft), &online).unwrap();
        assert_eq!(applied.targets, [1, 2]);
        assert_eq!(applied.root, [1, 1]);
        assert_eq!(applied.grants, GrantsTarget::of(grants));
        let verified = repo.refresh().unwrap();
        assert_eq!(verified.versions().targets, 2);
        assert_eq!(run(verified.current()).unwrap().grants_bytes, grants);
        repo.publish(&online).unwrap();
        assert!(repo.refresh().is_ok());
        // The same draft can't be applied twice.
        let e = repo.apply(only_targets(&draft), &online).unwrap_err();
        assert!(
            matches!(&e, Error::Draft(why) if why.contains("version 2 already")),
            "{e}"
        );
    }

    #[test]
    fn new_targets_keys_need_a_targets_draft_signed_with_them() {
        let mut repo = Repo::new(1, 1);
        repo.refresh().unwrap();
        let next = keys(2);
        let change = RootChange {
            targets: Some(public(&next)),
            targets_threshold: Some(n(2)),
            ..RootChange::default()
        };
        let root = signed(repo.draft_root(&change).unwrap(), &[&repo.root[0]]);
        let e = repo
            .apply(only_root(&root), &repo.online.clone())
            .unwrap_err();
        assert!(
            matches!(&e, Error::Keys(why) if why.contains("targets metadata, by the targets keys of the root in effect")),
            "{e}"
        );
        let targets = repo.draft_targets(GRANTS, None).unwrap();
        // The old targets key no longer counts, and one new key of two
        // is too few.
        let old = signed(targets.clone(), &[&repo.targets[0], &next[0]]);
        let both = Drafts {
            root: Some(&root),
            targets: Some(&old),
        };
        assert!(repo.apply(both, &repo.online.clone()).is_err());
        let new = signed(targets, &[&next[1], &next[0]]);
        let both = Drafts {
            root: Some(&root),
            targets: Some(&new),
        };
        let applied = repo.apply(both, &repo.online.clone()).unwrap();
        assert_eq!((applied.root, applied.targets), ([1, 2], [1, 2]));
        let names: Vec<&str> = applied
            .files
            .files
            .iter()
            .map(|(n, _)| n.as_str())
            .collect();
        assert_eq!(
            names,
            [
                "2.root.json",
                "2.targets.json",
                "2.index.json",
                "2.snapshot.json",
                "timestamp.json"
            ]
        );
        let verified = repo.refresh().unwrap();
        assert_eq!(
            (verified.versions().root, verified.versions().targets),
            (2, 2)
        );
    }

    #[test]
    fn an_expired_root_and_targets_are_renewed_by_drafts() {
        let short = Lifetimes {
            root: SignedDuration::from_secs(2),
            targets: SignedDuration::from_secs(2),
            ..Lifetimes::default()
        };
        let mut repo = Repo::with(1, 1, &short);
        std::thread::sleep(std::time::Duration::from_millis(2100));
        assert!(matches!(repo.refresh().unwrap_err(), Error::Stale { .. }));
        let root = signed(
            repo.draft_root(&RootChange::default()).unwrap(),
            &[&repo.root[0]],
        );
        // The root alone leaves targets expired.
        let e = repo
            .apply(only_root(&root), &repo.online.clone())
            .unwrap_err();
        assert!(e.to_string().contains("xpired"), "{e}");
        let targets = signed(
            repo.draft_targets(GRANTS, None).unwrap(),
            &[&repo.targets[0]],
        );
        let both = Drafts {
            root: Some(&root),
            targets: Some(&targets),
        };
        repo.apply(both, &repo.online.clone()).unwrap();
        let verified = repo.refresh().unwrap();
        assert_eq!(
            (verified.versions().root, verified.versions().targets),
            (2, 2)
        );
    }

    #[test]
    fn a_root_already_in_place_with_the_same_bytes_is_done() {
        let mut repo = Repo::new(1, 1);
        let draft = signed(
            repo.draft_root(&RootChange::default()).unwrap(),
            &[&repo.root[0]],
        );
        // An interrupted apply wrote the root, and nothing after it.
        fs::write(
            repo.metadata().join("2.root.json"),
            draft.to_bytes().unwrap(),
        )
        .unwrap();
        let applied = repo.apply(only_root(&draft), &repo.online.clone()).unwrap();
        assert_eq!(applied.root, [2, 2]);
        assert!(applied.files.files.iter().all(|(n, _)| n != "2.root.json"));
        assert_eq!(repo.refresh().unwrap().versions().root, 2);
        // Once a later root is in place, the older one is refused; the
        // current one applied again only signs the online roles anew.
        let other = signed(
            repo.draft_root(&RootChange::default()).unwrap(),
            &[&repo.root[0]],
        );
        repo.apply(only_root(&other), &repo.online.clone()).unwrap();
        let e = repo
            .apply(only_root(&draft), &repo.online.clone())
            .unwrap_err();
        assert!(
            matches!(&e, Error::Draft(why) if why.contains("is the next version")),
            "{e}"
        );
        let again = repo.apply(only_root(&other), &repo.online.clone()).unwrap();
        assert_eq!(again.root, [3, 3]);
        assert_eq!(repo.refresh().unwrap().versions().root, 3);
        // Another root of the current version is refused.
        let mut forged: Value = serde_json::from_slice(&draft.to_bytes().unwrap()).unwrap();
        forged["signed"]["version"] = 3.into();
        let forged = Draft::from_bytes(&written(&forged)).unwrap();
        let e = repo
            .apply(only_root(&forged), &repo.online.clone())
            .unwrap_err();
        assert!(
            matches!(&e, Error::Draft(why) if why.contains("is the next version")),
            "{e}"
        );
    }

    #[test]
    fn an_apply_interrupted_after_a_root_that_rotates_online_keys_is_finished_again() {
        let mut repo = Repo::new(1, 1);
        repo.refresh().unwrap();
        let online = OnlineKeys {
            index: repo.online.index.clone(),
            snapshot: key(),
            timestamp: key(),
        };
        let change = RootChange {
            snapshot: Some(ed(&online.snapshot)),
            timestamp: Some(ed(&online.timestamp)),
            ..RootChange::default()
        };
        let draft = signed(repo.draft_root(&change).unwrap(), &[&repo.root[0]]);
        // An interrupted apply wrote the new root, and nothing after it:
        // the timestamp before doesn't verify under it.
        fs::write(
            repo.metadata().join("2.root.json"),
            draft.to_bytes().unwrap(),
        )
        .unwrap();
        assert!(repo.with_at(|at| run(inspect(at))).is_err());
        assert!(repo.refresh().is_err());
        // Nothing else is drafted until it is finished.
        assert!(repo.draft_root(&RootChange::default()).is_err());
        // Another root of that version, not the one in place, isn't
        // applied over it.
        let mut changed: Value = serde_json::from_slice(&draft.to_bytes().unwrap()).unwrap();
        changed["signed"]["expires"] = "2099-01-01T00:00:00Z".into();
        let changed = Draft::from_bytes(&written(&changed)).unwrap();
        assert!(matches!(
            repo.apply(only_root(&changed), &online).unwrap_err(),
            Error::Tuf(_)
        ));
        // Without the root draft, the repository still doesn't load.
        assert!(repo.apply(Drafts::default(), &online).is_err());
        // The same apply again finishes it.
        let applied = repo.apply(only_root(&draft), &online).unwrap();
        assert_eq!((applied.root, applied.versions), ([1, 2], [2, 2, 2]));
        assert_eq!(repo.refresh().unwrap().versions().root, 2);
        repo.publish(&online).unwrap();
    }

    /// The keys checks run before anything is written (ORD-303).
    #[test]
    fn keys_are_checked_before_anything_is_signed() {
        // Init: each role its own keys, each threshold met.
        let fresh = |targets: OfflineKeys| InitKeys {
            root: OfflineKeys::one(key()),
            targets,
            index: key(),
            snapshot: key(),
            timestamp: key(),
        };
        check_init_keys(&fresh(OfflineKeys::one(key()))).unwrap();
        let shared = fresh(OfflineKeys::one(key()));
        let twice = InitKeys {
            snapshot: shared.timestamp.clone(),
            ..shared
        };
        let e = check_init_keys(&twice).unwrap_err();
        assert!(e.to_string().contains("already another role's key"), "{e}");
        let e = check_init_keys(&fresh(OfflineKeys {
            keys: vec![key()],
            threshold: n(2),
        }))
        .unwrap_err();
        assert!(e.to_string().contains("needs 2 signatures"), "{e}");

        // Online keys: only the ones trusted.
        let mut repo = Repo::new(1, 1);
        repo.with_at(|at| run(check_online_keys(at, &repo.online)))
            .unwrap();
        let wrong = OnlineKeys {
            snapshot: key(),
            ..repo.online.clone()
        };
        let e = repo
            .with_at(|at| run(check_online_keys(at, &wrong)))
            .unwrap_err();
        assert!(
            matches!(&e, Error::Keys(w) if w.contains("snapshot key given")),
            "{e}"
        );

        // Grants: targets keys trusted, each once, at least the threshold.
        let targets = keys(3);
        let change = RootChange {
            targets: Some(public(&targets)),
            targets_threshold: Some(n(2)),
            ..RootChange::default()
        };
        let root = signed(repo.draft_root(&change).unwrap(), &[&repo.root[0]]);
        let listed = signed(
            repo.draft_targets(GRANTS, None).unwrap(),
            &[&targets[0], &targets[2]],
        );
        repo.apply(
            Drafts {
                root: Some(&root),
                targets: Some(&listed),
            },
            &repo.online.clone(),
        )
        .unwrap();
        let grant_keys = |given: &[&RoleKey]| GrantKeys {
            targets: given.iter().map(|k| (*k).clone()).collect(),
            index: repo.online.index.clone(),
            snapshot: repo.online.snapshot.clone(),
            timestamp: repo.online.timestamp.clone(),
        };
        let check = |keys: &GrantKeys| repo.with_at(|at| run(check_grant_keys(at, keys)));
        check(&grant_keys(&[&targets[0], &targets[1]])).unwrap();
        check(&grant_keys(&[&targets[2], &targets[0], &targets[1]])).unwrap();
        for (given, why) in [
            (
                vec![&targets[1]],
                "the targets role needs 2 signatures; 1 targets key was given",
            ),
            (
                Vec::new(),
                "the targets role needs 2 signatures; 0 targets keys were given",
            ),
            (vec![&targets[1], &targets[1]], "is given twice"),
            (
                vec![&targets[1], &repo.targets[0]],
                "the targets key given isn't one the repository trusts for targets",
            ),
        ] {
            let e = check(&grant_keys(&given)).unwrap_err();
            assert!(
                matches!(&e, Error::Keys(w) if w.contains(why)),
                "{e} / {why}"
            );
        }
        let e = check(&GrantKeys {
            index: key(),
            ..grant_keys(&[&targets[0], &targets[1]])
        })
        .unwrap_err();
        assert!(
            matches!(&e, Error::Keys(w) if w.contains("index key given")),
            "{e}"
        );
    }

    #[test]
    fn the_online_versions_go_up() {
        let mut repo = Repo::new(1, 1);
        let draft = signed(
            repo.draft_root(&RootChange::default()).unwrap(),
            &[&repo.root[0]],
        );
        for (versions, role) in [([1, 2], "index"), ([2, 1], "snapshot")] {
            let work = repo.work();
            let e = repo
                .with_at(|at| {
                    run(apply(
                        &work,
                        at,
                        only_root(&draft),
                        &repo.online,
                        versions,
                        Timestamp::now(),
                        &Lifetimes::default(),
                    ))
                })
                .unwrap_err();
            assert_eq!(
                e.to_string(),
                format!("TUF metadata: the new {role} version, 1, isn't above the current one, 1"),
            );
        }
    }

    #[test]
    fn a_draft_follows_the_formats_rules_for_its_roles() {
        let repo = Repo::new(2, 1);
        let keys_of = |count| Some(public(&keys(count)));
        for (change, why) in [
            (
                RootChange {
                    root_threshold: Some(n(3)),
                    ..RootChange::default()
                },
                "needs 3 signatures, but has only 2 keys",
            ),
            (
                RootChange {
                    root: Some(Vec::new()),
                    ..RootChange::default()
                },
                "root role has 0 keys; it needs 1 to 16",
            ),
            (
                RootChange {
                    targets: keys_of(MAX_ROLE_KEYS + 1),
                    ..RootChange::default()
                },
                "targets role has 17 keys",
            ),
            (
                RootChange {
                    targets: Some(vec![repo.root[0].public_key()]),
                    ..RootChange::default()
                },
                "already another role's key",
            ),
            (
                RootChange {
                    root: Some(vec![repo.root[0].public_key(), repo.root[0].public_key()]),
                    ..RootChange::default()
                },
                "root role lists one key twice",
            ),
            (
                RootChange {
                    timestamp: Some(ed(&repo.online.snapshot)),
                    ..RootChange::default()
                },
                "already another role's key",
            ),
            (
                RootChange {
                    snapshot: Some(ed(&repo.online.index)),
                    ..RootChange::default()
                },
                "index key is already another role's key",
            ),
        ] {
            let e = repo.draft_root(&change).unwrap_err();
            assert!(e.to_string().contains(why), "{e} / {why}");
        }
        let e = repo
            .draft_targets(GRANTS, Some(&ed(&repo.targets[0])))
            .unwrap_err();
        assert!(e.to_string().contains("index key is already"), "{e}");
        // 16 keys is the most.
        let most = RootChange {
            root: keys_of(MAX_ROLE_KEYS),
            root_threshold: Some(n(16)),
            ..RootChange::default()
        };
        let draft = repo.draft_root(&most).unwrap();
        assert_eq!(
            root_of(&draft).root,
            Signers {
                keys: most.root.unwrap(),
                threshold: n(16)
            }
        );
    }

    /// `value` written as Ordin writes a draft.
    fn written(value: &Value) -> Vec<u8> {
        let mut bytes = serde_json::to_vec_pretty(value).unwrap();
        bytes.push(b'\n');
        bytes
    }

    /// `draft`'s JSON, changed by `f`, read back.
    fn edited(draft: &Draft, f: impl FnOnce(&mut Value)) -> Result<Draft, Error> {
        let mut value: Value = serde_json::from_slice(&draft.to_bytes().unwrap()).unwrap();
        f(&mut value);
        Draft::from_bytes(&written(&value))
    }

    #[test]
    fn a_draft_is_read_strictly() {
        let repo = Repo::new(2, 1);
        let root = signed(
            repo.draft_root(&RootChange::default()).unwrap(),
            &[&repo.root[0]],
        );
        let targets = repo.draft_targets(GRANTS, None).unwrap();
        let draft_error = |r: Result<Draft, Error>, why: &str| {
            let e = r.unwrap_err();
            assert!(
                matches!(&e, Error::Draft(w) if w.contains(why)),
                "{e} / {why}"
            );
        };
        // Only bytes exactly as Ordin writes them are read: not the same
        // JSON written otherwise, nor with a key given twice, which JSON
        // readers take differently.
        let bytes = root.to_bytes().unwrap();
        assert_eq!(Draft::from_bytes(&bytes).unwrap(), root);
        let value: Value = serde_json::from_slice(&bytes).unwrap();
        let unlike = "isn't written as Ordin writes";
        draft_error(
            Draft::from_bytes(&serde_json::to_vec(&value).unwrap()),
            unlike,
        );
        draft_error(Draft::from_bytes(&bytes[..bytes.len() - 1]), unlike);
        let text = String::from_utf8(bytes.clone()).unwrap();
        let twice = text.replacen("\"version\": 2", "\"version\": 3,\n    \"version\": 2", 1);
        assert_ne!(twice, text);
        draft_error(Draft::from_bytes(twice.as_bytes()), unlike);
        let spaced = text.replacen("\"keyids\": [", "\"keyids\":    [", 1);
        assert_ne!(spaced, text);
        draft_error(Draft::from_bytes(spaced.as_bytes()), unlike);
        draft_error(Draft::from_bytes(b"not json"), "isn't JSON");
        draft_error(
            Draft::from_bytes(&vec![b' '; MAX_DRAFT as usize + 1]),
            "is over",
        );
        // The largest draft is read, and refused only for what it says.
        draft_error(
            Draft::from_bytes(&vec![b' '; MAX_DRAFT as usize]),
            "isn't JSON",
        );
        draft_error(Draft::from_bytes(b"{}"), "neither root nor targets");
        draft_error(
            edited(&root, |v| v["signed"]["_type"] = "snapshot".into()),
            "neither root nor targets",
        );
        draft_error(
            edited(&root, |v| v["signed"]["version"] = "two".into()),
            "isn't TUF metadata",
        );
        draft_error(
            edited(&root, |v| v["unknown"] = 1.into()),
            "isn't written as Ordin writes",
        );
        draft_error(
            edited(&root, |v| v["signed"]["unknown"] = 1.into()),
            "holds fields TUF doesn't define",
        );
        draft_error(
            edited(&root, |v| {
                let sig = v["signatures"][0].clone();
                v["signatures"].as_array_mut().unwrap().push(sig);
            }),
            "one key's signature twice",
        );
        draft_error(
            edited(&root, |v| v["signed"]["consistent_snapshot"] = false.into()),
            "consistent snapshots",
        );
        draft_error(
            edited(&root, |v| v["signed"]["spec_version"] = "2.0.0".into()),
            "not 1.0.0",
        );
        draft_error(
            edited(&root, |v| {
                v["signed"]["roles"]
                    .as_object_mut()
                    .unwrap()
                    .remove("timestamp");
            }),
            "roles other than",
        );
        // A role listing a key the root doesn't hold.
        draft_error(
            edited(&root, |v| {
                let keys = v["signed"]["keys"].as_object_mut().unwrap();
                let id = keys.keys().next().unwrap().clone();
                keys.remove(&id);
                let spare = ordin_tuf::tuf_public(&ed(&key()));
                let spare_id: String = spare
                    .key_id()
                    .unwrap()
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect();
                keys.insert(spare_id, serde_json::to_value(&spare).unwrap());
            }),
            "lists a key it doesn't hold",
        );
        draft_error(
            edited(&targets, |v| {
                v["signed"]["targets"]["other.json"] = v["signed"]["targets"]["grants.json"].clone()
            }),
            "lists grants.json alone",
        );
        draft_error(
            edited(&targets, |v| {
                v["signed"]["targets"]["grants.json"]["custom"]["more"] = 1.into()
            }),
            "its blake3 digest alone",
        );
        draft_error(
            edited(&targets, |v| {
                v["signed"]["targets"]["grants.json"]["hashes"]["sha512"] = "00".into();
            }),
            "other than SHA-256",
        );
        // A grants file is at most 1 MiB.
        draft_error(
            edited(&targets, |v| {
                v["signed"]["targets"]["grants.json"]["length"] = ((1u64 << 20) + 1).into()
            }),
            "at most",
        );
        let largest = edited(&targets, |v| {
            v["signed"]["targets"]["grants.json"]["length"] = (1u64 << 20).into()
        })
        .unwrap();
        let Contents::Targets(layout) = largest.contents() else {
            panic!("a root draft");
        };
        assert_eq!(layout.grants.length, 1 << 20);
        draft_error(
            edited(&targets, |v| {
                v["signed"].as_object_mut().unwrap().remove("delegations");
            }),
            "doesn't delegate",
        );
        draft_error(
            edited(&targets, |v| {
                v["signed"]["delegations"]["roles"][0]["terminating"] = false.into()
            }),
            "delegates exactly the index role",
        );
        draft_error(
            edited(&targets, |v| {
                v["signed"]["delegations"]["roles"][0]["paths"] = serde_json::json!(["*"])
            }),
            "delegates exactly the index role",
        );
        draft_error(
            edited(&targets, |v| v["signed"]["spec_version"] = "1.0.1".into()),
            "is for TUF 1.0.1, not 1.0.0",
        );
        draft_error(
            edited(&targets, |v| v["signed"]["unknown"] = 1.into()),
            "the targets metadata holds fields TUF doesn't define",
        );
        // A role with a field TUF doesn't define, an online role with two
        // keys, and a key no role uses.
        draft_error(
            edited(&root, |v| {
                v["signed"]["roles"]["root"]["unknown"] = 1.into()
            }),
            "the root's root role holds fields TUF doesn't define",
        );
        let e = edited(&root, |v| {
            let second = v["signed"]["roles"]["timestamp"]["keyids"][0].clone();
            v["signed"]["roles"]["snapshot"]["keyids"]
                .as_array_mut()
                .unwrap()
                .push(second);
        })
        .unwrap_err();
        assert!(
            matches!(&e, Error::Keys(w) if w == "the snapshot role has 2 keys; it is online, and has exactly one"),
            "{e}"
        );
        let spare = ordin_tuf::tuf_public(&ed(&key()));
        let spare_id = hex(&spare.key_id().unwrap());
        draft_error(
            edited(&root, |v| {
                v["signed"]["keys"][spare_id.as_str()] = serde_json::to_value(&spare).unwrap();
            }),
            "the root holds keys no role uses",
        );
        // Keys TUF reads that aren't Ed25519 public keys as Ordin writes
        // them: too short, or with a field TUF doesn't define, on the key
        // or in its value. They replace the root role's keys.
        let public = hex(&ed(&key()).to_bytes());
        let not_ed25519 = "isn't an Ed25519 or ECDSA P-256 key";
        // A P-256 key, as a hardware token may hold for root (ORD-313):
        // read only as Ordin writes it, with its key as PEM.
        let p256 = {
            use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};
            let pair = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_ASN1_SIGNING).unwrap();
            ordin_sign::P256PublicKey::from_sec1(pair.public_key().as_ref()).unwrap()
        };
        let as_written = serde_json::to_value(ordin_tuf::tuf_p256(&p256)).unwrap();
        let pem = as_written["keyval"]["public"].as_str().unwrap().to_owned();
        let not_p256 = "isn't a P-256 key recorded as Ordin records one";
        for (key, why) in [
            (as_written.clone(), None),
            (
                serde_json::json!({
                    "keytype": "ecdsa",
                    "keyval": {"public": hex(&p256.uncompressed())},
                    "scheme": "ecdsa-sha2-nistp256",
                }),
                Some(not_p256),
            ),
            (
                serde_json::json!({
                    "keytype": "ecdsa-sha2-nistp256",
                    "keyval": {"public": pem},
                    "scheme": "ecdsa-sha2-nistp256",
                }),
                Some(not_p256),
            ),
            (
                serde_json::json!({
                    "keytype": "ecdsa",
                    "keyval": {"public": pem, "x": 1},
                    "scheme": "ecdsa-sha2-nistp256",
                }),
                Some(not_p256),
            ),
            (
                serde_json::json!({
                    "keytype": "ecdsa",
                    "keyval": {"public": pem.replace('\n', "\r\n")},
                    "scheme": "ecdsa-sha2-nistp256",
                }),
                Some(not_p256),
            ),
            (
                serde_json::json!({
                    "keytype": "ecdsa",
                    "keyval": {"public": hex(&p256.compressed())},
                    "scheme": "ecdsa-sha2-nistp256",
                }),
                Some(not_p256),
            ),
        ] {
            // TUF's key ID, as `tough` computes it from canonical JSON.
            let tuf_key: tough::schema::key::Key = serde_json::from_value(key.clone()).unwrap();
            let id = hex(&tuf_key.key_id().unwrap());
            let read = edited(&root, |v| {
                let old = v["signed"]["roles"]["root"]["keyids"].clone();
                let keys = v["signed"]["keys"].as_object_mut().unwrap();
                for id in old.as_array().unwrap() {
                    keys.remove(id.as_str().unwrap());
                }
                keys.insert(id.clone(), key);
                v["signed"]["roles"]["root"]["keyids"] = serde_json::json!([id]);
                v["signatures"] = serde_json::json!([]);
            });
            match (read, why) {
                (Err(e), Some(why)) => assert!(
                    matches!(&e, Error::Keys(w) if w.contains(why)),
                    "{e} / {why}"
                ),
                (Ok(draft), None) => assert_eq!(
                    root_of(&draft).root.keys,
                    [ordin_sign::RolePublicKey::P256(p256)]
                ),
                (read, why) => panic!("{read:?} / {why:?}"),
            }
        }
        // A P-256 key is for root and targets only: never an online
        // role's, nor the index delegation's.
        let p256_tuf: tough::schema::key::Key = serde_json::from_value(as_written.clone()).unwrap();
        let p256_id = hex(&p256_tuf.key_id().unwrap());
        for role in ["snapshot", "timestamp"] {
            let e = edited(&root, |v| {
                let old = v["signed"]["roles"][role]["keyids"][0].clone();
                let keys = v["signed"]["keys"].as_object_mut().unwrap();
                keys.remove(old.as_str().unwrap());
                keys.insert(p256_id.clone(), as_written.clone());
                v["signed"]["roles"][role]["keyids"] = serde_json::json!([p256_id]);
                v["signatures"] = serde_json::json!([]);
            })
            .unwrap_err();
            let why =
                format!("the {role} key {p256} is ECDSA P-256; an online role's key is Ed25519");
            assert!(matches!(&e, Error::Keys(w) if *w == why), "{e}");
        }
        let e = edited(&targets, |v| {
            let delegations = &mut v["signed"]["delegations"];
            let old = delegations["roles"][0]["keyids"][0].clone();
            let keys = delegations["keys"].as_object_mut().unwrap();
            keys.remove(old.as_str().unwrap());
            keys.insert(p256_id.clone(), as_written.clone());
            delegations["roles"][0]["keyids"] = serde_json::json!([p256_id]);
            v["signatures"] = serde_json::json!([]);
        })
        .unwrap_err();
        assert!(
            matches!(&e, Error::Keys(w) if w == "the index key isn't an Ed25519 key; an online role's key is Ed25519"),
            "{e}"
        );
        for (key, why) in [
            (
                serde_json::json!({
                    "keytype": "ed25519",
                    "keyval": {"public": "00".repeat(31)},
                    "scheme": "ed25519",
                }),
                Some(not_ed25519),
            ),
            (
                serde_json::json!({
                    "keytype": "ed25519",
                    "keyval": {"public": public},
                    "scheme": "ed25519",
                    "x": 1,
                }),
                Some(not_ed25519),
            ),
            (
                serde_json::json!({
                    "keytype": "ed25519",
                    "keyval": {"public": public, "x": 1},
                    "scheme": "ed25519",
                }),
                Some(not_ed25519),
            ),
            // The same key as Ordin writes it is read.
            (
                serde_json::json!({
                    "keytype": "ed25519",
                    "keyval": {"public": public},
                    "scheme": "ed25519",
                }),
                None,
            ),
        ] {
            // TUF's key ID: the SHA-256 digest of the key's canonical JSON,
            // which serde_json writes for keys this simple.
            let canonical = serde_json::to_string(&key).unwrap();
            let id = hex(aws_lc_rs::digest::digest(
                &aws_lc_rs::digest::SHA256,
                canonical.as_bytes(),
            )
            .as_ref());
            let read = edited(&root, |v| {
                let old = v["signed"]["roles"]["root"]["keyids"].clone();
                let keys = v["signed"]["keys"].as_object_mut().unwrap();
                for id in old.as_array().unwrap() {
                    keys.remove(id.as_str().unwrap());
                }
                keys.insert(id.clone(), key);
                v["signed"]["roles"]["root"]["keyids"] = serde_json::json!([id]);
                v["signatures"] = serde_json::json!([]);
            });
            match (read, why) {
                (Err(e), Some(why)) => assert!(
                    matches!(&e, Error::Keys(w) if w.contains(why)),
                    "{e} / {why}"
                ),
                (Ok(draft), None) => assert_eq!(root_of(&draft).root.keys.len(), 1),
                (read, why) => panic!("{read:?} / {why:?}"),
            }
        }
    }

    /// `bytes` in lower-case hex.
    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn a_draft_of_one_role_isnt_applied_as_the_other() {
        let mut repo = Repo::new(1, 1);
        let root = signed(
            repo.draft_root(&RootChange::default()).unwrap(),
            &[&repo.root[0]],
        );
        let targets = signed(
            repo.draft_targets(GRANTS, None).unwrap(),
            &[&repo.targets[0]],
        );
        let swapped = Drafts {
            root: Some(&targets),
            targets: Some(&root),
        };
        let e = repo.apply(swapped, &repo.online.clone()).unwrap_err();
        assert!(
            matches!(&e, Error::Draft(why) if why.contains("is a targets draft where a root draft")),
            "{e}"
        );
        let e = repo
            .apply(only_targets(&root), &repo.online.clone())
            .unwrap_err();
        assert!(
            matches!(&e, Error::Draft(why) if why.contains("is a root draft where a targets draft")),
            "{e}"
        );
    }

    #[test]
    fn a_draft_is_drafted_from_the_repository_as_it_is() {
        let repo = Repo::new(1, 1);
        // A draft numbered no higher than the current targets is refused.
        let target = repo.grants_file(GRANTS);
        let e = repo
            .with_at(|at| {
                run(draft_targets(
                    at,
                    &target,
                    None,
                    1,
                    Timestamp::now(),
                    &Lifetimes::default(),
                ))
            })
            .unwrap_err();
        assert!(
            matches!(&e, Error::Draft(why) if why.contains("isn't above the current one, 1")),
            "{e}"
        );
        // A repository whose chain doesn't verify gives no draft.
        fs::write(repo.metadata().join("2.root.json"), b"{}").unwrap();
        assert!(repo.draft_root(&RootChange::default()).is_err());
        let e = repo
            .with_at(|at| {
                run(draft_targets(
                    at,
                    &target,
                    None,
                    2,
                    Timestamp::now(),
                    &Lifetimes::default(),
                ))
            })
            .unwrap_err();
        assert!(matches!(&e, Error::Tuf(_)), "{e}");
    }
}
