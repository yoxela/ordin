// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! A host's refresh of a repository's TUF metadata (ORD-310): trusted
//! only from a pinned root, following each root rotation, never rolled
//! back, and refusing expired metadata unless told otherwise.

#[cfg(test)]
mod client {
    use std::ffi::OsStr;
    use std::fs;
    use std::num::NonZeroU64;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};
    use std::sync::Arc;

    use jiff::{SignedDuration, Timestamp};
    use ordin_sign::SecretKey;
    use ordin_tuf::{
        Error, Fetch, Fetched, Freshness, GrantsTarget, IndexTarget, InitKeys, Lifetimes, Location,
        MAX_CLOCK_SKEW, MAX_FETCH, MAX_ROOT, OfflineKeys, OnlineKeys, RoleKey, RootPin, Source,
        Verified, Versions, init, publish, refresh, trust_root, trusted_pin,
    };
    use tough::schema::{Hashes, Metafile, Role, Root, Signature, Signed, Snapshot};
    use url::Url;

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

    const GRANTS: &[u8] = b"{\"grants\":1}";
    const FIRST: &[u8] = b"{\"first\":1}";

    /// A repository, its keys, and a host's trusted state for it.
    struct Repo {
        _dir: tempfile::TempDir,
        path: PathBuf,
        keys: InitKeys,
        work: usize,
    }

    impl Repo {
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().to_path_buf();
            let mut repo = Self {
                _dir: dir,
                path,
                keys: InitKeys {
                    root: OfflineKeys::one(key()),
                    targets: OfflineKeys::one(key()),
                    index: key(),
                    snapshot: key(),
                    timestamp: key(),
                },
                work: 0,
            };
            fs::create_dir_all(repo.metadata()).unwrap();
            let first = repo.index_file("20261206T164012Z", FIRST);
            let grants = GrantsTarget::of(GRANTS);
            fs::write(repo.snapshots().join(grants.file_name()), GRANTS).unwrap();
            let work = repo.work();
            let signed = run(init(
                &work,
                &repo.keys,
                &first,
                &grants,
                &repo.snapshots(),
                Timestamp::now(),
                &Lifetimes::default(),
            ))
            .unwrap();
            repo.place(&signed.files);
            repo
        }
        fn metadata(&self) -> PathBuf {
            self.path.join("metadata")
        }
        fn snapshots(&self) -> PathBuf {
            self.path.join("snapshots")
        }
        /// The host's trusted state.
        fn state(&self) -> PathBuf {
            self.path.join("state")
        }
        fn file(&self, name: &str) -> Vec<u8> {
            fs::read(self.metadata().join(name)).unwrap()
        }
        fn write(&self, name: &str, bytes: &[u8]) {
            fs::write(self.metadata().join(name), bytes).unwrap();
        }
        fn pin(&self) -> RootPin {
            RootPin::of(&self.file("1.root.json"))
        }
        fn source(&self) -> Source {
            Source::local(&self.metadata(), &self.snapshots()).unwrap()
        }
        fn work(&mut self) -> PathBuf {
            self.work += 1;
            let dir = self.path.join(format!("work-{}", self.work));
            fs::create_dir(&dir).unwrap();
            dir
        }
        fn place(&self, files: &[(String, Vec<u8>)]) {
            for (name, bytes) in files {
                self.write(name, bytes);
            }
        }
        fn index_file(&self, snapshot: &str, bytes: &[u8]) -> IndexTarget {
            let target = IndexTarget::of(snapshot, bytes);
            fs::create_dir_all(self.snapshots()).unwrap();
            fs::write(self.snapshots().join(target.file_name()), bytes).unwrap();
            target
        }
        fn refresh(&self, freshness: Freshness) -> Result<Verified, Error> {
            run(refresh(
                &self.source(),
                &self.state(),
                &self.pin(),
                freshness,
            ))
        }
        /// Publishes a new snapshot, with the next versions.
        fn publish(&mut self, snapshot: &str) {
            let next = self.index_file(snapshot, snapshot.as_bytes());
            let root = self.file("1.root.json");
            let (metadata, snapshots) = (self.metadata(), self.snapshots());
            let at = Location {
                metadata: &metadata,
                snapshots: &snapshots,
                root: &root,
            };
            let current = run(ordin_tuf::load(&at, Timestamp::now())).unwrap();
            let online = OnlineKeys {
                index: self.keys.index.clone(),
                snapshot: self.keys.snapshot.clone(),
                timestamp: self.keys.timestamp.clone(),
            };
            let work = self.work();
            let signed = run(publish(
                &work,
                &at,
                &online,
                &next,
                [current.versions[0] + 1, current.versions[1] + 1],
                Timestamp::now(),
                &Lifetimes::default(),
            ))
            .unwrap();
            self.place(&signed.files);
        }
        /// Changes the snapshot metadata in place, signs it again, and
        /// signs a timestamp that lists the new bytes.
        fn resign_snapshot(&self, change: impl FnOnce(&mut Snapshot)) {
            let name = "1.snapshot.json";
            let mut snapshot: Signed<Snapshot> = serde_json::from_slice(&self.file(name)).unwrap();
            change(&mut snapshot.signed);
            let bytes = sign(&snapshot.signed, &[&self.keys.snapshot]);
            self.write(name, &bytes);
            self.resign_timestamp(|t| {
                metafile(t.meta.get_mut("snapshot.json").unwrap(), &bytes);
            });
        }
        /// Changes the timestamp metadata in place and signs it again.
        fn resign_timestamp(&self, change: impl FnOnce(&mut tough::schema::Timestamp)) {
            let mut timestamp: Signed<tough::schema::Timestamp> =
                serde_json::from_slice(&self.file("timestamp.json")).unwrap();
            change(&mut timestamp.signed);
            self.write(
                "timestamp.json",
                &sign(&timestamp.signed, &[&self.keys.timestamp]),
            );
        }
        /// Writes root version `version`, changed by `change` from the one
        /// before, signed by `keys`.
        fn rotate(&self, version: u64, keys: &[&RoleKey], change: impl FnOnce(&mut Root)) {
            let before: Signed<Root> =
                serde_json::from_slice(&self.file(&format!("{}.root.json", version - 1))).unwrap();
            let mut root = before.signed;
            root.version = NonZeroU64::new(version).unwrap();
            change(&mut root);
            self.write(&format!("{version}.root.json"), &sign(&root, keys));
        }
    }

    /// Signs `role` with each of `keys`, as TUF's metadata file.
    fn sign<T: Role + Clone>(role: &T, keys: &[&RoleKey]) -> Vec<u8> {
        use tough::sign::Sign;
        let canonical = role.canonical_form().unwrap();
        let signatures = keys
            .iter()
            .map(|key| Signature {
                keyid: key.tuf_key().key_id().unwrap(),
                sig: run(Sign::sign(
                    *key,
                    &canonical,
                    &aws_lc_rs::rand::SystemRandom::new(),
                ))
                .unwrap()
                .into(),
            })
            .collect();
        serde_json::to_vec(&Signed {
            signed: role.clone(),
            signatures,
        })
        .unwrap()
    }

    fn metafile(meta: &mut Metafile, bytes: &[u8]) {
        use aws_lc_rs::digest::{SHA256, digest};
        meta.length = Some(bytes.len() as u64);
        meta.hashes = Some(Hashes {
            sha256: digest(&SHA256, bytes).as_ref().to_vec().into(),
            _extra: Default::default(),
        });
    }

    /// Makes `key` the only key trusted for `role` in `root`.
    fn trust(root: &mut Root, role: tough::schema::RoleType, key: &RoleKey) {
        let id = key.tuf_key().key_id().unwrap();
        root.keys.insert(id.clone(), key.tuf_key());
        root.roles.get_mut(&role).unwrap().keyids = vec![id];
    }

    fn past() -> Timestamp {
        Timestamp::now()
            .checked_sub(SignedDuration::from_hours(1))
            .unwrap()
    }

    fn state_files(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }

    fn stored_version(dir: &Path, name: &str) -> u64 {
        let value: serde_json::Value =
            serde_json::from_slice(&fs::read(dir.join(name)).unwrap()).unwrap();
        value["signed"]["version"].as_u64().unwrap()
    }

    #[test]
    fn a_first_refresh_finds_the_pinned_root_and_keeps_what_verified() {
        let repo = Repo::new();
        let verified = repo.refresh(Freshness::Enforce).unwrap();
        assert_eq!(
            verified.versions(),
            Versions {
                root: 1,
                targets: 1,
                snapshot: 1,
                timestamp: 1
            }
        );
        assert!(verified.stale().is_empty());
        assert!(verified.timestamp_expires() > Timestamp::now());
        let current = run(verified.current()).unwrap();
        assert_eq!(current.bytes, FIRST);
        assert_eq!(current.grants_bytes, GRANTS);
        let state = repo.state();
        assert_eq!(
            state_files(&state),
            [
                "1.index.json",
                "latest-known-time",
                "pin",
                "root.json",
                "snapshot.json",
                "targets.json",
                "timestamp.json"
            ]
        );
        assert_eq!(
            fs::read_to_string(state.join("pin")).unwrap(),
            format!("{}\n", repo.pin())
        );
        assert_eq!(trusted_pin(&state).unwrap(), Some(repo.pin()));
        let mode = fs::metadata(&state).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o700);
        // A second refresh starts from the state.
        let again = repo.refresh(Freshness::Enforce).unwrap();
        assert_eq!(again.versions(), verified.versions());
    }

    #[test]
    fn a_target_is_read_through_the_roles_that_list_it() {
        let repo = Repo::new();
        let verified = repo.refresh(Freshness::Enforce).unwrap();
        assert_eq!(
            run(verified.target("grants.json")).unwrap().unwrap(),
            GRANTS
        );
        assert_eq!(
            run(verified.target("20261206T164012Z.index.json"))
                .unwrap()
                .unwrap(),
            FIRST
        );
        assert_eq!(run(verified.target("other.json")).unwrap(), None);
        assert_eq!(verified.listed("other.json").unwrap(), None);
        let listed = verified.listed("grants.json").unwrap().unwrap();
        assert_eq!(listed.length, GRANTS.len() as u64);
        assert_eq!(listed.sha256, GrantsTarget::of(GRANTS).sha256);
        assert!(matches!(verified.listed("").unwrap_err(), Error::Tuf(_)));
        assert!(matches!(
            run(verified.target("")).unwrap_err(),
            Error::Tuf(_)
        ));
    }

    #[test]
    fn a_target_must_be_its_exact_length() {
        let repo = Repo::new();
        // The grants listed one byte longer than they are: `tough` reads
        // up to the length, and the digest still matches.
        let mut targets: Signed<tough::schema::Targets> =
            serde_json::from_slice(&repo.file("1.targets.json")).unwrap();
        let target = targets.signed.targets.values_mut().next().unwrap();
        target.length += 1;
        let bytes = sign(&targets.signed, &[&repo.keys.targets.keys[0]]);
        repo.write("1.targets.json", &bytes);
        repo.resign_snapshot(|s| {
            metafile(s.meta.get_mut("targets.json").unwrap(), &bytes);
        });
        let verified = repo.refresh(Freshness::Enforce).unwrap();
        let e = run(verified.target("grants.json")).unwrap_err();
        assert!(
            e.to_string().contains(&format!(
                "is {} bytes, but its target records {}",
                GRANTS.len(),
                GRANTS.len() + 1
            )),
            "{e}"
        );
    }

    #[test]
    fn a_pin_no_root_matches_trusts_nothing() {
        let repo = Repo::new();
        let other = RootPin::of(b"another root");
        let e = run(refresh(
            &repo.source(),
            &repo.state(),
            &other,
            Freshness::Enforce,
        ))
        .unwrap_err();
        assert!(
            matches!(&e, Error::Pin(m) if m.contains(&other.to_string())),
            "{e}"
        );
        assert_eq!(trusted_pin(&repo.state()).unwrap(), None);
    }

    #[test]
    fn a_later_root_may_be_pinned() {
        let repo = Repo::new();
        let new_root = key();
        repo.rotate(2, &[&repo.keys.root.keys[0], &new_root], |r| {
            trust(r, tough::schema::RoleType::Root, &new_root);
        });
        let pin = RootPin::of(&repo.file("2.root.json"));
        let verified = run(refresh(
            &repo.source(),
            &repo.state(),
            &pin,
            Freshness::Enforce,
        ))
        .unwrap();
        assert_eq!(verified.versions().root, 2);
        assert_eq!(trusted_pin(&repo.state()).unwrap(), Some(pin));
    }

    #[test]
    fn the_state_is_for_one_pin() {
        let repo = Repo::new();
        repo.refresh(Freshness::Enforce).unwrap();
        let other = RootPin::of(b"another root");
        let e = run(refresh(
            &repo.source(),
            &repo.state(),
            &other,
            Freshness::Enforce,
        ))
        .unwrap_err();
        assert!(
            matches!(&e, Error::State { why, .. } if why.contains("remove the directory")),
            "{e}"
        );
    }

    #[test]
    fn a_root_rotation_is_followed_and_kept() {
        let repo = Repo::new();
        repo.refresh(Freshness::Enforce).unwrap();
        let new_root = key();
        repo.rotate(2, &[&repo.keys.root.keys[0], &new_root], |r| {
            trust(r, tough::schema::RoleType::Root, &new_root);
        });
        let newer = key();
        repo.rotate(3, &[&new_root, &newer], |r| {
            trust(r, tough::schema::RoleType::Root, &newer);
        });
        let verified = repo.refresh(Freshness::Enforce).unwrap();
        assert_eq!(verified.versions().root, 3);
        assert_eq!(stored_version(&repo.state(), "root.json"), 3);
        // A host that trusts root 3 no longer needs the roots before it.
        fs::remove_file(repo.metadata().join("2.root.json")).unwrap();
        assert_eq!(repo.refresh(Freshness::Enforce).unwrap().versions().root, 3);
    }

    #[test]
    fn a_root_not_signed_by_the_one_before_is_refused() {
        let repo = Repo::new();
        repo.refresh(Freshness::Enforce).unwrap();
        let new_root = key();
        // Signed by the new key only: no line of trust from root 1.
        repo.rotate(2, &[&new_root], |r| {
            trust(r, tough::schema::RoleType::Root, &new_root);
        });
        let e = repo.refresh(Freshness::Enforce).unwrap_err();
        assert!(matches!(e, Error::Tuf(_)), "{e}");
        assert_eq!(stored_version(&repo.state(), "root.json"), 1);
        // Nor one the new root doesn't sign itself.
        repo.rotate(2, &[&repo.keys.root.keys[0]], |r| {
            trust(r, tough::schema::RoleType::Root, &new_root);
        });
        assert!(repo.refresh(Freshness::Enforce).is_err());
        assert_eq!(stored_version(&repo.state(), "root.json"), 1);
    }

    #[test]
    fn a_rotation_kept_survives_a_later_failure() {
        let repo = Repo::new();
        repo.refresh(Freshness::Enforce).unwrap();
        // Root 2 trusts a new timestamp key, but the timestamp is still
        // signed with the old one.
        let new_timestamp = key();
        repo.rotate(2, &[&repo.keys.root.keys[0]], |r| {
            trust(r, tough::schema::RoleType::Timestamp, &new_timestamp);
        });
        let e = repo.refresh(Freshness::Enforce).unwrap_err();
        assert!(matches!(e, Error::Tuf(_)), "{e}");
        let state = repo.state();
        assert_eq!(stored_version(&state, "root.json"), 2);
        // The timestamp and snapshot trusted under the old key are gone,
        // as TUF requires when their keys change.
        let files = state_files(&state);
        assert!(!files.contains(&"timestamp.json".to_owned()), "{files:?}");
        assert!(!files.contains(&"snapshot.json".to_owned()), "{files:?}");
    }

    #[test]
    fn a_host_is_never_rolled_back() {
        let mut repo = Repo::new();
        repo.refresh(Freshness::Enforce).unwrap();
        let old = repo.file("timestamp.json");
        repo.publish("20261207T000000Z");
        let verified = repo.refresh(Freshness::Enforce).unwrap();
        assert_eq!(verified.versions().timestamp, 2);
        assert_eq!(stored_version(&repo.state(), "timestamp.json"), 2);
        // A mirror serving the old timestamp is refused, and the state
        // keeps the newer one.
        repo.write("timestamp.json", &old);
        let e = repo.refresh(Freshness::Enforce).unwrap_err();
        assert!(matches!(e, Error::Tuf(_)), "{e}");
        assert_eq!(stored_version(&repo.state(), "timestamp.json"), 2);
        // Expired or not, a rollback stays refused.
        assert!(repo.refresh(Freshness::AllowStale).is_err());
    }

    #[test]
    fn an_expired_timestamp_is_refused_unless_allowed() {
        let repo = Repo::new();
        repo.resign_timestamp(|t| t.expires = past());
        let e = repo.refresh(Freshness::Enforce).unwrap_err();
        assert_eq!(
            e,
            Error::Stale {
                role: "timestamp".to_owned()
            }
        );
        assert!(e.to_string().contains("freeze"), "{e}");
        let verified = repo.refresh(Freshness::AllowStale).unwrap();
        let stale: Vec<&str> = verified.stale().iter().map(|s| s.role.as_str()).collect();
        assert_eq!(stale, ["timestamp"]);
        assert!(verified.stale()[0].expired <= Timestamp::now());
    }

    #[test]
    fn an_expired_snapshot_is_refused_unless_allowed() {
        let repo = Repo::new();
        repo.resign_snapshot(|s| s.expires = past());
        assert_eq!(
            repo.refresh(Freshness::Enforce).unwrap_err(),
            Error::Stale {
                role: "snapshot".to_owned()
            }
        );
        let verified = repo.refresh(Freshness::AllowStale).unwrap();
        let stale: Vec<&str> = verified.stale().iter().map(|s| s.role.as_str()).collect();
        assert_eq!(stale, ["snapshot"]);
    }

    #[test]
    fn a_shipped_root_needs_no_fetch() {
        let repo = Repo::new();
        let state = repo.state();
        let pin = trust_root(&state, &repo.file("1.root.json")).unwrap();
        assert_eq!(pin, repo.pin());
        assert_eq!(state_files(&state), ["pin", "root.json"]);
        // Even with no root file in the repository to find.
        fs::remove_file(repo.metadata().join("1.root.json")).unwrap();
        let verified = run(refresh(&repo.source(), &state, &pin, Freshness::Enforce)).unwrap();
        assert_eq!(verified.versions().root, 1);
        assert!(state_files(&state).contains(&"timestamp.json".to_owned()));
        // Trusting a root again starts the metadata afresh, but keeps the
        // latest known time, so a new pin can't turn the clock back.
        trust_root(&state, b"{}").unwrap();
        assert_eq!(
            state_files(&state),
            ["latest-known-time", "pin", "root.json"]
        );
    }

    #[test]
    fn a_damaged_state_is_refused_not_skipped() {
        let repo = Repo::new();
        repo.refresh(Freshness::Enforce).unwrap();
        let state = repo.state();
        fs::write(state.join("timestamp.json"), b"not json").unwrap();
        let e = repo.refresh(Freshness::Enforce).unwrap_err();
        assert!(
            matches!(&e, Error::State { why, .. } if why.contains("rollback")),
            "{e}"
        );
        fs::write(state.join("timestamp.json"), b"[]").unwrap();
        assert!(matches!(
            repo.refresh(Freshness::Enforce).unwrap_err(),
            Error::State { .. }
        ));
        fs::remove_file(state.join("timestamp.json")).unwrap();
        repo.refresh(Freshness::Enforce).unwrap();
        // The latest known time is a time, not an object.
        fs::write(state.join("latest-known-time"), b"{}").unwrap();
        assert!(matches!(
            repo.refresh(Freshness::Enforce).unwrap_err(),
            Error::State { .. }
        ));
        // A clock set back is refused.
        fs::write(state.join("latest-known-time"), b"\"2999-01-01T00:00:00Z\"").unwrap();
        let e = repo.refresh(Freshness::Enforce).unwrap_err();
        assert!(
            matches!(&e, Error::Clock { latest, .. } if latest.starts_with("2999-01-01")),
            "{e}"
        );
        fs::remove_file(state.join("latest-known-time")).unwrap();
        repo.refresh(Freshness::Enforce).unwrap();
        // Unusable as a time is damage too.
        fs::write(state.join("latest-known-time"), b"\"not a time\"").unwrap();
        assert!(matches!(
            repo.refresh(Freshness::Enforce).unwrap_err(),
            Error::State { .. }
        ));
        fs::remove_file(state.join("latest-known-time")).unwrap();
        repo.refresh(Freshness::Enforce).unwrap();

        fs::remove_file(state.join("root.json")).unwrap();
        let e = repo.refresh(Freshness::Enforce).unwrap_err();
        assert!(
            matches!(&e, Error::State { why, .. } if why == "is missing"),
            "{e}"
        );

        for pin in [b"sha256:00\n".as_slice(), b"no newline", &[0xff, b'\n']] {
            fs::write(state.join("pin"), pin).unwrap();
            assert!(matches!(
                trusted_pin(&state).unwrap_err(),
                Error::State { .. }
            ));
        }
        fs::remove_file(state.join("pin")).unwrap();
        fs::create_dir(state.join("pin")).unwrap();
        assert!(matches!(trusted_pin(&state).unwrap_err(), Error::Io { .. }));
        fs::remove_dir(state.join("pin")).unwrap();
        fs::write(state.join("pin"), vec![b'a'; 129]).unwrap();
        assert!(matches!(trusted_pin(&state).unwrap_err(), Error::Io { .. }));
    }

    fn latest_known_time(repo: &Repo) -> Timestamp {
        serde_json::from_slice(&fs::read(repo.state().join("latest-known-time")).unwrap()).unwrap()
    }

    fn set_latest_known_time(repo: &Repo, time: Timestamp) {
        fs::write(
            repo.state().join("latest-known-time"),
            serde_json::to_vec(&time).unwrap(),
        )
        .unwrap();
    }

    #[test]
    fn the_latest_known_time_moves_forward_only_and_allows_a_little_skew() {
        let repo = Repo::new();
        let before = Timestamp::now();
        repo.refresh(Freshness::Enforce).unwrap();
        let first = latest_known_time(&repo);
        assert!(first >= before, "{first} {before}");
        // An earlier time is moved forward to the clock's.
        let day_ago = Timestamp::now() - SignedDuration::from_hours(24);
        set_latest_known_time(&repo, day_ago);
        repo.refresh(Freshness::Enforce).unwrap();
        assert!(latest_known_time(&repo) >= first);
        // A clock a little behind is accepted, and the later time kept.
        let ahead = Timestamp::now() + SignedDuration::from_mins(2);
        set_latest_known_time(&repo, ahead);
        repo.refresh(Freshness::Enforce).unwrap();
        assert_eq!(latest_known_time(&repo), ahead);
        // Further behind than the skew is refused, saying the time kept.
        let far = Timestamp::now() + MAX_CLOCK_SKEW + SignedDuration::from_mins(1);
        set_latest_known_time(&repo, far);
        let e = repo.refresh(Freshness::Enforce).unwrap_err();
        assert!(
            matches!(&e, Error::Clock { latest, .. } if *latest == far.to_string()),
            "{e}"
        );
        assert_eq!(latest_known_time(&repo), far);
    }

    #[test]
    fn a_state_file_that_cant_be_read_stops_a_refresh_and_other_files_are_left_alone() {
        let repo = Repo::new();
        repo.refresh(Freshness::Enforce).unwrap();
        let state = repo.state();
        // A name that isn't UTF-8 is no state file's: it is neither
        // copied nor removed.
        let foreign = state.join(OsStr::from_bytes(b"\xff.json"));
        fs::write(&foreign, b"[]").unwrap();
        repo.refresh(Freshness::Enforce).unwrap();
        assert_eq!(fs::read(&foreign).unwrap(), b"[]");
        let timestamp = state.join("timestamp.json");
        fs::set_permissions(&timestamp, fs::Permissions::from_mode(0o000)).unwrap();
        // Root reads a file whatever its mode.
        if fs::read(&timestamp).is_err() {
            let e = repo.refresh(Freshness::Enforce).unwrap_err();
            assert!(
                matches!(&e, Error::Io { path, .. } if path.ends_with("timestamp.json")),
                "{e}"
            );
        }
        fs::set_permissions(&timestamp, fs::Permissions::from_mode(0o600)).unwrap();
        repo.refresh(Freshness::Enforce).unwrap();
    }

    #[test]
    fn a_state_others_may_write_is_refused() {
        let repo = Repo::new();
        let state = repo.state();
        fs::create_dir(&state).unwrap();
        for mode in [0o720, 0o702] {
            fs::set_permissions(&state, fs::Permissions::from_mode(mode)).unwrap();
            let e = repo.refresh(Freshness::Enforce).unwrap_err();
            assert!(
                matches!(&e, Error::State { why, .. } if why.contains("roll the host back")),
                "{e}"
            );
        }
        fs::set_permissions(&state, fs::Permissions::from_mode(0o755)).unwrap();
        repo.refresh(Freshness::Enforce).unwrap();
        // Not a directory at all.
        let file = repo.path.join("a-file");
        fs::write(&file, b"").unwrap();
        assert!(matches!(trusted_pin(&file).unwrap_err(), Error::Io { .. }));
        let link = repo.path.join("a-link");
        std::os::unix::fs::symlink(&state, &link).unwrap();
        assert!(matches!(
            trusted_pin(&link).unwrap_err(),
            Error::State { why, .. } if why == "isn't a directory"
        ));
    }

    /// Fetches from a local directory as if over a network: `/` and the
    /// URL's path under it.
    #[derive(Debug)]
    struct DirFetch {
        dir: PathBuf,
        /// Each file name that fails to fetch.
        fail: Vec<String>,
        /// Each file name served with this many bytes.
        huge: Option<(String, usize)>,
    }

    impl Fetch for DirFetch {
        fn fetch<'a>(&'a self, url: &'a Url) -> Fetched<'a> {
            Box::pin(async move {
                let name = url.path().trim_start_matches('/');
                let last = name.rsplit('/').next().unwrap_or_default();
                if self.fail.iter().any(|f| f == last) {
                    return Err("the network is down".to_owned());
                }
                if let Some((huge, size)) = &self.huge
                    && huge == last
                {
                    return Ok(Some(vec![b' '; *size]));
                }
                match fs::read(self.dir.join(name)) {
                    Ok(bytes) => Ok(Some(bytes)),
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
                    Err(e) => Err(e.to_string()),
                }
            })
        }
    }

    fn remote(repo: &Repo, fail: &[&str], huge: Option<(&str, usize)>) -> Source {
        let fetch = DirFetch {
            dir: repo.path.clone(),
            fail: fail.iter().map(|f| (*f).to_owned()).collect(),
            huge: huge.map(|(n, s)| (n.to_owned(), s)),
        };
        Source::remote(
            Url::parse("https://repo.test/metadata").unwrap(),
            Url::parse("https://repo.test/snapshots/").unwrap(),
            Arc::new(fetch),
        )
        .unwrap()
    }

    #[test]
    fn a_remote_repository_is_fetched_through_the_callers_fetcher() {
        let repo = Repo::new();
        let source = remote(&repo, &[], None);
        let verified = run(refresh(
            &source,
            &repo.state(),
            &repo.pin(),
            Freshness::Enforce,
        ))
        .unwrap();
        assert_eq!(verified.versions().timestamp, 1);
        assert_eq!(
            run(verified.current()).unwrap().grants_bytes,
            GRANTS.to_vec()
        );
    }

    #[test]
    fn a_failed_fetch_is_an_error_not_a_missing_file() {
        let repo = Repo::new();
        // Finding the pinned root.
        let e = run(refresh(
            &remote(&repo, &["1.root.json"], None),
            &repo.state(),
            &repo.pin(),
            Freshness::Enforce,
        ))
        .unwrap_err();
        assert!(
            matches!(&e, Error::Io { why, .. } if why == "the network is down"),
            "{e}"
        );
        // Looking for a newer root: a failure isn't "no newer root".
        trust_root(&repo.state(), &repo.file("1.root.json")).unwrap();
        let e = run(refresh(
            &remote(&repo, &["timestamp.json"], None),
            &repo.state(),
            &repo.pin(),
            Freshness::Enforce,
        ))
        .unwrap_err();
        assert!(e.to_string().contains("the network is down"), "{e}");
    }

    #[test]
    fn a_fetched_file_has_a_size_limit() {
        let repo = Repo::new();
        // A file of exactly the limit passes it, and is no root.
        let e = run(refresh(
            &remote(&repo, &[], Some(("1.root.json", MAX_ROOT as usize))),
            &repo.state(),
            &repo.pin(),
            Freshness::Enforce,
        ))
        .unwrap_err();
        assert!(matches!(&e, Error::Pin(_)), "{e}");
        let e = run(refresh(
            &remote(&repo, &[], Some(("1.root.json", MAX_ROOT as usize + 1))),
            &repo.state(),
            &repo.pin(),
            Freshness::Enforce,
        ))
        .unwrap_err();
        assert!(
            matches!(&e, Error::Io { why, .. } if why == &format!("is over {MAX_ROOT} bytes")),
            "{e}"
        );
        trust_root(&repo.state(), &repo.file("1.root.json")).unwrap();
        let e = run(refresh(
            &remote(&repo, &[], Some(("timestamp.json", MAX_FETCH as usize))),
            &repo.state(),
            &repo.pin(),
            Freshness::Enforce,
        ))
        .unwrap_err();
        // tough's own limit for a timestamp is lower than ours.
        let text = e.to_string();
        assert!(
            text.contains("max_timestamp_size") && !text.contains("is over"),
            "{e}"
        );
        let e = run(refresh(
            &remote(&repo, &[], Some(("timestamp.json", MAX_FETCH as usize + 1))),
            &repo.state(),
            &repo.pin(),
            Freshness::Enforce,
        ))
        .unwrap_err();
        assert!(
            e.to_string()
                .contains(&format!("is over {MAX_FETCH} bytes")),
            "{e}"
        );
    }

    #[test]
    fn a_local_root_file_has_a_size_limit_too() {
        let repo = Repo::new();
        // A file of exactly the limit passes it, and is no root.
        repo.write("1.root.json", &vec![b' '; MAX_ROOT as usize]);
        let e = run(refresh(
            &repo.source(),
            &repo.state(),
            &RootPin::of(b"x"),
            Freshness::Enforce,
        ))
        .unwrap_err();
        assert!(matches!(&e, Error::Pin(_)), "{e}");
        repo.write("1.root.json", &vec![b' '; MAX_ROOT as usize + 1]);
        let e = run(refresh(
            &repo.source(),
            &repo.state(),
            &RootPin::of(b"x"),
            Freshness::Enforce,
        ))
        .unwrap_err();
        assert!(
            matches!(&e, Error::Io { why, .. } if why.contains("is over")),
            "{e}"
        );
        fs::remove_file(repo.metadata().join("1.root.json")).unwrap();
        fs::create_dir(repo.metadata().join("1.root.json")).unwrap();
        let e = run(refresh(
            &repo.source(),
            &repo.state(),
            &RootPin::of(b"x"),
            Freshness::Enforce,
        ))
        .unwrap_err();
        assert!(
            matches!(&e, Error::Io { why, .. } if why == "isn't a regular file"),
            "{e}"
        );
    }

    #[test]
    fn a_source_needs_absolute_paths() {
        assert!(matches!(
            Source::local(Path::new("metadata"), Path::new("/snapshots")).unwrap_err(),
            Error::Io { .. }
        ));
        assert!(matches!(
            Source::local(Path::new("/metadata"), Path::new("snapshots")).unwrap_err(),
            Error::Io { .. }
        ));
    }

    #[test]
    fn the_index_role_counts_as_stale_too() {
        let repo = Repo::new();
        let mut index: Signed<tough::schema::Targets> =
            serde_json::from_slice(&repo.file("1.index.json")).unwrap();
        index.signed.expires = past();
        let bytes = sign(&index.signed, &[&repo.keys.index]);
        repo.write("1.index.json", &bytes);
        repo.resign_snapshot(|s| {
            metafile(s.meta.get_mut("index.json").unwrap(), &bytes);
        });
        assert!(matches!(
            repo.refresh(Freshness::Enforce).unwrap_err(),
            Error::Stale { .. }
        ));
        let verified = repo.refresh(Freshness::AllowStale).unwrap();
        let stale: Vec<&str> = verified.stale().iter().map(|s| s.role.as_str()).collect();
        assert_eq!(stale, ["index"]);
    }
}
