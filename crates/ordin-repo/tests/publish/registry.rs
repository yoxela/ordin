// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

use super::*;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use crate::fake::Fake;
use crate::server::{Ca, Reply, Request, Server};
use ordin_archive::{BlobId, Image};
use ordin_fetch::{Options, Remote};
use ordin_repo::{
    Checked, Draft, Freshness, Pushed, RootChange, RootPin, Target, apply, check_target,
    draft_root, package_tag, push,
};

fn options(ca: &Ca) -> Options {
    Options {
        pause: Duration::from_millis(1),
        roots: Some(vec![ca.der()]),
        ..Options::default()
    }
}

fn sha256(bytes: &[u8]) -> String {
    BlobId::of(bytes).sha256.to_string()[7..].to_owned()
}

/// A registry that answers what `odd` gives for a request, if anything.
fn registry(ca: &Ca, odd: impl Fn(&Request) -> Option<Reply> + Send + Sync + 'static) -> Fake {
    Fake::start(ca, sha256, odd)
}

fn target(ca: &Ca, fake: &Fake) -> Target {
    Target::new(&fake.url().parse().unwrap(), None, options(ca)).unwrap()
}

fn push_dir(ca: &Ca, dir: &Path, fake: &Fake) -> Result<Pushed, Error> {
    let mut out = LocalDir::open(dir).unwrap();
    push(&mut out, &target(ca, fake), Timestamp::now())
}

fn push_repo(ca: &Ca, repo: &Repo, fake: &Fake) -> Result<Pushed, Error> {
    push_dir(ca, &repo.path, fake)
}

/// Checks every file of what `urls` serve, the first called first, as a
/// new host that trusts `repo`'s first root.
fn read(ca: &Ca, repo: &Repo, urls: &[&str]) -> Result<Checked, Error> {
    let urls: Vec<_> = urls.iter().map(|u| u.parse().unwrap()).collect();
    let remote = Remote::new(&urls, options(ca)).unwrap();
    let state = tempfile::tempdir().unwrap();
    ordin_repo::verify_remote(
        &remote,
        None,
        &state.path().join("state"),
        &RootPin::of(&fs::read(repo.path.join("metadata/1.root.json")).unwrap()),
        Freshness::Enforce,
        &repo.sigstore,
        Depth::Contents,
    )
}

/// As [`read`], of the directory itself.
fn local(repo: &Repo) -> Checked {
    let state = tempfile::tempdir().unwrap();
    ordin_repo::verify(
        &repo.path,
        &state.path().join("state"),
        &RootPin::of(&fs::read(repo.path.join("metadata/1.root.json")).unwrap()),
        Freshness::Enforce,
        &repo.sigstore,
        Depth::Contents,
    )
    .unwrap()
}

fn tags(fake: &Fake) -> BTreeMap<String, Vec<u8>> {
    fake.store.lock().unwrap().tags.clone()
}

/// How many requests so far would have changed the registry.
fn writes(fake: &Fake) -> usize {
    let asked = fake.asked();
    asked
        .iter()
        .filter(|(m, _)| m != "GET" && m != "HEAD")
        .count()
}

/// Tags the file `bytes` as `tag` in the registry.
fn plant(fake: &Fake, tag: &str, bytes: &[u8]) {
    let id = BlobId::of(bytes);
    let mut store = fake.store.lock().unwrap();
    store.blobs.insert(id.sha256.to_string(), bytes.to_vec());
    store
        .tags
        .insert(tag.to_owned(), Image::file(id).to_bytes());
}

/// Two packages with a license text that share a file, so also its chunks,
/// and each have one of their own, and a third signed by an identity.
fn stocked() -> Repo {
    let repo = Repo::new();
    let all = namespace("all", &["*"], &[repo.signer.public_key()], &[keyless_pin()]);
    repo.set(&grants(vec![all]), 1).unwrap();
    let mut files = vec![repo.add("keyless.ordin", KEYLESS)];
    for (name, seed) in [("one", 1), ("two", 2)] {
        let bytes = licensed(
            name,
            "1.0",
            vec![
                file("/own", &noise(seed, 5000)),
                file("/shared", &noise(9, 5000)),
            ],
            "",
            &BTreeMap::from([("MIT".to_owned(), b"a license".to_vec())]),
            &[&repo.signer],
        );
        files.push(repo.add(&format!("{name}.ordin"), &bytes));
    }
    repo.publish(&files, 2).unwrap();
    repo
}

/// Every tag a package of `repo` has.
fn package_tags(repo: &Repo) -> BTreeSet<String> {
    let index = repo.index();
    let shards = (0..=u8::MAX).zip(&index.shards).map(|(n, record)| {
        Shard::from_compressed(&repo.object(&record.digest), record, n).unwrap()
    });
    shards
        .flat_map(|s| s.keys.into_values().flatten())
        .map(|e| package_tag(&e.manifest))
        .collect()
}

#[test]
fn a_pushed_repository_is_read_as_its_directory_is() {
    let repo = stocked();
    let before = repo.files();
    let ca = Ca::new();
    let fake = registry(&ca, |_| None);
    let pushed = push_repo(&ca, &repo, &fake).unwrap();
    assert_eq!(pushed.snapshot, repo.index().snapshot);
    assert_eq!(pushed.timestamp, 3);
    assert_eq!((pushed.packages.written, pushed.packages.reused), (3, 0));
    // The snapshot, grants, targets, index, snapshot, root and timestamp.
    assert_eq!((pushed.files.written, pushed.files.reused), (7, 0));
    assert!(pushed.blobs.written > 256, "{pushed:?}");
    // The license text and the signed-by-no-one parts they share.
    assert!(pushed.blobs.reused > 0, "{pushed:?}");
    let stored = |fake: &Fake| -> u64 {
        let store = fake.store.lock().unwrap();
        store.blobs.values().map(|b| b.len() as u64).sum()
    };
    // Every image's empty config is the one blob not counted.
    assert_eq!(pushed.bytes, stored(&fake) - 2);

    // The tags are the packages', and each file's own name.
    let mut expected = package_tags(&repo);
    assert_eq!(expected.len(), 3);
    expected.extend(
        before
            .keys()
            .filter_map(|p| {
                p.strip_prefix("metadata/")
                    .or_else(|| p.strip_prefix("snapshots/"))
            })
            // The first snapshot is in the directory, but not current, nor
            // are the metadata versions before.
            .filter(|name| {
                let old = ["1.targets.json", "1.index.json", "2.index.json"];
                let older = ["1.snapshot.json", "2.snapshot.json"];
                let current = [
                    repo.current().index.file_name(),
                    repo.current().grants.file_name(),
                ];
                !old.contains(name)
                    && !older.contains(name)
                    && (before.contains_key(&format!("metadata/{name}"))
                        || current.iter().any(|c| c == name))
            })
            .map(str::to_owned),
    );
    assert_eq!(tags(&fake).into_keys().collect::<BTreeSet<_>>(), expected);
    // The timestamp was moved last, after every other request.
    let asked = fake.asked();
    let last = asked.last().unwrap();
    assert_eq!(last.0, "PUT");
    assert_eq!(last.1, "manifests/timestamp.json");

    // A host that reads it sees what one that reads the directory does.
    assert_eq!(read(&ca, &repo, &[&fake.url()]).unwrap(), local(&repo));
    assert_eq!(local(&repo).packages, 3);

    // Pushed again, nothing is sent, and the directory never changes.
    let sent = writes(&fake);
    let again = push_repo(&ca, &repo, &fake).unwrap();
    assert_eq!((again.packages.written, again.packages.reused), (0, 3));
    assert_eq!((again.files.written, again.files.reused), (0, 7));
    assert_eq!(
        (again.blobs.written, again.blobs.reused, again.bytes),
        (0, 0, 0)
    );
    assert_eq!(writes(&fake), sent);
    assert_eq!(repo.files(), before);
}

#[test]
fn an_empty_repository_is_pushed_and_then_what_is_new() {
    let repo = Repo::new();
    let ca = Ca::new();
    let fake = registry(&ca, |_| None);
    let pushed = push_repo(&ca, &repo, &fake).unwrap();
    assert_eq!((pushed.timestamp, pushed.packages.written), (1, 0));
    assert_eq!(read(&ca, &repo, &[&fake.url()]).unwrap(), local(&repo));
    let first = tags(&fake);
    let one = web(&repo, "1.0", 1, &[&repo.signer]);
    repo.publish(&[one], 1).unwrap();
    check_target(
        &mut LocalDir::open(&repo.path).unwrap(),
        &target(&ca, &fake),
    )
    .unwrap();
    let pushed = push_repo(&ca, &repo, &fake).unwrap();
    assert_eq!((pushed.packages.written, pushed.packages.reused), (1, 0));
    // The grants, targets and root are the same.
    assert_eq!((pushed.files.written, pushed.files.reused), (4, 3));
    // Only the shards that list the package are new.
    assert!(pushed.blobs.reused > 250, "{pushed:?}");
    assert_eq!(read(&ca, &repo, &[&fake.url()]).unwrap(), local(&repo));
    // Only the timestamp moved, and nothing is removed.
    let now = tags(&fake);
    for (tag, image) in &first {
        assert_eq!(
            now.get(tag) == Some(image),
            tag != "timestamp.json",
            "{tag}"
        );
    }
}

#[test]
fn an_interrupted_push_leaves_what_was_there_and_is_finished_by_another() {
    let repo = Repo::new();
    let one = web(&repo, "1.0", 1, &[&repo.signer]);
    repo.publish(&[one], 1).unwrap();
    let ca = Ca::new();
    // It refuses each write once `left` is used up.
    let left = Arc::new(AtomicUsize::new(usize::MAX));
    let allowed = Arc::clone(&left);
    let fake = registry(&ca, move |r| {
        let taken = r.method == "PUT"
            && allowed
                .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
                .is_err();
        taken.then(|| Reply::status(403))
    });
    push_repo(&ca, &repo, &fake).unwrap();
    let before = tags(&fake);
    let seen = local(&repo);
    let lib = vec![file("/lib", &noise(3, 1200))];
    let lib = package("lib", "1", lib, "", &[&repo.signer]);
    let next = [
        web(&repo, "2.0", 1, &[&repo.signer]),
        repo.add("lib.ordin", &lib),
    ];
    repo.publish(&next, 2).unwrap();
    let whole = registry(&ca, |_| None);
    push_repo(&ca, &repo, &whole).unwrap();

    // Each push makes one more write than the one before did.
    let mut interrupted = 0;
    loop {
        left.store(1, Ordering::SeqCst);
        match push_repo(&ca, &repo, &fake) {
            Ok(_) => break,
            Err(e) => assert!(matches!(e, Error::Fetch(_)), "{e}"),
        }
        interrupted += 1;
        assert!(interrupted < 200, "it never ends");
        let now = tags(&fake);
        for (tag, image) in &before {
            assert_eq!(now.get(tag), Some(image), "{tag} after {interrupted}");
        }
        if interrupted % 10 == 0 {
            assert_eq!(read(&ca, &repo, &[&fake.url()]).unwrap(), seen);
        }
    }
    // Two packages, their parts, shards, the snapshot and its metadata.
    assert!(interrupted > 20, "{interrupted}");
    assert_eq!(read(&ca, &repo, &[&fake.url()]).unwrap(), local(&repo));
    let (now, whole) = (tags(&fake), tags(&whole));
    for (tag, image) in &whole {
        assert_eq!(now.get(tag), Some(image), "{tag}");
    }
}

#[test]
fn a_registry_with_another_or_a_newer_repository_is_refused() {
    let repo = Repo::new();
    let copies = tempfile::tempdir().unwrap();
    let [behind, beside] = ["behind", "beside"].map(|name| {
        let copy = copies.path().join(name);
        copy_dir(&repo.path, &copy);
        copy
    });
    let one = web(&repo, "1.0", 1, &[&repo.signer]);
    let two = web(&repo, "2.0", 2, &[&repo.signer]);
    repo.publish(&[one], 1).unwrap();
    repo.publish_to(&mut LocalDir::open(&beside).unwrap(), &[two], 2)
        .unwrap();
    let ca = Ca::new();
    let fake = registry(&ca, |_| None);
    push_repo(&ca, &repo, &fake).unwrap();
    let (before, sent) = (tags(&fake), writes(&fake));
    let refused = |dir: &Path, why: &str| {
        let e = push_dir(&ca, dir, &fake).unwrap_err();
        assert_eq!(e.to_string(), format!("{}/: {why}", fake.url()));
        let mut out = LocalDir::open(dir).unwrap();
        let checked = check_target(&mut out, &target(&ca, &fake)).unwrap_err();
        assert_eq!(checked.to_string(), e.to_string());
        assert_eq!(writes(&fake), sent);
    };
    let other = "holds another repository, which a push never replaces";
    refused(&Repo::new().path, other);
    refused(
        &behind,
        "its timestamp is version 2, and the directory's is version 1: it was pushed from a newer or another copy of this repository",
    );
    refused(
        &beside,
        "its timestamp is version 2, and the directory's is version 2: it was pushed from a newer or another copy of this repository",
    );
    assert_eq!(tags(&fake), before);
    // Nor one whose timestamp can't be read, or that has no root.
    for timestamp in [
        &b"\xff"[..],
        b"no JSON",
        b"[]",
        b"{}",
        br#"{"signed":1}"#,
        br#"{"signed":{}}"#,
        br#"{"signed":{"version":"1"}}"#,
        br#"{"signed":{"version":-1}}"#,
    ] {
        plant(&fake, "timestamp.json", timestamp);
        refused(&repo.path, "its timestamp.json can't be read");
    }
    fake.store.lock().unwrap().tags.remove("1.root.json");
    refused(&repo.path, other);
}

#[test]
fn a_file_that_never_changes_is_never_replaced() {
    let repo = stocked();
    let ca = Ca::new();
    for name in ["2.targets.json", &repo.current().index.file_name()] {
        let fake = registry(&ca, |_| None);
        plant(&fake, name, b"another");
        let e = push_repo(&ca, &repo, &fake).unwrap_err();
        assert_eq!(
            e.to_string(),
            format!(
                "{}/: already has another {name}, which is never replaced",
                fake.url()
            )
        );
        let tags = tags(&fake);
        assert_eq!(tags[name], Image::file(BlobId::of(b"another")).to_bytes());
        assert!(!tags.contains_key("timestamp.json"));
    }
}

#[test]
fn a_push_beside_another_stops_before_the_timestamp() {
    let repo = Repo::new();
    let first = fs::read(repo.path.join("metadata/timestamp.json")).unwrap();
    let one = web(&repo, "1.0", 1, &[&repo.signer]);
    repo.publish(&[one], 1).unwrap();
    let ca = Ca::new();
    // Another push moves the timestamp just before this one would.
    let fake = registry(&ca, {
        let first = first.clone();
        move |r| {
            let id = BlobId::of(&first);
            if r.path.ends_with("/manifests/timestamp.json") && r.before > 0 {
                return Some(Reply::file(&Image::file(id).to_bytes(), r));
            }
            r.path
                .ends_with(&id.sha256.to_string())
                .then(|| Reply::file(&first, r))
        }
    });
    let e = push_repo(&ca, &repo, &fake).unwrap_err();
    assert_eq!(
        e.to_string(),
        format!(
            "{}/: another push changed it meanwhile; push again",
            fake.url()
        )
    );
    let tags = tags(&fake);
    assert!(tags.contains_key("2.snapshot.json"));
    assert!(!tags.contains_key("timestamp.json"));
}

#[test]
fn a_package_whose_image_isnt_whole_is_pushed_again() {
    let repo = stocked();
    let ca = Ca::new();
    let fake = registry(&ca, |_| None);
    push_repo(&ca, &repo, &fake).unwrap();
    let whole = tags(&fake);
    let [first, second, _] = package_tags(&repo)
        .into_iter()
        .collect::<Vec<_>>()
        .try_into()
        .unwrap();
    // One is no image of a package, and the other is another's.
    plant(&fake, &first, b"something");
    {
        let mut store = fake.store.lock().unwrap();
        let other = store.tags[package_tags(&repo).last().unwrap()].clone();
        store.tags.insert(second, other);
    }
    let pushed = push_repo(&ca, &repo, &fake).unwrap();
    assert_eq!((pushed.packages.written, pushed.packages.reused), (2, 1));
    assert_eq!(pushed.blobs.written, 0);
    assert_eq!(tags(&fake), whole);
    // A third lacks only its signature.
    let one = &repo.shard("one").keys["one"][0];
    let tag = package_tag(&one.manifest);
    let text = String::from_utf8(whole[&tag].clone()).unwrap();
    let signature = one.signatures[0].digest.to_string();
    // Each layer starts with its annotations, and ends with a comma.
    let layers = text.split("{\"annotations\"");
    let unsigned: Vec<&str> = layers.filter(|l| !l.contains(&signature)).collect();
    let unsigned = unsigned.join("{\"annotations\"").into_bytes();
    assert!(unsigned.len() < text.len());
    let image = Image::from_bytes(&unsigned).unwrap();
    assert_eq!(image.main().blake3, one.manifest);
    fake.store.lock().unwrap().tags.insert(tag, unsigned);
    let pushed = push_repo(&ca, &repo, &fake).unwrap();
    assert_eq!((pushed.packages.written, pushed.packages.reused), (1, 2));
    assert_eq!(tags(&fake), whole);
}

#[test]
fn a_damaged_directory_is_never_pushed() {
    let repo = stocked();
    let entry = repo.shard("one").keys["one"][0].clone();
    let (manifest, _) = Manifest::from_signed_bytes(&repo.object(&entry.manifest)).unwrap();
    let tree = manifest.facets.values().next().unwrap().tree;
    let chunk = {
        let files = repo.files();
        let mut chunks = files.keys().filter(|p| p.starts_with("chunks/"));
        chunks.next().unwrap().clone()
    };
    let object = |digest: &Digest| RepoPath::object(digest).to_string();
    let ca = Ca::new();
    for path in [
        object(&repo.index().shards[0].digest),
        object(&entry.manifest),
        object(&entry.signatures[0].digest),
        object(&entry.chunk_index),
        object(&tree),
        object(manifest.license.texts.values().next().unwrap()),
        chunk,
        "metadata/2.targets.json".to_owned(),
    ] {
        let at = repo.path.join(&path);
        let bytes = fs::read(&at).unwrap();
        for damaged in [None, Some(&b"damaged"[..])] {
            match damaged {
                None => fs::remove_file(&at).unwrap(),
                Some(damaged) => fs::write(&at, damaged).unwrap(),
            }
            let fake = registry(&ca, |_| None);
            let e = push_repo(&ca, &repo, &fake).unwrap_err().to_string();
            assert!(e.contains(path.rsplit('/').next().unwrap()), "{path}: {e}");
            assert!(!tags(&fake).contains_key("timestamp.json"), "{path}");
        }
        fs::write(&at, bytes).unwrap();
    }
    // Nor is one whose root and targets have expired.
    let fake = registry(&ca, |_| None);
    let late = repo.at(20 * 365 * DAY);
    let mut out = LocalDir::open(&repo.path).unwrap();
    let e = push(&mut out, &target(&ca, &fake), late).unwrap_err();
    assert!(matches!(e, Error::Tuf(_)), "{e}");
    assert!(fake.asked().is_empty());
}

#[test]
fn every_version_of_the_root_is_pushed_and_a_host_follows() {
    let repo = Repo::new();
    let one = web(&repo, "1.0", 1, &[&repo.signer]);
    repo.publish(&[one], 1).unwrap();
    let ca = Ca::new();
    let fake = registry(&ca, |_| None);
    push_repo(&ca, &repo, &fake).unwrap();
    let online = OnlineKeys {
        timestamp: role_key(),
        ..repo.online()
    };
    let mut seconds = 2;
    let mut root = |change: &RootChange| {
        let mut out = LocalDir::open(&repo.path).unwrap();
        let life = Lifetimes::default();
        let mut draft: Draft = draft_root(&mut out, change, repo.at(seconds), &life).unwrap();
        draft
            .sign(&repo.keys.root.keys[0], Timestamp::now())
            .unwrap();
        apply(&mut out, &[draft], &online, repo.at(seconds + 1), &life).unwrap();
        seconds += 2;
    };
    root(&RootChange {
        timestamp: Some(online.timestamp.public_key()),
        ..RootChange::default()
    });
    root(&RootChange::default());
    let pushed = push_repo(&ca, &repo, &fake).unwrap();
    // Two roots, and the metadata signed since.
    assert!(pushed.files.written >= 3, "{pushed:?}");
    assert_eq!(pushed.packages.reused, 1);
    let tags = tags(&fake);
    for name in ["1.root.json", "2.root.json", "3.root.json"] {
        assert!(tags.contains_key(name), "{name}");
    }
    assert_eq!(read(&ca, &repo, &[&fake.url()]).unwrap(), local(&repo));
}

#[test]
fn a_registry_and_a_web_server_are_each_others_mirrors() {
    let repo = stocked();
    let ca = Ca::new();
    let files = Server::directory(&ca, &repo.path);
    // Each has every tag and file, but one's objects are wrong.
    let no_objects = {
        let dir = repo.path.clone();
        Server::start(&ca, move |r| match fs::read(dir.join(&r.path)) {
            Ok(bytes) if !r.path.starts_with("objects/") => Reply::file(&bytes, r),
            Ok(_) => Reply::file(b"wrong", r),
            Err(_) => Reply::status(404),
        })
    };
    let fake = registry(&ca, |_| None);
    push_repo(&ca, &repo, &fake).unwrap();
    let checked = read(&ca, &repo, &[&no_objects.url(), &fake.url()]).unwrap();
    assert_eq!(checked, local(&repo));

    let spoiled = registry(&ca, |_| None);
    push_repo(&ca, &repo, &spoiled).unwrap();
    for tag in package_tags(&repo) {
        spoiled.store.lock().unwrap().tags.remove(&tag);
    }
    let checked = read(&ca, &repo, &[&spoiled.url(), &files.url()]).unwrap();
    assert_eq!(checked, local(&repo));
    // Alone, it lacks them.
    let e = read(&ca, &repo, &[&spoiled.url()]).unwrap_err();
    assert!(matches!(e, Error::Fetch(_)), "{e}");
}
