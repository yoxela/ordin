// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! Opening a remote repository's snapshot to install from (ORD-323): what
//! of the index is read, and what is refused.

use ordin_repo::index::ALWAYS;
use ordin_repo::{Key, Snapshot};
use ordin_tree::File;

use super::*;

/// Opens the current snapshot of `repo`, which `server` serves, from a new
/// trusted state, and runs `run` with it.
fn opened<T>(repo: &Repo, ca: &Ca, server: &Server, run: impl FnOnce(&Snapshot<'_>) -> T) -> T {
    let remote = remote(ca, &[server]);
    let state = tempfile::tempdir().unwrap();
    let snapshot = Snapshot::open(
        &remote,
        None,
        &state.path().join("state"),
        &pin(repo),
        Freshness::Enforce,
        &repo.sigstore,
    )
    .unwrap();
    run(&snapshot)
}

/// The keys `of`: `~` before one looks for what supplements it.
fn keys(of: &[&str]) -> BTreeSet<Key> {
    of.iter()
        .map(|k| match k.strip_prefix('~') {
            Some(k) => Key::Supplements(k.to_owned()),
            None => Key::Provides((*k).to_owned()),
        })
        .collect()
}

/// The names of the packages in the closure of `start`, where a package
/// leads to what `follow` says of its name.
fn names(
    snapshot: &Snapshot<'_>,
    start: &[&str],
    follow: impl Fn(&str) -> BTreeSet<Key>,
) -> Result<Vec<String>, Error> {
    let entries = snapshot.closure(keys(start), |e| Ok::<_, Error>(follow(&e.identity().name)))?;
    let mut names: Vec<String> = entries
        .values()
        .map(|e| e.identity().name.clone())
        .collect();
    names.sort();
    Ok(names)
}

/// A repository of the packages `names`, each with one file.
fn repo_of(names: &[&str]) -> Repo {
    let repo = Repo::new();
    let files: Vec<PathBuf> = names
        .iter()
        .zip(1..)
        .map(|(name, seed)| {
            let files = vec![file("/own", &noise(seed, 3000))];
            let bytes = package(name, "1.0", files, "", &[&repo.signer]);
            repo.add(&format!("{name}.ordin"), &bytes)
        })
        .collect();
    repo.publish(&files, 1).unwrap();
    repo
}

#[test]
fn a_snapshot_is_the_one_the_repository_lists() {
    let repo = two_packages();
    let ca = Ca::new();
    let server = Server::directory(&ca, &repo.path);
    opened(&repo, &ca, &server, |snapshot| {
        let listed = repo.current().index;
        assert_eq!(snapshot.name(), listed.snapshot);
        assert_eq!(snapshot.digest().bytes(), &listed.sha256);
        assert!(snapshot.digest().to_string().starts_with("sha256:"));
        assert_eq!(snapshot.package_count(), 2);
        assert!(snapshot.stale().is_empty());
        assert!(snapshot.passed_over().is_empty());
    });
    // Opening it reads no shard.
    assert_eq!(paths(&server, "objects/"), [""; 0]);
    // A mirror passed over is said so.
    let broken = mirror(&ca, &repo.path, false, |r| {
        (r.path == "metadata/timestamp.json").then(|| Reply::file(b"{}", r))
    });
    let slow = mirror(&ca, &repo.path, true, |_| None);
    let remote = remote(&ca, &[&broken, &slow]);
    let state = tempfile::tempdir().unwrap();
    let snapshot = Snapshot::open(
        &remote,
        None,
        &state.path().join("state"),
        &pin(&repo),
        Freshness::Enforce,
        &repo.sigstore,
    )
    .unwrap();
    assert_eq!(snapshot.passed_over().len(), 1);
    assert_eq!(snapshot.passed_over()[0].mirror, broken.url());
}

#[test]
fn keys_are_followed_from_shard_to_shard_and_no_further() {
    let all = ["aa", "bb", "cc", "dd"];
    let repo = repo_of(&all);
    let ca = Ca::new();
    let server = Server::directory(&ca, &repo.path);
    // aa leads to bb, and bb back to aa and to one that isn't there.
    let follow = |name: &str| match name {
        "aa" => keys(&["bb"]),
        "bb" => keys(&["aa", "cap:none"]),
        _ => keys(&["dd"]),
    };
    opened(&repo, &ca, &server, |snapshot| {
        assert_eq!(names(snapshot, &["aa"], follow).unwrap(), ["aa", "bb"]);
    });
    // Only the shards of those three keys were read, each once.
    let index = repo.index();
    let mut shards: Vec<String> = keys(&["aa", "bb", "cap:none"])
        .iter()
        .map(|k| shard_of(k.text()))
        .collect::<BTreeSet<u8>>()
        .into_iter()
        .map(|n| RepoPath::object(&index.shards[usize::from(n)].digest).to_string())
        .collect::<BTreeSet<String>>()
        .into_iter()
        .collect();
    shards.sort_unstable();
    assert_eq!(paths(&server, "objects/"), shards);
    opened(&repo, &ca, &server, |snapshot| {
        assert_eq!(names(snapshot, &[], follow).unwrap(), [""; 0]);
        assert_eq!(names(snapshot, &["cc"], follow).unwrap(), ["cc", "dd"]);
        // What following refuses ends it.
        let e = snapshot
            .closure(keys(&["aa"]), |_| Err(Error::Repo("no".to_owned())))
            .unwrap_err();
        assert_eq!(e.to_string(), "no");
    });
}

#[test]
fn an_index_that_contradicts_itself_is_refused() {
    let repo = Repo::new();
    let one = web(&repo, "1.0", 1, &[&repo.signer]);
    repo.publish(&[one], 1).unwrap();
    let web = entry(&repo, "web");
    let ca = Ca::new();
    let server = Server::directory(&ca, &repo.path);
    let refused = |start: &[&str]| {
        opened(&repo, &ca, &server, |snapshot| {
            refusal(
                names(snapshot, start, |_| BTreeSet::new()).unwrap_err(),
                &web,
            )
        })
    };
    // Listed under a name that isn't its own, it could stand in for it.
    recraft(&repo, &[("web", &web), ("sshd", &web)], 1);
    assert_eq!(
        refused(&["sshd"]),
        "it is listed under \"sshd\", which it doesn't provide"
    );
    // Listed differently under another key.
    let other = IndexEntry::new(
        (web.manifest, web.manifest_size + 1),
        web.fields.clone(),
        (web.chunk_index, web.chunk_index_size),
        web.signatures.clone(),
        web.keyless.clone(),
    )
    .unwrap();
    recraft(&repo, &[("web", &web), ("cap:http", &other)], 1);
    assert_eq!(
        refused(&["web", "cap:http"]),
        "its entry under \"web\" isn't the one under another key"
    );
    // The same one under both is one package.
    recraft(&repo, &[("web", &web), ("cap:http", &web)], 1);
    opened(&repo, &ca, &server, |snapshot| {
        let found = names(snapshot, &["web", "cap:http"], |_| BTreeSet::new());
        assert_eq!(found.unwrap(), ["web"]);
    });
}

#[test]
fn what_may_supplement_is_found_beside_what_provides() {
    let repo = Repo::new();
    let lang = supplementer(&repo, "lang", r#""nginx and not apache""#, &repo.signer);
    let lonely = supplementer(&repo, "lonely", r#""not apache""#, &repo.signer);
    let one = web(&repo, "1.0", 1, &[&repo.signer]);
    repo.publish(&[lang, lonely, one], 1).unwrap();
    let ca = Ca::new();
    let server = Server::directory(&ca, &repo.path);
    let none = |_: &str| BTreeSet::new();
    opened(&repo, &ca, &server, |snapshot| {
        assert_eq!(names(snapshot, &["~nginx"], none).unwrap(), ["lang"]);
        assert_eq!(
            names(snapshot, &[&format!("~{ALWAYS}")], none).unwrap(),
            ["lonely"]
        );
        // Under the name, only what provides it; nothing provides nginx.
        assert_eq!(names(snapshot, &["nginx"], none).unwrap(), [""; 0]);
        assert_eq!(
            names(snapshot, &["~web", "~apache"], none).unwrap(),
            [""; 0]
        );
        assert_eq!(
            names(snapshot, &["web", "~nginx"], none).unwrap(),
            ["lang", "web"]
        );
    });
    // Listed as supplementing what its supplements don't reach, it could
    // draw itself in anywhere.
    let lang = entry(&repo, "lang");
    recraft(
        &repo,
        &[("lang", &lang), ("~nginx", &lang), ("~sshd", &lang)],
        1,
    );
    let e = opened(&repo, &ca, &server, |snapshot| {
        names(snapshot, &["~sshd"], none).unwrap_err()
    });
    assert_eq!(
        refusal(e, &lang),
        "it is listed as supplementing under \"sshd\", which its supplements don't reach"
    );
}

#[test]
fn a_packages_files_are_fetched_as_they_are_asked_for() {
    let repo = two_packages();
    let ca = Ca::new();
    let server = Server::directory(&ca, &repo.path);
    let one = entry(&repo, "one");
    opened(&repo, &ca, &server, |snapshot| {
        let packages = snapshot.packages(vec![one.clone()]).unwrap();
        let [package] = packages.as_slice() else {
            panic!("{packages:?}");
        };
        assert_eq!(package.digest(), one.manifest);
        assert_eq!(package.manifest().name.as_str(), "one");
        assert_eq!(Digest::blake3(package.manifest_bytes()), one.manifest);
        assert_eq!(
            package.signer(),
            format!("key {}", repo.signer.public_key())
        );
        let signatures: Vec<Vec<u8>> = package.signatures().collect();
        assert_eq!(signatures, [repo.object(&one.signatures[0].digest)]);

        let contents = snapshot.contents(package).unwrap();
        assert_eq!(contents.license_texts().len(), 1);
        assert!(
            contents
                .license_texts()
                .values()
                .all(|text| text == b"a license")
        );
        assert_eq!(paths(&server, "chunks/"), [""; 0]);
        let runtime: Facet = "runtime".parse().unwrap();
        let (digest, tree) = &contents.trees()[&runtime];
        assert_eq!(*digest, package.manifest().facets[&runtime].tree);
        let files: Vec<(&TreePath, &File)> = tree
            .entries()
            .iter()
            .filter_map(|e| match &e.kind {
                Kind::File(f) => Some((&e.path, f)),
                _ => None,
            })
            .collect();
        assert_eq!(files.len(), 2);
        let (path, own) = (&files[0].0.clone(), &files[0].1.clone());
        assert_eq!(path.as_str(), "/own");
        // Not asked for, its chunks aren't there.
        let mut out = Vec::new();
        let e = contents
            .read_file(&runtime, path, own, &mut out)
            .unwrap_err();
        assert!(e.to_string().ends_with(": is missing"), "{e}");
        contents.expect([own]).unwrap();
        let fetched = paths(&server, "chunks/").len();
        assert!(fetched > 1);
        out.clear();
        contents.read_file(&runtime, path, own, &mut out).unwrap();
        assert_eq!(out, noise(1, 5000));
        assert_eq!(paths(&server, "chunks/").len(), fetched);

        // Somewhere that can't be written is said so, not blamed on the
        // repository.
        let mut full = [0u8; 10];
        let e = contents
            .read_file(&runtime, path, own, &mut full.as_mut_slice())
            .unwrap_err();
        assert!(matches!(e, Error::Io { .. }), "{e}");
        assert!(
            e.to_string().starts_with("writing /own in facet runtime: "),
            "{e}"
        );
        let e = contents
            .read_file(&"doc".parse().unwrap(), path, own, &mut Vec::new())
            .unwrap_err();
        assert_eq!(e.to_string(), "the package has no facet doc");
        // A file the chunk index doesn't list is refused as it is read.
        let mut other = own.clone();
        other.content = Digest::blake3(b"other");
        contents.expect([&other]).unwrap();
        let e = contents
            .read_file(&runtime, path, &other, &mut Vec::new())
            .unwrap_err();
        assert!(matches!(e, Error::Corrupt { .. }), "{e}");

        // Done with, its chunks are gone, and are fetched again for
        // another that shares them.
        contents.done().unwrap();
        let contents = snapshot.contents(package).unwrap();
        contents.expect([own]).unwrap();
        assert_eq!(paths(&server, "chunks/").len(), 2 * fetched);
    });
    // No more of the other package than the index says was read.
    let two = entry(&repo, "two");
    let read = paths(&server, "objects/");
    assert!(!read.contains(&RepoPath::object(&two.manifest).to_string()));
    assert!(read.contains(&RepoPath::object(&one.manifest).to_string()));
}

#[test]
fn metadata_that_has_expired_is_taken_only_if_allowed_and_said_so() {
    // Online metadata that lasts 2 seconds, left to expire.
    let repo = Repo::new();
    let one = web(&repo, "1.0", 1, &[&repo.signer]);
    let short = SignedDuration::from_secs(2);
    let life = Lifetimes {
        index: short,
        snapshot: short,
        timestamp: short,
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
    let expired = at.checked_add(SignedDuration::from_secs(3)).unwrap();
    std::thread::sleep(expired.duration_since(Timestamp::now()).unsigned_abs());
    let ca = Ca::new();
    let server = Server::directory(&ca, &repo.path);
    let open = |freshness| {
        let state = tempfile::tempdir().unwrap();
        Snapshot::open(
            &remote(&ca, &[&server]),
            None,
            &state.path().join("state"),
            &pin(&repo),
            freshness,
            &repo.sigstore,
        )
        .map(|s| {
            let mut roles: Vec<String> = s.stale().iter().map(|s| s.role.clone()).collect();
            roles.sort();
            (roles, s.package_count())
        })
    };
    let e = open(Freshness::Enforce).unwrap_err();
    assert!(
        matches!(&e, Error::Tuf(ordin_tuf::Error::Stale { role }) if role == "timestamp"),
        "{e}"
    );
    let (roles, packages) = open(Freshness::AllowStale).unwrap();
    assert_eq!(roles, ["index", "snapshot", "timestamp"]);
    assert_eq!(packages, 1);
}

#[test]
fn the_updates_of_a_base_are_found_highest_first() {
    let repo = Repo::new();
    let mut files = vec![
        web(&repo, "1.0", 1, &[&repo.signer]),
        web(&repo, "2.0", 2, &[&repo.signer]),
    ];
    files.extend([1, 3, 2].map(|level| web_update(&repo, "1.0", level)));
    repo.publish(&files, 1).unwrap();
    let ca = Ca::new();
    let server = Server::directory(&ca, &repo.path);
    opened(&repo, &ca, &server, |snapshot| {
        let listed = snapshot
            .closure(keys(&["web"]), |_| Ok::<_, Error>(BTreeSet::new()))
            .unwrap();
        let of = |version: &str| {
            listed
                .values()
                .find(|e| e.identity().version.to_string() == version)
                .unwrap()
        };
        let versions = |bases: &[&str]| -> Vec<String> {
            let bases: Vec<_> = bases.iter().map(|v| of(v)).collect();
            snapshot
                .updates(&bases)
                .unwrap()
                .iter()
                .map(|e| e.identity().version.to_string())
                .collect()
        };
        assert_eq!(versions(&["1.0-1"]), ["1.0-1+u3", "1.0-1+u2", "1.0-1+u1"]);
        // Another version of it has none, and an update is no base.
        assert_eq!(versions(&["2.0-1"]), [""; 0]);
        assert_eq!(versions(&["1.0-1+u1"]), [""; 0]);
        assert_eq!(versions(&[]), [""; 0]);
        // Each base's, in the order given.
        assert_eq!(versions(&["2.0-1", "1.0-1"]).len(), 3);
    });
}

#[test]
fn a_snapshot_checked_whole_says_which_mirrors_were_passed_over() {
    let repo = repo_of(&["one", "two"]);
    let ca = Ca::new();
    let broken = mirror(&ca, &repo.path, false, |r| {
        r.path
            .ends_with(".snapshot.json")
            .then(|| Reply::file(b"{}", r))
    });
    let fine = mirror(&ca, &repo.path, true, |_| None);
    let remote = remote(&ca, &[&broken, &fine]);
    let state = tempfile::tempdir().unwrap();
    let snapshot = Snapshot::open(
        &remote,
        None,
        &state.path().join("state"),
        &pin(&repo),
        Freshness::Enforce,
        &repo.sigstore,
    )
    .unwrap();
    let checked = snapshot.check(None, Depth::Packages).unwrap();
    assert_eq!(checked.packages, 2);
    assert_eq!(checked.passed_over, snapshot.passed_over());
    let [passed] = checked.passed_over.as_slice() else {
        panic!("{:?}", checked.passed_over);
    };
    assert_eq!(passed.mirror, broken.url());
}
