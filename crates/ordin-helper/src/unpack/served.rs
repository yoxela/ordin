// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! The unpack role served in the test process (see `crate::serving`), with
//! `ordind` reading the repository's files straight from its directory,
//! as a fetch helper reads them from a mirror. `tests/roles.rs` serves it
//! confined, through a real fetch helper.

use std::fs;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use ordin_core::{Algorithm, Digest};
use ordin_helper_api::unpack::{
    Answer, Bound, FILES, MAX_FILES, Object, ObjectKind, Request, Setup, Written, file_name, list,
};
use ordin_helper_api::verify::{Ask, Repository, memfd};
use ordin_plan::Lock;
use ordin_sign::TrustedRoot;
use ordin_tree::Kind;

use super::{Part, placed};
use crate::fixture::{asking, direct, paths, related, resolving, tree};
use crate::serving::{self, Ordind, contents, holding, lent, sealed};
use crate::verify::served::{MIRROR, Served, fetched};

/// A plan's lock for `ask` against the repository in `repo`, as `ordin
/// resolve` makes one, and the snapshot it is bound to.
fn locked(repo: &Path, pin: Digest, ask: &Ask) -> (Lock, Bound) {
    let sigstore = TrustedRoot::public_good().unwrap();
    let state = tempfile::tempdir().unwrap();
    let snapshot = direct(repo, state.path(), pin, &sigstore);
    let request = resolving(ask);
    let reached = ordin_install::reachable(&snapshot, &request).unwrap();
    let mut lock = ordin_solve::solve(&reached.candidates, &request).unwrap();
    let bound = Bound {
        snapshot: snapshot.name().to_owned(),
        index: snapshot.digest(),
    };
    lock.snapshot = Some(ordin_plan::Snapshot {
        name: bound.snapshot.clone(),
        index: bound.index,
    });
    (lock, bound)
}

/// The unpack role serving `setup`, keeping what it writes in `scratch`.
fn unpacking_with(scratch: &Path, setup: &Setup, fds: &[BorrowedFd<'_>]) -> Ordind {
    let dir = scratch.to_owned();
    let unpack = serving::serve(move |session| super::serve(session, &dir), Vec::new());
    unpack.send(setup, fds);
    unpack
}

/// The setup for the repository whose root `pin` names, bound to `bound`.
fn setup(pin: Digest, bound: Bound) -> Setup {
    Setup {
        repository: Repository {
            pin,
            state: Vec::new(),
        },
        snapshot: bound,
        allow_stale: false,
        trusted_root: None,
    }
}

/// Sends `request` with `fds`, answering each fetch from `served`, and
/// returns the answer; or why the role failed.
fn relay(
    unpack: &mut Ordind,
    served: Served<'_>,
    request: &Request,
    fds: &[BorrowedFd<'_>],
) -> Result<Answer, String> {
    unpack.send(request, fds);
    loop {
        let (answer, _): (Answer, Vec<OwnedFd>) = unpack.recv(0)?;
        match answer {
            Answer::Fetch(ask) => {
                let (answer, fds) = fetched(served, ask);
                unpack.send(
                    &ordin_helper_api::unpack::Request::Fetched(answer),
                    &lent(&fds),
                );
            }
            answer => return Ok(answer),
        }
    }
}

/// A request `ordind` sends, with the memfds that go with it.
type Sent = (Request, Vec<OwnedFd>);

/// What the unpack role said, which must be that it failed.
fn failed(result: Result<Answer, String>) -> String {
    match result {
        Err(why) => why,
        Ok(answer) => panic!("it should have failed, not answered {answer:?}"),
    }
}

/// The unpack role for `lock`, opened.
fn opened(
    scratch: &Path,
    served: Served<'_>,
    pin: Digest,
    ask: &Ask,
    lock: &Lock,
    bound: Bound,
) -> Ordind {
    let mut unpack = unpacking_with(scratch, &setup(pin, bound), &[]);
    let bytes = sealed(&lock.to_canonical_bytes().unwrap());
    let answer = relay(
        &mut unpack,
        served,
        &Request::Open(ask.clone()),
        &[bytes.as_fd()],
    )
    .unwrap();
    assert!(matches!(answer, Answer::Opened(_)), "{answer:?}");
    unpack
}

/// The metadata of the package `manifest`, written by the role, and where
/// each object of it is.
fn package(unpack: &mut Ordind, served: Served<'_>, manifest: Digest) -> (Vec<Object>, Vec<u8>) {
    let out = memfd().unwrap();
    let answer = relay(
        unpack,
        served,
        &Request::Package { manifest },
        &[out.as_fd()],
    )
    .unwrap();
    let Answer::Package(objects) = answer else {
        panic!("a package was answered with {answer:?}");
    };
    (objects, contents(&out))
}

/// The fs-verity digest of the one file of the fixture's package `name`.
fn file_of(name: &str, level: u32) -> Digest {
    let bytes = format!("{name} at level {level}").into_bytes();
    tree(name, &bytes)
        .entries()
        .iter()
        .find_map(|e| match &e.kind {
            Kind::File(file) => Some(file.fsverity),
            _ => None,
        })
        .unwrap()
}

/// Asks for `files` of `manifest`.
fn files(
    unpack: &mut Ordind,
    served: Served<'_>,
    manifest: Digest,
    files: &[Digest],
) -> Result<Answer, String> {
    let asked = sealed(&list(files));
    relay(
        unpack,
        served,
        &Request::Files { manifest },
        &[asked.as_fd()],
    )
}

#[test]
fn a_session_opens_the_plans_snapshot_and_writes_only_what_is_asked() {
    let top = tempfile::tempdir().unwrap();
    let repo = top.path().join("repo");
    let pin = related(&repo);
    let served = Served::at(&repo, MIRROR);
    let ask = asking(&["web"]);
    let (lock, bound) = locked(&repo, pin, &ask);
    let bytes = lock.to_canonical_bytes().unwrap();
    let scratch = top.path().join("scratch");
    fs::create_dir(&scratch).unwrap();
    let mut unpack = unpacking_with(&scratch, &setup(pin, bound.clone()), &[]);
    let fd = sealed(&bytes);
    let answer = relay(
        &mut unpack,
        served,
        &Request::Open(ask.clone()),
        &[fd.as_fd()],
    )
    .unwrap();
    let Answer::Opened(opened) = answer else {
        panic!("the snapshot was answered with {answer:?}");
    };
    // The snapshot is the plan's, the lock the one handed in, and every
    // package it chose is said, in its order.
    assert_eq!(opened.repository.snapshot, bound.snapshot);
    assert_eq!(opened.repository.index, bound.index);
    assert_eq!(opened.lock, Digest::blake3(&bytes));
    let chosen: Vec<Digest> = lock.packages.iter().map(|p| p.manifest).collect();
    assert_eq!(
        opened
            .packages
            .iter()
            .map(|p| p.manifest)
            .collect::<Vec<_>>(),
        chosen
    );
    assert_eq!(chosen.len(), 2, "web and lib");
    for (n, package_of) in lock.packages.iter().enumerate() {
        let manifest = package_of.manifest;
        let (objects, written) = package(&mut unpack, served, manifest);
        // Each object is where it is said to be, named by its bytes, and
        // nothing else is written.
        let mut end = 0;
        for object in &objects {
            assert_eq!(object.offset, end);
            end += object.length;
            let at = usize::try_from(object.offset).unwrap();
            let bytes = &written[at..at + usize::try_from(object.length).unwrap()];
            assert_eq!(Digest::blake3(bytes), object.digest, "{object:?}");
        }
        assert_eq!(end, written.len() as u64);
        let kinds: Vec<ObjectKind> = objects.iter().map(|o| o.kind).collect();
        assert_eq!(
            kinds,
            [
                ObjectKind::Manifest,
                ObjectKind::Tree,
                ObjectKind::LicenseText,
                ObjectKind::Signature
            ]
        );
        assert_eq!(objects[0].digest, manifest);
        let name = package_of.name.as_str();
        let file = file_of(name, 0);
        let answer = files(&mut unpack, served, manifest, &[file]).unwrap();
        let size = format!("{name} at level 0").len() as u64;
        assert_eq!(
            answer,
            Answer::Written(Written {
                files: 1,
                bytes: size
            })
        );
        let at = scratch.join(FILES).join(file_name(&file));
        assert_eq!(
            fs::read(&at).unwrap(),
            format!("{name} at level 0").into_bytes()
        );
        assert_eq!(
            fs::metadata(&at).unwrap().permissions().mode() & 0o7777,
            0o600
        );
        // None but the files asked for are written.
        assert_eq!(
            paths(&scratch.join(FILES)).len(),
            n + 1,
            "{:?}",
            paths(&scratch.join(FILES))
        );
    }
    assert_eq!(
        fs::metadata(scratch.join(FILES))
            .unwrap()
            .permissions()
            .mode()
            & 0o7777,
        0o700
    );
    unpack.finish().unwrap();
    // Nothing is kept but the trusted state and the files written: what
    // was fetched went to a temporary directory.
    let kept: Vec<String> = fs::read_dir(&scratch)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .collect();
    assert_eq!(kept, [FILES, ordin_helper_api::unpack::STATE]);
}

#[test]
fn a_session_ordind_ends_early_ends_well() {
    let top = tempfile::tempdir().unwrap();
    let repo = top.path().join("repo");
    let pin = related(&repo);
    let served = Served::at(&repo, MIRROR);
    let ask = asking(&["web"]);
    let (lock, bound) = locked(&repo, pin, &ask);
    // Before it opens, and once it has.
    let scratch = top.path().join("before");
    fs::create_dir(&scratch).unwrap();
    let unpack = unpacking_with(&scratch, &setup(pin, bound.clone()), &[]);
    unpack.finish().unwrap();
    let scratch = top.path().join("open");
    fs::create_dir(&scratch).unwrap();
    let unpack = opened(&scratch, served, pin, &ask, &lock, bound.clone());
    unpack.finish().unwrap();
    // And with a package asked for, whose chunks are removed.
    let scratch = top.path().join("package");
    fs::create_dir(&scratch).unwrap();
    let mut unpack = opened(&scratch, served, pin, &ask, &lock, bound);
    let manifest = lock.packages[0].manifest;
    package(&mut unpack, served, manifest);
    let file = file_of(lock.packages[0].name.as_str(), 0);
    files(&mut unpack, served, manifest, &[file]).unwrap();
    unpack.finish().unwrap();
}

#[test]
fn a_snapshot_that_isnt_the_plans_is_refused() {
    let top = tempfile::tempdir().unwrap();
    let repo = top.path().join("repo");
    let pin = related(&repo);
    let served = Served::at(&repo, MIRROR);
    let ask = asking(&["web"]);
    let (lock, bound) = locked(&repo, pin, &ask);
    let other_index = Digest::new(Algorithm::Sha256, [7; 32]);
    for (other, says) in [
        (
            Bound {
                snapshot: "20000101T000000Z".to_owned(),
                index: bound.index,
            },
            format!(
                "the repository's current snapshot is {} with the index {}, not the plan's, \
                 20000101T000000Z with the index {}: plan again",
                bound.snapshot, bound.index, bound.index
            ),
        ),
        (
            Bound {
                snapshot: bound.snapshot.clone(),
                index: other_index,
            },
            format!(
                "the repository's current snapshot is {} with the index {}, not the plan's, {} \
                 with the index {other_index}: plan again",
                bound.snapshot, bound.index, bound.snapshot
            ),
        ),
    ] {
        let scratch = tempfile::tempdir().unwrap();
        let mut unpack = unpacking_with(scratch.path(), &setup(pin, other), &[]);
        let fd = sealed(&lock.to_canonical_bytes().unwrap());
        let why = failed(relay(
            &mut unpack,
            served,
            &Request::Open(ask.clone()),
            &[fd.as_fd()],
        ));
        assert_eq!(why, says);
    }
}

#[test]
fn a_lock_that_isnt_sealed_read_or_the_answer_is_refused() {
    let top = tempfile::tempdir().unwrap();
    let repo = top.path().join("repo");
    let pin = related(&repo);
    let served = Served::at(&repo, MIRROR);
    let ask = asking(&["web"]);
    let (lock, bound) = locked(&repo, pin, &ask);
    let bytes = lock.to_canonical_bytes().unwrap();
    let mut unbound = lock.clone();
    unbound.snapshot = None;
    let mut faceted = lock.clone();
    faceted.packages[0].facets.insert("doc".parse().unwrap());
    let cases: Vec<(Ask, OwnedFd, &str)> = vec![
        (
            ask.clone(),
            holding(&bytes),
            "the memfd that holds the lock isn't sealed",
        ),
        (ask.clone(), sealed(b"{}"), "the lock: "),
        (
            ask.clone(),
            sealed(&unbound.to_canonical_bytes().unwrap()),
            "the lock is for no snapshot, not the snapshot ",
        ),
        // A lock that isn't the answer to what was asked.
        (
            asking(&["lonely"]),
            sealed(&bytes),
            "the lock isn't an answer to the request: the lock records the request",
        ),
        (
            ask.clone(),
            sealed(&faceted.to_canonical_bytes().unwrap()),
            "the lock isn't an answer to the request: lib 1-1 has no facet doc",
        ),
    ];
    for (asked, fd, says) in cases {
        let scratch = tempfile::tempdir().unwrap();
        let mut unpack = unpacking_with(scratch.path(), &setup(pin, bound.clone()), &[]);
        let why = failed(relay(
            &mut unpack,
            served,
            &Request::Open(asked),
            &[fd.as_fd()],
        ));
        assert!(why.starts_with(says), "{why}");
    }
}

#[test]
fn requests_out_of_turn_or_without_their_memfd_are_refused() {
    let top = tempfile::tempdir().unwrap();
    let repo = top.path().join("repo");
    let pin = related(&repo);
    let served = Served::at(&repo, MIRROR);
    let ask = asking(&["web"]);
    let (lock, bound) = locked(&repo, pin, &ask);
    let web = lock
        .packages
        .iter()
        .find(|p| p.name.as_str() == "web")
        .unwrap();
    let lib = lock
        .packages
        .iter()
        .find(|p| p.name.as_str() == "lib")
        .unwrap();
    let (web, lib) = (web.manifest, lib.manifest);
    // Before the snapshot is open.
    let scratch = tempfile::tempdir().unwrap();
    let mut unpack = unpacking_with(scratch.path(), &setup(pin, bound.clone()), &[]);
    let out = memfd().unwrap();
    let why = failed(relay(
        &mut unpack,
        served,
        &Request::Package { manifest: web },
        &[out.as_fd()],
    ));
    assert!(
        why.starts_with("the snapshot is opened first, not asked Package"),
        "{why}"
    );
    // The lock in no memfd, or two.
    for (fds, says) in [
        (vec![], "the lock comes in one memfd"),
        (
            vec![sealed(b"a"), sealed(b"b")],
            "descriptors: 2 descriptors came, and at most 1 were asked for",
        ),
    ] {
        let scratch = tempfile::tempdir().unwrap();
        let mut unpack = unpacking_with(scratch.path(), &setup(pin, bound.clone()), &[]);
        let why = failed(relay(
            &mut unpack,
            served,
            &Request::Open(ask.clone()),
            &lent(&fds),
        ));
        assert_eq!(why, says);
    }
    // Once it is open.
    let lonely = Digest::blake3(b"not chosen");
    let cases: Vec<(Vec<Sent>, String)> = vec![
        (
            vec![(Request::Open(ask.clone()), vec![sealed(b"x")])],
            "Open(".to_owned(),
        ),
        (
            vec![(Request::Package { manifest: web }, vec![])],
            "a package's metadata is written into one memfd".to_owned(),
        ),
        (
            vec![(
                Request::Package { manifest: lonely },
                vec![memfd().unwrap()],
            )],
            format!("the lock chose no package {lonely}"),
        ),
        (
            vec![(Request::Package { manifest: web }, vec![holding(b"x")])],
            "the memfd for a package's metadata holds 1 bytes, and must be empty".to_owned(),
        ),
        (
            vec![(Request::Files { manifest: web }, vec![sealed(&[])])],
            format!("the files of {web} are asked for before its package"),
        ),
        (
            vec![
                (Request::Package { manifest: web }, vec![memfd().unwrap()]),
                (Request::Files { manifest: lib }, vec![sealed(&[])]),
            ],
            format!("the files of {lib} are asked for before its package"),
        ),
        (
            vec![
                (Request::Package { manifest: web }, vec![memfd().unwrap()]),
                (Request::Files { manifest: web }, vec![]),
            ],
            "the files asked for come in one memfd".to_owned(),
        ),
        (
            vec![
                (Request::Package { manifest: web }, vec![memfd().unwrap()]),
                (Request::Files { manifest: web }, vec![holding(&[])]),
            ],
            "the memfd that holds the files asked for isn't sealed".to_owned(),
        ),
        (
            vec![
                (Request::Package { manifest: web }, vec![memfd().unwrap()]),
                (Request::Files { manifest: web }, vec![sealed(&[1, 2, 3])]),
            ],
            "the files asked for are 3 bytes, not a whole number of 32-byte digests".to_owned(),
        ),
        (
            vec![
                (Request::Package { manifest: web }, vec![memfd().unwrap()]),
                (
                    Request::Files { manifest: web },
                    vec![sealed(&vec![0; (MAX_FILES + 1) * 32])],
                ),
            ],
            format!(
                "the files asked for: {} bytes, more than the {} allowed",
                (MAX_FILES + 1) * 32,
                MAX_FILES * 32
            ),
        ),
        // A file of another package, and one that is no package's.
        (
            vec![
                (Request::Package { manifest: web }, vec![memfd().unwrap()]),
                (
                    Request::Files { manifest: web },
                    vec![sealed(&list(&[file_of("lib", 0)]))],
                ),
            ],
            format!(
                "{} isn't a file of the facets the lock chose of {web}",
                file_of("lib", 0)
            ),
        ),
        // The same file asked for again, which is there already.
        (
            vec![
                (Request::Package { manifest: web }, vec![memfd().unwrap()]),
                (
                    Request::Files { manifest: web },
                    vec![sealed(&list(&[file_of("web", 0)]))],
                ),
                (
                    Request::Files { manifest: web },
                    vec![sealed(&list(&[file_of("web", 0)]))],
                ),
            ],
            "making ".to_owned(),
        ),
    ];
    for (requests, says) in cases {
        let scratch = tempfile::tempdir().unwrap();
        let mut unpack = opened(scratch.path(), served, pin, &ask, &lock, bound.clone());
        let last = requests.len() - 1;
        let mut why = String::new();
        for (n, (request, fds)) in requests.into_iter().enumerate() {
            let result = relay(&mut unpack, served, &request, &lent(&fds));
            if n == last {
                why = failed(result);
            } else {
                result.unwrap();
            }
        }
        assert!(why.starts_with(&says), "{why}, not {says}");
    }
}

#[test]
fn a_chunk_that_isnt_what_its_name_says_is_refused() {
    let top = tempfile::tempdir().unwrap();
    let repo = top.path().join("repo");
    let pin = related(&repo);
    let served = Served::at(&repo, MIRROR);
    let ask = asking(&["web"]);
    let (lock, bound) = locked(&repo, pin, &ask);
    // Every chunk of the repository holds the next one's frame: each is
    // a frame, and none is what its name says.
    let chunks = repo.join("chunks");
    let names: Vec<String> = paths(&chunks).into_iter().collect();
    assert!(names.len() > 1, "{names:?}");
    let frames: Vec<Vec<u8>> = names
        .iter()
        .map(|n| fs::read(chunks.join(n)).unwrap())
        .collect();
    for (n, name) in names.iter().enumerate() {
        fs::write(chunks.join(name), &frames[(n + 1) % frames.len()]).unwrap();
    }
    let scratch = tempfile::tempdir().unwrap();
    let mut unpack = opened(scratch.path(), served, pin, &ask, &lock, bound);
    let web = lock
        .packages
        .iter()
        .find(|p| p.name.as_str() == "web")
        .unwrap();
    package(&mut unpack, served, web.manifest);
    let why = failed(files(
        &mut unpack,
        served,
        web.manifest,
        &[file_of("web", 0)],
    ));
    // The fake fetch helper here checks nothing, so this is the unpack
    // helper's own check of what came.
    assert!(why.starts_with("chunks/blake3/"), "{why}");
    assert!(why.contains(": its zstd frame holds "), "{why}");
    // Nothing of it is left to be taken in but what was being written.
    let written = paths(&scratch.path().join(FILES));
    assert!(written.len() <= 1, "{written:?}");
}

#[test]
fn a_setup_whose_state_doesnt_come_with_it_is_refused() {
    let top = tempfile::tempdir().unwrap();
    let repo = top.path().join("repo");
    let pin = related(&repo);
    let ask = asking(&["web"]);
    let (_, bound) = locked(&repo, pin, &ask);
    let mut named = setup(pin, bound);
    named.repository.state = vec!["pin".to_owned()];
    let scratch = tempfile::tempdir().unwrap();
    let mut unpack = unpacking_with(scratch.path(), &named, &[]);
    let why = unpack.recv::<Answer>(0).map(|_| ()).unwrap_err();
    assert_eq!(
        why,
        "the setup names 1 files of trusted state, and came with 0 memfds"
    );
}

#[test]
fn a_package_is_no_more_objects_or_bytes_than_it_may_be() {
    let package = Digest::blake3(b"package");
    let part = |n: u8, length: usize| -> Part {
        (ObjectKind::Tree, Digest::blake3(&[n]), vec![n; length])
    };
    let parts = vec![part(1, 3), part(2, 0), part(3, 4)];
    let objects = placed(package, &parts, 3, 7).unwrap();
    assert_eq!(
        objects
            .iter()
            .map(|o| (o.offset, o.length))
            .collect::<Vec<_>>(),
        [(0, 3), (3, 0), (3, 4)]
    );
    assert_eq!(objects[2].digest, Digest::blake3(&[3]));
    assert_eq!(
        placed(package, &parts, 2, 7),
        Err(format!(
            "{package} is 3 objects besides its files, and at most 2 may be"
        ))
    );
    assert_eq!(
        placed(package, &parts, 3, 6),
        Err(format!(
            "{package} is 7 bytes besides its files, and at most 6 may be"
        ))
    );
}

#[test]
fn files_are_written_only_into_a_directory_of_their_own() {
    let top = tempfile::tempdir().unwrap();
    let repo = top.path().join("repo");
    let pin = related(&repo);
    let served = Served::at(&repo, MIRROR);
    let ask = asking(&["web"]);
    let (lock, bound) = locked(&repo, pin, &ask);
    let web = lock
        .packages
        .iter()
        .find(|p| p.name.as_str() == "web")
        .unwrap()
        .manifest;
    // A file, and a link to a directory, where the directory should be.
    let elsewhere = top.path().join("elsewhere");
    fs::create_dir(&elsewhere).unwrap();
    type Make = Box<dyn Fn(&Path)>;
    let cases: Vec<Make> = vec![
        Box::new(|at| fs::write(at, b"").unwrap()),
        Box::new(move |at| std::os::unix::fs::symlink(&elsewhere, at).unwrap()),
    ];
    for make in cases {
        let scratch = tempfile::tempdir().unwrap();
        let at = scratch.path().join(FILES);
        make(&at);
        let mut unpack = opened(scratch.path(), served, pin, &ask, &lock, bound.clone());
        package(&mut unpack, served, web);
        let why = failed(files(&mut unpack, served, web, &[file_of("web", 0)]));
        assert_eq!(
            why,
            format!("making {}: File exists (os error 17)", at.display())
        );
    }
    assert!(paths(&top.path().join("elsewhere")).is_empty());
}
