// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! The verify role served in the test process (see `crate::serving`), with
//! `ordind` reading each repository's files straight from its directory,
//! as a fetch helper reads them from a mirror. `tests/roles.rs` serves it
//! confined, through real fetch helpers.

use std::fs;
use std::io::ErrorKind;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::Path;

use jiff::{SignedDuration, Timestamp};
use ordin_core::{Digest, json};
use ordin_helper_api::verify::{
    Answer, Candidates, Checked, MAX_STATE_FILES, Opened, Repository, Request, STATE, Setup,
    Signed, StateFile, States, UPDATES_STATE, memfd, seal,
};
use ordin_helper_api::{fetch, solve};
use ordin_install::Source;
use ordin_plan::Lock;
use ordin_repo::index::entries_to_json;
use ordin_repo::{GrantKeys, Lifetimes, LocalDir, RootPin, Snapshot, init, set_grants};
use ordin_sign::SecretKey;
use ordin_sign::TrustedRoot;

use crate::fixture::{
    Paired, asking, direct, granting, keys, nothing_installed, paired, paths, problem, related,
    repository, resolving, soon,
};
use crate::serving::{self, Ordind, contents, holding, lent, sealed};

/// The URL each repository is said to be served at.
pub(crate) const MIRROR: &str = "https://mirror.test/";
const UPDATES_MIRROR: &str = "https://updates.test/";

/// A repository `ordind` reads for the verify helper.
#[derive(Clone, Copy)]
pub(crate) struct Served<'a> {
    dir: &'a Path,
    mirror: &'static str,
    /// A mirror tried first that has nothing at all, if there is one.
    empty: Option<&'static str>,
}

impl<'a> Served<'a> {
    /// The repository in `dir`, at `mirror` only.
    pub(crate) fn at(dir: &'a Path, mirror: &'static str) -> Self {
        Self {
            dir,
            mirror,
            empty: None,
        }
    }

    /// Its mirrors, in the order they are tried: `distrusted` last.
    fn mirrors(self, distrusted: Option<&str>) -> Vec<String> {
        let mut mirrors: Vec<String> = self
            .empty
            .into_iter()
            .chain([self.mirror])
            .map(str::to_owned)
            .collect();
        if let Some(last) = distrusted {
            mirrors.sort_by_key(|m| m == last);
        }
        mirrors
    }
}

/// What a fetch helper answers `ask` with, from `served`'s one mirror.
pub(crate) fn fetched(served: Served<'_>, ask: fetch::Request) -> (fetch::Answer, Vec<OwnedFd>) {
    match ask {
        fetch::Request::Mirrors | fetch::Request::Rank => {
            (fetch::Answer::Mirrors(served.mirrors(None)), Vec::new())
        }
        fetch::Request::Distrust { mirror } => (
            fetch::Answer::Mirrors(served.mirrors(Some(&mirror))),
            Vec::new(),
        ),
        fetch::Request::Metadata { mirror, .. } if Some(mirror.as_str()) == served.empty => {
            (fetch::Answer::Metadata(None), Vec::new())
        }
        fetch::Request::Metadata { mirror, path } => {
            assert_eq!(mirror, served.mirror);
            match fs::read(served.dir.join(&path)) {
                Ok(bytes) => (
                    fetch::Answer::Metadata(Some(bytes.len() as u64)),
                    vec![sealed(&bytes)],
                ),
                Err(e) if e.kind() == ErrorKind::NotFound => {
                    (fetch::Answer::Metadata(None), Vec::new())
                }
                Err(e) => panic!("{path}: {e}"),
            }
        }
        fetch::Request::Files(files) => {
            let held: Vec<Vec<u8>> = files
                .iter()
                .map(|f| fs::read(served.dir.join(&f.path)).unwrap())
                .collect();
            (
                fetch::Answer::Files(held.iter().map(|b| b.len() as u64).collect()),
                held.iter().map(|b| sealed(b)).collect(),
            )
        }
    }
}

/// Sends `request` with `fds`, answering each fetch from `served`, or
/// from `updates` if it is for the updates repository, and returns the
/// answer; or why the role failed.
fn relay(
    verify: &mut Ordind,
    served: Served<'_>,
    updates: Option<Served<'_>>,
    request: &Request,
    fds: &[BorrowedFd<'_>],
) -> Result<Answer, String> {
    verify.send(request, fds);
    loop {
        let (answer, _): (Answer, Vec<OwnedFd>) = verify.recv(0)?;
        let (from, ask) = match answer {
            Answer::Fetch(ask) => (served, ask),
            Answer::FetchUpdates(ask) => (updates.unwrap(), ask),
            answer => return Ok(answer),
        };
        let (answer, fds) = fetched(from, ask);
        verify.send(&Request::Fetched(answer), &lent(&fds));
    }
}

/// The verify role serving `setup`, keeping what it writes in `scratch`.
fn verifying_with(scratch: &Path, setup: &Setup) -> Ordind {
    let dir = scratch.to_owned();
    let verify = serving::serve(move |session| super::serve(session, &dir), Vec::new());
    verify.send(setup, &[]);
    verify
}

/// The verify role for the repository whose root `pin` names, and the
/// updates repository whose root `updates` names, if there is one.
fn verifying(scratch: &Path, pin: Digest, updates: Option<Digest>) -> Ordind {
    verifying_with(
        scratch,
        &Setup {
            repository: Repository {
                pin,
                state: Vec::new(),
            },
            updates: updates.map(|pin| Repository {
                pin,
                state: Vec::new(),
            }),
            allow_stale: false,
            trusted_root: None,
        },
    )
}

/// The trusted state the verify role gives back, for both repositories
/// if `both`, and the memfds it wrote it into, in order.
fn given_back(verify: &mut Ordind, both: bool) -> (States, Vec<OwnedFd>) {
    let count = MAX_STATE_FILES * if both { 2 } else { 1 };
    let outs: Vec<OwnedFd> = (0..count).map(|_| memfd().unwrap()).collect();
    let answer: Answer = verify.ask(&Request::State, &lent(&outs)).unwrap();
    let Answer::State(states) = answer else {
        panic!("the state was answered with {answer:?}");
    };
    (states, outs)
}

/// The files of the trusted state in `dir`, by name, as the role keeps
/// them.
fn state_in(dir: &Path) -> Vec<(String, Vec<u8>)> {
    let mut files: Vec<(String, Vec<u8>)> = fs::read_dir(dir)
        .unwrap()
        .map(|e| {
            let e = e.unwrap();
            (
                e.file_name().into_string().unwrap(),
                fs::read(e.path()).unwrap(),
            )
        })
        .collect();
    files.sort();
    files
}

/// What `files` say was written into `outs`, from the first.
fn written(files: &[StateFile], outs: &[OwnedFd]) -> Vec<(String, Vec<u8>)> {
    files
        .iter()
        .zip(outs)
        .map(|(f, out)| {
            let bytes = contents(out);
            assert_eq!(bytes.len() as u64, f.length, "{}", f.name);
            (f.name.clone(), bytes)
        })
        .collect()
}

/// The verify role for the repository in `served`, its snapshot open and
/// its state given back.
fn opened(scratch: &Path, served: Served<'_>, pin: Digest) -> Ordind {
    let mut verify = verifying(scratch, pin, None);
    let answer = relay(&mut verify, served, None, &Request::Open, &[]).unwrap();
    assert!(matches!(answer, Answer::Opened(_)), "{answer:?}");
    given_back(&mut verify, false);
    verify
}

/// The candidates for `ask`, from the verify role, sealed.
fn candidated(
    verify: &mut Ordind,
    served: Served<'_>,
    ask: &ordin_helper_api::verify::Ask,
) -> OwnedFd {
    let out = memfd().unwrap();
    let request = Request::Candidates(ask.clone());
    let answer = relay(verify, served, None, &request, &[out.as_fd()]).unwrap();
    assert!(matches!(answer, Answer::Candidates(_)), "{answer:?}");
    seal(&out).unwrap();
    out
}

/// The lock the solve role solves for `ask` against `snapshot`, from
/// `candidates`, sealed as `ordind` hands it on.
fn solved(
    ask: &ordin_helper_api::verify::Ask,
    snapshot: &Snapshot<'_>,
    candidates: &OwnedFd,
) -> OwnedFd {
    let out = memfd().unwrap();
    let installed = sealed(&nothing_installed(ask.arch));
    let mut solver = serving::serve(crate::solve::run, Vec::new());
    let request = solve::Request::Solve(problem(ask.clone(), snapshot));
    let answer: solve::Answer = solver
        .ask(
            &request,
            &[candidates.as_fd(), out.as_fd(), installed.as_fd()],
        )
        .unwrap();
    assert!(matches!(answer, solve::Answer::Solved { .. }), "{answer:?}");
    solver.finish().unwrap();
    seal(&out).unwrap();
    out
}

/// A repository with no packages in `dir` whose timestamp has expired,
/// and nothing else has; and the pin of its first root. Its timestamp
/// lasts 10 seconds, as `ordin-repo`'s own tests make one, and is waited
/// out. Signing refuses metadata that has already expired, so on a machine
/// so busy that signing takes longer, it is made again to last longer.
fn stale(dir: &Path) -> Digest {
    let grants = granting(&SecretKey::generate().unwrap(), &["*"]);
    for seconds in [10, 30, 90] {
        fs::create_dir(dir).unwrap();
        let mut out = LocalDir::create(dir).unwrap();
        let life = SignedDuration::from_secs(seconds);
        let lifetimes = Lifetimes {
            timestamp: life,
            ..Lifetimes::default()
        };
        let at = Timestamp::now();
        match init(&mut out, &keys(), &grants, at, &lifetimes) {
            Ok(_) => {
                let expired = at.checked_add(life + SignedDuration::from_secs(1)).unwrap();
                std::thread::sleep(expired.duration_since(Timestamp::now()).unsigned_abs());
                let root = fs::read(dir.join("metadata/1.root.json")).unwrap();
                return RootPin::of(&root).to_string().parse().unwrap();
            }
            Err(e) if e.to_string().contains("expired") => fs::remove_dir_all(dir).unwrap(),
            Err(e) => panic!("{e}"),
        }
    }
    panic!("this machine signs too slowly for a repository that expires");
}

/// What the verify role said, which must be that it failed.
fn failed(result: Result<Answer, String>) -> String {
    match result {
        Err(why) => why,
        Ok(answer) => panic!("it should have failed, not answered {answer:?}"),
    }
}

/// The trusted state below `scratch`'s `dir`, by path.
fn kept(scratch: &Path, dir: &str) -> usize {
    let at = scratch.join(dir);
    if at.exists() { paths(&at).len() } else { 0 }
}

#[test]
fn a_session_opens_both_repositories_and_checks_a_lock_as_resolving_does() {
    let top = tempfile::tempdir().unwrap();
    let p: Paired = paired(top.path());
    let bases = Served::at(&p.bases, MIRROR);
    let updates = Served::at(&p.updates, UPDATES_MIRROR);
    let scratch = tempfile::tempdir().unwrap();
    let mut verify = verifying(scratch.path(), p.bases_pin, Some(p.updates_pin));

    // What a host reading the two directories itself sees.
    let sigstore = TrustedRoot::public_good().unwrap();
    let (one, two) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let of = direct(&p.bases, one.path(), p.bases_pin, &sigstore);
    let elsewhere = direct(&p.updates, two.path(), p.updates_pin, &sigstore);

    let answer = relay(&mut verify, bases, Some(updates), &Request::Open, &[]).unwrap();
    let Answer::Opened(Opened {
        repository,
        updates: Some(other),
    }) = answer
    else {
        panic!("the snapshots were answered with {answer:?}");
    };
    for (current, snapshot) in [(&repository, &of), (&other, &elsewhere)] {
        assert_eq!(current.snapshot, snapshot.name());
        assert_eq!(current.index, snapshot.digest());
        let versions = snapshot.versions();
        assert_eq!(
            (
                current.versions.root,
                current.versions.targets,
                current.versions.snapshot,
                current.versions.timestamp
            ),
            (
                versions.root,
                versions.targets,
                versions.snapshot,
                versions.timestamp
            )
        );
        assert!(current.stale.is_empty() && current.passed_over.is_empty());
    }
    assert_ne!(repository.index, other.index);
    // Each repository's trusted state is kept apart.
    assert!(kept(scratch.path(), STATE) > 0);
    assert!(kept(scratch.path(), UPDATES_STATE) > 0);
    // And given back apart, every file of each, by name.
    let (states, outs) = given_back(&mut verify, true);
    let (own, theirs) = outs.split_at(MAX_STATE_FILES);
    assert_eq!(
        written(&states.repository, own),
        state_in(&scratch.path().join(STATE))
    );
    let updates_state = states.updates.as_deref().unwrap();
    assert_eq!(
        written(updates_state, theirs),
        state_in(&scratch.path().join(UPDATES_STATE))
    );
    let names: Vec<&str> = states.repository.iter().map(|f| f.name.as_str()).collect();
    for name in [
        "pin",
        "root.json",
        "snapshot.json",
        "targets.json",
        "timestamp.json",
    ] {
        assert!(names.contains(&name), "{name}: {names:?}");
    }

    let ask = asking(&["web"]);
    let out = memfd().unwrap();
    let request = Request::Candidates(ask.clone());
    let answer = relay(&mut verify, bases, Some(updates), &request, &[out.as_fd()]).unwrap();
    let wanted = resolving(&ask);
    let reached = ordin_install::reachable(&of, &wanted).unwrap();
    let offered: Vec<_> = reached
        .entries
        .values()
        .filter(|e| !e.is_update())
        .collect();
    let bytes = entries_to_json(offered.iter().copied()).unwrap();
    assert_eq!(contents(&out), bytes);
    assert_eq!(
        answer,
        Answer::Candidates(Candidates {
            count: 2,
            length: bytes.len() as u64,
        })
    );
    assert_eq!(offered.len(), 2, "web and lib, not lib's update");
    seal(&out).unwrap();

    let lock = solved(&ask, &of, &out);
    let answer = relay(
        &mut verify,
        bases,
        Some(updates),
        &Request::Check,
        &[lock.as_fd()],
    )
    .unwrap();
    verify.finish().unwrap();
    let Answer::Checked(Checked {
        lock: digest,
        packages,
        updates: found,
    }) = answer
    else {
        panic!("the lock was answered with {answer:?}");
    };
    let resolved = Source::Repository(&of, Some(&elsewhere))
        .resolve(&wanted)
        .unwrap();
    let (locked, said) = Lock::from_bytes(&contents(&lock)).unwrap();
    assert_eq!((locked.clone(), digest), (resolved.lock.clone(), said));
    let verified = ordin_install::check_lock(
        &of,
        ordin_install::reachable(&of, &wanted).unwrap(),
        &wanted,
        &locked,
    )
    .unwrap();
    let signed: Vec<Signed> = verified
        .packages
        .iter()
        .map(|p| {
            let mut signatures: Vec<Digest> = p.signatures().map(|s| Digest::blake3(&s)).collect();
            signatures.sort();
            signatures.dedup();
            Signed {
                manifest: p.digest(),
                signer: p.signer(),
                signatures,
            }
        })
        .collect();
    assert_eq!(packages, signed);
    assert!(packages.iter().all(|p| !p.signatures.is_empty()));
    let found: Vec<_> = found
        .iter()
        .map(|u| {
            (
                u.name.as_str(),
                u.version.clone(),
                u.package,
                u.from_updates_repository,
            )
        })
        .collect();
    let expected: Vec<_> = resolved
        .updates
        .iter()
        .map(|u| {
            (
                u.name.as_str(),
                u.version.to_string(),
                u.package,
                u.from_updates_repository,
            )
        })
        .collect();
    assert_eq!(found, expected);
    let shown: Vec<String> = found
        .iter()
        .map(|u| format!("{} {} {}", u.0, u.1, u.3))
        .collect();
    assert_eq!(
        shown,
        ["lib 1-1+u2 true", "lib 1-1+u1 false", "web 1-1+u1 true"]
    );
}

#[test]
fn a_session_ordind_ends_early_ends_well() {
    let top = tempfile::tempdir().unwrap();
    let repo = top.path().join("repo");
    let pin = related(&repo);
    let served = Served::at(&repo, MIRROR);
    let ask = asking(&["web"]);

    // Before the snapshot is opened.
    let scratch = tempfile::tempdir().unwrap();
    verifying(scratch.path(), pin, None).finish().unwrap();
    // Once it is, before its state is given back.
    let scratch = tempfile::tempdir().unwrap();
    let mut verify = verifying(scratch.path(), pin, None);
    relay(&mut verify, served, None, &Request::Open, &[]).unwrap();
    verify.finish().unwrap();
    // Once the state is given back.
    let scratch = tempfile::tempdir().unwrap();
    opened(scratch.path(), served, pin).finish().unwrap();
    // Once the candidates are written.
    let scratch = tempfile::tempdir().unwrap();
    let mut verify = opened(scratch.path(), served, pin);
    candidated(&mut verify, served, &ask);
    verify.finish().unwrap();
}

#[test]
fn a_setup_that_names_nothing_it_can_trust_is_refused() {
    let top = tempfile::tempdir().unwrap();
    let repo = top.path().join("repo");
    let pin = repository(&repo);
    let not_a_pin = Digest::blake3(b"not a root");
    let setup = |pin, updates: Option<Digest>, trusted_root: Option<&str>| Setup {
        repository: Repository {
            pin,
            state: Vec::new(),
        },
        updates: updates.map(|pin| Repository {
            pin,
            state: Vec::new(),
        }),
        allow_stale: false,
        trusted_root: trusted_root.map(str::to_owned),
    };
    for (setup, wanted) in [
        (setup(not_a_pin, None, None), "the pin: "),
        (
            setup(pin, Some(not_a_pin), None),
            "the updates repository's pin: ",
        ),
        (
            setup(pin, None, Some("{\"not\": \"a trusted root\"}")),
            "the sigstore trusted root: ",
        ),
    ] {
        let scratch = tempfile::tempdir().unwrap();
        let why = verifying_with(scratch.path(), &setup).finish().unwrap_err();
        assert!(why.starts_with(wanted), "{why}");
        assert_eq!(kept(scratch.path(), STATE), 0, "nothing is trusted");
    }
}

#[test]
fn a_repository_its_pin_doesnt_name_is_refused() {
    let top = tempfile::tempdir().unwrap();
    let p = paired(top.path());
    let bases = Served::at(&p.bases, MIRROR);
    let updates = Served::at(&p.updates, UPDATES_MIRROR);
    let wrong: Digest = format!("sha256:{}", "0".repeat(64)).parse().unwrap();

    let scratch = tempfile::tempdir().unwrap();
    let mut verify = verifying(scratch.path(), wrong, None);
    let why = failed(relay(&mut verify, bases, None, &Request::Open, &[]));
    assert!(!why.starts_with("the updates repository"), "{why}");
    assert!(why.contains("root"), "{why}");

    let scratch = tempfile::tempdir().unwrap();
    let mut verify = verifying(scratch.path(), p.bases_pin, Some(wrong));
    let why = failed(relay(
        &mut verify,
        bases,
        Some(updates),
        &Request::Open,
        &[],
    ));
    assert!(why.starts_with("the updates repository: "), "{why}");
}

#[test]
fn requests_out_of_turn_or_without_their_memfd_are_refused() {
    let top = tempfile::tempdir().unwrap();
    let repo = top.path().join("repo");
    let pin = related(&repo);
    let served = Served::at(&repo, MIRROR);
    let ask = asking(&["web"]);

    // Before the snapshot is opened.
    let scratch = tempfile::tempdir().unwrap();
    let mut verify = verifying(scratch.path(), pin, None);
    let why = failed(relay(&mut verify, served, None, &Request::Check, &[]));
    assert_eq!(why, "the snapshot is opened first, not asked Check");

    // Once it is: anything but the state, or the state given back into
    // other than one repository's memfds.
    let fewer: Vec<OwnedFd> = (0..MAX_STATE_FILES - 1).map(|_| memfd().unwrap()).collect();
    let more: Vec<OwnedFd> = (0..=MAX_STATE_FILES).map(|_| memfd().unwrap()).collect();
    let out = memfd().unwrap();
    for (request, fds, wanted) in [
        (
            Request::Candidates(ask.clone()),
            &[out.as_fd()][..],
            "Candidates(Ask { ",
        ),
        (
            Request::State,
            &lent(&fewer)[..],
            "the trusted state is given back into 8 memfds",
        ),
        (
            Request::State,
            &lent(&more)[..],
            "descriptors: 9 descriptors came, and at most 8 were asked for",
        ),
    ] {
        let scratch = tempfile::tempdir().unwrap();
        let mut verify = verifying(scratch.path(), pin, None);
        relay(&mut verify, served, None, &Request::Open, &[]).unwrap();
        let why = failed(relay(&mut verify, served, None, &request, fds));
        assert!(why.starts_with(wanted), "{why}");
        if wanted.starts_with("Candidates") {
            assert!(
                why.ends_with(" is asked of an open snapshot before its state"),
                "{why}"
            );
        }
    }

    // Once the state is given back: anything but the candidates, or the
    // candidates without one empty memfd, or for what isn't a requirement.
    let held = holding(b"already");
    let fresh = memfd().unwrap();
    let two = [memfd().unwrap(), memfd().unwrap()];
    let none: &[BorrowedFd<'_>] = &[];
    for (request, fds, wanted) in [
        (
            Request::Open,
            none,
            "Open isn't asked once the state is given back",
        ),
        (
            Request::Candidates(ask.clone()),
            none,
            "the candidates come with one memfd to write them into",
        ),
        (
            Request::Candidates(ask.clone()),
            &lent(&two)[..],
            "descriptors: 2 descriptors came, and at most 1 were asked for",
        ),
        (
            Request::Candidates(ask.clone()),
            &[held.as_fd()][..],
            "the memfd for the candidates holds 7 bytes, and must be empty",
        ),
        (
            Request::Candidates(asking(&["web", "a b c"])),
            &[fresh.as_fd()][..],
            "the requirement \"a b c\": ",
        ),
    ] {
        let scratch = tempfile::tempdir().unwrap();
        let mut verify = opened(scratch.path(), served, pin);
        let why = failed(relay(&mut verify, served, None, &request, fds));
        assert!(why.starts_with(wanted), "{why}");
    }

    // Once the candidates are written: anything but the check, or the
    // check without one memfd.
    for (request, count, wanted) in [
        (Request::Open, 0, "Open is asked after the candidates"),
        (Request::Check, 0, "a lock comes in one memfd"),
        (
            Request::Check,
            2,
            "descriptors: 2 descriptors came, and at most 1 were asked for",
        ),
    ] {
        let scratch = tempfile::tempdir().unwrap();
        let mut verify = opened(scratch.path(), served, pin);
        candidated(&mut verify, served, &ask);
        let fds: Vec<OwnedFd> = (0..count).map(|_| memfd().unwrap()).collect();
        let why = failed(relay(&mut verify, served, None, &request, &lent(&fds)));
        assert_eq!(why, wanted);
    }

    // Once the lock is checked: anything at all.
    let state = tempfile::tempdir().unwrap();
    let sigstore = TrustedRoot::public_good().unwrap();
    let snapshot = direct(&repo, state.path(), pin, &sigstore);
    let scratch = tempfile::tempdir().unwrap();
    let mut verify = opened(scratch.path(), served, pin);
    let candidates = candidated(&mut verify, served, &ask);
    let lock = solved(&ask, &snapshot, &candidates);
    let answer = relay(&mut verify, served, None, &Request::Check, &[lock.as_fd()]).unwrap();
    assert!(matches!(answer, Answer::Checked(_)), "{answer:?}");
    let why = failed(relay(&mut verify, served, None, &Request::Open, &[]));
    assert_eq!(why, "Open is asked after the check");
}

#[test]
fn a_lock_that_isnt_sealed_read_or_the_answer_is_refused() {
    let top = tempfile::tempdir().unwrap();
    let repo = top.path().join("repo");
    let pin = related(&repo);
    let served = Served::at(&repo, MIRROR);
    let ask = asking(&["web"]);
    let state = tempfile::tempdir().unwrap();
    let sigstore = TrustedRoot::public_good().unwrap();
    let snapshot = direct(&repo, state.path(), pin, &sigstore);
    let good = {
        let scratch = tempfile::tempdir().unwrap();
        let mut verify = opened(scratch.path(), served, pin);
        let candidates = candidated(&mut verify, served, &ask);
        contents(&solved(&ask, &snapshot, &candidates))
    };
    let (lock, _) = Lock::from_bytes(&good).unwrap();
    let mut other = lock.clone();
    other.snapshot = None;
    let mut out_of_order = good.clone();
    out_of_order.insert(0, b' ');

    for (fd, wanted) in [
        (holding(&good), "the memfd that holds the lock isn't sealed"),
        (sealed(b"not a lock"), "the lock: "),
        (sealed(&out_of_order), "the lock: "),
        (
            sealed(&other.to_canonical_bytes().unwrap()),
            "the lock is for no snapshot, not the snapshot ",
        ),
    ] {
        let scratch = tempfile::tempdir().unwrap();
        let mut verify = opened(scratch.path(), served, pin);
        candidated(&mut verify, served, &ask);
        let why = failed(relay(
            &mut verify,
            served,
            None,
            &Request::Check,
            &[fd.as_fd()],
        ));
        assert!(why.starts_with(wanted), "{why}");
    }
}

#[test]
fn an_update_the_updates_repository_no_longer_grants_is_refused() {
    let top = tempfile::tempdir().unwrap();
    let p = paired(top.path());
    let keys = GrantKeys {
        targets: p.updates_keys.targets.keys.clone(),
        index: p.updates_keys.index.clone(),
        snapshot: p.updates_keys.snapshot.clone(),
        timestamp: p.updates_keys.timestamp.clone(),
    };
    let mut out = LocalDir::open(&p.updates).unwrap();
    set_grants(
        &mut out,
        &granting(&p.vendor, &["web"]),
        &keys,
        soon(3),
        &Lifetimes::default(),
    )
    .unwrap();
    let bases = Served::at(&p.bases, MIRROR);
    let updates = Served::at(&p.updates, UPDATES_MIRROR);
    let scratch = tempfile::tempdir().unwrap();
    let mut verify = verifying(scratch.path(), p.bases_pin, Some(p.updates_pin));
    relay(&mut verify, bases, Some(updates), &Request::Open, &[]).unwrap();
    given_back(&mut verify, true);
    let ask = asking(&["web"]);
    let out = memfd().unwrap();
    let request = Request::Candidates(ask.clone());
    relay(&mut verify, bases, Some(updates), &request, &[out.as_fd()]).unwrap();
    seal(&out).unwrap();
    let state = tempfile::tempdir().unwrap();
    let sigstore = TrustedRoot::public_good().unwrap();
    let of = direct(&p.bases, state.path(), p.bases_pin, &sigstore);
    let lock = solved(&ask, &of, &out);
    let why = failed(relay(
        &mut verify,
        bases,
        Some(updates),
        &Request::Check,
        &[lock.as_fd()],
    ));
    assert!(why.starts_with("the updates repository: "), "{why}");
    assert!(why.contains("isn't granted \"lib\""), "{why}");
}

#[test]
fn a_stale_snapshot_is_opened_only_if_the_setup_allows_it_and_said_to_be() {
    let top = tempfile::tempdir().unwrap();
    let repo = top.path().join("repo");
    let pin = stale(&repo);
    let served = Served::at(&repo, MIRROR);

    let scratch = tempfile::tempdir().unwrap();
    let mut verify = verifying(scratch.path(), pin, None);
    let why = failed(relay(&mut verify, served, None, &Request::Open, &[]));
    assert!(why.contains("timestamp"), "{why}");

    let scratch = tempfile::tempdir().unwrap();
    let setup = Setup {
        repository: Repository {
            pin,
            state: Vec::new(),
        },
        updates: None,
        allow_stale: true,
        trusted_root: None,
    };
    let mut verify = verifying_with(scratch.path(), &setup);
    let answer = relay(&mut verify, served, None, &Request::Open, &[]).unwrap();
    let Answer::Opened(Opened {
        repository,
        updates: None,
    }) = answer
    else {
        panic!("the snapshot was answered with {answer:?}");
    };
    assert_eq!(repository.stale, ["timestamp"]);
    verify.finish().unwrap();
}

#[test]
fn a_mirror_passed_over_is_said_to_be() {
    let top = tempfile::tempdir().unwrap();
    let repo = top.path().join("repo");
    let pin = repository(&repo);
    let empty = "https://empty.test/";
    let served = Served {
        dir: &repo,
        mirror: MIRROR,
        empty: Some(empty),
    };
    let scratch = tempfile::tempdir().unwrap();
    let mut verify = verifying(scratch.path(), pin, None);
    let answer = relay(&mut verify, served, None, &Request::Open, &[]).unwrap();
    let Answer::Opened(Opened { repository, .. }) = answer else {
        panic!("the snapshot was answered with {answer:?}");
    };
    let passed: Vec<&str> = repository
        .passed_over
        .iter()
        .map(|p| p.mirror.as_str())
        .collect();
    assert_eq!(passed, [empty]);
    assert!(!repository.passed_over[0].why.is_empty());
    assert!(repository.stale.is_empty());
    verify.finish().unwrap();
}

/// The verify role serving `setup`, handed `fds` with it, keeping what it
/// writes in `scratch`.
fn verifying_handed(scratch: &Path, setup: &Setup, fds: &[BorrowedFd<'_>]) -> Ordind {
    let dir = scratch.to_owned();
    let verify = serving::serve(move |session| super::serve(session, &dir), Vec::new());
    verify.send(setup, fds);
    verify
}

#[test]
fn a_state_given_back_is_handed_in_to_the_next_session_and_used() {
    let top = tempfile::tempdir().unwrap();
    let repo = top.path().join("repo");
    let pin = related(&repo);
    let served = Served::at(&repo, MIRROR);
    let first = tempfile::tempdir().unwrap();
    let mut verify = verifying(first.path(), pin, None);
    let Answer::Opened(before) = relay(&mut verify, served, None, &Request::Open, &[]).unwrap()
    else {
        panic!("not opened");
    };
    let (states, outs) = given_back(&mut verify, false);
    verify.finish().unwrap();
    let kept = written(&states.repository, &outs);
    assert!(states.updates.is_none());

    // The next session starts from it, as ordind hands it in, sealed.
    let handed: Vec<OwnedFd> = kept.iter().map(|(_, b)| sealed(b)).collect();
    let setup = Setup {
        repository: Repository {
            pin,
            state: kept.iter().map(|(n, _)| n.clone()).collect(),
        },
        updates: None,
        allow_stale: false,
        trusted_root: None,
    };
    let second = tempfile::tempdir().unwrap();
    let mut verify = verifying_handed(second.path(), &setup, &lent(&handed));
    let Answer::Opened(after) = relay(&mut verify, served, None, &Request::Open, &[]).unwrap()
    else {
        panic!("not opened");
    };
    assert_eq!(after.repository.versions, before.repository.versions);
    // The same state, but for the latest time it was used at, which only
    // goes forward. `tough` writes the root again, its keys in another
    // order, so each file is compared as what it says.
    let (again, outs) = given_back(&mut verify, false);
    let said = |files: Vec<(String, Vec<u8>)>| -> Vec<(String, json::Value)> {
        files
            .into_iter()
            .filter(|(n, _)| n != "latest-known-time")
            .map(|(n, b)| {
                let text = String::from_utf8(b).unwrap();
                let v = if n == "pin" {
                    json::Value::Str(text)
                } else {
                    json::parse(&text).unwrap()
                };
                (n, v)
            })
            .collect()
    };
    let now = written(&again.repository, &outs);
    let names = |files: &[(String, Vec<u8>)]| -> Vec<String> {
        files.iter().map(|(n, _)| n.clone()).collect()
    };
    assert_eq!(names(&now), names(&kept));
    assert!(names(&kept).contains(&"latest-known-time".to_owned()));
    assert_eq!(said(now), said(kept));
    verify.finish().unwrap();
}

#[test]
fn a_state_not_handed_in_rightly_is_refused() {
    let top = tempfile::tempdir().unwrap();
    let pin = repository(&top.path().join("repo"));
    let setup = |names: &[&str], updates: Option<&[&str]>| Setup {
        repository: Repository {
            pin,
            state: names.iter().map(|&n| n.to_owned()).collect(),
        },
        updates: updates.map(|names| Repository {
            pin,
            state: names.iter().map(|&n| n.to_owned()).collect(),
        }),
        allow_stale: false,
        trusted_root: None,
    };
    let nine: Vec<String> = (0..=MAX_STATE_FILES).map(|i| format!("{i}.json")).collect();
    let nine: Vec<&str> = nine.iter().map(String::as_str).collect();
    let cases: Vec<(Setup, Vec<OwnedFd>, &str)> = vec![
        (
            setup(&["root.json"], None),
            Vec::new(),
            "the setup names 1 files of trusted state, and came with 0 memfds",
        ),
        (
            setup(&[], Some(&["root.json"])),
            Vec::new(),
            "the setup names 1 files of trusted state, and came with 0 memfds",
        ),
        (
            setup(&["versions"], None),
            vec![sealed(b"{}")],
            "\"versions\" isn't the name of a file of the trusted state",
        ),
        (
            setup(&["root.json"], None),
            vec![holding(b"{}")],
            "the memfd that holds the trusted state's root.json isn't sealed",
        ),
        (
            setup(&["root.json", "root.json"], None),
            vec![sealed(b"{}"), sealed(b"{}")],
            "making ",
        ),
        (
            setup(&nine, None),
            (0..=MAX_STATE_FILES).map(|_| sealed(b"{}")).collect(),
            "a trusted state is at most 8 files, not 9",
        ),
        (
            setup(&[], Some(&["../x.json"])),
            vec![sealed(b"{}")],
            "\"../x.json\" isn't the name of a file of the trusted state",
        ),
    ];
    for (setup, fds, wanted) in cases {
        let scratch = tempfile::tempdir().unwrap();
        let why = verifying_handed(scratch.path(), &setup, &lent(&fds))
            .finish()
            .unwrap_err();
        assert!(why.starts_with(wanted), "{why}");
    }
    // The updates repository's goes beside its own.
    let scratch = tempfile::tempdir().unwrap();
    let fds = [sealed(b"own"), sealed(b"theirs")];
    verifying_handed(
        scratch.path(),
        &setup(&["a.json"], Some(&["b.json"])),
        &lent(&fds),
    )
    .finish()
    .unwrap();
    assert_eq!(
        state_in(&scratch.path().join(STATE)),
        [("a.json".to_owned(), b"own".to_vec())]
    );
    assert_eq!(
        state_in(&scratch.path().join(UPDATES_STATE)),
        [("b.json".to_owned(), b"theirs".to_vec())]
    );
}

#[test]
fn only_the_states_own_files_are_given_back_and_no_more_than_fit() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("root.json"), b"{}").unwrap();
    fs::write(dir.path().join(".tmp123"), b"half").unwrap();
    fs::write(dir.path().join("pin"), b"p").unwrap();
    let outs: Vec<OwnedFd> = (0..2).map(|_| memfd().unwrap()).collect();
    let given = super::give_state(dir.path(), outs).unwrap();
    let names: Vec<&str> = given.iter().map(|f| f.name.as_str()).collect();
    assert_eq!(names, ["pin", "root.json"]);
    let outs = vec![memfd().unwrap()];
    let why = super::give_state(dir.path(), outs).unwrap_err();
    assert!(
        why.ends_with(" is 2 files, and at most 1 are given back"),
        "{why}"
    );
    let why = super::give_state(&dir.path().join("none"), Vec::new()).unwrap_err();
    assert!(why.starts_with("listing "), "{why}");
}

#[test]
fn what_an_earlier_helper_left_is_removed() {
    let dir = tempfile::tempdir().unwrap();
    fs::create_dir_all(dir.path().join("state/deep")).unwrap();
    fs::write(dir.path().join("state/deep/f"), b"x").unwrap();
    fs::write(dir.path().join("loose"), b"x").unwrap();
    std::os::unix::fs::symlink("/nowhere", dir.path().join("link")).unwrap();
    super::empty(dir.path()).unwrap();
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
    let why = super::empty(&dir.path().join("none")).unwrap_err();
    assert!(why.starts_with("listing "), "{why}");
}
