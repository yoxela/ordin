// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! The fetch role served in the test process (see `crate::serving`),
//! against the HTTPS test server. `tests/roles.rs` serves it confined.

use std::fs::{self, File};
use std::os::fd::{AsFd, OwnedFd};
use std::path::Path;

use ordin_core::Digest;
use ordin_helper_api::fetch::{self, Answer, Login, Request, Setup};
use ordin_helper_api::verify::memfd;

use super::*;
use crate::server::{Ca, Reply, Server};
use crate::serving::{self, Ordind, contents, holding, lent};

/// The file `bytes` would be in a repository, where `ordin-repo`'s layout
/// puts an object.
fn object(bytes: &[u8], max: u64) -> fetch::File {
    let digest = Digest::blake3(bytes);
    let hex = digest.to_string().replacen("blake3:", "", 1);
    fetch::File {
        path: format!("objects/blake3/{}/{hex}", &hex[..2]),
        tag: "20261206T164012Z".to_owned(),
        kind: fetch::Kind::Object,
        digest,
        max,
    }
}

/// Writes `bytes` as `path` below `dir`.
fn put(dir: &Path, path: &str, bytes: &[u8]) {
    let at = dir.join(path);
    fs::create_dir_all(at.parent().unwrap()).unwrap();
    fs::write(at, bytes).unwrap();
}

/// The fetch role for `mirrors`, trusting `ca`, told `login` with `fds`.
fn fetching(mirrors: Vec<String>, ca: &Ca, login: Option<Login>, fds: &[OwnedFd]) -> Ordind {
    let fetch = serving::serve(run, Vec::new());
    let setup = Setup {
        mirrors,
        roots: Some(vec![ca.der()]),
        login,
    };
    fetch.send(&setup, &lent(fds));
    fetch
}

/// Asks for `files`, each into a memfd of its own: their lengths and what
/// each memfd holds, or why it failed.
fn files(fetch: &mut Ordind, files: Vec<fetch::File>) -> Result<Vec<Vec<u8>>, String> {
    let fds: Vec<OwnedFd> = files.iter().map(|_| memfd().unwrap()).collect();
    match fetch.ask(&Request::Files(files), &lent(&fds)).unwrap() {
        Answer::Files(lengths) => {
            let held: Vec<Vec<u8>> = fds.iter().map(contents).collect();
            let said: Vec<u64> = held.iter().map(|b| b.len() as u64).collect();
            assert_eq!(lengths, said);
            Ok(held)
        }
        Answer::Failed(why) => Err(why),
        other => panic!("files were answered with {other:?}"),
    }
}

/// Asks for `path` of `mirror`'s metadata into `out`.
fn metadata(fetch: &mut Ordind, mirror: &str, path: &str, out: &OwnedFd) -> Answer {
    let request = Request::Metadata {
        mirror: mirror.to_owned(),
        path: path.to_owned(),
    };
    fetch.ask(&request, &[out.as_fd()]).unwrap()
}

/// A file only its owner may write, opened only to read: whatever is
/// written into it fails.
fn read_only(dir: &Path) -> OwnedFd {
    let path = dir.join("read-only");
    fs::write(&path, b"").unwrap();
    File::open(path).unwrap().into()
}

#[test]
fn files_metadata_and_the_mirrors_order_are_served_as_asked() {
    let ca = Ca::new();
    let (one, two) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let bytes = b"an object".to_vec();
    let file = object(&bytes, 100);
    put(one.path(), &file.path, &bytes);
    put(
        one.path(),
        "metadata/1.root.json",
        b"the first mirror's root",
    );
    // Only the second answers for its timestamp, so it is ranked first.
    put(two.path(), "metadata/timestamp.json", b"{}");
    let (first, second) = (
        Server::directory(&ca, one.path()),
        Server::directory(&ca, two.path()),
    );
    let mut fetch = fetching(vec![first.url(), second.url()], &ca, None, &[]);

    assert_eq!(
        fetch.ask::<_, Answer>(&Request::Mirrors, &[]).unwrap(),
        Answer::Mirrors(vec![first.url(), second.url()])
    );
    assert_eq!(files(&mut fetch, vec![file.clone()]).unwrap(), [bytes]);
    let out = memfd().unwrap();
    assert_eq!(
        metadata(&mut fetch, &first.url(), "metadata/1.root.json", &out),
        Answer::Metadata(Some(23))
    );
    assert_eq!(contents(&out), b"the first mirror's root");
    // A mirror that hasn't the file says so, which isn't a failure.
    let out = memfd().unwrap();
    assert_eq!(
        metadata(&mut fetch, &second.url(), "metadata/1.root.json", &out),
        Answer::Metadata(None)
    );
    assert!(contents(&out).is_empty());
    // Only the second mirror was asked its metadata, and only the first
    // its object.
    assert!(
        second
            .requests()
            .iter()
            .all(|r| r.path.starts_with("metadata/")),
        "{:?}",
        second.requests()
    );

    assert_eq!(
        fetch.ask::<_, Answer>(&Request::Rank, &[]).unwrap(),
        Answer::Mirrors(vec![second.url(), first.url()])
    );
    let distrust = Request::Distrust {
        mirror: second.url(),
    };
    assert_eq!(
        fetch.ask::<_, Answer>(&distrust, &[]).unwrap(),
        Answer::Mirrors(vec![first.url(), second.url()])
    );
    fetch.finish().unwrap();
}

#[test]
fn what_isnt_there_or_cant_be_written_is_answered_as_failed() {
    let ca = Ca::new();
    let dir = tempfile::tempdir().unwrap();
    let bytes = b"an object".to_vec();
    let file = object(&bytes, 100);
    put(dir.path(), &file.path, &bytes);
    put(dir.path(), "metadata/1.root.json", b"a root");
    let server = Server::directory(&ca, dir.path());
    let mut fetch = fetching(vec![server.url()], &ca, None, &[]);
    let failed = |answer: Answer| match answer {
        Answer::Failed(why) => why,
        other => panic!("it should have failed, not {other:?}"),
    };

    // A mirror that sends other bytes than the digest says is passed over,
    // and with no other, the file fails.
    let other = object(b"what was asked", 100);
    put(dir.path(), &other.path, b"something else");
    let why = files(&mut fetch, vec![other.clone()]).unwrap_err();
    assert!(why.contains(&format!("isn't {}", other.digest)), "{why}");
    let missing = object(b"no mirror has this", 100);
    let why = files(&mut fetch, vec![missing]).unwrap_err();
    assert!(why.starts_with("objects/blake3/"), "{why}");
    let scratch = tempfile::tempdir().unwrap();
    let out = read_only(scratch.path());
    let why = failed(
        fetch
            .ask(&Request::Files(vec![file]), &[out.as_fd()])
            .unwrap(),
    );
    assert!(
        why.contains("writing a file into its descriptor: "),
        "{why}"
    );
    let why = failed(metadata(
        &mut fetch,
        &server.url(),
        "metadata/1.root.json",
        &out,
    ));
    assert!(why.starts_with("writing metadata/1.root.json: "), "{why}");

    let out = memfd().unwrap();
    let why = failed(metadata(
        &mut fetch,
        &server.url(),
        "objects/blake3/ab/cd",
        &out,
    ));
    assert_eq!(
        why,
        "\"objects/blake3/ab/cd\" isn't a file of a repository's metadata"
    );
    let elsewhere = "https://elsewhere.test/";
    let why = failed(metadata(
        &mut fetch,
        elsewhere,
        "metadata/1.root.json",
        &out,
    ));
    assert_eq!(
        why,
        "\"https://elsewhere.test/\" isn't one of the repository's mirrors"
    );
    let distrust = Request::Distrust {
        mirror: elsewhere.to_owned(),
    };
    let why = failed(fetch.ask(&distrust, &[]).unwrap());
    assert_eq!(
        why,
        "\"https://elsewhere.test/\" isn't one of the repository's mirrors"
    );
    assert!(contents(&out).is_empty());
    // Nothing that failed ended the session.
    assert_eq!(
        fetch.ask::<_, Answer>(&Request::Mirrors, &[]).unwrap(),
        Answer::Mirrors(vec![server.url()])
    );
    fetch.finish().unwrap();
    assert!(
        server
            .requests()
            .iter()
            .all(|r| !r.path.contains("elsewhere")),
        "{:?}",
        server.requests()
    );
}

#[test]
fn a_request_without_the_descriptors_it_takes_ends_the_session() {
    let ca = Ca::new();
    let dir = tempfile::tempdir().unwrap();
    let server = Server::directory(&ca, dir.path());
    let file = object(b"an object", 100);
    let metadata = Request::Metadata {
        mirror: server.url(),
        path: "metadata/1.root.json".to_owned(),
    };
    let distrust = Request::Distrust {
        mirror: server.url(),
    };
    // What isn't a request at all.
    let mut fetch = fetching(vec![server.url()], &ca, None, &[]);
    fetch.send(&"files, please", &[]);
    let why = fetch.recv::<Answer>(0).unwrap_err();
    assert!(
        why.starts_with("a frame: unknown variant `files, please`"),
        "{why}"
    );
    for (request, count, wanted) in [
        (
            Request::Files(vec![file.clone(), file]),
            1,
            "2 files were asked for, with 1 descriptors to write them into",
        ),
        (
            Request::Mirrors,
            1,
            "listing the mirrors takes no descriptors, and came with 1",
        ),
        (
            Request::Rank,
            2,
            "ranking the mirrors takes no descriptors, and came with 2",
        ),
        (
            distrust,
            1,
            "distrusting a mirror takes no descriptors, and came with 1",
        ),
        (
            metadata.clone(),
            0,
            "metadata is written into one descriptor, and came with 0",
        ),
        (
            metadata,
            2,
            "metadata is written into one descriptor, and came with 2",
        ),
    ] {
        let mut fetch = fetching(vec![server.url()], &ca, None, &[]);
        let fds: Vec<OwnedFd> = (0..count).map(|_| memfd().unwrap()).collect();
        fetch.send(&request, &lent(&fds));
        let why = fetch.recv::<Answer>(0).unwrap_err();
        assert_eq!(why, wanted);
    }
    assert!(server.requests().is_empty());
}

/// A client certificate of `ca`'s, and its key, as PEM.
fn client(ca: &Ca) -> (Vec<u8>, Vec<u8>) {
    let (certificate, key) = crate::client::certificate(ca);
    (certificate.into_bytes(), key.into_bytes())
}

#[test]
fn a_login_is_told_only_the_repositorys_own_url() {
    let ca = Ca::new();
    let bytes = b"behind a login".to_vec();
    let file = object(&bytes, 100);
    // The repository's own server asks for a certificate, and hasn't the
    // file; its mirror has.
    let own = Server::with(&ca, true, |_| Reply::status(404));
    let served = bytes.clone();
    let mirror = Server::start(&ca, move |request| Reply::file(&served, request));
    let (certificate, key) = client(&ca);
    let fds = [holding(b"a-token\n"), holding(&certificate), holding(&key)];
    let login = Login::Web {
        token: true,
        client: true,
    };
    let mut fetch = fetching(vec![own.url(), mirror.url()], &ca, Some(login), &fds);
    assert_eq!(files(&mut fetch, vec![file]).unwrap(), [bytes]);
    fetch.finish().unwrap();
    let own = own.requests();
    assert!(!own.is_empty());
    assert!(
        own.iter().all(|r| r.host.starts_with("localhost:")
            && r.certificate
            && r.authorization.as_deref() == Some("Bearer a-token")),
        "{own:?}"
    );
    // A token alone, with no certificate.
    let login = Login::Web {
        token: true,
        client: false,
    };
    let only = Server::start(&ca, |_| Reply::status(404));
    let fds = [holding(b"another-token")];
    let mut fetch = fetching(vec![only.url(), mirror.url()], &ca, Some(login), &fds);
    let file = object(b"behind a login", 100);
    assert_eq!(files(&mut fetch, vec![file]).unwrap(), [b"behind a login"]);
    fetch.finish().unwrap();
    let only = only.requests();
    assert!(!only.is_empty());
    assert!(
        only.iter()
            .all(|r| !r.certificate && r.authorization.as_deref() == Some("Bearer another-token")),
        "{only:?}"
    );
    // A certificate alone, with no token.
    let fds = [holding(&certificate), holding(&key)];
    let login = Login::Web {
        token: false,
        client: true,
    };
    let only = Server::with(&ca, true, |_| Reply::status(404));
    let mut fetch = fetching(vec![only.url(), mirror.url()], &ca, Some(login), &fds);
    let file = object(b"behind a login", 100);
    assert_eq!(files(&mut fetch, vec![file]).unwrap(), [b"behind a login"]);
    fetch.finish().unwrap();
    let only = only.requests();
    assert!(!only.is_empty());
    assert!(
        only.iter()
            .all(|r| r.certificate && r.authorization.is_none()),
        "{only:?}"
    );
    let mirror = mirror.requests();
    assert!(!mirror.is_empty());
    assert!(
        mirror
            .iter()
            .all(|r| !r.certificate && r.authorization.is_none()),
        "{mirror:?}"
    );
}

/// A setup that is refused: its mirrors, its login with the descriptors
/// for it, and what the reason says.
type Refused<'a> = (Vec<String>, Option<Login>, Vec<OwnedFd>, &'a str);

#[test]
fn a_setup_that_cant_be_served_ends_the_session() {
    let ca = Ca::new();
    let own = Server::start(&ca, |_| Reply::status(404));
    let (certificate, key) = client(&ca);
    let web = |token, client| Some(Login::Web { token, client });
    let registry = Some(Login::Registry {
        user: "host".to_owned(),
    });
    let cases: Vec<Refused<'_>> = vec![
        (
            vec!["not a URL".to_owned()],
            None,
            vec![],
            "the mirror \"not a URL\": ",
        ),
        (
            vec![],
            None,
            vec![],
            "a repository has 1 to 64 mirrors, not 0",
        ),
        (
            vec![own.url()],
            None,
            vec![holding(b"a-token")],
            "the setup came with 1 descriptors, and its login needs 0",
        ),
        (
            vec![own.url()],
            web(true, false),
            vec![],
            "the setup came with 0 descriptors, and its login needs 1",
        ),
        (
            vec![own.url()],
            web(false, false),
            vec![],
            "a login to a web server needs a token, a certificate or both",
        ),
        (
            vec![own.url()],
            web(true, false),
            vec![holding(b"a token\n")],
            "the token: ",
        ),
        (
            vec![own.url()],
            web(false, true),
            vec![holding(&certificate), holding(b"no key")],
            "the private key: ",
        ),
        (
            vec![own.url()],
            web(false, true),
            vec![holding(b"no certificate"), holding(&key)],
            "the certificate: ",
        ),
        (
            vec![own.url()],
            registry.clone(),
            vec![holding(b"\n")],
            "the password: ",
        ),
        // A registry's login, for a web server.
        (
            vec![own.url()],
            registry,
            vec![holding(b"a password\n")],
            ": a web server takes a token or certificate, not a user name and password",
        ),
    ];
    for (mirrors, login, fds, wanted) in cases {
        let fetch = fetching(mirrors, &ca, login, &fds);
        let why = fetch.finish().unwrap_err();
        assert!(why.contains(wanted), "{why}");
    }
    assert!(own.requests().is_empty());
}

#[test]
fn a_login_is_read_only_from_what_came_for_it() {
    for (login, wanted) in [
        (
            Login::Web {
                token: true,
                client: false,
            },
            "the setup came without a token",
        ),
        (
            Login::Web {
                token: false,
                client: true,
            },
            "the setup came without a certificate",
        ),
        (
            Login::Registry {
                user: "host".to_owned(),
            },
            "the setup came without a password",
        ),
    ] {
        assert_eq!(entitled(&login, Vec::new()).unwrap_err(), wanted);
    }
    let key = client(&Ca::new()).1;
    let login = Login::Web {
        token: false,
        client: true,
    };
    let why = entitled(&login, vec![holding(&key)]).unwrap_err();
    assert_eq!(why, "the setup came without a private key");
}

/// Each chunk of the fixture's repository in `dir`: its path there, the
/// digest of what it decompresses to, and its frame.
fn chunks_of(dir: &Path) -> Vec<(String, Digest, Vec<u8>)> {
    crate::fixture::paths(&dir.join("chunks"))
        .into_iter()
        .map(|path| {
            let hex = path.rsplit('/').next().unwrap();
            let digest: Digest = format!("blake3:{hex}").parse().unwrap();
            let frame = fs::read(dir.join("chunks").join(&path)).unwrap();
            (format!("chunks/{path}"), digest, frame)
        })
        .collect()
}

#[test]
fn a_chunk_is_checked_by_what_its_frame_decompresses_to() {
    let ca = Ca::new();
    let top = tempfile::tempdir().unwrap();
    let repo = top.path().join("repo");
    crate::fixture::related(&repo);
    let chunks = chunks_of(&repo);
    assert!(chunks.len() > 1);
    let (path, digest, frame) = chunks[0].clone();
    let (_, _, other) = chunks[1].clone();
    let chunk = fetch::File {
        path: path.clone(),
        tag: "20261227T180000Z".to_owned(),
        kind: fetch::Kind::Chunk,
        digest,
        max: ordin_archive::MAX_FRAME,
    };
    // The first mirror holds another chunk's frame under its name, and
    // is passed over; the second holds the chunk.
    let (one, two) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    put(one.path(), &path, &other);
    put(two.path(), &path, &frame);
    let (first, second) = (
        Server::directory(&ca, one.path()),
        Server::directory(&ca, two.path()),
    );
    let mut fetch = fetching(vec![first.url(), second.url()], &ca, None, &[]);
    assert_eq!(
        files(&mut fetch, vec![chunk.clone()]).unwrap(),
        std::slice::from_ref(&frame)
    );
    assert!(first.requests().iter().any(|r| r.path.ends_with(&path)));
    // Asked as an object, the frame itself isn't what the digest names.
    let as_object = fetch::File {
        kind: fetch::Kind::Object,
        ..chunk.clone()
    };
    let why = files(&mut fetch, vec![as_object]).unwrap_err();
    assert!(why.contains(&format!("isn't {digest}")), "{why}");
    fetch.finish().unwrap();
    // Where no mirror holds it, why is said; and bytes that aren't a
    // frame at all are refused too.
    let (one, two) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    put(one.path(), &path, &other);
    put(two.path(), &path, b"not a zstd frame");
    let (first, second) = (
        Server::directory(&ca, one.path()),
        Server::directory(&ca, two.path()),
    );
    let mut fetch = fetching(vec![first.url(), second.url()], &ca, None, &[]);
    let why = files(&mut fetch, vec![chunk]).unwrap_err();
    assert!(
        why.contains(&format!(
            "isn't the chunk its name says: it isn't the chunk {digest}"
        )),
        "{why}"
    );
    assert!(
        why.contains("isn't a zstd frame that records its size"),
        "{why}"
    );
    fetch.finish().unwrap();
}
