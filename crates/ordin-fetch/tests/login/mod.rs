// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! ORD-322: servers that want to know who asks, and who is never told.

use std::fs::{File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::sync::Arc;
use std::time::Duration;

use crate::client::certificate;
use crate::fake::Fake;
use crate::server::{Ca, Reply, Request, Server};
use ordin_archive::{BlobId, Image};
use ordin_core::Digest;
use ordin_fetch::{
    ClientCertificate, ClientKey, Credentials, Error, Item, Login, Options, Place, Remote, Token,
    Want,
};
use ordin_tuf::Fetch;
use url::Url;

fn run<T>(test: impl Future<Output = T>) -> T {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(test)
}

fn options(ca: &Ca) -> Options {
    Options {
        pause: Duration::from_millis(1),
        roots: Some(vec![ca.der()]),
        ..Options::default()
    }
}

/// An open file that only its owner may read.
fn secret(text: &str) -> File {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("secret");
    let mut options = OpenOptions::new();
    options.write(true).create_new(true).mode(0o600);
    let mut file = options.open(&path).unwrap();
    file.write_all(text.as_bytes()).unwrap();
    File::open(&path).unwrap()
}

fn token() -> Option<Token> {
    Some(Token::read(&secret("a-token\n")).unwrap())
}

fn shown((certificate, key): &(String, String)) -> Option<ClientCertificate> {
    let key = ClientKey::read(&secret(key)).unwrap();
    Some(ClientCertificate::read(&secret(certificate), &key).unwrap())
}

fn someone() -> Login {
    Login::Registry(Credentials::read("someone".to_owned(), &secret("secret")).unwrap())
}

/// `someone` and `secret`, as Basic has them.
const BASIC: &str = "Basic c29tZW9uZTpzZWNyZXQ=";

fn entitled(ca: &Ca, login: Login, urls: &[String]) -> Result<Remote, Error> {
    let urls: Vec<Url> = urls.iter().map(|u| u.parse().unwrap()).collect();
    Remote::entitled(&urls, login, options(ca))
}

const FILE: &[u8] = b"a file";

/// A wish for [`FILE`].
fn want() -> Want {
    Want {
        path: "objects/file".to_owned(),
        place: Place {
            tag: "package".to_owned(),
            item: Item::Blob(Digest::blake3(FILE)),
        },
        max: 100,
        check: Arc::new(|bytes| {
            (bytes == FILE)
                .then_some(())
                .ok_or("it is wrong".to_owned())
        }),
    }
}

/// Why each mirror failed.
fn whys(error: Error) -> Vec<String> {
    match error {
        Error::Failed { tried, .. } => tried.into_iter().map(|(_, why)| why).collect(),
        other => panic!("{other}"),
    }
}

/// Everything a web server can be told of who asks.
fn told(server: &Server) -> Vec<(Option<String>, bool)> {
    let requests = server.requests().into_iter();
    requests.map(|r| (r.authorization, r.certificate)).collect()
}

#[test]
fn a_web_server_is_told_who_asks_and_its_mirrors_never() {
    let ca = Ca::new();
    let client = certificate(&ca);
    let bearer = Some("Bearer a-token".to_owned());
    for (with_token, with_certificate) in [(true, false), (false, true), (true, true)] {
        let wants = (bearer.clone().filter(|_| with_token), with_certificate);
        let known = wants.clone();
        // It gives its files only to whom it knows.
        let own = Server::start(&ca, move |r| {
            if (r.authorization.clone(), r.certificate) != known {
                return Reply::status(401);
            }
            match r.path.as_str() {
                "metadata/timestamp.json" => Reply::file(b"{}", r),
                _ => Reply::status(404),
            }
        });
        // A mirror asks for everything too, and has what the first lacks.
        let mirror = Server::start(&ca, |r| match r.path.as_str() {
            "objects/file" => Reply::file(FILE, r),
            _ => Reply::status(404),
        });
        let login = Login::Web {
            token: token().filter(|_| with_token),
            certificate: shown(&client).filter(|_| with_certificate),
        };
        let remote = entitled(&ca, login, &[own.url(), mirror.url()]).unwrap();
        run(async {
            // Timed, asked for metadata and for files.
            remote.rank().await;
            assert_eq!(remote.mirrors()[0].as_str(), own.url());
            assert_eq!(remote.file(&want()).await.unwrap(), FILE);
            for url in remote.mirrors() {
                let file = url.join("metadata/timestamp.json").unwrap();
                let got = remote.metadata(&url).fetch(&file).await.unwrap();
                let expected = (url.as_str() == own.url()).then(|| b"{}".to_vec());
                assert_eq!(got, expected);
            }
        });
        assert_eq!(told(&own), vec![wants; 3]);
        assert_eq!(told(&mirror), [(None, false), (None, false), (None, false)]);
    }
}

#[test]
fn what_is_shown_of_a_remote_says_who_is_told_but_not_what() {
    let ca = Ca::new();
    let urls = ["https://a.example/", "https://b.example/"].map(str::to_owned);
    let login = Login::Web {
        token: token(),
        certificate: None,
    };
    let shown = format!("{:?}", entitled(&ca, login, &urls).unwrap());
    assert!(!shown.contains("a-token"), "{shown}");
    assert_eq!(shown.matches("known: true").count(), 1, "{shown}");
    assert_eq!(shown.matches("known: false").count(), 1, "{shown}");
}

#[test]
fn a_redirect_takes_no_credential_elsewhere() {
    let ca = Ca::new();
    let elsewhere = Server::start(&ca, |r| Reply::file(FILE, r));
    let to = format!("{}objects/file", elsewhere.url());
    let own = Server::start(&ca, move |_| Reply {
        status: 307,
        headers: vec![("Location".to_owned(), to.clone())],
        ..Reply::default()
    });
    let login = Login::Web {
        token: token(),
        certificate: shown(&certificate(&ca)),
    };
    let remote = entitled(&ca, login, &[own.url()]).unwrap();
    let why = whys(run(remote.file(&want())).unwrap_err());
    assert!(why[0].contains("redirects aren't followed"), "{why:?}");
    assert!(elsewhere.requests().is_empty());
}

#[test]
fn a_server_that_wont_answer_is_said_to_want_credentials_or_refuse_them() {
    let ca = Ca::new();
    for (status, known, says) in [
        (
            401,
            false,
            "HTTP 401 Unauthorized: the server wants credentials",
        ),
        (
            401,
            true,
            "HTTP 401 Unauthorized: the server refuses the credentials it was given",
        ),
        (
            403,
            false,
            "HTTP 403 Forbidden: the server doesn't have it, or wants credentials",
        ),
        (
            403,
            true,
            "HTTP 403 Forbidden: the server doesn't have it, or refuses the credentials it was given",
        ),
    ] {
        let server = Server::start(&ca, move |_| Reply::status(status));
        let other = Server::start(&ca, |_| Reply::status(404));
        let login = Login::Web {
            token: token().filter(|_| known),
            certificate: None,
        };
        let remote = entitled(&ca, login, &[server.url(), other.url()]).unwrap();
        run(async {
            let why = whys(remote.file(&want()).await.unwrap_err());
            assert_eq!(why[0], says);
            // One that only lacks a file is still asked first for others.
            let first = remote.mirrors()[0].to_string() == server.url();
            assert_eq!(first, status == 403);
            let base: Url = server.url().parse().unwrap();
            let get = async |name: &str| {
                let url = base.join(&format!("metadata/{name}")).unwrap();
                remote.metadata(&base).fetch(&url).await
            };
            // Only a newer root may be one that isn't there.
            for name in ["1.root.json", "timestamp.json", "2.targets.json"] {
                assert_eq!(get(name).await, Err(says.to_owned()), "{name}");
            }
            let newer = get("2.root.json").await;
            if status == 403 {
                assert_eq!(newer, Ok(None));
            } else {
                assert_eq!(newer, Err(says.to_owned()));
            }
        });
        assert_eq!(server.requests().len(), 5, "each asked once");
    }
}

#[test]
fn a_connection_without_a_certificate_can_be_ended() {
    let ca = Ca::new();
    let own = Server::with(&ca, true, |r| Reply::file(FILE, r));
    let fetch = |certificate| {
        let login = Login::Web {
            token: None,
            certificate,
        };
        run(entitled(&ca, login, &[own.url()]).unwrap().file(&want()))
    };
    let why = whys(fetch(None).unwrap_err());
    assert!(why[0].contains("CertificateRequired"), "{why:?}");
    // One from a CA the server doesn't know is refused too.
    assert!(fetch(shown(&certificate(&Ca::new()))).is_err());
    assert!(own.requests().is_empty());
    assert_eq!(fetch(shown(&certificate(&ca))).unwrap(), FILE);
    assert_eq!(told(&own), [(None, true)]);
}

#[test]
fn a_login_that_cant_work_is_refused_before_anything_is_asked() {
    let ca = Ca::new();
    let server = Server::start(&ca, |r| Reply::file(FILE, r));
    let refused = |login, url: &str| {
        entitled(&ca, login, &[url.to_owned()])
            .unwrap_err()
            .to_string()
    };
    let (certificate, _) = certificate(&ca);
    let (_, another) = self::certificate(&ca);
    let login = Login::Web {
        token: None,
        certificate: shown(&(certificate, another)),
    };
    let why = refused(login, &server.url());
    assert!(
        why.contains("the client certificate and its key can't be used together: "),
        "{why}"
    );
    assert_eq!(
        refused(someone(), &server.url()),
        format!(
            "{}: a web server takes a token or certificate, not a user name and password",
            server.url()
        )
    );
    let web = Login::Web {
        token: token(),
        certificate: None,
    };
    assert_eq!(
        refused(web, "oci://localhost/acme/repo"),
        "oci://localhost/acme/repo/: a registry takes a user name and password, not a token or certificate"
    );
    assert!(server.requests().is_empty());
}

/// A registry that has [`FILE`] in the image `package`, for `someone`.
fn registry(ca: &Ca, odd: impl Fn(&Request) -> Option<Reply> + Send + Sync + 'static) -> Fake {
    let sha256 = |bytes: &[u8]| BlobId::of(bytes).sha256.to_string()[7..].to_owned();
    let fake = Fake::start(ca, sha256, odd);
    let mut store = fake.store.lock().unwrap();
    store.authorization = Some(BASIC.to_owned());
    let image = Image::file(BlobId::of(FILE));
    store.tags.insert("package".to_owned(), image.to_bytes());
    store
        .blobs
        .insert(BlobId::of(FILE).sha256.to_string(), FILE.to_vec());
    drop(store);
    fake
}

#[test]
fn a_registry_is_told_who_reads_and_its_mirrors_never() {
    run(async {
        let ca = Ca::new();
        let own = registry(&ca, |_| None);
        // Another registry that would like to know, and can't be read
        // without; and a web server that has nothing.
        let mirror = registry(&ca, |_| None);
        let web = Server::start(&ca, |_| Reply::status(404));
        let urls = [own.url(), mirror.url(), web.url()];
        let remote = entitled(&ca, someone(), &urls).unwrap();
        assert_eq!(remote.file(&want()).await.unwrap(), FILE);
        // First without, as any registry is asked, then with.
        let asked = told(&own.server);
        assert_eq!(asked[0], (None, false));
        assert!(asked.len() > 2, "{asked:?}");
        for told in &asked[1..] {
            assert_eq!(*told, (Some(BASIC.to_owned()), false));
        }
        own.store.lock().unwrap().tags.clear();
        own.store.lock().unwrap().blobs.clear();
        let remote = entitled(&ca, someone(), &urls).unwrap();
        let why = whys(remote.file(&want()).await.unwrap_err());
        assert!(why[1].contains("wants credentials"), "{why:?}");
        for server in [&mirror.server, &web] {
            assert!(!server.requests().is_empty());
            assert!(told(server).iter().all(|told| *told == (None, false)));
        }
    });
}

#[test]
fn a_registrys_token_service_is_told_who_reads_and_where_a_blob_is_isnt() {
    run(async {
        let ca = Ca::new();
        let service = Server::start(&ca, |r| {
            if r.authorization.as_deref() != Some(BASIC) {
                return Reply::status(401);
            }
            Reply {
                status: 200,
                body: br#"{"token":"t"}"#.to_vec(),
                ..Reply::default()
            }
        });
        let storage = Server::start(&ca, |r| Reply::file(FILE, r));
        let (realm, to) = (service.url(), storage.url());
        let own = registry(&ca, move |r| {
            let header = |status, name: &str, value: String| {
                Some(Reply {
                    status,
                    headers: vec![(name.to_owned(), value)],
                    ..Reply::default()
                })
            };
            if r.authorization.as_deref() != Some("Bearer t") {
                return header(401, "WWW-Authenticate", format!("Bearer realm=\"{realm}\""));
            }
            if r.path.contains("/blobs/") {
                return header(307, "Location", to.clone());
            }
            Some(Reply::file(&Image::file(BlobId::of(FILE)).to_bytes(), r))
        });
        let remote = entitled(&ca, someone(), &[own.url()]).unwrap();
        assert_eq!(remote.file(&want()).await.unwrap(), FILE);
        let asked = service.requests();
        assert_eq!(asked.len(), 1);
        assert_eq!(asked[0].path, "?scope=repository%3Aacme%2Frepo%3Apull");
        assert_eq!(told(&storage), [(None, false)]);
        let sent = told(&own.server);
        assert!(sent.iter().all(|(a, _)| a.as_deref() != Some(BASIC)));
    });
}
