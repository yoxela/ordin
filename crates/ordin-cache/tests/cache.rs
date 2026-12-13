// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! The site cache (ORD-330), served over HTTPS in front of a repository
//! that is the test server, and asked as hosts would ask it: by
//! `ordin-fetch`, with the cache as a mirror, and by a plain HTTPS client.

#[cfg(test)]
#[path = "../../ordin-fetch/tests/server/mod.rs"]
mod server;

#[cfg(test)]
mod cache {
    use std::collections::HashMap;
    use std::ffi::OsStr;
    use std::fs;
    use std::io::{Read, Write};
    use std::net::TcpStream;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    use ordin_cache::{
        Answer, Cache, Config, Error, Limits, MAX_TIMESTAMP_FOR, MAX_UPSTREAMS, Upstream, serve,
        tls, tls_files,
    };
    use ordin_core::Digest;
    use ordin_fetch::{Item, Options, Place, Remote, Url, Want};
    use ordin_repo::Served;
    use rcgen::{CertificateParams, KeyPair};
    use reqwest::header::HeaderMap;
    use tokio::net::TcpListener;
    use tokio::runtime::Runtime;
    use tokio::sync::oneshot;

    use crate::server::{Ca, Reply, Server};

    /// What the repository serves at a path.
    #[derive(Clone)]
    enum File {
        Bytes(Vec<u8>),
        Status(u16),
        /// The bytes, a millisecond apart.
        Slow(Vec<u8>),
        /// The bytes, but the first answer stops half way.
        Cut(Vec<u8>),
    }

    type Files = Arc<Mutex<HashMap<String, File>>>;

    struct Site {
        runtime: Runtime,
        ca: Ca,
        files: Files,
        upstream: Server,
        /// Holds the cache's directory.
        _work: tempfile::TempDir,
        dir: PathBuf,
        cache: Arc<Cache>,
        /// The cache's URL, ending in `/`.
        url: String,
        stop: Option<oneshot::Sender<()>>,
        client: reqwest::Client,
    }

    fn runtime() -> Runtime {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(4)
            .enable_all()
            .build()
            .unwrap()
    }

    /// A directory that only this user can write, under the build's own
    /// target directory: the cache refuses one others could write to.
    fn private() -> tempfile::TempDir {
        let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        dir
    }

    fn fetch_options(ca: &Ca) -> Options {
        Options {
            roots: Some(vec![ca.der()]),
            attempts: 1,
            pause: Duration::from_millis(10),
            ..Options::default()
        }
    }

    /// `der` as PEM, labelled `label`.
    fn pem(label: &str, der: &[u8]) -> Vec<u8> {
        const DIGITS: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut text = String::new();
        for group in der.chunks(3) {
            let n =
                group.iter().fold(0u32, |n, b| n << 8 | u32::from(*b)) << (8 * (3 - group.len()));
            for i in 0..4 {
                text.push(if i <= group.len() {
                    char::from(DIGITS[(n >> (18 - 6 * i) & 63) as usize])
                } else {
                    '='
                });
            }
        }
        let mut out = format!("-----BEGIN {label}-----\n");
        for line in text.as_bytes().chunks(64) {
            out.push_str(std::str::from_utf8(line).unwrap());
            out.push('\n');
        }
        out.push_str(&format!("-----END {label}-----\n"));
        out.into_bytes()
    }

    /// The cache's certificate and key, as PEM: `localhost`, signed by `ca`.
    fn certificate(ca: &Ca) -> (Vec<u8>, Vec<u8>) {
        let key = KeyPair::generate().unwrap();
        let cert = CertificateParams::new(vec!["localhost".to_owned()])
            .unwrap()
            .signed_by(&key, &ca.issuer)
            .unwrap();
        (
            pem("CERTIFICATE", cert.der()),
            pem("PRIVATE KEY", &key.serialize_der()),
        )
    }

    impl Site {
        fn new() -> Self {
            Self::with(|_| {}, Limits::default())
        }

        fn with(tweak: impl FnOnce(&mut Config), limits: Limits) -> Self {
            let ca = Ca::new();
            let files: Files = Arc::default();
            let served = Arc::clone(&files);
            let upstream = Server::start(&ca, move |request| {
                let file = served.lock().unwrap().get(&request.path).cloned();
                match file {
                    Some(File::Bytes(bytes)) => Reply::file(&bytes, request),
                    Some(File::Slow(bytes)) => Reply {
                        pace: Some(Duration::from_millis(1)),
                        ..Reply::file(&bytes, request)
                    },
                    Some(File::Cut(bytes)) => Reply {
                        cut: (request.before == 0).then_some(bytes.len() / 2),
                        ..Reply::file(&bytes, request)
                    },
                    Some(File::Status(status)) => Reply::status(status),
                    None => Reply::status(404),
                }
            });
            let work = private();
            let dir = work.path().join("cache");
            let mut config = Config::new(
                dir.clone(),
                vec![Upstream {
                    name: "yoxela".to_owned(),
                    url: Url::parse(&upstream.url()).unwrap(),
                }],
            );
            config.fetch = fetch_options(&ca);
            tweak(&mut config);
            let runtime = runtime();
            let cache = Arc::new(runtime.block_on(async { Cache::open(config) }).unwrap());
            let client = reqwest::Client::builder()
                .tls_certs_only([reqwest::Certificate::from_der(&ca.der()).unwrap()])
                .https_only(true)
                .no_proxy()
                .timeout(Duration::from_secs(20))
                .build()
                .unwrap();
            let mut site = Self {
                runtime,
                files,
                upstream,
                _work: work,
                dir,
                cache: Arc::clone(&cache),
                url: String::new(),
                stop: None,
                client,
                ca,
            };
            site.start(cache, limits);
            site
        }

        /// Serves `cache` on a new port.
        fn start(&mut self, cache: Arc<Cache>, limits: Limits) {
            // As a program reads them: from files, the key its own.
            let (cert, key) = certificate(&self.ca);
            let files = self._work.path();
            fs::write(files.join("cert.pem"), &cert).unwrap();
            fs::write(files.join("key.pem"), &key).unwrap();
            mode(&files.join("key.pem"), 0o600);
            let tls = tls_files(&files.join("cert.pem"), &files.join("key.pem")).unwrap();
            let listener = self
                .runtime
                .block_on(TcpListener::bind("127.0.0.1:0"))
                .unwrap();
            let port = listener.local_addr().unwrap().port();
            let (stop, stopped) = oneshot::channel::<()>();
            self.runtime
                .spawn(serve(cache, listener, tls, limits, async {
                    let _ = stopped.await;
                }));
            self.url = format!("https://localhost:{port}/");
            self.stop = Some(stop);
        }

        /// Opens another cache on the same directory.
        fn open_again(&self, tweak: impl FnOnce(&mut Config)) -> Result<Cache, Error> {
            let mut config = Config::new(
                self.dir.clone(),
                vec![Upstream {
                    name: "yoxela".to_owned(),
                    url: Url::parse(&self.upstream.url()).unwrap(),
                }],
            );
            config.fetch = fetch_options(&self.ca);
            tweak(&mut config);
            self.runtime.block_on(async { Cache::open(config) })
        }

        /// Opens the cache again on the same directory, as after a restart.
        fn restart(&mut self, tweak: impl FnOnce(&mut Config)) {
            if let Some(stop) = self.stop.take() {
                let _ = stop.send(());
            }
            let cache = Arc::new(self.open_again(tweak).unwrap());
            self.cache = Arc::clone(&cache);
            self.start(cache, Limits::default());
        }

        fn put(&self, path: &str, file: File) {
            self.files.lock().unwrap().insert(path.to_owned(), file);
        }

        /// How many times the repository was asked for `path`.
        fn asked(&self, path: &str) -> usize {
            self.upstream
                .requests()
                .iter()
                .filter(|r| r.path == path)
                .count()
        }

        fn request(
            &self,
            method: reqwest::Method,
            path: &str,
            headers: &[(&str, &str)],
        ) -> (u16, HeaderMap, Vec<u8>) {
            let mut request = self.client.request(method, format!("{}{path}", self.url));
            for (name, value) in headers {
                request = request.header(*name, *value);
            }
            self.runtime.block_on(async {
                let response = request.send().await.unwrap();
                let status = response.status().as_u16();
                let headers = response.headers().clone();
                (status, headers, response.bytes().await.unwrap().to_vec())
            })
        }

        fn get(&self, path: &str) -> (u16, HeaderMap, Vec<u8>) {
            self.request(reqwest::Method::GET, path, &[])
        }

        /// `ordin-fetch`, with the cache as the repository's one mirror.
        fn remote(&self) -> Remote {
            let url = Url::parse(&format!("{}yoxela/", self.url)).unwrap();
            Remote::new(&[url], fetch_options(&self.ca)).unwrap()
        }
    }

    impl Drop for Site {
        fn drop(&mut self) {
            if let Some(stop) = self.stop.take() {
                let _ = stop.send(());
            }
        }
    }

    fn header<'a>(headers: &'a HeaderMap, name: &str) -> &'a str {
        headers.get(name).map_or("", |v| v.to_str().unwrap())
    }

    fn frame(chunk: &[u8]) -> Vec<u8> {
        let mut c = zstd::bulk::Compressor::new(3).unwrap();
        c.include_checksum(false).unwrap();
        c.include_contentsize(true).unwrap();
        c.compress(chunk).unwrap()
    }

    fn object(bytes: &[u8]) -> String {
        Served::Object(Digest::blake3(bytes)).path()
    }

    /// Every kind of file a repository holds, by its path.
    fn every_kind() -> Vec<(String, Vec<u8>)> {
        let chunk = b"a chunk of a file ".repeat(64);
        let index = br#"{"snapshot":"20261206T164012Z"}"#.to_vec();
        let grants = br#"{"namespaces":[]}"#.to_vec();
        let sha = |b: &[u8]| ordin_sign::sha256(b);
        vec![
            ("metadata/1.root.json".to_owned(), b"{\"root\":1}".to_vec()),
            (
                "metadata/2.snapshot.json".to_owned(),
                b"{\"snapshot\":2}".to_vec(),
            ),
            (
                Served::Index {
                    sha256: sha(&index),
                    snapshot: "20261206T164012Z".to_owned(),
                }
                .path(),
                index.clone(),
            ),
            (
                Served::Grants {
                    sha256: sha(&grants),
                }
                .path(),
                grants.clone(),
            ),
            (object(b"a manifest"), b"a manifest".to_vec()),
            (Served::Chunk(Digest::blake3(&chunk)).path(), frame(&chunk)),
        ]
    }

    #[test]
    fn each_file_is_fetched_once_and_then_served_from_what_is_kept() {
        let site = Site::new();
        for (path, bytes) in every_kind() {
            site.put(&path, File::Bytes(bytes.clone()));
            let (status, headers, body) = site.get(&format!("yoxela/{path}"));
            assert_eq!((status, &body), (200, &bytes), "{path}");
            assert_eq!(
                header(&headers, "cache-control"),
                "public, max-age=31536000, immutable"
            );
            assert_eq!(header(&headers, "content-type"), "application/octet-stream");
            assert_eq!(header(&headers, "accept-ranges"), "bytes");
            assert_eq!(header(&headers, "content-length"), bytes.len().to_string());
            // Again, from the file kept.
            let (status, _, again) = site.get(&format!("yoxela/{path}"));
            assert_eq!((status, &again), (200, &bytes), "{path}");
            assert_eq!(site.asked(&path), 1, "{path}");
        }
        let total: usize = every_kind().iter().map(|(_, b)| b.len()).sum();
        assert_eq!(site.cache.kept_bytes(), total as u64);
        // The repository is read anonymously: no credentials, and no
        // certificate, although it asks for one.
        let host = Url::parse(&site.upstream.url()).unwrap();
        let host = format!("localhost:{}", host.port().unwrap());
        for request in site.upstream.requests() {
            assert_eq!(request.host, host);
            assert_eq!(request.authorization, None);
            assert!(!request.certificate);
        }
    }

    #[test]
    fn a_host_fetches_through_the_cache_as_through_a_mirror() {
        let site = Site::new();
        let remote = site.remote();
        for (path, bytes) in every_kind() {
            site.put(&path, File::Bytes(bytes.clone()));
            let served = Served::parse(&path).unwrap();
            let checked = served.clone();
            let want = Want {
                path: path.clone(),
                place: Place {
                    tag: String::new(),
                    item: Item::Blob(Digest::blake3(b"")),
                },
                max: served.max(),
                check: Arc::new(move |b| checked.check(b)),
            };
            let fetched = site.runtime.block_on(remote.file(&want)).unwrap();
            assert_eq!(fetched, bytes, "{path}");
        }
        // What the repository lacks, the cache says it lacks.
        let missing = Want {
            path: object(b"nobody published this"),
            place: Place {
                tag: String::new(),
                item: Item::Blob(Digest::blake3(b"")),
            },
            max: 100,
            check: Arc::new(|_| Ok(())),
        };
        let e = site.runtime.block_on(remote.file(&missing)).unwrap_err();
        assert!(
            matches!(e, ordin_fetch::Error::Failed { missing: true, .. }),
            "{e}"
        );
    }

    #[test]
    fn a_program_asks_the_cache_for_a_file_by_its_repository_and_path() {
        let site = Site::new();
        site.put("metadata/1.root.json", File::Bytes(b"{}".to_vec()));
        site.put("metadata/timestamp.json", File::Bytes(Vec::new()));
        let get = |name: &str, path: &str| site.runtime.block_on(site.cache.get(name, path));
        for _ in 0..2 {
            match get("yoxela", "metadata/1.root.json") {
                Answer::Found { content, lasting } => {
                    assert!(lasting);
                    assert_eq!((content.len(), content.is_empty()), (2, false));
                }
                other => panic!("{other:?}"),
            }
        }
        match get("yoxela", "metadata/timestamp.json") {
            Answer::Found { content, lasting } => {
                assert!(!lasting);
                assert!(content.is_empty());
            }
            other => panic!("{other:?}"),
        }
        assert!(matches!(
            get("other", "metadata/1.root.json"),
            Answer::Missing
        ));
        assert!(matches!(get("yoxela", "metadata/x.json"), Answer::Missing));
        assert!(matches!(
            get("yoxela", "metadata/2.root.json"),
            Answer::Missing
        ));
    }

    #[test]
    fn many_requests_for_one_file_ask_the_repository_once() {
        let site = Site::new();
        let bytes = b"slow".repeat(64);
        let path = object(&bytes);
        site.put(&path, File::Slow(bytes.clone()));
        let url = format!("{}yoxela/{path}", site.url);
        let answers = site.runtime.block_on(async {
            let mut asked = Vec::new();
            for _ in 0..40 {
                let request = site.client.get(&url).send();
                asked.push(tokio::spawn(async move {
                    let response = request.await.unwrap();
                    (
                        response.status().as_u16(),
                        response.bytes().await.unwrap().to_vec(),
                    )
                }));
            }
            let mut answers = Vec::new();
            for a in asked {
                answers.push(a.await.unwrap());
            }
            answers
        });
        assert!(answers.iter().all(|(s, b)| *s == 200 && *b == bytes));
        assert_eq!(site.asked(&path), 1);
    }

    #[test]
    fn a_file_that_isnt_what_its_name_says_is_never_kept() {
        let site = Site::new();
        let path = object(b"the real object");
        let index_path = Served::Index {
            sha256: ordin_sign::sha256(b"the real index"),
            snapshot: "20261206T164012Z".to_owned(),
        }
        .path();
        let chunk_path = Served::Chunk(Digest::blake3(b"the real chunk")).path();
        for (path, wrong) in [
            (&path, b"a forged object".to_vec()),
            (&index_path, b"a forged index".to_vec()),
            (&chunk_path, frame(b"a forged chunk")),
            (&chunk_path, b"not even zstd".to_vec()),
        ] {
            site.put(path, File::Bytes(wrong));
            let before = site.asked(path);
            let (status, _, body) = site.get(&format!("yoxela/{path}"));
            assert_eq!((status, body.len()), (502, 0), "{path}");
            // Nothing was kept: the next request asks again.
            site.get(&format!("yoxela/{path}"));
            assert!(site.asked(path) >= before + 2, "{path}");
        }
        assert_eq!(site.cache.kept_bytes(), 0);
        // Once the repository has the right one, it is served and kept.
        site.put(&path, File::Bytes(b"the real object".to_vec()));
        assert_eq!(site.get(&format!("yoxela/{path}")).0, 200);
        assert_eq!(site.cache.kept_bytes(), b"the real object".len() as u64);
    }

    #[test]
    fn what_the_repository_lacks_is_missing_and_asked_for_again() {
        let site = Site::new();
        let path = "metadata/2.root.json";
        assert_eq!(site.get(&format!("yoxela/{path}")).0, 404);
        // Hiding a file is taken as not having it.
        site.put(path, File::Status(403));
        assert_eq!(site.get(&format!("yoxela/{path}")).0, 404);
        // A new root is published: the next request finds it.
        site.put(path, File::Bytes(b"{\"root\":2}".to_vec()));
        let (status, _, body) = site.get(&format!("yoxela/{path}"));
        assert_eq!((status, body.as_slice()), (200, &b"{\"root\":2}"[..]));
        assert_eq!(site.asked(path), 3);
        let object = object(b"later");
        assert_eq!(site.get(&format!("yoxela/{object}")).0, 404);
        site.put(&object, File::Bytes(b"later".to_vec()));
        assert_eq!(site.get(&format!("yoxela/{object}")).0, 200);
    }

    #[test]
    fn a_repository_that_fails_is_a_bad_gateway_but_what_is_kept_is_still_served() {
        let mut site = Site::new();
        let kept = object(b"kept");
        site.put(&kept, File::Bytes(b"kept".to_vec()));
        assert_eq!(site.get(&format!("yoxela/{kept}")).0, 200);
        for status in [500, 503, 400] {
            site.put("metadata/1.root.json", File::Status(status));
            let (code, _, body) = site.get("yoxela/metadata/1.root.json");
            assert_eq!((code, body.len()), (502, 0), "{status}");
        }
        // The repository goes away; what is kept stays served.
        let empty = private();
        site.upstream = Server::directory(&site.ca, empty.path());
        site.restart(|config| {
            config.upstreams[0].url = Url::parse("https://localhost:1/").unwrap();
        });
        let (status, _, body) = site.get(&format!("yoxela/{kept}"));
        assert_eq!((status, body.as_slice()), (200, &b"kept"[..]));
        assert_eq!(site.get("yoxela/metadata/1.root.json").0, 502);
    }

    #[test]
    fn the_timestamp_is_kept_only_briefly() {
        let site = Site::with(
            |config| config.timestamp_for = Duration::from_millis(600),
            Limits::default(),
        );
        let path = "metadata/timestamp.json";
        site.put(path, File::Bytes(b"{\"version\":1}".to_vec()));
        let (status, headers, body) = site.get(&format!("yoxela/{path}"));
        assert_eq!((status, body.as_slice()), (200, &b"{\"version\":1}"[..]));
        assert_eq!(header(&headers, "cache-control"), "no-store");
        // A new snapshot is published; for a while the cache gives the
        // timestamp it has.
        site.put(path, File::Bytes(b"{\"version\":2}".to_vec()));
        assert_eq!(site.get(&format!("yoxela/{path}")).2, b"{\"version\":1}");
        assert_eq!(site.asked(path), 1);
        std::thread::sleep(Duration::from_millis(700));
        assert_eq!(site.get(&format!("yoxela/{path}")).2, b"{\"version\":2}");
        assert_eq!(site.asked(path), 2);
        // It is never written to the cache's directory.
        assert_eq!(site.cache.kept_bytes(), 0);
        // Kept for no time at all, it is asked for every time.
        let never = Site::with(
            |config| config.timestamp_for = Duration::ZERO,
            Limits::default(),
        );
        never.put(path, File::Bytes(b"{}".to_vec()));
        for _ in 0..3 {
            assert_eq!(never.get(&format!("yoxela/{path}")).0, 200);
        }
        assert_eq!(never.asked(path), 3);
    }

    #[test]
    fn only_files_a_repository_can_hold_are_asked_for() {
        let site = Site::new();
        let o = object(b"x");
        for path in [
            "",
            "yoxela",
            "yoxela/",
            "yoxela/.ordin-repo.lock",
            "yoxela/metadata/mirrors.json",
            "yoxela/metadata/0.root.json",
            "yoxela/metadata/1.root.json?x=1",
            "yoxela/metadata/%2e%2e/1.root.json",
            "yoxela/snapshots/",
            "yoxela/objects/blake3/",
            "other/metadata/1.root.json",
            "Yoxela/metadata/1.root.json",
            &format!("yoxela/{o}/"),
            &format!("yoxela//{o}"),
        ] {
            assert_eq!(site.get(path).0, 404, "{path:?}");
        }
        assert!(site.upstream.requests().is_empty());
        // Only GET and HEAD, with nothing sent.
        for method in [
            reqwest::Method::POST,
            reqwest::Method::PUT,
            reqwest::Method::DELETE,
        ] {
            let (status, headers, _) =
                site.request(method.clone(), "yoxela/metadata/1.root.json", &[]);
            assert_eq!(status, 405, "{method}");
            assert_eq!(header(&headers, "allow"), "GET, HEAD");
        }
        let with_body = site.runtime.block_on(async {
            site.client
                .get(format!("{}yoxela/metadata/1.root.json", site.url))
                .body("x")
                .send()
                .await
                .unwrap()
                .status()
                .as_u16()
        });
        assert_eq!(with_body, 400);
        assert!(site.upstream.requests().is_empty());
    }

    #[test]
    fn a_download_cut_short_goes_on_from_where_it_stopped() {
        let site = Site::with(|c| c.fetch.attempts = 2, Limits::default());
        let bytes: Vec<u8> = (0..200_000u32).map(|n| (n % 241) as u8).collect();
        let path = object(&bytes);
        site.put(&path, File::Cut(bytes.clone()));
        let (status, _, body) = site.get(&format!("yoxela/{path}"));
        assert_eq!((status, body == bytes), (200, true));
        let asked: Vec<_> = site
            .upstream
            .requests()
            .into_iter()
            .filter(|r| r.path == path)
            .map(|r| r.from)
            .collect();
        assert_eq!(asked, [None, Some(bytes.len() / 2)]);
    }

    #[test]
    fn a_range_of_a_file_is_served_whether_it_was_just_fetched_or_kept() {
        let site = Site::new();
        let bytes: Vec<u8> = (0..200u8).collect();
        let path = object(&bytes);
        site.put(&path, File::Bytes(bytes.clone()));
        let at = format!("yoxela/{path}");
        // The first request is answered from what was just fetched, the
        // others from the file kept.
        for _ in 0..2 {
            let (status, headers, body) =
                site.request(reqwest::Method::GET, &at, &[("range", "bytes=10-19")]);
            assert_eq!((status, body.as_slice()), (206, &bytes[10..20]));
            assert_eq!(header(&headers, "content-range"), "bytes 10-19/200");
            assert_eq!(header(&headers, "content-length"), "10");
        }
        let (status, _, body) = site.request(reqwest::Method::GET, &at, &[("range", "bytes=-5")]);
        assert_eq!((status, body.as_slice()), (206, &bytes[195..]));
        let (status, headers, body) =
            site.request(reqwest::Method::GET, &at, &[("range", "bytes=200-")]);
        assert_eq!((status, body.len()), (416, 0));
        assert_eq!(header(&headers, "content-range"), "bytes */200");
        // A range that depends on the file's version is ignored.
        let (status, _, body) = site.request(
            reqwest::Method::GET,
            &at,
            &[("range", "bytes=10-19"), ("if-range", "\"x\"")],
        );
        assert_eq!((status, body), (200, bytes.clone()));
        // HEAD says what GET would, without the bytes.
        let (status, headers, body) = site.request(reqwest::Method::HEAD, &at, &[]);
        assert_eq!((status, body.len()), (200, 0));
        assert_eq!(header(&headers, "content-length"), "200");
        assert_eq!(site.asked(&path), 1);
        // A large kept file is read a block at a time, and a range of it
        // from where it starts.
        let large: Vec<u8> = (0..300_000u32).map(|n| (n % 251) as u8).collect();
        let large_path = object(&large);
        site.put(&large_path, File::Bytes(large.clone()));
        let large_at = format!("yoxela/{large_path}");
        assert_eq!(site.get(&large_at).2, large);
        assert_eq!(site.get(&large_at).2, large);
        let (status, _, body) = site.request(
            reqwest::Method::GET,
            &large_at,
            &[("range", "bytes=70000-")],
        );
        assert_eq!((status, body.as_slice()), (206, &large[70000..]));
    }

    #[test]
    fn the_files_used_longest_ago_go_first_when_the_cache_is_full() {
        let site = Site::with(|config| config.max_size = Some(200), Limits::default());
        let [a, b, c] = (*b"abc").map(|x| vec![x; 100]);
        for bytes in [&a, &b] {
            site.put(&object(bytes), File::Bytes(bytes.clone()));
            site.get(&format!("yoxela/{}", object(bytes)));
        }
        // a is used again, so b is the one used longest ago.
        site.get(&format!("yoxela/{}", object(&a)));
        site.put(&object(&c), File::Bytes(c.clone()));
        site.get(&format!("yoxela/{}", object(&c)));
        assert_eq!(site.cache.kept_bytes(), 200);
        site.get(&format!("yoxela/{}", object(&a)));
        assert_eq!(site.asked(&object(&a)), 1);
        site.get(&format!("yoxela/{}", object(&b)));
        assert_eq!(site.asked(&object(&b)), 2);
        // A file larger than the cache is served, but not kept.
        let huge = vec![b'h'; 300];
        site.put(&object(&huge), File::Bytes(huge.clone()));
        assert_eq!(site.get(&format!("yoxela/{}", object(&huge))).2, huge);
        assert!(site.cache.kept_bytes() <= 200);
    }

    #[test]
    fn what_was_kept_is_served_after_a_restart_and_nothing_else() {
        let mut site = Site::new();
        let kept = object(b"kept across a restart");
        site.put(&kept, File::Bytes(b"kept across a restart".to_vec()));
        site.get(&format!("yoxela/{kept}"));
        site.get("yoxela/metadata/1.root.json");
        site.put("metadata/1.root.json", File::Bytes(b"{}".to_vec()));
        site.get("yoxela/metadata/1.root.json");
        // Left behind: a file half written, and files the cache never
        // writes.
        fs::write(site.dir.join(".tmp/.tmp-half"), b"half").unwrap();
        fs::write(site.dir.join("shared/stray"), b"stray").unwrap();
        fs::create_dir_all(site.dir.join("repos/nothex/metadata")).unwrap();
        fs::write(site.dir.join("repos/nothex/metadata/1.root.json"), b"x").unwrap();
        let before = site.cache.kept_bytes();
        site.restart(|_| {});
        assert_eq!(site.cache.kept_bytes(), before);
        assert!(!site.dir.join(".tmp/.tmp-half").exists());
        let (status, _, body) = site.get(&format!("yoxela/{kept}"));
        assert_eq!(
            (status, body.as_slice()),
            (200, &b"kept across a restart"[..])
        );
        assert_eq!(site.get("yoxela/metadata/1.root.json").2, b"{}");
        assert_eq!(site.asked(&kept), 1);
        assert_eq!(site.asked("metadata/1.root.json"), 2);
        // Smaller now, it lets the oldest go as it starts.
        site.restart(|config| config.max_size = Some(5));
        assert!(site.cache.kept_bytes() <= 5);
        // A kept file removed behind the cache's back is fetched again.
        site.restart(|_| {});
        let kept_two = object(b"two");
        site.put(&kept_two, File::Bytes(b"two".to_vec()));
        site.get(&format!("yoxela/{kept_two}"));
        fs::remove_file(site.dir.join("shared").join(&kept_two)).unwrap();
        assert_eq!(site.get(&format!("yoxela/{kept_two}")).2, b"two");
        assert_eq!(site.asked(&kept_two), 2);
    }

    fn mode(path: &Path, mode: u32) {
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    }

    #[test]
    fn what_it_can_not_read_or_write_is_said_so() {
        // Root reads anything, so this tells nothing as root.
        assert_ne!(
            rustix::process::geteuid().as_raw(),
            0,
            "run the tests unprivileged"
        );
        let mut site = Site::new();
        let path = object(b"locked");
        site.put(&path, File::Bytes(b"locked".to_vec()));
        site.get(&format!("yoxela/{path}"));
        // A kept file that can't be opened is a failure, not a miss: the
        // repository isn't asked again.
        let kept = site.dir.join("shared").join(&path);
        mode(&kept, 0o000);
        assert_eq!(site.get(&format!("yoxela/{path}")).0, 502);
        assert_eq!(site.asked(&path), 1);
        mode(&kept, 0o600);
        // A name that isn't UTF-8 is no file the cache writes.
        let odd = site.dir.join("shared").join(OsStr::from_bytes(b"\xff"));
        fs::write(&odd, b"odd").unwrap();
        let before = site.cache.kept_bytes();
        site.restart(|_| {});
        assert_eq!(site.cache.kept_bytes(), before);
        // A directory it can't read, or files being written that it can't
        // remove, stop it from starting.
        let objects = site.dir.join("shared/objects");
        mode(&objects, 0o000);
        let e = site.open_again(|_| {}).unwrap_err();
        assert!(
            matches!(&e, Error::Io { path, .. } if path.ends_with("shared/objects")),
            "{e}"
        );
        mode(&objects, 0o700);
        let tmp = site.dir.join(".tmp");
        fs::write(tmp.join(".tmp-x"), b"x").unwrap();
        mode(&tmp, 0o500);
        let e = site.open_again(|_| {}).unwrap_err();
        assert!(
            matches!(&e, Error::Io { path, .. } if path.ends_with(".tmp")),
            "{e}"
        );
        mode(&tmp, 0o700);
        site.restart(|_| {});
        assert_eq!(site.get(&format!("yoxela/{path}")).2, b"locked");
        // A file it can't keep is still served, and asked for again.
        let unkept = object(b"unkept");
        site.put(&unkept, File::Bytes(b"unkept".to_vec()));
        let shared = site.dir.join("shared/objects/blake3");
        mode(&shared, 0o500);
        for _ in 0..2 {
            assert_eq!(site.get(&format!("yoxela/{unkept}")).2, b"unkept");
        }
        mode(&shared, 0o700);
        assert_eq!(site.asked(&unkept), 2);
    }

    #[test]
    fn a_cache_is_set_up_only_as_it_can_be_run() {
        let ca = Ca::new();
        let work = private();
        let url = Url::parse("https://localhost:1/repo/").unwrap();
        let upstream = |name: &str| Upstream {
            name: name.to_owned(),
            url: url.clone(),
        };
        let runtime = runtime();
        let open = |config: Config| {
            runtime
                .block_on(async { Cache::open(config) })
                .unwrap_err()
                .to_string()
        };
        let dir = work.path().join("c");
        let config = |upstreams: Vec<Upstream>| {
            let mut c = Config::new(dir.clone(), upstreams);
            c.fetch = fetch_options(&ca);
            c
        };
        assert_eq!(
            open(config(vec![])),
            format!("a cache serves 1 to {MAX_UPSTREAMS} repositories, not 0")
        );
        assert_eq!(
            open(config(
                (0..=MAX_UPSTREAMS)
                    .map(|n| upstream(&format!("r{n}")))
                    .collect()
            )),
            format!(
                "a cache serves 1 to {MAX_UPSTREAMS} repositories, not {}",
                MAX_UPSTREAMS + 1
            )
        );
        for name in ["", "-x", "Yoxela", "a_b", "a/b", "a.b", &"a".repeat(65)] {
            assert!(
                open(config(vec![upstream(name)])).contains("can't name a repository"),
                "{name:?}"
            );
        }
        assert_eq!(
            open(config(vec![upstream("a"), upstream("a")])),
            "two repositories are served as \"a\""
        );
        let mut long = config(vec![upstream("a")]);
        long.timestamp_for = MAX_TIMESTAMP_FOR + Duration::from_secs(1);
        assert_eq!(open(long), "a timestamp is kept for at most 300 seconds");
        for bad in [
            "http://localhost/",
            "https://u:p@localhost/",
            "https://localhost/?x",
        ] {
            let mut c = config(vec![upstream("a")]);
            c.upstreams[0].url = Url::parse(bad).unwrap();
            assert!(matches!(
                runtime.block_on(async { Cache::open(c) }),
                Err(Error::Fetch(_))
            ));
        }
        // The longest name, and as many repositories as are allowed.
        let mut fine = config(
            (0..MAX_UPSTREAMS)
                .map(|n| upstream(&format!("{n}{}", "a".repeat(62))))
                .collect(),
        );
        fine.timestamp_for = MAX_TIMESTAMP_FOR;
        runtime.block_on(async { Cache::open(fine) }).unwrap();
        // Its directory: absolute, and out of others' reach.
        let mut relative = config(vec![upstream("a")]);
        relative.dir = PathBuf::from("cache");
        assert_eq!(open(relative), "cache: isn't an absolute path");
        let open_dir = work.path().join("open");
        fs::create_dir(&open_dir).unwrap();
        fs::set_permissions(&open_dir, fs::Permissions::from_mode(0o775)).unwrap();
        let mut shared = config(vec![upstream("a")]);
        shared.dir = open_dir.join("cache");
        assert_eq!(
            open(shared),
            format!(
                "{}: others may write to {}",
                fs::canonicalize(&open_dir).unwrap().join("cache").display(),
                fs::canonicalize(&open_dir).unwrap().display()
            )
        );
        let in_tmp = tempfile::tempdir_in("/tmp").unwrap();
        let mut tmp = config(vec![upstream("a")]);
        tmp.dir = in_tmp.path().join("cache");
        assert!(open(tmp).ends_with("others may write to /tmp"));
        // The directory is made for the cache alone.
        let made = work.path().join("made/cache");
        let mut fresh = config(vec![upstream("a")]);
        fresh.dir = made.clone();
        runtime.block_on(async { Cache::open(fresh) }).unwrap();
        for d in [&made, &made.join(".tmp")] {
            assert_eq!(fs::metadata(d).unwrap().permissions().mode() & 0o777, 0o700);
        }
    }

    #[test]
    fn tls_is_1_3_with_http_2_or_http_1_1() {
        let site = Site::new();
        site.put("metadata/1.root.json", File::Bytes(b"{}".to_vec()));
        let at = format!("{}yoxela/metadata/1.root.json", site.url);
        let root = || reqwest::Certificate::from_der(&site.ca.der()).unwrap();
        let version = |client: reqwest::Client| {
            site.runtime.block_on(async {
                client
                    .get(&at)
                    .send()
                    .await
                    .map(|r| (r.status().as_u16(), r.version()))
            })
        };
        let base = || {
            reqwest::Client::builder()
                .tls_certs_only([root()])
                .no_proxy()
        };
        assert_eq!(
            version(base().build().unwrap()).unwrap(),
            (200, reqwest::Version::HTTP_2)
        );
        assert_eq!(
            version(base().http1_only().build().unwrap()).unwrap(),
            (200, reqwest::Version::HTTP_11)
        );
        let tls12 = base()
            .max_tls_version(reqwest::tls::Version::TLS_1_2)
            .build()
            .unwrap();
        assert!(version(tls12).is_err());
        // What it is given to serve with.
        let (cert, key) = certificate(&site.ca);
        let (_, other_key) = certificate(&site.ca);
        let tls_error = |cert: &[u8], key: &[u8]| tls(cert, key).unwrap_err().to_string();
        assert_eq!(
            tls_error(b"", &key),
            "TLS: the certificate file holds no certificate"
        );
        assert!(tls_error(&cert, b"").starts_with("TLS: the key file:"));
        assert!(tls_error(&cert, &other_key).starts_with("TLS: "));
        assert!(
            tls_error(
                b"-----BEGIN CERTIFICATE-----\n!!\n-----END CERTIFICATE-----\n",
                &key
            )
            .starts_with("TLS: the certificate file:")
        );
    }

    /// A TLS connection to the cache, made by hand.
    fn connect(site: &Site) -> rustls::StreamOwned<rustls::ClientConnection, TcpStream> {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(site.ca.der().into()).unwrap();
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let config = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let port = Url::parse(&site.url).unwrap().port().unwrap();
        let tcp = TcpStream::connect(("127.0.0.1", port)).unwrap();
        tcp.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
        let connection =
            rustls::ClientConnection::new(Arc::new(config), "localhost".try_into().unwrap())
                .unwrap();
        let mut stream = rustls::StreamOwned::new(connection, tcp);
        while stream.conn.is_handshaking() {
            stream.conn.complete_io(&mut stream.sock).unwrap();
        }
        stream
    }

    #[test]
    fn a_client_that_is_slow_with_its_request_is_cut_off() {
        let site = Site::with(
            |_| {},
            Limits {
                head: Duration::from_millis(500),
                ..Limits::default()
            },
        );
        let mut stream = connect(&site);
        stream
            .write_all(b"GET /yoxela/metadata/1.root.json HTTP/1.1\r\nHost: x")
            .unwrap();
        stream.flush().unwrap();
        let start = Instant::now();
        let mut rest = Vec::new();
        let _ = stream.read_to_end(&mut rest);
        assert!(start.elapsed() < Duration::from_secs(10));
        assert!(!String::from_utf8_lossy(&rest).contains("200"));
        assert!(site.upstream.requests().is_empty());
    }

    #[test]
    fn connections_beyond_the_limit_wait_their_turn() {
        let site = Site::with(
            |_| {},
            Limits {
                connections: 1,
                ..Limits::default()
            },
        );
        site.put("metadata/1.root.json", File::Bytes(b"{}".to_vec()));
        let held = connect(&site);
        let at = format!("{}yoxela/metadata/1.root.json", site.url);
        let waited = site.runtime.block_on(async {
            tokio::time::timeout(Duration::from_millis(700), site.client.get(&at).send()).await
        });
        assert!(waited.is_err(), "a second connection was served at once");
        drop(held);
        assert_eq!(site.get("yoxela/metadata/1.root.json").0, 200);
    }

    #[test]
    fn its_directory_holds_what_it_keeps_where_the_layout_says() {
        let site = Site::new();
        for (path, bytes) in every_kind() {
            site.put(&path, File::Bytes(bytes));
            site.get(&format!("yoxela/{path}"));
        }
        let mut found: Vec<String> = Vec::new();
        fn walk(root: &Path, at: &Path, found: &mut Vec<String>) {
            for entry in fs::read_dir(root.join(at)).unwrap() {
                let entry = entry.unwrap();
                let below = at.join(entry.file_name());
                if entry.file_type().unwrap().is_dir() {
                    walk(root, &below, found);
                } else {
                    found.push(below.display().to_string());
                }
            }
        }
        walk(&site.dir, Path::new(""), &mut found);
        found.sort();
        let key = found
            .iter()
            .find_map(|f| {
                f.strip_prefix("repos/")?
                    .split_once('/')
                    .map(|(k, _)| k.to_owned())
            })
            .unwrap();
        assert_eq!(key.len(), 32);
        let mut expected: Vec<String> = every_kind()
            .into_iter()
            .map(|(path, _)| {
                if path.starts_with("metadata/") {
                    format!("repos/{key}/{path}")
                } else {
                    format!("shared/{path}")
                }
            })
            .collect();
        expected.sort();
        assert_eq!(found, expected);
    }
}
