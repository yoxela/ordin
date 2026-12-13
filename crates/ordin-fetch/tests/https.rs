// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! ORD-320: files fetched over real TLS, from servers that misbehave; and
//! from OCI registries (ORD-321), in `oci`; and from either when it wants
//! to know who asks (ORD-322), in `login`.

#[cfg(test)]
mod client;
#[cfg(test)]
mod fake;
#[cfg(test)]
mod login;
#[cfg(test)]
mod oci;
#[cfg(test)]
mod server;

#[cfg(test)]
mod https {

    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{Duration, Instant};

    use crate::server::{Ca, Reply, Server};
    use ordin_core::Digest;
    use ordin_fetch::{Error, Item, MAX_HELD, Options, Place, Remote, Want};
    use ordin_tuf::{Fetch, MAX_FETCH};
    use url::Url;

    /// Runs `test` as a program would.
    fn run<T>(test: impl Future<Output = T>) -> T {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(test)
    }

    /// Options that fail quickly and trust only `ca`.
    fn options(ca: &Ca) -> Options {
        Options {
            pause: Duration::from_millis(1),
            stall: Duration::from_secs(20),
            roots: Some(vec![ca.der()]),
            ..Options::default()
        }
    }

    fn remote(ca: &Ca, servers: &[&Server]) -> Remote {
        with(options(ca), servers)
    }

    fn with(options: Options, servers: &[&Server]) -> Remote {
        let urls: Vec<Url> = servers.iter().map(|s| s.url().parse().unwrap()).collect();
        Remote::new(&urls, options).unwrap()
    }

    /// A file of `n` bytes, no two parts of it alike.
    fn content(n: usize) -> Vec<u8> {
        let mut bytes = vec![0; n];
        blake3::Hasher::new().finalize_xof().fill(&mut bytes);
        bytes
    }

    /// `n` bytes that are never [`content`]'s, different for each `of`.
    fn other(of: u8, n: usize) -> Vec<u8> {
        let mut bytes = vec![0; n];
        blake3::Hasher::new()
            .update(&[of])
            .finalize_xof()
            .fill(&mut bytes);
        bytes
    }

    /// Where a file is in a registry, which no server here is.
    fn nowhere() -> Place {
        Place {
            tag: String::new(),
            item: Item::Blob(Digest::blake3(b"")),
        }
    }

    /// A wish for the file `path` that is `bytes`.
    fn want(path: &str, bytes: &[u8]) -> Want {
        let digest = blake3::hash(bytes);
        Want {
            path: path.to_owned(),
            place: nowhere(),
            max: bytes.len() as u64,
            check: Arc::new(move |got| {
                if blake3::hash(got) == digest {
                    Ok(())
                } else {
                    Err("its digest is wrong".to_owned())
                }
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

    fn froms(server: &Server) -> Vec<Option<usize>> {
        server.requests().iter().map(|r| r.from).collect()
    }

    #[test]
    fn a_file_is_fetched_over_tls() {
        run(async {
            let ca = Ca::new();
            let bytes = content(300_000);
            let served = bytes.clone();
            let server = Server::start(&ca, move |r| Reply::file(&served, r));
            let got = remote(&ca, &[&server])
                .file(&want("objects/a", &bytes))
                .await;
            assert_eq!(got.unwrap(), bytes);
            let requests = server.requests();
            assert_eq!(requests.len(), 1);
            assert_eq!(requests[0].path, "objects/a");
            assert_eq!(requests[0].from, None);
        });
    }

    #[test]
    fn a_server_of_another_ca_is_refused() {
        run(async {
            let (ca, other) = (Ca::new(), Ca::new());
            let server = Server::start(&other, |r| Reply::file(b"x", r));
            let error = remote(&ca, &[&server]).file(&want("a", b"x")).await;
            let why = whys(error.unwrap_err()).join(" ");
            assert!(why.contains("couldn't connect"), "{why}");
            assert!(why.contains("certificate"), "{why}");
            assert!(server.requests().is_empty());
        });
    }

    #[test]
    fn an_interrupted_file_is_continued_where_it_stopped() {
        run(async {
            let ca = Ca::new();
            let bytes = content(200_000);
            let served = bytes.clone();
            let server = Server::start(&ca, move |r| Reply {
                cut: (r.before < 2).then_some(50_000),
                ..Reply::file(&served, r)
            });
            let got = remote(&ca, &[&server]).file(&want("a", &bytes)).await;
            assert_eq!(got.unwrap(), bytes);
            assert_eq!(froms(&server), [None, Some(50_000), Some(100_000)]);
        });
    }

    #[test]
    fn a_stalled_file_is_continued() {
        run(async {
            let ca = Ca::new();
            let bytes = content(90_000);
            let served = bytes.clone();
            let server = Server::start(&ca, move |r| Reply {
                cut: (r.before == 0).then_some(40_000),
                stall: r.before == 0,
                ..Reply::file(&served, r)
            });
            let options = Options {
                stall: Duration::from_millis(500),
                ..options(&ca)
            };
            let got = with(options, &[&server]).file(&want("a", &bytes)).await;
            assert_eq!(got.unwrap(), bytes);
            assert_eq!(froms(&server), [None, Some(40_000)]);
        });
    }

    /// A server that always gives `reply`, until it has been asked far more
    /// often than it should be: then it refuses, so that a client that
    /// never gives up fails its test instead of running forever.
    fn always(ca: &Ca, reply: Reply) -> Server {
        Server::start(ca, move |r| match r.before {
            0..8 => reply.clone(),
            _ => Reply::status(400),
        })
    }

    /// A server that has `bytes` at every path.
    fn good(ca: &Ca, bytes: &[u8]) -> Server {
        let bytes = bytes.to_vec();
        Server::start(ca, move |r| Reply::file(&bytes, r))
    }

    /// The only reason why the file `bytes` wasn't fetched from `server`.
    fn refusal(ca: &Ca, server: &Server, bytes: &[u8]) -> String {
        let error = run(remote(ca, &[server]).file(&want("a", bytes))).unwrap_err();
        let mut whys = whys(error);
        assert_eq!(whys.len(), 1, "{whys:?}");
        whys.remove(0)
    }

    #[test]
    fn a_directory_is_served_as_a_mirror_serves_it() {
        let ca = Ca::new();
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("objects")).unwrap();
        std::fs::write(dir.path().join("objects/a"), b"hello").unwrap();
        let server = Server::directory(&ca, dir.path());
        let remote = remote(&ca, &[&server]);
        let got = run(remote.file(&want("objects/a", b"hello")));
        assert_eq!(got.unwrap(), b"hello");
        let error = run(remote.file(&want("objects/b", b"hello"))).unwrap_err();
        assert_eq!(
            error.to_string(),
            format!("objects/b: {}: HTTP 404 Not Found", server.url())
        );
    }

    #[test]
    fn a_mirror_with_the_wrong_bytes_is_passed_over_and_tried_last_from_then_on() {
        let ca = Ca::new();
        let bytes = content(1000);
        let (bad, fine) = (good(&ca, &other(1, 1000)), good(&ca, &bytes));
        let remote = remote(&ca, &[&bad, &fine]);
        let file = want("a", &bytes);
        run(async {
            assert_eq!(remote.file(&file).await.unwrap(), bytes);
            assert_eq!(froms(&bad), [None], "asked once only");
            assert_eq!(remote.file(&file).await.unwrap(), bytes);
        });
        assert_eq!(froms(&bad).len(), 1);
        assert_eq!(froms(&fine).len(), 2);
        let order: Vec<String> = remote.mirrors().iter().map(Url::to_string).collect();
        assert_eq!(order, [fine.url(), bad.url()]);
    }

    #[test]
    fn a_mirror_that_lacks_a_file_is_still_first_for_the_next() {
        let ca = Ca::new();
        for status in [403, 404, 410] {
            let bytes = content(1000);
            let behind = always(&ca, Reply::status(status));
            let fine = good(&ca, &bytes);
            let remote = remote(&ca, &[&behind, &fine]);
            assert_eq!(run(remote.file(&want("a", &bytes))).unwrap(), bytes);
            assert_eq!(behind.requests().len(), 1);
            assert_eq!(remote.mirrors()[0].as_str(), behind.url());
        }
    }

    #[test]
    fn a_file_is_continued_from_the_next_mirror() {
        let ca = Ca::new();
        let bytes = content(10_000);
        let served = bytes.clone();
        // It gives the first 4000 bytes, then nothing more.
        let dying = Server::start(&ca, move |r| match r.before {
            0 => Reply {
                cut: Some(4000),
                ..Reply::file(&served, r)
            },
            _ => Reply::status(503),
        });
        let fine = good(&ca, &bytes);
        let remote = remote(&ca, &[&dying, &fine]);
        assert_eq!(run(remote.file(&want("a", &bytes))).unwrap(), bytes);
        assert_eq!(froms(&dying), [None, Some(4000), Some(4000)]);
        assert_eq!(froms(&fine), [Some(4000)]);
    }

    #[test]
    fn a_wrong_first_half_doesnt_spoil_a_good_mirror() {
        let ca = Ca::new();
        let (bytes, wrong) = (content(10_000), other(1, 10_000));
        let evil = Server::start(&ca, move |r| match r.before {
            0 => Reply {
                cut: Some(4000),
                ..Reply::file(&wrong, r)
            },
            1..8 => Reply::status(503),
            _ => Reply::status(400),
        });
        let fine = good(&ca, &bytes);
        let options = Options {
            attempts: 1,
            ..options(&ca)
        };
        let remote = with(options, &[&evil, &fine]);
        assert_eq!(run(remote.file(&want("a", &bytes))).unwrap(), bytes);
        // Whole from the good one, although each is asked only once.
        assert_eq!(froms(&evil), [None]);
        assert_eq!(froms(&fine), [Some(4000), None]);
    }

    #[test]
    fn a_mirror_wrong_in_both_halves_isnt_asked_again() {
        let ca = Ca::new();
        let wrong = other(1, 10_000);
        let evil = Server::start(&ca, move |r| Reply {
            cut: (r.before == 0).then_some(4000),
            ..Reply::file(&wrong, r)
        });
        assert_eq!(refusal(&ca, &evil, &content(10_000)), "its digest is wrong");
        assert_eq!(froms(&evil), [None, Some(4000)]);
    }

    #[test]
    fn a_whole_fetch_after_a_wrong_join_ends_too() {
        let ca = Ca::new();
        let (first, second) = (other(1, 10_000), other(2, 10_000));
        let evil = Server::start(&ca, move |r| match r.before {
            0 => Reply {
                cut: Some(4000),
                ..Reply::file(&first, r)
            },
            _ => Reply::status(503),
        });
        let worse = Server::start(&ca, move |r| Reply {
            cut: (r.before % 2 == 1).then_some(4000),
            ..Reply::file(&second, r)
        });
        let remote = remote(&ca, &[&evil, &worse]);
        let error = run(remote.file(&want("a", &content(10_000)))).unwrap_err();
        assert_eq!(whys(error)[1], "its digest is wrong");
        assert_eq!(froms(&worse), [Some(4000), None, Some(4000)]);
    }

    #[test]
    fn a_server_that_ignores_ranges_is_read_from_the_start() {
        let ca = Ca::new();
        let bytes = content(10_000);
        let served = bytes.clone();
        let server = Server::start(&ca, move |r| Reply {
            status: 200,
            body: served.clone(),
            cut: (r.before == 0).then_some(4000),
            ..Reply::default()
        });
        let got = run(remote(&ca, &[&server]).file(&want("a", &bytes)));
        assert_eq!(got.unwrap(), bytes);
        assert_eq!(froms(&server), [None, Some(4000)]);
    }

    #[test]
    fn a_file_that_became_shorter_is_read_from_the_start() {
        let ca = Ca::new();
        let bytes = content(3000);
        let (longer, served) = (content(5000), bytes.clone());
        let server = Server::start(&ca, move |r| match r.before {
            0 => Reply {
                cut: Some(3000),
                ..Reply::file(&longer[..], r)
            },
            _ => Reply::file(&served, r),
        });
        let mut file = want("a", &bytes);
        file.max = 5000;
        let got = run(remote(&ca, &[&server]).file(&file));
        assert_eq!(got.unwrap(), bytes);
        assert_eq!(froms(&server), [None, Some(3000), None]);
    }

    #[test]
    fn a_busy_server_is_asked_again_and_a_refusing_one_isnt() {
        let ca = Ca::new();
        for (status, times, why) in [
            (408, 3, "HTTP 408 Request Timeout"),
            (429, 3, "HTTP 429 Too Many Requests"),
            (500, 3, "HTTP 500 Internal Server Error"),
            (502, 3, "HTTP 502 Bad Gateway"),
            (503, 3, "HTTP 503 Service Unavailable"),
            (504, 3, "HTTP 504 Gateway Timeout"),
            (400, 1, "HTTP 400 Bad Request"),
            (206, 1, "HTTP 206 Partial Content"),
            (416, 1, "HTTP 416 Range Not Satisfiable"),
            (501, 1, "HTTP 501 Not Implemented"),
        ] {
            let server = always(&ca, Reply::status(status));
            assert_eq!(refusal(&ca, &server, b"x"), why);
            assert_eq!(server.requests().len(), times, "{status}");
        }
    }

    #[test]
    fn a_redirect_isnt_followed() {
        let ca = Ca::new();
        let target = good(&ca, b"x");
        let server = always(
            &ca,
            Reply {
                headers: vec![("Location".into(), format!("{}a", target.url()))],
                ..Reply::status(302)
            },
        );
        assert_eq!(
            refusal(&ca, &server, b"x"),
            "HTTP 302 Found: redirects aren't followed"
        );
        assert!(target.requests().is_empty());
    }

    #[test]
    fn an_encoded_file_is_refused() {
        let ca = Ca::new();
        let encoded = |encoding: &str| Reply {
            headers: vec![("Content-Encoding".into(), encoding.into())],
            body: b"x".to_vec(),
            ..Reply::status(200)
        };
        let server = always(&ca, encoded("gzip"));
        assert_eq!(
            refusal(&ca, &server, b"x"),
            "the server encoded the file, which wasn't asked for"
        );
        let server = always(&ca, encoded("Identity"));
        let got = run(remote(&ca, &[&server]).file(&want("a", b"x")));
        assert_eq!(got.unwrap(), b"x");
    }

    #[test]
    fn a_file_over_its_limit_is_refused_however_it_is_sent() {
        let ca = Ca::new();
        // Says so at once, and is refused before any of it is sent.
        let says = always(
            &ca,
            Reply {
                headers: vec![("Content-Length".into(), "5".into())],
                stall: true,
                ..Reply::status(200)
            },
        );
        assert_eq!(refusal(&ca, &says, b"four"), "is over 4 bytes");
        // Doesn't say.
        let chunked = |body: &[u8]| {
            always(
                &ca,
                Reply {
                    headers: vec![("Transfer-Encoding".into(), "chunked".into())],
                    body: body.to_vec(),
                    ..Reply::status(200)
                },
            )
        };
        let hides = chunked(b"3\r\nfou\r\n2\r\nrs\r\n0\r\n\r\n");
        assert_eq!(refusal(&ca, &hides, b"four"), "is over 4 bytes");
        // At the limit, it is taken.
        let fits = chunked(b"3\r\nfou\r\n1\r\nr\r\n0\r\n\r\n");
        let got = run(remote(&ca, &[&fits]).file(&want("a", b"four")));
        assert_eq!(got.unwrap(), b"four");
    }

    /// A server that stops after 2 bytes of `four`, then answers the range
    /// with `range` and `body`.
    fn continues(ca: &Ca, range: Option<&str>, body: &[u8]) -> Server {
        let then = Reply {
            headers: range
                .map(|r| ("Content-Range".to_owned(), r.to_owned()))
                .into_iter()
                .collect(),
            body: body.to_vec(),
            ..Reply::status(206)
        };
        Server::start(ca, move |r| match r.before {
            0 => Reply {
                cut: Some(2),
                ..Reply::file(b"four", r)
            },
            _ => then.clone(),
        })
    }

    #[test]
    fn a_range_is_taken_only_if_it_is_the_one_asked_for() {
        let ca = Ca::new();
        let another = "the server sent another range than the one asked for";
        for (range, body, why) in [
            (Some("bytes 0-3/4"), &b"four"[..], another),
            (Some("bytes 3-3/4"), b"r", another),
            (Some("bytes x"), b"ur", another),
            (None, b"ur", another),
            (Some("bytes 2-4/5"), b"urs", "is over 4 bytes"),
            (Some("bytes 2-4/*"), b"urs", "is over 4 bytes"),
            (Some("bytes 2-3/9"), b"ur", "is over 4 bytes"),
            (Some("bytes 2-3/4"), b"urs", "is over 4 bytes"),
        ] {
            let server = continues(&ca, range, body);
            assert_eq!(refusal(&ca, &server, b"four"), why, "{range:?}");
            assert_eq!(froms(&server), [None, Some(2)], "{range:?}");
        }
        for range in ["bytes 2-3/4", "bytes 2-3/*"] {
            let server = continues(&ca, Some(range), b"ur");
            let got = run(remote(&ca, &[&server]).file(&want("a", b"four")));
            assert_eq!(got.unwrap(), b"four", "{range}");
        }
    }

    #[test]
    fn a_range_that_ends_early_is_continued() {
        let ca = Ca::new();
        let server = Server::start(&ca, move |r| match r.before {
            0 => Reply {
                cut: Some(2),
                ..Reply::file(b"four", r)
            },
            1 => Reply {
                headers: vec![("Content-Range".into(), "bytes 2-2/4".into())],
                body: b"u".to_vec(),
                ..Reply::status(206)
            },
            _ => Reply::file(b"four", r),
        });
        // The file may be smaller than its limit.
        let mut file = want("a", b"four");
        file.max = 10;
        let got = run(remote(&ca, &[&server]).file(&file));
        assert_eq!(got.unwrap(), b"four");
        assert_eq!(froms(&server), [None, Some(2), Some(3)]);
    }

    #[test]
    fn a_server_that_sends_a_byte_at_a_time_runs_out_of_time() {
        let ca = Ca::new();
        let server = always(
            &ca,
            Reply {
                body: vec![0; 1000],
                pace: Some(Duration::from_millis(20)),
                ..Reply::status(200)
            },
        );
        let options = Options {
            attempts: 1,
            request: Duration::from_millis(500),
            ..options(&ca)
        };
        let start = Instant::now();
        let error = run(with(options, &[&server]).file(&want("a", &[0; 1000]))).unwrap_err();
        let why = whys(error).join(" ");
        assert!(why.starts_with("timed out"), "{why}");
        assert!(start.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn a_larger_file_has_more_time() {
        let ca = Ca::new();
        let server = always(
            &ca,
            Reply {
                body: vec![0; 20],
                pace: Some(Duration::from_millis(20)),
                ..Reply::status(200)
            },
        );
        let options = Options {
            attempts: 1,
            request: Duration::from_millis(1),
            ..options(&ca)
        };
        let mut file = want("a", &[0; 20]);
        // 4 seconds at the slowest.
        file.max = 4 * (32 << 10);
        let got = run(with(options, &[&server]).file(&file));
        assert_eq!(got.unwrap(), [0; 20]);
    }

    /// How many requests are being answered, and the most that ever were.
    #[derive(Default)]
    struct Busy {
        now: AtomicUsize,
        most: AtomicUsize,
    }

    impl Busy {
        /// A server of `bytes` that counts in `self`, and takes a while.
        fn server(self: &Arc<Self>, ca: &Ca, bytes: &[u8]) -> Server {
            let (busy, bytes) = (Arc::clone(self), bytes.to_vec());
            Server::start(ca, move |r| {
                let now = busy.now.fetch_add(1, Ordering::SeqCst) + 1;
                busy.most.fetch_max(now, Ordering::SeqCst);
                std::thread::sleep(Duration::from_millis(100));
                busy.now.fetch_sub(1, Ordering::SeqCst);
                Reply::file(&bytes, r)
            })
        }
    }

    #[test]
    fn files_are_fetched_at_once_up_to_the_limit() {
        let ca = Ca::new();
        let busy = Arc::new(Busy::default());
        let server = busy.server(&ca, b"x");
        let options = Options {
            parallel: 3,
            ..options(&ca)
        };
        let remote = with(options, &[&server]);
        let wants = (0..9).map(|n| want(&format!("f{n}"), b"x")).collect();
        let mut got = Vec::new();
        run(remote.files(wants, |n, bytes| {
            assert_eq!(bytes, b"x");
            got.push(n);
            Ok::<(), Error>(())
        }))
        .unwrap();
        got.sort_unstable();
        assert_eq!(got, (0..9).collect::<Vec<_>>());
        assert_eq!(busy.most.load(Ordering::SeqCst), 3);
        let mut paths: Vec<String> = server.requests().into_iter().map(|r| r.path).collect();
        paths.sort_unstable();
        assert_eq!(paths, (0..9).map(|n| format!("f{n}")).collect::<Vec<_>>());
    }

    #[test]
    fn large_files_wait_for_room() {
        let ca = Ca::new();
        for (max, most) in [
            (MAX_HELD / 2, 2),
            (MAX_HELD / 2 + 1, 1),
            (MAX_HELD, 1),
            // Larger than all there is: alone, but not never.
            (u64::MAX, 1),
        ] {
            let busy = Arc::new(Busy::default());
            let server = busy.server(&ca, b"x");
            let remote = remote(&ca, &[&server]);
            let wants = (0..4)
                .map(|n| Want {
                    max,
                    ..want(&format!("f{n}"), b"x")
                })
                .collect();
            run(remote.files(wants, |_, _| Ok::<(), Error>(()))).unwrap();
            assert_eq!(busy.most.load(Ordering::SeqCst), most, "{max}");
        }
    }

    #[test]
    fn the_first_error_stops_the_rest() {
        let ca = Ca::new();
        let server = Server::start(&ca, |r| match r.path.as_str() {
            "f1" => Reply::status(404),
            _ => Reply::file(b"x", r),
        });
        let options = Options {
            parallel: 1,
            ..options(&ca)
        };
        let remote = with(options, &[&server]);
        let wants = || (0..4).map(|n| want(&format!("f{n}"), b"x")).collect();
        let mut got = Vec::new();
        let error = run(remote.files(wants(), |n, _| {
            got.push(n);
            Ok::<(), Error>(())
        }));
        assert!(matches!(error, Err(Error::Failed { path, .. }) if path == "f1"));
        assert_eq!(got, [0]);
        assert_eq!(server.requests().len(), 2);
        // The one who takes them can stop too.
        let error = run(remote.files(wants(), |_, _| Err(Error::Options("enough".into()))));
        assert_eq!(error.unwrap_err().to_string(), "enough");
        assert_eq!(server.requests().len(), 3);
    }

    #[test]
    fn a_check_that_panics_is_an_error() {
        let ca = Ca::new();
        let server = good(&ca, b"x");
        let broken = Want {
            check: Arc::new(|_| panic!("a broken check")),
            ..want("a", b"x")
        };
        let remote = remote(&ca, &[&server]);
        let error = run(remote.files(vec![broken], |_, _| Ok::<(), Error>(())));
        assert!(matches!(error, Err(Error::Client(_))), "{error:?}");
    }

    #[test]
    fn the_fastest_mirror_comes_first_and_those_that_fail_last() {
        let ca = Ca::new();
        let timed = |wait: u64| {
            Server::start(&ca, move |r| {
                std::thread::sleep(Duration::from_millis(wait));
                Reply::file(b"{}", r)
            })
        };
        let (down, slow, fast) = (always(&ca, Reply::status(404)), timed(400), timed(0));
        let silent = timed(3000);
        let options = Options {
            probe: Duration::from_millis(1500),
            stall: Duration::from_secs(10),
            ..options(&ca)
        };
        let remote = with(options, &[&down, &silent, &slow, &fast]);
        let start = Instant::now();
        run(remote.rank());
        assert!(start.elapsed() < Duration::from_millis(2900));
        let order: Vec<String> = remote.mirrors().iter().map(Url::to_string).collect();
        assert_eq!(order, [fast.url(), slow.url(), down.url(), silent.url()]);
        for server in [&down, &slow, &fast] {
            assert_eq!(server.requests()[0].path, "metadata/timestamp.json");
            assert_eq!(server.requests().len(), 1);
        }
        remote.distrust(&remote.mirrors()[0]);
        assert_eq!(remote.mirrors()[3].as_str(), fast.url());
        assert_eq!(remote.mirrors()[0].as_str(), slow.url());
    }

    #[test]
    fn two_mirrors_are_timed() {
        let ca = Ca::new();
        let (down, up) = (always(&ca, Reply::status(404)), good(&ca, b"{}"));
        let remote = remote(&ca, &[&down, &up]);
        run(remote.rank());
        assert_eq!(remote.mirrors()[0].as_str(), up.url());
    }

    #[test]
    fn one_mirror_isnt_timed() {
        let ca = Ca::new();
        let server = good(&ca, b"x");
        run(remote(&ca, &[&server]).rank());
        assert!(server.requests().is_empty());
    }

    #[test]
    fn metadata_comes_from_one_mirror_whole() {
        let ca = Ca::new();
        let server = Server::start(&ca, |r| match (r.path.as_str(), r.before) {
            ("repo/metadata/2.root.json", _) => Reply::status(404),
            ("repo/metadata/timestamp.json", 0) => Reply {
                cut: Some(2),
                ..Reply::file(b"old one", r)
            },
            _ => Reply::file(b"new one", r),
        });
        let other = good(&ca, b"other");
        let urls = [
            format!("{}repo", server.url()).parse().unwrap(),
            other.url().parse().unwrap(),
        ];
        let remote = Remote::new(&urls, options(&ca)).unwrap();
        let base = remote.mirrors().remove(0);
        let metadata = remote.metadata(&base);
        let get = |path: &str| run(metadata.fetch(&base.join(path).unwrap()));
        assert_eq!(get("metadata/2.root.json"), Ok(None));
        // Not `ol`, then ` one` of another version.
        assert_eq!(
            get("metadata/timestamp.json"),
            Ok(Some(b"new one".to_vec()))
        );
        assert_eq!(froms(&server), [None, None, None]);
        for outside in [
            "../other/metadata/timestamp.json",
            "/x",
            "https://localhost/repo/",
        ] {
            let why = get(outside).unwrap_err();
            assert!(why.starts_with("isn't in the repository at "), "{why}");
        }
        assert_eq!(server.requests().len(), 3);
        assert!(other.requests().is_empty());
    }

    #[test]
    fn metadata_that_doesnt_come_is_an_error_not_a_missing_file() {
        let ca = Ca::new();
        let too_large = Reply {
            headers: vec![("Content-Length".into(), (MAX_FETCH + 1).to_string())],
            ..Reply::status(200)
        };
        for (reply, times, why) in [
            (Reply::status(503), 3, "HTTP 503 Service Unavailable"),
            (Reply::status(400), 1, "HTTP 400 Bad Request"),
            (too_large, 1, "is over 67108864 bytes"),
        ] {
            let server = always(&ca, reply);
            let remote = remote(&ca, &[&server]);
            let base = &remote.mirrors()[0];
            let got = run(remote.metadata(base).fetch(&base.join("a").unwrap()));
            assert_eq!(got, Err(why.to_owned()));
            assert_eq!(server.requests().len(), times);
        }
    }

    #[test]
    fn a_mirror_cant_take_forever_over_its_metadata() {
        let ca = Ca::new();
        let server = always(
            &ca,
            Reply {
                body: vec![0; 1000],
                pace: Some(Duration::from_millis(20)),
                ..Reply::status(200)
            },
        );
        let options = Options {
            metadata: Duration::from_millis(500),
            ..options(&ca)
        };
        let remote = with(options, &[&server]);
        let base = &remote.mirrors()[0];
        let start = Instant::now();
        let got = run(remote.metadata(base).fetch(&base.join("a").unwrap()));
        assert_eq!(
            got,
            Err("the mirror took too long over its metadata".to_owned())
        );
        assert!(start.elapsed() < Duration::from_secs(5));
        assert_eq!(server.requests().len(), 1);
    }

    #[test]
    fn a_repositorys_url_is_checked() {
        let ca = Ca::new();
        let new = |urls: &[&str]| {
            let urls: Vec<Url> = urls.iter().map(|u| u.parse().unwrap()).collect();
            Remote::new(&urls, options(&ca)).map(|r| r.mirrors())
        };
        let mirrors = new(&["https://a.example/x", "https://a.example/x/y/"]).unwrap();
        assert_eq!(mirrors[0].as_str(), "https://a.example/x/");
        assert_eq!(mirrors[1].as_str(), "https://a.example/x/y/");
        for (url, why) in [
            (
                "http://a.example/",
                "http://a.example/: isn't an https:// or oci:// URL",
            ),
            (
                "https://me:secret@a.example/",
                "https://a.example/: a repository's URL can't hold a user or password",
            ),
            (
                "https://me@a.example/",
                "https://a.example/: a repository's URL can't hold a user or password",
            ),
            (
                "https://a.example/?b",
                "https://a.example/?b: a repository's URL can't have a ? or # part",
            ),
            (
                "https://a.example/#b",
                "https://a.example/#b: a repository's URL can't have a ? or # part",
            ),
        ] {
            assert_eq!(new(&[url]).unwrap_err().to_string(), why);
        }
        let twice = new(&["https://a.example/x", "https://A.example:443/x/"]);
        assert_eq!(
            twice.unwrap_err().to_string(),
            "https://a.example/x/: is given twice"
        );
        assert!(new(&[]).is_err());
        let many: Vec<String> = (0..=64).map(|n| format!("https://m{n}.example/")).collect();
        let many: Vec<&str> = many.iter().map(String::as_str).collect();
        assert_eq!(new(&many[..64]).unwrap().len(), 64);
        assert_eq!(
            new(&many).unwrap_err().to_string(),
            "a repository has 1 to 64 mirrors, not 65"
        );
    }

    #[test]
    fn options_out_of_range_are_refused() {
        let ca = Ca::new();
        let new = |options| Remote::new(&["https://a.example/".parse().unwrap()], options);
        for parallel in [0, 65] {
            let error = new(Options {
                parallel,
                ..options(&ca)
            });
            assert_eq!(
                error.unwrap_err().to_string(),
                format!("1 to 64 files are fetched at once, not {parallel}")
            );
        }
        for parallel in [1, 64] {
            assert!(
                new(Options {
                    parallel,
                    ..options(&ca)
                })
                .is_ok()
            );
        }
        let error = new(Options {
            attempts: 0,
            ..options(&ca)
        });
        assert_eq!(
            error.unwrap_err().to_string(),
            "each mirror must be asked at least once"
        );
        let error = new(Options {
            roots: Some(vec![b"no certificate".to_vec()]),
            ..options(&ca)
        });
        assert!(matches!(error, Err(Error::Client(_))), "{error:?}");
    }

    #[test]
    fn a_path_cant_leave_the_repository() {
        let ca = Ca::new();
        let server = good(&ca, b"x");
        let remote = remote(&ca, &[&server]);
        for path in [
            "",
            "/a",
            "a/",
            "a//b",
            "../a",
            "a/../b",
            ".a",
            "a?b",
            "a%2e",
            "a b",
            "https://a/",
            "a\\b",
        ] {
            let error = run(remote.file(&want(path, b"x"))).unwrap_err();
            assert!(matches!(error, Error::Url { .. }), "{path}");
        }
        assert!(server.requests().is_empty());
        for path in ["a", "objects/blake3/0f/0f1e", "a.b_c-D/9"] {
            assert_eq!(run(remote.file(&want(path, b"x"))).unwrap(), b"x");
        }
    }

    #[test]
    fn a_want_shows_what_it_is() {
        let shown = format!("{:?}", want("a", b"x"));
        assert!(
            shown.starts_with(r#"Want { path: "a", place: Place { tag: "", item: Blob("#),
            "{shown}"
        );
        assert!(shown.ends_with("max: 1, .. }"), "{shown}");
    }
}
