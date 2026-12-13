// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! Hosts that verify a repository and install from it through a site
//! cache (ORD-330), which they list as a mirror: `ordin-cache`, run here
//! in the test, in front of the test server.

use std::collections::BTreeMap;
use std::sync::Arc;

use ordin_cache::{Cache, Config, Limits, Upstream, serve, tls};
use ordin_fetch::{Options, Url};
use rcgen::{CertificateParams, KeyPair};
use tokio::sync::oneshot;

use super::*;

/// A site cache serving one repository as `yoxela`, stopped when dropped.
struct SiteCache {
    runtime: tokio::runtime::Runtime,
    /// Holds the cache's directory.
    _work: tempfile::TempDir,
    /// The repository's URL at the cache.
    url: String,
    stop: Option<oneshot::Sender<()>>,
}

impl SiteCache {
    /// A cache of the repository at `upstream`, with a certificate from
    /// `ca`, which it also trusts.
    fn start(ca: &Ca, upstream: &str) -> Self {
        // The cache refuses a directory others could write to, as /tmp.
        let work = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
        fs::set_permissions(work.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let mut config = Config::new(
            work.path().join("cache"),
            vec![Upstream {
                name: "yoxela".to_owned(),
                url: Url::parse(upstream).unwrap(),
            }],
        );
        config.fetch = Options {
            roots: Some(vec![ca.der()]),
            ..Options::default()
        };
        let key = KeyPair::generate().unwrap();
        let cert = CertificateParams::new(vec!["localhost".to_owned()])
            .unwrap()
            .signed_by(&key, &ca.issuer)
            .unwrap();
        let tls = tls(
            pem("CERTIFICATE", cert.der()).as_bytes(),
            pem("PRIVATE KEY", &key.serialize_der()).as_bytes(),
        )
        .unwrap();
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        let (stop, stopped) = oneshot::channel::<()>();
        let port = runtime.block_on(async {
            let cache = Arc::new(Cache::open(config).unwrap());
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            tokio::spawn(async move {
                let stopped = async {
                    let _ = stopped.await;
                };
                serve(cache, listener, tls, Limits::default(), stopped)
                    .await
                    .unwrap();
            });
            port
        });
        Self {
            runtime,
            _work: work,
            url: format!("https://localhost:{port}/yoxela/"),
            stop: Some(stop),
        }
    }
}

impl Drop for SiteCache {
    fn drop(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        // Lets the server see it.
        self.runtime.block_on(tokio::task::yield_now());
    }
}

#[test]
fn hosts_verify_and_install_through_a_site_cache_listed_as_a_mirror() {
    let dir = fixture();
    let d = dir.path();
    pack(d, "other", "2.0");
    ok(&init(d, &[]));
    std::thread::sleep(std::time::Duration::from_millis(1100));
    ok(&publish(d, &["pkgs/app.ordin", "pkgs/other.ordin"], &[]));
    let ca = Ca::new();
    let server = Server::directory(&ca, d.join("repo"));
    let cache = SiteCache::start(&ca, &server.url());
    // The repository's own URL has nothing, so every file comes from the
    // cache: a mirror like any other, checked like any other.
    let gone = Server::start(&ca, |_| Reply::status(404));

    let out = verify_at(d, &ca, &[&gone.url(), "--mirror", &cache.url, "--deep"]);
    ok(&out);
    assert!(
        stdout(&out).starts_with(&format!("verified repository {}\n", gone.url())),
        "{}",
        stdout(&out)
    );
    let pin = pin(d);
    for host in ["host1", "host2"] {
        fs::create_dir(d.join(host)).unwrap();
        let out = run_trusting(
            d,
            &ca,
            &[
                "install",
                "--root",
                host,
                "--verity",
                "where-supported",
                "app",
                "--repo",
                &gone.url(),
                "--repo-pin",
                &pin,
                "--arch",
                "x86_64",
                "--mirror",
                &cache.url,
                "--json",
            ],
        );
        ok(&out);
        assert_eq!(json(&out)["repository"]["url"], gone.url());
        ok(&ordin(d, &["verify", "--root", host]));
    }

    // The repository was asked for each file named by a digest once, for
    // one verify and two installs; and the hosts never reached it.
    let mut asked: BTreeMap<String, usize> = BTreeMap::new();
    for request in server.requests() {
        if !request.path.starts_with("metadata/") {
            *asked.entry(request.path).or_default() += 1;
        }
    }
    assert!(asked.keys().any(|p| p.starts_with("objects/")), "{asked:?}");
    assert!(
        asked.keys().any(|p| p.starts_with("snapshots/")),
        "{asked:?}"
    );
    assert!(asked.values().all(|n| *n == 1), "{asked:?}");

    // A cache that serves something else is caught, as any mirror is.
    let wrong = fixture();
    let w = wrong.path();
    ok(&init(w, &[]));
    let other = Server::directory(&ca, w.join("repo"));
    let liar = SiteCache::start(&ca, &other.url());
    let out = verify_at(d, &ca, &[&gone.url(), "--mirror", &liar.url]);
    assert_eq!(out.status.code(), Some(1), "{}", stdout(&out));
    assert!(
        stderr(&out).contains(&format!(
            "{}: no root version of the repository is the pinned root",
            liar.url
        )),
        "{}",
        stderr(&out)
    );
}
