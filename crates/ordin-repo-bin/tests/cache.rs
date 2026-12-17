// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! `ordin-repo cache serve` (ORD-330): the program run in front of a
//! repository that is the test server, asked over HTTPS, and stopped by a
//! signal.

#[cfg(test)]
#[path = "../../ordin-fetch/tests/server/mod.rs"]
mod server;

#[cfg(test)]
mod cache {
    use std::fs;
    use std::io::{BufRead, BufReader, Read};
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;
    use std::process::{Child, Command, ExitStatus, Stdio};
    use std::sync::mpsc;
    use std::time::{Duration, Instant};

    use ordin_core::Digest;
    use ordin_repo::Served;
    use rcgen::{CertificateParams, KeyPair};
    use rustix::process::{Pid, Signal, kill_process};

    use crate::server::{Ca, Reply, Server};

    /// `der` as PEM, labelled `label`.
    fn pem(label: &str, der: &[u8]) -> String {
        const DIGITS: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut text = String::new();
        for (n, three) in der.chunks(3).enumerate() {
            if n > 0 && n % 16 == 0 {
                text.push('\n');
            }
            let v =
                three.iter().fold(0u32, |v, b| v << 8 | u32::from(*b)) << (8 * (3 - three.len()));
            for i in 0..4 {
                text.push(if i <= three.len() {
                    char::from(DIGITS[(v >> (18 - 6 * i) & 63) as usize])
                } else {
                    '='
                });
            }
        }
        format!("-----BEGIN {label}-----\n{text}\n-----END {label}-----\n")
    }

    /// How long a cache may take to start serving, or to stop.
    const WAIT: Duration = Duration::from_secs(30);

    /// A directory only this user can write, under the build's target
    /// directory: the cache refuses one others could write to, as `/tmp`.
    fn private() -> tempfile::TempDir {
        let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        dir
    }

    /// A site: the CA every certificate is from, a repository, and the
    /// cache's files.
    struct Site {
        work: tempfile::TempDir,
        ca: Ca,
        upstream: Server,
        bytes: Vec<u8>,
        path: String,
    }

    impl Site {
        fn new() -> Self {
            let work = private();
            let d = work.path();
            let ca = Ca::new();
            fs::write(d.join("ca.pem"), pem("CERTIFICATE", &ca.der())).unwrap();
            let key = KeyPair::generate().unwrap();
            let cert = CertificateParams::new(vec!["localhost".to_owned()])
                .unwrap()
                .signed_by(&key, &ca.issuer)
                .unwrap();
            fs::write(d.join("cert.pem"), pem("CERTIFICATE", cert.der())).unwrap();
            fs::write(d.join("key.pem"), pem("PRIVATE KEY", &key.serialize_der())).unwrap();
            mode(&d.join("key.pem"), 0o600);
            let bytes: Vec<u8> = (0..100_000u32).map(|n| (n % 253) as u8).collect();
            let path = Served::Object(Digest::blake3(&bytes)).path();
            let file = d.join("repo").join(&path);
            fs::create_dir_all(file.parent().unwrap()).unwrap();
            fs::write(&file, &bytes).unwrap();
            let upstream = Server::directory(&ca, d.join("repo"));
            Self {
                work,
                ca,
                upstream,
                bytes,
                path,
            }
        }

        fn d(&self) -> &Path {
            self.work.path()
        }

        /// `ordin-repo cache serve` of this site's repository, trusting
        /// this site's CA, with `more` arguments: each option given there
        /// in place of this site's, but for `--upstream`, which adds one.
        ///
        /// It runs under `setpriv --pdeathsig KILL`, which then becomes
        /// `ordin-repo` with the same process ID, so the kernel kills it
        /// when the thread that started it ends, however that ends.
        /// Dropping `Running` stops it when a test fails; this stops it
        /// when the test itself is killed, as cargo-mutants does at its
        /// timeout, when a mutant that ignores `SIGTERM` would outlive it.
        fn command(&self, more: &[&str]) -> Command {
            let d = self.d();
            let dir = d.join("cache").display().to_string();
            let upstream = format!("yoxela={}", self.upstream.url());
            let mut command = Command::new("setpriv");
            command
                .args(["--pdeathsig", "KILL", "--"])
                .arg(env!("CARGO_BIN_EXE_ordin-repo"))
                .current_dir(d)
                .env("SSL_CERT_FILE", d.join("ca.pem"))
                .env_remove("SSL_CERT_DIR")
                .env("HTTPS_PROXY", "http://127.0.0.1:1")
                .env("ALL_PROXY", "http://127.0.0.1:1")
                .args(["cache", "serve"])
                .stdin(Stdio::null());
            for (option, value) in [
                ("--dir", dir.as_str()),
                ("--listen", "127.0.0.1:0"),
                ("--tls-cert", "cert.pem"),
                ("--tls-key", "key.pem"),
                ("--upstream", upstream.as_str()),
            ] {
                if option == "--upstream" || !more.contains(&option) {
                    command.args([option, value]);
                }
            }
            command.args(more);
            command
        }

        /// Starts the cache: it, and the first line it printed.
        fn start(&self, more: &[&str]) -> (Running, String) {
            let mut child = self
                .command(more)
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            let mut out = BufReader::new(child.stdout.take().unwrap());
            let mut running = Running(Some(child));
            // It prints a line once it serves, and nothing if it fails.
            let (said, heard) = mpsc::channel();
            std::thread::spawn(move || {
                let mut line = String::new();
                let _ = out.read_line(&mut line);
                let _ = said.send(line);
            });
            let line = heard.recv_timeout(WAIT).unwrap_or_default();
            assert!(
                line.ends_with('\n'),
                "{line:?}: {}",
                running.stop(Signal::KILL).1
            );
            (running, line)
        }

        /// Runs the cache, which is expected to stop at once.
        fn fail(&self, more: &[&str]) -> (Option<i32>, String, String) {
            let out = self.command(more).output().unwrap();
            (
                out.status.code(),
                String::from_utf8(out.stdout).unwrap(),
                String::from_utf8(out.stderr).unwrap(),
            )
        }

        /// A client that trusts this site's CA.
        fn client(&self) -> reqwest::Client {
            reqwest::Client::builder()
                .tls_certs_only([reqwest::Certificate::from_der(&self.ca.der()).unwrap()])
                .https_only(true)
                .no_proxy()
                .build()
                .unwrap()
        }

        /// How often the repository was asked for the file. Every request
        /// is anonymous: no credential, and no client certificate.
        fn asked(&self) -> usize {
            let requests = self.upstream.requests();
            let port = self
                .upstream
                .url()
                .split(':')
                .nth(2)
                .unwrap()
                .trim_end_matches('/')
                .to_owned();
            for request in &requests {
                assert_eq!(request.authorization, None);
                assert!(!request.certificate);
                assert_eq!(request.host, format!("localhost:{port}"));
            }
            requests.iter().filter(|r| r.path == self.path).count()
        }
    }

    /// A running cache, killed if a test fails before it stops it.
    struct Running(Option<Child>);

    impl Running {
        /// Sends `signal`, and waits: how it ended, and what it wrote on
        /// standard error.
        fn stop(&mut self, signal: Signal) -> (ExitStatus, String) {
            let mut child = self.0.take().unwrap();
            kill_process(Pid::from_child(&child), signal).unwrap();
            let since = Instant::now();
            let status = loop {
                if let Some(status) = child.try_wait().unwrap() {
                    break status;
                }
                if since.elapsed() > WAIT {
                    let _ = child.kill();
                    let _ = child.wait();
                    panic!("it didn't stop on {signal:?}");
                }
                std::thread::sleep(Duration::from_millis(10));
            };
            let mut err = String::new();
            child
                .stderr
                .take()
                .unwrap()
                .read_to_string(&mut err)
                .unwrap();
            (status, err)
        }
    }

    impl Drop for Running {
        fn drop(&mut self) {
            if let Some(mut child) = self.0.take() {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
    }

    fn mode(path: &Path, mode: u32) {
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    }

    /// GETs `path` from the cache at `port`: the status and the body.
    fn get(client: &reqwest::Client, port: &str, path: &str) -> (u16, Vec<u8>) {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let response = client
                .get(format!("https://localhost:{port}/{path}"))
                .send()
                .await
                .unwrap();
            let status = response.status().as_u16();
            (status, response.bytes().await.unwrap().to_vec())
        })
    }

    #[test]
    fn a_cache_serves_what_it_fetched_until_it_is_told_to_stop() {
        let site = Site::new();
        let (mut running, line) = site.start(&["--json", "--max-size", "64M"]);
        let said: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert_eq!(said["repositories"], serde_json::json!(["yoxela"]));
        let listening = said["listening"].as_str().unwrap();
        let port = listening.strip_prefix("127.0.0.1:").unwrap();
        let client = site.client();
        let at = format!("yoxela/{}", site.path);
        for _ in 0..2 {
            assert_eq!(get(&client, port, &at), (200, site.bytes.clone()));
        }
        assert_eq!(site.asked(), 1);
        let missing = Served::Object(Digest::blake3(b"nothing")).path();
        assert_eq!(get(&client, port, &format!("yoxela/{missing}")).0, 404);
        assert_eq!(get(&client, port, "other/metadata/timestamp.json").0, 404);
        let (status, err) = running.stop(Signal::TERM);
        assert!(status.success(), "{status}: {err}");
        // What it did is logged, one line each, for people and journald.
        let lines: Vec<&str> = err.lines().collect();
        assert_eq!(lines.len(), 4, "{err}");
        assert!(
            lines[0].contains(&format!(
                "serving address={listening} repositories=\"yoxela\" kept=0"
            )),
            "{err}"
        );
        assert!(
            lines[1].contains(&format!(
                "fetched repository=\"yoxela\" path=\"{}\" bytes=100000",
                site.path
            )),
            "{err}"
        );
        assert!(
            lines[2].contains(&format!(
                "not in the repository repository=\"yoxela\" path=\"{missing}\""
            )),
            "{err}"
        );
        assert!(lines[3].ends_with("stopped"), "{err}");
        assert!(lines.iter().all(|l| l.contains(" INFO ")), "{err}");
        assert!(!err.contains('\u{1b}'), "{err:?}");

        // Started again, as text, it serves what it kept, and SIGINT stops
        // it too.
        let (mut running, line) = site.start(&[]);
        let port = line
            .strip_prefix("serving yoxela on https://127.0.0.1:")
            .and_then(|rest| rest.strip_suffix("/\n"))
            .unwrap_or_else(|| panic!("{line:?}"));
        assert_eq!(get(&client, port, &at), (200, site.bytes.clone()));
        assert_eq!(site.asked(), 1);
        let (status, err) = running.stop(Signal::INT);
        assert!(status.success(), "{status}: {err}");
        assert!(err.contains("kept=100000"), "{err}");
    }

    #[test]
    fn a_repository_that_fails_is_logged_as_a_warning() {
        let site = Site::new();
        let ca = Ca::new();
        // Its certificate is from a CA nobody trusts.
        let failing = Server::start(&ca, |_| Reply::status(200));
        let at = format!("other={}", failing.url());
        let (mut running, line) = site.start(&["--upstream", &at]);
        let port = line
            .strip_prefix("serving yoxela, other on https://127.0.0.1:")
            .and_then(|rest| rest.strip_suffix("/\n"))
            .unwrap_or_else(|| panic!("{line:?}"));
        let client = site.client();
        assert_eq!(get(&client, port, "other/metadata/timestamp.json").0, 502);
        let (status, err) = running.stop(Signal::TERM);
        assert!(status.success(), "{status}: {err}");
        let warning = err.lines().nth(1).unwrap();
        assert!(
            warning.contains(
                " WARN couldn't fetch repository=\"other\" path=\"metadata/timestamp.json\" error="
            ),
            "{err}"
        );
    }

    #[test]
    fn what_it_can_not_be_run_with_is_said_so() {
        let site = Site::new();
        let d = site.d();
        let refused = |more: &[&str], expected: &str| {
            let (code, out, err) = site.fail(more);
            assert_eq!((code, out.as_str()), (Some(1), ""), "{err}");
            assert_eq!(err, format!("ordin-repo: error: {expected}\n"));
            let (code, out, err) = site.fail(&[more, &["--json"]].concat());
            assert_eq!((code, err.as_str()), (Some(1), ""), "{out}");
            let said: serde_json::Value = serde_json::from_str(&out).unwrap();
            assert_eq!(said["error"], expected);
        };
        // A key others can read.
        mode(&d.join("key.pem"), 0o640);
        refused(
            &[],
            "key.pem: a key file must be readable by its owner only, not mode 0640; \
             run chmod 600 on it",
        );
        mode(&d.join("key.pem"), 0o600);
        // A key that isn't a file, or isn't there.
        refused(&["--tls-key", "."], ".: isn't a regular file");
        let (_, _, err) = site.fail(&["--tls-key", "absent.pem"]);
        assert!(
            err.starts_with("ordin-repo: error: absent.pem: No such file"),
            "{err}"
        );
        // A certificate file with no certificate, or one too large.
        fs::write(d.join("empty.pem"), "").unwrap();
        refused(
            &["--tls-cert", "empty.pem"],
            "TLS: the certificate file holds no certificate",
        );
        fs::write(d.join("large.pem"), vec![b'x'; (1 << 20) + 1]).unwrap();
        refused(
            &["--tls-cert", "large.pem"],
            "large.pem: is larger than 1048576 bytes",
        );
        // A key that isn't the certificate's.
        let other = KeyPair::generate().unwrap();
        fs::write(
            d.join("other.pem"),
            pem("PRIVATE KEY", &other.serialize_der()),
        )
        .unwrap();
        mode(&d.join("other.pem"), 0o600);
        let (code, _, err) = site.fail(&["--tls-key", "other.pem"]);
        assert_eq!(code, Some(1));
        assert!(err.starts_with("ordin-repo: error: TLS: "), "{err}");
        // A repository a cache can't serve.
        refused(
            &["--upstream", "Other=https://localhost/"],
            "\"Other\" can't name a repository: it takes 1 to 64 lowercase letters, \
             digits and -, starting with a letter or digit",
        );
        let (code, _, err) = site.fail(&["--upstream", "other=http://localhost/"]);
        assert_eq!(code, Some(1));
        assert!(err.contains("http://localhost/"), "{err}");
        // A directory others could write to.
        let open = d.join("open");
        fs::create_dir(&open).unwrap();
        mode(&open, 0o777);
        let shown = fs::canonicalize(&open).unwrap();
        let (code, _, err) = site.fail(&["--dir", "open/cache"]);
        assert_eq!(code, Some(1));
        assert_eq!(
            err,
            format!(
                "ordin-repo: error: {}: others may write to {}\n",
                shown.join("cache").display(),
                shown.display()
            )
        );
        // An address already taken.
        let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = taken.local_addr().unwrap().to_string();
        let (code, _, err) = site.fail(&["--listen", &address]);
        assert_eq!(code, Some(1));
        assert!(
            err.starts_with(&format!("ordin-repo: error: listening on {address}: ")),
            "{err}"
        );
        // Nothing was made in the cache's directory but the directory.
        assert!(!d.join("cache/shared/objects").exists());
    }

    #[test]
    fn a_wrong_command_line_exits_with_2() {
        let site = Site::new();
        for (more, says) in [
            (&["--max-size", "1K"][..], "isn't a size"),
            (&["--max-size", "1M"], "a cache keeps at least 64M"),
            (&["--upstream", "x"], "give a repository as NAME=URL"),
            (&["--listen", "localhost:80"], "invalid socket address"),
        ] {
            let (code, out, err) = site.fail(more);
            assert_eq!((code, out.as_str()), (Some(2), ""), "{more:?}: {err}");
            assert!(err.contains(says), "{more:?}: {err}");
        }
        let out = Command::new(env!("CARGO_BIN_EXE_ordin-repo"))
            .args(["cache", "serve", "--dir", "c", "--listen", "127.0.0.1:0"])
            .args(["--tls-cert", "c", "--tls-key", "k"])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(2));
        assert!(
            String::from_utf8(out.stderr)
                .unwrap()
                .contains("--upstream <NAME=URL>"),
        );
    }
}
