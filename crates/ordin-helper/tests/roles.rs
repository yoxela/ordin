// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! The helper's roles, started as `ordind` starts them: the real program,
//! confined, against the HTTPS test server.
//!
//! The program is `ordin-helper` as Cargo built it, or the one
//! `ORDIN_TEST_HELPER` names: run as root, as CI's fs-verity jobs run this,
//! the helpers start as `nobody`, who must be able to run the program, so
//! CI installs it outside the runner's home first.
//!
//! The test process isn't confined itself, so it may have threads: only
//! the helpers it starts are. Where the kernel can't confine at all, each
//! case is skipped with a note, unless `ORDIN_TEST_SANDBOX_REQUIRED` is
//! set, as CI sets it.

#[cfg(test)]
#[path = "../../ordin-fetch/tests/server/mod.rs"]
mod server;

#[cfg(test)]
mod roles {
    use std::env;
    use std::fs::{self, File};
    use std::io::{Read, Seek, SeekFrom};
    use std::os::fd::{AsFd, OwnedFd};
    use std::path::PathBuf;
    use std::sync::OnceLock;
    use std::time::Duration;

    use crate::server::{Ca, Reply, Server};
    use ordin_core::Digest;
    use ordin_helper_api::fetch::{self, Answer, Request, Setup};
    use ordin_helper_api::{Confinement, Error, Helper, Launcher, Limits, PROTOCOL, Start};

    /// The helpers' launcher, or none where the kernel can't confine them,
    /// which is then said, and is a failure where the sandbox is required.
    fn launcher() -> Option<Launcher> {
        static CHECKED: OnceLock<Option<Launcher>> = OnceLock::new();
        CHECKED.get_or_init(check).clone()
    }

    fn check() -> Option<Launcher> {
        // What ran these tests may have left descriptors that every helper
        // would inherit, and refuse, as ordind will make sure at its start.
        ordin_sandbox::close_on_exec_above_stdio().unwrap();
        let program = env::var_os("ORDIN_TEST_HELPER").map_or_else(
            || PathBuf::from(env!("CARGO_BIN_EXE_ordin-helper")),
            PathBuf::from,
        );
        let mut launcher = Launcher::new(program).time_limit(Duration::from_secs(60));
        if rustix::process::geteuid().is_root() {
            let (uid, gid) = nobody();
            launcher = launcher.as_user(uid, gid).unwrap();
        }
        let ca = Ca::new();
        let dir = tempfile::tempdir().unwrap();
        let probe = Server::directory(&ca, dir.path());
        match fetch_helper(&launcher, &[&probe], &ca) {
            Ok(helper) => {
                helper.finish().unwrap();
                Some(launcher)
            }
            Err(Error::Refused(why)) if why.contains("couldn't be confined") => {
                assert!(
                    env::var_os("ORDIN_TEST_SANDBOX_REQUIRED").is_none(),
                    "the sandbox is required, and helpers can't be confined here: {why}"
                );
                println!("skipping: helpers can't be confined here: {why}");
                None
            }
            Err(e) => panic!("starting a fetch helper: {e}"),
        }
    }

    /// `nobody`'s user and group, from `/etc/passwd`.
    fn nobody() -> (u32, u32) {
        let passwd = fs::read_to_string("/etc/passwd").unwrap();
        let line = passwd.lines().find(|l| l.starts_with("nobody:")).unwrap();
        let fields: Vec<&str> = line.split(':').collect();
        (fields[2].parse().unwrap(), fields[3].parse().unwrap())
    }

    /// A fetch helper for `mirrors`, allowed their ports, set up to trust
    /// `ca`.
    fn fetch_helper(launcher: &Launcher, mirrors: &[&Server], ca: &Ca) -> Result<Helper, Error> {
        let urls: Vec<String> = mirrors.iter().map(|m| m.url()).collect();
        let ports = urls.iter().map(|u| port(u)).collect();
        fetch_with(launcher, urls, ports, ca)
    }

    /// A fetch helper for the mirrors `urls`, allowed `ports` only.
    fn fetch_with(
        launcher: &Launcher,
        urls: Vec<String>,
        ports: Vec<u16>,
        ca: &Ca,
    ) -> Result<Helper, Error> {
        let start = Start {
            protocol: PROTOCOL,
            role: fetch::ROLE.to_owned(),
            confinement: Confinement::Network {
                ports,
                read: fetch::name_lookup_files(),
            },
            limits: Limits::default(),
            fds: 0,
        };
        let mut helper = launcher.start(&start, &[])?;
        let setup = Setup {
            mirrors: urls,
            roots: Some(vec![ca.der()]),
        };
        helper.send(&setup, &[])?;
        Ok(helper)
    }

    /// The port of a test server's URL.
    fn port(url: &str) -> u16 {
        let rest = url.trim_start_matches("https://localhost:");
        rest.trim_end_matches('/').parse().unwrap()
    }

    /// A sealable memfd, as ordind makes one for each file.
    fn memfd() -> OwnedFd {
        rustix::fs::memfd_create(
            "ordin-fetch",
            rustix::fs::MemfdFlags::CLOEXEC | rustix::fs::MemfdFlags::ALLOW_SEALING,
        )
        .unwrap()
    }

    /// What a memfd holds.
    fn contents(fd: OwnedFd) -> Vec<u8> {
        let mut file = File::from(fd);
        let mut bytes = Vec::new();
        file.seek(SeekFrom::Start(0)).unwrap();
        file.read_to_end(&mut bytes).unwrap();
        bytes
    }

    /// The file `bytes` would be in a repository: an object, by its digest,
    /// where `ordin-repo`'s layout puts it.
    fn object(bytes: &[u8], max: u64) -> fetch::File {
        let digest = Digest::blake3(bytes);
        let hex = digest.to_string().replacen("blake3:", "", 1);
        fetch::File {
            path: format!("objects/blake3/{}/{hex}", &hex[..2]),
            tag: "20261206T164012Z".to_owned(),
            digest,
            max,
        }
    }

    /// Asks `helper` for `files`, each into a memfd of its own, and returns
    /// what each memfd holds after.
    fn ask(helper: &mut Helper, files: Vec<fetch::File>) -> Result<Vec<Vec<u8>>, Error> {
        let fds: Vec<OwnedFd> = files.iter().map(|_| memfd()).collect();
        let borrowed: Vec<_> = fds.iter().map(AsFd::as_fd).collect();
        helper.send(&Request::Files(files), &borrowed)?;
        let (answer, back): (Answer, Vec<OwnedFd>) = helper.recv(0)?;
        assert!(back.is_empty());
        let Answer::Files(lengths) = answer;
        let held: Vec<Vec<u8>> = fds.into_iter().map(contents).collect();
        let said: Vec<u64> = held.iter().map(|b| b.len() as u64).collect();
        assert_eq!(lengths, said);
        Ok(held)
    }

    #[test]
    fn fetch_reads_files_by_name_over_tls() {
        let Some(launcher) = launcher() else { return };
        let ca = Ca::new();
        let dir = tempfile::tempdir().unwrap();
        let (a, b) = (b"the first file".to_vec(), vec![7; 3 << 20]);
        for bytes in [&a, &b] {
            let file = object(bytes, 0);
            let path = dir.path().join(&file.path);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, bytes).unwrap();
        }
        let mirror = Server::directory(&ca, dir.path());
        let mut helper = fetch_helper(&launcher, &[&mirror], &ca).unwrap();
        let held = ask(
            &mut helper,
            vec![object(&a, a.len() as u64), object(&b, 4 << 20)],
        )
        .unwrap();
        assert_eq!(held, [a.clone(), b]);
        // It goes on serving until ordind stops asking.
        let held = ask(&mut helper, vec![object(&a, 100)]).unwrap();
        assert_eq!(held, [a]);
        helper.finish().unwrap();
    }

    #[test]
    fn fetch_passes_over_a_mirror_with_the_wrong_bytes() {
        let Some(launcher) = launcher() else { return };
        let ca = Ca::new();
        let right = b"the right bytes".to_vec();
        let file = object(&right, 100);
        let wrong = Server::start(&ca, |request| Reply::file(b"other bytes", request));
        let good = right.clone();
        let mirror = Server::start(&ca, move |request| Reply::file(&good, request));
        let mut helper = fetch_helper(&launcher, &[&wrong, &mirror], &ca).unwrap();
        let held = ask(&mut helper, vec![file]).unwrap();
        assert_eq!(held, [right]);
        assert!(!wrong.requests().is_empty(), "the first mirror was asked");
        // Each mirror was asked by its name, and told nothing of a login.
        for server in [&wrong, &mirror] {
            for request in server.requests() {
                assert_eq!(request.host, format!("localhost:{}", port(&server.url())));
                assert_eq!(request.authorization, None);
                assert!(!request.certificate);
            }
        }
        helper.finish().unwrap();
    }

    #[test]
    fn fetch_reads_no_more_than_a_file_may_be() {
        let Some(launcher) = launcher() else { return };
        let ca = Ca::new();
        let bytes = vec![3; 1000];
        let served = bytes.clone();
        let mirror = Server::start(&ca, move |request| Reply::file(&served, request));
        let mut helper = fetch_helper(&launcher, &[&mirror], &ca).unwrap();
        // The right bytes, one more than it may read, are refused.
        let Err(Error::Failed(why)) = ask(&mut helper, vec![object(&bytes, 999)]) else {
            panic!("it should have failed");
        };
        assert!(why.contains(&mirror.url()), "{why}");
        let mut helper = fetch_helper(&launcher, &[&mirror], &ca).unwrap();
        let held = ask(&mut helper, vec![object(&bytes, 1000)]).unwrap();
        assert_eq!(held, [bytes]);
        helper.finish().unwrap();
    }

    #[test]
    fn fetch_fails_when_no_mirror_has_the_file() {
        let Some(launcher) = launcher() else { return };
        let ca = Ca::new();
        let file = object(b"wanted", 100);
        let wrong = Server::start(&ca, |request| Reply::file(b"other bytes", request));
        let missing = Server::start(&ca, |_| Reply::status(404));
        let mut helper = fetch_helper(&launcher, &[&wrong, &missing], &ca).unwrap();
        let path = file.path.clone();
        let Err(Error::Failed(why)) = ask(&mut helper, vec![file]) else {
            panic!("it should have failed");
        };
        // Both mirrors were asked, and each is named with why it failed.
        assert!(why.starts_with(&format!("{path}: ")), "{why}");
        for server in [&wrong, &missing] {
            assert!(!server.requests().is_empty(), "{why}");
            assert!(why.contains(&server.url()), "{why}");
        }
    }

    #[test]
    fn fetch_reaches_only_its_mirrors_ports() {
        let Some(launcher) = launcher() else { return };
        let ca = Ca::new();
        let bytes = b"behind another port".to_vec();
        let file = object(&bytes, 100);
        let allowed = Server::start(&ca, |_| Reply::status(404));
        let served = bytes.clone();
        let other = Server::start(&ca, move |request| Reply::file(&served, request));
        // Its setup names both mirrors, and it may connect to the first only.
        let urls = vec![allowed.url(), other.url()];
        let ports = vec![port(&allowed.url())];
        let mut helper = fetch_with(&launcher, urls, ports, &ca).unwrap();
        let Err(Error::Failed(why)) = ask(&mut helper, vec![file]) else {
            panic!("it should have failed");
        };
        // It asked the mirror it may reach, tried the other, and couldn't
        // reach it.
        assert!(!allowed.requests().is_empty(), "{why}");
        assert!(why.contains(&other.url()), "{why}");
        assert!(
            other.requests().is_empty(),
            "the other port was never reached: {why}"
        );
    }
}
