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
mod fixture;

#[cfg(test)]
mod roles {
    use std::collections::BTreeSet;
    use std::env;
    use std::fs::{self, File};
    use std::io::Write;
    use std::io::{Read, Seek, SeekFrom};
    use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
    use std::path::{Path, PathBuf};
    use std::sync::OnceLock;
    use std::time::Duration;

    use crate::fixture::{
        asking, direct, granting, nothing_installed, paired, paths, problem, related, repository,
        resolving, soon,
    };
    use crate::server::{Ca, Reply, Server};
    use ordin_core::{Arch, Digest};
    use ordin_helper_api::fetch::{self, Answer, Login, Request, Setup};
    use ordin_helper_api::{
        Confinement, Error, Helper, Launcher, Limits, PROTOCOL, Start, solve, unpack, verify,
    };
    use ordin_repo::index::{entries_from_json, entries_to_json};
    use ordin_repo::{Freshness, GrantKeys, Lifetimes, LocalDir, RootPin, Snapshot, set_grants};
    use ordin_sign::TrustedRoot;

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
        fetch_with(launcher, urls, ports, ca, None, &[])
    }

    /// A fetch helper for the mirrors `urls`, allowed `ports` only, told
    /// `login` with the descriptors `fds`.
    fn fetch_with(
        launcher: &Launcher,
        urls: Vec<String>,
        ports: Vec<u16>,
        ca: &Ca,
        login: Option<Login>,
        fds: &[BorrowedFd<'_>],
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
            login,
        };
        helper.send(&setup, fds)?;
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
            kind: fetch::Kind::Object,
            digest,
            max,
        }
    }

    /// Sends `request` with `fds`, and returns the answer.
    fn answer(helper: &mut Helper, request: &Request, fds: &[BorrowedFd<'_>]) -> Answer {
        helper.send(request, fds).unwrap();
        let (answer, back): (Answer, Vec<OwnedFd>) = helper.recv(0).unwrap();
        assert!(back.is_empty());
        answer
    }

    /// Asks `helper` for `files`, each into a memfd of its own, and returns
    /// what each memfd holds after, or why the helper said it failed.
    fn ask(helper: &mut Helper, files: Vec<fetch::File>) -> Result<Vec<Vec<u8>>, String> {
        let fds: Vec<OwnedFd> = files.iter().map(|_| memfd()).collect();
        let borrowed: Vec<_> = fds.iter().map(AsFd::as_fd).collect();
        let lengths = match answer(helper, &Request::Files(files), &borrowed) {
            Answer::Files(lengths) => lengths,
            Answer::Failed(why) => return Err(why),
            other => panic!("files were answered with {other:?}"),
        };
        let held: Vec<Vec<u8>> = fds.into_iter().map(contents).collect();
        let said: Vec<u64> = held.iter().map(|b| b.len() as u64).collect();
        assert_eq!(lengths, said);
        Ok(held)
    }

    /// Asks `helper` for `path` of `mirror`'s metadata, and returns what
    /// it wrote, or none if the mirror hasn't it, or why it failed.
    fn metadata(helper: &mut Helper, mirror: &str, path: &str) -> Result<Option<Vec<u8>>, String> {
        let out = memfd();
        let request = Request::Metadata {
            mirror: mirror.to_owned(),
            path: path.to_owned(),
        };
        match answer(helper, &request, &[out.as_fd()]) {
            Answer::Metadata(None) => Ok(None),
            Answer::Metadata(Some(length)) => {
                let bytes = contents(out);
                assert_eq!(bytes.len() as u64, length);
                Ok(Some(bytes))
            }
            Answer::Failed(why) => Err(why),
            other => panic!("metadata was answered with {other:?}"),
        }
    }

    /// A memfd holding `bytes`, as ordind hands a credential on.
    fn holding(bytes: &[u8]) -> OwnedFd {
        let fd = memfd();
        let mut file = File::from(fd.try_clone().unwrap());
        file.write_all(bytes).unwrap();
        file.seek(SeekFrom::Start(0)).unwrap();
        fd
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
        // The right bytes, one more than it may read, are refused,
        let why = ask(&mut helper, vec![object(&bytes, 999)]).unwrap_err();
        assert!(why.contains(&mirror.url()), "{why}");
        // and the same helper goes on serving.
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
        let why = ask(&mut helper, vec![file]).unwrap_err();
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
        let mut helper = fetch_with(&launcher, urls, ports, &ca, None, &[]).unwrap();
        let why = ask(&mut helper, vec![file]).unwrap_err();
        // It asked the mirror it may reach, tried the other, and couldn't
        // reach it.
        assert!(!allowed.requests().is_empty(), "{why}");
        assert!(why.contains(&other.url()), "{why}");
        assert!(
            other.requests().is_empty(),
            "the other port was never reached: {why}"
        );
    }

    #[test]
    fn fetch_reads_metadata_from_the_one_mirror_asked() {
        let Some(launcher) = launcher() else { return };
        let ca = Ca::new();
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir_all(dir.path().join("metadata")).unwrap();
        fs::write(
            dir.path().join("metadata/timestamp.json"),
            b"{\"signed\":1}",
        )
        .unwrap();
        let empty = Server::start(&ca, |_| Reply::status(404));
        let full = Server::directory(&ca, dir.path());
        let mut helper = fetch_helper(&launcher, &[&empty, &full], &ca).unwrap();
        let timestamp = "metadata/timestamp.json";
        // Each mirror alone: the one without it says so, and isn't an error.
        assert_eq!(metadata(&mut helper, &empty.url(), timestamp), Ok(None));
        assert_eq!(
            metadata(&mut helper, &full.url(), timestamp),
            Ok(Some(b"{\"signed\":1}".to_vec()))
        );
        let asked = |server: &Server| -> Vec<String> {
            server.requests().into_iter().map(|r| r.path).collect()
        };
        assert_eq!(asked(&empty), [timestamp]);
        assert_eq!(asked(&full), [timestamp]);
        // Nothing outside the metadata's directories, and no other server.
        for path in [
            "objects/blake3/ab/cd",
            "metadata/../objects/x",
            "https://evil/x",
        ] {
            let why = metadata(&mut helper, &full.url(), path).unwrap_err();
            assert!(
                why.contains("isn't a file of a repository's metadata"),
                "{why}"
            );
        }
        let why = metadata(&mut helper, "https://localhost:1/", timestamp).unwrap_err();
        assert!(
            why.contains("isn't one of the repository's mirrors"),
            "{why}"
        );
        assert_eq!(asked(&full), [timestamp]);
        // It goes on serving.
        assert!(
            metadata(&mut helper, &full.url(), timestamp)
                .unwrap()
                .is_some()
        );
        helper.finish().unwrap();
    }

    #[test]
    fn fetch_ranks_and_distrusts_the_mirrors() {
        let Some(launcher) = launcher() else { return };
        let ca = Ca::new();
        let first = Server::start(&ca, |_| Reply::status(404));
        let second = Server::start(&ca, |_| Reply::status(404));
        let mut helper = fetch_helper(&launcher, &[&first, &second], &ca).unwrap();
        let Answer::Mirrors(ranked) = answer(&mut helper, &Request::Rank, &[]) else {
            panic!("ranking should answer with the mirrors");
        };
        let mut sorted = ranked.clone();
        sorted.sort();
        let mut both = vec![first.url(), second.url()];
        both.sort();
        assert_eq!(sorted, both);
        let distrust = |mirror: &str| Request::Distrust {
            mirror: mirror.to_owned(),
        };
        let Answer::Mirrors(after) = answer(&mut helper, &distrust(&ranked[0]), &[]) else {
            panic!("distrusting should answer with the mirrors");
        };
        assert_eq!(after, [ranked[1].clone(), ranked[0].clone()]);
        let Answer::Failed(why) = answer(&mut helper, &distrust("https://localhost:1/"), &[])
        else {
            panic!("an unknown mirror should be refused");
        };
        assert!(
            why.contains("isn't one of the repository's mirrors"),
            "{why}"
        );
        helper.finish().unwrap();
    }

    #[test]
    fn fetch_ends_on_descriptors_a_request_doesnt_take() {
        let Some(launcher) = launcher() else { return };
        let ca = Ca::new();
        let mirror = Server::start(&ca, |_| Reply::status(404));
        let distrust = Request::Distrust {
            mirror: mirror.url(),
        };
        for (request, what) in [
            (Request::Rank, "ranking the mirrors"),
            (distrust, "distrusting a mirror"),
        ] {
            let mut helper = fetch_helper(&launcher, &[&mirror], &ca).unwrap();
            let stray = memfd();
            helper.send(&request, &[stray.as_fd()]).unwrap();
            let Err(Error::Failed(why)) = helper.recv::<Answer>(0) else {
                panic!("the helper should have ended");
            };
            assert_eq!(why, format!("{what} takes no descriptors, and came with 1"));
        }
        assert!(mirror.requests().is_empty());
    }

    #[test]
    fn fetch_tells_only_the_repositorys_own_url_its_login() {
        let Some(launcher) = launcher() else { return };
        let ca = Ca::new();
        let bytes = b"behind a token".to_vec();
        let file = object(&bytes, 100);
        // The repository's own server hasn't it; its mirror has.
        let own = Server::start(&ca, |_| Reply::status(404));
        let served = bytes.clone();
        let mirror = Server::start(&ca, move |request| Reply::file(&served, request));
        let token = holding(b"a-token\n");
        let urls = vec![own.url(), mirror.url()];
        let ports = urls.iter().map(|u| port(u)).collect();
        let login = Login::Web {
            token: true,
            client: false,
        };
        let mut helper =
            fetch_with(&launcher, urls, ports, &ca, Some(login), &[token.as_fd()]).unwrap();
        assert_eq!(ask(&mut helper, vec![file]).unwrap(), [bytes]);
        let told = |server: &Server| -> Vec<Option<String>> {
            server
                .requests()
                .into_iter()
                .map(|r| r.authorization)
                .collect()
        };
        let own_told = told(&own);
        assert!(!own_told.is_empty());
        assert!(
            own_told
                .iter()
                .all(|a| a.as_deref() == Some("Bearer a-token")),
            "{own_told:?}"
        );
        let mirror_told = told(&mirror);
        assert!(!mirror_told.is_empty());
        assert!(mirror_told.iter().all(Option::is_none), "{mirror_told:?}");
        helper.finish().unwrap();
    }

    #[test]
    fn fetch_ends_on_a_setup_without_what_its_login_names() {
        let Some(launcher) = launcher() else { return };
        let ca = Ca::new();
        let own = Server::start(&ca, |_| Reply::status(404));
        let urls = vec![own.url()];
        let ports = vec![port(&own.url())];
        for (login, fds) in [
            (
                Login::Web {
                    token: true,
                    client: false,
                },
                0,
            ),
            (
                Login::Web {
                    token: false,
                    client: false,
                },
                0,
            ),
            (
                Login::Registry {
                    user: "host".to_owned(),
                },
                2,
            ),
        ] {
            let held: Vec<OwnedFd> = (0..fds).map(|_| holding(b"secret")).collect();
            let borrowed: Vec<_> = held.iter().map(AsFd::as_fd).collect();
            let mut helper = fetch_with(
                &launcher,
                urls.clone(),
                ports.clone(),
                &ca,
                Some(login),
                &borrowed,
            )
            .unwrap();
            let Err(Error::Failed(why)) = helper.recv::<Answer>(0) else {
                panic!("the helper should have ended");
            };
            assert!(
                why.contains("its login needs") || why.contains("needs a token, a certificate"),
                "{why}"
            );
        }
        assert!(own.requests().is_empty());
    }

    /// A directory for a verify helper to write into, which belongs to the
    /// user it runs as.
    fn scratch() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        if rustix::process::geteuid().is_root() {
            let (uid, gid) = nobody();
            std::os::unix::fs::chown(dir.path(), Some(uid), Some(gid)).unwrap();
        }
        dir
    }

    /// A verify helper writing into `scratch`, for the repository whose
    /// root `pin` names.
    fn verify_helper(launcher: &Launcher, scratch: &Path, pin: Digest) -> Result<Helper, Error> {
        verify_helper_with(launcher, scratch, pin, None)
    }

    /// A verify helper writing into `scratch`, for the repository whose
    /// root `pin` names, and the updates repository whose root `updates`
    /// names, if there is one.
    fn verify_helper_with(
        launcher: &Launcher,
        scratch: &Path,
        pin: Digest,
        updates: Option<Digest>,
    ) -> Result<Helper, Error> {
        let start = Start {
            protocol: PROTOCOL,
            role: verify::ROLE.to_owned(),
            confinement: Confinement::WriteInto,
            limits: Limits::default(),
            fds: 1,
        };
        let dir = File::open(scratch).unwrap();
        let mut helper = launcher.start(&start, &[dir.as_fd()])?;
        let setup = verify::Setup {
            repository: verify::Repository {
                pin,
                state: Vec::new(),
            },
            updates: updates.map(|pin| verify::Repository {
                pin,
                state: Vec::new(),
            }),
            allow_stale: false,
            trusted_root: None,
        };
        helper.send(&setup, &[])?;
        Ok(helper)
    }

    #[test]
    fn verify_opens_a_snapshot_through_a_fetch_helper() {
        let Some(launcher) = launcher() else { return };
        let ca = Ca::new();
        let top = tempfile::tempdir().unwrap();
        let repo = top.path().join("repo");
        let pin = repository(&repo);
        let server = Server::directory(&ca, &repo);
        let scratch = scratch();
        let mut fetch = fetch_helper(&launcher, &[&server], &ca).unwrap();
        let mut verify = verify_helper(&launcher, scratch.path(), pin).unwrap();
        let answer =
            verify::relay(&mut verify, &mut fetch, None, &verify::Request::Open, &[]).unwrap();
        let verify::Answer::Opened(verify::Opened {
            repository: opened,
            updates: None,
        }) = answer
        else {
            panic!("the snapshot was answered with {answer:?}");
        };
        verify.finish().unwrap();
        fetch.finish().unwrap();

        // What a host that reads the directory itself sees.
        let state = tempfile::tempdir().unwrap();
        let sigstore = TrustedRoot::public_good().unwrap();
        let pin = pin.to_string().parse().unwrap();
        let direct =
            Snapshot::open_local(&repo, state.path(), &pin, Freshness::Enforce, &sigstore).unwrap();
        let versions = direct.versions();
        assert_eq!(opened.snapshot, direct.name());
        assert_eq!(opened.index, direct.digest());
        assert_eq!(
            opened.versions,
            verify::Versions {
                root: versions.root,
                targets: versions.targets,
                snapshot: versions.snapshot,
                timestamp: versions.timestamp,
            }
        );
        assert_eq!(opened.versions.root, 1);
        assert!(opened.stale.is_empty());
        assert!(opened.passed_over.is_empty());
        let kept = fs::read_dir(scratch.path().join(verify::STATE)).unwrap();
        assert_ne!(kept.count(), 0, "the verified state should be kept");
        let left = fs::read_dir(scratch.path().join("tmp")).unwrap();
        assert_eq!(left.count(), 0, "no temporary file should be left");
    }

    #[test]
    fn verify_refuses_a_repository_its_pin_doesnt_name() {
        let Some(launcher) = launcher() else { return };
        let ca = Ca::new();
        let top = tempfile::tempdir().unwrap();
        let repo = top.path().join("repo");
        let _ = repository(&repo);
        let server = Server::directory(&ca, &repo);
        let other = RootPin::of(b"another root").to_string().parse().unwrap();
        let scratch = scratch();
        let mut fetch = fetch_helper(&launcher, &[&server], &ca).unwrap();
        let mut verify = verify_helper(&launcher, scratch.path(), other).unwrap();
        let Err(Error::Failed(why)) =
            verify::relay(&mut verify, &mut fetch, None, &verify::Request::Open, &[])
        else {
            panic!("a root the pin doesn't name should be refused");
        };
        assert!(why.contains("is the pinned root"), "{why}");
        fetch.finish().unwrap();
    }

    /// A verify helper for the repository in `repo`, with its snapshot
    /// open, and the fetch helper it reads through.
    fn opened(
        launcher: &Launcher,
        ca: &Ca,
        server: &Server,
        scratch: &Path,
        pin: Digest,
    ) -> (Helper, Helper) {
        let mut fetch = fetch_helper(launcher, &[server], ca).unwrap();
        let mut verify = verify_helper(launcher, scratch, pin).unwrap();
        let answer =
            verify::relay(&mut verify, &mut fetch, None, &verify::Request::Open, &[]).unwrap();
        assert!(
            matches!(answer, verify::Answer::Opened(_)),
            "the snapshot was answered with {answer:?}"
        );
        given_back(&mut verify, &mut fetch, None, 1);
        (verify, fetch)
    }

    /// The trusted state a verify helper gives back, of `repositories`
    /// repositories, and the memfds it wrote it into.
    fn given_back(
        verify: &mut Helper,
        fetch: &mut Helper,
        updates: Option<&mut Helper>,
        repositories: usize,
    ) -> (verify::States, Vec<OwnedFd>) {
        let outs: Vec<OwnedFd> = (0..verify::MAX_STATE_FILES * repositories)
            .map(|_| memfd())
            .collect();
        let lent: Vec<_> = outs.iter().map(AsFd::as_fd).collect();
        let answer = verify::relay(verify, fetch, updates, &verify::Request::State, &lent).unwrap();
        let verify::Answer::State(states) = answer else {
            panic!("the state was answered with {answer:?}");
        };
        (states, outs)
    }

    #[test]
    fn verify_writes_the_candidates_a_request_reaches() {
        let Some(launcher) = launcher() else { return };
        let ca = Ca::new();
        let top = tempfile::tempdir().unwrap();
        let repo = top.path().join("repo");
        let pin = related(&repo);
        let server = Server::directory(&ca, &repo);
        let scratch = scratch();
        let (mut verify, mut fetch) = opened(&launcher, &ca, &server, scratch.path(), pin);
        let out = memfd();
        let request = verify::Request::Candidates(asking(&["web", "cap:arm"]));
        let answer =
            verify::relay(&mut verify, &mut fetch, None, &request, &[out.as_fd()]).unwrap();
        let verify::Answer::Candidates(written) = answer else {
            panic!("the candidates were answered with {answer:?}");
        };
        verify.finish().unwrap();
        fetch.finish().unwrap();
        let bytes = contents(out);
        assert_eq!(written.length, bytes.len() as u64);
        let entries = entries_from_json(&bytes).unwrap();
        assert_eq!(written.count, entries.len() as u64);
        // What `web` needs, and `arm`, which can't be installed here and
        // so needs nothing; not `lib`'s update, nor what nothing needs.
        let names: BTreeSet<&str> = entries.iter().map(|e| e.identity().name.as_str()).collect();
        assert_eq!(names, BTreeSet::from(["arm", "lib", "web"]));
        assert!(entries.iter().all(|e| !e.is_update()));

        // As resolving from the repository's directory finds them.
        let state = tempfile::tempdir().unwrap();
        let sigstore = TrustedRoot::public_good().unwrap();
        let pin = pin.to_string().parse().unwrap();
        let direct =
            Snapshot::open_local(&repo, state.path(), &pin, Freshness::Enforce, &sigstore).unwrap();
        let mut request = ordin_solve::Request::new(
            Arch::X86_64,
            vec!["web".parse().unwrap(), "cap:arm".parse().unwrap()],
        );
        request.soft = false;
        let reached = ordin_install::reachable(&direct, &request).unwrap();
        let expected: Vec<_> = reached
            .entries
            .into_values()
            .filter(|e| !e.is_update())
            .collect();
        assert_eq!(entries, expected);
        // Only the shards those keys are in were fetched.
        let shards: BTreeSet<String> = server
            .requests()
            .into_iter()
            .map(|r| r.path)
            .filter(|p| p.starts_with("objects/"))
            .collect();
        assert!(!shards.is_empty());
        let left = fs::read_dir(scratch.path().join("tmp")).unwrap();
        assert_eq!(left.count(), 0, "no temporary file should be left");
    }

    #[test]
    fn verify_refuses_candidates_asked_out_of_turn_or_wrongly() {
        let Some(launcher) = launcher() else { return };
        let ca = Ca::new();
        let top = tempfile::tempdir().unwrap();
        let repo = top.path().join("repo");
        let pin = related(&repo);
        let server = Server::directory(&ca, &repo);
        let failed = |result: Result<verify::Answer, Error>| match result {
            Err(Error::Failed(why)) => why,
            other => panic!("it should have failed, not {other:?}"),
        };

        // Before the snapshot is open.
        let scratch_dir = scratch();
        let mut fetch = fetch_helper(&launcher, &[&server], &ca).unwrap();
        let mut verify = verify_helper(&launcher, scratch_dir.path(), pin).unwrap();
        let early = verify::Request::Candidates(asking(&["web"]));
        let why = failed(verify::relay(&mut verify, &mut fetch, None, &early, &[]));
        assert!(
            why.starts_with("the snapshot is opened first, not asked Candidates("),
            "{why}"
        );
        fetch.finish().unwrap();

        // Without a memfd, into one that isn't empty, and for what isn't a
        // requirement.
        let held = holding(b"already");
        let none: &[BorrowedFd<'_>] = &[];
        for (requires, fds, wanted) in [
            (
                &["web"][..],
                none,
                "the candidates come with one memfd to write them into",
            ),
            (
                &["web"],
                &[held.as_fd()][..],
                "the memfd for the candidates holds 7 bytes, and must be empty",
            ),
            (
                &["web", "a b c"],
                &[memfd().as_fd()][..],
                "the requirement \"a b c\": ",
            ),
        ] {
            let scratch_dir = scratch();
            let (mut verify, mut fetch) = opened(&launcher, &ca, &server, scratch_dir.path(), pin);
            let request = verify::Request::Candidates(asking(requires));
            let why = failed(verify::relay(&mut verify, &mut fetch, None, &request, fds));
            assert!(why.starts_with(wanted), "{why}");
            fetch.finish().unwrap();
        }

        // Asked twice.
        let scratch_dir = scratch();
        let (mut verify, mut fetch) = opened(&launcher, &ca, &server, scratch_dir.path(), pin);
        let out = memfd();
        let request = verify::Request::Candidates(asking(&["web"]));
        verify::relay(&mut verify, &mut fetch, None, &request, &[out.as_fd()]).unwrap();
        let again = memfd();
        let why = failed(verify::relay(
            &mut verify,
            &mut fetch,
            None,
            &request,
            &[again.as_fd()],
        ));
        assert!(why.starts_with("Candidates("), "{why}");
        assert!(why.ends_with(" is asked after the candidates"), "{why}");
        fetch.finish().unwrap();
    }

    /// A solve helper.
    fn solve_helper(launcher: &Launcher) -> Result<Helper, Error> {
        let start = Start {
            protocol: PROTOCOL,
            role: solve::ROLE.to_owned(),
            confinement: Confinement::Compute,
            limits: Limits::default(),
            fds: 0,
        };
        launcher.start(&start, &[])
    }

    /// Asks `helper` to solve `problem` with `fds`, and returns its answer.
    fn solving(
        helper: &mut Helper,
        problem: &solve::Problem,
        fds: &[BorrowedFd<'_>],
    ) -> Result<solve::Answer, Error> {
        // What is installed comes last: nothing, here.
        let installed = sealed(&nothing_installed(problem.ask.arch));
        let mut fds = fds.to_vec();
        fds.push(installed.as_fd());
        helper.send(&solve::Request::Solve(problem.clone()), &fds)?;
        let (answer, back): (solve::Answer, Vec<OwnedFd>) = helper.recv(0)?;
        assert!(back.is_empty());
        Ok(answer)
    }

    /// A memfd holding `bytes`, sealed, as ordind hands the candidates on.
    fn sealed(bytes: &[u8]) -> OwnedFd {
        let fd = holding(bytes);
        verify::seal(&fd).unwrap();
        fd
    }

    #[test]
    fn solve_gives_the_lock_resolving_gives() {
        let Some(launcher) = launcher() else { return };
        let ca = Ca::new();
        let top = tempfile::tempdir().unwrap();
        let repo = top.path().join("repo");
        let pin = related(&repo);
        let server = Server::directory(&ca, &repo);
        let scratch = scratch();
        let (mut verify, mut fetch) = opened(&launcher, &ca, &server, scratch.path(), pin);
        let ask = asking(&["web"]);
        let candidates = memfd();
        let request = verify::Request::Candidates(ask.clone());
        verify::relay(
            &mut verify,
            &mut fetch,
            None,
            &request,
            &[candidates.as_fd()],
        )
        .unwrap();
        verify.finish().unwrap();
        fetch.finish().unwrap();
        verify::seal(&candidates).unwrap();

        let state = tempfile::tempdir().unwrap();
        let sigstore = TrustedRoot::public_good().unwrap();
        let snapshot = direct(&repo, state.path(), pin, &sigstore);
        let problem = problem(ask.clone(), &snapshot);
        let out = memfd();
        let mut helper = solve_helper(&launcher).unwrap();
        let answer = solving(&mut helper, &problem, &[candidates.as_fd(), out.as_fd()]).unwrap();
        helper.finish().unwrap();
        let bytes = contents(out);
        assert_eq!(
            answer,
            solve::Answer::Solved {
                length: bytes.len() as u64
            }
        );

        // Byte for byte the lock `ordin resolve` makes from the directory.
        let resolved = ordin_install::Source::Repository(&snapshot, None)
            .resolve(&resolving(&ask))
            .unwrap();
        assert_eq!(bytes, resolved.lock.to_canonical_bytes().unwrap());
        let names: Vec<&str> = resolved
            .lock
            .packages
            .iter()
            .map(|p| p.name.as_str())
            .collect();
        assert_eq!(names, ["lib", "web"]);
    }

    #[test]
    fn solve_says_why_a_request_cant_be_met() {
        let Some(launcher) = launcher() else { return };
        let top = tempfile::tempdir().unwrap();
        let repo = top.path().join("repo");
        let pin = related(&repo);
        let state = tempfile::tempdir().unwrap();
        let sigstore = TrustedRoot::public_good().unwrap();
        let snapshot = direct(&repo, state.path(), pin, &sigstore);
        // Only `arm` provides it, and it isn't for this machine.
        let ask = asking(&["web", "cap:arm"]);
        let reached = ordin_install::reachable(&snapshot, &resolving(&ask)).unwrap();
        let listed = entries_to_json(reached.entries.values().filter(|e| !e.is_update())).unwrap();
        let candidates = sealed(&listed);
        let out = memfd();
        let mut helper = solve_helper(&launcher).unwrap();
        let problem = problem(ask, &snapshot);
        let answer = solving(&mut helper, &problem, &[candidates.as_fd(), out.as_fd()]).unwrap();
        helper.finish().unwrap();
        let why = String::from_utf8(contents(out)).unwrap();
        assert_eq!(
            answer,
            solve::Answer::Unmet {
                length: why.len() as u64
            }
        );
        assert!(why.starts_with("the request can't be met:\n"), "{why}");
        assert!(why.contains("cap:arm"), "{why}");
    }

    #[test]
    fn solve_refuses_what_it_isnt_handed_rightly() {
        let Some(launcher) = launcher() else { return };
        let top = tempfile::tempdir().unwrap();
        let repo = top.path().join("repo");
        let pin = related(&repo);
        let state = tempfile::tempdir().unwrap();
        let sigstore = TrustedRoot::public_good().unwrap();
        let snapshot = direct(&repo, state.path(), pin, &sigstore);
        let ask = asking(&["web"]);
        let problem = problem(ask.clone(), &snapshot);
        let reached = ordin_install::reachable(&snapshot, &resolving(&ask)).unwrap();
        let bases = entries_to_json(reached.entries.values().filter(|e| !e.is_update())).unwrap();
        // The update of `lib` is reached, and never offered.
        let update = reached.entries.values().find(|e| e.is_update()).unwrap();
        let with_update = entries_to_json(reached.entries.values()).unwrap();
        let failed = |result: Result<solve::Answer, Error>| match result {
            Err(Error::Failed(why)) => why,
            other => panic!("it should have failed, not {other:?}"),
        };

        let unsealed = holding(&bases);
        let held = holding(b"already");
        let updated = sealed(&with_update);
        let not_a_list = sealed(b"{}");
        let good = sealed(&bases);
        for (fds, wanted) in [
            (
                vec![good.as_fd()],
                "a problem comes with three memfds: the candidates, one for the answer, and the installed lock"
                    .to_owned(),
            ),
            (
                vec![unsealed.as_fd(), memfd().as_fd()],
                "the memfd that holds the candidates isn't sealed".to_owned(),
            ),
            (
                vec![good.as_fd(), held.as_fd()],
                "the memfd for the answer holds 7 bytes, and must be empty".to_owned(),
            ),
            (
                vec![updated.as_fd(), memfd().as_fd()],
                format!(
                    "the candidates hold the update {}, and updates are never offered",
                    update.manifest
                ),
            ),
            (
                vec![not_a_list.as_fd(), memfd().as_fd()],
                "the candidates: ".to_owned(),
            ),
        ] {
            let mut helper = solve_helper(&launcher).unwrap();
            let why = failed(solving(&mut helper, &problem, &fds));
            assert!(why.starts_with(&wanted), "{why}");
        }

        // Asked twice.
        let mut helper = solve_helper(&launcher).unwrap();
        let out = memfd();
        solving(&mut helper, &problem, &[good.as_fd(), out.as_fd()]).unwrap();
        let again = memfd();
        let why = failed(solving(
            &mut helper,
            &problem,
            &[good.as_fd(), again.as_fd()],
        ));
        assert!(why.starts_with("Solve("), "{why}");
        assert!(why.ends_with(" is asked after the answer"), "{why}");
    }

    /// A verify helper for `ask` against the repository `server` serves,
    /// with its snapshot open and the candidates written, the fetch helper
    /// it reads through, and the candidates, sealed.
    fn candidated(
        launcher: &Launcher,
        ca: &Ca,
        server: &Server,
        scratch: &Path,
        pin: Digest,
        ask: &verify::Ask,
    ) -> (Helper, Helper, OwnedFd) {
        let (mut verify, mut fetch) = opened(launcher, ca, server, scratch, pin);
        let candidates = memfd();
        let request = verify::Request::Candidates(ask.clone());
        let answer = verify::relay(
            &mut verify,
            &mut fetch,
            None,
            &request,
            &[candidates.as_fd()],
        )
        .unwrap();
        assert!(
            matches!(answer, verify::Answer::Candidates(_)),
            "the candidates were answered with {answer:?}"
        );
        verify::seal(&candidates).unwrap();
        (verify, fetch, candidates)
    }

    #[test]
    fn verify_checks_the_lock_solve_gives_as_resolving_checks_it() {
        let Some(launcher) = launcher() else { return };
        let ca = Ca::new();
        let top = tempfile::tempdir().unwrap();
        let repo = top.path().join("repo");
        let pin = related(&repo);
        let server = Server::directory(&ca, &repo);
        let scratch = scratch();
        let ask = asking(&["web"]);
        let (mut verify, mut fetch, candidates) =
            candidated(&launcher, &ca, &server, scratch.path(), pin, &ask);

        let state = tempfile::tempdir().unwrap();
        let sigstore = TrustedRoot::public_good().unwrap();
        let snapshot = direct(&repo, state.path(), pin, &sigstore);
        let out = memfd();
        let mut solver = solve_helper(&launcher).unwrap();
        let problem = problem(ask.clone(), &snapshot);
        let solved = solving(&mut solver, &problem, &[candidates.as_fd(), out.as_fd()]).unwrap();
        solver.finish().unwrap();
        assert!(matches!(solved, solve::Answer::Solved { .. }), "{solved:?}");
        // As ordind hands it on: sealed, so that what is checked is what
        // it holds.
        verify::seal(&out).unwrap();
        let answer = verify::relay(
            &mut verify,
            &mut fetch,
            None,
            &verify::Request::Check,
            &[out.as_fd()],
        )
        .unwrap();
        verify.finish().unwrap();
        fetch.finish().unwrap();
        let verify::Answer::Checked(checked) = answer else {
            panic!("the lock was answered with {answer:?}");
        };

        // What resolving from the repository's directory finds.
        let (lock, digest) = ordin_plan::Lock::from_bytes(&contents(out)).unwrap();
        assert_eq!(checked.lock, digest);
        let request = resolving(&ask);
        let resolved = ordin_install::Source::Repository(&snapshot, None)
            .resolve(&request)
            .unwrap();
        assert_eq!(lock, resolved.lock);
        let reached = ordin_install::reachable(&snapshot, &request).unwrap();
        let verified = ordin_install::check_lock(&snapshot, reached, &request, &lock).unwrap();
        let signed: Vec<verify::Signed> = verified
            .packages
            .iter()
            .map(|p| {
                let mut signatures: Vec<Digest> =
                    p.signatures().map(|s| Digest::blake3(&s)).collect();
                signatures.sort();
                signatures.dedup();
                verify::Signed {
                    manifest: p.digest(),
                    signer: p.signer(),
                    signatures,
                }
            })
            .collect();
        assert_eq!(checked.packages, signed);
        // Each package carries a signature, and the plan will hold it.
        assert!(checked.packages.iter().all(|p| !p.signatures.is_empty()));
        let locked: Vec<Digest> = lock.packages.iter().map(|p| p.manifest).collect();
        let manifests: Vec<Digest> = checked.packages.iter().map(|p| p.manifest).collect();
        assert_eq!(manifests, locked);
        let updates: Vec<(String, String, Digest)> = checked
            .updates
            .iter()
            .map(|u| (u.name.clone(), u.version.clone(), u.package))
            .collect();
        let expected: Vec<(String, String, Digest)> = resolved
            .updates
            .iter()
            .map(|u| (u.name.clone(), u.version.to_string(), u.package))
            .collect();
        assert_eq!(updates, expected);
        assert_eq!(
            updates.iter().map(|u| u.1.as_str()).collect::<Vec<_>>(),
            ["1-1+u1"]
        );
    }

    #[test]
    fn verify_refuses_a_lock_it_isnt_handed_rightly_or_that_isnt_the_answer() {
        let Some(launcher) = launcher() else { return };
        let ca = Ca::new();
        let top = tempfile::tempdir().unwrap();
        let repo = top.path().join("repo");
        let pin = related(&repo);
        let server = Server::directory(&ca, &repo);
        let failed = |result: Result<verify::Answer, Error>| match result {
            Err(Error::Failed(why)) => why,
            other => panic!("it should have failed, not {other:?}"),
        };
        let state = tempfile::tempdir().unwrap();
        let sigstore = TrustedRoot::public_good().unwrap();
        let snapshot = direct(&repo, state.path(), pin, &sigstore);
        let ask = asking(&["web"]);
        let lock = ordin_install::Source::Repository(&snapshot, None)
            .resolve(&resolving(&ask))
            .unwrap()
            .lock;
        let here = format!(
            "not the snapshot {} with the index {}",
            snapshot.name(),
            snapshot.digest()
        );
        let bytes = |lock: &ordin_plan::Lock| lock.to_canonical_bytes().unwrap();
        let unbound = ordin_plan::Lock {
            snapshot: None,
            ..lock.clone()
        };
        let mut short = lock.clone();
        short.packages.retain(|p| p.name.as_str() == "web");
        let mut more = lock.clone();
        let lonely = ordin_install::Source::Repository(&snapshot, None)
            .resolve(&resolving(&asking(&["lonely"])))
            .unwrap()
            .lock;
        more.packages.extend(lonely.packages);
        more.packages.sort_by(|a, b| a.name.cmp(&b.name));

        let good = bytes(&lock);
        let unsealed = holding(&good);
        let not_a_lock = sealed(b"{}");
        let none: Vec<OwnedFd> = Vec::new();
        for (fds, wanted) in [
            (none, "a lock comes in one memfd".to_owned()),
            (
                vec![unsealed],
                "the memfd that holds the lock isn't sealed".to_owned(),
            ),
            (vec![not_a_lock], "the lock: ".to_owned()),
            (
                vec![sealed(&bytes(&unbound))],
                format!("the lock is for no snapshot, {here}"),
            ),
            (
                vec![sealed(&bytes(&short))],
                "the lock isn't an answer to the request: \
                 'lib', which web 1-1 requires, doesn't hold"
                    .to_owned(),
            ),
            (
                vec![sealed(&bytes(&more))],
                "the lock isn't an answer to the request: lonely 1-1 isn't a candidate".to_owned(),
            ),
        ] {
            let scratch_dir = scratch();
            let (mut verify, mut fetch, _) =
                candidated(&launcher, &ca, &server, scratch_dir.path(), pin, &ask);
            let lent: Vec<_> = fds.iter().map(AsFd::as_fd).collect();
            let why = failed(verify::relay(
                &mut verify,
                &mut fetch,
                None,
                &verify::Request::Check,
                &lent,
            ));
            assert!(why.starts_with(&wanted), "{why}");
            fetch.finish().unwrap();
        }

        // Before the candidates.
        let scratch_dir = scratch();
        let (mut verify, mut fetch) = opened(&launcher, &ca, &server, scratch_dir.path(), pin);
        let early = sealed(&good);
        let why = failed(verify::relay(
            &mut verify,
            &mut fetch,
            None,
            &verify::Request::Check,
            &[early.as_fd()],
        ));
        assert_eq!(why, "Check isn't asked once the state is given back");
        fetch.finish().unwrap();

        // Asked twice.
        let scratch_dir = scratch();
        let (mut verify, mut fetch, _) =
            candidated(&launcher, &ca, &server, scratch_dir.path(), pin, &ask);
        let first = sealed(&good);
        let answer = verify::relay(
            &mut verify,
            &mut fetch,
            None,
            &verify::Request::Check,
            &[first.as_fd()],
        )
        .unwrap();
        assert!(matches!(answer, verify::Answer::Checked(_)), "{answer:?}");
        let again = sealed(&good);
        let why = failed(verify::relay(
            &mut verify,
            &mut fetch,
            None,
            &verify::Request::Check,
            &[again.as_fd()],
        ));
        assert_eq!(why, "Check is asked after the check");
        fetch.finish().unwrap();
    }

    #[test]
    fn verify_finds_updates_in_the_updates_repository_as_resolving_does() {
        let Some(launcher) = launcher() else { return };
        let ca = Ca::new();
        let top = tempfile::tempdir().unwrap();
        let p = paired(top.path());
        let bases_server = Server::directory(&ca, &p.bases);
        let updates_server = Server::directory(&ca, &p.updates);
        let scratch = scratch();
        let mut fetch = fetch_helper(&launcher, &[&bases_server], &ca).unwrap();
        let mut updates_fetch = fetch_helper(&launcher, &[&updates_server], &ca).unwrap();
        let mut verify =
            verify_helper_with(&launcher, scratch.path(), p.bases_pin, Some(p.updates_pin))
                .unwrap();
        let mut relay = |request: &verify::Request, fds: &[BorrowedFd<'_>]| {
            verify::relay(
                &mut verify,
                &mut fetch,
                Some(&mut updates_fetch),
                request,
                fds,
            )
            .unwrap()
        };
        let answer = relay(&verify::Request::Open, &[]);
        let verify::Answer::Opened(verify::Opened {
            repository,
            updates: Some(updates),
        }) = answer
        else {
            panic!("the snapshots were answered with {answer:?}");
        };
        let outs: Vec<OwnedFd> = (0..2 * verify::MAX_STATE_FILES).map(|_| memfd()).collect();
        let lent: Vec<_> = outs.iter().map(AsFd::as_fd).collect();
        let given = relay(&verify::Request::State, &lent);
        assert!(
            matches!(
                &given,
                verify::Answer::State(verify::States {
                    updates: Some(_),
                    ..
                })
            ),
            "the state was answered with {given:?}"
        );
        let ask = asking(&["web"]);
        let candidates = memfd();
        relay(
            &verify::Request::Candidates(ask.clone()),
            &[candidates.as_fd()],
        );
        verify::seal(&candidates).unwrap();

        let states = tempfile::tempdir().unwrap();
        let sigstore = TrustedRoot::public_good().unwrap();
        let bases = direct(
            &p.bases,
            &states.path().join("bases"),
            p.bases_pin,
            &sigstore,
        );
        let elsewhere = direct(
            &p.updates,
            &states.path().join("updates"),
            p.updates_pin,
            &sigstore,
        );
        assert_eq!(
            (repository.snapshot.as_str(), repository.index),
            (bases.name(), bases.digest())
        );
        assert_eq!(
            (updates.snapshot.as_str(), updates.index),
            (elsewhere.name(), elsewhere.digest())
        );
        let out = memfd();
        let mut solver = solve_helper(&launcher).unwrap();
        let problem = problem(ask.clone(), &bases);
        solving(&mut solver, &problem, &[candidates.as_fd(), out.as_fd()]).unwrap();
        solver.finish().unwrap();
        verify::seal(&out).unwrap();
        let answer = relay(&verify::Request::Check, &[out.as_fd()]);
        drop(relay);
        verify.finish().unwrap();
        fetch.finish().unwrap();
        updates_fetch.finish().unwrap();
        let verify::Answer::Checked(checked) = answer else {
            panic!("the lock was answered with {answer:?}");
        };

        // As `ordin resolve --updates-repo` finds them.
        let resolved = ordin_install::Source::Repository(&bases, Some(&elsewhere))
            .resolve(&resolving(&ask))
            .unwrap();
        let found: Vec<(String, String, Digest, bool)> = checked
            .updates
            .iter()
            .map(|u| {
                let at = (u.name.clone(), u.version.clone(), u.package);
                (at.0, at.1, at.2, u.from_updates_repository)
            })
            .collect();
        let expected: Vec<(String, String, Digest, bool)> = resolved
            .updates
            .iter()
            .map(|u| {
                (
                    u.name.clone(),
                    u.version.to_string(),
                    u.package,
                    u.from_updates_repository,
                )
            })
            .collect();
        assert_eq!(found, expected);
        let listed: Vec<String> = found
            .iter()
            .map(|(name, version, _, there)| format!("{name} {version} {there}"))
            .collect();
        assert_eq!(
            listed,
            ["lib 1-1+u2 true", "lib 1-1+u1 false", "web 1-1+u1 true"]
        );
        // Each repository's trusted state is kept apart.
        for dir in [verify::STATE, verify::UPDATES_STATE] {
            let kept = fs::read_dir(scratch.path().join(dir)).unwrap();
            assert_ne!(kept.count(), 0, "{dir} should hold a verified state");
        }
        // And neither server was asked for a file only the other holds.
        let (in_bases, in_updates) = (paths(&p.bases), paths(&p.updates));
        for (server, own, other) in [
            (&bases_server, &in_bases, &in_updates),
            (&updates_server, &in_updates, &in_bases),
        ] {
            let asked: Vec<String> = server.requests().into_iter().map(|r| r.path).collect();
            assert!(!asked.is_empty());
            for path in asked {
                assert!(
                    own.contains(&path) || !other.contains(&path),
                    "{path} was asked of the wrong repository"
                );
            }
        }
    }

    #[test]
    fn verify_refuses_an_updates_repository_it_cant_trust() {
        let Some(launcher) = launcher() else { return };
        let ca = Ca::new();
        let top = tempfile::tempdir().unwrap();
        let p = paired(top.path());
        let bases_server = Server::directory(&ca, &p.bases);
        let updates_server = Server::directory(&ca, &p.updates);
        let failed = |result: Result<verify::Answer, Error>| match result {
            Err(Error::Failed(why)) => why,
            other => panic!("it should have failed, not {other:?}"),
        };

        // A pin that names no root of the updates repository.
        let scratch_dir = scratch();
        let mut fetch = fetch_helper(&launcher, &[&bases_server], &ca).unwrap();
        let mut updates_fetch = fetch_helper(&launcher, &[&updates_server], &ca).unwrap();
        let wrong: Digest = format!("sha256:{}", "0".repeat(64)).parse().unwrap();
        let mut verify =
            verify_helper_with(&launcher, scratch_dir.path(), p.bases_pin, Some(wrong)).unwrap();
        let why = failed(verify::relay(
            &mut verify,
            &mut fetch,
            Some(&mut updates_fetch),
            &verify::Request::Open,
            &[],
        ));
        assert!(why.starts_with("the updates repository: "), "{why}");
        fetch.finish().unwrap();
        updates_fetch.finish().unwrap();

        // An update whose signer the updates repository no longer grants
        // its name, though the bases' repository does.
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
        let scratch_dir = scratch();
        let mut fetch = fetch_helper(&launcher, &[&bases_server], &ca).unwrap();
        let mut updates_fetch = fetch_helper(&launcher, &[&updates_server], &ca).unwrap();
        let mut verify = verify_helper_with(
            &launcher,
            scratch_dir.path(),
            p.bases_pin,
            Some(p.updates_pin),
        )
        .unwrap();
        let mut relay = |request: &verify::Request, fds: &[BorrowedFd<'_>]| {
            verify::relay(
                &mut verify,
                &mut fetch,
                Some(&mut updates_fetch),
                request,
                fds,
            )
        };
        relay(&verify::Request::Open, &[]).unwrap();
        let outs: Vec<OwnedFd> = (0..2 * verify::MAX_STATE_FILES).map(|_| memfd()).collect();
        let lent: Vec<_> = outs.iter().map(AsFd::as_fd).collect();
        let given = relay(&verify::Request::State, &lent).unwrap();
        assert!(
            matches!(
                &given,
                verify::Answer::State(verify::States {
                    updates: Some(_),
                    ..
                })
            ),
            "the state was answered with {given:?}"
        );
        let ask = asking(&["web"]);
        let candidates = memfd();
        relay(
            &verify::Request::Candidates(ask.clone()),
            &[candidates.as_fd()],
        )
        .unwrap();
        let state = tempfile::tempdir().unwrap();
        let sigstore = TrustedRoot::public_good().unwrap();
        let bases = direct(&p.bases, state.path(), p.bases_pin, &sigstore);
        let lock = ordin_install::Source::Repository(&bases, None)
            .resolve(&resolving(&ask))
            .unwrap()
            .lock;
        let held = sealed(&lock.to_canonical_bytes().unwrap());
        let why = failed(relay(&verify::Request::Check, &[held.as_fd()]));
        assert!(why.starts_with("the updates repository: "), "{why}");
        assert!(why.contains("isn't granted \"lib\""), "{why}");
        drop(relay);
        fetch.finish().unwrap();
        updates_fetch.finish().unwrap();
    }

    /// The lock `ordin resolve` makes for `ask` against the repository in
    /// `repo`, whose root `pin` names, and the snapshot it is bound to.
    fn locked(repo: &Path, pin: Digest, ask: &verify::Ask) -> (ordin_plan::Lock, unpack::Bound) {
        let sigstore = TrustedRoot::public_good().unwrap();
        let state = tempfile::tempdir().unwrap();
        let snapshot = direct(repo, state.path(), pin, &sigstore);
        let request = resolving(ask);
        let reached = ordin_install::reachable(&snapshot, &request).unwrap();
        let mut lock = ordin_solve::solve(&reached.candidates, &request).unwrap();
        lock.snapshot = Some(ordin_plan::Snapshot {
            name: snapshot.name().to_owned(),
            index: snapshot.digest(),
        });
        let bound = unpack::Bound {
            snapshot: snapshot.name().to_owned(),
            index: snapshot.digest(),
        };
        (lock, bound)
    }

    /// An unpack helper writing into `scratch`, for the repository whose
    /// root `pin` names, bound to `bound`.
    fn unpack_helper(
        launcher: &Launcher,
        scratch: &Path,
        pin: Digest,
        bound: unpack::Bound,
    ) -> Result<Helper, Error> {
        let start = Start {
            protocol: PROTOCOL,
            role: unpack::ROLE.to_owned(),
            confinement: Confinement::WriteInto,
            limits: Limits::default(),
            fds: 1,
        };
        let dir = File::open(scratch).unwrap();
        let mut helper = launcher.start(&start, &[dir.as_fd()])?;
        let setup = unpack::Setup {
            repository: verify::Repository {
                pin,
                state: Vec::new(),
            },
            snapshot: bound,
            allow_stale: false,
            trusted_root: None,
        };
        helper.send(&setup, &[])?;
        Ok(helper)
    }

    /// Asks `unpack` `request` with `fds`, relaying its fetches to `fetch`.
    fn unpacked(
        unpack: &mut Helper,
        fetch: &mut Helper,
        request: &unpack::Request,
        fds: &[BorrowedFd<'_>],
    ) -> Result<unpack::Answer, Error> {
        ordin_helper_api::relay::<unpack::Answer, _, _>(unpack, fetch, None, request, fds)
    }

    /// The fs-verity digest of the one file of the fixture's package `name`.
    fn file_of(name: &str) -> Digest {
        let bytes = format!("{name} at level 0").into_bytes();
        crate::fixture::tree(name, &bytes)
            .entries()
            .iter()
            .find_map(|e| match &e.kind {
                ordin_tree::Kind::File(file) => Some(file.fsverity),
                _ => None,
            })
            .unwrap()
    }

    #[test]
    fn unpack_writes_a_plans_files_through_a_fetch_helper() {
        let Some(launcher) = launcher() else { return };
        let ca = Ca::new();
        let top = tempfile::tempdir().unwrap();
        let repo = top.path().join("repo");
        let pin = related(&repo);
        let server = Server::directory(&ca, &repo);
        let ask = asking(&["web"]);
        let (lock, bound) = locked(&repo, pin, &ask);
        let bytes = lock.to_canonical_bytes().unwrap();
        let scratch = scratch();
        let mut fetch = fetch_helper(&launcher, &[&server], &ca).unwrap();
        let mut unpack = unpack_helper(&launcher, scratch.path(), pin, bound.clone()).unwrap();
        let fd = sealed(&bytes);
        let answer = unpacked(
            &mut unpack,
            &mut fetch,
            &unpack::Request::Open(ask),
            &[fd.as_fd()],
        )
        .unwrap();
        let unpack::Answer::Opened(opened) = answer else {
            panic!("the snapshot was answered with {answer:?}");
        };
        assert_eq!(opened.repository.snapshot, bound.snapshot);
        assert_eq!(opened.repository.index, bound.index);
        assert_eq!(opened.lock, Digest::blake3(&bytes));
        let fetched_chunks = |scratch: &Path| {
            paths(&scratch.join("tmp"))
                .into_iter()
                .filter(|p| p.contains("chunks/"))
                .count()
        };
        for (n, chosen) in lock.packages.iter().enumerate() {
            let out = memfd();
            let request = unpack::Request::Package {
                manifest: chosen.manifest,
            };
            let answer = unpacked(&mut unpack, &mut fetch, &request, &[out.as_fd()]).unwrap();
            // Asking for a package ends the one before, whose chunks are
            // removed: only the files written stay.
            if n > 0 {
                assert_eq!(
                    fetched_chunks(scratch.path()),
                    0,
                    "{:?}",
                    paths(scratch.path())
                );
            }
            let unpack::Answer::Package(objects) = answer else {
                panic!("a package was answered with {answer:?}");
            };
            let written = contents(out);
            for object in &objects {
                let at = usize::try_from(object.offset).unwrap();
                let end = at + usize::try_from(object.length).unwrap();
                assert_eq!(Digest::blake3(&written[at..end]), object.digest);
            }
            assert_eq!(objects[0].kind, unpack::ObjectKind::Manifest);
            assert_eq!(objects[0].digest, chosen.manifest);
            let file = file_of(chosen.name.as_str());
            let list = sealed(&unpack::list(&[file]));
            let request = unpack::Request::Files {
                manifest: chosen.manifest,
            };
            let answer = unpacked(&mut unpack, &mut fetch, &request, &[list.as_fd()]).unwrap();
            assert_ne!(fetched_chunks(scratch.path()), 0, "its chunks were fetched");
            let size = format!("{} at level 0", chosen.name).len() as u64;
            assert_eq!(
                answer,
                unpack::Answer::Written(unpack::Written {
                    files: 1,
                    bytes: size
                })
            );
        }
        unpack.finish().unwrap();
        fetch.finish().unwrap();
        // Each file is the helper's own, kept from everyone else, for
        // ordind to take in; and nothing fetched is left.
        let files = scratch.path().join(unpack::FILES);
        let names: BTreeSet<String> = paths(&files);
        let expected: BTreeSet<String> = lock
            .packages
            .iter()
            .map(|p| unpack::file_name(&file_of(p.name.as_str())))
            .collect();
        assert_eq!(names, expected);
        for chosen in &lock.packages {
            let at = files.join(unpack::file_name(&file_of(chosen.name.as_str())));
            assert_eq!(
                fs::read(&at).unwrap(),
                format!("{} at level 0", chosen.name).into_bytes()
            );
            let stat = rustix::fs::stat(&at).unwrap();
            assert_eq!(stat.st_mode & 0o7777, 0o600);
            if rustix::process::geteuid().is_root() {
                assert_eq!(stat.st_uid, nobody().0);
            }
        }
        let left = fs::read_dir(scratch.path().join("tmp")).unwrap();
        assert_eq!(left.count(), 0, "nothing fetched should be left");
    }

    #[test]
    fn unpack_refuses_a_snapshot_that_isnt_the_plans_and_a_chunk_that_isnt_its_name() {
        let Some(launcher) = launcher() else { return };
        let ca = Ca::new();
        let top = tempfile::tempdir().unwrap();
        let repo = top.path().join("repo");
        let pin = related(&repo);
        let server = Server::directory(&ca, &repo);
        let ask = asking(&["web"]);
        let (lock, bound) = locked(&repo, pin, &ask);
        let bytes = lock.to_canonical_bytes().unwrap();
        // Another snapshot than the plan's.
        let other = unpack::Bound {
            snapshot: "20000101T000000Z".to_owned(),
            index: bound.index,
        };
        let scratch_dir = scratch();
        let mut fetch = fetch_helper(&launcher, &[&server], &ca).unwrap();
        let mut unpack = unpack_helper(&launcher, scratch_dir.path(), pin, other).unwrap();
        let fd = sealed(&bytes);
        let Err(Error::Failed(why)) = unpacked(
            &mut unpack,
            &mut fetch,
            &unpack::Request::Open(ask.clone()),
            &[fd.as_fd()],
        ) else {
            panic!("a snapshot that isn't the plan's should be refused");
        };
        assert!(why.ends_with(": plan again"), "{why}");
        fetch.finish().unwrap();

        // Every chunk on the mirror holds another's frame: the fetch helper
        // passes the mirror over, and nothing is written.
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
        let scratch_dir = scratch();
        let mut fetch = fetch_helper(&launcher, &[&server], &ca).unwrap();
        let mut unpack = unpack_helper(&launcher, scratch_dir.path(), pin, bound).unwrap();
        let fd = sealed(&bytes);
        let request = unpack::Request::Open(ask);
        unpacked(&mut unpack, &mut fetch, &request, &[fd.as_fd()]).unwrap();
        let web = lock
            .packages
            .iter()
            .find(|p| p.name.as_str() == "web")
            .unwrap();
        let out = memfd();
        let request = unpack::Request::Package {
            manifest: web.manifest,
        };
        unpacked(&mut unpack, &mut fetch, &request, &[out.as_fd()]).unwrap();
        let list = sealed(&unpack::list(&[file_of("web")]));
        let request = unpack::Request::Files {
            manifest: web.manifest,
        };
        let Err(Error::Failed(why)) = unpacked(&mut unpack, &mut fetch, &request, &[list.as_fd()])
        else {
            panic!("a chunk that isn't what its name says should be refused");
        };
        // By the fetch helper, which checks each chunk before handing it on.
        assert!(why.contains("chunks/blake3/"), "{why}");
        assert!(
            why.contains("isn't the chunk its name says: it isn't the chunk blake3:"),
            "{why}"
        );
        fetch.finish().unwrap();
        let files = scratch_dir.path().join(unpack::FILES);
        let written = if files.exists() {
            paths(&files).len()
        } else {
            0
        };
        assert_eq!(written, 0, "nothing should be written from a bad chunk");
    }
}
