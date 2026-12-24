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
    use std::io::Write;
    use std::io::{Read, Seek, SeekFrom};
    use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
    use std::path::{Path, PathBuf};
    use std::sync::OnceLock;
    use std::time::Duration;

    use crate::server::{Ca, Reply, Server};
    use jiff::Timestamp;
    use ordin_core::Digest;
    use ordin_helper_api::fetch::{self, Answer, Login, Request, Setup};
    use ordin_helper_api::{Confinement, Error, Helper, Launcher, Limits, PROTOCOL, Start, verify};
    use ordin_repo::grants::{Grants, Namespace};
    use ordin_repo::{
        Freshness, InitKeys, Lifetimes, LocalDir, OfflineKeys, RoleKey, RootPin, Snapshot, init,
    };
    use ordin_sign::{SecretKey, TrustedRoot};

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

    /// A repository with no packages, made as `ordin repo init` makes one
    /// in `dir`, and the pin of its first root.
    fn repository(dir: &Path) -> Digest {
        let role = || RoleKey::new(SecretKey::generate().unwrap());
        let keys = InitKeys {
            root: OfflineKeys::one(role()),
            targets: OfflineKeys::one(role()),
            index: role(),
            snapshot: role(),
            timestamp: role(),
        };
        let signer = SecretKey::generate().unwrap();
        let grants = Grants::new(vec![Namespace {
            name: "all".to_owned(),
            provides: vec!["*".to_owned()],
            keys: vec![signer.public_key()],
            identities: Vec::new(),
        }])
        .unwrap();
        fs::create_dir(dir).unwrap();
        let mut out = LocalDir::create(dir).unwrap();
        init(
            &mut out,
            &keys,
            &grants,
            Timestamp::now(),
            &Lifetimes::default(),
        )
        .unwrap();
        let root = fs::read(dir.join("metadata/1.root.json")).unwrap();
        RootPin::of(&root).to_string().parse().unwrap()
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
            repository: verify::Repository { pin },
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
        let answer = verify::relay(&mut verify, &mut fetch, &verify::Request::Open).unwrap();
        let verify::Answer::Opened(opened) = answer else {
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
            verify::relay(&mut verify, &mut fetch, &verify::Request::Open)
        else {
            panic!("a root the pin doesn't name should be refused");
        };
        assert!(why.contains("is the pinned root"), "{why}");
        fetch.finish().unwrap();
    }
}
