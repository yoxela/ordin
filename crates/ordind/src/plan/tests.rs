// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! `make`, with helpers that answer as their roles would, from a script,
//! and remember what they were handed.

use std::collections::{BTreeSet, VecDeque};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::sync::{Arc, MutexGuard};

use ordin_core::{Algorithm, Arch};
use ordin_helper_api::Error;
use ordin_helper_api::verify::{Checked, Signed, Update};
use ordin_plan::{Package, Policy};
use serde::Serialize;
use serde_json::Value;

use super::*;
use crate::helpers::Started;

const PIN: &str = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const UPDATES_PIN: &str = "sha256:fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";
const NOW: i64 = 1_800_000_000;

fn me() -> u32 {
    rustix::process::geteuid().as_raw()
}

fn chmod(path: &Path, mode: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

fn package(name: &str, version: &str) -> Package {
    Package {
        name: name.parse().unwrap(),
        version: version.parse().unwrap(),
        arch: Arch::Noarch,
        manifest: Digest::blake3(format!("{name} {version}").as_bytes()),
        facets: ["runtime".parse().unwrap()].into(),
    }
}

/// A lock of `request`, installing `packages`, from `snapshot`.
fn lock(request: &[&str], packages: &[(&str, &str)], snapshot: Option<Snapshot>) -> Lock {
    Lock {
        arch: Arch::X86_64,
        request: request.iter().map(|r| r.parse().unwrap()).collect(),
        snapshot,
        policy: Policy::default(),
        packages: packages.iter().map(|(n, v)| package(n, v)).collect(),
        choices: Vec::new(),
        soft: Vec::new(),
    }
}

/// The signatures the fake verify helper finds of the package whose
/// manifest is `manifest`: two, sorted.
pub(crate) fn signatures_of(manifest: Digest) -> Vec<Digest> {
    let mut digests: Vec<Digest> = ["signature", "bundle"]
        .iter()
        .map(|kind| Digest::blake3(format!("the {kind} of {manifest}").as_bytes()))
        .collect();
    digests.sort();
    digests
}

/// A SHA-256 digest, for `of`.
fn sha256(of: &[u8]) -> Digest {
    Digest::new(Algorithm::Sha256, *Digest::blake3(of).bytes())
}

fn current(name: &str, version: u64) -> Current {
    Current {
        snapshot: name.to_owned(),
        index: sha256(name.as_bytes()),
        versions: verify::Versions {
            root: 1,
            targets: version,
            snapshot: version,
            timestamp: version,
        },
        stale: Vec::new(),
        passed_over: Vec::new(),
    }
}

/// A helper started: its role, how it was confined, as whom, and how
/// many descriptors it was handed.
type HelperStart = (String, Confinement, Option<(u32, u32)>, usize);

/// What the helpers are to answer, and what they were handed.
#[derive(Debug)]
struct World {
    // The script.
    opened: Current,
    opened_updates: Option<Current>,
    /// Whether the verify helper asks the fetch helper for its mirrors
    /// before it answers that it opened the snapshot.
    asks_mirrors: bool,
    state: Vec<(String, Vec<u8>)>,
    updates_state: Option<Vec<(String, Vec<u8>)>>,
    /// The length the verify helper says of the first state file, if not
    /// its own.
    state_length: Option<u64>,
    /// The state files the verify helper says it gave back, if not those
    /// it wrote.
    state_files: Option<Vec<StateFile>>,
    /// The question the verify helper answers with the wrong kind of
    /// answer: `open`, `state`, `candidates` or `check`.
    wrong: Option<&'static str>,
    candidates: Vec<u8>,
    solved: Result<Lock, String>,
    /// The length the solve helper says, if not its own.
    solved_length: Option<u64>,
    /// The lock the verify helper says it checked, if not the one handed.
    checked: Option<Digest>,
    signer: String,
    /// What the verify helper says it checked, if not each package of the
    /// lock with [`signatures_of`] its manifest.
    checked_packages: Option<Vec<Signed>>,
    updates: Vec<Update>,
    /// Roles whose helper fails as it starts.
    failing: Vec<&'static str>,
    // What happened.
    starts: Vec<HelperStart>,
    /// How long each helper was given.
    times: Vec<std::time::Duration>,
    verify_setup: Option<verify::Setup>,
    handed_state: Vec<Vec<u8>>,
    fetch_setups: Vec<(fetch::Setup, usize)>,
    asked: Option<verify::Ask>,
    problem: Option<solve::Problem>,
    installed: Vec<u8>,
    sealed: Vec<bool>,
}

impl World {
    fn new() -> Self {
        Self {
            opened: current("20261226T000000Z", 3),
            opened_updates: None,
            asks_mirrors: false,
            state: vec![
                ("root.json".to_owned(), b"{\"root\":1}".to_vec()),
                ("timestamp.json".to_owned(), b"{\"timestamp\":3}".to_vec()),
            ],
            updates_state: None,
            state_length: None,
            state_files: None,
            wrong: None,
            candidates: b"[]".to_vec(),
            solved: Err("not scripted".to_owned()),
            solved_length: None,
            checked: None,
            signer: "release".to_owned(),
            checked_packages: None,
            updates: Vec::new(),
            failing: Vec::new(),
            starts: Vec::new(),
            times: Vec::new(),
            verify_setup: None,
            handed_state: Vec::new(),
            fetch_setups: Vec::new(),
            asked: None,
            problem: None,
            installed: Vec::new(),
            sealed: Vec::new(),
        }
    }
}

/// Helpers that answer from a shared [`World`].
#[derive(Clone, Debug)]
pub(crate) struct Fakes(Arc<Mutex<World>>);

impl Fakes {
    /// Helpers that open snapshot `20261226T000000Z` and find the lock of
    /// `app` and `nginx`, which installs `libc` too, from it.
    pub(crate) fn scripted() -> Self {
        let mut world = World::new();
        let snapshot = snapshot(&world.opened);
        world.solved = Ok(lock(
            &["app", "nginx"],
            &[("app", "1.0-1"), ("libc", "2.0-1"), ("nginx", "1.2-1")],
            Some(snapshot),
        ));
        Self(Arc::new(Mutex::new(world)))
    }

    /// These helpers, but `role`'s fails as it starts.
    pub(crate) fn refusing(self, role: &'static str) -> Self {
        self.world().failing.push(role);
        self
    }

    fn world(&self) -> MutexGuard<'_, World> {
        self.0.lock().unwrap()
    }
}

/// What a fake helper sends back for one message, if anything.
type Reply = Option<Result<Value, Error>>;

/// A helper started: each message is answered at once by `answer`.
struct Scripted {
    fakes: Fakes,
    role: String,
    setup: bool,
    replies: VecDeque<Result<Value, Error>>,
}

fn reply<T: Serialize>(value: &T) -> Reply {
    Some(Ok(serde_json::to_value(value).unwrap()))
}

fn len(bytes: &[u8]) -> u64 {
    u64::try_from(bytes.len()).unwrap()
}

fn bytes_of(fd: &OwnedFd) -> Vec<u8> {
    let file = File::from(fd.try_clone().unwrap());
    let mut bytes = Vec::new();
    let mut at = 0;
    loop {
        let mut chunk = [0; 4096];
        let n = file.read_at(&mut chunk, at).unwrap();
        if n == 0 {
            return bytes;
        }
        bytes.extend_from_slice(&chunk[..n]);
        at += len(&chunk[..n]);
    }
}

fn write_to(fd: &OwnedFd, bytes: &[u8]) {
    File::from(fd.try_clone().unwrap())
        .write_all(bytes)
        .unwrap();
}

fn sealed(fd: &OwnedFd) -> bool {
    verify::sealed(fd.as_fd()).unwrap()
}

impl Scripted {
    fn verify(&self, world: &mut World, message: Value, fds: &[OwnedFd]) -> Reply {
        let request: verify::Request = serde_json::from_value(message).unwrap();
        let question = match &request {
            verify::Request::Open | verify::Request::Fetched(_) => "open",
            verify::Request::State => "state",
            verify::Request::Candidates(_) => "candidates",
            verify::Request::Check => "check",
        };
        if world.wrong == Some(question) {
            let candidates = verify::Answer::Candidates(verify::Candidates {
                count: 0,
                length: 0,
            });
            return if question == "candidates" {
                reply(&verify::Answer::Opened(verify::Opened {
                    repository: world.opened.clone(),
                    updates: None,
                }))
            } else {
                reply(&candidates)
            };
        }
        match request {
            verify::Request::Open if world.asks_mirrors => {
                reply(&verify::Answer::Fetch(fetch::Request::Mirrors))
            }
            verify::Request::Open | verify::Request::Fetched(_) => {
                reply(&verify::Answer::Opened(verify::Opened {
                    repository: world.opened.clone(),
                    updates: world.opened_updates.clone(),
                }))
            }
            verify::Request::State => {
                let give = |files: &[(String, Vec<u8>)], fds: &[OwnedFd]| {
                    files
                        .iter()
                        .zip(fds)
                        .map(|((name, bytes), fd)| {
                            write_to(fd, bytes);
                            StateFile {
                                name: name.clone(),
                                length: len(bytes),
                            }
                        })
                        .collect::<Vec<_>>()
                };
                let mut repository = give(&world.state, &fds[..MAX_STATE_FILES]);
                if let (Some(length), Some(first)) = (world.state_length, repository.first_mut()) {
                    first.length = length;
                }
                if let Some(files) = &world.state_files {
                    repository.clone_from(files);
                }
                let updates = world
                    .updates_state
                    .clone()
                    .map(|files| give(&files, &fds[MAX_STATE_FILES..]));
                reply(&verify::Answer::State(verify::States {
                    repository,
                    updates,
                }))
            }
            verify::Request::Candidates(ask) => {
                world.asked = Some(ask);
                write_to(&fds[0], &world.candidates);
                reply(&verify::Answer::Candidates(verify::Candidates {
                    count: 0,
                    length: len(&world.candidates),
                }))
            }
            verify::Request::Check => {
                world.sealed.push(sealed(&fds[0]));
                let lock = world
                    .checked
                    .unwrap_or_else(|| Digest::blake3(&bytes_of(&fds[0])));
                let packages = match (&world.checked_packages, &world.solved) {
                    (Some(packages), _) => packages.clone(),
                    (None, Ok(l)) => l
                        .packages
                        .iter()
                        .map(|p| Signed {
                            manifest: p.manifest,
                            signer: world.signer.clone(),
                            signatures: signatures_of(p.manifest),
                        })
                        .collect(),
                    (None, Err(_)) => Vec::new(),
                };
                reply(&verify::Answer::Checked(Checked {
                    lock,
                    packages,
                    updates: world.updates.clone(),
                }))
            }
        }
    }

    fn fetch(message: Value) -> Reply {
        let request: fetch::Request = serde_json::from_value(message).unwrap();
        assert_eq!(request, fetch::Request::Mirrors);
        reply(&fetch::Answer::Mirrors(vec![
            "https://example.org/r/".to_owned(),
        ]))
    }

    fn solve(world: &mut World, message: Value, fds: &[OwnedFd]) -> Reply {
        let solve::Request::Solve(problem) = serde_json::from_value(message).unwrap();
        world.problem = Some(problem);
        world.sealed.extend([sealed(&fds[0]), sealed(&fds[2])]);
        assert_eq!(bytes_of(&fds[0]), world.candidates);
        world.installed = bytes_of(&fds[2]);
        let (bytes, unmet) = match &world.solved {
            Ok(lock) => (lock.to_canonical_bytes().unwrap(), false),
            Err(why) => (why.clone().into_bytes(), true),
        };
        write_to(&fds[1], &bytes);
        let length = world.solved_length.unwrap_or(len(&bytes));
        if unmet {
            reply(&solve::Answer::Unmet { length })
        } else {
            reply(&solve::Answer::Solved { length })
        }
    }
}

impl Started for Scripted {
    fn send_value(&mut self, value: &Value, fds: &[BorrowedFd<'_>]) -> Result<(), Error> {
        let fds: Vec<OwnedFd> = fds
            .iter()
            .map(|f| f.try_clone_to_owned().unwrap())
            .collect();
        let fakes = self.fakes.clone();
        let mut world = fakes.world();
        if !self.setup {
            self.setup = true;
            match self.role.as_str() {
                verify::ROLE => {
                    world.verify_setup = Some(serde_json::from_value(value.clone()).unwrap());
                    world.handed_state = fds.iter().map(bytes_of).collect();
                    world.sealed.extend(fds.iter().map(sealed));
                    return Ok(());
                }
                fetch::ROLE => {
                    let setup = serde_json::from_value(value.clone()).unwrap();
                    world.fetch_setups.push((setup, fds.len()));
                    return Ok(());
                }
                _ => {}
            }
        }
        let answer = match self.role.as_str() {
            verify::ROLE => self.verify(&mut world, value.clone(), &fds),
            fetch::ROLE => Self::fetch(value.clone()),
            _ => Self::solve(&mut world, value.clone(), &fds),
        };
        self.replies.extend(answer);
        Ok(())
    }

    fn recv_value(&mut self, _max_fds: usize) -> Result<(Value, Vec<OwnedFd>), Error> {
        match self.replies.pop_front() {
            Some(Ok(value)) => Ok((value, Vec::new())),
            Some(Err(e)) => Err(e),
            None => Err(Error::Closed),
        }
    }

    fn finish(self: Box<Self>) -> Result<(), Error> {
        Ok(())
    }
}

impl Roles for Fakes {
    fn start(
        &self,
        user: Option<(u32, u32)>,
        start: &Start,
        fds: &[BorrowedFd<'_>],
        time: std::time::Duration,
    ) -> Result<Box<dyn Started>, Error> {
        let mut world = self.world();
        world.times.push(time);
        assert_eq!(start.protocol, PROTOCOL);
        assert_eq!(start.limits, Limits::default());
        assert_eq!(usize::try_from(start.fds).unwrap(), fds.len());
        world.starts.push((
            start.role.clone(),
            start.confinement.clone(),
            user,
            fds.len(),
        ));
        if world.failing.contains(&start.role.as_str()) {
            return Err(Error::Refused("no sandbox here".to_owned()));
        }
        Ok(Box::new(Scripted {
            fakes: self.clone(),
            role: start.role.clone(),
            setup: false,
            replies: VecDeque::new(),
        }))
    }
}

/// A system whose current generation installs `app` 1.0-1, by request,
/// and `libc`, with `repository` as its repository.toml.
struct System {
    dir: tempfile::TempDir,
    fakes: Fakes,
}

/// A repository.toml naming a repository and a mirror.
pub(crate) fn plain() -> String {
    format!(
        "url = \"https://example.org/r/\"\npin = \"{PIN}\"\nmirrors = [\"https://cache.example.org:9443/r/\"]\n"
    )
}

fn with_updates() -> String {
    format!(
        "{}\n[updates]\nurl = \"https://example.org/u/\"\npin = \"{UPDATES_PIN}\"\n",
        plain()
    )
}

impl System {
    fn new(repository: &str) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        fs::create_dir_all(root.join("etc/ordin")).unwrap();
        fs::create_dir_all(root.join("var/lib")).unwrap();
        let file = root.join("etc/ordin/repository.toml");
        fs::write(&file, repository).unwrap();
        chmod(&file, 0o644);
        let passwd = root.join("etc/passwd");
        fs::write(
            &passwd,
            "root:x:0:0::/root:/bin/sh\nordin-helper:x:990:991::/:/usr/sbin/nologin\n",
        )
        .unwrap();
        chmod(&passwd, 0o644);
        let store = Store::create(&root.join(STORE), Verity::WhereSupported).unwrap();
        let installed = lock(&["app"], &[("app", "1.0-1"), ("libc", "2.0-1")], None);
        store.new_generation(&installed, None, None).unwrap();
        store.set_ref(RefName::Current, 1).unwrap();
        Self {
            dir,
            fakes: Fakes::scripted(),
        }
    }

    fn root(&self) -> &Path {
        self.dir.path()
    }

    fn world(&self) -> MutexGuard<'_, World> {
        self.fakes.world()
    }

    fn plan(&self, of: &ordin_api::Plan) -> Result<Made, RpcError> {
        make(&self.fakes, self.root(), me(), of, NOW)
    }

    fn kept(&self, pin: &str) -> Option<crate::trusted::State> {
        let top = Dir::root(self.root(), me()).unwrap();
        Trusted::open(&top, me())
            .unwrap()
            .load(&pin.parse().unwrap())
            .unwrap()
    }

    fn fails(&self, of: &ordin_api::Plan, kind: ErrorKind, has: &str) {
        let e = self.plan(of).unwrap_err();
        assert_eq!(e.code, kind.code(), "{e:?}");
        assert!(
            e.message.contains(has),
            "{:?} should say {has:?}",
            e.message
        );
    }
}

fn install(names: &[&str]) -> ordin_api::Plan {
    ordin_api::Plan::Install(names.iter().map(|n| (*n).to_owned()).collect())
}

fn names(list: &[&str]) -> Vec<PackageName> {
    list.iter().map(|n| n.parse().unwrap()).collect()
}

fn contents_of(file: &File) -> Vec<u8> {
    let mut bytes = Vec::new();
    let mut file = file;
    file.read_to_end(&mut bytes).unwrap();
    bytes
}

/// Whom the helpers should run as.
fn helpers_user() -> Option<(u32, u32)> {
    (me() == 0).then_some((990, 991))
}

#[test]
fn a_plan_is_the_lock_the_helpers_found_and_checked_bound_to_what_it_starts_from() {
    let system = System::new(&plain());
    system.world().asks_mirrors = true;
    let made = system.plan(&install(&["nginx", "nginx"])).unwrap();
    let world = system.world();

    // What it is.
    let plan = &made.plan;
    assert_eq!(made.digest, plan.digest().unwrap());
    assert_eq!(made.planned.digest, made.digest);
    // Its keys sorted and nothing between them, as canonical JSON has it.
    let (again, digest) =
        Plan::from_bytes(&serde_json::to_vec(&made.planned.plan).unwrap()).unwrap();
    assert_eq!((&again, digest), (plan, made.digest));
    assert_eq!(
        plan.request,
        Request::Install(vec!["nginx".parse().unwrap()])
    );
    assert_eq!(plan.scope, Scope::System);
    assert_eq!(plan.from.generation, 1);
    let store = Store::open(&system.root().join(STORE), Verity::WhereSupported).unwrap();
    let (r, record) = store.read_ref(RefName::Current).unwrap().unwrap();
    assert_eq!((plan.from.digest, plan.from.lock), (r.digest, record.lock));
    assert_eq!(Ok(&plan.lock), world.solved.as_ref());
    let changed: Vec<&str> = plan.changes.iter().map(|c| c.name.as_str()).collect();
    assert_eq!(changed, ["nginx"]);
    assert_eq!(plan.repository.url, "https://example.org/r/");
    assert_eq!(plan.repository.snapshot, snapshot(&world.opened));
    assert_eq!(plan.repository.versions, versions(&world.opened.versions));
    assert_eq!(plan.updates, None);
    assert_eq!(plan.expires, NOW + LIFETIME);
    assert_eq!(made.planned.signers.len(), 3);
    assert!(made.planned.signers.iter().all(|s| s.signer == "release"));
    // Each package's signatures, as the verify helper found them.
    let signed: BTreeMap<Digest, BTreeSet<Digest>> = plan
        .lock
        .packages
        .iter()
        .map(|p| (p.manifest, signatures_of(p.manifest).into_iter().collect()))
        .collect();
    assert_eq!(plan.signatures, signed);
    assert!(plan.signatures.values().all(|s| s.len() == 2));
    assert!(made.planned.updates.is_empty());
    assert!(made.planned.passed_over.is_empty());

    // How the helpers ran, and what they were handed.
    let kinds: Vec<(&str, usize)> = world
        .starts
        .iter()
        .map(|(role, _, _, fds)| (role.as_str(), *fds))
        .collect();
    assert_eq!(kinds, [("verify", 1), ("fetch", 0), ("solve", 0)]);
    // Each as long as a helper may take by default.
    assert_eq!(world.times, [ordin_helper_api::TIME_LIMIT; 3]);
    assert!(world.starts.iter().all(|s| s.2 == helpers_user()));
    assert_eq!(world.starts[0].1, Confinement::WriteInto);
    let Confinement::Network { ports, read } = &world.starts[1].1 else {
        panic!("the fetch helper should have the network");
    };
    assert_eq!(ports, &[443, 9443]);
    let mut wanted = fetch::name_lookup_files();
    wanted.extend(fetch::trust_store_file());
    assert_eq!(read, &wanted);
    assert_eq!(world.starts[2].1, Confinement::Compute);
    let setup = world.verify_setup.as_ref().unwrap();
    assert_eq!(setup.repository.pin.to_string(), PIN);
    assert!(setup.repository.state.is_empty(), "nothing was kept yet");
    assert_eq!(setup.updates, None);
    assert!(!setup.allow_stale);
    assert_eq!(setup.trusted_root, None);
    assert_eq!(
        world.fetch_setups,
        [(
            fetch::Setup {
                mirrors: vec![
                    "https://example.org/r/".to_owned(),
                    "https://cache.example.org:9443/r/".to_owned()
                ],
                roots: None,
                login: None,
            },
            0
        )]
    );
    let asked = world.asked.as_ref().unwrap();
    assert_eq!(asked.requires, ["app", "nginx"]);
    assert_eq!(asked.arch, Arch::X86_64);
    let problem = world.problem.as_ref().unwrap();
    assert_eq!(&problem.ask, asked);
    assert_eq!(problem.snapshot.name, world.opened.snapshot);
    assert_eq!(problem.snapshot.index, world.opened.index);
    assert!(problem.free.is_empty());
    let installed = store.generation(1).unwrap().0;
    let installed = ordin_compose::read_lock(&store, &installed.lock).unwrap();
    assert_eq!(world.installed, installed.to_canonical_bytes().unwrap());
    // The candidates and the installed lock reach the solver sealed, and
    // so does the lock the verify helper checks.
    assert_eq!(world.sealed, [true, true, true]);
    drop(world);

    // The state the refresh left is kept, with its versions.
    let kept = system.kept(PIN).unwrap();
    let files: Vec<(String, Vec<u8>)> = kept
        .files
        .iter()
        .map(|(n, f)| (n.clone(), contents_of(f)))
        .collect();
    assert_eq!(files, system.world().state);
    assert_eq!(kept.versions, system.world().opened.versions);
}

#[test]
fn the_kept_state_is_handed_in_sealed_and_never_goes_back() {
    let system = System::new(&plain());
    system.plan(&install(&["nginx"])).unwrap();
    {
        let mut world = system.world();
        world.sealed.clear();
        world.opened.versions.timestamp = 4;
        world.state[1].1 = b"{\"timestamp\":4}".to_vec();
    }
    system.plan(&install(&["nginx"])).unwrap();
    {
        let world = system.world();
        let setup = world.verify_setup.as_ref().unwrap();
        assert_eq!(setup.repository.state, ["root.json", "timestamp.json"]);
        assert_eq!(
            world.handed_state,
            [b"{\"root\":1}".to_vec(), b"{\"timestamp\":3}".to_vec()]
        );
        assert_eq!(world.sealed[..2], [true, true]);
    }
    assert_eq!(system.kept(PIN).unwrap().versions.timestamp, 4);

    // A refresh that went back is refused, and nothing is kept.
    for role in ["targets", "snapshot", "timestamp"] {
        let mut world = system.world();
        world.opened.versions = verify::Versions {
            root: 1,
            targets: 4,
            snapshot: 4,
            timestamp: 4,
        };
        match role {
            "targets" => world.opened.versions.targets = 2,
            "snapshot" => world.opened.versions.snapshot = 2,
            _ => world.opened.versions.timestamp = 3,
        }
        drop(world);
        system.fails(
            &install(&["nginx"]),
            ErrorKind::RolledBack,
            &format!("{role} metadata went back"),
        );
    }
    let kept = system.kept(PIN).unwrap();
    assert_eq!(kept.versions.timestamp, 4);
    assert_eq!(contents_of(&kept.files[1].1), b"{\"timestamp\":4}");
}

#[test]
fn an_updates_repository_has_a_fetch_helper_of_its_own_and_a_state_kept_apart() {
    let system = System::new(&with_updates());
    {
        let mut world = system.world();
        let mut opened = current("20261225T120000Z", 7);
        opened.passed_over = vec![verify::PassedOver {
            mirror: "https://example.org/u/".to_owned(),
            why: "it was\x1b[2J late".to_owned(),
        }];
        world.opened_updates = Some(opened);
        world.updates_state = Some(vec![("root.json".to_owned(), b"{\"u\":1}".to_vec())]);
        world.updates = vec![Update {
            name: "app".to_owned(),
            version: "1.0-1+u1".to_owned(),
            package: Digest::blake3(b"app update"),
            from_updates_repository: true,
        }];
    }
    let made = system.plan(&ordin_api::Plan::Update(Vec::new())).unwrap();
    let world = system.world();
    let roles: Vec<&str> = world.starts.iter().map(|s| s.0.as_str()).collect();
    assert_eq!(roles, ["verify", "fetch", "fetch", "solve"]);
    let Confinement::Network { ports, .. } = &world.starts[2].1 else {
        panic!("the updates' fetch helper should have the network");
    };
    assert_eq!(ports, &[443]);
    assert_eq!(world.fetch_setups[1].0.mirrors, ["https://example.org/u/"]);
    assert_eq!(world.fetch_setups[1].0.login, None);
    let setup = world.verify_setup.as_ref().unwrap();
    assert_eq!(setup.updates.as_ref().unwrap().pin.to_string(), UPDATES_PIN);
    let problem = world.problem.as_ref().unwrap();
    assert_eq!(
        problem.free,
        names(&["app", "libc"]).into_iter().collect::<BTreeSet<_>>()
    );
    let updates = made.plan.updates.as_ref().unwrap();
    assert_eq!(updates.url, "https://example.org/u/");
    assert_eq!(updates.versions.timestamp, 7);
    assert_eq!(made.planned.updates.len(), 1);
    assert_eq!(made.planned.updates[0].name.as_str(), "app");
    assert!(made.planned.updates[0].from_updates_repository);
    assert_eq!(made.planned.passed_over.len(), 1);
    assert_eq!(made.planned.passed_over[0].why, "it was\u{fffd}[2J late");
    drop(world);
    let kept = system.kept(UPDATES_PIN).unwrap();
    assert_eq!(kept.versions.timestamp, 7);
    assert_eq!(contents_of(&kept.files[0].1), b"{\"u\":1}");
    assert_eq!(system.kept(PIN).unwrap().versions.timestamp, 3);
}

#[test]
fn what_cant_be_asked_or_met_is_refused_saying_why() {
    let system = System::new(&plain());
    system.fails(
        &install(&["nginx ("]),
        ErrorKind::InvalidParams,
        "isn't a dependency expression",
    );
    system.fails(
        &install(&[]),
        ErrorKind::InvalidParams,
        "needs something to install",
    );
    system.fails(
        &ordin_api::Plan::Remove(names(&["zsh"])),
        ErrorKind::NotInstalled,
        "not installed: zsh",
    );
    system.fails(
        &ordin_api::Plan::Update(names(&["zsh"])),
        ErrorKind::NotInstalled,
        "not installed: zsh",
    );
    system.world().solved = Err("nothing provides \x1b[31mzsh\nat all".to_owned());
    let e = system.plan(&install(&["zsh"])).unwrap_err();
    assert_eq!(e.code, ErrorKind::Unsolvable.code());
    assert_eq!(e.message, "nothing provides \u{fffd}[31mzsh\nat all");
    assert!(
        system.kept(PIN).is_some(),
        "the refresh is kept all the same"
    );
}

#[test]
fn a_package_removed_that_is_still_needed_is_named() {
    let system = System::new(&plain());
    let snapshot = snapshot(&system.world().opened);
    // What removing app leaves: libc only, which nothing asked to remove.
    system.world().solved = Ok(lock(&[], &[("libc", "2.0-1")], Some(snapshot.clone())));
    let made = system
        .plan(&ordin_api::Plan::Remove(names(&["app"])))
        .unwrap();
    assert_eq!(
        made.plan.request,
        Request::Remove(names(&["app"]).into_iter().collect())
    );
    assert_eq!(
        system.world().asked.as_ref().unwrap().requires,
        Vec::<String>::new()
    );
    let removed: Vec<_> = made
        .plan
        .changes
        .iter()
        .filter(|c| c.to.is_none())
        .collect();
    assert_eq!(removed.len(), 1);
    // Something still needs libc.
    system.world().solved = Ok(lock(
        &["app"],
        &[("app", "1.0-1"), ("libc", "2.0-1")],
        Some(snapshot),
    ));
    system.fails(
        &ordin_api::Plan::Remove(names(&["libc", "app"])),
        ErrorKind::StillNeeded,
        "still needed by what stays installed: app, libc",
    );
}

#[test]
fn a_system_misconfigured_or_with_nothing_installed_is_refused() {
    let system = System::new(&plain());
    let file = system.root().join("etc/ordin/repository.toml");
    chmod(&file, 0o666);
    system.fails(
        &install(&["nginx"]),
        ErrorKind::Misconfigured,
        "repository.toml",
    );
    fs::remove_file(&file).unwrap();
    system.fails(
        &install(&["nginx"]),
        ErrorKind::Misconfigured,
        "repository.toml",
    );
    fs::write(&file, "url = \"https://example.org/r/\"\n").unwrap();
    chmod(&file, 0o644);
    system.fails(
        &install(&["nginx"]),
        ErrorKind::Misconfigured,
        "repository.toml",
    );

    let other = System::new(&plain());
    let store = other.root().join(STORE).join("refs/current");
    fs::remove_file(store).unwrap();
    other.fails(
        &install(&["nginx"]),
        ErrorKind::NoSuchGeneration,
        "no generation is current",
    );
    assert!(other.world().starts.is_empty(), "no helper should start");
}

#[test]
fn a_helper_that_says_what_isnt_so_is_not_believed() {
    let system = System::new(&plain());
    system.world().state_length = Some(1);
    system.fails(
        &install(&["nginx"]),
        ErrorKind::Failed,
        "was said to be 1 bytes, and is",
    );
    assert!(system.kept(PIN).is_none(), "nothing should be kept");
    system.world().state_length = None;

    system.world().solved_length = Some(3);
    system.fails(
        &install(&["nginx"]),
        ErrorKind::Failed,
        "the lock was said to be 3 bytes",
    );
    system.world().solved_length = None;

    system.world().opened.stale = vec!["timestamp".to_owned()];
    system.fails(&install(&["nginx"]), ErrorKind::Failed, "expired metadata");
    system.world().opened.stale.clear();

    system.world().checked = Some(Digest::blake3(b"another lock"));
    system.fails(
        &install(&["nginx"]),
        ErrorKind::Failed,
        "the lock checked is",
    );
    system.world().checked = None;

    let elsewhere = Some(Snapshot {
        name: "20261201T000000Z".to_owned(),
        index: sha256(b"another"),
    });
    system.world().solved = Ok(lock(&["app"], &[("app", "1.0-1")], elsewhere));
    system.fails(
        &install(&["nginx"]),
        ErrorKind::Failed,
        "isn't from the snapshot opened",
    );

    let snapshot = snapshot(&system.world().opened);
    let mut other_machine = lock(&["app"], &[("app", "1.0-1")], Some(snapshot.clone()));
    other_machine.arch = Arch::Aarch64;
    system.world().solved = Ok(other_machine);
    system.fails(
        &install(&["nginx"]),
        ErrorKind::Failed,
        "the lock is for aarch64",
    );

    system.world().solved = Ok(lock(&["app"], &[("app", "1.0-1")], Some(snapshot)));
    system.world().updates = vec![Update {
        name: "Not A Name".to_owned(),
        version: "1".to_owned(),
        package: Digest::blake3(b"x"),
        from_updates_repository: false,
    }];
    system.fails(
        &install(&["nginx"]),
        ErrorKind::Failed,
        "isn't the name of a package",
    );
    system.world().updates.clear();

    // Signatures of packages the lock doesn't hold, of only some it does,
    // of one twice, or too few, too many, out of order or not BLAKE3.
    let solved = system.world().solved.clone().unwrap();
    let signed = |p: &Package, signatures: Vec<Digest>| Signed {
        manifest: p.manifest,
        signer: "release".to_owned(),
        signatures,
    };
    let fair: Vec<Signed> = solved
        .packages
        .iter()
        .map(|p| signed(p, signatures_of(p.manifest)))
        .collect();
    let first = &solved.packages[0];
    let mut stranger = fair.clone();
    stranger.push(Signed {
        manifest: Digest::blake3(b"stranger"),
        ..fair[0].clone()
    });
    let mut twice = fair.clone();
    twice.push(fair[0].clone());
    let mut reversed = fair.clone();
    reversed[0].signatures.reverse();
    let mut doubled = fair.clone();
    doubled[0].signatures[1] = doubled[0].signatures[0];
    let mut sha = fair.clone();
    sha[0].signatures[0] = sha256(b"signature");
    sha[0].signatures.sort();
    let many: Vec<Digest> = {
        let mut d: Vec<Digest> = (0..=ordin_plan::MAX_SIGNATURES)
            .map(|i| Digest::blake3(&i.to_le_bytes()))
            .collect();
        d.sort();
        d
    };
    let mut too_many = fair.clone();
    too_many[0].signatures = many.clone();
    let mut as_many = fair.clone();
    as_many[0].signatures = many[..ordin_plan::MAX_SIGNATURES].to_vec();
    let mut none = fair.clone();
    none[0].signatures.clear();
    let m = first.manifest;
    for (packages, says) in [
        (
            stranger,
            format!(
                "the helper checked {}, which the lock doesn't hold",
                Digest::blake3(b"stranger")
            ),
        ),
        (
            fair[1..].to_vec(),
            format!(
                "the helper didn't check {}, which the lock holds",
                first.name
            ),
        ),
        (twice, format!("the helper checked {m} twice")),
        (
            none,
            format!(
                "the helper found 0 signatures of {m}, and a package has from 1 to {}",
                ordin_plan::MAX_SIGNATURES
            ),
        ),
        (
            too_many,
            format!(
                "the helper found {} signatures of {m}, and a package has from 1 to {}",
                ordin_plan::MAX_SIGNATURES + 1,
                ordin_plan::MAX_SIGNATURES
            ),
        ),
        (
            reversed,
            format!(
                "the helper's signatures of {m} aren't BLAKE3 digests, sorted, without duplicates"
            ),
        ),
        (
            doubled,
            format!(
                "the helper's signatures of {m} aren't BLAKE3 digests, sorted, without duplicates"
            ),
        ),
        (
            sha,
            format!(
                "the helper's signatures of {m} aren't BLAKE3 digests, sorted, without duplicates"
            ),
        ),
    ] {
        system.world().checked_packages = Some(packages);
        system.fails(&install(&["nginx"]), ErrorKind::Failed, &says);
    }
    system.world().checked_packages = Some(as_many);
    let made = system.plan(&install(&["nginx"])).unwrap();
    assert_eq!(made.plan.signatures[&m].len(), ordin_plan::MAX_SIGNATURES);
    system.world().checked_packages = None;

    system.world().signer = "re\x07lease".to_owned();
    let made = system.plan(&install(&["nginx"])).unwrap();
    assert_eq!(made.planned.signers[0].signer, "re\u{fffd}lease");
}

#[test]
fn a_helper_that_answers_another_question_is_not_believed() {
    let system = System::new(&plain());
    for (question, says) in [
        ("open", "isn't an opened snapshot"),
        ("state", "isn't the trusted state"),
    ] {
        system.world().wrong = Some(question);
        system.fails(&install(&["nginx"]), ErrorKind::Failed, says);
        assert!(system.kept(PIN).is_none(), "nothing should be kept");
    }
    for (question, says) in [
        ("candidates", "isn't the candidates"),
        ("check", "isn't a lock checked"),
    ] {
        system.world().wrong = Some(question);
        system.fails(&install(&["nginx"]), ErrorKind::Failed, says);
    }
    system.world().wrong = None;
    system.plan(&install(&["nginx"])).unwrap();
}

#[test]
fn an_updates_repository_the_host_doesnt_have_or_does_is_never_taken_on_a_helpers_word() {
    // Opened, though the host has none.
    let system = System::new(&plain());
    system.world().opened_updates = Some(current("20261225T120000Z", 7));
    system.fails(
        &install(&["nginx"]),
        ErrorKind::Failed,
        "the updates repository was opened, or not, wrongly",
    );
    system.world().opened_updates = None;
    // Its state given back, though the host has none.
    system.world().updates_state = Some(vec![("root.json".to_owned(), b"{}".to_vec())]);
    system.fails(
        &install(&["nginx"]),
        ErrorKind::Failed,
        "the updates repository's state was given back, or not, wrongly",
    );
    assert!(system.kept(UPDATES_PIN).is_none());

    // The host has one: it must be opened, and its state given back.
    let system = System::new(&with_updates());
    system.fails(
        &install(&["nginx"]),
        ErrorKind::Failed,
        "the updates repository was opened, or not, wrongly",
    );
    system.world().opened_updates = Some(current("20261225T120000Z", 7));
    system.fails(
        &install(&["nginx"]),
        ErrorKind::Failed,
        "the updates repository's state was given back, or not, wrongly",
    );
    assert!(system.kept(UPDATES_PIN).is_none());
}

#[test]
fn a_state_given_back_is_only_the_trusted_states_files_in_the_memfds_lent() {
    let system = System::new(&plain());
    let file = |name: &str| StateFile {
        name: name.to_owned(),
        length: 0,
    };
    let more: Vec<_> = (0..=MAX_STATE_FILES)
        .map(|i| file(&format!("{i}.json")))
        .collect();
    system.world().state_files = Some(more);
    system.fails(
        &install(&["nginx"]),
        ErrorKind::Failed,
        "it gave back 9 files of the trusted state, in 8 memfds",
    );
    system.world().state_files = Some(vec![file("../root.json")]);
    system.fails(
        &install(&["nginx"]),
        ErrorKind::Failed,
        "\"../root.json\" isn't a file of the trusted state",
    );
    assert!(system.kept(PIN).is_none(), "nothing should be kept");
    // Larger than a state's file may be, though its length is said truly.
    system.world().state_files = None;
    let too_large = usize::try_from(MAX_STATE_FILE).unwrap() + 1;
    system.world().state[1].1 = vec![b' '; too_large];
    system.fails(
        &install(&["nginx"]),
        ErrorKind::Failed,
        &format!("is {too_large} bytes, more than {MAX_STATE_FILE}"),
    );
    assert!(system.kept(PIN).is_none(), "nothing should be kept");
}

#[test]
fn a_kept_state_that_cant_be_replaced_or_read_fails_the_plan() {
    let system = System::new(&plain());
    system.plan(&install(&["nginx"])).unwrap();
    let repos = system.root().join("var/lib/ordin/repos");
    // Nothing can be written beside the kept state, so the refresh can't
    // be kept. Root may write there all the same.
    chmod(&repos, 0o500);
    let made = system.plan(&install(&["nginx"]));
    chmod(&repos, 0o700);
    if me() != 0 {
        let e = made.unwrap_err();
        assert_eq!(e.code, ErrorKind::Failed.code(), "{e:?}");
        assert!(e.message.contains(".new: making it: "), "{e:?}");
    }
    assert_eq!(system.kept(PIN).unwrap().versions.timestamp, 3);
    // A kept file larger than a state's file may be isn't handed to a
    // helper.
    let kept = repos
        .join(format!("sha256-{}", &PIN[7..]))
        .join("timestamp.json");
    let too_large = usize::try_from(MAX_STATE_FILE).unwrap() + 1;
    fs::write(&kept, vec![b' '; too_large]).unwrap();
    system.fails(
        &install(&["nginx"]),
        ErrorKind::Failed,
        &format!("the trusted timestamp.json holds more than {MAX_STATE_FILE} bytes"),
    );
}

#[test]
fn a_login_is_handed_to_the_repositorys_fetch_helper_alone() {
    let config = with_updates().replacen(
        "\n[updates]",
        "token-file = \"/etc/ordin/auth/token\"\n\n[updates]",
        1,
    );
    let system = System::new(&config);
    let auth = system.root().join("etc/ordin/auth");
    fs::create_dir(&auth).unwrap();
    chmod(&auth, 0o755);
    fs::write(auth.join("token"), "the token\n").unwrap();
    chmod(&auth.join("token"), 0o600);
    {
        let mut world = system.world();
        world.opened_updates = Some(current("20261225T120000Z", 7));
        world.updates_state = Some(vec![("root.json".to_owned(), b"{\"u\":1}".to_vec())]);
    }
    system.plan(&install(&["nginx"])).unwrap();
    let world = system.world();
    let (repository, lent) = &world.fetch_setups[0];
    assert_eq!(
        repository.login,
        Some(fetch::Login::Web {
            token: true,
            client: false
        })
    );
    assert_eq!(*lent, 1);
    let (updates, lent) = &world.fetch_setups[1];
    assert_eq!(updates.login, None);
    assert_eq!(*lent, 0);
}

#[test]
fn a_helper_that_cant_start_fails_the_plan() {
    for role in ["verify", "fetch", "solve"] {
        let system = System::new(&plain());
        system.world().failing.push(role);
        system.fails(
            &install(&["nginx"]),
            ErrorKind::Failed,
            &format!("starting the {role} helper: the helper refused to start: no sandbox here"),
        );
    }
}

#[test]
fn plans_are_kept_until_they_expire_and_no_more_than_fit() {
    let plans = Plans::default();
    let system = System::new(&plain());
    let made = system.plan(&install(&["nginx"])).unwrap();
    let at = |expires: i64| {
        let mut plan = made.plan.clone();
        plan.expires = expires;
        (plan.digest().unwrap(), plan)
    };
    let (old, plan) = at(NOW + 10);
    plans.keep(old, plan, NOW);
    for i in 0..MAX_PLANS {
        let (d, plan) = at(NOW + 100 + i64::try_from(i).unwrap());
        plans.keep(d, plan, NOW);
    }
    let kept = plans.kept();
    assert_eq!(kept.len(), MAX_PLANS);
    assert!(
        !kept.iter().any(|(d, _)| *d == old),
        "the soonest to expire goes first"
    );
    let (late, plan) = at(NOW + 1000);
    plans.keep(late, plan, NOW + 200);
    assert_eq!(
        plans.kept(),
        [(late, NOW + 1000)],
        "the expired are forgotten"
    );
}

#[test]
fn text_from_a_helper_cant_move_a_terminal() {
    assert_eq!(
        printable("a\x1b[2Jb\r\nc\u{9b}d\te"),
        "a\u{fffd}[2Jb\u{fffd}\nc\u{fffd}d\u{fffd}e"
    );
    assert_eq!(printable("plain\ntext"), "plain\ntext");
}
