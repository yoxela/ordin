// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! Applying a plan to a system whose store holds real packages, with an
//! unpack helper that serves real ones too, as its role would, unless it
//! is told to send something else, and remembers what it was asked.

use std::collections::VecDeque;
use std::fmt;
use std::fs;
use std::io::Write;
use std::os::fd::BorrowedFd;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Instant;

use ordin_api::{Job, JobId, State};
use ordin_core::{Account, Arch, Mode};
use ordin_helper_api::unpack::Written;
use ordin_helper_api::verify::Signed;
use ordin_helper_api::{Error, Limits, PROTOCOL, Start, fetch};
use ordin_plan::{Bound, Lock, Policy, Request as Asked, RoleVersions, Scope, Snapshot};
use ordin_tree::{Dir as TreeDir, Entry, File as TreeFile, Xattrs, file_digests};
use serde::Serialize;
use serde_json::Value;

use super::*;
use crate::helpers::Started;
use crate::jobs::Jobs;
use crate::limits::Caller;
use crate::plan::{LIFETIME, Plans};

const PIN: &str = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const NOW: i64 = 1_800_000_000;
const SNAPSHOT: &str = "20261229T000000Z";

fn me() -> u32 {
    rustix::process::geteuid().as_raw()
}

fn chmod(path: &Path, mode: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

fn dir(path: &str) -> Entry {
    Entry {
        path: path.parse().unwrap(),
        kind: Kind::Dir(TreeDir {
            mode: Mode::new(0o755).unwrap(),
            owner: Account::root(),
            group: Account::root(),
            xattrs: Xattrs::new(),
        }),
    }
}

fn file(path: &str, bytes: &[u8]) -> Entry {
    let d = file_digests(bytes).unwrap();
    Entry {
        path: path.parse().unwrap(),
        kind: Kind::File(TreeFile {
            mode: Mode::new(0o644).unwrap(),
            owner: Account::root(),
            group: Account::root(),
            size: d.size,
            content: d.content,
            fsverity: d.fsverity,
            xattrs: Xattrs::new(),
            capabilities: None,
        }),
    }
}

fn digests(bytes: &[u8]) -> FileDigests {
    file_digests(bytes).unwrap()
}

/// A package as a repository holds it: its manifest, each facet's tree,
/// its license texts and signatures, and the content of its files.
#[derive(Clone, Debug)]
struct Made {
    package: Package,
    manifest: Vec<u8>,
    trees: Vec<(Digest, Vec<u8>)>,
    texts: Vec<(Digest, Vec<u8>)>,
    signatures: Vec<Vec<u8>>,
    /// The files of its `runtime` facet, which a lock chooses.
    runtime: Vec<Vec<u8>>,
    /// The file of its `doc` facet, which it doesn't.
    doc: Vec<u8>,
}

impl Made {
    /// The package `name`, with `extra`, JSON members, in its manifest.
    fn new(name: &str, extra: &str) -> Self {
        let runtime = vec![
            format!("{name}'s program").into_bytes(),
            format!("{name}'s data").into_bytes(),
        ];
        Self::build(name, runtime, r#"{"spdx":"NONE"}"#, Vec::new(), extra)
    }

    /// The package `name`, whose runtime's files hold `runtime`.
    fn holding(name: &str, runtime: Vec<Vec<u8>>) -> Self {
        Self::build(name, runtime, r#"{"spdx":"NONE"}"#, Vec::new(), "")
    }

    /// The package `name`, its license `MIT`, with a text.
    fn licensed(name: &str) -> Self {
        let text = b"Permission is hereby granted".to_vec();
        let digest = Digest::blake3(&text);
        let runtime = Self::new(name, "").runtime;
        Self::build(
            name,
            runtime,
            &format!(r#"{{"spdx":"MIT","texts":{{"MIT":"{digest}"}}}}"#),
            vec![(digest, text)],
            "",
        )
    }

    fn build(
        name: &str,
        runtime: Vec<Vec<u8>>,
        license: &str,
        texts: Vec<(Digest, Vec<u8>)>,
        extra: &str,
    ) -> Self {
        let doc = format!("how to use {name}").into_bytes();
        let runtime_tree = Tree::new(vec![
            dir("/usr"),
            dir("/usr/share"),
            dir(&format!("/usr/share/{name}")),
            file(&format!("/usr/share/{name}/program"), &runtime[0]),
            file(&format!("/usr/share/{name}/data"), &runtime[1]),
        ])
        .unwrap();
        let doc_tree = Tree::new(vec![
            dir("/usr"),
            dir("/usr/share"),
            dir("/usr/share/doc"),
            file(&format!("/usr/share/doc/{name}"), &doc),
        ])
        .unwrap();
        let trees: Vec<(Digest, Vec<u8>)> = [runtime_tree, doc_tree]
            .iter()
            .map(|t| (t.digest().unwrap(), t.to_canonical_bytes().unwrap()))
            .collect();
        let manifest = Self::manifest_of(name, license, &trees, extra);
        Self {
            package: Package {
                name: name.parse().unwrap(),
                version: "1-1".parse().unwrap(),
                arch: Arch::X86_64,
                manifest: manifest.digest().unwrap(),
                facets: ["runtime".parse().unwrap()].into(),
            },
            manifest: manifest.to_canonical_bytes().unwrap(),
            trees,
            texts,
            signatures: vec![
                format!("a signature of {name}").into_bytes(),
                format!("a sigstore bundle of {name}").into_bytes(),
            ],
            runtime,
            doc,
        }
    }

    /// The manifest of `name`, its `runtime` facet the first of `trees`
    /// and its `doc` facet the second.
    fn manifest_of(
        name: &str,
        license: &str,
        trees: &[(Digest, Vec<u8>)],
        extra: &str,
    ) -> Manifest {
        Manifest::from_json(&format!(
            r#"{{"ordin":1,"name":"{name}","version":{{"upstream":"1","release":"1"}},"kind":"base","arch":"x86_64","summary":"A test package","license":{license},"facets":{{"runtime":{{"tree":"{}","size":0}},"doc":{{"tree":"{}","size":0,"default":false}}}}{extra}}}"#,
            trees[0].0, trees[1].0
        ))
        .unwrap()
    }

    /// It, with `manifest` as its manifest's bytes, whatever they are.
    fn with_manifest(self, manifest: Vec<u8>) -> Self {
        Self {
            package: Package {
                manifest: Digest::blake3(&manifest),
                ..self.package
            },
            manifest,
            ..self
        }
    }

    fn signed(&self) -> BTreeSet<Digest> {
        self.signatures.iter().map(|s| Digest::blake3(s)).collect()
    }

    /// Adds it to `store` whole, or without its runtime's last file.
    fn add(&self, store: &Store, whole: bool) {
        let take = if whole { 2 } else { 1 };
        for bytes in self.runtime.iter().take(take) {
            store
                .add_file(&digests(bytes), |c| c.write_all(bytes))
                .unwrap();
        }
        for (digest, bytes) in self.trees.iter().chain(&self.texts) {
            store.add_meta(digest, bytes).unwrap();
        }
        store
            .add_meta(&self.package.manifest, &self.manifest)
            .unwrap();
    }

    /// Its metadata, as an unpack helper writes it.
    fn parts(&self) -> Vec<(ObjectKind, Digest, Vec<u8>)> {
        let mut parts = vec![(
            ObjectKind::Manifest,
            self.package.manifest,
            self.manifest.clone(),
        )];
        for (digest, bytes) in &self.trees {
            parts.push((ObjectKind::Tree, *digest, bytes.clone()));
        }
        for (digest, bytes) in &self.texts {
            parts.push((ObjectKind::LicenseText, *digest, bytes.clone()));
        }
        for s in &self.signatures {
            parts.push((ObjectKind::Signature, Digest::blake3(s), s.clone()));
        }
        parts
    }
}

/// A part of a package's metadata: what it is, its digest and its bytes.
type Part = (ObjectKind, Digest, Vec<u8>);

/// What is done to a package's parts before they are written.
type PartsChange = Box<dyn Fn(&mut Vec<Part>) + Send>;

/// What is done to the objects a helper says it wrote.
type ObjectsChange = Box<dyn Fn(&mut Vec<Object>) + Send>;

/// What the helpers are to answer, and what they were asked.
#[derive(Default)]
struct World {
    // The script.
    root: PathBuf,
    packages: BTreeMap<Digest, Made>,
    /// The snapshot it opens, if not the plan's.
    snapshot: Option<Current>,
    /// The lock it says it checked, if not the one handed.
    lock: Option<Digest>,
    /// The packages it says it checked, if not the lock's, signed.
    checked: Option<Vec<Signed>>,
    /// Whether it asks the fetch helper first, as a refresh does.
    asks_mirrors: bool,
    /// The question it answers with the wrong kind of answer: `open`,
    /// `package` or `files`.
    wrong: Option<&'static str>,
    /// What is done to a package's parts before they are written.
    parts: Option<PartsChange>,
    /// What is done to the objects it says it wrote.
    objects: Option<ObjectsChange>,
    /// Whether the files it writes have a byte changed.
    corrupt: bool,
    /// How many files it says it wrote, if not as many as it did.
    said_files: Option<u64>,
    /// Roles whose helper fails as it starts.
    failing: Vec<&'static str>,
    /// The question at which the helper ends, unasked.
    dies_on: Option<&'static str>,
    /// Whether it writes more metadata than a package may have.
    /// How long the metadata's memfd is made, past what it holds.
    metadata_size: Option<u64>,
    /// The question at which the job is told to stop.
    cancel_on: Option<&'static str>,
    job: Option<(Arc<Jobs>, JobId)>,
    // What happened.
    starts: Vec<(String, Confinement, usize, Duration)>,
    setup: Option<unpack::Setup>,
    handed: usize,
    asked: Option<verify::Ask>,
    handed_lock: Vec<u8>,
    sealed: Vec<bool>,
    packages_asked: Vec<Digest>,
    files_asked: Vec<(Digest, Vec<Digest>)>,
    fetch_setups: usize,
}

/// Helpers that answer from a shared [`World`].
#[derive(Clone)]
struct Fakes(Arc<Mutex<World>>);

impl fmt::Debug for Fakes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Fakes")
    }
}

impl Fakes {
    fn world(&self) -> MutexGuard<'_, World> {
        self.0.lock().unwrap()
    }
}

/// A helper started: each message is answered at once.
struct Fake {
    fakes: Fakes,
    role: String,
    setup: bool,
    replies: VecDeque<Result<Value, Error>>,
}

fn reply<T: Serialize>(value: &T) -> Result<Value, Error> {
    Ok(serde_json::to_value(value).unwrap())
}

fn bytes_of(fd: &OwnedFd) -> Vec<u8> {
    let file = File::from(fd.try_clone().unwrap());
    let size = usize::try_from(rustix::fs::fstat(fd).unwrap().st_size).unwrap();
    let mut bytes = vec![0; size];
    file.read_exact_at(&mut bytes, 0).unwrap();
    bytes
}

fn signed(made: &Made) -> Signed {
    Signed {
        manifest: made.package.manifest,
        signer: "release".to_owned(),
        signatures: made.signed().into_iter().collect(),
    }
}

impl Fake {
    fn unpack(world: &mut World, message: Value, fds: &[OwnedFd]) -> Result<Value, Error> {
        let request: Request = serde_json::from_value(message).unwrap();
        let question = match &request {
            Request::Open(_) | Request::Fetched(_) => "open",
            Request::Package { .. } => "package",
            Request::Files { .. } => "files",
        };
        if world.cancel_on == Some(question)
            && let Some((jobs, id)) = &world.job
        {
            jobs.cancel(Caller::new(me(), None, me()), *id).unwrap();
        }
        if world.dies_on == Some(question) {
            return Err(Error::Closed);
        }
        if world.wrong == Some(question) {
            return if question == "files" {
                reply(&Answer::Package(Vec::new()))
            } else {
                reply(&Answer::Written(Written { files: 0, bytes: 0 }))
            };
        }
        match request {
            Request::Open(ask) => {
                world.asked = Some(ask);
                world.sealed.push(verify::sealed(fds[0].as_fd()).unwrap());
                world.handed_lock = bytes_of(&fds[0]);
                if world.asks_mirrors {
                    return reply(&Answer::Fetch(fetch::Request::Mirrors));
                }
                Ok(Self::opened(world))
            }
            Request::Fetched(answer) => {
                assert_eq!(
                    answer,
                    fetch::Answer::Mirrors(vec!["https://example.org/r/".to_owned()])
                );
                Ok(Self::opened(world))
            }
            Request::Package { manifest } => {
                world.packages_asked.push(manifest);
                let mut parts = world.packages[&manifest].parts();
                if let Some(change) = &world.parts {
                    change(&mut parts);
                }
                let mut objects = Vec::new();
                let mut offset = 0;
                let mut out = File::from(fds[0].try_clone().unwrap());
                for (kind, digest, bytes) in &parts {
                    let length = u64::try_from(bytes.len()).unwrap();
                    objects.push(Object {
                        kind: *kind,
                        digest: *digest,
                        offset,
                        length,
                    });
                    offset += length;
                    out.write_all(bytes).unwrap();
                }
                if let Some(change) = &world.objects {
                    change(&mut objects);
                }
                if let Some(size) = world.metadata_size {
                    out.set_len(size).unwrap();
                }
                reply(&Answer::Package(objects))
            }
            Request::Files { manifest } => {
                world.sealed.push(verify::sealed(fds[0].as_fd()).unwrap());
                let wanted = unpack::listed(&bytes_of(&fds[0])).unwrap();
                world.files_asked.push((manifest, wanted.clone()));
                let made = &world.packages[&manifest];
                let into = world.root.join(STORE).join(helpers::UNPACK).join(FILES);
                fs::create_dir_all(&into).unwrap();
                let mut bytes = 0;
                for fsverity in &wanted {
                    let mut content = made
                        .runtime
                        .iter()
                        .chain([&made.doc])
                        .find(|b| digests(b).fsverity == *fsverity)
                        .unwrap()
                        .clone();
                    if world.corrupt {
                        content[0] ^= 1;
                    }
                    bytes += u64::try_from(content.len()).unwrap();
                    fs::write(into.join(unpack::file_name(fsverity)), &content).unwrap();
                }
                let files = world
                    .said_files
                    .unwrap_or(u64::try_from(wanted.len()).unwrap());
                reply(&Answer::Written(Written { files, bytes }))
            }
        }
    }

    fn opened(world: &World) -> Value {
        let (lock, _) = Lock::from_bytes(&world.handed_lock).unwrap();
        let packages = world.checked.clone().unwrap_or_else(|| {
            lock.packages
                .iter()
                .map(|p| signed(&world.packages[&p.manifest]))
                .collect()
        });
        let opened = unpack::Opened {
            repository: world.snapshot.clone().unwrap_or_else(current),
            lock: world
                .lock
                .unwrap_or_else(|| Digest::blake3(&world.handed_lock)),
            packages,
        };
        serde_json::to_value(Answer::Opened(opened)).unwrap()
    }
}

impl Started for Fake {
    fn send_value(&mut self, value: &Value, fds: &[BorrowedFd<'_>]) -> Result<(), Error> {
        let fds: Vec<OwnedFd> = fds
            .iter()
            .map(|f| f.try_clone_to_owned().unwrap())
            .collect();
        let fakes = self.fakes.clone();
        let mut world = fakes.world();
        if !self.setup {
            self.setup = true;
            if self.role == unpack::ROLE {
                world.setup = Some(serde_json::from_value(value.clone()).unwrap());
                world.handed = fds.len();
            } else {
                world.fetch_setups += 1;
            }
            return Ok(());
        }
        let answer = if self.role == unpack::ROLE {
            Self::unpack(&mut world, value.clone(), &fds)
        } else {
            let request: fetch::Request = serde_json::from_value(value.clone()).unwrap();
            assert_eq!(request, fetch::Request::Mirrors);
            reply(&fetch::Answer::Mirrors(vec![
                "https://example.org/r/".to_owned(),
            ]))
        };
        self.replies.push_back(answer);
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
        time: Duration,
    ) -> Result<Box<dyn Started>, Error> {
        let mut world = self.world();
        assert_eq!(start.protocol, PROTOCOL);
        assert_eq!(start.limits, Limits::default());
        assert_eq!(usize::try_from(start.fds).unwrap(), fds.len());
        assert_eq!(user, None, "the tests aren't root");
        world.starts.push((
            start.role.clone(),
            start.confinement.clone(),
            fds.len(),
            time,
        ));
        if world.failing.contains(&start.role.as_str()) {
            return Err(Error::Refused("no sandbox here".to_owned()));
        }
        Ok(Box::new(Fake {
            fakes: self.clone(),
            role: start.role.clone(),
            setup: false,
            replies: VecDeque::new(),
        }))
    }
}

/// The repository's snapshot, as the plan was made from it.
fn current() -> Current {
    Current {
        snapshot: SNAPSHOT.to_owned(),
        index: Digest::new(Algorithm::Sha256, [7; 32]),
        versions: verify::Versions {
            root: 1,
            targets: 3,
            snapshot: 3,
            timestamp: 3,
        },
        stale: Vec::new(),
        passed_over: Vec::new(),
    }
}

/// A system whose current generation, 1, installs `app` and `libc` by
/// request, with the store holding `app` whole and `libc` without one of
/// its files; and a plan that adds `nginx`, which the store lacks.
struct System {
    dir: tempfile::TempDir,
    fakes: Fakes,
    app: Made,
    libc: Made,
    nginx: Made,
    plan: Plan,
    digest: Digest,
}

fn lock_of(packages: &[&Made], request: &[&str], snapshot: Option<Snapshot>) -> Lock {
    Lock {
        arch: Arch::X86_64,
        request: request.iter().map(|r| r.parse().unwrap()).collect(),
        snapshot,
        policy: Policy::default(),
        packages: packages.iter().map(|m| m.package.clone()).collect(),
        choices: Vec::new(),
        soft: Vec::new(),
    }
}

impl System {
    fn new() -> Self {
        Self::adding(Made::new("nginx", ""))
    }

    /// The system, its plan adding `nginx`.
    fn adding(nginx: Made) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        fs::create_dir_all(root.join("etc/ordin")).unwrap();
        fs::create_dir_all(root.join("var/lib")).unwrap();
        for d in ["etc", "etc/ordin"] {
            chmod(&root.join(d), 0o755);
        }
        let file = root.join("etc/ordin/repository.toml");
        fs::write(&file, crate::plan::tests::plain()).unwrap();
        chmod(&file, 0o644);
        let passwd = root.join("etc/passwd");
        fs::write(&passwd, "root:x:0:0::/root:/bin/sh\n").unwrap();
        chmod(&passwd, 0o644);
        let store = Store::create(&root.join(STORE), Verity::WhereSupported).unwrap();
        let (app, libc) = (Made::new("app", ""), Made::new("libc", ""));
        app.add(&store, true);
        libc.add(&store, false);
        let installed = lock_of(&[&app, &libc], &["app", "libc"], None);
        let (_, digest) = store.new_generation(&installed, None, None).unwrap();
        let r = store.set_ref(RefName::Current, 1).unwrap();
        let (_, record) = store.read_ref(RefName::Current).unwrap().unwrap();
        assert_eq!(r.digest, digest);

        let bound = Snapshot {
            name: SNAPSHOT.to_owned(),
            index: current().index,
        };
        let lock = lock_of(
            &[&app, &libc, &nginx],
            &["app", "libc", "nginx"],
            Some(bound.clone()),
        );
        let plan = Plan {
            request: Asked::Install(vec!["nginx".parse().unwrap()]),
            scope: Scope::System,
            from: ordin_plan::Start {
                generation: 1,
                digest,
                lock: record.lock,
            },
            changes: ordin_plan::diff(&installed, &lock),
            signatures: [&app, &libc, &nginx]
                .iter()
                .map(|m| (m.package.manifest, m.signed()))
                .collect(),
            lock,
            repository: Bound {
                url: "https://example.org/r/".to_owned(),
                versions: RoleVersions {
                    root: 1,
                    targets: 3,
                    snapshot: 3,
                    timestamp: 3,
                },
                snapshot: bound,
            },
            updates: None,
            expires: NOW + LIFETIME,
        };
        let digest = plan.digest().unwrap();
        let world = World {
            root: root.to_path_buf(),
            packages: [&app, &libc, &nginx]
                .iter()
                .map(|m| (m.package.manifest, (*m).clone()))
                .collect(),
            ..World::default()
        };
        Self {
            dir,
            fakes: Fakes(Arc::new(Mutex::new(world))),
            app,
            libc,
            nginx,
            plan,
            digest,
        }
    }

    fn root(&self) -> &Path {
        self.dir.path()
    }

    fn store(&self) -> Store {
        Store::open(&self.root().join(STORE), Verity::WhereSupported).unwrap()
    }

    fn world(&self) -> MutexGuard<'_, World> {
        self.fakes.world()
    }

    fn with(&self) -> Applying<'_> {
        Applying {
            roles: &self.fakes,
            root: self.root(),
            me: me(),
            verity: Verity::WhereSupported,
        }
    }

    /// A job, started, and what follows it.
    fn job(&self) -> (Arc<Jobs>, jobs::Running, tokio::sync::watch::Receiver<Job>) {
        let jobs = Jobs::new(Duration::from_secs(60));
        let id = JobId::from_bytes([1; 16]);
        let (running, follow) = jobs.start(id, me(), "v1.apply").unwrap();
        self.world().job = Some((Arc::clone(&jobs), id));
        (jobs, running, follow)
    }

    /// Applies the plan, and returns how its job ended.
    fn apply(&self) -> Job {
        let (_jobs, running, follow) = self.job();
        run(self.with(), self.digest, &self.plan, running);
        follow.borrow().clone()
    }

    /// Applies the plan, which must fail saying `has`, having staged
    /// nothing and added no manifest the store lacked.
    fn fails(&self, has: &str) -> String {
        let job = self.apply();
        assert_eq!(job.state, State::Failed, "{job:?}");
        let error = job.error.unwrap();
        assert!(error.contains(has), "{error:?} should say {has:?}");
        self.nothing_staged();
        error
    }

    fn nothing_staged(&self) {
        let store = self.store();
        assert!(store.read_ref(RefName::Staged).unwrap().is_none());
        assert_eq!(store.generations().unwrap(), [1]);
        assert!(!store.has_meta(&self.nginx.package.manifest).unwrap());
        let (current, _) = store.read_ref(RefName::Current).unwrap().unwrap();
        assert_eq!(current.generation, 1);
    }
}

#[test]
fn a_plan_is_staged_from_what_the_store_lacks_and_nothing_else() {
    let system = System::new();
    system.world().asks_mirrors = true;
    let job = system.apply();
    assert_eq!(job.state, State::Done, "{job:?}");
    let Some(JobResult::Apply(staged)) = job.result else {
        panic!("{job:?}");
    };
    let store = system.store();

    // What it staged: a child of the generation the plan starts from.
    assert_eq!(staged.plan, system.digest);
    assert_eq!(staged.generation, 2);
    let (r, record) = store.read_ref(RefName::Staged).unwrap().unwrap();
    assert_eq!((r.generation, r.digest), (2, staged.record));
    let parent = record.parent.unwrap();
    assert_eq!((parent.number, parent.digest), (1, system.plan.from.digest));
    assert_eq!(record.lock, system.plan.lock.digest().unwrap());
    assert!(record.usr.is_some());
    let (running, _) = store.read_ref(RefName::Current).unwrap().unwrap();
    assert_eq!(running.generation, 1, "the running system is as it was");
    assert_eq!(store.generations().unwrap(), [1, 2]);

    // What it took: nginx's metadata, and the runtime's files only;
    // libc's missing file; nothing of app.
    let nginx = &system.nginx;
    assert!(store.has_meta(&nginx.package.manifest).unwrap());
    for (digest, _) in &nginx.trees {
        assert!(store.has_meta(digest).unwrap());
    }
    let mut kept: Vec<Digest> = store
        .signatures(&nginx.package.manifest, 1 << 20)
        .unwrap()
        .iter()
        .map(|s| Digest::blake3(s))
        .collect();
    kept.sort();
    assert_eq!(kept, nginx.signed().into_iter().collect::<Vec<_>>());
    for bytes in nginx.runtime.iter().chain(&system.libc.runtime) {
        assert!(store.has_file(&digests(bytes).fsverity).unwrap());
    }
    assert!(!store.has_file(&digests(&nginx.doc).fsverity).unwrap());
    let added: Vec<&Vec<u8>> = nginx
        .runtime
        .iter()
        .chain(system.libc.runtime.get(1))
        .collect();
    assert_eq!(staged.packages, 2);
    assert_eq!(staged.files, 3);
    assert_eq!(
        staged.bytes,
        added
            .iter()
            .map(|b| u64::try_from(b.len()).unwrap())
            .sum::<u64>()
    );

    let world = system.world();
    assert_eq!(
        world.packages_asked,
        [system.libc.package.manifest, nginx.package.manifest]
    );
    let lacking = |bytes: &[&Vec<u8>]| {
        let mut d: Vec<Digest> = bytes.iter().map(|b| digests(b).fsverity).collect();
        d.sort();
        d
    };
    assert_eq!(
        world.files_asked,
        [
            (
                system.libc.package.manifest,
                lacking(&[&system.libc.runtime[1]])
            ),
            (
                nginx.package.manifest,
                lacking(&nginx.runtime.iter().collect::<Vec<_>>())
            ),
        ]
    );
    assert!(world.sealed.iter().all(|s| *s), "{:?}", world.sealed);

    // How the helpers ran, and what they were handed.
    let kinds: Vec<(&str, usize, Duration)> = world
        .starts
        .iter()
        .map(|(role, _, fds, time)| (role.as_str(), *fds, *time))
        .collect();
    assert_eq!(
        kinds,
        [
            ("unpack", 1, APPLY_TIME_LIMIT),
            ("fetch", 0, APPLY_TIME_LIMIT)
        ]
    );
    assert_eq!(world.starts[0].1, Confinement::WriteInto);
    let Confinement::Network { ports, .. } = &world.starts[1].1 else {
        panic!("the fetch helper should have the network");
    };
    assert_eq!(ports, &[443, 9443]);
    assert_eq!(world.fetch_setups, 1);
    let setup = world.setup.as_ref().unwrap();
    assert_eq!(setup.repository.pin.to_string(), PIN);
    assert!(setup.repository.state.is_empty(), "nothing was kept yet");
    assert_eq!(world.handed, 0);
    assert_eq!(
        setup.snapshot,
        unpack::Bound {
            snapshot: SNAPSHOT.to_owned(),
            index: current().index,
        }
    );
    assert!(!setup.allow_stale);
    assert_eq!(setup.trusted_root, None);
    let installed = ordin_compose::read_lock(&store, &system.plan.from.lock).unwrap();
    let ask = crate::asked::asked(&installed, &system.plan.request)
        .unwrap()
        .ask;
    assert_eq!(world.asked.as_ref(), Some(&ask));
    assert_eq!(
        world.handed_lock,
        system.plan.lock.to_canonical_bytes().unwrap()
    );

    // The helper's directory is the daemon's again, kept from everyone.
    let unpacked = system.root().join(STORE).join(helpers::UNPACK);
    let mode = fs::metadata(&unpacked).unwrap().permissions().mode();
    assert_eq!(mode & 0o7777, 0o700);
}

#[test]
fn a_package_the_store_holds_whole_is_not_asked_for() {
    let system = System::new();
    // Once libc is whole too, only nginx is asked for.
    let store = system.store();
    let bytes = &system.libc.runtime[1];
    store
        .add_file(&digests(bytes), |c| c.write_all(bytes))
        .unwrap();
    let job = system.apply();
    assert_eq!(job.state, State::Done, "{job:?}");
    let world = system.world();
    assert_eq!(world.packages_asked, [system.nginx.package.manifest]);
    let Some(JobResult::Apply(staged)) = job.result else {
        panic!();
    };
    assert_eq!((staged.packages, staged.files), (1, 2));
}

#[test]
fn a_file_two_packages_share_is_asked_for_once() {
    // nginx's data is the same as libc's file the store lacks.
    let libc = Made::new("libc", "");
    let system = System::adding(Made::holding(
        "nginx",
        vec![b"nginx's program".to_vec(), libc.runtime[1].clone()],
    ));
    // Rebuilt, nginx's tree names libc's file: check it was asked once.
    let job = system.apply();
    assert_eq!(job.state, State::Done, "{job:?}");
    let world = system.world();
    let asked: Vec<Digest> = world
        .files_asked
        .iter()
        .flat_map(|(_, d)| d.clone())
        .collect();
    let distinct: BTreeSet<Digest> = asked.iter().copied().collect();
    assert_eq!(asked.len(), distinct.len(), "{asked:?}");
}

#[test]
fn what_the_helper_writes_is_believed_only_as_the_digests_that_name_it() {
    type Change = PartsChange;
    let extra = (ObjectKind::Tree, Digest::blake3(b"x"), b"x".to_vec());
    let cases: Vec<(Change, &str)> = vec![
        (
            Box::new(|p: &mut Vec<Part>| p[1].2.push(b' ')),
            "isn't what that digest names",
        ),
        (
            Box::new(|p: &mut Vec<Part>| {
                p.remove(0);
            }),
            "it gave no manifest of",
        ),
        (
            Box::new(|p: &mut Vec<Part>| {
                p.remove(1);
            }),
            "it left out the tree of",
        ),
        (
            Box::new(move |p: &mut Vec<Part>| p.push(extra.clone())),
            "which isn't named",
        ),
        (
            Box::new(|p: &mut Vec<Part>| {
                let text = b"a text".to_vec();
                p.push((ObjectKind::LicenseText, Digest::blake3(&text), text));
            }),
            "it gave the license text of libc",
        ),
        (
            Box::new(|p: &mut Vec<Part>| {
                p.pop();
            }),
            "doesn't carry the signature",
        ),
        (
            Box::new(|p: &mut Vec<Part>| {
                let s = b"another signature".to_vec();
                p.push((ObjectKind::Signature, Digest::blake3(&s), s));
            }),
            "which the plan doesn't list",
        ),
        (
            Box::new(|p: &mut Vec<Part>| {
                let tree = p[1].clone();
                p.push(tree);
            }),
            "is there twice",
        ),
        (
            Box::new(|p: &mut Vec<Part>| {
                let m = p[0].clone();
                p.push(m);
            }),
            "as libc's manifest",
        ),
        (
            Box::new(|p: &mut Vec<Part>| {
                let other = Made::new("other", "");
                p[0] = (ObjectKind::Manifest, other.package.manifest, other.manifest);
            }),
            "as libc's manifest",
        ),
        (
            Box::new(|p: &mut Vec<Part>| {
                let (d, b) = (p[1].1, p[1].2.clone());
                p[1] = (ObjectKind::LicenseText, d, b);
            }),
            "it left out the tree of libc",
        ),
        (
            Box::new(|p: &mut Vec<Part>| {
                let bytes = b"blake3?".to_vec();
                let d = Digest::new(Algorithm::Sha256, *Digest::blake3(&bytes).bytes());
                p.push((ObjectKind::Tree, d, bytes));
            }),
            "isn't what that digest names",
        ),
    ];
    // Each change is made to every package asked for, and libc is asked
    // for first.
    for (change, has) in cases {
        let system = System::new();
        system.world().parts = Some(change);
        system.fails(has);
    }
}

#[test]
fn what_the_helper_says_it_wrote_must_be_there() {
    type Change = ObjectsChange;
    let cases: Vec<(Change, &str)> = vec![
        (
            Box::new(|o: &mut Vec<Object>| {
                let last = o.last_mut().unwrap();
                last.length += 1;
            }),
            "is beyond the",
        ),
        (
            Box::new(|o: &mut Vec<Object>| o[0].offset = u64::MAX),
            "is beyond the",
        ),
        (
            Box::new(|o: &mut Vec<Object>| {
                let first = o[0];
                o.resize(MAX_OBJECTS + 1, first);
            }),
            "objects, and at most 1024 may be",
        ),
    ];
    for (change, has) in cases {
        let system = System::new();
        system.world().objects = Some(change);
        system.fails(has);
    }
    // As many as may be are counted, then refused for what they are.
    let system = System::new();
    system.world().objects = Some(Box::new(|o: &mut Vec<Object>| {
        let first = o[0];
        o.resize(MAX_OBJECTS, first);
    }));
    let error = system.fails("");
    assert!(!error.contains("at most 1024 may be"), "{error:?}");
}

#[test]
fn a_package_whose_hooks_must_run_before_staging_is_refused_wherever_it_comes_from() {
    let hooks = r#","hooks":{"check":[{"exec":["/usr/bin/true"]}],"pre-apply":[{"exec":["/usr/bin/true"]}]}"#;
    // From the repository.
    let system = System::adding(Made::new("nginx", hooks));
    system.fails("nginx has check and pre-apply hooks, which this version of Ordin can't run yet");
    // From the store, which already holds it whole: nothing is asked of
    // the helper for it.
    let system = System::adding(Made::new(
        "nginx",
        r#","hooks":{"pre-apply":[{"exec":["/usr/bin/true"]}]}"#,
    ));
    system.nginx.add(&system.store(), true);
    let job = system.apply();
    assert_eq!(job.state, State::Failed);
    assert!(job.error.unwrap().contains("nginx has pre-apply hooks"));
    assert!(system.store().read_ref(RefName::Staged).unwrap().is_none());
    assert_eq!(
        system.world().packages_asked,
        [system.libc.package.manifest]
    );
    // Other hooks run later, and don't stop it.
    let system = System::adding(Made::new(
        "nginx",
        r#","hooks":{"post-apply":[{"exec":["/usr/bin/true"]}]}"#,
    ));
    assert_eq!(system.apply().state, State::Done);
}

#[test]
fn a_licensed_package_brings_its_texts() {
    let system = System::adding(Made::licensed("nginx"));
    let job = system.apply();
    assert_eq!(job.state, State::Done, "{job:?}");
    let (digest, _) = &system.nginx.texts[0];
    assert!(system.store().has_meta(digest).unwrap());
    // Left out, the package is refused.
    let system = System::adding(Made::licensed("nginx"));
    system.world().parts = Some(Box::new(|p: &mut Vec<Part>| {
        p.retain(|(k, _, _)| *k != ObjectKind::LicenseText);
    }));
    system.fails("it left out the license text of nginx");
}

#[test]
fn files_are_taken_in_only_as_their_trees_say() {
    let system = System::new();
    system.world().corrupt = true;
    system.fails("objects/files");
    let system = System::new();
    system.world().said_files = Some(1);
    system.fails("it wrote 1 files of");
}

#[test]
fn what_it_opened_must_be_what_the_plan_was_made_from() {
    let system = System::new();
    system.world().snapshot = Some(Current {
        snapshot: "20261230T000000Z".to_owned(),
        ..current()
    });
    system.fails("it opened the snapshot 20261230T000000Z, and the plan's is");
    let system = System::new();
    system.world().snapshot = Some(Current {
        index: Digest::new(Algorithm::Sha256, [8; 32]),
        ..current()
    });
    system.fails("it opened the snapshot");
    let system = System::new();
    system.world().snapshot = Some(Current {
        stale: vec!["timestamp".to_owned()],
        ..current()
    });
    system.fails("expired metadata");
    let system = System::new();
    system.world().lock = Some(Digest::blake3(b"another lock"));
    system.fails("it checked the lock");
}

#[test]
fn each_package_must_carry_the_signatures_the_plan_lists() {
    let system = System::new();
    let nginx = system.nginx.package.manifest;
    let packages = |change: &dyn Fn(&mut Signed)| -> Vec<Signed> {
        [&system.app, &system.libc, &system.nginx]
            .iter()
            .map(|m| {
                let mut s = signed(m);
                if m.package.manifest == nginx {
                    change(&mut s);
                }
                s
            })
            .collect()
    };
    let fewer = packages(&|s| {
        s.signatures.pop();
    });
    let more = packages(&|s| {
        s.signatures.push(Digest::blake3(b"zzz"));
        s.signatures.sort();
    });
    for (checked, has) in [
        (fewer, "nginx doesn't carry the signature"),
        (more, "nginx carries the signature"),
    ] {
        let system = System::new();
        system.world().checked = Some(checked);
        system.fails(has);
    }
    // One left out altogether.
    let system = System::new();
    let mut checked = packages(&|_| {});
    checked.pop();
    system.world().checked = Some(checked);
    system.fails("the helper didn't check nginx");
}

#[test]
fn the_wrong_kind_of_answer_is_refused() {
    for (question, has) in [
        ("open", "isn't an opened snapshot"),
        ("package", "isn't a package's metadata"),
        ("files", "isn't the files written"),
    ] {
        let system = System::new();
        system.world().wrong = Some(question);
        system.fails(has);
    }
}

#[test]
fn a_helper_that_cant_start_fails_the_job() {
    for role in ["unpack", "fetch"] {
        let system = System::new();
        system.world().failing.push(role);
        system.fails(&format!("starting the {role} helper"));
    }
}

#[test]
fn it_is_checked_again_once_the_store_is_locked() {
    // Something was staged since.
    let system = System::new();
    system.store().set_ref(RefName::Staged, 1).unwrap();
    let job = system.apply();
    assert!(
        job.error
            .unwrap()
            .contains("generation 1 is staged already")
    );
    assert!(system.world().starts.is_empty());
    // The current generation moved on.
    let system = System::new();
    let store = system.store();
    store
        .new_generation(&lock_of(&[], &[], None), Some(1), None)
        .unwrap();
    store.set_ref(RefName::Current, 2).unwrap();
    system.fails_after_lock(
        "generation 2 is current, and the plan starts from generation 1: plan again",
    );
    // The repository is another now.
    let system = System::new();
    let file = system.root().join("etc/ordin/repository.toml");
    fs::write(
        &file,
        format!("url = \"https://example.net/r/\"\npin = \"{PIN}\"\n"),
    )
    .unwrap();
    system.fails_after_lock("the repository is https://example.net/r/, and the plan was made from https://example.org/r/");
}

impl System {
    /// As [`fails`](Self::fails), for what is refused before any helper
    /// starts.
    fn fails_after_lock(&self, has: &str) {
        let job = self.apply();
        assert_eq!(job.state, State::Failed, "{job:?}");
        let error = job.error.unwrap();
        assert!(error.contains(has), "{error:?} should say {has:?}");
        assert!(self.world().starts.is_empty());
        assert!(self.store().read_ref(RefName::Staged).unwrap().is_none());
    }
}

#[test]
fn a_host_never_goes_back_even_applying() {
    let system = System::new();
    let top = Dir::root(system.root(), me()).unwrap();
    let trusted = Trusted::open(&top, me()).unwrap();
    let state = system.root().join("root.json");
    fs::write(&state, b"{\"root\":1}").unwrap();
    trusted
        .replace(
            &PIN.parse().unwrap(),
            &[("root.json".to_owned(), File::open(&state).unwrap())],
            &verify::Versions {
                root: 1,
                targets: 4,
                snapshot: 4,
                timestamp: 4,
            },
        )
        .unwrap();
    let job = system.apply();
    assert_eq!(job.state, State::Failed);
    assert!(job.error.unwrap().contains("targets"));
    let world = system.world();
    let setup = world.setup.as_ref().unwrap();
    assert_eq!(setup.repository.state, ["root.json"]);
    assert_eq!(world.handed, 1);
}

#[test]
fn a_job_cancelled_before_staging_changes_nothing() {
    for question in ["open", "package", "files"] {
        let system = System::new();
        system.world().cancel_on = Some(question);
        let job = system.apply();
        assert_eq!(job.state, State::Cancelled, "{question}: {job:?}");
        system.nothing_staged();
    }
    // Before it starts.
    let system = System::new();
    let (jobs, running, follow) = system.job();
    jobs.cancel(Caller::new(me(), None, me()), JobId::from_bytes([1; 16]))
        .unwrap();
    run(system.with(), system.digest, &system.plan, running);
    assert_eq!(follow.borrow().state, State::Cancelled);
    assert!(system.world().starts.is_empty());
}

/// Whether `done` holds before `deadline`, asked every few milliseconds.
fn until(deadline: Instant, mut done: impl FnMut() -> bool) -> bool {
    while !done() {
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    true
}

#[test]
fn it_waits_for_the_stores_lock_and_can_be_cancelled_meanwhile() {
    let system = System::new();
    let store = system.store();
    let mut held = Some(store.lock_shared().unwrap());
    let (jobs, running, mut follow) = system.job();
    std::thread::scope(|scope| {
        let with = system.with();
        let (digest, plan) = (system.digest, &system.plan);
        let worker = scope.spawn(move || run(with, digest, plan, running));
        // Bounded, so that a job which never waits, or never stops, fails
        // the test instead of hanging it.
        let deadline = Instant::now() + Duration::from_secs(10);
        let waited = until(deadline, || {
            follow.borrow_and_update().stage.as_deref() == Some("waiting")
        });
        if waited {
            jobs.cancel(Caller::new(me(), None, me()), JobId::from_bytes([1; 16]))
                .unwrap();
        }
        until(deadline, || worker.is_finished());
        // Let go of before anything is asserted, so that a job which didn't
        // stop can end, and the scope with it.
        held.take();
        worker.join().unwrap();
        assert!(waited, "the job never waited for the lock");
    });
    assert_eq!(follow.borrow().state, State::Cancelled);
    system.nothing_staged();
    assert!(system.world().starts.is_empty());
    // Let go of, it is taken.
    let held = store.lock_shared().unwrap();
    let (_jobs, running, follow) = system.job();
    std::thread::scope(|scope| {
        let with = system.with();
        let (digest, plan) = (system.digest, &system.plan);
        let worker = scope.spawn(move || run(with, digest, plan, running));
        std::thread::sleep(LOCK_RETRY * 2);
        drop(held);
        worker.join().unwrap();
    });
    assert_eq!(follow.borrow().state, State::Done);
}

#[test]
fn a_plan_is_checked_before_anyone_is_asked_for_a_password() {
    let system = System::new();
    let plans = Plans::default();
    let fails = |plans: &Plans, now: i64, kind: ErrorKind, has: &str| {
        let e = check(system.with(), plans, &system.digest, now).unwrap_err();
        assert_eq!(e.code, kind.code(), "{e:?}");
        assert!(
            e.message.contains(has),
            "{:?} should say {has:?}",
            e.message
        );
    };
    fails(&plans, NOW, ErrorKind::NoSuchPlan, "plan again");
    plans.keep(system.digest, system.plan.clone(), NOW);
    let plan = check(system.with(), &plans, &system.digest, NOW).unwrap();
    assert_eq!(plan, system.plan);
    // Still kept: it is forgotten only when its job starts.
    assert_eq!(plans.get(&system.digest, NOW), Some(system.plan.clone()));
    fails(
        &plans,
        system.plan.expires,
        ErrorKind::NoSuchPlan,
        "no plan",
    );

    let store = system.store();
    store.set_ref(RefName::Staged, 1).unwrap();
    fails(
        &plans,
        NOW,
        ErrorKind::AlreadyStaged,
        "generation 1 is staged already",
    );
    store.clear_ref(RefName::Staged).unwrap();
    store
        .new_generation(&lock_of(&[], &[], None), Some(1), None)
        .unwrap();
    store.set_ref(RefName::Current, 2).unwrap();
    fails(&plans, NOW, ErrorKind::PlanStale, "generation 2 is current");
    store.clear_ref(RefName::Current).unwrap();
    fails(
        &plans,
        NOW,
        ErrorKind::PlanStale,
        "no generation is current",
    );
    store.set_ref(RefName::Current, 1).unwrap();
    check(system.with(), &plans, &system.digest, NOW).unwrap();
    let file = system.root().join("etc/ordin/repository.toml");
    fs::write(
        &file,
        format!("url = \"https://example.net/r/\"\npin = \"{PIN}\"\n"),
    )
    .unwrap();
    fails(
        &plans,
        NOW,
        ErrorKind::PlanStale,
        "the repository is https://example.net/r/",
    );
    chmod(&file, 0o666);
    fails(&plans, NOW, ErrorKind::Misconfigured, "repository.toml");
}

#[test]
fn a_plan_is_stale_if_the_current_generation_differs_in_anything_it_starts_from() {
    let system = System::new();
    let plans = Plans::default();
    let stale = |change: fn(&mut ordin_plan::Start)| {
        let mut plan = system.plan.clone();
        change(&mut plan.from);
        plans.keep(system.digest, plan, NOW);
        let e = check(system.with(), &plans, &system.digest, NOW).unwrap_err();
        assert_eq!(e.code, ErrorKind::PlanStale.code(), "{e:?}");
        assert!(
            e.message
                .contains("generation 1 is current, and the plan starts from generation 1"),
            "{e:?}"
        );
    };
    // The same number, but another record, or another lock: each is stale.
    stale(|from| from.digest = Digest::blake3(b"another record"));
    stale(|from| from.lock = Digest::blake3(b"another lock"));
    plans.keep(system.digest, system.plan.clone(), NOW);
    check(system.with(), &plans, &system.digest, NOW).unwrap();
}

#[test]
fn an_apply_helper_may_take_two_hours() {
    assert_eq!(APPLY_TIME_LIMIT, Duration::from_secs(7200));
}

#[test]
fn a_plan_is_taken_once() {
    let system = System::new();
    let plans = Plans::default();
    plans.keep(system.digest, system.plan.clone(), NOW);
    assert_eq!(plans.take(&system.digest, NOW), Some(system.plan.clone()));
    assert_eq!(plans.take(&system.digest, NOW), None);
    assert_eq!(plans.get(&system.digest, NOW), None);
    // An expired one is never had, and is forgotten all the same.
    plans.keep(system.digest, system.plan.clone(), NOW);
    assert_eq!(plans.take(&system.digest, system.plan.expires), None);
    assert!(plans.kept().is_empty());
}

#[test]
fn a_helper_that_ends_unasked_fails_the_job() {
    for (question, has) in [
        ("open", "opening the repository"),
        ("package", "reading a package"),
        ("files", "writing a package's files"),
    ] {
        let system = System::new();
        system.world().dies_on = Some(question);
        system.fails(has);
    }
}

#[test]
fn a_packages_metadata_has_a_limit() {
    let system = System::new();
    system.world().metadata_size = Some(MAX_METADATA + 1);
    system.fails("metadata is 268435457 bytes, and at most 268435456 may be");
    // At the limit, it is taken.
    let system = System::new();
    system.world().metadata_size = Some(MAX_METADATA);
    let job = system.apply();
    assert_eq!(job.state, State::Done, "{job:?}");
}

#[test]
fn a_manifest_must_be_one_and_the_packages() {
    let system = System::adding(Made::new("nginx", "").with_manifest(b"{}".to_vec()));
    system.fails("nginx's manifest isn't one");
    // The lock names nginx, and the manifest another.
    let other = Made::new("other", "");
    let system = System::adding(Made {
        package: Package {
            name: "nginx".parse().unwrap(),
            ..other.package.clone()
        },
        ..other
    });
    system.fails("nginx's manifest names other");
}

#[test]
fn a_facet_the_lock_chose_must_be_the_packages() {
    let mut nginx = Made::new("nginx", "");
    nginx.package.facets = ["man".parse().unwrap()].into();
    let system = System::adding(nginx);
    system.fails("nginx has no facet man");
}

#[test]
fn a_tree_must_be_one() {
    let mut nginx = Made::new("nginx", "");
    let junk = b"not a tree".to_vec();
    nginx.trees[1] = (Digest::blake3(&junk), junk);
    let manifest = Made::manifest_of("nginx", r#"{"spdx":"NONE"}"#, &nginx.trees, "");
    let nginx = nginx.with_manifest(manifest.to_canonical_bytes().unwrap());
    let system = System::adding(nginx);
    system.fails("nginx's tree");
}

#[test]
fn a_package_the_store_holds_must_be_whole_there() {
    let system = System::new();
    // Its manifest, without its trees.
    let nginx = &system.nginx;
    system
        .store()
        .add_meta(&nginx.package.manifest, &nginx.manifest)
        .unwrap();
    let job = system.apply();
    assert_eq!(job.state, State::Failed);
    assert!(job.error.unwrap().contains("objects/meta"));
    assert!(system.store().read_ref(RefName::Staged).unwrap().is_none());
}

#[test]
fn a_package_whose_files_the_store_holds_needs_only_its_metadata() {
    let system = System::new();
    let store = system.store();
    for bytes in system.nginx.runtime.iter().chain(&system.libc.runtime) {
        store
            .add_file(&digests(bytes), |c| c.write_all(bytes))
            .unwrap();
    }
    let job = system.apply();
    assert_eq!(job.state, State::Done, "{job:?}");
    let Some(JobResult::Apply(staged)) = job.result else {
        panic!();
    };
    assert_eq!((staged.packages, staged.files, staged.bytes), (1, 0, 0));
    let world = system.world();
    assert_eq!(world.packages_asked, [system.nginx.package.manifest]);
    assert!(world.files_asked.is_empty());
    assert!(store.has_meta(&system.nginx.package.manifest).unwrap());
}
