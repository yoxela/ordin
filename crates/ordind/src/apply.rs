// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! `v1.apply` (ORD-431): a plan made into a generation, staged, while the
//! system keeps running.
//!
//! 1. Before anyone is asked for a password, the plan must be one this
//!    daemon made and kept, not yet expired; the repository configured
//!    must still be the plan's; the generation the plan starts from must
//!    still be current; and no generation may be staged ([`check`]). The
//!    plan is then forgotten as its job starts: it is applied once.
//! 2. The job waits for the store's lock, held exclusive from then until
//!    the generation is staged, and checks the system again under it.
//! 3. An unpack helper, which may write only into `/var/lib/ordin/unpack`
//!    and has no network, reopens the plan's snapshot through a fetch
//!    helper, which has the network and nothing else. The snapshot must be
//!    the plan's, by name and index digest, the lock the plan's, and each
//!    package's signatures those the plan lists.
//! 4. For each package the store doesn't hold whole, the helper writes its
//!    metadata into a memfd this daemon made and then sealed. Each object
//!    is believed only once its BLAKE3 digest is what names it: the
//!    manifest must be the lock's, the trees and license texts exactly
//!    those it names, and the signatures exactly the plan's. A package
//!    with hooks that must run before a generation is staged is refused
//!    until they can run (ORD-580), wherever it comes from. The helper then
//!    writes the files of the facets the lock chose that the store lacks.
//! 5. Once both helpers have ended, so that nothing can still write a
//!    file, this daemon takes the directory back and each file in with
//!    `ordin_store::Store::adopt_file`, which believes it only once the
//!    kernel has measured it as its tree says. Each package's manifest is
//!    added last, after its files.
//! 6. `/usr` is composed, the generation written as a child of the one the
//!    plan starts from, and `refs/staged` pointed at it. Nothing of `/etc`
//!    is touched: that is the switch's (ORD-530).
//!
//! It can be cancelled until it begins to stage: what it added until then
//! is only objects nothing refers to, which garbage collection removes.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::fs::FileExt;
use std::path::Path;
use std::time::Duration;

use ordin_api::{ErrorKind, JobResult, RpcError, Staged};
use ordin_compose::Accounts;
use ordin_config::Repository;
use ordin_core::{Algorithm, Digest, PackageName};
use ordin_helper_api::Confinement;
use ordin_helper_api::unpack::{
    self, Answer, FILES, MAX_FILES, MAX_METADATA, MAX_OBJECTS, Object, ObjectKind, Request,
};
use ordin_helper_api::verify::{self, Current};
use ordin_manifest::{Manifest, Phase};
use ordin_plan::{Package, Plan};
use ordin_store::{Exclusive, RefName, Store, Verity};
use ordin_tree::{FileDigests, Kind, Tree};

use crate::beneath::Dir;
use crate::helpers::{self, Roles, Running as Helper};
use crate::jobs::{self, End};
use crate::plan::{
    STORE, Starting, error, handed, helper, holding, input, malformed, mirrors, not_back, refused,
    signatures, snapshot,
};
use crate::trusted::Trusted;

/// How long each helper applying a plan may take: one unpack helper writes
/// every file a plan needs, which may be a whole system's.
pub const APPLY_TIME_LIMIT: Duration = Duration::from_secs(2 * 60 * 60);

/// How often the store's lock is tried while someone else holds it.
const LOCK_RETRY: Duration = Duration::from_millis(100);

/// The phases whose hooks run before a generation is staged, which this
/// version can't run yet (ORD-580).
const BEFORE_STAGING: [Phase; 2] = [Phase::Check, Phase::PreApply];

/// What the daemon applies with: its root, its user, the store's need for
/// fs-verity, and how helpers are started.
#[derive(Clone, Copy)]
pub struct Applying<'a> {
    /// How helpers are started.
    pub roles: &'a dyn Roles,
    /// The root of the system served.
    pub root: &'a Path,
    /// The daemon's user.
    pub me: u32,
    /// Whether the store must have fs-verity.
    pub verity: Verity,
}

/// Why a job stopped before it staged anything.
#[derive(Debug)]
enum Stop {
    /// It was told to.
    Cancelled,
    /// It failed.
    Failed(RpcError),
}

impl From<RpcError> for Stop {
    fn from(e: RpcError) -> Self {
        Self::Failed(e)
    }
}

/// The store's failure.
fn store_failed(e: ordin_store::Error) -> RpcError {
    error(ErrorKind::Failed, format!("{e:#}"))
}

/// A plan that can't be applied as the system is now.
fn stale(why: impl std::fmt::Display) -> RpcError {
    error(ErrorKind::PlanStale, format!("{why}: plan again"))
}

/// The store beneath `root`.
fn open_store(root: &Path, verity: Verity) -> Result<Store, RpcError> {
    Store::open(&root.join(STORE), verity).map_err(store_failed)
}

/// Refuses `plan` unless the system is as it was when the plan was made:
/// the generation it starts from current, and none staged.
fn ready(store: &Store, plan: &Plan) -> Result<(), RpcError> {
    if let Some((staged, _)) = store.read_ref(RefName::Staged).map_err(store_failed)? {
        return Err(error(
            ErrorKind::AlreadyStaged,
            format!(
                "generation {} is staged already; apply a plan once it is committed or rejected",
                staged.generation
            ),
        ));
    }
    let from = &plan.from;
    match store.read_ref(RefName::Current).map_err(store_failed)? {
        None => Err(stale(format!(
            "no generation is current, and the plan starts from generation {}",
            from.generation
        ))),
        Some((current, record))
            if current.generation != from.generation
                || current.digest != from.digest
                || record.lock != from.lock =>
        {
            Err(stale(format!(
                "generation {} is current, and the plan starts from generation {}",
                current.generation, from.generation
            )))
        }
        Some(_) => Ok(()),
    }
}

/// The repository configured beneath `top`, if it is the one `plan` was
/// made from.
fn same_repository(top: &Dir, me: u32, plan: &Plan) -> Result<Repository, RpcError> {
    let repositories = crate::config::repositories(top, me).map_err(input(true))?;
    let repository = repositories.repository;
    if repository.url != plan.repository.url {
        return Err(stale(format!(
            "the repository is {}, and the plan was made from {}",
            repository.url, plan.repository.url
        )));
    }
    Ok(repository)
}

/// The plan `digest`, of those `plans` keeps, at `now`, if it can be
/// applied to the system as it is: what is checked before anyone is asked
/// for a password, and checked again once the store is locked. It is still
/// kept.
///
/// # Errors
///
/// There is no such plan, or it has expired; the repository configured
/// isn't the plan's; the generation it starts from isn't current; or a
/// generation is staged already.
pub fn check(
    with: Applying<'_>,
    plans: &crate::plan::Plans,
    digest: &Digest,
    now: i64,
) -> Result<Plan, RpcError> {
    let plan = plans.get(digest, now).ok_or_else(|| no_plan(digest))?;
    let top = Dir::root(with.root, with.me).map_err(input(false))?;
    same_repository(&top, with.me, &plan)?;
    ready(&open_store(with.root, with.verity)?, &plan)?;
    Ok(plan)
}

/// There is no plan `digest` to apply.
pub fn no_plan(digest: &Digest) -> RpcError {
    error(
        ErrorKind::NoSuchPlan,
        format!(
            "there is no plan {digest} to apply: plans are kept for an hour, applied once, and \
             forgotten when the daemon stops; plan again"
        ),
    )
}

/// `v1.apply`'s job, from start to end: `plan`, whose identity is
/// `digest`, staged.
pub fn run(with: Applying<'_>, digest: Digest, plan: &Plan, running: jobs::Running) {
    let id = running.id();
    let end = match apply(with, digest, plan, &running) {
        Ok(staged) => {
            tracing::info!(
                job = %id,
                plan = %digest,
                generation = staged.generation,
                packages = staged.packages,
                files = staged.files,
                bytes = staged.bytes,
                "staged"
            );
            End::Done(JobResult::Apply(staged))
        }
        Err(Stop::Cancelled) => {
            tracing::info!(job = %id, "cancelled");
            End::Cancelled
        }
        Err(Stop::Failed(e)) => {
            tracing::error!(job = %id, plan = %digest, "failed: {}", e.message);
            End::Failed(e.message)
        }
    };
    running.end(end);
}

/// Moves the job on to `stage`, from which it can be cancelled.
fn go_on(running: &jobs::Running, stage: &str) -> Result<(), Stop> {
    moved(running, stage, true)
}

/// Moves the job on to `stage`, from which it can be cancelled or not,
/// unless it was told to stop.
fn moved(running: &jobs::Running, stage: &str, cancellable: bool) -> Result<(), Stop> {
    if running.stage(stage, cancellable) {
        Ok(())
    } else {
        Err(Stop::Cancelled)
    }
}

/// The store, locked exclusive once nobody else holds its lock.
fn locked<'s>(store: &'s Store, running: &jobs::Running) -> Result<Exclusive<'s>, Stop> {
    loop {
        if let Some(held) = store.try_exclusive().map_err(store_failed)? {
            return Ok(held);
        }
        go_on(running, "waiting")?;
        std::thread::sleep(LOCK_RETRY);
    }
}

/// Stages `plan`.
fn apply(
    with: Applying<'_>,
    digest: Digest,
    plan: &Plan,
    running: &jobs::Running,
) -> Result<Staged, Stop> {
    let Applying {
        roles, root, me, ..
    } = with;
    let top = Dir::root(root, me).map_err(input(false))?;
    let store = open_store(root, with.verity)?;
    go_on(running, "waiting")?;
    let held = locked(&store, running)?;
    go_on(running, "checking")?;
    let repository = &same_repository(&top, me, plan)?;
    ready(&store, plan)?;
    let login = crate::config::login(&top, repository, me).map_err(input(true))?;
    let installed = ordin_compose::read_lock(&store, &plan.from.lock)
        .map_err(|e| error(ErrorKind::Failed, format!("{:#}", anyhow::Error::from(e))))?;
    let wanted = crate::asked::asked(&installed, &plan.request).map_err(refused)?;
    let user = helpers::helper_user(&top, me).map_err(input(true))?;
    let trusted = Trusted::open(&top, me).map_err(input(false))?;
    let kept = trusted.load(&repository.pin).map_err(input(false))?;
    let into = helpers::unpack(&top, me, user).map_err(input(false))?;
    let starting = Starting {
        roles,
        user,
        time: APPLY_TIME_LIMIT,
    };

    go_on(running, "opening")?;
    let (names, fds) = handed(kept.as_ref())?;
    let mut unpacker = starting.start(unpack::ROLE, Confinement::WriteInto, &[into.as_fd()])?;
    drop(into);
    let setup = unpack::Setup {
        repository: verify::Repository {
            pin: repository.pin,
            state: names,
        },
        snapshot: unpack::Bound {
            snapshot: plan.repository.snapshot.name.clone(),
            index: plan.repository.snapshot.index,
        },
        allow_stale: false,
        trusted_root: None,
    };
    let lent: Vec<_> = fds.iter().map(AsFd::as_fd).collect();
    ordin_helper_api::Talk::send(&mut unpacker, &setup, &lent)
        .map_err(helper("setting the unpack helper up"))?;
    drop(fds);
    let mut fetcher = starting.fetch(
        mirrors(&repository.url, &repository.mirrors),
        repository.ports(),
        login,
    )?;
    let mut talk = Unpacking {
        unpack: &mut unpacker,
        fetch: &mut fetcher,
    };
    let lock_bytes = plan
        .lock
        .to_canonical_bytes()
        .map_err(|e| error(ErrorKind::Failed, format!("the plan's lock: {e}")))?;
    let opened = talk.open(&wanted.ask, &lock_bytes)?;
    not_back(kept.as_ref(), &opened.repository)?;
    believed(&opened, plan, &Digest::blake3(&lock_bytes))?;

    let mut taking = Taking::default();
    for package in &plan.lock.packages {
        go_on(running, "fetching")?;
        taking.package(&mut talk, held.store(), plan, package)?;
    }
    unpacker
        .finish()
        .map_err(helper("ending the unpack helper"))?;
    fetcher
        .finish()
        .map_err(helper("ending the fetch helper"))?;

    go_on(running, "taking in")?;
    let (files, bytes) = taking.take_in(&top, me, held.store())?;
    go_on(running, "composing")?;
    let image = ordin_compose::compose(held.store(), &plan.lock, &Accounts::default())
        .map_err(|e| error(ErrorKind::Failed, format!("{:#}", anyhow::Error::from(e))))?;
    moved(running, "staging", false)?;
    let (generation, record) = held
        .new_generation(&plan.lock, Some(plan.from.generation), Some(&image))
        .map_err(store_failed)?;
    held.set_ref(RefName::Staged, generation.number)
        .map_err(store_failed)?;
    drop(held);
    Ok(Staged {
        plan: digest,
        generation: generation.number,
        record,
        packages: taking.packages,
        files,
        bytes,
    })
}

/// Refuses what an unpack helper opened unless it is what `plan` was made
/// from: its snapshot, its lock, whose identity is `lock`, and each
/// package's signatures.
fn believed(opened: &unpack::Opened, plan: &Plan, lock: &Digest) -> Result<(), RpcError> {
    let repository: &Current = &opened.repository;
    if !repository.stale.is_empty() {
        return Err(malformed(
            "it opened expired metadata, which wasn't allowed",
        ));
    }
    if snapshot(repository) != plan.repository.snapshot {
        return Err(malformed(format!(
            "it opened the snapshot {}, and the plan's is {}",
            repository.snapshot, plan.repository.snapshot.name
        )));
    }
    if opened.lock != *lock {
        return Err(malformed(format!(
            "it checked the lock {}, and the plan's is {lock}",
            opened.lock
        )));
    }
    let found = signatures(&opened.packages, &plan.lock)?;
    for package in &plan.lock.packages {
        let none = BTreeSet::new();
        let theirs = found.get(&package.manifest).unwrap_or(&none);
        let ours = plan.signatures.get(&package.manifest).unwrap_or(&none);
        differ(&package.name, ours, theirs)?;
    }
    Ok(())
}

/// Refuses `found`, the signatures of `name` found as it is applied,
/// unless they are `planned`, the plan's, naming one missing or extra.
fn differ(
    name: &PackageName,
    planned: &BTreeSet<Digest>,
    found: &BTreeSet<Digest>,
) -> Result<(), RpcError> {
    if let Some(missing) = planned.difference(found).next() {
        return Err(error(
            ErrorKind::Failed,
            format!("{name} doesn't carry the signature {missing}, which the plan lists"),
        ));
    }
    if let Some(extra) = found.difference(planned).next() {
        return Err(error(
            ErrorKind::Failed,
            format!("{name} carries the signature {extra}, which the plan doesn't list"),
        ));
    }
    Ok(())
}

/// Refuses `manifest`, `name`'s, if it has hooks that must run before a
/// generation is staged.
fn no_hooks(name: &PackageName, manifest: &Manifest) -> Result<(), RpcError> {
    let phases: Vec<&str> = BEFORE_STAGING
        .iter()
        .filter(|p| manifest.hooks.contains_key(p))
        .map(|p| p.as_str())
        .collect();
    if phases.is_empty() {
        return Ok(());
    }
    Err(error(
        ErrorKind::Failed,
        format!(
            "{name} has {} hooks, which this version of Ordin can't run yet: it can't be applied",
            phases.join(" and ")
        ),
    ))
}

/// The unpack helper, and the fetch helper it reads through.
struct Unpacking<'a> {
    unpack: &'a mut Helper,
    fetch: &'a mut Helper,
}

impl Unpacking<'_> {
    /// Asks `request` of the unpack helper, with `fds`.
    fn relay(
        &mut self,
        request: &Request,
        fds: &[std::os::fd::BorrowedFd<'_>],
        what: &str,
    ) -> Result<Answer, RpcError> {
        ordin_helper_api::relay::<Answer, _, _>(self.unpack, self.fetch, None, request, fds)
            .map_err(helper(what))
    }

    /// Opens the plan's snapshot, and checks `lock`, the plan's, against
    /// it as the answer to `ask`.
    fn open(&mut self, ask: &verify::Ask, lock: &[u8]) -> Result<unpack::Opened, RpcError> {
        let fd = holding(lock)?;
        let answer = self.relay(
            &Request::Open(ask.clone()),
            &[fd.as_fd()],
            "opening the repository",
        )?;
        match answer {
            Answer::Opened(opened) => Ok(opened),
            other => Err(malformed(format!("{other:?} isn't an opened snapshot"))),
        }
    }

    /// The metadata of the package `manifest`, in a memfd, sealed.
    fn package(&mut self, manifest: Digest) -> Result<(OwnedFd, Vec<Object>), RpcError> {
        let fd = verify::memfd().map_err(helper("making a memfd"))?;
        let answer = self.relay(
            &Request::Package { manifest },
            &[fd.as_fd()],
            "reading a package",
        )?;
        match answer {
            Answer::Package(objects) => Ok((fd, objects)),
            other => Err(malformed(format!("{other:?} isn't a package's metadata"))),
        }
    }

    /// Asks for the files `files` of the package `manifest`.
    fn files(&mut self, manifest: Digest, files: &[FileDigests]) -> Result<(), RpcError> {
        let digests: Vec<Digest> = files.iter().map(|f| f.fsverity).collect();
        let list = holding(&unpack::list(&digests))?;
        let answer = self.relay(
            &Request::Files { manifest },
            &[list.as_fd()],
            "writing a package's files",
        )?;
        let Answer::Written(said) = answer else {
            return Err(malformed(format!("{answer:?} isn't the files written")));
        };
        let bytes = files.iter().fold(0_u64, |n, f| n.saturating_add(f.size));
        let count = u64::try_from(files.len()).unwrap_or(u64::MAX);
        if said.files != count || said.bytes != bytes {
            return Err(malformed(format!(
                "it wrote {} files of {} bytes, and was asked for {count} of {bytes}",
                said.files, said.bytes
            )));
        }
        Ok(())
    }
}

/// A package's metadata, checked.
#[derive(Debug)]
struct Metadata {
    /// Its manifest, decoded.
    manifest: Manifest,
    /// Its manifest's bytes, which name the package.
    manifest_bytes: Vec<u8>,
    /// Its trees, its license texts and its signatures, by digest.
    objects: BTreeMap<Digest, (ObjectKind, Vec<u8>)>,
}

/// What a package's metadata names that `found` lacks or adds, for `what`:
/// the first of each.
fn exactly(what: &str, named: &BTreeSet<Digest>, found: &BTreeSet<Digest>) -> Result<(), RpcError> {
    if let Some(missing) = named.difference(found).next() {
        return Err(malformed(format!("it left out the {what} {missing}")));
    }
    if let Some(extra) = found.difference(named).next() {
        return Err(malformed(format!(
            "it gave the {what} {extra}, which isn't named"
        )));
    }
    Ok(())
}

/// The metadata of `package` that a helper wrote into `fd`, said to be
/// `objects`, once `fd` is sealed and every object is checked against the
/// digest that names it: the manifest must be the package's, its trees and
/// license texts exactly those it names, and its signatures exactly
/// `signed`, the plan's.
fn metadata(
    package: &Package,
    signed: &BTreeSet<Digest>,
    fd: &OwnedFd,
    objects: &[Object],
) -> Result<Metadata, RpcError> {
    let name = &package.name;
    if objects.len() > MAX_OBJECTS {
        return Err(malformed(format!(
            "{name}'s metadata is {} objects, and at most {MAX_OBJECTS} may be",
            objects.len()
        )));
    }
    verify::seal(fd).map_err(helper("sealing what a helper wrote"))?;
    let held = rustix::fs::fstat(fd)
        .map_err(|e| error(ErrorKind::Failed, format!("reading {name}'s metadata: {e}")))?;
    let held = u64::try_from(held.st_size).unwrap_or(u64::MAX);
    if held > MAX_METADATA {
        return Err(malformed(format!(
            "{name}'s metadata is {held} bytes, and at most {MAX_METADATA} may be"
        )));
    }
    let file = File::from(
        fd.try_clone()
            .map_err(|e| error(ErrorKind::Failed, format!("reading {name}'s metadata: {e}")))?,
    );
    let mut manifest_bytes = None;
    let mut found: BTreeMap<Digest, (ObjectKind, Vec<u8>)> = BTreeMap::new();
    for object in objects {
        let end = object.offset.checked_add(object.length);
        if end.is_none_or(|end| end > held) {
            return Err(malformed(format!(
                "{name}'s object {} is beyond the {held} bytes written",
                object.digest
            )));
        }
        let length = usize::try_from(object.length)
            .map_err(|_| malformed(format!("{name}'s object {} is too long", object.digest)))?;
        let mut bytes = vec![0; length];
        file.read_exact_at(&mut bytes, object.offset)
            .map_err(|e| error(ErrorKind::Failed, format!("reading {name}'s metadata: {e}")))?;
        if object.digest.algorithm() != Algorithm::Blake3 || Digest::blake3(&bytes) != object.digest
        {
            return Err(malformed(format!(
                "{name}'s object {} isn't what that digest names",
                object.digest
            )));
        }
        if object.kind == ObjectKind::Manifest {
            if object.digest != package.manifest || manifest_bytes.is_some() {
                return Err(malformed(format!(
                    "it gave {} as {name}'s manifest, which is {}",
                    object.digest, package.manifest
                )));
            }
            manifest_bytes = Some(bytes);
        } else if found.insert(object.digest, (object.kind, bytes)).is_some() {
            return Err(malformed(format!(
                "{name}'s object {} is there twice",
                object.digest
            )));
        }
    }
    let manifest_bytes =
        manifest_bytes.ok_or_else(|| malformed(format!("it gave no manifest of {name}")))?;
    let (manifest, _) = Manifest::from_signed_bytes(&manifest_bytes).map_err(|e| {
        error(
            ErrorKind::Failed,
            format!("{name}'s manifest isn't one: {e}"),
        )
    })?;
    if manifest.name != *name {
        return Err(error(
            ErrorKind::Failed,
            format!("{name}'s manifest names {}", manifest.name),
        ));
    }
    no_hooks(name, &manifest)?;
    let of = |kind: ObjectKind| -> BTreeSet<Digest> {
        found
            .iter()
            .filter(|(_, (k, _))| *k == kind)
            .map(|(d, _)| *d)
            .collect()
    };
    let trees: BTreeSet<Digest> = manifest.facets.values().map(|f| f.tree).collect();
    exactly(&format!("tree of {name}"), &trees, &of(ObjectKind::Tree))?;
    let texts: BTreeSet<Digest> = manifest.license.texts.values().copied().collect();
    exactly(
        &format!("license text of {name}"),
        &texts,
        &of(ObjectKind::LicenseText),
    )?;
    differ(name, signed, &of(ObjectKind::Signature))?;
    Ok(Metadata {
        manifest,
        manifest_bytes,
        objects: found,
    })
}

/// The files of the facets `package` chose, of `trees`, the trees its
/// manifest names, by digest.
fn chosen_files(
    package: &Package,
    manifest: &Manifest,
    trees: &BTreeMap<Digest, Tree>,
) -> Result<Vec<FileDigests>, RpcError> {
    let mut files = Vec::new();
    for facet in &package.facets {
        let tree = manifest
            .facets
            .get(facet)
            .and_then(|f| trees.get(&f.tree))
            .ok_or_else(|| {
                error(
                    ErrorKind::Failed,
                    format!("{} has no facet {facet}", package.name),
                )
            })?;
        for entry in tree.entries() {
            if let Kind::File(file) = &entry.kind {
                files.push(FileDigests {
                    size: file.size,
                    content: file.content,
                    fsverity: file.fsverity,
                });
            }
        }
    }
    Ok(files)
}

/// What a plan's packages bring into the store, as they are read.
#[derive(Debug, Default)]
struct Taking {
    /// How many packages were taken from the repository.
    packages: u64,
    /// The files asked for, by fs-verity digest, to take in.
    files: BTreeMap<Digest, FileDigests>,
    /// Each manifest read, with its bytes, to add once the files are in.
    manifests: Vec<(Digest, Vec<u8>)>,
}

impl Taking {
    /// The files of `chosen` that neither the store has nor were asked for
    /// already, each once.
    fn lacking(
        &self,
        store: &Store,
        chosen: Vec<FileDigests>,
    ) -> Result<Vec<FileDigests>, RpcError> {
        let mut lacking = BTreeMap::new();
        for file in chosen {
            if self.files.contains_key(&file.fsverity) || lacking.contains_key(&file.fsverity) {
                continue;
            }
            if !store.has_file(&file.fsverity).map_err(store_failed)? {
                lacking.insert(file.fsverity, file);
            }
        }
        Ok(lacking.into_values().collect())
    }

    /// Brings in what `package` needs that `store` lacks: nothing if the
    /// store holds it whole, its manifest checked for hooks all the same;
    /// else its metadata, checked, and the files the store lacks, asked
    /// of the helper.
    fn package(
        &mut self,
        talk: &mut Unpacking<'_>,
        store: &Store,
        plan: &Plan,
        package: &Package,
    ) -> Result<(), RpcError> {
        let compose = |e: ordin_compose::Error| {
            error(ErrorKind::Failed, format!("{:#}", anyhow::Error::from(e)))
        };
        if store.has_meta(&package.manifest).map_err(store_failed)? {
            let manifest = ordin_compose::read_manifest(store, package).map_err(compose)?;
            no_hooks(&package.name, &manifest)?;
            let trees = ordin_compose::read_trees(store, package, &manifest).map_err(compose)?;
            let trees: BTreeMap<Digest, Tree> = package
                .facets
                .iter()
                .filter_map(|f| manifest.facets.get(f).map(|e| e.tree))
                .zip(trees)
                .collect();
            let chosen = chosen_files(package, &manifest, &trees)?;
            if self.lacking(store, chosen)?.is_empty() {
                return Ok(());
            }
        }
        let none = BTreeSet::new();
        let signed = plan.signatures.get(&package.manifest).unwrap_or(&none);
        let (fd, objects) = talk.package(package.manifest)?;
        let metadata = metadata(package, signed, &fd, &objects)?;
        drop(fd);
        let mut trees = BTreeMap::new();
        for (digest, (kind, bytes)) in &metadata.objects {
            match kind {
                ObjectKind::Signature => {
                    store
                        .add_signature(&package.manifest, bytes)
                        .map_err(store_failed)?;
                }
                ObjectKind::Tree => {
                    let (tree, _) = Tree::from_canonical_bytes(bytes).map_err(|e| {
                        error(
                            ErrorKind::Failed,
                            format!("{}'s tree {digest} isn't one: {e}", package.name),
                        )
                    })?;
                    store.add_meta(digest, bytes).map_err(store_failed)?;
                    trees.insert(*digest, tree);
                }
                ObjectKind::LicenseText | ObjectKind::Manifest => {
                    store.add_meta(digest, bytes).map_err(store_failed)?;
                }
            }
        }
        let chosen = chosen_files(package, &metadata.manifest, &trees)?;
        let lacking = self.lacking(store, chosen)?;
        for batch in lacking.chunks(MAX_FILES) {
            talk.files(package.manifest, batch)?;
        }
        self.files
            .extend(lacking.into_iter().map(|f| (f.fsverity, f)));
        self.manifests
            .push((package.manifest, metadata.manifest_bytes));
        self.packages = self.packages.saturating_add(1);
        Ok(())
    }

    /// Takes every file asked for into `store`, from the unpack helper's
    /// directory beneath `top`, then adds each manifest: once the helper
    /// has ended. Returns how many files were added, and their bytes.
    fn take_in(&self, top: &Dir, me: u32, store: &Store) -> Result<(u64, u64), RpcError> {
        let parent = helpers::store(top, me).map_err(input(false))?;
        let dir = ordin_store::take_back(parent.fd(), helpers::UNPACK).map_err(store_failed)?;
        let (mut files, mut bytes) = (0_u64, 0_u64);
        if !self.files.is_empty() {
            let written = ordin_store::take_back(dir.as_fd(), FILES).map_err(store_failed)?;
            for file in self.files.values() {
                let added = store
                    .adopt_file(written.as_fd(), &unpack::file_name(&file.fsverity), file)
                    .map_err(store_failed)?;
                if added.new {
                    files = files.saturating_add(1);
                    bytes = bytes.saturating_add(file.size);
                }
            }
        }
        for (digest, manifest) in &self.manifests {
            store.add_meta(digest, manifest).map_err(store_failed)?;
        }
        Ok((files, bytes))
    }
}

#[cfg(test)]
mod tests;
