// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! `v1.plan` (ORD-430): what a change would do, worked out by helpers and
//! believed only once a verify helper has checked it.
//!
//! 1. The repository comes from `/etc/ordin/repository.toml`, and its
//!    credentials from `/etc/ordin/auth`, each checked as root's alone
//!    ([`config`](crate::config)). Callers never name a repository.
//! 2. The current generation's lock is what the request is made against
//!    ([`asked`](crate::asked)).
//! 3. A verify helper, which may write only into the scratch directory,
//!    refreshes the repository's trusted state, which comes from
//!    `/var/lib/ordin/repos/` in sealed memfds, through a fetch helper,
//!    which has the network and nothing else; an updates repository has a
//!    fetch helper of its own, with no credentials. The new state comes
//!    back in memfds, and is kept only if no role's version went back
//!    ([`trusted`](crate::trusted)).
//! 4. The verify helper finds the candidates, a solve helper, which can
//!    reach nothing, resolves them, and the verify helper checks the lock
//!    it gives.
//! 5. The plan is that lock, how it differs from the installed one, and
//!    what it is bound to: the generation it starts from, and each
//!    repository's snapshot and role versions. It expires in an hour.
//!
//! Nothing a helper says is believed beyond what it is for: what it
//! writes is read only from memfds this daemon made and then sealed,
//! each no longer than the helper said, and text it sends is shown only
//! once anything that could move a terminal is taken out.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::fs::FileExt;
use std::path::Path;
use std::sync::Mutex;

use ordin_api::{ErrorKind, Offered, PassedOver, Planned, RpcError, Signer};
use ordin_config::{Repositories, Repository, Updates};
use ordin_core::{Algorithm, Digest, PackageName};
use ordin_helper_api::verify::{self, Current, MAX_STATE_FILE, MAX_STATE_FILES, StateFile};
use ordin_helper_api::{Confinement, Limits, PROTOCOL, Start, fetch, solve};
use ordin_plan::{Bound, Lock, MAX_SIGNATURES, Plan, Request, RoleVersions, Scope, Snapshot};
use ordin_store::{RefName, Store, Verity};

use crate::asked::{self, AskError};
use crate::beneath::{Dir, InputError};
use crate::helpers::{self, Roles, Running};
use crate::trusted::{ReplaceError, Trusted, check_versions};

/// How long a plan may be applied for, in seconds.
pub const LIFETIME: i64 = 60 * 60;

/// How many plans are kept at once.
pub const MAX_PLANS: usize = 32;

/// Where the store is below a system's root.
pub(crate) const STORE: &str = "var/lib/ordin";

/// How long each helper making a plan may take.
const PLAN_TIME_LIMIT: std::time::Duration = ordin_helper_api::TIME_LIMIT;

/// A plan made, as kept and as answered.
#[derive(Debug)]
pub struct Made {
    /// The plan's identity.
    pub digest: Digest,
    /// The plan.
    pub plan: Plan,
    /// The answer to `v1.plan`.
    pub planned: Planned,
}

/// The plans made, by identity, until each expires: what `v1.apply`
/// (ORD-431) will apply. They are kept in memory only, so a plan is
/// forgotten when the daemon stops.
#[derive(Debug, Default)]
pub struct Plans(Mutex<BTreeMap<Digest, Plan>>);

impl Plans {
    /// Keeps `plan` as `digest`, at `now`. Those expired are forgotten
    /// first, then, if there would be more than [`MAX_PLANS`], those that
    /// expire soonest.
    pub fn keep(&self, digest: Digest, plan: Plan, now: i64) {
        let mut plans = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        plans.retain(|_, p| !p.expired(now));
        plans.insert(digest, plan);
        while plans.len() > MAX_PLANS {
            let soonest = plans
                .iter()
                .min_by_key(|(d, p)| (p.expires, **d))
                .map(|(d, _)| *d);
            match soonest {
                Some(d) => drop(plans.remove(&d)),
                None => break,
            }
        }
    }

    /// The plan `digest`, if it is kept and hasn't expired at `now`. It is
    /// forgotten: a plan is applied once.
    pub fn take(&self, digest: &Digest, now: i64) -> Option<Plan> {
        let mut plans = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        plans.remove(digest).filter(|p| !p.expired(now))
    }

    /// The plan `digest`, if it is kept and hasn't expired at `now`, still
    /// kept.
    pub fn get(&self, digest: &Digest, now: i64) -> Option<Plan> {
        let plans = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        plans.get(digest).filter(|p| !p.expired(now)).cloned()
    }

    /// The identities of the plans kept, and when each expires.
    #[cfg(test)]
    pub fn kept(&self) -> Vec<(Digest, i64)> {
        let plans = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        plans.iter().map(|(d, p)| (*d, p.expires)).collect()
    }
}

/// Seconds since 1970-01-01T00:00:00 UTC.
pub fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

/// An error with a message, of `kind`.
pub(crate) fn error(kind: ErrorKind, message: impl Into<String>) -> RpcError {
    RpcError::new(kind, message)
}

/// `text`, from a helper, with every control character but a newline
/// shown as a replacement character, so that it can't move a terminal.
pub fn printable(text: &str) -> String {
    text.chars()
        .map(|c| {
            if c.is_control() && c != '\n' {
                char::REPLACEMENT_CHARACTER
            } else {
                c
            }
        })
        .collect()
}

/// A helper's failure, for `what` it was doing.
pub(crate) fn helper(what: &str) -> impl FnOnce(ordin_helper_api::Error) -> RpcError + '_ {
    move |e| error(ErrorKind::Failed, printable(&format!("{what}: {e}")))
}

/// A helper said what it shouldn't.
pub(crate) fn malformed(what: impl Into<String>) -> RpcError {
    error(
        ErrorKind::Failed,
        printable(&format!("a helper answered wrongly: {}", what.into())),
    )
}

/// What can't be read or kept, for `misconfigured`, an error in what the
/// administrator wrote.
pub(crate) fn input(misconfigured: bool) -> impl FnOnce(InputError) -> RpcError {
    move |e| {
        let kind = if misconfigured {
            ErrorKind::Misconfigured
        } else {
            ErrorKind::Failed
        };
        error(kind, e.to_string())
    }
}

/// What a request can't ask.
pub(crate) fn refused(e: AskError) -> RpcError {
    let kind = match e {
        AskError::NotInstalled(_) => ErrorKind::NotInstalled,
        AskError::Expression { .. } | AskError::Nothing(_) => ErrorKind::InvalidParams,
    };
    error(kind, e.to_string())
}

/// A state not kept.
fn not_kept(e: ReplaceError) -> RpcError {
    match e {
        ReplaceError::RolledBack(e) => error(ErrorKind::RolledBack, e.to_string()),
        ReplaceError::Input(e) => input(false)(e),
    }
}

/// The installed generation: what it is, and its lock.
struct Installed {
    start: ordin_plan::Start,
    lock: Lock,
}

/// The generation current on the system at `root`.
fn installed(root: &Path) -> Result<Installed, RpcError> {
    let failed = |e: ordin_store::Error| error(ErrorKind::Failed, format!("{e:#}"));
    let store = Store::open(&root.join(STORE), Verity::WhereSupported).map_err(failed)?;
    let (current, record) = store
        .read_ref(RefName::Current)
        .map_err(failed)?
        .ok_or_else(|| {
            error(
                ErrorKind::NoSuchGeneration,
                "no generation is current: install one first",
            )
        })?;
    let lock = ordin_compose::read_lock(&store, &record.lock)
        .map_err(|e| error(ErrorKind::Failed, format!("{:#}", anyhow::Error::from(e))))?;
    Ok(Installed {
        start: ordin_plan::Start {
            generation: current.generation,
            digest: current.digest,
            lock: record.lock,
        },
        lock,
    })
}

/// A memfd holding `bytes`, sealed.
pub(crate) fn holding(bytes: &[u8]) -> Result<OwnedFd, RpcError> {
    let fd = verify::memfd().map_err(helper("making a memfd"))?;
    let mut file = File::from(fd);
    file.write_all(bytes)
        .map_err(|e| error(ErrorKind::Failed, format!("filling a memfd: {e}")))?;
    let fd = OwnedFd::from(file);
    verify::seal(&fd).map_err(helper("sealing a memfd"))?;
    Ok(fd)
}

/// A memfd holding what `file` holds, sealed: a file of the trusted
/// state, which is no longer than a state's file may be.
fn copied(file: &File, name: &str) -> Result<OwnedFd, RpcError> {
    let fd = verify::memfd().map_err(helper("making a memfd"))?;
    let mut to = File::from(fd);
    let mut from = file.take(MAX_STATE_FILE + 1);
    let n = std::io::copy(&mut from, &mut to).map_err(|e| {
        error(
            ErrorKind::Failed,
            format!("reading the trusted {name}: {e}"),
        )
    })?;
    if n > MAX_STATE_FILE {
        return Err(error(
            ErrorKind::Failed,
            format!("the trusted {name} holds more than {MAX_STATE_FILE} bytes"),
        ));
    }
    let fd = OwnedFd::from(to);
    verify::seal(&fd).map_err(helper("sealing a memfd"))?;
    Ok(fd)
}

/// `count` empty memfds for a helper to write into.
fn empty(count: usize) -> Result<Vec<OwnedFd>, RpcError> {
    (0..count)
        .map(|_| verify::memfd().map_err(helper("making a memfd")))
        .collect()
}

/// Seals `fd`, which a helper wrote, so that it can change it no more,
/// and checks it holds `length` bytes, as the helper said, and no more
/// than `max`.
pub(crate) fn written(fd: &OwnedFd, length: u64, max: u64, what: &str) -> Result<(), RpcError> {
    verify::seal(fd).map_err(helper("sealing what a helper wrote"))?;
    let stat = rustix::fs::fstat(fd)
        .map_err(|e| error(ErrorKind::Failed, format!("reading {what}'s length: {e}")))?;
    let held = u64::try_from(stat.st_size).unwrap_or(u64::MAX);
    if held != length {
        return Err(malformed(format!(
            "{what} was said to be {length} bytes, and is {held}"
        )));
    }
    if length > max {
        return Err(malformed(format!(
            "{what} is {length} bytes, more than {max}"
        )));
    }
    Ok(())
}

/// What `fd`, sealed and checked by [`written`], holds.
fn contents(fd: &OwnedFd, length: u64, what: &str) -> Result<Vec<u8>, RpcError> {
    let length = usize::try_from(length).map_err(|_| malformed(format!("{what} is too long")))?;
    let mut bytes = vec![0; length];
    let file = File::from(
        fd.try_clone()
            .map_err(|e| error(ErrorKind::Failed, format!("reading {what}: {e}")))?,
    );
    file.read_exact_at(&mut bytes, 0)
        .map_err(|e| error(ErrorKind::Failed, format!("reading {what}: {e}")))?;
    Ok(bytes)
}

/// How a helper runs: as the helpers' user, within the default limits,
/// for at most `time`.
pub(crate) struct Starting<'a> {
    pub(crate) roles: &'a dyn Roles,
    pub(crate) user: Option<(u32, u32)>,
    pub(crate) time: std::time::Duration,
}

impl Starting<'_> {
    /// Starts the role `role`, confined as `confinement`, handed `fds`.
    pub(crate) fn start(
        &self,
        role: &str,
        confinement: Confinement,
        fds: &[BorrowedFd<'_>],
    ) -> Result<Running, RpcError> {
        let start = Start {
            protocol: PROTOCOL,
            role: role.to_owned(),
            confinement,
            limits: Limits::default(),
            fds: u32::try_from(fds.len()).unwrap_or(u32::MAX),
        };
        let started = self
            .roles
            .start(self.user, &start, fds, self.time)
            .map_err(helper(&format!("starting the {role} helper")))?;
        Ok(Running::new(started))
    }

    /// A fetch helper for `mirrors`, reached on `ports`, telling the first
    /// `login`, if there is one.
    pub(crate) fn fetch(
        &self,
        mirrors: Vec<String>,
        ports: Vec<u16>,
        login: Option<(fetch::Login, Vec<OwnedFd>)>,
    ) -> Result<Running, RpcError> {
        let mut read = fetch::name_lookup_files();
        read.extend(fetch::trust_store_file());
        let mut running = self.start(fetch::ROLE, Confinement::Network { ports, read }, &[])?;
        let (login, fds) = match login {
            Some((login, fds)) => (Some(login), fds),
            None => (None, Vec::new()),
        };
        let setup = fetch::Setup {
            mirrors,
            roots: None,
            login,
        };
        let lent: Vec<_> = fds.iter().map(AsFd::as_fd).collect();
        ordin_helper_api::Talk::send(&mut running, &setup, &lent)
            .map_err(helper("setting the fetch helper up"))?;
        Ok(running)
    }
}

/// A repository's URL, then its mirrors'.
pub(crate) fn mirrors(url: &str, mirrors: &[String]) -> Vec<String> {
    std::iter::once(url.to_owned())
        .chain(mirrors.iter().cloned())
        .collect()
}

/// The names of a kept state, and memfds holding its files.
pub(crate) fn handed(
    state: Option<&crate::trusted::State>,
) -> Result<(Vec<String>, Vec<OwnedFd>), RpcError> {
    let mut names = Vec::new();
    let mut fds = Vec::new();
    for (name, file) in state.map(|s| s.files.as_slice()).unwrap_or_default() {
        fds.push(copied(file, name)?);
        names.push(name.clone());
    }
    Ok((names, fds))
}

/// A repository's role versions, as a plan binds them.
fn versions(v: &verify::Versions) -> RoleVersions {
    RoleVersions {
        root: v.root,
        targets: v.targets,
        snapshot: v.snapshot,
        timestamp: v.timestamp,
    }
}

/// The snapshot a verify helper opened.
pub(crate) fn snapshot(current: &Current) -> Snapshot {
    Snapshot {
        name: current.snapshot.clone(),
        index: current.index,
    }
}

/// Keeps the state a verify helper gave back, `given` of the memfds
/// `outs`, as `pin`'s, if no role's version is lower than the kept one.
fn keep(
    trusted: &Trusted,
    pin: &Digest,
    given: &[StateFile],
    outs: &[OwnedFd],
    opened: &verify::Versions,
) -> Result<(), RpcError> {
    if given.len() > outs.len() {
        return Err(malformed(format!(
            "it gave back {} files of the trusted state, in {} memfds",
            given.len(),
            outs.len()
        )));
    }
    let mut files = Vec::new();
    for (file, fd) in given.iter().zip(outs) {
        if !verify::is_state_name(&file.name) {
            return Err(malformed(format!(
                "{:?} isn't a file of the trusted state",
                file.name
            )));
        }
        written(fd, file.length, MAX_STATE_FILE, &file.name)?;
        let copy = fd
            .try_clone()
            .map_err(|e| error(ErrorKind::Failed, format!("keeping {}: {e}", file.name)))?;
        files.push((file.name.clone(), File::from(copy)));
    }
    trusted.replace(pin, &files, opened).map_err(not_kept)
}

/// Refuses an opened repository whose role versions are lower than those
/// kept for it.
pub(crate) fn not_back(
    kept: Option<&crate::trusted::State>,
    opened: &Current,
) -> Result<(), RpcError> {
    match kept {
        Some(kept) => check_versions(&kept.versions, &opened.versions)
            .map_err(|e| error(ErrorKind::RolledBack, e.to_string())),
        None => Ok(()),
    }
}

/// Makes the plan `of` asks for, for the system at `root`, at `now`,
/// seconds since 1970-01-01T00:00:00 UTC, with helpers `roles` starts.
/// `me` is the daemon's user.
pub fn make(
    roles: &dyn Roles,
    root: &Path,
    me: u32,
    of: &ordin_api::Plan,
    now: i64,
) -> Result<Made, RpcError> {
    let request = asked::request(of).map_err(refused)?;
    let top = Dir::root(root, me).map_err(input(false))?;
    let repositories = crate::config::repositories(&top, me).map_err(input(true))?;
    let login = crate::config::login(&top, &repositories.repository, me).map_err(input(true))?;
    let installed = installed(root)?;
    let wanted = asked::asked(&installed.lock, &request).map_err(refused)?;
    let user = helpers::helper_user(&top, me).map_err(input(true))?;
    let trusted = Trusted::open(&top, me).map_err(input(false))?;
    let Repositories {
        repository,
        updates,
    } = &repositories;
    let kept = trusted.load(&repository.pin).map_err(input(false))?;
    let kept_updates = match updates {
        Some(u) => trusted.load(&u.pin).map_err(input(false))?,
        None => None,
    };
    let scratch = helpers::scratch(&top, me, user).map_err(input(false))?;
    let starting = Starting {
        roles,
        user,
        time: PLAN_TIME_LIMIT,
    };

    // The verify helper, with the trusted state.
    let (names, mut fds) = handed(kept.as_ref())?;
    let (update_names, update_fds) = handed(kept_updates.as_ref())?;
    fds.extend(update_fds);
    let mut verifier = starting.start(verify::ROLE, Confinement::WriteInto, &[scratch.as_fd()])?;
    let setup = verify::Setup {
        repository: verify::Repository {
            pin: repository.pin,
            state: names,
        },
        updates: updates.as_ref().map(|u| verify::Repository {
            pin: u.pin,
            state: update_names,
        }),
        allow_stale: false,
        trusted_root: None,
    };
    let lent: Vec<_> = fds.iter().map(AsFd::as_fd).collect();
    ordin_helper_api::Talk::send(&mut verifier, &setup, &lent)
        .map_err(helper("setting the verify helper up"))?;
    drop(fds);

    let mut fetcher = starting.fetch(
        mirrors(&repository.url, &repository.mirrors),
        repository.ports(),
        login,
    )?;
    let mut update_fetcher = match updates {
        Some(u) => Some(starting.fetch(mirrors(&u.url, &u.mirrors), u.ports(), None)?),
        None => None,
    };
    let mut talk = Verifying {
        verify: &mut verifier,
        fetch: &mut fetcher,
        updates: update_fetcher.as_mut(),
    };

    let (opened, opened_updates) = talk.open(updates.is_some())?;
    not_back(kept.as_ref(), &opened)?;
    if let Some(o) = &opened_updates {
        not_back(kept_updates.as_ref(), o)?;
    }
    talk.state(
        &trusted,
        repository,
        updates.as_ref(),
        &opened,
        opened_updates.as_ref(),
    )?;
    let candidates = talk.candidates(&wanted.ask)?;
    let solved = solve(&starting, &wanted, &opened, &candidates, &installed.lock)?;
    let checked = talk.check(&solved.fd)?;
    let lock = believed(&solved, &checked, &opened, &installed.lock)?;
    let signatures = signatures(&checked.packages, &lock)?;
    verifier
        .finish()
        .map_err(helper("ending the verify helper"))?;
    fetcher
        .finish()
        .map_err(helper("ending the fetch helper"))?;
    if let Some(u) = update_fetcher {
        u.finish()
            .map_err(helper("ending the updates' fetch helper"))?;
    }

    if let Request::Remove(removed) = &request {
        let still = asked::still_needed(&lock, removed);
        if !still.is_empty() {
            let names: Vec<&str> = still.iter().map(PackageName::as_str).collect();
            return Err(error(
                ErrorKind::StillNeeded,
                format!("still needed by what stays installed: {}", names.join(", ")),
            ));
        }
    }

    let plan = Plan {
        request,
        scope: Scope::System,
        from: installed.start,
        changes: ordin_plan::diff(&installed.lock, &lock),
        lock,
        repository: Bound {
            url: repository.url.clone(),
            versions: versions(&opened.versions),
            snapshot: snapshot(&opened),
        },
        updates: match (updates, &opened_updates) {
            (Some(u), Some(o)) => Some(Bound {
                url: u.url.clone(),
                versions: versions(&o.versions),
                snapshot: snapshot(o),
            }),
            _ => None,
        },
        signatures,
        expires: now.saturating_add(LIFETIME),
    };
    planned(plan, &checked, &opened, opened_updates.as_ref())
}

/// The answer to `v1.plan`, for `plan`.
fn planned(
    plan: Plan,
    checked: &verify::Checked,
    opened: &Current,
    opened_updates: Option<&Current>,
) -> Result<Made, RpcError> {
    let failed = |e: ordin_plan::Error| error(ErrorKind::Failed, format!("the plan: {e}"));
    let bytes = plan.to_canonical_bytes().map_err(failed)?;
    let digest = Digest::blake3(&bytes);
    let value = serde_json::from_slice(&bytes)
        .map_err(|e| error(ErrorKind::Internal, format!("the plan isn't JSON: {e}")))?;
    let updates = checked
        .updates
        .iter()
        .map(|u| {
            let name = u
                .name
                .parse::<PackageName>()
                .map_err(|_| malformed(format!("{:?} isn't the name of a package", u.name)))?;
            Ok(Offered {
                name,
                version: printable(&u.version),
                package: u.package,
                from_updates_repository: u.from_updates_repository,
            })
        })
        .collect::<Result<_, RpcError>>()?;
    let passed_over = std::iter::once(opened)
        .chain(opened_updates)
        .flat_map(|o| &o.passed_over)
        .map(|p| PassedOver {
            mirror: printable(&p.mirror),
            why: printable(&p.why),
        })
        .collect();
    let planned = Planned {
        digest,
        plan: value,
        signers: checked
            .packages
            .iter()
            .map(|p| Signer {
                manifest: p.manifest,
                signer: printable(&p.signer),
            })
            .collect(),
        updates,
        passed_over,
    };
    Ok(Made {
        digest,
        plan,
        planned,
    })
}

/// The verify helper, and the fetch helpers it reads through.
struct Verifying<'a> {
    verify: &'a mut Running,
    fetch: &'a mut Running,
    updates: Option<&'a mut Running>,
}

impl Verifying<'_> {
    /// Asks `request` of the verify helper, with `fds`.
    fn relay(
        &mut self,
        request: &verify::Request,
        fds: &[BorrowedFd<'_>],
        what: &str,
    ) -> Result<verify::Answer, RpcError> {
        verify::relay(
            self.verify,
            self.fetch,
            self.updates.as_deref_mut(),
            request,
            fds,
        )
        .map_err(helper(what))
    }

    /// Opens the repository's snapshot, and the updates repository's if
    /// `updates`.
    fn open(&mut self, updates: bool) -> Result<(Current, Option<Current>), RpcError> {
        let answer = self.relay(&verify::Request::Open, &[], "opening the repository")?;
        let verify::Answer::Opened(opened) = answer else {
            return Err(malformed(format!("{answer:?} isn't an opened snapshot")));
        };
        if opened.updates.is_some() != updates {
            return Err(malformed(
                "the updates repository was opened, or not, wrongly",
            ));
        }
        // Expired metadata was never allowed.
        let stale = std::iter::once(&opened.repository)
            .chain(&opened.updates)
            .any(|c| !c.stale.is_empty());
        if stale {
            return Err(malformed(
                "it opened expired metadata, which wasn't allowed",
            ));
        }
        Ok((opened.repository, opened.updates))
    }

    /// Takes the trusted state the refresh left, and keeps it.
    fn state(
        &mut self,
        trusted: &Trusted,
        repository: &Repository,
        updates: Option<&Updates>,
        opened: &Current,
        opened_updates: Option<&Current>,
    ) -> Result<(), RpcError> {
        let count = MAX_STATE_FILES * if updates.is_some() { 2 } else { 1 };
        let outs = empty(count)?;
        let lent: Vec<_> = outs.iter().map(AsFd::as_fd).collect();
        let answer = self.relay(&verify::Request::State, &lent, "taking the trusted state")?;
        let verify::Answer::State(states) = answer else {
            return Err(malformed(format!("{answer:?} isn't the trusted state")));
        };
        let (mine, theirs) = outs.split_at(MAX_STATE_FILES);
        keep(
            trusted,
            &repository.pin,
            &states.repository,
            mine,
            &opened.versions,
        )?;
        match (updates, opened_updates, &states.updates) {
            (Some(u), Some(o), Some(given)) => keep(trusted, &u.pin, given, theirs, &o.versions),
            (None, None, None) => Ok(()),
            _ => Err(malformed(
                "the updates repository's state was given back, or not, wrongly",
            )),
        }
    }

    /// The candidates of `ask`, sealed.
    fn candidates(&mut self, ask: &verify::Ask) -> Result<Candidates, RpcError> {
        let fd = verify::memfd().map_err(helper("making a memfd"))?;
        let request = verify::Request::Candidates(ask.clone());
        let answer = self.relay(&request, &[fd.as_fd()], "finding the candidates")?;
        let verify::Answer::Candidates(found) = answer else {
            return Err(malformed(format!("{answer:?} isn't the candidates")));
        };
        written(&fd, found.length, u64::MAX, "the candidates")?;
        Ok(Candidates { fd })
    }

    /// Checks the lock in `fd`, sealed.
    fn check(&mut self, fd: &OwnedFd) -> Result<verify::Checked, RpcError> {
        let answer = self.relay(&verify::Request::Check, &[fd.as_fd()], "checking the lock")?;
        let verify::Answer::Checked(checked) = answer else {
            return Err(malformed(format!("{answer:?} isn't a lock checked")));
        };
        Ok(checked)
    }
}

/// The candidates, in a sealed memfd.
struct Candidates {
    fd: OwnedFd,
}

/// A solve helper's lock, sealed, and its bytes.
struct Solved {
    fd: OwnedFd,
    bytes: Vec<u8>,
}

/// Asks a solve helper for the lock that answers `wanted`, from
/// `candidates`, preferring what `installed` holds.
fn solve(
    starting: &Starting<'_>,
    wanted: &asked::Asked,
    opened: &Current,
    candidates: &Candidates,
    installed: &Lock,
) -> Result<Solved, RpcError> {
    let installed = installed
        .to_canonical_bytes()
        .map_err(|e| error(ErrorKind::Failed, format!("the installed lock: {e}")))?;
    let installed = holding(&installed)?;
    let out = verify::memfd().map_err(helper("making a memfd"))?;
    let mut solver = starting.start(solve::ROLE, Confinement::Compute, &[])?;
    let problem = solve::Problem {
        ask: wanted.ask.clone(),
        snapshot: solve::Snapshot {
            name: opened.snapshot.clone(),
            index: opened.index,
        },
        free: wanted.free.clone(),
    };
    let fds = [candidates.fd.as_fd(), out.as_fd(), installed.as_fd()];
    ordin_helper_api::Talk::send(&mut solver, &solve::Request::Solve(problem), &fds)
        .map_err(helper("asking the solve helper"))?;
    let (answer, _): (solve::Answer, Vec<OwnedFd>) =
        ordin_helper_api::Talk::recv(&mut solver, 0).map_err(helper("solving"))?;
    solver.finish().map_err(helper("ending the solve helper"))?;
    match answer {
        solve::Answer::Solved { length } => {
            let max = u64::try_from(ordin_plan::MAX_SIZE).unwrap_or(u64::MAX);
            written(&out, length, max, "the lock")?;
            let bytes = contents(&out, length, "the lock")?;
            Ok(Solved { fd: out, bytes })
        }
        solve::Answer::Unmet { length } => {
            let max = u64::try_from(solve::MAX_EXPLANATION).unwrap_or(u64::MAX);
            written(&out, length, max, "why the request can't be met")?;
            let bytes = contents(&out, length, "why the request can't be met")?;
            Err(error(
                ErrorKind::Unsolvable,
                printable(&String::from_utf8_lossy(&bytes)),
            ))
        }
    }
}

/// The lock `solved` holds, once the verify helper has `checked` it: it
/// must be what was checked, from the snapshot opened, for the installed
/// machine.
fn believed(
    solved: &Solved,
    checked: &verify::Checked,
    opened: &Current,
    installed: &Lock,
) -> Result<Lock, RpcError> {
    let (lock, digest) = Lock::from_bytes(&solved.bytes)
        .map_err(|e| malformed(format!("the lock isn't one: {e}")))?;
    if digest != checked.lock {
        return Err(malformed(format!(
            "the lock checked is {}, and the lock solved {digest}",
            checked.lock
        )));
    }
    if lock.snapshot.as_ref() != Some(&snapshot(opened)) {
        return Err(malformed("the lock isn't from the snapshot opened"));
    }
    if lock.arch != installed.arch {
        return Err(malformed(format!(
            "the lock is for {}, and the system is {}",
            lock.arch, installed.arch
        )));
    }
    Ok(lock)
}

/// The signatures of each package of `lock`, as a helper checked them,
/// `checked`: every package of the lock, once, and no other, each with
/// from 1 to [`MAX_SIGNATURES`] BLAKE3 digests, sorted, without
/// duplicates.
pub(crate) fn signatures(
    checked: &[verify::Signed],
    lock: &Lock,
) -> Result<BTreeMap<Digest, BTreeSet<Digest>>, RpcError> {
    let names: BTreeMap<Digest, &PackageName> = lock
        .packages
        .iter()
        .map(|p| (p.manifest, &p.name))
        .collect();
    let mut out = BTreeMap::new();
    for package in checked {
        let m = package.manifest;
        if !names.contains_key(&m) {
            return Err(malformed(format!(
                "the helper checked {m}, which the lock doesn't hold"
            )));
        }
        let count = package.signatures.len();
        if !(1..=MAX_SIGNATURES).contains(&count) {
            return Err(malformed(format!(
                "the helper found {count} signatures of {m}, and a package has from 1 to {MAX_SIGNATURES}"
            )));
        }
        if package
            .signatures
            .iter()
            .any(|d| d.algorithm() != Algorithm::Blake3)
            || !package.signatures.is_sorted_by(|a, b| a < b)
        {
            return Err(malformed(format!(
                "the helper's signatures of {m} aren't BLAKE3 digests, sorted, without duplicates"
            )));
        }
        let digests: BTreeSet<Digest> = package.signatures.iter().copied().collect();
        if out.insert(m, digests).is_some() {
            return Err(malformed(format!("the helper checked {m} twice")));
        }
    }
    if let Some((_, name)) = names.iter().find(|(m, _)| !out.contains_key(m)) {
        return Err(malformed(format!(
            "the helper didn't check {name}, which the lock holds"
        )));
    }
    Ok(out)
}

// The server's tests make plans with the same fake helpers.
#[cfg(test)]
pub(crate) mod tests;
