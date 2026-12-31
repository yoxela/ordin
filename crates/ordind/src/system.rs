// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! The work itself, on the store of the system served. Each function
//! blocks, so each runs on a thread of its own.

use std::path::Path;

use anyhow::Result;
use ordin_api::{
    Call, Collected, ErrorKind, Gc, Generation, JobResult, Package, Packages, RpcError,
};
use ordin_compose::{installed, status as read_status};
use ordin_store::{DEFAULT_KEEP, Error, Stage, Store, Verity};

use crate::jobs::{End, Running};

/// Where the store is below a system's root.
const STORE: &str = "var/lib/ordin";

/// Opens the store of the system at `root`. Nothing here adds an object,
/// so it needs no fs-verity of its own. Its errors name the store already.
fn open(root: &Path) -> Result<Store> {
    Ok(Store::open(&root.join(STORE), Verity::WhereSupported)?)
}

/// A count as the protocol has it.
fn count(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

/// An error in reading the system, with its causes.
fn failed(e: impl Into<anyhow::Error>) -> RpcError {
    RpcError::new(ErrorKind::Failed, format!("{:#}", e.into()))
}

/// `v1.status`.
pub fn status(root: &Path) -> Result<ordin_api::Status, RpcError> {
    let store = open(root).map_err(failed)?;
    let status = read_status(&store).map_err(failed)?;
    let generations = status
        .generations
        .iter()
        .map(|g| Generation {
            image: g.image,
            lock: g.lock,
            number: g.number,
            packages: count(g.packages),
            parent: g.parent,
            record: g.record,
            refs: status
                .refs_of(g.number)
                .into_iter()
                .map(str::to_owned)
                .collect(),
            request: g.request.clone(),
        })
        .collect();
    Ok(ordin_api::Status {
        generations,
        refs: status
            .refs
            .iter()
            .map(|(name, at)| (name.as_str().to_owned(), *at))
            .collect(),
        root: root.display().to_string(),
    })
}

/// `v1.list`.
pub fn list(root: &Path, generation: Option<u64>) -> Result<Packages, RpcError> {
    let store = open(root).map_err(failed)?;
    if let Some(n) = generation {
        let all = store.generations().map_err(failed)?;
        if !all.contains(&n) {
            return Err(RpcError::new(
                ErrorKind::NoSuchGeneration,
                format!("there is no generation {n}"),
            ));
        }
    }
    let found = installed(&store, generation).map_err(|e| match e {
        ordin_compose::Error::NothingCurrent => {
            RpcError::new(ErrorKind::NoSuchGeneration, e.to_string())
        }
        e => failed(e),
    })?;
    Ok(Packages {
        generation: found.number,
        packages: found
            .lock
            .packages
            .into_iter()
            .map(|p| Package {
                arch: p.arch,
                facets: p.facets.into_iter().collect(),
                manifest: p.manifest,
                name: p.name,
                version: p.version.to_string(),
            })
            .collect(),
        root: root.display().to_string(),
    })
}

/// How many of the newest generations a collection keeps.
fn keep(params: Gc) -> usize {
    params
        .keep
        .map_or(DEFAULT_KEEP, |n| usize::try_from(n).unwrap_or(usize::MAX))
}

/// What polkit is told of a call, for the system's rules to decide by:
/// what it would do, with defaults filled in.
pub fn details(call: &Call) -> Vec<(&'static str, String)> {
    match call {
        Call::Gc(params) => vec![
            ("keep", keep(*params).to_string()),
            ("dry_run", params.dry_run.to_string()),
        ],
        Call::Apply(params) => vec![("plan", params.plan.to_string())],
        Call::Version
        | Call::Plan(_)
        | Call::Status
        | Call::List(_)
        | Call::JobList
        | Call::JobWatch(_)
        | Call::JobCancel(_) => Vec::new(),
    }
}

/// `v1.gc`'s job, from start to end.
pub fn gc(root: &Path, params: Gc, running: Running) {
    let keep = keep(params);
    let collected = open(root).and_then(|store| {
        let mut go_on = |stage| match stage {
            Stage::Waiting => running.stage("waiting", true),
            Stage::Marking => running.stage("reading", true),
            Stage::Removing => running.stage("removing", false),
        };
        Ok(store.collect_with(keep, params.dry_run, &mut go_on)?)
    });
    let id = running.id();
    let end = match collected {
        Ok(c) => {
            tracing::info!(
                job = %id,
                dry_run = params.dry_run,
                removed = ?c.removed,
                files = c.files,
                bytes = c.bytes,
                "collected"
            );
            End::Done(JobResult::Gc(Collected {
                bytes: c.bytes,
                dry_run: params.dry_run,
                files: count(c.files),
                kept: c.kept,
                meta: count(c.meta),
                removed: c.removed,
            }))
        }
        Err(e) if matches!(e.downcast_ref(), Some(Error::Cancelled)) => {
            tracing::info!(job = %id, "cancelled");
            End::Cancelled
        }
        Err(e) => {
            tracing::error!(job = %id, "failed: {e:#}");
            End::Failed(format!("{e:#}"))
        }
    };
    running.end(end);
}

#[cfg(test)]
mod tests;
