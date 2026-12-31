// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! Asking ordind: `ordin gc` without `--root`, `ordin plan`, `ordin apply`
//! and `ordin job`. Each is a call of the API through [`ordin_api::Client`], and a job is followed to
//! its end. Nothing here changes the system itself.
//!
//! A change started here keeps running if this program is stopped; it
//! says the job's ID first, for `ordin job watch` to follow it again.

use std::io::IsTerminal;
use std::path::Path;

use anyhow::{Context, Result, anyhow, bail};
use ordin_api::{
    Apply, Client, ClientError, Collected, Gc, Job, JobId, JobResult, Plan, Planned, Staged, State,
};

use crate::agent::{self, Agent};
use crate::cli::{ApplyArgs, DaemonArgs, GcArgs, JobArgs, JobListArgs};
use crate::exit::Cancelled;
use crate::output;

/// Who is asking, and how what happens is to be said.
#[derive(Clone, Copy, Debug)]
pub struct Asker {
    /// Whether a person is at a terminal, to be asked for a password.
    pub interactive: bool,
    /// Whether this process runs as root, which polkit isn't asked about.
    pub root: bool,
    /// Whether progress is said on standard error: not with `--json`.
    pub progress: bool,
}

impl Asker {
    /// This process, as it is.
    pub fn here(no_ask_password: bool, json: bool) -> Self {
        Self::of(
            Here {
                stdin: std::io::stdin().is_terminal(),
                stderr: std::io::stderr().is_terminal(),
                root: rustix::process::geteuid().is_root(),
            },
            no_ask_password,
            json,
        )
    }

    /// A process that is `here`, told `--no-ask-password` and `--json` or
    /// not. Someone is there to ask only if both standard input, which
    /// they would type at, and standard error, which tells them what is
    /// happening, are terminals.
    fn of(here: Here, no_ask_password: bool, json: bool) -> Self {
        Self {
            interactive: !no_ask_password && here.stdin && here.stderr,
            root: here.root,
            progress: !json,
        }
    }
}

/// What a process is: whether its standard input and standard error are
/// terminals, and whether it runs as root.
#[derive(Clone, Copy, Debug)]
struct Here {
    stdin: bool,
    stderr: bool,
    root: bool,
}

fn connect(socket: &Path) -> Result<Client> {
    Ok(Client::connect_to(socket)?)
}

/// `ordin gc`: asks the daemon to collect, and follows the job to its end.
///
/// # Errors
///
/// The daemon can't be reached or refuses, or the job fails or is
/// cancelled.
pub fn gc(args: &GcArgs, asker: Asker, agents: &[&Path]) -> Result<Collected> {
    let gc = Gc {
        keep: args.keep,
        dry_run: args.dry_run,
        interactive: asker.interactive,
    };
    let end = change(
        &args.daemon.socket,
        asker,
        agents,
        |client| client.gc(gc),
        "asking ordind to collect garbage",
    )?;
    match end.result {
        Some(JobResult::Gc(collected)) => Ok(collected),
        _ => Err(anyhow!(
            "job {} ended without a collection's result",
            end.job
        )),
    }
}

/// `ordin apply`: asks the daemon to stage the plan, and follows the job
/// to its end.
///
/// # Errors
///
/// The daemon can't be reached or refuses, or the job fails or is
/// cancelled.
pub fn apply(args: &ApplyArgs, asker: Asker, agents: &[&Path]) -> Result<Staged> {
    let apply = Apply {
        plan: args.plan,
        interactive: asker.interactive,
    };
    let end = change(
        &args.daemon.socket,
        asker,
        agents,
        |client| client.apply(apply),
        &format!("asking ordind to apply the plan {}", args.plan),
    )?;
    match end.result {
        Some(JobResult::Apply(staged)) if staged.plan == args.plan => Ok(staged),
        Some(JobResult::Apply(staged)) => Err(anyhow!(
            "job {} staged the plan {}, not {}",
            end.job,
            staged.plan,
            args.plan
        )),
        _ => Err(anyhow!("job {} ended without staging anything", end.job)),
    }
}

/// A change: `start`ed through a client of the daemon at `socket`, with
/// polkit's agent from `agents` if someone other than root may be asked
/// for a password, and followed to its end. The job, done.
fn change(
    socket: &Path,
    asker: Asker,
    agents: &[&Path],
    start: impl FnOnce(&mut Client) -> Result<Job, ClientError>,
    what: &str,
) -> Result<Job> {
    let mut client = connect(socket)?;
    let _agent = if asker.interactive && !asker.root {
        start_agent(agents, asker.progress)
    } else {
        None
    };
    let job = start(&mut client).with_context(|| what.to_owned())?;
    if asker.progress {
        output::print_note(&format!(
            "job {} started; if this stops, `ordin job watch {}` follows it again",
            job.job, job.job
        ));
    }
    let end = follow(&mut client, job.job, asker.progress)?;
    match end.state {
        State::Done => Ok(end),
        _ => Err(ended(&end)),
    }
}

/// Starts the polkit agent from `dirs`, if it is there. Why it isn't
/// started is a warning, if progress is said; a call it was needed for is
/// refused, and says so.
fn start_agent(dirs: &[&Path], progress: bool) -> Option<Agent> {
    let started = agent::find(dirs).and_then(|found| match found {
        Some(program) => Agent::start(&program, agent::REGISTER).map(Some),
        None => Ok(None),
    });
    started.unwrap_or_else(|why| {
        if progress {
            output::print_note(&format!("warning: no password can be asked for: {why}"));
        }
        None
    })
}

/// Follows `job` to its end, saying each new stage if `progress`.
fn follow(client: &mut Client, job: JobId, progress: bool) -> Result<Job> {
    let mut said: Option<String> = None;
    client
        .follow(job, |now| {
            if progress && now.state == State::Running && now.stage != said {
                if let Some(stage) = &now.stage {
                    output::print_note(&format!("job {job}: {}", output::stage(stage)));
                }
                said.clone_from(&now.stage);
            }
        })
        .with_context(|| format!("following job {job}"))
}

/// The error for a job that ended but isn't done.
fn ended(job: &Job) -> anyhow::Error {
    match job.state {
        State::Cancelled => Cancelled(job.job).into(),
        _ => anyhow!(
            "job {} failed: {}",
            job.job,
            job.error.as_deref().unwrap_or("ordind didn't say why")
        ),
    }
}

/// A plan, as the daemon gave it and as it reads.
#[derive(Debug)]
pub struct Shown {
    /// What the daemon answered.
    pub planned: Planned,
    /// The plan, read from its canonical JSON.
    pub plan: ordin_plan::Plan,
}

/// The plan the daemon gave, once it is one, and its digest is the
/// digest of its canonical JSON: the digest is what a person will apply,
/// so it must be the one of the plan they were shown.
///
/// # Errors
///
/// The plan isn't one, or its digest isn't the one the daemon said.
pub fn shown(planned: Planned) -> Result<Shown> {
    let text = serde_json::to_string(&planned.plan).context("the daemon's plan")?;
    let value =
        ordin_core::json::parse(&text).map_err(|e| anyhow!("the daemon's plan: {}", e.0))?;
    let canonical = ordin_core::json::canonical(&value);
    let (plan, digest) =
        ordin_plan::Plan::from_bytes(canonical.as_bytes()).context("the daemon's plan")?;
    if digest != planned.digest {
        bail!(
            "the daemon's plan is {digest}, not {} as the daemon says",
            planned.digest
        );
    }
    Ok(Shown { planned, plan })
}

/// `ordin plan`: asks the daemon for the plan of `change`, and checks it.
///
/// # Errors
///
/// The daemon can't be reached or refuses, or what it gave isn't a plan.
pub fn plan(daemon: &DaemonArgs, change: Plan) -> Result<Shown> {
    let mut client = connect(&daemon.socket)?;
    let planned = client.plan(change).context("asking ordind for a plan")?;
    shown(planned)
}

/// `ordin job list`.
///
/// # Errors
///
/// The daemon can't be reached, or refuses.
pub fn list(args: &JobListArgs) -> Result<Vec<Job>> {
    Ok(connect(&args.daemon.socket)?.jobs()?)
}

/// `ordin job watch`: the job as it ended. Not being done isn't an error
/// here: [`exit_code`] says it.
///
/// # Errors
///
/// The daemon can't be reached or refuses, or forgot the job meanwhile.
pub fn watch(args: &JobArgs, progress: bool) -> Result<Job> {
    let mut client = connect(&args.daemon.socket)?;
    follow(&mut client, args.job, progress)
}

/// `ordin job cancel`: the job as it is once asked to stop.
///
/// # Errors
///
/// The daemon can't be reached, or refuses: the job is gone, isn't the
/// caller's, or can't be cancelled any more.
pub fn cancel(args: &JobArgs) -> Result<Job> {
    Ok(connect(&args.daemon.socket)?.cancel(args.job)?)
}

/// The exit code a job gives, as it is now.
pub fn exit_code(job: &Job) -> u8 {
    match job.state {
        State::Running | State::Done => crate::exit::OK,
        State::Failed => crate::exit::FAILED,
        State::Cancelled => crate::exit::CANCELLED,
    }
}

#[cfg(test)]
mod tests;
