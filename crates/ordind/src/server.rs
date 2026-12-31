// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! Accepting connections, and knowing when to stop.

use std::future::poll_fn;
use std::os::unix::net::UnixListener as StdListener;
use std::path::PathBuf;
use std::pin::pin;
use std::sync::Arc;
use std::task::Poll;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use ordin_api::{ErrorKind, RpcError, error_line};
use ordin_polkit::Polkit;
use tokio::net::{UnixListener, UnixStream};
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::{Semaphore, watch};
use tokio::time::timeout;

use crate::connection;
use crate::helpers::Roles;
use crate::jobs::Jobs;
use crate::limits::{Caller, Limits, Prompts, Refusals, Slots};
use crate::plan::Plans;

/// What the server is to do.
#[derive(Clone, Debug)]
pub struct Config {
    /// The root of the system served.
    pub root: PathBuf,
    /// How long to stay once nobody needs it.
    pub idle: Duration,
    /// How long to remember finished jobs.
    pub keep_jobs: Duration,
    /// The user the daemon runs as.
    pub me: u32,
    /// Whether the store must have fs-verity on what is added to it.
    pub verity: ordin_store::Verity,
    /// Its limits.
    pub limits: Limits,
    /// Who says what callers other than root may change.
    pub polkit: Polkit,
    /// How the helpers a plan needs are started.
    pub roles: Arc<dyn Roles>,
}

/// What every connection shares.
#[derive(Debug)]
pub struct Shared {
    /// The server's configuration.
    pub config: Config,
    /// The jobs.
    pub jobs: Arc<Jobs>,
    /// Reads of the system for root, and for everyone else.
    pub reads: [Semaphore; 2],
    /// Questions to polkit that it answers by itself.
    pub questions: Semaphore,
    /// Who is being asked for a password.
    pub prompts: Arc<Prompts>,
    /// When a refusal was last logged.
    pub refusals: Refusals,
    /// Held while a plan is made: one is made at a time.
    pub planning: tokio::sync::Mutex<()>,
    /// The plans made.
    pub plans: Plans,
    slots: Arc<Slots>,
}

impl Shared {
    /// Logs that `caller` was refused, unless one was just logged.
    pub fn refused(&self, caller: Caller, what: &str) {
        if let Some(skipped) = self.refusals.log(Instant::now()) {
            tracing::warn!(
                uid = caller.uid,
                pid = caller.pid,
                not_logged = skipped,
                "refused: {what}"
            );
        }
    }
}

/// How long to wait before accepting again after accepting failed, which
/// is for want of memory or descriptors.
const ACCEPT_RETRY: Duration = Duration::from_millis(100);

/// How often the stopping server looks whether its job has ended.
const JOB_LOOK: Duration = Duration::from_millis(50);

/// How often the server looks whether anyone still needs it, if it stays
/// for `idle` once nobody does: at least four times in that while, and
/// each second.
fn look_every(idle: Duration) -> Duration {
    Duration::from_secs(1).min(idle / 4)
}

/// How long connections have to send what they still owe when it stops.
const GOODBYE: Duration = Duration::from_secs(1);

/// Serves `listener` until nobody has needed it for a while, or `SIGTERM`
/// or `SIGINT`.
///
/// # Errors
///
/// The socket or the signals can't be used.
pub async fn run(listener: StdListener, config: Config) -> Result<()> {
    let mut terminate = signal(SignalKind::terminate()).context("SIGTERM")?;
    let mut interrupt = signal(SignalKind::interrupt()).context("SIGINT")?;
    let stop = poll_fn(move |cx| {
        if terminate.poll_recv(cx).is_ready() || interrupt.poll_recv(cx).is_ready() {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    });
    serve(listener, config, stop).await
}

enum Next {
    Connection(std::io::Result<UnixStream>),
    Look,
    Stop,
}

/// Serves `listener` until nobody has needed it for a while, or `stop` is
/// ready.
///
/// # Errors
///
/// The socket can't be used.
pub async fn serve(
    listener: StdListener,
    config: Config,
    stop: impl Future<Output = ()>,
) -> Result<()> {
    let listener = UnixListener::from_std(listener).context("the listening socket")?;
    let reads = || Semaphore::new(config.limits.reads);
    let shared = Arc::new(Shared {
        jobs: Jobs::new(config.keep_jobs),
        reads: [reads(), reads()],
        questions: Semaphore::new(config.limits.questions),
        prompts: Arc::default(),
        refusals: Refusals::default(),
        planning: tokio::sync::Mutex::new(()),
        plans: Plans::default(),
        slots: Arc::default(),
        config,
    });
    let (goodbye, leave) = watch::channel(false);
    tracing::info!(root = %shared.config.root.display(), "serving");
    let mut stop = pin!(stop);
    let mut needed = Instant::now();
    let every = look_every(shared.config.idle);
    loop {
        let mut look = pin!(tokio::time::sleep(every));
        let next = poll_fn(|cx| {
            if stop.as_mut().poll(cx).is_ready() {
                return Poll::Ready(Next::Stop);
            }
            if let Poll::Ready(accepted) = listener.poll_accept(cx) {
                return Poll::Ready(Next::Connection(accepted.map(|(stream, _)| stream)));
            }
            look.as_mut().poll(cx).map(|()| Next::Look)
        })
        .await;
        match next {
            Next::Stop => break,
            Next::Connection(Ok(stream)) => {
                needed = Instant::now();
                accept(stream, &shared, &leave);
            }
            Next::Connection(Err(e)) => {
                tracing::error!("accepting a connection: {e}");
                tokio::time::sleep(ACCEPT_RETRY).await;
            }
            Next::Look => {
                let now = Instant::now();
                if shared.slots.open() > 0 || shared.jobs.any(now) {
                    needed = now;
                } else if now.saturating_duration_since(needed) >= shared.config.idle {
                    // A client connecting right now isn't lost: systemd
                    // holds the socket too, and starts the daemon again.
                    tracing::info!("idle: stopping");
                    return Ok(());
                }
            }
        }
    }
    // Stop taking connections, let the job finish or stop, then let those
    // who follow it know.
    tracing::info!("stopping");
    drop(listener);
    shared.jobs.stop();
    while shared.jobs.running() {
        tokio::time::sleep(JOB_LOOK).await;
    }
    goodbye.send_replace(true);
    // Every connection has a receiver, and drops it as it ends.
    drop(leave);
    if timeout(GOODBYE, goodbye.closed()).await.is_err() {
        tracing::warn!("a client didn't take what it was sent");
    }
    tracing::info!("stopped");
    Ok(())
}

/// Serves one connection on a task of its own, if there is a place for it.
fn accept(stream: UnixStream, shared: &Arc<Shared>, leave: &watch::Receiver<bool>) {
    let caller = match stream.peer_cred() {
        Ok(peer) => Caller::new(peer.uid(), peer.pid(), shared.config.me),
        Err(e) => {
            tracing::error!("who is connecting: {e}");
            return;
        }
    };
    let Some(slot) = shared.slots.take(caller, &shared.config.limits) else {
        shared.refused(caller, "too many connections");
        let e = RpcError::new(
            ErrorKind::TooManyConnections,
            "there are too many connections; close one, or try again later",
        );
        // A new connection has room for it, and nobody waits if not.
        let _ = stream.try_write(error_line(None, &e).as_bytes());
        return;
    };
    let (shared, leave) = (Arc::clone(shared), leave.clone());
    tokio::spawn(async move {
        let _slot = slot;
        connection::serve(stream, caller, &shared, leave).await;
    });
}

#[cfg(test)]
mod tests;
