// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! Jobs: the changes the daemon makes, one at a time.
//!
//! A job belongs to the daemon, not to the connection that asked for it.
//! While one runs, another is refused, not queued: a change that waited
//! would meet a system other than the one its caller saw. Finished jobs
//! are remembered for a while, so that a client that lost its connection
//! can still learn how its job ended. All of it is in memory; the lasting
//! record is ORD-470's.
//!
//! The running job moves from stage to stage with [`Running::stage`],
//! which is also where a cancellation takes effect. Both happen under one
//! lock, so a job that was told to stop never goes on to change anything,
//! and one that has begun to change things can no longer be told to.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use ordin_api::{ErrorKind, Job, JobId, JobResult, RpcError, State};
use tokio::sync::watch;

use crate::limits::Caller;

/// The most finished jobs remembered, however recent.
const MAX_KEPT: usize = 32;

/// How a job ended.
#[derive(Clone, Debug)]
pub enum End {
    /// It did what was asked.
    Done(JobResult),
    /// It failed: why.
    Failed(String),
    /// It stopped, as asked, before it changed anything.
    Cancelled,
}

#[derive(Debug)]
struct Entry {
    id: JobId,
    /// How it is now; everyone who follows it has a receiver.
    job: watch::Sender<Job>,
    /// Whether it was told to stop.
    cancel: bool,
    /// When it ended.
    ended: Option<Instant>,
}

#[derive(Debug, Default)]
struct Inner {
    /// Oldest first. Only the last can be running.
    entries: Vec<Entry>,
    /// Whether the daemon is stopping, and starts no more.
    stopping: bool,
}

impl Inner {
    fn running(&self) -> Option<&Entry> {
        self.entries.iter().find(|e| e.ended.is_none())
    }

    /// The refusal of another change, if a job is running.
    fn busy(&self) -> Option<RpcError> {
        self.running().map(|e| RpcError::busy(e.id))
    }

    fn find(&mut self, id: JobId) -> Option<&mut Entry> {
        self.entries.iter_mut().find(|e| e.id == id)
    }

    /// Forgets the jobs that ended more than `keep` before `now`, and the
    /// oldest beyond [`MAX_KEPT`].
    fn forget(&mut self, now: Instant, keep: Duration) {
        self.entries.retain(|e| {
            e.ended
                .is_none_or(|at| now.saturating_duration_since(at) < keep)
        });
        let ended = self.entries.iter().filter(|e| e.ended.is_some()).count();
        // Only the last entry can be running, so these have all ended.
        self.entries.drain(..ended.saturating_sub(MAX_KEPT));
    }
}

/// Tells a job to stop, if it still can.
fn cancel(entry: &mut Entry) -> bool {
    if entry.cancel {
        return true;
    }
    if !entry.job.borrow().cancellable {
        return false;
    }
    entry.cancel = true;
    entry.job.send_modify(|job| {
        job.cancellable = false;
        job.stage = Some("cancelling".to_owned());
    });
    true
}

/// Every job the daemon remembers.
#[derive(Debug)]
pub struct Jobs {
    inner: Mutex<Inner>,
    keep: Duration,
}

impl Jobs {
    /// No jobs; finished ones will be remembered for `keep`.
    pub fn new(keep: Duration) -> Arc<Self> {
        Arc::new(Self {
            inner: Mutex::default(),
            keep,
        })
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Starts a job named `id`, asked for by `owner` with `method`, if none
    /// is running.
    ///
    /// # Errors
    ///
    /// Another job is running, or the daemon is stopping.
    pub fn start(
        self: &Arc<Self>,
        id: JobId,
        owner: u32,
        method: &str,
    ) -> Result<(Running, watch::Receiver<Job>), RpcError> {
        let mut inner = self.lock();
        if inner.stopping {
            return Err(RpcError::new(
                ErrorKind::Stopping,
                "the daemon is stopping; ask again",
            ));
        }
        if let Some(busy) = inner.busy() {
            return Err(busy);
        }
        inner.forget(Instant::now(), self.keep);
        let (job, follow) = watch::channel(Job {
            job: id,
            method: method.to_owned(),
            owner,
            state: State::Running,
            stage: Some("starting".to_owned()),
            cancellable: true,
            result: None,
            error: None,
        });
        inner.entries.push(Entry {
            id,
            job,
            cancel: false,
            ended: None,
        });
        Ok((
            Running {
                jobs: Arc::clone(self),
                id,
            },
            follow,
        ))
    }

    /// The refusal a change would get now, if a job is running. It may be
    /// another matter by the time the change is asked for.
    pub fn busy(&self) -> Option<RpcError> {
        self.lock().busy()
    }

    /// The jobs `caller` may see, oldest first.
    pub fn list(&self, caller: Caller) -> Vec<Job> {
        let mut inner = self.lock();
        inner.forget(Instant::now(), self.keep);
        inner
            .entries
            .iter()
            .map(|e| e.job.borrow().clone())
            .filter(|j| caller.may_see(j.owner))
            .collect()
    }

    /// Job `id`, to follow.
    ///
    /// # Errors
    ///
    /// There is no such job, or `caller` may not see it: which of the two
    /// isn't said.
    pub fn watch(&self, caller: Caller, id: JobId) -> Result<watch::Receiver<Job>, RpcError> {
        let mut inner = self.lock();
        inner.forget(Instant::now(), self.keep);
        Self::visible(&mut inner, caller, id).map(|e| e.job.subscribe())
    }

    fn visible(inner: &mut Inner, caller: Caller, id: JobId) -> Result<&mut Entry, RpcError> {
        inner
            .find(id)
            .filter(|e| caller.may_see(e.job.borrow().owner))
            .ok_or_else(|| {
                RpcError::new(
                    ErrorKind::NoSuchJob,
                    format!("there is no job {id}, or it isn't yours"),
                )
            })
    }

    /// Tells job `id` to stop, and returns how it is now. It ends soon
    /// after, having changed nothing.
    ///
    /// # Errors
    ///
    /// As for [`watch`](Self::watch), or the job has begun to change
    /// things, or has ended.
    pub fn cancel(&self, caller: Caller, id: JobId) -> Result<Job, RpcError> {
        let mut inner = self.lock();
        inner.forget(Instant::now(), self.keep);
        let entry = Self::visible(&mut inner, caller, id)?;
        let ended = entry.ended.is_some();
        if ended || !cancel(entry) {
            let why = if ended {
                "has ended"
            } else {
                "has begun to change the system, and will finish"
            };
            return Err(RpcError::new(
                ErrorKind::NotCancellable,
                format!("job {id} {why}"),
            ));
        }
        Ok(entry.job.borrow().clone())
    }

    /// Starts no more jobs, and tells the running one to stop if it can.
    pub fn stop(&self) {
        let mut inner = self.lock();
        inner.stopping = true;
        if let Some(entry) = inner.entries.iter_mut().find(|e| e.ended.is_none()) {
            cancel(entry);
        }
    }

    /// Whether a job is running.
    pub fn running(&self) -> bool {
        self.lock().running().is_some()
    }

    /// Whether the daemon has a job to remember at `now`: one running, or
    /// one that ended recently.
    pub fn any(&self, now: Instant) -> bool {
        let mut inner = self.lock();
        inner.forget(now, self.keep);
        !inner.entries.is_empty()
    }
}

/// The running job, held by whatever does the work. Dropping it without
/// [`end`](Self::end), as a panic would, ends the job as failed, so the
/// next one isn't refused forever.
#[derive(Debug)]
pub struct Running {
    jobs: Arc<Jobs>,
    id: JobId,
}

impl Running {
    /// Its ID.
    pub fn id(&self) -> JobId {
        self.id
    }

    /// Moves the job on to `stage`, from which it can be cancelled or not.
    /// Returns false if it was told to stop, which it must do at once.
    #[must_use]
    pub fn stage(&self, stage: &str, cancellable: bool) -> bool {
        let mut inner = self.jobs.lock();
        let Some(entry) = inner.find(self.id) else {
            return false;
        };
        if entry.cancel {
            return false;
        }
        entry.job.send_if_modified(|job| {
            let same = job.cancellable == cancellable && job.stage.as_deref() == Some(stage);
            if !same {
                job.cancellable = cancellable;
                job.stage = Some(stage.to_owned());
            }
            !same
        });
        true
    }

    /// Ends the job.
    pub fn end(self, end: End) {
        self.finish(end);
    }

    fn finish(&self, end: End) {
        let mut inner = self.jobs.lock();
        let Some(entry) = inner.find(self.id).filter(|e| e.ended.is_none()) else {
            return;
        };
        entry.ended = Some(Instant::now());
        entry.job.send_modify(|job| {
            job.stage = None;
            job.cancellable = false;
            match end {
                End::Done(result) => {
                    job.state = State::Done;
                    job.result = Some(result);
                }
                End::Failed(why) => {
                    job.state = State::Failed;
                    job.error = Some(why);
                }
                End::Cancelled => job.state = State::Cancelled,
            }
        });
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        self.finish(End::Failed(
            "the job stopped unexpectedly: the daemon's log may say why".to_owned(),
        ));
    }
}

#[cfg(test)]
mod tests;
