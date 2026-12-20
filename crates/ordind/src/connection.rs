// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! One client's connection: requests in, replies and updates out.
//!
//! Requests are answered one at a time, in order, and nothing is read
//! while a reply is being written, so a client can't make the daemon
//! queue anything. A connection follows at most one job, since at most one
//! runs. It sees the job's latest state each time, not every state, so a
//! slow client costs nothing either.

use std::future::{pending, poll_fn};
use std::io;
use std::pin::{Pin, pin};
use std::sync::Arc;
use std::task::Poll;

use ordin_api::{
    Call, ErrorKind, Gc, Job, JobId, Jobs, MAX_REQUEST, Request, RpcError, State, Version,
    error_line, reply_line, update_line,
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::UnixStream;
use tokio::sync::watch;
use tokio::time::{Instant, sleep_until, timeout};

use crate::limits::Caller;
use crate::server::Shared;
use crate::system;

/// How much is read at once.
const CHUNK: usize = 4096;

/// Serves `caller` on `stream` until they leave, break the protocol's
/// limits, or `leave` says the daemon is stopping.
pub async fn serve(
    stream: UnixStream,
    caller: Caller,
    shared: &Arc<Shared>,
    leave: watch::Receiver<bool>,
) {
    let mut connection = Connection {
        stream,
        caller,
        shared,
        leave,
        input: Vec::new(),
        ended: false,
        following: None,
    };
    // An error is the client's leaving, or not reading: nobody to tell.
    if let Err(e) = connection.run().await {
        tracing::debug!(uid = caller.uid, "a connection ended: {e}");
    }
}

struct Connection<'a> {
    stream: UnixStream,
    caller: Caller,
    shared: &'a Arc<Shared>,
    leave: watch::Receiver<bool>,
    /// What has arrived and isn't answered yet.
    input: Vec<u8>,
    /// Whether the client has sent everything it will.
    ended: bool,
    /// The running job the client follows.
    following: Option<watch::Receiver<Job>>,
}

enum Event {
    Leave,
    Update,
    /// This much arrived, or nothing more will.
    Input(io::Result<usize>),
    Late,
}

impl Connection<'_> {
    async fn run(&mut self) -> io::Result<()> {
        let limits = self.shared.config.limits;
        // When the client was last answered, and when the request now
        // arriving began.
        let mut quiet_since = Instant::now();
        let mut begun: Option<Instant> = None;
        // How much of the input is known to have no newline, so that a
        // request sent a byte at a time isn't searched from its start
        // each time.
        let mut searched = 0;
        loop {
            let new = self.input.get(searched..).unwrap_or(&[]);
            if let Some(at) = new.iter().position(|b| *b == b'\n') {
                let end = searched + at;
                searched = 0;
                let rest = self.input.split_off(end + 1);
                let mut line = std::mem::replace(&mut self.input, rest);
                line.pop();
                self.request(&line).await?;
                quiet_since = Instant::now();
                begun = None;
                continue;
            }
            searched = self.input.len();
            if self.input.len() > MAX_REQUEST {
                // Where the next request starts isn't known, so this is the
                // end.
                let e = Request::parse(&self.input).err().map(|r| r.error);
                let e = e.unwrap_or_else(|| RpcError::new(ErrorKind::InvalidRequest, "too long"));
                return self.write(&error_line(None, &e)).await;
            }
            if self.ended && self.following.is_none() {
                return Ok(());
            }
            let deadline = if self.input.is_empty() {
                begun = None;
                // Who follows a job waits for it, however long it takes.
                self.following.is_none().then(|| quiet_since + limits.quiet)
            } else {
                Some(*begun.get_or_insert_with(Instant::now) + limits.request)
            };
            let mut chunk = [0; CHUNK];
            match self.event(deadline, &mut chunk).await {
                Event::Leave => return self.update_if_changed().await,
                Event::Update => {
                    self.update().await?;
                    quiet_since = Instant::now();
                }
                Event::Input(n) => {
                    let new = chunk.get(..n?).unwrap_or(&[]);
                    self.ended = new.is_empty();
                    self.input.extend_from_slice(new);
                }
                Event::Late => return Ok(()),
            }
        }
    }

    /// Waits for whatever happens first. What arrives goes into `chunk`.
    async fn event(&mut self, deadline: Option<Instant>, chunk: &mut [u8]) -> Event {
        let (stream, ended) = (&mut self.stream, self.ended);
        let mut chunk = ReadBuf::new(chunk);
        let mut leave = pin!(self.leave.wait_for(|leave| *leave));
        let mut update = pin!(async {
            match &mut self.following {
                // An error means the job is forgotten, so it has ended.
                Some(job) => drop(job.changed().await),
                None => pending().await,
            }
        });
        let mut late = pin!(async {
            match deadline {
                Some(at) => sleep_until(at).await,
                None => pending().await,
            }
        });
        poll_fn(|cx| {
            if leave.as_mut().poll(cx).is_ready() {
                Poll::Ready(Event::Leave)
            } else if update.as_mut().poll(cx).is_ready() {
                Poll::Ready(Event::Update)
            } else if !ended
                && let Poll::Ready(read) = Pin::new(&mut *stream).poll_read(cx, &mut chunk)
            {
                Poll::Ready(Event::Input(read.map(|()| chunk.filled().len())))
            } else {
                late.as_mut().poll(cx).map(|()| Event::Late)
            }
        })
        .await
    }

    /// Sends `line` whole, in the time a client has for it.
    async fn write(&mut self, line: &str) -> io::Result<()> {
        let stream = &mut self.stream;
        let send = async {
            let mut left = line.as_bytes();
            while !left.is_empty() {
                let n = poll_fn(|cx| Pin::new(&mut *stream).poll_write(cx, left)).await?;
                left = left.get(n..).unwrap_or(&[]);
            }
            Ok(())
        };
        timeout(self.shared.config.limits.reply, send)
            .await
            .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))?
    }

    /// Sends how the job followed is now, and stops following it if it has
    /// ended.
    async fn update(&mut self) -> io::Result<()> {
        let Some(following) = &mut self.following else {
            return Ok(());
        };
        let job = following.borrow_and_update().clone();
        if job.state != State::Running {
            self.following = None;
        }
        let line = update_line(&job).unwrap_or_else(|e| error_line(None, &e));
        self.write(&line).await
    }

    /// Sends an update the client hasn't had, if there is one.
    async fn update_if_changed(&mut self) -> io::Result<()> {
        // An error means the job is forgotten, so its end may be unsent.
        let unsent = |job: &watch::Receiver<Job>| job.has_changed().unwrap_or(true);
        if self.following.as_ref().is_some_and(unsent) {
            self.update().await?;
        }
        Ok(())
    }

    /// Answers one line.
    async fn request(&mut self, line: &[u8]) -> io::Result<()> {
        let Request { id, call } = match Request::parse(line) {
            Ok(request) => request,
            Err(refused) => {
                return self
                    .write(&error_line(refused.id.as_ref(), &refused.error))
                    .await;
            }
        };
        let answered = match call {
            Call::Version => reply_line(
                &id,
                &Version {
                    version: env!("CARGO_PKG_VERSION").to_owned(),
                    methods: Call::METHODS.map(str::to_owned).to_vec(),
                },
            ),
            Call::Status => {
                let root = self.shared.config.root.clone();
                let found = self.look(move || system::status(&root)).await;
                found.and_then(|s| reply_line(&id, &s))
            }
            Call::List(params) => {
                let root = self.shared.config.root.clone();
                let found = self
                    .look(move || system::list(&root, params.generation))
                    .await;
                found.and_then(|l| reply_line(&id, &l))
            }
            Call::JobList => reply_line(
                &id,
                &Jobs {
                    jobs: self.shared.jobs.list(self.caller),
                },
            ),
            Call::JobCancel(named) => {
                self.shared
                    .jobs
                    .cancel(self.caller, named.job)
                    .and_then(|job| {
                        tracing::info!(job = %job.job, uid = self.caller.uid, "told to stop");
                        reply_line(&id, &job)
                    })
            }
            Call::JobWatch(named) => match self.shared.jobs.watch(self.caller, named.job) {
                Ok(mut job) => {
                    let now = job.borrow_and_update().clone();
                    self.follow(job, &now).await?;
                    reply_line(&id, &now)
                }
                Err(e) => Err(e),
            },
            Call::Gc(params) => match self.gc(&call, params) {
                Ok((job, started)) => {
                    self.follow(job, &started).await?;
                    reply_line(&id, &started)
                }
                Err(e) => Err(e),
            },
        };
        let line = answered.unwrap_or_else(|e| error_line(Some(&id), &e));
        self.write(&line).await
    }

    /// Follows `job` from now on, if it was running when the client is told
    /// of it, as `told`: whatever `job` has seen since is sent as an
    /// update, so a client told of a running job is always told of its end.
    /// A job followed before has ended if this is another: its end is sent
    /// first.
    async fn follow(&mut self, job: watch::Receiver<Job>, told: &Job) -> io::Result<()> {
        self.update_if_changed().await?;
        if told.state == State::Running {
            self.following = Some(job);
        }
        Ok(())
    }

    /// Runs `read`, which blocks, when it is the caller's turn.
    async fn look<T: Send + 'static>(
        &self,
        read: impl FnOnce() -> Result<T, RpcError> + Send + 'static,
    ) -> Result<T, RpcError> {
        let [admins, others] = &self.shared.reads;
        let turns = if self.caller.admin { admins } else { others };
        let stopped = |_| RpcError::new(ErrorKind::Internal, "the read stopped unexpectedly");
        let _turn = turns
            .acquire()
            .await
            .map_err(|_| RpcError::new(ErrorKind::Stopping, "the daemon is stopping"))?;
        tokio::task::spawn_blocking(read).await.map_err(stopped)?
    }

    /// Whether the caller may ask for `call`, which changes the system.
    fn allowed(&self, call: &Call) -> Result<(), RpcError> {
        if self.caller.admin || !call.changes() {
            return Ok(());
        }
        let method = call.method();
        self.shared.refused(self.caller, method);
        Err(RpcError::new(
            ErrorKind::Forbidden,
            format!("only root may call {method}"),
        ))
    }

    /// Starts a collection. Returns its job, and how that was before any
    /// work began: the work may be over before the client is answered.
    fn gc(&self, call: &Call, params: Gc) -> Result<(watch::Receiver<Job>, Job), RpcError> {
        self.allowed(call)?;
        let mut id = [0; 16];
        rustix::rand::getrandom(&mut id, rustix::rand::GetRandomFlags::empty())
            .ok()
            .filter(|n| *n == id.len())
            .ok_or_else(|| RpcError::new(ErrorKind::Internal, "the kernel gave no random bytes"))?;
        let (running, mut job) =
            self.shared
                .jobs
                .start(JobId::from_bytes(id), self.caller.uid, call.method())?;
        tracing::info!(
            job = %running.id(),
            uid = self.caller.uid,
            pid = self.caller.pid,
            dry_run = params.dry_run,
            "{} started",
            call.method()
        );
        let started = job.borrow_and_update().clone();
        let root = self.shared.config.root.clone();
        tokio::task::spawn_blocking(move || system::gc(&root, params, running));
        Ok((job, started))
    }
}
