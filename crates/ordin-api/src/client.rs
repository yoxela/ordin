// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! A client of the daemon: calls that wait for their answers, and jobs
//! followed to their end.

use std::collections::BTreeMap;
use std::io::{self, BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde::de::DeserializeOwned;

use crate::{
    Apply, Call, ErrorKind, Gc, Id, Job, JobId, Jobs, List, MAX_REPLY, Message, Named, NotAMessage,
    Packages, Plan, Planned, Request, RpcError, SOCKET, State, Status, Version,
};

/// How long an answer may take, or the daemon may take to read a request.
const ANSWER: Duration = Duration::from_secs(60);

/// How much longer it may take if a person is asked for a password: more
/// than the two minutes they have, so that the daemon gives up first.
const PROMPT: Duration = Duration::from_secs(150);

/// How much longer a plan may take: the daemon's helpers have ten minutes
/// each to fetch and check what it needs, and a plan waits its turn behind
/// the one being made.
const PLANNING: Duration = Duration::from_secs(30 * 60);

/// How often in a row a job is picked up again before giving up.
const PICK_UPS: u32 = 5;

/// How long to wait before the first time; each later wait is longer by
/// as much.
const PAUSE: Duration = Duration::from_millis(200);

/// Why a call has no result.
#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    /// The daemon's socket can't be reached. Nothing was asked.
    #[error("can't connect to ordind at {}: {error}", path.display())]
    Connect {
        /// The socket.
        path: PathBuf,
        /// Why.
        error: io::Error,
    },
    /// The daemon refused, or failed to do what was asked.
    #[error(transparent)]
    Refused(#[from] RpcError),
    /// The connection is closed. If it closed during the call, whether the
    /// daemon did what was asked isn't known.
    #[error("ordind closed the connection")]
    Closed,
    /// No answer came in time. Whether the daemon did what was asked isn't
    /// known.
    #[error("ordind didn't answer in time")]
    TimedOut,
    /// The connection failed. Whether the daemon did what was asked isn't
    /// known.
    #[error("the connection to ordind failed: {0}")]
    Io(io::Error),
    /// What came isn't an answer. Whether the daemon did what was asked
    /// isn't known. Its message holds its cause, which it doesn't also return as `source`.
    #[error("ordind's answer makes no sense: {0}")]
    Nonsense(NotAMessage),
    /// The daemon restarted and no longer knows the job, so how it ended
    /// isn't known.
    #[error("ordind no longer knows job {0}: how it ended isn't known")]
    Forgotten(JobId),
}

impl From<NotAMessage> for ClientError {
    fn from(e: NotAMessage) -> Self {
        Self::Nonsense(e)
    }
}

impl ClientError {
    /// Whether the daemon may still be running the job that was followed.
    fn lost(&self) -> bool {
        match self {
            Self::Closed | Self::Io(_) | Self::Connect { .. } => true,
            Self::Refused(e) => matches!(
                e.kind(),
                Some(ErrorKind::Stopping | ErrorKind::TooManyConnections)
            ),
            Self::TimedOut | Self::Nonsense(_) | Self::Forgotten(_) => false,
        }
    }
}

/// A connection to the daemon.
///
/// Calls are answered one at a time. The connection is closed for good by
/// any error but [`ClientError::Refused`], and by the daemon if nothing is
/// asked for a minute, so connect when there is something to ask. A call
/// is never sent twice: after such an error, look at [`Client::jobs`] to
/// learn whether a change was started.
#[derive(Debug)]
pub struct Client {
    path: PathBuf,
    /// `None` once it failed: what comes next could be anything.
    stream: Option<BufReader<UnixStream>>,
    /// The last request's ID.
    id: i64,
    /// The jobs the daemon sends updates of, as each was last heard of.
    followed: BTreeMap<JobId, Job>,
    answer: Duration,
    pause: Duration,
}

impl Client {
    /// Connects to the system's daemon, which systemd starts if it isn't
    /// running.
    ///
    /// # Errors
    ///
    /// [`ClientError::Connect`].
    pub fn connect() -> Result<Self, ClientError> {
        Self::connect_to(Path::new(SOCKET))
    }

    /// Connects to the daemon whose socket is `path`.
    ///
    /// # Errors
    ///
    /// [`ClientError::Connect`].
    pub fn connect_to(path: &Path) -> Result<Self, ClientError> {
        Ok(Self {
            path: path.to_path_buf(),
            stream: Some(open(path)?),
            id: 0,
            followed: BTreeMap::new(),
            answer: ANSWER,
            pause: PAUSE,
        })
    }

    /// `v1.version`: the daemon's version and methods.
    ///
    /// # Errors
    ///
    /// Any but [`ClientError::Forgotten`]; so do the other calls.
    pub fn version(&mut self) -> Result<Version, ClientError> {
        self.call(Call::Version)
    }

    /// `v1.status`: the system's refs and generations.
    ///
    /// # Errors
    ///
    /// As [`Client::version`].
    pub fn status(&mut self) -> Result<Status, ClientError> {
        self.call(Call::Status)
    }

    /// `v1.list`: the packages a generation installs.
    ///
    /// # Errors
    ///
    /// As [`Client::version`].
    pub fn list(&mut self, what: List) -> Result<Packages, ClientError> {
        self.call(Call::List(what))
    }

    /// `v1.gc`: starts removing old generations and unused objects, and
    /// returns the job that does it. [`Client::follow`] waits for its end.
    ///
    /// # Errors
    ///
    /// As [`Client::version`].
    pub fn gc(&mut self, how: Gc) -> Result<Job, ClientError> {
        self.call(Call::Gc(how)).map(|job| self.note(job))
    }

    /// `v1.plan`: plans `change` against the generation installed now. The
    /// daemon keeps the plan for an hour. It may take minutes: the
    /// repository is read, and one plan is made at a time.
    ///
    /// # Errors
    ///
    /// As [`Client::version`].
    pub fn plan(&mut self, change: Plan) -> Result<Planned, ClientError> {
        self.call(Call::Plan(change))
    }

    /// `v1.apply`: starts staging the generation the plan `how` names, and
    /// returns the job that does it. [`Client::follow`] waits for its end.
    ///
    /// # Errors
    ///
    /// As [`Client::version`].
    pub fn apply(&mut self, how: Apply) -> Result<Job, ClientError> {
        self.call(Call::Apply(how)).map(|job| self.note(job))
    }

    /// `v1.job.list`: the jobs the caller may see, oldest first.
    ///
    /// # Errors
    ///
    /// As [`Client::version`].
    pub fn jobs(&mut self) -> Result<Vec<Job>, ClientError> {
        self.call::<Jobs>(Call::JobList).map(|all| all.jobs)
    }

    /// `v1.job.cancel`: asks `job` to stop, if it has changed nothing yet.
    /// It may still be running when this returns.
    ///
    /// # Errors
    ///
    /// As [`Client::version`].
    pub fn cancel(&mut self, job: JobId) -> Result<Job, ClientError> {
        self.call(Call::JobCancel(Named { job }))
    }

    /// Waits for `job` to end, however long it takes, and returns how it
    /// ended. `each` is given the job as it is now, then each time it
    /// changes, its end included.
    ///
    /// If the connection is lost, it connects again and goes on: a job
    /// doesn't need its client.
    ///
    /// # Errors
    ///
    /// [`ClientError::Forgotten`] if the daemon restarted meanwhile, and
    /// otherwise as [`Client::version`]. The job may still be running.
    pub fn follow(&mut self, job: JobId, mut each: impl FnMut(&Job)) -> Result<Job, ClientError> {
        let mut now = match self.followed.get(&job) {
            Some(known) => known.clone(),
            None => self.watch(job)?,
        };
        loop {
            each(&now);
            if now.state != State::Running {
                self.followed.remove(&job);
                return Ok(now);
            }
            now = match self.update(job) {
                Err(e) if e.lost() => self.pick_up(job, e)?,
                other => other?,
            };
        }
    }

    /// `v1.job.watch`: `job` as it is now, and from then on its updates.
    fn watch(&mut self, job: JobId) -> Result<Job, ClientError> {
        self.call(Call::JobWatch(Named { job }))
            .map(|job| self.note(job))
    }

    /// Remembers that the daemon sends updates of `job`.
    fn note(&mut self, job: Job) -> Job {
        self.followed.insert(job.job, job.clone());
        job
    }

    /// Connects again after `error`, and watches `job` again.
    fn pick_up(&mut self, job: JobId, mut error: ClientError) -> Result<Job, ClientError> {
        for n in 1..=PICK_UPS {
            std::thread::sleep(self.pause.saturating_mul(n));
            // The daemon sends no updates on a connection it doesn't know.
            self.followed.clear();
            let again = open(&self.path).and_then(|stream| {
                self.stream = Some(stream);
                self.watch(job)
            });
            match again {
                Err(ClientError::Refused(e)) if e.kind() == Some(ErrorKind::NoSuchJob) => {
                    return Err(ClientError::Forgotten(job));
                }
                Err(e) if e.lost() => error = e,
                other => return other,
            }
        }
        Err(error)
    }

    /// Waits for the next update of `job`.
    fn update(&mut self, job: JobId) -> Result<Job, ClientError> {
        loop {
            match self.message(None)? {
                Message::Update(update) => {
                    if let Some(update) = self.heard(*update)
                        && update.job == job
                    {
                        return Ok(update);
                    }
                }
                Message::Unknown => {}
                // Nothing was asked, so the daemon speaks of the connection.
                Message::Failure { id: None, error } => return Err(error.into()),
                Message::Reply { .. } | Message::Failure { .. } => {
                    return Err(self.nonsense("an answer to nothing"));
                }
            }
        }
    }

    /// Notes an update, if its job is followed.
    fn heard(&mut self, update: Job) -> Option<Job> {
        let known = self.followed.get_mut(&update.job)?;
        known.clone_from(&update);
        Some(update)
    }

    fn call<T: DeserializeOwned>(&mut self, call: Call) -> Result<T, ClientError> {
        let limit = if matches!(call, Call::Plan(_)) {
            self.answer.saturating_add(PLANNING)
        } else if call.interactive() {
            self.answer.saturating_add(PROMPT)
        } else {
            self.answer
        };
        let method = call.method();
        self.id = self.id.wrapping_add(1);
        let id = Id::Number(self.id);
        let request = Request {
            id: id.clone(),
            call,
        };
        let line = request.line().map_err(|e| ClientError::Io(e.into()))?;
        let stream = self.stream.as_mut().ok_or(ClientError::Closed)?;
        // If the daemon closed the connection, it may have said why, and
        // that can still be read. Otherwise reading fails too.
        let sent = stream.get_mut().write_all(line.as_bytes());
        if let Err(e) = sent
            && !gone(&e)
        {
            self.stream = None;
            return Err(failed(e));
        }
        let deadline = Instant::now().checked_add(limit);
        loop {
            match self.message(deadline)? {
                Message::Reply { id: of, result } if of == id => {
                    return serde_json::from_value(result)
                        .map_err(|e| self.nonsense(format!("{method}: {e}")));
                }
                Message::Failure { id: of, error } if of.as_ref().is_none_or(|of| *of == id) => {
                    return Err(error.into());
                }
                Message::Update(update) => {
                    self.heard(*update);
                }
                Message::Unknown => {}
                Message::Reply { .. } | Message::Failure { .. } => {
                    return Err(self.nonsense("an answer to something else"));
                }
            }
        }
    }

    /// Closes the connection, since what came on it makes no sense.
    fn nonsense(&mut self, why: impl Into<String>) -> ClientError {
        self.stream = None;
        NotAMessage::new(why).into()
    }

    /// The next message; by `deadline`, if there is one. The connection is
    /// closed if there is none.
    fn message(&mut self, deadline: Option<Instant>) -> Result<Message, ClientError> {
        let stream = self.stream.as_mut().ok_or(ClientError::Closed)?;
        let message = line(stream, limit, deadline).and_then(|line| Ok(Message::parse(&line)?));
        if message.is_err() {
            self.stream = None;
        }
        message
    }
}

fn open(path: &Path) -> Result<BufReader<UnixStream>, ClientError> {
    UnixStream::connect(path)
        .and_then(|stream| {
            stream.set_write_timeout(Some(ANSWER))?;
            Ok(BufReader::new(stream))
        })
        .map_err(|error| ClientError::Connect {
            path: path.to_path_buf(),
            error,
        })
}

/// Whether the daemon closed the connection.
fn gone(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::BrokenPipe | io::ErrorKind::ConnectionReset
    )
}

fn failed(e: io::Error) -> ClientError {
    match e.kind() {
        _ if gone(&e) => ClientError::Closed,
        // A socket's time running out is one or the other.
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut => ClientError::TimedOut,
        _ => ClientError::Io(e),
    }
}

/// Sets how long one read of `stream` may take.
fn limit(stream: &BufReader<UnixStream>, left: Option<Duration>) -> io::Result<()> {
    stream.get_ref().set_read_timeout(left)
}

/// The next line, without its newline, by `deadline` if there is one.
/// `limit` sets how long one read may take.
fn line<R: BufRead>(
    stream: &mut R,
    limit: impl Fn(&R, Option<Duration>) -> io::Result<()>,
    deadline: Option<Instant>,
) -> Result<Vec<u8>, ClientError> {
    let mut line = Vec::new();
    loop {
        let left = match deadline {
            None => None,
            // A socket takes no limit of zero.
            Some(deadline) => match deadline.saturating_duration_since(Instant::now()) {
                Duration::ZERO => return Err(ClientError::TimedOut),
                left => Some(left),
            },
        };
        limit(stream, left).map_err(ClientError::Io)?;
        let some = match stream.fill_buf() {
            Ok([]) => return Err(ClientError::Closed),
            Ok(some) => some,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(failed(e)),
        };
        let end = some.iter().position(|b| *b == b'\n');
        let part = some.get(..end.unwrap_or(some.len())).unwrap_or_default();
        if line.len().saturating_add(part.len()) > MAX_REPLY {
            return Err(NotAMessage::new(format!("it is longer than {MAX_REPLY} bytes")).into());
        }
        line.extend_from_slice(part);
        let used = part.len().saturating_add(usize::from(end.is_some()));
        stream.consume(used);
        if end.is_some() {
            return Ok(line);
        }
    }
}

#[cfg(test)]
mod tests;
