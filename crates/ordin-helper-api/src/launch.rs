// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! Starting a helper, and talking to it: `ordind`'s side.

use std::collections::VecDeque;
use std::io::{BufRead, BufReader, Read};
use std::os::fd::{BorrowedFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::PathBuf;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::Error;
use crate::channel::Channel;
use crate::frame::MAX_FRAME;
use crate::message::{Outcome, PROTOCOL, Ready, Start};

#[cfg(test)]
mod tests;

/// How long a helper may take, start to finish, unless a caller says.
pub const TIME_LIMIT: Duration = Duration::from_secs(600);

/// How often a helper that should be ending is looked at.
const LOOK: Duration = Duration::from_millis(10);

/// The most a helper may write to its standard error, which is logged.
const MAX_LOG: usize = 1 << 20;

/// The longest line of it that is logged whole.
const MAX_LINE: usize = 4096;

/// How many of its last lines an error repeats.
const TAIL: usize = 10;

/// How helpers are started: which program, as whom, for how long.
#[derive(Clone, Debug)]
pub struct Launcher {
    program: PathBuf,
    user: Option<(u32, u32)>,
    time: Duration,
    max_frame: usize,
}

impl Launcher {
    /// Starts `program`, an absolute path, as the caller, which must not be
    /// root: root names the helpers' user with [`Self::as_user`].
    #[must_use]
    pub fn new(program: impl Into<PathBuf>) -> Self {
        Self {
            program: program.into(),
            user: None,
            time: TIME_LIMIT,
            max_frame: MAX_FRAME,
        }
    }

    /// Starts helpers as this user and group, with no other groups.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Root`] if either is root's.
    pub fn as_user(mut self, uid: u32, gid: u32) -> Result<Self, Error> {
        if uid == 0 || gid == 0 {
            return Err(Error::Root);
        }
        self.user = Some((uid, gid));
        Ok(self)
    }

    /// How long a helper may take, from its start until it has ended.
    #[must_use]
    pub fn time_limit(mut self, limit: Duration) -> Self {
        self.time = limit;
        self
    }

    /// The largest frame a helper may send or be sent.
    #[must_use]
    pub fn max_frame(mut self, max: usize) -> Self {
        self.max_frame = max;
        self
    }

    /// Starts a helper for `start`, hands it `fds`, and waits until it says
    /// it is confined.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Program`] for a program that isn't an absolute
    /// path, [`Error::Root`] if it would run as root,
    /// [`Error::Descriptors`] if `start` counts other descriptors than
    /// `fds`, [`Error::Refused`] with the helper's reason if it couldn't
    /// start or be confined, and what [`Helper::recv`] returns otherwise.
    pub fn start(&self, start: &Start, fds: &[BorrowedFd<'_>]) -> Result<Helper, Error> {
        if !self.program.is_absolute() {
            return Err(Error::Program(self.program.clone()));
        }
        if self.user.is_none() && rustix::process::geteuid().is_root() {
            return Err(Error::Root);
        }
        if usize::try_from(start.fds).ok() != Some(fds.len()) {
            return Err(Error::Descriptors(format!(
                "the start counts {} descriptors, and {} were given",
                start.fds,
                fds.len()
            )));
        }
        let (ours, theirs) =
            UnixStream::pair().map_err(|e| Error::Io("making the helper's socket", e))?;
        let mut command = Command::new(&self.program);
        command
            .arg("--role")
            .arg(&start.role)
            .env_clear()
            .current_dir("/")
            .stdin(Stdio::from(OwnedFd::from(theirs)))
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            // Its own process group: a terminal's signals aren't for it.
            .process_group(0);
        if let Some((uid, gid)) = self.user {
            // std drops every other group when it changes the user.
            command.uid(uid).gid(gid);
        }
        let spawned = command.spawn();
        // The command holds the helper's end of the socket: only once it
        // is gone does the helper's own end mean the end of the stream.
        drop(command);
        let mut child = spawned.map_err(|e| Error::Io("starting the helper", e))?;
        let log = Log::follow(child.stderr.take(), &start.role);
        let mut helper = Helper {
            child,
            channel: Channel::new(ours).with_max_frame(self.max_frame),
            deadline: Instant::now() + self.time,
            log,
        };
        helper.send(start, fds)?;
        match helper.recv::<Ready>(0) {
            Ok((ready, _)) if ready.protocol == PROTOCOL => Ok(helper),
            Ok((ready, _)) => {
                helper.end();
                Err(Error::Protocol(ready.protocol))
            }
            Err(Error::Failed(why)) => Err(Error::Refused(why)),
            Err(e) => Err(e),
        }
    }
}

/// A helper that has started and is confined. Dropping it ends it.
#[derive(Debug)]
pub struct Helper {
    child: Child,
    channel: Channel,
    deadline: Instant,
    log: Log,
}

impl Helper {
    /// The helper's process ID.
    #[must_use]
    pub fn id(&self) -> u32 {
        self.child.id()
    }

    /// Sends the helper `value`, with `fds`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::TimedOut`] past its time limit, and what
    /// [`Channel::send`] returns otherwise, having ended the helper.
    pub fn send<T: Serialize>(&mut self, value: &T, fds: &[BorrowedFd<'_>]) -> Result<(), Error> {
        self.limit()?;
        self.channel.send(value, fds).map_err(|e| self.failed(e))
    }

    /// Takes the helper's next answer, with at most `max_fds` descriptors.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Failed`] with the helper's reason if it failed,
    /// [`Error::Ended`] if it ended without answering, [`Error::TimedOut`]
    /// past its time limit, and what [`Channel::recv`] returns for an
    /// answer that can't be taken. Except for a reason it gave, the helper
    /// is ended first: one that sends what it shouldn't isn't talked to
    /// again.
    pub fn recv<T: DeserializeOwned>(
        &mut self,
        max_fds: usize,
    ) -> Result<(T, Vec<OwnedFd>), Error> {
        self.limit()?;
        match self.channel.recv::<Outcome<T>>(max_fds) {
            Ok((Outcome::Ok(value), fds)) => Ok((value, fds)),
            Ok((Outcome::Failed(why), _)) => {
                self.end();
                Err(Error::Failed(why))
            }
            Err(e) => Err(self.failed(e)),
        }
    }

    /// Tells the helper nothing more is coming, and waits for it to end.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Ended`] if it didn't end well, and
    /// [`Error::TimedOut`] if it didn't end in time.
    pub fn finish(mut self) -> Result<(), Error> {
        // If it has gone already, there is nobody to tell.
        let _ = self.channel.close_sending();
        match self.wait() {
            Some(status) if status.success() => Ok(()),
            Some(status) => Err(self.ended(status)),
            None => Err(Error::TimedOut),
        }
    }

    /// Sets the socket's time limit to what is left, or ends the helper
    /// if nothing is.
    fn limit(&mut self) -> Result<(), Error> {
        let left = self.deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            self.end();
            return Err(Error::TimedOut);
        }
        self.channel.set_timeout(Some(left))
    }

    /// The error for a failed exchange, the helper ended.
    fn failed(&mut self, error: Error) -> Error {
        match error {
            Error::Closed => match self.wait() {
                Some(status) => self.ended(status),
                None => Error::TimedOut,
            },
            other => {
                self.end();
                other
            }
        }
    }

    /// Waits until the helper ends, or its time is up, when it is ended.
    /// `None` if it had to be.
    fn wait(&mut self) -> Option<ExitStatus> {
        loop {
            if let Ok(Some(status)) = self.child.try_wait() {
                return Some(status);
            }
            if Instant::now() >= self.deadline {
                self.end();
                return None;
            }
            std::thread::sleep(LOOK);
        }
    }

    /// Ends the helper at once, and reaps it.
    fn end(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }

    /// [`Error::Ended`], for how it ended, with the last of its log.
    fn ended(&mut self, status: ExitStatus) -> Error {
        Error::Ended {
            how: describe(status),
            log: self.log.tail(),
        }
    }
}

impl Drop for Helper {
    fn drop(&mut self) {
        self.end();
        self.log.finish();
    }
}

/// Talking to a helper: what [`relay`](crate::verify::relay) and `ordind`
/// need of one. A [`Helper`] talks to a process; a test may talk to a
/// thread that answers as a role would.
pub trait Talk {
    /// Sends `value`, with `fds`.
    ///
    /// # Errors
    ///
    /// As [`Helper::send`].
    fn send<T: Serialize>(&mut self, value: &T, fds: &[BorrowedFd<'_>]) -> Result<(), Error>;

    /// Takes the next answer, with at most `max_fds` descriptors.
    ///
    /// # Errors
    ///
    /// As [`Helper::recv`].
    fn recv<T: DeserializeOwned>(&mut self, max_fds: usize) -> Result<(T, Vec<OwnedFd>), Error>;
}

impl Talk for Helper {
    fn send<T: Serialize>(&mut self, value: &T, fds: &[BorrowedFd<'_>]) -> Result<(), Error> {
        Helper::send(self, value, fds)
    }

    fn recv<T: DeserializeOwned>(&mut self, max_fds: usize) -> Result<(T, Vec<OwnedFd>), Error> {
        Helper::recv(self, max_fds)
    }
}

/// How a helper ended, in words.
#[must_use]
pub fn describe(status: ExitStatus) -> String {
    match (status.code(), status.signal()) {
        (Some(code), _) => format!("it ended with exit code {code}"),
        (None, Some(signal)) if signal == rustix::process::Signal::SYS.as_raw() => {
            "it was ended by its system-call filter, for a call it may not make".to_owned()
        }
        (None, Some(signal)) if signal == rustix::process::Signal::XFSZ.as_raw() => {
            "it was ended for writing a file past its limit".to_owned()
        }
        (None, Some(signal)) if signal == rustix::process::Signal::KILL.as_raw() => {
            "it was killed".to_owned()
        }
        (None, Some(signal)) => format!("it was ended by signal {signal}"),
        (None, None) => "it ended".to_owned(),
    }
}

/// A helper's standard error, logged a line at a time as it comes, up to a
/// limit, with its last lines kept for errors.
#[derive(Debug)]
struct Log {
    tail: Arc<Mutex<VecDeque<String>>>,
    reader: Option<JoinHandle<()>>,
}

impl Log {
    fn follow<R: Read + Send + 'static>(stderr: Option<R>, role: &str) -> Self {
        let tail = Arc::new(Mutex::new(VecDeque::new()));
        let reader = stderr.map(|stderr| {
            let tail = Arc::clone(&tail);
            let role = role.to_owned();
            std::thread::spawn(move || read_log(stderr, &role, &tail))
        });
        Self { tail, reader }
    }

    /// The last lines, oldest first, one per line.
    fn tail(&mut self) -> String {
        self.finish();
        let tail = self.tail.lock().unwrap_or_else(PoisonError::into_inner);
        tail.iter().cloned().collect::<Vec<_>>().join("\n")
    }

    /// Waits until the whole log is read, which is when the helper ends.
    fn finish(&mut self) {
        if let Some(reader) = self.reader.take() {
            let _ = reader.join();
        }
    }
}

fn read_log<R: Read>(stderr: R, role: &str, tail: &Mutex<VecDeque<String>>) {
    let mut reader = BufReader::new(stderr.take(u64::try_from(MAX_LOG).unwrap_or(u64::MAX)));
    let mut line = Vec::new();
    loop {
        line.clear();
        match reader.read_until(b'\n', &mut line) {
            Ok(0) | Err(_) => break,
            Ok(_) => {}
        }
        let text = shown(&line);
        tracing::info!(target: "ordin_helper", role, "{text}");
        let mut tail = tail.lock().unwrap_or_else(PoisonError::into_inner);
        if tail.len() == TAIL {
            tail.pop_front();
        }
        tail.push_back(text);
    }
    // Past the limit, the rest is read and dropped, so the helper never
    // blocks on a full pipe.
    let _ = std::io::copy(&mut reader.into_inner().into_inner(), &mut std::io::sink());
}

/// A line of a helper's log as it may be shown: cut to [`MAX_LINE`]
/// bytes, without its newline, and with anything that isn't printable
/// escaped, so it can't move a terminal's cursor or forge another line.
fn shown(line: &[u8]) -> String {
    let line = line.strip_suffix(b"\n").unwrap_or(line);
    let cut = &line[..line.len().min(MAX_LINE)];
    let mut text: String = String::from_utf8_lossy(cut)
        .chars()
        .flat_map(|c| {
            if c.is_control() {
                c.escape_default().collect::<Vec<_>>()
            } else {
                vec![c]
            }
        })
        .collect();
    if cut.len() < line.len() {
        text.push_str(" …");
    }
    text
}
