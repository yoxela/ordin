// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! Asking polkit whether the process at the other end of a Unix socket may
//! do something (ORD-411).
//!
//! - [`Subject`] is who asks, by the kernel's word: the user, and a pidfd,
//!   which names one process and never another that got its number later.
//!   It needs Linux 6.5 and polkit 124.
//! - [`Polkit::ask`] puts one [`Question`], and gets an [`Answer`]. Only
//!   [`Answer::Yes`] allows anything. What can't be asked, isn't answered
//!   in time, or is answered in a way polkit never does is an [`Error`],
//!   which a caller must take as a no.
//!
//! Any local user can send signals to whatever is connected to the system
//! bus, so there is a connection only while a question is open.

use std::collections::HashMap;
use std::future::poll_fn;
use std::io;
use std::os::fd::{AsFd, OwnedFd};
use std::pin::pin;
use std::task::Poll;
use std::time::Duration;

use nix::sys::socket::{getsockopt, sockopt};
use tokio::time::{Instant, timeout, timeout_at};
use zbus::Connection;
use zbus::connection::Builder;
use zbus::zvariant::{Fd, Value};

const NAME: &str = "org.freedesktop.PolicyKit1";
const PATH: &str = "/org/freedesktop/PolicyKit1/Authority";
const INTERFACE: &str = "org.freedesktop.PolicyKit1.Authority";

/// `CheckAuthorization`'s flag that lets polkit ask a person.
const ALLOW_USER_INTERACTION: u32 = 1;

/// Names the one question a connection asks, for taking it back.
const CANCELLATION: &str = "ordin";

/// How long polkit has to take a question back. Nothing depends on it.
const TAKE_BACK: Duration = Duration::from_millis(500);

/// How long the system's polkit has to answer, unless it asks a person. It
/// may have to be started first.
const PATIENCE: Duration = Duration::from_secs(10);

/// Why polkit's answer isn't known. It is never a yes.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// There is no system bus to ask over.
    #[error("the system bus can't be reached: {0}")]
    Bus(String),
    /// polkit isn't there, or failed.
    #[error("polkit failed: {0}")]
    Polkit(String),
    /// polkit said something it never does.
    #[error("polkit's answer makes no sense: {0}")]
    Unclear(String),
    /// polkit didn't answer in time.
    #[error("polkit didn't answer in time")]
    Late,
    /// polkit takes user IDs as signed numbers, and this one isn't any.
    #[error("polkit can't be asked about user {0}")]
    User(u32),
    /// The question was taken back before it was answered.
    #[error("the question was taken back")]
    TakenBack,
}

/// Who asks: the process that connected to a socket, and its user then.
#[derive(Debug)]
pub struct Subject {
    uid: u32,
    process: OwnedFd,
}

impl Subject {
    /// Whoever connected to `socket`, a Unix stream socket.
    ///
    /// # Errors
    ///
    /// The kernel doesn't say, for one because they have exited.
    pub fn of(socket: impl AsFd) -> io::Result<Self> {
        // Both are of when they connected, so neither changes if the
        // process then runs a program as another user.
        let peer = getsockopt(&socket, sockopt::PeerCredentials)?;
        let process = getsockopt(&socket, sockopt::PeerPidfd)?;
        Ok(Self {
            uid: peer.uid(),
            process,
        })
    }

    /// Their user.
    #[must_use]
    pub fn uid(&self) -> u32 {
        self.uid
    }
}

/// What is asked.
#[derive(Clone, Copy, Debug)]
pub struct Question<'a> {
    /// The action, as a policy file names it.
    pub action: &'a str,
    /// More about it, for the system's rules and the prompt's text.
    pub details: &'a [(&'a str, &'a str)],
    /// Whether polkit may ask a person for a password, and so take as long
    /// as they do.
    pub prompt: bool,
}

/// What polkit says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Answer {
    /// They may.
    Yes,
    /// They may not.
    No,
    /// A person was asked for a password, and declined.
    Dismissed,
    /// They may if a password is given, and nobody was asked for one:
    /// [`Question::prompt`] is false, or there is no agent to ask with.
    NeedsPassword,
}

/// The way to polkit.
#[derive(Clone, Debug)]
pub struct Polkit {
    /// The bus's address; the system's bus if there is none.
    address: Option<String>,
    patience: Duration,
}

impl Polkit {
    /// The system's polkit.
    #[must_use]
    pub fn system() -> Self {
        Self {
            address: None,
            patience: PATIENCE,
        }
    }

    /// The polkit on the bus at `address`, which has `patience` to be
    /// reached and answer, or only to be reached if it may ask a person.
    #[must_use]
    pub fn at(address: impl Into<String>, patience: Duration) -> Self {
        Self {
            address: Some(address.into()),
            patience,
        }
    }

    /// Asks `question` about `who`, and takes it back if `give_up` is ready
    /// first: a prompt it opened is then closed. It must run on a tokio
    /// runtime with its I/O and time.
    ///
    /// # Errors
    ///
    /// The answer isn't known, which must count as a no.
    pub async fn ask(
        &self,
        who: &Subject,
        question: &Question<'_>,
        give_up: impl Future<Output = ()>,
    ) -> Result<Answer, Error> {
        let uid = i32::try_from(who.uid).map_err(|_| Error::User(who.uid))?;
        let subject = HashMap::from([
            ("pidfd", Value::Fd(Fd::from(who.process.as_fd()))),
            ("uid", Value::I32(uid)),
        ]);
        let details: HashMap<&str, &str> = question.details.iter().copied().collect();
        let flags = if question.prompt {
            ALLOW_USER_INTERACTION
        } else {
            0
        };
        let body = (
            ("unix-process", subject),
            question.action,
            details,
            flags,
            CANCELLATION,
        );

        let mut give_up = pin!(give_up);
        let deadline = Instant::now() + self.patience;
        let connecting = timeout_at(deadline, self.connect());
        let bus = unless(connecting, give_up.as_mut())
            .await
            .ok_or(Error::TakenBack)?
            .map_err(|_| Error::Late)?
            .map_err(|e| Error::Bus(e.to_string()))?;
        let asking = async {
            let reply = bus.call_method(
                Some(NAME),
                PATH,
                Some(INTERFACE),
                "CheckAuthorization",
                &body,
            );
            if question.prompt {
                Ok(reply.await)
            } else {
                timeout_at(deadline, reply).await.map_err(|_| Error::Late)
            }
        };
        let reply = match unless(asking, give_up).await {
            Some(Ok(reply)) => reply.map_err(|e| Error::Polkit(e.to_string()))?,
            unanswered => {
                // However this goes, the connection ends with it.
                let back = bus.call_method(
                    Some(NAME),
                    PATH,
                    Some(INTERFACE),
                    "CancelCheckAuthorization",
                    &CANCELLATION,
                );
                let _ = timeout(TAKE_BACK, back).await;
                return Err(match unanswered {
                    Some(Err(late)) => late,
                    _ => Error::TakenBack,
                });
            }
        };
        read(&reply)
    }

    async fn connect(&self) -> zbus::Result<Connection> {
        match &self.address {
            Some(address) => Builder::address(address.as_str())?,
            None => Builder::system()?,
        }
        .build()
        .await
    }
}

/// What polkit's `reply` to `CheckAuthorization` says.
fn read(reply: &zbus::Message) -> Result<Answer, Error> {
    let body = reply.body();
    let (authorized, challenge, details): (bool, bool, HashMap<String, String>) = body
        .deserialize()
        .map_err(|e| Error::Unclear(e.to_string()))?;
    let dismissed = details
        .get("polkit.dismissed")
        .is_some_and(|v| !v.is_empty());
    match (authorized, challenge) {
        (true, false) => Ok(Answer::Yes),
        (false, true) => Ok(Answer::NeedsPassword),
        (false, false) if dismissed => Ok(Answer::Dismissed),
        (false, false) => Ok(Answer::No),
        (true, true) => Err(Error::Unclear(
            "a yes that still needs a password".to_owned(),
        )),
    }
}

/// What `work` comes to, or `None` if `stop` is ready first.
async fn unless<T>(work: impl Future<Output = T>, stop: impl Future<Output = ()>) -> Option<T> {
    let (mut work, mut stop) = (pin!(work), pin!(stop));
    poll_fn(|cx| match work.as_mut().poll(cx) {
        Poll::Ready(done) => Poll::Ready(Some(done)),
        Poll::Pending => stop.as_mut().poll(cx).map(|()| None),
    })
    .await
}

#[cfg(test)]
mod tests {
    use std::future::pending;

    use super::*;

    #[test]
    fn a_user_polkit_has_no_number_for_is_never_asked_about() {
        // As a signed number it would be -1, which polkit takes as "look
        // the user up yourself".
        let (here, _there) = std::os::unix::net::UnixStream::pair().unwrap();
        let mut who = Subject::of(&here).unwrap();
        who.uid = u32::MAX;
        let question = Question {
            action: "x",
            details: &[],
            prompt: false,
        };
        let polkit = Polkit::at("unix:path=/nonexistent", Duration::ZERO);
        let answer = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(polkit.ask(&who, &question, pending()));
        assert_eq!(answer, Err(Error::User(u32::MAX)));
    }

    #[test]
    fn the_systems_polkit_is_on_the_systems_bus() {
        let polkit = Polkit::system();
        assert_eq!(polkit.address, None);
        assert_eq!(polkit.patience, Duration::from_secs(10));
    }
}
