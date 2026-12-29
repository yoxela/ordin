// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! How `ordind` starts its sandboxed helpers, and talks to them (ORD-420).
//!
//! `ordind` never parses untrusted input itself: a helper, a process of
//! `ordin-helper` running as its own unprivileged user, does it for it. The
//! [`Launcher`] starts one for a role, with one end of a socket pair as its
//! standard input, and sends it a [`Start`], with the descriptors it is
//! handed. The helper ([`main`]) checks the start against its role,
//! confines itself with `ordin-sandbox`, and answers [`Ready`] before it
//! reads anything else. The role's own messages follow, each a [frame] of
//! JSON. Every answer is an [`Outcome`]: the answer, or why there is none.
//!
//! What a helper sends is untrusted: each frame has a size limit, each
//! message refuses fields it doesn't know, descriptors are taken only where
//! asked for, and a helper that sends what it shouldn't, or takes too long,
//! is ended.

mod channel;
pub mod fetch;
pub mod frame;
mod launch;
mod message;
mod relay;
mod serve;
pub mod solve;
pub mod unpack;
pub mod verify;

use std::io;
use std::path::PathBuf;

pub use channel::{Channel, MAX_FDS};
pub use frame::MAX_FRAME;
pub use launch::{Helper, Launcher, TIME_LIMIT, Talk, describe};
pub use message::{Confinement, Kinds, Limits, Outcome, PROTOCOL, Ready, Start};
pub use relay::{Asked, Relaying, relay};
pub use serve::{Role, Run, Session, main};

/// Why talking to a helper failed.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The helper's program isn't an absolute path.
    #[error("the helper's program {0} isn't an absolute path")]
    Program(PathBuf),
    /// A helper would run as root.
    #[error("a helper never runs as root: start it as its own user")]
    Root,
    /// A frame couldn't be written, or what came isn't one.
    #[error("a frame: {0}")]
    Frame(String),
    /// Descriptors came, or were to go, where they shouldn't.
    #[error("descriptors: {0}")]
    Descriptors(String),
    /// The other end has gone.
    #[error("the other end of the socket has gone")]
    Closed,
    /// The time limit passed.
    #[error("the helper took longer than its time limit, and was ended")]
    TimedOut,
    /// The helper speaks another version of these messages.
    #[error("the helper speaks protocol {0}, not {PROTOCOL}")]
    Protocol(u32),
    /// The helper couldn't start, or be confined.
    #[error("the helper refused to start: {0}")]
    Refused(String),
    /// The helper's role failed.
    #[error("the helper failed: {0}")]
    Failed(String),
    /// The helper ended without answering.
    #[error("the helper ended without answering: {how}{}", if log.is_empty() { String::new() } else { format!("; it said:\n{log}") })]
    Ended {
        /// How it ended.
        how: String,
        /// The last lines it wrote to its standard error.
        log: String,
    },
    /// The system refused something. Its message holds its cause, which it doesn't also return as `source`.
    #[error("{0}: {1}")]
    Io(&'static str, io::Error),
}
