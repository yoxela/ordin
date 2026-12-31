// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! The protocol of `ordind`, the Ordin daemon (ORD-410): JSON-RPC 2.0 over
//! a Unix socket, one message per line. `API.md`, beside this crate's
//! manifest, describes it for people writing clients in other languages.
//!
//! - [`Request`] is what a client sends: an [`Id`] and a [`Call`]. Reading
//!   one is strict, since the daemon is root and anyone may write to it:
//!   no unknown or repeated field, no batch, and limits on everything.
//! - [`reply_line`], [`error_line`] and [`update_line`] write what the
//!   daemon sends. The types in them ignore fields they don't know when
//!   read, so a daemon may add some.
//! - [`Client`] is the reference client. It alone does I/O, and it blocks.
//!   [`Message`] is how it reads what the daemon sends.

mod client;
mod error;
mod message;
mod request;
#[cfg(test)]
mod schema;
mod types;

pub use client::{Client, ClientError};
pub use error::{ErrorData, ErrorKind, RpcError};
pub use message::{Message, NotAMessage};
pub use request::{Apply, Call, Gc, Id, List, MAX_ID, Named, Plan, Refused, Request};
pub use types::{
    Collected, Generation, Job, JobId, JobResult, Jobs, NotAJobId, Offered, Package, Packages,
    PassedOver, Planned, Signer, Staged, State, Status, Version,
};

use serde::Serialize;

/// The daemon's socket.
pub const SOCKET: &str = "/run/ordin/ordind.sock";

/// The longest request, in bytes, without the newline that ends it.
pub const MAX_REQUEST: usize = 64 * 1024;

/// The longest line the daemon sends, in bytes, without its newline.
pub const MAX_REPLY: usize = 4 * 1024 * 1024;

/// The method of the notifications that follow a job.
pub const JOB_UPDATE: &str = "v1.job.update";

#[derive(Serialize)]
struct Reply<'a, T> {
    jsonrpc: &'static str,
    id: &'a Id,
    result: &'a T,
}

#[derive(Serialize)]
struct Failure<'a> {
    jsonrpc: &'static str,
    id: Option<&'a Id>,
    error: &'a RpcError,
}

#[derive(Serialize)]
struct Notification<'a, T> {
    jsonrpc: &'static str,
    method: &'static str,
    params: &'a T,
}

/// `message` as a line, or why it can't be one.
fn line<T: Serialize>(message: &T) -> Result<String, RpcError> {
    let mut text = serde_json::to_string(message)
        .map_err(|e| RpcError::new(ErrorKind::Internal, format!("writing the reply: {e}")))?;
    if text.len() > MAX_REPLY {
        return Err(RpcError::new(
            ErrorKind::TooLarge,
            format!(
                "the reply is {} bytes, more than the {MAX_REPLY} a line may have",
                text.len()
            ),
        ));
    }
    text.push('\n');
    Ok(text)
}

/// The line that answers request `id` with `result`.
///
/// # Errors
///
/// The line would be longer than [`MAX_REPLY`].
pub fn reply_line<T: Serialize>(id: &Id, result: &T) -> Result<String, RpcError> {
    line(&Reply {
        jsonrpc: "2.0",
        id,
        result,
    })
}

/// The line that answers request `id` with an error; `None` if the request
/// was too broken to have an ID.
#[must_use]
pub fn error_line(id: Option<&Id>, error: &RpcError) -> String {
    line(&Failure {
        jsonrpc: "2.0",
        id,
        error,
    })
    // An error is a number and two short strings: it always fits.
    .unwrap_or_default()
}

/// The notification that says how `job` is now.
///
/// # Errors
///
/// The line would be longer than [`MAX_REPLY`].
pub fn update_line(job: &Job) -> Result<String, RpcError> {
    line(&Notification {
        jsonrpc: "2.0",
        method: JOB_UPDATE,
        params: job,
    })
}

#[cfg(test)]
mod tests;
