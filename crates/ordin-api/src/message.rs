// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! How a line from the daemon is read.

use serde::Deserialize;
use serde_json::Value;

use crate::{Id, JOB_UPDATE, Job, MAX_REPLY, RpcError};

/// A line the daemon sent.
#[derive(Clone, Debug, PartialEq)]
pub enum Message {
    /// What a request is answered with.
    Reply {
        /// The request's ID.
        id: Id,
        /// The method's result.
        result: Value,
    },
    /// Why a request is refused.
    Failure {
        /// The request's ID; `None` if the daemon read none.
        id: Option<Id>,
        /// Why.
        error: RpcError,
    },
    /// How a job is now.
    Update(Box<Job>),
    /// A notification this version doesn't know, which is to be ignored.
    Unknown,
}

/// The line isn't a message of the daemon's.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct NotAMessage(String);

impl NotAMessage {
    pub(crate) fn new(why: impl Into<String>) -> Self {
        Self(why.into())
    }
}

/// Every field a message may have. Others are ignored: a newer daemon may
/// add some.
#[derive(Deserialize)]
struct Raw {
    jsonrpc: String,
    id: Option<Id>,
    result: Option<Value>,
    error: Option<RpcError>,
    method: Option<String>,
    params: Option<Value>,
}

impl Message {
    /// Reads a line, without its newline, as a message.
    ///
    /// # Errors
    ///
    /// Returns why it isn't one: it is too long, or isn't a JSON-RPC 2.0
    /// reply, error or notification.
    pub fn parse(line: &[u8]) -> Result<Self, NotAMessage> {
        if line.len() > MAX_REPLY {
            return Err(NotAMessage::new(format!(
                "a message is at most {MAX_REPLY} bytes"
            )));
        }
        let raw: Raw = serde_json::from_slice(line).map_err(|e| NotAMessage::new(e.to_string()))?;
        if raw.jsonrpc != "2.0" {
            return Err(NotAMessage::new("it isn't JSON-RPC 2.0"));
        }
        match raw {
            Raw {
                method: Some(method),
                id: None,
                result: None,
                error: None,
                params,
                ..
            } => {
                if method != JOB_UPDATE {
                    return Ok(Self::Unknown);
                }
                serde_json::from_value(params.unwrap_or_default())
                    .map(|job| Self::Update(Box::new(job)))
                    .map_err(|e| NotAMessage::new(format!("{JOB_UPDATE}: {e}")))
            }
            Raw {
                method: None,
                id: Some(id),
                result: Some(result),
                error: None,
                ..
            } => Ok(Self::Reply { id, result }),
            Raw {
                method: None,
                id,
                result: None,
                error: Some(error),
                ..
            } => Ok(Self::Failure { id, error }),
            _ => Err(NotAMessage::new(
                "it is neither a reply, an error nor a notification",
            )),
        }
    }
}
