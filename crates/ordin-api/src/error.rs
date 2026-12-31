// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! What the daemon answers when it doesn't do what was asked.

use serde::{Deserialize, Serialize};

use crate::JobId;

/// The longest message an error carries, in bytes. A message may quote the
/// request, which is far longer.
const MAX_MESSAGE: usize = 1024;

/// Why a request failed. Each has a fixed code and name, which never
/// change; messages may.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ErrorKind {
    /// The line isn't JSON.
    Parse,
    /// The line isn't a request, or is too long.
    InvalidRequest,
    /// There is no such method.
    MethodNotFound,
    /// The method doesn't take these parameters.
    InvalidParams,
    /// The daemon failed in a way it shouldn't.
    Internal,
    /// The caller may not do this, or whether they may isn't known.
    Forbidden,
    /// Another change is running; the error names its job.
    Busy,
    /// There is no such job, or it is someone else's.
    NoSuchJob,
    /// The job has gone too far to be cancelled, or has ended.
    NotCancellable,
    /// There is no such generation, or none is current.
    NoSuchGeneration,
    /// The system couldn't be read.
    Failed,
    /// The reply would be too long to send.
    TooLarge,
    /// There are too many connections, in all or from this user.
    TooManyConnections,
    /// The daemon is stopping, and starts nothing new.
    Stopping,
    /// The caller may do this only once a password is given, and none was.
    AuthorizationRequired,
    /// What was asked can't be had from what the repository offers; the
    /// message says why.
    Unsolvable,
    /// A package named isn't installed.
    NotInstalled,
    /// A package asked to be removed is needed by what stays.
    StillNeeded,
    /// The host's own configuration, in `/etc/ordin`, is missing, isn't
    /// safe to trust, or isn't what it must be.
    Misconfigured,
    /// The repository offered metadata older than the host has trusted: a
    /// host never goes back.
    RolledBack,
    /// There is no such plan: the daemon never made it, has forgotten it,
    /// or it has expired or been applied. Plan again.
    NoSuchPlan,
    /// The system or its repository isn't as it was when the plan was
    /// made. Plan again.
    PlanStale,
    /// A generation is staged already; the message names it. Commit or
    /// reject it first.
    AlreadyStaged,
}

impl ErrorKind {
    /// Every kind.
    pub const ALL: [Self; 23] = [
        Self::Parse,
        Self::InvalidRequest,
        Self::MethodNotFound,
        Self::InvalidParams,
        Self::Internal,
        Self::Forbidden,
        Self::Busy,
        Self::NoSuchJob,
        Self::NotCancellable,
        Self::NoSuchGeneration,
        Self::Failed,
        Self::TooLarge,
        Self::TooManyConnections,
        Self::Stopping,
        Self::AuthorizationRequired,
        Self::Unsolvable,
        Self::NotInstalled,
        Self::StillNeeded,
        Self::Misconfigured,
        Self::RolledBack,
        Self::NoSuchPlan,
        Self::PlanStale,
        Self::AlreadyStaged,
    ];

    /// Its code: JSON-RPC's own for the first five, Ordin's from 1 up.
    #[must_use]
    pub fn code(self) -> i64 {
        match self {
            Self::Parse => -32700,
            Self::InvalidRequest => -32600,
            Self::MethodNotFound => -32601,
            Self::InvalidParams => -32602,
            Self::Internal => -32603,
            Self::Forbidden => 1,
            Self::Busy => 2,
            Self::NoSuchJob => 3,
            Self::NotCancellable => 4,
            Self::NoSuchGeneration => 5,
            Self::Failed => 6,
            Self::TooLarge => 7,
            Self::TooManyConnections => 8,
            Self::Stopping => 9,
            Self::AuthorizationRequired => 10,
            Self::Unsolvable => 11,
            Self::NotInstalled => 12,
            Self::StillNeeded => 13,
            Self::Misconfigured => 14,
            Self::RolledBack => 15,
            Self::NoSuchPlan => 16,
            Self::PlanStale => 17,
            Self::AlreadyStaged => 18,
        }
    }

    /// Its name, as `data.kind` has it.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Parse => "parse",
            Self::InvalidRequest => "invalid_request",
            Self::MethodNotFound => "method_not_found",
            Self::InvalidParams => "invalid_params",
            Self::Internal => "internal",
            Self::Forbidden => "forbidden",
            Self::Busy => "busy",
            Self::NoSuchJob => "no_such_job",
            Self::NotCancellable => "not_cancellable",
            Self::NoSuchGeneration => "no_such_generation",
            Self::Failed => "failed",
            Self::TooLarge => "too_large",
            Self::TooManyConnections => "too_many_connections",
            Self::Stopping => "stopping",
            Self::AuthorizationRequired => "authorization_required",
            Self::Unsolvable => "unsolvable",
            Self::NotInstalled => "not_installed",
            Self::StillNeeded => "still_needed",
            Self::Misconfigured => "misconfigured",
            Self::RolledBack => "rolled_back",
            Self::NoSuchPlan => "no_such_plan",
            Self::PlanStale => "plan_stale",
            Self::AlreadyStaged => "already_staged",
        }
    }
}

/// An error, as a reply carries it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[error("{message}")]
pub struct RpcError {
    /// Its kind's code.
    pub code: i64,
    /// What went wrong, for people.
    pub message: String,
    /// The same for programs.
    pub data: ErrorData,
}

/// What a program can tell from an error.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct ErrorData {
    /// Its kind's name.
    pub kind: String,
    /// For `busy`, the job that is running.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub job: Option<JobId>,
}

impl RpcError {
    /// Its kind; `None` if it is one this version doesn't know.
    #[must_use]
    pub fn kind(&self) -> Option<ErrorKind> {
        ErrorKind::ALL
            .into_iter()
            .find(|k| k.as_str() == self.data.kind)
    }

    /// An error of `kind`, its message cut short if it is very long.
    #[must_use]
    pub fn new(kind: ErrorKind, message: impl Into<String>) -> Self {
        let mut message = message.into();
        if message.len() > MAX_MESSAGE {
            let mut end = MAX_MESSAGE;
            while !message.is_char_boundary(end) {
                end = end.saturating_sub(1);
            }
            message.truncate(end);
            message.push('…');
        }
        Self {
            code: kind.code(),
            message,
            data: ErrorData {
                kind: kind.as_str().to_owned(),
                job: None,
            },
        }
    }

    /// The refusal of a change while `job` runs.
    #[must_use]
    pub fn busy(job: JobId) -> Self {
        let mut e = Self::new(
            ErrorKind::Busy,
            format!("another change is running: job {job}"),
        );
        e.data.job = Some(job);
        e
    }
}
