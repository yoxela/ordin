// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! What a client asks, and how a line is read as it.

use std::collections::BTreeMap;

use ordin_core::json::{self, Value};
use ordin_core::{Digest, PackageName};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::{ErrorKind, JobId, MAX_REQUEST, RpcError};

/// The longest text ID, in bytes.
pub const MAX_ID: usize = 128;

/// The largest integer every JSON reader keeps exactly, 2^53-1.
#[cfg(test)]
const MAX_NUMBER: i64 = 9_007_199_254_740_991;

/// The most JSON values one request may hold.
const MAX_VALUES: usize = 1024;

/// A request's ID, chosen by the client and repeated in the reply.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(untagged)]
pub enum Id {
    /// An integer within ±(2^53-1).
    Number(#[cfg_attr(test, schemars(range(min = -MAX_NUMBER, max = MAX_NUMBER)))] i64),
    /// A text of at most 128 bytes.
    Text(#[cfg_attr(test, schemars(length(max = 128)))] String),
}

/// `v1.list`'s parameters.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct List {
    /// The generation to list; the current one if it isn't given.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(test, schemars(range(max = MAX_NUMBER)))]
    pub generation: Option<u64>,
}

/// `v1.gc`'s parameters.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Gc {
    /// How many of the newest generations to keep, besides those the refs
    /// name; the daemon's default if it isn't given.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(test, schemars(range(max = u32::MAX)))]
    pub keep: Option<u32>,
    /// Only say what would be removed.
    #[serde(default)]
    pub dry_run: bool,
    /// Whether a person is there who can be asked for a password.
    #[serde(default)]
    pub interactive: bool,
}

/// `v1.apply`'s parameters.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Apply {
    /// The plan to apply, by the digest `v1.plan` gave: the daemon applies
    /// only a plan it made, once, before it expires.
    #[cfg_attr(test, schemars(schema_with = "crate::schema::digest"))]
    pub plan: Digest,
    /// Whether a person is there who can be asked for a password.
    #[serde(default)]
    pub interactive: bool,
}

/// `v1.plan`'s parameters: the change to plan, against the generation
/// installed now. Exactly one key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Plan {
    /// Install what these dependency expressions require, beside what is
    /// installed. At least one.
    Install(Vec<String>),
    /// Remove these packages, which must be installed. At least one.
    Remove(#[cfg_attr(test, schemars(schema_with = "crate::schema::names"))] Vec<PackageName>),
    /// Take the newest the repository offers of these packages, which must
    /// be installed, or of every installed package if there are none.
    Update(#[cfg_attr(test, schemars(schema_with = "crate::schema::names"))] Vec<PackageName>),
}

/// The parameters of a method about one job.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Named {
    /// The job.
    pub job: JobId,
}

/// The parameters of a method that has none.
#[derive(Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub(crate) struct Nothing {}

/// A method, with its parameters.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Call {
    /// `v1.version`: the daemon's version and methods.
    Version,
    /// `v1.status`: the system's refs and generations.
    Status,
    /// `v1.list`: the packages a generation installs.
    List(List),
    /// `v1.gc`: start removing old generations and unused objects.
    Gc(Gc),
    /// `v1.plan`: plan a change, and keep the plan for an hour.
    Plan(Plan),
    /// `v1.apply`: start staging the generation a plan makes.
    Apply(Apply),
    /// `v1.job.list`: the jobs the caller may see.
    JobList,
    /// `v1.job.watch`: a job, and an update each time it changes.
    JobWatch(Named),
    /// `v1.job.cancel`: stop a job that has changed nothing yet.
    JobCancel(Named),
}

impl Call {
    /// Every method's name.
    pub const METHODS: [&'static str; 9] = [
        "v1.version",
        "v1.status",
        "v1.list",
        "v1.gc",
        "v1.plan",
        "v1.apply",
        "v1.job.list",
        "v1.job.watch",
        "v1.job.cancel",
    ];

    /// Its method's name.
    #[must_use]
    pub fn method(&self) -> &'static str {
        match self {
            Self::Version => "v1.version",
            Self::Status => "v1.status",
            Self::List(_) => "v1.list",
            Self::Gc(_) => "v1.gc",
            Self::Plan(_) => "v1.plan",
            Self::Apply(_) => "v1.apply",
            Self::JobList => "v1.job.list",
            Self::JobWatch(_) => "v1.job.watch",
            Self::JobCancel(_) => "v1.job.cancel",
        }
    }

    /// Every polkit action there is.
    pub const ACTIONS: [&'static str; 2] = ["com.ordinpm.gc", "com.ordinpm.apply"];

    /// The polkit action that a caller other than root needs, if it changes
    /// the system: only one such call runs at a time. A dry run counts: it
    /// holds the store's lock, and everyone else's changes wait for it.
    ///
    /// Anyone may ask for a call that has none. Watching and cancelling a
    /// job is for its owner and root, which no policy changes. Making a
    /// plan changes nothing on the system but the trusted state, which
    /// only ever moves forward, so anyone may.
    #[must_use]
    pub fn action(&self) -> Option<&'static str> {
        match self {
            Self::Gc(_) => Some("com.ordinpm.gc"),
            Self::Apply(_) => Some("com.ordinpm.apply"),
            Self::Version
            | Self::Status
            | Self::List(_)
            | Self::Plan(_)
            | Self::JobList
            | Self::JobWatch(_)
            | Self::JobCancel(_) => None,
        }
    }

    /// Whether the client says that a person is there who can be asked for
    /// a password.
    #[must_use]
    pub fn interactive(&self) -> bool {
        match self {
            Self::Gc(p) => p.interactive,
            Self::Apply(p) => p.interactive,
            Self::Version
            | Self::Status
            | Self::List(_)
            | Self::Plan(_)
            | Self::JobList
            | Self::JobWatch(_)
            | Self::JobCancel(_) => false,
        }
    }

    fn read(method: &str, params: &Value) -> Result<Self, RpcError> {
        let nothing = |call| params_of::<Nothing>(method, params).map(|_| call);
        match method {
            "v1.version" => nothing(Self::Version),
            "v1.status" => nothing(Self::Status),
            "v1.list" => params_of(method, params).map(Self::List),
            "v1.gc" => params_of(method, params).map(Self::Gc),
            "v1.plan" => params_of(method, params).map(Self::Plan),
            "v1.apply" => params_of(method, params).map(Self::Apply),
            "v1.job.list" => nothing(Self::JobList),
            "v1.job.watch" => params_of(method, params).map(Self::JobWatch),
            "v1.job.cancel" => params_of(method, params).map(Self::JobCancel),
            _ => Err(RpcError::new(
                ErrorKind::MethodNotFound,
                format!("there is no method {method:?}"),
            )),
        }
    }

    fn params(&self) -> Result<serde_json::Value, serde_json::Error> {
        match self {
            Self::Version | Self::Status | Self::JobList => serde_json::to_value(Nothing {}),
            Self::List(p) => serde_json::to_value(p),
            Self::Gc(p) => serde_json::to_value(p),
            Self::Plan(p) => serde_json::to_value(p),
            Self::Apply(p) => serde_json::to_value(p),
            Self::JobWatch(p) | Self::JobCancel(p) => serde_json::to_value(p),
        }
    }
}

fn params_of<T: DeserializeOwned>(method: &str, params: &Value) -> Result<T, RpcError> {
    serde_json::from_str(&json::canonical(params)).map_err(|e| {
        // The position is in text the client never wrote.
        let full = e.to_string();
        let position = format!(" at line {} column {}", e.line(), e.column());
        let why = full.strip_suffix(&position).unwrap_or(&full);
        RpcError::new(ErrorKind::InvalidParams, format!("{method}: {why}"))
    })
}

/// A request: a call, and the ID its reply will carry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Request {
    /// The ID.
    pub id: Id,
    /// What is asked.
    pub call: Call,
}

/// A line that isn't a request the daemon takes.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("{error}")]
pub struct Refused {
    /// The request's ID, if it had a proper one.
    pub id: Option<Id>,
    /// Why it is refused.
    pub error: RpcError,
}

/// A request's ID, if `value` can be one.
fn id(value: &Value) -> Option<Id> {
    match value {
        Value::Int(n) => Some(Id::Number(*n)),
        Value::Str(s) if s.len() <= MAX_ID => Some(Id::Text(s.clone())),
        _ => None,
    }
}

impl Request {
    /// Reads a line, without its newline, as a request.
    ///
    /// # Errors
    ///
    /// Returns what to answer if it isn't one: it is too long, isn't UTF-8
    /// or strict JSON, is a batch, isn't a JSON-RPC 2.0 request with an
    /// ID, names no method there is, or has parameters the method doesn't
    /// take.
    pub fn parse(line: &[u8]) -> Result<Self, Refused> {
        let refused = |kind, message: String| Refused {
            id: None,
            error: RpcError::new(kind, message),
        };
        if line.len() > MAX_REQUEST {
            return Err(refused(
                ErrorKind::InvalidRequest,
                format!("a request is at most {MAX_REQUEST} bytes"),
            ));
        }
        let text = std::str::from_utf8(line)
            .map_err(|_| refused(ErrorKind::Parse, "the request isn't UTF-8".to_owned()))?;
        let value = json::parse_bounded(text, 0, MAX_VALUES)
            .map_err(|e| refused(ErrorKind::Parse, e.to_string()))?;
        let object = match value {
            Value::Object(object) => object,
            Value::Array(_) => {
                return Err(refused(
                    ErrorKind::InvalidRequest,
                    "batches aren't taken: send one request per line".to_owned(),
                ));
            }
            other => {
                return Err(refused(
                    ErrorKind::InvalidRequest,
                    format!("a request is an object, not {}", other.type_name()),
                ));
            }
        };
        let id = object.get("id").and_then(id);
        Self::read(object, id.clone()).map_err(|error| Refused { id, error })
    }

    fn read(mut object: BTreeMap<String, Value>, id: Option<Id>) -> Result<Self, RpcError> {
        let invalid = |message: String| RpcError::new(ErrorKind::InvalidRequest, message);
        if object.remove("jsonrpc") != Some(Value::Str("2.0".to_owned())) {
            return Err(invalid("\"jsonrpc\" must be \"2.0\"".to_owned()));
        }
        object.remove("id");
        let id = id.ok_or_else(|| {
            invalid(format!(
                "\"id\" must be an integer, or a text of at most {MAX_ID} bytes"
            ))
        })?;
        let Some(Value::Str(method)) = object.remove("method") else {
            return Err(invalid("\"method\" must be a text".to_owned()));
        };
        let params = object
            .remove("params")
            .unwrap_or_else(|| Value::Object(BTreeMap::new()));
        if !matches!(params, Value::Object(_)) {
            return Err(RpcError::new(
                ErrorKind::InvalidParams,
                format!("\"params\" must be an object, not {}", params.type_name()),
            ));
        }
        if let Some(unknown) = object.keys().next() {
            return Err(invalid(format!("a request has no field {unknown:?}")));
        }
        Ok(Self {
            id,
            call: Call::read(&method, &params)?,
        })
    }

    /// The line that asks this, with its newline.
    ///
    /// # Errors
    ///
    /// Never in practice: every part of a request can be written as JSON.
    pub fn line(&self) -> Result<String, serde_json::Error> {
        let mut text = serde_json::to_string(&serde_json::json!({
            "jsonrpc": "2.0",
            "id": self.id,
            "method": self.call.method(),
            "params": self.call.params()?,
        }))?;
        text.push('\n');
        Ok(text)
    }
}
