// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! The messages every helper exchanges, whatever its role.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

#[cfg(test)]
mod tests;

/// The version of these messages. A helper refuses a start for another.
/// 2 (ORD-431): a file a fetch helper is asked for says whether it is an
/// object or a chunk.
pub const PROTOCOL: u32 = 2;

/// The first message to a helper: what it is to do, and how it is to be
/// confined. Its descriptors are the ones the helper is handed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Start {
    /// [`PROTOCOL`].
    pub protocol: u32,
    /// The role, as named on the helper's command line.
    pub role: String,
    /// How it is confined.
    pub confinement: Confinement,
    /// How much it may use.
    pub limits: Limits,
    /// How many descriptors come with this message.
    pub fds: u32,
}

/// How a helper is confined: see `ordin_sandbox::Kind`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Confinement {
    /// No files, no network: work on what it was handed.
    Compute,
    /// TCP to these ports, and reading these paths.
    Network {
        /// The ports it may connect to.
        ports: Vec<u16>,
        /// The paths it may read.
        read: Vec<PathBuf>,
    },
    /// Writing beneath the directory that is the first descriptor handed.
    WriteInto,
}

impl Confinement {
    /// The kind of confinement, without its details.
    #[must_use]
    pub fn kind(&self) -> Kinds {
        match self {
            Self::Compute => Kinds::Compute,
            Self::Network { .. } => Kinds::Network,
            Self::WriteInto => Kinds::WriteInto,
        }
    }
}

/// The kinds of [`Confinement`], which a role names as its own.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kinds {
    /// [`Confinement::Compute`].
    Compute,
    /// [`Confinement::Network`].
    Network,
    /// [`Confinement::WriteInto`].
    WriteInto,
}

/// How much a helper may use: see `ordin_sandbox::Limits`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Limits {
    /// Bytes of address space.
    pub memory: u64,
    /// Open descriptors.
    pub open_files: u64,
    /// Bytes in a file it writes.
    pub file_size: u64,
}

impl Default for Limits {
    fn default() -> Self {
        ordin_sandbox::Limits::default().into()
    }
}

impl From<ordin_sandbox::Limits> for Limits {
    fn from(l: ordin_sandbox::Limits) -> Self {
        Self {
            memory: l.memory,
            open_files: l.open_files,
            file_size: l.file_size,
        }
    }
}

impl From<Limits> for ordin_sandbox::Limits {
    fn from(l: Limits) -> Self {
        Self {
            memory: l.memory,
            open_files: l.open_files,
            file_size: l.file_size,
        }
    }
}

/// A helper's answer to [`Start`], once it is confined.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ready {
    /// [`PROTOCOL`].
    pub protocol: u32,
}

/// Every message a helper sends: what its role answers, or why it failed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Outcome<T> {
    /// The answer.
    Ok(T),
    /// Why there is none. The helper ends after sending it.
    Failed(String),
}
