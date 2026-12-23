// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! Why a repository couldn't be made, published to or checked.

use crate::remote::PassedOver;

/// Why a repository couldn't be made, published to or checked.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// A file or directory of the repository couldn't be read or written.
    #[error("{path}: {why}")]
    Io {
        /// The file or directory, relative to the repository.
        path: String,
        /// What failed.
        why: String,
    },
    /// The directory can't be used as a repository: it isn't one, isn't
    /// empty, is locked by another publish, or isn't safe to write to.
    #[error("{0}")]
    Repo(String),
    /// A package to publish couldn't be read, or failed its checks.
    /// Its message holds its cause, which it doesn't also return as `source`.
    #[error("{file}: {error}")]
    Package {
        /// The file, as it was given.
        file: String,
        /// Why.
        error: ordin_archive::ReadError,
    },
    /// A package was refused: unsigned, or another package already has its
    /// name, version and architecture.
    #[error("{file}: {why}")]
    Refused {
        /// The file, as it was given.
        file: String,
        /// Why.
        why: String,
    },
    /// A file in the repository isn't what its name, or the file that
    /// refers to it, says it is. It is never overwritten.
    #[error("{path}: {why}")]
    Corrupt {
        /// The file, relative to the repository.
        path: String,
        /// What is wrong.
        why: String,
    },
    /// The repository's TUF metadata couldn't be loaded or signed.
    #[error(transparent)]
    Tuf(#[from] ordin_tuf::Error),
    /// A remote repository's file couldn't be fetched.
    #[error(transparent)]
    Fetch(#[from] ordin_fetch::Error),
    /// No mirror's metadata could be used.
    #[error("no mirror's metadata can be used: {}", .0.iter().map(|m| format!("{}: {}", m.mirror, m.why)).collect::<Vec<_>>().join("; "))]
    Mirrors(Vec<PassedOver>),
    /// The clock gives a snapshot name that isn't later than the current
    /// snapshot's, or a time out of range.
    #[error("{0}")]
    Time(String),
}

impl Error {
    pub(crate) fn corrupt(path: impl std::fmt::Display, why: impl Into<String>) -> Self {
        Self::Corrupt {
            path: path.to_string(),
            why: why.into(),
        }
    }
}
