// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! Why the cache can't start or keep a file.

/// Why the cache can't start, or can't keep a file.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// What it is asked to do can't be done.
    #[error("{0}")]
    Config(String),
    /// The cache's directory can't be used.
    #[error("{path}: {why}")]
    Dir {
        /// The directory.
        path: String,
        /// What is wrong.
        why: String,
    },
    /// The certificate or its key can't be used.
    #[error("TLS: {0}")]
    Tls(String),
    /// A file couldn't be read or written.
    #[error("{path}: {why}")]
    Io {
        /// The file.
        path: String,
        /// What went wrong.
        why: String,
    },
    /// An upstream can't be fetched from.
    #[error(transparent)]
    Fetch(#[from] ordin_fetch::Error),
}
