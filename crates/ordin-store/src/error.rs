// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! What can go wrong in the store.

use std::io;

/// A store operation that failed.
///
/// Each message says the whole of what went wrong, its cause included, so
/// none returns its cause again as [`source`](std::error::Error::source):
/// a caller that prints the chain would print the cause twice.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A system call failed.
    #[error("{what}: {cause}")]
    Io {
        /// What was being done.
        what: String,
        /// Why it failed.
        cause: io::Error,
    },
    /// The store's directories could be changed by someone else, or the
    /// system isn't what the store relies on.
    #[error("unsafe: {0}")]
    Unsafe(String),
    /// An object in the store isn't what its name says.
    #[error("the object {name} is damaged: {why}")]
    Corrupt {
        /// The object's name in the store.
        name: String,
        /// What is wrong.
        why: String,
    },
    /// Content being added isn't what the caller said it would be.
    #[error("the content isn't what was expected: {0}")]
    Mismatch(String),
    /// The store requires fs-verity, and the file system can't enable it.
    #[error("{0}: the store requires fs-verity, which this file system doesn't support")]
    VerityUnsupported(String),
    /// The kernel measured another fs-verity digest than the content's.
    #[error("{name}: the kernel measured fs-verity digest {measured}, not {expected}")]
    VerityMismatch {
        /// The object's name in the store.
        name: String,
        /// What it should be.
        expected: String,
        /// What the kernel measured.
        measured: String,
    },
    /// A digest of the wrong kind names an object.
    #[error("{0} isn't a {1} digest")]
    WrongAlgorithm(String, &'static str),
    /// An object is larger than the caller allows.
    #[error("the object {name} is {size} bytes, more than the {max} allowed")]
    TooLarge {
        /// The object's name in the store.
        name: String,
        /// Its size.
        size: u64,
        /// The limit.
        max: u64,
    },
    /// Whatever wrote the content failed.
    #[error("writing the content failed: {0}")]
    Content(Box<dyn std::error::Error + Send + Sync>),
    /// The caller stopped a collection before it removed anything.
    #[error("cancelled before anything was removed")]
    Cancelled,
}

impl Error {
    pub(crate) fn io(what: impl Into<String>, cause: impl Into<io::Error>) -> Self {
        Self::Io {
            what: what.into(),
            cause: cause.into(),
        }
    }
}
