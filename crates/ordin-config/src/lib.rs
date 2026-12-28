// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! Ordin's own configuration, which a host's administrator writes in
//! `/etc/ordin/`.
//!
//! [`Repositories`] is `/etc/ordin/repository.toml` (ORD-430): the
//! repository a host takes its packages from, the root it pins, its
//! mirrors, the files that hold what it logs in with, and an optional
//! repository of updates. `REPOSITORY.md` is the reference for the file.
//!
//! Nothing here does I/O: `ordind` reads the file, after checking that only
//! root can change it, and opens each credential file itself. No input
//! makes the reader panic.

mod repository;

pub use repository::{
    AUTH_DIR, Login, MAX_MIRRORS, MAX_SIZE, PATH, Repositories, Repository, Updates, port,
};

/// Why a configuration file was refused: the line and column, from 1, of
/// the first problem found, and what it is.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("{line}:{column}: {message}")]
pub struct Error {
    /// The line.
    pub line: usize,
    /// The column, in characters.
    pub column: usize,
    /// What was wrong, and what was expected.
    pub message: String,
}
