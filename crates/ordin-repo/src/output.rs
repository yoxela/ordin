// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! Where a repository's files are read from and written to.

use std::path::Path;

use crate::error::Error;
use crate::layout::RepoPath;

/// What [`Output::create`] did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Created {
    /// The file was written.
    Written,
    /// A file of that name was already there, and was left as it is.
    Existed,
}

/// A repository's files, as publishing reads and writes them. Every write
/// is whole or not at all: a reader never sees part of a file.
pub trait Output {
    /// The repository's directory, absolute, where its TUF metadata is
    /// loaded from.
    fn root(&self) -> &Path;

    /// The file `path`, if it is there.
    ///
    /// # Errors
    ///
    /// It isn't a regular file, is larger than `max` bytes, or couldn't be
    /// read.
    fn read(&mut self, path: &RepoPath, max: u64) -> Result<Option<Vec<u8>>, Error>;

    /// Whether anything is at `path`.
    ///
    /// # Errors
    ///
    /// Its directory couldn't be opened.
    fn exists(&mut self, path: &RepoPath) -> Result<bool, Error>;

    /// Writes `bytes` to `path` if nothing is there yet. A file already
    /// there is never replaced.
    ///
    /// # Errors
    ///
    /// The file couldn't be written.
    fn create(&mut self, path: &RepoPath, bytes: &[u8]) -> Result<Created, Error>;

    /// Writes `bytes` to `path`, replacing any file there.
    ///
    /// # Errors
    ///
    /// The file couldn't be written.
    fn replace(&mut self, path: &RepoPath, bytes: &[u8]) -> Result<(), Error>;
}
