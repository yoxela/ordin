// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! HTTPS transport (ORD-320): a repository's files from any of its
//! mirrors, with range requests, failover and parallel downloads. A mirror
//! is a web server, or an OCI registry (ORD-321), which [`Target`] writes.
//!
//! **No mirror is trusted.** Whoever asks for a file gives a [`Check`] that
//! tells the right bytes from any others, and a file is returned only once
//! it passes. TUF metadata is checked by `ordin-tuf`, which takes a
//! mirror's [`Metadata`] as its fetcher. So a bad mirror can fail, or be
//! slow up to a limit, and no more.
//!
//! **Resuming.** A file whose download stops is continued from where it
//! stopped with a range request, from the same mirror or the next. A file
//! put together from more than one response that fails its check is fetched
//! again whole from one mirror, so a mirror that served the wrong first
//! half can't spoil a good one's second.
//!
//! **Limits.** Every file has a size limit, and every request a limit on
//! connecting, on silence, and on its whole length, so that a server that
//! sends a byte at a time can't hold a host for long. No more than
//! [`Options::parallel`] requests run at once, and no more than
//! [`MAX_HELD`] bytes of files are held while they arrive.
//!
//! **Credentials** (ORD-322). [`Remote::entitled`] takes a [`Login`] for the
//! repository's own URL, the first. Every other mirror is read anonymously
//! and learns nothing of it: mirrors aren't trusted.

use std::time::Duration;

pub mod challenge;
mod http;
mod login;
mod mirrors;
mod push;
pub mod range;
mod registry;

/// A URL, as [`Remote::new`] takes its mirrors'.
pub use url::Url;

pub use login::{ClientCertificate, ClientKey, Credentials, Login, LoginError, MAX_SECRET, Token};
pub use mirrors::{Check, MAX_HELD, MAX_MIRRORS, Metadata, Remote, Want};
pub use push::{Content, Pieces, Target};
pub use registry::{Item, Place};

/// The most files fetched at once that [`Options::parallel`] may ask for.
pub const MAX_PARALLEL: usize = 64;

/// How a repository is fetched. The defaults suit a server's link to a
/// mirror anywhere.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Options {
    /// How many files are fetched at once: 8 by default, and 1 to
    /// [`MAX_PARALLEL`].
    pub parallel: usize,
    /// How many requests for one file are made to one mirror before the
    /// next is tried: 3.
    pub attempts: u32,
    /// How long to wait before asking a mirror again, doubled each time:
    /// a quarter of a second.
    pub pause: Duration,
    /// How long connecting may take: 10 seconds.
    pub connect: Duration,
    /// How long a server may send nothing: 30 seconds.
    pub stall: Duration,
    /// How long a request may take in all, besides a second for every
    /// 32 KiB the file may hold: a minute.
    pub request: Duration,
    /// How long all the metadata may take from one mirror: 5 minutes.
    pub metadata: Duration,
    /// How long a mirror has to answer when they are timed: 5 seconds.
    pub probe: Duration,
    /// The CA certificates to trust, in DER, instead of the system's.
    pub roots: Option<Vec<Vec<u8>>>,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            parallel: 8,
            attempts: 3,
            pause: Duration::from_millis(250),
            connect: Duration::from_secs(10),
            stall: Duration::from_secs(30),
            request: Duration::from_secs(60),
            metadata: Duration::from_secs(300),
            probe: Duration::from_secs(5),
            roots: None,
        }
    }
}

/// Why nothing was fetched.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// A repository's URL can't be used.
    #[error("{url}: {why}")]
    Url {
        /// The URL, without any password.
        url: String,
        /// What is wrong.
        why: String,
    },
    /// The options ask for something that can't be done.
    #[error("{0}")]
    Options(String),
    /// No HTTPS client could be made.
    #[error("HTTPS: {0}")]
    Client(String),
    /// No mirror gave the file.
    #[error("{path}: {}", tried.iter().map(|(url, why)| format!("{url}: {why}")).collect::<Vec<_>>().join("; "))]
    Failed {
        /// The file, as a path in the repository.
        path: String,
        /// Each mirror tried, in order, and why it didn't give the file.
        tried: Vec<(String, String)>,
        /// Whether every mirror said it doesn't have the file, or wouldn't
        /// give it, which may mean the same: none failed otherwise. A
        /// cache answers that it doesn't have the file either.
        missing: bool,
    },
}
