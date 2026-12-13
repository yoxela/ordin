// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! The site cache (ORD-330): one host keeps the repositories' files that
//! many hosts fetch, and serves them over HTTPS.
//!
//! - **It needs no trust.** Hosts list it as a mirror, which they check
//!   like any other: everything it serves is checked against signed
//!   metadata and digests, so a cache that is wrong can only fail.
//! - **It keeps nothing wrong for long.** A file named by a digest is
//!   checked against that digest before it is kept; TUF metadata, which
//!   needs keys to check, is kept as fetched; the timestamp, the one file a
//!   repository replaces, only for a minute.
//! - **It asks once.** Many requests for one missing file wait for a
//!   single fetch from the repository.
//! - **It serves only what a repository holds,** at the paths `ordin-repo`'s
//!   `FORMAT.md` lists, from public `https://` repositories, read
//!   anonymously.

mod body;
mod cache;
mod error;
mod files;
mod range;
mod server;
mod store;

pub use cache::{
    Answer, Cache, Config, Content, DEFAULT_TIMESTAMP_FOR, MAX_NAME, MAX_TIMESTAMP_FOR,
    MAX_UPSTREAMS, Upstream,
};
pub use error::Error;
pub use files::{MAX_CERTIFICATES, MAX_KEY, tls_files};
pub use range::{Wanted, wanted};
pub use server::{Limits, serve, tls};
