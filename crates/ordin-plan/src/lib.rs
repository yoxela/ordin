// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! Plan data structures, lock diffs and plan digests.
//!
//! The [`Lock`] records what a resolution chose: every package by its
//! manifest digest and facets, every requirement that had alternatives
//! with the one taken and the policy rule that took it, the request and
//! the policy. It is canonical JSON (RFC 8785), checked as strictly as a
//! manifest, and its identity is the BLAKE3 digest of its bytes.
//! `LOCK.md` is the reference for the format.
//!
//! Nothing here does I/O, and no input makes it panic.

mod error;
mod generation;
mod json;
mod lock;

pub use error::{Error, ErrorKind};
pub use generation::{GENERATION_FORMAT, Generation, MAX_RECORD_SIZE, Parent, Ref, Usr};
pub use lock::{
    Choice, Chosen, FORMAT, Lock, MAX_SIZE, Package, Policy, Reason, Snapshot, Soft, SoftKind,
    SoftResult,
};
