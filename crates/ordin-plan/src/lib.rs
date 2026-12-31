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
//! A [`Plan`] is what a change would do to a host: the lock it would
//! install, how its packages differ from those installed now
//! ([`diff`]), what was asked for, the generation it starts from, the
//! repository's checked state it is bound to, and when it expires. It is
//! canonical JSON too, identified by its BLAKE3 digest. `PLAN.md` is the
//! reference for its format.
//!
//! Nothing here does I/O, and no input makes it panic.

mod error;
mod generation;
mod json;
mod lock;
mod plan;

pub use error::{Error, ErrorKind};
pub use generation::{GENERATION_FORMAT, Generation, MAX_RECORD_SIZE, Parent, Ref, Usr};
pub use lock::{
    Choice, Chosen, FORMAT, Lock, MAX_SIZE, Package, Policy, Reason, Snapshot, Soft, SoftKind,
    SoftResult,
};
pub use plan::{
    Bound, Change, MAX_PLAN_SIZE, MAX_SIGNATURES, PLAN_FORMAT, Plan, Request, RoleVersions, Scope,
    Side, Start, diff,
};
