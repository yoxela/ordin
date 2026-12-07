// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! Repositories: their layout, index shards, and publishing (ORD-300).
//!
//! The format is `FORMAT.md` in this crate. [`init`] makes a repository
//! and [`publish`] adds a snapshot to one, through an [`Output`]: a
//! [`LocalDir`] here, and a registry later. TUF metadata is made and
//! checked by `ordin-tuf`.
//!
//! Publishing writes in an order that keeps every client on the snapshot
//! before until `timestamp.json`, written last, is replaced. A publish
//! interrupted at any point leaves only files that nothing refers to yet.

mod error;
pub mod grants;
pub mod index;
mod layout;
mod local;
mod output;
mod publish;

pub use error::Error;
pub use layout::{
    CHUNKS, LOCK, METADATA, OBJECTS, RepoPath, SNAPSHOTS, TEMP_PREFIX, snapshot_name, snapshot_time,
};
pub use local::LocalDir;
pub use ordin_tuf::{GrantKeys, GrantsTarget, InitKeys, Lifetimes, OnlineKeys, RoleKey};
pub use output::{Created, Output};
pub use publish::{Count, GrantsSet, Initialized, Outcome, Published, init, publish, set_grants};
