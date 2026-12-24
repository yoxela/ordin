// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! Repositories: their layout, index shards, publishing (ORD-300),
//! retention and garbage collection (ORD-302), checking one as a host
//! would (ORD-310), pushing one to an OCI registry (ORD-321), drafts of
//! the offline roles' metadata, signed one key at a time (ORD-311), and
//! reading a remote one's current snapshot to install from (ORD-323).
//!
//! The format is `FORMAT.md` in this crate. [`init`] makes a repository,
//! [`publish`] adds a snapshot to one, and [`collect`] removes what no
//! kept snapshot reaches, through an [`Output`]: a [`LocalDir`]. A
//! registry is never written directly: [`push`] makes it a copy of the
//! directory. TUF metadata is made and checked by `ordin-tuf`.
//!
//! Publishing writes in an order that keeps every client on the snapshot
//! before until `timestamp.json`, written last, is replaced. A publish
//! interrupted at any point leaves only files that nothing refers to yet.

mod deep;
mod draft;
mod error;
mod files;
mod gc;
pub mod grants;
pub mod index;
mod layout;
mod local;
mod output;
mod publish;
mod push;
mod remote;
mod served;
mod snapshot;
mod transport;
mod verify;

pub use deep::ContentCount;
pub use draft::{apply, draft_root, draft_targets};
pub use error::Error;
pub use gc::{Collected, DEFAULT_GRACE_DAYS, DEFAULT_WINDOW_DAYS, Retention, Swept, collect};
pub use layout::{
    CHUNKS, LOCK, METADATA, OBJECTS, RepoPath, SNAPSHOTS, TEMP_PREFIX, package_tag, snapshot_name,
    snapshot_time,
};
pub use local::LocalDir;
pub use ordin_tuf::{
    Applied, Contents, Draft, GrantKeys, GrantsTarget, InitKeys, Lifetimes, MAX_DRAFT,
    MAX_ROLE_KEYS, MetadataSigner, OfflineKeys, OnlineKeys, RoleKey, RootChange, RootKeys, Signers,
    TargetsLayout,
};
pub use ordin_tuf::{Freshness, RootPin, Stale, Versions};
pub use output::{Created, Kind, Listed, Output};
pub use publish::{
    Count, GrantsSet, Initialized, Outcome, Published, init, publish, publish_with_bases,
    set_grants,
};
pub use push::{Pushed, Target, check_target, push};
pub use remote::PassedOver;
pub use served::{MAX_OBJECT, MAX_SERVED_PATH, Served};
pub use snapshot::{Contents as PackageContents, Key, Package, Snapshot};
pub use transport::{Each, Pending, Transport};
pub use verify::{Checked, Depth, verify, verify_remote};
