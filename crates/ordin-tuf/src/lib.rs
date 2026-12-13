// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! TUF metadata for Ordin's repositories (ORD-300), on the `tough` crate.
//!
//! `tough` is the only TUF implementation Ordin uses, and only this crate
//! names it, so it can be replaced. Its HTTP client is left out: this
//! crate never opens a network connection itself.
//!
//! The roles are those of `ordin-repo`'s `FORMAT.md`: `root` and `targets`
//! signed offline, `targets` listing the repository's grants and
//! delegating the index files (`*.index.json`) to the online role
//! `index`, so a publish signs only `index`, `snapshot` and `timestamp`,
//! and only a change of grants needs the `targets` key.
//!
//! The offline roles sign through drafts ([`Draft`], ORD-311): the next
//! `root` or `targets` version is drafted without any offline key, signed
//! by each key holder on a machine of their own until it meets its
//! threshold, and applied with the online keys. `root` and `targets` may
//! each hold several keys and a threshold; a new root is signed by a
//! threshold of the current root's keys and of its own, so keys are
//! rotated, and every role renewed, by publishing a new root version.
//!
//! The client side ([`refresh`], ORD-310) trusts a repository from a root
//! the host pinned, keeps the newest metadata that verified in a
//! directory of its own, and refuses expired metadata unless told
//! otherwise. It fetches through the caller's [`Fetch`], or reads a local
//! directory.
//!
//! The functions here are `async`, as `tough` is; the caller owns the
//! runtime. They never write into a repository: `tough` writes into a
//! work directory the caller gives, and the caller gets back each file's
//! name and bytes, to write in the order the format requires.

mod client;
mod draft;
mod key;
mod meta;

pub use client::{
    Fetch, Fetched, Freshness, Listed, MAX_CLOCK_SKEW, MAX_FETCH, MAX_ROOT, MAX_ROOTS, RootPin,
    Source, Stale, Verified, Versions, refresh, trust_root, trusted_pin,
};
pub use draft::{
    Applied, Contents, Draft, Drafts, MAX_DRAFT, MAX_ROLE_KEYS, RootChange, RootKeys, Signers,
    TargetsLayout, apply, draft_root, draft_targets, inspect_applying,
};
pub use key::{MetadataSigner, RoleKey, tuf_p256, tuf_public, tuf_role_public};
pub use meta::{
    Current, Error, GrantKeys, GrantsTarget, IndexTarget, InitKeys, Lifetimes, Location,
    OfflineKeys, OnlineKeys, Signed, check_grant_keys, check_init_keys, check_online_keys, grants,
    init, inspect, load, load_for_grants, publish,
};
