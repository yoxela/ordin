// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! `ordin gc`: removing old generations, and the objects nothing kept
//! refers to.

use anyhow::{Context, Result};
use ordin_store::{Collected, Store, Verity};

use crate::cli::GcArgs;

/// Where the store is below a system's root.
pub const STORE: &str = "var/lib/ordin";

/// Runs `ordin gc`.
///
/// # Errors
///
/// Returns an error if the store can't be opened, or the collection
/// fails.
pub fn run(args: &GcArgs) -> Result<Collected> {
    let path = args.root.join(STORE);
    // A collection removes objects; it never adds any, so it needs no
    // fs-verity of its own.
    let store = Store::open(&path, Verity::WhereSupported)
        .with_context(|| format!("opening the store {}", path.display()))?;
    store
        .collect(args.keep, args.dry_run)
        .with_context(|| format!("collecting garbage in {}", path.display()))
}
