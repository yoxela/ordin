// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! `ordin gc --root DIR`: removing old generations, and the objects nothing
//! kept refers to, in another system's store, without the daemon. The
//! running system's store is ordind's to change.

use std::fs;
use std::io::ErrorKind;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use anyhow::{Context, Result, bail};
use ordin_store::{Store, Verity};

/// Where the store is below a system's root.
pub const STORE: &str = "var/lib/ordin";

/// What a collection did, as the daemon says it.
pub use ordin_api::Collected;

/// Runs `ordin gc --root root`, keeping `keep` generations besides those
/// a ref names. `system` is the running system's root, `/`.
///
/// # Errors
///
/// Returns an error if `root` or its store is the running system's, the
/// store can't be opened, or the collection fails.
pub fn run(root: &Path, keep: Option<u32>, dry_run: bool, system: &Path) -> Result<Collected> {
    refuse_running(root, system)?;
    let path = root.join(STORE);
    // A collection removes objects; it never adds any, so it needs no
    // fs-verity of its own.
    let store = Store::open(&path, Verity::WhereSupported)
        .with_context(|| format!("opening the store {}", path.display()))?;
    let keep = match keep {
        Some(n) => usize::try_from(n).context("--keep")?,
        None => ordin_store::DEFAULT_KEEP,
    };
    let c = store
        .collect(keep, dry_run)
        .with_context(|| format!("collecting garbage in {}", path.display()))?;
    Ok(Collected {
        bytes: c.bytes,
        dry_run,
        files: c.files as u64,
        kept: c.kept,
        meta: c.meta as u64,
        removed: c.removed,
    })
}

/// Refuses `root` if it is `system`, or its store is `system`'s, however
/// either is reached: through a symbolic link, or a bind mount.
fn refuse_running(root: &Path, system: &Path) -> Result<()> {
    let tell = "it is the running system's: run `ordin gc` without --root, which asks ordind";
    if same(root, system)? {
        bail!("{} is refused: {tell}", root.display());
    }
    let store = root.join(STORE);
    if same(&store, &system.join(STORE))? {
        bail!("the store {} is refused: {tell}", store.display());
    }
    Ok(())
}

/// Whether `a` and `b` are the same file. Neither is, if either is
/// missing.
fn same(a: &Path, b: &Path) -> Result<bool> {
    let stat = |p: &Path| match fs::metadata(p) {
        Ok(m) => Ok(Some((m.dev(), m.ino()))),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).with_context(|| format!("reading {}", p.display())),
    };
    Ok(match (stat(a)?, stat(b)?) {
        (Some(a), Some(b)) => a == b,
        _ => false,
    })
}

#[cfg(test)]
mod tests;
