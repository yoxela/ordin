// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! Drafts of the offline roles' metadata (ORD-311): the next root or
//! `targets` version of a repository, drafted without any offline key,
//! signed elsewhere one key at a time, then applied with the online keys.

use jiff::Timestamp;
use ordin_sign::PublicKey;
use ordin_tuf::{
    Applied, Contents, Draft, Drafts, GrantsTarget, Lifetimes, Location, OnlineKeys, RootChange,
};

use crate::error::Error;
use crate::grants::{Grants, MAX_GRANTS};
use crate::layout::{METADATA, RepoPath, SNAPSHOTS};
use crate::output::Output;
use crate::publish::{TIMESTAMP, create_new, first_root, free_version, put_named, run, work_dir};

/// Runs `f` with the location of `out`'s metadata, trusted from its first
/// root.
fn located<T>(
    out: &mut dyn Output,
    f: impl FnOnce(&Location<'_>) -> Result<T, Error>,
) -> Result<T, Error> {
    let root = first_root(out)?;
    let (metadata, snapshots) = (out.root().join(METADATA), out.root().join(SNAPSHOTS));
    f(&Location {
        metadata: &metadata,
        snapshots: &snapshots,
        root: &root,
    })
}

/// Drafts the next root of the repository `out`, with `change` made: see
/// [`ordin_tuf::draft_root`]. Nothing is written.
///
/// # Errors
///
/// The repository's metadata doesn't load or verify, or the new root
/// would break the format's rules.
pub fn draft_root(
    out: &mut dyn Output,
    change: &RootChange,
    now: Timestamp,
    life: &Lifetimes,
) -> Result<Draft, Error> {
    located(out, |at| {
        Ok(run(ordin_tuf::draft_root(at, change, now, life))??)
    })
}

/// Drafts the next `targets` of the repository `out`, listing `grants`, or
/// the current grants if `None`, and delegating the index files to
/// `index`, or the current `index` key if `None`: see
/// [`ordin_tuf::draft_targets`]. Once the draft is made, the new grants
/// file is written into the repository, where nothing refers to it until
/// the draft is applied; a draft refused writes nothing. Its version is
/// the first above the current one that no file has yet.
///
/// # Errors
///
/// The repository's metadata doesn't load or verify, a file in it isn't
/// what its name says, the grants file couldn't be written, or the draft
/// would break the format's rules.
pub fn draft_targets(
    out: &mut dyn Output,
    grants: Option<&Grants>,
    index: Option<&PublicKey>,
    now: Timestamp,
    life: &Lifetimes,
) -> Result<Draft, Error> {
    let current = located(out, |at| Ok(run(ordin_tuf::inspect(at))??))?;
    let bytes = grants.map(Grants::to_bytes);
    let next = bytes.as_deref().map_or(current.grants, GrantsTarget::of);
    let number = free_version(out, "targets", current.targets_version)?;
    let draft = located(out, |at| {
        Ok(run(ordin_tuf::draft_targets(
            at, &next, index, number, now, life,
        ))??)
    })?;
    // Only a draft that was made puts its grants file in place.
    if let Some(bytes) = bytes {
        put_named(out, &RepoPath::snapshot(&next.file_name())?, &bytes)?;
    }
    Ok(draft)
}

/// Checks that the grants file `target` names is in the repository, is
/// what the target records, and is a grants file.
fn check_grants_file(out: &mut dyn Output, target: &GrantsTarget) -> Result<(), Error> {
    let path = RepoPath::snapshot(&target.file_name())?;
    let bytes = out.read(&path, MAX_GRANTS)?.ok_or_else(|| {
        Error::Repo(format!(
            "{path}: the grants file the targets draft lists isn't in the repository; drafting targets again with the same grants puts it back"
        ))
    })?;
    if GrantsTarget::of(&bytes) != *target {
        return Err(Error::corrupt(
            &path,
            "isn't the file its name says; it is never overwritten",
        ));
    }
    Grants::from_bytes(&bytes).map_err(|e| Error::corrupt(&path, e.0))?;
    Ok(())
}

/// Applies `drafts`, at most one root and one `targets`, to the
/// repository `out`, and signs new `index`, `snapshot` and `timestamp`
/// versions with the online keys: see [`ordin_tuf::apply`]. The new root
/// is written first and `timestamp.json` last. A root or `targets` file
/// already in place with the same bytes, as an interrupted apply leaves
/// it, is kept, so running the same apply again finishes it.
///
/// # Errors
///
/// No draft is given, or two of one role; the grants file a `targets`
/// draft lists isn't in the repository; a draft isn't signed by its
/// thresholds or isn't the version that comes next; a key isn't the
/// repository's for its role; a file in the repository isn't what its
/// name says; a file couldn't be written; or the metadata couldn't be
/// signed.
pub fn apply(
    out: &mut dyn Output,
    drafts: &[Draft],
    online: &OnlineKeys,
    now: Timestamp,
    life: &Lifetimes,
) -> Result<Applied, Error> {
    let mut chosen = Drafts::default();
    for draft in drafts {
        let slot = match draft.contents() {
            Contents::Root(_) => &mut chosen.root,
            Contents::Targets(layout) => {
                check_grants_file(out, &layout.grants)?;
                &mut chosen.targets
            }
        };
        if slot.replace(draft).is_some() {
            return Err(Error::Repo(format!(
                "two {} drafts were given; apply one at a time",
                draft.role()
            )));
        }
    }
    if drafts.is_empty() {
        return Err(Error::Repo("no draft was given to apply".into()));
    }
    let current = located(out, |at| Ok(run(ordin_tuf::inspect_applying(at, chosen))??))?;
    let versions = [
        free_version(out, "index", current.versions[0])?,
        free_version(out, "snapshot", current.versions[1])?,
    ];
    let work = work_dir()?;
    let applied = located(out, |at| {
        Ok(run(ordin_tuf::apply(
            work.path(),
            at,
            chosen,
            online,
            versions,
            now,
            life,
        ))??)
    })?;
    for (name, bytes) in &applied.files.files {
        let path = RepoPath::metadata(name)?;
        if name == TIMESTAMP {
            out.replace(&path, bytes)?;
        } else if name.ends_with(".root.json") || name.ends_with(".targets.json") {
            put_named(out, &path, bytes)?;
        } else {
            create_new(out, &path, bytes)?;
        }
    }
    Ok(applied)
}
