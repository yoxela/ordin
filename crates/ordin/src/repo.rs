// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! `ordin repo init` and `ordin repo publish` (ORD-300): a repository in
//! a local directory, as `ordin-repo` makes and publishes to it.

use std::fs::DirBuilder;
use std::io::ErrorKind;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use jiff::Timestamp;
use ordin_repo::{InitKeys, Initialized, Lifetimes, LocalDir, OnlineKeys, Published, RoleKey};
use ordin_sign::PublicKey;

use crate::cli::{OnlineKeyArgs, RepoInitArgs, RepoPublishArgs};
use crate::keys;

/// What `ordin repo init` made.
#[derive(Debug)]
pub struct Made {
    /// The repository's directory.
    pub dir: PathBuf,
    /// Its first snapshot.
    pub init: Initialized,
    /// Each role, and the public key of its key.
    pub keys: Vec<(&'static str, PublicKey)>,
}

/// What `ordin repo publish` did.
#[derive(Debug)]
pub struct Done {
    /// The repository's directory.
    pub dir: PathBuf,
    /// What was published.
    pub published: Published,
}

/// Loads a role's secret key, asking for its passphrase if it is encrypted
/// and no passphrase file is given.
fn role(path: &Path, passphrase: Option<&Path>) -> Result<(PublicKey, RoleKey)> {
    let key = keys::load(path, passphrase)?;
    Ok((key.public_key(), RoleKey::new(key)))
}

/// The online roles' keys, with their public keys.
fn online(args: &OnlineKeyArgs) -> Result<(OnlineKeys, [PublicKey; 3])> {
    let p = args.passphrase_file.as_deref();
    let (index_public, index) = role(&args.index_key, p)?;
    let (snapshot_public, snapshot) = role(&args.snapshot_key, p)?;
    let (timestamp_public, timestamp) = role(&args.timestamp_key, p)?;
    Ok((
        OnlineKeys {
            index,
            snapshot,
            timestamp,
        },
        [index_public, snapshot_public, timestamp_public],
    ))
}

/// Runs `ordin repo init`: every key is loaded first, then the directory
/// is made if it isn't there, and the repository is made in it.
///
/// # Errors
///
/// A key couldn't be loaded, two roles were given the same key, the
/// directory isn't empty or isn't safe, or a file couldn't be written.
pub fn init(args: &RepoInitArgs) -> Result<Made> {
    let p = args.online.passphrase_file.as_deref();
    let (root_public, root) = role(&args.root_key, p)?;
    let (targets_public, targets) = role(&args.targets_key, p)?;
    let (online, [index_public, snapshot_public, timestamp_public]) = online(&args.online)?;
    match DirBuilder::new().mode(0o755).create(&args.dir) {
        Ok(()) => {}
        Err(e) if e.kind() == ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e).with_context(|| args.dir.display().to_string()),
    }
    let mut out = LocalDir::create(&args.dir)?;
    let keys = InitKeys {
        root,
        targets,
        index: online.index,
        snapshot: online.snapshot,
        timestamp: online.timestamp,
    };
    let init = ordin_repo::init(&mut out, &keys, Timestamp::now(), &Lifetimes::default())?;
    Ok(Made {
        dir: args.dir.clone(),
        init,
        keys: vec![
            ("root", root_public),
            ("targets", targets_public),
            ("index", index_public),
            ("snapshot", snapshot_public),
            ("timestamp", timestamp_public),
        ],
    })
}

/// Runs `ordin repo publish`.
///
/// # Errors
///
/// A key couldn't be loaded, or the publish failed: see
/// [`ordin_repo::publish`].
pub fn publish(args: &RepoPublishArgs) -> Result<Done> {
    let (keys, _) = online(&args.online)?;
    let mut out = LocalDir::open(&args.dir)?;
    let published = ordin_repo::publish(
        &mut out,
        &args.files,
        &keys,
        Timestamp::now(),
        &Lifetimes::default(),
    )?;
    Ok(Done {
        dir: args.dir.clone(),
        published,
    })
}
