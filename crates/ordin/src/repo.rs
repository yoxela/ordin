// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! `ordin repo init` and `ordin repo publish` (ORD-300), `ordin repo
//! grants` (ORD-301) and `ordin repo gc` (ORD-302): a repository in a
//! local directory, as `ordin-repo` makes it, publishes to it, changes its
//! grants and collects its garbage.

use std::fs::DirBuilder;
use std::io::ErrorKind;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use jiff::Timestamp;
use ordin_repo::grants::{Grants, MAX_GRANTS};
use ordin_repo::{
    Collected, GrantKeys, GrantsSet, InitKeys, Initialized, Lifetimes, LocalDir, OnlineKeys,
    Published, Retention, RoleKey,
};
use ordin_sign::PublicKey;

use crate::cli::{OnlineKeyArgs, RepoGcArgs, RepoGrantsArgs, RepoInitArgs, RepoPublishArgs};
use crate::{files, keys, verify};

/// What `ordin repo init` made.
#[derive(Debug)]
pub struct Made {
    /// The repository's directory.
    pub dir: PathBuf,
    /// Its first snapshot.
    pub init: Initialized,
    /// How many namespaces its grants have.
    pub namespaces: usize,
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

/// What `ordin repo grants` did.
#[derive(Debug)]
pub struct Granted {
    /// The repository's directory.
    pub dir: PathBuf,
    /// The change.
    pub set: GrantsSet,
    /// How many namespaces the new grants have.
    pub namespaces: usize,
}

/// What `ordin repo gc` did.
#[derive(Debug)]
pub struct Cleaned {
    /// The repository's directory.
    pub dir: PathBuf,
    /// What was kept and removed.
    pub collected: Collected,
    /// Whether it was a dry run, which removed nothing.
    pub dry_run: bool,
}

/// Reads the grants file `path`, written by people as TOML.
fn grants(path: &Path) -> Result<Grants> {
    let bytes = files::read_small(path, MAX_GRANTS, "a grants file")?;
    let text = String::from_utf8(bytes)
        .map_err(|_| anyhow::anyhow!("{}: isn't UTF-8 text", path.display()))?;
    Grants::from_toml(&text).map_err(|e| anyhow::anyhow!("{}: {}", path.display(), e.0))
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

/// Runs `ordin repo init`: the grants are read and every key is loaded
/// first, then the directory is made if it isn't there, and the
/// repository is made in it.
///
/// # Errors
///
/// The grants file breaks its format, a key couldn't be loaded, two roles
/// were given the same key, the directory isn't empty or isn't safe, or a
/// file couldn't be written.
pub fn init(args: &RepoInitArgs) -> Result<Made> {
    let grants = grants(&args.grants)?;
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
    let init = ordin_repo::init(
        &mut out,
        &keys,
        &grants,
        Timestamp::now(),
        &Lifetimes::default(),
    )?;
    Ok(Made {
        dir: args.dir.clone(),
        init,
        namespaces: grants.namespaces().len(),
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
/// The `--trusted-root` file isn't a trusted root, a key couldn't be
/// loaded, or the publish failed: see [`ordin_repo::publish`].
pub fn publish(args: &RepoPublishArgs) -> Result<Done> {
    let sigstore = verify::trusted_root(args.trusted_root.as_deref())?;
    let (keys, _) = online(&args.online)?;
    let mut out = LocalDir::open(&args.dir)?;
    let published = ordin_repo::publish(
        &mut out,
        &args.files,
        &keys,
        &sigstore,
        Timestamp::now(),
        &Lifetimes::default(),
    )?;
    Ok(Done {
        dir: args.dir.clone(),
        published,
    })
}

/// Runs `ordin repo grants`: the grants are read and every key is loaded
/// first, then the repository is locked and its grants changed.
///
/// # Errors
///
/// The grants file breaks its format, a key couldn't be loaded, or the
/// change failed: see [`ordin_repo::set_grants`].
pub fn set_grants(args: &RepoGrantsArgs) -> Result<Granted> {
    let grants = grants(&args.grants)?;
    let (_, targets) = role(&args.targets_key, args.online.passphrase_file.as_deref())?;
    let (online, _) = online(&args.online)?;
    let keys = GrantKeys {
        targets,
        index: online.index,
        snapshot: online.snapshot,
        timestamp: online.timestamp,
    };
    let mut out = LocalDir::open(&args.dir)?;
    let set = ordin_repo::set_grants(
        &mut out,
        &grants,
        &keys,
        Timestamp::now(),
        &Lifetimes::default(),
    )?;
    Ok(Granted {
        dir: args.dir.clone(),
        set,
        namespaces: grants.namespaces().len(),
    })
}

/// Runs `ordin repo gc`. A dry run takes the repository's lock but leaves
/// every file as it is, even the temporary files an interrupted publish
/// left.
///
/// # Errors
///
/// The repository couldn't be opened, or garbage collection failed: see
/// [`ordin_repo::collect`].
pub fn gc(args: &RepoGcArgs) -> Result<Cleaned> {
    let mut out = if args.dry_run {
        LocalDir::inspect(&args.dir)?
    } else {
        LocalDir::open(&args.dir)?
    };
    let collected = ordin_repo::collect(
        &mut out,
        &Retention::days(args.window, args.grace),
        Timestamp::now(),
        args.dry_run,
    )?;
    Ok(Cleaned {
        dir: args.dir.clone(),
        collected,
        dry_run: args.dry_run,
    })
}
