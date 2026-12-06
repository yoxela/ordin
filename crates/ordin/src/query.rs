// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! The read-only commands on a system (ORD-240): `ordin status`, `ordin
//! list`, `ordin owns` and `ordin show --installed`.
//!
//! Each reads the store at DIR/var/lib/ordin and the generations' records
//! directly, with no daemon and no database. Nothing is written and the
//! store's lock isn't taken, so they work on a read-only `/var` and on a
//! store that belongs to root; whatever is read is checked against its
//! name as it is read (`ordin_compose`'s `query`).

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow};
use ordin_compose::{owners, read_lock};
use ordin_core::{Digest, PackageName};
use ordin_plan::{Generation, Lock};
use ordin_sign::{Bundle, MAX_BUNDLE_SIZE, MAX_SIGNATURE_SIZE, Signature};
use ordin_store::{RefName, Store, Verity};
use ordin_tree::TreePath;

use crate::cli::{ListArgs, OwnsArgs, StatusArgs};

/// The exit code for `ordin owns` when a path is from no package.
pub const UNOWNED: u8 = 7;

/// Opens the store of the system at `root`, to read.
pub(crate) fn open(root: &Path) -> Result<Store> {
    let path = root.join(crate::gc::STORE);
    // Reading changes nothing, so it needs no fs-verity of its own.
    Store::open(&path, Verity::WhereSupported)
        .with_context(|| format!("opening the store {}", path.display()))
}

/// Generation `number`, or the current one if it is `None`: its number,
/// record and lock.
pub(crate) fn generation(store: &Store, number: Option<u64>) -> Result<(u64, Generation, Lock)> {
    let (number, record) = match number {
        Some(n) => {
            let (record, _) = store
                .generation(n)
                .with_context(|| format!("reading generation {n}"))?;
            (n, record)
        }
        None => {
            let (r, record) = store
                .read_ref(RefName::Current)
                .context("reading refs/current")?
                .ok_or_else(|| anyhow!("no generation is current: nothing is installed"))?;
            (r.generation, record)
        }
    };
    let lock = read_lock(store, &record.lock)
        .with_context(|| format!("reading the lock of generation {number}"))?;
    Ok((number, record, lock))
}

/// The signatures the store keeps beside the manifest `package`: by key,
/// sorted by key, and keyless, sorted by identity, then issuer. Each key
/// signature is checked to verify; none is checked against any trust.
pub(crate) fn signers(store: &Store, package: &Digest) -> Result<(Vec<Signature>, Vec<Bundle>)> {
    let max = MAX_SIGNATURE_SIZE.max(MAX_BUNDLE_SIZE) as u64;
    let (mut keys, mut bundles) = (Vec::new(), Vec::new());
    for bytes in store
        .signatures(package, max)
        .with_context(|| format!("reading the signatures of {package}"))?
    {
        match Signature::from_bytes(&bytes) {
            Ok(s) if s.package() == *package => keys.push(s),
            _ => bundles.push(Bundle::from_bytes(&bytes, package).map_err(|e| {
                anyhow!("a signature the store keeps for {package} is neither a signature of it nor a sigstore bundle: {e}")
            })?),
        }
    }
    keys.sort_by_key(|s| s.key().to_string());
    bundles.sort_by(|a, b| (a.identity(), a.issuer()).cmp(&(b.identity(), b.issuer())));
    Ok((keys, bundles))
}

/// A generation, as `ordin status` shows it.
#[derive(Debug)]
pub struct Listed {
    /// Its number.
    pub number: u64,
    /// Its record's identity.
    pub record: Digest,
    /// Its parent's number.
    pub parent: Option<u64>,
    /// Its lock's identity.
    pub lock: Digest,
    /// What its lock was resolved for.
    pub request: Vec<String>,
    /// How many packages it installs.
    pub packages: usize,
    /// Its `/usr` image's fs-verity digest.
    pub image: Option<Digest>,
}

/// What `ordin status` shows.
#[derive(Debug)]
pub struct Status {
    /// The system's root.
    pub root: PathBuf,
    /// Every ref, and the generation it points at.
    pub refs: Vec<(RefName, Option<u64>)>,
    /// Every generation, in order.
    pub generations: Vec<Listed>,
}

/// Runs `ordin status`.
///
/// # Errors
///
/// The store can't be opened, or a ref, record or lock in it can't be read
/// or isn't what it should be (`ordin verify --root` says more).
pub fn status(args: &StatusArgs) -> Result<Status> {
    let store = open(&args.root)?;
    let mut refs = Vec::new();
    for name in RefName::ALL {
        let at = store
            .read_ref(name)
            .with_context(|| format!("reading refs/{}", name.as_str()))?;
        refs.push((name, at.map(|(r, _)| r.generation)));
    }
    let mut generations = Vec::new();
    for number in store.generations().context("listing the generations")? {
        let (record, digest) = store
            .generation(number)
            .with_context(|| format!("reading generation {number}"))?;
        let lock = read_lock(&store, &record.lock)
            .with_context(|| format!("reading the lock of generation {number}"))?;
        generations.push(Listed {
            number,
            record: digest,
            parent: record.parent.map(|p| p.number),
            lock: record.lock,
            request: lock.request.iter().map(ToString::to_string).collect(),
            packages: lock.packages.len(),
            image: record.usr.map(|u| u.image),
        });
    }
    Ok(Status {
        root: args.root.clone(),
        refs,
        generations,
    })
}

/// What `ordin list` shows.
#[derive(Debug)]
pub struct Listing {
    /// The system's root.
    pub root: PathBuf,
    /// The generation read.
    pub generation: u64,
    /// Its lock, whose packages are listed.
    pub lock: Lock,
}

/// Runs `ordin list`.
///
/// # Errors
///
/// The store can't be opened, there is no such generation (or none is
/// current), or its record or lock can't be read.
pub fn list(args: &ListArgs) -> Result<Listing> {
    let store = open(&args.root)?;
    let (generation, _, lock) = generation(&store, args.generation)?;
    Ok(Listing {
        root: args.root.clone(),
        generation,
        lock,
    })
}

/// What `ordin owns` shows.
#[derive(Debug)]
pub struct Owned {
    /// The system's root.
    pub root: PathBuf,
    /// The generation read.
    pub generation: u64,
    /// Each path asked about, and the packages it is from.
    pub paths: Vec<(TreePath, Vec<PackageName>)>,
}

impl Owned {
    /// Whether some path is from no package.
    #[must_use]
    pub fn unowned(&self) -> bool {
        self.paths.iter().any(|(_, found)| found.is_empty())
    }
}

/// Runs `ordin owns`.
///
/// # Errors
///
/// The store can't be opened, there is no such generation (or none is
/// current), or what it installs can't be read.
pub fn owns(args: &OwnsArgs) -> Result<Owned> {
    let store = open(&args.root)?;
    let (generation, _, lock) = generation(&store, args.generation)?;
    let found = owners(&store, &lock, &args.paths)
        .with_context(|| format!("reading what generation {generation} installs"))?;
    Ok(Owned {
        root: args.root.clone(),
        generation,
        paths: args.paths.iter().cloned().zip(found).collect(),
    })
}
