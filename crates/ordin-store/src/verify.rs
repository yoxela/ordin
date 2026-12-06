// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! Checking a whole store: every generation and everything it refers to,
//! and whatever nothing refers to.
//!
//! [`Store::verify`] walks from every generation, kept or not: its record,
//! its lock, each package's manifest, every facet's tree, the license texts
//! and signatures, and the file objects of the facets its lock installs.
//! Each is read and checked against its name; file objects by the
//! kernel's fs-verity measurement where they have it, and by both digests
//! where they don't. It changes nothing, and reports every problem rather
//! than stopping at the first:
//!
//! - **missing**: referred to, and not there;
//! - **corrupt**: there, and not what its name says (or a ref that names
//!   another record than the generation's);
//! - **orphaned**: there, and referred to by nothing, or left by an
//!   interrupted write, which `ordin gc` removes.
//!
//! Each missing or corrupt object is reported with the generations whose
//! records lead to it. It holds the store's lock shared, so no collection
//! runs meanwhile; an import running meanwhile may show its newest objects
//! as orphans until its manifest is written. A caller who can't open the
//! lock for writing (a read-only `/var`, or someone else's store) checks
//! without it, and the result says so: holding it would let anyone who can
//! read the store keep a collection waiting.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use ordin_core::{Algorithm, Digest, Facet};
use ordin_manifest::Manifest;
use ordin_plan::{Lock, MAX_RECORD_SIZE, Ref};
use ordin_tree::{FileDigests, Kind, Tree};
use rustix::fs::{self as sys, Mode};
use rustix::io::Errno;

use crate::error::Error;
use crate::gc::{names, object_digest};
use crate::generation::{IMAGE, RefName, parse_number};
use crate::object::OBJECT_OPEN;
use crate::{RESOLVE, Store, open_dir};

/// The largest license text a package carries.
const MAX_LICENSE: u64 = 1 << 20;
/// The largest signature a package carries: a sigstore bundle.
const MAX_SIGNATURE: u64 = 64 << 10;

/// Something in the store a finding is about.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Object {
    /// A generation's record.
    Generation(u64),
    /// A ref.
    Ref(RefName),
    /// A lock.
    Lock(Digest),
    /// A package's manifest.
    Manifest(Digest),
    /// A facet's tree.
    Tree(Digest),
    /// A license text.
    License(Digest),
    /// The signatures beside a manifest.
    Signatures(Digest),
    /// A file object, by its fs-verity digest.
    File(Digest),
    /// A generation's composed `/usr` image.
    Image(u64),
    /// Anything else in the store, by its path in it.
    Path(String),
}

impl fmt::Display for Object {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Generation(n) => write!(f, "generation {n}"),
            Self::Ref(r) => write!(f, "refs/{}", r.as_str()),
            Self::Lock(d) => write!(f, "lock {d}"),
            Self::Manifest(d) => write!(f, "manifest {d}"),
            Self::Tree(d) => write!(f, "tree {d}"),
            Self::License(d) => write!(f, "license text {d}"),
            Self::Signatures(d) => write!(f, "signatures of manifest {d}"),
            Self::File(d) => write!(f, "file {d}"),
            Self::Image(n) => write!(f, "the /usr image of generation {n}"),
            Self::Path(p) => f.write_str(p),
        }
    }
}

/// What is wrong with it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Problem {
    /// Referred to, and not there.
    Missing,
    /// There, and not what it should be.
    Corrupt(String),
    /// There, and referred to by nothing.
    Orphaned,
}

impl fmt::Display for Problem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Missing => f.write_str("missing"),
            Self::Corrupt(why) => write!(f, "corrupt: {why}"),
            Self::Orphaned => f.write_str("orphaned"),
        }
    }
}

/// One problem found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Finding {
    /// What it is about.
    pub object: Object,
    /// What is wrong.
    pub problem: Problem,
    /// The generations it affects, in order; none for an orphan.
    pub generations: Vec<u64>,
}

/// What [`Store::verify`] found.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Verification {
    /// The generations checked, in order.
    pub generations: Vec<u64>,
    /// How many metadata objects were checked.
    pub meta: usize,
    /// How many file objects were checked.
    pub files: usize,
    /// Every problem, in the order found.
    pub findings: Vec<Finding>,
    /// Whether the store's lock was held throughout. It isn't when the
    /// lock can't be opened for writing (a read-only file system, or
    /// someone else's store); then a collection running meanwhile could
    /// make objects it removed show as missing.
    pub locked: bool,
}

impl Verification {
    /// Whether something a generation needs is missing or corrupt.
    #[must_use]
    pub fn damaged(&self) -> bool {
        self.findings
            .iter()
            .any(|f| !matches!(f.problem, Problem::Orphaned))
    }
}

/// Collects findings while the walk goes on.
#[derive(Default)]
struct Walk {
    out: Verification,
}

impl Walk {
    fn add(&mut self, object: Object, problem: Problem, generations: &BTreeSet<u64>) {
        self.out.findings.push(Finding {
            object,
            problem,
            generations: generations.iter().copied().collect(),
        });
    }

    fn orphan(&mut self, path: String) {
        self.add(Object::Path(path), Problem::Orphaned, &BTreeSet::new());
    }
}

/// The generations that refer to a manifest, and for each of its facets
/// the generations that install it.
type Users = (BTreeSet<u64>, BTreeMap<Facet, BTreeSet<u64>>);

/// A metadata object's bytes, or what is wrong with it.
enum Meta {
    Bytes(Vec<u8>),
    Bad(Problem),
}

impl Store {
    /// Reads a metadata object for checking: missing and corrupt are
    /// findings; anything else stops the check.
    fn meta(&self, digest: &Digest, max: u64) -> Result<Meta, Error> {
        if !self.has_meta(digest)? {
            return Ok(Meta::Bad(Problem::Missing));
        }
        match self.read_meta(digest, max) {
            Ok(bytes) => Ok(Meta::Bytes(bytes)),
            Err(Error::Corrupt { why, .. }) => Ok(Meta::Bad(Problem::Corrupt(why))),
            Err(e @ Error::TooLarge { .. }) => Ok(Meta::Bad(Problem::Corrupt(e.to_string()))),
            Err(e) => Err(e),
        }
    }

    /// Checks every generation, everything they refer to, and what
    /// nothing refers to, changing nothing.
    ///
    /// # Errors
    ///
    /// Returns an error if the store can't be read at all; damage it finds
    /// is in the result.
    pub fn verify(&self) -> Result<Verification, Error> {
        let shared = self.lock_shared_if_writable()?;
        let mut w = Walk::default();
        w.out.locked = shared.is_some();
        let none = BTreeSet::new();

        // Generations, and what an interrupted write left there.
        for name in names(&self.generations, "generations/")? {
            match parse_number(&name) {
                Some(n) => w.out.generations.push(n),
                None if name == ".new" || name.starts_with(".dead-") => {
                    w.orphan(format!("generations/{name}"));
                }
                None => w.add(
                    Object::Path(format!("generations/{name}")),
                    Problem::Corrupt("it isn't a generation's number".to_owned()),
                    &none,
                ),
            }
        }
        w.out.generations.sort_unstable();
        self.verify_refs(&mut w)?;

        // Records, then locks.
        let mut locks: BTreeMap<Digest, BTreeSet<u64>> = BTreeMap::new();
        for n in w.out.generations.clone() {
            match self.record(n) {
                Ok((record, _)) => {
                    locks.entry(record.lock).or_default().insert(n);
                    if let Some(usr) = record.usr {
                        self.verify_image(n, &usr.image, &mut w)?;
                    }
                }
                Err(Error::Io { source, .. }) if source.kind() != std::io::ErrorKind::NotFound => {
                    return Err(Error::io(format!("reading generation {n}"), source));
                }
                Err(e) => w.add(
                    Object::Generation(n),
                    Problem::Corrupt(e.to_string()),
                    &BTreeSet::from([n]),
                ),
            }
        }
        // Each manifest, with who refers to it and which of its facets
        // each installs.
        let mut manifests: BTreeMap<Digest, Users> = BTreeMap::new();
        for (digest, gens) in &locks {
            w.out.meta += 1;
            let bytes = match self.meta(digest, ordin_plan::MAX_SIZE as u64)? {
                Meta::Bytes(b) => b,
                Meta::Bad(p) => {
                    w.add(Object::Lock(*digest), p, gens);
                    continue;
                }
            };
            let lock = match Lock::from_bytes(&bytes) {
                Ok((lock, _)) => lock,
                Err(e) => {
                    w.add(Object::Lock(*digest), Problem::Corrupt(e.to_string()), gens);
                    continue;
                }
            };
            for p in &lock.packages {
                let entry = manifests.entry(p.manifest).or_default();
                entry.0.extend(gens);
                for f in &p.facets {
                    entry.1.entry(f.clone()).or_default().extend(gens);
                }
            }
        }

        // Manifests, then their trees, license texts and signatures.
        let mut trees: BTreeMap<Digest, (BTreeSet<u64>, BTreeSet<u64>)> = BTreeMap::new();
        let mut licenses: BTreeMap<Digest, BTreeSet<u64>> = BTreeMap::new();
        for (digest, (gens, installed)) in &manifests {
            w.out.meta += 1;
            let bytes = match self.meta(digest, ordin_manifest::MAX_SIZE as u64)? {
                Meta::Bytes(b) => b,
                Meta::Bad(p) => {
                    w.add(Object::Manifest(*digest), p, gens);
                    continue;
                }
            };
            let m = match Manifest::from_signed_bytes(&bytes) {
                Ok((m, _)) => m,
                Err(e) => {
                    w.add(
                        Object::Manifest(*digest),
                        Problem::Corrupt(e.to_string()),
                        gens,
                    );
                    continue;
                }
            };
            for (facet, using) in installed {
                if !m.facets.contains_key(facet) {
                    w.add(
                        Object::Manifest(*digest),
                        Problem::Corrupt(format!("it has no facet {facet}, which a lock installs")),
                        using,
                    );
                }
            }
            for (facet, entry) in &m.facets {
                let t = trees.entry(entry.tree).or_default();
                t.0.extend(gens);
                if let Some(using) = installed.get(facet) {
                    t.1.extend(using);
                }
            }
            for text in m.license.texts.values() {
                licenses.entry(*text).or_default().extend(gens);
            }
            match self.signatures(digest, MAX_SIGNATURE) {
                Ok(_) => {}
                Err(e @ (Error::Corrupt { .. } | Error::TooLarge { .. })) => {
                    w.add(
                        Object::Signatures(*digest),
                        Problem::Corrupt(e.to_string()),
                        gens,
                    );
                }
                Err(e) => return Err(e),
            }
        }
        for (digest, gens) in &licenses {
            w.out.meta += 1;
            if let Meta::Bad(p) = self.meta(digest, MAX_LICENSE)? {
                w.add(Object::License(*digest), p, gens);
            }
        }

        // Trees, then the file objects of the facets installed.
        let mut files: BTreeMap<Digest, (FileDigests, BTreeSet<u64>)> = BTreeMap::new();
        for (digest, (gens, installing)) in &trees {
            w.out.meta += 1;
            let bytes = match self.meta(digest, ordin_tree::MAX_SIZE as u64)? {
                Meta::Bytes(b) => b,
                Meta::Bad(p) => {
                    w.add(Object::Tree(*digest), p, gens);
                    continue;
                }
            };
            let tree = match Tree::from_canonical_bytes(&bytes) {
                Ok((tree, _)) => tree,
                Err(e) => {
                    w.add(Object::Tree(*digest), Problem::Corrupt(e.to_string()), gens);
                    continue;
                }
            };
            if installing.is_empty() {
                continue;
            }
            for e in tree.entries() {
                if let Kind::File(f) = &e.kind {
                    let digests = FileDigests {
                        size: f.size,
                        content: f.content,
                        fsverity: f.fsverity,
                    };
                    files
                        .entry(f.fsverity)
                        .or_insert_with(|| (digests, BTreeSet::new()))
                        .1
                        .extend(installing);
                }
            }
        }
        for (digest, (expected, gens)) in &files {
            w.out.files += 1;
            if let Some(p) = self.verify_file(expected)? {
                w.add(Object::File(*digest), p, gens);
            }
        }

        // Whatever nothing refers to.
        let mut meta: BTreeSet<Digest> = locks.keys().copied().collect();
        meta.extend(manifests.keys());
        meta.extend(trees.keys());
        meta.extend(licenses.keys());
        let signed: BTreeSet<Digest> = manifests.keys().copied().collect();
        Self::verify_orphans(
            &self.meta,
            "objects/meta",
            Algorithm::Blake3,
            &meta,
            &signed,
            &mut w,
        )?;
        let referenced: BTreeSet<Digest> = files.keys().copied().collect();
        Self::verify_orphans(
            &self.files,
            "objects/files",
            Algorithm::Sha256,
            &referenced,
            &BTreeSet::new(),
            &mut w,
        )?;
        Ok(w.out)
    }

    /// Checks generation `n`'s image against the digest its record has.
    fn verify_image(&self, n: u64, expected: &Digest, w: &mut Walk) -> Result<(), Error> {
        let generation = BTreeSet::from([n]);
        let label = format!("generations/{n}/{IMAGE}");
        let dir = open_dir(&self.generations, &n.to_string())
            .map_err(|e| Error::io(format!("opening generations/{n}/"), e))?;
        let fd = match sys::openat2(&dir, IMAGE, OBJECT_OPEN, Mode::empty(), RESOLVE) {
            Ok(fd) => fd,
            Err(Errno::NOENT) => {
                w.add(Object::Image(n), Problem::Missing, &generation);
                return Ok(());
            }
            Err(e) => return Err(Error::io(format!("opening {label}"), e)),
        };
        match self.check_image(&fd, expected, &label) {
            Ok(()) => Ok(()),
            Err(Error::Corrupt { why, .. }) => {
                w.add(Object::Image(n), Problem::Corrupt(why), &generation);
                Ok(())
            }
            Err(e) => Err(e),
        }
    }

    /// Checks each ref against its generation's record.
    fn verify_refs(&self, w: &mut Walk) -> Result<(), Error> {
        let known: BTreeSet<&str> = RefName::ALL.iter().map(|r| r.as_str()).collect();
        for name in names(&self.refs, "refs/")? {
            if !known.contains(name.as_str()) {
                w.orphan(format!("refs/{name}"));
            }
        }
        for name in RefName::ALL {
            let fd = match sys::openat2(
                &self.refs,
                name.as_str(),
                OBJECT_OPEN,
                Mode::empty(),
                RESOLVE,
            ) {
                Ok(fd) => fd,
                Err(Errno::NOENT) => continue,
                Err(e) => {
                    w.add(
                        Object::Ref(name),
                        Problem::Corrupt(e.to_string()),
                        &BTreeSet::new(),
                    );
                    continue;
                }
            };
            let label = format!("refs/{}", name.as_str());
            let wrong = |why: String| (Object::Ref(name), Problem::Corrupt(why));
            let found = match crate::generation::read_small(&fd, MAX_RECORD_SIZE, &label)
                .map_err(|e| e.to_string())
                .and_then(|b| Ref::from_bytes(&b).map_err(|e| e.to_string()))
            {
                Err(why) => Some((wrong(why), BTreeSet::new())),
                Ok(r) => {
                    let gens = BTreeSet::from([r.generation]);
                    match self.record(r.generation) {
                        Ok((_, digest)) if digest == r.digest => None,
                        Ok((_, digest)) => Some((
                            wrong(format!(
                                "it records generation {} as {}, but its record is {digest}",
                                r.generation, r.digest
                            )),
                            gens,
                        )),
                        Err(e) => Some((
                            wrong(format!("it names generation {}: {e}", r.generation)),
                            gens,
                        )),
                    }
                }
            };
            if let Some(((object, problem), gens)) = found {
                w.add(object, problem, &gens);
            }
        }
        Ok(())
    }

    /// Checks one file object; what is wrong with it, if anything.
    fn verify_file(&self, expected: &FileDigests) -> Result<Option<Problem>, Error> {
        let hex: String = expected
            .fsverity
            .bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let (prefix, rest) = hex.split_at(2);
        let label = format!("objects/files/{prefix}/{rest}");
        let dir = match open_dir(&self.files, prefix) {
            Ok(dir) => dir,
            Err(Errno::NOENT) => return Ok(Some(Problem::Missing)),
            Err(e) => {
                return Ok(Some(Problem::Corrupt(format!(
                    "opening objects/files/{prefix}/: {e}"
                ))));
            }
        };
        let fd = match sys::openat2(&dir, rest, OBJECT_OPEN, Mode::empty(), RESOLVE) {
            Ok(fd) => fd,
            Err(Errno::NOENT) => return Ok(Some(Problem::Missing)),
            Err(e) => return Ok(Some(Problem::Corrupt(format!("opening it: {e}")))),
        };
        match self.check_content(&fd, expected, &label) {
            Ok(_) => Ok(None),
            Err(Error::Corrupt { why, .. }) => Ok(Some(Problem::Corrupt(why))),
            Err(e) => Err(e),
        }
    }

    /// Reports every object in `base` not in `referenced`, every signature
    /// directory whose manifest isn't in `signed`, and anything else there.
    fn verify_orphans(
        base: &std::os::fd::OwnedFd,
        label: &str,
        algorithm: Algorithm,
        referenced: &BTreeSet<Digest>,
        signed: &BTreeSet<Digest>,
        w: &mut Walk,
    ) -> Result<(), Error> {
        for prefix in names(base, &format!("{label}/"))? {
            let Ok(dir) = open_dir(base, &prefix) else {
                w.orphan(format!("{label}/{prefix}"));
                continue;
            };
            for name in names(&dir, &format!("{label}/{prefix}/"))? {
                let path = format!("{label}/{prefix}/{name}");
                // In objects/files/ nothing is signed, so a `.sig` there is
                // an orphan like anything else that isn't an object.
                let (object, signatures) = match name.strip_suffix(".sig") {
                    Some(rest) => (rest, true),
                    None => (name.as_str(), false),
                };
                let Some(digest) = object_digest(&prefix, object, algorithm) else {
                    w.orphan(path);
                    continue;
                };
                let used = if signatures {
                    signed.contains(&digest)
                } else {
                    referenced.contains(&digest)
                };
                if !used {
                    w.orphan(path);
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
