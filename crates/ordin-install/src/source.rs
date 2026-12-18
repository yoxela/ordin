// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! Where packages come from ([`Source`]): a remote repository's snapshot
//! (the `repository` module), or a directory of `.ordin` files, with no
//! repository metadata (ORD-212).
//!
//! [`LocalDir::open`] reads every `*.ordin` file directly in the directory,
//! in name order: not below it, and never through a symbolic link. Each is
//! read as far as its manifest and signatures (the archive's layout, its
//! OCI JSON, the manifest, and that every signature is for the package),
//! and must be trusted as an import would require. A file that fails
//! either is left out and reported, so the solver is offered only packages
//! an import would take.
//!
//! Every byte of a package is verified only when it is imported
//! ([`LocalDir::import`]), from the directory opened at the start, and
//! only if it is still the package that was found.

use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::ffi::CStr;
use std::fs::File;
use std::io::BufReader;
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};

use ordin_archive::Reader;
use ordin_core::{Digest, Facet};
use ordin_manifest::{Kind, Manifest};
use ordin_plan::Lock;
use ordin_repo::{Package, Snapshot};
use ordin_solve::{Candidate, Request, solve};
use ordin_store::{Exclusive, Store};
use ordin_version::Version;
use rustix::fs::{self as sys, FileType, Mode, OFlags};
use rustix::io::Errno;

use crate::{Error, Imported, Target, Trust, import_as, repository, trusted};

/// The most `.ordin` files a directory may hold.
pub const MAX_FILES: usize = 100_000;

/// What a package file's name ends with.
const SUFFIX: &str = ".ordin";

/// How the directory is opened.
const DIR_OPEN: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::CLOEXEC);

/// How a package file is opened: read-only, not inherited, never through a
/// symbolic link, and never blocking on a FIFO.
const FILE_OPEN: OFlags = OFlags::RDONLY
    .union(OFlags::CLOEXEC)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::NONBLOCK);

/// A package found in the directory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Found {
    /// Its file's name in the directory.
    pub name: String,
    /// Its identity.
    pub package: Digest,
    /// Its manifest.
    pub manifest: Manifest,
    /// Who it is trusted for: a key, or an identity and issuer. `None`
    /// with [`Trust::Unchecked`].
    pub trusted_by: Option<String>,
}

/// A file left out, and why.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Skipped {
    /// Its name in the directory; a name that isn't UTF-8 is shown with
    /// replacement characters.
    pub name: String,
    /// Why it was left out.
    pub why: String,
}

/// An update package found for a base chosen (ORD-340). Until updates
/// are applied on their bases (ORD-432), one is never installed: it is
/// reported.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Update {
    /// Its name, its base's.
    pub name: String,
    /// Its version: its base's at its update level.
    pub version: Version,
    /// Its identity.
    pub package: Digest,
    /// Whether it was found in the updates repository, not where its base
    /// was (ORD-341).
    pub from_updates_repository: bool,
}

/// Where an install takes its packages from.
#[derive(Clone, Copy, Debug)]
pub enum Source<'a> {
    /// A directory of `.ordin` files: the packages found in it that the
    /// trust given trusts, which it should have been opened with.
    Dir(&'a LocalDir, Trust<'a>),
    /// A repository's snapshot: the packages its index lists, each signed
    /// by someone its grants allow to publish it. With a second snapshot,
    /// the updates of the packages chosen are also looked for in that one,
    /// another repository's, where a vendor publishes the updates of bases
    /// it keeps in the first (ORD-341). Nothing in it is offered to the
    /// solver.
    Repository(&'a Snapshot<'a>, Option<&'a Snapshot<'a>>),
}

/// What a request resolves to, with what importing it needs.
#[derive(Debug)]
pub struct Resolved<'a> {
    /// The lock.
    pub lock: Lock,
    /// The update packages found for the packages chosen, by name, the
    /// highest level of each first. None of them is installed.
    pub updates: Vec<Update>,
    source: Source<'a>,
    /// Each package chosen from a repository, read and checked.
    packages: BTreeMap<Digest, Package>,
}

impl<'a> Source<'a> {
    /// Resolves `request` against the packages offered. Nothing is
    /// installed or written. Each package chosen from a repository is read
    /// as far as its manifest and signatures, and checked.
    ///
    /// # Errors
    ///
    /// The request can't be met ([`Error::Solve`]), or a file of the
    /// repository can't be read or fails its checks.
    pub fn resolve(&self, request: &Request) -> Result<Resolved<'a>, Error> {
        let (lock, packages, updates) = match self {
            Self::Dir(dir, _) => {
                let lock = solve(&dir.candidates(0), request)?;
                let updates = dir.updates(&lock);
                (lock, BTreeMap::new(), updates)
            }
            Self::Repository(snapshot, updates) => {
                let chosen = repository::resolve(snapshot, *updates, request)?;
                (chosen.lock, chosen.packages, chosen.updates)
            }
        };
        Ok(Resolved {
            lock,
            updates,
            source: *self,
            packages,
        })
    }
}

impl Resolved<'_> {
    /// Imports the lock's package `package` into the store whose lock is
    /// `held`, with the files of its facets.
    pub(crate) fn import(
        &self,
        held: &Exclusive<'_>,
        package: &ordin_plan::Package,
    ) -> Result<Imported, Error> {
        let digest = &package.manifest;
        match self.source {
            Source::Dir(dir, trust) => dir.import_held(held, digest, &package.facets, &trust),
            Source::Repository(snapshot, _) => {
                let read = self.packages.get(digest).ok_or_else(|| {
                    Error::Source(format!("package {digest} wasn't read from the repository"))
                })?;
                repository::import(held.store(), snapshot, read, &package.facets)
            }
        }
    }
}

/// A directory of packages, read.
#[derive(Debug)]
pub struct LocalDir {
    path: PathBuf,
    dir: OwnedFd,
    packages: Vec<Found>,
    skipped: Vec<Skipped>,
}

/// Opens `name` in `dir`, which must be a regular file reached without a
/// symbolic link.
fn open_file(dir: &OwnedFd, name: &str) -> Result<File, String> {
    let fd = sys::openat(dir, name, FILE_OPEN, Mode::empty()).map_err(|e| match e {
        Errno::LOOP => "it is a symbolic link".to_owned(),
        other => format!("it can't be opened: {other}"),
    })?;
    let stat = sys::fstat(&fd).map_err(|e| format!("it can't be checked: {e}"))?;
    if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile {
        return Err("it isn't a regular file".to_owned());
    }
    Ok(File::from(fd))
}

/// The `.ordin` names in `dir`, sorted; those that aren't UTF-8 are
/// reported in `skipped`.
fn package_names(
    dir: &OwnedFd,
    shown: &str,
    skipped: &mut Vec<Skipped>,
) -> Result<Vec<String>, Error> {
    let listing = |e: Errno| Error::Source(format!("reading {shown}: {e}"));
    let mut names = Vec::new();
    let mut count = 0usize;
    for entry in sys::Dir::read_from(dir).map_err(listing)? {
        let entry = entry.map_err(listing)?;
        let name: &CStr = entry.file_name();
        if !name.to_bytes().ends_with(SUFFIX.as_bytes()) {
            continue;
        }
        count += 1;
        if count > MAX_FILES {
            return Err(Error::Source(format!(
                "{shown} holds more than {MAX_FILES} {SUFFIX} files"
            )));
        }
        match name.to_str() {
            Ok(name) => names.push(name.to_owned()),
            Err(_) => skipped.push(Skipped {
                name: name.to_string_lossy().into_owned(),
                why: "its name isn't UTF-8".to_owned(),
            }),
        }
    }
    names.sort();
    Ok(names)
}

/// One package: its identity, manifest and who trusts it, or why not.
fn read(
    dir: &OwnedFd,
    name: &str,
    trust: &Trust<'_>,
) -> Result<(Digest, Manifest, Option<String>), String> {
    let file = open_file(dir, name)?;
    let reader = Reader::open(BufReader::new(file))
        .map_err(|e| format!("it can't be read as a package: {e}"))?;
    let trusted_by = trusted(&reader, trust).map_err(|e| e.to_string())?;
    Ok((reader.package(), reader.manifest().clone(), trusted_by))
}

impl LocalDir {
    /// Reads the packages in `path`, keeping those `trust` trusts.
    ///
    /// # Errors
    ///
    /// Returns an error if `path` can't be opened as a directory or
    /// listed, or holds more than [`MAX_FILES`] `.ordin` files. A file
    /// that can't be read, or isn't trusted, is skipped instead.
    pub fn open(path: &Path, trust: &Trust<'_>) -> Result<Self, Error> {
        let shown = path.display().to_string();
        let dir = sys::open(path, DIR_OPEN, Mode::empty())
            .map_err(|e| Error::Source(format!("opening {shown}: {e}")))?;
        let mut skipped = Vec::new();
        let names = package_names(&dir, &shown, &mut skipped)?;
        let mut packages: Vec<Found> = Vec::new();
        let mut first: BTreeMap<Digest, String> = BTreeMap::new();
        for name in names {
            match read(&dir, &name, trust) {
                Ok((package, manifest, trusted_by)) => {
                    if let Some(earlier) = first.get(&package) {
                        let why = format!("it is the same package as {earlier}");
                        skipped.push(Skipped { name, why });
                    } else {
                        first.insert(package, name.clone());
                        packages.push(Found {
                            name,
                            package,
                            manifest,
                            trusted_by,
                        });
                    }
                }
                Err(why) => skipped.push(Skipped { name, why }),
            }
        }
        skipped.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(Self {
            path: path.to_path_buf(),
            dir,
            packages,
            skipped,
        })
    }

    /// The directory, as it was given.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The packages found, in name order.
    #[must_use]
    pub fn packages(&self) -> &[Found] {
        &self.packages
    }

    /// The files left out, in name order, and why.
    #[must_use]
    pub fn skipped(&self) -> &[Skipped] {
        &self.skipped
    }

    /// The packages as the solver's candidates, all from a source of
    /// `priority`. Update packages aren't: until they are applied on their
    /// bases (ORD-432), one is never installed as if it were whole.
    #[must_use]
    pub fn candidates(&self, priority: i64) -> Vec<Candidate> {
        self.packages
            .iter()
            .filter(|p| p.manifest.kind != Kind::Update)
            .map(|p| Candidate::from_manifest(&p.manifest, p.package, priority))
            .collect()
    }

    /// The update packages here of each package `lock` chose from here, by
    /// name, the highest level of each first.
    #[must_use]
    pub fn updates(&self, lock: &Lock) -> Vec<Update> {
        let chosen: BTreeSet<Digest> = lock.packages.iter().map(|p| p.manifest).collect();
        let mut updates: Vec<Update> = Vec::new();
        for base in self.packages.iter().filter(|p| chosen.contains(&p.package)) {
            let m = &base.manifest;
            let mut of: Vec<Update> = self
                .packages
                .iter()
                .filter(|u| {
                    u.manifest.kind == Kind::Update
                        && u.manifest.name == m.name
                        && u.manifest.arch == m.arch
                        && u.manifest.version.with_update(0).as_ref() == Some(&m.version)
                })
                .map(|u| Update {
                    from_updates_repository: false,
                    name: u.manifest.name.to_string(),
                    version: u.manifest.version.clone(),
                    package: u.package,
                })
                .collect();
            of.sort_by(|a, b| b.version.cmp(&a.version));
            updates.extend(of);
        }
        updates
    }

    /// Imports the package `package` found here into `store`, with the
    /// files of `facets`, as [`crate::import`] does. Its file is opened
    /// again from the directory opened at the start, and must still hold
    /// that package: if it was replaced meanwhile, nothing is written.
    ///
    /// # Errors
    ///
    /// Returns an error if no package found here is `package`, its file
    /// can't be opened as it was, holds another package now, or anything
    /// [`crate::import`] refuses.
    pub fn import(
        &self,
        store: &Store,
        package: &Digest,
        facets: &BTreeSet<Facet>,
        trust: &Trust<'_>,
    ) -> Result<Imported, Error> {
        self.import_into(Target::Store(store), package, facets, trust)
    }

    /// [`import`](Self::import), into a store whose lock the caller holds
    /// exclusive ([`Store::exclusive`]), so that what it imports stays
    /// until the caller has referred to it: no garbage collection runs
    /// until the caller lets the lock go.
    ///
    /// # Errors
    ///
    /// As [`import`](Self::import).
    pub fn import_held(
        &self,
        held: &Exclusive<'_>,
        package: &Digest,
        facets: &BTreeSet<Facet>,
        trust: &Trust<'_>,
    ) -> Result<Imported, Error> {
        self.import_into(Target::Held(held), package, facets, trust)
    }

    fn import_into(
        &self,
        into: Target<'_>,
        package: &Digest,
        facets: &BTreeSet<Facet>,
        trust: &Trust<'_>,
    ) -> Result<Imported, Error> {
        let found = self
            .packages
            .iter()
            .find(|p| p.package == *package)
            .ok_or_else(|| {
                Error::Source(format!("{} has no package {package}", self.path.display()))
            })?;
        let file = open_file(&self.dir, &found.name).map_err(|why| {
            Error::Source(format!("{}: {why}", self.path.join(&found.name).display()))
        })?;
        import_as(into, BufReader::new(file), facets, trust, Some(package))
    }
}
