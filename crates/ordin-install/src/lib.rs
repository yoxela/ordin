// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! Installing packages: importing a verified, trusted `.ordin` file into
//! the object store.
//!
//! [`import`] checks before it writes. Every byte of the package must
//! verify ([`Reader::verify`]: every blob, part, chunk and file), and the
//! package must be trusted by the [`Trust`] given. Only then are objects
//! written, in this order:
//!
//! 1. the file objects of the facets asked for, each checked again as it is
//!    read from its chunks, and by the store as it is written;
//! 2. the trees of every facet, and the license texts;
//! 3. the signatures;
//! 4. the manifest, last.
//!
//! A package is in the store once its manifest is. An import that stops
//! early leaves only objects that nothing refers to yet. The store's lock
//! is held shared throughout, so garbage collection, which holds it
//! exclusive, never sees those objects before their manifest.
//! [`LocalDir::import_held`] imports under a lock the caller holds
//! exclusive already, so that what it imports stays until the caller
//! refers to it.
//!
//! Packages come from a [`source`]: so far a directory of `.ordin` files
//! ([`LocalDir`]), which offers the solver only the packages an import
//! would take.
//!
//! [`install()`] installs a root's first generation from one (ORD-230), and
//! [`install_at`] into a root already opened (ORD-231).

use std::collections::BTreeSet;
use std::io::{Read, Seek};

use ordin_archive::{ReadError, Reader};
use ordin_core::{Digest, Facet};
use ordin_sign::{Pin, PublicKey, TrustedRoot};
use ordin_store::{Exclusive, Store};
use ordin_tree::{FileDigests, Kind};

pub mod install;
pub mod source;

pub use install::{Installed, Options, STORE, install, install_at};
pub use ordin_compose::Owners;
pub use ordin_store::Verity;
pub use source::{Found, LocalDir, MAX_FILES, Skipped};

/// Whose packages to take.
#[derive(Clone, Copy, Debug)]
pub enum Trust<'a> {
    /// Only packages signed by one of these keys, or by one of these
    /// sigstore identities with a bundle that verifies against `root`.
    Signers {
        /// The trusted keys.
        keys: &'a BTreeSet<PublicKey>,
        /// The trusted identities.
        pins: &'a [Pin],
        /// What sigstore bundles are checked against.
        root: &'a TrustedRoot,
    },
    /// Any package, signed or not, by anyone. Its integrity is still
    /// checked. For packages that come from somewhere trusted already,
    /// such as a build just made.
    Unchecked,
}

/// What [`import`] did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Imported {
    /// The package's identity.
    pub package: Digest,
    /// Who it was trusted for: a key, or an identity and issuer. `None`
    /// with [`Trust::Unchecked`].
    pub trusted_by: Option<String>,
    /// The facets whose files were imported.
    pub facets: BTreeSet<Facet>,
    /// How many file objects were written.
    pub written: usize,
    /// How many were in the store already.
    pub present: usize,
    /// How many bytes the written ones hold.
    pub bytes: u64,
    /// Whether every one of its file objects has fs-verity.
    pub verity: bool,
}

/// Why a package wasn't imported.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The package couldn't be read, or isn't intact.
    #[error("the package {0}")]
    Package(#[source] ReadError),
    /// The package has no signature at all.
    #[error("the package isn't signed")]
    Unsigned,
    /// No signature on the package is trusted.
    #[error("the package isn't signed by anyone trusted: {}", .0.join("; "))]
    Untrusted(Vec<String>),
    /// A facet asked for isn't in the package.
    #[error("the package has no facet {0}")]
    NoFacet(Facet),
    /// A part couldn't be encoded again as it was signed.
    #[error("{0} doesn't encode to what the package carries")]
    Encoding(String),
    /// The store refused an object.
    #[error(transparent)]
    Store(#[from] ordin_store::Error),
    /// A source of packages couldn't be read.
    #[error("{0}")]
    Source(String),
    /// The root can't be installed into as it is, or couldn't be written.
    #[error("{0}")]
    Root(String),
    /// The request can't be met, or the solver failed.
    #[error(transparent)]
    Solve(#[from] ordin_solve::Error),
    /// `/usr` or `/etc` couldn't be composed or written.
    #[error(transparent)]
    Compose(#[from] ordin_compose::Error),
    /// An install failed, and what it wrote couldn't all be removed.
    #[error("{error}; {left} is left, and must be removed by hand")]
    Unfinished {
        /// Why the install failed.
        error: Box<Error>,
        /// What is left, and why it couldn't be removed.
        left: String,
    },
    /// The package isn't the one expected: its file changed since it was
    /// found.
    #[error("the package is now {found}, not {expected}")]
    Changed {
        /// The package expected.
        expected: Digest,
        /// The package found instead.
        found: Digest,
    },
}

impl From<ReadError> for Error {
    fn from(e: ReadError) -> Self {
        Self::Package(e)
    }
}

/// Who trusts the package, or why nobody does.
pub(crate) fn trusted<R: Read + Seek>(
    reader: &Reader<R>,
    trust: &Trust<'_>,
) -> Result<Option<String>, Error> {
    let Trust::Signers { keys, pins, root } = trust else {
        return Ok(None);
    };
    let mut seen = Vec::new();
    for signature in reader.signatures() {
        let key = signature.key();
        if keys.contains(&key) {
            return Ok(Some(format!("key {key}")));
        }
        seen.push(format!("key {key} isn't trusted"));
    }
    for bundle in reader.bundles() {
        let who = format!("{} from {}", bundle.identity(), bundle.issuer());
        let pin = pins
            .iter()
            .find(|p| p.identity == bundle.identity() && p.issuer == bundle.issuer());
        match pin.map(|p| bundle.verify(root, Some(p))) {
            Some(Ok(())) => return Ok(Some(who)),
            Some(Err(e)) => seen.push(format!("{who} doesn't verify: {e}")),
            None => seen.push(format!("{who} isn't trusted")),
        }
    }
    if seen.is_empty() {
        Err(Error::Unsigned)
    } else {
        Err(Error::Untrusted(seen))
    }
}

/// Imports the package `input` into `store`, with the files of `facets`.
///
/// # Errors
///
/// Returns an error, before writing anything, if the package doesn't
/// verify, isn't trusted, or lacks a facet asked for; and afterwards if the
/// store refuses an object.
pub fn import<R: Read + Seek>(
    store: &Store,
    input: R,
    facets: &BTreeSet<Facet>,
    trust: &Trust<'_>,
) -> Result<Imported, Error> {
    import_as(Target::Store(store), input, facets, trust, None)
}

/// The store an import writes to: one whose lock the import takes shared
/// for itself, or one the caller holds exclusive already.
#[derive(Clone, Copy)]
pub(crate) enum Target<'a> {
    /// Take the lock shared.
    Store(&'a Store),
    /// The caller holds it.
    Held(&'a Exclusive<'a>),
}

/// [`import`], requiring the package to be `expected`, if given, before
/// anything else is checked or written.
pub(crate) fn import_as<R: Read + Seek>(
    into: Target<'_>,
    input: R,
    facets: &BTreeSet<Facet>,
    trust: &Trust<'_>,
    expected: Option<&Digest>,
) -> Result<Imported, Error> {
    // Held throughout, so a garbage collection waits: the file objects
    // written first are referred to only once the manifest is.
    let (store, _shared) = match into {
        Target::Store(store) => (store, Some(store.lock_shared()?)),
        Target::Held(held) => (held.store(), None),
    };
    let mut reader = Reader::open(input)?;
    if let Some(expected) = expected
        && *expected != reader.package()
    {
        return Err(Error::Changed {
            expected: *expected,
            found: reader.package(),
        });
    }
    reader.verify()?;
    let trusted_by = trusted(&reader, trust)?;
    let manifest = reader.manifest().clone();
    if let Some(missing) = facets.iter().find(|f| !manifest.facets.contains_key(*f)) {
        return Err(Error::NoFacet(missing.clone()));
    }
    let package = reader.package();

    let mut imported = Imported {
        package,
        trusted_by,
        facets: facets.clone(),
        written: 0,
        present: 0,
        bytes: 0,
        verity: true,
    };
    let index = reader.chunk_index()?;
    let mut done = BTreeSet::new();
    for facet in facets {
        let tree = reader.tree(facet)?;
        let table = reader.pack_table(facet)?;
        for entry in tree.entries() {
            let Kind::File(file) = &entry.kind else {
                continue;
            };
            if !done.insert(file.fsverity) {
                continue;
            }
            let expected = FileDigests {
                size: file.size,
                content: file.content,
                fsverity: file.fsverity,
            };
            let added = store.add_file(&expected, |out| {
                reader.read_file(facet, &table, &index, &entry.path, file, out)
            })?;
            if added.new {
                imported.written += 1;
                imported.bytes = imported.bytes.saturating_add(file.size);
            } else {
                imported.present += 1;
            }
            imported.verity &= added.verity;
        }
    }

    for (facet, entry) in &manifest.facets {
        let bytes = reader
            .tree(facet)?
            .to_canonical_bytes()
            .map_err(|_| Error::Encoding(format!("the tree of facet {facet}")))?;
        store.add_meta(&entry.tree, &bytes)?;
    }
    for (id, digest) in &manifest.license.texts {
        let bytes = reader.license_text(id)?;
        store.add_meta(digest, &bytes)?;
    }
    for signature in reader.signatures() {
        store.add_signature(&package, &signature.to_bytes())?;
    }
    for bundle in reader.bundles() {
        store.add_signature(&package, &bundle.to_bytes())?;
    }
    let bytes = manifest
        .to_canonical_bytes()
        .map_err(|_| Error::Encoding("the manifest".to_owned()))?;
    store.add_meta(&package, &bytes)?;
    Ok(imported)
}
