// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! The `unpack` role: a plan's packages read from the snapshot it was made
//! from, with no network and no store. See `ordin_helper_api::unpack`.
//!
//! It works beneath the one directory it may write into, which is its
//! root and working directory, as the verify role does: the trusted state
//! in [`STATE`], the files it writes in [`FILES`], and every temporary
//! file the libraries make in [`TEMP`](crate::verify::TEMP), which is
//! where what it fetches goes too: a package's chunks are removed from
//! there once it is done, so only the files written stay. Everything comes through
//! [`Relayed`], and is checked by `ordin-repo` as it is read.
//!
//! It speaks only in answer to a request. Opened, the snapshot must be the
//! plan's and the plan's lock must hold against it, as resolving checks a
//! lock, before anything of a package is read. A package's files are
//! written only as the lock chose them: those of the facets it chose, each
//! put together from chunks checked as they come and checked whole
//! against its tree.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, DirBuilder, File as FsFile, OpenOptions};
use std::io::Write;
use std::os::fd::OwnedFd;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::Path;
use std::sync::Arc;

use ordin_core::{Digest, Facet};
use ordin_helper_api::unpack::{
    Answer, FILES, LISTED, MAX_FILES, MAX_METADATA, MAX_OBJECTS, Object, ObjectKind, Opened,
    Request, STATE, Setup, Written, file_name, listed,
};
use ordin_helper_api::verify::Signed;
use ordin_helper_api::{MAX_FDS, Session};
use ordin_plan::Lock;
use ordin_repo::{Package, PackageContents, Snapshot};
use ordin_tree::{File, Kind, TreePath};

use crate::memfd;
use crate::relay::{Link, Relayed};
use crate::verify::{
    TEMP, current, empty, freshness, next, request, root_pin, sigstore, take_state, temporary,
};

/// Serves one session in the directory it writes into, which is its
/// root: the temporary directory first, then [`serve`].
pub(crate) fn run(session: &Arc<Session>) -> Result<(), String> {
    empty(Path::new("."))?;
    temporary(Path::new(TEMP))?;
    serve(session, Path::new(""))
}

/// Serves one session: its setup, opening the snapshot and checking the
/// lock, then each package asked for, keeping what it trusts and writes
/// beneath `dir`.
fn serve(session: &Arc<Session>, dir: &Path) -> Result<(), String> {
    let (setup, fds): (Setup, Vec<OwnedFd>) = session.recv(MAX_FDS).map_err(|e| e.to_string())?;
    if fds.len() != setup.repository.state.len() {
        return Err(format!(
            "the setup names {} files of trusted state, and came with {} memfds",
            setup.repository.state.len(),
            fds.len()
        ));
    }
    take_state(&dir.join(STATE), &setup.repository.state, fds)?;
    let pin = root_pin(&setup.repository.pin, "the pin")?;
    let sigstore = sigstore(setup.trusted_root.as_deref())?;
    let (ask, lock) = match next::<Answer>(session, 1)? {
        Some((Request::Open(ask), fds)) => {
            let [lock]: [OwnedFd; 1] = fds.try_into().map_err(|_| "the lock comes in one memfd")?;
            (ask, lock)
        }
        Some((other, _)) => {
            return Err(format!("the snapshot is opened first, not asked {other:?}"));
        }
        None => return Ok(()),
    };
    let bytes = memfd::read_sealed(lock, ordin_plan::MAX_SIZE as u64, "the lock")?;
    let (lock, digest) = Lock::from_bytes(&bytes).map_err(|e| format!("the lock: {e}"))?;
    let request = request(&ask)?;
    let relayed = Relayed::new(Arc::clone(session) as Arc<dyn Link<Answer>>, Answer::Fetch)?;
    let snapshot = Snapshot::open(
        &relayed,
        None,
        &dir.join(STATE),
        &pin,
        freshness(setup.allow_stale),
        &sigstore,
    )
    .map_err(|e| e.to_string())?;
    let repository = current(&snapshot);
    let bound = &setup.snapshot;
    if repository.snapshot != bound.snapshot || repository.index != bound.index {
        return Err(format!(
            "the repository's current snapshot is {} with the index {}, not the plan's, {} with \
             the index {}: plan again",
            repository.snapshot, repository.index, bound.snapshot, bound.index
        ));
    }
    let reached = ordin_install::reachable(&snapshot, &request).map_err(|e| e.to_string())?;
    let verified = ordin_install::check_lock(&snapshot, reached, &request, &lock)
        .map_err(|e| e.to_string())?;
    let opened = Opened {
        repository,
        lock: digest,
        packages: verified
            .packages
            .iter()
            .map(|p| Signed {
                manifest: p.digest(),
                signer: p.signer(),
            })
            .collect(),
    };
    session
        .send(&Answer::Opened(opened), &[])
        .map_err(|e| e.to_string())?;
    let facets: BTreeMap<Digest, &BTreeSet<Facet>> = lock
        .packages
        .iter()
        .map(|p| (p.manifest, &p.facets))
        .collect();
    let files = dir.join(FILES);
    let mut unpacking: Option<Unpacking<'_>> = None;
    loop {
        match next::<Answer>(session, 1)? {
            None => break,
            Some((Request::Package { manifest }, fds)) => {
                if let Some(before) = unpacking.take() {
                    before.done()?;
                }
                let [out]: [OwnedFd; 1] = fds
                    .try_into()
                    .map_err(|_| "a package's metadata is written into one memfd")?;
                let (Some(package), Some(chosen)) = (
                    verified.packages.iter().find(|p| p.digest() == manifest),
                    facets.get(&manifest),
                ) else {
                    return Err(format!("the lock chose no package {manifest}"));
                };
                let contents = snapshot.contents(package).map_err(|e| e.to_string())?;
                let objects = metadata(package, &contents, out)?;
                unpacking = Some(Unpacking::new(manifest, contents, chosen)?);
                session
                    .send(&Answer::Package(objects), &[])
                    .map_err(|e| e.to_string())?;
            }
            Some((Request::Files { manifest }, fds)) => {
                let Some(current) = unpacking.as_ref().filter(|u| u.manifest == manifest) else {
                    return Err(format!(
                        "the files of {manifest} are asked for before its package"
                    ));
                };
                let [list]: [OwnedFd; 1] = fds
                    .try_into()
                    .map_err(|_| "the files asked for come in one memfd")?;
                let list =
                    memfd::read_sealed(list, (MAX_FILES * LISTED) as u64, "the files asked for")?;
                let written = current.write(&listed(&list)?, &files)?;
                session
                    .send(&Answer::Written(written), &[])
                    .map_err(|e| e.to_string())?;
            }
            Some((other, _)) => {
                return Err(format!("{other:?} is asked once the snapshot is open"));
            }
        }
    }
    unpacking.map_or(Ok(()), Unpacking::done)
}

/// Writes into `out`, which must be empty, everything of `package` but its
/// files: its manifest, its trees, its license texts and its signatures,
/// one after another; and says where each is.
fn metadata(
    package: &Package,
    contents: &PackageContents<'_>,
    out: OwnedFd,
) -> Result<Vec<Object>, String> {
    let mut parts: Vec<Part> = vec![(
        ObjectKind::Manifest,
        package.digest(),
        package.manifest_bytes().to_vec(),
    )];
    for (facet, (digest, tree)) in contents.trees() {
        let bytes = tree
            .to_canonical_bytes()
            .map_err(|e| format!("the tree of facet {facet}: {e}"))?;
        parts.push((ObjectKind::Tree, *digest, bytes));
    }
    for (digest, text) in contents.license_texts() {
        parts.push((ObjectKind::LicenseText, *digest, text.clone()));
    }
    for signature in package.signatures() {
        parts.push((ObjectKind::Signature, Digest::blake3(&signature), signature));
    }
    let objects = placed(package.digest(), &parts, MAX_OBJECTS, MAX_METADATA)?;
    memfd::fill_parts(
        out,
        parts.iter().map(|(_, _, bytes)| bytes.as_slice()),
        "a package's metadata",
    )?;
    Ok(objects)
}

/// A part of a package's metadata: what it is, the digest that names it,
/// and its bytes.
type Part = (ObjectKind, Digest, Vec<u8>);

/// Where each of `parts`, the metadata of `package`, is once they are
/// written one after another: at most `max_objects` of them, and at most
/// `max_bytes` together.
fn placed(
    package: Digest,
    parts: &[Part],
    max_objects: usize,
    max_bytes: u64,
) -> Result<Vec<Object>, String> {
    if parts.len() > max_objects {
        return Err(format!(
            "{package} is {} objects besides its files, and at most {max_objects} may be",
            parts.len()
        ));
    }
    let mut objects = Vec::with_capacity(parts.len());
    let mut offset: u64 = 0;
    for (kind, digest, bytes) in parts {
        let length = bytes.len() as u64;
        objects.push(Object {
            kind: *kind,
            digest: *digest,
            offset,
            length,
        });
        offset = offset.saturating_add(length);
    }
    if offset > max_bytes {
        return Err(format!(
            "{package} is {offset} bytes besides its files, and at most {max_bytes} may be"
        ));
    }
    Ok(objects)
}

/// A package being unpacked: its contents, and the files of the facets
/// the lock chose of it, by fs-verity digest.
struct Unpacking<'s> {
    manifest: Digest,
    contents: PackageContents<'s>,
    files: BTreeMap<Digest, (Facet, TreePath, File)>,
}

impl<'s> Unpacking<'s> {
    /// The files of `chosen`, the facets the lock chose, of `contents`, the
    /// package `manifest`: the first place each is found.
    fn new(
        manifest: Digest,
        contents: PackageContents<'s>,
        chosen: &BTreeSet<Facet>,
    ) -> Result<Self, String> {
        let mut files = BTreeMap::new();
        for facet in chosen {
            let Some((_, tree)) = contents.trees().get(facet) else {
                return Err(format!("{manifest} has no facet {facet}"));
            };
            for entry in tree.entries() {
                if let Kind::File(file) = &entry.kind {
                    files
                        .entry(file.fsverity)
                        .or_insert_with(|| (facet.clone(), entry.path.clone(), file.clone()));
                }
            }
        }
        Ok(Self {
            manifest,
            contents,
            files,
        })
    }

    /// Writes the files `wanted`, named by their fs-verity digests, into
    /// `dir`, which it makes if it must: their chunks fetched together,
    /// each file put together and checked, then synced.
    fn write(&self, wanted: &[Digest], dir: &Path) -> Result<Written, String> {
        let files = wanted
            .iter()
            .map(|digest| {
                self.files.get(digest).ok_or_else(|| {
                    format!(
                        "{digest} isn't a file of the facets the lock chose of {}",
                        self.manifest
                    )
                })
            })
            .collect::<Result<Vec<_>, _>>()?;
        DirBuilder::new()
            .mode(0o700)
            .create(dir)
            .or_else(|e| {
                let made = fs::symlink_metadata(dir).is_ok_and(|m| m.is_dir());
                if e.kind() == std::io::ErrorKind::AlreadyExists && made {
                    Ok(())
                } else {
                    Err(e)
                }
            })
            .map_err(|e| format!("making {}: {e}", dir.display()))?;
        self.contents
            .expect(files.iter().map(|(_, _, file)| file))
            .map_err(|e| e.to_string())?;
        let mut bytes: u64 = 0;
        for (facet, path, file) in &files {
            let at = dir.join(file_name(&file.fsverity));
            let mut out = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&at)
                .map_err(|e| format!("making {}: {e}", at.display()))?;
            self.contents
                .read_file(facet, path, file, &mut out)
                .map_err(|e| e.to_string())?;
            out.flush()
                .and_then(|()| FsFile::sync_all(&out))
                .map_err(|e| format!("writing {}: {e}", at.display()))?;
            bytes = bytes.saturating_add(file.size);
        }
        Ok(Written {
            files: files.len() as u64,
            bytes,
        })
    }

    /// Says its files have all been read, so that its chunks are removed.
    fn done(self) -> Result<(), String> {
        self.contents.done().map_err(|e| e.to_string())
    }
}

#[cfg(test)]
mod served;
