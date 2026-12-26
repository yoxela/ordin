// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! Reading a repository from its mirrors (ORD-320): its metadata from one
//! of them, and its objects and chunks from any, into a directory laid out
//! as the repository is.
//!
//! A file is written to the directory only once it has been checked, whole
//! and under a temporary name first, and is checked again whenever it is
//! read. So a download that was interrupted is continued by running it
//! again: what had arrived is found, checked, and not fetched again.

use std::collections::BTreeMap;
use std::fs::{self, DirBuilder, File, OpenOptions, TryLockError};
use std::io::{ErrorKind, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use ordin_fetch::Want;
use ordin_tuf::{Current, Freshness, RootPin, Source, Verified};
use tokio::runtime::Runtime;

use crate::Error;
use crate::files::{Holder, Needed, read};
use crate::layout::{CHUNKS, LOCK, METADATA, SNAPSHOTS, TEMP_PREFIX};
use crate::transport::Transport;

/// A mirror passed over for another, and why.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PassedOver {
    /// The mirror's URL.
    pub mirror: String,
    /// Why its metadata couldn't be used.
    pub why: String,
}

/// The directory a repository's files are downloaded to.
#[derive(Debug)]
struct Downloads {
    dir: PathBuf,
    /// The directory, if it lasts only as long as this.
    temporary: Option<tempfile::TempDir>,
    /// Held so that two downloads don't share a directory.
    _lock: File,
}

fn io(path: &Path, e: impl std::fmt::Display) -> Error {
    Error::Io {
        path: path.display().to_string(),
        why: e.to_string(),
    }
}

/// Makes the directory `dir` and those above it, owner-only, where they
/// aren't there.
fn make(dir: &Path) -> Result<(), Error> {
    DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .map_err(|e| io(dir, e))
}

/// Removes the temporary files an interrupted download left, in `dir` and
/// every directory under it. Symbolic links are never followed, and
/// nothing but temporary files is removed.
fn sweep(dir: &Path) -> Result<(), Error> {
    let mut dirs = vec![dir.to_owned()];
    while let Some(dir) = dirs.pop() {
        for entry in fs::read_dir(&dir).map_err(|e| io(&dir, e))? {
            let entry = entry.map_err(|e| io(&dir, e))?;
            let path = entry.path();
            let kind = entry.file_type().map_err(|e| io(&path, e))?;
            if kind.is_dir() {
                dirs.push(path);
            } else if entry
                .file_name()
                .as_encoded_bytes()
                .starts_with(TEMP_PREFIX.as_bytes())
            {
                fs::remove_file(&path).map_err(|e| io(&path, e))?;
            }
        }
    }
    Ok(())
}

impl Downloads {
    /// Opens `dir`, making it if it isn't there, or a temporary directory.
    /// What an interrupted download left half-written is removed.
    fn open(dir: Option<&Path>) -> Result<Self, Error> {
        let (dir, temporary) = match dir {
            Some(dir) => (dir.to_owned(), None),
            None => {
                let temporary = crate::publish::work_dir()?;
                (temporary.path().to_owned(), Some(temporary))
            }
        };
        make(&dir)?;
        let meta = fs::symlink_metadata(&dir).map_err(|e| io(&dir, e))?;
        let refused = |why: &str| Err(Error::Repo(format!("{}: {why}", dir.display())));
        if !meta.is_dir() {
            return refused("isn't a directory");
        }
        if meta.permissions().mode() & 0o022 != 0 {
            return refused(
                "can be written by its group or others, so nothing is downloaded to it",
            );
        }
        if meta.uid() != rustix::process::geteuid().as_raw() {
            return refused("belongs to another user, so nothing is downloaded to it");
        }
        let at = dir.join(LOCK);
        let lock = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(&at)
            .map_err(|e| io(&at, e))?;
        match lock.try_lock() {
            Ok(()) => {}
            Err(TryLockError::WouldBlock) => return refused("another download is using it"),
            Err(TryLockError::Error(e)) => return Err(io(&at, e)),
        }
        sweep(&dir)?;
        Ok(Self {
            dir,
            temporary,
            _lock: lock,
        })
    }

    /// Writes `bytes`, which were checked, as the file `needed`, in place
    /// of any that is there.
    fn write(&self, needed: &Needed, bytes: &[u8]) -> Result<(), Error> {
        let at = needed.path();
        let dir = self.dir.join(at.dir());
        make(&dir)?;
        let path = dir.join(at.name());
        // Beside the file it becomes, so that the rename stays in one
        // directory: a helper's sandbox refuses renames between them.
        let mut file = tempfile::Builder::new()
            .prefix(TEMP_PREFIX)
            .tempfile_in(&dir)
            .map_err(|e| io(&path, e))?;
        file.write_all(bytes).map_err(|e| io(&path, e))?;
        file.persist(&path).map_err(|e| io(&path, e.error))?;
        Ok(())
    }
}

/// What many requests at once run on.
pub(crate) fn runtime() -> Result<Runtime, Error> {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .map_err(|e| Error::Repo(format!("no async runtime: {e}")))
}

/// Fetches a remote repository's files to a directory as they are needed.
#[derive(Debug)]
pub(crate) struct Fetcher<'a> {
    remote: &'a dyn Transport,
    downloads: Downloads,
    /// Every request runs on this one: connections are kept open between
    /// them, and end with it.
    runtime: Runtime,
}

impl<'a> Fetcher<'a> {
    /// Fetches through `remote` to `downloads`, or to a temporary
    /// directory.
    pub(crate) fn new(remote: &'a dyn Transport, downloads: Option<&Path>) -> Result<Self, Error> {
        let downloads = Downloads::open(downloads)?;
        Ok(Self {
            remote,
            downloads,
            runtime: runtime()?,
        })
    }

    /// Where the files are.
    pub(crate) fn dir(&self) -> &Path {
        &self.downloads.dir
    }

    /// Fetches each of `needed` that the directory doesn't hold already. A
    /// file there that isn't what it must be is replaced.
    pub(crate) fn fetch(
        &self,
        needed: impl IntoIterator<Item = (Holder, Needed)>,
    ) -> Result<(), Error> {
        let mut missing = BTreeMap::new();
        for (holder, needed) in needed {
            let at = needed.path();
            if !missing.contains_key(&at) && read(self.dir(), &needed).is_err() {
                missing.insert(at, (holder, needed));
            }
        }
        let missing: Vec<(Holder, Needed)> = missing.into_values().collect();
        let wants = missing
            .iter()
            .map(|(holder, needed)| {
                let needed = needed.clone();
                Want {
                    path: needed.path().to_string(),
                    place: needed.place(holder),
                    max: needed.max(),
                    check: Arc::new(move |bytes| needed.open(bytes).map(|_| ())),
                }
            })
            .collect();
        // What is written is checked again whenever it is read, so a
        // transport that brings the wrong bytes is refused then.
        let mut each = |n: usize, bytes: Vec<u8>| match missing.get(n) {
            Some((_, needed)) => self.downloads.write(needed, &bytes),
            None => Ok(()),
        };
        self.runtime.block_on(self.remote.files(wants, &mut each))
    }

    /// Removes the chunks of the package just read from a temporary
    /// directory, so that it never holds more than one package's.
    pub(crate) fn package_done(&self) -> Result<(), Error> {
        if self.downloads.temporary.is_none() {
            return Ok(());
        }
        let chunks = self.dir().join(CHUNKS);
        match fs::remove_dir_all(&chunks) {
            Err(e) if e.kind() != ErrorKind::NotFound => Err(io(&chunks, e)),
            _ => Ok(()),
        }
    }

    /// Refreshes the trusted state in `state` from the first mirror whose
    /// metadata can be used, the fastest first, and returns what verified
    /// with the mirrors passed over.
    ///
    /// Each mirror is asked for metadata that hasn't expired before any is
    /// asked for metadata that has, so `freshness` allows that only when
    /// no mirror has better.
    pub(crate) fn refresh(
        &self,
        state: &Path,
        pin: &RootPin,
        freshness: Freshness,
    ) -> Result<(Verified, Current, Vec<PassedOver>), Error> {
        self.runtime.block_on(async {
            self.remote.rank().await;
            let mut failed = match self.try_each(state, pin, Freshness::Enforce).await? {
                Ok(done) => return Ok(done),
                Err(failed) => failed,
            };
            let stale = |e: &Error| matches!(e, Error::Tuf(ordin_tuf::Error::Stale { .. }));
            if freshness == Freshness::AllowStale && failed.iter().any(|(_, e)| stale(e)) {
                failed = match self.try_each(state, pin, freshness).await? {
                    Ok(done) => return Ok(done),
                    Err(failed) => failed,
                };
            }
            // One mirror's error says what is wrong by itself.
            if failed.len() == 1
                && let Some((_, e)) = failed.pop()
            {
                return Err(e);
            }
            Err(Error::Mirrors(passed_over(&failed)))
        })
    }

    /// Refreshes from each mirror in turn, until one's metadata can be
    /// used. An error that no mirror can help ends it.
    async fn try_each(
        &self,
        state: &Path,
        pin: &RootPin,
        freshness: Freshness,
    ) -> Result<Refreshed, Error> {
        let mut failed = Vec::new();
        for mirror in self.remote.mirrors() {
            let url = |dir: &str| {
                mirror
                    .join(&format!("{dir}/"))
                    .map_err(|e| Error::Repo(format!("{mirror}{dir}/: {e}")))
            };
            let fetch = self.remote.metadata(&mirror);
            let source = Source::remote(url(METADATA)?, url(SNAPSHOTS)?, fetch)?;
            let refreshed = async {
                let verified = ordin_tuf::refresh(&source, state, pin, freshness).await?;
                let current = verified.current().await?;
                Ok((verified, current))
            };
            match refreshed.await {
                Ok((verified, current)) => {
                    return Ok(Ok((verified, current, passed_over(&failed))));
                }
                Err(e @ (ordin_tuf::Error::State { .. } | ordin_tuf::Error::Clock { .. })) => {
                    return Err(e.into());
                }
                Err(e) => {
                    self.remote.distrust(&mirror);
                    failed.push((mirror.to_string(), Error::Tuf(e)));
                }
            }
        }
        Ok(Err(failed))
    }
}

/// What a refresh verified and the mirrors passed over for it, or why each
/// mirror's metadata couldn't be used.
type Refreshed = Result<(Verified, Current, Vec<PassedOver>), Vec<(String, Error)>>;

fn passed_over(failed: &[(String, Error)]) -> Vec<PassedOver> {
    failed
        .iter()
        .map(|(mirror, e)| PassedOver {
            mirror: mirror.clone(),
            why: e.to_string(),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::symlink;

    use ordin_core::Digest;
    use ordin_fetch::Remote;

    use super::*;

    /// An owner-only directory to download to, and the directory it is in.
    fn downloads_dir() -> (tempfile::TempDir, PathBuf) {
        let t = tempfile::tempdir().unwrap();
        let dir = t.path().join("downloads");
        make(&dir).unwrap();
        (t, dir)
    }

    #[test]
    fn opening_removes_temporary_files_in_every_directory_and_nothing_else() {
        let (t, dir) = downloads_dir();
        let outside = t.path().join("outside");
        make(&outside).unwrap();
        fs::write(outside.join(".tmp-outside"), "outside").unwrap();
        fs::write(outside.join("target"), "target").unwrap();
        let temps = [
            ".tmp-top",
            "metadata/.tmp-a",
            "objects/blake3/ab/.tmp-c",
            "chunks/blake3/ab/cd/.tmp-d",
        ];
        let kept = [
            "metadata/1.root.json",
            "objects/blake3/ab/abcd",
            "chunks/blake3/ab/cd/abcd",
            "tmp-not-a-temporary",
        ];
        for f in temps.iter().chain(&kept) {
            let p = dir.join(f);
            make(p.parent().unwrap()).unwrap();
            fs::write(&p, f).unwrap();
        }
        // A link to a directory isn't followed, and a temporary name that
        // is a link is removed, not what it points to.
        symlink(&outside, dir.join("objects/linked")).unwrap();
        symlink(outside.join("target"), dir.join("metadata/.tmp-link")).unwrap();
        drop(Downloads::open(Some(&dir)).unwrap());
        for f in temps.iter().chain(&["metadata/.tmp-link"]) {
            assert!(fs::symlink_metadata(dir.join(f)).is_err(), "{f}");
        }
        for f in kept {
            assert_eq!(fs::read(dir.join(f)).unwrap(), f.as_bytes(), "{f}");
        }
        assert_eq!(fs::read(outside.join(".tmp-outside")).unwrap(), b"outside");
        assert_eq!(fs::read(outside.join("target")).unwrap(), b"target");
        assert!(fs::symlink_metadata(dir.join("objects/linked")).is_ok());
    }

    #[test]
    fn a_directory_that_cant_be_read_is_an_error() {
        let (_t, dir) = downloads_dir();
        let unreadable = dir.join("objects");
        make(&unreadable).unwrap();
        fs::set_permissions(&unreadable, fs::Permissions::from_mode(0o300)).unwrap();
        let opened = Downloads::open(Some(&dir));
        fs::set_permissions(&unreadable, fs::Permissions::from_mode(0o700)).unwrap();
        if rustix::process::geteuid().is_root() {
            // Permissions don't hold root back.
            assert!(opened.is_ok());
        } else {
            let e = opened.unwrap_err();
            assert!(
                matches!(e, Error::Io { ref path, .. } if path.ends_with("objects")),
                "{e}"
            );
        }
    }

    #[test]
    fn a_file_is_written_beside_where_it_goes() {
        let (_t, dir) = downloads_dir();
        let downloads = Downloads::open(Some(&dir)).unwrap();
        let bytes = b"an object";
        let needed = Needed::Object {
            digest: Digest::blake3(bytes),
            size: 9,
        };
        let at = needed.path();
        let target = dir.join(at.dir());
        make(&target).unwrap();
        // With no temporary file allowed at the top, the write still
        // succeeds, so it made its own beside the file.
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o500)).unwrap();
        let written = downloads.write(&needed, bytes);
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        written.unwrap();
        assert_eq!(fs::read(target.join(at.name())).unwrap(), bytes);
        let left: Vec<_> = fs::read_dir(&target)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(left, [std::ffi::OsString::from(at.name())]);
    }

    #[test]
    fn chunks_that_cant_be_removed_are_an_error() {
        let options = ordin_fetch::Options {
            roots: Some(Vec::new()),
            ..ordin_fetch::Options::default()
        };
        let url = "https://a.example/".parse().unwrap();
        let remote = Remote::new(&[url], options).unwrap();
        let fetcher = Fetcher::new(&remote, None).unwrap();
        // None there yet.
        fetcher.package_done().unwrap();
        let chunks = fetcher.dir().join(CHUNKS);
        make(&chunks).unwrap();
        fetcher.package_done().unwrap();
        assert!(!chunks.exists());
        fs::write(&chunks, "not a directory").unwrap();
        let e = fetcher.package_done().unwrap_err();
        assert!(matches!(e, Error::Io { .. }), "{e}");
    }
}
