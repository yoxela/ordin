// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! The files the cache keeps, in a directory of its own, and which go
//! first when it is full.
//!
//! ```text
//! DIR/
//!   .tmp/                files being written, removed when the cache starts
//!   shared/<path>        files named by a digest, whichever repository they came from
//!   repos/<key>/<path>   TUF metadata, by repository: <key> is the first 32 hex
//!                        digits of the SHA-256 digest of its URL
//! ```

use std::collections::{BTreeMap, HashMap};
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{ErrorKind, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::SystemTime;

use ordin_repo::Served;

use crate::Error;

/// Where files are written before they are renamed into place.
const TMP: &str = ".tmp";
/// Files named by a digest.
const SHARED: &str = "shared";
/// TUF metadata, by repository.
const REPOS: &str = "repos";

/// The files kept, by their place below the cache's directory, with the
/// size of each and when it was last used, counted in uses.
#[derive(Debug, Default)]
struct Index {
    files: HashMap<PathBuf, (u64, u64)>,
    by_use: BTreeMap<u64, PathBuf>,
    total: u64,
    uses: u64,
}

impl Index {
    fn insert(&mut self, at: PathBuf, size: u64) {
        self.remove(&at);
        self.uses += 1;
        self.files.insert(at.clone(), (size, self.uses));
        self.by_use.insert(self.uses, at);
        self.total += size;
    }

    fn remove(&mut self, at: &Path) {
        if let Some((size, used)) = self.files.remove(at) {
            self.by_use.remove(&used);
            self.total -= size;
        }
    }

    fn touch(&mut self, at: &Path) {
        if let Some((_, used)) = self.files.get_mut(at) {
            self.by_use.remove(used);
            self.uses += 1;
            *used = self.uses;
            self.by_use.insert(self.uses, at.to_path_buf());
        }
    }

    /// Forgets the file used longest ago, if more than `max` bytes are
    /// kept, and says which it was.
    fn over(&mut self, max: u64) -> Option<PathBuf> {
        if self.total <= max {
            return None;
        }
        self.oldest()
    }

    /// Forgets the file used longest ago, and says which it was.
    fn oldest(&mut self) -> Option<PathBuf> {
        let (_, at) = self.by_use.pop_first()?;
        if let Some((size, _)) = self.files.remove(&at) {
            self.total -= size;
        }
        Some(at)
    }
}

/// The directory of kept files.
#[derive(Debug)]
pub(crate) struct Store {
    root: PathBuf,
    max: Option<u64>,
    index: Mutex<Index>,
}

/// Where the file `served` of the repository whose key is `key` is kept.
pub(crate) fn place(key: &str, served: &Served) -> PathBuf {
    if served.named_by_digest() {
        Path::new(SHARED).join(served.path())
    } else {
        Path::new(REPOS).join(key).join(served.path())
    }
}

/// Whether the file `at`, below the cache's directory, is one the cache
/// would have written there.
fn kept(at: &Path) -> bool {
    let Some(text) = at.to_str() else {
        return false;
    };
    if let Some(path) = text.strip_prefix(SHARED).and_then(|t| t.strip_prefix('/')) {
        return Served::parse(path).is_some_and(|s| s.named_by_digest());
    }
    let Some(rest) = text.strip_prefix(REPOS).and_then(|t| t.strip_prefix('/')) else {
        return false;
    };
    let Some((key, path)) = rest.split_once('/') else {
        return false;
    };
    key.len() == 32
        && key.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        && Served::parse(path).is_some_and(|s| s.lasting() && !s.named_by_digest())
}

fn io(path: &Path, e: &std::io::Error) -> Error {
    Error::Io {
        path: path.display().to_string(),
        why: e.to_string(),
    }
}

/// Checks that only root and this user could have put anything in `dir`:
/// it, and every directory above it, belongs to one of them, and nobody
/// else may write to it.
fn private(dir: &Path) -> Result<(), Error> {
    let me = rustix::process::geteuid().as_raw();
    for d in dir.ancestors() {
        let about = fs::metadata(d).map_err(|e| io(d, &e))?;
        let owner = about.uid();
        if owner != 0 && owner != me {
            return Err(Error::Dir {
                path: dir.display().to_string(),
                why: format!(
                    "{} belongs to user {owner}, not to root or the user the cache runs as",
                    d.display()
                ),
            });
        }
        if about.mode() & 0o022 != 0 {
            return Err(Error::Dir {
                path: dir.display().to_string(),
                why: format!("others may write to {}", d.display()),
            });
        }
    }
    Ok(())
}

fn make_dir(dir: &Path) -> Result<(), Error> {
    DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .map_err(|e| io(dir, &e))
}

impl Store {
    /// Opens the cache's directory `dir`, making it if it isn't there,
    /// and keeps at most `max` bytes in it.
    ///
    /// # Errors
    ///
    /// It can't be made or read, or others could have put files in it.
    pub(crate) fn open(dir: &Path, max: Option<u64>) -> Result<Self, Error> {
        if !dir.is_absolute() {
            return Err(Error::Dir {
                path: dir.display().to_string(),
                why: "isn't an absolute path".to_owned(),
            });
        }
        make_dir(dir)?;
        let root = fs::canonicalize(dir).map_err(|e| io(dir, &e))?;
        private(&root)?;
        // Whatever was being written when the cache last stopped is gone.
        let tmp = root.join(TMP);
        match fs::remove_dir_all(&tmp) {
            Ok(()) => {}
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => return Err(io(&tmp, &e)),
        }
        make_dir(&tmp)?;
        let mut found = Vec::new();
        for top in [SHARED, REPOS] {
            walk(&root, Path::new(top), &mut found)?;
        }
        // The file changed longest ago is taken as used longest ago.
        found.sort();
        let store = Self {
            root,
            max,
            index: Mutex::new(Index::default()),
        };
        {
            let mut index = store.lock();
            for (_, at, size) in found {
                index.insert(at, size);
            }
        }
        store.evict();
        Ok(store)
    }

    fn lock(&self) -> MutexGuard<'_, Index> {
        self.index.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The bytes kept, in all.
    pub(crate) fn total(&self) -> u64 {
        self.lock().total
    }

    /// The kept file `at`, opened, and its size, if it is kept.
    ///
    /// # Errors
    ///
    /// It is kept but can't be opened.
    pub(crate) fn open_file(&self, at: &Path) -> Result<Option<(File, u64)>, Error> {
        if !self.lock().files.contains_key(at) {
            return Ok(None);
        }
        let path = self.root.join(at);
        let opened = OpenOptions::new()
            .read(true)
            .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits().cast_signed())
            .open(&path)
            .and_then(|f| f.metadata().map(|m| (f, m.len())));
        match opened {
            Ok((file, len)) => {
                self.lock().touch(at);
                Ok(Some((file, len)))
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {
                self.lock().remove(at);
                Ok(None)
            }
            Err(e) => Err(io(&path, &e)),
        }
    }

    /// Keeps `bytes` as the file `at`: written in full and synced before
    /// it takes its name, so a file is never seen in part.
    ///
    /// # Errors
    ///
    /// It couldn't be written.
    pub(crate) fn put(&self, at: &Path, bytes: &[u8]) -> Result<(), Error> {
        let path = self.root.join(at);
        make_dir(path.parent().unwrap_or(&self.root))?;
        let tmp = self.root.join(TMP);
        let mut file = tempfile::Builder::new()
            .prefix(".tmp-")
            .tempfile_in(&tmp)
            .map_err(|e| io(&tmp, &e))?;
        file.write_all(bytes)
            .and_then(|()| file.as_file().sync_all())
            .map_err(|e| io(file.path(), &e))?;
        file.persist(&path).map_err(|e| io(&path, &e.error))?;
        self.lock().insert(at.to_path_buf(), bytes.len() as u64);
        self.evict();
        Ok(())
    }

    /// Removes the files used longest ago until no more than the most
    /// bytes allowed are kept. A file being read stays readable to its
    /// readers.
    fn evict(&self) {
        let Some(max) = self.max else {
            return;
        };
        loop {
            let next = self.lock().over(max);
            let Some(at) = next else {
                return;
            };
            // Gone already is as good as removed, and one that can't be
            // removed is no longer counted, so the cache never stops for it.
            let _ = fs::remove_file(self.root.join(at));
        }
    }
}

/// Collects the files below `root/at` that the cache could have written,
/// with when each was last changed and its size. Links aren't followed,
/// and only the cache's user can have made what is there.
fn walk(root: &Path, at: &Path, found: &mut Vec<(SystemTime, PathBuf, u64)>) -> Result<(), Error> {
    let dir = root.join(at);
    let entries = match fs::read_dir(&dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(io(&dir, &e)),
    };
    for entry in entries {
        let entry = entry.map_err(|e| io(&dir, &e))?;
        let below = at.join(entry.file_name());
        let about = entry.metadata().map_err(|e| io(&root.join(&below), &e))?;
        if about.is_dir() {
            walk(root, &below, found)?;
        } else if about.is_file() && kept(&below) {
            let changed = about.modified().unwrap_or(SystemTime::UNIX_EPOCH);
            found.push((changed, below, about.len()));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
