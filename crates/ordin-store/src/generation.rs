// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! Generations and the refs that point at them, and the store's lock.
//!
//! ```text
//! lock                          taken shared to add objects, exclusive to number
//!                               generations, move refs and collect garbage
//! generations/<n>/generation.json   each generation's record, never changed
//! generations/<n>/usr.erofs     its composed /usr image, if it has one,
//!                               with fs-verity where the file system has it
//! refs/current, staged, committed, booted
//!                               which generation each is: number and digest
//! ```
//!
//! A record is written into `generations/.new/`, synced, and renamed to
//! its number without replacing anything. A ref is written to a temporary
//! file, synced, and renamed over the old one. Either way a crash leaves
//! the old state or the new one, and what is left in `.new` is cleared the
//! next time.

use std::io::{Read, Write};
use std::os::fd::OwnedFd;

use ordin_core::Digest;
use ordin_plan::{Generation, Lock, MAX_RECORD_SIZE, Parent, Ref, Usr};
use ordin_tree::FileHasher;
use rustix::fs::{self as sys, AtFlags, FlockOperation, Mode, OFlags, RenameFlags};
use rustix::io::Errno;

use crate::error::Error;
use crate::{RESOLVE, Store, open_dir};

/// Where a generation record is written before it is renamed into place.
const NEW: &str = ".new";
/// A record's file name in its generation's directory.
const RECORD: &str = "generation.json";
/// A generation's composed `/usr`.
pub(crate) const IMAGE: &str = "usr.erofs";

/// How a file is made: write-only, not inherited, never through a symbolic
/// link, and only if it isn't there.
const CREATE: OFlags = OFlags::WRONLY
    .union(OFlags::CREATE)
    .union(OFlags::EXCL)
    .union(OFlags::CLOEXEC)
    .union(OFlags::NOFOLLOW);

/// How a small file is read.
const READ: OFlags = OFlags::RDONLY
    .union(OFlags::CLOEXEC)
    .union(OFlags::NOFOLLOW);

/// The store's lock, held until this is dropped.
#[derive(Debug)]
pub struct Locked {
    _fd: OwnedFd,
}

/// A store with its lock held exclusive until this is dropped, so that a
/// caller can add objects, number a generation and move refs as one step:
/// no garbage collection runs between them, and no other process adds or
/// numbers anything. Made by [`Store::exclusive`], so it can only be this
/// store's lock.
///
/// While it is held, this process must not take the store's lock again
/// (with [`Store::lock_shared`], or a method that takes it, such as
/// [`Store::new_generation`]): that waits for itself. Use the methods
/// here instead.
#[derive(Debug)]
pub struct Exclusive<'a> {
    store: &'a Store,
    _locked: Locked,
}

impl Exclusive<'_> {
    /// The store.
    #[must_use]
    pub fn store(&self) -> &Store {
        self.store
    }

    /// [`Store::new_generation`], under this lock.
    ///
    /// # Errors
    ///
    /// As [`Store::new_generation`].
    pub fn new_generation(
        &self,
        lock: &Lock,
        parent: Option<u64>,
        image: Option<&[u8]>,
    ) -> Result<(Generation, Digest), Error> {
        self.store.write_generation(lock, parent, image)
    }

    /// [`Store::set_ref`], under this lock.
    ///
    /// # Errors
    ///
    /// As [`Store::set_ref`].
    pub fn set_ref(&self, name: RefName, number: u64) -> Result<Ref, Error> {
        self.store.write_ref(name, number)
    }
}

/// One of the refs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum RefName {
    /// The generation running now.
    Current,
    /// The generation waiting to be switched to.
    Staged,
    /// The generation last committed.
    Committed,
    /// The generation the machine last booted.
    Booted,
}

impl RefName {
    /// Every ref.
    pub const ALL: [Self; 4] = [Self::Current, Self::Staged, Self::Committed, Self::Booted];

    /// Its file name in `refs/`.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Current => "current",
            Self::Staged => "staged",
            Self::Committed => "committed",
            Self::Booted => "booted",
        }
    }
}

/// The decimal number a generation's directory is named by.
pub(crate) fn parse_number(name: &str) -> Option<u64> {
    let canonical =
        !name.is_empty() && name.bytes().all(|b| b.is_ascii_digit()) && !name.starts_with('0');
    canonical.then(|| name.parse().ok()).flatten()
}

/// Reads a small file whole: at most `max` bytes.
pub(crate) fn read_small(fd: &OwnedFd, max: usize, label: &str) -> Result<Vec<u8>, Error> {
    let mut bytes = Vec::new();
    std::fs::File::from(
        fd.try_clone()
            .map_err(|e| Error::io(format!("reading {label}"), e))?,
    )
    .take((max as u64).saturating_add(1))
    .read_to_end(&mut bytes)
    .map_err(|e| Error::io(format!("reading {label}"), e))?;
    if bytes.len() > max {
        return Err(Error::TooLarge {
            name: label.to_owned(),
            size: bytes.len() as u64,
            max: max as u64,
        });
    }
    Ok(bytes)
}

/// Writes `bytes` to a new file `name` in `dir`, synced, with `mode`.
fn write_new(dir: &OwnedFd, name: &str, bytes: &[u8], mode: u32, label: &str) -> Result<(), Error> {
    let fd = sys::openat(dir, name, CREATE, Mode::from_raw_mode(mode))
        .map_err(|e| Error::io(format!("making {label}"), e))?;
    sys::fchmod(&fd, Mode::from_raw_mode(mode))
        .map_err(|e| Error::io(format!("setting {label}'s mode"), e))?;
    let mut file = std::fs::File::from(fd);
    file.write_all(bytes)
        .map_err(|e| Error::io(format!("writing {label}"), e))?;
    file.sync_all()
        .map_err(|e| Error::io(format!("syncing {label}"), e))
}

/// Removes `name` from `dir` if it is there.
fn remove(dir: &OwnedFd, name: &str, flags: AtFlags, label: &str) -> Result<(), Error> {
    match sys::unlinkat(dir, name, flags) {
        Ok(()) | Err(Errno::NOENT) => Ok(()),
        Err(e) => Err(Error::io(format!("removing {label}"), e)),
    }
}

impl Store {
    /// Opens the lock file for writing, so that only who may change the
    /// store can hold its lock and keep a collection waiting.
    fn open_lock(&self) -> Result<OwnedFd, Errno> {
        sys::openat2(
            &self.root,
            crate::LOCK,
            OFlags::RDWR.union(OFlags::CLOEXEC).union(OFlags::NOFOLLOW),
            Mode::empty(),
            RESOLVE,
        )
    }

    fn lock(&self, operation: FlockOperation) -> Result<Locked, Error> {
        let fd = self
            .open_lock()
            .map_err(|e| Error::io("opening the store's lock", e))?;
        sys::flock(&fd, operation).map_err(|e| Error::io("taking the store's lock", e))?;
        Ok(Locked { _fd: fd })
    }

    /// Takes the store's lock shared, as [`lock_shared`](Self::lock_shared)
    /// does, if this process may write the store; `None` if it can't
    /// open the lock for writing: the store is on a read-only file
    /// system, or belongs to someone else. For checking a store without
    /// changing it.
    pub(crate) fn lock_shared_if_writable(&self) -> Result<Option<Locked>, Error> {
        match self.open_lock() {
            Ok(fd) => {
                sys::flock(&fd, FlockOperation::LockShared)
                    .map_err(|e| Error::io("taking the store's lock", e))?;
                Ok(Some(Locked { _fd: fd }))
            }
            Err(Errno::ROFS | Errno::ACCESS | Errno::PERM) => Ok(None),
            Err(e) => Err(Error::io("opening the store's lock", e)),
        }
    }

    /// Takes the store's lock shared, waiting while it is held exclusive:
    /// for adding objects.
    ///
    /// # Errors
    ///
    /// Returns an error if the lock file can't be opened or locked.
    pub fn lock_shared(&self) -> Result<Locked, Error> {
        self.lock(FlockOperation::LockShared)
    }

    /// Takes the store's lock exclusive, waiting while anyone holds it.
    ///
    /// # Errors
    ///
    /// Returns an error if the lock file can't be opened or locked.
    pub fn lock_exclusive(&self) -> Result<Locked, Error> {
        self.lock(FlockOperation::LockExclusive)
    }

    /// Takes the store's lock exclusive if nobody holds it; `None` if
    /// someone does.
    ///
    /// # Errors
    ///
    /// Returns an error if the lock file can't be opened or locked.
    pub fn try_lock_exclusive(&self) -> Result<Option<Locked>, Error> {
        let fd = self
            .open_lock()
            .map_err(|e| Error::io("opening the store's lock", e))?;
        match sys::flock(&fd, FlockOperation::NonBlockingLockExclusive) {
            Ok(()) => Ok(Some(Locked { _fd: fd })),
            Err(Errno::WOULDBLOCK) => Ok(None),
            Err(e) => Err(Error::io("taking the store's lock", e)),
        }
    }

    /// Takes the store's lock exclusive, waiting while anyone holds it,
    /// and returns the store under it.
    ///
    /// # Errors
    ///
    /// Returns an error if the lock file can't be opened or locked.
    pub fn exclusive(&self) -> Result<Exclusive<'_>, Error> {
        Ok(Exclusive {
            store: self,
            _locked: self.lock_exclusive()?,
        })
    }

    /// [`exclusive`](Self::exclusive), if nobody holds the store's lock:
    /// `None` if someone does, so that a caller can wait for it and still
    /// stop waiting when it is told to.
    ///
    /// # Errors
    ///
    /// Returns an error if the lock file can't be opened or locked.
    pub fn try_exclusive(&self) -> Result<Option<Exclusive<'_>>, Error> {
        Ok(self.try_lock_exclusive()?.map(|locked| Exclusive {
            store: self,
            _locked: locked,
        }))
    }

    /// Adds a lock to the store as a metadata object, and returns its
    /// identity.
    ///
    /// # Errors
    ///
    /// Returns an error if the lock breaks a rule of its format, or the
    /// store refuses it.
    pub fn add_lock(&self, lock: &Lock) -> Result<Digest, Error> {
        let bytes = lock
            .to_canonical_bytes()
            .map_err(|e| Error::Mismatch(format!("the lock: {e}")))?;
        let digest = Digest::blake3(&bytes);
        self.add_meta(&digest, &bytes)?;
        Ok(digest)
    }

    /// The numbers of the store's generations, in order.
    ///
    /// # Errors
    ///
    /// Returns an error if `generations/` holds anything but numbered
    /// generations, or can't be read.
    pub fn generations(&self) -> Result<Vec<u64>, Error> {
        let mut out = Vec::new();
        let dir = sys::Dir::read_from(&self.generations)
            .map_err(|e| Error::io("listing generations/", e))?;
        for entry in dir {
            let entry = entry.map_err(|e| Error::io("listing generations/", e))?;
            let name = entry.file_name().to_string_lossy().into_owned();
            // A record being written, and a generation being removed.
            if name == "." || name == ".." || name == NEW || name.starts_with(".dead-") {
                continue;
            }
            out.push(parse_number(&name).ok_or_else(|| Error::Corrupt {
                name: format!("generations/{name}"),
                why: "it isn't a generation's number".to_owned(),
            })?);
        }
        out.sort_unstable();
        Ok(out)
    }

    /// Generation `number`'s record and its identity, checked: it is
    /// canonical, its number is its directory's, and its lock is in the
    /// store.
    ///
    /// # Errors
    ///
    /// Returns an error if there is no such generation, or its record
    /// isn't what it should be.
    pub fn generation(&self, number: u64) -> Result<(Generation, Digest), Error> {
        let (record, digest) = self.record(number)?;
        if !self.has_meta(&record.lock)? {
            return Err(Error::Corrupt {
                name: format!("generations/{number}/{RECORD}"),
                why: format!("its lock {} isn't in the store", record.lock),
            });
        }
        Ok((record, digest))
    }

    /// Generation `number`'s record and its identity: canonical, with its
    /// directory's number. Whether its lock is there isn't checked.
    pub(crate) fn record(&self, number: u64) -> Result<(Generation, Digest), Error> {
        let label = format!("generations/{number}/{RECORD}");
        let dir = open_dir(&self.generations, &number.to_string())
            .map_err(|e| Error::io(format!("opening generations/{number}/"), e))?;
        let fd = sys::openat2(&dir, RECORD, READ, Mode::empty(), RESOLVE)
            .map_err(|e| Error::io(format!("opening {label}"), e))?;
        let bytes = read_small(&fd, MAX_RECORD_SIZE, &label)?;
        let corrupt = |why: String| Error::Corrupt {
            name: label.clone(),
            why,
        };
        let (record, digest) =
            Generation::from_bytes(&bytes).map_err(|e| corrupt(e.to_string()))?;
        if record.number != number {
            return Err(corrupt(format!(
                "it says it is generation {}",
                record.number
            )));
        }
        Ok((record, digest))
    }

    /// Makes a new generation of `lock`, from generation `parent` if there
    /// is one, with its composed `/usr` image if there is one. It is
    /// numbered one more than the last. The image is written beside the
    /// record as `usr.erofs`, read-only, with fs-verity where the store
    /// has it (and the store's mode requires it), and its fs-verity digest
    /// is recorded.
    ///
    /// # Errors
    ///
    /// Returns an error if `parent` isn't a generation, the lock or record
    /// breaks a rule of its format, fs-verity is required and can't be
    /// enabled, or the store can't write them.
    pub fn new_generation(
        &self,
        lock: &Lock,
        parent: Option<u64>,
        image: Option<&[u8]>,
    ) -> Result<(Generation, Digest), Error> {
        self.exclusive()?.new_generation(lock, parent, image)
    }

    /// [`new_generation`](Self::new_generation), with the lock held
    /// exclusive by the caller.
    fn write_generation(
        &self,
        lock: &Lock,
        parent: Option<u64>,
        image: Option<&[u8]>,
    ) -> Result<(Generation, Digest), Error> {
        let parent = match parent {
            None => None,
            Some(n) => Some(Parent {
                number: n,
                digest: self.generation(n)?.1,
            }),
        };
        let number = self
            .generations()?
            .last()
            .map_or(Some(1), |n| n.checked_add(1))
            .ok_or_else(|| Error::Unsafe("no generation number is left".to_owned()))?;
        let lock = self.add_lock(lock)?;
        // Whatever an earlier attempt left is cleared first.
        for name in [RECORD, IMAGE] {
            remove(
                &self.generations,
                &format!("{NEW}/{name}"),
                AtFlags::empty(),
                "generations/.new/",
            )?;
        }
        remove(
            &self.generations,
            NEW,
            AtFlags::REMOVEDIR,
            "generations/.new/",
        )?;
        sys::mkdirat(&self.generations, NEW, Mode::from_raw_mode(crate::DIR_MODE))
            .map_err(|e| Error::io("making generations/.new/", e))?;
        let new = open_dir(&self.generations, NEW)
            .map_err(|e| Error::io("opening generations/.new/", e))?;
        let usr = match image {
            Some(bytes) => Some(Usr {
                image: self.write_image(&new, bytes)?,
            }),
            None => None,
        };
        let record = Generation {
            number,
            lock,
            parent,
            usr,
        };
        let bytes = record
            .to_canonical_bytes()
            .map_err(|e| Error::Mismatch(format!("generation {number}: {e}")))?;
        write_new(
            &new,
            RECORD,
            &bytes,
            0o444,
            "generations/.new/generation.json",
        )?;
        sys::fsync(&new).map_err(|e| Error::io("syncing generations/.new/", e))?;
        sys::renameat_with(
            &self.generations,
            NEW,
            &self.generations,
            number.to_string(),
            RenameFlags::NOREPLACE,
        )
        .map_err(|e| Error::io(format!("placing generations/{number}/"), e))?;
        sys::fsync(&self.generations).map_err(|e| Error::io("syncing generations/", e))?;
        Ok((record, Digest::blake3(&bytes)))
    }

    /// Writes `bytes` as `usr.erofs` in `dir`, as a file object is
    /// written: hashed as it is written, reopened read-only, given
    /// fs-verity and measured, then made read-only and linked into place.
    /// Returns its fs-verity digest.
    fn write_image(&self, dir: &OwnedFd, bytes: &[u8]) -> Result<Digest, Error> {
        let label = "generations/.new/usr.erofs";
        let mut hasher = FileHasher::default();
        hasher.update(bytes);
        let expected = hasher.finish();
        let mut content = Self::anonymous(dir, expected.size, label)?;
        content
            .write_all(bytes)
            .map_err(|e| Error::io(format!("writing {label}"), e))?;
        if std::mem::take(&mut content.hasher).finish() != expected {
            return Err(Error::Unsafe(format!("{label} changed as it was written")));
        }
        let (fd, stat) = Self::reopen(content, label)?;
        self.enable(&fd, &expected, label)?;
        Self::seal(&fd, label)?;
        if !Self::link(dir, IMAGE, &fd, &stat, label)? {
            return Err(Error::Unsafe(format!("{label} was there already")));
        }
        Ok(expected.fsverity)
    }

    /// Points `name` at generation `number`.
    ///
    /// # Errors
    ///
    /// Returns an error if there is no such generation, or the ref can't be
    /// written.
    pub fn set_ref(&self, name: RefName, number: u64) -> Result<Ref, Error> {
        self.exclusive()?.set_ref(name, number)
    }

    /// [`set_ref`](Self::set_ref), with the lock held exclusive by the
    /// caller.
    fn write_ref(&self, name: RefName, number: u64) -> Result<Ref, Error> {
        let (_, digest) = self.generation(number)?;
        let r = Ref {
            generation: number,
            digest,
        };
        let bytes = r
            .to_canonical_bytes()
            .map_err(|e| Error::Mismatch(format!("refs/{}: {e}", name.as_str())))?;
        let temp = format!(".{}.new", name.as_str());
        let label = format!("refs/{}", name.as_str());
        remove(&self.refs, &temp, AtFlags::empty(), &label)?;
        write_new(&self.refs, &temp, &bytes, 0o644, &label)?;
        sys::renameat(&self.refs, &temp, &self.refs, name.as_str())
            .map_err(|e| Error::io(format!("placing {label}"), e))?;
        sys::fsync(&self.refs).map_err(|e| Error::io("syncing refs/", e))?;
        Ok(r)
    }

    /// The generation `name` points at, checked against the identity the
    /// ref records; `None` if it points at none.
    ///
    /// # Errors
    ///
    /// Returns an error if the ref or its generation isn't what it should
    /// be.
    pub fn read_ref(&self, name: RefName) -> Result<Option<(Ref, Generation)>, Error> {
        let label = format!("refs/{}", name.as_str());
        let fd = match sys::openat2(&self.refs, name.as_str(), READ, Mode::empty(), RESOLVE) {
            Ok(fd) => fd,
            Err(Errno::NOENT) => return Ok(None),
            Err(e) => return Err(Error::io(format!("opening {label}"), e)),
        };
        let bytes = read_small(&fd, MAX_RECORD_SIZE, &label)?;
        let r = Ref::from_bytes(&bytes).map_err(|e| Error::Corrupt {
            name: label.clone(),
            why: e.to_string(),
        })?;
        let (record, digest) = self.generation(r.generation)?;
        if digest != r.digest {
            return Err(Error::Corrupt {
                name: label,
                why: format!(
                    "it records generation {} as {}, but its record is {digest}",
                    r.generation, r.digest
                ),
            });
        }
        Ok(Some((r, record)))
    }

    /// Points `name` at no generation.
    ///
    /// # Errors
    ///
    /// Returns an error if the ref can't be removed.
    pub fn clear_ref(&self, name: RefName) -> Result<(), Error> {
        let _locked = self.lock_exclusive()?;
        remove(
            &self.refs,
            name.as_str(),
            AtFlags::empty(),
            &format!("refs/{}", name.as_str()),
        )?;
        sys::fsync(&self.refs).map_err(|e| Error::io("syncing refs/", e))
    }
}

/// Makes the store's lock file, owner-only.
pub(crate) fn make_lock(root: &OwnedFd) -> Result<(), Error> {
    write_new(root, crate::LOCK, b"", 0o600, "the store's lock")?;
    sys::fsync(root).map_err(|e| Error::io("syncing the store", e))
}

#[cfg(test)]
mod tests;
