// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! Adding objects to the store, and reading metadata back.

use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};

use ordin_core::{Algorithm, Digest};
use ordin_tree::{FileDigests, FileHasher};
use rustix::fs::{self as sys, AtFlags, Mode, OFlags, Stat};
use rustix::io::Errno;

use crate::error::Error;
use crate::verity::Verity;
use crate::{RESOLVE, Store, make_dir};

/// A file object's mode, and a metadata object's.
const OBJECT_MODE: u32 = 0o444;

/// An object's mode while fs-verity is enabled on it. The kernel requires
/// whoever enables it to be allowed to write the file, though the
/// descriptor must be read-only; root always is, its owner only with this.
pub(crate) const ENABLING_MODE: u32 = 0o644;

/// How an object is opened to be read or checked: read-only, not inherited,
/// and never through a symbolic link.
pub(crate) const OBJECT_OPEN: OFlags = OFlags::RDONLY
    .union(OFlags::CLOEXEC)
    .union(OFlags::NOFOLLOW);

/// How an object's content is first written: to an anonymous file in the
/// object's directory, which disappears unless it is linked in.
pub(crate) const ANONYMOUS: OFlags = OFlags::TMPFILE.union(OFlags::RDWR).union(OFlags::CLOEXEC);

/// How a written anonymous file is reopened: read-only, so fs-verity can be
/// enabled once the writable descriptor is closed.
pub(crate) const REOPEN: OFlags = OFlags::RDONLY.union(OFlags::CLOEXEC);

/// How many bytes to read at a time when checking an object.
const READ_SIZE: usize = 1 << 16;

/// What adding an object did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Added {
    /// Whether it was written; false if it was there already.
    pub new: bool,
    /// Whether it has fs-verity.
    pub verity: bool,
}

/// The lowercase hex of a digest's bytes.
fn hex(digest: &Digest) -> String {
    digest.bytes().iter().map(|b| format!("{b:02x}")).collect()
}

/// An object's directory and name: the first two hex digits, and the rest.
pub(crate) fn split(digest: &Digest) -> (String, String) {
    let text = hex(digest);
    let (dir, rest) = text.split_at(2);
    (dir.to_owned(), rest.to_owned())
}

pub(crate) fn require(digest: &Digest, algorithm: Algorithm) -> Result<(), Error> {
    if digest.algorithm() == algorithm {
        Ok(())
    } else {
        Err(Error::WrongAlgorithm(
            digest.to_string(),
            algorithm.as_str(),
        ))
    }
}

/// Opens the object `name` in `dir`, if it is there.
pub(crate) fn open_object(
    dir: &OwnedFd,
    name: &str,
    label: &str,
) -> Result<Option<OwnedFd>, Error> {
    match sys::openat2(dir, name, OBJECT_OPEN, Mode::empty(), RESOLVE) {
        Ok(fd) => Ok(Some(fd)),
        Err(Errno::NOENT) => Ok(None),
        Err(e) => Err(Error::io(format!("opening {label}"), e)),
    }
}

/// The file's status, which must be a regular file.
fn regular(fd: BorrowedFd<'_>, label: &str) -> Result<Stat, Error> {
    let stat = sys::fstat(fd).map_err(|e| Error::io(format!("checking {label}"), e))?;
    if sys::FileType::from_raw_mode(stat.st_mode) != sys::FileType::RegularFile {
        return Err(Error::Corrupt {
            name: label.to_owned(),
            why: "it isn't a regular file".to_owned(),
        });
    }
    Ok(stat)
}

/// A file read from its start without moving any shared offset.
struct ReadAt<'a> {
    fd: BorrowedFd<'a>,
    at: u64,
}

impl Read for ReadAt<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let count = rustix::io::pread(self.fd, buf, self.at)?;
        self.at = self.at.saturating_add(count as u64);
        Ok(count)
    }
}

/// Every byte of a file of `size` bytes, hashed both ways. A file that
/// ends early, or goes on, has other digests.
pub(crate) fn digests_of(fd: BorrowedFd<'_>, size: u64, label: &str) -> Result<FileDigests, Error> {
    copy_digests(fd, size, label, &mut io::sink())
}

/// Every byte of a file of `size` bytes, hashed both ways and written to
/// `to`. One byte more than `size` is read, so a file that goes on has
/// other digests.
fn copy_digests(
    fd: BorrowedFd<'_>,
    size: u64,
    label: &str,
    to: &mut dyn Write,
) -> Result<FileDigests, Error> {
    let mut hasher = FileHasher::default();
    let mut bytes = Vec::with_capacity(READ_SIZE);
    let mut reader = ReadAt { fd, at: 0 }.take(size.saturating_add(1));
    loop {
        bytes.clear();
        let count = (&mut reader)
            .take(READ_SIZE as u64)
            .read_to_end(&mut bytes)
            .map_err(|e| Error::io(format!("reading {label}"), e))?;
        if count == 0 {
            return Ok(hasher.finish());
        }
        hasher.update(&bytes);
        to.write_all(&bytes)
            .map_err(|e| Error::io(format!("copying {label}"), e))?;
    }
}

/// How a file object is named in errors.
pub(crate) fn file_label(digests: &FileDigests) -> String {
    let (prefix, rest) = split(&digests.fsverity);
    format!("objects/files/{prefix}/{rest}")
}

/// Where content being added goes: an anonymous file, hashed as it is
/// written, that refuses more bytes than expected.
pub struct Content {
    file: File,
    pub(crate) hasher: FileHasher,
    written: u64,
    limit: u64,
}

impl Write for Content {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let len = buf.len() as u64;
        if self.written.saturating_add(len) > self.limit {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("more than the {} bytes expected", self.limit),
            ));
        }
        let count = self.file.write(buf)?;
        self.hasher.update(&buf[..count]);
        self.written = self.written.saturating_add(count as u64);
        Ok(count)
    }

    /// A file has no buffer to flush; its content is synced before it is
    /// placed.
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// `/proc/self/fd/<n>` for `fd`.
fn proc_path(fd: BorrowedFd<'_>) -> String {
    format!("/proc/self/fd/{}", fd.as_raw_fd())
}

/// Whether two files are one inode.
pub(crate) fn same(a: &Stat, b: &Stat) -> bool {
    a.st_dev == b.st_dev && a.st_ino == b.st_ino
}

impl Store {
    /// A new anonymous file in `dir`, for content to be added there.
    pub(crate) fn anonymous(dir: &OwnedFd, limit: u64, label: &str) -> Result<Content, Error> {
        let fd = sys::openat(dir, ".", ANONYMOUS, Mode::from_raw_mode(ENABLING_MODE))
            .map_err(|e| Error::io(format!("making an anonymous file for {label}"), e))?;
        // The umask may have taken the owner's write permission, which
        // enabling fs-verity needs.
        sys::fchmod(&fd, Mode::from_raw_mode(ENABLING_MODE))
            .map_err(|e| Error::io(format!("setting {label}'s mode"), e))?;
        Ok(Content {
            file: File::from(fd),
            hasher: FileHasher::default(),
            written: 0,
            limit,
        })
    }

    /// Syncs a written anonymous file, and reopens it read-only and checks
    /// it is the same inode.
    pub(crate) fn reopen(content: Content, label: &str) -> Result<(OwnedFd, Stat), Error> {
        let file = content.file;
        file.sync_all()
            .map_err(|e| Error::io(format!("syncing {label}"), e))?;
        let wrote = sys::fstat(&file).map_err(|e| Error::io(format!("checking {label}"), e))?;
        let fd = sys::open(proc_path(file.as_fd()), REOPEN, Mode::empty())
            .map_err(|e| Error::io(format!("reopening {label} read-only"), e))?;
        let reopened = sys::fstat(&fd).map_err(|e| Error::io(format!("checking {label}"), e))?;
        if !same(&wrote, &reopened) {
            return Err(Error::Unsafe(format!(
                "reopening {label} through /proc/self/fd gave another file"
            )));
        }
        Ok((fd, reopened))
    }

    /// Gives an object its mode.
    pub(crate) fn seal(fd: &OwnedFd, label: &str) -> Result<(), Error> {
        sys::fchmod(fd, Mode::from_raw_mode(OBJECT_MODE))
            .map_err(|e| Error::io(format!("setting {label}'s mode"), e))
    }

    /// Links the anonymous file `fd` into `dir` as `name`, and checks the
    /// object there is that file. False if an object of that name was
    /// there already.
    pub(crate) fn link(
        dir: &OwnedFd,
        name: &str,
        fd: &OwnedFd,
        stat: &Stat,
        label: &str,
    ) -> Result<bool, Error> {
        match sys::linkat(
            sys::CWD,
            proc_path(fd.as_fd()),
            dir,
            name,
            AtFlags::SYMLINK_FOLLOW,
        ) {
            Ok(()) => {}
            Err(Errno::EXIST) => return Ok(false),
            Err(e) => return Err(Error::io(format!("linking {label} into place"), e)),
        }
        let placed = open_object(dir, name, label)?
            .ok_or_else(|| Error::Unsafe(format!("{label} was linked, and then wasn't there")))?;
        let placed = sys::fstat(&placed).map_err(|e| Error::io(format!("checking {label}"), e))?;
        if !same(stat, &placed) {
            return Err(Error::Unsafe(format!(
                "linking {label} through /proc/self/fd placed another file"
            )));
        }
        sys::fsync(dir).map_err(|e| Error::io(format!("syncing {label}'s directory"), e))?;
        Ok(true)
    }

    /// Adds a file object: `write` writes its content, which must be the
    /// size and digests in `expected`. The object is named by the fs-verity
    /// digest. If it is there already, it is checked instead, and nothing
    /// `write` wrote is kept.
    ///
    /// # Errors
    ///
    /// Returns an error if `write` fails or writes other content, the store
    /// requires fs-verity and the file system can't enable it, the kernel
    /// measures another digest, an object already there isn't the content,
    /// or a system call fails.
    pub fn add_file<E>(
        &self,
        expected: &FileDigests,
        write: impl FnOnce(&mut Content) -> Result<(), E>,
    ) -> Result<Added, Error>
    where
        E: std::error::Error + Send + Sync + 'static,
    {
        require(&expected.fsverity, Algorithm::Sha256)?;
        require(&expected.content, Algorithm::Blake3)?;
        let (prefix, rest) = split(&expected.fsverity);
        let label = format!("objects/files/{prefix}/{rest}");
        let dir = make_dir(&self.files, &prefix, &format!("objects/files/{prefix}/"))?;
        if let Some(fd) = open_object(&dir, &rest, &label)? {
            return self.check_file(&fd, expected, &label);
        }
        let mut content = Self::anonymous(&dir, expected.size, &label)?;
        write(&mut content).map_err(|e| Error::Content(Box::new(e)))?;
        let got = std::mem::take(&mut content.hasher).finish();
        if got != *expected {
            return Err(Error::Mismatch(format!(
                "{} bytes with BLAKE3 {} and fs-verity {}, where {} bytes with {} and {} were expected",
                got.size,
                got.content,
                got.fsverity,
                expected.size,
                expected.content,
                expected.fsverity
            )));
        }
        let (fd, stat) = Self::reopen(content, &label)?;
        let verity = self.enable(&fd, expected, &label)?;
        Self::seal(&fd, &label)?;
        if Self::link(&dir, &rest, &fd, &stat, &label)? {
            Ok(Added { new: true, verity })
        } else {
            // Another process added it first; check what is there.
            let there = open_object(&dir, &rest, &label)?
                .ok_or_else(|| Error::Unsafe(format!("{label} was there, and then wasn't")))?;
            self.check_file(&there, expected, &label)
        }
    }

    /// Enables fs-verity on a file object, where the store requires it or
    /// the file system supports it, and checks the kernel's measurement.
    pub(crate) fn enable(
        &self,
        fd: &OwnedFd,
        expected: &FileDigests,
        label: &str,
    ) -> Result<bool, Error> {
        let enabled = self
            .fsverity
            .enable(fd.as_fd())
            .map_err(|e| Error::io(format!("enabling fs-verity on {label}"), e))?;
        if !enabled {
            return match self.verity {
                Verity::Require => Err(Error::VerityUnsupported(label.to_owned())),
                Verity::WhereSupported => Ok(false),
            };
        }
        let measured = self
            .fsverity
            .measure(fd.as_fd())
            .map_err(|e| Error::io(format!("measuring {label}"), e))?;
        if measured.as_ref() != Some(expected.fsverity.bytes()) {
            return Err(Error::VerityMismatch {
                name: label.to_owned(),
                expected: expected.fsverity.to_string(),
                measured: measured.map_or_else(
                    || "nothing".to_owned(),
                    |m| Digest::new(Algorithm::Sha256, m).to_string(),
                ),
            });
        }
        Ok(true)
    }

    /// Checks a file object that is already there: its size, and its
    /// fs-verity digest as the kernel measures it, enabling fs-verity first
    /// where it can. Where the file system can't, both digests are computed
    /// from its bytes.
    pub(crate) fn check_file(
        &self,
        fd: &OwnedFd,
        expected: &FileDigests,
        label: &str,
    ) -> Result<Added, Error> {
        let mut verity = self.check_content(fd, expected, label)?;
        if !verity {
            // It is 0444 by now: the owner may write it only while
            // fs-verity is enabled, and it is 0444 again whatever happens.
            sys::fchmod(fd, Mode::from_raw_mode(ENABLING_MODE))
                .map_err(|e| Error::io(format!("setting {label}'s mode"), e))?;
            let enabled = self.enable(fd, expected, label);
            Self::seal(fd, label)?;
            verity = enabled?;
        }
        Ok(Added { new: false, verity })
    }

    /// Checks that the file `fd` has the fs-verity digest `expected`: by
    /// the kernel's measurement if it has fs-verity, else by reading it.
    pub(crate) fn check_image(
        &self,
        fd: &OwnedFd,
        expected: &Digest,
        label: &str,
    ) -> Result<(), Error> {
        let stat = regular(fd.as_fd(), label)?;
        let measured = self
            .fsverity
            .measure(fd.as_fd())
            .map_err(|e| Error::io(format!("measuring {label}"), e))?;
        let got = match measured {
            Some(m) => Digest::new(Algorithm::Sha256, m),
            None => {
                let size = u64::try_from(stat.st_size).unwrap_or(0);
                digests_of(fd.as_fd(), size, label)?.fsverity
            }
        };
        if got == *expected {
            Ok(())
        } else {
            Err(Error::Corrupt {
                name: label.to_owned(),
                why: format!("its fs-verity digest is {got}, not {expected}"),
            })
        }
    }

    /// Checks a file object without changing it: its size, and its
    /// fs-verity digest as the kernel measures it, or both digests from
    /// its bytes where it has no fs-verity. True if it has fs-verity.
    pub(crate) fn check_content(
        &self,
        fd: &OwnedFd,
        expected: &FileDigests,
        label: &str,
    ) -> Result<bool, Error> {
        let stat = regular(fd.as_fd(), label)?;
        if u64::try_from(stat.st_size).ok() != Some(expected.size) {
            return Err(Error::Corrupt {
                name: label.to_owned(),
                why: format!("it is {} bytes, not {}", stat.st_size, expected.size),
            });
        }
        let measured = self
            .fsverity
            .measure(fd.as_fd())
            .map_err(|e| Error::io(format!("measuring {label}"), e))?;
        match measured {
            Some(m) => {
                if m != *expected.fsverity.bytes() {
                    return Err(Error::Corrupt {
                        name: label.to_owned(),
                        why: format!("fs-verity measures {}", Digest::new(Algorithm::Sha256, m)),
                    });
                }
                Ok(true)
            }
            None => {
                let got = digests_of(fd.as_fd(), expected.size, label)?;
                if got != *expected {
                    return Err(Error::Corrupt {
                        name: label.to_owned(),
                        why: format!(
                            "its content has BLAKE3 {} and fs-verity {}",
                            got.content, got.fsverity
                        ),
                    });
                }
                Ok(false)
            }
        }
    }

    /// Adds a metadata object: `bytes`, whose BLAKE3 digest must be
    /// `digest`. If it is there already, it is checked instead.
    ///
    /// # Errors
    ///
    /// Returns an error if `bytes` isn't `digest`, an object already there
    /// isn't `bytes`, or a system call fails.
    pub fn add_meta(&self, digest: &Digest, bytes: &[u8]) -> Result<bool, Error> {
        require(digest, Algorithm::Blake3)?;
        let (prefix, rest) = split(digest);
        let dir = make_dir(&self.meta, &prefix, &format!("objects/meta/{prefix}/"))?;
        Self::add_bytes(
            &dir,
            &rest,
            digest,
            bytes,
            &format!("objects/meta/{prefix}/{rest}"),
        )
    }

    /// Adds a signature, `bytes`, beside the manifest `manifest`. It is
    /// named by its BLAKE3 digest, which is returned.
    ///
    /// # Errors
    ///
    /// Returns an error if a signature of that name is there and isn't
    /// `bytes`, or a system call fails.
    pub fn add_signature(&self, manifest: &Digest, bytes: &[u8]) -> Result<Digest, Error> {
        require(manifest, Algorithm::Blake3)?;
        let (prefix, rest) = split(manifest);
        let dir = make_dir(&self.meta, &prefix, &format!("objects/meta/{prefix}/"))?;
        let sigs = make_dir(
            &dir,
            &format!("{rest}.sig"),
            &format!("objects/meta/{prefix}/{rest}.sig/"),
        )?;
        let digest = Digest::blake3(bytes);
        let name = hex(&digest);
        Self::add_bytes(
            &sigs,
            &name,
            &digest,
            bytes,
            &format!("objects/meta/{prefix}/{rest}.sig/{name}"),
        )?;
        Ok(digest)
    }

    /// Writes `bytes` as the object `name` in `dir`, or checks the one
    /// there. True if it was written.
    fn add_bytes(
        dir: &OwnedFd,
        name: &str,
        digest: &Digest,
        bytes: &[u8],
        label: &str,
    ) -> Result<bool, Error> {
        let got = Digest::blake3(bytes);
        if got != *digest {
            return Err(Error::Mismatch(format!(
                "BLAKE3 {got}, where {digest} was expected"
            )));
        }
        if let Some(fd) = open_object(dir, name, label)? {
            Self::check_bytes(&fd, digest, bytes.len() as u64, label)?;
            return Ok(false);
        }
        let mut content = Self::anonymous(dir, bytes.len() as u64, label)?;
        content
            .write_all(bytes)
            .map_err(|e| Error::io(format!("writing {label}"), e))?;
        let (fd, stat) = Self::reopen(content, label)?;
        Self::seal(&fd, label)?;
        if Self::link(dir, name, &fd, &stat, label)? {
            return Ok(true);
        }
        let there = open_object(dir, name, label)?
            .ok_or_else(|| Error::Unsafe(format!("{label} was there, and then wasn't")))?;
        Self::check_bytes(&there, digest, bytes.len() as u64, label)?;
        Ok(false)
    }

    /// Reads a whole object, at most `max` bytes, and checks its BLAKE3.
    fn read_checked(
        fd: &OwnedFd,
        digest: &Digest,
        max: u64,
        label: &str,
    ) -> Result<Vec<u8>, Error> {
        let stat = regular(fd.as_fd(), label)?;
        let size = u64::try_from(stat.st_size).unwrap_or(u64::MAX);
        if size > max {
            return Err(Error::TooLarge {
                name: label.to_owned(),
                size,
                max,
            });
        }
        let mut bytes = Vec::with_capacity(usize::try_from(size).unwrap_or(0));
        ReadAt {
            fd: fd.as_fd(),
            at: 0,
        }
        .take(max.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|e| Error::io(format!("reading {label}"), e))?;
        let got = Digest::blake3(&bytes);
        if got != *digest || bytes.len() as u64 > max {
            return Err(Error::Corrupt {
                name: label.to_owned(),
                why: format!("its BLAKE3 is {got}"),
            });
        }
        Ok(bytes)
    }

    fn check_bytes(fd: &OwnedFd, digest: &Digest, size: u64, label: &str) -> Result<(), Error> {
        Self::read_checked(fd, digest, size, label).map(|_| ())
    }

    /// Whether the metadata object `digest` is in the store.
    ///
    /// # Errors
    ///
    /// Returns an error if `digest` isn't a BLAKE3 digest, or a system call
    /// fails.
    pub fn has_meta(&self, digest: &Digest) -> Result<bool, Error> {
        require(digest, Algorithm::Blake3)?;
        let (prefix, rest) = split(digest);
        let label = format!("objects/meta/{prefix}/{rest}");
        let Some(dir) = Self::existing_dir(&self.meta, &prefix, &label)? else {
            return Ok(false);
        };
        Ok(open_object(&dir, &rest, &label)?.is_some())
    }

    /// Whether the file object with the fs-verity digest `digest` is in
    /// the store. Its content isn't read: [`add_file`](Self::add_file)
    /// checks it.
    ///
    /// # Errors
    ///
    /// Returns an error if `digest` isn't a SHA-256 digest, or a system
    /// call fails.
    pub fn has_file(&self, digest: &Digest) -> Result<bool, Error> {
        require(digest, Algorithm::Sha256)?;
        let (prefix, rest) = split(digest);
        let label = format!("objects/files/{prefix}/{rest}");
        let Some(dir) = Self::existing_dir(&self.files, &prefix, &label)? else {
            return Ok(false);
        };
        Ok(open_object(&dir, &rest, &label)?.is_some())
    }

    /// The content of the file object `expected` names, which must be at
    /// most `max` bytes, checked against both its digests: for a file
    /// small enough to keep elsewhere, such as inline in an image.
    ///
    /// # Errors
    ///
    /// Returns an error if the object isn't there or is larger than `max`,
    /// its content isn't what `expected` says, or it can't be read.
    pub fn read_file(&self, expected: &FileDigests, max: u64) -> Result<Vec<u8>, Error> {
        if expected.size > max {
            return Err(Error::TooLarge {
                name: file_label(expected),
                size: expected.size,
                max,
            });
        }
        let mut bytes = Vec::new();
        self.copy_file(expected, &mut bytes)?;
        Ok(bytes)
    }

    /// Copies the file object `expected` names into `to`, checking it
    /// against both its digests as it goes. Whatever its size, it is never
    /// held in memory whole.
    ///
    /// On an error `to` may already hold some or all of the bytes, which
    /// mustn't be used: the caller writes somewhere it can throw away.
    ///
    /// # Errors
    ///
    /// Returns an error if the object isn't there, its content isn't what
    /// `expected` says, or it can't be read or `to` can't be written.
    pub fn copy_file(&self, expected: &FileDigests, to: &mut dyn Write) -> Result<(), Error> {
        require(&expected.fsverity, Algorithm::Sha256)?;
        require(&expected.content, Algorithm::Blake3)?;
        let label = file_label(expected);
        let (prefix, rest) = split(&expected.fsverity);
        let fd = Self::existing_dir(&self.files, &prefix, &label)?
            .map(|dir| open_object(&dir, &rest, &label))
            .transpose()?
            .flatten()
            .ok_or_else(|| Error::io(format!("opening {label}"), Errno::NOENT))?;
        regular(fd.as_fd(), &label)?;
        let got = copy_digests(fd.as_fd(), expected.size, &label, to)?;
        if got != *expected {
            return Err(Error::Corrupt {
                name: label,
                why: format!(
                    "it is {} bytes with BLAKE3 {} and fs-verity {}",
                    got.size, got.content, got.fsverity
                ),
            });
        }
        Ok(())
    }

    /// The metadata object `digest`, at most `max` bytes, checked against
    /// its digest.
    ///
    /// # Errors
    ///
    /// Returns an error if it isn't there, is larger than `max`, isn't what
    /// its name says, or a system call fails.
    pub fn read_meta(&self, digest: &Digest, max: u64) -> Result<Vec<u8>, Error> {
        require(digest, Algorithm::Blake3)?;
        let (prefix, rest) = split(digest);
        let label = format!("objects/meta/{prefix}/{rest}");
        let fd = Self::existing_dir(&self.meta, &prefix, &label)?
            .map(|dir| open_object(&dir, &rest, &label))
            .transpose()?
            .flatten()
            .ok_or_else(|| Error::io(format!("opening {label}"), Errno::NOENT))?;
        Self::read_checked(&fd, digest, max, &label)
    }

    /// The signatures beside the manifest `manifest`, each checked against
    /// its name, in the order of their names.
    ///
    /// # Errors
    ///
    /// Returns an error if one is larger than `max`, isn't what its name
    /// says, or something else is there, or a system call fails.
    pub fn signatures(&self, manifest: &Digest, max: u64) -> Result<Vec<Vec<u8>>, Error> {
        require(manifest, Algorithm::Blake3)?;
        let (prefix, rest) = split(manifest);
        let label = format!("objects/meta/{prefix}/{rest}.sig/");
        let Some(dir) = Self::existing_dir(&self.meta, &prefix, &label)? else {
            return Ok(Vec::new());
        };
        let Some(sigs) = Self::existing_dir(&dir, &format!("{rest}.sig"), &label)? else {
            return Ok(Vec::new());
        };
        let mut names = Vec::new();
        for entry in
            sys::Dir::read_from(&sigs).map_err(|e| Error::io(format!("listing {label}"), e))?
        {
            let entry = entry.map_err(|e| Error::io(format!("listing {label}"), e))?;
            let name = entry.file_name().to_string_lossy().into_owned();
            if name == "." || name == ".." {
                continue;
            }
            names.push(name);
        }
        names.sort();
        let mut out = Vec::with_capacity(names.len());
        for name in names {
            let at = format!("{label}{name}");
            let digest: Digest = format!("blake3:{name}")
                .parse()
                .map_err(|_| Error::Corrupt {
                    name: at.clone(),
                    why: "its name isn't a BLAKE3 digest".to_owned(),
                })?;
            let fd = open_object(&sigs, &name, &at)?
                .ok_or_else(|| Error::io(format!("opening {at}"), Errno::NOENT))?;
            out.push(Self::read_checked(&fd, &digest, max, &at)?);
        }
        Ok(out)
    }

    /// The directory `name` below `dir`, if it is there, checked.
    fn existing_dir(dir: &OwnedFd, name: &str, label: &str) -> Result<Option<OwnedFd>, Error> {
        match crate::open_dir(dir, name) {
            Ok(fd) => {
                crate::check_dir(&fd, label)?;
                Ok(Some(fd))
            }
            Err(Errno::NOENT) => Ok(None),
            Err(e) => Err(Error::io(format!("opening {label}"), e)),
        }
    }
}
