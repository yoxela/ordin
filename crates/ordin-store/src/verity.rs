// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! Enabling and measuring fs-verity: SHA-256, 4 KiB blocks, no salt.

use std::io;
use std::os::fd::BorrowedFd;

use composefs_ioctls::fsverity::{
    EnableVerityError, MeasureVerityError, fs_ioc_enable_verity, fs_ioc_measure_verity,
};

/// fs-verity's identifier for SHA-256.
const SHA256: u8 = 1;
/// The Merkle tree's block size.
const BLOCK_SIZE: u32 = 4096;

/// Whether the store must have fs-verity on its file objects.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verity {
    /// Every file object has fs-verity, or adding it fails. The store a
    /// composed `/usr` is mounted from needs this.
    Require,
    /// File objects get fs-verity where the file system supports it, and
    /// are checked by reading them where it doesn't.
    WhereSupported,
}

/// What enables and measures fs-verity: the kernel, or a stand-in for tests
/// on file systems without it.
pub(crate) trait Fsverity: Send + Sync {
    /// Enables fs-verity on a file opened read-only. False if the file
    /// system doesn't support it; true if it was enabled already.
    fn enable(&self, fd: BorrowedFd<'_>) -> io::Result<bool>;
    /// The file's fs-verity digest, or `None` if it has none.
    fn measure(&self, fd: BorrowedFd<'_>) -> io::Result<Option<[u8; 32]>>;
}

/// The kernel's fs-verity.
pub(crate) struct Kernel;

impl Fsverity for Kernel {
    fn enable(&self, fd: BorrowedFd<'_>) -> io::Result<bool> {
        match fs_ioc_enable_verity(fd, SHA256, BLOCK_SIZE) {
            Ok(()) | Err(EnableVerityError::AlreadyEnabled) => Ok(true),
            Err(EnableVerityError::FilesystemNotSupported) => Ok(false),
            Err(EnableVerityError::Io(e)) => Err(e),
            Err(e) => Err(io::Error::other(e.to_string())),
        }
    }

    fn measure(&self, fd: BorrowedFd<'_>) -> io::Result<Option<[u8; 32]>> {
        match fs_ioc_measure_verity::<32>(fd, SHA256) {
            Ok(digest) => Ok(Some(digest)),
            Err(MeasureVerityError::VerityMissing | MeasureVerityError::FilesystemNotSupported) => {
                Ok(None)
            }
            Err(MeasureVerityError::Io(e)) => Err(e),
            Err(e) => Err(io::Error::other(e.to_string())),
        }
    }
}
