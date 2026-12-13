// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! The certificate and key files the cache serves with.

use std::fs::{File, OpenOptions};
use std::io::Read;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;
use std::sync::Arc;

use rustix::fs::OFlags;
use rustls::ServerConfig;
use zeroize::Zeroizing;

use crate::Error;
use crate::server::tls;

/// The largest certificate file read: 1 MiB, room for any chain.
pub const MAX_CERTIFICATES: u64 = 1 << 20;

/// The largest key file read: 64 KiB.
pub const MAX_KEY: u64 = 64 << 10;

/// TLS for the server from the PEM files `certificates`, a chain, and
/// `key`, its key, as [`tls`] makes it.
///
/// The key file must be kept from others, as PostgreSQL asks of its key:
/// owned by the user who runs the cache and readable by nobody else, or
/// owned by root and readable at most by its group too, as Debian keeps
/// keys for the `ssl-cert` group.
///
/// # Errors
///
/// A file can't be read, isn't a regular file, is larger than
/// [`MAX_CERTIFICATES`] or [`MAX_KEY`], or the key file isn't kept from
/// others; or [`tls`] refuses what they hold.
pub fn tls_files(certificates: &Path, key: &Path) -> Result<Arc<ServerConfig>, Error> {
    let chain = read(certificates, MAX_CERTIFICATES, false)?;
    let key = read(key, MAX_KEY, true)?;
    tls(&chain, &key)
}

/// Reads the file at `path`, of at most `max` bytes. A `secret` one must
/// be kept from others.
fn read(path: &Path, max: u64, secret: bool) -> Result<Zeroizing<Vec<u8>>, Error> {
    let failed = |why: String| Error::Io {
        path: path.display().to_string(),
        why,
    };
    // Not blocking, so a FIFO can't make it wait: it is refused below.
    let file: File = OpenOptions::new()
        .read(true)
        .custom_flags(OFlags::NONBLOCK.union(OFlags::NOCTTY).bits().cast_signed())
        .open(path)
        .map_err(|e| failed(e.to_string()))?;
    let about = file.metadata().map_err(|e| failed(e.to_string()))?;
    if !about.is_file() {
        return Err(failed("isn't a regular file".to_owned()));
    }
    if secret {
        let me = rustix::process::geteuid().as_raw();
        kept_from_others(about.uid(), about.mode(), me).map_err(failed)?;
    }
    // With all the room it can need: a vector that grows leaves what it
    // held behind in memory.
    let room = usize::try_from(max + 1).map_err(|e| failed(e.to_string()))?;
    let mut bytes = Zeroizing::new(Vec::with_capacity(room));
    file.take(max + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| failed(e.to_string()))?;
    if bytes.len() as u64 > max {
        return Err(failed(format!("is larger than {max} bytes")));
    }
    Ok(bytes)
}

/// Whether a key file of `owner` with `mode` is kept from others, for the
/// user `me`.
fn kept_from_others(owner: u32, mode: u32, me: u32) -> Result<(), String> {
    let mode = mode & 0o7777;
    if owner == me {
        if mode & 0o077 != 0 {
            return Err(format!(
                "a key file must be readable by its owner only, not mode {mode:04o}; \
                 run chmod 600 on it"
            ));
        }
    } else if owner == 0 {
        if mode & 0o037 != 0 {
            return Err(format!(
                "a key file of root's may be read by its group, and by nobody else, \
                 not mode {mode:04o}; run chmod 640 on it"
            ));
        }
    } else {
        return Err(format!(
            "a key file must belong to root or to the user the cache runs as, not to user {owner}"
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests;
