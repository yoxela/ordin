// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! The memfds `ordind` hands a helper: one to write an answer into, which
//! must be empty, and one to read, which must be sealed.

use std::fs::File;
use std::io::Write;
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::fs::FileExt;

use ordin_helper_api::verify::sealed;

/// Writes `bytes`, which are `what`, into `out`, which must be empty.
pub(crate) fn fill(out: OwnedFd, bytes: &[u8], what: &str) -> Result<(), String> {
    fill_parts(out, [bytes], what)
}

/// Writes `parts`, which together are `what`, one after another, into
/// `out`, which must be empty.
pub(crate) fn fill_parts<'a>(
    out: OwnedFd,
    parts: impl IntoIterator<Item = &'a [u8]>,
    what: &str,
) -> Result<(), String> {
    let mut file = File::from(out);
    let held = file.metadata().map_err(|e| e.to_string())?.len();
    if held != 0 {
        return Err(format!(
            "the memfd for {what} holds {held} bytes, and must be empty"
        ));
    }
    for part in parts {
        file.write_all(part)
            .map_err(|e| format!("writing {what}: {e}"))?;
    }
    Ok(())
}

/// What `fd`, which holds `what`, holds: it must be sealed, and hold at
/// most `max` bytes. It is read from its start, wherever its offset is.
pub(crate) fn read_sealed(fd: OwnedFd, max: u64, what: &str) -> Result<Vec<u8>, String> {
    if !sealed(fd.as_fd()).map_err(|e| format!("{what}: {e}"))? {
        return Err(format!("the memfd that holds {what} isn't sealed"));
    }
    let file = File::from(fd);
    let length = file.metadata().map_err(|e| format!("{what}: {e}"))?.len();
    if length > max {
        return Err(format!(
            "{what}: {length} bytes, more than the {max} allowed"
        ));
    }
    let mut bytes = vec![0; usize::try_from(length).map_err(|e| format!("{what}: {e}"))?];
    file.read_exact_at(&mut bytes, 0)
        .map_err(|e| format!("reading {what}: {e}"))?;
    Ok(bytes)
}

#[cfg(test)]
mod tests;
