// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! Frames: a four-byte length, big-endian, then that many bytes of JSON.

use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::Error;

#[cfg(test)]
mod tests;

/// The bytes before a frame's body.
pub const HEADER: usize = 4;

/// The largest body a frame may have unless a caller says otherwise.
pub const MAX_FRAME: usize = 16 << 20;

/// `value` as a frame: its header, then its JSON.
///
/// # Errors
///
/// Returns [`Error::Frame`] if `value` can't be written as JSON, or is
/// longer than `max`.
pub fn encode<T: Serialize>(value: &T, max: usize) -> Result<Vec<u8>, Error> {
    let body = serde_json::to_vec(value).map_err(|e| Error::Frame(e.to_string()))?;
    let mut frame = header(body.len(), max)?.to_vec();
    frame.extend_from_slice(&body);
    Ok(frame)
}

/// The header of a body `len` bytes long.
///
/// # Errors
///
/// Returns [`Error::Frame`] if `len` is more than `max`.
pub fn header(len: usize, max: usize) -> Result<[u8; HEADER], Error> {
    if len > max {
        return Err(Error::Frame(format!(
            "a frame of {len} bytes is longer than its limit of {max}"
        )));
    }
    u32::try_from(len)
        .map(u32::to_be_bytes)
        .map_err(|_| Error::Frame(format!("a frame of {len} bytes can't be sent")))
}

/// The length of the body a header announces.
///
/// # Errors
///
/// Returns [`Error::Frame`] if it is more than `max`.
pub fn length(header: [u8; HEADER], max: usize) -> Result<usize, Error> {
    let len = usize::try_from(u32::from_be_bytes(header)).unwrap_or(usize::MAX);
    if len > max {
        return Err(Error::Frame(format!(
            "a frame of {len} bytes is longer than its limit of {max}"
        )));
    }
    Ok(len)
}

/// The value a body holds.
///
/// # Errors
///
/// Returns [`Error::Frame`] if it isn't the JSON of a `T`.
pub fn body<T: DeserializeOwned>(body: &[u8]) -> Result<T, Error> {
    serde_json::from_slice(body).map_err(|e| Error::Frame(e.to_string()))
}

/// The value a whole frame holds: its header, then exactly its body.
///
/// # Errors
///
/// Returns [`Error::Frame`] if the header is short, announces more than
/// `max` bytes or a length other than the body's, or the body isn't the
/// JSON of a `T`.
pub fn decode<T: DeserializeOwned>(frame: &[u8], max: usize) -> Result<T, Error> {
    let Some((head, rest)) = frame.split_first_chunk::<HEADER>() else {
        return Err(Error::Frame(
            "a frame is shorter than its header".to_owned(),
        ));
    };
    let len = length(*head, max)?;
    if rest.len() != len {
        return Err(Error::Frame(format!(
            "a frame announces {len} bytes and has {}",
            rest.len()
        )));
    }
    body(rest)
}
