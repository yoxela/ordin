// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! Frames over a Unix stream socket, with descriptors.
//!
//! A frame's descriptors go with its first byte. The kernel never joins
//! bytes that carry descriptors to the bytes before them in one read, and a
//! reader asks for no more than the frame it is reading, so a frame's
//! descriptors are always read with it. Any that arrive later in a frame,
//! or more than were asked for, are refused, and closed.

use std::io::{self, IoSlice, IoSliceMut};
use std::mem::MaybeUninit;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::time::Duration;

use rustix::net::{
    RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, ReturnFlags, SendAncillaryBuffer,
    SendAncillaryMessage, SendFlags,
};
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::Error;
use crate::frame::{self, HEADER, MAX_FRAME};

#[cfg(test)]
mod tests;

/// The most descriptors one frame may carry.
pub const MAX_FDS: usize = 16;

/// Room for the descriptors a read may bring: one more than a frame may
/// carry, so that any number up to that is counted, and named in the
/// error, rather than cut off by the kernel.
const RECEIVE_SPACE: usize = rustix::cmsg_space!(ScmRights(MAX_FDS + 1));

/// One end of a socket that carries frames.
#[derive(Debug)]
pub struct Channel {
    stream: UnixStream,
    max_frame: usize,
}

impl Channel {
    /// Frames over `stream`, each at most [`MAX_FRAME`] bytes.
    #[must_use]
    pub fn new(stream: UnixStream) -> Self {
        Self {
            stream,
            max_frame: MAX_FRAME,
        }
    }

    /// The largest frame sent or taken, in bytes.
    #[must_use]
    pub fn with_max_frame(mut self, max: usize) -> Self {
        self.max_frame = max;
        self
    }

    /// Waits at most `limit` for each read or write; `None` waits as long
    /// as it takes. A limit of zero is taken as the shortest there is.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Io`] if the socket refuses.
    pub fn set_timeout(&self, limit: Option<Duration>) -> Result<(), Error> {
        let limit = limit.map(|l| l.max(Duration::from_micros(1)));
        self.stream
            .set_read_timeout(limit)
            .and_then(|()| self.stream.set_write_timeout(limit))
            .map_err(|e| Error::Io("setting the socket's time limit", e))
    }

    /// Stops sending, so that the other end reads the end of the stream.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Io`] if the socket refuses.
    pub fn close_sending(&self) -> Result<(), Error> {
        self.stream
            .shutdown(std::net::Shutdown::Write)
            .map_err(|e| Error::Io("closing the socket for sending", e))
    }

    /// Sends `value` as a frame, with `fds`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Frame`] if `value` can't be a frame,
    /// [`Error::Descriptors`] for more than [`MAX_FDS`] descriptors,
    /// [`Error::TimedOut`] past the time limit, [`Error::Closed`] if the
    /// other end is gone, and [`Error::Io`] for anything else.
    pub fn send<T: Serialize>(&self, value: &T, fds: &[BorrowedFd<'_>]) -> Result<(), Error> {
        if fds.len() > MAX_FDS {
            return Err(Error::Descriptors(format!(
                "{} descriptors are more than a frame may carry, {MAX_FDS}",
                fds.len()
            )));
        }
        let bytes = frame::encode(value, self.max_frame)?;
        let mut space = vec![MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(fds.len()))];
        let mut control = SendAncillaryBuffer::new(&mut space);
        if !fds.is_empty() && !control.push(SendAncillaryMessage::ScmRights(fds)) {
            return Err(Error::Descriptors(
                "the descriptors don't fit their buffer".to_owned(),
            ));
        }
        let mut sent = 0;
        while sent < bytes.len() {
            let n = rustix::net::sendmsg(
                &self.stream,
                &[IoSlice::new(&bytes[sent..])],
                &mut control,
                SendFlags::NOSIGNAL,
            )
            .map_err(|e| failed("sending a frame", e.into()))?;
            // Only the first part carries the descriptors.
            control = SendAncillaryBuffer::default();
            sent += n;
        }
        Ok(())
    }

    /// Takes the next frame as a `T`, with the descriptors it carries, at
    /// most `max_fds` of them.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Closed`] at the end of the stream,
    /// [`Error::TimedOut`] past the time limit, [`Error::Frame`] for a
    /// frame past its size limit or that isn't a `T`,
    /// [`Error::Descriptors`] for more descriptors than `max_fds` or any
    /// that come in the middle of a frame, and [`Error::Io`] for anything
    /// else.
    pub fn recv<T: DeserializeOwned>(&self, max_fds: usize) -> Result<(T, Vec<OwnedFd>), Error> {
        let max_fds = max_fds.min(MAX_FDS);
        let mut header = [0; HEADER];
        let mut fds = Vec::new();
        self.read_exact(&mut header, &mut fds, max_fds, true)?;
        let len = frame::length(header, self.max_frame)?;
        let mut body = vec![0; len];
        self.read_exact(&mut body, &mut fds, 0, false)?;
        Ok((frame::body(&body)?, fds))
    }

    /// Fills `buf`, taking descriptors only while `first` and none has
    /// been read yet, and at most `max_fds`. Any descriptor past those is
    /// refused, whether it fits the room or the kernel cuts it off.
    fn read_exact(
        &self,
        buf: &mut [u8],
        fds: &mut Vec<OwnedFd>,
        max_fds: usize,
        first: bool,
    ) -> Result<(), Error> {
        let mut space = vec![MaybeUninit::uninit(); RECEIVE_SPACE];
        let mut read = 0;
        while read < buf.len() {
            let mut control = RecvAncillaryBuffer::new(&mut space);
            let got = rustix::net::recvmsg(
                &self.stream,
                &mut [IoSliceMut::new(&mut buf[read..])],
                &mut control,
                RecvFlags::CMSG_CLOEXEC,
            )
            .map_err(|e| failed("reading a frame", e.into()))?;
            let before = fds.len();
            for message in control.drain() {
                if let RecvAncillaryMessage::ScmRights(received) = message {
                    fds.extend(received);
                }
            }
            if got.flags.contains(ReturnFlags::CTRUNC) {
                return Err(Error::Descriptors(
                    "more descriptors came than were asked for".to_owned(),
                ));
            }
            if fds.len() > before {
                if !(first && read == 0) {
                    return Err(Error::Descriptors(
                        "descriptors came in the middle of a frame".to_owned(),
                    ));
                }
                if fds.len() > max_fds {
                    return Err(Error::Descriptors(format!(
                        "{} descriptors came, and at most {max_fds} were asked for",
                        fds.len()
                    )));
                }
            }
            if got.bytes == 0 {
                return Err(Error::Closed);
            }
            read += got.bytes;
        }
        Ok(())
    }
}

impl AsFd for Channel {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.stream.as_fd()
    }
}

/// The error for a failed read or write: [`Error::TimedOut`],
/// [`Error::Closed`] or [`Error::Io`].
fn failed(what: &'static str, error: io::Error) -> Error {
    match error.kind() {
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut => Error::TimedOut,
        io::ErrorKind::BrokenPipe | io::ErrorKind::ConnectionReset => Error::Closed,
        _ => Error::Io(what, error),
    }
}
