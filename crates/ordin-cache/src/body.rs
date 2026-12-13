// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! A response's body: bytes in memory, or part of a kept file read a
//! block at a time, and only as fast as the client takes it.

use std::fs::File;
use std::io;
use std::os::unix::fs::FileExt;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use bytes::Bytes;
use http_body::{Frame, SizeHint};
use tokio::task::JoinHandle;

/// How much of a file is read at once.
const BLOCK: u64 = 64 << 10;
// A body read in blocks of nothing would never end.
const _: () = assert!(BLOCK >= 4096);

#[derive(Debug)]
enum Source {
    Bytes(Option<Bytes>),
    File {
        file: Arc<File>,
        at: u64,
        reading: Option<JoinHandle<io::Result<Bytes>>>,
    },
}

/// A response's body.
#[derive(Debug)]
pub(crate) struct Body {
    source: Source,
    left: u64,
}

impl Body {
    /// Nothing.
    pub(crate) fn empty() -> Self {
        Self {
            source: Source::Bytes(None),
            left: 0,
        }
    }

    /// `bytes`.
    pub(crate) fn bytes(bytes: Bytes) -> Self {
        Self {
            left: bytes.len() as u64,
            source: Source::Bytes(Some(bytes)),
        }
    }

    /// `len` bytes of `file`, from `first`.
    pub(crate) fn file(file: File, first: u64, len: u64) -> Self {
        Self {
            source: Source::File {
                file: Arc::new(file),
                at: first,
                reading: None,
            },
            left: len,
        }
    }
}

impl http_body::Body for Body {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, io::Error>>> {
        let this = self.get_mut();
        if this.left == 0 {
            return Poll::Ready(None);
        }
        match &mut this.source {
            Source::Bytes(bytes) => {
                this.left = 0;
                Poll::Ready(bytes.take().map(|b| Ok(Frame::data(b))))
            }
            Source::File { file, at, reading } => {
                let left = this.left;
                let reading = reading.get_or_insert_with(|| {
                    let (file, at) = (Arc::clone(file), *at);
                    tokio::task::spawn_blocking(move || {
                        let mut block = vec![0; usize::try_from(left.min(BLOCK)).unwrap_or(0)];
                        file.read_exact_at(&mut block, at)?;
                        Ok(Bytes::from(block))
                    })
                });
                let read = match Pin::new(reading).poll(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(read) => read,
                };
                if let Source::File { reading, .. } = &mut this.source {
                    *reading = None;
                }
                let block = match read {
                    Ok(Ok(block)) => block,
                    Ok(Err(e)) => return Poll::Ready(Some(Err(e))),
                    Err(e) => return Poll::Ready(Some(Err(io::Error::other(e)))),
                };
                let n = block.len() as u64;
                if let Source::File { at, .. } = &mut this.source {
                    *at += n;
                }
                this.left -= n;
                Poll::Ready(Some(Ok(Frame::data(block))))
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.left == 0
    }

    fn size_hint(&self) -> SizeHint {
        SizeHint::with_exact(self.left)
    }
}

#[cfg(test)]
mod tests;
