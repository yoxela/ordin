// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

use std::future::poll_fn;
use std::io::Write;
use std::pin::Pin;

use http_body::Body as _;

use super::*;

/// Every frame of `body`, or the error that ended it.
fn read(mut body: Body) -> Result<Vec<Bytes>, io::Error> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    runtime.block_on(async {
        let mut frames = Vec::new();
        while let Some(frame) = poll_fn(|cx| Pin::new(&mut body).poll_frame(cx)).await {
            frames.push(frame?.into_data().unwrap());
        }
        assert!(body.is_end_stream());
        Ok(frames)
    })
}

#[test]
fn bytes_are_one_frame() {
    let body = Body::bytes(Bytes::from_static(b"abc"));
    assert_eq!(body.size_hint().exact(), Some(3));
    assert!(!body.is_end_stream());
    assert_eq!(read(body).unwrap(), [Bytes::from_static(b"abc")]);
    let empty = Body::empty();
    assert!(empty.is_end_stream());
    assert_eq!(empty.size_hint().exact(), Some(0));
    assert!(read(empty).unwrap().is_empty());
    assert!(read(Body::bytes(Bytes::new())).unwrap().is_empty());
}

#[test]
fn a_file_is_read_a_block_at_a_time_from_where_its_part_starts() {
    let bytes: Vec<u8> = (0..(BLOCK * 2 + 10)).map(|n| (n % 251) as u8).collect();
    let mut file = tempfile::tempfile().unwrap();
    file.write_all(&bytes).unwrap();
    let whole = read(Body::file(file.try_clone().unwrap(), 0, bytes.len() as u64)).unwrap();
    let lengths: Vec<usize> = whole.iter().map(Bytes::len).collect();
    let block = usize::try_from(BLOCK).unwrap();
    assert_eq!(lengths, [block, block, 10]);
    assert_eq!(whole.concat(), bytes);
    let part = Body::file(file.try_clone().unwrap(), 5, 20);
    assert_eq!(part.size_hint().exact(), Some(20));
    assert_eq!(read(part).unwrap().concat(), &bytes[5..25]);
    // A file shorter than its part is an error, not a short answer.
    let short = read(Body::file(file, 10, bytes.len() as u64));
    assert_eq!(short.unwrap_err().kind(), io::ErrorKind::UnexpectedEof);
}
