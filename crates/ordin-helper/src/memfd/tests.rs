// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

use std::io::{Read, Seek, SeekFrom};

use ordin_helper_api::verify::{memfd, seal};

use super::*;

/// A memfd holding `bytes`, its offset at their end, sealed or not.
fn holding(bytes: &[u8], sealed: bool) -> OwnedFd {
    let fd = memfd().unwrap();
    File::from(fd.try_clone().unwrap())
        .write_all(bytes)
        .unwrap();
    if sealed {
        seal(&fd).unwrap();
    }
    fd
}

#[test]
fn an_answer_goes_only_into_an_empty_memfd() {
    let out = memfd().unwrap();
    let mut kept = File::from(out.try_clone().unwrap());
    fill(out, b"the lock", "the lock").unwrap();
    let mut written = String::new();
    kept.seek(SeekFrom::Start(0)).unwrap();
    kept.read_to_string(&mut written).unwrap();
    assert_eq!(written, "the lock");

    let held = holding(b"already", false);
    let e = fill(held, b"the lock", "the lock").unwrap_err();
    assert_eq!(e, "the memfd for the lock holds 7 bytes, and must be empty");
    // One that can't be written isn't.
    let sealed = holding(b"", true);
    let e = fill(sealed, b"x", "the lock").unwrap_err();
    assert!(e.starts_with("writing the lock: "), "{e}");
}

#[test]
fn only_a_sealed_memfd_is_read_from_its_start_and_no_more_than_may_be() {
    let fd = holding(b"0123456789", true);
    assert_eq!(
        read_sealed(fd, 10, "the candidates").unwrap(),
        b"0123456789"
    );
    let fd = holding(b"0123456789", true);
    let e = read_sealed(fd, 9, "the candidates").unwrap_err();
    assert_eq!(e, "the candidates: 10 bytes, more than the 9 allowed");
    let fd = holding(b"0123456789", false);
    let e = read_sealed(fd, 10, "the candidates").unwrap_err();
    assert_eq!(e, "the memfd that holds the candidates isn't sealed");
    let (socket, _other) = std::os::unix::net::UnixStream::pair().unwrap();
    let e = read_sealed(socket.into(), 10, "the candidates").unwrap_err();
    assert!(
        e.starts_with("the candidates: reading a memfd's seals: "),
        "{e}"
    );
    assert_eq!(read_sealed(holding(b"", true), 0, "nothing").unwrap(), b"");
}
