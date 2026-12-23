// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

use super::*;
use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::AsFd;

fn pair() -> (Channel, Channel) {
    let (a, b) = UnixStream::pair().unwrap();
    (Channel::new(a), Channel::new(b))
}

fn file(text: &str) -> File {
    let mut f = tempfile::tempfile().unwrap();
    f.write_all(text.as_bytes()).unwrap();
    f
}

#[test]
fn values_go_both_ways() {
    let (a, b) = pair();
    a.send(&"hello", &[]).unwrap();
    b.send(&vec![1, 2, 3], &[]).unwrap();
    let (text, fds): (String, _) = b.recv(0).unwrap();
    assert_eq!(text, "hello");
    assert!(fds.is_empty());
    let (numbers, _): (Vec<u8>, _) = a.recv(0).unwrap();
    assert_eq!(numbers, [1, 2, 3]);
}

#[test]
fn descriptors_go_with_their_frame() {
    let (a, b) = pair();
    let one = file("one");
    let two = file("two");
    a.send(&"two files", &[one.as_fd(), two.as_fd()]).unwrap();
    a.send(&"none", &[]).unwrap();
    let (text, fds): (String, _) = b.recv(2).unwrap();
    assert_eq!(text, "two files");
    let mut read = Vec::new();
    for fd in fds {
        let mut f = File::from(fd);
        let mut s = String::new();
        std::io::Seek::rewind(&mut f).unwrap();
        f.read_to_string(&mut s).unwrap();
        read.push(s);
    }
    assert_eq!(read, ["one", "two"]);
    let (text, fds): (String, _) = b.recv(2).unwrap();
    assert_eq!((text.as_str(), fds.len()), ("none", 0));
}

#[test]
fn more_descriptors_than_asked_for_are_refused() {
    let (a, b) = pair();
    let one = file("one");
    a.send(&1, &[one.as_fd(), one.as_fd()]).unwrap();
    let error = b.recv::<u8>(1).unwrap_err();
    assert!(
        error
            .to_string()
            .contains("2 descriptors came, and at most 1"),
        "{error}"
    );
    a.send(&1, &[one.as_fd()]).unwrap();
    let error = b.recv::<u8>(0).unwrap_err();
    assert!(
        error
            .to_string()
            .contains("1 descriptors came, and at most 0"),
        "{error}"
    );
}

/// Sends a whole frame of `value` on `stream`, with `fds` on it, as a
/// sender that keeps no limit of its own would.
fn send_raw(stream: &UnixStream, value: &str, fds: &[BorrowedFd<'_>]) {
    let frame = frame::encode(&value, MAX_FRAME).unwrap();
    let mut space = vec![MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(fds.len()))];
    let mut control = SendAncillaryBuffer::new(&mut space);
    assert!(control.push(SendAncillaryMessage::ScmRights(fds)));
    let sent = rustix::net::sendmsg(
        stream,
        &[IoSlice::new(&frame)],
        &mut control,
        SendFlags::empty(),
    )
    .unwrap();
    assert_eq!(sent, frame.len());
}

#[test]
fn up_to_one_more_than_a_frame_carries_is_counted() {
    // Whatever was asked for, the count is said, up to one past the most
    // a frame may carry, so the kernel never has to cut them off.
    for asked in [0, 1, MAX_FDS] {
        let (a, b) = UnixStream::pair().unwrap();
        let b = Channel::new(b);
        let one = file("one");
        send_raw(&a, "x", &[one.as_fd(); MAX_FDS + 1]);
        let error = b.recv::<String>(asked).unwrap_err();
        let expected = format!("{} descriptors came, and at most {asked}", MAX_FDS + 1);
        assert!(error.to_string().contains(&expected), "{error}");
    }
}

#[test]
fn far_more_descriptors_than_room_for_are_refused() {
    let (a, b) = UnixStream::pair().unwrap();
    let b = Channel::new(b);
    let one = file("one");
    send_raw(&a, "x", &vec![one.as_fd(); 4 * MAX_FDS]);
    let error = b.recv::<String>(MAX_FDS).unwrap_err();
    assert!(
        error
            .to_string()
            .contains("more descriptors came than were asked for"),
        "{error}"
    );
}

#[test]
fn a_frame_may_carry_as_many_as_it_may() {
    let (a, b) = pair();
    let one = file("one");
    a.send(&1, &[one.as_fd(); MAX_FDS]).unwrap();
    let (value, fds) = b.recv::<u8>(MAX_FDS).unwrap();
    assert_eq!(value, 1);
    assert_eq!(fds.len(), MAX_FDS);
}

#[test]
fn a_frame_may_carry_only_so_many() {
    let (a, _b) = pair();
    let one = file("one");
    let many = vec![one.as_fd(); MAX_FDS + 1];
    let error = a.send(&1, &many).unwrap_err();
    assert!(
        error.to_string().contains("more than a frame may carry"),
        "{error}"
    );
}

#[test]
fn descriptors_in_the_middle_of_a_frame_are_refused() {
    let (a, b) = UnixStream::pair().unwrap();
    let b = Channel::new(b);
    // A header, then the body with a descriptor on it.
    let frame = frame::encode(&"body", MAX_FRAME).unwrap();
    (&a).write_all(&frame[..HEADER]).unwrap();
    let one = file("one");
    let fds = [one.as_fd()];
    let mut space = vec![MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut control = SendAncillaryBuffer::new(&mut space);
    assert!(control.push(SendAncillaryMessage::ScmRights(&fds)));
    rustix::net::sendmsg(
        &a,
        &[IoSlice::new(&frame[HEADER..])],
        &mut control,
        SendFlags::empty(),
    )
    .unwrap();
    let error = b.recv::<String>(1).unwrap_err();
    assert!(
        error.to_string().contains("in the middle of a frame"),
        "{error}"
    );
}

#[test]
fn a_frame_read_in_pieces_is_whole() {
    let (a, b) = UnixStream::pair().unwrap();
    let b = Channel::new(b);
    let frame = frame::encode(&"in pieces", MAX_FRAME).unwrap();
    let writer = std::thread::spawn(move || {
        for byte in frame {
            (&a).write_all(&[byte]).unwrap();
            std::thread::sleep(Duration::from_millis(1));
        }
        a
    });
    let (text, _): (String, _) = b.recv(0).unwrap();
    assert_eq!(text, "in pieces");
    drop(writer.join().unwrap());
}

#[test]
fn a_frame_past_its_limit_is_refused() {
    let (a, b) = pair();
    let b = b.with_max_frame(8);
    a.send(&"far more than eight bytes", &[]).unwrap();
    let error = b.recv::<String>(0).unwrap_err();
    assert!(matches!(error, Error::Frame(_)), "{error}");
    let a = a.with_max_frame(8);
    assert!(matches!(
        a.send(&"far more than eight", &[]),
        Err(Error::Frame(_))
    ));
}

#[test]
fn what_isnt_the_message_expected_is_refused() {
    let (a, b) = pair();
    a.send(&"text", &[]).unwrap();
    assert!(matches!(b.recv::<u8>(0), Err(Error::Frame(_))));
}

#[test]
fn the_end_of_the_stream_is_seen() {
    let (a, b) = pair();
    a.send(&1, &[]).unwrap();
    a.close_sending().unwrap();
    assert_eq!(b.recv::<u8>(0).unwrap().0, 1);
    assert!(matches!(b.recv::<u8>(0), Err(Error::Closed)));
    drop(a);
    // A header cut short is the end too.
    let (a, b) = UnixStream::pair().unwrap();
    (&a).write_all(&[0, 0]).unwrap();
    drop(a);
    assert!(matches!(Channel::new(b).recv::<u8>(0), Err(Error::Closed)));
}

#[test]
fn sending_to_a_closed_end_says_so() {
    let (a, b) = pair();
    drop(b);
    assert!(matches!(a.send(&1, &[]), Err(Error::Closed)));
}

#[test]
fn waiting_has_a_limit() {
    let (a, _b) = pair();
    a.set_timeout(Some(Duration::from_millis(20))).unwrap();
    assert!(matches!(a.recv::<u8>(0), Err(Error::TimedOut)));
    // Zero is the shortest wait, not none at all.
    a.set_timeout(Some(Duration::ZERO)).unwrap();
    assert!(matches!(a.recv::<u8>(0), Err(Error::TimedOut)));
    a.set_timeout(None).unwrap();
}

#[test]
fn other_failures_name_what_was_being_done() {
    let error = failed("reading a frame", io::Error::from_raw_os_error(libc::EBADF));
    assert!(matches!(error, Error::Io("reading a frame", _)));
    // The message holds the cause, which isn't given again as its source.
    assert_eq!(
        error.to_string(),
        format!(
            "reading a frame: {}",
            io::Error::from_raw_os_error(libc::EBADF)
        )
    );
    assert!(std::error::Error::source(&error).is_none());
    assert!(matches!(
        failed("x", io::Error::from(io::ErrorKind::ConnectionReset)),
        Error::Closed
    ));
    assert!(matches!(
        failed("x", io::Error::from(io::ErrorKind::TimedOut)),
        Error::TimedOut
    ));
}

#[test]
fn its_descriptor_is_the_sockets() {
    let (a, b) = UnixStream::pair().unwrap();
    let raw = std::os::fd::AsRawFd::as_raw_fd(&a);
    let channel = Channel::new(a);
    assert_eq!(std::os::fd::AsRawFd::as_raw_fd(&channel.as_fd()), raw);
    drop(b);
}
