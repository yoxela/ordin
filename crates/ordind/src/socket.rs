// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! Taking the listening socket systemd gives the daemon.

use std::os::fd::BorrowedFd;
use std::os::unix::net::UnixListener;

use anyhow::{Context, Result, bail};
use rustix::net::{AddressFamily, SocketType, sockopt};

/// The listening socket `fd` is, checked to be one.
///
/// # Errors
///
/// `fd` isn't a listening Unix stream socket: the daemon was started by
/// hand, or its unit isn't Ordin's.
pub fn take(fd: BorrowedFd<'_>) -> Result<UnixListener> {
    let listening = sockopt::socket_domain(fd) == Ok(AddressFamily::UNIX)
        && sockopt::socket_type(fd) == Ok(SocketType::STREAM)
        && sockopt::socket_acceptconn(fd) == Ok(true);
    if !listening {
        bail!(
            "standard input isn't a listening Unix socket: ordind is started by systemd, through ordind.socket"
        );
    }
    let listener = UnixListener::from(fd.try_clone_to_owned().context("the listening socket")?);
    listener
        .set_nonblocking(true)
        .context("the listening socket")?;
    Ok(listener)
}

#[cfg(test)]
mod tests {
    use std::net::TcpListener;
    use std::os::fd::AsFd;
    use std::os::unix::net::{UnixDatagram, UnixStream};

    use super::*;

    #[test]
    fn only_a_listening_unix_stream_socket_is_taken() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("s");
        let listener = UnixListener::bind(&path).unwrap();
        let taken = take(listener.as_fd()).unwrap();
        assert_eq!(
            taken.local_addr().unwrap().as_pathname(),
            Some(path.as_path())
        );
        // Not blocking: nobody has connected.
        assert_eq!(
            taken.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
        let file = tempfile::tempfile().unwrap();
        let (stream, _other) = UnixStream::pair().unwrap();
        let datagram = UnixDatagram::unbound().unwrap();
        let tcp = TcpListener::bind("127.0.0.1:0").unwrap();
        for fd in [file.as_fd(), stream.as_fd(), datagram.as_fd(), tcp.as_fd()] {
            let e = take(fd).unwrap_err().to_string();
            assert!(
                e.starts_with("standard input isn't a listening Unix socket"),
                "{e}"
            );
        }
    }
}
