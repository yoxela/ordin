// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! A role served in the test process, over a socket pair, with the test as
//! `ordind`: what the role reads and answers is what a confined helper
//! reads and answers, without the confinement, so the role's own code is
//! tested, and counted, wherever the tests run. `tests/roles.rs` starts
//! the real program confined.

use std::fs::File;
use std::io::{Seek, SeekFrom, Write};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Duration;

use ordin_helper_api::verify::{memfd, seal};
use ordin_helper_api::{Channel, Error, Outcome, Session};
use serde::Serialize;
use serde::de::DeserializeOwned;

/// How long `ordind` waits for a role's answer: a role that says nothing
/// fails the test, rather than hanging it.
const ANSWER_LIMIT: Duration = Duration::from_secs(30);

/// `ordind`'s side of a role served on a thread of its own.
pub(crate) struct Ordind {
    channel: Channel,
    role: Option<JoinHandle<Result<(), String>>>,
}

/// Serves `run` on a thread, handed `handed`, as a confined helper serves
/// its role once it is ready.
pub(crate) fn serve(
    run: impl FnOnce(&Arc<Session>) -> Result<(), String> + Send + 'static,
    handed: Vec<OwnedFd>,
) -> Ordind {
    let (helper, ordind) = UnixStream::pair().unwrap();
    let session = Arc::new(Session::new(Channel::new(helper), handed));
    let role = thread::spawn(move || run(&session));
    let channel = Channel::new(ordind);
    channel.set_timeout(Some(ANSWER_LIMIT)).unwrap();
    Ordind {
        channel,
        role: Some(role),
    }
}

impl Ordind {
    /// Sends the role `value`, with `fds`.
    pub(crate) fn send<T: Serialize>(&self, value: &T, fds: &[BorrowedFd<'_>]) {
        self.channel.send(value, fds).unwrap();
    }

    /// The role's next answer, with at most `max_fds` descriptors; or, if
    /// it ended instead, why it failed, as the helper would send it.
    pub(crate) fn recv<T: DeserializeOwned>(
        &mut self,
        max_fds: usize,
    ) -> Result<(T, Vec<OwnedFd>), String> {
        match self.channel.recv::<Outcome<T>>(max_fds) {
            Ok((Outcome::Ok(value), fds)) => Ok((value, fds)),
            Ok((Outcome::Failed(why), _)) => panic!("a role never sends {why:?} itself"),
            Err(Error::Closed) => match self.ended() {
                Err(why) => Err(why),
                Ok(()) => panic!("the role ended well without answering"),
            },
            Err(e) => panic!("the role's answer: {e}"),
        }
    }

    /// Sends `value` with `fds`, and returns the answer, which comes with
    /// no descriptors; or why the role failed.
    pub(crate) fn ask<T: Serialize, A: DeserializeOwned>(
        &mut self,
        value: &T,
        fds: &[BorrowedFd<'_>],
    ) -> Result<A, String> {
        self.send(value, fds);
        let (answer, back) = self.recv(0)?;
        assert!(back.is_empty(), "an answer came with descriptors");
        Ok(answer)
    }

    /// Says nothing more is coming, and returns how the role ended.
    pub(crate) fn finish(mut self) -> Result<(), String> {
        self.channel.close_sending().unwrap();
        self.ended()
    }

    /// How the role ended, once it has.
    fn ended(&mut self) -> Result<(), String> {
        match self.role.take() {
            Some(role) => role.join().unwrap(),
            None => panic!("the role was already found to have ended"),
        }
    }
}

/// A memfd holding `bytes`, read from its start, as `ordind` hands one on.
pub(crate) fn holding(bytes: &[u8]) -> OwnedFd {
    let fd = memfd().unwrap();
    let mut file = File::from(fd.try_clone().unwrap());
    file.write_all(bytes).unwrap();
    file.seek(SeekFrom::Start(0)).unwrap();
    fd
}

/// A sealed memfd holding `bytes`, as `ordind` hands on what one helper
/// wrote for another.
pub(crate) fn sealed(bytes: &[u8]) -> OwnedFd {
    let fd = holding(bytes);
    seal(&fd).unwrap();
    fd
}

/// What `fd` holds, from its start.
pub(crate) fn contents(fd: &OwnedFd) -> Vec<u8> {
    use std::io::Read;
    let mut file = File::from(fd.try_clone().unwrap());
    file.seek(SeekFrom::Start(0)).unwrap();
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes).unwrap();
    bytes
}

/// `fds` lent.
pub(crate) fn lent(fds: &[OwnedFd]) -> Vec<BorrowedFd<'_>> {
    fds.iter().map(AsFd::as_fd).collect()
}
