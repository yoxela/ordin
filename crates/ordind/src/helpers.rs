// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! Starting the helpers a plan needs (ORD-430) and those applying one
//! needs (ORD-431), as the `ordin-helper` user, and the directories they
//! write into.
//!
//! [`Roles`] starts a helper and hands back something to talk to. The
//! daemon's is [`Launched`], `ordin-helper` started by
//! `ordin_helper_api::Launcher`; tests give their own, which answer as a
//! role would without a process. What a helper says is read as JSON, then
//! as the message it must be, refusing what it doesn't know, as a helper's
//! own messages are.

use std::fmt;
use std::os::fd::{BorrowedFd, OwnedFd};
use std::path::PathBuf;
use std::time::Duration;

use ordin_helper_api::{Error, Helper, Launcher, Start, Talk};
use rustix::fs::{self as sys, FileType, Gid, Mode, OFlags, Uid};
use rustix::io::Errno;
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::beneath::{Dir, InputError, Kept, RESOLVE, read_at_most};

/// The user every helper runs as, from `ordin.sysusers`.
pub const HELPER_USER: &str = "ordin-helper";

/// Where, beneath the root, the users are.
const PASSWD: [&str; 2] = ["etc", "passwd"];

/// The largest `/etc/passwd` read.
const MAX_PASSWD: usize = 4 << 20;

/// The directory a verify helper writes into, beneath the store.
const SCRATCH: &str = "scratch";

/// The directory an unpack helper writes into, beneath the store: apart
/// from [`SCRATCH`], so that a plan can be made while another is applied.
pub const UNPACK: &str = "unpack";

/// The store, beneath the root.
const STORE: [&str; 3] = ["var", "lib", "ordin"];

/// A helper started, to talk to.
pub trait Started: Send {
    /// Sends `value`, with `fds`.
    fn send_value(
        &mut self,
        value: &serde_json::Value,
        fds: &[BorrowedFd<'_>],
    ) -> Result<(), Error>;

    /// The next answer, as JSON, with at most `max_fds` descriptors.
    fn recv_value(&mut self, max_fds: usize) -> Result<(serde_json::Value, Vec<OwnedFd>), Error>;

    /// Says nothing more is coming, and waits for the helper to end well.
    fn finish(self: Box<Self>) -> Result<(), Error>;
}

/// How helpers are started.
pub trait Roles: fmt::Debug + Send + Sync {
    /// Starts the helper `start` says, as `user` if one is given (the
    /// daemon is root), handing it `fds`, once it says it is confined. It
    /// is ended if it hasn't ended `time` after it started.
    fn start(
        &self,
        user: Option<(u32, u32)>,
        start: &Start,
        fds: &[BorrowedFd<'_>],
        time: Duration,
    ) -> Result<Box<dyn Started>, Error>;
}

/// A helper, to talk to through [`Talk`].
pub struct Running(Box<dyn Started>);

impl fmt::Debug for Running {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Running(..)")
    }
}

impl Running {
    /// Talks to `started`.
    pub fn new(started: Box<dyn Started>) -> Self {
        Self(started)
    }

    /// Says nothing more is coming, and waits for the helper to end well.
    pub fn finish(self) -> Result<(), Error> {
        self.0.finish()
    }
}

impl Talk for Running {
    fn send<T: Serialize>(&mut self, value: &T, fds: &[BorrowedFd<'_>]) -> Result<(), Error> {
        let value = serde_json::to_value(value).map_err(|e| Error::Frame(e.to_string()))?;
        self.0.send_value(&value, fds)
    }

    fn recv<T: DeserializeOwned>(&mut self, max_fds: usize) -> Result<(T, Vec<OwnedFd>), Error> {
        let (value, fds) = self.0.recv_value(max_fds)?;
        let read = serde_json::from_value(value).map_err(|e| Error::Frame(e.to_string()))?;
        Ok((read, fds))
    }
}

/// `ordin-helper`, the program at a path, started as a process.
#[derive(Debug)]
pub struct Launched {
    program: PathBuf,
}

impl Launched {
    /// Helpers from `program`, an absolute path.
    pub fn new(program: impl Into<PathBuf>) -> Self {
        Self {
            program: program.into(),
        }
    }
}

impl Started for Helper {
    fn send_value(
        &mut self,
        value: &serde_json::Value,
        fds: &[BorrowedFd<'_>],
    ) -> Result<(), Error> {
        Helper::send(self, value, fds)
    }

    fn recv_value(&mut self, max_fds: usize) -> Result<(serde_json::Value, Vec<OwnedFd>), Error> {
        Helper::recv(self, max_fds)
    }

    fn finish(self: Box<Self>) -> Result<(), Error> {
        Helper::finish(*self)
    }
}

impl Roles for Launched {
    fn start(
        &self,
        user: Option<(u32, u32)>,
        start: &Start,
        fds: &[BorrowedFd<'_>],
        time: Duration,
    ) -> Result<Box<dyn Started>, Error> {
        let mut launcher = Launcher::new(&self.program).time_limit(time);
        if let Some((uid, gid)) = user {
            launcher = launcher.as_user(uid, gid)?;
        }
        Ok(Box::new(launcher.start(start, fds)?))
    }
}

/// The user and group of `name` in the text of `/etc/passwd`, if it is
/// there once, and isn't root's.
fn user_in(passwd: &str, name: &str) -> Result<(u32, u32), String> {
    let mut found = None;
    for line in passwd.lines() {
        let fields: Vec<&str> = line.split(':').collect();
        if fields.first() != Some(&name) {
            continue;
        }
        let number = |i: usize| fields.get(i).and_then(|f| f.parse::<u32>().ok());
        let (Some(uid), Some(gid)) = (number(2), number(3)) else {
            return Err(format!("its entry for {name} isn't one"));
        };
        if found.is_some() {
            return Err(format!("it has {name} more than once"));
        }
        found = Some((uid, gid));
    }
    match found {
        None => Err(format!("it has no user {name}: ordin.sysusers makes it")),
        Some((0, _) | (_, 0)) => Err(format!("{name} is root, or in root's group")),
        Some(found) => Ok(found),
    }
}

/// Whom helpers run as: `ordin-helper`, from `/etc/passwd` beneath `root`,
/// if the daemon is root; otherwise, in tests, the daemon's own user, who
/// can start no one else.
pub fn helper_user(root: &Dir, me: u32) -> Result<Option<(u32, u32)>, InputError> {
    if me != 0 {
        return Ok(None);
    }
    let (dirs, file) = PASSWD.split_at(1);
    let dir = root.dirs(dirs, me, Kept::Public)?;
    let name = file.first().copied().unwrap_or("passwd");
    let path = dir.at(name);
    let bytes = read_at_most(&dir.file(name, me, Kept::Public)?, &path, MAX_PASSWD)?;
    let text = String::from_utf8(bytes).map_err(|_| InputError::Invalid {
        path: path.clone(),
        why: "isn't UTF-8 text".to_owned(),
    })?;
    user_in(&text, HELPER_USER)
        .map(Some)
        .map_err(|why| InputError::Invalid { path, why })
}

/// The directory a verify helper writes into, `/var/lib/ordin/scratch`
/// beneath `root`, as [`lent`] lends it.
pub fn scratch(root: &Dir, me: u32, user: Option<(u32, u32)>) -> Result<OwnedFd, InputError> {
    lent(root, me, user, SCRATCH)
}

/// The directory an unpack helper writes into, `/var/lib/ordin/unpack`
/// beneath `root`, as [`lent`] lends it. Being in the store, what is
/// written there can be renamed into it.
pub fn unpack(root: &Dir, me: u32, user: Option<(u32, u32)>) -> Result<OwnedFd, InputError> {
    lent(root, me, user, UNPACK)
}

/// The store, `/var/lib/ordin` beneath `root`, checked as root's and
/// nobody else's to write.
pub fn store(root: &Dir, me: u32) -> Result<Dir, InputError> {
    root.dirs(&STORE, me, Kept::Public)
}

/// The directory `name` in the store beneath `root`, made if it isn't
/// there, then given to `user`, or to the daemon's own user if there is
/// none. Only the daemon can change the store, so nobody else can put
/// another in its place. Whatever its owner or mode was, it ends kept from
/// everyone but its user: it is first made the daemon's own again, so that
/// its mode can be set, then given away. The helper empties it.
fn lent(root: &Dir, me: u32, user: Option<(u32, u32)>, name: &str) -> Result<OwnedFd, InputError> {
    let store = store(root, me)?;
    let path = store.at(name);
    match sys::mkdirat(store.fd(), name, Mode::RWXU) {
        Ok(()) | Err(Errno::EXIST) => {}
        Err(e) => return Err(InputError::io(&path, "making it", e)),
    }
    // A helper had it last, and may have left it with any mode, root's
    // way in among them: the unit leaves the daemon no way past a mode. So
    // it is reached first by path only, which needs no permission on it,
    // and made the daemon's own again through that descriptor. Its mode is
    // then set by its name, the one step that uses the name: the store was
    // just found to be root's, and no one else may write it, so only root
    // could have put anything else there. Then it is opened through the
    // first descriptor, and must be the same directory.
    let flags = OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW;
    let reached =
        sys::openat2(store.fd(), name, flags, Mode::empty(), RESOLVE).map_err(|e| match e {
            Errno::LOOP | Errno::XDEV | Errno::NOTDIR => InputError::Unsafe {
                path: path.clone(),
                why: "isn't a directory, or is reached through a symbolic link".to_owned(),
            },
            e => InputError::io(&path, "reaching it", e),
        })?;
    let first = sys::fstat(&reached).map_err(|e| InputError::io(&path, "checking it", e))?;
    if FileType::from_raw_mode(first.st_mode) != FileType::Directory {
        return Err(InputError::Unsafe {
            path,
            why: "isn't a directory".to_owned(),
        });
    }
    let my_group = rustix::process::getegid().as_raw();
    sys::chownat(
        &reached,
        "",
        Some(Uid::from_raw(me)),
        Some(Gid::from_raw(my_group)),
        sys::AtFlags::EMPTY_PATH,
    )
    .map_err(|e| InputError::io(&path, "taking it back", e))?;
    sys::chmodat(store.fd(), name, Mode::RWXU, sys::AtFlags::empty())
        .map_err(|e| InputError::io(&path, "keeping it from others", e))?;
    let read = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW;
    let fd = sys::openat2(&reached, ".", read, Mode::empty(), RESOLVE)
        .map_err(|e| InputError::io(&path, "opening it", e))?;
    let opened = sys::fstat(&fd).map_err(|e| InputError::io(&path, "checking it", e))?;
    if (opened.st_dev, opened.st_ino) != (first.st_dev, first.st_ino)
        || opened.st_mode & 0o7777 != 0o700
    {
        return Err(InputError::Unsafe {
            path,
            why: "changed while it was being taken back".to_owned(),
        });
    }
    let (uid, gid) = user.unwrap_or((me, my_group));
    sys::fchown(&fd, Some(Uid::from_raw(uid)), Some(Gid::from_raw(gid)))
        .map_err(|e| InputError::io(&path, "giving it to its user", e))?;
    Ok(fd)
}

/// The program helpers are started from by default.
pub const PROGRAM: &str = "/usr/libexec/ordin/ordin-helper";

#[cfg(test)]
mod tests;
