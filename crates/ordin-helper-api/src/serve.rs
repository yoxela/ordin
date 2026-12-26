// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! Being a helper: the helper's side.
//!
//! [`main`] is the whole of `ordin-helper`'s start: it reads the start
//! message from `ordind`, which it trusts, checks it against the role it
//! was started for, confines itself, says it is ready, and only then runs
//! the role, which reads what it was sent. Anything that goes wrong is
//! sent back as the reason, and the helper ends.

use std::env;
use std::ffi::OsString;
use std::io;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;

use rustix::fs::FileType;
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::Error;
use crate::channel::{Channel, MAX_FDS};
use crate::message::{Confinement, Kinds, Outcome, PROTOCOL, Ready, Start};

#[cfg(test)]
mod tests;

/// What a role does, once its helper is confined. An error is sent back as
/// the reason the helper failed. A role that needs the session where it
/// can't borrow it, in a `'static` callback, clones the `Arc`.
pub type Run = fn(&Arc<Session>) -> Result<(), String>;

/// A role a helper may be started for.
#[derive(Clone, Copy, Debug)]
pub struct Role {
    /// Its name, on the command line and in the start message.
    pub name: &'static str,
    /// How it must be confined: a start that asks for another kind is
    /// refused.
    pub kind: Kinds,
    /// What it does.
    pub run: Run,
}

/// A confined helper's side of its socket, with what it was handed.
#[derive(Debug)]
pub struct Session {
    channel: Channel,
    handed: Vec<OwnedFd>,
}

impl Session {
    /// The session over `channel`, with the descriptors `handed`, as
    /// [`main`] makes it once the helper is confined. Making one confines
    /// nothing: it lets a role be served in a process that isn't a helper,
    /// as its tests serve it.
    #[must_use]
    pub fn new(channel: Channel, handed: Vec<OwnedFd>) -> Self {
        Self { channel, handed }
    }

    /// The descriptors that came with the start message. For
    /// [`Kinds::WriteInto`], the first is the directory.
    #[must_use]
    pub fn handed(&self) -> &[OwnedFd] {
        &self.handed
    }

    /// Takes the next message, with at most `max_fds` descriptors.
    ///
    /// # Errors
    ///
    /// Returns what [`Channel::recv`] returns.
    pub fn recv<T: DeserializeOwned>(&self, max_fds: usize) -> Result<(T, Vec<OwnedFd>), Error> {
        self.channel.recv(max_fds)
    }

    /// Answers with `value`, and `fds`.
    ///
    /// # Errors
    ///
    /// Returns what [`Channel::send`] returns.
    pub fn send<T: Serialize>(&self, value: &T, fds: &[BorrowedFd<'_>]) -> Result<(), Error> {
        self.channel.send(&Outcome::Ok(value), fds)
    }
}

/// `ordin-helper`'s main: `ordin-helper --role NAME`, with its socket as
/// standard input. Ends with success if the role did.
#[must_use]
pub fn main(roles: &[Role]) -> ExitCode {
    let args: Vec<OsString> = env::args_os().collect();
    let role = match args.as_slice() {
        [_, flag, role] if flag == "--role" => role.to_str(),
        _ => None,
    };
    let Some(role) = role else {
        eprintln!(
            "usage: ordin-helper --role NAME (ordind starts it, with its socket as standard input)"
        );
        return ExitCode::from(2);
    };
    match serve(role, roles) {
        Ok(()) => ExitCode::SUCCESS,
        Err(()) => ExitCode::FAILURE,
    }
}

/// Serves as `name`, one of `roles`. `Err` once the reason is sent.
fn serve(name: &str, roles: &[Role]) -> Result<(), ()> {
    // If ordind goes, so does the helper.
    let _ = rustix::process::set_parent_process_death_signal(Some(rustix::process::Signal::KILL));
    let socket = match io::stdin().as_fd().try_clone_to_owned() {
        Ok(fd) => fd,
        Err(e) => {
            eprintln!("ordin-helper: its standard input: {e}");
            return Err(());
        }
    };
    let channel = Channel::new(UnixStream::from(socket));
    let (start, handed) = match channel.recv::<Start>(MAX_FDS) {
        Ok(got) => got,
        Err(e) => return refuse(&channel, &format!("the start message: {e}")),
    };
    let role = match check(&start, name, roles, &handed) {
        Ok(role) => role,
        Err(why) => return refuse(&channel, &why),
    };
    let read: Vec<&Path> = match &start.confinement {
        Confinement::Network { read, .. } => read.iter().map(|p| p.as_path()).collect(),
        _ => Vec::new(),
    };
    let kind = match &start.confinement {
        Confinement::Compute => ordin_sandbox::Kind::Compute,
        Confinement::Network { ports, .. } => ordin_sandbox::Kind::Network { ports, read: &read },
        Confinement::WriteInto => match handed.first() {
            Some(dir) => ordin_sandbox::Kind::WriteInto(dir.as_fd()),
            None => return refuse(&channel, "it writes into a directory, and none was handed"),
        },
    };
    let mut keep: Vec<BorrowedFd<'_>> = handed.iter().map(AsFd::as_fd).collect();
    keep.push(channel.as_fd());
    let profile = ordin_sandbox::Profile {
        kind,
        keep: &keep,
        limits: start.limits.into(),
    };
    if let Err(e) = ordin_sandbox::enter(&profile) {
        return refuse(&channel, &format!("it couldn't be confined: {e}"));
    }
    drop(keep);
    if let Err(e) = channel.send(&Outcome::Ok(Ready { protocol: PROTOCOL }), &[]) {
        eprintln!("ordin-helper: saying it is ready: {e}");
        return Err(());
    }
    let session = Arc::new(Session { channel, handed });
    match (role.run)(&session) {
        Ok(()) => Ok(()),
        Err(why) => refuse(&session.channel, &why),
    }
}

/// The role `start` asks for, if it is the one named on the command line,
/// is known, and is confined as it must be, with the descriptors counted.
fn check<'r>(
    start: &Start,
    name: &str,
    roles: &'r [Role],
    handed: &[OwnedFd],
) -> Result<&'r Role, String> {
    if start.protocol != PROTOCOL {
        return Err(format!(
            "the start is for protocol {}, and this helper speaks {PROTOCOL}",
            start.protocol
        ));
    }
    if start.role != name {
        return Err(format!(
            "it was started for the role {name:?}, and the start is for {:?}",
            start.role
        ));
    }
    let Some(role) = roles.iter().find(|r| r.name == name) else {
        return Err(format!("this helper has no role {name:?}"));
    };
    if start.confinement.kind() != role.kind {
        return Err(format!(
            "the role {name:?} is confined as {:?}, and the start asks for {:?}",
            role.kind,
            start.confinement.kind()
        ));
    }
    if usize::try_from(start.fds).ok() != Some(handed.len()) {
        return Err(format!(
            "the start counts {} descriptors, and {} came",
            start.fds,
            handed.len()
        ));
    }
    if role.kind == Kinds::WriteInto {
        let is_dir = handed
            .first()
            .and_then(|fd| rustix::fs::fstat(fd).ok())
            .is_some_and(|st| FileType::from_raw_mode(st.st_mode) == FileType::Directory);
        if !is_dir {
            return Err(
                "it writes into a directory, and the first descriptor isn't one".to_owned(),
            );
        }
    }
    Ok(role)
}

/// Sends `why` as the reason, and logs it. Always `Err`.
fn refuse(channel: &Channel, why: &str) -> Result<(), ()> {
    eprintln!("ordin-helper: {why}");
    let _ = channel.send(&Outcome::<Ready>::Failed(why.to_owned()), &[]);
    Err(())
}
