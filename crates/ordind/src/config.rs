// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! What the administrator wrote in `/etc/ordin/` (ORD-430): the host's
//! repositories, in `repository.toml`, and the files under `auth/` that
//! say what the repository is read with.
//!
//! Nothing here is believed for being there: the file is read only once
//! it, `/etc/ordin`, `/etc` and the root are found to belong to root and
//! to be writable by no one else. Each credential file is opened, never
//! read, once it and every directory between it and `/etc/ordin` pass the
//! same checks, and it is kept from everyone else too. Its descriptor goes
//! to the fetch helper that reads from the repository's own URL, and to
//! nothing else.

use std::os::fd::OwnedFd;
use std::path::{Component, Path};

use ordin_config::{AUTH_DIR, Login, MAX_SIZE, Repositories, Repository};
use ordin_helper_api::fetch;

use crate::beneath::{Dir, InputError, Kept, read_at_most};

/// The file's name beneath `/etc/ordin`.
const FILE: &str = "repository.toml";

/// `/etc/ordin`, beneath the root.
const ETC_ORDIN: [&str; 2] = ["etc", "ordin"];

/// `/etc/ordin`, opened and checked, with every directory above it.
fn etc_ordin(root: &Dir, me: u32) -> Result<Dir, InputError> {
    root.dirs(&ETC_ORDIN, me, Kept::Public)
}

/// The host's repositories, from `/etc/ordin/repository.toml` beneath
/// `root`, once the file and the directories above it are found safe.
pub fn repositories(root: &Dir, me: u32) -> Result<Repositories, InputError> {
    let dir = etc_ordin(root, me)?;
    let path = dir.at(FILE);
    let file = dir.file(FILE, me, Kept::Public)?;
    let bytes = read_at_most(&file, &path, MAX_SIZE)?;
    let text = String::from_utf8(bytes).map_err(|_| InputError::Invalid {
        path: path.clone(),
        why: "isn't UTF-8 text".to_owned(),
    })?;
    Repositories::parse(&text).map_err(|e| InputError::Invalid {
        path,
        why: e.to_string(),
    })
}

/// The directories of `path` beneath [`AUTH_DIR`], then the file's name:
/// `ordin-config` has checked that it is beneath it and has no `.` or `..`
/// in it, and it is checked again here.
fn beneath_auth(path: &Path) -> Result<(Vec<&str>, &str), InputError> {
    let refused = || InputError::Invalid {
        path: path.to_owned(),
        why: format!("isn't a file beneath {AUTH_DIR}"),
    };
    let rest = path.strip_prefix(AUTH_DIR).map_err(|_| refused())?;
    let mut names = Vec::new();
    for c in rest.components() {
        match c {
            Component::Normal(name) => names.push(name.to_str().ok_or_else(refused)?),
            _ => return Err(refused()),
        }
    }
    let file = names.pop().ok_or_else(refused)?;
    Ok((names, file))
}

/// Opens the secret at `path`, beneath `auth`, checking each directory
/// between them and the file itself.
fn secret(auth: &Dir, path: &Path, me: u32) -> Result<OwnedFd, InputError> {
    let (dirs, file) = beneath_auth(path)?;
    let below = if dirs.is_empty() {
        None
    } else {
        Some(auth.dirs(&dirs, me, Kept::Public)?)
    };
    let file = below
        .as_ref()
        .unwrap_or(auth)
        .file(file, me, Kept::Secret)?;
    Ok(OwnedFd::from(file))
}

/// What the fetch helper tells the repository's own URL, and the
/// descriptors of the files that hold it, in the order
/// [`fetch::Login`] names them; or nothing if the repository is read
/// without credentials.
pub fn login(
    root: &Dir,
    repository: &Repository,
    me: u32,
) -> Result<Option<(fetch::Login, Vec<OwnedFd>)>, InputError> {
    let Some(login) = &repository.login else {
        return Ok(None);
    };
    let auth = etc_ordin(root, me)?.dir("auth", me, Kept::Public)?;
    Ok(Some(match login {
        Login::Web { token, client } => {
            let mut fds = Vec::new();
            if let Some(token) = token {
                fds.push(secret(&auth, token, me)?);
            }
            if let Some((cert, key)) = client {
                fds.push(secret(&auth, cert, me)?);
                fds.push(secret(&auth, key, me)?);
            }
            let login = fetch::Login::Web {
                token: token.is_some(),
                client: client.is_some(),
            };
            (login, fds)
        }
        Login::Registry { user, password } => (
            fetch::Login::Registry { user: user.clone() },
            vec![secret(&auth, password, me)?],
        ),
    }))
}

#[cfg(test)]
mod tests;
