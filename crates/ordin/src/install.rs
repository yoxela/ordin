// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! `ordin install --root DIR`: a first generation in an empty root, from a
//! directory of `.ordin` files (ORD-230).
//!
//! The packages are offered as `ordin resolve` offers them, and imported
//! only if trusted the same way. Owners in `/etc` are set when run as
//! root, and left to the caller otherwise: such a root is fine to look
//! at and test, but not to boot.

use std::path::PathBuf;

use anyhow::Result;
use ordin_core::json::{self, Value};
use ordin_install::{Error as InstallError, Installed, Options, Owners, Skipped, Verity, install};
use ordin_solve::Error as SolveError;

use crate::cli::{InstallArgs, VerityMode};
use crate::resolve::{Trusted, source};

/// What installing did.
#[derive(Debug)]
pub struct Install {
    /// The root.
    pub root: PathBuf,
    /// The directory read.
    pub from: PathBuf,
    /// How many packages it offered.
    pub offered: usize,
    /// The files left out, and why.
    pub skipped: Vec<Skipped>,
    /// What was installed, or why the request can't be met.
    pub outcome: Outcome,
}

/// An install, or why there is none.
#[derive(Debug)]
pub enum Outcome {
    /// Installed.
    Installed {
        /// What was installed.
        installed: Box<Installed>,
        /// Its lock in canonical JSON.
        lock: Value,
    },
    /// The request can't be met: the solver's explanation.
    Unsolvable(String),
}

/// Whose `/etc` owners to give: the packages' as root, else the caller's.
fn owners(root: bool) -> Owners {
    if root { Owners::Set } else { Owners::Leave }
}

/// An install done, with its lock in canonical JSON.
///
/// # Errors
///
/// The lock breaks a rule of its format.
pub fn done(installed: Installed) -> Result<Outcome> {
    let bytes = installed.lock.to_canonical_bytes()?;
    Ok(Outcome::Installed {
        lock: json::parse(std::str::from_utf8(&bytes)?)?,
        installed: Box::new(installed),
    })
}

/// Runs `ordin install`.
///
/// # Errors
///
/// A `--trust` file isn't a public key file, the `--trusted-root` file
/// isn't a trusted root, the directory can't be read, or the install
/// fails other than by finding the request can't be met.
pub fn run(args: &InstallArgs) -> Result<Install> {
    let trusted = Trusted::from_args(&args.request)?;
    let trust = trusted.trust();
    let (dir, request) = source(&args.request, &trust)?;
    let options = Options {
        verity: match args.verity {
            VerityMode::Require => Verity::Require,
            VerityMode::WhereSupported => Verity::WhereSupported,
        },
        owners: owners(rustix::process::geteuid().is_root()),
    };
    let outcome = match install(&args.root, &dir, &request, &trust, options) {
        Ok(installed) => done(installed)?,
        Err(InstallError::Solve(SolveError::Unsolvable(why))) => Outcome::Unsolvable(why),
        Err(e) => return Err(e.into()),
    };
    Ok(Install {
        root: args.root.clone(),
        from: args.request.from.clone(),
        offered: dir.packages().len(),
        skipped: dir.skipped().to_vec(),
        outcome,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_root_sets_owners() {
        assert_eq!(owners(true), Owners::Set);
        assert_eq!(owners(false), Owners::Leave);
    }
}
