// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! `ordin resolve`: what a request installs, from a directory of `.ordin`
//! files (ORD-212).
//!
//! Only packages the caller trusts are offered to the solver: signed by a
//! key given with `--trust`, or by the sigstore identity given with
//! `--identity` and `--issuer`. Files that aren't packages, or aren't
//! trusted, are left out and reported. `--unchecked` takes every intact
//! package, signed or not.

use std::collections::BTreeSet;
use std::path::PathBuf;

use anyhow::{Context, Result, anyhow};
use ordin_core::Arch;
use ordin_core::json::{self, Value};
use ordin_install::{LocalDir, Skipped, Trust};
use ordin_plan::Lock;
use ordin_sign::{Pin, PublicKey};
use ordin_solve::{Error as SolveError, Request, solve};

use crate::cli::ResolveArgs;
use crate::verify::{trusted_key, trusted_root};

/// The exit code for a request that can't be met.
pub const UNSOLVABLE: u8 = 6;

/// What resolving found.
#[derive(Debug)]
pub struct Resolution {
    /// The directory read.
    pub from: PathBuf,
    /// How many packages it offered.
    pub offered: usize,
    /// The files left out, and why.
    pub skipped: Vec<Skipped>,
    /// The lock, or why the request can't be met.
    pub outcome: Outcome,
}

/// A lock, or why there is none.
#[derive(Debug)]
pub enum Outcome {
    /// The request is met.
    Resolved {
        /// The lock.
        lock: Lock,
        /// The lock in its canonical JSON.
        json: Value,
    },
    /// It can't be: the solver's explanation.
    Unsolvable(String),
}

/// The machine `arch` (as Rust names it) is, if Ordin supports it.
fn machine(arch: &str) -> Result<Arch> {
    match arch.parse() {
        Ok(Arch::Noarch) | Err(_) => Err(anyhow!(
            "this machine ({arch}) isn't one Ordin supports; give --arch"
        )),
        Ok(arch) => Ok(arch),
    }
}

/// Runs `ordin resolve`.
///
/// # Errors
///
/// A `--trust` file isn't a public key file, the `--trusted-root` file
/// isn't a trusted root, the directory can't be read, or the solver fails
/// other than by finding the request can't be met.
pub fn run(args: &ResolveArgs) -> Result<Resolution> {
    let arch = match args.arch {
        Some(arch) => arch,
        None => machine(std::env::consts::ARCH)?,
    };
    let keys = args
        .trust
        .iter()
        .map(|p| trusted_key(p))
        .collect::<Result<BTreeSet<PublicKey>>>()?;
    let pins: Vec<Pin> = match (&args.identity, &args.issuer) {
        (Some(identity), Some(issuer)) => vec![Pin {
            identity: identity.clone(),
            issuer: issuer.clone(),
        }],
        _ => Vec::new(),
    };
    let root = if args.unchecked {
        None
    } else {
        Some(trusted_root(args.trusted_root.as_deref())?)
    };
    let trust = match &root {
        Some(root) => Trust::Signers {
            keys: &keys,
            pins: &pins,
            root,
        },
        None => Trust::Unchecked,
    };
    let dir = LocalDir::open(&args.from, &trust)
        .with_context(|| format!("reading packages from {}", args.from.display()))?;
    let mut request = Request::new(arch, args.requires.clone());
    request.soft = !args.no_recommends;
    let outcome = match solve(&dir.candidates(0), &request) {
        Ok(lock) => {
            let bytes = lock.to_canonical_bytes()?;
            let json = json::parse(std::str::from_utf8(&bytes)?)?;
            Outcome::Resolved { lock, json }
        }
        Err(SolveError::Unsolvable(why)) => Outcome::Unsolvable(why),
        Err(e) => return Err(e.into()),
    };
    Ok(Resolution {
        from: args.from.clone(),
        offered: dir.packages().len(),
        skipped: dir.skipped().to_vec(),
        outcome,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_machine_must_be_one_ordin_supports() {
        assert_eq!(machine("x86_64").unwrap(), Arch::X86_64);
        assert_eq!(machine("aarch64").unwrap(), Arch::Aarch64);
        for other in ["riscv64", "noarch"] {
            assert_eq!(
                machine(other).unwrap_err().to_string(),
                format!("this machine ({other}) isn't one Ordin supports; give --arch")
            );
        }
    }
}
