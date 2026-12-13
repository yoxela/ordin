// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! `ordin resolve`: what a request installs, from a directory of `.ordin`
//! files (ORD-212) or a remote repository (ORD-323).
//!
//! A repository's current snapshot is verified from the root `--repo-pin`
//! names, and its grants say whose packages are taken. Each package
//! chosen is checked as an install would check it.
//!
//! From a directory, only packages the caller trusts are offered to the
//! solver: signed by a key given with `--trust`, or by the sigstore
//! identity given with `--identity` and `--issuer`. Files that aren't
//! packages, or aren't trusted, are left out and reported. `--unchecked`
//! takes every intact package, signed or not.

use std::collections::BTreeSet;
use std::path::PathBuf;

use anyhow::{Context, Result, anyhow, bail};
use ordin_core::json::{self, Value};
use ordin_core::{Arch, Digest};
use ordin_fetch::Url;
use ordin_install::{Error as InstallError, LocalDir, Skipped, Source, Trust};
use ordin_plan::Lock;
use ordin_repo::{PassedOver, Snapshot, Stale};
use ordin_sign::{Pin, PublicKey, TrustedRoot};
use ordin_solve::{Error as SolveError, Request};

use crate::cli::{RequestArgs, ResolveArgs};
use crate::repo;
use crate::verify::{trusted_key, trusted_root};

/// The exit code for a request that can't be met.
pub const UNSOLVABLE: u8 = 6;

/// Where packages were taken from, and what was found there.
#[derive(Debug)]
pub enum Origin {
    /// A directory of `.ordin` files.
    Dir {
        /// The directory read.
        from: PathBuf,
        /// How many packages it offered.
        offered: usize,
        /// The files left out, and why.
        skipped: Vec<Skipped>,
    },
    /// A repository's snapshot.
    Repository(OfRepository),
}

/// The repository packages were taken from.
#[derive(Debug)]
pub struct OfRepository {
    /// Its URL.
    pub url: Url,
    /// The snapshot's name.
    pub snapshot: String,
    /// The SHA-256 digest of the snapshot's index file.
    pub index: Digest,
    /// How many packages the snapshot holds.
    pub packages: u64,
    /// The mirrors whose metadata couldn't be used.
    pub passed_over: Vec<PassedOver>,
    /// Each role whose metadata had expired.
    pub stale: Vec<Stale>,
    /// Whether packages that supplement the installed ones were wanted.
    /// The index can't be searched for them, so there are none.
    pub supplements: bool,
}

impl Origin {
    /// The warnings to give: each mirror passed over, metadata accepted
    /// although it had expired, and that supplements weren't looked for.
    #[must_use]
    pub fn warnings(&self) -> Vec<String> {
        let Self::Repository(r) = self else {
            return Vec::new();
        };
        let mut warnings = repo::warnings(&r.passed_over, &r.stale);
        if r.supplements {
            warnings.push(
                "packages that supplement the installed ones weren't looked for, as a repository's index doesn't list them yet; --no-recommends doesn't want them"
                    .to_owned(),
            );
        }
        warnings
    }
}

/// What resolving found.
#[derive(Debug)]
pub struct Resolution {
    /// Where the packages were taken from.
    pub origin: Origin,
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

/// Who `args` trusts: the keys, identities and trusted root to check
/// signatures with, or nobody's signature checked with `--unchecked`.
pub struct Trusted {
    keys: BTreeSet<PublicKey>,
    pins: Vec<Pin>,
    root: Option<TrustedRoot>,
}

impl Trusted {
    /// Reads what `args` names.
    ///
    /// # Errors
    ///
    /// A `--trust` file isn't a public key file, or the `--trusted-root`
    /// file isn't a trusted root.
    pub fn from_args(args: &RequestArgs) -> Result<Self> {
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
        Ok(Self { keys, pins, root })
    }

    /// The trust to open and import packages with.
    #[must_use]
    pub fn trust(&self) -> Trust<'_> {
        match &self.root {
            Some(root) => Trust::Signers {
                keys: &self.keys,
                pins: &self.pins,
                root,
            },
            None => Trust::Unchecked,
        }
    }
}

/// Opens where `args` say packages come from, and runs `run` with it and
/// the request. Returns what `run` did, and where that was.
///
/// # Errors
///
/// The machine isn't one Ordin supports and `--arch` isn't given; a file
/// `args` name can't be read or isn't what it must be; the directory can't
/// be read; the repository can't be reached or its current snapshot
/// doesn't verify; or `run` failed.
pub fn with_source<T>(
    args: &RequestArgs,
    run: impl FnOnce(&Source<'_>, &Request) -> Result<T>,
) -> Result<(Origin, T)> {
    let arch = match args.arch {
        Some(arch) => arch,
        None => machine(std::env::consts::ARCH)?,
    };
    let mut request = Request::new(arch, args.requires.clone());
    request.soft = !args.no_recommends;
    let of = &args.repository;
    match (&args.from, &of.repo, &of.repo_pin) {
        (Some(from), None, _) => {
            if repo::has_login(&of.login) {
                bail!("credentials are for a repository, which --repo gives");
            }
            let trusted = Trusted::from_args(args)?;
            let trust = trusted.trust();
            let dir = LocalDir::open(from, &trust)
                .with_context(|| format!("reading packages from {}", from.display()))?;
            let done = run(&Source::Dir(&dir, trust), &request)?;
            let origin = Origin::Dir {
                from: from.clone(),
                offered: dir.packages().len(),
                skipped: dir.skipped().to_vec(),
            };
            Ok((origin, done))
        }
        (None, Some(url), Some(pin)) => {
            let sigstore = trusted_root(args.trusted_root.as_deref())?;
            let remote = repo::remote(url, &of.mirrors, &of.login)?;
            let state = repo::State::at(of.state.as_deref())?;
            let snapshot = Snapshot::open(
                &remote,
                of.download_dir.as_deref(),
                state.path(),
                pin,
                repo::freshness(of.allow_stale),
                &sigstore,
            )?;
            let done = run(&Source::Repository(&snapshot), &request)?;
            let origin = Origin::Repository(OfRepository {
                url: url.clone(),
                snapshot: snapshot.name().to_owned(),
                index: snapshot.digest(),
                packages: snapshot.package_count(),
                passed_over: snapshot.passed_over().to_vec(),
                stale: snapshot.stale().to_vec(),
                supplements: request.soft,
            });
            Ok((origin, done))
        }
        // The command line allows only those two.
        _ => bail!("give --from, or --repo and --repo-pin"),
    }
}

/// A lock and its canonical JSON.
///
/// # Errors
///
/// The lock breaks a rule of its format.
pub fn resolved(lock: Lock) -> Result<Outcome> {
    let bytes = lock.to_canonical_bytes()?;
    let json = json::parse(std::str::from_utf8(&bytes)?)?;
    Ok(Outcome::Resolved { lock, json })
}

/// Runs `ordin resolve`.
///
/// # Errors
///
/// As [`with_source`]; or the solver fails other than by finding the
/// request can't be met; or a package chosen from a repository fails its
/// checks.
pub fn run(args: &ResolveArgs) -> Result<Resolution> {
    let (origin, outcome) = with_source(&args.request, |source, request| {
        match source.resolve(request) {
            Ok(resolution) => resolved(resolution.lock),
            Err(InstallError::Solve(SolveError::Unsolvable(why))) => Ok(Outcome::Unsolvable(why)),
            Err(e) => Err(e.into()),
        }
    })?;
    Ok(Resolution { origin, outcome })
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

    /// A repository read through a mirror that failed, with metadata that
    /// had expired.
    fn repository(supplements: bool) -> OfRepository {
        OfRepository {
            url: "https://a.example/".parse().unwrap(),
            snapshot: "20261212T120000Z".to_owned(),
            index: Digest::new(ordin_core::Algorithm::Sha256, [7; 32]),
            packages: 2,
            passed_over: vec![PassedOver {
                mirror: "https://b.example/".to_owned(),
                why: "it is down".to_owned(),
            }],
            stale: vec![Stale {
                role: "timestamp".to_owned(),
                expired: "2026-12-01T00:00:00Z".parse().unwrap(),
            }],
            supplements,
        }
    }

    #[test]
    fn a_repository_is_warned_about_and_a_directory_is_not() {
        let mirror = "the mirror https://b.example/ was passed over: it is down";
        let stale = "the timestamp metadata expired at 2026-12-01T00:00:00Z; it was accepted only because --allow-stale was given";
        assert_eq!(
            Origin::Repository(repository(false)).warnings(),
            [mirror, stale]
        );
        let warnings = Origin::Repository(repository(true)).warnings();
        assert_eq!(warnings.len(), 3);
        assert_eq!(warnings[..2], [mirror, stale]);
        assert!(warnings[2].starts_with("packages that supplement"));
        let dir = Origin::Dir {
            from: PathBuf::from("pkgs"),
            offered: 1,
            skipped: Vec::new(),
        };
        assert!(dir.warnings().is_empty());
    }

    #[test]
    fn a_repository_is_shown_with_its_mirrors_and_what_had_expired() {
        let resolution = Resolution {
            origin: Origin::Repository(repository(false)),
            outcome: Outcome::Unsolvable("no".to_owned()),
        };
        let index = "07".repeat(32);
        assert_eq!(
            crate::output::resolve_json(&resolution),
            format!(
                r#"{{"repository":{{"index":"sha256:{index}","packages":2,"passed_over":[{{"mirror":"https://b.example/","why":"it is down"}}],"snapshot":"20261212T120000Z","stale":[{{"expired":"2026-12-01T00:00:00Z","role":"timestamp"}}],"url":"https://a.example/"}},"skipped":[],"unsolvable":"no"}}"#
            )
        );
        assert_eq!(
            crate::output::resolve_text(&resolution).trim_end(),
            "from https://a.example/: snapshot 20261212T120000Z of 2 packages"
        );
    }

    #[test]
    fn expired_metadata_is_accepted_only_if_asked_for() {
        use ordin_repo::Freshness;
        assert!(matches!(repo::freshness(true), Freshness::AllowStale));
        assert!(matches!(repo::freshness(false), Freshness::Enforce));
    }
}
