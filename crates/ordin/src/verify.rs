// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! `ordin verify`: whether a package file is intact, and signed by a key
//! or a sigstore identity the caller trusts.
//!
//! Every byte is checked (see `ordin_archive::Reader::verify`), then each
//! signature's key against the keys given with `--trust`, and each keyless
//! signature against the trusted root and the identity and issuer given
//! with `--identity` and `--issuer`. Only a package signed by one of them
//! is trusted: with neither, nothing is.

use std::collections::BTreeSet;
use std::io::{BufReader, Read, Seek};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow};
use ordin_archive::{ReadError, ReadErrorKind, Reader, Verified};
use ordin_core::Digest;
use ordin_sign::{
    Bundle, MAX_KEY_FILE_SIZE, MAX_TRUSTED_ROOT_SIZE, Pin, PublicKey, PublicKeyFile, TrustedRoot,
};

use ordin_store::{Store, Verification, Verity};

use crate::cli::VerifyArgs;
use crate::files;

/// The exit code for a package that isn't intact.
pub const CORRUPT: u8 = 3;
/// The exit code for an intact package with no signature.
pub const UNSIGNED: u8 = 4;
/// The exit code for an intact package signed by no trusted key.
pub const UNTRUSTED: u8 = 5;

/// What a check of an intact package concluded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// A key given with `--trust` signed it.
    Trusted,
    /// Nobody signed it.
    Unsigned,
    /// It is signed, but by no key given with `--trust`.
    Untrusted,
}

impl Verdict {
    /// Its name in `--json` output.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Trusted => "trusted",
            Self::Unsigned => "unsigned",
            Self::Untrusted => "untrusted",
        }
    }

    /// The exit code it gives.
    #[must_use]
    pub fn exit_code(self) -> u8 {
        match self {
            Self::Trusted => 0,
            Self::Unsigned => UNSIGNED,
            Self::Untrusted => UNTRUSTED,
        }
    }
}

/// An intact package, and who signed it.
#[derive(Debug)]
pub struct Report {
    /// The file checked.
    pub file: PathBuf,
    /// The package's identity.
    pub package: Digest,
    /// The OCI image manifest's digest.
    pub image: Digest,
    /// What was checked.
    pub verified: Verified,
    /// Who signed, keys first and sorted, and whether each is trusted.
    pub signers: Vec<Signer>,
    /// Whether any `--trust` key or `--identity` was given.
    pub trust_given: bool,
}

/// One signer of a package.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Signer {
    /// A plain key.
    Key {
        /// The key.
        key: PublicKey,
        /// Whether it was given with `--trust`.
        trusted: bool,
    },
    /// A sigstore identity.
    Keyless {
        /// The identity its certificate names.
        identity: String,
        /// The OIDC issuer its certificate names.
        issuer: String,
        /// Why it doesn't verify against the trusted root, if it doesn't.
        failed: Option<String>,
        /// Whether it verifies and is the identity given with `--identity`
        /// and `--issuer`.
        trusted: bool,
    },
}

impl Signer {
    /// Whether it is trusted.
    #[must_use]
    pub fn trusted(&self) -> bool {
        match self {
            Self::Key { trusted, .. } | Self::Keyless { trusted, .. } => *trusted,
        }
    }
}

/// What a keyless signature is checked against.
pub struct Trust<'a> {
    /// The keys given with `--trust`.
    pub keys: &'a BTreeSet<PublicKey>,
    /// The identity given with `--identity` and `--issuer`.
    pub pin: Option<&'a Pin>,
    /// The trusted root.
    pub root: &'a TrustedRoot,
}

/// Checks a keyless signature against the root, and the pin if it names
/// the same identity and issuer.
fn keyless(bundle: &Bundle, trust: &Trust<'_>) -> Signer {
    let pin = trust
        .pin
        .filter(|p| p.identity == bundle.identity() && p.issuer == bundle.issuer());
    let failed = bundle.verify(trust.root, pin).err().map(|e| match e {
        ordin_sign::Error::Unverified { reason, .. } => reason,
        other => other.to_string(),
    });
    Signer::Keyless {
        identity: bundle.identity().to_owned(),
        issuer: bundle.issuer().to_owned(),
        trusted: pin.is_some() && failed.is_none(),
        failed,
    }
}

impl Report {
    /// The conclusion.
    #[must_use]
    pub fn verdict(&self) -> Verdict {
        verdict(&self.signers)
    }
}

/// The conclusion from the signers and whether each is trusted.
fn verdict(signers: &[Signer]) -> Verdict {
    if signers.iter().any(Signer::trusted) {
        Verdict::Trusted
    } else if signers.is_empty() {
        Verdict::Unsigned
    } else {
        Verdict::Untrusted
    }
}

/// What `ordin verify` found.
#[derive(Debug)]
pub enum Checked {
    /// Every byte is as it should be.
    Intact(Report),
    /// A part of the file isn't: the error names it.
    Corrupt(anyhow::Error),
}

/// Reads a public key file given with `--trust`.
pub(crate) fn trusted_key(path: &Path) -> Result<PublicKey> {
    let shown = || path.display().to_string();
    let bytes = files::read_small(path, MAX_KEY_FILE_SIZE as u64, "a public key file")?;
    Ok(PublicKeyFile::from_bytes(&bytes).with_context(shown)?.key)
}

/// Whether `e` says the file is damaged, rather than that it couldn't be
/// read.
pub fn is_corruption(e: &ReadError) -> bool {
    !matches!(e.kind(), ReadErrorKind::Io(_) | ReadErrorKind::Output(_))
}

/// The trusted root `--trusted-root` names, or Sigstore's public-good one.
pub(crate) fn trusted_root(path: Option<&Path>) -> Result<TrustedRoot> {
    match path {
        Some(path) => {
            let bytes = files::read_small(path, MAX_TRUSTED_ROOT_SIZE as u64, "a trusted root")?;
            TrustedRoot::from_json(&bytes).with_context(|| path.display().to_string())
        }
        None => Ok(TrustedRoot::public_good()?),
    }
}

/// Runs `ordin verify`.
///
/// # Errors
///
/// A `--trust` file isn't a public key file, the `--trusted-root` file
/// isn't a trusted root, or the package can't be opened or read. A package
/// that reads but is damaged is [`Checked::Corrupt`], not an error.
pub fn run(args: &VerifyArgs) -> Result<Checked> {
    let keys = args
        .trust
        .iter()
        .map(|p| trusted_key(p))
        .collect::<Result<BTreeSet<PublicKey>>>()?;
    let pin = match (&args.identity, &args.issuer) {
        (Some(identity), Some(issuer)) => Some(Pin {
            identity: identity.clone(),
            issuer: issuer.clone(),
        }),
        _ => None,
    };
    let root = trusted_root(args.trusted_root.as_deref())?;
    // clap requires a file unless --store, which doesn't come here.
    let path = args
        .file
        .as_deref()
        .ok_or_else(|| anyhow!("no package file given"))?;
    let file = files::open_regular(path, "not a regular file")?;
    let trust = Trust {
        keys: &keys,
        pin: pin.as_ref(),
        root: &root,
    };
    check(BufReader::new(file), path, &trust)
}

/// Runs `ordin verify --store`: the store's path, and what checking it
/// found.
///
/// # Errors
///
/// The store can't be opened, or can't be read at all. Damage in it is in
/// the result, not an error.
pub fn run_store(args: &VerifyArgs) -> Result<(PathBuf, Verification)> {
    let path = args
        .root
        .as_deref()
        .unwrap_or(Path::new("/"))
        .join(crate::gc::STORE);
    // Checking changes nothing, so it needs no fs-verity of its own.
    let store = Store::open(&path, Verity::WhereSupported)
        .with_context(|| format!("opening the store {}", path.display()))?;
    let found = store
        .verify()
        .with_context(|| format!("checking the store {}", path.display()))?;
    Ok((path, found))
}

/// Checks the package read from `input`, named `path`, against `trust`.
fn check(input: impl Read + Seek, path: &Path, trust: &Trust<'_>) -> Result<Checked> {
    let shown = path.display().to_string();
    let checked = Reader::open(input).and_then(|mut reader| {
        let verified = reader.verify()?;
        Ok((reader, verified))
    });
    let (reader, verified) = match checked {
        Ok(read) => read,
        Err(e) if is_corruption(&e) => {
            return Ok(Checked::Corrupt(
                anyhow!(e).context(format!("{shown} is corrupt")),
            ));
        }
        Err(e) => return Err(anyhow!(e).context(shown)),
    };
    let signers = reader
        .signatures()
        .iter()
        .map(|s| Signer::Key {
            key: s.key(),
            trusted: trust.keys.contains(&s.key()),
        })
        .chain(reader.bundles().iter().map(|b| keyless(b, trust)))
        .collect();
    Ok(Checked::Intact(Report {
        file: path.to_path_buf(),
        package: reader.package(),
        image: reader.image(),
        verified,
        signers,
        trust_given: !trust.keys.is_empty() || trust.pin.is_some(),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Input that can be sought but not read.
    struct Unreadable;

    impl Read for Unreadable {
        fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
            Err(std::io::Error::other("the disk is gone"))
        }
    }

    impl Seek for Unreadable {
        fn seek(&mut self, _: std::io::SeekFrom) -> std::io::Result<u64> {
            Ok(4096)
        }
    }

    #[test]
    fn a_read_failure_is_an_error_and_damage_is_corruption() {
        let keys = BTreeSet::new();
        let root = TrustedRoot::public_good().unwrap();
        let none = Trust {
            keys: &keys,
            pin: None,
            root: &root,
        };
        let e = check(Unreadable, Path::new("p.ordin"), &none).unwrap_err();
        assert_eq!(
            format!("{e:#}"),
            "p.ordin: the archive: reading the file: the disk is gone"
        );
        let damaged = std::io::Cursor::new(vec![1; 4096]);
        let Checked::Corrupt(e) = check(damaged, Path::new("p.ordin"), &none).unwrap() else {
            panic!("damaged bytes must be corrupt");
        };
        assert!(
            format!("{e:#}").starts_with("p.ordin is corrupt: the archive: "),
            "{e:#}"
        );
    }

    #[test]
    fn only_a_trusted_signer_makes_a_package_trusted() {
        let key = |trusted| Signer::Key {
            key: ordin_sign::SecretKey::generate().unwrap().public_key(),
            trusted,
        };
        let keyless = |trusted| Signer::Keyless {
            identity: "i".to_owned(),
            issuer: "u".to_owned(),
            failed: None,
            trusted,
        };
        assert_eq!(verdict(&[]), Verdict::Unsigned);
        assert_eq!(verdict(&[key(false)]), Verdict::Untrusted);
        assert_eq!(verdict(&[key(false), keyless(false)]), Verdict::Untrusted);
        assert_eq!(verdict(&[key(true)]), Verdict::Trusted);
        assert_eq!(verdict(&[key(false), key(true)]), Verdict::Trusted);
        assert_eq!(verdict(&[key(false), keyless(true)]), Verdict::Trusted);
        assert_eq!(
            [Verdict::Trusted, Verdict::Unsigned, Verdict::Untrusted].map(Verdict::exit_code),
            [0, 4, 5]
        );
        assert_eq!(
            [Verdict::Trusted, Verdict::Unsigned, Verdict::Untrusted].map(Verdict::name),
            ["trusted", "unsigned", "untrusted"]
        );
    }
}
