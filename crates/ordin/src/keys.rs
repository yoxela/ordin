// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! `ordin key generate`, `ordin key public` (ORD-313), and loading a
//! secret key to sign with.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use ordin_sign::{
    MAX_KEY_FILE_SIZE, PublicKey, PublicKeyFile, RolePublicKey, RolePublicKeyFile, SecretKey,
    SecretKeyFile, check_comment,
};
use zeroize::Zeroizing;

use crate::cli::{KeyGenerateArgs, KeyPublicArgs, KeyType};
use crate::files;
use crate::passphrase::{self, Passphrase};
use crate::token::{Tokens, uri_of};

/// The public key file beside a secret key file: its name with `.pub`.
#[must_use]
pub fn public_path(secret: &Path) -> PathBuf {
    let mut name = secret.as_os_str().to_owned();
    name.push(".pub");
    PathBuf::from(name)
}

/// Loads the secret key at `path`, asking for its passphrase on the
/// terminal if it is encrypted and no passphrase file is given.
pub fn load(path: &Path, passphrase_file: Option<&Path>) -> Result<SecretKey> {
    let shown = || path.display().to_string();
    let bytes = Zeroizing::new(files::read_secret(
        path,
        MAX_KEY_FILE_SIZE as u64,
        "a secret key file",
    )?);
    let file = SecretKeyFile::from_bytes(&bytes).with_context(shown)?;
    let passphrase: Option<Passphrase> = match (file.is_encrypted(), passphrase_file) {
        (true, Some(f)) => Some(passphrase::from_file(f)?),
        (true, None) => Some(passphrase::ask(
            &format!("Passphrase for {}: ", path.display()),
            false,
        )?),
        (false, Some(_)) => bail!(
            "{}: the secret key isn't encrypted, so it takes no --passphrase-file",
            path.display()
        ),
        (false, None) => None,
    };
    file.open(passphrase.as_ref().map(|p| p.as_slice()))
        .with_context(shown)
}

/// What `ordin key generate` made.
#[derive(Debug)]
pub struct Generated {
    /// The secret key file.
    pub secret: PathBuf,
    /// The public key file.
    pub public: PathBuf,
    /// The public key.
    pub key: PublicKey,
    /// Whether the secret key file is encrypted.
    pub encrypted: bool,
}

/// Runs `ordin key generate`.
///
/// # Errors
///
/// The comment isn't allowed, either file exists, no passphrase could be
/// had, or writing failed.
pub fn generate(args: &KeyGenerateArgs) -> Result<Generated> {
    let secret_path = args.name.clone();
    let public_path = public_path(&secret_path);
    for path in [&secret_path, &public_path] {
        if path.symlink_metadata().is_ok() {
            bail!(
                "{}: already exists; a key is never replaced",
                path.display()
            );
        }
    }
    let comment = args.comment.as_deref().unwrap_or("");
    // Check the comment before asking for anything.
    let key = SecretKey::generate()?;
    let public = PublicKeyFile::new(key.public_key(), comment)?;
    let passphrase: Option<Passphrase> = if args.no_passphrase {
        None
    } else if let Some(file) = &args.passphrase_file {
        Some(passphrase::from_file(file)?)
    } else {
        Some(passphrase::ask("Passphrase for the new key: ", true)?)
    };
    let sealed = SecretKeyFile::seal(&key, passphrase.as_ref().map(|p| p.as_slice()))?;
    files::write_new(&secret_path, &sealed.to_bytes(), 0o600)?;
    if let Err(e) = files::write_new(&public_path, public.to_text().as_bytes(), 0o644) {
        // Never leave a secret key without its public key.
        let _ = std::fs::remove_file(&secret_path);
        return Err(e);
    }
    Ok(Generated {
        secret: secret_path,
        public: public_path,
        key: public.key,
        encrypted: sealed.is_encrypted(),
    })
}

/// A key in a hardware token, and the public key file written for it.
#[derive(Debug)]
pub struct InToken {
    /// The key's URI, as Ordin writes it.
    pub uri: String,
    /// The public key file.
    pub public: PathBuf,
    /// The public key.
    pub key: RolePublicKey,
    /// Whether the key was made now.
    pub made: bool,
}

/// Refuses to write over `path`, before anything else is done.
fn not_there(path: &Path) -> Result<()> {
    if path.symlink_metadata().is_ok() {
        bail!(
            "{}: already exists; a key file is never replaced",
            path.display()
        );
    }
    Ok(())
}

/// The URI `spec`, which must be a `pkcs11:` one.
fn token_uri(spec: &str) -> Result<ordin_pkcs11::Uri> {
    uri_of(Path::new(spec))?.with_context(|| format!("{spec:?} isn't a pkcs11: URI"))
}

/// Writes the public key file of `key` at `path`.
fn write_public(path: &Path, key: RolePublicKey, comment: &str) -> Result<()> {
    let file = RolePublicKeyFile::new(key, comment)?;
    files::write_new(path, file.to_text().as_bytes(), 0o644)
}

/// Runs `ordin key generate --pkcs11`: the key pair is made in the token,
/// where its secret can never be let out, and its public key file is
/// written at NAME.
///
/// # Errors
///
/// The comment isn't allowed, the file exists, the URI or module is
/// refused, the PIN is refused, the token holds a key with the label or
/// ID already, or writing failed.
pub fn generate_in_token(args: &KeyGenerateArgs) -> Result<InToken> {
    let spec = args.pkcs11.as_deref().context("--pkcs11 is needed")?;
    let uri = token_uri(spec)?;
    not_there(&args.name)?;
    let comment = args.comment.as_deref().unwrap_or("");
    // Check the comment before the token is asked for anything.
    check_comment(comment)?;
    let tokens = Tokens::open(&args.token, true)?;
    let key = tokens.generate(&uri, args.key_type.unwrap_or(KeyType::Ed25519))?;
    write_public(&args.name, key, comment)?;
    Ok(InToken {
        uri: uri.to_string(),
        public: args.name.clone(),
        key,
        made: true,
    })
}

/// Runs `ordin key public`: the key in the token is found and checked as
/// signing with it would, and its public key file written.
///
/// # Errors
///
/// The comment isn't allowed, the file exists, the URI or module is
/// refused, the PIN is refused, the key isn't one Ordin signs with, or
/// writing failed.
pub fn public(args: &KeyPublicArgs) -> Result<InToken> {
    let uri = token_uri(&args.key)?;
    not_there(&args.out)?;
    let comment = args.comment.as_deref().unwrap_or("");
    check_comment(comment)?;
    let tokens = Tokens::open(&args.token, true)?;
    let key = tokens.key(&uri)?.public_key();
    write_public(&args.out, key, comment)?;
    Ok(InToken {
        uri: uri.to_string(),
        public: args.out.clone(),
        key,
        made: false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_public_key_file_is_named_after_the_secret_one() {
        assert_eq!(
            public_path(Path::new("dir/release")),
            PathBuf::from("dir/release.pub")
        );
        assert_eq!(public_path(Path::new("k.key")), PathBuf::from("k.key.pub"));
    }
}
