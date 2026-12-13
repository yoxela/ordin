// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! Keys in hardware tokens (ORD-313): a key option that is a `pkcs11:` URI
//! names one, `--pkcs11-module` the module that reaches it, and the PIN is
//! asked for or read from `--pin-file`. Such a key signs as a role's key
//! without its secret ever leaving the token.

use std::fs::File;
use std::io::Read;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use ordin_pkcs11::{Kind, Module, SCHEME, TokenKey, Uri};
use ordin_repo::{MetadataSigner, RoleKey};
use ordin_sign::RolePublicKey;
use zeroize::Zeroizing;

use crate::cli::{KeyType, TokenArgs};
use crate::{files, passphrase};

/// The longest PIN file read, in bytes.
pub const MAX_PIN: u64 = 256;

/// The URI `spec` is, if it starts with `pkcs11:`. A file of such a name
/// is given as `./pkcs11:…`.
///
/// # Errors
///
/// It starts with `pkcs11:` but isn't a URI Ordin takes.
pub fn uri_of(spec: &Path) -> Result<Option<Uri>> {
    match spec.to_str() {
        Some(text) if text.starts_with(SCHEME) => Ok(Some(text.parse()?)),
        _ => Ok(None),
    }
}

/// The token behind the keys given as URIs: its module, loaded only if
/// one is, and where its PIN comes from.
pub struct Tokens {
    module: Option<Module>,
    pin_file: Option<PathBuf>,
}

impl Tokens {
    /// The token for keys `specs`: the module is loaded if any of them is
    /// a `pkcs11:` URI, and refused if none is, so no module is loaded
    /// that isn't needed.
    ///
    /// # Errors
    ///
    /// A URI is malformed, a URI is given without a module or a module
    /// without one, or the module can't be loaded.
    pub fn new<'a>(args: &TokenArgs, specs: impl IntoIterator<Item = &'a Path>) -> Result<Self> {
        let mut any = false;
        for spec in specs {
            any |= uri_of(spec)?.is_some();
        }
        Self::open(args, any)
    }

    /// The token for a command that needs one when `needed`.
    ///
    /// # Errors
    ///
    /// As [`Tokens::new`].
    pub fn open(args: &TokenArgs, needed: bool) -> Result<Self> {
        let module = match (&args.pkcs11_module, needed) {
            (Some(path), true) => Some(Module::load(path)?),
            (None, false) => None,
            (None, true) => bail!("a key is a pkcs11: URI, so --pkcs11-module is needed"),
            (Some(_), false) => {
                bail!("no key is a pkcs11: URI, so --pkcs11-module isn't needed")
            }
        };
        Ok(Self {
            module,
            pin_file: args.pin_file.clone(),
        })
    }

    fn module(&self) -> Result<&Module> {
        self.module
            .as_ref()
            .context("a key is a pkcs11: URI, so --pkcs11-module is needed")
    }

    /// The PIN of the token labelled `token`: from the PIN file, or asked
    /// for on the terminal.
    fn pin(&self, token: &str) -> std::result::Result<Zeroizing<String>, String> {
        let pin = match &self.pin_file {
            Some(path) => read_pin(path),
            None => passphrase::ask_pin(token).and_then(|p| {
                String::from_utf8(p.to_vec())
                    .map(Zeroizing::new)
                    .map_err(|_| anyhow::anyhow!("a PIN is UTF-8 text"))
            }),
        };
        pin.map_err(|e| format!("{e:#}"))
    }

    /// The key `uri` names, logged in to.
    ///
    /// # Errors
    ///
    /// No module was given, or the key can't be used: see
    /// [`Module::key`].
    pub fn key(&self, uri: &Uri) -> Result<TokenKey> {
        let module = self.module()?;
        Ok(module.key(uri, &mut |token: &str| self.pin(token))?)
    }

    /// The key `uri` names, as a role's key.
    ///
    /// # Errors
    ///
    /// As [`Tokens::key`].
    pub fn role_key(&self, uri: &Uri) -> Result<RoleKey> {
        Ok(RoleKey::elsewhere(Box::new(Held(self.key(uri)?))))
    }

    /// Makes a key pair of `kind` in the token, as `uri` says.
    ///
    /// # Errors
    ///
    /// No module was given, or the key couldn't be made: see
    /// [`Module::generate`].
    pub fn generate(&self, uri: &Uri, kind: KeyType) -> Result<RolePublicKey> {
        let kind = match kind {
            KeyType::Ed25519 => Kind::Ed25519,
            KeyType::P256 => Kind::P256,
        };
        let module = self.module()?;
        Ok(module.generate(uri, kind, &mut |token: &str| self.pin(token))?)
    }
}

/// A role's key in a token.
#[derive(Debug)]
struct Held(TokenKey);

impl MetadataSigner for Held {
    fn public_key(&self) -> RolePublicKey {
        self.0.public_key()
    }

    fn sign(&self, signed: &[u8]) -> std::result::Result<Vec<u8>, String> {
        self.0.sign(signed).map_err(|e| e.to_string())
    }
}

/// Reads a PIN from `path`: a regular file that belongs to root or to the
/// user who runs this, that nobody else may read or write, holding one
/// line of text, without one line break at the end.
fn read_pin(path: &Path) -> Result<Zeroizing<String>> {
    let shown = || path.display().to_string();
    let file = files::open_regular(path, "a PIN file must be a regular file")?;
    let about = file.metadata().with_context(shown)?;
    kept_secret(
        about.uid(),
        about.permissions().mode(),
        rustix::process::geteuid().as_raw(),
    )
    .with_context(shown)?;
    let bytes = read_at_most(&file, path)?;
    let text = String::from_utf8(bytes.to_vec())
        .map(Zeroizing::new)
        .map_err(|_| anyhow::anyhow!("{}: a PIN is UTF-8 text", path.display()))?;
    let line = text.strip_suffix('\n').unwrap_or(&text);
    let line = line.strip_suffix('\r').unwrap_or(line);
    if line.is_empty() || line.contains(char::is_control) {
        bail!("{}: a PIN is one line, and not empty", path.display());
    }
    Ok(Zeroizing::new(line.to_owned()))
}

fn read_at_most(file: &File, path: &Path) -> Result<Zeroizing<Vec<u8>>> {
    let mut bytes = Zeroizing::new(Vec::new());
    file.take(MAX_PIN + 1)
        .read_to_end(&mut bytes)
        .with_context(|| path.display().to_string())?;
    if bytes.len() as u64 > MAX_PIN {
        bail!("{}: a PIN file is at most {MAX_PIN} bytes", path.display());
    }
    Ok(bytes)
}

/// Whether a file of `owner` with `mode` is kept as a secret is: it
/// belongs to root or to `me`, and nobody else has any access to it.
fn kept_secret(owner: u32, mode: u32, me: u32) -> Result<()> {
    if owner != 0 && owner != me {
        bail!("a PIN file must belong to root or to the user who runs this, not to user {owner}");
    }
    let mode = mode & 0o7777;
    if mode & 0o077 != 0 {
        bail!("a PIN file must be readable by its owner only, not mode {mode:04o}");
    }
    Ok(())
}

#[cfg(test)]
mod tests;
