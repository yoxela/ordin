// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! `ordin sign`: adds a signature to a package, or replaces the key's
//! own, without changing anything else. With `--sigstore`, the signature
//! is keyless: a sigstore bundle made with the CI job's OIDC identity,
//! which replaces that identity's own.

use std::fs::OpenOptions;
use std::io::{self, BufReader, BufWriter, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use ordin_archive::Reader;
use ordin_core::Digest;
use ordin_keyless::{Email, Token};
use ordin_sign::{Bundle, PublicKey, Signature, message};
use tempfile::NamedTempFile;
use zeroize::Zeroizing;

use crate::cli::SignArgs;
use crate::{files, keys};

/// The largest identity token file read, in bytes. A GitHub Actions token
/// is about 1 KiB.
pub const MAX_TOKEN_FILE_SIZE: u64 = 16 * 1024;

/// Who signed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum By {
    /// A plain key.
    Key(PublicKey),
    /// A sigstore identity.
    Identity {
        /// The identity its certificate names.
        identity: String,
        /// The OIDC issuer.
        issuer: String,
    },
}

/// What `ordin sign` did.
#[derive(Debug)]
pub struct Signed {
    /// The file written.
    pub file: PathBuf,
    /// The package's identity, which signing never changes.
    pub package: Digest,
    /// The new image manifest's digest.
    pub image: Digest,
    /// Who signed.
    pub by: By,
    /// Whether it replaced that key's or identity's own signature.
    pub replaced: bool,
    /// Every key the package is now signed by.
    pub signatures: Vec<PublicKey>,
    /// Every sigstore identity and issuer the package is now signed by.
    pub bundles: Vec<(String, String)>,
}

/// Makes the temporary file a signed package is written to, in `dir`, as
/// `tempfile` would: under a name nothing has yet (`O_EXCL`, so an
/// existing file or symlink is never opened), readable and writable by its
/// owner only, and removed if it is dropped. It is opened here, and not by
/// `tempfile`, because `tempfile` adds the temporary file's full path to
/// the system's error, and the error is about the output named.
fn temp_file_in(dir: &Path) -> io::Result<NamedTempFile> {
    tempfile::Builder::new()
        .prefix(".ordin-")
        .suffix(".tmp")
        .make_in(dir, |path| {
            OpenOptions::new()
                .read(true)
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(path)
        })
}

/// Writes `out` from a temporary file in its directory, so a failure
/// leaves the old file as it was, and syncs the rename.
pub(crate) fn replace(out: &Path, write: impl FnOnce(&mut dyn Write) -> Result<()>) -> Result<()> {
    let shown = || out.display().to_string();
    let dir = match out.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
        _ => PathBuf::from("."),
    };
    let temp = temp_file_in(&dir).with_context(shown)?;
    let mut writer = BufWriter::new(temp.as_file());
    write(&mut writer)?;
    writer.flush().with_context(shown)?;
    drop(writer);
    temp.as_file()
        .set_permissions(std::fs::Permissions::from_mode(0o644))
        .with_context(shown)?;
    temp.as_file().sync_all().with_context(shown)?;
    temp.persist(out).map_err(|e| e.error).with_context(shown)?;
    std::fs::File::open(&dir)
        .and_then(|d| d.sync_all())
        .with_context(shown)?;
    Ok(())
}

/// The identity token `--identity-token-file` names, or the CI
/// environment's.
fn token(args: &SignArgs) -> Result<Token> {
    let Some(path) = &args.identity_token_file else {
        return Ok(Token::Ambient);
    };
    let bytes = Zeroizing::new(files::read_secret(
        path,
        MAX_TOKEN_FILE_SIZE,
        "an identity token file",
    )?);
    let text = std::str::from_utf8(&bytes)
        .map_err(|_| anyhow::anyhow!("{}: an identity token is text", path.display()))?;
    Ok(Token::Jwt(text.trim().to_owned()))
}

/// Signs `package` keylessly and puts the bundle among `bundles`,
/// replacing the identity's own. Returns who signed and whether it
/// replaced one.
fn sign_keyless(args: &SignArgs, package: Digest, bundles: &mut Vec<Bundle>) -> Result<(By, bool)> {
    let email = if args.publish_email {
        Email::Publish
    } else {
        Email::Refuse
    };
    let signed = ordin_keyless::sign(message(&package).as_bytes(), &token(args)?, email)?;
    // Read back as any bundle in a package is read.
    let bundle =
        Bundle::from_bytes(&signed.bundle, &package).context("the bundle sigstore made")?;
    let by = By::Identity {
        identity: bundle.identity().to_owned(),
        issuer: bundle.issuer().to_owned(),
    };
    let replaced = add_bundle(bundles, bundle);
    Ok((by, replaced))
}

/// Puts `bundle` among `bundles`, in place of one by the same identity and
/// issuer. Returns whether it replaced one.
fn add_bundle(bundles: &mut Vec<Bundle>, bundle: Bundle) -> bool {
    let before = bundles.len();
    bundles.retain(|b| (b.identity(), b.issuer()) != (bundle.identity(), bundle.issuer()));
    let replaced = bundles.len() != before;
    bundles.push(bundle);
    replaced
}

/// Runs `ordin sign`.
///
/// # Errors
///
/// The key can't be loaded, or no identity token is found or it is
/// refused, the file isn't a package, sigstore fails, or writing failed.
pub fn run(args: &SignArgs) -> Result<Signed> {
    let key = match &args.key {
        Some(path) => Some(keys::load(path, args.passphrase_file.as_deref())?),
        None => None,
    };
    let shown = || args.file.display().to_string();
    let file = files::open_regular(&args.file, "not a regular file")?;
    let mut reader = Reader::open(BufReader::new(file)).with_context(shown)?;
    let package = reader.package();
    let mut signatures: Vec<Signature> = reader.signatures().to_vec();
    let mut bundles: Vec<Bundle> = reader.bundles().to_vec();
    let (by, replaced) = match &key {
        Some(key) => {
            let public = key.public_key();
            signatures.retain(|s| s.key() != public);
            let replaced = signatures.len() != reader.signatures().len();
            signatures.push(key.sign(&package)?);
            (By::Key(public), replaced)
        }
        None => sign_keyless(args, package, &mut bundles)?,
    };
    signatures.sort_by_key(Signature::key);
    bundles.sort_by(|a, b| (a.identity(), a.issuer()).cmp(&(b.identity(), b.issuer())));
    let out = args.out.clone().unwrap_or_else(|| args.file.clone());
    let mut image = package;
    replace(&out, |w| {
        image = ordin_archive::rewrite(&mut reader, &signatures, &bundles, &mut &mut *w)
            .with_context(|| out.display().to_string())?
            .image;
        Ok(())
    })?;
    Ok(Signed {
        file: out,
        package,
        image,
        by,
        replaced,
        signatures: signatures.iter().map(Signature::key).collect(),
        bundles: bundles
            .iter()
            .map(|b| (b.identity().to_owned(), b.issuer().to_owned()))
            .collect(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_bundle_replaces_its_identitys_own() {
        let package: Digest = include_str!("../../ordin-sign/tests/data/keyless/package")
            .trim()
            .parse()
            .unwrap();
        let bundle = Bundle::from_bytes(
            include_bytes!("../../ordin-sign/tests/data/keyless/bundle.json"),
            &package,
        )
        .unwrap();
        let mut bundles = Vec::new();
        assert!(!add_bundle(&mut bundles, bundle.clone()));
        assert!(add_bundle(&mut bundles, bundle.clone()));
        assert_eq!(bundles, [bundle]);
    }

    #[test]
    fn the_temporary_file_is_new_and_private() {
        let dir = tempfile::tempdir().unwrap();
        let temp = temp_file_in(dir.path()).unwrap();
        let name = temp.path().file_name().unwrap().to_str().unwrap();
        assert!(
            name.starts_with(".ordin-") && name.ends_with(".tmp"),
            "{name}"
        );
        assert_eq!(temp.path().parent().unwrap(), dir.path());
        let mode = temp.as_file().metadata().unwrap().permissions().mode();
        assert_eq!(mode & 0o7777, 0o600);
        let path = temp.path().to_path_buf();
        drop(temp);
        assert!(!path.exists());
        // The system's error, as it was.
        let e = temp_file_in(&dir.path().join("missing")).unwrap_err();
        assert_eq!(e.to_string(), "No such file or directory (os error 2)");
    }
}
