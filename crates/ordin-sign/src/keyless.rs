// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! Keyless signatures (ORD-141): sigstore bundles over a package.
//!
//! A CI job's OIDC identity gets a short-lived certificate from Fulcio, signs
//! the same message a plain key signs (`ordin-signature 1 package
//! blake3:<hex>`), and records the signature in the Rekor transparency log.
//! The bundle holds the certificate, the signature and the log's proof.
//!
//! Reading a bundle ([`Bundle::from_bytes`]) checks only what needs no trust
//! root: its format, that it signs this package's message, and who its
//! certificate names. Whether it verifies, against a trust root and a pinned
//! identity, is [`Bundle::verify`]'s question: it checks the certificate
//! chain at the logged time, the certificate's timestamp, the transparency
//! log's proof and the signature, through `sigstore-verify`. Nothing here
//! uses the network.

use ordin_core::Digest;
use ordin_core::json;
use sigstore_verify::types::bundle::{MediaType, SignatureContent, VerificationMaterialContent};
use sigstore_verify::types::{Bundle as SigstoreBundle, HashAlgorithm};
use sigstore_verify::{IdentityMatcher, VerificationPolicy, Verifier};

use crate::Error;
use crate::signature::message;

/// The media type of a keyless signature's layer in a `.ordin` file: a
/// sigstore bundle, format 0.3.
pub const BUNDLE_MEDIA_TYPE: &str = "application/vnd.dev.sigstore.bundle.v0.3+json";

/// The largest bundle read, in bytes. A bundle is about 5 KiB: a
/// certificate, a signature and a log entry with its proof.
pub const MAX_BUNDLE_SIZE: usize = 64 * 1024;

/// The longest identity or issuer a bundle may name, in bytes.
pub const MAX_IDENTITY: usize = 1024;

/// The largest trusted root read, in bytes.
pub const MAX_TRUSTED_ROOT_SIZE: usize = 1 << 20;

const WHAT: &str = "a sigstore bundle";

/// The certificate authorities, transparency logs and timestamp
/// authorities a bundle is checked against.
pub struct TrustedRoot(sigstore_verify::trust_root::TrustedRoot);

impl std::fmt::Debug for TrustedRoot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("TrustedRoot")
    }
}

impl TrustedRoot {
    /// Sigstore's public-good instance, as `sigstore-verify` embeds it.
    ///
    /// # Errors
    ///
    /// Returns an error if the embedded root can't be read, which only a
    /// broken build could cause.
    pub fn public_good() -> Result<Self, Error> {
        Self::from_json(sigstore_verify::trust_root::SIGSTORE_PRODUCTION_TRUSTED_ROOT.as_bytes())
    }

    /// A trusted root from its JSON, `trusted_root.json` as sigstore
    /// publishes it.
    ///
    /// # Errors
    ///
    /// Returns an error if it is larger than [`MAX_TRUSTED_ROOT_SIZE`], isn't
    /// UTF-8 or isn't a trusted root.
    pub fn from_json(bytes: &[u8]) -> Result<Self, Error> {
        const WHAT: &str = "a sigstore trusted root";
        if bytes.len() > MAX_TRUSTED_ROOT_SIZE {
            return Err(Error::TooLarge {
                what: WHAT,
                max: MAX_TRUSTED_ROOT_SIZE,
                len: bytes.len(),
            });
        }
        let text =
            std::str::from_utf8(bytes).map_err(|_| Error::malformed(WHAT, "it isn't UTF-8"))?;
        let root = sigstore_verify::trust_root::TrustedRoot::from_json(text)
            .map_err(|e| Error::malformed(WHAT, e.to_string()))?;
        // A root that can't make a verifier is no root.
        Verifier::new(&root).map_err(|e| Error::malformed(WHAT, e.to_string()))?;
        Ok(Self(root))
    }
}

/// A keyless signature over one package. Every value of this type was read
/// strictly and signs that package's message; [`Bundle::verify`] says
/// whether it verifies.
#[derive(Clone, Debug)]
pub struct Bundle {
    bytes: Vec<u8>,
    bundle: SigstoreBundle,
    identity: String,
    issuer: String,
    package: Digest,
}

impl PartialEq for Bundle {
    fn eq(&self, other: &Self) -> bool {
        self.bytes == other.bytes && self.package == other.package
    }
}

impl Eq for Bundle {}

impl Bundle {
    /// Reads a bundle over `package`.
    ///
    /// It must be at most [`MAX_BUNDLE_SIZE`] bytes of canonical JSON
    /// (RFC 8785), a sigstore bundle of format 0.3 holding a message
    /// signature (not a DSSE envelope) whose message digest is the SHA-256 of
    /// this package's message, and a Fulcio certificate that names an
    /// identity and an OIDC issuer.
    ///
    /// # Errors
    ///
    /// Returns an error saying which of these doesn't hold.
    pub fn from_bytes(bytes: &[u8], package: &Digest) -> Result<Self, Error> {
        if bytes.len() > MAX_BUNDLE_SIZE {
            return Err(Error::TooLarge {
                what: WHAT,
                max: MAX_BUNDLE_SIZE,
                len: bytes.len(),
            });
        }
        if package.algorithm() != ordin_core::Algorithm::Blake3 {
            return Err(Error::NotBlake3(package.to_string()));
        }
        let text =
            std::str::from_utf8(bytes).map_err(|_| Error::malformed(WHAT, "it isn't UTF-8"))?;
        let value = json::parse(text).map_err(|e| Error::malformed(WHAT, e.0))?;
        if json::canonical(&value) != text {
            return Err(Error::malformed(WHAT, "it isn't canonical JSON"));
        }
        let bundle =
            SigstoreBundle::from_json(text).map_err(|e| Error::malformed(WHAT, e.to_string()))?;
        if bundle.media_type() != MediaType::Bundle0_3 {
            return Err(Error::malformed(
                WHAT,
                format!("it is {}, not {BUNDLE_MEDIA_TYPE}", bundle.media_type()),
            ));
        }
        let SignatureContent::MessageSignature(signature) = &bundle.content else {
            return Err(Error::malformed(
                WHAT,
                "it holds a DSSE envelope; a package is signed with a message signature",
            ));
        };
        let expected = sigstore_verify::crypto::sha256(message(package).as_bytes());
        match &signature.message_digest {
            Some(d)
                if d.algorithm == HashAlgorithm::Sha2256
                    && d.digest.as_bytes() == expected.as_bytes() => {}
            Some(_) => return Err(Error::BundleFor(package.to_string())),
            None => return Err(Error::malformed(WHAT, "it has no message digest")),
        }
        let VerificationMaterialContent::Certificate(certificate) =
            &bundle.verification_material.content
        else {
            return Err(Error::malformed(
                WHAT,
                "it has no single Fulcio certificate; keyless signatures have one",
            ));
        };
        let info = sigstore_verify::crypto::x509::parse_certificate_info(&certificate.raw_bytes)
            .map_err(|e| Error::malformed(WHAT, format!("its certificate: {e}")))?;
        let identity = info
            .identity
            .map(|i| i.as_str().to_owned())
            .ok_or_else(|| Error::malformed(WHAT, "its certificate names no identity"))?;
        let issuer = info
            .issuer
            .ok_or_else(|| Error::malformed(WHAT, "its certificate names no OIDC issuer"))?;
        for (what, text) in [("identity", &identity), ("issuer", &issuer)] {
            if text.is_empty() || text.len() > MAX_IDENTITY || text.chars().any(char::is_control) {
                return Err(Error::malformed(
                    WHAT,
                    format!(
                        "its certificate's {what} is empty, longer than {MAX_IDENTITY} bytes or has a control character"
                    ),
                ));
            }
        }
        Ok(Self {
            bytes: bytes.to_vec(),
            bundle,
            identity,
            issuer,
            package: *package,
        })
    }

    /// The bundle's bytes, exactly as read or made.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        self.bytes.clone()
    }

    /// The identity its certificate names: for a CI job, the workflow that
    /// ran, such as
    /// `https://github.com/org/repo/.github/workflows/release.yml@refs/tags/v1.0`.
    /// Not yet verified.
    #[must_use]
    pub fn identity(&self) -> &str {
        &self.identity
    }

    /// The OIDC issuer its certificate names, such as
    /// `https://token.actions.githubusercontent.com`. Not yet verified.
    #[must_use]
    pub fn issuer(&self) -> &str {
        &self.issuer
    }

    /// The package it signs.
    #[must_use]
    pub fn package(&self) -> Digest {
        self.package
    }

    /// Verifies the bundle against `root`: the certificate chain at the time
    /// the log recorded, the transparency log's proof, the certificate's
    /// timestamp, and the signature over this package's message. With `pin`,
    /// the certificate must also name exactly that identity and issuer.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Unverified`] saying what failed.
    pub fn verify(&self, root: &TrustedRoot, pin: Option<&Pin>) -> Result<(), Error> {
        let policy = match pin {
            Some(pin) => VerificationPolicy::new(
                IdentityMatcher::Exact(pin.identity.clone()),
                pin.issuer.clone(),
            ),
            None => VerificationPolicy::any_identity(),
        };
        let unverified = |reason: String| Error::Unverified {
            identity: self.identity.clone(),
            reason,
        };
        let verifier = Verifier::new(&root.0).map_err(|e| unverified(e.to_string()))?;
        let result = verifier
            .verify(message(&self.package).as_bytes(), &self.bundle, &policy)
            .map_err(|e| unverified(e.to_string()))?;
        // The library checks these; a result without them is refused all
        // the same, so a change in its defaults can't weaken Ordin's.
        if !(result.certificate_verified() && result.tlog_verified() && result.sct_verified()) {
            return Err(unverified(
                "its certificate chain, timestamp or transparency log entry wasn't checked"
                    .to_owned(),
            ));
        }
        if pin.is_some() && !result.identity_policy_checked() {
            return Err(unverified("its identity wasn't checked".to_owned()));
        }
        Ok(())
    }
}

/// An identity a keyless signature must come from: the certificate's
/// subject and the OIDC issuer that vouched for it, both matched exactly.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pin {
    /// The identity, such as a workflow URL.
    pub identity: String,
    /// The OIDC issuer.
    pub issuer: String,
}
