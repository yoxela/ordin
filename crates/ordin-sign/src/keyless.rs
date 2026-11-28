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
        name("identity", &identity)?;
        name("issuer", &issuer)?;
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
        if !all_checked(
            result.certificate_verified(),
            result.tlog_verified(),
            result.sct_verified(),
        ) {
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

/// Refuses a certificate's identity or issuer that is empty, longer than
/// [`MAX_IDENTITY`] bytes or has a control character: it is shown and
/// written in annotations.
fn name(what: &str, text: &str) -> Result<(), Error> {
    if text.is_empty() || text.len() > MAX_IDENTITY || text.chars().any(char::is_control) {
        return Err(Error::malformed(
            WHAT,
            format!(
                "its certificate's {what} is empty, longer than {MAX_IDENTITY} bytes or has a control character"
            ),
        ));
    }
    Ok(())
}

/// Whether verification checked the certificate chain, the transparency
/// log and the certificate's timestamp, all three.
fn all_checked(certificate: bool, tlog: bool, sct: bool) -> bool {
    certificate && tlog && sct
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

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::*;

    /// A bundle made by this repository's CI `sigstore` job: the workflow
    /// signing a test package, recorded in Sigstore's public Rekor log.
    const BUNDLE: &[u8] = include_bytes!("../tests/data/keyless/bundle.json");
    const PACKAGE: &str = include_str!("../tests/data/keyless/package");
    const IDENTITY: &str =
        "https://github.com/yoxela/ordin/.github/workflows/ci.yml@refs/pull/45/merge";
    const ISSUER: &str = "https://token.actions.githubusercontent.com";

    fn package() -> Digest {
        PACKAGE.trim().parse().unwrap()
    }

    fn bundle() -> Bundle {
        Bundle::from_bytes(BUNDLE, &package()).unwrap()
    }

    fn root() -> TrustedRoot {
        TrustedRoot::public_good().unwrap()
    }

    fn pin(identity: &str, issuer: &str) -> Pin {
        Pin {
            identity: identity.to_owned(),
            issuer: issuer.to_owned(),
        }
    }

    /// The bundle with `edit` applied, as canonical JSON.
    fn edited(edit: impl FnOnce(&mut Value)) -> Vec<u8> {
        let mut v: Value = serde_json::from_slice(BUNDLE).unwrap();
        edit(&mut v);
        let text = serde_json::to_string(&v).unwrap();
        json::canonical(&json::parse(&text).unwrap()).into_bytes()
    }

    fn refused(bytes: &[u8]) -> String {
        Bundle::from_bytes(bytes, &package())
            .unwrap_err()
            .to_string()
    }

    #[test]
    fn a_ci_bundle_reads_and_verifies_against_its_own_identity_only() {
        let b = bundle();
        assert_eq!(b.identity(), IDENTITY);
        assert_eq!(b.issuer(), ISSUER);
        assert_eq!(b.package(), package());
        assert_eq!(b.to_bytes(), BUNDLE);
        assert_eq!(b, bundle());
        let root = root();
        b.verify(&root, None).unwrap();
        b.verify(&root, Some(&pin(IDENTITY, ISSUER))).unwrap();
        for (identity, issuer) in [
            (format!("{IDENTITY}x"), ISSUER.to_owned()),
            (IDENTITY.replace("pull/45", "pull/46"), ISSUER.to_owned()),
            (IDENTITY.to_owned(), format!("{ISSUER}/")),
            (
                "https://github.com/yoxela/ordin".to_owned(),
                ISSUER.to_owned(),
            ),
        ] {
            let e = b.verify(&root, Some(&pin(&identity, &issuer))).unwrap_err();
            assert!(
                matches!(&e, Error::Unverified { identity: i, .. } if i == IDENTITY),
                "{identity} {issuer}: {e:?}"
            );
            assert!(e.to_string().starts_with(&format!(
                "the sigstore signature by {IDENTITY} doesn't verify: "
            )));
        }
    }

    #[test]
    fn a_bundle_is_bound_to_its_package() {
        let other: Digest =
            "blake3:0000000000000000000000000000000000000000000000000000000000000000"
                .parse()
                .unwrap();
        assert_eq!(
            Bundle::from_bytes(BUNDLE, &other).unwrap_err(),
            Error::BundleFor(other.to_string())
        );
        let sha: Digest = "sha256:0000000000000000000000000000000000000000000000000000000000000000"
            .parse()
            .unwrap();
        assert!(matches!(
            Bundle::from_bytes(BUNDLE, &sha),
            Err(Error::NotBlake3(_))
        ));
        // Its digest made another algorithm's: refused as another package's.
        let sha384 =
            edited(|v| v["messageSignature"]["messageDigest"]["algorithm"] = json!("SHA2_384"));
        assert_eq!(
            refused(&sha384),
            Error::BundleFor(package().to_string()).to_string()
        );
        let none = edited(|v| {
            v["messageSignature"]
                .as_object_mut()
                .unwrap()
                .remove("messageDigest");
        });
        assert_eq!(
            refused(&none),
            "a sigstore bundle: it has no message digest"
        );
    }

    #[test]
    fn a_tampered_signature_doesnt_verify() {
        let tampered = edited(|v| {
            let sig = v["messageSignature"]["signature"].as_str().unwrap();
            let mut chars: Vec<char> = sig.chars().collect();
            chars[10] = if chars[10] == 'A' { 'B' } else { 'A' };
            v["messageSignature"]["signature"] = json!(chars.into_iter().collect::<String>());
        });
        let b = Bundle::from_bytes(&tampered, &package()).unwrap();
        // Another bundle over the same package is another bundle.
        assert_ne!(b, bundle());
        assert!(matches!(
            b.verify(&root(), None),
            Err(Error::Unverified { .. })
        ));
        // Nor against another trusted root.
        let staging = TrustedRoot::from_json(
            sigstore_verify::trust_root::SIGSTORE_STAGING_TRUSTED_ROOT.as_bytes(),
        )
        .unwrap();
        assert!(matches!(
            bundle().verify(&staging, None),
            Err(Error::Unverified { .. })
        ));
    }

    #[test]
    fn only_a_strict_message_signature_bundle_is_read() {
        assert_eq!(
            refused(&vec![b' '; MAX_BUNDLE_SIZE + 1]),
            format!(
                "a sigstore bundle is at most {MAX_BUNDLE_SIZE} bytes; this one is {}",
                MAX_BUNDLE_SIZE + 1
            )
        );
        // Exactly the limit is read, and refused for what it is.
        assert!(!refused(&vec![b' '; MAX_BUNDLE_SIZE]).contains("at most"));
        assert_eq!(refused(&[0xff]), "a sigstore bundle: it isn't UTF-8");
        assert!(refused(b"{").starts_with("a sigstore bundle: "));
        let pretty =
            serde_json::to_vec_pretty(&serde_json::from_slice::<Value>(BUNDLE).unwrap()).unwrap();
        assert_eq!(
            refused(&pretty),
            "a sigstore bundle: it isn't canonical JSON"
        );
        assert!(refused(b"{}").starts_with("a sigstore bundle: "));
        let v02 = edited(|v| {
            v["mediaType"] = json!("application/vnd.dev.sigstore.bundle+json;version=0.2")
        });
        assert_eq!(
            refused(&v02),
            "a sigstore bundle: it is application/vnd.dev.sigstore.bundle+json;version=0.2, not application/vnd.dev.sigstore.bundle.v0.3+json"
        );
        let dsse = edited(|v| {
            let o = v.as_object_mut().unwrap();
            o.remove("messageSignature");
            o.insert(
                "dsseEnvelope".to_owned(),
                json!({"payload": "e30=", "payloadType": "application/vnd.in-toto+json", "signatures": [{"sig": "AAAA", "keyid": ""}]}),
            );
        });
        assert_eq!(
            refused(&dsse),
            "a sigstore bundle: it holds a DSSE envelope; a package is signed with a message signature"
        );
        let key = edited(|v| {
            let m = v["verificationMaterial"].as_object_mut().unwrap();
            m.remove("certificate");
            m.insert("publicKey".to_owned(), json!({"hint": "a key"}));
        });
        assert_eq!(
            refused(&key),
            "a sigstore bundle: it has no single Fulcio certificate; keyless signatures have one"
        );
        let bad_cert =
            edited(|v| v["verificationMaterial"]["certificate"]["rawBytes"] = json!("AAAA"));
        assert!(
            refused(&bad_cert).starts_with("a sigstore bundle: its certificate: "),
            "{}",
            refused(&bad_cert)
        );
    }

    #[test]
    fn identities_and_issuers_are_short_plain_text() {
        assert!(name("identity", "https://example.org/x").is_ok());
        assert!(name("issuer", &"x".repeat(MAX_IDENTITY)).is_ok());
        for bad in [
            String::new(),
            "x".repeat(MAX_IDENTITY + 1),
            "a\u{1b}b".to_owned(),
        ] {
            assert_eq!(
                name("issuer", &bad).unwrap_err().to_string(),
                format!(
                    "a sigstore bundle: its certificate's issuer is empty, longer than {MAX_IDENTITY} bytes or has a control character"
                )
            );
        }
    }

    #[test]
    fn verification_needs_all_three_checks() {
        assert!(all_checked(true, true, true));
        for (c, t, s) in [
            (false, true, true),
            (true, false, true),
            (true, true, false),
            (false, false, false),
        ] {
            assert!(!all_checked(c, t, s), "{c} {t} {s}");
        }
    }

    #[test]
    fn trusted_roots_are_read_strictly() {
        assert_eq!(format!("{:?}", root()), "TrustedRoot");
        assert_eq!(
            TrustedRoot::from_json(&vec![b' '; MAX_TRUSTED_ROOT_SIZE + 1])
                .unwrap_err()
                .to_string(),
            format!(
                "a sigstore trusted root is at most {MAX_TRUSTED_ROOT_SIZE} bytes; this one is {}",
                MAX_TRUSTED_ROOT_SIZE + 1
            )
        );
        // Exactly the limit is read, and refused for what it is.
        assert!(
            !TrustedRoot::from_json(&vec![b' '; MAX_TRUSTED_ROOT_SIZE])
                .unwrap_err()
                .to_string()
                .contains("at most")
        );
        assert_eq!(
            TrustedRoot::from_json(&[0xff]).unwrap_err().to_string(),
            "a sigstore trusted root: it isn't UTF-8"
        );
        for bad in [&b"{"[..], b"{}", b"[]"] {
            assert!(
                TrustedRoot::from_json(bad)
                    .unwrap_err()
                    .to_string()
                    .starts_with("a sigstore trusted root: "),
                "{}",
                String::from_utf8_lossy(bad)
            );
        }
    }
}
