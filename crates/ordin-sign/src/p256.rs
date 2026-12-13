// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! ECDSA P-256 public keys, for the `root` and `targets` keys a hardware
//! token holds that can't hold Ed25519 (ORD-313), and the keys TUF
//! metadata may list for those roles. Ordin never makes or keeps a P-256
//! secret key itself.

use std::fmt;
use std::str::FromStr;

use aws_lc_rs::digest::{SHA256, digest};
use aws_lc_rs::encoding::{AsDer, PublicKeyX509Der};
use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_ASN1, ECDSA_P256_SHA256_FIXED, ParsedPublicKey, UnparsedPublicKey,
};

use crate::error::Error;
use crate::hex;
use crate::key::PublicKey;

/// The prefix of a P-256 public key's text form.
pub const P256_PREFIX: &str = "ecdsa-p256:";

/// The DER of a P-256 SubjectPublicKeyInfo, up to the point: the
/// `id-ecPublicKey` algorithm with the `prime256v1` curve, and a bit
/// string of 66 bytes, an uncompressed point after no unused bits.
const SPKI_HEAD: [u8; 26] = [
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
    0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
];

/// An ECDSA public key on NIST P-256. It is a point on the curve, other
/// than the point at infinity; its text form is `ecdsa-p256:` and the 33
/// bytes of its compressed point in 66 lowercase hex digits.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct P256PublicKey([u8; 65]);

impl P256PublicKey {
    /// The key from its point, in SEC 1's compressed (33 bytes) or
    /// uncompressed (65 bytes) form.
    ///
    /// # Errors
    ///
    /// The bytes aren't a point on the curve in either form.
    pub fn from_sec1(bytes: &[u8]) -> Result<Self, Error> {
        let bad = || Error::BadP256Key(hex::encode(bytes));
        if !matches!(
            (bytes.len(), bytes.first()),
            (33, Some(2 | 3)) | (65, Some(4))
        ) {
            return Err(bad());
        }
        let parsed = ParsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, bytes).map_err(|_| bad())?;
        let spki = AsDer::<PublicKeyX509Der>::as_der(&parsed).map_err(|_| bad())?;
        let point = spki
            .as_ref()
            .strip_prefix(&SPKI_HEAD)
            .and_then(|p| <[u8; 65]>::try_from(p).ok())
            .ok_or_else(bad)?;
        // The uncompressed form read back must be the one given.
        if bytes.len() == 65 && bytes != point {
            return Err(bad());
        }
        Ok(Self(point))
    }

    /// The uncompressed point: `04`, then X and Y.
    #[must_use]
    pub fn uncompressed(&self) -> [u8; 65] {
        self.0
    }

    /// The compressed point: `02` or `03` for Y's parity, then X.
    #[must_use]
    pub fn compressed(&self) -> [u8; 33] {
        let mut out = [0u8; 33];
        let odd = self.0[64] & 1;
        out[0] = 2 + odd;
        out[1..].copy_from_slice(&self.0[1..33]);
        out
    }

    /// The DER of the key's SubjectPublicKeyInfo, as PEM wraps it.
    #[must_use]
    pub fn spki_der(&self) -> Vec<u8> {
        let mut out = SPKI_HEAD.to_vec();
        out.extend_from_slice(&self.0);
        out
    }

    /// Whether `der` is this key's ECDSA signature, DER-encoded, of the
    /// SHA-256 digest of `message`, as TUF's `ecdsa-sha2-nistp256` scheme
    /// signs.
    #[must_use]
    pub fn verifies(&self, message: &[u8], der: &[u8]) -> bool {
        UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, &self.0)
            .verify(message, der)
            .is_ok()
    }

    /// Whether `fixed`, the 32 bytes of r and then the 32 of s, is this
    /// key's signature of the SHA-256 digest of `message`.
    #[must_use]
    pub fn verifies_fixed(&self, message: &[u8], fixed: &[u8; 64]) -> bool {
        UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, &self.0)
            .verify(message, fixed)
            .is_ok()
    }
}

impl fmt::Display for P256PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{P256_PREFIX}{}", hex::encode(&self.compressed()))
    }
}

impl fmt::Debug for P256PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "P256PublicKey({self})")
    }
}

impl FromStr for P256PublicKey {
    type Err = Error;

    fn from_str(text: &str) -> Result<Self, Error> {
        let bytes = text
            .strip_prefix(P256_PREFIX)
            .and_then(hex::decode::<33>)
            .ok_or_else(|| {
                Error::malformed(
                    "a public key",
                    format!("{text:?} isn't ecdsa-p256: and 66 lowercase hex digits"),
                )
            })?;
        Self::from_sec1(&bytes)
    }
}

/// An ECDSA signature as r and s, 32 bytes each, in the DER that TUF's
/// `ecdsa-sha2-nistp256` scheme records: a sequence of two positive
/// integers, each in its fewest bytes. `None` if r or s is 0, which no
/// signature has.
#[must_use]
pub fn p256_der_signature(fixed: &[u8; 64]) -> Option<Vec<u8>> {
    let (r, s) = fixed.split_at(32);
    let r = der_integer(r)?;
    let s = der_integer(s)?;
    let mut out = Vec::with_capacity(2 + r.len() + s.len());
    out.push(0x30);
    out.push(u8::try_from(r.len() + s.len()).ok()?);
    out.extend_from_slice(&r);
    out.extend_from_slice(&s);
    Some(out)
}

/// A positive integer of at most 32 big-endian bytes, as DER: tag, length
/// and the fewest bytes, with a leading zero if the first has its top bit
/// set.
fn der_integer(bytes: &[u8]) -> Option<Vec<u8>> {
    let start = bytes.iter().position(|&b| b != 0)?;
    let value = &bytes[start..];
    let pad = value[0] & 0x80 != 0;
    let mut out = Vec::with_capacity(3 + value.len());
    out.push(0x02);
    out.push(u8::try_from(value.len() + usize::from(pad)).ok()?);
    if pad {
        out.push(0);
    }
    out.extend_from_slice(value);
    Some(out)
}

/// A key that may sign TUF metadata for `root` or `targets`: Ed25519, as
/// every Ordin key is, or ECDSA P-256, which only a hardware token holds.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum RolePublicKey {
    /// Ed25519.
    Ed25519(PublicKey),
    /// ECDSA P-256.
    P256(P256PublicKey),
}

impl RolePublicKey {
    /// Whether `signature` is this key's signature of `signed`, the
    /// canonical form of TUF metadata, by TUF's scheme for the key: the
    /// 64 bytes of Ed25519, or the DER of ECDSA over SHA-256.
    #[must_use]
    pub fn verifies_tuf(&self, signed: &[u8], signature: &[u8]) -> bool {
        match self {
            Self::Ed25519(key) => key.verifies_tuf(signed, signature),
            Self::P256(key) => key.verifies(signed, signature),
        }
    }
}

impl From<PublicKey> for RolePublicKey {
    fn from(key: PublicKey) -> Self {
        Self::Ed25519(key)
    }
}

impl From<P256PublicKey> for RolePublicKey {
    fn from(key: P256PublicKey) -> Self {
        Self::P256(key)
    }
}

impl fmt::Display for RolePublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ed25519(key) => key.fmt(f),
            Self::P256(key) => key.fmt(f),
        }
    }
}

impl fmt::Debug for RolePublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ed25519(key) => key.fmt(f),
            Self::P256(key) => key.fmt(f),
        }
    }
}

impl FromStr for RolePublicKey {
    type Err = Error;

    fn from_str(text: &str) -> Result<Self, Error> {
        if text.starts_with(P256_PREFIX) {
            text.parse().map(Self::P256)
        } else {
            text.parse().map(Self::Ed25519)
        }
    }
}

/// The SHA-256 digest of `message`, which a P-256 key signs.
#[must_use]
pub fn sha256(message: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(digest(&SHA256, message).as_ref());
    out
}

#[cfg(test)]
mod tests;
