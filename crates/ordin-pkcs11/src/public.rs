// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! A token's public key, from the curve and point it gives: read strictly,
//! as what a device says about itself is outside input too.

use ordin_sign::{P256PublicKey, PublicKey, RolePublicKey};

/// The kinds of key a token may hold for Ordin.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// Ed25519, by PKCS#11's EdDSA.
    Ed25519,
    /// ECDSA on NIST P-256.
    P256,
}

/// The DER of Ed25519's object identifier, 1.3.101.112, as `CKA_EC_PARAMS`.
pub(crate) const ED25519_OID: &[u8] = &[0x06, 0x03, 0x2b, 0x65, 0x70];

/// The DER of the printable string `edwards25519`, which PKCS#11 3.0 also
/// allows for an Ed25519 key's `CKA_EC_PARAMS`.
const ED25519_NAME: &[u8] = b"\x13\x0cedwards25519";

/// The DER of P-256's object identifier, 1.2.840.10045.3.1.7.
pub(crate) const P256_OID: &[u8] = &[0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];

/// The bytes of `point`, a `CKA_EC_POINT` of `len` bytes: a DER octet
/// string of them, as PKCS#11 says, or the bytes alone, as some tokens
/// give them.
fn unwrapped(point: &[u8], len: usize) -> Option<&[u8]> {
    if point.len() == len {
        return Some(point);
    }
    match point {
        [0x04, n, rest @ ..] if usize::from(*n) == len && rest.len() == len => Some(rest),
        _ => None,
    }
}

/// The public key a token gives for a key of `kind`, by its curve
/// (`CKA_EC_PARAMS`) and point (`CKA_EC_POINT`).
///
/// # Errors
///
/// Why the bytes aren't a key of `kind` as PKCS#11 describes one.
pub fn public_of(kind: Kind, params: &[u8], point: &[u8]) -> Result<RolePublicKey, String> {
    match kind {
        Kind::Ed25519 => {
            if params != ED25519_OID && params != ED25519_NAME {
                return Err("its EdDSA key isn't on edwards25519".into());
            }
            let bytes: [u8; 32] = unwrapped(point, 32)
                .and_then(|b| b.try_into().ok())
                .ok_or("its Ed25519 public key isn't 32 bytes")?;
            PublicKey::from_bytes(&bytes)
                .map(RolePublicKey::Ed25519)
                .map_err(|e| e.to_string())
        }
        Kind::P256 => {
            if params != P256_OID {
                return Err("its EC key isn't on P-256".into());
            }
            let bytes =
                unwrapped(point, 65).ok_or("its P-256 public key isn't an uncompressed point")?;
            P256PublicKey::from_sec1(bytes)
                .map(RolePublicKey::P256)
                .map_err(|e| e.to_string())
        }
    }
}

#[cfg(test)]
mod tests {
    use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};
    use ordin_sign::SecretKey;

    use super::*;

    #[test]
    fn an_ed25519_key_is_read_wrapped_or_not() {
        let key = SecretKey::generate().unwrap().public_key();
        let raw = key.to_bytes();
        let wrapped = [&[0x04, 0x20][..], &raw].concat();
        for params in [ED25519_OID, ED25519_NAME] {
            for point in [&raw[..], &wrapped] {
                assert_eq!(public_of(Kind::Ed25519, params, point), Ok(key.into()));
            }
        }
    }

    #[test]
    fn a_p256_key_is_read_wrapped_or_not() {
        let pair = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap();
        let raw = pair.public_key().as_ref().to_vec();
        let key = P256PublicKey::from_sec1(&raw).unwrap();
        let wrapped = [&[0x04, 0x41][..], &raw].concat();
        for point in [&raw[..], &wrapped] {
            assert_eq!(public_of(Kind::P256, P256_OID, point), Ok(key.into()));
        }
    }

    #[test]
    fn what_isnt_a_key_of_its_kind_is_refused() {
        let ed = SecretKey::generate().unwrap().public_key().to_bytes();
        let pair = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap();
        let p = pair.public_key().as_ref().to_vec();
        let compressed = P256PublicKey::from_sec1(&p).unwrap().compressed();
        let not_ed = "its EdDSA key isn't on edwards25519";
        let not_p = "its EC key isn't on P-256";
        let ed_len = "its Ed25519 public key isn't 32 bytes";
        let p_len = "its P-256 public key isn't an uncompressed point";
        let cases: Vec<(Kind, &[u8], Vec<u8>, String)> = vec![
            (Kind::Ed25519, P256_OID, ed.to_vec(), not_ed.into()),
            (Kind::Ed25519, b"", ed.to_vec(), not_ed.into()),
            (
                Kind::Ed25519,
                b"\x13\x0aed25519abc",
                ed.to_vec(),
                not_ed.into(),
            ),
            (Kind::P256, ED25519_OID, p.clone(), not_p.into()),
            (
                Kind::P256,
                b"\x06\x05\x2b\x81\x04\x00\x22",
                p.clone(),
                not_p.into(),
            ),
            (Kind::Ed25519, ED25519_OID, ed[..31].to_vec(), ed_len.into()),
            (
                Kind::Ed25519,
                ED25519_OID,
                [&[0x04, 0x20][..], &ed[..31]].concat(),
                ed_len.into(),
            ),
            (
                Kind::Ed25519,
                ED25519_OID,
                [&[0x04, 0x1f][..], &ed].concat(),
                ed_len.into(),
            ),
            (
                Kind::Ed25519,
                ED25519_OID,
                [&[0x03, 0x20][..], &ed].concat(),
                ed_len.into(),
            ),
            (
                Kind::Ed25519,
                ED25519_OID,
                [&[0x04, 0x20][..], &ed, &[0]].concat(),
                ed_len.into(),
            ),
            (Kind::P256, P256_OID, compressed.to_vec(), p_len.into()),
            (
                Kind::P256,
                P256_OID,
                [&[0x04, 0x21][..], &compressed].concat(),
                p_len.into(),
            ),
            (Kind::P256, P256_OID, p[..64].to_vec(), p_len.into()),
            (
                Kind::P256,
                P256_OID,
                [&[0x04, 0x40][..], &p].concat(),
                p_len.into(),
            ),
            (
                Kind::Ed25519,
                ED25519_OID,
                vec![0; 32],
                format!(
                    "ed25519:{} isn't a usable Ed25519 public key",
                    "00".repeat(32)
                ),
            ),
            (
                Kind::P256,
                P256_OID,
                [&[4u8][..], &[0; 64]].concat(),
                format!(
                    "04{} isn't a usable ECDSA P-256 public key",
                    "00".repeat(64)
                ),
            ),
        ];
        for (kind, params, point, why) in cases {
            assert_eq!(
                public_of(kind, params, &point),
                Err(why),
                "{kind:?} {point:02x?}"
            );
        }
    }
}
