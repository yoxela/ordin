// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 The Ordin Authors

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};

use super::*;
use crate::SecretKey;

fn pair() -> EcdsaKeyPair {
    EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap()
}

fn public(pair: &EcdsaKeyPair) -> P256PublicKey {
    P256PublicKey::from_sec1(pair.public_key().as_ref()).unwrap()
}

fn fixed(pair: &EcdsaKeyPair, message: &[u8]) -> [u8; 64] {
    let sig = pair.sign(&SystemRandom::new(), message).unwrap();
    sig.as_ref().try_into().unwrap()
}

#[test]
fn a_point_reads_compressed_or_not_and_writes_compressed() {
    for _ in 0..16 {
        let pair = pair();
        let key = public(&pair);
        assert_eq!(key.uncompressed().as_slice(), pair.public_key().as_ref());
        let compressed = key.compressed();
        assert_eq!(P256PublicKey::from_sec1(&compressed).unwrap(), key);
        let text = key.to_string();
        assert_eq!(text, format!("ecdsa-p256:{}", hex::encode(&compressed)));
        assert_eq!(text.len(), 11 + 66);
        assert_eq!(text.parse::<P256PublicKey>().unwrap(), key);
        assert_eq!(format!("{key:?}"), format!("P256PublicKey({text})"));
        let mut spki = SPKI_HEAD.to_vec();
        spki.extend_from_slice(&key.uncompressed());
        assert_eq!(key.spki_der(), spki);
    }
}

#[test]
fn both_parities_compress() {
    let mut seen = [false; 2];
    while seen != [true; 2] {
        let key = public(&pair());
        let odd = key.uncompressed()[64] & 1;
        assert_eq!(key.compressed()[0], 2 + odd);
        assert_eq!(P256PublicKey::from_sec1(&key.compressed()).unwrap(), key);
        seen[usize::from(odd)] = true;
    }
}

#[test]
fn what_isnt_a_point_is_refused() {
    let key = public(&pair());
    let mut off_curve = key.uncompressed();
    off_curve[64] ^= 1;
    let mut wrong_parity = key.compressed();
    wrong_parity[0] ^= 1;
    let mut x_too_large = [0xffu8; 33];
    x_too_large[0] = 2;
    let mut hybrid = key.uncompressed();
    hybrid[0] = 6 + (hybrid[64] & 1);
    let cases: Vec<Vec<u8>> = vec![
        Vec::new(),
        vec![0],
        off_curve.to_vec(),
        x_too_large.to_vec(),
        hybrid.to_vec(),
        key.uncompressed()[1..].to_vec(),
        key.compressed()[1..].to_vec(),
        [key.uncompressed().as_slice(), &[0]].concat(),
        {
            let mut c = key.compressed();
            c[0] = 4;
            c.to_vec()
        },
        {
            let mut u = key.uncompressed();
            u[0] = 2;
            u.to_vec()
        },
    ];
    for bytes in cases {
        assert_eq!(
            P256PublicKey::from_sec1(&bytes),
            Err(Error::BadP256Key(hex::encode(&bytes))),
            "{bytes:02x?}"
        );
    }
    // The other compressed point with this X is a different key, not an
    // error, unless X is off the curve.
    let other = P256PublicKey::from_sec1(&wrong_parity).unwrap();
    assert_ne!(other, key);
    assert_eq!(other.uncompressed()[1..33], key.uncompressed()[1..33]);
}

#[test]
fn a_text_form_is_strict() {
    let key = public(&pair()).to_string();
    let hex_part = &key[11..];
    for text in [
        String::new(),
        hex_part.to_owned(),
        format!("ecdsa-p256:{}", hex_part.to_uppercase()),
        format!("ECDSA-P256:{hex_part}"),
        format!("ecdsa-p256:{}", &hex_part[2..]),
        format!("ecdsa-p256:{hex_part}00"),
        format!(" {key}"),
        format!("{key}\n"),
        format!("ed25519:{hex_part}"),
    ] {
        let e = text.parse::<P256PublicKey>().unwrap_err();
        assert_eq!(
            e,
            Error::malformed(
                "a public key",
                format!("{text:?} isn't ecdsa-p256: and 66 lowercase hex digits")
            ),
            "{text:?}"
        );
    }
    let off = format!("ecdsa-p256:02{}", "ff".repeat(32));
    assert_eq!(
        off.parse::<P256PublicKey>(),
        Err(Error::BadP256Key(format!("02{}", "ff".repeat(32))))
    );
}

#[test]
fn a_signature_verifies_fixed_and_as_der() {
    let pair = pair();
    let key = public(&pair);
    let other = public(&self::pair());
    for message in [b"{}".as_slice(), b"{\"signed\":1}", &[b'{'; 1000]] {
        let sig = fixed(&pair, message);
        assert!(key.verifies_fixed(message, &sig));
        assert!(!other.verifies_fixed(message, &sig));
        assert!(!key.verifies_fixed(b"{\"other\":1}", &sig));
        let der = p256_der_signature(&sig).unwrap();
        assert!(key.verifies(message, &der));
        assert!(!other.verifies(message, &der));
        assert!(!key.verifies(b"{\"other\":1}", &der));
        assert!(!key.verifies(message, &sig));
        let role = RolePublicKey::from(key);
        assert!(role.verifies_tuf(message, &der));
        assert!(!role.verifies_tuf(message, &sig));
    }
}

#[test]
fn a_der_signature_uses_the_fewest_bytes() {
    let mut fixed = [0u8; 64];
    fixed[31] = 1;
    fixed[63] = 0x80;
    assert_eq!(
        p256_der_signature(&fixed).unwrap(),
        [0x30, 0x07, 0x02, 0x01, 0x01, 0x02, 0x02, 0x00, 0x80]
    );
    let mut fixed = [0xffu8; 64];
    fixed[32] = 0x7f;
    let der = p256_der_signature(&fixed).unwrap();
    assert_eq!(der[..5], [0x30, 0x45, 0x02, 0x21, 0x00]);
    assert_eq!(der[5..37], [0xff; 32]);
    assert_eq!(der[37..39], [0x02, 0x20]);
    assert_eq!(der[39], 0x7f);
    assert_eq!(der.len(), 2 + 0x45);
    let mut fixed = [0u8; 64];
    fixed[0] = 1;
    fixed[33] = 0x7f;
    let der = p256_der_signature(&fixed).unwrap();
    assert_eq!(der[..4], [0x30, 0x43, 0x02, 0x20]);
    assert_eq!(der[36..38], [0x02, 0x1f]);
    let mut zero_r = [0u8; 64];
    zero_r[63] = 1;
    assert_eq!(p256_der_signature(&zero_r), None);
    let mut zero_s = [0u8; 64];
    zero_s[0] = 1;
    assert_eq!(p256_der_signature(&zero_s), None);
}

#[test]
fn a_role_key_is_either_kind() {
    let secret = SecretKey::generate().unwrap();
    let ed = RolePublicKey::from(secret.public_key());
    let p = RolePublicKey::from(public(&pair()));
    for key in [ed, p] {
        assert_eq!(key.to_string().parse::<RolePublicKey>().unwrap(), key);
    }
    assert_eq!(format!("{ed:?}"), format!("{:?}", secret.public_key()));
    assert_eq!(format!("{ed}"), secret.public_key().to_string());
    let RolePublicKey::P256(inner) = p else {
        unreachable!()
    };
    assert_eq!(format!("{p:?}"), format!("{inner:?}"));
    assert!(ed < p);
    let sig = secret.sign_tuf(b"{}").unwrap();
    assert!(ed.verifies_tuf(b"{}", &sig));
    assert!(!ed.verifies_tuf(b"{ }", &sig));
    assert!(!ed.verifies_tuf(b"{}", &sig[..63]));
    assert!(!p.verifies_tuf(b"{}", &sig));
    assert!("ed25519:00".parse::<RolePublicKey>().is_err());
    assert!("ecdsa-p256:00".parse::<RolePublicKey>().is_err());
    assert!("rsa:00".parse::<RolePublicKey>().is_err());
}

#[test]
fn sha256_is_sha256() {
    assert_eq!(
        hex::encode(&sha256(b"abc")),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
}
