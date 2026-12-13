// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};

use super::*;
use crate::Error;

fn run<F: std::future::Future>(f: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap()
        .block_on(f)
}

/// A P-256 key held elsewhere, as a token holds one; `lie` makes it sign
/// something else, and `fail` makes it refuse.
#[derive(Debug)]
struct Held {
    pair: EcdsaKeyPair,
    lie: bool,
    fail: bool,
}

impl Held {
    fn new() -> Self {
        Self {
            pair: EcdsaKeyPair::generate(&ECDSA_P256_SHA256_ASN1_SIGNING).unwrap(),
            lie: false,
            fail: false,
        }
    }
}

impl MetadataSigner for Held {
    fn public_key(&self) -> RolePublicKey {
        RolePublicKey::P256(P256PublicKey::from_sec1(self.pair.public_key().as_ref()).unwrap())
    }

    fn sign(&self, signed: &[u8]) -> Result<Vec<u8>, String> {
        if self.fail {
            return Err("the token is gone".into());
        }
        let message = if self.lie { b"{\"other\":1}" } else { signed };
        let sig = self.pair.sign(&SystemRandom::new(), message).unwrap();
        Ok(sig.as_ref().to_vec())
    }
}

#[test]
fn a_role_key_shows_only_its_public_key() {
    let secret = SecretKey::generate().unwrap();
    let public = secret.public_key();
    let key = RoleKey::new(secret);
    assert_eq!(
        format!("{key:?}"),
        format!("RoleKey(SecretKey(for {public}))")
    );
    assert_eq!(key.public_key(), RolePublicKey::Ed25519(public));
    assert_eq!(key.tuf_key(), tuf_public(&public));
    let held = Held::new();
    let shown = format!("RoleKey({held:?})");
    let key = RoleKey::elsewhere(Box::new(held));
    assert_eq!(format!("{key:?}"), shown);
}

#[test]
fn a_role_key_is_never_written_and_signs_only_metadata() {
    let key = RoleKey::new(SecretKey::generate().unwrap());
    let e = run(KeySource::write(&key, "secret", "id")).unwrap_err();
    assert_eq!(e.to_string(), "an Ordin role key is never written by tough");
    let signer = run(key.as_sign()).unwrap();
    assert_eq!(signer.tuf_key(), key.tuf_key());
    let rng = SystemRandom::new();
    let sig = run(signer.sign(b"{}", &rng)).unwrap();
    assert_eq!(sig.len(), 64);
    assert!(key.public_key().verifies_tuf(b"{}", &sig));
    let e = run(signer.sign(b"ordin-signature 1", &rng)).unwrap_err();
    assert_eq!(
        e.to_string(),
        "only TUF metadata, a JSON object, can be signed this way"
    );
}

#[test]
fn a_key_held_elsewhere_signs_only_metadata_and_is_checked() {
    let key = RoleKey::elsewhere(Box::new(Held::new()));
    let RolePublicKey::P256(public) = key.public_key() else {
        unreachable!()
    };
    assert_eq!(key.tuf_key(), tuf_p256(&public));
    let rng = SystemRandom::new();
    let signer = run(key.as_sign()).unwrap();
    let sig = run(signer.sign(b"{\"a\":1}", &rng)).unwrap();
    assert!(key.public_key().verifies_tuf(b"{\"a\":1}", &sig));
    assert_eq!(
        key.sign_metadata(b"ordin-signature 1"),
        Err(Error::Keys(
            "only TUF metadata, a JSON object, can be signed this way".into()
        ))
    );
    assert_eq!(
        key.sign_metadata(b""),
        Err(Error::Keys(
            "only TUF metadata, a JSON object, can be signed this way".into()
        ))
    );
    let liar = RoleKey::elsewhere(Box::new(Held {
        lie: true,
        ..Held::new()
    }));
    assert_eq!(
        liar.sign_metadata(b"{}"),
        Err(Error::Keys(format!(
            "the signature by {} doesn't verify against its public key",
            liar.public_key()
        )))
    );
    let gone = RoleKey::elsewhere(Box::new(Held {
        fail: true,
        ..Held::new()
    }));
    assert_eq!(
        gone.sign_metadata(b"{}"),
        Err(Error::Keys("the token is gone".into()))
    );
}

#[test]
fn an_online_role_needs_an_ed25519_key() {
    let secret = SecretKey::generate().unwrap();
    let public = secret.public_key();
    assert_eq!(RoleKey::new(secret).ed25519("index"), Ok(public));
    let held = RoleKey::elsewhere(Box::new(Held::new()));
    assert_eq!(
        held.ed25519("snapshot"),
        Err(Error::Keys(format!(
            "the snapshot key {} is ECDSA P-256; an online role's key is Ed25519",
            held.public_key()
        )))
    );
}

#[test]
fn a_p256_key_is_recorded_as_tuf_says() {
    let held = Held::new();
    let RolePublicKey::P256(public) = held.public_key() else {
        unreachable!()
    };
    let json = serde_json::to_value(tuf_role_public(&RolePublicKey::P256(public))).unwrap();
    assert_eq!(json["keytype"], "ecdsa");
    assert_eq!(json["scheme"], "ecdsa-sha2-nistp256");
    let pem = json["keyval"]["public"].as_str().unwrap();
    assert!(pem.starts_with("-----BEGIN PUBLIC KEY-----\n"), "{pem}");
    assert!(
        pem.trim_end().ends_with("-----END PUBLIC KEY-----"),
        "{pem}"
    );
    assert_eq!(json.as_object().unwrap().len(), 3);
    // What `tough` reads back is the same key, with the same ID.
    let written = tuf_p256(&public);
    let read: Key = serde_json::from_value(json).unwrap();
    assert_eq!(read, written);
    assert_eq!(read.key_id().unwrap(), written.key_id().unwrap());
    let Key::Ecdsa { keyval, .. } = read else {
        unreachable!()
    };
    assert_eq!(keyval.public.as_ref(), public.uncompressed());
}
