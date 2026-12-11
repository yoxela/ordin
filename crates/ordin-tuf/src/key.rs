// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! A role's key: an Ordin Ed25519 secret key, as `tough` signs with it.

use std::collections::HashMap;
use std::fmt;
use std::sync::Arc;

use aws_lc_rs::rand::SecureRandom;
use ordin_sign::{PublicKey, SecretKey};
use tough::async_trait;
use tough::key_source::KeySource;
use tough::schema::decoded::Decoded;
use tough::schema::key::{Ed25519Key, Ed25519Scheme, Key};
use tough::sign::Sign;

/// Boxed errors, as `tough`'s traits return them.
type Boxed = Box<dyn std::error::Error + Send + Sync + 'static>;

/// One role's key. Ordin's own secret key signs, through
/// [`SecretKey::sign_tuf`], so only TUF metadata can be signed with it.
#[derive(Clone)]
pub struct RoleKey(Arc<SecretKey>);

impl RoleKey {
    /// The role key for `secret`.
    #[must_use]
    pub fn new(secret: SecretKey) -> Self {
        Self(Arc::new(secret))
    }

    /// The public key, as TUF records it.
    #[must_use]
    pub fn tuf_key(&self) -> Key {
        tuf_public(&self.0.public_key())
    }

    /// The public key.
    #[must_use]
    pub fn public_key(&self) -> PublicKey {
        self.0.public_key()
    }

    /// Signs `signed`, the canonical form of TUF metadata.
    pub(crate) fn sign_metadata(&self, signed: &[u8]) -> Result<[u8; 64], crate::Error> {
        self.0
            .sign_tuf(signed)
            .map_err(|e| crate::Error::Keys(e.to_string()))
    }
}

/// `key`, as TUF records it.
#[must_use]
pub fn tuf_public(key: &PublicKey) -> Key {
    Key::Ed25519 {
        keyval: Ed25519Key {
            public: Decoded::from(key.to_bytes().to_vec()),
            _extra: HashMap::new(),
        },
        scheme: Ed25519Scheme::Ed25519,
        _extra: HashMap::new(),
    }
}

impl fmt::Debug for RoleKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "RoleKey({:?})", self.0)
    }
}

#[async_trait]
impl KeySource for RoleKey {
    async fn as_sign(&self) -> Result<Box<dyn Sign>, Boxed> {
        Ok(Box::new(self.clone()))
    }

    async fn write(&self, _value: &str, _key_id_hex: &str) -> Result<(), Boxed> {
        Err("an Ordin role key is never written by tough".into())
    }
}

#[async_trait]
impl Sign for RoleKey {
    fn tuf_key(&self) -> Key {
        RoleKey::tuf_key(self)
    }

    async fn sign(&self, msg: &[u8], _rng: &(dyn SecureRandom + Sync)) -> Result<Vec<u8>, Boxed> {
        Ok(self.0.sign_tuf(msg)?.to_vec())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run<F: std::future::Future>(f: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(f)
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
    }

    #[test]
    fn a_role_key_is_never_written_and_signs_only_metadata() {
        let key = RoleKey::new(SecretKey::generate().unwrap());
        let e = run(KeySource::write(&key, "secret", "id")).unwrap_err();
        assert_eq!(e.to_string(), "an Ordin role key is never written by tough");
        let signer = run(key.as_sign()).unwrap();
        assert_eq!(signer.tuf_key(), key.tuf_key());
        let rng = aws_lc_rs::rand::SystemRandom::new();
        assert_eq!(run(signer.sign(b"{}", &rng)).unwrap().len(), 64);
        let e = run(signer.sign(b"ordin-signature 1", &rng)).unwrap_err();
        assert_eq!(
            e.to_string(),
            "only TUF metadata, a JSON object, can be signed this way"
        );
    }
}
