// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! A role's key: an Ordin Ed25519 secret key, or a key that signs where it
//! is kept, such as in a hardware token (ORD-313), as `tough` signs with
//! them.

use std::collections::HashMap;
use std::fmt;
use std::sync::Arc;

use aws_lc_rs::rand::SecureRandom;
use ordin_sign::{P256PublicKey, PublicKey, RolePublicKey, SecretKey};
use tough::async_trait;
use tough::key_source::KeySource;
use tough::schema::decoded::Decoded;
use tough::schema::key::{EcdsaKey, EcdsaScheme, Ed25519Key, Ed25519Scheme, Key};
use tough::sign::Sign;

/// Boxed errors, as `tough`'s traits return them.
type Boxed = Box<dyn std::error::Error + Send + Sync + 'static>;

/// A key that signs where it is kept and never shows its secret: a
/// hardware token's, through its PKCS#11 module.
pub trait MetadataSigner: fmt::Debug + Send + Sync {
    /// The public key.
    fn public_key(&self) -> RolePublicKey;

    /// The signature of `signed`, the canonical form of TUF metadata, by
    /// TUF's scheme for the key: the 64 bytes of Ed25519, or the DER of
    /// ECDSA P-256 over SHA-256.
    ///
    /// # Errors
    ///
    /// Why it couldn't sign.
    fn sign(&self, signed: &[u8]) -> Result<Vec<u8>, String>;
}

enum Signer {
    Secret(Box<SecretKey>),
    Elsewhere(Box<dyn MetadataSigner>),
}

/// One role's key. It signs only TUF metadata, a JSON object, so a
/// package signature can never be taken for one; and each signature a key
/// held elsewhere makes is checked against its public key before use.
#[derive(Clone)]
pub struct RoleKey(Arc<Signer>);

impl RoleKey {
    /// The role key for `secret`.
    #[must_use]
    pub fn new(secret: SecretKey) -> Self {
        Self(Arc::new(Signer::Secret(Box::new(secret))))
    }

    /// The role key that `signer` holds.
    #[must_use]
    pub fn elsewhere(signer: Box<dyn MetadataSigner>) -> Self {
        Self(Arc::new(Signer::Elsewhere(signer)))
    }

    /// The public key, as TUF records it.
    #[must_use]
    pub fn tuf_key(&self) -> Key {
        tuf_role_public(&self.public_key())
    }

    /// The public key.
    #[must_use]
    pub fn public_key(&self) -> RolePublicKey {
        match &*self.0 {
            Signer::Secret(secret) => RolePublicKey::Ed25519(secret.public_key()),
            Signer::Elsewhere(signer) => signer.public_key(),
        }
    }

    /// The Ed25519 public key, which an online role's key must have.
    pub(crate) fn ed25519(&self, role: &str) -> Result<PublicKey, crate::Error> {
        match self.public_key() {
            RolePublicKey::Ed25519(key) => Ok(key),
            RolePublicKey::P256(key) => Err(crate::Error::Keys(format!(
                "the {role} key {key} is ECDSA P-256; an online role's key is Ed25519"
            ))),
        }
    }

    /// Signs `signed`, the canonical form of TUF metadata.
    pub(crate) fn sign_metadata(&self, signed: &[u8]) -> Result<Vec<u8>, crate::Error> {
        let keys = |e: String| crate::Error::Keys(e);
        match &*self.0 {
            Signer::Secret(secret) => secret
                .sign_tuf(signed)
                .map(|sig| sig.to_vec())
                .map_err(|e| keys(e.to_string())),
            Signer::Elsewhere(signer) => {
                if signed.first() != Some(&b'{') {
                    return Err(keys(ordin_sign::Error::NotTuf.to_string()));
                }
                let public = signer.public_key();
                let sig = signer.sign(signed).map_err(keys)?;
                if !public.verifies_tuf(signed, &sig) {
                    return Err(keys(format!(
                        "the signature by {public} doesn't verify against its public key"
                    )));
                }
                Ok(sig)
            }
        }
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

/// A P-256 `key`, as TUF records it: key type `ecdsa`, scheme
/// `ecdsa-sha2-nistp256`, and the key as PEM.
#[must_use]
pub fn tuf_p256(key: &P256PublicKey) -> Key {
    Key::Ecdsa {
        keyval: EcdsaKey {
            public: Decoded::from(key.uncompressed().to_vec()),
            _extra: HashMap::new(),
        },
        scheme: EcdsaScheme::EcdsaSha2Nistp256,
        _extra: HashMap::new(),
    }
}

/// `key`, as TUF records it.
#[must_use]
pub fn tuf_role_public(key: &RolePublicKey) -> Key {
    match key {
        RolePublicKey::Ed25519(key) => tuf_public(key),
        RolePublicKey::P256(key) => tuf_p256(key),
    }
}

impl fmt::Debug for RoleKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &*self.0 {
            Signer::Secret(secret) => write!(f, "RoleKey({secret:?})"),
            Signer::Elsewhere(signer) => write!(f, "RoleKey({signer:?})"),
        }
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
        Ok(self.sign_metadata(msg)?)
    }
}

#[cfg(test)]
mod tests;
