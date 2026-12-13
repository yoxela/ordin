// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! Package signatures with plain Ed25519 keys (ORD-140), and keyless
//! signatures: sigstore bundles, read and verified offline (ORD-141).
//!
//! `FORMAT.md` beside this crate is the reference for every format here.
//! In short:
//!
//! - A key signs a package's identity, the BLAKE3 digest of its manifest,
//!   in a message that names the format:
//!   `ordin-signature 1 package blake3:<hex>`. Signing never changes the
//!   manifest.
//! - A [`Signature`] is canonical JSON naming the key, the package and the
//!   64-byte signature. Reading one checks it with Ed25519's strict rules,
//!   so every [`Signature`] value verifies. Whether its key is trusted is
//!   the caller's question.
//! - A [`PublicKey`] is written `ed25519:` and 64 hex digits, and is its
//!   own identity. Weak keys are refused.
//! - A [`RolePublicKey`] may also be ECDSA P-256, written `ecdsa-p256:`
//!   and its compressed point in 66 hex digits: only `root` and `targets`
//!   keys held in a hardware token may be (ORD-313).
//! - A public key file is one line; a secret key file is canonical JSON,
//!   with the secret encrypted by XChaCha20-Poly1305 under a key Argon2id
//!   derives from a passphrase, unless the file is made without one.
//!
//! Secrets are cleared from memory when dropped, and never shown by
//! `Debug`. Nothing here does I/O except asking the operating system for
//! random bytes. No input makes it panic.

mod error;
mod file;
mod hex;
mod key;
mod keyless;
mod p256;
mod signature;

pub use error::Error;
pub use file::{
    KdfParams, MAX_COMMENT, MAX_KEY_FILE_SIZE, P256_KEY_FILE_PREFIX, PUBLIC_KEY_FILE_PREFIX,
    PublicKeyFile, RolePublicKeyFile, SecretKeyFile, check_comment,
};
pub use key::{KEY_PREFIX, PublicKey, SecretKey};
pub use keyless::{
    BUNDLE_MEDIA_TYPE, Bundle, MAX_BUNDLE_SIZE, MAX_IDENTITY, MAX_TRUSTED_ROOT_SIZE, Pin,
    TrustedRoot,
};
pub use p256::{P256_PREFIX, P256PublicKey, RolePublicKey, p256_der_signature, sha256};
pub use signature::{MAX_SIGNATURE_SIZE, Signature, message};
