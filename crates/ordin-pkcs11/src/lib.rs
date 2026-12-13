// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! Hardware keys (ORD-313): `root` and `targets` keys held in a token or
//! HSM, used through its PKCS#11 module, never let out of it.
//!
//! - A key is named by a PKCS#11 URI ([`Uri`], RFC 7512), which names its
//!   token and the key, and nothing else: never a PIN or a module.
//! - A module is loaded only from an absolute path that only root and the
//!   user this runs as could have put there ([`Module::load`]).
//! - A PIN is asked for only when the token has no PIN pad of its own.
//! - A key is used only if it is a private key that signs, that the token
//!   keeps sensitive and won't let out, and whose public key, found by
//!   the same ID, is Ed25519 or ECDSA P-256. Every signature is checked
//!   against that public key before it is returned.
//!
//! No `unsafe` here: `cryptoki` holds the module's C interface.

mod error;
mod module;
mod public;
mod trust;
mod uri;

pub use error::Error;
pub use module::{AskPin, Module, TokenKey};
pub use public::{Kind, public_of};
pub use uri::{MAX_OBJECT, MAX_URI, SCHEME, Uri};
