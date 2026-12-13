// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! What names and describes a key in a hardware token (ORD-313): a
//! PKCS#11 URI, and the curve and point a token gives for a key. Any bytes
//! are read or refused, never a panic; a URI read writes back as one that
//! reads the same, and a key read is the kind asked for.

#![no_main]

use libfuzzer_sys::fuzz_target;
use ordin_pkcs11::{Kind, Uri, public_of};
use ordin_sign::RolePublicKey;

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data)
        && let Ok(uri) = text.parse::<Uri>()
    {
        let written = uri.to_string();
        assert_eq!(written.parse::<Uri>().ok(), Some(uri), "a URI reads back as written");
    }
    // The first byte picks the kind and where the curve ends.
    if let Some((&first, rest)) = data.split_first() {
        let kind = if first & 1 == 0 { Kind::Ed25519 } else { Kind::P256 };
        let split = usize::from(first >> 1).min(rest.len());
        let (params, point) = rest.split_at(split);
        if let Ok(key) = public_of(kind, params, point) {
            assert_eq!(
                matches!(key, RolePublicKey::Ed25519(_)),
                kind == Kind::Ed25519,
                "a key is the kind asked for"
            );
        }
    }
});
