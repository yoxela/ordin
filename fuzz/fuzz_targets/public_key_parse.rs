// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! Reading public keys and public key files (ORD-140), and a role's, which
//! may be P-256 (ORD-313): any bytes are read or refused, never a panic,
//! and what is read writes back byte for byte.

#![no_main]

use libfuzzer_sys::fuzz_target;
use ordin_sign::{P256PublicKey, PublicKey, PublicKeyFile, RolePublicKey, RolePublicKeyFile};

fuzz_target!(|data: &[u8]| {
    if let Ok(file) = PublicKeyFile::from_bytes(data) {
        assert_eq!(file.to_text().as_bytes(), data, "a key file writes back as read");
    }
    if let Ok(file) = RolePublicKeyFile::from_bytes(data) {
        assert_eq!(file.to_text().as_bytes(), data, "a role's key file writes back as read");
    }
    if let Ok(text) = std::str::from_utf8(data) {
        if let Ok(key) = text.parse::<PublicKey>() {
            assert_eq!(key.to_string(), text, "a key writes back as read");
        }
        if let Ok(key) = text.parse::<RolePublicKey>() {
            assert_eq!(key.to_string(), text, "a role's key writes back as read");
        }
    }
    if let Ok(key) = P256PublicKey::from_sec1(data) {
        let back = if data.len() == 33 { key.compressed().to_vec() } else { key.uncompressed().to_vec() };
        assert_eq!(back, data, "a point writes back as read");
    }
});
