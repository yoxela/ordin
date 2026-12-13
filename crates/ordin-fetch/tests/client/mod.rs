// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! Certificates and keys for tests, as files hold them. Other crates'
//! tests include this file by its path, beside the server.

use rcgen::{CertificateParams, KeyPair};

use crate::server::Ca;

/// `der` as PEM, which is how files hold certificates and keys.
pub fn pem(label: &str, der: &[u8]) -> String {
    const DIGITS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut text = String::new();
    for (n, three) in der.chunks(3).enumerate() {
        if n % 16 == 0 {
            text.push('\n');
        }
        let bits = (0..3).fold(0, |bits, i| {
            bits << 8 | u32::from(three.get(i).copied().unwrap_or(0))
        });
        for i in 0..4 {
            text.push(if i <= three.len() {
                char::from(DIGITS[(bits >> (18 - 6 * i) & 63) as usize])
            } else {
                '='
            });
        }
    }
    format!("-----BEGIN {label}-----{text}\n-----END {label}-----\n")
}

/// A client's certificate from `ca`, and its private key, as PEM.
pub fn certificate(ca: &Ca) -> (String, String) {
    let key = KeyPair::generate().unwrap();
    let cert = CertificateParams::new(Vec::new())
        .unwrap()
        .signed_by(&key, &ca.issuer)
        .unwrap();
    (
        pem("CERTIFICATE", cert.der()),
        pem("PRIVATE KEY", &key.serialize_der()),
    )
}
