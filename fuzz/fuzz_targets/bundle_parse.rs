// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! Reading keyless signatures (ORD-141): any bytes are read as a sigstore
//! bundle over one package or refused, never a panic, and a bundle that is
//! read writes back byte for byte and names an identity and an issuer.

#![no_main]

use libfuzzer_sys::fuzz_target;
use ordin_core::Digest;
use ordin_sign::Bundle;

fuzz_target!(|data: &[u8]| {
    let package: Digest = "blake3:0000000000000000000000000000000000000000000000000000000000000000"
        .parse()
        .expect("a digest");
    if let Ok(bundle) = Bundle::from_bytes(data, &package) {
        assert_eq!(bundle.to_bytes(), data, "a bundle writes back as read");
        assert!(!bundle.identity().is_empty() && !bundle.issuer().is_empty());
        assert_eq!(bundle.package(), package);
    }
});
