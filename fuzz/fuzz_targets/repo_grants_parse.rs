// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! A repository's grants (ORD-301): the JSON a client reads from a server,
//! and the TOML people write. The first byte picks which the rest is read
//! as. Grants read from JSON write back exactly; grants read from TOML
//! write JSON that reads back as the same grants. Either way, asking what
//! a signer is granted never panics.

#![no_main]

use libfuzzer_sys::fuzz_target;
use ordin_repo::grants::{Grants, Signer, matches};

/// Asks what each signer the grants list is granted, of names taken from
/// their own patterns.
fn ask(grants: &Grants) {
    let keys: Vec<String> = grants
        .namespaces()
        .iter()
        .flat_map(|n| n.provides.iter())
        .map(|p| p.trim_end_matches('*').to_owned())
        .collect();
    for namespace in grants.namespaces() {
        for p in &namespace.provides {
            for k in &keys {
                let _ = matches(p, k);
            }
        }
        let signers = namespace
            .keys
            .iter()
            .map(|k| Signer::Key(*k))
            .chain(namespace.identities.iter().cloned().map(Signer::Identity));
        for signer in signers {
            assert!(namespace.lists(&signer));
            let _ = grants.first_ungranted(&signer, &keys);
            if let Signer::Identity(pin) = &signer {
                assert_eq!(grants.pin(&pin.identity, &pin.issuer), Some(pin));
            }
        }
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((&kind, rest)) = data.split_first() else {
        return;
    };
    if kind % 2 == 0 {
        if let Ok(grants) = Grants::from_bytes(rest) {
            assert_eq!(grants.to_bytes(), rest, "grants read write back");
            ask(&grants);
        }
    } else if let Ok(text) = std::str::from_utf8(rest)
        && let Ok(grants) = Grants::from_toml(text)
    {
        let read = Grants::from_bytes(&grants.to_bytes());
        assert_eq!(read.as_ref(), Ok(&grants), "TOML grants read back as JSON");
        ask(&grants);
    }
});
