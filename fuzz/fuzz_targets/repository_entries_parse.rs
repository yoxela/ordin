// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! A list of index entries (ORD-430), as one helper reads what another
//! wrote: the verify helper's candidates, read by the solve helper. Bytes
//! either are refused, or are read and write back exactly, one entry per
//! package in the order of their digests; what each says of its package
//! is then read as resolving reads it.

#![no_main]

use libfuzzer_sys::fuzz_target;
use ordin_manifest::Listing;
use ordin_repo::index::{entries_from_json, entries_to_json};

fuzz_target!(|data: &[u8]| {
    let Ok(entries) = entries_from_json(data) else {
        return;
    };
    assert!(
        entries.windows(2).all(|p| p[0].manifest < p[1].manifest),
        "a list read is in order, one entry per package"
    );
    assert_eq!(
        entries_to_json(&entries).ok().as_deref(),
        Some(data),
        "a list read writes back"
    );
    for entry in &entries {
        if let Ok(listing) = Listing::from_fields(&entry.fields) {
            assert_eq!(listing.name.as_str(), entry.identity().name);
            assert_eq!(listing.version, entry.identity().version);
        }
    }
});
