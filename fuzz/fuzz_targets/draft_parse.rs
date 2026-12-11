// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! Draft parsing (ORD-311): a draft of a repository's root or `targets`
//! metadata, as `ordin repo sign` and `ordin repo apply` read it from a
//! file that may have travelled between machines. Any input either fails
//! to parse or is a draft written exactly as Ordin writes one, which
//! parses back the same.

#![no_main]

use libfuzzer_sys::fuzz_target;
use ordin_repo::{Contents, Draft, MAX_DRAFT, MAX_ROLE_KEYS};

fuzz_target!(|data: &[u8]| {
    let Ok(draft) = Draft::from_bytes(data) else {
        return;
    };
    assert!(data.len() as u64 <= MAX_DRAFT);
    let bytes = draft
        .to_bytes()
        .unwrap_or_else(|e| panic!("a draft read isn't written again: {e}"));
    assert_eq!(bytes, data, "a draft must be written as it was read");
    let again = Draft::from_bytes(&bytes)
        .unwrap_or_else(|e| panic!("a draft written isn't read again: {e}"));
    assert_eq!(again.contents(), draft.contents());
    assert_eq!(again.signature_count(), draft.signature_count());
    match draft.contents() {
        Contents::Root(keys) => {
            assert_eq!(draft.role(), "root");
            for signers in [&keys.root, &keys.targets] {
                assert!(signers.keys.len() <= MAX_ROLE_KEYS);
                assert!(signers.threshold.get() <= signers.keys.len() as u64);
            }
        }
        Contents::Targets(_) => assert_eq!(draft.role(), "targets"),
    }
});
