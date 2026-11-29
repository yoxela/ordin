// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! Lock parsing (ORD-210). Bytes either are refused, or are a lock that
//! encodes back to exactly those bytes with the same identity.

#![no_main]

use libfuzzer_sys::fuzz_target;
use ordin_plan::Lock;

fuzz_target!(|data: &[u8]| {
    if let Ok((lock, digest)) = Lock::from_bytes(data) {
        match lock.to_canonical_bytes() {
            Ok(bytes) => assert_eq!(bytes, data, "a lock that was read encodes to itself"),
            Err(e) => panic!("a lock that was read can't be encoded: {e}"),
        }
        assert_eq!(lock.digest().ok(), Some(digest));
    }
});
