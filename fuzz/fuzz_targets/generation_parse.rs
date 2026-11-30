// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! Generation records and refs (ORD-222). Bytes either are refused, or are
//! a record or ref that encodes back to exactly those bytes.

#![no_main]

use libfuzzer_sys::fuzz_target;
use ordin_plan::{Generation, Ref};

fuzz_target!(|data: &[u8]| {
    if let Ok((record, digest)) = Generation::from_bytes(data) {
        match record.to_canonical_bytes() {
            Ok(bytes) => assert_eq!(bytes, data, "a record that was read encodes to itself"),
            Err(e) => panic!("a record that was read can't be encoded: {e}"),
        }
        assert_eq!(record.digest().ok(), Some(digest));
    }
    if let Ok(r) = Ref::from_bytes(data) {
        match r.to_canonical_bytes() {
            Ok(bytes) => assert_eq!(bytes, data, "a ref that was read encodes to itself"),
            Err(e) => panic!("a ref that was read can't be encoded: {e}"),
        }
    }
});
