// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! Plan parsing (ORD-430). Bytes either are refused, or are a plan that
//! encodes back to exactly those bytes with the same identity.

#![no_main]

use libfuzzer_sys::fuzz_target;
use ordin_plan::Plan;

fuzz_target!(|data: &[u8]| {
    if let Ok((plan, digest)) = Plan::from_bytes(data) {
        match plan.to_canonical_bytes() {
            Ok(bytes) => assert_eq!(bytes, data, "a plan that was read encodes to itself"),
            Err(e) => panic!("a plan that was read can't be encoded: {e}"),
        }
        assert_eq!(plan.digest().ok(), Some(digest));
    }
});
