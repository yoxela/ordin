// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! A frame a helper sends ordind (ORD-420), which ordind reads as untrusted.
//! Whatever the bytes, reading them never panics, never takes more than the
//! limit, and what is read as an answer is written and read back the same.

#![no_main]

use libfuzzer_sys::fuzz_target;
use ordin_helper_api::frame::{HEADER, MAX_FRAME, decode, encode};
use ordin_helper_api::{Outcome, Ready, Start};
use serde_json::Value;

fuzz_target!(|data: &[u8]| {
    let _ = decode::<Outcome<Ready>>(data, 1024);
    let _ = decode::<Start>(data, MAX_FRAME);
    let Ok(outcome) = decode::<Outcome<Value>>(data, MAX_FRAME) else {
        return;
    };
    assert!(data.len() <= HEADER + MAX_FRAME);
    let Ok(again) = encode(&outcome, MAX_FRAME) else {
        panic!("{outcome:?} can't be written");
    };
    assert_eq!(
        decode::<Outcome<Value>>(&again, MAX_FRAME).ok(),
        Some(outcome)
    );
});
