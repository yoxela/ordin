// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! Root pin parsing (ORD-310): a host's `--root` and the pin file of its
//! trusted state. Any input either fails to parse or gives a pin that
//! shows exactly as the input and parses back equal.

#![no_main]

use libfuzzer_sys::fuzz_target;
use ordin_repo::RootPin;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    if let Ok(pin) = text.parse::<RootPin>() {
        let shown = pin.to_string();
        assert_eq!(shown, text, "a pin must show exactly as parsed");
        assert_eq!(shown.parse::<RootPin>().ok(), Some(pin));
    }
});
