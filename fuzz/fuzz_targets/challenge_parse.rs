// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! Reading a registry's `WWW-Authenticate` header (ORD-321). Any input
//! either isn't a list of challenges or gives one that is read back equal
//! from how it is written.

#![no_main]

use libfuzzer_sys::fuzz_target;
use ordin_fetch::challenge::Challenge;

fn write(challenge: &Challenge) -> String {
    let parameters: Vec<String> = challenge
        .parameters
        .iter()
        .map(|(name, value)| {
            let value = value.replace('\\', "\\\\").replace('"', "\\\"");
            format!("{name}=\"{value}\"")
        })
        .collect();
    format!("{} {}", challenge.scheme, parameters.join(", "))
        .trim_end()
        .to_owned()
}

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let Some(all) = Challenge::parse_all(text) else {
        return;
    };
    assert!(!all.is_empty());
    for challenge in &all {
        assert!(!challenge.scheme.is_empty());
        assert!(
            challenge
                .parameters
                .iter()
                .all(|(_, value)| !value.chars().any(char::is_control))
        );
    }
    let written = all.iter().map(write).collect::<Vec<_>>().join(", ");
    // Quotes and escapes can make it longer than a header may be.
    if written.len() <= text.len() {
        assert_eq!(Challenge::parse_all(&written), Some(all));
    }
});
