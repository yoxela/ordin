// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

use super::*;

#[test]
fn a_temporary_name_is_the_prefix_and_random_lowercase_letters() {
    let names: Vec<String> = (0..8).map(|_| temp_name().unwrap()).collect();
    let mut letters = String::new();
    for name in &names {
        let rest = name.strip_prefix(TEMP_PREFIX).unwrap();
        assert_eq!(rest.len(), TEMP_LETTERS, "{name}");
        assert!(rest.bytes().all(|b| b.is_ascii_lowercase()), "{name}");
        letters.push_str(rest);
    }
    // Every name differs, and the letters span the alphabet: 128 of
    // them, each from all 26, all miss 'n' to 'z' with a chance of
    // (13/26)^128.
    let mut unique = names.clone();
    unique.sort();
    unique.dedup();
    assert_eq!(unique.len(), names.len());
    assert!(letters.bytes().any(|b| b > b'm'), "{letters}");
}
