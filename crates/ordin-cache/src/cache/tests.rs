// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

use super::*;

#[test]
fn a_timestamp_is_fresh_until_its_time_is_up() {
    let when = Instant::now();
    let keep = Duration::from_secs(60);
    assert!(fresh(when, when, keep));
    assert!(fresh(when, when + keep - Duration::from_nanos(1), keep));
    assert!(!fresh(when, when + keep, keep));
    assert!(!fresh(when, when + keep * 2, keep));
    // A clock read before it was fetched counts as no time at all.
    assert!(fresh(when + Duration::from_secs(1), when, keep));
    // Kept for no time, it is never fresh.
    assert!(!fresh(when, when, Duration::ZERO));
}

#[test]
fn a_name_is_lowercase_letters_digits_and_dashes() {
    for name in ["a", "yoxela", "vendor-x", "0", &"a".repeat(MAX_NAME)] {
        assert!(name_ok(name), "{name:?}");
    }
    for name in [
        "",
        "-a",
        "A",
        "a_b",
        "a.b",
        "a/b",
        "ä",
        &"a".repeat(MAX_NAME + 1),
    ] {
        assert!(!name_ok(name), "{name:?}");
    }
}
