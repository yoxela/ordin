// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

use super::*;

fn part(first: u64, last: u64) -> Wanted {
    Wanted::Part { first, last }
}

#[test]
fn a_single_range_of_bytes_is_honoured() {
    for (header, len, want) in [
        (None, 10, Wanted::Whole),
        (Some("bytes=0-9"), 10, part(0, 9)),
        (Some("bytes=2-4"), 10, part(2, 4)),
        (Some("bytes=4-4"), 10, part(4, 4)),
        // The end is cut to the file's.
        (Some("bytes=5-100"), 10, part(5, 9)),
        (Some("bytes=5-"), 10, part(5, 9)),
        (Some("bytes=9-"), 10, part(9, 9)),
        (Some("bytes=-3"), 10, part(7, 9)),
        (Some("bytes=-10"), 10, part(0, 9)),
        (Some("bytes=-11"), 10, part(0, 9)),
        // Nothing the file has.
        (Some("bytes=10-"), 10, Wanted::Unsatisfiable),
        (Some("bytes=10-12"), 10, Wanted::Unsatisfiable),
        (Some("bytes=-0"), 10, Wanted::Unsatisfiable),
        (Some("bytes=0-"), 0, Wanted::Unsatisfiable),
        (Some("bytes=-1"), 0, Wanted::Unsatisfiable),
        (
            Some("bytes=18446744073709551615-"),
            10,
            Wanted::Unsatisfiable,
        ),
    ] {
        assert_eq!(wanted(header, len), want, "{header:?} of {len}");
    }
}

#[test]
fn anything_else_is_ignored_and_the_whole_file_given() {
    for header in [
        "",
        "bytes",
        "bytes=",
        "bytes=-",
        "bytes=5",
        "bytes=4-2",
        "bytes=0-1,3-4",
        "bytes= 0-1",
        "bytes=0 -1",
        "bytes=+1-2",
        "bytes=0x1-2",
        "bytes=1-2-3",
        "items=0-1",
        "Bytes=0-1",
        "bytes=-+1",
        "bytes=18446744073709551616-",
        "bytes=000000000000000000001-",
    ] {
        assert_eq!(wanted(Some(header), 10), Wanted::Whole, "{header:?}");
    }
}

proptest::proptest! {
    #[test]
    fn a_part_is_always_inside_the_file(header in "bytes=[0-9]{0,3}-[0-9]{0,3}", len in 0u64..2000) {
        if let Wanted::Part { first, last } = wanted(Some(&header), len) {
            proptest::prop_assert!(first <= last && last < len);
        }
    }
}
