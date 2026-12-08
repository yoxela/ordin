// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

use super::*;

const SHA: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn listed(name: &str, kind: Kind) -> Listed {
    Listed {
        name: name.to_owned(),
        kind,
        size: 3,
        modified: Timestamp::UNIX_EPOCH,
    }
}

#[test]
fn hex_is_lowercase_and_of_its_length() {
    assert!(is_hex("0a", 2));
    assert!(is_hex(SHA, 64));
    assert!(!is_hex("0A", 2));
    assert!(!is_hex("0g", 2));
    assert!(!is_hex("0a1", 2));
    assert!(!is_hex("0", 2));
    assert!(!is_hex("/a", 2));
}

#[test]
fn an_index_files_name_gives_its_snapshot() {
    let file = format!("{SHA}.20261206T164012Z.index.json");
    assert_eq!(index_file_snapshot(&file), Some("20261206T164012Z"));
    for not in [
        format!("{SHA}.grants.json"),
        format!("{SHA}.20261206T164012Z.index.jso"),
        format!("{}.20261206T164012Z.index.json", &SHA[1..]),
        format!("{}.20261206T164012Z.index.json", SHA.to_uppercase()),
        format!("{SHA}.2026-12-06.index.json"),
        format!("{SHA}20261206T164012Z.index.json"),
        ".tmp-abcdefghijklmnop".to_owned(),
    ] {
        assert_eq!(index_file_snapshot(&not), None, "{not}");
    }
}

#[test]
fn only_a_file_named_by_a_digest_in_its_directory_is_swept() {
    let digest = |l: &Listed| named_digest("01", l);
    assert_eq!(
        digest(&listed(SHA, Kind::File)),
        Some(format!("blake3:{SHA}").parse().unwrap())
    );
    // In another directory, not a file, or not a digest's name.
    assert_eq!(named_digest("02", &listed(SHA, Kind::File)), None);
    assert_eq!(
        named_digest("0123", &listed(SHA, Kind::File)),
        Some(format!("blake3:{SHA}").parse().unwrap())
    );
    assert_eq!(named_digest("0124", &listed(SHA, Kind::File)), None);
    assert_eq!(digest(&listed(SHA, Kind::Dir)), None);
    assert_eq!(digest(&listed(SHA, Kind::Other)), None);
    assert_eq!(digest(&listed(&SHA[..63], Kind::File)), None);
    assert_eq!(digest(&listed(&format!("{SHA}0"), Kind::File)), None);
    assert_eq!(digest(&listed(&SHA.to_uppercase(), Kind::File)), None);
}

#[test]
fn retention_is_counted_in_days() {
    let r = Retention::days(3, 1);
    assert_eq!(r.window, SignedDuration::from_hours(72));
    assert_eq!(r.grace, SignedDuration::from_hours(24));
    assert!(r.keep.is_empty());
    let d = Retention::default();
    assert_eq!(d, Retention::days(90, 7));
    assert_eq!(d.window, SignedDuration::from_hours(90 * 24));
    // The longest is still a duration, not an overflow.
    let long = Retention::days(u32::MAX, u32::MAX);
    assert_eq!(
        long.window,
        SignedDuration::from_hours(i64::from(u32::MAX) * 24)
    );
}

#[test]
fn swept_counts_what_was_removed_apart_from_what_waits() {
    let mut s = Swept::default();
    s.add(&listed("a", Kind::File), true);
    s.add(&listed("b", Kind::File), true);
    s.add(&listed("c", Kind::File), false);
    assert_eq!(
        s,
        Swept {
            removed: 2,
            removed_bytes: 6,
            waiting: 1,
            waiting_bytes: 3,
        }
    );
    let mut big = Listed {
        size: u64::MAX,
        ..listed("d", Kind::File)
    };
    s.add(&big, true);
    s.add(&big, false);
    assert_eq!((s.removed_bytes, s.waiting_bytes), (u64::MAX, u64::MAX));
    big.size = 1;
    s.add(&big, true);
    assert_eq!(s.removed, 4);
}
