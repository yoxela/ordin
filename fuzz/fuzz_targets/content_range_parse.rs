// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! Reading a server's `Content-Range` header (ORD-320). Any input either
//! isn't a range or gives one whose bounds are in order and that is read
//! back equal from how it is written.

#![no_main]

use libfuzzer_sys::fuzz_target;
use ordin_fetch::range::ContentRange;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    if let Some(range) = ContentRange::parse(text) {
        assert!(range.first <= range.last);
        assert!(range.total.is_none_or(|total| range.last < total));
        let total = range.total.map_or("*".to_owned(), |t| t.to_string());
        let written = format!("bytes {}-{}/{total}", range.first, range.last);
        assert_eq!(ContentRange::parse(&written), Some(range));
    }
});
