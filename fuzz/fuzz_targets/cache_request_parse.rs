// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! What a client sends the site cache (ORD-330): a request's path, read
//! as one a repository holds, and its `Range` header. A path is taken
//! only as a publisher spells it, and read back equal from how it is
//! written; a range is the whole file, a part of it it has, or none.

#![no_main]

use libfuzzer_sys::fuzz_target;
use ordin_cache::{Wanted, wanted};
use ordin_repo::{MAX_SERVED_PATH, Served};

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let (path, range) = text.split_once('\n').unwrap_or((text, ""));
    if let Some(served) = Served::parse(path) {
        assert_eq!(served.path(), path);
        assert!(path.len() <= MAX_SERVED_PATH);
        assert_eq!(Served::parse(&served.path()), Some(served.clone()));
        assert!(served.max() > 0);
        assert_eq!(served.lasting(), served != Served::Timestamp);
    }
    for len in [0, 1, 2, 100, path.len() as u64, u64::MAX] {
        match wanted(Some(range), len) {
            Wanted::Whole | Wanted::Unsatisfiable => {}
            Wanted::Part { first, last } => assert!(first <= last && last < len),
        }
    }
});
