// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! A frame a helper sends ordind (ORD-420), which ordind reads as untrusted.
//! Whatever the bytes, reading them never panics, never takes more than the
//! limit, and what is read as an answer is written and read back the same:
//! any answer, and each role's (ORD-430, ORD-431) as its own type.
//!
//! The fetch helper reads the asks the verify helper makes, which ordind
//! relays: a metadata path either is refused or, joined onto a mirror,
//! stays beneath it. An unpack helper reads the list of files it is asked
//! for: it is refused, or is whole digests, none twice, written back the
//! same.

#![no_main]

use libfuzzer_sys::fuzz_target;
use ordin_fetch::Url;
use ordin_helper_api::fetch::{self, is_metadata_path};
use ordin_helper_api::frame::{HEADER, MAX_FRAME, decode, encode};
use ordin_helper_api::{Outcome, Ready, Start, solve, unpack, verify};
use serde_json::Value;

/// Reads `data` as a frame of the type `T`, and if it is one, writes and
/// reads it back the same.
macro_rules! again {
    ($T:ty, $data:expr) => {{
        let data: &[u8] = $data;
        match decode::<$T>(data, MAX_FRAME) {
            Err(_) => None,
            Ok(value) => {
                assert!(data.len() <= HEADER + MAX_FRAME);
                let Ok(written) = encode(&value, MAX_FRAME) else {
                    panic!("{value:?} can't be written");
                };
                assert_eq!(decode::<$T>(&written, MAX_FRAME).ok().as_ref(), Some(&value));
                Some(value)
            }
        }
    }};
}

/// Whatever `path` is, it is refused as metadata or stays beneath the
/// mirror it is joined onto, in one of the two metadata directories.
fn beneath(path: &str) {
    if !is_metadata_path(path) {
        return;
    }
    let Ok(mirror) = Url::parse("https://mirror.test/repo/") else {
        panic!("the mirror isn't a URL");
    };
    let Ok(url) = mirror.join(path) else {
        panic!("{path:?} is metadata, and can't be joined onto a mirror");
    };
    let rest = url.as_str().strip_prefix(mirror.as_str());
    assert_eq!(rest, Some(path), "{path:?} is metadata, and joins as {url}");
    assert!(url.query().is_none() && url.fragment().is_none(), "{url}");
    assert!(
        path.starts_with("metadata/") || path.starts_with("snapshots/"),
        "{path:?}"
    );
}

/// The metadata a verify helper's answer asks the fetch helper for.
fn asked(answer: &verify::Answer) -> Option<&str> {
    match answer {
        verify::Answer::Fetch(fetch::Request::Metadata { path, .. })
        | verify::Answer::FetchUpdates(fetch::Request::Metadata { path, .. }) => Some(path),
        _ => None,
    }
}

fuzz_target!(|data: &[u8]| {
    let _ = decode::<Outcome<Ready>>(data, 1024);
    let _ = decode::<Start>(data, MAX_FRAME);
    again!(Outcome<Value>, data);
    again!(Outcome<fetch::Answer>, data);
    again!(Outcome<solve::Answer>, data);
    if let Some(Outcome::Ok(answer)) = again!(Outcome<verify::Answer>, data)
        && let Some(path) = asked(&answer)
    {
        beneath(path);
    }
    if let Some(Outcome::Ok(unpack::Answer::Fetch(fetch::Request::Metadata { path, .. }))) =
        again!(Outcome<unpack::Answer>, data)
    {
        beneath(&path);
    }
    again!(unpack::Request, data);
    if let Ok(files) = unpack::listed(data) {
        assert!(files.len() <= unpack::MAX_FILES);
        assert_eq!(unpack::list(&files), data);
        let distinct: std::collections::BTreeSet<_> = files.iter().collect();
        assert_eq!(distinct.len(), files.len());
    }
    if let Some(fetch::Request::Metadata { path, .. }) = again!(fetch::Request, data) {
        beneath(&path);
    }
    if let Ok(text) = std::str::from_utf8(data) {
        beneath(text);
    }
});
