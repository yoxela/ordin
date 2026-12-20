// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! A line sent to the daemon's socket (ORD-410), which anyone may write
//! to. It is read as a request that is written and read back the same, or
//! refused with an answer that fits a line.

#![no_main]

use libfuzzer_sys::fuzz_target;
use ordin_api::{Call, MAX_REPLY, MAX_REQUEST, Request, error_line};

fuzz_target!(|data: &[u8]| {
    match Request::parse(data) {
        Ok(request) => {
            assert!(data.len() <= MAX_REQUEST);
            assert!(Call::METHODS.contains(&request.call.method()));
            let Ok(line) = request.line() else {
                panic!("{request:?} can't be written");
            };
            let Some(text) = line.strip_suffix('\n') else {
                panic!("{line:?} doesn't end its line");
            };
            assert!(!text.contains('\n'));
            assert_eq!(Request::parse(text.as_bytes()), Ok(request));
        }
        Err(refused) => {
            let line = error_line(refused.id.as_ref(), &refused.error);
            assert!(line.len() > 1 && line.len() <= MAX_REPLY);
            assert_eq!(line.find('\n'), Some(line.len() - 1));
        }
    }
});
