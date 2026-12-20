// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! A line that a client of the daemon gets (ORD-412). What is read as an
//! update or an error is written and read back the same.

#![no_main]

use libfuzzer_sys::fuzz_target;
use ordin_api::{MAX_REPLY, Message, error_line, update_line};

fuzz_target!(|data: &[u8]| {
    let Ok(message) = Message::parse(data) else {
        return;
    };
    assert!(data.len() <= MAX_REPLY);
    let line = match &message {
        Message::Update(job) => update_line(job),
        Message::Failure { id, error } => {
            let _ = error.kind();
            Ok(error_line(id.as_ref(), error))
        }
        Message::Reply { .. } | Message::Unknown => return,
    };
    let Ok(line) = line else {
        panic!("{message:?} can't be written");
    };
    assert_eq!(line.find('\n'), Some(line.len() - 1));
    assert_eq!(Message::parse(line.trim_end().as_bytes()), Ok(message));
});
